package panel

import (
	"encoding/json"
	"log"
	"time"

	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type hostStatus struct {
	protocol.HostMetrics
	SampleAt time.Time                `json:"sample_at"`
	Rate     *protocol.InterfaceBytes `json:"rate,omitempty"`
	Cycle    *serverCycle             `json:"cycle,omitempty"`
	ResetDay int                      `json:"traffic_reset_day,omitempty"`
}

func (h *Hub) currentHost(id uint, now time.Time) *hostStatus {
	if h == nil {
		return nil
	}
	ac := h.connection(id)
	if ac == nil {
		return nil
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	if ac.host == nil || now.Sub(ac.host.SampleAt) > 45*time.Second {
		return nil
	}
	return ac.host
}

func (h *Hub) updateHost(ac *agentConn, metrics *protocol.HostMetrics, now time.Time) {
	var status *hostStatus
	if metrics != nil {
		status = &hostStatus{HostMetrics: *metrics, SampleAt: now.UTC()}
		status.BootID, status.Interfaces = "", nil
		if len(metrics.Interfaces) > 0 && metrics.BootID != "" {
			rate, err := ac.meter.record(h.db, ac.serverID, metrics, now)
			if err != nil {
				log.Printf("host traffic: server %d: %v", ac.serverID, err)
			}
			status.Rate = rate
			status.Cycle, status.ResetDay = ac.meter.cycle(), ac.meter.resetDay
		}
	}
	ac.mu.Lock()
	changed := ac.host != nil || status != nil
	ac.host = status
	ac.mu.Unlock()
	if changed {
		h.live.publishHost(ac.serverID, status)
	}
}

type hostBaseline struct {
	Boot       string
	Interfaces map[string]protocol.InterfaceBytes
}

func interfaceDelta(prev, next hostBaseline) (delta protocol.InterfaceBytes, valid bool) {
	if prev.Boot != next.Boot {
		return
	}
	for name, c := range next.Interfaces {
		old, ok := prev.Interfaces[name]
		if !ok || c.Upload < old.Upload || c.Download < old.Download {
			continue
		}
		valid = true
		delta.Upload += c.Upload - old.Upload
		delta.Download += c.Download - old.Download
	}
	return
}

// Hub.state serializes the meter with reconnects, disconnects and reset-day edits.
// Keep the cumulative interface baseline and byte totals in the same checkpoint.
type hostMeter struct {
	row      model.HostTrafficDay
	previous hostBaseline
	saved    time.Time
	resetDay int
	prior    *serverCycle
}

func (h *Hub) flushHostMeters() {
	for _, id := range h.OnlineServerIDs() {
		unlock := h.state.lock(id)
		if ac := h.connection(id); ac != nil {
			ac.meter.flush(h.db)
		}
		unlock()
	}
}

func (m *hostMeter) flush(db *gorm.DB) {
	if m.row.ServerID == 0 || m.row.SampleAt.Equal(m.saved) {
		return
	}
	if err := m.save(db); err != nil {
		log.Printf("flush host traffic: server %d: %v", m.row.ServerID, err)
	}
}

func (m *hostMeter) save(db *gorm.DB) error {
	raw, err := json.Marshal(m.previous)
	if err != nil {
		return err
	}
	m.row.Baseline = string(raw)
	if err := db.Save(&m.row).Error; err != nil {
		return err
	}
	m.saved = m.row.SampleAt
	return nil
}

func (m *hostMeter) record(db *gorm.DB, id uint, sample *protocol.HostMetrics, now time.Time) (*protocol.InterfaceBytes, error) {
	now = now.UTC()
	day := now.Truncate(24 * time.Hour)
	if m.row.ServerID == 0 {
		var row model.HostTrafficDay
		if err := db.Where("server_id = ?", id).Order("bucket DESC").Limit(1).Find(&row).Error; err != nil {
			return nil, err
		}
		if row.ServerID != 0 {
			if err := json.Unmarshal([]byte(row.Baseline), &m.previous); err != nil {
				return nil, err
			}
			m.row, m.saved = row, row.SampleAt
		}
	}
	if m.resetDay == 0 {
		var server model.Server
		if err := db.Select("traffic_reset_day").Where("id = ?", id).Find(&server).Error; err != nil {
			return nil, err
		}
		m.resetDay = max(1, server.TrafficResetDay)
	}
	elapsed := now.Sub(m.row.SampleAt)
	if elapsed <= 0 {
		return nil, nil
	}
	next := hostBaseline{sample.BootID, sample.Interfaces}
	delta, valid := interfaceDelta(m.previous, next)
	var rate *protocol.InterfaceBytes
	if valid && elapsed >= 500*time.Millisecond && elapsed <= 45*time.Second {
		rate = &protocol.InterfaceBytes{Upload: uint64(float64(delta.Upload) / elapsed.Seconds()), Download: uint64(float64(delta.Download) / elapsed.Seconds())}
	}
	if !m.row.Bucket.Equal(day) {
		// Commit the previous day and new baseline atomically. Never charge
		// a long offline gap spanning midnight to the new billing day.
		old := *m
		fresh := hostMeter{resetDay: m.resetDay, previous: next, row: model.HostTrafficDay{ServerID: id, Bucket: day, SampleAt: now}}
		if rate != nil {
			fraction := float64(now.Sub(day)) / float64(elapsed)
			fresh.row.Upload = uint64(float64(delta.Upload) * fraction)
			fresh.row.Download = uint64(float64(delta.Download) * fraction)
			old.row.Upload += delta.Upload - fresh.row.Upload
			old.row.Download += delta.Download - fresh.row.Download
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			if old.row.ServerID != 0 && (rate != nil || !old.row.SampleAt.Equal(old.saved)) {
				if err := old.save(tx); err != nil {
					return err
				}
			}
			return fresh.save(tx)
		}); err != nil {
			return rate, err
		}
		*m = fresh
	} else {
		m.row.Upload += delta.Upload
		m.row.Download += delta.Download
		m.previous, m.row.SampleAt = next, now
		if !valid || elapsed > 45*time.Second || now.Sub(m.saved) >= time.Minute {
			if err := m.save(db); err != nil {
				return rate, err
			}
		}
	}
	if m.prior == nil {
		start, nextReset := trafficCycleBounds(now, m.resetDay)
		prior := &serverCycle{Start: start, Next: nextReset, HostFirstDay: day.Format(time.DateOnly), Host: &protocol.InterfaceBytes{}}
		var rows []model.HostTrafficDay
		if err := db.Select("bucket", "upload", "download").Where("server_id = ? AND bucket >= ? AND bucket < ?", id, start, day).Order("bucket").Find(&rows).Error; err != nil {
			return rate, err
		}
		for i, row := range rows {
			if i == 0 {
				prior.HostFirstDay = row.Bucket.UTC().Format(time.DateOnly)
			}
			prior.Host.Download += row.Download
			prior.Host.Upload += row.Upload
		}
		m.prior = prior
	}
	return rate, nil
}

// Return an immutable snapshot for queued WebSocket frames and HTTP readers.
func (m *hostMeter) cycle() *serverCycle {
	if m.prior == nil {
		return nil
	}
	c := *m.prior
	c.Host = &protocol.InterfaceBytes{Upload: c.Host.Upload + m.row.Upload, Download: c.Host.Download + m.row.Download}
	return &c
}

type serverCycle struct {
	HostFirstDay string                   `json:"host_first_day,omitempty"`
	Start        time.Time                `json:"start"`
	Next         time.Time                `json:"next"`
	Host         *protocol.InterfaceBytes `json:"host,omitempty"`
	Proxy        *protocol.InterfaceBytes `json:"proxy,omitempty"`
}

func serverCycleUsage(db *gorm.DB, id uint, now time.Time, day int) (*serverCycle, error) {
	start, next := trafficCycleBounds(now, day)
	cycle := &serverCycle{Start: start, Next: next}
	for _, host := range []bool{true, false} {
		var sum struct {
			Upload, Download uint64
			Samples          int64
			FirstDay         string
		}
		q := db.Model(&model.HostTrafficDay{})
		columns := "COALESCE(SUM(upload),0) AS upload, COALESCE(SUM(download),0) AS download, COUNT(*) AS samples"
		if host {
			// The daily buckets are stored at UTC midnight, not at the exact first sample time.
			columns += ", substr(MIN(bucket), 1, 10) AS first_day"
		} else {
			q = db.Model(&model.TrafficHourly{}).Where("inbound_id = ?", 0)
		}
		err := q.Select(columns).
			Where("server_id = ? AND bucket >= ? AND bucket <= ?", id, start, now.UTC()).Scan(&sum).Error
		if err != nil {
			return nil, err
		}
		if sum.Samples == 0 {
			continue
		}
		total := &protocol.InterfaceBytes{Upload: sum.Upload, Download: sum.Download}
		if host {
			cycle.Host = total
			cycle.HostFirstDay = sum.FirstDay
		} else {
			cycle.Proxy = total
		}
	}
	return cycle, nil
}
