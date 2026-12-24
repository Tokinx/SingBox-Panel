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
	Uptime   int64                    `json:"uptime"`
	Load1    float64                  `json:"load1"`
	MemUsed  uint64                   `json:"mem_used"`
	MemTotal uint64                   `json:"mem_total"`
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

func (h *Hub) updateHost(ac *agentConn, e protocol.HeartbeatEvt, now time.Time) {
	var status *hostStatus
	if e.Host != nil {
		status = &hostStatus{HostMetrics: *e.Host, SampleAt: now.UTC(), Uptime: e.Uptime, Load1: e.Load1, MemUsed: e.MemUsed, MemTotal: e.MemTotal}
		// Never return the boot identifier or raw interface counters in the UI.
		status.BootID, status.Interfaces = "", nil
		if len(e.Host.Interfaces) > 0 && e.Host.BootID != "" {
			rate, err := recordHostTraffic(h.db, ac.serverID, e.Host, now)
			if err != nil {
				log.Printf("host traffic: server %d: %v", ac.serverID, err)
			} else {
				status.Rate = rate
			}
		}
	}
	ac.mu.Lock()
	ac.host = status
	ac.mu.Unlock()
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

// The hub serializes samples per server. Store the baseline and totals in the
// same row so a failed write can be recovered from the next cumulative sample.
func recordHostTraffic(db *gorm.DB, id uint, m *protocol.HostMetrics, now time.Time) (*protocol.InterfaceBytes, error) {
	now = now.UTC()
	day := now.Truncate(24 * time.Hour)
	var row model.HostTrafficDay
	if err := db.Where("server_id = ?", id).Order("bucket DESC").Limit(1).Find(&row).Error; err != nil {
		return nil, err
	}
	next := hostBaseline{m.BootID, m.Interfaces}
	raw, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	var rate *protocol.InterfaceBytes
	elapsed := now.Sub(row.SampleAt)
	var previous hostBaseline
	if row.ServerID != 0 && elapsed <= 0 {
		return nil, nil
	}
	if row.ServerID != 0 {
		if err := json.Unmarshal([]byte(row.Baseline), &previous); err != nil {
			return nil, err
		}
	}
	delta, valid := interfaceDelta(previous, next)
	if valid && elapsed >= time.Second && elapsed <= 45*time.Second {
		rate = &protocol.InterfaceBytes{Upload: uint64(float64(delta.Upload) / elapsed.Seconds()), Download: uint64(float64(delta.Download) / elapsed.Seconds())}
	}
	if !row.Bucket.Equal(day) {
		// Never charge an offline gap spanning midnight to the new billing day.
		// For adjacent samples split the small interval at UTC midnight.
		old := row
		row = model.HostTrafficDay{ServerID: id, Bucket: day}
		if rate != nil {
			fraction := float64(now.Sub(day)) / float64(elapsed)
			row.Upload = uint64(float64(delta.Upload) * fraction)
			row.Download = uint64(float64(delta.Download) * fraction)
			old.Upload += delta.Upload - row.Upload
			old.Download += delta.Download - row.Download
			row.SampleAt, row.Baseline = now, string(raw)
			return rate, db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Save(&old).Error; err != nil {
					return err
				}
				return tx.Create(&row).Error
			})
		}
	} else {
		row.Upload += delta.Upload
		row.Download += delta.Download
	}
	row.SampleAt, row.Baseline = now, string(raw)
	return rate, db.Save(&row).Error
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
