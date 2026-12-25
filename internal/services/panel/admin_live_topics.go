package panel

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func (h *adminLiveHub) notify() {
	if h == nil {
		return
	}
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Called under adminLiveHub.mu for subscription changes and every exit path.
func (c *adminClient) setTrafficLocked(next *liveTopic) {
	if c.traffic != nil {
		c.hub.app.hub.changeViewers(c.traffic.ServerID, -1)
	}
	c.traffic = next
	if next != nil {
		c.hub.app.hub.changeViewers(next.ServerID, 1)
	}
}

// Take the history and install the subscriber under the same lock as publish.
// The lock order is liveHub.mu, adminLiveHub.mu, logSessionsMu.
func (c *adminClient) subscribe(topics []liveTopic) bool {
	var traffic, logs *liveTopic
	summary := false
	for i := range topics {
		t := &topics[i]
		switch t.Topic {
		case "servers_summary":
			summary = true
		case "server_traffic":
			if t.ServerID == 0 || traffic != nil {
				return false
			}
			traffic = t
		case "server_logs":
			if t.ServerID == 0 || logs != nil || !validLogSessionID(t.SessionID) {
				return false
			}
			logs = t
		default:
			return false
		}
	}
	h := c.hub
	l := h.app.hub.live
	l.mu.Lock()
	defer l.mu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.code != 0 {
		return false
	}
	if !summary {
		c.previous = nil
	}
	if summary && !c.summary {
		h.notify()
	}
	c.summary = summary
	if traffic == nil {
		c.setTrafficLocked(nil)
	} else if c.traffic == nil || *traffic != *c.traffic {
		c.setTrafficLocked(traffic)
		events := make([]timedEvent, 0, 120)
		for _, e := range l.recentTraffic[traffic.ServerID] {
			events = append(events, timedEvent{e})
		}
		c.enqueueLocked(liveFrame{topic: traffic, data: gin.H{"type": "traffic_backlog", "server_id": traffic.ServerID, "events": events}})
	}
	if c.code != 0 {
		return false
	}
	if c.logs != nil && (logs == nil || *logs != *c.logs) {
		c.releaseLogsLocked()
	}
	if logs != nil && c.logs == nil {
		return c.acquireLogsLocked(logs)
	}
	return true
}

type timedEvent struct{ liveEvent }

func (e timedEvent) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		liveEvent
		Age int64 `json:"age_ms"`
	}{e.liveEvent, max(0, time.Now().UnixMilli()-e.TS)})
}

func (h *adminLiveHub) publish(id uint, e liveEvent) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if e.Kind == "log" {
			if c.logs != nil && c.logs.ServerID == id {
				if len(c.queue) > 48 || len(c.lines) >= 100 || len(e.Data.(protocol.LogEvt).Msg) > 65536 {
					c.dropped++
				} else {
					c.lines = append(c.lines, e)
				}
			}
		} else if c.traffic != nil && c.traffic.ServerID == id {
			c.enqueueLocked(liveFrame{topic: c.traffic, data: gin.H{"type": e.Kind, "server_id": id, "event": timedEvent{e}}})
		}
	}
}

func (h *adminLiveHub) run() {
	defer h.wg.Done()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	resolvers := map[uint]*logUserResolver{}
	ticks := 0
	dirty := false
	for {
		select {
		case <-h.done:
			return
		case <-h.wake:
			dirty = true
		case <-tick.C:
			h.mu.Lock()
			if len(h.clients) == 0 {
				h.started = false
				h.mu.Unlock()
				return
			}
			h.mu.Unlock()
			h.flushLogs(resolvers)
			if dirty || ticks <= 0 {
				dirty = false
				ticks = 15
				h.flushSummary()
			}
			ticks--
		}
	}
}

func (h *adminLiveHub) flushSummary() {
	h.mu.Lock()
	needed := false
	for c := range h.clients {
		if c.summary {
			needed = true
			break
		}
	}
	h.mu.Unlock()
	if !needed {
		return
	}
	current, err := h.app.serversSummary(context.Background())
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if !c.summary {
			continue
		}
		if c.previous == nil {
			c.enqueueLocked(liveFrame{data: gin.H{"type": "summary_snapshot", "data": current}})
		} else if delta := summaryDelta(c.previous, &current); delta != nil {
			c.enqueueLocked(liveFrame{data: delta})
		}
		if c.code == 0 {
			c.previous = &current
		}
	}
}

func summaryDelta(old, next *serversSummary) gin.H {
	before := map[uint]serverSummary{}
	for _, r := range old.Servers {
		before[r.ID] = r
	}
	changed := []serverSummary{}
	order := []uint{}
	for _, r := range next.Servers {
		order = append(order, r.ID)
		// Optional host metrics may be newly allocated but unchanged in value.
		if prev := before[r.ID]; prev != r && !reflect.DeepEqual(prev, r) {
			changed = append(changed, r)
		}
	}
	same := slices.EqualFunc(old.Servers, next.Servers, func(a, b serverSummary) bool { return a.ID == b.ID })
	if same && len(changed) == 0 && old.UsersTotal == next.UsersTotal && old.LatestAgentVersion == next.LatestAgentVersion {
		return nil
	}
	out := gin.H{"type": "summary_delta", "servers": changed, "users_total": next.UsersTotal, "latest_agent_version": next.LatestAgentVersion}
	if !same {
		out["order"] = order
	}
	return out
}

// A WS lease belongs to the connection, not a caller-controlled HTTP identifier.
// No TTL timer is needed: ping timeout and all removal paths release it.
func (c *adminClient) acquireLogsLocked(t *liveTopic) bool {
	a := c.hub.app
	a.logSessionsMu.Lock()
	defer a.logSessionsMu.Unlock()
	if a.logSessions == nil {
		a.logSessions = make(map[uint]map[string]logSessionLease)
	}
	id := t.ServerID
	if len(a.logSessions[id]) >= 64 {
		return false
	}
	if a.logSessions[id] == nil {
		a.logSessions[id] = make(map[string]logSessionLease)
	}
	c.logs = t
	c.lease = "ws:" + randHex(16)
	lines := t.Lines
	if lines <= 0 {
		lines = 200
	}
	a.logSessions[id][c.lease] = logSessionLease{Lines: min(lines, 5000)}
	if len(a.logSessions[id]) == 1 {
		c.hub.syncLogs(id, c.lease, true)
	}
	return true
}

func (c *adminClient) releaseLogsLocked() {
	if c.logs == nil {
		return
	}
	a := c.hub.app
	id := c.logs.ServerID
	a.logSessionsMu.Lock()
	a.deleteLogSessionLocked(id, c.lease)
	if len(a.logSessions[id]) == 0 {
		c.hub.syncLogs(id, c.lease, false)
	}
	a.logSessionsMu.Unlock()
	c.logs = nil
	c.lines = nil
	c.dropped = 0
}

func (h *adminLiveHub) syncLogs(id uint, key string, enable bool) {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		a := h.app
		unlock := a.logSessionLocks.lock(id)
		defer unlock()
		a.logSessionsMu.Lock()
		sessions := a.logSessions[id]
		active := len(sessions) > 0
		if enable {
			for k := range sessions {
				key = k
				break
			}
		}
		lines := sessions[key].Lines
		a.logSessionsMu.Unlock()
		if active != enable {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := a.hub.SendCommand(ctx, id, protocol.CmdStreamLogs, protocol.StreamLogsCmd{Enable: enable, SessionID: key, Lines: lines})
		if err != nil && enable {
			h.mu.Lock()
			for c := range h.clients {
				if c.logs != nil && c.logs.ServerID == id {
					c.enqueueLocked(liveFrame{topic: c.logs, data: gin.H{"type": "log_error", "server_id": id}})
				}
			}
			h.mu.Unlock()
		}
	}()
}

func (h *adminLiveHub) flushLogs(cache map[uint]*logUserResolver) {
	type batch struct {
		c       *adminClient
		t       *liveTopic
		events  []liveEvent
		dropped int
	}
	var batches []batch
	h.mu.Lock()
	for c := range h.clients {
		if c.logs == nil || len(c.lines)+c.dropped == 0 {
			continue
		}
		if len(c.queue) > 48 {
			c.dropped += len(c.lines)
			c.lines = nil
			continue
		}
		batches = append(batches, batch{c, c.logs, c.lines, c.dropped})
		c.lines = nil
		c.dropped = 0
	}
	h.mu.Unlock()
	for id, r := range cache {
		if time.Now().After(r.refreshAt) {
			delete(cache, id)
		}
	}
	for _, b := range batches {
		id := b.t.ServerID
		if cache[id] == nil {
			cache[id] = &logUserResolver{db: h.app.db, serverID: id}
		}
		events := []json.RawMessage{}
		size := 256
		for _, e := range b.events {
			raw, err := json.Marshal(cache[id].event(context.Background(), e))
			if err != nil || size+len(raw)+1 > 65536 {
				b.dropped++
				continue
			}
			size += len(raw) + 1
			events = append(events, raw)
		}
		h.mu.Lock()
		if b.c.logs == b.t {
			if len(b.c.queue) > 48 {
				b.c.dropped += len(events) + b.dropped
			} else {
				b.c.enqueueLocked(liveFrame{topic: b.t, data: gin.H{"type": "log_batch", "server_id": id, "session_id": b.t.SessionID, "events": events, "dropped": b.dropped}})
			}
		}
		h.mu.Unlock()
	}
}
