package panel

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

// ErrAgentOffline is returned when a command targets a disconnected agent.
var ErrAgentOffline = errors.New("agent offline")

const (
	hubWriteWait             = 10 * time.Second
	hubPongWait              = 90 * time.Second
	hubPingPeriod            = (hubPongWait * 9) / 10
	maxPanelAgentMessageSize = 16 << 20
	maxPanelAgentPayloadSize = 15 << 20
)

// Hub tracks live agent connections and brokers request/response commands.
type Hub struct {
	db      *gorm.DB
	conns   map[uint]*agentConn
	viewers map[uint]int
	mu      sync.RWMutex
	live    *liveHub
	state   *keyedMutex[uint]
	// traffic buffers per-minute history and writes it in batches.
	traffic *trafficWriter

	// AfterRegister, if set, runs when an agent (re)registers — used to push the
	// latest config so a reconnecting server converges automatically.
	AfterRegister func(*agentConn, protocol.RegisterEvt)
	// AfterRoutingAddressChange refreshes peers using this server as an outbound.
	AfterRoutingAddressChange func(serverID uint)
	// AfterStatsCapabilityChange, if set, runs when a heartbeat reports a
	// sing-box version that crosses the stats API threshold (e.g. after an
	// in-place upgrade to 1.14), so the config can enable or drop the service.
	AfterStatsCapabilityChange func(serverID uint)
}

// NewHub builds a Hub bound to a database.
func NewHub(db *gorm.DB) *Hub {
	h := &Hub{db: db, viewers: make(map[uint]int), conns: map[uint]*agentConn{}, live: newLiveHub(), state: newKeyedMutex[uint](), traffic: newTrafficWriter(db)}
	h.live.changeViewers = h.changeViewers
	return h
}

// agentConn is one live agent WebSocket connection.
type agentConn struct {
	serverID uint
	remoteIP string
	conn     *websocket.Conn
	send     chan protocol.Envelope
	hub      *Hub
	done     chan struct{}
	stopped  chan struct{}

	// Protected by Hub.mu, alongside the per-server viewer count.
	adaptive, viewSent, watching bool

	mu   sync.Mutex
	host *hostStatus
	// Written under Hub.state for this connection only.
	meter         hostMeter
	lastHostPush  time.Time
	lastSeenWrite time.Time
	lastVersion   string
	lastActive    bool
	// Read by HTTP snapshots under mu.
	trafficSample *protocol.TrafficSnapshot
	trafficAt     time.Time
	pending       map[string]chan protocol.CommandResultEvt
	closed        bool
}

// Never block a subscriber on agent I/O. A full send queue is retried at
// the next heartbeat, with the latest state rather than a stale transition.
func (h *Hub) syncViewLocked(ac *agentConn) {
	if ac == nil || !ac.adaptive {
		return
	}
	watching := h.viewers[ac.serverID] > 0
	if ac.viewSent && ac.watching == watching {
		return
	}
	env, err := protocol.NewEnvelope(protocol.EvtTrafficView, "", protocol.TrafficView{Watching: watching})
	if err != nil {
		return
	}
	select {
	case ac.send <- env:
		ac.viewSent, ac.watching = true, watching
	default:
	}
}

func (h *Hub) changeViewers(id uint, delta int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.viewers[id] += delta
	if h.viewers[id] <= 0 {
		delete(h.viewers, id)
	}
	h.syncViewLocked(h.conns[id])
}

// register installs a connection for a server, displacing any previous one.
func (h *Hub) register(serverID uint, remoteIP string, conn *websocket.Conn) *agentConn {
	ac := &agentConn{
		serverID: serverID,
		remoteIP: remoteIP,
		conn:     conn,
		send:     make(chan protocol.Envelope, 64),
		hub:      h,
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
		pending:  map[string]chan protocol.CommandResultEvt{},
	}
	unlockState := h.state.lock(serverID)
	h.mu.Lock()
	old := h.conns[serverID]
	h.conns[serverID] = ac
	h.mu.Unlock()
	if old != nil {
		old.meter.flush(h.db)
	}
	touchServerSeen(h.db, serverID, true)
	h.live.admin.notify()
	unlockState()
	if old != nil {
		old.close()
	}
	return ac
}

func (h *Hub) connection(serverID uint) *agentConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[serverID]
}

func (h *Hub) isCurrentConnection(serverID uint, ac *agentConn) bool {
	if ac == nil {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.conns[serverID] == ac
}

func (h *Hub) unregister(ac *agentConn) {
	unlockState := h.state.lock(ac.serverID)
	defer unlockState()
	removed := false
	h.mu.Lock()
	if h.conns[ac.serverID] == ac {
		delete(h.conns, ac.serverID)
		removed = true
	}
	h.mu.Unlock()
	if removed {
		ac.meter.flush(h.db)
		h.live.publishHost(ac.serverID, nil)
		touchServerSeen(h.db, ac.serverID, false)
		h.live.admin.notify()
		if err := h.traffic.record(ac.serverID, nil); err != nil {
			log.Printf("traffic: clear offline server %d: %v", ac.serverID, err)
		}
		h.live.publishTraffic(ac.serverID, nil)
	}
}

// IsOnline reports whether a server's agent is connected.
func (h *Hub) IsOnline(serverID uint) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.conns[serverID]
	return ok
}

// Disconnect closes a node connection after its database record has been
// deleted. A removed Agent cannot reconnect because its token no longer exists.
func (h *Hub) Disconnect(serverID uint) {
	h.mu.RLock()
	ac := h.conns[serverID]
	h.mu.RUnlock()
	if ac != nil {
		ac.close()
	}
}

// DisconnectAndWait closes the current connection and waits until its read
// pump has stopped. Deletion uses this before its final cleanup so an event
// already being persisted cannot recreate an orphan traffic row afterward.
func (h *Hub) DisconnectAndWait(ctx context.Context, serverID uint) error {
	h.mu.RLock()
	ac := h.conns[serverID]
	h.mu.RUnlock()
	if ac == nil {
		return nil
	}
	ac.close()
	if ac.stopped == nil {
		return nil
	}
	select {
	case <-ac.stopped:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// OnlineServerIDs returns the currently-connected server IDs.
func (h *Hub) OnlineServerIDs() []uint {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]uint, 0, len(h.conns))
	for id := range h.conns {
		out = append(out, id)
	}
	return out
}

// SendCommand sends a command to an agent and waits for its result. The caller
// controls the timeout via ctx.
func (h *Hub) SendCommand(ctx context.Context, serverID uint, t protocol.MessageType, payload any) (protocol.CommandResultEvt, error) {
	ac := h.connection(serverID)
	if ac == nil {
		return protocol.CommandResultEvt{}, ErrAgentOffline
	}
	return h.sendCommandToConnection(ctx, ac, t, payload)
}

func (h *Hub) sendCommandToConnection(ctx context.Context, ac *agentConn, t protocol.MessageType, payload any) (protocol.CommandResultEvt, error) {
	if ac == nil || !h.isCurrentConnection(ac.serverID, ac) {
		return protocol.CommandResultEvt{}, ErrAgentOffline
	}

	id := uuid.NewString()
	env, err := protocol.NewEnvelope(t, id, payload)
	if err != nil {
		return protocol.CommandResultEvt{}, err
	}

	ch := make(chan protocol.CommandResultEvt, 1)
	ac.mu.Lock()
	ac.pending[id] = ch
	ac.mu.Unlock()
	defer func() {
		ac.mu.Lock()
		delete(ac.pending, id)
		ac.mu.Unlock()
	}()

	select {
	case ac.send <- env:
	case <-ac.done:
		return protocol.CommandResultEvt{}, ErrAgentOffline
	case <-ctx.Done():
		return protocol.CommandResultEvt{}, ctx.Err()
	}

	select {
	case res := <-ch:
		if !res.OK {
			return res, errors.New(res.Error)
		}
		return res, nil
	case <-ac.done:
		return protocol.CommandResultEvt{}, ErrAgentOffline
	case <-ctx.Done():
		return protocol.CommandResultEvt{}, ctx.Err()
	}
}

// serve runs the read and write pumps until the connection ends.
func (ac *agentConn) serve() {
	if ac.stopped != nil {
		defer close(ac.stopped)
	}
	go ac.writePump()
	ac.readPump()
}

func (ac *agentConn) close() {
	ac.mu.Lock()
	if ac.closed {
		ac.mu.Unlock()
		return
	}
	ac.closed = true
	close(ac.done)
	ac.mu.Unlock()
	if ac.conn != nil {
		_ = ac.conn.Close()
	}
}

func (ac *agentConn) readPump() {
	defer func() {
		ac.close()
		ac.hub.unregister(ac)
	}()
	ac.conn.SetReadLimit(maxPanelAgentMessageSize)
	_ = ac.conn.SetReadDeadline(time.Now().Add(hubPongWait))
	ac.conn.SetPongHandler(func(string) error {
		return ac.conn.SetReadDeadline(time.Now().Add(hubPongWait))
	})
	registered := false
	for {
		_, data, err := ac.conn.ReadMessage()
		if err != nil {
			return
		}
		_ = ac.conn.SetReadDeadline(time.Now().Add(hubPongWait))
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if len(env.Payload) > maxPanelAgentPayloadSize {
			return
		}
		if !registered {
			if env.Type != protocol.EvtRegister {
				return
			}
			var event protocol.RegisterEvt
			if err := env.Decode(&event); err != nil {
				return
			}
			registered = true
			ac.hub.onRegister(ac, event)
			continue
		}
		if env.Type == protocol.EvtRegister {
			// Registration defines the connection identity and may trigger a config
			// push. It is valid exactly once as the first application message.
			return
		}
		if env.Type == protocol.EvtCommandResult {
			ac.routeResult(env)
			continue
		}
		ac.hub.handleEvent(ac, env)
	}
}

func (ac *agentConn) writePump() {
	ping := time.NewTicker(hubPingPeriod)
	defer ping.Stop()
	for {
		select {
		case <-ac.done:
			return
		case env := <-ac.send:
			_ = ac.conn.SetWriteDeadline(time.Now().Add(hubWriteWait))
			if err := ac.conn.WriteJSON(env); err != nil {
				ac.close()
				return
			}
		case <-ping.C:
			_ = ac.conn.SetWriteDeadline(time.Now().Add(hubWriteWait))
			if err := ac.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				ac.close()
				return
			}
		}
	}
}

func (ac *agentConn) routeResult(env protocol.Envelope) {
	var res protocol.CommandResultEvt
	if err := env.Decode(&res); err != nil {
		return
	}
	ac.mu.Lock()
	ch := ac.pending[env.ID]
	ac.mu.Unlock()
	if ch != nil {
		select {
		case ch <- res:
		default:
		}
	}
}

// handleEvent persists a spontaneous agent event.
func (h *Hub) handleEvent(ac *agentConn, env protocol.Envelope) {
	unlock := h.state.lock(ac.serverID)
	defer unlock()
	if !h.isCurrentConnection(ac.serverID, ac) {
		return
	}
	serverID := ac.serverID
	switch env.Type {
	case protocol.EvtHeartbeat:
		var e protocol.HeartbeatEvt
		if env.Decode(&e) == nil {
			h.onHeartbeat(ac, e)
		}
	case protocol.EvtTraffic:
		var e protocol.TrafficEvt
		if env.Decode(&e) == nil && e.Traffic != nil {
			if e.Host != nil {
				ac.lastHostPush = time.Now()
				h.updateHost(ac, e.Host, ac.lastHostPush)
			}
			if err := h.recordTraffic(ac, e.Traffic); err != nil {
				log.Printf("traffic: record server %d: %v", serverID, err)
				return
			}
			if report := e.Traffic.Report; e.Traffic.AccountingVersion >= 2 && report != nil {
				ack, err := protocol.NewEnvelope(protocol.EvtTrafficAck, "", protocol.TrafficAck{Session: report.Session, Sequence: report.Sequence})
				if err == nil {
					select {
					case ac.send <- ack:
					default:
					} // the Agent will retry an unacknowledged batch
				}
			}
			if e.AccountingOnly {
				return
			}
			// The live stream only needs node and port data; per-user deltas
			// stay out of its in-memory backlog.
			live := *e.Traffic
			live.Users = nil
			live.Report = nil
			if live.Unavailable {
				h.live.publishTraffic(serverID, nil)
			} else {
				h.live.publishTraffic(serverID, &live)
			}
		}
	case protocol.EvtProgress:
		var e protocol.ProgressEvt
		if env.Decode(&e) == nil {
			h.live.publishProgress(serverID, e)
		}
	case protocol.EvtLog:
		var e protocol.LogEvt
		if env.Decode(&e) == nil {
			h.live.publishLog(serverID, e)
			log.Printf("agent[%d] %s: %s", serverID, e.Level, e.Msg)
		}
	}
}

func (h *Hub) onRegister(ac *agentConn, e protocol.RegisterEvt) {
	unlock := h.state.lock(ac.serverID)
	defer unlock()
	if !h.isCurrentConnection(ac.serverID, ac) {
		return
	}
	serverID := ac.serverID
	h.mu.Lock()
	ac.adaptive = e.AdaptiveTraffic
	h.syncViewLocked(ac)
	h.mu.Unlock()
	now := time.Now()
	updates := map[string]any{
		"online":            true,
		"last_seen":         &now,
		"hostname":          e.Hostname,
		"os":                e.OS,
		"arch":              e.Arch,
		"kernel":            e.Kernel,
		"agent_version":     e.AgentVersion,
		"singbox_installed": e.SingboxInstalled,
		"singbox_version":   e.SingboxVersion,
		"agent_url":         e.PanelURL,
	}
	addressChanged := false
	if ip, ok := normalizedIPv4(e.PublicIP); ok {
		var before model.Server
		if h.db.Select("address", "public_ip").First(&before, serverID).Error == nil {
			addressChanged = before.Address == "" && before.PublicIP != ip
		}
		updates["public_ip"] = ip
	}
	if ip6, ok := normalizedIPv6(e.PublicIPv6); ok {
		updates["public_ipv6"] = ip6
	}
	if err := h.db.Model(&model.Server{}).Where("id = ?", serverID).Updates(updates).Error; err != nil {
		return
	}
	if addressChanged && h.AfterRoutingAddressChange != nil {
		h.AfterRoutingAddressChange(serverID)
	}
	if h.AfterRegister != nil {
		h.AfterRegister(ac, e)
	}
}

// Live snapshots have no billable deltas in protocol v2. Keep only the
// fields used by API readers. Accounting reports still require a durable ACK.
func (h *Hub) recordTraffic(ac *agentConn, snapshot *protocol.TrafficSnapshot) error {
	now := time.Now()
	live := protocol.TrafficSnapshot{Unavailable: true}
	if snapshot != nil {
		live = *snapshot
		live.Report, live.Users, live.Ports = nil, nil, nil
	}
	ac.mu.Lock()
	wasUnavailable := ac.trafficSample != nil && ac.trafficSample.Unavailable
	ac.trafficSample, ac.trafficAt = &live, now
	ac.mu.Unlock()
	if snapshot == nil && wasUnavailable {
		return nil
	}
	return h.traffic.record(ac.serverID, snapshot)
}

func (h *Hub) applyLiveMetrics(s *model.Server) {
	if h == nil {
		return
	}
	ac := h.connection(s.ID)
	if ac == nil {
		return
	}
	ac.mu.Lock()
	defer ac.mu.Unlock()
	if host := ac.host; host != nil && time.Since(host.SampleAt) <= 45*time.Second {
		s.MemUsed, s.MemTotal, s.Load1, s.Uptime = host.MemUsed, host.MemTotal, host.Load1, host.Uptime
	}
	if t := ac.trafficSample; t != nil {
		s.TrafficAvailable = !t.Unavailable && time.Since(ac.trafficAt) <= 45*time.Second
		if s.TrafficAvailable {
			s.TrafficUploadRate, s.TrafficDownloadRate = t.UploadRate, t.DownloadRate
			s.TrafficTCPConnections, s.TrafficUDPConnections = t.TCPConnections, t.UDPConnections
			at := trafficSampleTime(t.SampledAt, ac.trafficAt)
			s.TrafficUpdatedAt = &at
		} else {
			s.TrafficUploadRate, s.TrafficDownloadRate = 0, 0
			s.TrafficTCPConnections, s.TrafficUDPConnections = 0, 0
		}
	}
}

func (h *Hub) onHeartbeat(ac *agentConn, e protocol.HeartbeatEvt) {
	if !h.isCurrentConnection(ac.serverID, ac) {
		return
	}
	serverID := ac.serverID
	now := time.Now()
	h.mu.Lock()
	h.syncViewLocked(ac)
	h.mu.Unlock()
	if now.Sub(ac.lastHostPush) > 15*time.Second {
		// Compatibility with agents that only attach metrics to heartbeats.
		if e.Host != nil {
			e.Host.Load1, e.Host.MemUsed, e.Host.MemTotal, e.Host.Uptime = e.Load1, e.MemUsed, e.MemTotal, e.Uptime
		}
		h.updateHost(ac, e.Host, now)
	}
	versionChanged := e.SingboxVersion != "" && ac.lastVersion != e.SingboxVersion
	if versionChanged || ac.lastActive != e.SingboxActive || now.Sub(ac.lastSeenWrite) >= time.Minute {
		updates := map[string]any{"online": true, "last_seen": &now, "singbox_active": e.SingboxActive}
		if e.Host == nil {
			// Agents predating host telemetry have no live resource stream.
			updates["load1"], updates["mem_used"], updates["mem_total"], updates["uptime"] = e.Load1, e.MemUsed, e.MemTotal, e.Uptime
		}
		capabilityChanged := false
		if e.SingboxVersion != "" {
			updates["singbox_version"], updates["singbox_installed"] = e.SingboxVersion, true
			if versionChanged {
				var previous model.Server
				capabilityChanged = h.db.Select("singbox_version").First(&previous, serverID).Error == nil &&
					statsAPISupported(previous.SingboxVersion) != statsAPISupported(e.SingboxVersion)
			}
		}
		if err := h.db.Model(&model.Server{}).Where("id = ?", serverID).Updates(updates).Error; err == nil {
			ac.lastSeenWrite, ac.lastActive = now, e.SingboxActive
			if versionChanged {
				ac.lastVersion = e.SingboxVersion
			}
			if capabilityChanged && h.AfterStatsCapabilityChange != nil {
				h.AfterStatsCapabilityChange(serverID)
			}
		}
	}
	if err := h.recordTraffic(ac, e.Traffic); err != nil {
		log.Printf("traffic: record server %d: %v", serverID, err)
	}
	if e.Traffic == nil {
		h.live.publishTraffic(serverID, nil)
	}
}
