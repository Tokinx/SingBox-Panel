package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type recordedAgentCommand struct {
	Type    protocol.MessageType
	Payload json.RawMessage
}

func mockFirewallAgent(
	t *testing.T,
	hub *Hub,
	serverID uint,
	handler func(cmd protocol.Envelope) protocol.CommandResultEvt,
) *[]recordedAgentCommand {
	t.Helper()
	var mu sync.Mutex
	var recorded []recordedAgentCommand

	conn := &agentConn{
		serverID: serverID,
		send:     make(chan protocol.Envelope, 8),
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
		pending:  make(map[string]chan protocol.CommandResultEvt),
	}
	hub.mu.Lock()
	hub.conns[serverID] = conn
	hub.mu.Unlock()

	go func() {
		defer close(conn.stopped)
		for {
			select {
			case <-conn.done:
				return
			case env := <-conn.send:
				mu.Lock()
				recorded = append(recorded, recordedAgentCommand{
					Type:    env.Type,
					Payload: append(json.RawMessage(nil), env.Payload...),
				})
				mu.Unlock()
				res := handler(env)
				res.ID = env.ID
				conn.mu.Lock()
				ch := conn.pending[env.ID]
				conn.mu.Unlock()
				if ch != nil {
					ch <- res
				}
			}
		}
	}()

	t.Cleanup(func() {
		conn.close()
	})
	return &recorded
}

func mustMarshalRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newFirewallTestRouter(a *App) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/servers/:id/firewall", a.getServerFirewall)
	r.PUT("/servers/:id/firewall/settings", a.updateServerFirewallSettings)
	r.POST("/servers/:id/firewall/rules", a.createFirewallRule)
	r.PUT("/servers/:id/firewall/rules/:ruleID", a.updateFirewallRule)
	r.DELETE("/servers/:id/firewall/rules/:ruleID", a.deleteFirewallRule)
	r.POST("/servers/:id/firewall/sync-ports", a.syncFirewallPorts)
	r.POST("/servers/:id/firewall/state", a.setFirewallState)
	r.POST("/servers/:id/firewall/install", a.installFirewall)
	r.POST("/servers/:id/firewall/confirm", a.confirmFirewallTransaction)
	r.POST("/servers/:id/firewall/rollback", a.rollbackFirewallTransaction)
	return r
}

func doJSONReq(router *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestDeriveServerFirewallPortsManagedAndRaw(t *testing.T) {
	db := testDB(t)
	srv := model.Server{Name: "managed-node", AgentToken: "tok-1", ConfigMode: model.ConfigModeManaged}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	inbounds := []model.Inbound{
		{ServerID: srv.ID, Tag: "hy2", Type: model.InboundHysteria2, ListenPort: 8443, Enabled: true},
		{ServerID: srv.ID, Tag: "tuic", Type: model.InboundTUIC, ListenPort: 8444, Enabled: true},
		{ServerID: srv.ID, Tag: "ss", Type: model.InboundShadowsocks, ListenPort: 8388, Enabled: true},
		{ServerID: srv.ID, Tag: "vless", Type: model.InboundVLESS, ListenPort: 443, Enabled: true},
		{ServerID: srv.ID, Tag: "disabled", Type: model.InboundTrojan, ListenPort: 9443, Enabled: false},
	}
	for _, ib := range inbounds {
		if err := db.Create(&ib).Error; err != nil {
			t.Fatal(err)
		}
	}
	forwards := []model.PortForward{
		{ServerID: srv.ID, Tag: "fwd-both", ListenPort: 10000, Network: "", Enabled: true},
		{ServerID: srv.ID, Tag: "fwd-tcp", ListenPort: 443, Network: "tcp", Enabled: true}, // duplicates vless 443/tcp
		{ServerID: srv.ID, Tag: "fwd-udp", ListenPort: 10001, Network: "udp", Enabled: true},
		{ServerID: srv.ID, Tag: "fwd-off", ListenPort: 10002, Network: "tcp", Enabled: false},
	}
	for _, fwd := range forwards {
		if err := db.Create(&fwd).Error; err != nil {
			t.Fatal(err)
		}
	}

	ports, err := deriveServerFirewallPorts(db, &srv)
	if err != nil {
		t.Fatal(err)
	}
	want := []protocol.FirewallPortSpec{
		{Port: 443, Protocol: "tcp", Tag: "vless", SourceType: "inbound"},
		{Port: 8388, Protocol: "tcp", Tag: "ss", SourceType: "inbound"},
		{Port: 8388, Protocol: "udp", Tag: "ss", SourceType: "inbound"},
		{Port: 8443, Protocol: "udp", Tag: "hy2", SourceType: "inbound"},
		{Port: 8444, Protocol: "udp", Tag: "tuic", SourceType: "inbound"},
		{Port: 10000, Protocol: "tcp", Tag: "fwd-both", SourceType: "forward"},
		{Port: 10000, Protocol: "udp", Tag: "fwd-both", SourceType: "forward"},
		{Port: 10001, Protocol: "udp", Tag: "fwd-udp", SourceType: "forward"},
	}
	if len(ports) != len(want) {
		t.Fatalf("ports=%+v, want %+v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports[%d]=%+v, want %+v", i, ports[i], want[i])
		}
	}

	rawCfg := `{
		"inbounds": [
			{"type": "vless", "tag": "raw-vless", "listen": "::", "listen_port": 2443},
			{"type": "hysteria2", "tag": "raw-hy2", "listen_port": 3443},
			{"type": "socks", "tag": "raw-socks", "listen_port": 1080},
			{"type": "direct", "tag": "raw-fwd", "listen_port": 5000, "network": "udp"},
			{"type": "direct", "tag": "internal-guard", "listen": "127.0.0.1", "listen_port": 18080}
		]
	}`
	rawSrv := model.Server{
		Name: "raw-node", AgentToken: "tok-2",
		ConfigMode: model.ConfigModeRaw, RawConfig: model.JSONText(rawCfg),
	}
	if err := db.Create(&rawSrv).Error; err != nil {
		t.Fatal(err)
	}
	rawPorts, err := deriveServerFirewallPorts(db, &rawSrv)
	if err != nil {
		t.Fatal(err)
	}
	wantRaw := []protocol.FirewallPortSpec{
		{Port: 1080, Protocol: "tcp", Tag: "raw-socks", SourceType: "inbound"},
		{Port: 1080, Protocol: "udp", Tag: "raw-socks", SourceType: "inbound"},
		{Port: 2443, Protocol: "tcp", Tag: "raw-vless", SourceType: "inbound"},
		{Port: 3443, Protocol: "udp", Tag: "raw-hy2", SourceType: "inbound"},
		{Port: 5000, Protocol: "udp", Tag: "raw-fwd", SourceType: "forward"},
	}
	if len(rawPorts) != len(wantRaw) {
		t.Fatalf("rawPorts=%+v, want %+v", rawPorts, wantRaw)
	}
	for i := range wantRaw {
		if rawPorts[i] != wantRaw[i] {
			t.Fatalf("rawPorts[%d]=%+v, want %+v", i, rawPorts[i], wantRaw[i])
		}
	}
}

func TestGetServerFirewallOfflineUnsupportedAndDiagnostics(t *testing.T) {
	db := testDB(t)
	hub := NewHub(db)
	a := &App{db: db, hub: hub, serverOperations: newKeyedMutex[uint]()}
	router := newFirewallTestRouter(a)

	srv := model.Server{Name: "fw-node", AgentToken: "tok-fw", FirewallMode: model.FirewallModeObserve}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	_ = db.Create(&model.Inbound{ServerID: srv.ID, Tag: "vless-ok", Type: model.InboundVLESS, ListenPort: 443, Enabled: true}).Error
	_ = db.Create(&model.Inbound{ServerID: srv.ID, Tag: "hy2-blocked", Type: model.InboundHysteria2, ListenPort: 8443, Enabled: true}).Error
	_ = db.Create(&model.Inbound{ServerID: srv.ID, Tag: "trojan-restricted", Type: model.InboundTrojan, ListenPort: 9443, Enabled: true}).Error

	// 1. Offline returns 409
	rec := doJSONReq(router, http.MethodGet, "/servers/1/firewall", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("offline status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Legacy agent returning unknown command -> 200 with agent_unsupported=true
	mockFirewallAgent(t, hub, srv.ID, func(env protocol.Envelope) protocol.CommandResultEvt {
		return protocol.CommandResultEvt{OK: false, Error: "unknown command: firewall_get"}
	})
	rec = doJSONReq(router, http.MethodGet, "/servers/1/firewall", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unsupported status=%d body=%s", rec.Code, rec.Body.String())
	}
	var unsupportedResp struct {
		AgentUnsupported bool                     `json:"agent_unsupported"`
		RequiredPorts    []protocol.FirewallPortSpec `json:"required_ports"`
		Diagnostics      []FirewallPortDiagnostic `json:"port_diagnostics"`
		Warnings         []string                 `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &unsupportedResp); err != nil {
		t.Fatal(err)
	}
	if !unsupportedResp.AgentUnsupported || len(unsupportedResp.RequiredPorts) != 3 || len(unsupportedResp.Diagnostics) != 3 {
		t.Fatalf("unexpected unsupported response: %+v", unsupportedResp)
	}
	for _, d := range unsupportedResp.Diagnostics {
		if d.Status != "unknown" {
			t.Fatalf("expected unknown status for legacy agent, got %+v", d)
		}
	}

	// 3. Active firewall snapshot with diagnostics and DB summary sync
	mockFirewallAgent(t, hub, srv.ID, func(env protocol.Envelope) protocol.CommandResultEvt {
		snap := protocol.FirewallSnapshot{
			Summary: protocol.FirewallSummary{
				State:                protocol.FirewallStateActive,
				Backend:              protocol.FirewallBackendUFW,
				Active:               true,
				CanManage:            true,
				DefaultInboundPolicy: "deny",
				ProtectedSSHPorts:    []int{22},
			},
			RulesetHash: "hash-1",
			Rules: []protocol.FirewallRule{
				{ID: "r1", Backend: protocol.FirewallBackendUFW, Origin: protocol.FirewallRuleOriginPanel, Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolTCP, Port: "443"},
				{ID: "r2", Backend: protocol.FirewallBackendUFW, Origin: protocol.FirewallRuleOriginUser, Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolTCP, Port: "9443", Source: "10.0.0.0/8"},
			},
		}
		return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, snap)}
	})

	rec = doJSONReq(router, http.MethodGet, "/servers/1/firewall", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("active status=%d body=%s", rec.Code, rec.Body.String())
	}
	var activeResp struct {
		AgentUnsupported bool                     `json:"agent_unsupported"`
		Diagnostics      []FirewallPortDiagnostic `json:"port_diagnostics"`
		Warnings         []string                 `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &activeResp); err != nil {
		t.Fatal(err)
	}
	if activeResp.AgentUnsupported || len(activeResp.Diagnostics) != 3 {
		t.Fatalf("unexpected active resp: %+v", activeResp)
	}
	if activeResp.Diagnostics[0].Port != 443 || activeResp.Diagnostics[0].Status != "allowed" {
		t.Fatalf("port 443 diagnostic = %+v, want allowed", activeResp.Diagnostics[0])
	}
	if activeResp.Diagnostics[1].Port != 8443 || activeResp.Diagnostics[1].Status != "blocked" {
		t.Fatalf("port 8443 diagnostic = %+v, want blocked", activeResp.Diagnostics[1])
	}
	if activeResp.Diagnostics[2].Port != 9443 || activeResp.Diagnostics[2].Status != "blocked" {
		t.Fatalf("port 9443 diagnostic = %+v, want blocked (restricted source)", activeResp.Diagnostics[2])
	}

	var updatedSrv model.Server
	if err := db.First(&updatedSrv, srv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updatedSrv.FirewallState != "active" || updatedSrv.FirewallBackend != "ufw" || !updatedSrv.FirewallActive {
		t.Fatalf("server summary not synced: %+v", updatedSrv)
	}

	// 4. Inactive firewall -> inactive diagnostics
	mockFirewallAgent(t, hub, srv.ID, func(env protocol.Envelope) protocol.CommandResultEvt {
		snap := protocol.FirewallSnapshot{
			Summary: protocol.FirewallSummary{State: protocol.FirewallStateInactive, Backend: protocol.FirewallBackendUFW, Active: false},
		}
		return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, snap)}
	})
	rec = doJSONReq(router, http.MethodGet, "/servers/1/firewall", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("inactive status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &activeResp)
	if activeResp.Diagnostics[0].Status != "inactive" {
		t.Fatalf("expected inactive status, got %+v", activeResp.Diagnostics[0])
	}
}

func TestFirewallSettingsConflictAndMutations(t *testing.T) {
	db := testDB(t)
	hub := NewHub(db)
	a := &App{db: db, hub: hub, serverOperations: newKeyedMutex[uint]()}
	router := newFirewallTestRouter(a)

	srv := model.Server{
		Name: "node", AgentToken: "tok",
		FirewallState: string(protocol.FirewallStateConflict), FirewallMode: model.FirewallModeObserve,
	}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}

	// Conflict blocks enabling managed or auto_sync
	rec := doJSONReq(router, http.MethodPut, "/servers/1/firewall/settings", map[string]any{
		"firewall_mode": "managed",
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict settings status=%d, want 409: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(router, http.MethodPut, "/servers/1/firewall/settings", map[string]any{
		"firewall_auto_sync": true,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict auto_sync status=%d, want 409: %s", rec.Code, rec.Body.String())
	}

	// Conflict also blocks rule writes & sync-ports & state
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/rules", map[string]any{
		"spec": map[string]any{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443"},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict rule create status=%d, want 409", rec.Code)
	}

	// Move server to active + observe
	db.Model(&model.Server{}).Where("id = ?", srv.ID).Update("firewall_state", string(protocol.FirewallStateActive))

	// Observe mode rejects rule CRUD & sync-ports
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/rules", map[string]any{
		"spec": map[string]any{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("observe rule create status=%d, want 403", rec.Code)
	}
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/sync-ports", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("observe sync-ports status=%d, want 403", rec.Code)
	}

	// Invalid settings rejected
	rec = doJSONReq(router, http.MethodPut, "/servers/1/firewall/settings", map[string]any{
		"firewall_mode": "observe", "firewall_auto_sync": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("observe+autosync status=%d, want 400", rec.Code)
	}

	// Enable managed + auto_sync
	rec = doJSONReq(router, http.MethodPut, "/servers/1/firewall/settings", map[string]any{
		"firewall_mode": "managed", "firewall_auto_sync": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("enable managed status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Strict validation rejects bad ports, CIDR, direction, comment
	badSpecs := []map[string]any{
		{"direction": "bogus", "action": "allow", "protocol": "tcp", "port": "443"},
		{"direction": "in", "action": "drop", "protocol": "tcp", "port": "443"},
		{"direction": "in", "action": "allow", "protocol": "gre", "port": "443"},
		{"direction": "in", "action": "allow", "protocol": "tcp", "port": "70000"},
		{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443;rm -rf /"},
		{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443", "source": "not-a-cidr"},
		{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443", "source": "1.2.3.4", "family": "ipv6"},
		{"direction": "in", "action": "allow", "protocol": "icmp", "port": "443"},
		{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443", "comment": "bad\nline"},
	}
	for i, spec := range badSpecs {
		rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/rules", map[string]any{"spec": spec})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("badSpec[%d] status=%d, want 400: %s", i, rec.Code, rec.Body.String())
		}
	}

	// Agent error mappings: hash conflict & high risk confirmation
	mockFirewallAgent(t, hub, srv.ID, func(env protocol.Envelope) protocol.CommandResultEvt {
		switch env.Type {
		case protocol.CmdFirewallUpsertRule:
			var cmd protocol.FirewallUpsertRuleCmd
			_ = env.Decode(&cmd)
			if cmd.ExpectedHash == "stale" {
				return protocol.CommandResultEvt{OK: false, Error: "ruleset changed, please refresh"}
			}
			res := protocol.FirewallMutationResult{
				Snapshot: protocol.FirewallSnapshot{
					Summary: protocol.FirewallSummary{
						State: protocol.FirewallStateActive, Backend: protocol.FirewallBackendUFW, Active: true,
						DefaultInboundPolicy: "deny",
					},
					RulesetHash: "hash-2",
				},
			}
			return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, res)}
		case protocol.CmdFirewallDeleteRule:
			var cmd protocol.FirewallDeleteRuleCmd
			_ = env.Decode(&cmd)
			if !cmd.HighRiskConfirmed {
				return protocol.CommandResultEvt{OK: false, Error: "high_risk: deleting protected SSH port requires confirmation"}
			}
			res := protocol.FirewallMutationResult{
				Snapshot: protocol.FirewallSnapshot{
					Summary: protocol.FirewallSummary{
						State: protocol.FirewallStateActive, Backend: protocol.FirewallBackendUFW, Active: true,
					},
					RulesetHash: "hash-3",
				},
				PendingConfirm:  true,
				TransactionID:   "tx-del-ssh",
				RollbackSeconds: 60,
			}
			return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, res)}
		case protocol.CmdFirewallSyncPorts:
			var cmd protocol.FirewallSyncPortsCmd
			_ = env.Decode(&cmd)
			res := protocol.FirewallMutationResult{
				Snapshot: protocol.FirewallSnapshot{
					Summary: protocol.FirewallSummary{
						State: protocol.FirewallStateActive, Backend: protocol.FirewallBackendUFW, Active: true,
						DefaultInboundPolicy: "deny",
					},
					RulesetHash: "hash-4",
				},
			}
			return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, res)}
		}
		return protocol.CommandResultEvt{OK: false, Error: "unexpected"}
	})

	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/rules", map[string]any{
		"expected_hash": "stale",
		"spec":          map[string]any{"direction": "in", "action": "allow", "protocol": "tcp", "port": "443"},
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ruleset_changed") {
		t.Fatalf("stale hash status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doJSONReq(router, http.MethodPut, "/servers/1/firewall/rules/rule-9", map[string]any{
		"expected_hash": "hash-1",
		"spec":          map[string]any{"direction": "in", "action": "allow", "protocol": "tcp", "port": "8000-8010", "source": "192.168.1.5"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update rule status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doJSONReq(router, http.MethodDelete, "/servers/1/firewall/rules/ssh-22", nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"high_risk_required":true`) {
		t.Fatalf("high risk delete status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doJSONReq(router, http.MethodDelete, "/servers/1/firewall/rules/ssh-22", map[string]any{
		"high_risk_confirmed": true,
		"expected_hash":       "hash-2",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "tx-del-ssh") {
		t.Fatalf("confirmed delete status=%d body=%s", rec.Code, rec.Body.String())
	}

	_ = db.Create(&model.Inbound{ServerID: srv.ID, Tag: "vless-sync", Type: model.InboundVLESS, ListenPort: 443, Enabled: true}).Error
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/sync-ports", map[string]any{
		"expected_hash": "hash-3",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"port":443`) {
		t.Fatalf("sync-ports status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFirewallStateInstallConfirmAndRollback(t *testing.T) {
	db := testDB(t)
	hub := NewHub(db)
	a := &App{db: db, hub: hub, serverOperations: newKeyedMutex[uint]()}
	router := newFirewallTestRouter(a)

	srv := model.Server{
		Name: "node", AgentToken: "tok",
		FirewallState: string(protocol.FirewallStateNone), FirewallMode: model.FirewallModeObserve,
	}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	_ = db.Create(&model.Inbound{ServerID: srv.ID, Tag: "vless-1", Type: model.InboundVLESS, ListenPort: 443, Enabled: true}).Error

	// Rejects iptables install
	rec := doJSONReq(router, http.MethodPost, "/servers/1/firewall/install", map[string]any{
		"backend": "iptables", "enable": true,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("install iptables status=%d, want 400", rec.Code)
	}

	var cmds *[]recordedAgentCommand
	cmds = mockFirewallAgent(t, hub, srv.ID, func(env protocol.Envelope) protocol.CommandResultEvt {
		mut := protocol.FirewallMutationResult{
			Snapshot: protocol.FirewallSnapshot{
				Summary: protocol.FirewallSummary{
					State: protocol.FirewallStateActive, Backend: protocol.FirewallBackendUFW, Active: true,
					DefaultInboundPolicy: "deny",
				},
			},
			PendingConfirm:  env.Type == protocol.CmdFirewallInstall || env.Type == protocol.CmdFirewallSetState,
			TransactionID:   "tx-1",
			RollbackSeconds: 60,
		}
		if env.Type == protocol.CmdFirewallRollback {
			mut.Snapshot.Summary.State = protocol.FirewallStateInactive
			mut.Snapshot.Summary.Active = false
		}
		return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, mut)}
	})

	// Install ufw in none state (defaults AllowPorts to derived 443/tcp)
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/install", map[string]any{
		"backend": "ufw", "enable": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("install ufw status=%d body=%s", rec.Code, rec.Body.String())
	}
	var installCmd protocol.FirewallInstallCmd
	_ = json.Unmarshal((*cmds)[0].Payload, &installCmd)
	if installCmd.Backend != "ufw" || len(installCmd.AllowPorts) != 1 || installCmd.AllowPorts[0].Port != 443 {
		t.Fatalf("unexpected install cmd: %+v", installCmd)
	}

	// Installing while active returns 409
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/install", map[string]any{
		"backend": "ufw", "enable": true,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("install while active status=%d, want 409", rec.Code)
	}

	// Set server inactive + observe: safe-enable is allowed without requiring managed mode first
	db.Model(&model.Server{}).Where("id = ?", srv.ID).Update("firewall_state", string(protocol.FirewallStateInactive))
	enabled := true
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/state", map[string]any{
		"enabled":                enabled,
		"default_inbound_policy": "deny",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("safe enable from inactive status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Now server is active + observe: disabling firewall in observe mode is rejected (403)
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/state", map[string]any{
		"enabled": false,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disable in observe status=%d, want 403", rec.Code)
	}

	// Confirm & Rollback
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/confirm", map[string]any{})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("confirm without tx status=%d, want 400", rec.Code)
	}
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/confirm", map[string]any{"transaction_id": "tx-1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doJSONReq(router, http.MethodPost, "/servers/1/firewall/rollback", map[string]any{"transaction_id": "tx-1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback status=%d body=%s", rec.Code, rec.Body.String())
	}
	var afterRollback model.Server
	_ = db.First(&afterRollback, srv.ID).Error
	if afterRollback.FirewallState != "inactive" || afterRollback.FirewallActive {
		t.Fatalf("rollback did not sync server summary: %+v", afterRollback)
	}
}

func TestHubOnRegisterSyncsFirewallSummary(t *testing.T) {
	db := testDB(t)
	hub := NewHub(db)
	srv := model.Server{Name: "reg-node", AgentToken: "tok-reg"}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	ac := &agentConn{serverID: srv.ID, done: make(chan struct{}), pending: map[string]chan protocol.CommandResultEvt{}}
	hub.mu.Lock()
	hub.conns[srv.ID] = ac
	hub.mu.Unlock()

	hub.onRegister(ac, protocol.RegisterEvt{
		AgentVersion: "1.0.14",
		Hostname:     "vps",
		Firewall: &protocol.FirewallSummary{
			State:            protocol.FirewallStateConflict,
			Backend:          protocol.FirewallBackendUFW,
			Active:           true,
			ConflictBackends: []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendFirewalld},
			ConflictReason:   "ufw and firewalld both active",
		},
	})

	var got model.Server
	if err := db.First(&got, srv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.FirewallState != "conflict" || got.FirewallBackend != "ufw" || !got.FirewallActive || got.FirewallConflict != "ufw and firewalld both active" {
		t.Fatalf("onRegister did not persist firewall summary: %+v", got)
	}
}

func TestPersistServerStatusSyncsFirewallSummary(t *testing.T) {
	db := testDB(t)
	srv := model.Server{Name: "status-node", AgentToken: "tok-status"}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}

	err := persistServerStatus(db, srv.ID, protocol.StatusData{
		SingboxInstalled: true,
		ServiceActive:    true,
		Firewall: &protocol.FirewallSummary{
			State:   protocol.FirewallStateActive,
			Backend: protocol.FirewallBackendFirewalld,
			Active:  true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got model.Server
	if err := db.First(&got, srv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.FirewallState != "active" || got.FirewallBackend != "firewalld" || !got.FirewallActive {
		t.Fatalf("persistServerStatus did not sync firewall summary: %+v", got)
	}

	// Legacy status without Firewall field keeps existing summary untouched.
	err = persistServerStatus(db, srv.ID, protocol.StatusData{
		SingboxInstalled: true,
		ServiceActive:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.First(&got, srv.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.FirewallState != "active" || got.FirewallBackend != "firewalld" || !got.FirewallActive {
		t.Fatalf("legacy status overwrote firewall summary: %+v", got)
	}
}

func TestOrchestratorAutoSyncFirewallPorts(t *testing.T) {
	db := testDB(t)
	hub := NewHub(db)
	orch := testOrchestrator(t, db, hub)

	srv := model.Server{
		Name: "sync-node", AgentToken: "tok-sync",
		FirewallState:    string(protocol.FirewallStateActive),
		FirewallBackend:  string(protocol.FirewallBackendUFW),
		FirewallActive:   true,
		FirewallMode:     model.FirewallModeManaged,
		FirewallAutoSync: true,
	}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	_ = db.Create(&model.Inbound{ServerID: srv.ID, Tag: "vless-1", Type: model.InboundVLESS, ListenPort: 443, Enabled: true}).Error

	var cmds *[]recordedAgentCommand
	var failSync bool
	cmds = mockFirewallAgent(t, hub, srv.ID, func(env protocol.Envelope) protocol.CommandResultEvt {
		if env.Type == protocol.CmdApplyConfig {
			return protocol.CommandResultEvt{OK: true}
		}
		if env.Type == protocol.CmdFirewallSyncPorts {
			if failSync {
				return protocol.CommandResultEvt{OK: false, Error: "ufw lock failed"}
			}
			mut := protocol.FirewallMutationResult{
				Snapshot: protocol.FirewallSnapshot{
					Summary: protocol.FirewallSummary{
						State: protocol.FirewallStateActive, Backend: protocol.FirewallBackendUFW, Active: true,
					},
				},
			}
			return protocol.CommandResultEvt{OK: true, Data: mustMarshalRaw(t, mut)}
		}
		return protocol.CommandResultEvt{OK: false, Error: "unexpected command"}
	})

	// 1. Managed + AutoSync + Active -> pushes config then syncs ports
	res := orch.ApplyDesiredConfig(context.Background(), srv.ID)
	if res.ApplyState != ConfigApplied || res.ApplyError != "" {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	if len(*cmds) != 2 || (*cmds)[0].Type != protocol.CmdApplyConfig || (*cmds)[1].Type != protocol.CmdFirewallSyncPorts {
		t.Fatalf("expected apply_config then firewall_sync_ports, got %+v", *cmds)
	}
	var syncCmd protocol.FirewallSyncPortsCmd
	_ = json.Unmarshal((*cmds)[1].Payload, &syncCmd)
	if len(syncCmd.Ports) != 1 || syncCmd.Ports[0].Port != 443 || syncCmd.Ports[0].Protocol != "tcp" {
		t.Fatalf("unexpected sync ports payload: %+v", syncCmd)
	}

	// 2. Firewall sync failure must NOT fail or roll back sing-box apply
	failSync = true
	res = orch.ApplyDesiredConfig(context.Background(), srv.ID)
	if res.ApplyState != ConfigApplied || !strings.Contains(res.ApplyError, "防火墙") {
		t.Fatalf("expected ConfigApplied with firewall warning, got %+v", res)
	}

	// 3. Observe mode skips firewall sync
	failSync = false
	*cmds = nil
	db.Model(&model.Server{}).Where("id = ?", srv.ID).Update("firewall_mode", model.FirewallModeObserve)
	res = orch.ApplyDesiredConfig(context.Background(), srv.ID)
	if res.ApplyState != ConfigApplied || res.ApplyError != "" {
		t.Fatalf("unexpected observe apply result: %+v", res)
	}
	if len(*cmds) != 1 || (*cmds)[0].Type != protocol.CmdApplyConfig {
		t.Fatalf("observe mode should not sync firewall, got %+v", *cmds)
	}
}

func TestValidateFirewallRuleSpecInboundPortOnly(t *testing.T) {
	valid := protocol.FirewallRuleSpec{
		Action:   protocol.FirewallActionAllow,
		Protocol: protocol.FirewallProtocolTCP,
		Port:     "443",
	}
	if err := validateFirewallRuleSpec(&valid); err != nil {
		t.Fatalf("expected valid inbound port rule, got %v", err)
	}
	if valid.Direction != protocol.FirewallDirectionIn {
		t.Fatalf("expected empty direction to default to in, got %q", valid.Direction)
	}

	invalidCases := []struct {
		name string
		spec protocol.FirewallRuleSpec
	}{
		{
			name: "outbound rejected",
			spec: protocol.FirewallRuleSpec{Direction: protocol.FirewallDirectionOut, Action: protocol.FirewallActionDeny, Protocol: protocol.FirewallProtocolTCP, Port: "25"},
		},
		{
			name: "forward rejected",
			spec: protocol.FirewallRuleSpec{Direction: protocol.FirewallDirectionForward, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolTCP, Port: "80"},
		},
		{
			name: "icmp rejected",
			spec: protocol.FirewallRuleSpec{Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolICMP},
		},
		{
			name: "any protocol rejected",
			spec: protocol.FirewallRuleSpec{Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolAny, Port: "443"},
		},
		{
			name: "empty port rejected even with source",
			spec: protocol.FirewallRuleSpec{Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolTCP, Source: "10.0.0.0/8"},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.spec
			if err := validateFirewallRuleSpec(&s); err == nil {
				t.Fatalf("expected validation error for %+v", tc.spec)
			}
		})
	}
}
