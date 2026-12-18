package panel

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type liveFixture struct {
	a                  *App
	url, origin, token string
}

func liveServer(t *testing.T, a *App, token string) liveFixture {
	if a.adminLive == nil {
		a.initAdminLive()
	}
	r := gin.New()
	r.Use(corsMiddleware(a.cfg.BaseURL, a.cfg.Environment))
	r.GET(adminLivePath, a.handleAdminLive)
	s := httptest.NewServer(r)
	t.Cleanup(s.Close)
	t.Cleanup(a.adminLive.close)
	origin := originFromBaseURL(a.cfg.BaseURL)
	if origin == "" {
		origin = s.URL
	}
	return liveFixture{a, "ws" + s.URL[4:] + adminLivePath, origin, token}
}

func liveSetup(t *testing.T, a *App) liveFixture {
	if a == nil {
		a = &App{db: testDB(t)}
	}
	a.hub = NewHub(a.db)
	a.auth = NewAuth(testLiveJWTSecret, a.db)
	u := model.User{Role: model.RoleAdmin, Email: "ws-admin", Enabled: true, SubToken: "ws-admin", ProxyToken: "ws-admin"}
	mustCreate(t, a.db, &u)
	token, err := a.auth.Issue(&u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return liveServer(t, a, token)
}

func (f liveFixture) dial(t *testing.T) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.DefaultDialer.Dial(f.url, http.Header{"Origin": {f.origin}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (f liveFixture) login(t *testing.T, topics ...liveTopic) *websocket.Conn {
	t.Helper()
	c := f.dial(t)
	if err := c.WriteJSON(liveControl{"auth", f.token, topics}); err != nil {
		t.Fatal(err)
	}
	readLive(t, c, "auth_ok")
	return c
}

func readLive(t *testing.T, c *websocket.Conn, kind string) []byte {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, raw, err := c.ReadMessage()
	var frame struct{ Type string }
	if err != nil || json.Unmarshal(raw, &frame) != nil || frame.Type != kind {
		t.Fatalf("want %s, got %s %v", kind, raw, err)
	}
	return raw
}

func liveClose(t *testing.T, c *websocket.Conn, code int) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(7 * time.Second))
	_, raw, err := c.ReadMessage()
	if !websocket.IsCloseError(err, code) {
		t.Fatalf("want close %d, got %s %v", code, raw, err)
	}
}

func TestAdminLiveHandshake(t *testing.T) {
	f := liveSetup(t, nil)
	for _, tc := range []struct {
		origin, q string
		status    int
	}{{"", "", 403}, {"https://other.invalid", "", 403}, {f.origin, "?token=invalid", 400}} {
		_, r, err := websocket.DefaultDialer.Dial(f.url+tc.q, http.Header{"Origin": {tc.origin}})
		if err == nil || r == nil || r.StatusCode != tc.status {
			t.Fatal(r, err)
		}
	}
	for _, m := range []liveControl{{Type: "subscribe"}, {Type: "auth", Token: "invalid"}} {
		c := f.dial(t)
		c.WriteJSON(m)
		liveClose(t, c, 4401)
	}
	start := time.Now()
	liveClose(t, f.dial(t), 4401)
	if d := time.Since(start); d < 4900*time.Millisecond || d > 6500*time.Millisecond {
		t.Fatal(d)
	}
	for i := 0; i < 16; i++ {
		f.dial(t)
	}
	_, r, err := websocket.DefaultDialer.Dial(f.url, http.Header{"Origin": {f.origin}})
	if err == nil || r == nil || r.StatusCode != 429 {
		t.Fatal(r, err)
	}
}

var trafficTopic = liveTopic{Topic: "server_traffic", ServerID: 1}
var logsTopic = liveTopic{Topic: "server_logs", ServerID: 1, SessionID: "0123456789abcdef"}

func TestAdminLiveRevocation(t *testing.T) {
	for _, path := range []string{"logout", "password", "external"} {
		t.Run(path, func(t *testing.T) {
			f := liveSetup(t, nil)
			a := f.a
			for i := 0; i < 130; i++ {
				a.hub.live.publishTraffic(1, nil)
			}
			c := f.login(t, trafficTopic)
			if strings.Count(string(readLive(t, c, "traffic_backlog")), "age_ms") != 120 {
				t.Fatal("backlog")
			}
			var u model.User
			if err := a.db.First(&u).Error; err != nil {
				t.Fatal(err)
			}
			token, _ := a.auth.Issue(&u, 2*time.Hour)
			c.WriteJSON(liveControl{Type: "reauth", Token: token})
			readLive(t, c, "auth_ok")
			if path == "external" {
				if err := a.db.Model(&u).Update("token_version", 1).Error; err != nil {
					t.Fatal(err)
				}
				a.hub.live.publishTraffic(1, &protocol.TrafficSnapshot{UploadRate: 999})
			} else {
				h := a.handleLogout
				if path == "password" {
					hash, _ := hashPassword("old")
					a.db.Model(&u).Update("password", hash)
					h = a.handleChangePassword
				}
				r := gin.New()
				r.POST("/", a.auth.Middleware(), h)
				req := httptest.NewRequest("POST", "/", strings.NewReader(`{"old_password":"old","new_password":"replacement"}`))
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				if w.Code != 200 {
					t.Fatal(w.Body.String())
				}
			}
			liveClose(t, c, 4401)
		})
	}
}

type liveCounter struct {
	logger.Interface
	n atomic.Int64
}

func (l *liveCounter) Trace(_ context.Context, _ time.Time, _ func() (string, int64), _ error) {
	l.n.Add(1)
}

func TestAdminLiveLogs(t *testing.T) {
	db := testDB(t)
	counter := &liveCounter{Interface: db.Logger}
	f := liveSetup(t, &App{db: db.Session(&gorm.Session{Logger: counter})})
	a := f.a
	mustCreate(t, a.db, &model.Server{Name: "logs", AgentToken: "test-only"})
	msg := protocol.LogEvt{Msg: "[" + proxyTrafficNamePrefix + "1:" + strings.Repeat("a", 32) + "]"}
	// Drain each SSE event to avoid overflowing the legacy 64-event buffer.
	func() {
		r := gin.New()
		r.GET("/:id", a.auth.Middleware(), AdminOnly(), a.handleTrafficSSE)
		srv := httptest.NewServer(r)
		defer srv.Close()
		req, _ := http.NewRequest("GET", srv.URL+"/1", nil)
		req.Header.Set("Authorization", "Bearer "+f.token)
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		reader := bufio.NewReader(res.Body)
		counter.n.Store(0)
		size := 0
		for i := 0; i < 100; i++ {
			a.hub.live.publishLog(1, msg)
			for j := 0; j < 2; j++ {
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				size += len(line)
			}
		}
		t.Logf("SSE 100 logs: %d bytes, %d SQL", size, counter.n.Load())
	}()
	ac := &agentConn{serverID: 1, send: make(chan protocol.Envelope, 4), done: make(chan struct{}), pending: make(map[string]chan protocol.CommandResultEvt)}
	a.hub.conns[1] = ac
	command := func(enable bool) {
		t.Helper()
		select {
		case env := <-ac.send:
			var cmd protocol.StreamLogsCmd
			if env.Type != protocol.CmdStreamLogs || json.Unmarshal(env.Payload, &cmd) != nil || cmd.Enable != enable {
				t.Fatal(env)
			}
			ac.mu.Lock()
			ch := ac.pending[env.ID]
			ac.mu.Unlock()
			ch <- protocol.CommandResultEvt{ID: env.ID, OK: true}
		case <-time.After(time.Second):
			t.Fatal("missing log command", enable)
		}
	}
	other := f.login(t, trafficTopic)
	readLive(t, other, "traffic_backlog")
	c := f.login(t, logsTopic)
	command(true)
	counter.n.Store(0)
	for i := 0; i < 100; i++ {
		a.hub.live.publishLog(1, msg)
	}
	raw := readLive(t, c, "log_batch")
	t.Logf("WS 100 logs: %d bytes, %d SQL", len(raw), counter.n.Load())
	if len(raw) > 65536 || counter.n.Load() > 3 {
		t.Fatal("log budget")
	}
	a.hub.live.publishTraffic(1, nil)
	readLive(t, other, "traffic")
	c.Close()
	command(false)
	a.logSessionsMu.Lock()
	defer a.logSessionsMu.Unlock()
	if len(a.logSessions) != 0 {
		t.Fatal("lease leak")
	}
}

func TestAdminLiveSlow(t *testing.T) {
	for _, block := range []bool{false, true} {
		t.Run(map[bool]string{true: "timeout", false: "overflow"}[block], func(t *testing.T) {
			f := liveSetup(t, nil)
			slow := f.login(t, trafficTopic, logsTopic)
			readLive(t, slow, "traffic_backlog")
			readLive(t, slow, "log_error")
			h := f.a.adminLive
			h.mu.Lock()
			var victim *adminClient
			for c := range h.clients {
				victim = c
			}
			h.mu.Unlock()
			healthy := f.login(t, trafficTopic)
			readLive(t, healthy, "traffic_backlog")
			start := time.Now()
			h.mu.Lock()
			if block {
				victim.conn.UnderlyingConn().(*net.TCPConn).SetWriteBuffer(4096)
				victim.enqueueLocked(liveFrame{data: strings.Repeat("x", 8<<20)})
			} else {
				for i := 0; i < 66; i++ {
					victim.enqueueLocked(liveFrame{data: "overflow"})
				}
			}
			h.mu.Unlock()
			f.a.hub.live.publishTraffic(1, nil)
			readLive(t, healthy, "traffic")
			if time.Since(start) > time.Second {
				t.Fatal("healthy connection blocked")
			}
			select {
			case <-victim.done:
			case <-time.After(7 * time.Second):
				t.Fatal("writer stuck")
			}
			if block {
				if time.Since(start) < 5*time.Second {
					t.Fatal("not a write timeout")
				}
				slow.SetReadDeadline(time.Now().Add(time.Second))
				if _, _, err := slow.ReadMessage(); err == nil {
					t.Fatal("blocked frame delivered")
				}
			} else {
				liveClose(t, slow, 4408)
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			f.a.logSessionsMu.Lock()
			defer f.a.logSessionsMu.Unlock()
			if len(f.a.logSessions) != 0 {
				t.Fatal("leaked log lease")
			}
			if victim.code != 4408 || len(h.clients) != 1 || victim.logs != nil || victim.traffic != nil {
				t.Fatal("eviction failed")
			}
		})
	}
}

func TestAdminLiveSummaryBudget(t *testing.T) {
	f := liveSetup(t, seedSummary(t))
	for i := uint(1); i <= 50; i++ {
		f.a.hub.conns[i] = &agentConn{serverID: i}
	}
	c := f.login(t, liveTopic{Topic: "servers_summary"})
	raw := readLive(t, c, "summary_snapshot")
	t.Logf("snapshot: %d bytes", len(raw))
	time.Sleep(1700 * time.Millisecond)
	start := time.Now()
	if err := f.a.db.Model(&model.Server{}).Where("id > 0").Updates(map[string]any{"mem_used": 12345, "traffic_available": true, "traffic_upload_rate": 9999}).Error; err != nil {
		t.Fatal(err)
	}
	raw = readLive(t, c, "summary_delta")
	if strings.Count(string(raw), `"mem_used":12345`) != 50 {
		t.Fatal("wrong delta")
	}
	t.Logf("idle 1.7s no data frames, 50 changed rows: 1 frame %d bytes, delay %v", len(raw), time.Since(start))
}

func TestAdminLiveActiveLimit(t *testing.T) {
	f := liveSetup(t, nil)
	for i := 0; i < 32; i++ {
		f.login(t)
	}
	_, r, err := websocket.DefaultDialer.Dial(f.url, http.Header{"Origin": {f.origin}})
	if err == nil || r == nil || r.StatusCode != 429 {
		t.Fatal(r, err)
	}
}

func TestAdminLiveExpiry(t *testing.T) {
	f := liveSetup(t, nil)
	var user model.User
	if err := f.a.db.First(&user).Error; err != nil {
		t.Fatal(err)
	}
	f.token, _ = f.a.auth.Issue(&user, 2*time.Second)
	liveClose(t, f.login(t), 4401)
}

func TestAdminLiveOriginAndCSP(t *testing.T) {
	a := &App{}
	a.cfg.BaseURL = "https://panel.example:8443/path"
	req := httptest.NewRequest("GET", "http://internal"+adminLivePath, nil)
	for origin, allowed := range map[string]bool{"https://panel.example:8443": true, "http://internal": false, "https://panel.example:8443/path": false, "http://localhost:5173": false} {
		req.Header.Set("Origin", origin)
		if a.adminLiveUpgrader().CheckOrigin(req) != allowed {
			t.Fatal(origin)
		}
	}
	a.cfg.Environment = "development"
	req.Header.Set("Origin", "http://localhost:5173")
	if !a.adminLiveUpgrader().CheckOrigin(req) {
		t.Fatal("loopback denied")
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	securityHeadersMiddleware(a.cfg.BaseURL)(c)
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self' wss://panel.example:8443;") {
		t.Fatal(w.Header())
	}
}
