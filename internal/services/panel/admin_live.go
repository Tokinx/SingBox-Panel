package panel

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

const adminLivePath = "/api/admin/live/ws"

type liveTopic struct {
	Topic     string `json:"topic"`
	ServerID  uint   `json:"server_id"`
	SessionID string `json:"session_id"`
	Lines     int    `json:"lines"`
}

type liveControl struct {
	Type          string      `json:"type"`
	Token         string      `json:"token"`
	Subscriptions []liveTopic `json:"subscriptions"`
}

type adminLiveHub struct {
	app             *App
	mu              sync.Mutex
	clients         map[*adminClient]bool
	pending, active int
	closed, started bool
	wake            chan struct{}
	done            chan struct{}
	wg              sync.WaitGroup
}

type liveFrame struct {
	data  any
	topic *liveTopic
	pong  bool
}

type adminClient struct {
	hub   *adminLiveHub
	conn  *websocket.Conn
	queue chan liveFrame
	done  chan struct{}
	// All mutable state is guarded by hub.mu. Never wait for SQL or socket I/O under it.
	claims          *Claims
	expiry          *time.Timer
	code            int
	writing, forced bool
	summary         bool
	previous        *serversSummary
	traffic, logs   *liveTopic
	lease           string
	lines           []liveEvent
	dropped         int
}

func (a *App) initAdminLive() {
	h := &adminLiveHub{app: a, clients: make(map[*adminClient]bool), wake: make(chan struct{}, 1), done: make(chan struct{})}
	a.adminLive = h
	a.hub.live.admin = h
}

func (a *App) adminLiveUpgrader() websocket.Upgrader {
	return websocket.Upgrader{HandshakeTimeout: 5 * time.Second, CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Get("Origin")
		if len(r.Header.Values("Origin")) != 1 || origin == "" || originFromBaseURL(origin) != origin {
			return false
		}
		if strings.EqualFold(a.cfg.Environment, "development") && isLoopbackOrigin(origin) {
			return true
		}
		if expected := originFromBaseURL(a.cfg.BaseURL); expected != "" {
			return origin == expected
		}
		return origin == "http://"+r.Host || origin == "https://"+r.Host
	}}
}

func (a *App) handleAdminLive(c *gin.Context) {
	r := c.Request
	up := a.adminLiveUpgrader()
	if !up.CheckOrigin(r) {
		c.AbortWithStatus(403)
		return
	}
	if r.URL.RawQuery != "" {
		c.AbortWithStatus(400)
		return
	}
	if a.allowWSHandshake("admin:"+clientIP(c), time.Now()) > 0 {
		c.AbortWithStatus(429)
		return
	}
	h := a.adminLive
	h.mu.Lock()
	if h.closed || h.pending >= 16 || h.active >= 32 {
		h.mu.Unlock()
		c.AbortWithStatus(429)
		return
	}
	h.pending++
	h.wg.Add(1)
	h.mu.Unlock()
	defer h.wg.Done()
	conn, err := up.Upgrade(c.Writer, r, nil)
	if err != nil {
		h.mu.Lock()
		h.pending--
		h.mu.Unlock()
		return
	}
	conn.SetReadLimit(8192)
	cl := &adminClient{hub: h, conn: conn, queue: make(chan liveFrame, 64), done: make(chan struct{})}
	h.mu.Lock()
	if h.closed {
		h.pending--
		h.mu.Unlock()
		conn.Close()
		return
	}
	if !h.started {
		h.started = true
		h.wg.Add(1)
		go h.run()
	}
	h.clients[cl] = true
	h.mu.Unlock()
	finished := make(chan struct{})
	go func() { defer close(finished); cl.writePump() }()
	code := cl.readPump()
	h.mu.Lock()
	cl.removeLocked(code)
	h.mu.Unlock()
	<-finished
}

func (h *adminLiveHub) RevokeUser(uid, minValidVer uint) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		if v := c.claims; v != nil && v.UID == uid && v.Ver < minValidVer {
			c.removeLocked(4401)
		}
	}
}

func (h *adminLiveHub) RevokeAll() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.clients {
		c.removeLocked(4401)
	}
}

func (h *adminLiveHub) close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		close(h.done)
		for c := range h.clients {
			c.removeLocked(1001)
		}
	}
	h.mu.Unlock()
	h.wg.Wait()
}

func (c *adminClient) removeLocked(code int) {
	if c.code != 0 {
		return
	}
	h := c.hub
	delete(h.clients, c)
	if c.claims == nil {
		h.pending--
	} else {
		h.active--
		c.expiry.Stop()
	}
	c.code = code
	c.releaseLogsLocked()
	c.setTrafficLocked(nil)
	c.summary = false
	c.previous = nil
	close(c.done)

	if c.writing && (code == 4408 || code == 1001) {
		c.forced = true
		go c.conn.Close()
	}
}

func (c *adminClient) enqueueLocked(f liveFrame) {
	if c.code != 0 {
		return
	}
	select {
	case c.queue <- f:
	default:
		c.removeLocked(4408)
	}
}

func (c *adminClient) readPump() int {
	h := c.hub
	a := h.app
	first := true
	start := time.Now()
	count := 0
	allow := func() bool {
		if time.Since(start) >= time.Second {
			start = time.Now()
			count = 0
		}
		count++
		return count <= 20
	}
	extend := func() error { return c.conn.SetReadDeadline(time.Now().Add(60 * time.Second)) }
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	c.conn.SetCloseHandler(func(int, string) error { return nil })
	c.conn.SetPongHandler(func(string) error {
		if !allow() {
			return websocket.ErrCloseSent
		}
		if !first {
			return extend()
		}
		return nil
	})
	c.conn.SetPingHandler(func(s string) error {
		if !allow() {
			return websocket.ErrCloseSent
		}
		if !first {
			h.mu.Lock()
			c.enqueueLocked(liveFrame{data: s, pong: true})
			h.mu.Unlock()
		}
		return nil
	})
	for {
		var m liveControl
		if err := c.conn.ReadJSON(&m); err != nil {
			if first {
				return 4401
			}
			return 1000
		}
		if !allow() {
			return 1008
		}
		if first && m.Type != "auth" {
			return 4401
		}
		switch m.Type {
		case "auth", "reauth":
			if first != (m.Type == "auth") {
				return 4401
			}
			v, err := a.auth.parse(m.Token)
			if err != nil || v.Role != model.RoleAdmin || !a.auth.sessionActive(context.Background(), v) {
				return 4401
			}
			h.mu.Lock()
			if c.code != 0 || (!first && c.claims.UID != v.UID) {
				h.mu.Unlock()
				return 4401
			}
			if first {
				if h.active >= 32 {
					h.mu.Unlock()
					return 1013
				}
				h.pending--
				h.active++
			} else {
				c.expiry.Stop()
			}
			c.claims = v
			c.expiry = time.AfterFunc(time.Until(v.ExpiresAt.Time), func() {
				h.mu.Lock()
				defer h.mu.Unlock()
				if c.claims == v {
					c.removeLocked(4401)
				}
			})
			c.enqueueLocked(liveFrame{data: gin.H{"type": "auth_ok"}})
			h.mu.Unlock()
			extend()
			first = false
			if m.Subscriptions == nil {
				continue
			}
		case "subscribe":
		default:
			return 1008
		}
		if !c.subscribe(m.Subscriptions) {
			return 1008
		}
	}
}

func (c *adminClient) writePump() {
	defer c.conn.Close()
	defer func() {
		c.hub.mu.Lock()
		code := c.code
		c.hub.mu.Unlock()
		if code == 4408 {
			log.Print("admin live: 4408 slow consumer")
		}
	}()
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	h := c.hub
	for {
		var f liveFrame
		kind := websocket.TextMessage
		select {
		case <-c.done:
		case <-tick.C:
			kind = websocket.PingMessage
		case f = <-c.queue:
			if f.pong {
				kind = websocket.PongMessage
			}
		}
		h.mu.Lock()
		code, v, forced := c.code, c.claims, c.forced
		h.mu.Unlock()
		if forced {
			return
		}
		if code != 0 {
			reason := ""
			if code == 4408 {
				reason = "slow consumer"
			}
			_ = c.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
			return
		}
		var data []byte
		if kind == websocket.TextMessage {
			var err error
			data, err = json.Marshal(f.data)
			if err != nil {
				continue
			}
		} else if f.pong {
			data = []byte(f.data.(string))
		}
		// Recheck only if a concurrent reauth replaced the session during SQL.
		valid := h.app.auth.sessionActive(context.Background(), v)
		h.mu.Lock()
		for c.code == 0 && v != c.claims {
			v = c.claims
			h.mu.Unlock()
			valid = h.app.auth.sessionActive(context.Background(), v)
			h.mu.Lock()
		}
		if c.code != 0 || f.topic != nil && f.topic != c.traffic && f.topic != c.logs {
			h.mu.Unlock()
			continue
		}
		if !valid {
			c.removeLocked(4401)
			h.mu.Unlock()
			continue
		}
		c.writing = true
		h.mu.Unlock()
		c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		err := c.conn.WriteMessage(kind, data)
		h.mu.Lock()
		c.writing = false
		if err != nil {
			c.removeLocked(4408)
			h.mu.Unlock()
			return
		}
		h.mu.Unlock()
	}
}

// Unconditional increments can race another password change. Read the committed
// version so an already rotated replacement token survives an older request.
func (a *App) revokeCurrentVersion(id uint) {
	if a.adminLive == nil {
		return
	}
	var u model.User
	if a.db.Select("token_version").First(&u, id).Error != nil {
		a.adminLive.RevokeUser(id, ^uint(0))
		return
	}
	a.adminLive.RevokeUser(id, u.TokenVersion)
}
