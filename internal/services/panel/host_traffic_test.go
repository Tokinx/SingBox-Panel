package panel

import (
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func TestHostTrafficCycle(t *testing.T) {
	db := testDB(t)
	midnight := time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)
	var meter hostMeter
	sample := func(at time.Time, boot string, n uint64) *protocol.InterfaceBytes {
		t.Helper()
		rate, err := meter.record(db, 1, &protocol.HostMetrics{BootID: boot, Interfaces: map[string]protocol.InterfaceBytes{"eth0": {Upload: n, Download: n * 2}}}, at)
		if err != nil {
			t.Fatal(err)
		}
		return rate
	}
	if sample(midnight.Add(-5*time.Second), "a", 1000) != nil {
		t.Fatal("first sample")
	}
	if r := sample(midnight.Add(5*time.Second), "a", 1100); r == nil || r.Upload != 10 || r.Download != 20 {
		t.Fatal(r)
	}
	sample(midnight.Add(15*time.Second), "a", 1100)
	sample(midnight.Add(25*time.Second), "a", 1)
	sample(midnight.Add(35*time.Second), "b", 5000)
	sample(midnight.Add(45*time.Second), "b", 5030)
	meter.flush(db)
	if err := db.Create(&[]model.TrafficHourly{
		{ServerID: 1, Bucket: midnight, Upload: 70, Download: 20},
		{ServerID: 1, Bucket: midnight, InboundID: 2, Upload: 70},
		{ServerID: 1, Bucket: midnight.Add(-time.Hour), Upload: 300},
		{ServerID: 2, Bucket: midnight, Upload: 400},
	}).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		day         int
		host, proxy uint64
	}{{31, 80, 70}, {30, 80, 70}, {29, 80, 70}, {28, 130, 370}} {
		c, err := serverCycleUsage(db, 1, midnight.Add(time.Hour), tc.day)
		if err != nil || c.Host == nil || c.Proxy == nil || c.Host.Upload != tc.host || c.Host.Download != 2*tc.host || c.Proxy.Upload != tc.proxy || c.Next.Day() != tc.day {
			t.Fatalf("day %d: %+v %v", tc.day, c, err)
		}
	}
	sample(midnight.Add(25*time.Hour), "b", 6000)
	c, err := serverCycleUsage(db, 1, midnight.Add(26*time.Hour), 1)
	if err != nil || c.Host == nil || c.Host.Upload != 0 || c.Proxy != nil {
		t.Fatal(c, err)
	}
}

func TestHostStatusIsConnectionScoped(t *testing.T) {
	db := testDB(t)
	h := NewHub(db)
	ac := &agentConn{serverID: 1}
	h.conns[1] = ac
	now := time.Now()
	h.updateHost(ac, &protocol.HostMetrics{BootID: "id", Cores: 4}, now)
	if m := h.currentHost(1, now); m == nil || m.Cores != 4 || m.BootID != "" {
		t.Fatal(m)
	}
	if h.currentHost(1, now.Add(time.Minute)) != nil {
		t.Fatal("stale metrics")
	}
	h.updateHost(ac, nil, now)
	if h.currentHost(1, now) != nil {
		t.Fatal("legacy heartbeat")
	}
}

func TestHostUsageSurvivesAgentReconnect(t *testing.T) {
	db := testDB(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	h := NewHub(db)
	send := func(ac *agentConn, after time.Duration, n uint64) {
		h.updateHost(ac, &protocol.HostMetrics{
			BootID: "boot", Interfaces: map[string]protocol.InterfaceBytes{"eth0": {Upload: n, Download: 2 * n}},
		}, now.Add(after))
	}
	first := h.register(1, "", nil)
	send(first, 0, 1000)
	send(first, 10*time.Second, 1100)
	second := h.register(1, "", nil)
	send(second, 2*time.Minute, 1150)
	cycle, err := serverCycleUsage(db, 1, now.Add(3*time.Minute), 12)
	if err != nil || cycle.Host == nil || cycle.HostFirstDay != "2026-12-24" || cycle.Host.Upload != 150 || cycle.Host.Download != 300 {
		t.Fatalf("unexpected host totals after reconnect: %+v %v", cycle, err)
	}
}

func TestHostLiveSQLBudget(t *testing.T) {
	db := testDB(t)
	srv := model.Server{Name: "live", AgentToken: "live", TrafficResetDay: 12}
	mustCreate(t, db, &srv)
	counter := &trafficSQL{Interface: db.Logger}
	h := NewHub(db.Session(&gorm.Session{Logger: counter}))
	ac := h.register(srv.ID, "", nil)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	send := func(sec int) {
		n := uint64(1000 + sec*10)
		h.updateHost(ac, &protocol.HostMetrics{BootID: "boot", Interfaces: map[string]protocol.InterfaceBytes{"eth0": {Upload: n, Download: 2 * n}}}, now.Add(time.Duration(sec)*time.Second))
		if err := h.recordTraffic(ac, &protocol.TrafficSnapshot{AccountingVersion: 2, UploadRate: n}); err != nil {
			t.Fatal(err)
		}
	}
	send(0)
	counter.statements = nil
	for i := 1; i < 60; i++ {
		send(i)
	}
	if len(counter.statements) != 0 {
		t.Fatalf("live samples issued SQL: %v", counter.statements)
	}
	snap := h.currentHost(srv.ID, now.Add(59*time.Second))
	if snap.Cycle.Host.Upload != 590 || snap.Rate.Download != 20 || snap.ResetDay != 12 {
		t.Fatal(snap)
	}
	send(60)
	if len(counter.statements) != 1 || !strings.HasPrefix(counter.statements[0], "UPDATE") {
		t.Fatalf("checkpoint: %v", counter.statements)
	}
	if snap.Cycle.Host.Upload != 590 {
		t.Fatal("queued sample mutated")
	}
	send(63)
	h.flushHostMeters()
	cycle, err := serverCycleUsage(db, srv.ID, now.Add(64*time.Second), 12)
	if err != nil || cycle.Host == nil || cycle.Host.Upload != 630 {
		t.Fatalf("shutdown checkpoint: %+v %v", cycle, err)
	}
	send(66)
	h.unregister(ac)
	cycle, err = serverCycleUsage(db, srv.ID, now.Add(67*time.Second), 12)
	if err != nil || cycle.Host == nil || cycle.Host.Upload != 660 {
		t.Fatalf("disconnect checkpoint: %+v %v", cycle, err)
	}
}

func TestAdaptiveHostTrafficTotals(t *testing.T) {
	db := testDB(t)
	var meter hostMeter
	start := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for _, ms := range []int{0, 10000, 10980, 12000, 22000} {
		n := uint64(ms + 500)
		rate, err := meter.record(db, 1, &protocol.HostMetrics{
			BootID: "boot", Interfaces: map[string]protocol.InterfaceBytes{"eth0": {Upload: n, Download: 2 * n}},
		}, start.Add(time.Duration(ms)*time.Millisecond))
		if err != nil || (ms > 0 && (rate == nil || rate.Upload != 1000 || rate.Download != 2000)) {
			t.Fatalf("at %d ms: rate=%+v err=%v", ms, rate, err)
		}
	}
	if used := meter.cycle().Host; used.Upload != 22000 || used.Download != 44000 {
		t.Fatalf("incorrect totals after interval switches: %+v", used)
	}
}

func TestAdaptiveTrafficViewers(t *testing.T) {
	f := liveSetup(t, nil)
	h := f.a.hub
	register := func(id uint) *agentConn {
		ac := h.register(id, "", nil)
		h.onRegister(ac, protocol.RegisterEvt{AdaptiveTraffic: true})
		return ac
	}
	expect := func(ac *agentConn, watching bool) {
		t.Helper()
		select {
		case env := <-ac.send:
			var view protocol.TrafficView
			if env.Type != protocol.EvtTrafficView || env.Decode(&view) != nil || view.Watching != watching {
				t.Fatalf("server %d expected watching=%v, got %+v", ac.serverID, watching, env)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("server %d missing watching=%v", ac.serverID, watching)
		}
	}
	one, two := register(1), register(2)
	expect(one, false)
	expect(two, false)
	c := f.login(t, trafficTopic)
	readLive(t, c, "traffic_backlog")
	expect(one, true)
	sub, _ := h.live.subscribe(1)
	if err := c.WriteJSON(liveControl{Type: "subscribe", Subscriptions: []liveTopic{{Topic: "server_traffic", ServerID: 2}}}); err != nil {
		t.Fatal(err)
	}
	readLive(t, c, "traffic_backlog")
	expect(two, true)
	if len(one.send) != 0 {
		t.Fatal("SSE viewer still watching")
	}
	h.live.unsubscribe(1, sub)
	expect(one, false)
	two = register(2)
	expect(two, true)
	c.Close()
	expect(two, false)
}

func TestHostWebSocketAndLegacyHeartbeat(t *testing.T) {
	f := liveSetup(t, nil)
	srv := model.Server{ID: 1, Name: "host", AgentToken: "live"}
	mustCreate(t, f.a.db, &srv)
	h := f.a.hub
	ac := h.register(1, "", nil)
	c := f.login(t, trafficTopic)
	readLive(t, c, "traffic_backlog")
	h.onHeartbeat(ac, protocol.HeartbeatEvt{Host: &protocol.HostMetrics{Cores: 2}, MemTotal: 4096})
	if raw := string(readLive(t, c, "host")); !strings.Contains(raw, `"mem_total":4096`) {
		t.Fatal(raw)
	}
	readLive(t, c, "traffic")
	evt := protocol.TrafficEvt{
		Host:    &protocol.HostMetrics{BootID: "private-boot", Interfaces: map[string]protocol.InterfaceBytes{"private-nic": {Upload: 456}}, Cores: 4, MemUsed: 2048},
		Traffic: &protocol.TrafficSnapshot{AccountingVersion: 2, UploadRate: 123},
	}
	env, err := protocol.NewEnvelope(protocol.EvtTraffic, "", evt)
	if err != nil {
		t.Fatal(err)
	}
	h.handleEvent(ac, env)
	raw := string(readLive(t, c, "host"))
	if !strings.Contains(raw, `"cores":4`) || !strings.Contains(raw, `"cycle":`) || strings.Contains(raw, "private-") || strings.Contains(raw, "interfaces") {
		t.Fatal(raw)
	}
	readLive(t, c, "traffic")
	h.applyLiveMetrics(&srv)
	if srv.MemUsed != 2048 || srv.TrafficUploadRate != 123 {
		t.Fatal("missing in-memory status")
	}
	h.unregister(ac)
	if raw := string(readLive(t, c, "host")); !strings.Contains(raw, `"data":null`) {
		t.Fatal(raw)
	}
}
