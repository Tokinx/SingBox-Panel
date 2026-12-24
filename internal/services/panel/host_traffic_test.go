package panel

import (
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func TestHostTrafficCycle(t *testing.T) {
	db := testDB(t)
	midnight := time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)
	sample := func(at time.Time, boot string, n uint64) *protocol.InterfaceBytes {
		t.Helper()
		rate, err := recordHostTraffic(db, 1, &protocol.HostMetrics{BootID: boot, Interfaces: map[string]protocol.InterfaceBytes{"eth0": {Upload: n, Download: n * 2}}}, at)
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
	h.updateHost(ac, protocol.HeartbeatEvt{Host: &protocol.HostMetrics{BootID: "id", Cores: 4}}, now)
	if m := h.currentHost(1, now); m == nil || m.Cores != 4 || m.BootID != "" {
		t.Fatal(m)
	}
	if h.currentHost(1, now.Add(time.Minute)) != nil {
		t.Fatal("stale metrics")
	}
	h.updateHost(ac, protocol.HeartbeatEvt{}, now)
	if h.currentHost(1, now) != nil {
		t.Fatal("legacy heartbeat")
	}
}

func TestHostUsageSurvivesAgentReconnect(t *testing.T) {
	db := testDB(t)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	h := NewHub(db)
	send := func(ac *agentConn, after time.Duration, n uint64) {
		h.updateHost(ac, protocol.HeartbeatEvt{Host: &protocol.HostMetrics{
			BootID: "boot", Interfaces: map[string]protocol.InterfaceBytes{"eth0": {Upload: n, Download: 2 * n}},
		}}, now.Add(after))
	}
	first := &agentConn{serverID: 1}
	send(first, 0, 1000)
	send(first, 10*time.Second, 1100)
	send(&agentConn{serverID: 1}, 2*time.Minute, 1150)
	cycle, err := serverCycleUsage(db, 1, now.Add(3*time.Minute), 12)
	if err != nil || cycle.Host == nil || cycle.HostFirstDay != "2026-12-24" || cycle.Host.Upload != 150 || cycle.Host.Download != 300 {
		t.Fatalf("unexpected host totals after reconnect: %+v %v", cycle, err)
	}
}
