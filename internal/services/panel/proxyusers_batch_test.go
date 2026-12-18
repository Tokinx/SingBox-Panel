package panel

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type configQueries struct {
	logger.Interface
	users, targets, routing, register, verify, lockout, other, total int
}

func (q *configQueries) Trace(_ context.Context, _ time.Time, sql func() (string, int64), _ error) {
	stmt, _ := sql()
	q.total++
	switch {
	case strings.Contains(stmt, "`users`"):
		q.users++
	case strings.Contains(stmt, "`port_forwards`") && strings.Contains(stmt, "target_inbound_id"):
		q.targets++
	case strings.HasPrefix(stmt, "SELECT count(*)"):
		q.routing++
	case strings.Contains(stmt, "`user_traffic_identities`"):
		if strings.HasPrefix(stmt, "INSERT") {
			q.register++
		} else {
			q.verify++
		}
	case strings.Contains(stmt, "agent_token"):
		q.lockout++
	default:
		q.other++
	}
}

func TestConfigProxyBatch(t *testing.T) {
	db := testDB(t)
	srv := model.Server{Name: "target", AgentToken: "synthetic-target", ConfigMode: model.ConfigModeManaged}
	relay := model.Server{Name: "relay", AgentToken: "synthetic-relay"}
	mustCreate(t, db, &srv)
	mustCreate(t, db, &relay)
	in := make([]model.Inbound, 12)
	var ids []uint
	for i := range in {
		in[i] = model.Inbound{ServerID: srv.ID, Tag: fmt.Sprintf("multi-%d", i), Type: model.InboundVLESS, ListenPort: 10000 + i, Enabled: true, Settings: model.JSONText(`{"multi_user":true}`)}
		mustCreate(t, db, &in[i])
		if i < 9 {
			ids = append(ids, in[i].ID)
		}
	}
	fwd := model.PortForward{ServerID: relay.ID, Tag: "relay", ListenPort: 12000, TargetType: model.ForwardTargetInbound, TargetServerID: srv.ID, TargetInboundID: in[9].ID, Enabled: true}
	mustCreate(t, db, &fwd)
	past := time.Unix(1, 0)
	users := []model.User{
		{Enabled: true, ServerIDs: []uint{srv.ID}, InboundIDs: ids},
		{Enabled: true, ServerIDs: []uint{srv.ID}, InboundIPv6IDs: []uint{in[0].ID}},
		{Enabled: true, ForwardIDs: []uint{fwd.ID}},
		{Enabled: true, ServerIDs: []uint{srv.ID}, ExpireAt: &past},
		{ServerIDs: []uint{srv.ID}},
	}
	for i := range users {
		users[i].Email = fmt.Sprintf("test%d@example.invalid", i)
		users[i].SubToken = fmt.Sprintf("sub-%d", i)
		users[i].ProxyToken = fmt.Sprintf("proxy-%d", i)
		mustCreate(t, db, &users[i])
	}
	if err := rememberInboundTrafficTag(db, &in[0]); err != nil {
		t.Fatal(err)
	}
	q := &configQueries{Interface: logger.Discard}
	orch := testOrchestrator(t, db.Session(&gorm.Session{Logger: q}), nil)
	raw, err := orch.BuildServerConfig(&srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("users=%d targets=%d routing=%d register=%d verify=%d lockout=%d other=%d total=%d digest=%x", q.users, q.targets, q.routing, q.register, q.verify, q.lockout, q.other, q.total, sha256.Sum256(raw))
	// Captured from the pre-batch builder (319bcce) on this deterministic fixture.
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "dca862f420fb4d507a96b98513ecb7a5b982b248b5b0411c4b5562cf120d8d6d" {
		t.Fatal("generated config changed")
	}
	if q.users != 1 || q.targets != 1 || q.register != 10 || q.verify != 10 || q.lockout != 2 {
		t.Fatal("unexpected access or identity queries")
	}
	check := func(raw []byte, revoked bool) {
		t.Helper()
		var cfg struct {
			Inbounds []struct {
				Tag   string
				Users []struct{ Name, UUID string }
			}
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Inbounds) != len(in) {
			t.Fatal("missing inbounds")
		}
		for i, ib := range cfg.Inbounds {
			var want []model.User
			switch {
			case i == 0:
				want = users[:2]
			case i < 9:
				want = users[:1]
			case i == 9 && !revoked:
				want = users[2:3]
			default:
				want = []model.User{{ProxyToken: "lockout:" + srv.AgentToken}}
			}
			if ib.Tag != in[i].Tag || len(ib.Users) != len(want) {
				t.Fatalf("unexpected grants on inbound %d: count %d", i, len(ib.Users))
			}
			for j, u := range want {
				name := proxyTrafficName(&u)
				if u.ID == 0 {
					name = lockoutProxyUserName
				}
				if ib.Users[j].Name != name || ib.Users[j].UUID != proxyIdentity(&u, in[i].ID).UUID {
					t.Fatalf("credential mismatch at %d/%d", i, j)
				}
			}
		}
	}
	check(raw, false)
	if err := db.Model(&fwd).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	users[0].ProxyToken = "rotated"
	if err := db.Model(&users[0]).Update("proxy_token", users[0].ProxyToken).Error; err != nil {
		t.Fatal(err)
	}
	raw, err = orch.BuildServerConfig(&srv)
	if err != nil {
		t.Fatal(err)
	}
	check(raw, true)
	if err := checkInboundTrafficTag(db, srv.ID, in[1].ID, in[0].Tag); err == nil {
		t.Fatal("historical tag reassigned")
	}
	if err := db.Model(&model.UserTrafficIdentity{}).Where("inbound_id = ? AND name = ?", in[0].ID, proxyTrafficName(&users[0])).Update("user_id", users[1].ID).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := orch.BuildServerConfig(&srv); err == nil || !strings.Contains(err.Error(), "already belongs") {
		t.Fatalf("conflicting identity accepted: %v", err)
	}
}
