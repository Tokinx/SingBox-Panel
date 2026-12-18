package panel

import (
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func TestSubscriptionBatchesPreserveEndpointOrder(t *testing.T) {
	db := testDB(t)
	app := &App{db: db}
	user := model.User{ID: 1, ProxyToken: "synthetic", ServerIDs: []uint{1, 2, 3}, InboundIDs: []uint{1, 2, 3, 4}, InboundIPv6IDs: []uint{3}, ForwardIDs: []uint{1, 2, 3}}
	for id := uint(1); id <= 3; id++ {
		name := fmt.Sprintf("s%d", id)
		mustCreate(t, db, &model.Server{Name: name, AgentToken: name, Address: name + ".example", IPv6Mode: model.ServerIPv6ModeCustom, AddressV6: "2001:db8::1"})
		mustCreate(t, db, &model.PortForward{ServerID: id, Tag: name, Enabled: true, TargetType: model.ForwardTargetInbound, TargetInboundID: 1, ListenPort: 8443})
	}
	for i, sid := range []uint{1, 2, 3, 2} {
		mustCreate(t, db, &model.Inbound{ServerID: sid, Tag: fmt.Sprint("in", i), Type: model.InboundVLESS, Enabled: true, ListenPort: 10000 + i, Settings: model.JSONText(`{"multi_user":true}`)})
	}
	mustCreate(t, db, &model.Setting{Key: serverOrderSettingKey, Value: "[3,2,1]"})
	mustCreate(t, db, &model.UserNodeOrder{UserID: user.ID, NodeType: userNodeTypeForward, NodeID: 2, CustomName: "my relay"})
	counter := &listSQLCounter{Interface: db.Logger}
	db.Logger = counter
	nodes, err := app.gatherNodesWithError(&user)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range nodes {
		got = append(got, fmt.Sprintf("%s/%d", n.orderType, n.orderID))
	}
	want := []string{"forward/2", "managed/3", "managed_ipv6/3", "forward/3", "managed/2", "managed/4", "managed/1", "forward/1"}
	if counter.queries != 8 || !reflect.DeepEqual(got, want) || nodes[0].name != "my relay" || nodes[2].server != "2001:db8::1" {
		t.Fatalf("queries=%d order=%v", counter.queries, got)
	}
	user.ForwardIDs = nil
	counter.queries = 0
	nodes, err = app.gatherNodesWithError(&user)
	if err != nil || len(nodes) != 5 || counter.queries != 5 {
		t.Fatal(err, len(nodes), counter.queries)
	}
}

func TestSubscriptionAudienceAndRevocation(t *testing.T) {
	db := testDB(t)
	app := &App{db: db}
	user := model.User{Email: "test", SubToken: "synthetic", Enabled: true}
	mustCreate(t, db, &user)
	nodes := []model.CustomNode{
		{AllUsers: true, ExcludedUserIDs: []uint{2}, SortOrder: 2},
		{AllUsers: true, ExcludedUserIDs: []uint{1}, UserIDs: []uint{1}},
		{UserIDs: []uint{2, 1, 1}, SortOrder: 1},
		{UserIDs: []uint{11}},
		{AllUsers: true, HiddenBySubscriptionRule: true},
		{AllUsers: true},
		{},
	}
	for i := range nodes {
		n := &nodes[i]
		n.Enabled = i != 5
		n.Name = fmt.Sprint("node", i+1)
		n.Address = n.Name + ".example"
		n.Protocol = "http"
		n.Port = 8080
		n.Params = model.JSONText(`{"username":"demo","password":"synthetic-pass"}`)
		mustCreate(t, db, n)
	}
	access, err := effectiveUserAccess(db, &user)
	if err != nil || !reflect.DeepEqual(access.CustomNodeIDs, []uint{6, 3, 1}) {
		t.Fatal(err, access.CustomNodeIDs)
	}
	got, err := app.gatherNodesWithError(&user)
	if err != nil || len(got) != 2 || got[0].orderID != 3 || got[1].orderID != 1 {
		t.Fatal(err, len(got))
	}
	router := gin.New()
	router.GET("/sub/:token", app.handleSubscription)
	request := func(token string, status int, allowed bool) {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", "/sub/"+token+"?target=clash-nodes", nil))
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "synthetic-pass") != allowed {
			t.Fatalf("status=%d header=%q body=%s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
		}
	}
	request("synthetic", 200, true)
	request("bad", 404, false)
	nodes[0].ExcludedUserIDs = []uint{1}
	nodes[2].UserIDs = nil
	for _, i := range []int{0, 2} {
		if err := db.Save(&nodes[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	request("synthetic", 200, false)
	nodes[0].ExcludedUserIDs = nil
	if err := db.Save(&nodes[0]).Error; err != nil {
		t.Fatal(err)
	}
	user.SubToken = "rotated"
	if err := db.Save(&user).Error; err != nil {
		t.Fatal(err)
	}
	request("synthetic", 404, false)
	request("rotated", 200, true)
	user.Enabled = false
	if err := db.Save(&user).Error; err != nil {
		t.Fatal(err)
	}
	request("rotated", 403, false)
	user.Enabled = true
	past := time.Now().Add(-time.Hour)
	user.ExpireAt = &past
	if err := db.Save(&user).Error; err != nil {
		t.Fatal(err)
	}
	request("rotated", 403, false)
}

func TestCanonicalOrderKeepsOrphansByEndpointID(t *testing.T) {
	db := testDB(t)
	mustCreate(t, db, &model.Server{ID: 1, AgentToken: "synthetic"})
	for i, sid := range []uint{9, 1, 8, 9} {
		mustCreate(t, db, &model.Inbound{ServerID: sid, Tag: fmt.Sprint("in", i)})
		mustCreate(t, db, &model.PortForward{ServerID: sid, Tag: fmt.Sprint("f", i), ListenPort: 8080 + i, TargetType: model.ForwardTargetInbound, TargetInboundID: 1})
	}
	ids := []uint{4, 3, 2, 1}
	got, err := canonicalUserNodeOrderWithEndpoints(db, ids, []uint{3}, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, item := range got {
		keys = append(keys, userNodeKey(item))
	}
	want := []string{"managed:2", "forward:2", "managed:1", "managed:3", "managed_ipv6:3", "managed:4", "forward:1", "forward:3", "forward:4"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatal(keys)
	}
}
