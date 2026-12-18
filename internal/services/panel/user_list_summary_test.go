package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type listSQLCounter struct {
	logger.Interface
	queries int
}

func (c *listSQLCounter) Trace(_ context.Context, _ time.Time, _ func() (string, int64), _ error) {
	c.queries++
}

func listBody(t *testing.T, h gin.HandlerFunc) []byte {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	h(c)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	return w.Body.Bytes()
}

func seedListUsers(t *testing.T, db *gorm.DB, n int) {
	t.Helper()
	users := make([]model.User, n)
	for i := range users {
		key := fmt.Sprintf("u%d", i+1)
		users[i] = model.User{Email: key, SubToken: key}
	}
	if err := db.CreateInBatches(&users, 50).Error; err != nil {
		t.Fatal(err)
	}
}

func TestNodeListEmailBatches(t *testing.T) {
	db := testDB(t)
	seedListUsers(t, db, 502)
	if err := db.Delete(&model.User{}, 3).Error; err != nil {
		t.Fatal(err)
	}
	ids := []uint{502, 3, 1, 502, 2}
	for id := uint(501); id >= 4; id-- {
		ids = append(ids, id)
	}
	nodes := []model.CustomNode{{UserIDs: ids}, {UserIDs: []uint{3}}, {AllUsers: true, UserIDs: []uint{2}, ExcludedUserIDs: []uint{1}}, {}, {UserIDs: []uint{502, 1, 1}}}
	if err := db.Create(&nodes).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Order("sort_order,id").Find(&nodes).Error; err != nil {
		t.Fatal(err)
	}
	var rows []customNodeRow
	for _, node := range nodes {
		row := customNodeRow{CustomNode: node}
		if !node.AllUsers && len(node.UserIDs) > 0 {
			var users []model.User
			if err := db.Select("email").Where("id IN ?", node.UserIDs).Find(&users).Error; err != nil {
				t.Fatal(err)
			}
			for _, u := range users {
				row.UserEmails = append(row.UserEmails, u.Email)
			}
		}
		rows = append(rows, row)
	}
	want, err := json.Marshal(gin.H{"nodes": rows})
	if err != nil {
		t.Fatal(err)
	}
	counter := &listSQLCounter{Interface: db.Logger}
	db.Logger = counter
	got := listBody(t, (&App{db: db}).listCustomNodes)
	if !bytes.Equal(got, want) || counter.queries != 3 {
		t.Fatalf("same JSON=%v SQL=%d", bytes.Equal(got, want), counter.queries)
	}
}

func TestNodeListConstantQueries(t *testing.T) {
	db := testDB(t)
	seedListUsers(t, db, 5)
	counter := &listSQLCounter{Interface: db.Logger}
	db.Logger = counter
	total := 0
	for _, size := range []int{100, 1000, 3000} {
		nodes := make([]model.CustomNode, size-total)
		for i := range nodes {
			nodes[i].UserIDs = []uint{5, 2, 1, 4, 3}
		}
		if err := db.CreateInBatches(&nodes, 50).Error; err != nil {
			t.Fatal(err)
		}
		total = size
		counter.queries = 0
		listBody(t, (&App{db: db}).listCustomNodes)
		if counter.queries != 2 {
			t.Fatalf("%d nodes: %d statements", size, counter.queries)
		}
	}
}

func TestUserListSummaryMatchesLegacy(t *testing.T) {
	db := testDB(t)
	seedListUsers(t, db, 500)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 3; i++ {
		name := fmt.Sprint("s", i)
		check(db.Create(&model.Server{Name: name, AgentToken: name, Address: name}).Error)
	}
	check(db.Create(&model.Setting{Key: serverOrderSettingKey, Value: "[3,2,1]"}).Error)
	check(db.Create(&model.Inbound{ServerID: 1, Tag: "private-inbound", Settings: model.JSONText(`{"key":"private-settings"}`)}).Error)
	check(db.Create(&model.PortForward{ServerID: 2, Tag: "custom", TargetType: "custom"}).Error)
	check(db.Create(&model.PortForward{ServerID: 3, Tag: "inbound", TargetType: model.ForwardTargetInbound, TargetInboundID: 1}).Error)
	check(db.Model(&model.User{}).Where("id = 1").Updates(map[string]any{"server_ids": "[1,99,1]", "forward_ids": "[1,2,2]"}).Error)
	source := model.CustomNodeSubscription{Name: "disabled", URL: "https://example.org/test"}
	check(db.Create(&source).Error)
	check(db.Model(&source).Update("enabled", false).Error)
	nodes := make([]model.CustomNode, 3000)
	for i := range nodes {
		id := uint(i%500 + 1)
		n := model.CustomNode{Group: []string{"", "b", "a", "z", "x"}[i%5], SortOrder: i % 17, AllUsers: i%3 == 0, Enabled: i%7 != 0, HiddenBySubscriptionRule: i%13 == 0, UserIDs: []uint{id, id, 1}, ExcludedUserIDs: []uint{id, id, 2}, Link: "private-link", Params: model.JSONText(`{"key":"private-params"}`)}
		if i%11 == 0 {
			n.SubscriptionID = &source.ID
			n.SubscriptionKey = fmt.Sprint(i)
		}
		nodes[i] = n
	}
	check(db.CreateInBatches(&nodes, 50).Error)
	body := listBody(t, (&App{db: db}).listUsers)
	for _, secret := range []string{"private-", "\"params\"", "\"inbounds\"", "\"link\""} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatal(secret)
		}
	}
	var result struct{ Users []userListItem }
	check(json.Unmarshal(body, &result))
	if len(result.Users) != 500 || !reflect.DeepEqual(result.Users[0].ServerNames, []string{"s1", "#99", "s3", "s2"}) {
		t.Fatal("invalid server order or user count")
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].SortOrder < nodes[j].SortOrder })
	for _, u := range result.Users {
		count := 0
		if u.ID == 1 {
			count = 2
		}
		groups := []string{}
		counts := map[string]int{}
		for i := range nodes {
			n := &nodes[i]
			if n.SubscriptionID != nil || n.HiddenBySubscriptionRule || !n.HasUser(u.ID) {
				continue
			}
			count++
			if !n.Enabled {
				continue
			}
			g := n.Group
			if g == "" {
				g = "未分组"
			}
			if counts[g] == 0 {
				groups = append(groups, g)
			}
			counts[g]++
		}
		sort.SliceStable(groups, func(i, j int) bool { return counts[groups[i]] > counts[groups[j]] })
		if count != u.NodeCount || !reflect.DeepEqual(groups, u.ExternalGroups) {
			t.Fatalf("user %d got %d %v want %d %v", u.ID, u.NodeCount, u.ExternalGroups, count, groups)
		}
	}
}
