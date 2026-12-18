package panel

import (
	"context"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/model"
	"gorm.io/gorm/logger"
)

type syncStatements struct {
	logger.Interface
	total      int
	nodeWrites []string
}

func (s *syncStatements) Trace(_ context.Context, _ time.Time, sql func() (string, int64), _ error) {
	s.total++
	q, _ := sql()
	if strings.Contains(q, "`custom_nodes`") && !strings.HasPrefix(q, "SELECT") {
		s.nodeWrites = append(s.nodeWrites, q)
	}
}

func TestSubscriptionSyncOnlyWritesChangedConnections(t *testing.T) {
	db := testDB(t)
	src := model.CustomNodeSubscription{Name: "test", URL: "https://example.org/s", Enabled: true}
	mustCreate(t, db, &src)
	m := newCustomNodeSubscriptionManager(db)
	links := make([]string, 500)
	for i := range links {
		links[i] = fmt.Sprintf("trojan://demo@server%d.example.org:443#mock%d", i, i)
	}
	m.fetch = func(context.Context, *url.URL) ([]byte, error) { return []byte(strings.Join(links, "\n")), nil }
	var notified []uint
	m.onChanged = func(ids []uint) { notified = append(notified, ids...) }
	run := func() customNodeSubscriptionSyncResult {
		t.Helper()
		r, err := m.sync(context.Background(), src.ID)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(); r.Created != 500 {
		t.Fatal(r)
	}
	var target model.CustomNode
	if err := db.Where("name = ?", "mock42").First(&target).Error; err != nil {
		t.Fatal(err)
	}
	old := time.Unix(1, 0)
	if err := db.Model(&src).Updates(map[string]any{"last_sync_at": old, "last_success_at": old, "last_error": "old", "last_sync_status": model.SubscriptionSyncFailed, "node_count": 1}).Error; err != nil {
		t.Fatal(err)
	}
	counter := &syncStatements{Interface: db.Logger}
	db.Logger = counter
	for round := 0; round < 2; round++ {
		counter.total = 0
		r := run()
		if r.Updated != 0 || r.Total != 500 || len(counter.nodeWrites) != 0 || len(notified) != 0 || counter.total != 4 {
			t.Fatalf("repeat %+v SQL %d writes %d notified %v", r, counter.total, len(counter.nodeWrites), notified)
		}
		if err := db.First(&src, src.ID).Error; err != nil {
			t.Fatal(err)
		}
		if src.LastSyncAt == nil || src.LastSuccessAt == nil || !src.LastSyncAt.After(old) || !src.LastSuccessAt.After(old) || src.LastSyncStatus != model.SubscriptionSyncSuccess || src.LastError != "" || src.NodeCount != 500 {
			t.Fatal("source metadata was not refreshed")
		}
		old = *src.LastSyncAt
	}
	links[42] = strings.Replace(links[42], "demo@", "rotated@", 1)
	r := run()
	if r.Updated != 1 || len(counter.nodeWrites) != 1 || !reflect.DeepEqual(notified, []uint{target.ID}) {
		t.Fatalf("change %+v writes %d notified %v", r, len(counter.nodeWrites), notified)
	}
	for _, field := range []string{"name", "source_name", "sort_order", "group", "address", "enabled", "user_ids", "user_enabled"} {
		if strings.Contains(counter.nodeWrites[0], "`"+field+"`") {
			t.Fatalf("unexpected write of %s", field)
		}
	}
}

func TestSubscriptionSyncDisplayChangesAndFiltering(t *testing.T) {
	a := subscriptionReconcileProxy("source-a", "a.example.org")
	b := subscriptionReconcileProxy("source-b", "b.example.org")
	f := newSubscriptionReconcileFixture(t, a, b)
	rows := f.nodes(t)
	var changed []uint
	f.manager.onChanged = func(ids []uint) { changed = append(changed, ids...) }
	run := func() customNodeSubscriptionSyncResult {
		t.Helper()
		r, err := f.manager.sync(context.Background(), f.source.ID)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	f.body = subscriptionReconcileYAML(b, a)
	f.source.Group = "new group"
	f.source.NameRewriteRules = []model.NameRewriteRule{{Pattern: "source-", Replacement: "renamed-"}}
	if err := f.db.Save(&f.source).Error; err != nil {
		t.Fatal(err)
	}
	if r := run(); r.Updated != 2 || len(changed) != 0 {
		t.Fatalf("display %+v changed %v", r, changed)
	}
	if r := run(); r.Updated != 0 || len(changed) != 0 {
		t.Fatal(r)
	}
	mustCreate(t, f.db, &model.Server{FinalOutbound: routingNodeTag(rows[0].ID)})
	f.source.NameRewriteRules = []model.NameRewriteRule{{Action: nameRuleActionIncludeNode, Pattern: "no-match"}}
	if err := f.db.Save(&f.source).Error; err != nil {
		t.Fatal(err)
	}
	if r := run(); r.Retained != 1 || r.Updated != 1 || !reflect.DeepEqual(changed, []uint{rows[1].ID}) {
		t.Fatalf("filter %+v changed %v", r, changed)
	}
	changed = nil
	if r := run(); r.Retained != 1 || r.Updated != 0 || len(changed) != 0 {
		t.Fatal(r)
	}
	if err := f.db.Model(&rows[1]).Updates(map[string]any{"user_enabled": false, "enabled": false}).Error; err != nil {
		t.Fatal(err)
	}
	f.source.NameRewriteRules = nil
	if err := f.db.Save(&f.source).Error; err != nil {
		t.Fatal(err)
	}
	run()
	var disabled model.CustomNode
	if err := f.db.First(&disabled, rows[1].ID).Error; err != nil {
		t.Fatal(err)
	}
	if disabled.Enabled || disabled.UserEnabled || disabled.HiddenBySubscriptionRule || len(changed) != 0 {
		t.Fatalf("independent switch lost or notified %v", changed)
	}
}

func TestSubscriptionNewNodeUsesPreSyncVisibility(t *testing.T) {
	a := subscriptionReconcileProxy("source-a", "a.example.org")
	b := subscriptionReconcileProxy("source-b", "b.example.org")
	f := newSubscriptionReconcileFixture(t, a, b)
	rows := f.nodes(t)
	f.grantPartialAndOrder(t, rows[1])
	f.source.NameRewriteRules = []model.NameRewriteRule{{Action: nameRuleActionExcludeNode, Pattern: "source-a"}}
	if err := f.db.Save(&f.source).Error; err != nil {
		t.Fatal(err)
	}
	f.body = subscriptionReconcileYAML(a, b, subscriptionReconcileProxy("new", "new.example.org"))
	if _, err := f.manager.sync(context.Background(), f.source.ID); err != nil {
		t.Fatal(err)
	}
	var added model.CustomNode
	if err := f.db.Where("source_name = ?", "new").First(&added).Error; err != nil {
		t.Fatal(err)
	}
	if !added.HasUser(f.whole.ID) || added.HasUser(f.partial.ID) {
		t.Fatalf("unexpected grants %v", added.UserIDs)
	}
}
