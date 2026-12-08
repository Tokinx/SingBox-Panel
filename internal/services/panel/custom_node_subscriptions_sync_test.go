package panel

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/model"
)

// A burst of due sources must not fan out into one goroutine (and one SQLite
// write transaction) per source, and the scan must not return until the round
// is finished so the next tick cannot fetch the same sources again.
func TestCustomNodeSubscriptionSyncDueIsBounded(t *testing.T) {
	db := testDB(t)
	const total = 12
	for i := 0; i < total; i++ {
		src := model.CustomNodeSubscription{
			Name: fmt.Sprintf("s%d", i), URL: "https://example.com/sub",
			Enabled: true, AutoUpdate: true, UpdateIntervalMinutes: 60,
		}
		if err := db.Create(&src).Error; err != nil {
			t.Fatal(err)
		}
	}
	m := newCustomNodeSubscriptionManager(db)
	var inFlight, peak int32
	var mu sync.Mutex
	seen := map[uint]int{}
	m.syncSource = func(ctx context.Context, id uint) error {
		n := atomic.AddInt32(&inFlight, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		mu.Lock()
		seen[id]++
		mu.Unlock()
		return nil
	}

	m.syncDue(context.Background())

	if got := atomic.LoadInt32(&inFlight); got != 0 {
		t.Fatalf("syncDue returned with %d syncs still running", got)
	}
	if p := atomic.LoadInt32(&peak); p > customNodeSubscriptionSyncWorkers {
		t.Fatalf("peak concurrency = %d, want <= %d", p, customNodeSubscriptionSyncWorkers)
	}
	if len(seen) != total {
		t.Fatalf("synced %d sources, want %d", len(seen), total)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("source %d synced %d times", id, n)
		}
	}
}

func TestCustomNodeSubscriptionSyncDueSkipsDisabledSources(t *testing.T) {
	db := testDB(t)
	overdue := time.Now().Add(-2 * time.Hour)
	disabledNeverSynced := model.CustomNodeSubscription{
		Name: "disabled-never", URL: "https://example.com/disabled-never",
		AutoUpdate: true, UpdateIntervalMinutes: 60,
		LastSyncStatus: model.SubscriptionSyncFailed, LastError: "old error",
	}
	if err := db.Create(&disabledNeverSynced).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&disabledNeverSynced).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}

	disabledOverdue := model.CustomNodeSubscription{
		Name: "disabled-overdue", URL: "https://example.com/disabled-overdue",
		AutoUpdate: true, UpdateIntervalMinutes: 60,
		LastSyncAt: &overdue, LastSyncStatus: model.SubscriptionSyncSuccess,
	}
	if err := db.Create(&disabledOverdue).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&disabledOverdue).Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}

	enabledDue := model.CustomNodeSubscription{
		Name: "enabled-due", URL: "https://example.com/enabled-due",
		Enabled: true, AutoUpdate: true, UpdateIntervalMinutes: 60,
		LastSyncAt: &overdue,
	}
	if err := db.Create(&enabledDue).Error; err != nil {
		t.Fatal(err)
	}

	m := newCustomNodeSubscriptionManager(db)
	var mu sync.Mutex
	var fetched []string
	m.fetch = func(_ context.Context, u *url.URL) ([]byte, error) {
		mu.Lock()
		fetched = append(fetched, u.String())
		mu.Unlock()
		return []byte("trojan://secret@example.com:443#HK"), nil
	}

	m.syncDue(context.Background())

	if len(fetched) != 1 || fetched[0] != enabledDue.URL {
		t.Fatalf("fetched = %v, want only [%s]", fetched, enabledDue.URL)
	}

	var gotNever, gotOverdue, gotEnabled model.CustomNodeSubscription
	if err := db.First(&gotNever, disabledNeverSynced.ID).Error; err != nil {
		t.Fatal(err)
	}
	if gotNever.LastSyncAt != nil || gotNever.LastSyncStatus != model.SubscriptionSyncFailed || gotNever.LastError != "old error" {
		t.Fatalf("disabled-never mutated: %+v", gotNever)
	}
	if err := db.First(&gotOverdue, disabledOverdue.ID).Error; err != nil {
		t.Fatal(err)
	}
	if gotOverdue.LastSyncAt == nil || !gotOverdue.LastSyncAt.Equal(overdue) || gotOverdue.LastSyncStatus != model.SubscriptionSyncSuccess || gotOverdue.LastError != "" {
		t.Fatalf("disabled-overdue mutated: %+v", gotOverdue)
	}
	if err := db.First(&gotEnabled, enabledDue.ID).Error; err != nil {
		t.Fatal(err)
	}
	if gotEnabled.LastSyncStatus != model.SubscriptionSyncSuccess || gotEnabled.NodeCount != 1 {
		t.Fatalf("enabled-due did not sync: %+v", gotEnabled)
	}
}

func TestCustomNodeSubscriptionAutoSyncRechecksEnabledAndAutoUpdateUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name       string
		enabled    bool
		autoUpdate bool
	}{
		{name: "disabled", enabled: false, autoUpdate: true},
		{name: "auto_update_off", enabled: true, autoUpdate: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := testDB(t)
			src := model.CustomNodeSubscription{
				Name: tc.name, URL: "https://example.com/" + tc.name,
				Enabled: true, AutoUpdate: true, UpdateIntervalMinutes: 60,
				LastSyncStatus: model.SubscriptionSyncFailed, LastError: "keep",
			}
			if err := db.Create(&src).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Model(&src).Updates(map[string]any{
				"enabled": tc.enabled, "auto_update": tc.autoUpdate,
			}).Error; err != nil {
				t.Fatal(err)
			}

			m := newCustomNodeSubscriptionManager(db)
			called := false
			m.fetch = func(_ context.Context, _ *url.URL) ([]byte, error) {
				called = true
				return []byte("trojan://secret@example.com:443#HK"), nil
			}

			res, err := m.syncWithOptions(context.Background(), src.ID, true)
			if err != nil {
				t.Fatalf("syncWithOptions(autoOnly=true) err = %v", err)
			}
			if called {
				t.Fatal("fetch should not be called when autoOnly guard skips sync")
			}
			if res != (customNodeSubscriptionSyncResult{}) {
				t.Fatalf("unexpected non-zero result: %+v", res)
			}

			var saved model.CustomNodeSubscription
			if err := db.First(&saved, src.ID).Error; err != nil {
				t.Fatal(err)
			}
			if saved.LastSyncAt != nil || saved.LastSyncStatus != model.SubscriptionSyncFailed || saved.LastError != "keep" {
				t.Fatalf("source status mutated: %+v", saved)
			}
		})
	}
}
