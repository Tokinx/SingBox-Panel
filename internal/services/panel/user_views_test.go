package panel

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func TestUserListViews(t *testing.T) {
	db := testDB(t)
	app := &App{db: db}
	counter := &listSQLCounter{Interface: db.Logger}
	db.Logger = counter
	get := func(view string, queries int) string {
		t.Helper()
		counter.queries = 0
		body := listBody(t, func(c *gin.Context) {
			c.Request = httptest.NewRequest("GET", "/users?view="+view, nil)
			app.listUsers(c)
		})
		if counter.queries != queries {
			t.Fatalf("%s: %d queries", view, counter.queries)
		}
		return string(body)
	}
	if got := get("picker", 1); got != `{"users":[]}` {
		t.Fatal(got)
	}
	if got := get("usage", 1); got != `{"usage":{}}` {
		t.Fatal(got)
	}
	seedListUsers(t, db, 2)
	if got := get("picker", 1); got != `{"users":[{"id":1,"email":"u1"},{"id":2,"email":"u2"}]}` {
		t.Fatal(got)
	}
	var response struct{ Users []map[string]any }
	if err := json.Unmarshal([]byte(get("summary", 6)), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Users) != 2 || response.Users[0]["traffic_upload_30d"] != nil || response.Users[0]["sub_fetches_24h"] != nil || response.Users[0]["server_names"] == nil {
		t.Fatal(response)
	}
	bucket := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	key := userBucketKey{ServerID: 1, InboundID: 1, UserID: 1, Bucket: bucket}
	for _, want := range []string{`{"usage":{"1":{"upload":3,"download":4}}}`, `{"usage":{"1":{"upload":6,"download":8}}}`} {
		if err := writeUserTrafficBuckets(db, map[userBucketKey]userBucketValue{key: {Upload: 3, Download: 4}}); err != nil {
			t.Fatal(err)
		}
		if got := get("usage", 1); got != want {
			t.Fatal(got)
		}
	}
	if err := json.Unmarshal([]byte(get("", 8)), &response); err != nil {
		t.Fatal(err)
	}
	if response.Users[0]["traffic_download_30d"] != float64(8) || response.Users[1]["sub_fetches_24h"] != float64(0) {
		t.Fatal(response)
	}
	if err := db.Delete(&model.User{}, 1).Error; err != nil {
		t.Fatal(err)
	}
	if got := get("usage", 1); got != `{"usage":{}}` {
		t.Fatal(got)
	}
}

func TestUsageRangeTruncatesInUTC(t *testing.T) {
	db := testDB(t)
	seedListUsers(t, db, 1)
	since := time.Date(2026, 1, 1, 8, 40, 0, 0, time.FixedZone("offset", 19800))
	boundary := time.Date(2026, 1, 1, 3, 0, 0, 0, time.UTC)
	for i := -1; i <= 1; i++ {
		if err := db.Create(&model.TrafficUserHourly{UserID: 1, Bucket: boundary.Add(time.Duration(i) * time.Hour), Upload: 1}).Error; err != nil {
			t.Fatal(err)
		}
	}
	totals, err := userTrafficTotalsSince(db, since)
	if err != nil || totals[1].Upload != 2 {
		t.Fatal(totals, err)
	}
}
