package panel

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"gorm.io/gorm"
)

func seedSummary(t *testing.T) *App {
	db := testDB(t)
	for i := 1; i <= 50; i++ {
		name := fmt.Sprintf("node-%d", i)
		s := model.Server{Name: name, AgentToken: name, Address: name + ".example.org", ExpiresOn: "2028-02-29", TrafficUploadRate: 100}
		for j := 0; j < 10; j++ {
			s.Inbounds = append(s.Inbounds, model.Inbound{Tag: fmt.Sprint(j), Type: "vless", Settings: model.JSONText(`{"test":true}`)})
		}
		if err := db.Create(&s).Error; err != nil {
			t.Fatal(err)
		}
	}
	seedListUsers(t, db, 3)
	if err := db.Model(&model.User{}).Where("id <= 2").Update("role", model.RoleUser).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.User{}).Where("id = 3").Update("role", model.RoleAdmin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Setting{Key: serverOrderSettingKey, Value: "[2,1]"}).Error; err != nil {
		t.Fatal(err)
	}
	return &App{db: db, hub: NewHub(db), host: &hostStats{}, startedAt: time.Now()}
}

func TestServersSummaryBudget(t *testing.T) {
	a := seedSummary(t)
	counter := &listSQLCounter{Interface: a.db.Logger}
	a.db = a.db.Session(&gorm.Session{Logger: counter})
	for _, q := range []string{"", "?view=summary"} {
		counter.queries = 0
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/api/admin/servers"+q, nil)
		a.listServers(c)
		t.Logf("%s SQL=%d bytes=%d", q, counter.queries, w.Body.Len())
		var out struct {
			Servers []map[string]any
			Users   int `json:"users_total"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Servers) != 50 || out.Servers[0]["id"] != float64(2) {
			t.Fatal(w.Code, w.Body.String()[:min(w.Body.Len(), 500)])
		}
		if q == "" {
			overview := listBody(t, a.adminOverview)
			t.Logf("servers + overview SQL=%d bytes=%d", counter.queries, w.Body.Len()+len(overview))
			if len(out.Servers[0]["inbounds"].([]any)) != 10 {
				t.Fatal("missing inbounds")
			}
			continue
		}
		if counter.queries != 3 || w.Body.Len() > 30000 || len(out.Servers[0]) != 27 || out.Servers[0]["traffic_mode"] != "both" || out.Servers[0]["traffic_quota"] != float64(0) || out.Servers[0]["expires_on"] != "2028-02-29" || out.Users != 2 || out.Servers[0]["traffic_upload_rate"] != float64(0) {
			t.Fatal(out.Users, out.Servers[0])
		}
	}
}
