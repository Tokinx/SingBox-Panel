package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"

	"github.com/tokinx/singbox-panel/internal/config"
	"github.com/tokinx/singbox-panel/internal/domain/clashrender"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func newClashTestApp(t *testing.T) (*App, string, model.User) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testDB(t)

	cfg := config.Default()
	cfg.JWTSecret = "test-jwt-signing-key-clash-api-0123456789abcdef"
	cfg.Subscription.PathPrefix = "/api/sub"
	app := NewApp(cfg, db)
	t.Cleanup(app.Close)

	admin := model.User{
		Email:    "admin",
		Role:     model.RoleAdmin,
		Enabled:  true,
		SubToken: "admin-sub-token",
	}
	mustCreate(t, db, &admin)

	srv := model.Server{
		Name:       "HK-Edge",
		Address:    "hk.example.com",
		AgentToken: "hk-agent-token",
		Region:     "HK",
	}
	mustCreate(t, db, &srv)

	ib := model.Inbound{
		ServerID:   srv.ID,
		Tag:        "vless-in",
		Type:       model.InboundVLESS,
		ListenPort: 443,
		Enabled:    true,
		Settings:   model.JSONText(`{"multi_user":true}`),
	}
	mustCreate(t, db, &ib)

	usNode := model.CustomNode{
		Name:     "US Node",
		Protocol: "ss",
		Address:  "us.example.com",
		Port:     8443,
		Enabled:  true,
		AllUsers: true,
		Params:   model.JSONText(`{"method":"aes-256-gcm","password":"pass"}`),
	}
	mustCreate(t, db, &usNode)

	subUser := model.User{
		Email:      "alice",
		Role:       model.RoleUser,
		Enabled:    true,
		ServerIDs:  []uint{srv.ID},
		SubToken:   "alice-sub-token",
		ProxyToken: "alice-proxy-token",
	}
	mustCreate(t, db, &subUser)

	token, err := app.auth.Issue(&admin, time.Hour)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return app, token, subUser
}

func doAuthJSON(t *testing.T, handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != "" {
		reader = bytes.NewReader([]byte(body))
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestClashProfilesCRUDAndValidation(t *testing.T) {
	app, token, _ := newClashTestApp(t)

	// Initially empty, returns default_template_yaml.
	rec := doAuthJSON(t, app.engine, http.MethodGet, "/api/admin/clash/profiles", token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Profiles            []ClashProfileDTO `json:"profiles"`
		DefaultTemplateYAML string            `json:"default_template_yaml"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listResp.Profiles) != 0 {
		t.Fatalf("expected empty profiles initially, got %d", len(listResp.Profiles))
	}
	if !strings.Contains(listResp.DefaultTemplateYAML, "<countries>") {
		t.Fatalf("expected default_template_yaml to contain <countries>")
	}

	// Reject empty name or invalid template YAML.
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/profiles", token, `{"name":"","template_yaml":"mixed-port: 7890"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty name, got %d", rec.Code)
	}
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/profiles", token, `{"name":"bad","template_yaml":"- just-a-list"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-object template YAML, got %d", rec.Code)
	}
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/profiles", token, `{"name":"bad-ovr","template_yaml":"mixed-port: 7890","override_yaml":"- not-an-object"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid override YAML, got %d", rec.Code)
	}

	// Create valid unified profile.
	createPayload := map[string]any{
		"name":         "主力分流",
		"remark":       "日常规则 + 自动国旗",
		"template_yaml": listResp.DefaultTemplateYAML,
		"options": map[string]any{
			"node_list":          false,
			"country_group_mode": "url-test",
			"auto_flag":          true,
			"ipv4_prefer":        true,
		},
		"routing": map[string]any{
			"rule_providers": []map[string]any{
				{
					"enabled":  true,
					"name":     "OpenAI",
					"behavior": "domain",
					"url":      "https://example.com/openai.yaml",
					"group":    "节点选择",
					"prepend":  true,
				},
			},
			"rules": []map[string]any{
				{
					"enabled": true,
					"value":   "DOMAIN-SUFFIX,custom.test,DIRECT",
					"prepend": false,
				},
			},
		},
		"override_yaml": "log-level: debug\n",
	}
	bodyBytes, _ := json.Marshal(createPayload)
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/profiles", token, string(bodyBytes))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created ClashProfileDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if created.ID == 0 || created.Name != "主力分流" || created.Remark != "日常规则 + 自动国旗" {
		t.Fatalf("unexpected created profile: %+v", created)
	}
	if !created.Options.AutoFlag || !created.Options.IPv4Prefer || created.Options.CountryGroupMode != "url-test" {
		t.Fatalf("unexpected options: %+v", created.Options)
	}
	if len(created.Routing.RuleProviders) != 1 || len(created.Routing.Rules) != 1 {
		t.Fatalf("unexpected routing: %+v", created.Routing)
	}

	// Get single profile.
	rec = doAuthJSON(t, app.engine, http.MethodGet, fmt.Sprintf("/api/admin/clash/profiles/%d", created.ID), token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fetched ClashProfileDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &fetched); err != nil {
		t.Fatalf("unmarshal fetched: %v", err)
	}
	if fetched.Name != "主力分流" || fetched.OverrideYAML != "log-level: debug\n" {
		t.Fatalf("unexpected fetched profile: %+v", fetched)
	}

	// Update profile.
	createPayload["name"] = "主力分流 v2"
	createPayload["override_yaml"] = "log-level: warning\n"
	bodyBytes, _ = json.Marshal(createPayload)
	rec = doAuthJSON(t, app.engine, http.MethodPut, fmt.Sprintf("/api/admin/clash/profiles/%d", created.ID), token, string(bodyBytes))
	if rec.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated ClashProfileDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("unmarshal updated: %v", err)
	}
	if updated.Name != "主力分流 v2" || updated.OverrideYAML != "log-level: warning\n" {
		t.Fatalf("unexpected updated profile: %+v", updated)
	}

	// Delete profile & verify 404 afterwards.
	rec = doAuthJSON(t, app.engine, http.MethodDelete, fmt.Sprintf("/api/admin/clash/profiles/%d", created.ID), token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doAuthJSON(t, app.engine, http.MethodGet, fmt.Sprintf("/api/admin/clash/profiles/%d", created.ID), token, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rec.Code)
	}
}

func TestClashPreviewAPI(t *testing.T) {
	app, token, subUser := newClashTestApp(t)

	// Preview with neither profile_id nor profile -> bare nodes output.
	rec := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, fmt.Sprintf(`{"user_id":%d}`, subUser.ID))
	if rec.Code != http.StatusOK {
		t.Fatalf("bare preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var bareResp clashPreviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &bareResp); err != nil {
		t.Fatalf("unmarshal bare preview: %v", err)
	}
	if bareResp.ProxyCount != 2 || strings.Contains(bareResp.YAML, "proxy-groups:") {
		t.Fatalf("expected 2 proxies and no proxy-groups in bare preview, got count=%d yaml=%s", bareResp.ProxyCount, bareResp.YAML)
	}

	// Draft preview with $patches / $select, auto_flag, and ipv4_prefer.
	draftPayload := map[string]any{
		"user_id": subUser.ID,
		"profile": map[string]any{
			"name":          "Draft",
			"template_yaml": clashrender.DefaultMetaTemplate(),
			"options": map[string]any{
				"node_list":          false,
				"country_group_mode": "select",
				"auto_flag":          true,
				"ipv4_prefer":        true,
			},
			"routing": map[string]any{
				"rule_providers": []any{},
				"rules": []map[string]any{
					{"enabled": true, "value": "DOMAIN-SUFFIX,preview.test,DIRECT", "prepend": true},
				},
			},
			"override_yaml": "$patches:\n" +
				"  - target: proxy-groups\n" +
				"    op: upsert\n" +
				"    position: start\n" +
				"    match:\n" +
				"      name: 美国优选\n" +
				"    value:\n" +
				"      name: 美国优选\n" +
				"      type: select\n" +
				"      proxies:\n" +
				"        $select:\n" +
				"          from: proxies\n" +
				"          field: name\n" +
				"          where:\n" +
				"            name:\n" +
				"              includes: US\n",
		},
	}
	draftBytes, _ := json.Marshal(draftPayload)
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, string(draftBytes))
	if rec.Code != http.StatusOK {
		t.Fatalf("draft preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var draftResp clashPreviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &draftResp); err != nil {
		t.Fatalf("unmarshal draft preview: %v", err)
	}
	if draftResp.ProxyCount != 2 || draftResp.CountryGroupCount != 2 {
		t.Fatalf("unexpected stats: %+v", draftResp)
	}
	if !strings.Contains(draftResp.YAML, "🇺🇸 US Node") || !strings.Contains(draftResp.YAML, "ip-version: ipv4-prefer") {
		t.Fatalf("expected auto_flag and ipv4_prefer in YAML:\n%s", draftResp.YAML)
	}
	if !strings.Contains(draftResp.YAML, "name: 美国优选") || !strings.Contains(draftResp.YAML, "DOMAIN-SUFFIX,preview.test,DIRECT") {
		t.Fatalf("expected $patches/$select group and custom rule in YAML:\n%s", draftResp.YAML)
	}

	// Draft node_list=true with routing/override returns warning.
	draftPayload["profile"].(map[string]any)["options"].(map[string]any)["node_list"] = true
	draftBytes, _ = json.Marshal(draftPayload)
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, string(draftBytes))
	if rec.Code != http.StatusOK {
		t.Fatalf("node_list preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var nodeListResp clashPreviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &nodeListResp); err != nil {
		t.Fatalf("unmarshal node_list preview: %v", err)
	}
	if len(nodeListResp.Warnings) == 0 {
		t.Fatalf("expected warning when node_list=true with routing and override")
	}

	// Render-time override syntax error returns 422.
	draftPayload["profile"].(map[string]any)["options"].(map[string]any)["node_list"] = false
	draftPayload["profile"].(map[string]any)["override_yaml"] = "- bad-top-level-list"
	draftBytes, _ = json.Marshal(draftPayload)
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, string(draftBytes))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for bad override YAML during preview, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Create a saved profile and preview by profile_id.
	createBytes, _ := json.Marshal(map[string]any{
		"name":          "SavedProfile",
		"template_yaml": clashrender.DefaultMetaTemplate(),
		"options": map[string]any{
			"node_list":          false,
			"country_group_mode": "off",
			"auto_flag":          true,
			"ipv4_prefer":        false,
		},
	})
	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/profiles", token, string(createBytes))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create saved profile status=%d body=%s", rec.Code, rec.Body.String())
	}
	var saved ClashProfileDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)

	rec = doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, fmt.Sprintf(`{"user_id":%d,"profile_id":%d}`, subUser.ID, saved.ID))
	if rec.Code != http.StatusOK {
		t.Fatalf("profile_id preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var savedPreview clashPreviewResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &savedPreview)
	if !strings.Contains(savedPreview.YAML, "🇺🇸 US Node") || strings.Contains(savedPreview.YAML, "name: 美国") {
		t.Fatalf("expected auto_flag=true and country_group_mode=off, got:\n%s", savedPreview.YAML)
	}
}

func TestSubscriptionClashProfilesAndFallbacks(t *testing.T) {
	app, token, subUser := newClashTestApp(t)

	// 1. Default ?target=clash without ?config= emits bare proxies: list.
	rec := httptest.NewRecorder()
	app.engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub/"+subUser.SubToken+"?target=clash", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("default clash status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "proxy-groups:") {
		t.Fatalf("expected bare proxies list without config param, got:\n%s", rec.Body.String())
	}
	var bareDoc map[string]any
	if err := yaml.Unmarshal(rec.Body.Bytes(), &bareDoc); err != nil {
		t.Fatalf("unmarshal bare YAML: %v", err)
	}
	if _, ok := bareDoc["proxies"]; !ok {
		t.Fatalf("expected proxies key in bare YAML")
	}

	// 2. Create a ClashProfile and fetch via ?target=clash&config=<id>.
	profilePayload, _ := json.Marshal(map[string]any{
		"name":          "主力配置",
		"template_yaml": clashrender.DefaultMetaTemplate(),
		"options": map[string]any{
			"node_list":          false,
			"country_group_mode": "select",
			"auto_flag":          true,
			"ipv4_prefer":        false,
		},
		"routing": map[string]any{
			"rule_providers": []any{},
			"rules": []map[string]any{
				{"enabled": true, "value": "DOMAIN-SUFFIX,profile.test,DIRECT", "prepend": true},
			},
		},
	})
	createRec := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/profiles", token, string(profilePayload))
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create profile status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var prof ClashProfileDTO
	_ = json.Unmarshal(createRec.Body.Bytes(), &prof)

	for _, qp := range []string{
		fmt.Sprintf("?target=clash&config=%d", prof.ID),
		fmt.Sprintf("?target=clash&profile=%d", prof.ID),
		fmt.Sprintf("?target=clash-meta&template=%d", prof.ID),
	} {
		rec = httptest.NewRecorder()
		app.engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub/"+subUser.SubToken+qp, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", qp, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "proxy-groups:") || !strings.Contains(rec.Body.String(), "DOMAIN-SUFFIX,profile.test,DIRECT") {
			t.Fatalf("%s expected full Clash profile output, got:\n%s", qp, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "🇺🇸 US Node") {
			t.Fatalf("%s expected auto-flagged node, got:\n%s", qp, rec.Body.String())
		}
	}

	// 3. ?target=clash&config=<id>&nodes=1 and ?target=clash-nodes force bare proxies.
	for _, qp := range []string{
		fmt.Sprintf("?target=clash&config=%d&nodes=1", prof.ID),
		fmt.Sprintf("?target=clash&config=%d&raw=1", prof.ID),
		"?target=clash-nodes",
	} {
		rec = httptest.NewRecorder()
		app.engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub/"+subUser.SubToken+qp, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d", qp, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "proxy-groups:") {
			t.Fatalf("%s expected bare proxies without proxy-groups, got:\n%s", qp, rec.Body.String())
		}
	}

	// 4. Non-existent ?config=9999 falls back cleanly to bare nodes.
	rec = httptest.NewRecorder()
	app.engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sub/"+subUser.SubToken+"?target=clash&config=9999", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("missing config fallback status=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "proxy-groups:") || !strings.Contains(rec.Body.String(), "proxies:") {
		t.Fatalf("expected missing config to fall back to bare proxies, got:\n%s", rec.Body.String())
	}
}

func TestMigrateClashProfilesFromV40(t *testing.T) {
	db := testDB(t)

	// Legacy v40 setup: 1 custom template + builtin override + clash_default_config.
	customTpl := model.ClashTemplate{
		Name:    "机场分流模板",
		Content: "mixed-port: 7891\nmode: Rule\nproxies: []\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - <all>\nrules:\n  - MATCH,Proxy\n",
		Remark:  "legacy custom",
	}
	mustCreate(t, db, &customTpl)

	unusedTpl := model.ClashTemplate{
		Name:    "极简模板",
		Content: "mixed-port: 7892\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
		Remark:  "second template",
	}
	mustCreate(t, db, &unusedTpl)

	defaultCfg := map[string]any{
		"template_mode": "custom",
		"template_id":   fmt.Sprintf("%d", customTpl.ID),
		"options": map[string]any{
			"node_list":          false,
			"country_group_mode": "url-test",
			"auto_flag":          true,
			"ipv4_prefer":        true,
		},
		"routing": map[string]any{
			"rule_providers": []any{},
			"rules": []map[string]any{
				{"enabled": true, "value": "DOMAIN-SUFFIX,migrated.test,DIRECT", "prepend": true},
			},
		},
		"override_yaml": "log-level: info\n",
	}
	rawDefault, _ := json.Marshal(defaultCfg)
	mustCreate(t, db, &model.Setting{Key: legacyClashDefaultConfigKey, Value: string(rawDefault)})

	if err := db.Transaction(func(tx *gorm.DB) error {
		return migrateClashProfiles(tx)
	}); err != nil {
		t.Fatalf("migrateClashProfiles: %v", err)
	}

	var migrated []model.ClashProfile
	if err := db.Order("id ASC").Find(&migrated).Error; err != nil {
		t.Fatalf("find migrated profiles: %v", err)
	}
	if len(migrated) != 2 {
		t.Fatalf("expected 2 migrated profiles, got %d", len(migrated))
	}

	first := clashProfileToDTO(migrated[0])
	if first.Name != "机场分流模板" || !strings.Contains(first.TemplateYAML, "mixed-port: 7891") || !first.Options.AutoFlag || len(first.Routing.Rules) != 1 {
		t.Fatalf("unexpected first migrated profile: %+v", first)
	}
	second := clashProfileToDTO(migrated[1])
	if second.Name != "极简模板" || !strings.Contains(second.TemplateYAML, "mixed-port: 7892") {
		t.Fatalf("unexpected second migrated profile: %+v", second)
	}

	// Empty v40 DB should leave clash_profiles empty.
	emptyDB := testDB(t)
	if err := emptyDB.Transaction(func(tx *gorm.DB) error {
		return migrateClashProfiles(tx)
	}); err != nil {
		t.Fatalf("migrateClashProfiles on empty db: %v", err)
	}
	var count int64
	if err := emptyDB.Model(&model.ClashProfile{}).Count(&count).Error; err != nil {
		t.Fatalf("count empty profiles: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected 0 profiles on fresh DB, got %d", count)
	}
}
