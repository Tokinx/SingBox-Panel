package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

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

func parseYAMLDoc(t *testing.T, raw string) map[string]any {
	t.Helper()
	var doc any
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("unmarshal YAML: %v\n%s", err, raw)
	}
	norm, ok := clashrender.NormalizeValue(doc).(map[string]any)
	if !ok {
		t.Fatalf("expected top-level YAML object, got %T", doc)
	}
	return norm
}

func TestClashTemplateCRUDAndBuiltinOverrideReset(t *testing.T) {
	app, token, subUser := newClashTestApp(t)

	// Requires admin auth.
	unauth := doAuthJSON(t, app.engine, http.MethodGet, "/api/admin/clash/templates", "", "")
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauth.Code)
	}
	userToken, err := app.auth.Issue(&subUser, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	nonAdmin := doAuthJSON(t, app.engine, http.MethodGet, "/api/admin/clash/templates", userToken, "")
	if nonAdmin.Code != http.StatusForbidden {
		t.Fatalf("non-admin status = %d, want 403", nonAdmin.Code)
	}

	// Initial GET templates returns unmodified meta-default and empty custom slice.
	rec := doAuthJSON(t, app.engine, http.MethodGet, "/api/admin/clash/templates", token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET templates status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listRes struct {
		Builtin []ClashBuiltinTemplate `json:"builtin"`
		Custom  []model.ClashTemplate  `json:"custom"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatal(err)
	}
	if len(listRes.Builtin) != 1 || listRes.Builtin[0].ID != "meta-default" || listRes.Builtin[0].IsModified || listRes.Builtin[0].Content != clashrender.DefaultMetaTemplate() {
		t.Fatalf("unexpected builtin list: %+v", listRes.Builtin)
	}
	if listRes.Custom == nil || len(listRes.Custom) != 0 {
		t.Fatalf("expected empty non-nil custom slice, got %#v", listRes.Custom)
	}

	// Update builtin meta-default rejects non-object YAML.
	badBuiltin := doAuthJSON(t, app.engine, http.MethodPut, "/api/admin/clash/templates/meta-default", token, `{"content":"- just\n- a list\n"}`)
	if badBuiltin.Code != http.StatusBadRequest {
		t.Fatalf("invalid builtin YAML status=%d, want 400", badBuiltin.Code)
	}

	// Update builtin meta-default override.
	overrideTemplate := "mixed-port: 7899\nmode: Rule\nproxies: []\nproxy-groups:\n  - name: 自定义选择\n    type: select\n    proxies:\n      - <all>\n      - DIRECT\nrules:\n  - MATCH,自定义选择\n"
	putBuiltinBody, _ := json.Marshal(map[string]string{"content": overrideTemplate})
	putBuiltin := doAuthJSON(t, app.engine, http.MethodPut, "/api/admin/clash/templates/meta-default", token, string(putBuiltinBody))
	if putBuiltin.Code != http.StatusOK {
		t.Fatalf("PUT builtin status=%d body=%s", putBuiltin.Code, putBuiltin.Body.String())
	}
	var updatedBuiltin ClashBuiltinTemplate
	if err := json.Unmarshal(putBuiltin.Body.Bytes(), &updatedBuiltin); err != nil {
		t.Fatal(err)
	}
	if !updatedBuiltin.IsModified || updatedBuiltin.Content != overrideTemplate {
		t.Fatalf("unexpected updated builtin: %+v", updatedBuiltin)
	}

	// Deleting builtin is rejected with 400.
	delBuiltin := doAuthJSON(t, app.engine, http.MethodDelete, "/api/admin/clash/templates/meta-default", token, "")
	if delBuiltin.Code != http.StatusBadRequest {
		t.Fatalf("DELETE builtin status=%d, want 400", delBuiltin.Code)
	}

	// Resetting builtin removes override and restores factory template.
	resetBuiltin := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/templates/meta-default/reset", token, "")
	if resetBuiltin.Code != http.StatusOK {
		t.Fatalf("RESET builtin status=%d body=%s", resetBuiltin.Code, resetBuiltin.Body.String())
	}
	var resetRes ClashBuiltinTemplate
	if err := json.Unmarshal(resetBuiltin.Body.Bytes(), &resetRes); err != nil {
		t.Fatal(err)
	}
	if resetRes.IsModified || resetRes.Content != clashrender.DefaultMetaTemplate() {
		t.Fatalf("unexpected reset builtin: %+v", resetRes)
	}

	// Create custom template validates name & YAML top-level object.
	if r := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/templates", token, `{"name":"  ","content":"mixed-port: 7890"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("empty name status=%d, want 400", r.Code)
	}
	if r := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/templates", token, `{"name":"bad","content":"just-a-string"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("scalar YAML status=%d, want 400", r.Code)
	}

	customYAML := "mixed-port: 7891\nmode: Rule\nproxies: []\nproxy-groups:\n  - name: MyProxy\n    type: select\n    proxies:\n      - <countries>\n      - <all>\n      - DIRECT\nrules:\n  - MATCH,MyProxy\n"
	createBody, _ := json.Marshal(map[string]string{
		"name":    "Custom Profile",
		"content": customYAML,
		"remark":  "personal rules",
	})
	createdRec := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/templates", token, string(createBody))
	if createdRec.Code != http.StatusCreated {
		t.Fatalf("POST custom template status=%d body=%s", createdRec.Code, createdRec.Body.String())
	}
	var createdTpl model.ClashTemplate
	if err := json.Unmarshal(createdRec.Body.Bytes(), &createdTpl); err != nil {
		t.Fatal(err)
	}
	if createdTpl.ID == 0 || createdTpl.Name != "Custom Profile" || createdTpl.Remark != "personal rules" {
		t.Fatalf("unexpected created template: %+v", createdTpl)
	}

	// Resetting a custom template ID is rejected with 400.
	if r := doAuthJSON(t, app.engine, http.MethodPost, fmt.Sprintf("/api/admin/clash/templates/%d/reset", createdTpl.ID), token, ""); r.Code != http.StatusBadRequest {
		t.Fatalf("reset custom template status=%d, want 400", r.Code)
	}

	// Update custom template.
	updateYAML := strings.ReplaceAll(customYAML, "7891", "7892")
	updateBody, _ := json.Marshal(map[string]string{
		"name":    "Custom Profile v2",
		"content": updateYAML,
		"remark":  "updated",
	})
	updatedRec := doAuthJSON(t, app.engine, http.MethodPut, fmt.Sprintf("/api/admin/clash/templates/%d", createdTpl.ID), token, string(updateBody))
	if updatedRec.Code != http.StatusOK {
		t.Fatalf("PUT custom template status=%d body=%s", updatedRec.Code, updatedRec.Body.String())
	}
	var updatedTpl model.ClashTemplate
	if err := json.Unmarshal(updatedRec.Body.Bytes(), &updatedTpl); err != nil {
		t.Fatal(err)
	}
	if updatedTpl.Name != "Custom Profile v2" || !strings.Contains(updatedTpl.Content, "7892") {
		t.Fatalf("unexpected updated template: %+v", updatedTpl)
	}

	// Delete custom template.
	delRec := doAuthJSON(t, app.engine, http.MethodDelete, fmt.Sprintf("/api/admin/clash/templates/%d", createdTpl.ID), token, "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE custom template status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	if r := doAuthJSON(t, app.engine, http.MethodDelete, fmt.Sprintf("/api/admin/clash/templates/%d", createdTpl.ID), token, ""); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing template status=%d, want 404", r.Code)
	}
}

func TestClashDefaultAndUserConfigEndpoints(t *testing.T) {
	app, token, subUser := newClashTestApp(t)

	// Default config when unset.
	getDef := doAuthJSON(t, app.engine, http.MethodGet, "/api/admin/clash/default-config", token, "")
	if getDef.Code != http.StatusOK {
		t.Fatalf("GET default-config status=%d body=%s", getDef.Code, getDef.Body.String())
	}
	var defCfg ClashConfig
	if err := json.Unmarshal(getDef.Body.Bytes(), &defCfg); err != nil {
		t.Fatal(err)
	}
	if defCfg.TemplateMode != "builtin" || defCfg.TemplateID != "meta-default" ||
		defCfg.Options.CountryGroupMode != "select" || defCfg.Options.NodeList ||
		defCfg.Options.AutoFlag || defCfg.Options.IPv4Prefer ||
		defCfg.Routing.RuleProviders == nil || defCfg.Routing.Rules == nil {
		t.Fatalf("unexpected initial default config: %+v", defCfg)
	}

	// Reject invalid default config (invalid country_group_mode / non-existent custom template).
	if r := doAuthJSON(t, app.engine, http.MethodPut, "/api/admin/clash/default-config", token, `{"options":{"country_group_mode":"bogus"}}`); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid country_group_mode status=%d, want 400", r.Code)
	}
	if r := doAuthJSON(t, app.engine, http.MethodPut, "/api/admin/clash/default-config", token, `{"template_mode":"custom","template_id":"9999"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("missing custom template status=%d, want 400", r.Code)
	}

	// Save global default config.
	putDefPayload := `{
		"template_mode": "builtin",
		"template_id": "meta-default",
		"options": {
			"node_list": false,
			"country_group_mode": "url-test",
			"auto_flag": true,
			"ipv4_prefer": true
		},
		"routing": {
			"rule_providers": [
				{ "name": "openai", "behavior": "domain", "url": "https://example.com/openai.yaml", "group": "节点选择", "prepend": true }
			],
			"rules": [
				{ "enabled": true, "value": "DOMAIN-SUFFIX,claude.ai,节点选择", "prepend": true }
			]
		},
		"override_yaml": "log-level: debug"
	}`
	putDef := doAuthJSON(t, app.engine, http.MethodPut, "/api/admin/clash/default-config", token, putDefPayload)
	if putDef.Code != http.StatusOK {
		t.Fatalf("PUT default-config status=%d body=%s", putDef.Code, putDef.Body.String())
	}
	if err := json.Unmarshal(putDef.Body.Bytes(), &defCfg); err != nil {
		t.Fatal(err)
	}
	if len(defCfg.Routing.RuleProviders) != 1 || !defCfg.Routing.RuleProviders[0].IsEnabled() {
		t.Fatalf("expected normalized rule provider: %+v", defCfg.Routing.RuleProviders)
	}

	// User clash config defaults to inherit, effective == global default.
	userPath := fmt.Sprintf("/api/admin/users/%d/clash-config", subUser.ID)
	getUser := doAuthJSON(t, app.engine, http.MethodGet, userPath, token, "")
	if getUser.Code != http.StatusOK {
		t.Fatalf("GET user clash-config status=%d body=%s", getUser.Code, getUser.Body.String())
	}
	var userCfgRes UserClashConfigResponse
	if err := json.Unmarshal(getUser.Body.Bytes(), &userCfgRes); err != nil {
		t.Fatal(err)
	}
	if userCfgRes.Mode != "inherit" || userCfgRes.Effective.Options.CountryGroupMode != "url-test" || !userCfgRes.Effective.Options.AutoFlag {
		t.Fatalf("unexpected inherited user config: %+v", userCfgRes)
	}

	// Save custom user clash config.
	putUserPayload := `{
		"mode": "custom",
		"config": {
			"template_mode": "builtin",
			"template_id": "meta-default",
			"options": {
				"node_list": false,
				"country_group_mode": "off",
				"auto_flag": false,
				"ipv4_prefer": false
			},
			"routing": {
				"rule_providers": [],
				"rules": [
					{ "enabled": true, "value": "DOMAIN,custom.example.com,DIRECT", "prepend": true }
				]
			},
			"override_yaml": "mixed-port: 7895"
		}
	}`
	putUser := doAuthJSON(t, app.engine, http.MethodPut, userPath, token, putUserPayload)
	if putUser.Code != http.StatusOK {
		t.Fatalf("PUT user clash-config status=%d body=%s", putUser.Code, putUser.Body.String())
	}
	if err := json.Unmarshal(putUser.Body.Bytes(), &userCfgRes); err != nil {
		t.Fatal(err)
	}
	if userCfgRes.Mode != "custom" || userCfgRes.Effective.Options.CountryGroupMode != "off" || userCfgRes.Effective.OverrideYAML != "mixed-port: 7895" {
		t.Fatalf("unexpected custom user config: %+v", userCfgRes)
	}

	// Switch back to inherit -> effective switches back to global default.
	putInherit := doAuthJSON(t, app.engine, http.MethodPut, userPath, token, `{"mode":"inherit","config":{}}`)
	if putInherit.Code != http.StatusOK {
		t.Fatalf("PUT user inherit status=%d body=%s", putInherit.Code, putInherit.Body.String())
	}
	if err := json.Unmarshal(putInherit.Body.Bytes(), &userCfgRes); err != nil {
		t.Fatal(err)
	}
	if userCfgRes.Mode != "inherit" || userCfgRes.Effective.Options.CountryGroupMode != "url-test" {
		t.Fatalf("unexpected reverted inherit config: %+v", userCfgRes)
	}
}

func TestClashPreviewAPIWithPatchesSelectAndWarnings(t *testing.T) {
	app, token, subUser := newClashTestApp(t)

	// 400 on missing user_id or invalid config.
	if r := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, `{}`); r.Code != http.StatusBadRequest {
		t.Fatalf("missing user_id status=%d, want 400", r.Code)
	}
	badCfgBody := fmt.Sprintf(`{"user_id":%d,"config":{"mode":"custom","config":{"options":{"country_group_mode":"invalid"}}}}`, subUser.ID)
	if r := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, badCfgBody); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid config status=%d, want 400", r.Code)
	}

	// 404 on unknown user_id.
	if r := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, `{"user_id":99999}`); r.Code != http.StatusNotFound {
		t.Fatalf("unknown user status=%d, want 404", r.Code)
	}

	// 422 on YAML/override render error.
	badOverrideBody := fmt.Sprintf(`{"user_id":%d,"config":{"mode":"custom","config":{"override_yaml":"$patches:\n  - op: invalid-op\n    path: proxy-groups"}}}`, subUser.ID)
	if r := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, badOverrideBody); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid $patches op status=%d body=%s, want 422", r.Code, r.Body.String())
	}

	// Valid preview with $patches + $select + auto_flag + ipv4_prefer.
	overrideYAML := `
$patches:
  - target: proxy-groups
    op: upsert
    position: start
    match:
      name: AI
    value:
      name: AI
      type: select
      proxies:
        $select:
          from: proxies
          field: name
          where:
            name:
              includes: US
`
	previewReq := map[string]any{
		"user_id": subUser.ID,
		"config": map[string]any{
			"mode": "custom",
			"config": map[string]any{
				"template_mode": "builtin",
				"template_id":   "meta-default",
				"options": map[string]any{
					"node_list":          false,
					"country_group_mode": "select",
					"auto_flag":          true,
					"ipv4_prefer":        true,
				},
				"routing": map[string]any{
					"rule_providers": []any{},
					"rules": []any{
						map[string]any{"enabled": true, "value": "DOMAIN-SUFFIX,openai.com,AI", "prepend": true},
					},
				},
				"override_yaml": overrideYAML,
			},
		},
	}
	payload, _ := json.Marshal(previewReq)
	rec := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, string(payload))
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var res clashPreviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.ProxyCount != 2 || res.CountryGroupCount != 2 || len(res.Warnings) != 0 {
		t.Fatalf("unexpected preview stats/warnings: proxy=%d country=%d warnings=%v", res.ProxyCount, res.CountryGroupCount, res.Warnings)
	}
	doc := parseYAMLDoc(t, res.YAML)
	proxies := doc["proxies"].([]any)
	firstProxy := proxies[0].(map[string]any)
	if firstProxy["ip-version"] != "ipv4-prefer" {
		t.Fatalf("expected ip-version=ipv4-prefer, got %#v", firstProxy)
	}
	groups := doc["proxy-groups"].([]any)
	aiGroup := groups[0].(map[string]any)
	if aiGroup["name"] != "AI" {
		t.Fatalf("expected prepended AI group, got %#v", aiGroup)
	}
	members := aiGroup["proxies"].([]any)
	if len(members) != 1 || !strings.Contains(fmt.Sprint(members[0]), "US Node") {
		t.Fatalf("expected US Node selected into AI via $patches+$select, got %#v", members)
	}

	// Preview with node_list: true and routing/override produces warnings.
	nodeListReq := map[string]any{
		"user_id": subUser.ID,
		"config": map[string]any{
			"mode": "custom",
			"config": map[string]any{
				"options": map[string]any{"node_list": true},
				"routing": map[string]any{
					"rules": []any{map[string]any{"enabled": true, "value": "DOMAIN,a.com,DIRECT"}},
				},
				"override_yaml": "mixed-port: 7890",
			},
		},
	}
	nodeListPayload, _ := json.Marshal(nodeListReq)
	nodeListRec := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/preview", token, string(nodeListPayload))
	if nodeListRec.Code != http.StatusOK {
		t.Fatalf("node_list preview status=%d body=%s", nodeListRec.Code, nodeListRec.Body.String())
	}
	var nodeListRes clashPreviewResponse
	if err := json.Unmarshal(nodeListRec.Body.Bytes(), &nodeListRes); err != nil {
		t.Fatal(err)
	}
	if len(nodeListRes.Warnings) != 1 || nodeListRes.ProxyCount != 2 {
		t.Fatalf("expected node_list warning and 2 proxies, got %+v", nodeListRes)
	}
	nodeListDoc := parseYAMLDoc(t, nodeListRes.YAML)
	if _, hasGroups := nodeListDoc["proxy-groups"]; hasGroups {
		t.Fatalf("node_list preview must omit proxy-groups:\n%s", nodeListRes.YAML)
	}
}

func TestLiveClashSubscriptionRenderingModesAndFallbacks(t *testing.T) {
	app, token, subUser := newClashTestApp(t)

	// Create a custom template.
	customTemplateYAML := "mixed-port: 7899\nmode: Rule\nproxies: []\nproxy-groups:\n  - name: CustomMain\n    type: select\n    proxies:\n      - <all>\n      - DIRECT\nrules:\n  - MATCH,CustomMain\n"
	createBody, _ := json.Marshal(map[string]string{
		"name":    "Sub Custom",
		"content": customTemplateYAML,
	})
	tplRec := doAuthJSON(t, app.engine, http.MethodPost, "/api/admin/clash/templates", token, string(createBody))
	if tplRec.Code != http.StatusCreated {
		t.Fatalf("create template status=%d body=%s", tplRec.Code, tplRec.Body.String())
	}
	var tpl model.ClashTemplate
	if err := json.Unmarshal(tplRec.Body.Bytes(), &tpl); err != nil {
		t.Fatal(err)
	}

	// Default subscription for ?target=clash / clash-meta / clashmeta renders full profile.
	for _, target := range []string{"clash", "clash-meta", "clashmeta"} {
		rec := doAuthJSON(t, app.engine, http.MethodGet, "/api/sub/"+subUser.SubToken+"?target="+target, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("target=%s status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("target=%s Cache-Control = %q, want no-store", target, got)
		}
		if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "text/yaml") {
			t.Fatalf("target=%s Content-Type = %q", target, got)
		}
		doc := parseYAMLDoc(t, rec.Body.String())
		if _, ok := doc["proxy-groups"]; !ok {
			t.Fatalf("target=%s expected full profile with proxy-groups:\n%s", target, rec.Body.String())
		}
		if _, ok := doc["rules"]; !ok {
			t.Fatalf("target=%s expected full profile with rules:\n%s", target, rec.Body.String())
		}
	}

	// &template=<custom_id> query override selects the custom template.
	tplOverrideRec := doAuthJSON(t, app.engine, http.MethodGet, fmt.Sprintf("/api/sub/%s?target=clash&template=%d", subUser.SubToken, tpl.ID), "", "")
	if tplOverrideRec.Code != http.StatusOK {
		t.Fatalf("template override status=%d body=%s", tplOverrideRec.Code, tplOverrideRec.Body.String())
	}
	tplOverrideDoc := parseYAMLDoc(t, tplOverrideRec.Body.String())
	if fmt.Sprint(tplOverrideDoc["mixed-port"]) != "7899" {
		t.Fatalf("expected custom template mixed-port=7899, got %v", tplOverrideDoc["mixed-port"])
	}

	// Assign custom template to user, then delete it -> live subscription gracefully falls back to meta-default.
	userCfgBody, _ := json.Marshal(map[string]any{
		"mode": "custom",
		"config": map[string]any{
			"template_mode": "custom",
			"template_id":   fmt.Sprintf("%d", tpl.ID),
			"options": map[string]any{
				"country_group_mode": "select",
			},
			"routing": map[string]any{
				"rules": []any{
					map[string]any{"enabled": true, "value": "DOMAIN,keep-me.example.com,DIRECT", "prepend": true},
				},
			},
		},
	})
	if r := doAuthJSON(t, app.engine, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/clash-config", subUser.ID), token, string(userCfgBody)); r.Code != http.StatusOK {
		t.Fatalf("save user custom config status=%d body=%s", r.Code, r.Body.String())
	}
	if r := doAuthJSON(t, app.engine, http.MethodDelete, fmt.Sprintf("/api/admin/clash/templates/%d", tpl.ID), token, ""); r.Code != http.StatusOK {
		t.Fatalf("delete custom template status=%d body=%s", r.Code, r.Body.String())
	}

	fallbackRec := doAuthJSON(t, app.engine, http.MethodGet, "/api/sub/"+subUser.SubToken+"?target=clash", "", "")
	if fallbackRec.Code != http.StatusOK {
		t.Fatalf("deleted template fallback status=%d body=%s", fallbackRec.Code, fallbackRec.Body.String())
	}
	fallbackDoc := parseYAMLDoc(t, fallbackRec.Body.String())
	if fmt.Sprint(fallbackDoc["mixed-port"]) != "7890" {
		t.Fatalf("expected fallback to meta-default mixed-port=7890, got %v", fallbackDoc["mixed-port"])
	}
	if !strings.Contains(fallbackRec.Body.String(), "DOMAIN,keep-me.example.com,DIRECT") {
		t.Fatalf("expected user routing rule preserved on fallback:\n%s", fallbackRec.Body.String())
	}

	// ?target=clash-nodes, ?target=clash&nodes=1, ?target=clash&raw=1 always emit bare proxies: YAML.
	for _, query := range []string{"target=clash-nodes", "target=clash&nodes=1", "target=clash&raw=1"} {
		rec := doAuthJSON(t, app.engine, http.MethodGet, "/api/sub/"+subUser.SubToken+"?"+query, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", query, rec.Code, rec.Body.String())
		}
		doc := parseYAMLDoc(t, rec.Body.String())
		if _, hasProxies := doc["proxies"]; !hasProxies {
			t.Fatalf("%s missing proxies:\n%s", query, rec.Body.String())
		}
		if _, hasGroups := doc["proxy-groups"]; hasGroups {
			t.Fatalf("%s must emit bare proxies only:\n%s", query, rec.Body.String())
		}
		if _, hasRules := doc["rules"]; hasRules {
			t.Fatalf("%s must emit bare proxies only:\n%s", query, rec.Body.String())
		}
	}

	// User config with node_list=true emits bare proxies: YAML on ?target=clash.
	nodeListBody, _ := json.Marshal(map[string]any{
		"mode": "custom",
		"config": map[string]any{
			"options": map[string]any{"node_list": true},
		},
	})
	if r := doAuthJSON(t, app.engine, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/clash-config", subUser.ID), token, string(nodeListBody)); r.Code != http.StatusOK {
		t.Fatalf("save node_list config status=%d body=%s", r.Code, r.Body.String())
	}
	nlRec := doAuthJSON(t, app.engine, http.MethodGet, "/api/sub/"+subUser.SubToken+"?target=clash", "", "")
	if nlRec.Code != http.StatusOK {
		t.Fatalf("node_list sub status=%d body=%s", nlRec.Code, nlRec.Body.String())
	}
	nlDoc := parseYAMLDoc(t, nlRec.Body.String())
	if _, hasProxies := nlDoc["proxies"]; !hasProxies {
		t.Fatalf("node_list sub missing proxies:\n%s", nlRec.Body.String())
	}
	if _, hasGroups := nlDoc["proxy-groups"]; hasGroups {
		t.Fatalf("node_list sub must omit proxy-groups:\n%s", nlRec.Body.String())
	}
}

func TestSchemaMigrationV40CreatesClashTemplateAndUserClashConfig(t *testing.T) {
	databaseFile := filepath.Join(t.TempDir(), "v40.db")
	cfg := config.Default()
	cfg.Database.DSN = databaseFile
	cfg.Admin.Email = "admin"
	cfg.Admin.Password = "test-password"

	db, err := InitDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { _ = sqlDB.Close() })
	}

	if !db.Migrator().HasTable(&model.ClashTemplate{}) {
		t.Fatal("clash_templates table not created")
	}
	if !db.Migrator().HasColumn(&model.User{}, "clash_config") {
		t.Fatal("users.clash_config column not created")
	}
	var mig model.SchemaMigration
	if err := db.First(&mig, "version = ?", 40).Error; err != nil {
		t.Fatalf("schema migration v40 not recorded: %v", err)
	}
	if mig.Dirty {
		t.Fatal("schema migration v40 is dirty")
	}
}
