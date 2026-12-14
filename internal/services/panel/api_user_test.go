package panel

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func TestUserNodesRouteRemovedAndAdminSelfServicePreserved(t *testing.T) {
	app := newAuthTestApp(t)
	hash, err := hashPassword("admin-pass")
	if err != nil {
		t.Fatal(err)
	}
	admin := model.User{Email: "admin", Password: hash, Role: model.RoleAdmin, Enabled: true, SubToken: "admin-sub", ProxyToken: "admin-proxy"}
	mustCreate(t, app.db, &admin)

	token, err := app.auth.Issue(&admin, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, body, authToken string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authToken != "" {
			req.Header.Set("Authorization", "Bearer "+authToken)
		}
		rec := httptest.NewRecorder()
		app.engine.ServeHTTP(rec, req)
		return rec
	}

	// /api/user/nodes is removed (SPA fallback or 404, never 200 JSON).
	nodesRec := do(http.MethodGet, "/api/user/nodes", "", token)
	if nodesRec.Code == http.StatusOK && strings.Contains(nodesRec.Body.String(), `"nodes"`) {
		t.Fatalf("/api/user/nodes unexpectedly still active: %s", nodesRec.Body.String())
	}

	// Retained self-service endpoints work for admin.
	if rec := do(http.MethodGet, "/api/user/me", "", token); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "admin-sub") {
		t.Fatalf("/api/user/me status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "/api/user/subscription-sync", "", token); rec.Code != http.StatusOK {
		t.Fatalf("/api/user/subscription-sync status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/user/reset-sub", "", token); rec.Code != http.StatusOK {
		t.Fatalf("/api/user/reset-sub status=%d body=%s", rec.Code, rec.Body.String())
	}
	chpw := do(http.MethodPost, "/api/user/change-password", `{"old_password":"admin-pass","new_password":"admin-pass-2"}`, token)
	if chpw.Code != http.StatusOK || !strings.Contains(chpw.Body.String(), `"token"`) {
		t.Fatalf("/api/user/change-password status=%d body=%s", chpw.Code, chpw.Body.String())
	}
}
