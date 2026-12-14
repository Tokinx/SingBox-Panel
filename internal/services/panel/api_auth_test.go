package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/tokinx/singbox-panel/internal/config"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func newAuthTestApp(t *testing.T) *App {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db := testDB(t)
	cfg := config.Default()
	cfg.Environment = "development"
	cfg.JWTSecret = "0123456789abcdef0123456789abcdef"
	cfg.WebDir = t.TempDir()
	return NewApp(cfg, db)
}

func doLoginRequest(router http.Handler, username, password string) *httptest.ResponseRecorder {
	payload, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "198.51.100.10:12345"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestHandleLoginRestrictsPanelAccessToAdmin(t *testing.T) {
	app := newAuthTestApp(t)
	adminHash, err := hashPassword("admin-pass")
	if err != nil {
		t.Fatal(err)
	}
	legacyUserHash, err := hashPassword("user-pass")
	if err != nil {
		t.Fatal(err)
	}
	admin := model.User{Email: "admin", Password: adminHash, Role: model.RoleAdmin, Enabled: true, SubToken: "admin-sub", ProxyToken: "admin-proxy"}
	disabledAdmin := model.User{Email: "disabled-admin", Password: adminHash, Role: model.RoleAdmin, Enabled: false, SubToken: "disabled-sub", ProxyToken: "disabled-proxy"}
	subscriber := model.User{Email: "alice", Password: "", Role: model.RoleUser, Enabled: true, SubToken: "alice-sub", ProxyToken: "alice-proxy"}
	legacyUser := model.User{Email: "bob", Password: legacyUserHash, Role: model.RoleUser, Enabled: true, SubToken: "bob-sub", ProxyToken: "bob-proxy"}
	for _, u := range []*model.User{&admin, &disabledAdmin, &subscriber, &legacyUser} {
		mustCreate(t, app.db, u)
	}

	// Admin succeeds.
	if rec := doLoginRequest(app.engine, "admin", "admin-pass"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("admin login status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Disabled admin gets 403 account disabled.
	if rec := doLoginRequest(app.engine, "disabled-admin", "admin-pass"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "账号已停用或已到期") {
		t.Fatalf("disabled admin login status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Missing account gets 401.
	if rec := doLoginRequest(app.engine, "missing", "any-pass"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing user login status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Non-admin subscribers (passwordless or legacy password) get 403 and no token.
	for _, tc := range []struct {
		name     string
		username string
		password string
	}{
		{name: "passwordless subscriber", username: "alice", password: "any"},
		{name: "legacy subscriber with password", username: "bob", password: "user-pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doLoginRequest(app.engine, tc.username, tc.password)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d want=403 body=%s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "该账号仅用于订阅分发，不支持登录面板") {
				t.Fatalf("unexpected error body=%s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), `"token"`) {
				t.Fatalf("token unexpectedly issued: %s", rec.Body.String())
			}
		})
	}
}

func TestHandleLoginThrottlesRepeatedNonAdminAttempts(t *testing.T) {
	app := newAuthTestApp(t)
	subscriber := model.User{Email: "alice", Role: model.RoleUser, Enabled: true, SubToken: "alice-sub", ProxyToken: "alice-proxy"}
	mustCreate(t, app.db, &subscriber)

	for i := 0; i < freeAttempts; i++ {
		if rec := doLoginRequest(app.engine, "alice", "guess"); rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d status=%d want=403 body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := doLoginRequest(app.engine, "alice", "guess")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("throttled non-admin login status=%d retry-after=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
}

func TestAuthMiddlewareRejectsNonAdminTokens(t *testing.T) {
	app := newAuthTestApp(t)
	subscriber := model.User{Email: "alice", Role: model.RoleUser, Enabled: true, SubToken: "alice-sub", ProxyToken: "alice-proxy"}
	mustCreate(t, app.db, &subscriber)

	token, err := app.auth.Issue(&subscriber, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := app.auth.parse(token)
	if err != nil {
		t.Fatal(err)
	}
	if app.auth.sessionActive(context.Background(), claims) {
		t.Fatal("non-admin session must not be active")
	}

	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/api/user/me"},
		{http.MethodGet, "/api/user/subscription-sync"},
		{http.MethodPost, "/api/user/reset-sub"},
		{http.MethodPost, "/api/user/change-password"},
		{http.MethodPost, "/api/auth/logout"},
		{http.MethodGet, "/api/admin/users"},
	} {
		req := httptest.NewRequest(ep.method, ep.path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		app.engine.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s status=%d want=403 body=%s", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}
}
