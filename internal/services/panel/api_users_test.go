package panel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func TestCreateAndUpdateSubscriberWithoutPassword(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := testDB(t)
	app := &App{db: db, orch: NewOrchestrator(db, NewHub(db))}
	router := gin.New()
	router.POST("/api/admin/users", app.createUser)
	router.PUT("/api/admin/users/:id", app.updateUser)

	// 1. Create subscriber without password.
	rec := serveJSONRequest(t, router, http.MethodPost, "/api/admin/users", `{"email":"sub-only"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create passwordless subscriber status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created struct {
		User model.User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	var stored model.User
	if err := db.First(&stored, created.User.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Role != model.RoleUser || stored.Password != "" || stored.SubToken == "" || stored.ProxyToken == "" || !stored.Enabled {
		t.Fatalf("unexpected stored subscriber: %+v", stored)
	}

	// 2. Passing a password when creating a subscriber does not persist a password.
	rec = serveJSONRequest(t, router, http.MethodPost, "/api/admin/users", `{"email":"sub-ignored-pw","password":"ignored-password"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create subscriber with password field status=%d body=%s", rec.Code, rec.Body.String())
	}
	var createdWithPW struct {
		User model.User `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &createdWithPW); err != nil {
		t.Fatal(err)
	}
	var storedWithPW model.User
	if err := db.First(&storedWithPW, createdWithPW.User.ID).Error; err != nil {
		t.Fatal(err)
	}
	if storedWithPW.Password != "" {
		t.Fatalf("expected empty password for subscriber, got %q", storedWithPW.Password)
	}

	// 3. Updating a non-admin subscriber skips password validation and never sets a password.
	overlong := strings.Repeat("x", maxPasswordBytes+10)
	rec = serveJSONRequest(t, router, http.MethodPut, fmt.Sprintf("/api/admin/users/%d", stored.ID),
		fmt.Sprintf(`{"email":"sub-renamed","password":%q}`, overlong))
	if rec.Code != http.StatusOK {
		t.Fatalf("update subscriber status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := db.First(&stored, stored.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Email != "sub-renamed" || stored.Password != "" {
		t.Fatalf("subscriber after update: email=%q password=%q", stored.Email, stored.Password)
	}
}

func TestUpdateAdminUserValidatesAndUpdatesPassword(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := testDB(t)
	oldHash, err := hashPassword("old-admin-pass")
	if err != nil {
		t.Fatal(err)
	}
	admin := model.User{Email: "admin", Password: oldHash, Role: model.RoleAdmin, Enabled: true, SubToken: "admin-sub", ProxyToken: "admin-proxy"}
	mustCreate(t, db, &admin)

	app := &App{db: db, orch: NewOrchestrator(db, NewHub(db))}
	router := gin.New()
	router.PUT("/api/admin/users/:id", app.updateUser)

	// Invalid password (>72 bytes) for admin is rejected.
	tooLong := strings.Repeat("a", maxPasswordBytes+1)
	rec := serveJSONRequest(t, router, http.MethodPut, fmt.Sprintf("/api/admin/users/%d", admin.ID),
		fmt.Sprintf(`{"password":%q}`, tooLong))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong admin password status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Valid password updates admin hash and bumps token_version.
	rec = serveJSONRequest(t, router, http.MethodPut, fmt.Sprintf("/api/admin/users/%d", admin.ID),
		`{"password":"new-admin-pass"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update admin password status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated model.User
	if err := db.First(&updated, admin.ID).Error; err != nil {
		t.Fatal(err)
	}
	if !checkPassword(updated.Password, "new-admin-pass") || updated.TokenVersion != admin.TokenVersion+1 {
		t.Fatalf("admin password not updated properly: ver=%d->%d", admin.TokenVersion, updated.TokenVersion)
	}

	// Empty password leaves admin password unchanged.
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/admin/users/%d", admin.ID), bytes.NewBufferString(`{"email":"admin-2","password":""}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("update admin email without password status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := db.First(&updated, admin.ID).Error; err != nil {
		t.Fatal(err)
	}
	if updated.Email != "admin-2" || !checkPassword(updated.Password, "new-admin-pass") {
		t.Fatalf("admin email/password mismatch: email=%q", updated.Email)
	}
}
