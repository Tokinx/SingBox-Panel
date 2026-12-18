package panel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/tokinx/singbox-panel/internal/domain/model"
)

func keyPost(t *testing.T, a *App, path, token string, body any, status int) map[string]any {
	t.Helper()
	buf, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, bytes.NewReader(buf))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	a.engine.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Fatalf("%s: got %d want %d: %s", path, rec.Code, status, rec.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPasskeyLifecycle(t *testing.T) {
	a := newAuthTestApp(t)
	a.cfg.BaseURL = "https://panel.example.com"
	hash, err := hashPassword("original")
	if err != nil {
		t.Fatal(err)
	}
	u := model.User{Role: model.RoleAdmin, Email: "admin", Enabled: true, Password: hash, SubToken: "sub", ProxyToken: "proxy"}
	mustCreate(t, a.db, &u)
	token, err := a.auth.Issue(&u, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	const manage = "/api/user/passkeys"
	const login = "/api/auth/passkey"
	add := map[string]string{"action": "add", "name": "key"}
	keyPost(t, a, manage, "", add, 401)
	begin := keyPost(t, a, manage, token, add, 200)
	if begin["step"] != "register" {
		t.Fatal(begin)
	}
	keyPost(t, a, manage, token, map[string]any{"ticket": begin["ticket"], "response": map[string]string{}}, 400)
	if doLoginRequest(a.engine, "admin", "original").Code != 200 {
		t.Fatal("failed enrollment locked out admin")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// COSE OKP, EdDSA, Ed25519, x = 32-byte public key.
	cose := append([]byte{0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 0x20}, pub...)
	id := []byte("test-id")
	set := keySet{Handle: "opaque-handle", Keys: []storedKey{{keyInfo: keyInfo{ID: "key"}, Credential: wa.Credential{ID: id, PublicKey: cose, Flags: wa.CredentialFlags{UserVerified: true}}}}}
	if err := saveKeys(a.db, &u, set, true); err != nil {
		t.Fatal(err)
	}
	if doLoginRequest(a.engine, "admin", "original").Code != 401 {
		t.Fatal("password login not disabled")
	}
	keyPost(t, a, manage, token, add, 401)
	keyPost(t, a, login, "", map[string]string{"action": "disable"}, 400)
	sign := func(token, action, origin string, flags byte) map[string]any {
		path := manage
		if action == "login" {
			path = login
		}
		start := keyPost(t, a, path, token, map[string]string{"action": action}, 200)
		opts := start["options"].(map[string]any)["publicKey"].(map[string]any)
		if opts["userVerification"] != "required" {
			t.Fatal("UV not required")
		}
		client, _ := json.Marshal(map[string]any{"type": "webauthn.get", "origin": origin, "challenge": opts["challenge"]})
		rp := sha256.Sum256([]byte("panel.example.com"))
		data := append(rp[:], flags, 0, 0, 0, 0)
		digest := sha256.Sum256(client)
		sig := ed25519.Sign(priv, append(data, digest[:]...))
		enc := base64.RawURLEncoding.EncodeToString
		return map[string]any{"ticket": start["ticket"], "response": map[string]any{"type": "public-key", "id": enc(id), "rawId": enc(id), "response": map[string]string{
			"clientDataJSON": enc(client), "authenticatorData": enc(data), "signature": enc(sig), "userHandle": enc([]byte(set.Handle)),
		}}}
	}
	keyPost(t, a, login, "", sign("", "login", "https://other.example.com", 5), 400)
	keyPost(t, a, login, "", sign("", "login", a.cfg.BaseURL, 1), 400)
	signed := sign("", "login", a.cfg.BaseURL, 5)
	result := keyPost(t, a, login, "", signed, 200)
	keyPost(t, a, login, "", signed, 400)
	token = result["token"].(string)
	if next := keyPost(t, a, manage, token, add, 200); next["step"] != "register" {
		t.Fatal("additional keys should start directly at registration")
	}
	keyPost(t, a, "/api/user/change-password", token, map[string]string{"old_password": "original", "new_password": "replacement"}, 403)
	keyPost(t, a, manage, token, map[string]string{"action": "remove", "target": "key"}, 400)
	disable := sign(token, "disable", a.cfg.BaseURL, 5)
	ws := liveServer(t, a, token).login(t)
	keyPost(t, a, manage, token, disable, 200)
	liveClose(t, ws, 4401)
	keyPost(t, a, manage, token, disable, 401)
	if doLoginRequest(a.engine, "admin", "original").Code != 200 {
		t.Fatal("original password not restored")
	}
}

func TestInvalidPasskeyTicketsAreThrottled(t *testing.T) {
	a := newAuthTestApp(t)
	body := map[string]string{"ticket": "invalid"}
	for range ipHardFails {
		keyPost(t, a, "/api/auth/passkey", "", body, 400)
	}
	keyPost(t, a, "/api/auth/passkey", "", body, 429)
}
