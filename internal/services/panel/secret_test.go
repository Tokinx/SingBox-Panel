package panel

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tokinx/singbox-panel/internal/config"
)

func TestResolveJWTSecretPersistsAndReuses(t *testing.T) {
	dir := t.TempDir()
	cfg := config.PanelConfig{}
	cfg.Database.Driver = "sqlite"
	cfg.Database.DSN = filepath.Join(dir, "singbox-panel.db")

	first, err := ResolveJWTSecret(cfg)
	if err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	if len(first) < minSecretLen {
		t.Fatalf("generated secret too short: %d", len(first))
	}

	// The secret file must be created with owner-only permissions.
	fi, err := os.Stat(filepath.Join(dir, jwtSecretFile))
	if err != nil {
		t.Fatalf("secret file not written: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("secret file mode = %o, want 600", perm)
	}

	// A second call must return the same persisted secret, so sessions
	// survive restarts.
	second, err := ResolveJWTSecret(cfg)
	if err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if second != first {
		t.Errorf("secret changed across calls: %q != %q", first, second)
	}
}

func TestResolveJWTSecretExplicitWins(t *testing.T) {
	dir := t.TempDir()
	cfg := config.PanelConfig{JWTSecret: "an-explicitly-configured-secret-value"}
	cfg.Database.Driver = "sqlite"
	cfg.Database.DSN = filepath.Join(dir, "singbox-panel.db")

	got, err := ResolveJWTSecret(cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got != cfg.JWTSecret {
		t.Errorf("got %q, want explicit %q", got, cfg.JWTSecret)
	}
	if _, err := os.Stat(filepath.Join(dir, jwtSecretFile)); !os.IsNotExist(err) {
		t.Errorf("secret file should not be created when JWT_SECRET is set")
	}
}

func TestResolveJWTSecretRejectsNonSQLiteBeforeReadingOrWriting(t *testing.T) {
	dir := t.TempDir()
	for _, driver := range []string{"mysql", "postgres"} {
		for _, secret := range []string{"", "explicit-secret"} {
			cfg := config.PanelConfig{JWTSecret: secret, Database: config.DatabaseConfig{Driver: driver, DSN: filepath.Join(dir, "missing", "panel.db")}}
			if got, err := ResolveJWTSecret(cfg); err == nil || got != "" {
				t.Fatalf("accepted %s database", driver)
			}
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected filesystem changes: %v, %v", entries, err)
	}
}

func TestResolveJWTSecretReusesRawFileURIKey(t *testing.T) {
	t.Chdir(t.TempDir())
	cfg := config.PanelConfig{Database: config.DatabaseConfig{Driver: " SQLITE ", DSN: "file:data/panel.db"}}
	if err := os.Mkdir("file:data", 0700); err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join("file:data", jwtSecretFile)
	if err := os.WriteFile(oldPath, []byte("existing-key"), 0600); err != nil {
		t.Fatal(err)
	}
	if key, err := ResolveJWTSecret(cfg); err != nil || key != "existing-key" {
		t.Fatalf("legacy key not reused: %v", err)
	}
	if _, err := os.Stat("data"); !os.IsNotExist(err) {
		t.Fatalf("unexpected data directory: %v", err)
	}
	if key, err := os.ReadFile(oldPath); err != nil || string(key) != "existing-key" {
		t.Fatal("legacy key changed")
	}
}
