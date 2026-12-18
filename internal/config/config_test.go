package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPanelConfigValidateRequiresHTTPSOutsideDevelopment(t *testing.T) {
	for _, cfg := range []PanelConfig{
		{Environment: "production", BaseURL: "http://panel.example.com"},
		{Environment: "", BaseURL: "http://panel.example.com"},
	} {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate() accepted insecure production config: %#v", cfg)
		}
	}
}

func TestPanelConfigValidateAllowsLocalHTTPOnlyInDevelopment(t *testing.T) {
	if err := (PanelConfig{Environment: "development", BaseURL: "http://127.0.0.1:8080"}).Validate(); err != nil {
		t.Fatalf("development HTTP config rejected: %v", err)
	}
	if err := (PanelConfig{Environment: "production", BaseURL: "https://panel.example.com"}).Validate(); err != nil {
		t.Fatalf("production HTTPS config rejected: %v", err)
	}
}

func TestPanelConfigValidateRejectsAmbiguousURLs(t *testing.T) {
	for _, raw := range []string{
		"panel.example.com",
		"https://user:pass@panel.example.com",
		"https://panel.example.com/?token=secret",
		"https://panel.example.com/#admin",
	} {
		if err := (PanelConfig{Environment: "production", BaseURL: raw}).Validate(); err == nil {
			t.Fatalf("Validate() accepted unsafe URL %q", raw)
		}
	}
}

func TestLoadRejectsNetworkDatabaseWithoutExposingCredentials(t *testing.T) {
	const secret = "private-value"
	path := filepath.Join(t.TempDir(), "panel.yaml")
	check := func(err error, field string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "仅支持 SQLite") ||
			!strings.Contains(err.Error(), "database."+field) ||
			!strings.Contains(err.Error(), "SINGBOX_PANEL_DB_"+strings.ToUpper(field)) ||
			strings.Contains(err.Error(), secret) {
			t.Fatalf("unexpected database error: %v", err)
		}
	}
	for _, driver := range []string{"mysql", " Postgres ", "sqlite3", secret} {
		t.Setenv("SINGBOX_PANEL_DB_DRIVER", "")
		t.Setenv("SINGBOX_PANEL_DB_DSN", "")
		if err := os.WriteFile(path, []byte(fmt.Sprintf("database:\n  driver: %q\n  dsn: %q\n", driver, secret)), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		check(err, "driver")
		t.Setenv("SINGBOX_PANEL_DB_DRIVER", driver)
		_, err = Load("")
		check(err, "driver")
		check((PanelConfig{Database: DatabaseConfig{Driver: driver}}).Validate(), "driver")
	}
	for _, driver := range []string{"", "sqlite"} {
		for _, dsn := range []string{
			"Postgres://user:private-value@db/main", "custom+db://private-value",
			"private-value@tcp(localhost)/db", "private-value@unix(/tmp/mysql.sock)/db",
			"private-value@cloudsql(project:region:db)/db", "user:private-value@/db",
			"host=private-value dbname=db", "user=private-value host=db", "host=db password=private-value",
			"host=private-value port=5432", "sslmode=require HOST=private-value",
		} {
			t.Setenv("SINGBOX_PANEL_DB_DRIVER", "")
			t.Setenv("SINGBOX_PANEL_DB_DSN", "")
			if err := os.WriteFile(path, []byte(fmt.Sprintf("database:\n  driver: %q\n  dsn: %q\n", driver, dsn)), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			check(err, "dsn")
			t.Setenv("SINGBOX_PANEL_DB_DSN", dsn)
			_, err = Load("")
			check(err, "dsn")
		}
	}
}

func TestLoadSQLitePathsAndDriverNormalization(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.yaml")
	t.Setenv("SINGBOX_PANEL_DB_DSN", "")
	for _, driver := range []string{"", "sqlite", " SQLITE "} {
		for _, dsn := range []string{"panel@home.db", "./data/a:b@c.db", "/tmp/host=db user=test.db", "file:panel@home.db", "file:///tmp/panel.db", ":memory:"} {
			if err := os.WriteFile(path, []byte(fmt.Sprintf("database:\n  driver: %q\n  dsn: %q\n", driver, dsn)), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SINGBOX_PANEL_DB_DRIVER", "")
			cfg, err := Load(path)
			if err != nil || cfg.Database.Driver != "sqlite" || cfg.Database.DSN != dsn {
				t.Fatalf("load %q %q: %+v, %v", driver, dsn, cfg.Database, err)
			}
		}
	}
	t.Setenv("SINGBOX_PANEL_DB_DRIVER", " SQLITE ")
	if err := os.WriteFile(path, []byte("database:\n  driver: postgres\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(path); err != nil || cfg.Database.Driver != "sqlite" {
		t.Fatalf("env override: %v", err)
	}
}

func TestTrustedProxiesParseAndValidate(t *testing.T) {
	t.Setenv("SINGBOX_PANEL_TRUSTED_PROXIES", "127.0.0.1, 172.18.0.0/16 ,::1")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	prefixes, err := cfg.TrustedProxyPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"127.0.0.1/32", "172.18.0.0/16", "::1/128"}
	if len(prefixes) != len(want) {
		t.Fatalf("prefixes = %v", prefixes)
	}
	for i, p := range prefixes {
		if p.String() != want[i] {
			t.Fatalf("prefix %d = %s, want %s", i, p, want[i])
		}
	}

	cfg.BaseURL = "https://panel.example.com"
	cfg.TrustedProxies = []string{"not-an-ip"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid trusted proxy accepted")
	}
}
