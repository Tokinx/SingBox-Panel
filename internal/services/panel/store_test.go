package panel

import (
	"os"
	"strings"
	"testing"

	"github.com/tokinx/singbox-panel/internal/config"
)

func TestDatabaseEntrypointsRejectInvalidConfigBeforeAccess(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, database := range []config.DatabaseConfig{
		{Driver: "mysql", DSN: "missing/panel.db"},
		{Driver: "sqlite", DSN: "user:private-value@/db"},
	} {
		cfg := config.PanelConfig{Database: database, JWTSecret: "explicit"}
		_, openErr := openPanelDB(cfg, false)
		_, secretErr := ResolveJWTSecret(cfg)
		for name, err := range map[string]error{
			"open":   openErr,
			"secret": secretErr,
			"probe":  CheckDatabaseCompatibility(database.Driver, database.DSN),
			"reset":  ResetAdminAuth(cfg),
		} {
			if err == nil || !strings.Contains(err.Error(), "仅支持 SQLite") || strings.Contains(err.Error(), "private-value") {
				t.Errorf("%s: unexpected error: %v", name, err)
			}
		}
		if _, ok := (&App{cfg: cfg}).sqliteDBPath(); ok {
			t.Fatal("maintenance accepted invalid database")
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected filesystem changes: %v, %v", entries, err)
	}
}
