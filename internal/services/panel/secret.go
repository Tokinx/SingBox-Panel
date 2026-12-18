package panel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/tokinx/singbox-panel/internal/config"
)

// jwtSecretFile holds the auto-generated JWT secret, stored next to the SQLite
// database so it survives service restarts (an ephemeral secret would log
// every user out on each restart).
const jwtSecretFile = ".jwt_secret"

// ResolveJWTSecret preserves the original DSN-based secret location, including
// for file: URIs, so upgrades do not rotate existing signing keys.
func ResolveJWTSecret(cfg config.PanelConfig) (string, error) {
	if err := cfg.Database.Validate(); err != nil {
		return "", err
	}
	if strings.TrimSpace(cfg.JWTSecret) != "" {
		return cfg.JWTSecret, nil
	}

	dir := filepath.Dir(cfg.Database.DSN)
	if dir == "" {
		dir = "."
	}
	path := filepath.Join(dir, jwtSecretFile)

	if b, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s, nil
		}
	}

	secret := randHex(32)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create data dir for jwt secret: %w", err)
	}
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("persist jwt secret: %w", err)
	}
	return secret, nil
}
