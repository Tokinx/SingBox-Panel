package main

import (
	"os"
	"testing"

	"github.com/tokinx/singbox-panel/internal/services/agent"
)

func TestStateFilePriority(t *testing.T) {
	const key = "SINGBOX_PANEL_STATE_FILE"
	t.Setenv(key, "env")
	conf := map[string]string{"STATE_FILE": "config"}
	value := "flag"
	if resolveStateFile(&value, conf) != "flag" || resolveStateFile(nil, conf) != "env" {
		t.Fatal("flag or environment priority")
	}
	value = ""
	if resolveStateFile(&value, conf) != "" {
		t.Fatal("empty flag")
	}
	t.Setenv(key, "")
	if resolveStateFile(nil, conf) != "" {
		t.Fatal("empty environment")
	}
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	if resolveStateFile(nil, conf) != "config" || resolveStateFile(nil, nil) != agent.DefaultStateFile {
		t.Fatal("config or default")
	}
	conf["STATE_FILE"] = ""
	if resolveStateFile(nil, conf) != "" {
		t.Fatal("empty config")
	}
}
