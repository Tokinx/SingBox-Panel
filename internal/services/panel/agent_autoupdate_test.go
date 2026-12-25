package panel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/config"
	"github.com/tokinx/singbox-panel/internal/domain/model"
	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func autoUpdateFixture(t *testing.T) (*App, model.Server) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{"VERSION": "v1.4.2\n", "singbox-panel-agent-linux-amd64": "fixture"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	db := testDB(t)
	srv := model.Server{Name: "auto", AgentToken: "auto-token", ConfigMode: model.ConfigModeRaw, RawConfig: model.JSONText(`{"inbounds":[]}`)}
	if err := db.Create(&srv).Error; err != nil {
		t.Fatal(err)
	}
	a := NewApp(config.PanelConfig{JWTSecret: testLiveJWTSecret, AgentsDir: dir}, db)
	t.Cleanup(a.Close)
	return a, srv
}

func expectAutoCommand(t *testing.T, ac *agentConn, want protocol.MessageType, ok bool) protocol.Envelope {
	t.Helper()
	select {
	case env := <-ac.send:
		if env.Type != want {
			t.Fatalf("got %s, want %s", env.Type, want)
		}
		reply, err := protocol.NewEnvelope(protocol.EvtCommandResult, env.ID, protocol.CommandResultEvt{ID: env.ID, OK: ok})
		if err != nil {
			t.Fatal(err)
		}
		ac.routeResult(reply)
		return env
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", want)
		return protocol.Envelope{}
	}
}

func TestAgentAutoUpdateReconnect(t *testing.T) {
	for _, tc := range []struct {
		name, version string
		success       bool
	}{
		{"updated", "v1.4.2", true},
		{"rollback", "v1.4.1", true},
		{"failed", "v1.4.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, srv := autoUpdateFixture(t)
			register := func(version string) *agentConn {
				ac := a.hub.register(srv.ID, "", nil)
				t.Cleanup(ac.close)
				a.hub.onRegister(ac, protocol.RegisterEvt{AgentVersion: version, Arch: "amd64"})
				return ac
			}
			old := register("v1.4.1")
			expectAutoCommand(t, old, protocol.CmdUpdateAgent, tc.success)
			// Wait for the panel to record the ACK before simulating a restart.
			unlock := a.lockServerOperation(srv.ID)
			unlock()
			if !tc.success {
				expectAutoCommand(t, old, protocol.CmdApplyConfig, true)
			}
			old.close()
			const latest = `{"outbounds":[]}`
			if err := a.db.Model(&srv).Update("raw_config", latest).Error; err != nil {
				t.Fatal(err)
			}
			next := register(tc.version)
			env := expectAutoCommand(t, next, protocol.CmdApplyConfig, true)
			var cmd protocol.ApplyConfigCmd
			if err := env.Decode(&cmd); err != nil || string(cmd.Config) != latest {
				t.Fatalf("config=%s err=%v", cmd.Config, err)
			}
		})
	}
}

func TestAgentAutoUpdateSkipsUnsafeTargets(t *testing.T) {
	a, srv := autoUpdateFixture(t)
	for _, event := range []protocol.RegisterEvt{
		{AgentVersion: "1.4.2", Arch: "amd64"},
		{AgentVersion: "v1.5.0", Arch: "amd64"},
		{AgentVersion: "dev", Arch: "amd64"},
		{AgentVersion: "v1.4.1", Arch: "arm64"},
	} {
		ac := a.hub.register(srv.ID, "", nil)
		t.Cleanup(ac.close)
		a.hub.onRegister(ac, event)
		expectAutoCommand(t, ac, protocol.CmdApplyConfig, true)
	}
}

func TestAgentAutoUpdateRetryLimit(t *testing.T) {
	a, srv := autoUpdateFixture(t)
	ac := a.hub.register(srv.ID, "", nil)
	defer ac.close()
	event := protocol.RegisterEvt{AgentVersion: "v1.4.1", Arch: "amd64"}
	for n := 1; n <= 3; n++ {
		done := make(chan time.Time, 1)
		go func() {
			_, retry := a.tryAgentUpgrade(a.orch.ctx, ac, event)
			done <- retry
		}()
		expectAutoCommand(t, ac, protocol.CmdUpdateAgent, false)
		retry := <-done
		if n == 3 {
			if !retry.IsZero() {
				t.Fatal("fourth attempt scheduled")
			}
			break
		}
		if !retry.After(time.Now()) {
			t.Fatal("missing retry delay")
		}
		// Advance the retry deadline without sleeping through the backoff.
		value, _ := a.agentUpdateAttempts.Load(srv.ID)
		attempt := value.(agentUpdateAttempt)
		attempt.retryAt = time.Now().Add(-time.Second)
		a.agentUpdateAttempts.Store(srv.ID, attempt)
	}
	a.hub.onRegister(ac, event)
	expectAutoCommand(t, ac, protocol.CmdApplyConfig, true)
}
