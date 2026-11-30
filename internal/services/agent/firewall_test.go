package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type recordedCmd struct {
	name  string
	args  []string
	stdin string
}

type mockFirewallHost struct {
	mu       sync.Mutex
	bins     map[string]bool
	files    map[string]string
	cmds     []recordedCmd
	handler  func(stdin, name string, args ...string) (string, error)
	nowTime  time.Time
}

func newMockFirewallHost(t *testing.T) (*mockFirewallHost, firewallEnv) {
	t.Helper()
	h := &mockFirewallHost{
		bins:    make(map[string]bool),
		files:   make(map[string]string),
		nowTime: time.Unix(1700000000, 0),
	}
	dir := t.TempDir()
	env := firewallEnv{
		run: func(_ context.Context, name string, args ...string) (string, error) {
			return h.exec("", name, args...)
		},
		runWithInput: func(_ context.Context, stdin, name string, args ...string) (string, error) {
			return h.exec(stdin, name, args...)
		},
		lookPath: func(name string) bool {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.bins[name]
		},
		readFile: func(path string) ([]byte, error) {
			h.mu.Lock()
			v, ok := h.files[path]
			h.mu.Unlock()
			if ok {
				return []byte(v), nil
			}
			return os.ReadFile(path)
		},
		writeFile: func(path string, data []byte, mode os.FileMode) error {
			h.mu.Lock()
			h.files[path] = string(data)
			h.mu.Unlock()
			if strings.HasPrefix(path, dir) {
				return writeAtomicFile(path, data, mode)
			}
			return nil
		},
		mkdirAll: func(path string, perm os.FileMode) error {
			if strings.HasPrefix(path, dir) {
				return os.MkdirAll(path, perm)
			}
			return nil
		},
		stat: func(path string) (os.FileInfo, error) {
			h.mu.Lock()
			_, ok := h.files[path]
			h.mu.Unlock()
			if ok {
				return fakeFileInfo{name: filepath.Base(path)}, nil
			}
			return nil, os.ErrNotExist
		},
		now: func() time.Time {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.nowTime
		},
		backupDir:        filepath.Join(dir, "backups"),
		osReleasePath:    "/etc/os-release",
		sshdConfigPath:   "/etc/ssh/sshd_config",
		procNetTCPPaths:  []string{"/proc/net/tcp", "/proc/net/tcp6"},
		rollbackDuration: 60 * time.Second,
	}
	return h, env
}

func (h *mockFirewallHost) exec(stdin, name string, args ...string) (string, error) {
	if name == "sh" || name == "bash" {
		return "", fmt.Errorf("forbidden shell invocation: %s %v", name, args)
	}
	h.mu.Lock()
	h.cmds = append(h.cmds, recordedCmd{
		name:  name,
		args:  append([]string(nil), args...),
		stdin: stdin,
	})
	handler := h.handler
	h.mu.Unlock()
	if handler != nil {
		return handler(stdin, name, args...)
	}
	return "", fmt.Errorf("unexpected command: %s %v", name, args)
}

func (h *mockFirewallHost) hasCmd(prefix string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.cmds {
		full := c.name + " " + strings.Join(c.args, " ")
		if strings.Contains(full, prefix) {
			return true
		}
	}
	return false
}

type fakeFileInfo struct{ name string }

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return 0o644 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

func TestFirewallDetectionAvoidsFalseConflictWithUFWUnderlyingNFT(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["ufw"] = true
	h.bins["nft"] = true
	h.bins["iptables"] = true
	h.bins["sshd"] = true

	h.handler = func(_, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "sshd -T":
			return "port 22\n", nil
		case "ufw status verbose":
			return "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n", nil
		case "ufw status numbered":
			return "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere                   # singbox-panel:ssh\n", nil
		case "nft -j list ruleset":
			return `{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}},{"chain":{"family":"ip","table":"filter","name":"ufw-user-input","handle":1}},{"chain":{"family":"ip","table":"filter","name":"INPUT","handle":2,"type":"filter","hook":"input","policy":"drop"}},{"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":3,"expr":[{"jump":{"target":"ufw-before-input"}}]}}]}`, nil
		case "iptables --version":
			return "iptables v1.8.9 (nf_tables)", nil
		case "iptables -w 5 -S":
			return "-P INPUT DROP\n-A INPUT -j ufw-before-input\n", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	snap, err := fm.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.State != protocol.FirewallStateActive || snap.Summary.Backend != protocol.FirewallBackendUFW {
		t.Fatalf("expected active ufw without conflict, got state=%s backend=%s reason=%q", snap.Summary.State, snap.Summary.Backend, snap.Summary.ConflictReason)
	}
}

func TestFirewallDetectionAvoidsFalseConflictWithFirewalldNFT(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["firewall-cmd"] = true
	h.bins["nft"] = true
	h.bins["sshd"] = true

	h.handler = func(_, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "sshd -T":
			return "port 22\n", nil
		case "firewall-cmd --state":
			return "running", nil
		case "firewall-cmd --get-default-zone":
			return "public", nil
		case "firewall-cmd --zone=public --list-all":
			return "public (active)\n  target: default\n  services: ssh\n  ports: 443/tcp\n", nil
		case "nft -j list ruleset":
			return `{"nftables":[{"table":{"family":"inet","name":"firewalld","handle":1}},{"chain":{"family":"inet","table":"firewalld","name":"filter_INPUT","handle":1,"type":"filter","hook":"input","policy":"accept"}},{"rule":{"family":"inet","table":"firewalld","chain":"filter_INPUT","handle":2,"expr":[{"drop":null}]}}]}`, nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	snap, err := fm.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.State != protocol.FirewallStateActive || snap.Summary.Backend != protocol.FirewallBackendFirewalld {
		t.Fatalf("expected active firewalld without conflict, got state=%s backend=%s", snap.Summary.State, snap.Summary.Backend)
	}
}

func TestFirewallDetectionDetectsRealConflictsAndBlocksMutations(t *testing.T) {
	cases := []struct {
		name             string
		setup            func(*mockFirewallHost)
		wantBackends     []protocol.FirewallBackend
		wantRuleBackends []string
	}{
		{
			name: "ufw and firewalld both active",
			setup: func(h *mockFirewallHost) {
				h.bins["ufw"] = true
				h.bins["firewall-cmd"] = true
				h.handler = func(_, name string, args ...string) (string, error) {
					key := name + " " + strings.Join(args, " ")
					switch key {
					case "ufw status verbose":
						return "Status: active\nDefault: deny (incoming), allow (outgoing)\n", nil
					case "ufw status numbered":
						return "[ 1] 22/tcp                     ALLOW IN    Anywhere\n", nil
					case "firewall-cmd --state":
						return "running", nil
					case "firewall-cmd --get-default-zone":
						return "public", nil
					case "firewall-cmd --zone=public --list-all":
						return "public\n  target: default\n  services: ssh\n  ports: 443/tcp\n", nil
					}
					return "", nil
				}
			},
			wantBackends:     []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendFirewalld},
			wantRuleBackends: []string{"ufw", "firewalld"},
		},
		{
			name: "iptables-legacy and nftables both active",
			setup: func(h *mockFirewallHost) {
				h.bins["nft"] = true
				h.bins["iptables-legacy"] = true
				h.bins["iptables"] = true
				h.handler = func(_, name string, args ...string) (string, error) {
					key := name + " " + strings.Join(args, " ")
					switch key {
					case "nft -j list ruleset":
						return `{"nftables":[{"table":{"family":"inet","name":"singbox_panel","handle":1}},{"chain":{"family":"inet","table":"singbox_panel","name":"input","handle":1,"type":"filter","hook":"input","policy":"drop"}},{"rule":{"family":"inet","table":"singbox_panel","chain":"input","handle":2,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}}]}`, nil
					case "iptables --version":
						return "iptables v1.8.9 (nf_tables)", nil
					case "iptables -w 5 -S":
						return "-P INPUT ACCEPT\n", nil
					case "iptables-legacy -w 5 -S":
						return "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n", nil
					}
					return "", nil
				}
			},
			wantBackends:     []protocol.FirewallBackend{protocol.FirewallBackendNftables, protocol.FirewallBackendIptables},
			wantRuleBackends: []string{"nftables", "iptables"},
		},
		{
			name: "ufw active with independent nftables blocking table",
			setup: func(h *mockFirewallHost) {
				h.bins["ufw"] = true
				h.bins["nft"] = true
				h.handler = func(_, name string, args ...string) (string, error) {
					key := name + " " + strings.Join(args, " ")
					switch key {
					case "ufw status verbose":
						return "Status: active\nDefault: deny (incoming)\n", nil
					case "ufw status numbered":
						return "[ 1] 22/tcp                     ALLOW IN    Anywhere\n", nil
					case "nft -j list ruleset":
						return `{"nftables":[{"table":{"family":"inet","name":"custom_guard","handle":1}},{"chain":{"family":"inet","table":"custom_guard","name":"input","handle":1,"type":"filter","hook":"input","policy":"drop"}}]}`, nil
					}
					return "", nil
				}
			},
			wantBackends:     []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables},
			wantRuleBackends: []string{"ufw"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, env := newMockFirewallHost(t)
			tc.setup(h)
			fm := newFirewallManagerWithEnv(env)
			ctx := context.Background()

			snap, err := fm.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot: %v", err)
			}
			if snap.Summary.State != protocol.FirewallStateConflict {
				t.Fatalf("expected conflict state, got %s", snap.Summary.State)
			}
			if snap.Summary.CanManage {
				t.Fatalf("expected CanManage=false in conflict state")
			}
			for _, b := range tc.wantBackends {
				if !slices.Contains(snap.Summary.ConflictBackends, b) {
					t.Fatalf("missing conflict backend %s in %v", b, snap.Summary.ConflictBackends)
				}
			}
			for _, k := range tc.wantRuleBackends {
				if len(snap.ConflictRules[k]) == 0 {
					t.Fatalf("expected conflict_rules[%s] to be populated", k)
				}
			}

			// Verify all mutating operations are hard-blocked with "conflict:" prefix.
			if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
				Spec: protocol.FirewallRuleSpec{Direction: "in", Action: "allow", Protocol: "tcp", Port: "443"},
			}); err == nil || !strings.HasPrefix(err.Error(), "conflict:") {
				t.Fatalf("UpsertRule expected conflict error, got %v", err)
			}
			if _, err := fm.DeleteRule(ctx, protocol.FirewallDeleteRuleCmd{RuleID: "ufw:1"}); err == nil || !strings.HasPrefix(err.Error(), "conflict:") {
				t.Fatalf("DeleteRule expected conflict error, got %v", err)
			}
			if _, err := fm.SyncPorts(ctx, protocol.FirewallSyncPortsCmd{Ports: []protocol.FirewallPortSpec{{Port: 443, Protocol: "tcp"}}}); err == nil || !strings.HasPrefix(err.Error(), "conflict:") {
				t.Fatalf("SyncPorts expected conflict error, got %v", err)
			}
			en := false
			if _, err := fm.SetState(ctx, protocol.FirewallSetStateCmd{Enabled: &en}); err == nil || !strings.HasPrefix(err.Error(), "conflict:") {
				t.Fatalf("SetState expected conflict error, got %v", err)
			}
			if _, err := fm.Install(ctx, protocol.FirewallInstallCmd{Backend: "ufw", Enable: true}, nil); err == nil || !strings.HasPrefix(err.Error(), "conflict:") {
				t.Fatalf("Install expected conflict error, got %v", err)
			}
		})
	}
}

func TestFirewallStateInactiveAndNoneRecommendations(t *testing.T) {
	t.Run("inactive ufw", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["ufw"] = true
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch key {
			case "ufw status verbose":
				return "Status: inactive\n", nil
			case "ufw show added":
				return "Added user rules (see 'ufw status' for running firewall):\nufw allow 22/tcp\n", nil
			}
			return "", nil
		}
		fm := newFirewallManagerWithEnv(env)
		snap, err := fm.Snapshot(context.Background())
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		if snap.Summary.State != protocol.FirewallStateInactive || snap.Summary.Backend != protocol.FirewallBackendUFW || !snap.Summary.CanManage {
			t.Fatalf("unexpected summary: %+v", snap.Summary)
		}
		if len(snap.Rules) != 1 || !snap.Rules[0].Protected {
			t.Fatalf("expected protected SSH rule in inactive ufw rules, got %+v", snap.Rules)
		}
	})

	distros := []struct {
		name        string
		osRelease   string
		pkgMgr      string
		wantRec     protocol.FirewallBackend
		wantOptions []protocol.FirewallBackend
	}{
		{
			name:        "debian apt",
			osRelease:   "ID=debian\nID_LIKE=debian\n",
			pkgMgr:      "apt-get",
			wantRec:     protocol.FirewallBackendUFW,
			wantOptions: []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables},
		},
		{
			name:        "rocky dnf",
			osRelease:   "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n",
			pkgMgr:      "dnf",
			wantRec:     protocol.FirewallBackendFirewalld,
			wantOptions: []protocol.FirewallBackend{protocol.FirewallBackendFirewalld, protocol.FirewallBackendNftables},
		},
		{
			name:        "alpine apk",
			osRelease:   "ID=alpine\n",
			pkgMgr:      "apk",
			wantRec:     protocol.FirewallBackendNftables,
			wantOptions: []protocol.FirewallBackend{protocol.FirewallBackendNftables},
		},
		{
			name:        "arch pacman",
			osRelease:   "ID=arch\n",
			pkgMgr:      "pacman",
			wantRec:     protocol.FirewallBackendUFW,
			wantOptions: []protocol.FirewallBackend{protocol.FirewallBackendUFW, protocol.FirewallBackendNftables},
		},
	}

	for _, tc := range distros {
		t.Run("none_"+tc.name, func(t *testing.T) {
			h, env := newMockFirewallHost(t)
			h.files["/etc/os-release"] = tc.osRelease
			h.bins[tc.pkgMgr] = true
			// Even if bare iptables binary is present with empty ACCEPT chain, state must be none.
			h.bins["iptables"] = true
			h.handler = func(_, name string, args ...string) (string, error) {
				if name == "iptables" && strings.Join(args, " ") == "-w 5 -S" {
					return "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n", nil
				}
				return "", nil
			}
			fm := newFirewallManagerWithEnv(env)
			snap, err := fm.Snapshot(context.Background())
			if err != nil {
				t.Fatalf("Snapshot: %v", err)
			}
			if snap.Summary.State != protocol.FirewallStateNone || snap.Summary.Backend != protocol.FirewallBackendNone {
				t.Fatalf("expected none state, got %+v", snap.Summary)
			}
			if snap.Summary.RecommendedInstall != tc.wantRec {
				t.Fatalf("RecommendedInstall = %s, want %s", snap.Summary.RecommendedInstall, tc.wantRec)
			}
			if !slices.Equal(snap.Summary.InstallOptions, tc.wantOptions) {
				t.Fatalf("InstallOptions = %v, want %v", snap.Summary.InstallOptions, tc.wantOptions)
			}
			if slices.Contains(snap.Summary.InstallOptions, protocol.FirewallBackendIptables) {
				t.Fatalf("iptables must not be in InstallOptions")
			}
		})
	}
}

func TestSSHPortDetectionPriorityAndFallbacks(t *testing.T) {
	t.Run("sshd -T multi-port", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["sshd"] = true
		h.handler = func(_, name string, args ...string) (string, error) {
			if name == "sshd" && len(args) == 1 && args[0] == "-T" {
				return "port 2222\nport 22\nport 2222\n", nil
			}
			return "", errors.New("fail")
		}
		fm := newFirewallManagerWithEnv(env)
		ports := fm.detectSSHPorts(context.Background())
		if !slices.Equal(ports, []int{22, 2222}) {
			t.Fatalf("got %v, want [22 2222]", ports)
		}
	})

	t.Run("ss -tlnp fallback", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["ss"] = true
		h.handler = func(_, name string, args ...string) (string, error) {
			if name == "ss" {
				return "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 128 0.0.0.0:2022 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\nLISTEN 0 128 [::]:2022 [::]:* users:((\"sshd\",pid=100,fd=4))\nLISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"sing-box\",pid=200,fd=5))\n", nil
			}
			return "", errors.New("fail")
		}
		fm := newFirewallManagerWithEnv(env)
		ports := fm.detectSSHPorts(context.Background())
		if !slices.Equal(ports, []int{2022}) {
			t.Fatalf("got %v, want [2022]", ports)
		}
	})

	t.Run("sshd_config and proc net tcp fallback", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.files["/etc/ssh/sshd_config"] = "Port 2200\nPort 2222\n"
		h.files["/proc/net/tcp"] = "  sl  local_address rem_address   st\n   0: 00000000:08AE 00000000:0000 0A\n   1: 00000000:01BB 00000000:0000 0A\n"
		fm := newFirewallManagerWithEnv(env)
		ports := fm.detectSSHPorts(context.Background())
		// 0x08AE == 2222
		if !slices.Equal(ports, []int{2222}) {
			t.Fatalf("got %v, want [2222]", ports)
		}
	})
}

func TestLockoutGuardOptimisticLockAndValidation(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["ufw"] = true
	h.bins["sshd"] = true

	ufwRules := "[ 1] 2222/tcp                   ALLOW IN    Anywhere                   # ssh\n[ 2] 443/tcp                    ALLOW IN    Anywhere                   # singbox-panel:vless\n"
	h.handler = func(_, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "sshd -T":
			return "port 2222\n", nil
		case "ufw status verbose":
			return "Status: active\nDefault: deny (incoming), allow (outgoing)\n", nil
		case "ufw status numbered":
			return "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n" + ufwRules, nil
		}
		if name == "ufw" {
			return "Rule updated", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	ctx := context.Background()
	snap, err := fm.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if !snap.Rules[0].Protected {
		t.Fatalf("expected SSH port 2222 rule to be protected")
	}

	// 1. Input validation failures.
	badSpecs := []protocol.FirewallRuleSpec{
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: "0"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: "9000:8000"},
		{Direction: "in", Action: "allow", Protocol: "icmp", Port: "80"},
		{Direction: "in", Action: "allow", Protocol: "any", Port: "80"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: "80", Source: "999.1.1.1"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: "80", Source: "10.0.0.1", Family: "ipv6"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: "80", Comment: "bad;comment"},
		{Direction: "in", Action: "allow", Protocol: "tcp", Port: "80", Comment: "line1\nline2"},
	}
	for _, sp := range badSpecs {
		if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{Spec: sp}); err == nil {
			t.Fatalf("expected validation error for spec %+v", sp)
		}
	}

	// 2. Optimistic lock mismatch.
	if _, err := fm.DeleteRule(ctx, protocol.FirewallDeleteRuleCmd{
		RuleID:       "ufw:2",
		ExpectedHash: "stale-hash",
	}); err == nil || !strings.Contains(err.Error(), "ruleset changed") {
		t.Fatalf("expected ruleset changed error, got %v", err)
	}

	// 3. Reject deleting protected SSH rule without HighRiskConfirmed.
	if _, err := fm.DeleteRule(ctx, protocol.FirewallDeleteRuleCmd{
		RuleID:       "ufw:1",
		ExpectedHash: snap.RulesetHash,
	}); err == nil || !strings.Contains(err.Error(), "high_risk_confirmed") {
		t.Fatalf("expected high_risk_confirmed error, got %v", err)
	}

	// 4. Reject adding a DENY rule blocking protected SSH port without HighRiskConfirmed.
	if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
		ExpectedHash: snap.RulesetHash,
		Spec: protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionDeny,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      "2222",
		},
	}); err == nil || !strings.Contains(err.Error(), "high_risk_confirmed") {
		t.Fatalf("expected high_risk_confirmed error for blocking SSH, got %v", err)
	}
}

func TestDeadMansSwitchConfirmAndAutoRollback(t *testing.T) {
	t.Run("manual confirm persists firewalld", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["firewall-cmd"] = true
		h.bins["systemctl"] = true
		h.bins["sshd"] = true

		running := false
		zoneTarget := "default"
		ports := []string{}
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch {
			case key == "sshd -T":
				return "port 22\n", nil
			case key == "firewall-cmd --state":
				if running {
					return "running", nil
				}
				return "not running", errors.New("exit 252")
			case key == "systemctl start firewalld":
				running = true
				return "", nil
			case strings.HasPrefix(key, "firewall-cmd --get-default-zone") || strings.HasPrefix(key, "firewall-cmd --permanent --get-default-zone"):
				return "public", nil
			case key == "firewall-cmd --zone=public --list-all" || key == "firewall-cmd --permanent --zone=public --list-all":
				return fmt.Sprintf("public\n  target: %s\n  services: ssh\n  ports: %s\n", zoneTarget, strings.Join(ports, " ")), nil
			case strings.HasPrefix(key, "firewall-cmd --zone=public --add-port="):
				p := strings.TrimPrefix(key, "firewall-cmd --zone=public --add-port=")
				if !slices.Contains(ports, p) {
					ports = append(ports, p)
				}
				return "success", nil
			case strings.HasPrefix(key, "firewall-cmd --zone=public --set-target="):
				zoneTarget = strings.TrimPrefix(key, "firewall-cmd --zone=public --set-target=")
				return "success", nil
			case key == "firewall-cmd --runtime-to-permanent" || strings.HasPrefix(key, "systemctl "):
				return "success", nil
			}
			return "", nil
		}

		fm := newFirewallManagerWithEnv(env)
		defer fm.close()
		ctx := context.Background()

		en := true
		res, err := fm.SetState(ctx, protocol.FirewallSetStateCmd{
			Enabled:              &en,
			DefaultInboundPolicy: "deny",
			AllowPorts:           []protocol.FirewallPortSpec{{Port: 8443, Protocol: "tcp", Tag: "tuic"}},
		}, )
		if err != nil {
			t.Fatalf("SetState: %v", err)
		}
		if !res.PendingConfirm || res.TransactionID == "" || res.RollbackSeconds != 60 {
			t.Fatalf("expected pending confirm tx, got %+v", res)
		}
		if !slices.Contains(ports, "22/tcp") || !slices.Contains(ports, "8443/tcp") {
			t.Fatalf("expected SSH and allow_ports pre-allowed, got %v", ports)
		}
		if h.hasCmd("--runtime-to-permanent") {
			t.Fatalf("must not persist firewalld before confirm")
		}

		// Summary shows pending transaction.
		sum := fm.Summary(ctx)
		if sum.PendingTransactionID != res.TransactionID {
			t.Fatalf("Summary PendingTransactionID = %q, want %q", sum.PendingTransactionID, res.TransactionID)
		}

		confirmRes, err := fm.Confirm(ctx, protocol.FirewallTransactionCmd{TransactionID: res.TransactionID})
		if err != nil {
			t.Fatalf("Confirm: %v", err)
		}
		if confirmRes.PendingConfirm {
			t.Fatalf("expected PendingConfirm=false after confirm")
		}
		if !h.hasCmd("firewall-cmd --runtime-to-permanent") {
			t.Fatalf("expected --runtime-to-permanent after confirm")
		}
	})

	t.Run("auto rollback on timer expiration", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		env.rollbackDuration = 30 * time.Millisecond
		h.bins["ufw"] = true
		h.bins["sshd"] = true

		active := false
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch key {
			case "sshd -T":
				return "port 22\n", nil
			case "ufw status verbose":
				if active {
					return "Status: active\nDefault: deny (incoming)\n", nil
				}
				return "Status: inactive\n", nil
			case "ufw status numbered":
				return "[ 1] 22/tcp ALLOW IN Anywhere\n", nil
			case "ufw show added":
				return "", nil
			case "ufw --force enable":
				active = true
				return "Firewall is active", nil
			case "ufw disable":
				active = false
				return "Firewall stopped", nil
			}
			return "OK", nil
		}

		fm := newFirewallManagerWithEnv(env)
		defer fm.close()
		ctx := context.Background()

		en := true
		res, err := fm.SetState(ctx, protocol.FirewallSetStateCmd{Enabled: &en, DefaultInboundPolicy: "deny"})
		if err != nil {
			t.Fatalf("SetState: %v", err)
		}
		if !res.PendingConfirm {
			t.Fatalf("expected pending confirm")
		}

		// Wait for dead-man's switch timer to trigger automatic rollback.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			snap, _ := fm.Snapshot(ctx)
			if !snap.Summary.Active && snap.Summary.PendingTransactionID == "" {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("expected firewall to auto-rollback to inactive after timer expiry")
	})

	t.Run("install with enable and manual rollback", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["apt-get"] = true
		h.bins["sshd"] = true
		h.files["/etc/os-release"] = "ID=ubuntu\nID_LIKE=debian\n"

		ufwActive := false
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch key {
			case "sshd -T":
				return "port 22\n", nil
			case "apt-get update":
				return "ok", nil
			case "apt-get install -y ufw":
				h.mu.Lock()
				h.bins["ufw"] = true
				h.mu.Unlock()
				return "installed ufw", nil
			case "ufw status verbose":
				if ufwActive {
					return "Status: active\nDefault: deny (incoming)\n", nil
				}
				return "Status: inactive\n", nil
			case "ufw status numbered":
				return "[ 1] 22/tcp ALLOW IN Anywhere # singbox-panel:ssh\n", nil
			case "ufw --force enable":
				ufwActive = true
				return "active", nil
			case "ufw disable":
				ufwActive = false
				return "disabled", nil
			}
			return "ok", nil
		}

		fm := newFirewallManagerWithEnv(env)
		defer fm.close()
		ctx := context.Background()

		var progressLines []string
		res, err := fm.Install(ctx, protocol.FirewallInstallCmd{
			Backend:    "ufw",
			Enable:     true,
			AllowPorts: []protocol.FirewallPortSpec{{Port: 443, Protocol: "tcp", Tag: "vless"}},
		}, func(line, _ string) {
			progressLines = append(progressLines, line)
		})
		if err != nil {
			t.Fatalf("Install: %v", err)
		}
		if len(progressLines) == 0 || !res.PendingConfirm || !res.Snapshot.Summary.Active {
			t.Fatalf("unexpected install result: %+v progress=%v", res, progressLines)
		}

		rbRes, err := fm.Rollback(ctx, protocol.FirewallTransactionCmd{TransactionID: res.TransactionID})
		if err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		if rbRes.Snapshot.Summary.Active {
			t.Fatalf("expected ufw to be disabled after rolling back Install")
		}
	})
}

func TestAgentFirewallCommandWiring(t *testing.T) {
	// Verify every firewall command has bounded timeout and mutation flags.
	for _, cmd := range []protocol.MessageType{
		protocol.CmdFirewallGet,
		protocol.CmdFirewallUpsertRule,
		protocol.CmdFirewallDeleteRule,
		protocol.CmdFirewallSyncPorts,
		protocol.CmdFirewallSetState,
		protocol.CmdFirewallInstall,
		protocol.CmdFirewallConfirm,
		protocol.CmdFirewallRollback,
	} {
		if timeout := commandTimeout(cmd); timeout <= 0 {
			t.Fatalf("command %s timeout = %s", cmd, timeout)
		}
		if cmd == protocol.CmdFirewallGet && commandMutates(cmd) {
			t.Fatalf("CmdFirewallGet must not mutate")
		}
		if cmd != protocol.CmdFirewallGet && !commandMutates(cmd) {
			t.Fatalf("%s must be marked mutating", cmd)
		}
	}

	h, env := newMockFirewallHost(t)
	h.bins["ufw"] = true
	h.handler = func(_, name string, args ...string) (string, error) {
		if name == "ufw" && strings.Join(args, " ") == "status verbose" {
			return "Status: active\nDefault: deny (incoming)\n", nil
		}
		if name == "ufw" && strings.Join(args, " ") == "status numbered" {
			return "[ 1] 22/tcp ALLOW IN Anywhere\n", nil
		}
		return "", nil
	}

	a := &Agent{firewall: newFirewallManagerWithEnv(env)}
	res := a.onCommand(context.Background(), protocol.Envelope{
		Type: protocol.CmdFirewallGet,
		ID:   "fw-get-1",
	})
	if !res.OK {
		t.Fatalf("CmdFirewallGet failed: %s", res.Error)
	}
	var snap protocol.FirewallSnapshot
	if err := json.Unmarshal(res.Data, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if snap.Summary.Backend != protocol.FirewallBackendUFW || snap.RulesetHash == "" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
