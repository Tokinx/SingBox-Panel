package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

func TestUFWBackendAddBeforeDeleteAndSyncPorts(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["ufw"] = true
	h.bins["sshd"] = true

	// Simulated rule table in UFW.
	rules := []string{
		"22/tcp                     ALLOW IN    Anywhere                   # singbox-panel:ssh",
		"80/tcp                     ALLOW IN    Anywhere                   # singbox-panel:old-http",
		"8080/tcp                   ALLOW IN    10.0.0.0/8                 # user-api",
		"25/tcp                     DENY OUT    Anywhere",
	}

	renderNumbered := func() string {
		var sb strings.Builder
		sb.WriteString("Status: active\n\n     To                         Action      From\n     --                         ------      ----\n")
		for i, r := range rules {
			sb.WriteString(fmt.Sprintf("[%2d] %s\n", i+1, r))
		}
		return sb.String()
	}

	var opOrder []string
	h.handler = func(_, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch {
		case key == "sshd -T":
			return "port 22\n", nil
		case key == "ufw status verbose":
			return "Status: active\nDefault: deny (incoming), allow (outgoing)\n", nil
		case key == "ufw status numbered":
			return renderNumbered(), nil
		case strings.HasPrefix(key, "ufw --force delete "):
			opOrder = append(opOrder, "delete:"+args[2])
			var idx int
			_, _ = fmt.Sscanf(args[2], "%d", &idx)
			if idx >= 1 && idx <= len(rules) {
				rules = append(rules[:idx-1], rules[idx:]...)
			}
			return "Rule deleted", nil
		case name == "ufw" && (args[0] == "allow" || args[0] == "deny" || args[0] == "reject"):
			opOrder = append(opOrder, "add:"+strings.Join(args, " "))
			// Parse port/proto/source/comment minimally for simulated state.
			port := ""
			proto := "tcp"
			src := "Anywhere"
			comment := ""
			for i := 0; i < len(args); i++ {
				switch args[i] {
				case "port":
					port = args[i+1]
					i++
				case "proto":
					proto = args[i+1]
					i++
				case "from":
					if args[i+1] != "any" {
						src = args[i+1]
					}
					i++
				case "comment":
					comment = args[i+1]
					i++
				}
			}
			line := fmt.Sprintf("%-26s ALLOW IN    %-26s", port+"/"+proto, src)
			if comment != "" {
				line += " # " + comment
			}
			rules = append(rules, line)
			return "Rule added", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	ctx := context.Background()
	snap, err := fm.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Rules) != 3 {
		t.Fatalf("expected 3 inbound port rules (OUT rule filtered), got %d: %+v", len(snap.Rules), snap.Rules)
	}
	if snap.Rules[0].Origin != protocol.FirewallRuleOriginPanel || !snap.Rules[0].Protected {
		t.Fatalf("rule 0 should be protected panel SSH: %+v", snap.Rules[0])
	}
	if snap.Rules[2].Origin != protocol.FirewallRuleOriginUser || !snap.Rules[2].Editable {
		t.Fatalf("rule 2 should be editable user rule: %+v", snap.Rules[2])
	}

	// Update user rule 3 (8080/tcp -> 8443/tcp): must add new rule BEFORE deleting old rule.
	opOrder = nil
	res, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
		RuleID:       "ufw:3",
		ExpectedHash: snap.RulesetHash,
		Spec: protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      "8443",
			Source:    "10.0.0.0/8",
			Comment:   "user-api-v2",
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule update: %v", err)
	}
	if len(opOrder) != 2 || !strings.HasPrefix(opOrder[0], "add:") || opOrder[1] != "delete:3" {
		t.Fatalf("expected add-before-delete order, got %v", opOrder)
	}

	// SyncPorts: keep SSH (Protected), remove old-http (80/tcp), add 443/tcp.
	syncRes, err := fm.SyncPorts(ctx, protocol.FirewallSyncPortsCmd{
		ExpectedHash: res.Snapshot.RulesetHash,
		Ports:        []protocol.FirewallPortSpec{{Port: 443, Protocol: "tcp", Tag: "vless-443"}},
	})
	if err != nil {
		t.Fatalf("SyncPorts: %v", err)
	}
	var ports []string
	for _, r := range syncRes.Snapshot.Rules {
		ports = append(ports, r.Port)
	}
	if !slices.Contains(ports, "22") || !slices.Contains(ports, "443") || slices.Contains(ports, "80") {
		t.Fatalf("unexpected ports after SyncPorts: %v", ports)
	}
}

func TestNFTablesDriverNoGlobalFlushAndPrevalidates(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["nft"] = true
	h.bins["sshd"] = true

	ruleset := map[string]any{
		"nftables": []any{
			map[string]any{"table": map[string]any{"family": "inet", "name": "singbox_panel", "handle": 1}},
			map[string]any{"chain": map[string]any{"family": "inet", "table": "singbox_panel", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "singbox_panel", "chain": "input", "handle": 2,
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "iifname"}}, "right": "lo"}},
					map[string]any{"accept": nil},
				},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "singbox_panel", "chain": "input", "handle": 3,
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "in", "left": map[string]any{"ct": map[string]any{"key": "state"}}, "right": []string{"established", "related"}}},
					map[string]any{"accept": nil},
				},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "singbox_panel", "chain": "input", "handle": 4,
				"comment": "singbox-panel:ssh",
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 22}},
					map[string]any{"accept": nil},
				},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "singbox_panel", "chain": "input", "handle": 5,
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 8080}},
					map[string]any{"accept": nil},
				},
			}},
		},
	}

	var scripts []string
	h.handler = func(stdin, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "sshd -T":
			return "port 22\n", nil
		case "nft -j list ruleset":
			raw, _ := json.Marshal(ruleset)
			return string(raw), nil
		case "nft list table inet singbox_panel":
			return "table inet singbox_panel {\n  chain input {\n    type filter hook input priority filter; policy drop;\n  }\n}\n", nil
		case "nft -c -f -", "nft -f -":
			if strings.Contains(stdin, "flush ruleset") {
				return "", fmt.Errorf("FORBIDDEN global flush ruleset in script:\n%s", stdin)
			}
			scripts = append(scripts, key+":\n"+stdin)
			return "", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	ctx := context.Background()
	snap, err := fm.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.Backend != protocol.FirewallBackendNftables || snap.Summary.DefaultInboundPolicy != "deny" {
		t.Fatalf("unexpected nftables summary: %+v", snap.Summary)
	}
	if len(snap.Rules) != 2 {
		t.Fatalf("expected only 2 inbound port rules (lo/ct baseline rules filtered), got %d: %+v", len(snap.Rules), snap.Rules)
	}
	if !snap.Rules[0].Protected || snap.Rules[0].Origin != protocol.FirewallRuleOriginPanel {
		t.Fatalf("expected SSH rule to be protected panel rule: %+v", snap.Rules[0])
	}
	if snap.Rules[1].Origin != protocol.FirewallRuleOriginUser || !snap.Rules[1].Editable {
		t.Fatalf("expected 8080 rule to be editable user rule: %+v", snap.Rules[1])
	}

	// Update user rule: must pre-validate with nft -c -f - before nft -f -.
	scripts = nil
	if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
		RuleID:       snap.Rules[1].ID,
		ExpectedHash: snap.RulesetHash,
		Spec: protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      "8443:8450",
			Source:    "192.168.1.0/24",
			Comment:   "custom-range",
		},
	}); err != nil {
		t.Fatalf("UpsertRule: %v", err)
	}
	if len(scripts) != 2 || !strings.HasPrefix(scripts[0], "nft -c -f -") || !strings.HasPrefix(scripts[1], "nft -f -") {
		t.Fatalf("expected nft -c -f - followed by nft -f -, got %v", scripts)
	}
	if !strings.Contains(scripts[1], "add rule inet singbox_panel input") || !strings.Contains(scripts[1], "delete rule inet singbox_panel input handle 5") {
		t.Fatalf("expected atomic add+delete in nft script:\n%s", scripts[1])
	}

	// SetState must include lo, ct state, ipv6 ndp, and ssh ports without flush ruleset.
	scripts = nil
	en := true
	if _, err := fm.SetState(ctx, protocol.FirewallSetStateCmd{
		Enabled:              &en,
		DefaultInboundPolicy: "deny",
		AllowPorts:           []protocol.FirewallPortSpec{{Port: 443, Protocol: "tcp", Tag: "hy2"}},
	}); err != nil {
		t.Fatalf("SetState: %v", err)
	}
	if len(scripts) < 2 {
		t.Fatalf("expected validation + apply scripts, got %d", len(scripts))
	}
	applied := scripts[1]
	for _, want := range []string{`iifname "lo"`, `ct state established,related`, `nd-neighbor-solicit`, `tcp dport 22 accept`, `tcp dport 443 accept`} {
		if !strings.Contains(applied, want) {
			t.Fatalf("expected %q in nft SetState script:\n%s", want, applied)
		}
	}
}

func TestIPTablesBackendDualStackWaitAndExactSpecDelete(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["iptables"] = true
	h.bins["ip6tables"] = true
	h.bins["iptables-save"] = true
	h.bins["ip6tables-save"] = true
	h.bins["netfilter-persistent"] = true
	h.bins["sshd"] = true

	v4Lines := []string{
		"-P INPUT DROP",
		"-P FORWARD ACCEPT",
		"-P OUTPUT ACCEPT",
		"-A INPUT -i lo -j ACCEPT",
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -p tcp --dport 22 -j ACCEPT",
		`-A INPUT -p tcp --dport 443 -m comment --comment "singbox-panel:vless" -j ACCEPT`,
		`-A INPUT -s 10.1.2.0/24 -p udp --dport 5353 -m comment --comment "lan-dns" -j ACCEPT`,
		"-A DOCKER-USER -j RETURN",
	}
	v6Lines := []string{
		"-P INPUT DROP",
		"-A INPUT -p ipv6-icmp -j ACCEPT",
		`-A INPUT -p tcp --dport 443 -m comment --comment "singbox-panel:vless" -j ACCEPT`,
	}

	h.handler = func(_, name string, args ...string) (string, error) {
		if (name == "iptables" || name == "ip6tables") && args[0] != "--version" {
			if !slices.Contains(args, "-w") {
				return "", fmt.Errorf("missing -w flag in %s %v", name, args)
			}
		}
		key := name + " " + strings.Join(args, " ")
		switch {
		case key == "sshd -T":
			return "port 22\n", nil
		case key == "iptables --version":
			return "iptables v1.8.9 (legacy)", nil
		case key == "iptables -w 5 -S" || key == "iptables -w 5 -S INPUT":
			return strings.Join(v4Lines, "\n"), nil
		case key == "ip6tables -w 5 -S" || key == "ip6tables -w 5 -S INPUT":
			return strings.Join(v6Lines, "\n"), nil
		case key == "iptables-save":
			return "*filter\n" + strings.Join(v4Lines, "\n") + "\nCOMMIT", nil
		case key == "ip6tables-save":
			return "*filter\n" + strings.Join(v6Lines, "\n") + "\nCOMMIT", nil
		case name == "iptables" && slices.Contains(args, "-A"):
			v4Lines = append(v4Lines, "-A "+strings.Join(args[3:], " "))
			return "", nil
		case name == "iptables" && slices.Contains(args, "-D"):
			target := "-A " + strings.Join(args[3:], " ")
			// Verify exact rule spec deletion (not numeric index).
			if !strings.Contains(target, "5353") && !strings.Contains(target, "443") {
				return "", fmt.Errorf("unexpected -D spec: %s", target)
			}
			v4Lines = slices.DeleteFunc(v4Lines, func(s string) bool {
				return strings.ReplaceAll(s, `"`, "") == strings.ReplaceAll(target, `"`, "")
			})
			return "", nil
		case key == "netfilter-persistent save":
			return "saved", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	ctx := context.Background()
	snap, err := fm.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.Backend != protocol.FirewallBackendIptables {
		t.Fatalf("expected iptables backend, got %s", snap.Summary.Backend)
	}

	// Find the user rule (5353/udp) and confirm DOCKER-USER non-INPUT rules are filtered out.
	var userRule protocol.FirewallRule
	for _, r := range snap.Rules {
		if r.Port == "5353" {
			userRule = r
		}
		if r.Chain == "DOCKER-USER" {
			t.Fatalf("DOCKER-USER rule should be filtered out from managed inbound port rules: %+v", r)
		}
	}
	if userRule.ID == "" || !userRule.Deletable || userRule.Origin != protocol.FirewallRuleOriginUser {
		t.Fatalf("expected editable user rule for 5353, got %+v", userRule)
	}

	if _, err := fm.DeleteRule(ctx, protocol.FirewallDeleteRuleCmd{
		RuleID:       userRule.ID,
		ExpectedHash: snap.RulesetHash,
	}); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}
	if !h.hasCmd("-D INPUT -s 10.1.2.0/24 -p udp --dport 5353") {
		t.Fatalf("expected exact rule spec deletion command, cmds=%+v", h.cmds)
	}
	if !h.hasCmd("netfilter-persistent save") {
		t.Fatalf("expected netfilter-persistent save")
	}
}

func TestFirewalldRichRulesSyncPortsAndHighRiskDeleteRollback(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["firewall-cmd"] = true
	h.bins["systemctl"] = true
	h.bins["sshd"] = true

	ports := []string{"443/tcp", "80/tcp"}
	richRules := []string{
		`rule family="ipv4" source address="10.0.0.0/8" port port="2222" protocol="tcp" accept`,
	}
	var opOrder []string

	h.handler = func(_, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch {
		case key == "sshd -T":
			return "port 2222\n", nil
		case key == "firewall-cmd --state":
			return "running", nil
		case key == "systemctl is-enabled firewalld":
			return "enabled", nil
		case key == "firewall-cmd --get-default-zone":
			return "public", nil
		case key == "firewall-cmd --zone=public --list-all":
			return fmt.Sprintf("public\n  target: DROP\n  services: dhcpv6-client\n  ports: %s\n  rich rules:\n\t%s\n",
				strings.Join(ports, " "), strings.Join(richRules, "\n\t")), nil
		case strings.HasPrefix(key, "firewall-cmd --zone=public --add-port="):
			val := strings.TrimPrefix(key, "firewall-cmd --zone=public --add-port=")
			opOrder = append(opOrder, "add-port:"+val)
			if !slices.Contains(ports, val) {
				ports = append(ports, val)
			}
			return "success", nil
		case strings.HasPrefix(key, "firewall-cmd --zone=public --remove-port="):
			val := strings.TrimPrefix(key, "firewall-cmd --zone=public --remove-port=")
			opOrder = append(opOrder, "remove-port:"+val)
			ports = slices.DeleteFunc(ports, func(s string) bool { return s == val })
			return "success", nil
		case strings.HasPrefix(key, "firewall-cmd --zone=public --add-rich-rule="):
			val := strings.TrimPrefix(key, "firewall-cmd --zone=public --add-rich-rule=")
			opOrder = append(opOrder, "add-rich:"+val)
			if !slices.Contains(richRules, val) {
				richRules = append(richRules, val)
			}
			return "success", nil
		case strings.HasPrefix(key, "firewall-cmd --zone=public --remove-rich-rule="):
			val := strings.TrimPrefix(key, "firewall-cmd --zone=public --remove-rich-rule=")
			opOrder = append(opOrder, "remove-rich:"+val)
			richRules = slices.DeleteFunc(richRules, func(s string) bool { return s == val })
			return "success", nil
		case key == "firewall-cmd --runtime-to-permanent":
			opOrder = append(opOrder, "persist")
			return "success", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	defer fm.close()
	ctx := context.Background()

	// Seed tracked panel port for 80/tcp so SyncPorts removes stale panel port 80/tcp.
	drv := fm.drivers[protocol.FirewallBackendFirewalld].(*firewalldDriver)
	if err := drv.saveTrackedState(firewalldTrackedState{Entries: map[string]string{
		"port:80/tcp": "singbox-panel:old-http",
	}}); err != nil {
		t.Fatalf("saveTrackedState: %v", err)
	}

	snap, err := fm.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	var sshRichRule protocol.FirewallRule
	for _, r := range snap.Rules {
		if r.Port == "2222" {
			sshRichRule = r
		}
	}
	if sshRichRule.ID == "" || !sshRichRule.Protected {
		t.Fatalf("expected rich rule for port 2222 to be marked Protected: %+v", snap.Rules)
	}

	// SyncPorts keeps user port 443/tcp, adds 8443/udp, removes panel port 80/tcp.
	syncRes, err := fm.SyncPorts(ctx, protocol.FirewallSyncPortsCmd{
		ExpectedHash: snap.RulesetHash,
		Ports:        []protocol.FirewallPortSpec{{Port: 8443, Protocol: "udp", Tag: "hy2"}},
	})
	if err != nil {
		t.Fatalf("SyncPorts: %v", err)
	}
	if !slices.Contains(ports, "443/tcp") || !slices.Contains(ports, "8443/udp") || slices.Contains(ports, "80/tcp") {
		t.Fatalf("unexpected firewalld ports after SyncPorts: %v", ports)
	}

	// HighRiskConfirmed delete of protected SSH rich rule starts 60s rollback tx without persisting yet.
	opOrder = nil
	delRes, err := fm.DeleteRule(ctx, protocol.FirewallDeleteRuleCmd{
		RuleID:            sshRichRule.ID,
		ExpectedHash:      syncRes.Snapshot.RulesetHash,
		HighRiskConfirmed: true,
	})
	if err != nil {
		t.Fatalf("DeleteRule with HighRiskConfirmed: %v", err)
	}
	if !delRes.PendingConfirm || delRes.RollbackSeconds != 60 {
		t.Fatalf("expected pending confirm on high-risk SSH deletion, got %+v", delRes)
	}
	if slices.Contains(opOrder, "persist") {
		t.Fatalf("must not persist firewalld before Confirm")
	}

	// Rollback restores the deleted SSH rich rule.
	rbRes, err := fm.Rollback(ctx, protocol.FirewallTransactionCmd{TransactionID: delRes.TransactionID})
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rbRes.PendingConfirm || len(richRules) != 1 {
		t.Fatalf("expected SSH rich rule restored on rollback, richRules=%v", richRules)
	}
}

func TestIPTablesNFTCompatAvoidsFalseConflictWithNFT(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["iptables"] = true
	h.bins["nft"] = true
	h.bins["sshd"] = true

	h.handler = func(_, name string, args ...string) (string, error) {
		key := name + " " + strings.Join(args, " ")
		switch key {
		case "sshd -T":
			return "port 22\n", nil
		case "iptables --version":
			return "iptables v1.8.9 (nf_tables)", nil
		case "iptables -w 5 -S":
			return "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n", nil
		case "nft -j list ruleset":
			return `{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}},{"chain":{"family":"ip","table":"filter","name":"INPUT","handle":1,"type":"filter","hook":"input","policy":"drop"}},{"rule":{"family":"ip","table":"filter","chain":"INPUT","handle":2,"expr":[{"xt":{"type":"match","name":"tcp"}},{"accept":null}]}}]}`, nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	snap, err := fm.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.State != protocol.FirewallStateActive || snap.Summary.Backend != protocol.FirewallBackendIptables {
		t.Fatalf("expected active iptables (no conflict with iptables-nft compat table), got state=%s backend=%s reason=%q",
			snap.Summary.State, snap.Summary.Backend, snap.Summary.ConflictReason)
	}
}

func TestVerifierFixesRegressionSuite(t *testing.T) {
	t.Run("firewalld port rule ID has no slash", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["firewall-cmd"] = true
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch key {
			case "firewall-cmd --state":
				return "running", nil
			case "firewall-cmd --get-default-zone":
				return "public", nil
			case "firewall-cmd --zone=public --list-all":
				return "public\n  target: DROP\n  services: ssh\n  ports: 443/tcp\n", nil
			}
			return "success", nil
		}
		fm := newFirewallManagerWithEnv(env)
		snap, err := fm.Snapshot(context.Background())
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		var portRule protocol.FirewallRule
		for _, r := range snap.Rules {
			if r.Port == "443" {
				portRule = r
			}
		}
		if portRule.ID == "" || strings.Contains(portRule.ID, "/") {
			t.Fatalf("expected firewalld port rule ID without '/', got %q", portRule.ID)
		}
		if portRule.ID != "firewalld:port:public:443:tcp" {
			t.Fatalf("unexpected port rule ID %q", portRule.ID)
		}
	})

	t.Run("ufw UpsertRule comment-only edit does not delete sole rule", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["ufw"] = true
		h.bins["sshd"] = true

		comment := "old-ssh"
		deleteCalled := false
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch {
			case key == "sshd -T":
				return "port 22\n", nil
			case key == "ufw status verbose":
				return "Status: active\nDefault: deny (incoming)\n", nil
			case key == "ufw status numbered":
				return fmt.Sprintf("Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere                   # %s\n", comment), nil
			case name == "ufw" && args[0] == "allow":
				// Simulate UFW updating comment in-place on identical tuple without adding a 2nd rule.
				for i := 0; i < len(args)-1; i++ {
					if args[i] == "comment" {
						comment = args[i+1]
					}
				}
				return "Rule updated", nil
			case name == "ufw" && slices.Contains(args, "delete"):
				deleteCalled = true
				return "Rule deleted", nil
			}
			return "", nil
		}

		fm := newFirewallManagerWithEnv(env)
		ctx := context.Background()
		snap, err := fm.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}

		res, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
			RuleID:       snap.Rules[0].ID,
			ExpectedHash: snap.RulesetHash,
			Spec: protocol.FirewallRuleSpec{
				Direction: protocol.FirewallDirectionIn,
				Action:    protocol.FirewallActionAllow,
				Protocol:  protocol.FirewallProtocolTCP,
				Port:      "22",
				Comment:   "new-ssh",
			},
		})
		if err != nil {
			t.Fatalf("UpsertRule: %v", err)
		}
		if deleteCalled {
			t.Fatalf("ufw delete must NOT be called when UFW updated/deduplicated rule in place")
		}
		if len(res.Snapshot.Rules) != 1 || res.Snapshot.Rules[0].Comment != "new-ssh" {
			t.Fatalf("expected sole rule preserved with updated comment, got %+v", res.Snapshot.Rules)
		}
	})

	t.Run("nftables UpsertRule rejects non-inbound direction", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["nft"] = true
		h.bins["sshd"] = true
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch key {
			case "sshd -T":
				return "port 22\n", nil
			case "nft -j list ruleset":
				return `{"nftables":[{"table":{"family":"inet","name":"singbox_panel","handle":1}},{"chain":{"family":"inet","table":"singbox_panel","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},{"rule":{"family":"inet","table":"singbox_panel","chain":"input","handle":2,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}}]}`, nil
			}
			return "", nil
		}
		fm := newFirewallManagerWithEnv(env)
		ctx := context.Background()
		snap, err := fm.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
			ExpectedHash: snap.RulesetHash,
			Spec: protocol.FirewallRuleSpec{
				Direction: protocol.FirewallDirectionOut,
				Action:    protocol.FirewallActionDeny,
				Protocol:  protocol.FirewallProtocolTCP,
				Port:      "25",
			},
		}); err == nil || !strings.Contains(err.Error(), "inbound") {
			t.Fatalf("expected error rejecting non-inbound nftables rule, got %v", err)
		}
	})

	t.Run("iptables rejects non-inbound direction and allows inbound action update", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["iptables"] = true
		h.bins["sshd"] = true

		inputLines := []string{
			"-P INPUT DROP",
			"-A INPUT -p tcp --dport 22 -j ACCEPT",
			"-A INPUT -p tcp --dport 8080 -j ACCEPT",
		}
		h.handler = func(_, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			switch {
			case key == "sshd -T":
				return "port 22\n", nil
			case key == "iptables --version":
				return "iptables v1.8.9 (legacy)", nil
			case key == "iptables -w 5 -S":
				return strings.Join(append([]string{"-P OUTPUT ACCEPT"}, inputLines...), "\n"), nil
			case key == "iptables -w 5 -S INPUT":
				return strings.Join(inputLines, "\n"), nil
			case name == "iptables" && slices.Contains(args, "-A"):
				line := "-A " + strings.Join(args[3:], " ")
				inputLines = append(inputLines, line)
				return "", nil
			case name == "iptables" && slices.Contains(args, "-D"):
				chain := args[3]
				line := "-A " + strings.Join(args[3:], " ")
				if chain == "INPUT" {
					inputLines = slices.DeleteFunc(inputLines, func(s string) bool { return s == line })
				}
				return "", nil
			}
			return "", nil
		}

		fm := newFirewallManagerWithEnv(env)
		ctx := context.Background()
		snap, err := fm.Snapshot(ctx)
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		var targetRule protocol.FirewallRule
		for _, r := range snap.Rules {
			if r.Port == "8080" {
				targetRule = r
			}
		}
		if targetRule.ID == "" {
			t.Fatalf("expected 8080 rule")
		}

		if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
			RuleID:       targetRule.ID,
			ExpectedHash: snap.RulesetHash,
			Spec: protocol.FirewallRuleSpec{
				Direction: protocol.FirewallDirectionOut,
				Action:    protocol.FirewallActionDeny,
				Protocol:  protocol.FirewallProtocolTCP,
				Port:      "8080",
			},
		}); err == nil || !strings.Contains(err.Error(), "inbound") {
			t.Fatalf("expected non-inbound direction to be rejected, got: %v", err)
		}

		if _, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
			RuleID:       targetRule.ID,
			ExpectedHash: snap.RulesetHash,
			Spec: protocol.FirewallRuleSpec{
				Direction: protocol.FirewallDirectionIn,
				Action:    protocol.FirewallActionDeny,
				Protocol:  protocol.FirewallProtocolTCP,
				Port:      "8080",
			},
		}); err != nil {
			t.Fatalf("UpsertRule inbound action update: %v", err)
		}
		if !h.hasCmd("iptables -w 5 -A INPUT -p tcp --dport 8080 -j DROP") {
			t.Fatalf("expected new DROP rule added to INPUT chain, cmds=%+v", h.cmds)
		}
		if !h.hasCmd("iptables -w 5 -D INPUT -p tcp --dport 8080 -j ACCEPT") {
			t.Fatalf("expected old ACCEPT rule deleted from INPUT chain, cmds=%+v", h.cmds)
		}
	})
}

func TestPortRuleScopingAndStateNewParsing(t *testing.T) {
	t.Run("nftables_counter_and_ct_state_new_are_editable_and_non_port_rules_filtered", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["nft"] = true
		h.bins["sshd"] = true

		nftDoc := map[string]any{
			"nftables": []any{
				map[string]any{"metainfo": map[string]any{"version": "1.0.9"}},
				map[string]any{"table": map[string]any{"family": "inet", "name": "filter"}},
				map[string]any{"chain": map[string]any{"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
				map[string]any{"chain": map[string]any{"family": "inet", "table": "filter", "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
				map[string]any{"chain": map[string]any{"family": "inet", "table": "filter", "name": "output", "type": "filter", "hook": "output", "prio": 0, "policy": "accept"}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "input", "handle": 1,
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "iifname"}}, "right": "lo"}},
						map[string]any{"accept": nil},
					},
				}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "input", "handle": 2,
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "in", "left": map[string]any{"ct": map[string]any{"key": "state"}}, "right": []any{"established", "related"}}},
						map[string]any{"accept": nil},
					},
				}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "input", "handle": 3,
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "ip", "field": "saddr"}}, "right": map[string]any{"prefix": map[string]any{"addr": "172.17.0.0", "len": 16}}}},
						map[string]any{"accept": nil},
					},
				}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "forward", "handle": 4,
					"expr": []any{map[string]any{"accept": nil}},
				}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "output", "handle": 5,
					"expr": []any{map[string]any{"accept": nil}},
				}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "input", "handle": 6,
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 22}},
						map[string]any{"match": map[string]any{"op": "in", "left": map[string]any{"ct": map[string]any{"key": "state"}}, "right": "new"}},
						map[string]any{"counter": map[string]any{"packets": 10, "bytes": 600}},
						map[string]any{"accept": nil},
					},
				}},
				map[string]any{"rule": map[string]any{
					"family": "inet", "table": "filter", "chain": "input", "handle": 7,
					"expr": []any{
						map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 443}},
						map[string]any{"counter": map[string]any{"packets": 42, "bytes": 4096}},
						map[string]any{"accept": nil},
					},
				}},
			},
		}
		rawNFT, _ := json.Marshal(nftDoc)
		h.handler = func(_, name string, args ...string) (string, error) {
			joined := strings.Join(args, " ")
			switch {
			case name == "sshd" && joined == "-T":
				return "port 22\n", nil
			case name == "nft" && joined == "-j list ruleset":
				return string(rawNFT), nil
			}
			return "", nil
		}

		fm := newFirewallManagerWithEnv(env)
		snap, err := fm.Snapshot(context.Background())
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		if len(snap.Rules) != 2 {
			t.Fatalf("expected exactly 2 port rules, got %d: %+v", len(snap.Rules), snap.Rules)
		}
		if snap.Rules[0].Port != "22" || snap.Rules[0].Origin != protocol.FirewallRuleOriginUser || !snap.Rules[0].Editable || !snap.Rules[0].Protected {
			t.Fatalf("unexpected rule 22 classification: %+v", snap.Rules[0])
		}
		if snap.Rules[1].Port != "443" || snap.Rules[1].Origin != protocol.FirewallRuleOriginUser || !snap.Rules[1].Editable || snap.Rules[1].Protected {
			t.Fatalf("unexpected rule 443 classification: %+v", snap.Rules[1])
		}
	})

	t.Run("iptables_state_new_is_editable_and_non_port_rules_filtered", func(t *testing.T) {
		h, env := newMockFirewallHost(t)
		h.bins["iptables"] = true
		h.bins["sshd"] = true

		h.handler = func(_, name string, args ...string) (string, error) {
			joined := strings.Join(args, " ")
			switch {
			case name == "sshd" && joined == "-T":
				return "port 22\n", nil
			case name == "iptables" && joined == "--version":
				return "iptables v1.8.9 (nf_tables)", nil
			case name == "iptables" && joined == "-w 5 -S":
				return strings.Join([]string{
					"-P INPUT DROP",
					"-P FORWARD DROP",
					"-P OUTPUT ACCEPT",
					"-A INPUT -i lo -j ACCEPT",
					"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
					"-A INPUT -s 172.17.0.0/16 -j ACCEPT",
					"-A INPUT -p icmp -j ACCEPT",
					"-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT",
					"-A INPUT -p tcp -m conntrack --ctstate NEW --dport 443 -j ACCEPT",
					"-A FORWARD -j DOCKER-USER",
				}, "\n"), nil
			}
			return "", nil
		}

		fm := newFirewallManagerWithEnv(env)
		snap, err := fm.Snapshot(context.Background())
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		if len(snap.Rules) != 2 {
			t.Fatalf("expected 2 inbound port rules, got %d: %+v", len(snap.Rules), snap.Rules)
		}
		if snap.Rules[0].Port != "22" || snap.Rules[0].Origin != protocol.FirewallRuleOriginUser || !snap.Rules[0].Editable || !snap.Rules[0].Protected {
			t.Fatalf("unexpected iptables rule 22: %+v", snap.Rules[0])
		}
		if snap.Rules[1].Port != "443" || snap.Rules[1].Origin != protocol.FirewallRuleOriginUser || !snap.Rules[1].Editable || snap.Rules[1].Protected {
			t.Fatalf("unexpected iptables rule 443: %+v", snap.Rules[1])
		}
	})

	t.Run("validation_rejects_empty_port_non_inbound_and_icmp", func(t *testing.T) {
		for _, spec := range []protocol.FirewallRuleSpec{
			{Direction: protocol.FirewallDirectionOut, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolTCP, Port: "80"},
			{Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolTCP, Port: ""},
			{Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolICMP, Port: ""},
			{Direction: protocol.FirewallDirectionIn, Action: protocol.FirewallActionAllow, Protocol: protocol.FirewallProtocolAny, Port: "443"},
		} {
			if _, err := validateRuleSpec(spec); err == nil {
				t.Fatalf("expected validation error for spec %+v", spec)
			}
		}
	})
}

func TestIPTables1PanelSubchainDetectionAndManagement(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["iptables"] = true
	h.bins["ip6tables"] = true
	h.bins["nft"] = true
	h.bins["sshd"] = true

	v4Lines := []string{
		"-P INPUT ACCEPT",
		"-P FORWARD DROP",
		"-P OUTPUT ACCEPT",
		"-N 1PANEL_BASIC_BEFORE",
		"-N 1PANEL_BASIC",
		"-N 1PANEL_INPUT",
		"-N 1PANEL_BASIC_AFTER",
		"-N DOCKER-USER",
		"-A INPUT -i lo -j ACCEPT",
		"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A INPUT -j 1PANEL_BASIC_BEFORE",
		"-A INPUT -j 1PANEL_BASIC",
		"-A INPUT -j 1PANEL_INPUT",
		"-A INPUT -j 1PANEL_BASIC_AFTER",
		"-A 1PANEL_BASIC -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A 1PANEL_BASIC -p tcp -m tcp --dport 8443 -j ACCEPT",
		"-A 1PANEL_INPUT -p udp -m udp --dport 443 -j ACCEPT",
		"-A 1PANEL_INPUT -p tcp -m tcp --dport 443 -j ACCEPT",
		"-A 1PANEL_INPUT -p tcp -m tcp --dport 80 -j ACCEPT",
		"-A 1PANEL_INPUT -p tcp -m tcp --dport 14469 -j ACCEPT",
		"-A 1PANEL_BASIC_AFTER -j DROP",
		"-A DOCKER-USER -p tcp --dport 9000 -j DROP",
	}
	v6Lines := []string{
		"-P INPUT ACCEPT",
		"-P FORWARD DROP",
		"-P OUTPUT ACCEPT",
		"-N 1PANEL_BASIC",
		"-N 1PANEL_INPUT",
		"-N 1PANEL_BASIC_AFTER",
		"-A INPUT -j 1PANEL_BASIC",
		"-A INPUT -j 1PANEL_INPUT",
		"-A INPUT -j 1PANEL_BASIC_AFTER",
		"-A 1PANEL_BASIC -p tcp -m tcp --dport 22 -j ACCEPT",
		"-A 1PANEL_BASIC -p tcp -m tcp --dport 8443 -j ACCEPT",
		"-A 1PANEL_INPUT -p udp -m udp --dport 443 -j ACCEPT",
		"-A 1PANEL_INPUT -p tcp -m tcp --dport 443 -j ACCEPT",
		"-A 1PANEL_INPUT -p tcp -m tcp --dport 80 -j ACCEPT",
		"-A 1PANEL_BASIC_AFTER -j DROP",
	}

	// Simulate iptables-nft compat tables in nft -j list ruleset alongside one xt rule.
	nftDoc := map[string]any{
		"nftables": []any{
			map[string]any{"table": map[string]any{"family": "ip", "name": "filter"}},
			map[string]any{"chain": map[string]any{"family": "ip", "table": "filter", "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
			map[string]any{"chain": map[string]any{"family": "ip", "table": "filter", "name": "1PANEL_INPUT"}},
			map[string]any{"rule": map[string]any{
				"family": "ip", "table": "filter", "chain": "INPUT", "handle": 10,
				"expr": []any{map[string]any{"xt": map[string]any{"type": "match", "name": "addrtype"}}, map[string]any{"drop": nil}},
			}},
		},
	}
	rawNFT, _ := json.Marshal(nftDoc)

	filterChainLines := func(lines []string, chain string) string {
		var out []string
		for _, l := range lines {
			if strings.HasPrefix(l, "-A "+chain+" ") || strings.HasPrefix(l, "-P "+chain+" ") {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}

	applyMutation := func(lines []string, args []string) []string {
		switch {
		case slices.Contains(args, "-A"):
			idx := slices.Index(args, "-A")
			return append(lines, "-A "+strings.Join(args[idx+1:], " "))
		case slices.Contains(args, "-I"):
			idx := slices.Index(args, "-I")
			chain := args[idx+1]
			pos, _ := strconv.Atoi(args[idx+2])
			newLine := "-A " + chain + " " + strings.Join(args[idx+3:], " ")
			// Insert at 1-based pos within chain's -A lines.
			seen := 0
			inserted := false
			var next []string
			for _, l := range lines {
				if strings.HasPrefix(l, "-A "+chain+" ") {
					seen++
					if seen == pos && !inserted {
						next = append(next, newLine)
						inserted = true
					}
				}
				next = append(next, l)
			}
			if !inserted {
				next = append(next, newLine)
			}
			return next
		case slices.Contains(args, "-D"):
			idx := slices.Index(args, "-D")
			target := "-A " + strings.Join(args[idx+1:], " ")
			return slices.DeleteFunc(lines, func(s string) bool { return s == target })
		}
		return lines
	}

	h.handler = func(_, name string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case name == "sshd" && joined == "-T":
			return "port 22\n", nil
		case name == "nft" && joined == "-j list ruleset":
			return string(rawNFT), nil
		case name == "iptables" && joined == "--version":
			return "iptables v1.8.11 (nf_tables)", nil
		case name == "iptables" && joined == "-w 5 -S":
			return strings.Join(v4Lines, "\n"), nil
		case name == "ip6tables" && joined == "-w 5 -S":
			return strings.Join(v6Lines, "\n"), nil
		case name == "iptables" && strings.HasPrefix(joined, "-w 5 -S "):
			return filterChainLines(v4Lines, args[len(args)-1]), nil
		case name == "ip6tables" && strings.HasPrefix(joined, "-w 5 -S "):
			return filterChainLines(v6Lines, args[len(args)-1]), nil
		case name == "iptables":
			v4Lines = applyMutation(v4Lines, args)
			return "", nil
		case name == "ip6tables":
			v6Lines = applyMutation(v6Lines, args)
			return "", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	ctx := context.Background()
	snap, err := fm.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.State != protocol.FirewallStateActive || snap.Summary.Backend != protocol.FirewallBackendIptables {
		t.Fatalf("expected active iptables backend (not nftables), got state=%s backend=%s conflict=%v",
			snap.Summary.State, snap.Summary.Backend, snap.Summary.ConflictBackends)
	}
	if snap.Summary.DefaultInboundPolicy != "deny" {
		t.Fatalf("expected effective inbound policy deny from 1PANEL_BASIC_AFTER, got %q", snap.Summary.DefaultInboundPolicy)
	}
	// Expect 6 IPv4 + 5 IPv6 = 11 1Panel inbound port rules, excluding DOCKER-USER.
	if len(snap.Rules) != 11 {
		t.Fatalf("expected 11 1Panel inbound port rules, got %d: %+v", len(snap.Rules), snap.Rules)
	}
	var rule14469 protocol.FirewallRule
	for _, r := range snap.Rules {
		if r.Chain == "DOCKER-USER" {
			t.Fatalf("DOCKER-USER should be excluded: %+v", r)
		}
		if r.Origin != protocol.FirewallRuleOriginUser || !r.Editable || !r.Deletable {
			t.Fatalf("expected editable user rule, got %+v", r)
		}
		if r.Port == "22" && !r.Protected {
			t.Fatalf("expected 22/tcp to be marked Protected: %+v", r)
		}
		if r.Port == "14469" {
			rule14469 = r
		}
	}
	if rule14469.Chain != "1PANEL_INPUT" {
		t.Fatalf("expected 14469 rule in 1PANEL_INPUT, got %+v", rule14469)
	}

	// Edit 14469 -> 24469 in 1PANEL_INPUT.
	editRes, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
		RuleID:       rule14469.ID,
		ExpectedHash: snap.RulesetHash,
		Spec: protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      "24469",
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule edit in 1PANEL_INPUT: %v", err)
	}
	if !h.hasCmd("iptables -w 5 -A 1PANEL_INPUT -p tcp --dport 24469 -j ACCEPT") ||
		!h.hasCmd("iptables -w 5 -D 1PANEL_INPUT -p tcp -m tcp --dport 14469 -j ACCEPT") {
		t.Fatalf("expected in-subchain add+delete in 1PANEL_INPUT, cmds=%+v", h.cmds)
	}

	// Create new rule 8080/tcp -> inserted into INPUT after lo/ESTABLISHED (pos 3), before 1PANEL jumps.
	createRes, err := fm.UpsertRule(ctx, protocol.FirewallUpsertRuleCmd{
		ExpectedHash: editRes.Snapshot.RulesetHash,
		Spec: protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      "8080",
		},
	})
	if err != nil {
		t.Fatalf("UpsertRule create on INPUT before subchain jump: %v", err)
	}
	if !h.hasCmd("iptables -w 5 -I INPUT 3 -p tcp --dport 8080 -j ACCEPT") {
		t.Fatalf("expected new rule inserted at INPUT pos 3 (after lo/conntrack, before 1PANEL jumps), cmds=%+v", h.cmds)
	}

	// Delete the edited 24469 rule from 1PANEL_INPUT.
	var rule24469 protocol.FirewallRule
	for _, r := range createRes.Snapshot.Rules {
		if r.Port == "24469" {
			rule24469 = r
		}
	}
	if _, err := fm.DeleteRule(ctx, protocol.FirewallDeleteRuleCmd{
		RuleID:       rule24469.ID,
		ExpectedHash: createRes.Snapshot.RulesetHash,
	}); err != nil {
		t.Fatalf("DeleteRule from 1PANEL_INPUT: %v", err)
	}
	if !h.hasCmd("iptables -w 5 -D 1PANEL_INPUT -p tcp --dport 24469 -j ACCEPT") {
		t.Fatalf("expected delete from 1PANEL_INPUT, cmds=%+v", h.cmds)
	}
}

func TestNFTablesInputJumpSubchainTracking(t *testing.T) {
	h, env := newMockFirewallHost(t)
	h.bins["nft"] = true
	h.bins["sshd"] = true

	nftDoc := map[string]any{
		"nftables": []any{
			map[string]any{"table": map[string]any{"family": "inet", "name": "filter"}},
			map[string]any{"chain": map[string]any{"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}},
			map[string]any{"chain": map[string]any{"family": "inet", "table": "filter", "name": "custom_in"}},
			map[string]any{"chain": map[string]any{"family": "inet", "table": "filter", "name": "DOCKER-USER"}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "filter", "chain": "input", "handle": 1,
				"expr": []any{map[string]any{"jump": map[string]any{"target": "custom_in"}}},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "filter", "chain": "input", "handle": 2,
				"expr": []any{map[string]any{"jump": map[string]any{"target": "DOCKER-USER"}}},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "filter", "chain": "custom_in", "handle": 3,
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 443}},
					map[string]any{"accept": nil},
				},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "filter", "chain": "custom_in", "handle": 4,
				"expr": []any{map[string]any{"drop": nil}},
			}},
			map[string]any{"rule": map[string]any{
				"family": "inet", "table": "filter", "chain": "DOCKER-USER", "handle": 5,
				"expr": []any{
					map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": "tcp", "field": "dport"}}, "right": 9000}},
					map[string]any{"drop": nil},
				},
			}},
		},
	}
	rawNFT, _ := json.Marshal(nftDoc)
	h.handler = func(_, name string, args ...string) (string, error) {
		if name == "nft" && strings.Join(args, " ") == "-j list ruleset" {
			return string(rawNFT), nil
		}
		if name == "sshd" && strings.Join(args, " ") == "-T" {
			return "port 22\n", nil
		}
		return "", nil
	}

	fm := newFirewallManagerWithEnv(env)
	snap, err := fm.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Summary.Backend != protocol.FirewallBackendNftables || snap.Summary.DefaultInboundPolicy != "deny" {
		t.Fatalf("unexpected nftables subchain summary: %+v", snap.Summary)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].Port != "443" || snap.Rules[0].Chain != "custom_in" || !snap.Rules[0].Editable {
		t.Fatalf("expected only custom_in 443 editable rule (DOCKER-USER excluded), got %+v", snap.Rules)
	}
}
