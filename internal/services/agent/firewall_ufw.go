package agent

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type ufwDriver struct {
	env firewallEnv
}

func (d *ufwDriver) Name() protocol.FirewallBackend {
	return protocol.FirewallBackendUFW
}

func (d *ufwDriver) Installed(_ context.Context) bool {
	return d.env.lookPath("ufw")
}

func (d *ufwDriver) Probe(ctx context.Context) (backendProbe, error) {
	p := backendProbe{
		Backend:   protocol.FirewallBackendUFW,
		Installed: d.Installed(ctx),
	}
	if !p.Installed {
		return p, nil
	}

	verboseOut, err := d.env.run(ctx, "ufw", "status", "verbose")
	if err != nil {
		return p, err
	}

	p.Active, p.DefaultInboundPolicy = parseUFWStatusVerbose(verboseOut)
	if p.Active {
		numberedOut, err := d.env.run(ctx, "ufw", "status", "numbered")
		if err != nil {
			return p, err
		}
		p.Rules = parseUFWNumberedRules(numberedOut)
	} else {
		if addedOut, err := d.env.run(ctx, "ufw", "show", "added"); err == nil {
			p.Rules = parseUFWShowAddedRules(addedOut)
		}
	}
	return p, nil
}

func parseUFWStatusVerbose(out string) (active bool, defaultInbound string) {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "Status:"); ok {
			active = strings.EqualFold(strings.TrimSpace(rest), "active")
		} else if rest, ok := strings.CutPrefix(trimmed, "Default:"); ok {
			// Example: "deny (incoming), allow (outgoing), disabled (routed)"
			for _, part := range strings.Split(rest, ",") {
				part = strings.TrimSpace(part)
				if strings.Contains(part, "(incoming)") {
					pol := strings.Fields(part)[0]
					switch strings.ToLower(pol) {
					case "deny", "drop":
						defaultInbound = "deny"
					case "reject":
						defaultInbound = "reject"
					case "allow":
						defaultInbound = "allow"
					}
				}
			}
		}
	}
	return active, defaultInbound
}

var ufwNumberedLineRe = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+)$`)

func parseUFWNumberedRules(out string) []protocol.FirewallRule {
	var rules []protocol.FirewallRule
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		m := ufwNumberedLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			continue
		}
		num := m[1]
		body := m[2]
		rule := parseUFWNumberedRuleBody(num, body, trimmed)
		rules = append(rules, rule)
	}
	return rules
}

func parseUFWNumberedRuleBody(num, body, raw string) protocol.FirewallRule {
	comment := ""
	if idx := strings.Index(body, "#"); idx >= 0 {
		comment = strings.TrimSpace(body[idx+1:])
		body = strings.TrimSpace(body[:idx])
	}

	family := "ipv4"
	if strings.Contains(body, "(v6)") {
		family = "ipv6"
		body = strings.ReplaceAll(body, "(v6)", "")
	}

	rule := protocol.FirewallRule{
		ID:      "ufw:" + num,
		Backend: protocol.FirewallBackendUFW,
		Family:  family,
		Comment: comment,
		Raw:     raw,
		Handle:  num,
	}

	actionIdx, action, dir := findUFWActionToken(body)
	if actionIdx < 0 {
		rule.Origin = protocol.FirewallRuleOriginSystem
		rule.Direction = protocol.FirewallDirectionIn
		rule.Action = protocol.FirewallActionAllow
		rule.Protocol = protocol.FirewallProtocolAny
		return rule
	}

	toPart := strings.TrimSpace(body[:actionIdx])
	fromPart := strings.TrimSpace(body[actionIdx+len(actionTokenMatch(body[actionIdx:])):])

	rule.Action = action
	rule.Direction = dir

	// Normalize `(out)` marker or interface `on eth0`
	complex := dir != protocol.FirewallDirectionIn || strings.Contains(body, "LIMIT") || strings.Contains(toPart, " on ") || strings.Contains(fromPart, " on ")

	port, proto, toComplex := parseUFWTarget(toPart)
	if toComplex {
		complex = true
	}
	rule.Port = port
	rule.Protocol = proto

	fromClean := strings.TrimSpace(strings.TrimSuffix(fromPart, "(out)"))
	if fromClean != "" && !strings.EqualFold(fromClean, "Anywhere") {
		if norm, _, err := validateSourceCIDR(fromClean); err == nil {
			rule.Source = norm
		} else {
			complex = true
		}
	}

	if isPanelComment(comment) {
		rule.Origin = protocol.FirewallRuleOriginPanel
		rule.Editable = !complex
		rule.Deletable = !complex
	} else if complex {
		rule.Origin = protocol.FirewallRuleOriginSystem
		rule.Editable = false
		rule.Deletable = false
	} else {
		rule.Origin = protocol.FirewallRuleOriginUser
		rule.Editable = true
		rule.Deletable = true
	}

	return rule
}

func actionTokenMatch(s string) string {
	for _, tok := range []string{
		"ALLOW IN", "DENY IN", "REJECT IN", "LIMIT IN",
		"ALLOW OUT", "DENY OUT", "REJECT OUT", "LIMIT OUT",
		"ALLOW FWD", "DENY FWD", "REJECT FWD",
		"ALLOW", "DENY", "REJECT", "LIMIT",
	} {
		if strings.HasPrefix(s, tok) {
			return tok
		}
	}
	return ""
}

func findUFWActionToken(body string) (int, protocol.FirewallAction, protocol.FirewallDirection) {
	tokens := []struct {
		text string
		act  protocol.FirewallAction
		dir  protocol.FirewallDirection
	}{
		{"ALLOW IN", protocol.FirewallActionAllow, protocol.FirewallDirectionIn},
		{"DENY IN", protocol.FirewallActionDeny, protocol.FirewallDirectionIn},
		{"REJECT IN", protocol.FirewallActionReject, protocol.FirewallDirectionIn},
		{"LIMIT IN", protocol.FirewallActionAllow, protocol.FirewallDirectionIn},
		{"ALLOW OUT", protocol.FirewallActionAllow, protocol.FirewallDirectionOut},
		{"DENY OUT", protocol.FirewallActionDeny, protocol.FirewallDirectionOut},
		{"REJECT OUT", protocol.FirewallActionReject, protocol.FirewallDirectionOut},
		{"LIMIT OUT", protocol.FirewallActionAllow, protocol.FirewallDirectionOut},
		{"ALLOW FWD", protocol.FirewallActionAllow, protocol.FirewallDirectionForward},
		{"DENY FWD", protocol.FirewallActionDeny, protocol.FirewallDirectionForward},
		{"REJECT FWD", protocol.FirewallActionReject, protocol.FirewallDirectionForward},
		{"ALLOW", protocol.FirewallActionAllow, protocol.FirewallDirectionIn},
		{"DENY", protocol.FirewallActionDeny, protocol.FirewallDirectionIn},
		{"REJECT", protocol.FirewallActionReject, protocol.FirewallDirectionIn},
		{"LIMIT", protocol.FirewallActionAllow, protocol.FirewallDirectionIn},
	}
	for _, tk := range tokens {
		if idx := strings.Index(body, " "+tk.text+" "); idx >= 0 {
			return idx + 1, tk.act, tk.dir
		}
		if idx := strings.Index(body, " "+tk.text); idx >= 0 && idx+1+len(tk.text) == len(body) {
			return idx + 1, tk.act, tk.dir
		}
	}
	return -1, "", ""
}

func parseUFWTarget(toPart string) (port string, proto protocol.FirewallProtocol, complex bool) {
	toPart = strings.TrimSpace(toPart)
	if toPart == "" || strings.EqualFold(toPart, "Anywhere") {
		return "", protocol.FirewallProtocolAny, false
	}
	if strings.Contains(toPart, " ") {
		// e.g. "10.0.0.1 80/tcp" or "Anywhere on eth0"
		return "", protocol.FirewallProtocolAny, true
	}
	if pStr, prStr, ok := strings.Cut(toPart, "/"); ok {
		prStr = strings.ToLower(prStr)
		switch prStr {
		case "tcp":
			proto = protocol.FirewallProtocolTCP
		case "udp":
			proto = protocol.FirewallProtocolUDP
		case "icmp", "ipv6-icmp":
			proto = protocol.FirewallProtocolICMP
		default:
			return "", protocol.FirewallProtocolAny, true
		}
		if _, err := validatePortExpr(pStr); err != nil {
			return "", proto, true
		}
		return pStr, proto, false
	}
	if _, err := validatePortExpr(toPart); err == nil {
		return toPart, protocol.FirewallProtocolAny, false
	}
	return "", protocol.FirewallProtocolAny, true
}

func parseUFWShowAddedRules(out string) []protocol.FirewallRule {
	var rules []protocol.FirewallRule
	idx := 0
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "ufw ") {
			continue
		}
		idx++
		args := splitQuotedArgs(trimmed)
		if len(args) < 3 {
			continue
		}
		rule := protocol.FirewallRule{
			ID:        fmt.Sprintf("ufw:added:%d", idx),
			Backend:   protocol.FirewallBackendUFW,
			Origin:    protocol.FirewallRuleOriginUser,
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolAny,
			Raw:       trimmed,
			Handle:    strconv.Itoa(idx),
			Editable:  false,
			Deletable: false,
		}
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "allow":
				rule.Action = protocol.FirewallActionAllow
			case "deny":
				rule.Action = protocol.FirewallActionDeny
			case "reject":
				rule.Action = protocol.FirewallActionReject
			case "in":
				rule.Direction = protocol.FirewallDirectionIn
			case "out":
				rule.Direction = protocol.FirewallDirectionOut
			case "route":
				rule.Direction = protocol.FirewallDirectionForward
			case "comment":
				if i+1 < len(args) {
					rule.Comment = args[i+1]
					i++
				}
			case "port":
				if i+1 < len(args) {
					rule.Port = args[i+1]
					i++
				}
			case "proto":
				if i+1 < len(args) {
					switch strings.ToLower(args[i+1]) {
					case "tcp":
						rule.Protocol = protocol.FirewallProtocolTCP
					case "udp":
						rule.Protocol = protocol.FirewallProtocolUDP
					case "icmp":
						rule.Protocol = protocol.FirewallProtocolICMP
					}
					i++
				}
			case "from":
				if i+1 < len(args) && args[i+1] != "any" {
					rule.Source = args[i+1]
					if _, fam, err := validateSourceCIDR(rule.Source); err == nil {
						rule.Family = fam
					}
					i++
				}
			default:
				if strings.Contains(args[i], "/") && rule.Port == "" {
					if p, pr, c := parseUFWTarget(args[i]); !c {
						rule.Port = p
						rule.Protocol = pr
					}
				}
			}
		}
		if isPanelComment(rule.Comment) {
			rule.Origin = protocol.FirewallRuleOriginPanel
		} else if rule.Direction != protocol.FirewallDirectionIn {
			rule.Origin = protocol.FirewallRuleOriginSystem
		}
		rules = append(rules, rule)
	}
	return rules
}

func buildUFWRuleArgs(spec protocol.FirewallRuleSpec) ([]string, error) {
	var args []string
	if spec.Direction == protocol.FirewallDirectionForward {
		args = append(args, "route")
	}
	args = append(args, string(spec.Action))
	if spec.Direction == protocol.FirewallDirectionIn || spec.Direction == protocol.FirewallDirectionOut {
		args = append(args, string(spec.Direction))
	}

	if spec.Protocol != "" && spec.Protocol != protocol.FirewallProtocolAny {
		args = append(args, "proto", string(spec.Protocol))
	}

	if spec.Source != "" {
		args = append(args, "from", spec.Source)
	} else if spec.Family == "ipv6" {
		args = append(args, "from", "::/0")
	} else {
		args = append(args, "from", "any")
	}

	if spec.Port != "" {
		args = append(args, "to", "any", "port", spec.Port)
	} else if spec.Family == "ipv6" {
		args = append(args, "to", "::/0")
	} else {
		args = append(args, "to", "any")
	}

	if spec.Comment != "" {
		args = append(args, "comment", spec.Comment)
	}
	return args, nil
}

func (d *ufwDriver) UpsertRule(ctx context.Context, existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec) error {
	args, err := buildUFWRuleArgs(spec)
	if err != nil {
		return err
	}

	var beforeRules []protocol.FirewallRule
	if existing != nil {
		beforeOut, err := d.env.run(ctx, "ufw", "status", "numbered")
		if err != nil {
			return fmt.Errorf("ufw read rules before update: %w", err)
		}
		beforeRules = parseUFWNumberedRules(beforeOut)
	}

	if out, err := d.env.run(ctx, "ufw", args...); err != nil {
		return fmt.Errorf("ufw add rule: %w: %s", err, out)
	}

	if existing == nil {
		return nil
	}

	// Verify the new rule took effect before deleting the old rule.
	numberedOut, err := d.env.run(ctx, "ufw", "status", "numbered")
	if err != nil {
		return fmt.Errorf("ufw verify updated rule: %w", err)
	}
	rules := parseUFWNumberedRules(numberedOut)
	if !ufwContainsSpec(rules, spec) {
		return fmt.Errorf("ufw updated rule did not appear in active ruleset; keeping old rule")
	}

	// UFW deduplicates identical rule tuples (e.g. when only comment changes or
	// the rule already existed) by updating in place or skipping insertion.
	// If the tuple didn't change or no extra rule was added, never delete oldHandle.
	if sameUFWRuleTuple(existing, spec) || len(rules) <= len(beforeRules) {
		return nil
	}

	oldHandle := existing.Handle
	for _, r := range rules {
		if r.Raw == existing.Raw && r.Handle != "" {
			oldHandle = r.Handle
			break
		}
	}
	if oldHandle == "" {
		return fmt.Errorf("ufw old rule handle not found for deletion")
	}
	if out, err := d.env.run(ctx, "ufw", "--force", "delete", oldHandle); err != nil {
		return fmt.Errorf("ufw delete old rule %s: %w: %s", oldHandle, err, out)
	}
	return nil
}

func sameUFWRuleTuple(existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec) bool {
	if existing == nil {
		return false
	}
	if existing.Direction != spec.Direction ||
		existing.Action != spec.Action ||
		existing.Protocol != spec.Protocol ||
		existing.Port != spec.Port ||
		existing.Source != spec.Source {
		return false
	}
	if spec.Family != "" && spec.Family != "inet" && existing.Family != "" && existing.Family != spec.Family {
		return false
	}
	return true
}

func ufwContainsSpec(rules []protocol.FirewallRule, spec protocol.FirewallRuleSpec) bool {
	for _, r := range rules {
		if r.Direction == spec.Direction &&
			r.Action == spec.Action &&
			r.Protocol == spec.Protocol &&
			r.Port == spec.Port &&
			r.Source == spec.Source &&
			(spec.Comment == "" || r.Comment == spec.Comment) {
			return true
		}
	}
	return false
}

func (d *ufwDriver) DeleteRule(ctx context.Context, rule protocol.FirewallRule) error {
	if rule.Handle == "" {
		return fmt.Errorf("ufw rule %s has no rule number handle", rule.ID)
	}
	out, err := d.env.run(ctx, "ufw", "--force", "delete", rule.Handle)
	if err != nil {
		return fmt.Errorf("ufw delete %s: %w: %s", rule.Handle, err, out)
	}
	return nil
}

func (d *ufwDriver) SyncPorts(ctx context.Context, current protocol.FirewallSnapshot, ports []protocol.FirewallPortSpec) error {
	// Determine existing panel-managed port rules (excluding protected SSH rules).
	type portKey struct {
		port  string
		proto protocol.FirewallProtocol
	}
	desired := make(map[portKey]protocol.FirewallPortSpec, len(ports))
	for _, p := range ports {
		desired[portKey{strconv.Itoa(p.Port), protocol.FirewallProtocol(p.Protocol)}] = p
	}

	var toDelete []int
	present := make(map[portKey]bool)
	for _, r := range current.Rules {
		if r.Origin != protocol.FirewallRuleOriginPanel || r.Protected {
			continue
		}
		if r.Direction != protocol.FirewallDirectionIn || r.Action != protocol.FirewallActionAllow || r.Source != "" {
			continue
		}
		k := portKey{r.Port, r.Protocol}
		if _, ok := desired[k]; ok {
			present[k] = true
			continue
		}
		if num, err := strconv.Atoi(r.Handle); err == nil {
			toDelete = append(toDelete, num)
		}
	}

	// Add missing ports before removing stale ones.
	for k, p := range desired {
		if present[k] {
			continue
		}
		spec := protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocol(p.Protocol),
			Port:      strconv.Itoa(p.Port),
			Comment:   panelTagComment(p),
		}
		args, err := buildUFWRuleArgs(spec)
		if err != nil {
			return err
		}
		if out, err := d.env.run(ctx, "ufw", args...); err != nil {
			return fmt.Errorf("ufw allow %d/%s: %w: %s", p.Port, p.Protocol, err, out)
		}
	}

	// Delete stale panel rules in descending rule number order so earlier indices do not shift.
	sort.Sort(sort.Reverse(sort.IntSlice(toDelete)))
	for _, num := range toDelete {
		if out, err := d.env.run(ctx, "ufw", "--force", "delete", strconv.Itoa(num)); err != nil {
			return fmt.Errorf("ufw delete stale rule %d: %w: %s", num, err, out)
		}
	}
	return nil
}

func (d *ufwDriver) SetState(ctx context.Context, cmd protocol.FirewallSetStateCmd, sshPorts []int, _ bool) error {
	enabling := cmd.Enabled != nil && *cmd.Enabled
	disabling := cmd.Enabled != nil && !*cmd.Enabled

	if disabling {
		if out, err := d.env.run(ctx, "ufw", "disable"); err != nil {
			return fmt.Errorf("ufw disable: %w: %s", err, out)
		}
		return nil
	}

	// Ensure SSH and requested allow ports are permitted before enabling or tightening policy.
	if enabling || cmd.DefaultInboundPolicy == "deny" || cmd.DefaultInboundPolicy == "reject" {
		if err := d.ensureAllowedPorts(ctx, sshPorts, cmd.AllowPorts); err != nil {
			return err
		}
	}

	if cmd.DefaultInboundPolicy != "" {
		if out, err := d.env.run(ctx, "ufw", "default", cmd.DefaultInboundPolicy, "incoming"); err != nil {
			return fmt.Errorf("ufw default %s incoming: %w: %s", cmd.DefaultInboundPolicy, err, out)
		}
	}

	if enabling {
		if out, err := d.env.run(ctx, "ufw", "--force", "enable"); err != nil {
			return fmt.Errorf("ufw enable: %w: %s", err, out)
		}
	}
	return nil
}

func (d *ufwDriver) ensureAllowedPorts(ctx context.Context, sshPorts []int, allowPorts []protocol.FirewallPortSpec) error {
	for _, p := range sshPorts {
		args, _ := buildUFWRuleArgs(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      strconv.Itoa(p),
			Comment:   panelCommentPrefix + "ssh",
		})
		if out, err := d.env.run(ctx, "ufw", args...); err != nil {
			return fmt.Errorf("ufw allow ssh port %d: %w: %s", p, err, out)
		}
	}
	for _, p := range allowPorts {
		args, _ := buildUFWRuleArgs(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocol(p.Protocol),
			Port:      strconv.Itoa(p.Port),
			Comment:   panelTagComment(p),
		})
		if out, err := d.env.run(ctx, "ufw", args...); err != nil {
			return fmt.Errorf("ufw allow port %d/%s: %w: %s", p.Port, p.Protocol, err, out)
		}
	}
	return nil
}

func (d *ufwDriver) Install(ctx context.Context, cmd protocol.FirewallInstallCmd, sshPorts []int, progress func(string, string)) error {
	if !d.Installed(ctx) {
		if err := installPackage(ctx, d.env, "ufw", progress); err != nil {
			return err
		}
	}
	if cmd.Enable {
		if progress != nil {
			progress("configuring baseline SSH & port rules for ufw...", "stdout")
		}
		enable := true
		return d.SetState(ctx, protocol.FirewallSetStateCmd{
			Enabled:              &enable,
			DefaultInboundPolicy: "deny",
			AllowPorts:           cmd.AllowPorts,
		}, sshPorts, true)
	}
	return nil
}

func (d *ufwDriver) CaptureBackup(ctx context.Context) (backendBackup, error) {
	b := backendBackup{
		Backend: protocol.FirewallBackendUFW,
		Files:   make(map[string]string),
	}
	if !d.Installed(ctx) {
		b.WasNone = true
		return b, nil
	}
	if out, err := d.env.run(ctx, "ufw", "status", "verbose"); err == nil {
		b.WasActive, b.Policy = parseUFWStatusVerbose(out)
		b.WasEnabled = b.WasActive
	}
	if out, err := d.env.run(ctx, "ufw", "show", "added"); err == nil {
		b.Text = out
	}
	for _, path := range []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/default/ufw"} {
		if data, err := d.env.readFile(path); err == nil {
			b.Files[path] = string(data)
		}
	}
	return b, nil
}

func (d *ufwDriver) RestoreBackup(ctx context.Context, b backendBackup) error {
	if b.WasNone {
		if d.Installed(ctx) {
			_, _ = d.env.run(ctx, "ufw", "disable")
		}
		return nil
	}
	if len(b.Files) > 0 {
		for path, content := range b.Files {
			if err := d.env.writeFile(path, []byte(content), 0o640); err != nil {
				return fmt.Errorf("restore %s: %w", path, err)
			}
		}
		if b.WasActive {
			if out, err := d.env.run(ctx, "ufw", "--force", "enable"); err != nil {
				return fmt.Errorf("ufw re-enable: %w: %s", err, out)
			}
			_, _ = d.env.run(ctx, "ufw", "reload")
		} else {
			if out, err := d.env.run(ctx, "ufw", "disable"); err != nil {
				return fmt.Errorf("ufw disable: %w: %s", err, out)
			}
		}
		return nil
	}

	// Command-level fallback restore (used when UFW rule files are not present, e.g. mocked tests).
	if out, err := d.env.run(ctx, "ufw", "--force", "reset"); err != nil {
		return fmt.Errorf("ufw reset during restore: %w: %s", err, out)
	}
	if b.Policy != "" {
		_, _ = d.env.run(ctx, "ufw", "default", b.Policy, "incoming")
	}
	for _, line := range strings.Split(b.Text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ufw ") {
			continue
		}
		args := splitQuotedArgs(line)
		if len(args) > 1 {
			_, _ = d.env.run(ctx, "ufw", args[1:]...)
		}
	}
	if b.WasActive {
		if out, err := d.env.run(ctx, "ufw", "--force", "enable"); err != nil {
			return fmt.Errorf("ufw re-enable: %w: %s", err, out)
		}
	} else {
		_, _ = d.env.run(ctx, "ufw", "disable")
	}
	return nil
}

func (d *ufwDriver) Persist(_ context.Context) error {
	// UFW persists rules immediately on write.
	return nil
}

// Unused import guard for netip if needed by helpers.
var _ = netip.Addr{}
