package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type firewalldDriver struct {
	env firewallEnv
}

type firewalldTrackedState struct {
	Entries map[string]string `json:"entries"` // key: "port:443/tcp" or "rich:<rule>" -> comment/tag
}

func (d *firewalldDriver) Name() protocol.FirewallBackend {
	return protocol.FirewallBackendFirewalld
}

func (d *firewalldDriver) Installed(_ context.Context) bool {
	return d.env.lookPath("firewall-cmd")
}

func (d *firewalldDriver) stateFilePath() string {
	return filepath.Join(d.env.backupDir, "firewalld-panel-state.json")
}

func (d *firewalldDriver) loadTrackedState() firewalldTrackedState {
	st := firewalldTrackedState{Entries: make(map[string]string)}
	data, err := d.env.readFile(d.stateFilePath())
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	if st.Entries == nil {
		st.Entries = make(map[string]string)
	}
	return st
}

func (d *firewalldDriver) saveTrackedState(st firewalldTrackedState) error {
	if err := d.env.mkdirAll(d.env.backupDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return d.env.writeFile(d.stateFilePath(), raw, 0o600)
}

func (d *firewalldDriver) Probe(ctx context.Context) (backendProbe, error) {
	p := backendProbe{
		Backend:   protocol.FirewallBackendFirewalld,
		Installed: d.Installed(ctx),
	}
	if !p.Installed {
		return p, nil
	}

	stateOut, err := d.env.run(ctx, "firewall-cmd", "--state")
	if err == nil && strings.EqualFold(strings.TrimSpace(stateOut), "running") {
		p.Active = true
	}

	zone := d.defaultZone(ctx, p.Active)
	var listOut string
	if p.Active {
		listOut, err = d.env.run(ctx, "firewall-cmd", "--zone="+zone, "--list-all")
	} else {
		listOut, err = d.env.run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--list-all")
		if err != nil && d.env.lookPath("firewall-offline-cmd") {
			listOut, err = d.env.run(ctx, "firewall-offline-cmd", "--zone="+zone, "--list-all")
		}
	}
	if err != nil && listOut == "" {
		return p, nil
	}

	tracked := d.loadTrackedState()
	p.DefaultInboundPolicy, p.Rules = parseFirewalldListAll(zone, listOut, p.Active, tracked)
	return p, nil
}

func (d *firewalldDriver) defaultZone(ctx context.Context, active bool) string {
	var out string
	var err error
	if active {
		out, err = d.env.run(ctx, "firewall-cmd", "--get-default-zone")
	} else {
		out, err = d.env.run(ctx, "firewall-cmd", "--permanent", "--get-default-zone")
		if err != nil && d.env.lookPath("firewall-offline-cmd") {
			out, err = d.env.run(ctx, "firewall-offline-cmd", "--get-default-zone")
		}
	}
	zone := strings.TrimSpace(out)
	if err != nil || zone == "" {
		return "public"
	}
	return zone
}

func parseFirewalldListAll(zone, out string, active bool, tracked firewalldTrackedState) (string, []protocol.FirewallRule) {
	policy := "deny"
	var rules []protocol.FirewallRule
	inRichRules := false

	for _, rawLine := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if inRichRules {
			if strings.HasPrefix(trimmed, "rule ") {
				rules = append(rules, parseFirewalldRichRule(zone, trimmed, active, tracked))
				continue
			}
			inRichRules = false
		}

		if rest, ok := strings.CutPrefix(trimmed, "target:"); ok {
			target := strings.ToUpper(strings.TrimSpace(rest))
			switch target {
			case "ACCEPT":
				policy = "allow"
			case "%%REJECT%%", "REJECT":
				policy = "reject"
			default:
				policy = "deny"
			}
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "services:"); ok {
			for _, svc := range strings.Fields(rest) {
				r := protocol.FirewallRule{
					ID:        "firewalld:service:" + zone + ":" + svc,
					Backend:   protocol.FirewallBackendFirewalld,
					Origin:    protocol.FirewallRuleOriginSystem,
					Direction: protocol.FirewallDirectionIn,
					Action:    protocol.FirewallActionAllow,
					Protocol:  protocol.FirewallProtocolAny,
					Comment:   "service:" + svc,
					Raw:       "service " + svc,
					Editable:  false,
					Deletable: false,
					Table:     zone,
					Handle:    "service:" + svc,
				}
				if svc == "ssh" {
					r.Protocol = protocol.FirewallProtocolTCP
					r.Port = "22"
					r.Protected = true
				}
				rules = append(rules, r)
			}
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "ports:"); ok {
			for _, tok := range strings.Fields(rest) {
				portPart, protoPart, ok := strings.Cut(tok, "/")
				if !ok {
					continue
				}
				normPort := strings.ReplaceAll(portPart, "-", ":")
				proto := protocol.FirewallProtocol(strings.ToLower(protoPart))
				origin := protocol.FirewallRuleOriginUser
				comment := ""
				if c, isPanel := tracked.Entries["port:"+tok]; isPanel {
					origin = protocol.FirewallRuleOriginPanel
					comment = c
				}
				rules = append(rules, protocol.FirewallRule{
					ID:        "firewalld:port:" + zone + ":" + strings.ReplaceAll(tok, "/", ":"),
					Backend:   protocol.FirewallBackendFirewalld,
					Origin:    origin,
					Direction: protocol.FirewallDirectionIn,
					Action:    protocol.FirewallActionAllow,
					Protocol:  proto,
					Port:      normPort,
					Comment:   comment,
					Raw:       "port " + tok,
					Editable:  active,
					Deletable: active,
					Table:     zone,
					Handle:    "port:" + tok,
				})
			}
			continue
		}

		if strings.HasPrefix(trimmed, "rich rules:") {
			inRichRules = true
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "rich rules:"))
			if strings.HasPrefix(rest, "rule ") {
				rules = append(rules, parseFirewalldRichRule(zone, rest, active, tracked))
			}
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "masquerade:"); ok {
			if strings.EqualFold(strings.TrimSpace(rest), "yes") {
				rules = append(rules, protocol.FirewallRule{
					ID:        "firewalld:masquerade:" + zone,
					Backend:   protocol.FirewallBackendFirewalld,
					Origin:    protocol.FirewallRuleOriginSystem,
					Direction: protocol.FirewallDirectionForward,
					Action:    protocol.FirewallActionAllow,
					Protocol:  protocol.FirewallProtocolAny,
					Raw:       "masquerade: yes",
					Table:     zone,
				})
			}
			continue
		}

		if rest, ok := strings.CutPrefix(trimmed, "forward-ports:"); ok && strings.TrimSpace(rest) != "" {
			rules = append(rules, protocol.FirewallRule{
				ID:        "firewalld:forward-ports:" + zone,
				Backend:   protocol.FirewallBackendFirewalld,
				Origin:    protocol.FirewallRuleOriginSystem,
				Direction: protocol.FirewallDirectionForward,
				Action:    protocol.FirewallActionAllow,
				Protocol:  protocol.FirewallProtocolAny,
				Raw:       trimmed,
				Table:     zone,
			})
		}
	}
	return policy, rules
}

var (
	fwdFamilyRe  = regexp.MustCompile(`family="([^"]+)"`)
	fwdSourceRe  = regexp.MustCompile(`source\s+address="([^"]+)"`)
	fwdPortRe    = regexp.MustCompile(`port\s+port="([^"]+)"\s+protocol="([^"]+)"`)
	fwdProtoRe   = regexp.MustCompile(`protocol\s+value="([^"]+)"`)
)

func parseFirewalldRichRule(zone, raw string, active bool, tracked firewalldTrackedState) protocol.FirewallRule {
	rule := protocol.FirewallRule{
		ID:        "firewalld:rich:" + shortHash(zone, raw),
		Backend:   protocol.FirewallBackendFirewalld,
		Origin:    protocol.FirewallRuleOriginUser,
		Direction: protocol.FirewallDirectionIn,
		Action:    protocol.FirewallActionAllow,
		Protocol:  protocol.FirewallProtocolAny,
		Raw:       raw,
		Editable:  active,
		Deletable: active,
		Table:     zone,
		Handle:    "rich:" + raw,
	}

	if m := fwdFamilyRe.FindStringSubmatch(raw); m != nil {
		rule.Family = m[1]
	}
	if m := fwdSourceRe.FindStringSubmatch(raw); m != nil {
		rule.Source = m[1]
	}
	if m := fwdPortRe.FindStringSubmatch(raw); m != nil {
		rule.Port = strings.ReplaceAll(m[1], "-", ":")
		rule.Protocol = protocol.FirewallProtocol(strings.ToLower(m[2]))
	} else if m := fwdProtoRe.FindStringSubmatch(raw); m != nil {
		pr := strings.ToLower(m[1])
		if pr == "icmp" || pr == "ipv6-icmp" {
			rule.Protocol = protocol.FirewallProtocolICMP
		} else {
			rule.Protocol = protocol.FirewallProtocol(pr)
		}
	}

	switch {
	case strings.HasSuffix(raw, " drop"):
		rule.Action = protocol.FirewallActionDeny
	case strings.HasSuffix(raw, " reject") || strings.Contains(raw, " reject "):
		rule.Action = protocol.FirewallActionReject
	case strings.HasSuffix(raw, " accept"):
		rule.Action = protocol.FirewallActionAllow
	default:
		rule.Origin = protocol.FirewallRuleOriginSystem
		rule.Editable = false
		rule.Deletable = false
	}

	if c, ok := tracked.Entries["rich:"+raw]; ok {
		rule.Origin = protocol.FirewallRuleOriginPanel
		rule.Comment = c
	}
	return rule
}

func buildFirewalldRuleEntry(spec protocol.FirewallRuleSpec) (kind string, value string, err error) {
	if spec.Direction != protocol.FirewallDirectionIn {
		return "", "", fmt.Errorf("firewalld only supports inbound rules (got %q)", spec.Direction)
	}

	// Simple inbound allow port without source restriction uses --add-port.
	if spec.Action == protocol.FirewallActionAllow && spec.Source == "" && spec.Port != "" &&
		(spec.Protocol == protocol.FirewallProtocolTCP || spec.Protocol == protocol.FirewallProtocolUDP) &&
		(spec.Family == "" || spec.Family == "inet") {
		portTok := strings.ReplaceAll(spec.Port, ":", "-")
		return "port", portTok + "/" + string(spec.Protocol), nil
	}

	// Otherwise build a firewalld rich rule.
	family := spec.Family
	if family == "" || family == "inet" {
		family = "ipv4"
	}
	var b strings.Builder
	b.WriteString(`rule family="`)
	b.WriteString(family)
	b.WriteString(`"`)
	if spec.Source != "" {
		b.WriteString(` source address="`)
		b.WriteString(spec.Source)
		b.WriteString(`"`)
	}
	if spec.Port != "" {
		portTok := strings.ReplaceAll(spec.Port, ":", "-")
		b.WriteString(` port port="`)
		b.WriteString(portTok)
		b.WriteString(`" protocol="`)
		b.WriteString(string(spec.Protocol))
		b.WriteString(`"`)
	} else if spec.Protocol == protocol.FirewallProtocolICMP {
		proto := "icmp"
		if family == "ipv6" {
			proto = "ipv6-icmp"
		}
		b.WriteString(` protocol value="`)
		b.WriteString(proto)
		b.WriteString(`"`)
	} else if spec.Protocol != protocol.FirewallProtocolAny {
		b.WriteString(` protocol value="`)
		b.WriteString(string(spec.Protocol))
		b.WriteString(`"`)
	}

	switch spec.Action {
	case protocol.FirewallActionAllow:
		b.WriteString(" accept")
	case protocol.FirewallActionDeny:
		b.WriteString(" drop")
	case protocol.FirewallActionReject:
		b.WriteString(" reject")
	}
	return "rich", b.String(), nil
}

func (d *firewalldDriver) addEntry(ctx context.Context, zone, kind, value string) error {
	flag := "--add-port=" + value
	if kind == "rich" {
		flag = "--add-rich-rule=" + value
	}
	out, err := d.env.run(ctx, "firewall-cmd", "--zone="+zone, flag)
	if err != nil {
		return fmt.Errorf("firewall-cmd %s: %w: %s", flag, err, out)
	}
	return nil
}

func (d *firewalldDriver) removeEntry(ctx context.Context, zone, kind, value string) error {
	flag := "--remove-port=" + value
	if kind == "rich" {
		flag = "--remove-rich-rule=" + value
	}
	out, err := d.env.run(ctx, "firewall-cmd", "--zone="+zone, flag)
	if err != nil {
		return fmt.Errorf("firewall-cmd %s: %w: %s", flag, err, out)
	}
	return nil
}

func (d *firewalldDriver) UpsertRule(ctx context.Context, existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec) error {
	stateOut, err := d.env.run(ctx, "firewall-cmd", "--state")
	if err != nil || !strings.EqualFold(strings.TrimSpace(stateOut), "running") {
		return errors.New("firewalld is not running; enable firewalld before editing rules")
	}
	zone := d.defaultZone(ctx, true)
	kind, val, err := buildFirewalldRuleEntry(spec)
	if err != nil {
		return err
	}
	newKey := kind + ":" + val

	if existing != nil && existing.Handle == newKey {
		// Same rule specification; just update comment/tracking metadata if panel rule.
		if existing.Origin == protocol.FirewallRuleOriginPanel || isPanelComment(spec.Comment) {
			st := d.loadTrackedState()
			st.Entries[newKey] = spec.Comment
			_ = d.saveTrackedState(st)
		}
		return nil
	}

	if err := d.addEntry(ctx, zone, kind, val); err != nil {
		return err
	}

	// Verify entry appears in zone listing before deleting old rule.
	listOut, err := d.env.run(ctx, "firewall-cmd", "--zone="+zone, "--list-all")
	if err != nil {
		return fmt.Errorf("firewall-cmd verify rule: %w", err)
	}
	_, rules := parseFirewalldListAll(zone, listOut, true, d.loadTrackedState())
	foundNew := false
	for _, r := range rules {
		if r.Handle == newKey {
			foundNew = true
			break
		}
	}
	if !foundNew {
		return fmt.Errorf("firewalld updated rule %q did not appear in zone %s", val, zone)
	}

	if isPanelComment(spec.Comment) || (existing != nil && existing.Origin == protocol.FirewallRuleOriginPanel) {
		st := d.loadTrackedState()
		st.Entries[newKey] = spec.Comment
		if existing != nil {
			delete(st.Entries, existing.Handle)
		}
		_ = d.saveTrackedState(st)
	}

	if existing != nil && existing.Handle != "" {
		oldKind, oldVal, ok := strings.Cut(existing.Handle, ":")
		if ok {
			if err := d.removeEntry(ctx, zone, oldKind, oldVal); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *firewalldDriver) DeleteRule(ctx context.Context, rule protocol.FirewallRule) error {
	zone := rule.Table
	if zone == "" {
		zone = d.defaultZone(ctx, true)
	}
	kind, val, ok := strings.Cut(rule.Handle, ":")
	if !ok {
		return fmt.Errorf("firewalld rule %s cannot be deleted", rule.ID)
	}
	switch kind {
	case "port", "rich":
		if err := d.removeEntry(ctx, zone, kind, val); err != nil {
			return err
		}
	case "service":
		out, err := d.env.run(ctx, "firewall-cmd", "--zone="+zone, "--remove-service="+val)
		if err != nil {
			return fmt.Errorf("firewall-cmd --remove-service=%s: %w: %s", val, err, out)
		}
	default:
		return fmt.Errorf("unsupported firewalld rule handle %q", rule.Handle)
	}

	st := d.loadTrackedState()
	if _, tracked := st.Entries[rule.Handle]; tracked {
		delete(st.Entries, rule.Handle)
		_ = d.saveTrackedState(st)
	}
	return nil
}

func (d *firewalldDriver) SyncPorts(ctx context.Context, current protocol.FirewallSnapshot, ports []protocol.FirewallPortSpec) error {
	stateOut, err := d.env.run(ctx, "firewall-cmd", "--state")
	if err != nil || !strings.EqualFold(strings.TrimSpace(stateOut), "running") {
		return errors.New("firewalld is not running; enable firewalld before syncing ports")
	}
	zone := d.defaultZone(ctx, true)
	st := d.loadTrackedState()

	desired := make(map[string]protocol.FirewallPortSpec, len(ports))
	for _, p := range ports {
		tok := fmt.Sprintf("%d/%s", p.Port, p.Protocol)
		desired["port:"+tok] = p
	}

	present := make(map[string]bool)
	var stale []string
	for _, r := range current.Rules {
		if r.Origin != protocol.FirewallRuleOriginPanel || r.Protected {
			continue
		}
		if _, ok := desired[r.Handle]; ok {
			present[r.Handle] = true
			continue
		}
		if strings.HasPrefix(r.Handle, "port:") {
			stale = append(stale, strings.TrimPrefix(r.Handle, "port:"))
		}
	}

	for key, p := range desired {
		tok := strings.TrimPrefix(key, "port:")
		st.Entries[key] = panelTagComment(p)
		if present[key] {
			continue
		}
		if err := d.addEntry(ctx, zone, "port", tok); err != nil {
			return err
		}
	}

	for _, tok := range stale {
		if err := d.removeEntry(ctx, zone, "port", tok); err != nil {
			return err
		}
		delete(st.Entries, "port:"+tok)
	}
	_ = d.saveTrackedState(st)
	return nil
}

func (d *firewalldDriver) SetState(ctx context.Context, cmd protocol.FirewallSetStateCmd, sshPorts []int, runtimeOnly bool) error {
	enabling := cmd.Enabled != nil && *cmd.Enabled
	disabling := cmd.Enabled != nil && !*cmd.Enabled

	if disabling {
		if d.env.lookPath("systemctl") {
			if out, err := d.env.run(ctx, "systemctl", "stop", "firewalld"); err != nil {
				return fmt.Errorf("stop firewalld: %w: %s", err, out)
			}
			if !runtimeOnly {
				_, _ = d.env.run(ctx, "systemctl", "disable", "firewalld")
			}
			return nil
		}
		if d.env.lookPath("rc-service") {
			if out, err := d.env.run(ctx, "rc-service", "firewalld", "stop"); err != nil {
				return fmt.Errorf("stop firewalld: %w: %s", err, out)
			}
			return nil
		}
		return errors.New("no service manager available to stop firewalld")
	}

	if enabling {
		if d.env.lookPath("systemctl") {
			if out, err := d.env.run(ctx, "systemctl", "start", "firewalld"); err != nil {
				return fmt.Errorf("start firewalld: %w: %s", err, out)
			}
		} else if d.env.lookPath("rc-service") {
			if out, err := d.env.run(ctx, "rc-service", "firewalld", "start"); err != nil {
				return fmt.Errorf("start firewalld: %w: %s", err, out)
			}
		}
	}

	zone := d.defaultZone(ctx, true)
	if cmd.DefaultInboundPolicy != "" {
		target := "default"
		switch cmd.DefaultInboundPolicy {
		case "allow":
			target = "ACCEPT"
		case "deny":
			target = "DROP"
		case "reject":
			target = "%%REJECT%%"
		}
		if out, err := d.env.run(ctx, "firewall-cmd", "--zone="+zone, "--set-target="+target); err != nil {
			if out2, err2 := d.env.run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--set-target="+target); err2 != nil {
				return fmt.Errorf("firewall-cmd --set-target=%s: %w: %s (%s)", target, err2, out2, out)
			}
			if _, err := d.env.run(ctx, "firewall-cmd", "--reload"); err != nil {
				return fmt.Errorf("firewall-cmd --reload after target change: %w", err)
			}
		}
	}

	if enabling || cmd.DefaultInboundPolicy == "deny" || cmd.DefaultInboundPolicy == "reject" {
		if err := d.ensureAllowedPorts(ctx, zone, sshPorts, cmd.AllowPorts); err != nil {
			return err
		}
	}

	if !runtimeOnly {
		return d.Persist(ctx)
	}
	return nil
}

func (d *firewalldDriver) ensureAllowedPorts(ctx context.Context, zone string, sshPorts []int, allowPorts []protocol.FirewallPortSpec) error {
	st := d.loadTrackedState()
	_, _ = d.env.run(ctx, "firewall-cmd", "--zone="+zone, "--add-service=ssh")
	for _, p := range sshPorts {
		tok := strconv.Itoa(p) + "/tcp"
		if err := d.addEntry(ctx, zone, "port", tok); err != nil {
			return err
		}
		st.Entries["port:"+tok] = panelCommentPrefix + "ssh"
	}
	for _, p := range allowPorts {
		tok := fmt.Sprintf("%d/%s", p.Port, p.Protocol)
		if err := d.addEntry(ctx, zone, "port", tok); err != nil {
			return err
		}
		st.Entries["port:"+tok] = panelTagComment(p)
	}
	_ = d.saveTrackedState(st)
	return nil
}

func (d *firewalldDriver) Install(ctx context.Context, cmd protocol.FirewallInstallCmd, sshPorts []int, progress func(string, string)) error {
	if !d.Installed(ctx) {
		if err := installPackage(ctx, d.env, "firewalld", progress); err != nil {
			return err
		}
	}
	if cmd.Enable {
		if progress != nil {
			progress("starting firewalld and configuring baseline SSH & port rules...", "stdout")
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

type firewalldBackupMeta struct {
	Zone      string   `json:"zone"`
	Target    string   `json:"target"`
	Ports     []string `json:"ports"`
	RichRules []string `json:"rich_rules"`
	Services  []string `json:"services"`
}

func (d *firewalldDriver) CaptureBackup(ctx context.Context) (backendBackup, error) {
	b := backendBackup{
		Backend: protocol.FirewallBackendFirewalld,
	}
	if !d.Installed(ctx) {
		b.WasNone = true
		return b, nil
	}
	stateOut, err := d.env.run(ctx, "firewall-cmd", "--state")
	b.WasActive = err == nil && strings.EqualFold(strings.TrimSpace(stateOut), "running")
	if d.env.lookPath("systemctl") {
		enOut, enErr := d.env.run(ctx, "systemctl", "is-enabled", "firewalld")
		b.WasEnabled = enErr == nil && strings.HasPrefix(strings.TrimSpace(enOut), "enabled")
	}

	zone := d.defaultZone(ctx, b.WasActive)
	var listOut string
	if b.WasActive {
		listOut, _ = d.env.run(ctx, "firewall-cmd", "--zone="+zone, "--list-all")
	} else {
		listOut, _ = d.env.run(ctx, "firewall-cmd", "--permanent", "--zone="+zone, "--list-all")
	}
	policy, rules := parseFirewalldListAll(zone, listOut, b.WasActive, d.loadTrackedState())
	b.Policy = policy
	meta := firewalldBackupMeta{Zone: zone}
	for _, line := range strings.Split(listOut, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "target:"); ok {
			meta.Target = strings.TrimSpace(rest)
		}
	}
	for _, r := range rules {
		switch {
		case strings.HasPrefix(r.Handle, "port:"):
			meta.Ports = append(meta.Ports, strings.TrimPrefix(r.Handle, "port:"))
		case strings.HasPrefix(r.Handle, "rich:"):
			meta.RichRules = append(meta.RichRules, strings.TrimPrefix(r.Handle, "rich:"))
		case strings.HasPrefix(r.Handle, "service:"):
			meta.Services = append(meta.Services, strings.TrimPrefix(r.Handle, "service:"))
		}
	}
	rawMeta, _ := json.Marshal(meta)
	b.Meta = string(rawMeta)

	if trackedRaw, err := d.env.readFile(d.stateFilePath()); err == nil {
		b.Text = string(trackedRaw)
	}
	return b, nil
}

func (d *firewalldDriver) RestoreBackup(ctx context.Context, b backendBackup) error {
	if b.Text != "" {
		_ = d.env.mkdirAll(d.env.backupDir, 0o700)
		_ = d.env.writeFile(d.stateFilePath(), []byte(b.Text), 0o600)
	}

	if b.WasNone || !b.WasActive {
		if d.env.lookPath("systemctl") {
			_, _ = d.env.run(ctx, "systemctl", "stop", "firewalld")
			if !b.WasEnabled {
				_, _ = d.env.run(ctx, "systemctl", "disable", "firewalld")
			}
		}
		return nil
	}

	if d.env.lookPath("systemctl") {
		_, _ = d.env.run(ctx, "systemctl", "start", "firewalld")
		if b.WasEnabled {
			_, _ = d.env.run(ctx, "systemctl", "enable", "firewalld")
		} else {
			_, _ = d.env.run(ctx, "systemctl", "disable", "firewalld")
		}
	}

	var meta firewalldBackupMeta
	if err := json.Unmarshal([]byte(b.Meta), &meta); err != nil || meta.Zone == "" {
		_, _ = d.env.run(ctx, "firewall-cmd", "--reload")
		return nil
	}

	if meta.Target != "" {
		if _, err := d.env.run(ctx, "firewall-cmd", "--zone="+meta.Zone, "--set-target="+meta.Target); err != nil {
			if _, err2 := d.env.run(ctx, "firewall-cmd", "--permanent", "--zone="+meta.Zone, "--set-target="+meta.Target); err2 == nil {
				_, _ = d.env.run(ctx, "firewall-cmd", "--reload")
			}
		}
	}

	// Reconcile runtime ports & rich rules back to snapshot.
	curOut, err := d.env.run(ctx, "firewall-cmd", "--zone="+meta.Zone, "--list-all")
	if err == nil {
		_, curRules := parseFirewalldListAll(meta.Zone, curOut, true, d.loadTrackedState())
		for _, r := range curRules {
			if strings.HasPrefix(r.Handle, "port:") {
				val := strings.TrimPrefix(r.Handle, "port:")
				if !slices.Contains(meta.Ports, val) {
					_ = d.removeEntry(ctx, meta.Zone, "port", val)
				}
			} else if strings.HasPrefix(r.Handle, "rich:") {
				val := strings.TrimPrefix(r.Handle, "rich:")
				if !slices.Contains(meta.RichRules, val) {
					_ = d.removeEntry(ctx, meta.Zone, "rich", val)
				}
			}
		}
	}
	for _, p := range meta.Ports {
		_ = d.addEntry(ctx, meta.Zone, "port", p)
	}
	for _, r := range meta.RichRules {
		_ = d.addEntry(ctx, meta.Zone, "rich", r)
	}
	return nil
}

func (d *firewalldDriver) Persist(ctx context.Context) error {
	stateOut, err := d.env.run(ctx, "firewall-cmd", "--state")
	if err == nil && strings.EqualFold(strings.TrimSpace(stateOut), "running") {
		if d.env.lookPath("systemctl") {
			_, _ = d.env.run(ctx, "systemctl", "enable", "firewalld")
		}
		if out, err := d.env.run(ctx, "firewall-cmd", "--runtime-to-permanent"); err != nil {
			return fmt.Errorf("firewall-cmd --runtime-to-permanent: %w: %s", err, out)
		}
		return nil
	}
	if d.env.lookPath("systemctl") {
		_, _ = d.env.run(ctx, "systemctl", "disable", "firewalld")
	}
	return nil
}
