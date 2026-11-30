package agent

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

type iptablesDriver struct {
	env firewallEnv
}

func (d *iptablesDriver) Name() protocol.FirewallBackend {
	return protocol.FirewallBackendIptables
}

func (d *iptablesDriver) Installed(_ context.Context) bool {
	return d.env.lookPath("iptables") || d.env.lookPath("iptables-legacy")
}

func (d *iptablesDriver) detectVariant(ctx context.Context) string {
	if !d.env.lookPath("iptables") {
		if d.env.lookPath("iptables-legacy") {
			return "legacy"
		}
		return ""
	}
	out, err := d.env.run(ctx, "iptables", "--version")
	if err != nil {
		return ""
	}
	lower := strings.ToLower(out)
	if strings.Contains(lower, "legacy") {
		return "legacy"
	}
	if strings.Contains(lower, "nf_tables") {
		return "nft"
	}
	return "legacy"
}

func (d *iptablesDriver) Probe(ctx context.Context) (backendProbe, error) {
	p := backendProbe{
		Backend:   protocol.FirewallBackendIptables,
		Installed: d.Installed(ctx),
	}
	if !p.Installed {
		return p, nil
	}

	p.Variant = d.detectVariant(ctx)

	var allRules []protocol.FirewallRule
	var policy string
	active := false
	hasIndependent := false

	if d.env.lookPath("iptables") {
		if out, err := d.env.run(ctx, "iptables", "-w", "5", "-S"); err == nil {
			pol, rules, act, indep := parseIPTablesSaveS(out, "ipv4", "iptables")
			if pol != "" {
				policy = pol
			}
			active = active || act
			hasIndependent = hasIndependent || indep
			allRules = append(allRules, rules...)
		}
	}

	if d.env.lookPath("ip6tables") {
		if out, err := d.env.run(ctx, "ip6tables", "-w", "5", "-S"); err == nil {
			pol, rules, act, indep := parseIPTablesSaveS(out, "ipv6", "ip6tables")
			if policy == "" && pol != "" {
				policy = pol
			}
			active = active || act
			hasIndependent = hasIndependent || indep
			allRules = append(allRules, rules...)
		}
	}

	// Probe iptables-legacy explicitly when default iptables is nf_tables or when checking legacy conflicts.
	if p.Variant == "legacy" {
		p.LegacyActive = active && hasIndependent
		p.LegacyRules = allRules
	} else if d.env.lookPath("iptables-legacy") {
		var legacyRules []protocol.FirewallRule
		legacyActive := false
		if out, err := d.env.run(ctx, "iptables-legacy", "-w", "5", "-S"); err == nil {
			_, rules, act, indep := parseIPTablesSaveS(out, "ipv4", "iptables-legacy")
			if act && indep {
				legacyActive = true
			}
			legacyRules = append(legacyRules, rules...)
		}
		if d.env.lookPath("ip6tables-legacy") {
			if out, err := d.env.run(ctx, "ip6tables-legacy", "-w", "5", "-S"); err == nil {
				_, rules, act, indep := parseIPTablesSaveS(out, "ipv6", "ip6tables-legacy")
				if act && indep {
					legacyActive = true
				}
				legacyRules = append(legacyRules, rules...)
			}
		}
		p.LegacyActive = legacyActive
		p.LegacyRules = legacyRules
	}

	p.Active = active
	p.HasIndependentBlocking = hasIndependent
	p.DefaultInboundPolicy = policy
	p.Rules = allRules
	return p, nil
}

func parseIPTablesSaveS(out, family, bin string) (policy string, rules []protocol.FirewallRule, active bool, hasIndependent bool) {
	return parseIPTablesSaveSWithSeeds(out, family, bin, nil)
}

func isExcludedInboundChain(chain string) bool {
	if chain == "" {
		return true
	}
	upper := strings.ToUpper(chain)
	for _, prefix := range []string{
		"DOCKER",
		"F2B-",
		"FAIL2BAN-",
		"UFW-",
		"TS-",
		"TAILSCALE",
		"CNI-",
		"KUBE-",
		"CALI-",
		"CILIUM_",
		"WEAVE-",
		"LIBVIRT_",
		"VIRBR",
		"IN_PUBLIC",
		"INPUT_DIRECT",
	} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

func isIPTablesBuiltinTarget(target string) bool {
	switch strings.ToUpper(target) {
	case "", "ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "NFLOG", "ULOG",
		"MASQUERADE", "SNAT", "DNAT", "REDIRECT", "MARK", "CONNMARK",
		"TCPMSS", "CT", "NOTRACK", "AUDIT", "CHECKSUM", "CLASSIFY",
		"DSCP", "ECN", "HL", "HMARK", "IDLETIMER", "LED", "NETMAP",
		"RATEEST", "SECMARK", "SET", "SYNPROXY", "TEE", "TOS", "TPROXY", "TTL":
		return true
	default:
		return false
	}
}

func extractIPTablesJumpTarget(specTokens []string) string {
	for i := 0; i < len(specTokens)-1; i++ {
		if specTokens[i] == "-j" || specTokens[i] == "--jump" || specTokens[i] == "-g" || specTokens[i] == "--goto" {
			return specTokens[i+1]
		}
	}
	return ""
}

func isUnconditionalDropOrReject(r protocol.FirewallRule, specTokens []string) bool {
	if r.Action != protocol.FirewallActionDeny && r.Action != protocol.FirewallActionReject {
		return false
	}
	if r.Port != "" || r.Source != "" || r.Protocol != protocol.FirewallProtocolAny {
		return false
	}
	for _, tok := range specTokens {
		switch tok {
		case "-j", "--jump", "DROP", "REJECT", "-m", "--match", "comment", "--comment", "--reject-with":
			continue
		default:
			if strings.HasPrefix(tok, "-") {
				return false
			}
		}
	}
	return true
}

func parseIPTablesSaveSWithSeeds(out, family, bin string, seedInboundChains map[string]bool) (policy string, rules []protocol.FirewallRule, active bool, hasIndependent bool) {
	lines := strings.Split(out, "\n")

	// Pass 1: build jump graph starting from INPUT (plus any seeded chains) to discover
	// user/panel-managed inbound subchains (e.g. 1PANEL_BASIC, 1PANEL_INPUT).
	adj := make(map[string][]string)
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		tokens := splitQuotedArgs(line)
		if len(tokens) < 2 {
			continue
		}
		chain := tokens[1]
		target := extractIPTablesJumpTarget(tokens[2:])
		if target != "" && !isIPTablesBuiltinTarget(target) && !isExcludedInboundChain(target) {
			adj[chain] = append(adj[chain], target)
		}
	}

	inboundChains := map[string]bool{"INPUT": true}
	queue := []string{"INPUT"}
	for ch := range seedInboundChains {
		if ch != "" && !isExcludedInboundChain(ch) && !inboundChains[ch] {
			inboundChains[ch] = true
			queue = append(queue, ch)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if !inboundChains[nxt] {
				inboundChains[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}

	// Pass 2: parse rules using inbound reachability and derive effective inbound policy.
	inputRulesCount := 0
	nonFrontendInputRules := 0
	hasInputBlock := false
	ruleIdx := 0

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "-P ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[1] == "INPUT" {
				switch strings.ToUpper(fields[2]) {
				case "DROP":
					policy = "deny"
					active = true
					hasInputBlock = true
				case "REJECT":
					policy = "reject"
					active = true
					hasInputBlock = true
				case "ACCEPT":
					policy = "allow"
				}
			}
			continue
		}
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		ruleIdx++
		tokens := splitQuotedArgs(line)
		chain := ""
		var specTokens []string
		if len(tokens) >= 2 {
			chain = tokens[1]
			specTokens = tokens[2:]
		}
		isInbound := inboundChains[chain]
		r := parseIPTablesRuleLine(line, family, bin, ruleIdx, isInbound)
		rules = append(rules, r)

		if isInbound {
			inputRulesCount++
			if !isFrontendManagedJump(line) {
				nonFrontendInputRules++
			}
			if isUnconditionalDropOrReject(r, specTokens) && (policy == "" || policy == "allow") {
				if r.Action == protocol.FirewallActionReject {
					policy = "reject"
				} else {
					policy = "deny"
				}
			}
			if r.Action == protocol.FirewallActionDeny || r.Action == protocol.FirewallActionReject {
				active = true
				if !isFrontendManagedJump(line) {
					hasInputBlock = true
				}
			} else if r.Origin == protocol.FirewallRuleOriginPanel || r.Origin == protocol.FirewallRuleOriginUser {
				active = true
			}
		}
	}

	if inputRulesCount > 0 && nonFrontendInputRules > 0 && (hasInputBlock || active) {
		hasIndependent = true
	} else if hasInputBlock && !hasOnlyFrontendChains(rules) {
		hasIndependent = true
	}
	return policy, rules, active, hasIndependent
}

func isFrontendManagedJump(line string) bool {
	return strings.Contains(line, "ufw-") ||
		strings.Contains(line, "INPUT_direct") ||
		strings.Contains(line, "IN_public") ||
		strings.Contains(line, "DOCKER")
}

func hasOnlyFrontendChains(rules []protocol.FirewallRule) bool {
	hasUFW := false
	for _, r := range rules {
		if strings.HasPrefix(r.Chain, "ufw-") || strings.Contains(r.Raw, "ufw-") {
			hasUFW = true
			break
		}
	}
	return hasUFW
}

func parseIPTablesRuleLine(line, family, bin string, idx int, isInboundChain bool) protocol.FirewallRule {
	tokens := splitQuotedArgs(line)
	chain := ""
	var specTokens []string
	if len(tokens) >= 2 && tokens[0] == "-A" {
		chain = tokens[1]
		specTokens = tokens[2:]
	}

	dir := protocol.FirewallDirectionForward
	switch {
	case isInboundChain || chain == "INPUT":
		dir = protocol.FirewallDirectionIn
	case chain == "OUTPUT":
		dir = protocol.FirewallDirectionOut
	case chain == "FORWARD":
		dir = protocol.FirewallDirectionForward
	}

	rule := protocol.FirewallRule{
		ID:        fmt.Sprintf("ipt:%s:%s:%d:%s", family, chain, idx, shortHash(bin, line)),
		Backend:   protocol.FirewallBackendIptables,
		Direction: dir,
		Action:    protocol.FirewallActionAllow,
		Protocol:  protocol.FirewallProtocolAny,
		Family:    family,
		Raw:       line,
		Chain:     chain,
		Handle:    strings.Join(tokens[min(2, len(tokens)):], " "),
	}
	// Preserve exact spec string after "-A <CHAIN> " for exact -D deletion.
	if prefix := "-A " + chain + " "; strings.HasPrefix(line, prefix) {
		rule.Handle = strings.TrimPrefix(line, prefix)
	}

	complex := !isInboundChain && chain != "INPUT"
	isBaseline := false

	for i := 0; i < len(specTokens); i++ {
		tok := specTokens[i]
		next := ""
		if i+1 < len(specTokens) {
			next = specTokens[i+1]
		}
		switch tok {
		case "-p", "--protocol":
			if next != "" {
				pr := strings.ToLower(next)
				switch pr {
				case "tcp":
					rule.Protocol = protocol.FirewallProtocolTCP
				case "udp":
					rule.Protocol = protocol.FirewallProtocolUDP
				case "icmp", "icmpv6", "ipv6-icmp":
					rule.Protocol = protocol.FirewallProtocolICMP
					isBaseline = true
				case "all":
					rule.Protocol = protocol.FirewallProtocolAny
				default:
					complex = true
				}
				i++
			}
		case "--dport", "--destination-port":
			if next != "" {
				rule.Port = next
				i++
			}
		case "-s", "--source":
			if next != "" {
				if norm, _, err := validateSourceCIDR(next); err == nil {
					rule.Source = norm
				} else {
					rule.Source = next
					complex = true
				}
				i++
			}
		case "-j", "--jump":
			if next != "" {
				switch strings.ToUpper(next) {
				case "ACCEPT":
					rule.Action = protocol.FirewallActionAllow
				case "DROP":
					rule.Action = protocol.FirewallActionDeny
				case "REJECT":
					rule.Action = protocol.FirewallActionReject
				default:
					complex = true
				}
				i++
			}
		case "-i", "--in-interface":
			if next == "lo" {
				isBaseline = true
			} else {
				complex = true
			}
			i++
		case "-m", "--match":
			if next == "comment" {
				i++
			} else if next == "conntrack" || next == "state" || next == "tcp" || next == "udp" || next == "icmp" || next == "icmp6" || next == "icmpv6" {
				i++
			} else {
				complex = true
				i++
			}
		case "--comment":
			if next != "" {
				rule.Comment = next
				i++
			}
		case "--ctstate", "--state":
			if next != "" {
				upper := strings.ToUpper(next)
				if strings.Contains(upper, "ESTABLISHED") || strings.Contains(upper, "RELATED") {
					isBaseline = true
				}
				i++
			}
		case "--icmp-type", "--icmpv6-type":
			if next != "" {
				isBaseline = true
				i++
			}
		case "--reject-with":
			if next != "" {
				i++
			}
		default:
			if strings.HasPrefix(tok, "-") {
				complex = true
			}
		}
	}

	switch {
	case isBaseline || complex || strings.HasPrefix(chain, "DOCKER") || strings.HasPrefix(chain, "f2b-") || strings.HasPrefix(chain, "ufw-"):
		rule.Origin = protocol.FirewallRuleOriginSystem
		rule.Editable = false
		rule.Deletable = false
	case isPanelComment(rule.Comment):
		rule.Origin = protocol.FirewallRuleOriginPanel
		rule.Editable = true
		rule.Deletable = true
	default:
		rule.Origin = protocol.FirewallRuleOriginUser
		rule.Editable = true
		rule.Deletable = true
	}

	return rule
}

func (d *iptablesDriver) binariesForSpec(family, source string) []string {
	if family == "ipv6" || strings.Contains(source, ":") {
		if d.env.lookPath("ip6tables") {
			return []string{"ip6tables"}
		}
		return nil
	}
	if family == "ipv4" || (source != "" && !strings.Contains(source, ":")) {
		if d.env.lookPath("iptables") {
			return []string{"iptables"}
		}
		return nil
	}
	var bins []string
	if d.env.lookPath("iptables") {
		bins = append(bins, "iptables")
	}
	if d.env.lookPath("ip6tables") {
		bins = append(bins, "ip6tables")
	}
	return bins
}

func buildIPTablesRuleSpecArgs(spec protocol.FirewallRuleSpec, bin string) ([]string, error) {
	var args []string
	if spec.Source != "" {
		args = append(args, "-s", spec.Source)
	}
	switch spec.Protocol {
	case protocol.FirewallProtocolTCP, protocol.FirewallProtocolUDP:
		args = append(args, "-p", string(spec.Protocol))
		if spec.Port != "" {
			args = append(args, "--dport", spec.Port)
		}
	case protocol.FirewallProtocolICMP:
		if bin == "ip6tables" || spec.Family == "ipv6" {
			args = append(args, "-p", "ipv6-icmp")
		} else {
			args = append(args, "-p", "icmp")
		}
	}
	if spec.Comment != "" {
		args = append(args, "-m", "comment", "--comment", spec.Comment)
	}
	switch spec.Action {
	case protocol.FirewallActionAllow:
		args = append(args, "-j", "ACCEPT")
	case protocol.FirewallActionDeny:
		args = append(args, "-j", "DROP")
	case protocol.FirewallActionReject:
		args = append(args, "-j", "REJECT")
	}
	return args, nil
}

func ipTablesChainName(dir protocol.FirewallDirection) string {
	switch dir {
	case protocol.FirewallDirectionOut:
		return "OUTPUT"
	case protocol.FirewallDirectionForward:
		return "FORWARD"
	default:
		return "INPUT"
	}
}

func (d *iptablesDriver) appendOrInsertBeforeDrop(ctx context.Context, bin, chain string, specArgs []string) error {
	insertPos := 0
	subchainHasBlocking := false
	if chain == "INPUT" {
		if fullOut, err := d.env.run(ctx, bin, "-w", "5", "-S"); err == nil {
			pol, _, _, _ := parseIPTablesSaveS(fullOut, "ipv4", bin)
			subchainHasBlocking = pol == "deny" || pol == "reject"
		}
	}

	if out, err := d.env.run(ctx, bin, "-w", "5", "-S", chain); err == nil {
		idx := 0
		lastBaselinePos := 0
		firstSubchainJumpPos := 0
		firstCatchAllDropPos := 0

		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "-A "+chain+" ") {
				continue
			}
			idx++
			tokens := splitQuotedArgs(line)
			specTokens := tokens[2:]

			// Track baseline lo / conntrack / icmp rules so new rules go after them.
			isBaselineRule := false
			for i := 0; i < len(specTokens); i++ {
				if (specTokens[i] == "-i" || specTokens[i] == "--in-interface") && i+1 < len(specTokens) && specTokens[i+1] == "lo" {
					isBaselineRule = true
					break
				}
				if (specTokens[i] == "--ctstate" || specTokens[i] == "--state") && i+1 < len(specTokens) {
					up := strings.ToUpper(specTokens[i+1])
					if strings.Contains(up, "ESTABLISHED") || strings.Contains(up, "RELATED") {
						isBaselineRule = true
						break
					}
				}
			}
			if isBaselineRule {
				lastBaselinePos = idx
			}

			if line == fmt.Sprintf("-A %s -j DROP", chain) || line == fmt.Sprintf("-A %s -j REJECT", chain) {
				if firstCatchAllDropPos == 0 {
					firstCatchAllDropPos = idx
				}
			}
			if firstSubchainJumpPos == 0 && subchainHasBlocking {
				if target := extractIPTablesJumpTarget(specTokens); target != "" && !isIPTablesBuiltinTarget(target) && !isExcludedInboundChain(target) {
					firstSubchainJumpPos = idx
				}
			}
		}

		if firstCatchAllDropPos > 0 {
			insertPos = firstCatchAllDropPos
		} else if firstSubchainJumpPos > 0 {
			insertPos = firstSubchainJumpPos
		}
		if insertPos > 0 && lastBaselinePos >= insertPos {
			insertPos = lastBaselinePos + 1
		}
	}

	var cmdArgs []string
	if insertPos > 0 {
		cmdArgs = append([]string{"-w", "5", "-I", chain, strconv.Itoa(insertPos)}, specArgs...)
	} else {
		cmdArgs = append([]string{"-w", "5", "-A", chain}, specArgs...)
	}
	if out, err := d.env.run(ctx, bin, cmdArgs...); err != nil {
		return fmt.Errorf("%s %s: %w: %s", bin, strings.Join(cmdArgs, " "), err, out)
	}
	return nil
}

func (d *iptablesDriver) UpsertRule(ctx context.Context, existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec) error {
	if spec.Direction != protocol.FirewallDirectionIn {
		return fmt.Errorf("iptables rule management only supports inbound port rules (got %q)", spec.Direction)
	}
	if existing != nil {
		oldBin := "iptables"
		if existing.Family == "ipv6" {
			oldBin = "ip6tables"
		}
		newBin := oldBin
		if spec.Family == "ipv6" || strings.Contains(spec.Source, ":") {
			newBin = "ip6tables"
		} else if spec.Family == "ipv4" || (spec.Source != "" && !strings.Contains(spec.Source, ":")) {
			newBin = "iptables"
		}
		if !d.env.lookPath(newBin) {
			return fmt.Errorf("iptables binary %q not found", newBin)
		}

		targetChain := existing.Chain
		if targetChain == "" || oldBin != newBin {
			targetChain = ipTablesChainName(spec.Direction)
		}
		oldChain := existing.Chain
		if oldChain == "" {
			oldChain = ipTablesChainName(spec.Direction)
		}

		newSpecArgs, err := buildIPTablesRuleSpecArgs(spec, newBin)
		if err != nil {
			return err
		}
		if err := d.appendOrInsertBeforeDrop(ctx, newBin, targetChain, newSpecArgs); err != nil {
			return err
		}

		// Verify rule appears in targetChain -S output before deleting old rule spec.
		sOut, err := d.env.run(ctx, newBin, "-w", "5", "-S", targetChain)
		if err != nil {
			return fmt.Errorf("%s verify updated rule: %w", newBin, err)
		}
		newFam := "ipv4"
		if newBin == "ip6tables" {
			newFam = "ipv6"
		}
		if !ipTablesContainsRule(sOut, targetChain, spec, newBin, newFam) {
			return fmt.Errorf("%s updated rule did not appear in chain %s; keeping old rule", newBin, targetChain)
		}

		return d.deleteRuleWithBin(ctx, oldBin, oldChain, existing.Handle)
	}

	bins := d.binariesForSpec(spec.Family, spec.Source)
	if len(bins) == 0 {
		return errors.New("no matching iptables/ip6tables binary found")
	}
	chain := ipTablesChainName(spec.Direction)
	for _, bin := range bins {
		specArgs, err := buildIPTablesRuleSpecArgs(spec, bin)
		if err != nil {
			return err
		}
		if err := d.appendOrInsertBeforeDrop(ctx, bin, chain, specArgs); err != nil {
			return err
		}
	}
	return nil
}

func ipTablesContainsRule(sOut, chain string, spec protocol.FirewallRuleSpec, bin, family string) bool {
	var seeds map[string]bool
	if chain != "" {
		seeds = map[string]bool{chain: true}
	}
	_, rules, _, _ := parseIPTablesSaveSWithSeeds(sOut, family, bin, seeds)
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

func (d *iptablesDriver) deleteRuleWithBin(ctx context.Context, bin, chain, handleSpec string) error {
	tokens := splitQuotedArgs(handleSpec)
	if len(tokens) == 0 {
		return fmt.Errorf("%s empty rule spec for deletion", bin)
	}
	args := append([]string{"-w", "5", "-D", chain}, tokens...)
	if out, err := d.env.run(ctx, bin, args...); err != nil {
		return fmt.Errorf("%s -D %s: %w: %s", bin, chain, err, out)
	}
	return nil
}

func (d *iptablesDriver) DeleteRule(ctx context.Context, rule protocol.FirewallRule) error {
	bin := "iptables"
	if rule.Family == "ipv6" {
		bin = "ip6tables"
	}
	chain := rule.Chain
	if chain == "" {
		chain = "INPUT"
	}
	return d.deleteRuleWithBin(ctx, bin, chain, rule.Handle)
}

func (d *iptablesDriver) SyncPorts(ctx context.Context, current protocol.FirewallSnapshot, ports []protocol.FirewallPortSpec) error {
	type portKey struct {
		family string
		port   string
		proto  protocol.FirewallProtocol
	}
	desired := make(map[portKey]protocol.FirewallPortSpec)
	bins := d.binariesForSpec("", "")
	for _, bin := range bins {
		fam := "ipv4"
		if bin == "ip6tables" {
			fam = "ipv6"
		}
		for _, p := range ports {
			desired[portKey{fam, strconv.Itoa(p.Port), protocol.FirewallProtocol(p.Protocol)}] = p
		}
	}

	present := make(map[portKey]bool)
	var stale []protocol.FirewallRule
	for _, r := range current.Rules {
		if r.Origin != protocol.FirewallRuleOriginPanel || r.Protected {
			continue
		}
		if r.Direction != protocol.FirewallDirectionIn || r.Action != protocol.FirewallActionAllow || r.Source != "" {
			continue
		}
		k := portKey{r.Family, r.Port, r.Protocol}
		if _, ok := desired[k]; ok {
			present[k] = true
			continue
		}
		stale = append(stale, r)
	}

	// Add missing port rules first.
	for k, p := range desired {
		if present[k] {
			continue
		}
		bin := "iptables"
		if k.family == "ipv6" {
			bin = "ip6tables"
		}
		args, _ := buildIPTablesRuleSpecArgs(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocol(p.Protocol),
			Port:      strconv.Itoa(p.Port),
			Family:    k.family,
			Comment:   panelTagComment(p),
		}, bin)
		if err := d.appendOrInsertBeforeDrop(ctx, bin, "INPUT", args); err != nil {
			return err
		}
	}

	// Remove stale panel port rules by exact spec.
	for _, r := range stale {
		if err := d.DeleteRule(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

func (d *iptablesDriver) SetState(ctx context.Context, cmd protocol.FirewallSetStateCmd, sshPorts []int, runtimeOnly bool) error {
	bins := d.binariesForSpec("", "")
	if len(bins) == 0 {
		return errors.New("no iptables binary available")
	}

	disabling := cmd.Enabled != nil && !*cmd.Enabled
	targetPolicy := "ACCEPT"
	if !disabling && (cmd.DefaultInboundPolicy == "deny" || cmd.DefaultInboundPolicy == "reject") {
		targetPolicy = "DROP"
	} else if !disabling && cmd.Enabled != nil && *cmd.Enabled && cmd.DefaultInboundPolicy == "" {
		targetPolicy = "DROP"
	}

	if targetPolicy == "DROP" {
		for _, bin := range bins {
			if err := d.ensureBaselineAndSSH(ctx, bin, sshPorts, cmd.AllowPorts); err != nil {
				return err
			}
		}
	}

	for _, bin := range bins {
		if out, err := d.env.run(ctx, bin, "-w", "5", "-P", "INPUT", targetPolicy); err != nil {
			return fmt.Errorf("%s -P INPUT %s: %w: %s", bin, targetPolicy, err, out)
		}
	}

	if !runtimeOnly {
		return d.Persist(ctx)
	}
	return nil
}

func (d *iptablesDriver) ensureBaselineAndSSH(ctx context.Context, bin string, sshPorts []int, allowPorts []protocol.FirewallPortSpec) error {
	sOut, _ := d.env.run(ctx, bin, "-w", "5", "-S", "INPUT")

	// Ensure loopback.
	if !strings.Contains(sOut, "-i lo -j ACCEPT") {
		if out, err := d.env.run(ctx, bin, "-w", "5", "-I", "INPUT", "1", "-i", "lo", "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("%s allow lo: %w: %s", bin, err, out)
		}
	}
	// Ensure ESTABLISHED,RELATED.
	if !strings.Contains(sOut, "ESTABLISHED") {
		if out, err := d.env.run(ctx, bin, "-w", "5", "-I", "INPUT", "1", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("%s allow established,related: %w: %s", bin, err, out)
		}
	}
	// Ensure ICMP / ICMPv6 (including IPv6 NDP).
	if bin == "ip6tables" {
		if !strings.Contains(sOut, "ipv6-icmp") {
			if out, err := d.env.run(ctx, bin, "-w", "5", "-A", "INPUT", "-p", "ipv6-icmp", "-j", "ACCEPT"); err != nil {
				return fmt.Errorf("%s allow ipv6-icmp: %w: %s", bin, err, out)
			}
		}
	} else if !strings.Contains(sOut, "-p icmp") {
		if out, err := d.env.run(ctx, bin, "-w", "5", "-A", "INPUT", "-p", "icmp", "-j", "ACCEPT"); err != nil {
			return fmt.Errorf("%s allow icmp: %w: %s", bin, err, out)
		}
	}

	for _, p := range sshPorts {
		if !strings.Contains(sOut, fmt.Sprintf("--dport %d ", p)) {
			args, _ := buildIPTablesRuleSpecArgs(protocol.FirewallRuleSpec{
				Direction: protocol.FirewallDirectionIn,
				Action:    protocol.FirewallActionAllow,
				Protocol:  protocol.FirewallProtocolTCP,
				Port:      strconv.Itoa(p),
				Comment:   panelCommentPrefix + "ssh",
			}, bin)
			if err := d.appendOrInsertBeforeDrop(ctx, bin, "INPUT", args); err != nil {
				return err
			}
		}
	}
	for _, p := range allowPorts {
		args, _ := buildIPTablesRuleSpecArgs(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocol(p.Protocol),
			Port:      strconv.Itoa(p.Port),
			Comment:   panelTagComment(p),
		}, bin)
		if err := d.appendOrInsertBeforeDrop(ctx, bin, "INPUT", args); err != nil {
			return err
		}
	}
	return nil
}

func (d *iptablesDriver) Install(_ context.Context, _ protocol.FirewallInstallCmd, _ []int, _ func(string, string)) error {
	return errors.New("installing iptables as a new firewall is not supported; use ufw, firewalld, or nftables")
}

func (d *iptablesDriver) CaptureBackup(ctx context.Context) (backendBackup, error) {
	b := backendBackup{
		Backend: protocol.FirewallBackendIptables,
	}
	if d.env.lookPath("iptables-save") {
		if out, err := d.env.run(ctx, "iptables-save"); err == nil {
			b.Text = out
		}
	} else if d.env.lookPath("iptables") {
		if out, err := d.env.run(ctx, "iptables", "-w", "5", "-S"); err == nil {
			b.Meta = out
		}
	}
	if d.env.lookPath("ip6tables-save") {
		if out, err := d.env.run(ctx, "ip6tables-save"); err == nil {
			b.TextV6 = out
		}
	}
	return b, nil
}

func (d *iptablesDriver) RestoreBackup(ctx context.Context, b backendBackup) error {
	if b.Text != "" && d.env.lookPath("iptables-restore") {
		if out, err := d.env.runWithInput(ctx, b.Text+"\n", "iptables-restore"); err != nil {
			return fmt.Errorf("iptables-restore: %w: %s", err, out)
		}
	} else if b.Meta != "" && d.env.lookPath("iptables") {
		// Fallback policy restore if iptables-save/restore wasn't available.
		for _, line := range strings.Split(b.Meta, "\n") {
			if strings.HasPrefix(line, "-P INPUT ") {
				fields := strings.Fields(line)
				if len(fields) >= 3 {
					_, _ = d.env.run(ctx, "iptables", "-w", "5", "-P", "INPUT", fields[2])
				}
			}
		}
	}
	if b.TextV6 != "" && d.env.lookPath("ip6tables-restore") {
		if out, err := d.env.runWithInput(ctx, b.TextV6+"\n", "ip6tables-restore"); err != nil {
			return fmt.Errorf("ip6tables-restore: %w: %s", err, out)
		}
	}
	return nil
}

func (d *iptablesDriver) Persist(ctx context.Context) error {
	if d.env.lookPath("netfilter-persistent") {
		if out, err := d.env.run(ctx, "netfilter-persistent", "save"); err != nil {
			return fmt.Errorf("netfilter-persistent save: %w: %s", err, out)
		}
		return nil
	}
	if _, err := d.env.stat("/etc/init.d/iptables"); err == nil && d.env.lookPath("rc-service") {
		if out, err := d.env.run(ctx, "rc-service", "iptables", "save"); err != nil {
			return fmt.Errorf("rc-service iptables save: %w: %s", err, out)
		}
		if d.env.lookPath("ip6tables") {
			_, _ = d.env.run(ctx, "rc-service", "ip6tables", "save")
		}
		return nil
	}
	if d.env.lookPath("iptables-save") {
		if v4, err := d.env.run(ctx, "iptables-save"); err == nil && v4 != "" {
			if _, err := d.env.stat("/etc/iptables"); err == nil {
				_ = d.env.writeFile("/etc/iptables/rules.v4", []byte(v4+"\n"), 0o640)
			} else if _, err := d.env.stat("/etc/sysconfig"); err == nil {
				_ = d.env.writeFile("/etc/sysconfig/iptables", []byte(v4+"\n"), 0o600)
			}
		}
	}
	if d.env.lookPath("ip6tables-save") {
		if v6, err := d.env.run(ctx, "ip6tables-save"); err == nil && v6 != "" {
			if _, err := d.env.stat("/etc/iptables"); err == nil {
				_ = d.env.writeFile("/etc/iptables/rules.v6", []byte(v6+"\n"), 0o640)
			} else if _, err := d.env.stat("/etc/sysconfig"); err == nil {
				_ = d.env.writeFile("/etc/sysconfig/ip6tables", []byte(v6+"\n"), 0o600)
			}
		}
	}
	return nil
}
