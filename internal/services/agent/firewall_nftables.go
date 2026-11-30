package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/tokinx/singbox-panel/internal/domain/protocol"
)

const (
	nftSingboxTable       = "singbox_panel"
	nftSingboxChain       = "input"
	nftPersistDir         = "/etc/nftables.d"
	nftPersistIncludeFile = "/etc/nftables.d/singbox-panel.nft"
	nftMainConfigFile     = "/etc/nftables.conf"
)

type nftablesDriver struct {
	env firewallEnv
}

func (d *nftablesDriver) Name() protocol.FirewallBackend {
	return protocol.FirewallBackendNftables
}

func (d *nftablesDriver) Installed(_ context.Context) bool {
	return d.env.lookPath("nft")
}

type nftJSONRuleset struct {
	NFTables []nftJSONEntry `json:"nftables"`
}

type nftJSONEntry struct {
	Table *nftJSONTable `json:"table,omitempty"`
	Chain *nftJSONChain `json:"chain,omitempty"`
	Rule  *nftJSONRule  `json:"rule,omitempty"`
}

type nftJSONTable struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	Handle int64  `json:"handle"`
}

type nftJSONChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Handle int64  `json:"handle"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Prio   int    `json:"prio"`
	Policy string `json:"policy"`
}

type nftJSONRule struct {
	Family  string           `json:"family"`
	Table   string           `json:"table"`
	Chain   string           `json:"chain"`
	Handle  int64            `json:"handle"`
	Comment string           `json:"comment,omitempty"`
	Expr    []map[string]any `json:"expr"`
}

func (d *nftablesDriver) servicePresent(ctx context.Context) bool {
	if _, err := d.env.stat("/etc/init.d/nftables"); err == nil {
		return true
	}
	if d.env.lookPath("systemctl") {
		out, err := d.env.run(ctx, "systemctl", "list-unit-files", "nftables.service")
		if err == nil && strings.Contains(out, "nftables.service") {
			return true
		}
	}
	return false
}

func (d *nftablesDriver) Probe(ctx context.Context) (backendProbe, error) {
	p := backendProbe{
		Backend:   protocol.FirewallBackendNftables,
		Installed: d.Installed(ctx),
	}
	if !p.Installed {
		return p, nil
	}
	p.ServicePresent = d.servicePresent(ctx)

	out, err := d.env.run(ctx, "nft", "-j", "list", "ruleset")
	if err != nil || strings.TrimSpace(out) == "" {
		return p, nil
	}

	var doc nftJSONRuleset
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return p, fmt.Errorf("parse nft -j list ruleset: %w", err)
	}

	return analyzeNFTRuleset(p, doc), nil
}

func analyzeNFTRuleset(p backendProbe, doc nftJSONRuleset) backendProbe {
	type chainKey struct {
		family string
		table  string
		name   string
	}
	chains := make(map[chainKey]nftJSONChain)
	tableChains := make(map[string][]nftJSONChain)
	tableHasXT := make(map[string]bool)
	tableIsUFW := make(map[string]bool)
	tableHasDropOrReject := make(map[string]bool)
	tableHasAnyFilterRule := make(map[string]bool)
	tableEffectivePolicy := make(map[string]string)

	for _, entry := range doc.NFTables {
		if entry.Chain != nil {
			c := *entry.Chain
			chains[chainKey{c.Family, c.Table, c.Name}] = c
			tk := c.Family + ":" + c.Table
			tableChains[tk] = append(tableChains[tk], c)
			if strings.HasPrefix(c.Name, "ufw-") {
				tableIsUFW[tk] = true
			}
			if c.Hook == "input" || c.Hook == "forward" {
				if c.Policy == "drop" || c.Policy == "reject" {
					tableHasDropOrReject[tk] = true
				}
			}
		}
	}

	// Pass 1: build per-table jump/goto adjacency graph starting from input-hook chains.
	adj := make(map[chainKey][]string)
	for _, entry := range doc.NFTables {
		if entry.Rule == nil {
			continue
		}
		r := *entry.Rule
		src := chainKey{r.Family, r.Table, r.Chain}
		for _, ex := range r.Expr {
			for _, opKey := range []string{"jump", "goto"} {
				if jumpMap, ok := ex[opKey].(map[string]any); ok {
					if target, ok := jumpMap["target"].(string); ok && target != "" && !isExcludedInboundChain(target) {
						adj[src] = append(adj[src], target)
					}
				}
			}
		}
	}

	inboundChains := make(map[chainKey]bool)
	var queue []chainKey
	for ck, c := range chains {
		if c.Hook == "input" || (c.Family == "inet" && c.Table == nftSingboxTable && c.Name == nftSingboxChain) {
			inboundChains[ck] = true
			queue = append(queue, ck)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, target := range adj[cur] {
			nxt := chainKey{cur.family, cur.table, target}
			if !inboundChains[nxt] {
				inboundChains[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}

	var rules []protocol.FirewallRule
	for _, entry := range doc.NFTables {
		if entry.Rule == nil {
			continue
		}
		r := *entry.Rule
		tk := r.Family + ":" + r.Table
		ck := chainKey{r.Family, r.Table, r.Chain}
		ch := chains[ck]
		rawJSON, _ := json.Marshal(r.Expr)
		rawStr := string(rawJSON)
		if strings.Contains(rawStr, `"xt"`) {
			tableHasXT[tk] = true
		}
		if strings.Contains(rawStr, `"ufw-`) {
			tableIsUFW[tk] = true
		}

		isInbound := inboundChains[ck]
		parsed := parseNFTRule(r, ch, isInbound)
		if isInbound || ch.Hook == "forward" {
			tableHasAnyFilterRule[tk] = true
			if parsed.Action == protocol.FirewallActionDeny || parsed.Action == protocol.FirewallActionReject {
				tableHasDropOrReject[tk] = true
				if isInbound && isNFTUnconditionalVerdict(r.Expr) {
					if parsed.Action == protocol.FirewallActionReject {
						tableEffectivePolicy[tk] = "reject"
					} else {
						tableEffectivePolicy[tk] = "deny"
					}
				}
			}
		}
		rules = append(rules, parsed)
	}

	hasNative := false
	hasCompatOnly := false
	hasIndependentBlocking := false
	anyActive := false
	defaultPolicy := ""

	for _, entry := range doc.NFTables {
		if entry.Table == nil {
			continue
		}
		t := *entry.Table
		tk := t.Family + ":" + t.Name

		// Skip tables belonging to firewalld, ufw, or external non-host-firewall tools.
		if t.Family == "inet" && t.Name == "firewalld" {
			continue
		}
		if tableIsUFW[tk] || isExcludedNFTTable(t.Name) {
			continue
		}
		// Docker-only NAT/filter tables without input blocking are not independent host firewalls.
		if isDockerOnlyNFTTable(t.Name, tableChains[tk]) {
			continue
		}

		isCompat := (t.Family == "ip" || t.Family == "ip6") && isIPTablesCompatTable(t.Name, tableChains[tk], tableHasXT[tk])
		isActiveTable := tableHasDropOrReject[tk] || tableHasAnyFilterRule[tk]

		if t.Family == "inet" && t.Name == nftSingboxTable {
			hasNative = true
			anyActive = true
			if ch, ok := chains[chainKey{"inet", nftSingboxTable, nftSingboxChain}]; ok && ch.Policy != "" {
				defaultPolicy = normalizeNFTPolicy(ch.Policy)
			}
			continue
		}

		if isActiveTable {
			anyActive = true
			if isCompat {
				hasCompatOnly = true
			} else if tableHasInputHook(tableChains[tk]) {
				hasNative = true
				if tableHasDropOrReject[tk] {
					hasIndependentBlocking = true
				}
			}
			if defaultPolicy == "" {
				for _, ch := range tableChains[tk] {
					if ch.Hook == "input" && ch.Policy != "" {
						defaultPolicy = normalizeNFTPolicy(ch.Policy)
						break
					}
				}
				if eff := tableEffectivePolicy[tk]; eff != "" && (defaultPolicy == "" || defaultPolicy == "allow") {
					defaultPolicy = eff
				}
			}
		}
	}

	p.Active = anyActive
	p.NativeNFTables = hasNative
	p.NFTCompatOnly = hasCompatOnly && !hasNative
	p.HasIndependentBlocking = hasIndependentBlocking
	p.DefaultInboundPolicy = defaultPolicy
	p.Rules = rules
	return p
}

func isExcludedNFTTable(name string) bool {
	lower := strings.ToLower(name)
	for _, prefix := range []string{"docker", "ts-", "tailscale", "cni-", "kube-", "libvirt", "virbr"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func tableHasInputHook(chains []nftJSONChain) bool {
	for _, c := range chains {
		if c.Hook == "input" {
			return true
		}
	}
	return false
}

func isNFTUnconditionalVerdict(exprs []map[string]any) bool {
	hasVerdict := false
	for _, ex := range exprs {
		if _, ok := ex["counter"]; ok {
			continue
		}
		if _, ok := ex["drop"]; ok {
			hasVerdict = true
			continue
		}
		if _, ok := ex["reject"]; ok {
			hasVerdict = true
			continue
		}
		return false
	}
	return hasVerdict
}

func normalizeNFTPolicy(pol string) string {
	switch strings.ToLower(pol) {
	case "drop":
		return "deny"
	case "accept":
		return "allow"
	case "reject":
		return "reject"
	default:
		return pol
	}
}

func isDockerOnlyNFTTable(tableName string, chains []nftJSONChain) bool {
	if tableName != "nat" && tableName != "filter" {
		return false
	}
	hasDocker := false
	for _, c := range chains {
		if strings.HasPrefix(c.Name, "DOCKER") {
			hasDocker = true
		}
		if c.Hook == "input" && (c.Policy == "drop" || c.Policy == "reject") {
			return false
		}
	}
	return hasDocker && tableName == "nat"
}

func isIPTablesCompatTable(tableName string, chains []nftJSONChain, hasXT bool) bool {
	if tableName != "filter" && tableName != "nat" && tableName != "mangle" && tableName != "raw" {
		return false
	}
	if hasXT {
		return true
	}
	for _, c := range chains {
		switch c.Name {
		case "INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING":
			return true
		}
	}
	return false
}

func parseNFTRule(r nftJSONRule, ch nftJSONChain, isInboundChain bool) protocol.FirewallRule {
	dir := protocol.FirewallDirectionForward
	switch {
	case isInboundChain || ch.Hook == "input":
		dir = protocol.FirewallDirectionIn
	case ch.Hook == "output":
		dir = protocol.FirewallDirectionOut
	case ch.Hook == "forward":
		dir = protocol.FirewallDirectionForward
	case ch.Name == nftSingboxChain:
		dir = protocol.FirewallDirectionIn
	}

	family := r.Family
	if family == "ip" {
		family = "ipv4"
	} else if family == "ip6" {
		family = "ipv6"
	}

	rule := protocol.FirewallRule{
		ID:        fmt.Sprintf("nft:%s:%s:%s:%d", r.Family, r.Table, r.Chain, r.Handle),
		Backend:   protocol.FirewallBackendNftables,
		Direction: dir,
		Action:    protocol.FirewallActionAllow,
		Protocol:  protocol.FirewallProtocolAny,
		Family:    family,
		Comment:   r.Comment,
		Table:     r.Table,
		Chain:     r.Chain,
		Handle:    strconv.FormatInt(r.Handle, 10),
	}

	var rawParts []string
	complex := dir != protocol.FirewallDirectionIn || (!isInboundChain && ch.Hook == "")
	isBaseline := false

	for _, ex := range r.Expr {
		if _, ok := ex["counter"]; ok {
			continue
		}
		if _, ok := ex["accept"]; ok {
			rule.Action = protocol.FirewallActionAllow
			rawParts = append(rawParts, "accept")
			continue
		}
		if _, ok := ex["drop"]; ok {
			rule.Action = protocol.FirewallActionDeny
			rawParts = append(rawParts, "drop")
			continue
		}
		if _, ok := ex["reject"]; ok {
			rule.Action = protocol.FirewallActionReject
			rawParts = append(rawParts, "reject")
			continue
		}
		if _, ok := ex["xt"]; ok {
			complex = true
			rawParts = append(rawParts, "xt")
			continue
		}
		if _, ok := ex["jump"]; ok {
			complex = true
			rawParts = append(rawParts, "jump")
			continue
		}
		if _, ok := ex["masquerade"]; ok {
			complex = true
			rawParts = append(rawParts, "masquerade")
			continue
		}
		if _, ok := ex["limit"]; ok {
			complex = true
			rawParts = append(rawParts, "limit")
			continue
		}

		mRaw, ok := ex["match"]
		if !ok {
			complex = true
			continue
		}
		m, ok := mRaw.(map[string]any)
		if !ok {
			complex = true
			continue
		}
		op, _ := m["op"].(string)
		if op != "==" && op != "in" && op != "" {
			complex = true
		}

		left, _ := m["left"].(map[string]any)
		right := m["right"]

		if metaMap, ok := left["meta"].(map[string]any); ok {
			key, _ := metaMap["key"].(string)
			switch key {
			case "iifname":
				if s, ok := right.(string); ok && s == "lo" {
					isBaseline = true
					rawParts = append(rawParts, `iifname "lo"`)
				} else {
					complex = true
					rawParts = append(rawParts, fmt.Sprintf("iifname %v", right))
				}
			case "l4proto":
				if s, ok := right.(string); ok {
					switch s {
					case "tcp":
						rule.Protocol = protocol.FirewallProtocolTCP
					case "udp":
						rule.Protocol = protocol.FirewallProtocolUDP
					case "icmp", "ipv6-icmp":
						rule.Protocol = protocol.FirewallProtocolICMP
						isBaseline = true
					default:
						complex = true
					}
					rawParts = append(rawParts, "meta l4proto "+s)
				} else {
					complex = true
				}
			default:
				complex = true
				rawParts = append(rawParts, "meta "+key)
			}
			continue
		}

		if ctMap, ok := left["ct"].(map[string]any); ok {
			key, _ := ctMap["key"].(string)
			if key == "state" {
				if nftCTStateIsBaseline(right) {
					isBaseline = true
					rawParts = append(rawParts, "ct state established,related")
				} else {
					rawParts = append(rawParts, "ct state new")
				}
			} else {
				complex = true
			}
			continue
		}

		if payloadMap, ok := left["payload"].(map[string]any); ok {
			proto, _ := payloadMap["protocol"].(string)
			field, _ := payloadMap["field"].(string)
			switch {
			case (proto == "tcp" || proto == "udp") && field == "dport":
				rule.Protocol = protocol.FirewallProtocol(proto)
				if portStr := extractNFTPort(right); portStr != "" {
					rule.Port = portStr
					rawParts = append(rawParts, proto+" dport "+portStr)
				} else {
					complex = true
				}
			case (proto == "ip" || proto == "ip6") && field == "saddr":
				if src := extractNFTAddr(right); src != "" {
					rule.Source = src
					if proto == "ip" {
						rule.Family = "ipv4"
					} else {
						rule.Family = "ipv6"
					}
					rawParts = append(rawParts, proto+" saddr "+src)
				} else {
					complex = true
				}
			case proto == "ip" && field == "protocol":
				if s, ok := right.(string); ok && s == "icmp" {
					rule.Protocol = protocol.FirewallProtocolICMP
					isBaseline = true
					rawParts = append(rawParts, "ip protocol icmp")
				} else {
					complex = true
				}
			case proto == "icmpv6" && field == "type":
				rule.Protocol = protocol.FirewallProtocolICMP
				rule.Family = "ipv6"
				isBaseline = true
				rawParts = append(rawParts, "icmpv6 type ndp/baseline")
			default:
				complex = true
				rawParts = append(rawParts, proto+" "+field)
			}
			continue
		}
		complex = true
	}

	if r.Comment != "" {
		rawParts = append(rawParts, fmt.Sprintf(`comment %q`, r.Comment))
	}
	rule.Raw = fmt.Sprintf("table %s %s chain %s: %s", r.Family, r.Table, r.Chain, strings.Join(rawParts, " "))

	switch {
	case isBaseline || complex || r.Table == "firewalld" || strings.HasPrefix(r.Chain, "DOCKER") || strings.HasPrefix(r.Chain, "f2b-"):
		rule.Origin = protocol.FirewallRuleOriginSystem
		rule.Editable = false
		rule.Deletable = false
	case isPanelComment(r.Comment):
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

func nftCTStateIsBaseline(right any) bool {
	hasBaselineWord := func(s string) bool {
		l := strings.ToLower(s)
		return strings.Contains(l, "established") || strings.Contains(l, "related")
	}
	switch v := right.(type) {
	case string:
		return hasBaselineWord(v)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && hasBaselineWord(s) {
				return true
			}
		}
	case map[string]any:
		if setVal, ok := v["set"]; ok {
			return nftCTStateIsBaseline(setVal)
		}
	}
	return false
}

func extractNFTPort(v any) string {
	switch val := v.(type) {
	case float64:
		return strconv.Itoa(int(val))
	case int:
		return strconv.Itoa(val)
	case map[string]any:
		if rng, ok := val["range"].([]any); ok && len(rng) == 2 {
			a, ok1 := rng[0].(float64)
			b, ok2 := rng[1].(float64)
			if ok1 && ok2 {
				return fmt.Sprintf("%d:%d", int(a), int(b))
			}
		}
	}
	return ""
}

func extractNFTAddr(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case map[string]any:
		if pref, ok := val["prefix"].(map[string]any); ok {
			addr, _ := pref["addr"].(string)
			lenF, okLen := pref["len"].(float64)
			if addr != "" && okLen {
				return fmt.Sprintf("%s/%d", addr, int(lenF))
			}
		}
	}
	return ""
}

func buildNFTRuleExpr(spec protocol.FirewallRuleSpec) (string, error) {
	var parts []string

	if spec.Source != "" {
		if spec.Family == "ipv6" || strings.Contains(spec.Source, ":") {
			parts = append(parts, "ip6 saddr "+spec.Source)
		} else {
			parts = append(parts, "ip saddr "+spec.Source)
		}
	}

	if spec.Port != "" {
		portExpr := strings.ReplaceAll(spec.Port, ":", "-")
		parts = append(parts, fmt.Sprintf("%s dport %s", spec.Protocol, portExpr))
	} else {
		switch spec.Protocol {
		case protocol.FirewallProtocolTCP, protocol.FirewallProtocolUDP:
			parts = append(parts, "meta l4proto "+string(spec.Protocol))
		case protocol.FirewallProtocolICMP:
			if spec.Family == "ipv6" {
				parts = append(parts, "meta l4proto ipv6-icmp")
			} else {
				parts = append(parts, "ip protocol icmp")
			}
		}
	}

	switch spec.Action {
	case protocol.FirewallActionAllow:
		parts = append(parts, "accept")
	case protocol.FirewallActionDeny:
		parts = append(parts, "drop")
	case protocol.FirewallActionReject:
		parts = append(parts, "reject")
	}

	if spec.Comment != "" {
		parts = append(parts, fmt.Sprintf(`comment %q`, spec.Comment))
	}
	return strings.Join(parts, " "), nil
}

func (d *nftablesDriver) applyScript(ctx context.Context, script string) error {
	// Pre-validate script with nft -c -f - before applying atomically.
	if out, err := d.env.runWithInput(ctx, script, "nft", "-c", "-f", "-"); err != nil {
		return fmt.Errorf("nft syntax check failed: %w: %s", err, out)
	}
	if out, err := d.env.runWithInput(ctx, script, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, out)
	}
	return nil
}

func (d *nftablesDriver) ensureSingboxTableHeader(policy string) string {
	nftPol := "accept"
	if policy == "deny" || policy == "drop" || policy == "reject" {
		nftPol = "drop"
	}
	return fmt.Sprintf(`add table inet %s
add chain inet %s %s { type filter hook input priority filter; policy %s; }
`, nftSingboxTable, nftSingboxTable, nftSingboxChain, nftPol)
}

func nftBaselineRulesScript() string {
	return fmt.Sprintf(`add rule inet %s %s iifname "lo" accept
add rule inet %s %s ct state established,related accept
add rule inet %s %s ip protocol icmp accept
add rule inet %s %s icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
`, nftSingboxTable, nftSingboxChain,
		nftSingboxTable, nftSingboxChain,
		nftSingboxTable, nftSingboxChain,
		nftSingboxTable, nftSingboxChain)
}

func nftFamilyName(rFamily string) string {
	switch rFamily {
	case "ipv4":
		return "ip"
	case "ipv6":
		return "ip6"
	default:
		return rFamily
	}
}

func (d *nftablesDriver) UpsertRule(ctx context.Context, existing *protocol.FirewallRule, spec protocol.FirewallRuleSpec) error {
	if spec.Direction != protocol.FirewallDirectionIn {
		return fmt.Errorf("nftables rule management only supports inbound rules (got %q)", spec.Direction)
	}
	expr, err := buildNFTRuleExpr(spec)
	if err != nil {
		return err
	}

	if existing != nil {
		fam := nftFamilyName(existing.Family)
		if fam == "" {
			fam = "inet"
		}
		table := existing.Table
		chain := existing.Chain
		if table == "" {
			table = nftSingboxTable
		}
		if chain == "" {
			chain = nftSingboxChain
		}
		// Atomic add-before-delete within a single nft -f transaction.
		script := fmt.Sprintf("add rule %s %s %s %s\n", fam, table, chain, expr)
		if existing.Handle != "" {
			script += fmt.Sprintf("delete rule %s %s %s handle %s\n", fam, table, chain, existing.Handle)
		}
		return d.applyScript(ctx, script)
	}

	probe, _ := d.Probe(ctx)
	hasSingboxTable := false
	for _, r := range probe.Rules {
		if r.Table == nftSingboxTable {
			hasSingboxTable = true
			break
		}
	}
	var sb strings.Builder
	if !hasSingboxTable {
		sb.WriteString(d.ensureSingboxTableHeader("accept"))
		sb.WriteString(nftBaselineRulesScript())
	}
	sb.WriteString(fmt.Sprintf("add rule inet %s %s %s\n", nftSingboxTable, nftSingboxChain, expr))
	return d.applyScript(ctx, sb.String())
}

func (d *nftablesDriver) DeleteRule(ctx context.Context, rule protocol.FirewallRule) error {
	if rule.Handle == "" || rule.Table == "" || rule.Chain == "" {
		return fmt.Errorf("nft rule %s missing table/chain/handle", rule.ID)
	}
	fam := nftFamilyName(rule.Family)
	if fam == "" {
		fam = "inet"
	}
	script := fmt.Sprintf("delete rule %s %s %s handle %s\n", fam, rule.Table, rule.Chain, rule.Handle)
	return d.applyScript(ctx, script)
}

func (d *nftablesDriver) SyncPorts(ctx context.Context, current protocol.FirewallSnapshot, ports []protocol.FirewallPortSpec) error {
	type portKey struct {
		port  string
		proto protocol.FirewallProtocol
	}
	desired := make(map[portKey]protocol.FirewallPortSpec, len(ports))
	for _, p := range ports {
		desired[portKey{strconv.Itoa(p.Port), protocol.FirewallProtocol(p.Protocol)}] = p
	}

	hasSingboxTable := false
	present := make(map[portKey]bool)
	var stale []protocol.FirewallRule
	for _, r := range current.Rules {
		if r.Table == nftSingboxTable {
			hasSingboxTable = true
		}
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
		stale = append(stale, r)
	}

	var sb strings.Builder
	if !hasSingboxTable {
		sb.WriteString(d.ensureSingboxTableHeader("accept"))
		sb.WriteString(nftBaselineRulesScript())
	}

	for k, p := range desired {
		if present[k] {
			continue
		}
		expr, err := buildNFTRuleExpr(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocol(p.Protocol),
			Port:      strconv.Itoa(p.Port),
			Comment:   panelTagComment(p),
		})
		if err != nil {
			return err
		}
		sb.WriteString(fmt.Sprintf("add rule inet %s %s %s\n", nftSingboxTable, nftSingboxChain, expr))
	}

	for _, r := range stale {
		if r.Handle == "" {
			continue
		}
		fam := nftFamilyName(r.Family)
		if fam == "" {
			fam = "inet"
		}
		sb.WriteString(fmt.Sprintf("delete rule %s %s %s handle %s\n", fam, r.Table, r.Chain, r.Handle))
	}

	if sb.Len() == 0 {
		return nil
	}
	return d.applyScript(ctx, sb.String())
}

func (d *nftablesDriver) SetState(ctx context.Context, cmd protocol.FirewallSetStateCmd, sshPorts []int, runtimeOnly bool) error {
	disabling := cmd.Enabled != nil && !*cmd.Enabled
	if disabling {
		// Set chain policy accept or delete singbox_panel table without touching other tables.
		probe, _ := d.Probe(ctx)
		hasSingbox := false
		for _, r := range probe.Rules {
			if r.Table == nftSingboxTable {
				hasSingbox = true
				break
			}
		}
		if hasSingbox {
			script := fmt.Sprintf("delete table inet %s\n", nftSingboxTable)
			if err := d.applyScript(ctx, script); err != nil {
				return err
			}
		}
		if !runtimeOnly {
			d.disableService(ctx)
		}
		return nil
	}

	policy := cmd.DefaultInboundPolicy
	if policy == "" {
		policy = "deny"
	}

	// Preserve existing user/panel rules in singbox_panel while ensuring baseline & SSH rules.
	probe, _ := d.Probe(ctx)
	var preserved []string
	for _, r := range probe.Rules {
		if r.Table != nftSingboxTable || r.Chain != nftSingboxChain || r.Origin == protocol.FirewallRuleOriginSystem {
			continue
		}
		if r.Protected && r.Direction == protocol.FirewallDirectionIn && r.Action == protocol.FirewallActionAllow {
			continue
		}
		expr, err := buildNFTRuleExpr(protocol.FirewallRuleSpec{
			Direction: r.Direction,
			Action:    r.Action,
			Protocol:  r.Protocol,
			Port:      r.Port,
			Source:    r.Source,
			Family:    r.Family,
			Comment:   r.Comment,
		})
		if err == nil {
			preserved = append(preserved, expr)
		}
	}

	var sb strings.Builder
	sb.WriteString(d.ensureSingboxTableHeader(policy))
	sb.WriteString(fmt.Sprintf("flush chain inet %s %s\n", nftSingboxTable, nftSingboxChain))
	sb.WriteString(nftBaselineRulesScript())

	for _, p := range sshPorts {
		expr, _ := buildNFTRuleExpr(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocolTCP,
			Port:      strconv.Itoa(p),
			Comment:   panelCommentPrefix + "ssh",
		})
		sb.WriteString(fmt.Sprintf("add rule inet %s %s %s\n", nftSingboxTable, nftSingboxChain, expr))
	}
	for _, p := range cmd.AllowPorts {
		expr, _ := buildNFTRuleExpr(protocol.FirewallRuleSpec{
			Direction: protocol.FirewallDirectionIn,
			Action:    protocol.FirewallActionAllow,
			Protocol:  protocol.FirewallProtocol(p.Protocol),
			Port:      strconv.Itoa(p.Port),
			Comment:   panelTagComment(p),
		})
		sb.WriteString(fmt.Sprintf("add rule inet %s %s %s\n", nftSingboxTable, nftSingboxChain, expr))
	}
	for _, expr := range preserved {
		sb.WriteString(fmt.Sprintf("add rule inet %s %s %s\n", nftSingboxTable, nftSingboxChain, expr))
	}

	if err := d.applyScript(ctx, sb.String()); err != nil {
		return err
	}
	if !runtimeOnly {
		return d.Persist(ctx)
	}
	return nil
}

func (d *nftablesDriver) enableService(ctx context.Context) {
	if d.env.lookPath("systemctl") {
		_, _ = d.env.run(ctx, "systemctl", "enable", "nftables")
		_, _ = d.env.run(ctx, "systemctl", "start", "nftables")
		return
	}
	if d.env.lookPath("rc-update") {
		_, _ = d.env.run(ctx, "rc-update", "add", "nftables", "default")
	}
	if d.env.lookPath("rc-service") {
		_, _ = d.env.run(ctx, "rc-service", "nftables", "start")
	}
}

func (d *nftablesDriver) disableService(ctx context.Context) {
	if d.env.lookPath("systemctl") {
		_, _ = d.env.run(ctx, "systemctl", "disable", "--now", "nftables")
		return
	}
	if d.env.lookPath("rc-service") {
		_, _ = d.env.run(ctx, "rc-service", "nftables", "stop")
	}
	if d.env.lookPath("rc-update") {
		_, _ = d.env.run(ctx, "rc-update", "del", "nftables", "default")
	}
}

func (d *nftablesDriver) Install(ctx context.Context, cmd protocol.FirewallInstallCmd, sshPorts []int, progress func(string, string)) error {
	if !d.Installed(ctx) {
		if err := installPackage(ctx, d.env, "nftables", progress); err != nil {
			return err
		}
	}
	if cmd.Enable {
		if progress != nil {
			progress("applying nftables singbox_panel table with SSH & port safeguards...", "stdout")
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

func (d *nftablesDriver) CaptureBackup(ctx context.Context) (backendBackup, error) {
	b := backendBackup{
		Backend: protocol.FirewallBackendNftables,
		Files:   make(map[string]string),
	}
	if !d.Installed(ctx) {
		b.WasNone = true
		return b, nil
	}
	if out, err := d.env.run(ctx, "nft", "list", "table", "inet", nftSingboxTable); err == nil && strings.TrimSpace(out) != "" {
		b.WasActive = true
		b.Text = out
	} else {
		b.Meta = "no_singbox_table"
	}
	extraTables := make(map[string]string)
	if p, err := d.Probe(ctx); err == nil {
		b.Policy = p.DefaultInboundPolicy
		if !p.Active {
			b.WasNone = true
		} else {
			b.WasActive = true
		}
		for _, r := range p.Rules {
			if r.Table == "" || r.Table == nftSingboxTable || !r.Editable {
				continue
			}
			fam := nftFamilyName(r.Family)
			if fam == "" {
				fam = "inet"
			}
			key := fam + " " + r.Table
			if _, ok := extraTables[key]; ok {
				continue
			}
			if tout, terr := d.env.run(ctx, "nft", "list", "table", fam, r.Table); terr == nil && strings.TrimSpace(tout) != "" {
				extraTables[key] = tout
			}
		}
	}
	if len(extraTables) > 0 {
		rawExtra, _ := json.Marshal(extraTables)
		b.TextV6 = string(rawExtra)
	}
	for _, path := range []string{nftPersistIncludeFile, nftMainConfigFile} {
		if data, err := d.env.readFile(path); err == nil {
			b.Files[path] = string(data)
		}
	}
	return b, nil
}

func (d *nftablesDriver) RestoreBackup(ctx context.Context, b backendBackup) error {
	for path, content := range b.Files {
		_ = d.env.writeFile(path, []byte(content), 0o644)
	}

	if b.TextV6 != "" {
		var extraTables map[string]string
		if err := json.Unmarshal([]byte(b.TextV6), &extraTables); err == nil {
			for famTable, dump := range extraTables {
				script := fmt.Sprintf("flush table %s\n%s\n", famTable, dump)
				_ = d.applyScript(ctx, script)
			}
		}
	}

	if b.WasNone || b.Meta == "no_singbox_table" {
		if d.Installed(ctx) {
			if out, err := d.env.run(ctx, "nft", "list", "table", "inet", nftSingboxTable); err == nil && strings.TrimSpace(out) != "" {
				_ = d.applyScript(ctx, fmt.Sprintf("delete table inet %s\n", nftSingboxTable))
			}
		}
		if b.WasNone {
			d.disableService(ctx)
		}
		return nil
	}

	if b.Text != "" {
		script := fmt.Sprintf("flush table inet %s\n%s\n", nftSingboxTable, b.Text)
		if err := d.applyScript(ctx, script); err != nil {
			// If table didn't exist at restore time, apply directly without flush.
			return d.applyScript(ctx, b.Text+"\n")
		}
	}
	return nil
}

func (d *nftablesDriver) Persist(ctx context.Context) error {
	out, err := d.env.run(ctx, "nft", "list", "table", "inet", nftSingboxTable)
	if err != nil || strings.TrimSpace(out) == "" {
		return nil
	}
	d.enableService(ctx)

	content := "#!/usr/sbin/nft -f\nflush table inet " + nftSingboxTable + "\n" + out + "\n"
	if err := d.env.mkdirAll(nftPersistDir, 0o755); err == nil {
		if err := d.env.writeFile(nftPersistIncludeFile, []byte(content), 0o644); err != nil {
			return err
		}
	}

	if mainRaw, err := d.env.readFile(nftMainConfigFile); err == nil {
		mainStr := string(mainRaw)
		if !strings.Contains(mainStr, nftPersistIncludeFile) && !strings.Contains(mainStr, "/etc/nftables.d/*.nft") {
			updated := strings.TrimRight(mainStr, "\n") + "\ninclude \"" + nftPersistIncludeFile + "\"\n"
			if err := d.env.writeFile(nftMainConfigFile, []byte(updated), 0o644); err != nil {
				return err
			}
		}
	} else {
		_ = d.env.writeFile(nftMainConfigFile, []byte(content), 0o644)
	}
	return nil
}
