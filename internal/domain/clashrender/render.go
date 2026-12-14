package clashrender

import (
	_ "embed"
	"fmt"
	"sort"
	"strings"

	goccyyaml "github.com/goccy/go-yaml"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/tokinx/singbox-panel/internal/domain/region"
)

//go:embed templates/meta-default.yaml
var defaultMetaTemplate string

// DefaultMetaTemplate returns the embedded default Clash.Meta template YAML.
func DefaultMetaTemplate() string {
	return defaultMetaTemplate
}

var metaSupportedProxyTypes = map[string]struct{}{
	"ss":        {},
	"vmess":     {},
	"vless":     {},
	"trojan":    {},
	"hysteria":  {},
	"hysteria2": {},
	"socks5":    {},
	"http":      {},
	"anytls":    {},
	"wireguard": {},
	"ssh":       {},
	"snell":     {},
	"tuic":      {},
}

var topLevelKeyOrder = []string{
	"mixed-port",
	"port",
	"socks-port",
	"redir-port",
	"tproxy-port",
	"allow-lan",
	"bind-address",
	"mode",
	"log-level",
	"ipv6",
	"tcp-concurrent",
	"unified-delay",
	"external-controller",
	"secret",
	"geodata-mode",
	"geo-auto-update",
	"geo-update-interval",
	"geox-url",
	"dns",
	"sniffer",
	"tun",
	"proxies",
	"proxy-providers",
	"proxy-groups",
	"rule-providers",
	"rules",
}

var proxyKeyOrder = []string{
	"name",
	"type",
	"server",
	"port",
}

var proxyGroupKeyOrder = []string{
	"name",
	"type",
	"url",
	"interval",
	"tolerance",
	"lazy",
	"proxies",
}

var ruleProviderKeyOrder = []string{
	"type",
	"behavior",
	"url",
	"path",
	"interval",
}

// Render compiles proxies, template, country groups, structured routing rules,
// and YAML overrides into a Clash.Meta configuration document.
func Render(input RenderInput) (RenderResult, error) {
	if err := input.Validate(); err != nil {
		return RenderResult{}, err
	}
	groupMode, err := NormalizeCountryGroupMode(input.Options.CountryGroupMode)
	if err != nil {
		return RenderResult{}, err
	}

	normalized := make([]map[string]any, 0, len(input.Proxies))
	for _, p := range input.Proxies {
		if p == nil {
			continue
		}
		normalized = append(normalized, normalizeMap(p))
	}

	proxies := FilterSupportedMetaProxies(normalized)
	proxies = DedupeProxies(proxies)
	proxies = UniquifyProxyNames(proxies)
	if input.Options.AutoFlag {
		proxies = applyCountryFlags(proxies)
	}
	if input.Options.IPv4Prefer {
		proxies = applyIPv4Prefer(proxies)
	}

	countryGroups := BuildCountryGroups(proxies, groupMode)
	ignoreCountryGroup := groupMode == CountryGroupOff

	if input.Options.NodeList {
		warnings := buildNodeListWarnings(input.Routing, input.OverrideYAML)
		cleaned := DeepClean(map[string]any{
			"proxies": mapsToAnySlice(proxies),
		}).(map[string]any)

		yamlStr, err := MarshalYAML(cleaned)
		if err != nil {
			return RenderResult{}, err
		}
		countryCount := len(countryGroups)
		if ignoreCountryGroup {
			countryCount = 0
		}
		return RenderResult{
			YAML:     yamlStr,
			Output:   cleaned,
			Warnings: warnings,
			Stats: RenderStats{
				ProxyCount:        len(proxies),
				CountryGroupCount: countryCount,
			},
		}, nil
	}

	templateContent := input.TemplateYAML
	if strings.TrimSpace(templateContent) == "" {
		templateContent = defaultMetaTemplate
	}

	merged, err := mergeTemplate(templateContent, proxies, countryGroups, ignoreCountryGroup)
	if err != nil {
		return RenderResult{}, err
	}

	if hasRoutingEnhancements(input.Routing) {
		routingOverride := buildRoutingOverride(merged, input.Routing)
		merged, err = ApplyParsedOverride(merged, routingOverride)
		if err != nil {
			return RenderResult{}, err
		}
	}

	if strings.TrimSpace(input.OverrideYAML) != "" {
		merged, err = ApplyYamlOverride(merged, input.OverrideYAML)
		if err != nil {
			return RenderResult{}, err
		}
	}

	if groups, ok := merged["proxy-groups"].([]any); ok {
		proxyNames := extractProxyNames(proxies)
		expanded := make([]any, len(groups))
		for i, g := range groups {
			expanded[i] = expandGroupPlaceholders(g, proxyNames, countryGroups, ignoreCountryGroup)
		}
		merged["proxy-groups"] = expanded
	}

	cleaned := DeepClean(merged).(map[string]any)
	yamlStr, err := MarshalYAML(cleaned)
	if err != nil {
		return RenderResult{}, err
	}

	countryCount := len(countryGroups)
	if ignoreCountryGroup {
		countryCount = 0
	}
	return RenderResult{
		YAML:   yamlStr,
		Output: cleaned,
		Stats: RenderStats{
			ProxyCount:        len(proxies),
			CountryGroupCount: countryCount,
		},
	}, nil
}

// FilterSupportedMetaProxies filters proxies to the Clash.Meta supported protocol matrix.
func FilterSupportedMetaProxies(proxies []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(proxies))
	for _, proxy := range proxies {
		typ, _ := proxy["type"].(string)
		if _, ok := metaSupportedProxyTypes[strings.ToLower(strings.TrimSpace(typ))]; ok {
			out = append(out, cloneMap(proxy))
		}
	}
	return out
}

// DedupeProxies removes structurally identical proxies while preserving order.
func DedupeProxies(proxies []map[string]any) []map[string]any {
	seen := make(map[string]struct{}, len(proxies))
	out := make([]map[string]any, 0, len(proxies))
	for _, proxy := range proxies {
		key := StableStringify(proxy)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cloneMap(proxy))
	}
	return out
}

// UniquifyProxyNames trims proxy names and suffixes duplicates with " 1", " 2", ...
func UniquifyProxyNames(proxies []map[string]any) []map[string]any {
	counts := make(map[string]int, len(proxies))
	out := make([]map[string]any, 0, len(proxies))
	for _, proxy := range proxies {
		next := cloneMap(proxy)
		rawName, _ := next["name"].(string)
		key := strings.TrimSpace(rawName)
		count := counts[key]
		counts[key] = count + 1
		if count == 0 {
			next["name"] = key
		} else {
			next["name"] = fmt.Sprintf("%s %d", key, count)
		}
		out = append(out, next)
	}
	return out
}

func applyCountryFlags(proxies []map[string]any) []map[string]any {
	flagged := make([]map[string]any, 0, len(proxies))
	for _, proxy := range proxies {
		next := cloneMap(proxy)
		rawName, _ := next["name"].(string)
		next["name"] = region.AddCountryFlagToName(rawName)
		flagged = append(flagged, next)
	}
	return UniquifyProxyNames(flagged)
}

func applyIPv4Prefer(proxies []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(proxies))
	for _, proxy := range proxies {
		next := cloneMap(proxy)
		next["ip-version"] = "ipv4-prefer"
		out = append(out, next)
	}
	return out
}

// BuildCountryGroups builds sorted per-country proxy groups using region.DetectCountryName.
func BuildCountryGroups(proxies []map[string]any, mode CountryGroupMode) []map[string]any {
	if mode == CountryGroupOff {
		return nil
	}
	if mode == "" {
		mode = CountryGroupSelect
	}

	groupOrder := make([]string, 0)
	membersByCountry := make(map[string][]any)
	for _, proxy := range proxies {
		proxyName, _ := proxy["name"].(string)
		countryName := region.DetectCountryName(proxyName)
		if _, exists := membersByCountry[countryName]; !exists {
			groupOrder = append(groupOrder, countryName)
		}
		membersByCountry[countryName] = append(membersByCountry[countryName], proxyName)
	}

	groups := make([]map[string]any, 0, len(groupOrder))
	for _, countryName := range groupOrder {
		members := membersByCountry[countryName]
		group := map[string]any{
			"name":    countryName,
			"type":    string(mode),
			"proxies": members,
		}
		if mode == CountryGroupURLTest {
			group["url"] = "http://www.gstatic.com/generate_204"
			group["interval"] = int64(300)
			group["tolerance"] = int64(50)
			group["lazy"] = true
		}
		groups = append(groups, group)
	}

	collator := collate.New(language.SimplifiedChinese)
	sort.SliceStable(groups, func(i, j int) bool {
		left, _ := groups[i]["name"].(string)
		right, _ := groups[j]["name"].(string)
		if cmp := collator.CompareString(left, right); cmp != 0 {
			return cmp < 0
		}
		return left < right
	})

	return groups
}

func ensureTemplateShape(obj map[string]any) map[string]any {
	next := cloneMap(obj)
	if _, ok := next["proxies"].([]any); !ok {
		next["proxies"] = []any{}
	}
	if _, ok := next["proxy-groups"].([]any); !ok {
		next["proxy-groups"] = []any{}
	}
	if _, ok := next["rules"].([]any); !ok {
		next["rules"] = []any{}
	}
	if _, ok := next["rule-providers"].(map[string]any); !ok {
		next["rule-providers"] = map[string]any{}
	}
	return next
}

func mergeTemplate(templateContent string, proxies []map[string]any, countryGroups []map[string]any, ignoreCountryGroup bool) (map[string]any, error) {
	templateObj, err := parseYAMLObject(templateContent, "模板 YAML 解析失败", "模板 YAML 顶层必须是对象")
	if err != nil {
		return nil, err
	}
	next := ensureTemplateShape(templateObj)

	existingProxies := next["proxies"].([]any)
	mergedProxies := make([]any, 0, len(existingProxies)+len(proxies))
	mergedProxies = append(mergedProxies, existingProxies...)
	mergedProxies = append(mergedProxies, mapsToAnySlice(proxies)...)
	next["proxies"] = mergedProxies

	proxyNames := extractProxyNames(proxies)
	existingGroups := next["proxy-groups"].([]any)
	expandedGroups := make([]any, 0, len(existingGroups)+len(countryGroups))
	for _, g := range existingGroups {
		expandedGroups = append(expandedGroups, expandGroupPlaceholders(g, proxyNames, countryGroups, ignoreCountryGroup))
	}
	if !ignoreCountryGroup {
		for _, cg := range countryGroups {
			expandedGroups = append(expandedGroups, cloneMap(cg))
		}
	}
	next["proxy-groups"] = expandedGroups

	return next, nil
}

func expandGroupPlaceholders(groupRaw any, proxyNames []any, countryGroups []map[string]any, ignoreCountryGroup bool) any {
	group, ok := groupRaw.(map[string]any)
	if !ok {
		return cloneValue(groupRaw)
	}
	next := cloneMap(group)
	rawProxies, ok := next["proxies"].([]any)
	if !ok {
		return next
	}

	groupByName := make(map[string]map[string]any, len(countryGroups))
	countryNames := make([]any, 0, len(countryGroups))
	for _, cg := range countryGroups {
		name, _ := cg["name"].(string)
		groupByName[name] = cg
		countryNames = append(countryNames, name)
	}

	expanded := make([]any, 0, len(rawProxies))
	for _, entry := range rawProxies {
		str, ok := entry.(string)
		if !ok || !strings.HasPrefix(str, "<") || !strings.HasSuffix(str, ">") || len(str) < 2 {
			expanded = append(expanded, cloneValue(entry))
			continue
		}

		key := strings.ToLower(str[1 : len(str)-1])
		switch {
		case key == "all":
			expanded = append(expanded, cloneSlice(proxyNames)...)
		case key == "countries":
			if !ignoreCountryGroup {
				expanded = append(expanded, cloneSlice(countryNames)...)
			}
		case len(key) == 2:
			if ignoreCountryGroup {
				continue
			}
			countryName := region.ResolveCountryNameByCode(key)
			if countryName == "" {
				continue
			}
			if cg, exists := groupByName[countryName]; exists {
				if members, ok := cg["proxies"].([]any); ok {
					expanded = append(expanded, cloneSlice(members)...)
				}
			}
		}
	}

	next["proxies"] = expanded
	return next
}

func hasRoutingEnhancements(routing Routing) bool {
	for _, p := range routing.RuleProviders {
		if p.IsEnabled() {
			return true
		}
	}
	for _, r := range routing.Rules {
		if r.IsEnabled() {
			return true
		}
	}
	return false
}

func appendRulesKeepingMatchLast(existingRules, rulesToAppend []any) []any {
	if len(existingRules) > 0 {
		last := existingRules[len(existingRules)-1]
		if strings.HasPrefix(fmt.Sprint(last), "MATCH") {
			out := make([]any, 0, len(existingRules)+len(rulesToAppend))
			out = append(out, existingRules[:len(existingRules)-1]...)
			out = append(out, rulesToAppend...)
			out = append(out, last)
			return out
		}
	}
	out := make([]any, 0, len(existingRules)+len(rulesToAppend))
	out = append(out, existingRules...)
	out = append(out, rulesToAppend...)
	return out
}

func escapeOverrideKey(key string) string {
	if strings.HasPrefix(key, "+") || (strings.HasPrefix(key, "<") && strings.HasSuffix(key, ">")) {
		return "<" + key + ">"
	}
	return key
}

func replaceOverrideKey(key string) string {
	return escapeOverrideKey(key) + "!"
}

func buildRoutingOverride(baseConfig map[string]any, routing Routing) map[string]any {
	if !hasRoutingEnhancements(routing) {
		return map[string]any{}
	}

	var prependRules, appendRules []any
	for _, rule := range routing.Rules {
		if !rule.IsEnabled() {
			continue
		}
		val := strings.TrimSpace(rule.Value)
		if rule.Prepend {
			prependRules = append(prependRules, val)
		} else {
			appendRules = append(appendRules, val)
		}
	}

	var prependProviders, appendProviders []RuleProvider
	for _, provider := range routing.RuleProviders {
		if !provider.IsEnabled() {
			continue
		}
		if provider.Prepend {
			prependProviders = append(prependProviders, provider)
		} else {
			appendProviders = append(appendProviders, provider)
		}
	}

	var baseRules []any
	if existing, ok := baseConfig["rules"].([]any); ok {
		baseRules = cloneSlice(existing)
	}

	combined := make([]any, 0, len(prependRules)+len(baseRules))
	combined = append(combined, prependRules...)
	combined = append(combined, baseRules...)
	rules := appendRulesKeepingMatchLast(combined, appendRules)

	if len(prependProviders) > 0 {
		providerRules := make([]any, 0, len(prependProviders))
		for _, p := range prependProviders {
			providerRules = append(providerRules, fmt.Sprintf("RULE-SET,%s,%s", strings.TrimSpace(p.Name), strings.TrimSpace(p.Group)))
		}
		rules = append(providerRules, rules...)
	}
	if len(appendProviders) > 0 {
		providerRules := make([]any, 0, len(appendProviders))
		for _, p := range appendProviders {
			providerRules = append(providerRules, fmt.Sprintf("RULE-SET,%s,%s", strings.TrimSpace(p.Name), strings.TrimSpace(p.Group)))
		}
		rules = appendRulesKeepingMatchLast(rules, providerRules)
	}

	override := map[string]any{
		"rules!": rules,
	}

	enabledCount := len(prependProviders) + len(appendProviders)
	if enabledCount > 0 {
		providersMap := make(map[string]any, enabledCount)
		allProviders := make([]RuleProvider, 0, enabledCount)
		allProviders = append(allProviders, prependProviders...)
		allProviders = append(allProviders, appendProviders...)
		for _, p := range allProviders {
			name := strings.TrimSpace(p.Name)
			behavior := strings.TrimSpace(p.Behavior)
			if behavior == "" {
				behavior = "domain"
			}
			providersMap[replaceOverrideKey(name)] = map[string]any{
				"type":     "http",
				"behavior": behavior,
				"url":      strings.TrimSpace(p.URL),
				"path":     fmt.Sprintf("./providers/%s.yaml", name),
				"interval": int64(3600),
			}
		}
		override["rule-providers"] = providersMap
	}

	return override
}

func buildNodeListWarnings(routing Routing, overrideYAML string) []string {
	hasRouting := hasRoutingEnhancements(routing)
	hasOverride := strings.TrimSpace(overrideYAML) != ""

	if hasRouting && hasOverride {
		return []string{"仅输出节点列表时已忽略规则增强与配置覆写"}
	}
	if hasRouting {
		return []string{"仅输出节点列表时已忽略规则增强"}
	}
	if hasOverride {
		return []string{"仅输出节点列表时已忽略覆写"}
	}
	return nil
}

func extractProxyNames(proxies []map[string]any) []any {
	names := make([]any, 0, len(proxies))
	for _, p := range proxies {
		name, _ := p["name"].(string)
		names = append(names, name)
	}
	return names
}

func mapsToAnySlice(items []map[string]any) []any {
	out := make([]any, len(items))
	for i, item := range items {
		out[i] = cloneMap(item)
	}
	return out
}

// MarshalYAML serializes a rendered Clash.Meta document with readable top-level
// key order, native UTF-8 emoji/Chinese (no \U escaping), and no hard line wrapping.
func MarshalYAML(doc map[string]any) (string, error) {
	ordered := orderedMapSlice(doc, topLevelKeyOrder, true, "")
	data, err := goccyyaml.MarshalWithOptions(ordered, goccyyaml.IndentSequence(true))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func orderedMapSlice(m map[string]any, priorityKeys []string, isRoot bool, childContext string) goccyyaml.MapSlice {
	slice := make(goccyyaml.MapSlice, 0, len(m))
	written := make(map[string]struct{}, len(m))

	convertValue := func(key string, val any) any {
		ctx := key
		if childContext != "" {
			ctx = childContext
		}
		return toOrderedYAMLValue(ctx, val, isRoot)
	}

	for _, key := range priorityKeys {
		val, ok := m[key]
		if !ok {
			continue
		}
		slice = append(slice, goccyyaml.MapItem{Key: key, Value: convertValue(key, val)})
		written[key] = struct{}{}
	}

	rest := make([]string, 0, len(m))
	for key := range m {
		if _, ok := written[key]; !ok {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	for _, key := range rest {
		slice = append(slice, goccyyaml.MapItem{Key: key, Value: convertValue(key, m[key])})
	}
	return slice
}

func toOrderedYAMLValue(parentKey string, val any, fromRoot bool) any {
	switch v := val.(type) {
	case map[string]any:
		var order []string
		childContext := ""
		if fromRoot && parentKey == "rule-providers" {
			childContext = "rule-provider-item"
		} else if !fromRoot {
			switch parentKey {
			case "proxies":
				order = proxyKeyOrder
			case "proxy-groups":
				order = proxyGroupKeyOrder
			case "rule-provider-item":
				order = ruleProviderKeyOrder
			}
		}
		return orderedMapSlice(v, order, false, childContext)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = toOrderedYAMLValue(parentKey, item, false)
		}
		return out
	default:
		return v
	}
}
