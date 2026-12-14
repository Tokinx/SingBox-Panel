package clashrender

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func boolPtr(v bool) *bool {
	return &v
}

func sampleSSProxy(name, server string, port int) map[string]any {
	return map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   server,
		"port":     port,
		"cipher":   "aes-256-gcm",
		"password": "pass",
	}
}

func parseRenderedYAML(t *testing.T, raw string) map[string]any {
	t.Helper()
	var parsed any
	if err := yaml.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal rendered YAML: %v\n%s", err, raw)
	}
	m, ok := NormalizeValue(parsed).(map[string]any)
	if !ok {
		t.Fatalf("rendered YAML is not a map: %T", parsed)
	}
	return m
}

func TestRender_DefaultTemplateAndCountryGroups(t *testing.T) {
	result, err := Render(RenderInput{
		Proxies: []map[string]any{
			sampleSSProxy("香港专线", "hk.example.com", 8443),
			{
				"name":     "美国专线",
				"type":     "trojan",
				"server":   "us.example.com",
				"port":     443,
				"password": "secret",
			},
		},
		Routing: Routing{
			Rules: []CustomRule{
				{Value: "DOMAIN-SUFFIX,claude.ai,节点选择", Prepend: true},
			},
		},
		Options: Options{
			CountryGroupMode: string(CountryGroupSelect),
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if result.Stats.ProxyCount != 2 || result.Stats.CountryGroupCount != 2 {
		t.Fatalf("unexpected stats: %+v", result.Stats)
	}
	if !strings.Contains(result.YAML, "香港专线") || !strings.Contains(result.YAML, "美国专线") {
		t.Fatalf("missing proxy names in YAML:\n%s", result.YAML)
	}
	if !strings.Contains(result.YAML, "DOMAIN-SUFFIX,claude.ai,节点选择") {
		t.Fatalf("missing custom rule in YAML:\n%s", result.YAML)
	}

	parsed := parseRenderedYAML(t, result.YAML)
	groups := parsed["proxy-groups"].([]any)
	firstGroup := groups[0].(map[string]any)
	if firstGroup["name"] != "节点选择" {
		t.Fatalf("first group = %#v", firstGroup)
	}
	members := firstGroup["proxies"].([]any)
	if len(members) != 5 {
		t.Fatalf("expected 5 members in 节点选择, got %#v", members)
	}
}

func TestRender_URLTestCountryGroupAndSortOrder(t *testing.T) {
	result, err := Render(RenderInput{
		Proxies: []map[string]any{
			sampleSSProxy("US Node", "us.example.com", 443),
			sampleSSProxy("HK Node", "hk.example.com", 443),
			sampleSSProxy("JP Node", "jp.example.com", 443),
		},
		Options: Options{
			CountryGroupMode: string(CountryGroupURLTest),
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	parsed := parseRenderedYAML(t, result.YAML)
	groups := parsed["proxy-groups"].([]any)
	var countryNames []string
	for _, g := range groups[1:] {
		gm := g.(map[string]any)
		countryNames = append(countryNames, gm["name"].(string))
		if gm["type"] != "url-test" {
			t.Fatalf("expected url-test group, got %#v", gm)
		}
		if gm["url"] != "http://www.gstatic.com/generate_204" {
			t.Fatalf("unexpected url: %#v", gm["url"])
		}
		if gm["interval"] != int64(300) || gm["tolerance"] != int64(50) || gm["lazy"] != true {
			t.Fatalf("unexpected url-test settings: %#v", gm)
		}
	}
	if !reflect.DeepEqual(countryNames, []string{"美国", "日本", "香港"}) {
		t.Fatalf("expected country groups sorted asc [美国 日本 香港], got %v", countryNames)
	}
}

func TestRender_IPv4Prefer(t *testing.T) {
	baseProxies := []map[string]any{
		{
			"name":       "香港 YAML",
			"type":       "ss",
			"server":     "yaml.example.com",
			"port":       443,
			"cipher":     "aes-256-gcm",
			"password":   "pass",
			"ip-version": "ipv6",
		},
		sampleSSProxy("美国 YAML", "yaml.example.com", 8443),
		sampleSSProxy("内联节点", "example.com", 8443),
	}

	disabled, err := Render(RenderInput{
		Proxies: baseProxies,
		Options: Options{IPv4Prefer: false},
	})
	if err != nil {
		t.Fatalf("Render disabled failed: %v", err)
	}
	if !strings.Contains(disabled.YAML, "ip-version: ipv6") || strings.Contains(disabled.YAML, "ipv4-prefer") {
		t.Fatalf("unexpected ip-version when disabled:\n%s", disabled.YAML)
	}

	enabled, err := Render(RenderInput{
		Proxies: baseProxies,
		Options: Options{IPv4Prefer: true},
	})
	if err != nil {
		t.Fatalf("Render enabled failed: %v", err)
	}
	if got := strings.Count(enabled.YAML, "ip-version: ipv4-prefer"); got != 3 {
		t.Fatalf("expected 3 ipv4-prefer entries, got %d:\n%s", got, enabled.YAML)
	}
	if strings.Contains(enabled.YAML, "ip-version: ipv6") {
		t.Fatalf("ipv6 should have been overridden by ipv4-prefer:\n%s", enabled.YAML)
	}
}

func TestRender_DisabledRoutingRowsSkipped(t *testing.T) {
	result, err := Render(RenderInput{
		Proxies: []map[string]any{sampleSSProxy("启用节点", "example.com", 8443)},
		Routing: Routing{
			RuleProviders: []RuleProvider{
				{
					Enabled:  boolPtr(false),
					Name:     "关闭 Provider",
					Behavior: "domain",
					URL:      "https://rules.example.com/disabled.yaml",
					Group:    "节点选择",
				},
			},
			Rules: []CustomRule{
				{
					Enabled: boolPtr(false),
					Value:   "DOMAIN-SUFFIX,disabled.example,DIRECT",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if strings.Contains(result.YAML, "关闭 Provider") || strings.Contains(result.YAML, "DOMAIN-SUFFIX,disabled.example,DIRECT") {
		t.Fatalf("disabled rows leaked into YAML:\n%s", result.YAML)
	}
}

func TestRender_RoutingProvidersAndRulesKeepMatchLast(t *testing.T) {
	templateYAML := `mixed-port: 7890
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies:
      - <all>
  - name: 国外媒体
    type: select
    proxies:
      - 节点选择
rules:
  - GEOSITE,openai,OpenAI
  - GEOIP,private,DIRECT
  - MATCH,漏网之鱼
`
	result, err := Render(RenderInput{
		Proxies:      []map[string]any{sampleSSProxy("RoutingNode", "example.com", 8443)},
		TemplateYAML: templateYAML,
		Routing: Routing{
			RuleProviders: []RuleProvider{
				{
					Name:     "前置集",
					Behavior: "domain",
					URL:      "https://rules.example.com/pre.yaml",
					Group:    "节点选择",
					Prepend:  true,
				},
				{
					Name:     "后置集",
					Behavior: "classical",
					URL:      "https://rules.example.com/post.yaml",
					Group:    "国外媒体",
					Prepend:  false,
				},
			},
			Rules: []CustomRule{
				{Value: "DOMAIN-SUFFIX,prepend.example,DIRECT", Prepend: true},
				{Value: "DOMAIN-SUFFIX,append.example,节点选择", Prepend: false},
			},
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	parsed := parseRenderedYAML(t, result.YAML)
	wantProviders := NormalizeValue(map[string]any{
		"前置集": map[string]any{
			"type":     "http",
			"behavior": "domain",
			"url":      "https://rules.example.com/pre.yaml",
			"path":     "./providers/前置集.yaml",
			"interval": 3600,
		},
		"后置集": map[string]any{
			"type":     "http",
			"behavior": "classical",
			"url":      "https://rules.example.com/post.yaml",
			"path":     "./providers/后置集.yaml",
			"interval": 3600,
		},
	})
	if !reflect.DeepEqual(parsed["rule-providers"], wantProviders) {
		t.Fatalf("rule-providers = %#v, want %#v", parsed["rule-providers"], wantProviders)
	}

	wantRules := []any{
		"RULE-SET,前置集,节点选择",
		"DOMAIN-SUFFIX,prepend.example,DIRECT",
		"GEOSITE,openai,OpenAI",
		"GEOIP,private,DIRECT",
		"DOMAIN-SUFFIX,append.example,节点选择",
		"RULE-SET,后置集,国外媒体",
		"MATCH,漏网之鱼",
	}
	if !reflect.DeepEqual(parsed["rules"], wantRules) {
		t.Fatalf("rules = %#v, want %#v", parsed["rules"], wantRules)
	}
}

func TestRender_AutoFlagAndReUniquify(t *testing.T) {
	result, err := Render(RenderInput{
		Proxies: []map[string]any{
			sampleSSProxy("香港入口", "a.example.com", 443),
			sampleSSProxy("🇺🇸 美国入口", "b.example.com", 443),
			sampleSSProxy("未知节点", "c.example.com", 443),
			sampleSSProxy("台湾入口", "d.example.com", 443),
			sampleSSProxy("Taiwan入口", "e.example.com", 443),
			sampleSSProxy("TW入口", "f.example.com", 443),
			sampleSSProxy("🇭🇰 香港入口", "g.example.com", 443),
		},
		Options: Options{
			AutoFlag: true,
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	parsed := parseRenderedYAML(t, result.YAML)
	rawProxies := parsed["proxies"].([]any)
	names := make([]string, len(rawProxies))
	for i, p := range rawProxies {
		names[i] = p.(map[string]any)["name"].(string)
	}
	wantNames := []string{
		"🇭🇰 香港入口",
		"🇺🇸 美国入口",
		"未知节点",
		"🇨🇳 台湾入口",
		"🇨🇳 Taiwan入口",
		"🇨🇳 TW入口",
		"🇭🇰 香港入口 1",
	}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("names = %v, want %v", names, wantNames)
	}
	if strings.Contains(result.YAML, "🇺🇸 🇺🇸") {
		t.Fatalf("double-flagged proxy in YAML:\n%s", result.YAML)
	}
	if strings.Contains(result.YAML, `\U0001`) {
		t.Fatalf("emoji was escaped in YAML:\n%s", result.YAML)
	}
}

func TestRender_MetaProxyMatrixAndDedupe(t *testing.T) {
	metaTypes := []string{
		"ss", "vmess", "vless", "trojan", "hysteria", "hysteria2",
		"socks5", "http", "anytls", "wireguard", "ssh", "snell", "tuic",
	}
	proxies := make([]map[string]any, 0, len(metaTypes)+3)
	for i, typ := range metaTypes {
		proxies = append(proxies, map[string]any{
			"name":   fmt.Sprintf("node-%s", typ),
			"type":   typ,
			"server": "example.com",
			"port":   1000 + i,
		})
	}
	// Duplicate ss with int64 vs uint64 port should dedupe.
	proxies = append(proxies, map[string]any{
		"name":   "node-ss",
		"type":   "ss",
		"server": "example.com",
		"port":   uint64(1000),
	})
	// Unsupported type should be filtered out.
	proxies = append(proxies, map[string]any{
		"name":   "unsupported-ssr",
		"type":   "ssr",
		"server": "example.com",
		"port":   2000,
	})

	result, err := Render(RenderInput{
		Proxies: proxies,
		Options: Options{NodeList: true},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if result.Stats.ProxyCount != len(metaTypes) {
		t.Fatalf("ProxyCount = %d, want %d", result.Stats.ProxyCount, len(metaTypes))
	}
	if strings.Contains(result.YAML, "unsupported-ssr") {
		t.Fatalf("unsupported type leaked into YAML:\n%s", result.YAML)
	}
}

func TestRender_ExtendedCountryPlaceholders(t *testing.T) {
	locations := []struct {
		code    string
		country string
		name    string
		flag    string
	}{
		{"cn", "中国大陆", "CN 北京", "🇨🇳"},
		{"tw", "台湾", "TW Puyan", "🇨🇳"},
		{"it", "意大利", "IT Milan", "🇮🇹"},
		{"ie", "爱尔兰", "IE Dublin", "🇮🇪"},
		{"gb", "英国", "UK London", "🇬🇧"},
	}

	templateYAML := `proxies: []
proxy-groups:
  - name: 选择-cn
    type: select
    proxies: [DIRECT, "<cn>"]
  - name: 选择-tw
    type: select
    proxies: [DIRECT, "<tw>"]
  - name: 选择-it
    type: select
    proxies: [DIRECT, "<it>"]
  - name: 选择-ie
    type: select
    proxies: [DIRECT, "<ie>"]
  - name: 选择-gb
    type: select
    proxies: [DIRECT, "<gb>"]
  - name: 选择-uk
    type: select
    proxies: [DIRECT, "<uk>"]
  - name: 选择-zz
    type: select
    proxies: [DIRECT, "<zz>"]
  - name: 地区列表
    type: select
    proxies: [DIRECT, "<countries>"]
rules:
  - MATCH,DIRECT
`

	cases := []struct {
		autoFlag bool
		mode     CountryGroupMode
	}{
		{false, CountryGroupSelect},
		{true, CountryGroupSelect},
		{true, CountryGroupOff},
	}

	for _, tc := range cases {
		proxies := make([]map[string]any, len(locations))
		for i, loc := range locations {
			proxies[i] = sampleSSProxy(loc.name, "example.com", 443+i)
		}
		res, err := Render(RenderInput{
			Proxies:      proxies,
			TemplateYAML: templateYAML,
			Options: Options{
				AutoFlag:         tc.autoFlag,
				CountryGroupMode: string(tc.mode),
			},
		})
		if err != nil {
			t.Fatalf("Render (%+v) failed: %v", tc, err)
		}

		parsed := parseRenderedYAML(t, res.YAML)
		groups := map[string][]any{}
		for _, rawG := range parsed["proxy-groups"].([]any) {
			gm := rawG.(map[string]any)
			groups[gm["name"].(string)] = gm["proxies"].([]any)
		}

		off := tc.mode == CountryGroupOff
		for _, loc := range locations {
			outputName := loc.name
			if tc.autoFlag {
				outputName = loc.flag + " " + loc.name
			}
			wantSel := []any{"DIRECT", outputName}
			if off {
				wantSel = []any{"DIRECT"}
			}
			if !reflect.DeepEqual(groups["选择-"+loc.code], wantSel) {
				t.Fatalf("(%+v) 选择-%s = %v, want %v", tc, loc.code, groups["选择-"+loc.code], wantSel)
			}
			_, hasCountryGroup := groups[loc.country]
			if off && hasCountryGroup {
				t.Fatalf("unexpected country group %q when off", loc.country)
			}
			if !off && !reflect.DeepEqual(groups[loc.country], []any{outputName}) {
				t.Fatalf("country group %q = %v", loc.country, groups[loc.country])
			}
		}
		if !reflect.DeepEqual(groups["选择-uk"], groups["选择-gb"]) {
			t.Fatalf("选择-uk != 选择-gb")
		}
		if !reflect.DeepEqual(groups["选择-zz"], []any{"DIRECT"}) {
			t.Fatalf("选择-zz = %v", groups["选择-zz"])
		}
		if off && !reflect.DeepEqual(groups["地区列表"], []any{"DIRECT"}) {
			t.Fatalf("地区列表 when off = %v", groups["地区列表"])
		}
		if !off && len(groups["地区列表"]) != len(locations)+1 {
			t.Fatalf("地区列表 = %v", groups["地区列表"])
		}
	}
}

func TestRender_OverridePrecedenceAndSecondPassPlaceholders(t *testing.T) {
	templateYAML := `mixed-port: 7890
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies:
      - <all>
rule-providers:
  同名集:
    type: file
    behavior: classical
    path: ./legacy.yaml
    extra: should-drop
rules:
  - MATCH,节点选择
`
	result, err := Render(RenderInput{
		Proxies: []map[string]any{
			sampleSSProxy("香港A | 落地", "a.example.com", 443),
			sampleSSProxy("美国B", "b.example.com", 443),
		},
		TemplateYAML: templateYAML,
		Routing: Routing{
			RuleProviders: []RuleProvider{
				{
					Name:     "同名集",
					Behavior: "domain",
					URL:      "https://rules.example.com/current.yaml",
					Group:    "节点选择",
				},
			},
		},
		OverrideYAML: `$patches:
  - target: proxy-groups
    op: upsert
    position: start
    match:
      name: 前置节点
    value:
      name: 前置节点
      type: select
      proxies:
        $select:
          from: proxies
          field: name
          where:
            name:
              notIn:
                - DIRECT
                - REJECT
              notIncludes: "| 落地"
  - target: proxy-groups
    op: upsert
    position: end
    match:
      name: 全部节点
    value:
      name: 全部节点
      type: select
      proxies:
        - <all>
  - target: proxies
    op: merge
    match:
      name:
        includes: "| 落地"
    value:
      dialer-proxy: 前置节点
+rules:
  - DOMAIN-SUFFIX,30420400.xyz,DIRECT
`,
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	parsed := parseRenderedYAML(t, result.YAML)
	providers := parsed["rule-providers"].(map[string]any)
	sameProvider := providers["同名集"].(map[string]any)
	if _, hasExtra := sameProvider["extra"]; hasExtra {
		t.Fatalf("stale template extra field should be replaced: %#v", sameProvider)
	}

	var preGroup, allGroup map[string]any
	for _, rawG := range parsed["proxy-groups"].([]any) {
		gm := rawG.(map[string]any)
		switch gm["name"] {
		case "前置节点":
			preGroup = gm
		case "全部节点":
			allGroup = gm
		}
	}
	if preGroup == nil || !reflect.DeepEqual(preGroup["proxies"], []any{"美国B"}) {
		t.Fatalf("preGroup = %#v", preGroup)
	}
	if allGroup == nil || !reflect.DeepEqual(allGroup["proxies"], []any{"香港A | 落地", "美国B"}) {
		t.Fatalf("allGroup = %#v", allGroup)
	}
	if strings.Contains(result.YAML, "- <all>") {
		t.Fatalf("unexpanded <all> placeholder in YAML:\n%s", result.YAML)
	}
	if !strings.Contains(result.YAML, "dialer-proxy: 前置节点") {
		t.Fatalf("missing dialer-proxy in YAML:\n%s", result.YAML)
	}
}

func TestRender_NodeListWarnings(t *testing.T) {
	cases := []struct {
		name     string
		routing  Routing
		override string
		want     []string
	}{
		{
			name: "both routing and override",
			routing: Routing{
				RuleProviders: []RuleProvider{{Name: "忽略集", Behavior: "domain", URL: "https://rules.example.com/ignored.yaml", Group: "节点选择"}},
				Rules:         []CustomRule{{Value: "DOMAIN-SUFFIX,ignored.example,节点选择"}},
			},
			override: "proxies!:\n  - name: 覆写节点\n",
			want:     []string{"仅输出节点列表时已忽略规则增强与配置覆写"},
		},
		{
			name: "routing only",
			routing: Routing{
				Rules: []CustomRule{{Value: "DOMAIN-SUFFIX,ignored.example,节点选择"}},
			},
			want: []string{"仅输出节点列表时已忽略规则增强"},
		},
		{
			name:     "override only",
			override: "mode: Global\n",
			want:     []string{"仅输出节点列表时已忽略覆写"},
		},
		{
			name: "neither",
			want: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Render(RenderInput{
				Proxies:      []map[string]any{sampleSSProxy("NodeOnly", "example.com", 443)},
				Routing:      tc.routing,
				OverrideYAML: tc.override,
				Options:      Options{NodeList: true},
			})
			if err != nil {
				t.Fatalf("Render failed: %v", err)
			}
			if !reflect.DeepEqual(res.Warnings, tc.want) {
				t.Fatalf("warnings = %v, want %v", res.Warnings, tc.want)
			}
			if strings.Contains(res.YAML, "proxy-groups:") || strings.Contains(res.YAML, "rules:") {
				t.Fatalf("nodeList YAML should only contain proxies:\n%s", res.YAML)
			}
		})
	}
}

func TestRender_ValidationLimits(t *testing.T) {
	tooManyRules := make([]CustomRule, MaxRules+1)
	for i := range tooManyRules {
		tooManyRules[i] = CustomRule{Value: fmt.Sprintf("DOMAIN-SUFFIX,e%d.com,DIRECT", i)}
	}
	if err := (Routing{Rules: tooManyRules}).Validate(); err == nil {
		t.Fatal("expected error for >200 rules")
	}

	tooManyProviders := make([]RuleProvider, MaxRuleProviders+1)
	for i := range tooManyProviders {
		tooManyProviders[i] = RuleProvider{
			Name:  fmt.Sprintf("p%d", i),
			URL:   "https://rules.example.com/a.yaml",
			Group: "DIRECT",
		}
	}
	if err := (Routing{RuleProviders: tooManyProviders}).Validate(); err == nil {
		t.Fatal("expected error for >50 ruleProviders")
	}

	if err := ValidateOverrideSize(strings.Repeat("a", MaxOverrideBytes)); err != nil {
		t.Fatalf("exact 128KB override should be allowed: %v", err)
	}
	if err := ValidateOverrideSize(strings.Repeat("a", MaxOverrideBytes+1)); err == nil {
		t.Fatal("expected error for >128KB override")
	}

	if _, err := Render(RenderInput{
		Options: Options{CountryGroupMode: "invalid"},
	}); err == nil {
		t.Fatal("expected error for invalid CountryGroupMode")
	}
}

func TestRender_YAMLFormattingNoEscapeNoWrapTopLevelOrder(t *testing.T) {
	longURL := "https://rules.example.com/" + strings.Repeat("segment/", 16) + "rules.yaml"
	result, err := Render(RenderInput{
		Proxies: []map[string]any{
			sampleSSProxy("🇭🇰 香港超长节点名称-"+strings.Repeat("测试", 25), "edge.example.com", 443),
		},
		Routing: Routing{
			RuleProviders: []RuleProvider{
				{
					Name:     "超长规则集",
					Behavior: "domain",
					URL:      longURL,
					Group:    "节点选择",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}

	if strings.Contains(result.YAML, `\U0001`) {
		t.Fatalf("YAML escaped emoji:\n%s", result.YAML)
	}
	if !strings.Contains(result.YAML, "🇭🇰 香港超长节点名称-") {
		t.Fatalf("YAML did not preserve native UTF-8:\n%s", result.YAML)
	}
	if !strings.Contains(result.YAML, longURL) {
		t.Fatalf("long URL was line-wrapped:\n%s", result.YAML)
	}

	idxMixed := strings.Index(result.YAML, "mixed-port:")
	idxProxies := strings.Index(result.YAML, "\nproxies:")
	idxGroups := strings.Index(result.YAML, "\nproxy-groups:")
	idxProviders := strings.Index(result.YAML, "\nrule-providers:")
	idxRules := strings.Index(result.YAML, "\nrules:")
	if !(idxMixed >= 0 && idxMixed < idxProxies && idxProxies < idxGroups && idxGroups < idxProviders && idxProviders < idxRules) {
		t.Fatalf("unexpected top-level key ordering: mixed=%d proxies=%d groups=%d providers=%d rules=%d\n%s",
			idxMixed, idxProxies, idxGroups, idxProviders, idxRules, result.YAML)
	}
}
