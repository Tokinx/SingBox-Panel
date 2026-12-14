package clashrender

import (
	"reflect"
	"strings"
	"testing"
)

func TestApplyYamlOverride_DeepMerge(t *testing.T) {
	base := map[string]any{
		"mixed-port": 7890,
		"dns": map[string]any{
			"enable":     false,
			"nameserver": []any{"1.1.1.1"},
		},
	}
	result, err := ApplyYamlOverride(base, "dns:\n  enable: true\n  enhanced-mode: fake-ip\n")
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := NormalizeValue(map[string]any{
		"mixed-port": 7890,
		"dns": map[string]any{
			"enable":        true,
			"nameserver":    []any{"1.1.1.1"},
			"enhanced-mode": "fake-ip",
		},
	})
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("got %#v, want %#v", result, want)
	}
}

func TestApplyYamlOverride_BangReplace(t *testing.T) {
	base := map[string]any{
		"dns": map[string]any{
			"enable":     false,
			"nameserver": []any{"1.1.1.1"},
		},
	}
	result, err := ApplyYamlOverride(base, "dns!:\n  enable: true\n")
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := NormalizeValue(map[string]any{
		"dns": map[string]any{
			"enable": true,
		},
	})
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("got %#v, want %#v", result, want)
	}
}

func TestApplyYamlOverride_ArrayPrependAndAppend(t *testing.T) {
	base := map[string]any{
		"rules": []any{"MATCH,节点选择"},
	}
	result, err := ApplyYamlOverride(base, "+rules:\n  - DOMAIN-SUFFIX,example.com,DIRECT\nrules+:\n  - GEOIP,private,DIRECT\n")
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := []any{
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"MATCH,节点选择",
		"GEOIP,private,DIRECT",
	}
	if !reflect.DeepEqual(result["rules"], want) {
		t.Fatalf("got %#v, want %#v", result["rules"], want)
	}
}

func TestApplyParsedOverride_NestedReplace(t *testing.T) {
	base := map[string]any{
		"rules": []any{"MATCH,节点选择"},
		"rule-providers": map[string]any{
			"demo": map[string]any{
				"type":  "file",
				"path":  "./legacy.yaml",
				"extra": true,
			},
		},
	}
	override := map[string]any{
		"rules!": []any{"DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,节点选择"},
		"rule-providers": map[string]any{
			"demo!": map[string]any{
				"type":     "http",
				"behavior": "domain",
				"url":      "https://rules.example.com/demo.yaml",
				"path":     "./providers/demo.yaml",
				"interval": 3600,
			},
		},
	}
	result, err := ApplyParsedOverride(base, override)
	if err != nil {
		t.Fatalf("ApplyParsedOverride failed: %v", err)
	}
	want := NormalizeValue(map[string]any{
		"rules": []any{"DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,节点选择"},
		"rule-providers": map[string]any{
			"demo": map[string]any{
				"type":     "http",
				"behavior": "domain",
				"url":      "https://rules.example.com/demo.yaml",
				"path":     "./providers/demo.yaml",
				"interval": 3600,
			},
		},
	})
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("got %#v, want %#v", result, want)
	}
}

func TestApplyYamlOverride_EscapedKeyName(t *testing.T) {
	base := map[string]any{
		"proxy-groups+": "raw-key",
	}
	result, err := ApplyYamlOverride(base, "<proxy-groups+>: replaced\n")
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := map[string]any{
		"proxy-groups+": "replaced",
	}
	if !reflect.DeepEqual(result, want) {
		t.Fatalf("got %#v, want %#v", result, want)
	}
}

func TestApplyYamlOverride_PatchesMerge(t *testing.T) {
	base := map[string]any{
		"proxies": []any{
			map[string]any{"name": "A | 落地", "type": "ss"},
			map[string]any{"name": "B", "type": "ss"},
		},
	}
	override := `$patches:
  - target: proxies
    op: merge
    match:
      name:
        includes: "| 落地"
    value:
      dialer-proxy: 前置节点
`
	result, err := ApplyYamlOverride(base, override)
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := NormalizeValue([]any{
		map[string]any{"name": "A | 落地", "type": "ss", "dialer-proxy": "前置节点"},
		map[string]any{"name": "B", "type": "ss"},
	})
	if !reflect.DeepEqual(result["proxies"], want) {
		t.Fatalf("got %#v, want %#v", result["proxies"], want)
	}
}

func TestApplyYamlOverride_PatchesUpsertAndSelect(t *testing.T) {
	base := map[string]any{
		"proxies": []any{
			map[string]any{"name": "A | 落地", "type": "ss"},
			map[string]any{"name": "B", "type": "ss"},
			map[string]any{"name": "DIRECT", "type": "direct"},
		},
		"proxy-groups": []any{},
	}
	override := `$patches:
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
`
	result, err := ApplyYamlOverride(base, override)
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := NormalizeValue([]any{
		map[string]any{
			"name":    "前置节点",
			"type":    "select",
			"proxies": []any{"B"},
		},
	})
	if !reflect.DeepEqual(result["proxy-groups"], want) {
		t.Fatalf("got %#v, want %#v", result["proxy-groups"], want)
	}
}

func TestApplyYamlOverride_PatchesRemove(t *testing.T) {
	base := map[string]any{
		"proxy-groups": []any{
			map[string]any{"name": "保留"},
			map[string]any{"name": "删除我"},
		},
	}
	override := `$patches:
  - target: proxy-groups
    op: remove
    match:
      name: 删除我
`
	result, err := ApplyYamlOverride(base, override)
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	want := NormalizeValue([]any{
		map[string]any{"name": "保留"},
	})
	if !reflect.DeepEqual(result["proxy-groups"], want) {
		t.Fatalf("got %#v, want %#v", result["proxy-groups"], want)
	}
}

func TestApplyYamlOverride_Errors(t *testing.T) {
	t.Run("array op on non-array", func(t *testing.T) {
		_, err := ApplyYamlOverride(map[string]any{"mode": "Rule"}, "+mode:\n  - Direct\n")
		if err == nil || !strings.Contains(err.Error(), "覆写数组操作仅支持数组字段") {
			t.Fatalf("got err = %v", err)
		}
	})

	t.Run("invalid patch target", func(t *testing.T) {
		_, err := ApplyYamlOverride(map[string]any{"proxies": []any{}}, `$patches:
  - target: mode
    op: merge
    match:
      name: demo
    value:
      server: example.com
`)
		if err == nil || !strings.Contains(err.Error(), "patch.target 必须指向数组字段") {
			t.Fatalf("got err = %v", err)
		}
	})

	t.Run("invalid regex", func(t *testing.T) {
		_, err := ApplyYamlOverride(map[string]any{"proxies": []any{map[string]any{"name": "A"}}}, `$patches:
  - target: proxies
    op: remove
    match:
      name:
        regex: "["
`)
		if err == nil || !strings.Contains(err.Error(), "match.regex 非法") {
			t.Fatalf("got err = %v", err)
		}
	})
}

func TestApplyYamlOverride_MatchOperatorsAndNumericNormalization(t *testing.T) {
	base := map[string]any{
		"proxies": []any{
			map[string]any{
				"name":   "HK-Alpha-01",
				"type":   "ss",
				"port":   uint64(443),
				"tags":   []any{"fast", "iem"},
				"nested": map[any]any{"tier": int(1)},
			},
			map[string]any{
				"name":   "US-Beta-02",
				"type":   "trojan",
				"port":   int64(8443),
				"tags":   []any{"backup"},
				"nested": map[string]any{"tier": int64(2)},
			},
		},
		"rules": []any{"GEOIP,CN,DIRECT", "MATCH,节点选择"},
	}

	override := `$patches:
  - target: proxies
    op: merge
    match:
      port:
        equals: 443
      nested.tier:
        in:
          - 1
          - 3
      name:
        startsWith: HK-
        endsWith: "-01"
        regex: "^HK-[A-Za-z]+-\\d+$"
      tags:
        includes: fast
      missingField:
        exists: false
      nested:
        exists: true
    value:
      matched: true
  - target: rules
    op: replace
    match:
      $self:
        startsWith: GEOIP,CN
    value: GEOIP,CN,PROXY
  - target: proxies
    op: upsert
    match:
      port: 8443
    value:
      udp: true
`
	result, err := ApplyYamlOverride(base, override)
	if err != nil {
		t.Fatalf("ApplyYamlOverride failed: %v", err)
	}
	proxies := result["proxies"].([]any)
	p0 := proxies[0].(map[string]any)
	if p0["matched"] != true {
		t.Fatalf("expected p0 matched=true, got %#v", p0)
	}
	p1 := proxies[1].(map[string]any)
	if p1["udp"] != true {
		t.Fatalf("expected p1 udp=true via upsert, got %#v", p1)
	}
	if _, hasMatched := p1["matched"]; hasMatched {
		t.Fatalf("p1 should not have matched=true")
	}

	rules := result["rules"].([]any)
	wantRules := []any{"GEOIP,CN,PROXY", "MATCH,节点选择"}
	if !reflect.DeepEqual(rules, wantRules) {
		t.Fatalf("rules = %#v, want %#v", rules, wantRules)
	}
}
