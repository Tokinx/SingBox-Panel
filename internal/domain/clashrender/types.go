package clashrender

import (
	"fmt"
	"net/url"
	"strings"
)

// Validation limits for Clash.Meta rendering requests.
const (
	MaxRules         = 200
	MaxRuleProviders = 50
	MaxOverrideBytes = 128 * 1024
)

// CountryGroupMode defines how per-country proxy groups are generated.
type CountryGroupMode string

const (
	CountryGroupOff     CountryGroupMode = "off"
	CountryGroupSelect  CountryGroupMode = "select"
	CountryGroupURLTest CountryGroupMode = "url-test"
)

// Options controls Clash.Meta rendering behavior.
type Options struct {
	NodeList         bool   `json:"node_list"`
	CountryGroupMode string `json:"country_group_mode"`
	AutoFlag         bool   `json:"auto_flag"`
	IPv4Prefer       bool   `json:"ipv4_prefer"`
}

// RuleProvider defines a Clash rule-provider and its routing rule target.
type RuleProvider struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	Name     string `json:"name"`
	Behavior string `json:"behavior"`
	URL      string `json:"url"`
	Group    string `json:"group"`
	Prepend  bool   `json:"prepend"`
}

// IsEnabled reports whether this rule provider is enabled (defaults to true when Enabled is nil).
func (p RuleProvider) IsEnabled() bool {
	return p.Enabled == nil || *p.Enabled
}

// CustomRule defines an inline Clash routing rule.
type CustomRule struct {
	Enabled *bool  `json:"enabled,omitempty"`
	Value   string `json:"value"`
	Prepend bool   `json:"prepend"`
}

// IsEnabled reports whether this custom rule is enabled (defaults to true when Enabled is nil).
func (r CustomRule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// Routing holds structured rule providers and custom routing rules.
type Routing struct {
	RuleProviders []RuleProvider `json:"rule_providers"`
	Rules         []CustomRule   `json:"rules"`
}

// RenderInput is the input payload for Clash.Meta config rendering.
type RenderInput struct {
	Proxies      []map[string]any `json:"proxies"`
	TemplateYAML string           `json:"template_yaml,omitempty"`
	Routing      Routing          `json:"routing"`
	OverrideYAML string           `json:"override_yaml,omitempty"`
	Options      Options          `json:"options"`
}

// RenderStats summarizes the rendered Clash.Meta configuration.
type RenderStats struct {
	ProxyCount        int `json:"proxy_count"`
	CountryGroupCount int `json:"country_group_count"`
}

// RenderResult is the rendered Clash.Meta output.
type RenderResult struct {
	YAML     string         `json:"yaml"`
	Output   map[string]any `json:"output"`
	Warnings []string       `json:"warnings,omitempty"`
	Stats    RenderStats    `json:"stats"`
}

// NormalizeCountryGroupMode normalizes an empty or mixed-case country group mode.
func NormalizeCountryGroupMode(mode string) (CountryGroupMode, error) {
	trimmed := strings.ToLower(strings.TrimSpace(mode))
	if trimmed == "" {
		return CountryGroupSelect, nil
	}
	switch CountryGroupMode(trimmed) {
	case CountryGroupOff, CountryGroupSelect, CountryGroupURLTest:
		return CountryGroupMode(trimmed), nil
	default:
		return "", fmt.Errorf("country_group_mode 仅支持 off / select / url-test")
	}
}

// ValidateOverrideSize enforces the 128KB override YAML payload guardrail.
func ValidateOverrideSize(overrideYAML string) error {
	if len(overrideYAML) > MaxOverrideBytes {
		return fmt.Errorf("override.content 超过大小限制 (%d bytes)", MaxOverrideBytes)
	}
	return nil
}

// Validate validates and normalizes structured routing rules and providers.
func (r Routing) Validate() error {
	if len(r.RuleProviders) > MaxRuleProviders {
		return fmt.Errorf("rule provider 数量不能超过 %d", MaxRuleProviders)
	}
	if len(r.Rules) > MaxRules {
		return fmt.Errorf("规则数量不能超过 %d", MaxRules)
	}

	seenProviders := make(map[string]struct{}, len(r.RuleProviders))
	for _, provider := range r.RuleProviders {
		if !provider.IsEnabled() {
			continue
		}
		name := strings.TrimSpace(provider.Name)
		rawURL := strings.TrimSpace(provider.URL)
		group := strings.TrimSpace(provider.Group)
		if name == "" || rawURL == "" || group == "" {
			return fmt.Errorf("rule provider 配置不完整")
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("rule provider %q url 仅支持有效的 http/https 地址", name)
		}
		if _, exists := seenProviders[name]; exists {
			return fmt.Errorf("rule provider 名称不能重复: %s", name)
		}
		seenProviders[name] = struct{}{}
	}

	for _, rule := range r.Rules {
		if !rule.IsEnabled() {
			continue
		}
		if strings.TrimSpace(rule.Value) == "" {
			return fmt.Errorf("规则内容不能为空")
		}
	}

	return nil
}

// Validate validates the entire RenderInput payload.
func (in RenderInput) Validate() error {
	if _, err := NormalizeCountryGroupMode(in.Options.CountryGroupMode); err != nil {
		return err
	}
	if err := in.Routing.Validate(); err != nil {
		return err
	}
	if err := ValidateOverrideSize(in.OverrideYAML); err != nil {
		return err
	}
	return nil
}
