import type { ClashConfig, ClashCustomRule, ClashRuleProvider } from '../../../types'

export const MAX_CLASH_RULE_PROVIDERS = 50
export const MAX_CLASH_RULES = 200

export function createDefaultClashConfig(): ClashConfig {
  return {
    template_mode: 'builtin',
    template_id: 'meta-default',
    options: {
      node_list: false,
      country_group_mode: 'select',
      auto_flag: false,
      ipv4_prefer: false,
    },
    routing: {
      rule_providers: [],
      rules: [],
    },
    override_yaml: '',
  }
}

export function normalizeClashRuleProvider(item?: Partial<ClashRuleProvider> | null): ClashRuleProvider {
  const behavior = item?.behavior === 'ipcidr' || item?.behavior === 'classical' ? item.behavior : 'domain'
  return {
    enabled: item?.enabled ?? true,
    name: item?.name ?? '',
    behavior,
    url: item?.url ?? '',
    group: item?.group ?? '',
    prepend: Boolean(item?.prepend),
  }
}

export function normalizeClashRule(item?: Partial<ClashCustomRule> | null): ClashCustomRule {
  return {
    enabled: item?.enabled ?? true,
    value: item?.value ?? '',
    prepend: Boolean(item?.prepend),
  }
}

export function normalizeClashConfig(input?: Partial<ClashConfig> | null): ClashConfig {
  const defaults = createDefaultClashConfig()
  if (!input) return defaults
  const mode = input.template_mode === 'custom' ? 'custom' : 'builtin'
  const rawTemplateID = typeof input.template_id === 'string' ? input.template_id.trim() : ''
  const countryMode = input.options?.country_group_mode
  const normalizedCountryMode =
    countryMode === 'off' || countryMode === 'select' || countryMode === 'url-test' ? countryMode : 'select'

  return {
    template_mode: mode,
    template_id: rawTemplateID || (mode === 'builtin' ? 'meta-default' : ''),
    options: {
      node_list: Boolean(input.options?.node_list),
      country_group_mode: normalizedCountryMode,
      auto_flag: Boolean(input.options?.auto_flag),
      ipv4_prefer: Boolean(input.options?.ipv4_prefer),
    },
    routing: {
      rule_providers: Array.isArray(input.routing?.rule_providers)
        ? input.routing.rule_providers.map(normalizeClashRuleProvider)
        : [],
      rules: Array.isArray(input.routing?.rules)
        ? input.routing.rules.map(normalizeClashRule)
        : [],
    },
    override_yaml: typeof input.override_yaml === 'string' ? input.override_yaml : '',
  }
}
