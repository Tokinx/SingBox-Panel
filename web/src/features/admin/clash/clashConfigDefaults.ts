import type {
  ClashCustomRule,
  ClashProfileInput,
  ClashRuleProvider,
} from '../../../types'

export const MAX_CLASH_RULE_PROVIDERS = 50
export const MAX_CLASH_RULES = 200

export function createDefaultClashProfileInput(defaultTemplateYaml = ''): ClashProfileInput {
  return {
    name: '',
    remark: '',
    template_yaml: defaultTemplateYaml,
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

export function normalizeClashProfileInput(
  input?: Partial<ClashProfileInput> | null,
  fallbackTemplateYaml = '',
): ClashProfileInput {
  const defaults = createDefaultClashProfileInput(fallbackTemplateYaml)
  if (!input) return defaults
  const countryMode = input.options?.country_group_mode
  const normalizedCountryMode =
    countryMode === 'off' || countryMode === 'select' || countryMode === 'url-test' ? countryMode : 'select'

  return {
    name: typeof input.name === 'string' ? input.name : '',
    remark: typeof input.remark === 'string' ? input.remark : '',
    template_yaml: typeof input.template_yaml === 'string' ? input.template_yaml : fallbackTemplateYaml,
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
