import { useEffect, useMemo, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { listClashTemplates } from '../../../api'
import type {
  ClashConfig,
  ClashCountryGroupMode,
  ClashCustomRule,
  ClashRuleProvider,
  ClashTemplatesResponse,
} from '../../../types'
import { Alert, Button, Checkbox, Input, Segmented, Select, Switch } from '../../../ui'
import {
  MAX_CLASH_RULE_PROVIDERS,
  MAX_CLASH_RULES,
  normalizeClashConfig,
} from './clashConfigDefaults'
import '../../../styles/clash.css'

export interface ClashConfigEditorProps {
  value: ClashConfig
  onChange: (next: ClashConfig) => void
  templates?: ClashTemplatesResponse | null
  disabled?: boolean
}

const BEHAVIOR_OPTIONS: { value: ClashRuleProvider['behavior']; label: string }[] = [
  { value: 'domain', label: 'domain' },
  { value: 'ipcidr', label: 'ipcidr' },
  { value: 'classical', label: 'classical' },
]

export function ClashConfigEditor({
  value,
  onChange,
  templates: providedTemplates,
  disabled = false,
}: ClashConfigEditorProps) {
  const [loadedTemplates, setLoadedTemplates] = useState<ClashTemplatesResponse | null>(null)
  const config = useMemo(() => normalizeClashConfig(value), [value])

  useEffect(() => {
    if (providedTemplates !== undefined) return
    const controller = new AbortController()
    listClashTemplates(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setLoadedTemplates(res)
      })
      .catch(() => {
        // Keep fallback default option when templates fail to load.
      })
    return () => controller.abort()
  }, [providedTemplates])

  const templates = providedTemplates ?? loadedTemplates

  const templateOptions = useMemo(() => {
    const builtin = templates?.builtin?.length
      ? templates.builtin
      : [{ id: 'meta-default', name: 'Clash.Meta 默认模板', content: '', is_modified: false }]
    const custom = templates?.custom ?? []

    const options = [
      ...builtin.map((item) => ({
        value: `builtin:${item.id}`,
        label: `${item.name}（内置）`,
      })),
      ...custom.map((item) => ({
        value: `custom:${item.id}`,
        label: `${item.name}（自定义）`,
      })),
    ]

    const currentKey = `${config.template_mode}:${config.template_id}`
    if (config.template_id && !options.some((opt) => opt.value === currentKey)) {
      options.push({
        value: currentKey,
        label: config.template_mode === 'custom'
          ? `自定义模板 #${config.template_id}（已删除，将回退默认）`
          : `${config.template_id}（内置）`,
      })
    }
    return options
  }, [config.template_id, config.template_mode, templates])

  const selectedTemplateKey = `${config.template_mode}:${config.template_id || 'meta-default'}`

  const updateOptions = (patch: Partial<ClashConfig['options']>) => {
    onChange({
      ...config,
      options: {
        ...config.options,
        ...patch,
      },
    })
  }

  const updateProviders = (nextProviders: ClashRuleProvider[]) => {
    onChange({
      ...config,
      routing: {
        ...config.routing,
        rule_providers: nextProviders,
      },
    })
  }

  const updateRules = (nextRules: ClashCustomRule[]) => {
    onChange({
      ...config,
      routing: {
        ...config.routing,
        rules: nextRules,
      },
    })
  }

  const addProvider = () => {
    if (config.routing.rule_providers.length >= MAX_CLASH_RULE_PROVIDERS) return
    updateProviders([
      ...config.routing.rule_providers,
      {
        enabled: true,
        name: '',
        behavior: 'domain',
        url: '',
        group: '',
        prepend: false,
      },
    ])
  }

  const patchProvider = (index: number, patch: Partial<ClashRuleProvider>) => {
    updateProviders(
      config.routing.rule_providers.map((row, idx) => (idx === index ? { ...row, ...patch } : row)),
    )
  }

  const removeProvider = (index: number) => {
    updateProviders(config.routing.rule_providers.filter((_, idx) => idx !== index))
  }

  const addRule = () => {
    if (config.routing.rules.length >= MAX_CLASH_RULES) return
    updateRules([
      ...config.routing.rules,
      {
        enabled: true,
        value: '',
        prepend: false,
      },
    ])
  }

  const patchRule = (index: number, patch: Partial<ClashCustomRule>) => {
    updateRules(
      config.routing.rules.map((row, idx) => (idx === index ? { ...row, ...patch } : row)),
    )
  }

  const removeRule = (index: number) => {
    updateRules(config.routing.rules.filter((_, idx) => idx !== index))
  }

  const nodeListActive = config.options.node_list

  return (
    <div className="clash-editor">
      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>模板与基础选项</h3>
          </div>
        </header>
        <div className="clash-card-body">
          <div className="clash-field">
            <label className="clash-field-label" htmlFor="clash-template-select">
              基础模板
            </label>
            <Select
              id="clash-template-select"
              aria-label="Clash 模板"
              disabled={disabled}
              value={selectedTemplateKey}
              options={templateOptions}
              onChange={(selected: string) => {
                const sep = selected.indexOf(':')
                if (sep < 0) return
                const mode = selected.slice(0, sep) === 'custom' ? 'custom' : 'builtin'
                const id = selected.slice(sep + 1)
                onChange({
                  ...config,
                  template_mode: mode,
                  template_id: id,
                })
              }}
            />
          </div>

          <div className="clash-options-grid">
            <div className="clash-control-box">
              <span className="clash-field-label">输出模式</span>
              <Segmented<'full' | 'nodes'>
                aria-label="输出模式"
                value={nodeListActive ? 'nodes' : 'full'}
                onChange={(mode) => {
                  if (disabled) return
                  updateOptions({ node_list: mode === 'nodes' })
                }}
                options={[
                  { label: '完整配置', value: 'full', disabled },
                  { label: '仅节点列表', value: 'nodes', disabled },
                ]}
              />
            </div>

            <div className="clash-control-box">
              <span className="clash-field-label">国家分组</span>
              <Segmented<ClashCountryGroupMode>
                aria-label="国家分组"
                value={config.options.country_group_mode}
                onChange={(mode) => {
                  if (disabled) return
                  updateOptions({ country_group_mode: mode })
                }}
                options={[
                  { label: '关闭', value: 'off', disabled },
                  { label: '手动选择', value: 'select', disabled },
                  { label: '自动测速', value: 'url-test', disabled },
                ]}
              />
            </div>

            <div className="clash-switch-pair">
              <div className="clash-switch-row">
                <div className="clash-switch-text">
                  <strong>自动补国旗</strong>
                  <small>根据节点名称自动识别国家并补充旗帜</small>
                </div>
                <Switch
                  aria-label="自动补国旗"
                  checked={config.options.auto_flag}
                  disabled={disabled}
                  onChange={(checked) => updateOptions({ auto_flag: checked })}
                />
              </div>
              <div className="clash-switch-row">
                <div className="clash-switch-text">
                  <strong>IPv4 优先</strong>
                  <small>为节点设置 ip-version: ipv4-prefer</small>
                </div>
                <Switch
                  aria-label="IPv4 优先"
                  checked={config.options.ipv4_prefer}
                  disabled={disabled}
                  onChange={(checked) => updateOptions({ ipv4_prefer: checked })}
                />
              </div>
            </div>
          </div>

          {nodeListActive && (
            <Alert
              className="clash-editor-alert"
              type="info"
              showIcon
              message="已启用「仅节点列表」模式"
              description="当前仅输出 proxies 节点列表；基础模板、国家分组、Rule Providers、自定义规则与 YAML 覆写暂不参与渲染。"
            />
          )}
        </div>
      </section>

      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>Rule Providers</h3>
            <span className="clash-card-count">
              {config.routing.rule_providers.length} / {MAX_CLASH_RULE_PROVIDERS}
            </span>
          </div>
          <Button
            size="small"
            icon={<Plus />}
            disabled={disabled || config.routing.rule_providers.length >= MAX_CLASH_RULE_PROVIDERS}
            onClick={addProvider}
          >
            添加 Rule Provider
          </Button>
        </header>
        <div className="clash-card-body clash-card-body-flush">
          {config.routing.rule_providers.length === 0 ? (
            <div className="clash-row-empty">暂无 Rule Provider</div>
          ) : (
            <div className="clash-rows">
              <div className="clash-row clash-row-head clash-rp-grid" aria-hidden="true">
                <span>启用</span>
                <span>名称</span>
                <span>行为</span>
                <span>URL</span>
                <span>策略组</span>
                <span>顺序</span>
                <span />
              </div>
              {config.routing.rule_providers.map((provider, index) => (
                <div className="clash-row clash-rp-grid" key={index} data-testid={`clash-rp-row-${index}`}>
                  <div>
                    <Switch
                      size="small"
                      aria-label={`启用 Rule Provider ${index + 1}`}
                      checked={provider.enabled}
                      disabled={disabled}
                      onChange={(checked) => patchProvider(index, { enabled: checked })}
                    />
                  </div>
                  <Input
                    aria-label={`Rule Provider 名称 ${index + 1}`}
                    placeholder="名称（如 openai）"
                    value={provider.name}
                    disabled={disabled}
                    onChange={(event) => patchProvider(index, { name: event.target.value })}
                  />
                  <Select
                    aria-label={`Rule Provider 行为 ${index + 1}`}
                    value={provider.behavior}
                    disabled={disabled}
                    options={BEHAVIOR_OPTIONS}
                    onChange={(behavior: ClashRuleProvider['behavior']) =>
                      patchProvider(index, { behavior })
                    }
                  />
                  <Input
                    aria-label={`Rule Provider URL ${index + 1}`}
                    placeholder="https://example.com/rules.yaml"
                    value={provider.url}
                    disabled={disabled}
                    spellCheck={false}
                    onChange={(event) => patchProvider(index, { url: event.target.value })}
                  />
                  <Input
                    aria-label={`Rule Provider 策略组 ${index + 1}`}
                    placeholder="策略组（如 节点选择）"
                    value={provider.group}
                    disabled={disabled}
                    onChange={(event) => patchProvider(index, { group: event.target.value })}
                  />
                  <div>
                    <Checkbox
                      aria-label={`前置 Rule Provider ${index + 1}`}
                      checked={provider.prepend}
                      disabled={disabled}
                      onChange={(event) => patchProvider(index, { prepend: event.target.checked })}
                    >
                      前置
                    </Checkbox>
                  </div>
                  <Button
                    type="text"
                    size="small"
                    icon={<Trash2 />}
                    aria-label={`删除 Rule Provider ${index + 1}`}
                    title="删除"
                    disabled={disabled}
                    onClick={() => removeProvider(index)}
                  />
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>自定义规则</h3>
            <span className="clash-card-count">
              {config.routing.rules.length} / {MAX_CLASH_RULES}
            </span>
          </div>
          <Button
            size="small"
            icon={<Plus />}
            disabled={disabled || config.routing.rules.length >= MAX_CLASH_RULES}
            onClick={addRule}
          >
            添加规则
          </Button>
        </header>
        <div className="clash-card-body clash-card-body-flush">
          {config.routing.rules.length === 0 ? (
            <div className="clash-row-empty">暂无自定义规则</div>
          ) : (
            <div className="clash-rows">
              <div className="clash-row clash-row-head clash-rule-grid" aria-hidden="true">
                <span>启用</span>
                <span>规则内容</span>
                <span>顺序</span>
                <span />
              </div>
              {config.routing.rules.map((rule, index) => (
                <div className="clash-row clash-rule-grid" key={index} data-testid={`clash-rule-row-${index}`}>
                  <div>
                    <Switch
                      size="small"
                      aria-label={`启用规则 ${index + 1}`}
                      checked={rule.enabled}
                      disabled={disabled}
                      onChange={(checked) => patchRule(index, { enabled: checked })}
                    />
                  </div>
                  <Input
                    className="mono"
                    aria-label={`规则内容 ${index + 1}`}
                    placeholder="DOMAIN-SUFFIX,openai.com,节点选择"
                    value={rule.value}
                    disabled={disabled}
                    spellCheck={false}
                    onChange={(event) => patchRule(index, { value: event.target.value })}
                  />
                  <div>
                    <Checkbox
                      aria-label={`前置规则 ${index + 1}`}
                      checked={rule.prepend}
                      disabled={disabled}
                      onChange={(event) => patchRule(index, { prepend: event.target.checked })}
                    >
                      前置
                    </Checkbox>
                  </div>
                  <Button
                    type="text"
                    size="small"
                    icon={<Trash2 />}
                    aria-label={`删除规则 ${index + 1}`}
                    title="删除"
                    disabled={disabled}
                    onClick={() => removeRule(index)}
                  />
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>YAML 覆写</h3>
          </div>
          {nodeListActive && (
            <span className="clash-mode-note">仅节点列表模式下不生效</span>
          )}
        </header>
        <div className="clash-card-body">
          <Input.TextArea
            className="clash-code"
            aria-label="YAML 覆写"
            rows={8}
            spellCheck={false}
            disabled={disabled}
            placeholder={'# 示例：\n# dns!:\n#   enable: true\n# +rules:\n#   - DOMAIN-SUFFIX,example.com,DIRECT'}
            value={config.override_yaml}
            onChange={(event) => onChange({ ...config, override_yaml: event.target.value })}
          />
          <div className="clash-hint">
            <span>支持语法：</span>
            <code>key!</code>
            <span>强制覆盖</span>
            <code>+key</code>
            <span>列表前插</span>
            <code>key+</code>
            <span>列表追加</span>
            <code>&lt;...&gt;</code>
            <span>节点占位符</span>
            <code>$patches</code>
            <span>结构化补丁</span>
            <code>$select</code>
            <span>条件筛选</span>
          </div>
        </div>
      </section>
    </div>
  )
}
