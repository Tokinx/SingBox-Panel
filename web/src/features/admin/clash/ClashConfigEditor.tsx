import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { GripVertical, Plus, RotateCcw, Trash2 } from 'lucide-react'
import type {
  ClashCountryGroupMode,
  ClashCustomRule,
  ClashProfileInput,
  ClashRuleProvider,
} from '../../../types'
import { Alert, Button, Checkbox, Input, Segmented, Select, Switch } from '../../../ui'
import {
  MAX_CLASH_RULE_PROVIDERS,
  MAX_CLASH_RULES,
  normalizeClashProfileInput,
} from './clashConfigDefaults'
import '../../../styles/clash.css'

export interface ClashConfigEditorProps {
  value: ClashProfileInput
  onChange: (next: ClashProfileInput) => void
  defaultTemplateYaml?: string
  disabled?: boolean
}

const BEHAVIOR_OPTIONS: { value: ClashRuleProvider['behavior']; label: string }[] = [
  { value: 'domain', label: 'domain' },
  { value: 'ipcidr', label: 'ipcidr' },
  { value: 'classical', label: 'classical' },
]

function useRowReorder<T>(
  items: T[],
  onUpdate: (next: T[]) => void,
  disabled: boolean,
) {
  const itemsRef = useRef(items)
  itemsRef.current = items

  const rowRefs = useRef<Map<number, HTMLDivElement>>(new Map())
  const dragRef = useRef<{
    pointerId: number
    sourceIndex: number
    startY: number
    clientY: number
    moved: boolean
    handle: HTMLElement
  } | null>(null)
  const dropIndexRef = useRef<number | null>(null)
  const [draggedIndex, setDraggedIndex] = useState<number | null>(null)
  const [dropIndex, setDropIndex] = useState<number | null>(null)

  const moveRow = useCallback(
    (from: number, to: number) => {
      const current = itemsRef.current
      if (from < 0 || from >= current.length || to < 0 || to >= current.length || from === to) {
        return
      }
      const next = [...current]
      const [moved] = next.splice(from, 1)
      next.splice(to, 0, moved)
      onUpdate(next)
    },
    [onUpdate],
  )

  const clearDrag = useCallback(() => {
    const drag = dragRef.current
    dragRef.current = null
    dropIndexRef.current = null
    if (
      drag &&
      typeof drag.handle.hasPointerCapture === 'function' &&
      drag.handle.hasPointerCapture(drag.pointerId)
    ) {
      drag.handle.releasePointerCapture(drag.pointerId)
    }
    setDraggedIndex(null)
    setDropIndex(null)
  }, [])

  useEffect(() => clearDrag, [clearDrag])

  const computeDropIndex = useCallback((sourceIndex: number, clientY: number) => {
    const current = itemsRef.current
    const remainingIndices = current.map((_, idx) => idx).filter((idx) => idx !== sourceIndex)
    let target = remainingIndices.length
    for (let pos = 0; pos < remainingIndices.length; pos += 1) {
      const el = rowRefs.current.get(remainingIndices[pos])
      if (!el) continue
      const rect = el.getBoundingClientRect()
      if (clientY <= rect.top + rect.height / 2) {
        target = pos
        break
      }
    }
    return target
  }, [])

  const onPointerDown = useCallback(
    (event: React.PointerEvent<HTMLElement>, index: number) => {
      if (disabled || dragRef.current || event.button !== 0) return
      event.preventDefault()
      event.stopPropagation()
      event.currentTarget.focus({ preventScroll: true })
      if (typeof event.currentTarget.setPointerCapture === 'function') {
        try {
          event.currentTarget.setPointerCapture(event.pointerId)
        } catch {
          // Ignore synthetic jsdom pointer events without active pointer registration.
        }
      }
      dragRef.current = {
        pointerId: event.pointerId,
        sourceIndex: index,
        startY: event.clientY,
        clientY: event.clientY,
        moved: false,
        handle: event.currentTarget,
      }
      dropIndexRef.current = null
      setDropIndex(null)
    },
    [disabled],
  )

  const onPointerMove = useCallback(
    (event: React.PointerEvent<HTMLElement>) => {
      const drag = dragRef.current
      if (!drag || event.pointerId !== drag.pointerId) return
      event.preventDefault()
      drag.clientY = event.clientY
      if (!drag.moved && Math.abs(drag.clientY - drag.startY) < 4) return
      drag.moved = true
      setDraggedIndex(drag.sourceIndex)
      const target = computeDropIndex(drag.sourceIndex, drag.clientY)
      dropIndexRef.current = target
      setDropIndex(target)
    },
    [computeDropIndex],
  )

  const onPointerUp = useCallback(
    (event: React.PointerEvent<HTMLElement>) => {
      const drag = dragRef.current
      if (!drag || event.pointerId !== drag.pointerId) return
      const targetIndex = dropIndexRef.current
      clearDrag()
      if (targetIndex !== null) {
        moveRow(drag.sourceIndex, targetIndex)
      }
    },
    [clearDrag, moveRow],
  )

  const onPointerCancel = useCallback(
    (event: React.PointerEvent<HTMLElement>) => {
      const drag = dragRef.current
      if (!drag || event.pointerId !== drag.pointerId) return
      clearDrag()
    },
    [clearDrag],
  )

  const dropIndicatorFor = useMemo(() => {
    if (draggedIndex === null || dropIndex === null) return { index: null as number | null, after: false }
    const remainingIndices = items.map((_, idx) => idx).filter((idx) => idx !== draggedIndex)
    if (remainingIndices.length === 0) return { index: null, after: false }
    if (dropIndex >= remainingIndices.length) {
      return { index: remainingIndices[remainingIndices.length - 1], after: true }
    }
    return { index: remainingIndices[dropIndex], after: false }
  }, [draggedIndex, dropIndex, items])

  const setRowRef = useCallback((index: number, element: HTMLDivElement | null) => {
    if (element) rowRefs.current.set(index, element)
    else rowRefs.current.delete(index)
  }, [])

  const rowClassName = useCallback(
    (index: number, base: string) => {
      const classes = [base]
      if (draggedIndex === index) classes.push('dragging')
      if (dropIndicatorFor.index === index) {
        classes.push(dropIndicatorFor.after ? 'sort-drop-after' : 'sort-drop-before')
      }
      return classes.join(' ')
    },
    [draggedIndex, dropIndicatorFor],
  )

  return {
    setRowRef,
    rowClassName,
    moveRow,
    onPointerDown,
    onPointerMove,
    onPointerUp,
    onPointerCancel,
  }
}

export function ClashConfigEditor({
  value,
  onChange,
  defaultTemplateYaml = '',
  disabled = false,
}: ClashConfigEditorProps) {
  const profile = useMemo(
    () => normalizeClashProfileInput(value, defaultTemplateYaml),
    [defaultTemplateYaml, value],
  )

  const updateOptions = useCallback(
    (patch: Partial<ClashProfileInput['options']>) => {
      onChange({
        ...profile,
        options: {
          ...profile.options,
          ...patch,
        },
      })
    },
    [onChange, profile],
  )

  const updateProviders = useCallback(
    (nextProviders: ClashRuleProvider[]) => {
      onChange({
        ...profile,
        routing: {
          ...profile.routing,
          rule_providers: nextProviders,
        },
      })
    },
    [onChange, profile],
  )

  const updateRules = useCallback(
    (nextRules: ClashCustomRule[]) => {
      onChange({
        ...profile,
        routing: {
          ...profile.routing,
          rules: nextRules,
        },
      })
    },
    [onChange, profile],
  )

  const providerSort = useRowReorder(profile.routing.rule_providers, updateProviders, disabled)
  const ruleSort = useRowReorder(profile.routing.rules, updateRules, disabled)

  const addProvider = () => {
    if (profile.routing.rule_providers.length >= MAX_CLASH_RULE_PROVIDERS) return
    updateProviders([
      ...profile.routing.rule_providers,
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
      profile.routing.rule_providers.map((row, idx) => (idx === index ? { ...row, ...patch } : row)),
    )
  }

  const removeProvider = (index: number) => {
    updateProviders(profile.routing.rule_providers.filter((_, idx) => idx !== index))
  }

  const addRule = () => {
    if (profile.routing.rules.length >= MAX_CLASH_RULES) return
    updateRules([
      ...profile.routing.rules,
      {
        enabled: true,
        value: '',
        prepend: false,
      },
    ])
  }

  const patchRule = (index: number, patch: Partial<ClashCustomRule>) => {
    updateRules(
      profile.routing.rules.map((row, idx) => (idx === index ? { ...row, ...patch } : row)),
    )
  }

  const removeRule = (index: number) => {
    updateRules(profile.routing.rules.filter((_, idx) => idx !== index))
  }

  const nodeListActive = profile.options.node_list

  return (
    <div className="clash-editor">
      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>模板 YAML</h3>
          </div>
          {defaultTemplateYaml && (
            <Button
              size="small"
              icon={<RotateCcw />}
              disabled={disabled}
              onClick={() => onChange({ ...profile, template_yaml: defaultTemplateYaml })}
            >
              恢复内置默认模板
            </Button>
          )}
        </header>
        <div className="clash-card-body">
          <Input.TextArea
            className="clash-code"
            aria-label="模板 YAML"
            rows={12}
            spellCheck={false}
            disabled={disabled}
            placeholder="mixed-port: 7890"
            value={profile.template_yaml}
            onChange={(event) => onChange({ ...profile, template_yaml: event.target.value })}
          />
          <div className="clash-hint">
            <span>占位符：</span>
            <code>&lt;all&gt;</code>
            <span>全部节点</span>
            <code>&lt;countries&gt;</code>
            <span>国家分组</span>
            <code>&lt;hk&gt;</code>
            <code>&lt;us&gt;</code>
            <span>指定国家节点</span>
          </div>
        </div>
      </section>

      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>订阅基础选项</h3>
          </div>
        </header>
        <div className="clash-card-body">
          <div className="clash-options-grid clash-options-grid-flush">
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
                value={profile.options.country_group_mode}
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
                  checked={profile.options.auto_flag}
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
                  checked={profile.options.ipv4_prefer}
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
              description="当前仅输出 proxies 节点列表；模板 YAML、国家分组、Rule Providers、自定义规则与 YAML 覆写暂不参与渲染。"
            />
          )}
        </div>
      </section>

      <section className="clash-card">
        <header className="clash-card-head">
          <div className="clash-card-title">
            <h3>Rule Providers</h3>
            <span className="clash-card-count">
              {profile.routing.rule_providers.length} / {MAX_CLASH_RULE_PROVIDERS}
            </span>
          </div>
          <Button
            size="small"
            icon={<Plus />}
            disabled={disabled || profile.routing.rule_providers.length >= MAX_CLASH_RULE_PROVIDERS}
            onClick={addProvider}
          >
            添加 Rule Provider
          </Button>
        </header>
        <div className="clash-card-body clash-card-body-flush">
          {profile.routing.rule_providers.length === 0 ? (
            <div className="clash-row-empty">暂无 Rule Provider</div>
          ) : (
            <div className="clash-rows">
              <div className="clash-row clash-row-head clash-rp-grid" aria-hidden="true">
                <span />
                <span>启用</span>
                <span>名称</span>
                <span>行为</span>
                <span>URL</span>
                <span>策略组</span>
                <span>顺序</span>
                <span />
              </div>
              {profile.routing.rule_providers.map((provider, index) => (
                  <div
                    className={providerSort.rowClassName(index, 'clash-row clash-rp-grid')}
                    key={index}
                    ref={(el) => providerSort.setRowRef(index, el)}
                    data-testid={`clash-rp-row-${index}`}
                  >
                    <button
                      type="button"
                      className="clash-drag-handle"
                      disabled={disabled}
                      aria-label={`调整第 ${index + 1} 条 Rule Provider 顺序`}
                      onDragStart={(event) => event.preventDefault()}
                      onKeyDown={(event) => {
                        if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
                          event.preventDefault()
                          providerSort.moveRow(index, index + (event.key === 'ArrowUp' ? -1 : 1))
                        }
                      }}
                      onPointerDown={(event) => providerSort.onPointerDown(event, index)}
                      onPointerMove={providerSort.onPointerMove}
                      onPointerUp={providerSort.onPointerUp}
                      onPointerCancel={providerSort.onPointerCancel}
                      onLostPointerCapture={providerSort.onPointerCancel}
                    >
                      <GripVertical />
                    </button>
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
              {profile.routing.rules.length} / {MAX_CLASH_RULES}
            </span>
          </div>
          <Button
            size="small"
            icon={<Plus />}
            disabled={disabled || profile.routing.rules.length >= MAX_CLASH_RULES}
            onClick={addRule}
          >
            添加规则
          </Button>
        </header>
        <div className="clash-card-body clash-card-body-flush">
          {profile.routing.rules.length === 0 ? (
            <div className="clash-row-empty">暂无自定义规则</div>
          ) : (
            <div className="clash-rows">
              <div className="clash-row clash-row-head clash-rule-grid" aria-hidden="true">
                <span />
                <span>启用</span>
                <span>规则内容</span>
                <span>顺序</span>
                <span />
              </div>
              {profile.routing.rules.map((rule, index) => (
                  <div
                    className={ruleSort.rowClassName(index, 'clash-row clash-rule-grid')}
                    key={index}
                    ref={(el) => ruleSort.setRowRef(index, el)}
                    data-testid={`clash-rule-row-${index}`}
                  >
                    <button
                      type="button"
                      className="clash-drag-handle"
                      disabled={disabled}
                      aria-label={`调整第 ${index + 1} 条规则顺序`}
                      onDragStart={(event) => event.preventDefault()}
                      onKeyDown={(event) => {
                        if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
                          event.preventDefault()
                          ruleSort.moveRow(index, index + (event.key === 'ArrowUp' ? -1 : 1))
                        }
                      }}
                      onPointerDown={(event) => ruleSort.onPointerDown(event, index)}
                      onPointerMove={ruleSort.onPointerMove}
                      onPointerUp={ruleSort.onPointerUp}
                      onPointerCancel={ruleSort.onPointerCancel}
                      onLostPointerCapture={ruleSort.onPointerCancel}
                    >
                      <GripVertical />
                    </button>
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
            value={profile.override_yaml}
            onChange={(event) => onChange({ ...profile, override_yaml: event.target.value })}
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
