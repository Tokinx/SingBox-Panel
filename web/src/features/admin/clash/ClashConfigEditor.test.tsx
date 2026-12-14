import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ClashConfig, ClashTemplatesResponse } from '../../../types'
import { ClashConfigEditor } from './ClashConfigEditor'
import { createDefaultClashConfig } from './clashConfigDefaults'

const templates: ClashTemplatesResponse = {
  builtin: [
    { id: 'meta-default', name: 'Clash.Meta 默认模板', content: 'proxies: []', is_modified: false },
  ],
  custom: [
    {
      id: 7,
      name: '自用精简模板',
      content: 'proxies: []',
      remark: '测试备注',
      created_at: '2026-12-14T00:00:00Z',
      updated_at: '2026-12-14T00:00:00Z',
    },
  ],
}

beforeEach(() => {
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: vi.fn() })
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('ClashConfigEditor', () => {
  it('updates template selection and the four Clash options', () => {
    const onChange = vi.fn()
    const initial = createDefaultClashConfig()
    const { rerender } = render(
      <ClashConfigEditor value={initial} onChange={onChange} templates={templates} />,
    )

    fireEvent.click(screen.getByRole('combobox', { name: 'Clash 模板' }))
    fireEvent.click(screen.getByText('自用精简模板（自定义）'))
    expect(onChange).toHaveBeenLastCalledWith(
      expect.objectContaining({
        template_mode: 'custom',
        template_id: '7',
      }),
    )

    fireEvent.click(screen.getByRole('radio', { name: '仅节点列表' }))
    const lastCall = () => onChange.mock.calls[onChange.mock.calls.length - 1][0] as ClashConfig
    const afterNodeList = lastCall()
    expect(afterNodeList.options.node_list).toBe(true)

    rerender(<ClashConfigEditor value={afterNodeList} onChange={onChange} templates={templates} />)
    expect(screen.getByText('已启用「仅节点列表」模式')).toBeTruthy()
    expect(screen.getByText('仅节点列表模式下不生效')).toBeTruthy()

    fireEvent.click(screen.getByRole('radio', { name: '自动测速' }))
    expect(lastCall().options.country_group_mode).toBe('url-test')

    fireEvent.click(screen.getByRole('switch', { name: '自动补国旗' }))
    expect(lastCall().options.auto_flag).toBe(true)

    fireEvent.click(screen.getByRole('switch', { name: 'IPv4 优先' }))
    expect(lastCall().options.ipv4_prefer).toBe(true)
  })

  it('adds, edits, toggles, and removes rule providers and custom rules', () => {
    let current = createDefaultClashConfig()
    const onChange = vi.fn((next: ClashConfig) => {
      current = next
    })
    const { rerender } = render(
      <ClashConfigEditor value={current} onChange={onChange} templates={templates} />,
    )

    // Rule Provider add -> edit -> toggle -> remove
    fireEvent.click(screen.getByRole('button', { name: '添加 Rule Provider' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.change(screen.getByRole('textbox', { name: 'Rule Provider 名称 1' }), {
      target: { value: 'openai' },
    })
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.click(screen.getByRole('combobox', { name: 'Rule Provider 行为 1' }))
    fireEvent.click(screen.getByText('classical'))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.change(screen.getByRole('textbox', { name: 'Rule Provider URL 1' }), {
      target: { value: 'https://example.com/openai.yaml' },
    })
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.change(screen.getByRole('textbox', { name: 'Rule Provider 策略组 1' }), {
      target: { value: 'AI' },
    })
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.click(screen.getByRole('checkbox', { name: '前置 Rule Provider 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.click(screen.getByRole('switch', { name: '启用 Rule Provider 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    expect(current.routing.rule_providers).toEqual([
      {
        enabled: false,
        name: 'openai',
        behavior: 'classical',
        url: 'https://example.com/openai.yaml',
        group: 'AI',
        prepend: true,
      },
    ])

    // Custom rule add -> edit -> toggle
    fireEvent.click(screen.getByRole('button', { name: '添加规则' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.change(screen.getByRole('textbox', { name: '规则内容 1' }), {
      target: { value: 'DOMAIN-SUFFIX,openai.com,AI' },
    })
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    fireEvent.click(screen.getByRole('checkbox', { name: '前置规则 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)

    expect(current.routing.rules).toEqual([
      { enabled: true, value: 'DOMAIN-SUFFIX,openai.com,AI', prepend: true },
    ])

    // Override YAML + syntax hint
    expect(screen.getByText('key!')).toBeTruthy()
    expect(screen.getByText('$patches')).toBeTruthy()
    expect(screen.getByText('$select')).toBeTruthy()
    fireEvent.change(screen.getByRole('textbox', { name: 'YAML 覆写' }), {
      target: { value: 'dns!:\n  enable: true' },
    })
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)
    expect(current.override_yaml).toBe('dns!:\n  enable: true')

    // Remove provider and rule
    fireEvent.click(screen.getByRole('button', { name: '删除 Rule Provider 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)
    fireEvent.click(screen.getByRole('button', { name: '删除规则 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} templates={templates} />)
    expect(current.routing.rule_providers).toEqual([])
    expect(current.routing.rules).toEqual([])
  })
})
