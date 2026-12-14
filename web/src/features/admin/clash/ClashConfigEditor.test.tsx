import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ClashProfileInput } from '../../../types'
import { ClashConfigEditor } from './ClashConfigEditor'
import { createDefaultClashProfileInput } from './clashConfigDefaults'

const DEFAULT_TPL = 'mixed-port: 7890\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n'

beforeEach(() => {
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal('PointerEvent', class extends MouseEvent {
    pointerId: number
    pointerType: string
    constructor(type: string, init: PointerEventInit = {}) {
      super(type, init)
      this.pointerId = init.pointerId ?? 1
      this.pointerType = init.pointerType ?? 'mouse'
    }
  })
  Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: vi.fn() })
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('ClashConfigEditor', () => {
  it('updates template YAML, resets to default, and updates the four options', () => {
    let current = createDefaultClashProfileInput(DEFAULT_TPL)
    const onChange = vi.fn((next: ClashProfileInput) => {
      current = next
    })
    const { rerender } = render(
      <ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />,
    )

    fireEvent.change(screen.getByRole('textbox', { name: '模板 YAML' }), {
      target: { value: 'mixed-port: 7891\n' },
    })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.template_yaml).toBe('mixed-port: 7891\n')

    fireEvent.click(screen.getByRole('button', { name: '恢复内置默认模板' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.template_yaml).toBe(DEFAULT_TPL)

    fireEvent.click(screen.getByRole('radio', { name: '仅节点列表' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.options.node_list).toBe(true)
    expect(screen.getByText('已启用「仅节点列表」模式')).toBeTruthy()
    expect(screen.getByText('仅节点列表模式下不生效')).toBeTruthy()

    fireEvent.click(screen.getByRole('radio', { name: '自动测速' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.options.country_group_mode).toBe('url-test')

    fireEvent.click(screen.getByRole('switch', { name: '自动补国旗' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.options.auto_flag).toBe(true)

    fireEvent.click(screen.getByRole('switch', { name: 'IPv4 优先' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.options.ipv4_prefer).toBe(true)
  })

  it('adds, edits, reorders (drag & keyboard), and removes rule providers and custom rules', () => {
    let current = createDefaultClashProfileInput(DEFAULT_TPL)
    const onChange = vi.fn((next: ClashProfileInput) => {
      current = next
    })
    const { rerender } = render(
      <ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />,
    )

    // Add two Rule Providers and test keyboard + pointer drag reordering.
    fireEvent.click(screen.getByRole('button', { name: '添加 Rule Provider' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    fireEvent.click(screen.getByRole('button', { name: '添加 Rule Provider' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)

    fireEvent.change(screen.getByRole('textbox', { name: 'Rule Provider 名称 1' }), { target: { value: 'first-rp' } })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    fireEvent.change(screen.getByRole('textbox', { name: 'Rule Provider 名称 2' }), { target: { value: 'second-rp' } })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)

    // Keyboard move first down.
    fireEvent.keyDown(screen.getByRole('button', { name: '调整第 1 条 Rule Provider 顺序' }), { key: 'ArrowDown' })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.routing.rule_providers.map((r) => r.name)).toEqual(['second-rp', 'first-rp'])

    // Pointer drag second up to first.
    const rpRow0 = screen.getByTestId('clash-rp-row-0')
    const rpRow1 = screen.getByTestId('clash-rp-row-1')
    vi.spyOn(rpRow0, 'getBoundingClientRect').mockReturnValue({ top: 100, bottom: 150, height: 50, left: 0, right: 500, width: 500, x: 0, y: 100, toJSON: () => {} })
    vi.spyOn(rpRow1, 'getBoundingClientRect').mockReturnValue({ top: 150, bottom: 200, height: 50, left: 0, right: 500, width: 500, x: 0, y: 150, toJSON: () => {} })

    const rpHandle2 = screen.getByRole('button', { name: '调整第 2 条 Rule Provider 顺序' })
    fireEvent.pointerDown(rpHandle2, { pointerId: 1, button: 0, clientY: 175 })
    fireEvent.pointerMove(rpHandle2, { pointerId: 1, clientY: 110 })
    fireEvent.pointerUp(rpHandle2, { pointerId: 1, clientY: 110 })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.routing.rule_providers.map((r) => r.name)).toEqual(['first-rp', 'second-rp'])

    // Add two Custom Rules and test keyboard + pointer drag reordering.
    fireEvent.click(screen.getByRole('button', { name: '添加规则' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    fireEvent.click(screen.getByRole('button', { name: '添加规则' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)

    fireEvent.change(screen.getByRole('textbox', { name: '规则内容 1' }), { target: { value: 'DOMAIN,one.test,DIRECT' } })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    fireEvent.change(screen.getByRole('textbox', { name: '规则内容 2' }), { target: { value: 'DOMAIN,two.test,DIRECT' } })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)

    fireEvent.keyDown(screen.getByRole('button', { name: '调整第 1 条规则顺序' }), { key: 'ArrowDown' })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.routing.rules.map((r) => r.value)).toEqual(['DOMAIN,two.test,DIRECT', 'DOMAIN,one.test,DIRECT'])

    const ruleRow0 = screen.getByTestId('clash-rule-row-0')
    const ruleRow1 = screen.getByTestId('clash-rule-row-1')
    vi.spyOn(ruleRow0, 'getBoundingClientRect').mockReturnValue({ top: 300, bottom: 350, height: 50, left: 0, right: 500, width: 500, x: 0, y: 300, toJSON: () => {} })
    vi.spyOn(ruleRow1, 'getBoundingClientRect').mockReturnValue({ top: 350, bottom: 400, height: 50, left: 0, right: 500, width: 500, x: 0, y: 350, toJSON: () => {} })

    const ruleHandle2 = screen.getByRole('button', { name: '调整第 2 条规则顺序' })
    fireEvent.pointerDown(ruleHandle2, { pointerId: 2, button: 0, clientY: 375 })
    fireEvent.pointerMove(ruleHandle2, { pointerId: 2, clientY: 310 })
    fireEvent.pointerUp(ruleHandle2, { pointerId: 2, clientY: 310 })
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.routing.rules.map((r) => r.value)).toEqual(['DOMAIN,one.test,DIRECT', 'DOMAIN,two.test,DIRECT'])

    // Remove items cleanly.
    fireEvent.click(screen.getByRole('button', { name: '删除 Rule Provider 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    fireEvent.click(screen.getByRole('button', { name: '删除 Rule Provider 1' }))
    rerender(<ClashConfigEditor value={current} onChange={onChange} defaultTemplateYaml={DEFAULT_TPL} />)
    expect(current.routing.rule_providers).toEqual([])
  })
})
