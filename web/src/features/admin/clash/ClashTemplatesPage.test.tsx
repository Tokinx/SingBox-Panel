import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  createClashTemplate,
  deleteClashTemplate,
  getClashDefaultConfig,
  listClashTemplates,
  listUsers,
  previewClashConfig,
  resetClashTemplate,
  updateClashDefaultConfig,
  updateClashTemplate,
} from '../../../api'
import type { ClashConfig, ClashTemplatesResponse, User } from '../../../types'
import { DialogHost } from '../../../ui/dialogs'
import { copyToClipboard } from '../../../util'
import ClashTemplatesPage from './ClashTemplatesPage'
import { createDefaultClashConfig } from './clashConfigDefaults'

vi.mock('../../../api', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../api')>(),
  listClashTemplates: vi.fn(),
  createClashTemplate: vi.fn(),
  updateClashTemplate: vi.fn(),
  deleteClashTemplate: vi.fn(),
  resetClashTemplate: vi.fn(),
  getClashDefaultConfig: vi.fn(),
  updateClashDefaultConfig: vi.fn(),
  listUsers: vi.fn(),
  previewClashConfig: vi.fn(),
}))

vi.mock('../../../util', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../util')>(),
  copyToClipboard: vi.fn(),
}))

const sampleTemplates: ClashTemplatesResponse = {
  builtin: [
    {
      id: 'meta-default',
      name: 'Clash.Meta 默认模板',
      content: 'mixed-port: 7890\nproxies: []\n',
      is_modified: true,
    },
  ],
  custom: [
    {
      id: 12,
      name: '公司内网模板',
      content: 'mixed-port: 7890\nmode: Rule\n',
      remark: '包含内网分流',
      created_at: '2026-12-14T00:00:00Z',
      updated_at: '2026-12-14T00:00:00Z',
    },
  ],
}

const sampleUsers = [
  { id: 1, email: 'admin', role: 'admin', enabled: true, server_ids: [], inbound_ids: [] },
  { id: 2, email: 'alice', role: 'user', enabled: true, server_ids: [], inbound_ids: [] },
] as unknown as User[]

const sampleConfig: ClashConfig = createDefaultClashConfig()

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: vi.fn() })
  vi.mocked(listClashTemplates).mockResolvedValue(structuredClone(sampleTemplates))
  vi.mocked(getClashDefaultConfig).mockResolvedValue(structuredClone(sampleConfig))
  vi.mocked(listUsers).mockResolvedValue(sampleUsers)
  vi.mocked(updateClashTemplate).mockResolvedValue({ ...sampleTemplates.builtin[0], is_modified: true })
  vi.mocked(createClashTemplate).mockResolvedValue({
    id: 13,
    name: '新模板',
    content: 'proxies: []',
    remark: '备注',
    created_at: '2026-12-14T01:00:00Z',
    updated_at: '2026-12-14T01:00:00Z',
  })
  vi.mocked(deleteClashTemplate).mockResolvedValue({ ok: true })
  vi.mocked(resetClashTemplate).mockResolvedValue({ ...sampleTemplates.builtin[0], is_modified: false })
  vi.mocked(updateClashDefaultConfig).mockImplementation(async (body) => body)
  vi.mocked(previewClashConfig).mockResolvedValue({
    yaml: 'mixed-port: 7890\nproxies:\n  - name: HK\n',
    proxy_count: 1,
    country_group_count: 1,
    warnings: ['存在同名节点已自动去重'],
  })
  vi.mocked(copyToClipboard).mockResolvedValue(undefined)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const renderPage = () =>
  render(
    <>
      <DialogHost />
      <ClashTemplatesPage />
    </>,
  )

describe('ClashTemplatesPage', () => {
  it('manages builtin override/reset and custom template CRUD with placeholder legend', async () => {
    renderPage()

    await screen.findByText('Clash.Meta 默认模板')
    expect(screen.getByText('内置')).toBeTruthy()
    expect(screen.getByText('已修改')).toBeTruthy()
    expect(screen.getByText('公司内网模板')).toBeTruthy()

    // Edit builtin template
    const editButtons = screen.getAllByRole('button', { name: '编辑' })
    fireEvent.click(editButtons[0])
    const builtinDialog = await screen.findByRole('dialog', { name: /编辑内置模板/ })
    expect(within(builtinDialog).getByText('<all>')).toBeTruthy()
    expect(within(builtinDialog).getByText('<countries>')).toBeTruthy()
    expect(within(builtinDialog).getByText('<hk>')).toBeTruthy()
    expect(within(builtinDialog).getByText('<us>')).toBeTruthy()

    fireEvent.change(within(builtinDialog).getByRole('textbox', { name: '模板 YAML' }), {
      target: { value: 'mixed-port: 7891\nproxies: []' },
    })
    fireEvent.click(within(builtinDialog).getByRole('button', { name: '保存' }))
    await waitFor(() =>
      expect(updateClashTemplate).toHaveBeenCalledWith('meta-default', {
        content: 'mixed-port: 7891\nproxies: []',
      }),
    )

    // Reset builtin template
    fireEvent.click(screen.getByRole('button', { name: '恢复默认' }))
    const resetConfirm = await screen.findByRole('alertdialog', { name: '恢复内置模板默认内容？' })
    fireEvent.click(within(resetConfirm).getByRole('button', { name: '恢复默认' }))
    await waitFor(() => expect(resetClashTemplate).toHaveBeenCalledWith('meta-default'))

    // Create custom template
    fireEvent.click(screen.getByRole('button', { name: '新建模板' }))
    const createDialog = await screen.findByRole('dialog', { name: '新建模板' })
    fireEvent.change(within(createDialog).getByRole('textbox', { name: /模板名称/ }), {
      target: { value: '规则分流' },
    })
    fireEvent.change(within(createDialog).getByRole('textbox', { name: /备注/ }), {
      target: { value: '自定义' },
    })
    fireEvent.click(within(createDialog).getByRole('button', { name: '保存' }))
    await waitFor(() =>
      expect(createClashTemplate).toHaveBeenCalledWith(
        expect.objectContaining({ name: '规则分流', remark: '自定义' }),
      ),
    )

    // Copy custom template opens create modal prefilled
    fireEvent.click(screen.getByRole('button', { name: '复制' }))
    const copyDialog = await screen.findByRole('dialog', { name: '新建模板' })
    expect((within(copyDialog).getByRole('textbox', { name: /模板名称/ }) as HTMLInputElement).value).toBe('公司内网模板 副本')
    fireEvent.click(within(copyDialog).getByRole('button', { name: '取消' }))

    // Delete custom template
    fireEvent.click(screen.getByRole('button', { name: '删除 公司内网模板' }))
    const deleteConfirm = await screen.findByRole('alertdialog', { name: '删除自定义模板' })
    fireEvent.click(within(deleteConfirm).getByRole('button', { name: '删除' }))
    await waitFor(() => expect(deleteClashTemplate).toHaveBeenCalledWith(12))
  })

  it('edits default subscription config, previews rendered YAML, and handles preview error', async () => {
    renderPage()
    await screen.findByText('Clash.Meta 默认模板')

    fireEvent.click(screen.getByRole('tab', { name: '默认订阅配置' }))
    await screen.findByRole('combobox', { name: 'Clash 模板' })

    fireEvent.click(screen.getByRole('switch', { name: '自动补国旗' }))
    fireEvent.click(screen.getByRole('button', { name: '保存' }))
    await waitFor(() =>
      expect(updateClashDefaultConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          options: expect.objectContaining({ auto_flag: true }),
        }),
      ),
    )

    fireEvent.click(screen.getByRole('button', { name: '预览配置' }))
    const previewDialog = await screen.findByRole('dialog', { name: '默认订阅 Clash 配置预览' })
    await within(previewDialog).findByText(/mixed-port: 7890/)
    expect(within(previewDialog).getByText('存在同名节点已自动去重')).toBeTruthy()
    expect(previewClashConfig).toHaveBeenCalledWith(
      {
        user_id: 1,
        config: {
          mode: 'custom',
          config: expect.objectContaining({
            options: expect.objectContaining({ auto_flag: true }),
          }),
        },
      },
      expect.any(AbortSignal),
    )

    fireEvent.click(within(previewDialog).getByRole('button', { name: '复制 YAML' }))
    await waitFor(() => expect(copyToClipboard).toHaveBeenCalledWith('mixed-port: 7890\nproxies:\n  - name: HK\n'))
    fireEvent.click(within(previewDialog.querySelector('footer')!).getByRole('button', { name: '关闭' }))

    vi.mocked(previewClashConfig).mockRejectedValueOnce(new Error('YAML 语法错误'))
    fireEvent.click(screen.getByRole('button', { name: '预览配置' }))
    const errorDialog = await screen.findByRole('dialog', { name: '默认订阅 Clash 配置预览' })
    await within(errorDialog).findByText('YAML 语法错误')
  })
})
