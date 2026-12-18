import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../../../App'
import {
  createClashProfile,
  deleteClashProfile,
  getClashProfile,
  listClashProfiles,
  listServers,
  listUserOptions,
  previewClashConfig,
  updateClashProfile,
} from '../../../api'
import { TooltipProvider } from '../../../components/ui/tooltip'
import { useAuth } from '../../../store'
import { ThemePreferenceProvider } from '../../../themePreference'
import type { ClashProfile, User } from '../../../types'

vi.mock('../../../api', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../api')>(),
  listClashProfiles: vi.fn(),
  getClashProfile: vi.fn(),
  createClashProfile: vi.fn(),
  updateClashProfile: vi.fn(),
  deleteClashProfile: vi.fn(),
  previewClashConfig: vi.fn(),
  listUserOptions: vi.fn(),
  listServers: vi.fn(),
}))

const admin = { id: 1, email: 'admin', role: 'admin', enabled: true } as unknown as User
const defaultTemplate = 'mixed-port: 7890\nproxies: []\nproxy-groups:\n  - name: 节点选择\n    type: select\n    proxies:\n      - <all>\nrules:\n  - MATCH,节点选择\n'

const sampleProfile: ClashProfile = {
  id: 3,
  name: '主力分流',
  remark: '日常配置',
  template_yaml: defaultTemplate,
  options: {
    node_list: false,
    country_group_mode: 'select',
    auto_flag: true,
    ipv4_prefer: false,
  },
  routing: {
    rule_providers: [],
    rules: [{ enabled: true, value: 'DOMAIN-SUFFIX,example.com,DIRECT', prepend: true }],
  },
  override_yaml: '',
  created_at: '2026-12-14T00:00:00Z',
  updated_at: '2026-12-14T00:00:00Z',
}

let routers: ReturnType<typeof createMemoryRouter>[] = []

function mount(path: string) {
  const router = createMemoryRouter(
    [
      {
        path: '*',
        element: (
          <ThemePreferenceProvider>
            <TooltipProvider>
              <App />
            </TooltipProvider>
          </ThemePreferenceProvider>
        ),
      },
    ],
    { initialEntries: [path] },
  )
  routers.push(router)
  render(<RouterProvider router={router} />)
  return router
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: vi.fn() })
  useAuth.setState({ token: 'test-token', user: admin })

  vi.mocked(listServers).mockResolvedValue([])
  vi.mocked(listUserOptions).mockResolvedValue([admin])
  vi.mocked(listClashProfiles).mockResolvedValue({
    profiles: [sampleProfile],
    default_template_yaml: defaultTemplate,
  })
  vi.mocked(getClashProfile).mockResolvedValue(structuredClone(sampleProfile))
  vi.mocked(createClashProfile).mockImplementation(async (body) => ({
    ...body,
    id: 9,
    created_at: '2026-12-14T00:00:00Z',
    updated_at: '2026-12-14T00:00:00Z',
  }))
  vi.mocked(updateClashProfile).mockImplementation(async (id, body) => ({
    ...body,
    id,
    created_at: '2026-12-14T00:00:00Z',
    updated_at: '2026-12-14T00:00:00Z',
  }))
  vi.mocked(deleteClashProfile).mockResolvedValue({ ok: true })
  vi.mocked(previewClashConfig).mockResolvedValue({
    yaml: 'mixed-port: 7890\nproxies:\n  - name: HK\n',
    proxy_count: 1,
    country_group_count: 1,
    warnings: [],
  })
})

afterEach(() => {
  cleanup()
  routers.forEach((router) => router.dispose())
  routers = []
  useAuth.setState({ token: null, user: null })
  vi.unstubAllGlobals()
})

describe('ClashProfilesPage and ClashProfileDetailPage', () => {
  it('lists, duplicates, and deletes Clash profiles from /admin/clash-configs', async () => {
    mount('/admin/clash-configs')
    await screen.findByText('主力分流')
    expect(screen.getByText('日常配置')).toBeTruthy()

    const nav = screen.getByRole('navigation', { name: '主导航' })
    expect(within(nav).getByRole('link', { name: '配置' }).getAttribute('href')).toBe('/admin/clash-configs')

    fireEvent.click(screen.getByRole('button', { name: '删除 主力分流' }))
    const dialog = await screen.findByRole('alertdialog', { name: '删除配置' })
    fireEvent.click(within(dialog).getByRole('button', { name: '删除' }))
    await waitFor(() => expect(deleteClashProfile).toHaveBeenCalledWith(3))
  })

  it('creates a new profile and previews it with live draft', async () => {
    vi.mocked(listUserOptions).mockResolvedValueOnce([admin, { id: 2, email: 'alice@example.test' }])
    mount('/admin/clash-configs/new')
    const nameInput = await screen.findByRole('textbox', { name: '配置名称' })
    fireEvent.change(nameInput, { target: { value: '规则集分流' } })
    fireEvent.click(screen.getByLabelText('预览用户'))
    fireEvent.change(await screen.findByPlaceholderText('搜索…'), { target: { value: 'alice' } })
    fireEvent.click(await screen.findByText('alice@example.test'))
    fireEvent.click(screen.getByRole('button', { name: '预览配置' }))

    await waitFor(() =>
      expect(previewClashConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          user_id: 2,
          profile: expect.objectContaining({ name: '规则集分流' }),
        }),
        expect.any(AbortSignal),
      ),
    )
    const previewDialog = await screen.findByRole('dialog', { name: '规则集分流 · 预览' })
    expect(previewDialog.textContent).toContain('name: HK')
    fireEvent.click(within(previewDialog).getAllByRole('button', { name: '关闭' })[0])

    fireEvent.click(screen.getByRole('button', { name: '创建配置' }))
    await waitFor(() =>
      expect(createClashProfile).toHaveBeenCalledWith(
        expect.objectContaining({ name: '规则集分流' }),
      ),
    )
  })

  it('edits an existing profile and saves changes', async () => {
    mount('/admin/clash-configs/3')
    const nameInput = await screen.findByRole('textbox', { name: '配置名称' })
    expect((nameInput as HTMLInputElement).value).toBe('主力分流')

    fireEvent.change(nameInput, { target: { value: '主力分流 Pro' } })
    fireEvent.click(screen.getByRole('button', { name: '保存配置' }))

    await waitFor(() =>
      expect(updateClashProfile).toHaveBeenCalledWith(
        3,
        expect.objectContaining({ name: '主力分流 Pro' }),
      ),
    )
  })
})
