import { mountFallbackSession } from '../../../realtime/testSession'
import { useEffect, useRef } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createServer, getServersSummary, updateServer } from '../../../api'
import type { Server } from '../../../types'
import { Form } from '../../../ui'
import { InstallSingboxModal } from './ServerDialogs'
import Servers from './Servers'
import { ServerOverviewCard } from './ServerOverviewCard'
import { HostUsage } from './ServerTraffic'

vi.mock('../../../api', () => ({
  createServer: vi.fn(), updateServer: vi.fn(), getServersSummary: vi.fn(),
  installSingbox: vi.fn(),
  errMsg: (error: Error) => error.message, isCanceledRequest: () => false,
}))

const server = {
  id: 2, name: 'Frankfurt', address: 'fra.example.com', remark: 'Backup exit',
  online: false, traffic_reset_day: 1,
} as Server
const metadata = (servers: Server[]) => ({ servers, users_total: 0, latest_agent_version: 'v1.0.7' })
const originalScrollIntoView = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollIntoView')

beforeEach(mountFallbackSession)
beforeEach(() => {
  vi.resetAllMocks()
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }))
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: vi.fn() })
  vi.mocked(getServersSummary).mockResolvedValue(metadata([server]))
  vi.mocked(updateServer).mockResolvedValue({ ok: true })
  vi.mocked(createServer).mockResolvedValue({ server, install_command: 'install-agent', public_url: '' })
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  if (originalScrollIntoView) Object.defineProperty(Element.prototype, 'scrollIntoView', originalScrollIntoView)
  else Reflect.deleteProperty(Element.prototype, 'scrollIntoView')
})

describe('host billing', () => {
  it('loads the saved quota and mode and saves decimal GB as bytes', async () => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([{ ...server, traffic_quota: 1024 ** 3, traffic_mode: 'upload' }]))
    render(<MemoryRouter><Servers /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '编辑 Frankfurt' }))
    const input = screen.getByLabelText(/每月流量额度/) as HTMLInputElement
    expect(input.value).toBe('1')
    expect(screen.getByText('单向计费 · 仅上传')).toBeTruthy()
    fireEvent.change(input, { target: { value: '1.5' } })
    fireEvent.click(screen.getByRole('button', { name: '确定' }))
    await waitFor(() => expect(updateServer).toHaveBeenCalledWith(2, expect.objectContaining({
      traffic_mode: 'upload', traffic_quota: 1.5 * 1024 ** 3,
    })))
  })

  it('distinguishes the first recorded UTC day from the billing start after an upgrade', () => {
    const cycle = { start: '2026-12-12T00:00:00Z', next: '2027-01-12', host_first_day: '2026-12-24', host: { upload: 0, download: 0 } }
    render(<HostUsage server={server} cycle={cycle} />)
    expect(screen.getByText('账期 12-12 起 · 12-24 起采集')).toBeTruthy()
  })

  it.each([
    [0, '0.1%'], [1, '0.1%'], [10, '0.1%'], [10000, '100%'], [10001, '100%'],
  ] as const)('bounds the quota indicator for %i bytes', (download, expected) => {
    const cycle = { start: '2026-12-12', next: '2027-01-12', host: { upload: 0, download } }
    const { container } = render(<HostUsage server={{ ...server, traffic_quota: 10000 }} cycle={cycle} />)
    expect(container.querySelector('.tr-percent')?.textContent).toBe((download > 10000 ? '已超额 · ' : '') + expected)
    expect(container.querySelector<HTMLElement>('.tr-quota')!.style.width).toBe(expected)
  })

  it.each([
    ['both', 3, 5, 8], ['upload', 3, 5, 3], ['download', 3, 5, 5],
    ['max', 3, 5, 5], ['max', 5, 3, 5],
  ] as const)('calculates %s with %i up and %i down', (traffic_mode, upload, download, used) => {
    const cycle = { start: '2026-12-12', next: '2027-01-12', host: { upload, download } }
    const { container } = render(<HostUsage server={{ ...server, traffic_quota: 6, traffic_mode }} cycle={cycle} />)
    expect(container.querySelector('.tr-total strong')?.textContent).toBe(used + ' B')
    expect(container.querySelector('.tr-total span')?.textContent).toBe('/ 6 B')
    expect(container.querySelector('.tr-percent')?.textContent).toBe(used > 6 ? '已超额 · 100%' : (used / 6 * 100).toFixed(1) + '%')
    expect(container.querySelector<HTMLElement>('.tr-quota')!.style.width).toBe(Math.min(100, used / 6 * 100) + '%')
  })
})

describe('server remarks', () => {
  it('fills the monthly reset day from the expiry date', async () => {
    render(<MemoryRouter><Servers /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '编辑 Frankfurt' }))
    fireEvent.change(screen.getByLabelText('服务器到期日期'), { target: { value: '2028-02-29' } })
    fireEvent.click(screen.getByRole('button', { name: '确定' }))
    await waitFor(() => expect(updateServer).toHaveBeenCalledWith(2, expect.objectContaining({ expires_on: '2028-02-29', traffic_reset_day: 29 })))
  })

  it('shows live CPU, memory and billed host bytes independently of proxy rates', async () => {
    const online = { ...server, online: true, cpu_percent: 0, mem_used: 3, mem_total: 4,
      host_cycle: { upload: 6, download: 8 }, traffic_mode: 'max' as const, traffic_quota: 10 }
    const offline = { ...online, id: 3, name: 'Tokyo', online: false, traffic_quota: 0 }
    vi.mocked(getServersSummary).mockResolvedValue(metadata([online, offline]))
    render(<MemoryRouter><Servers /></MemoryRouter>)
    const row = (await screen.findByText('Frankfurt')).closest('.srv-row')!
    expect(row.querySelector('.srv-dot')?.getAttribute('aria-label')).toBe('在线')
    expect(Array.from(row.querySelectorAll('.srv-value'), el => el.textContent)).toEqual(['0%', '75%', '8 B / 10 B'])
    expect(Array.from(row.querySelectorAll<HTMLElement>('.srv-track > span'), el => el.style.width)).toEqual(['0%', '75%', '80%'])
    const other = screen.getByText('Tokyo').closest('.srv-row')!
    expect(other.querySelector('.srv-dot')?.getAttribute('aria-label')).toBe('离线')
    expect(Array.from(other.querySelectorAll('.srv-value'), el => el.textContent)).toEqual(['—', '—', '8 B / 不限'])
    expect(other.querySelector('.srv-track.is-unlimited')).toBeTruthy()
  })

  it('distinguishes unreported metrics from measured zero and caps over-quota bars', async () => {
    const missing = { ...server, online: true, traffic_quota: 5 }
    const over = { ...missing, id: 3, name: 'Tokyo', host_cycle: { upload: 4, download: 4 } }
    vi.mocked(getServersSummary).mockResolvedValue(metadata([missing, over]))
    render(<MemoryRouter><Servers /></MemoryRouter>)
    const row = (await screen.findByText('Frankfurt')).closest('.srv-row')!
    expect(Array.from(row.querySelectorAll('.srv-value'), el => el.textContent)).toEqual(['—', '—', '— / 5 B'])
    expect(row.querySelector('.srv-track')).toBeNull()
    expect(screen.getByText('Tokyo').closest('.srv-row')!.querySelector<HTMLElement>('.srv-track > span')?.style.width).toBe('100%')
  })

  it('never shows an inbound count in the server list', async () => {
    const serverWithInbounds = {
      ...server,
      inbounds: [
        { id: 1, tag: 'ss-main' },
        { id: 2, tag: 'snell-main' },
        { id: 3, tag: 'trojan-main' },
      ],
    } as Server
    vi.mocked(getServersSummary).mockResolvedValue(metadata([serverWithInbounds]))

    render(<MemoryRouter><Servers /></MemoryRouter>)
    const row = (await screen.findByText('Frankfurt')).closest('.srv-row')

    expect(row).toBeTruthy()
    expect(row?.textContent).not.toContain('入站')
  })

  it('shows a saved remark in the server list and submits edits, including clearing it', async () => {
    render(<MemoryRouter><Servers /></MemoryRouter>)
    expect((await screen.findByText('Backup exit')).getAttribute('title')).toBe('Backup exit')
    fireEvent.click(screen.getByRole('button', { name: '编辑 Frankfurt' }))
    expect((screen.getByLabelText('备注') as HTMLInputElement).value).toBe('Backup exit')
    fireEvent.change(screen.getByLabelText('备注'), { target: { value: '' } })
    vi.mocked(getServersSummary).mockResolvedValue(metadata([{ ...server, remark: '' }]))
    fireEvent.click(screen.getByRole('button', { name: '确定' }))
    await waitFor(() => expect(updateServer).toHaveBeenCalledWith(2, expect.objectContaining({ remark: '' })))
    await waitFor(() => expect(screen.queryByText('Backup exit')).toBeNull())
  })

  it('sends the remark when creating a server and displays the returned list entry', async () => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([]))
    render(<MemoryRouter><Servers /></MemoryRouter>)
    await screen.findByText('暂无服务器')
    fireEvent.click(screen.getByRole('button', { name: '新增服务器' }))
    fireEvent.change(screen.getByLabelText(/名称/), { target: { value: 'Frankfurt' } })
    fireEvent.change(screen.getByLabelText('备注'), { target: { value: 'Backup exit' } })
    vi.mocked(getServersSummary).mockResolvedValue(metadata([server]))
    fireEvent.click(screen.getByRole('button', { name: '确定' }))
    await waitFor(() => expect(createServer).toHaveBeenCalledWith(expect.objectContaining({ remark: 'Backup exit', traffic_mode: 'both', traffic_quota: 0, address: '', address_v6: '', ipv6_mode: 'auto' })))
    await screen.findByText('Backup exit')
  })

  it('shows IPv4 · IPv6 tags and reveals domains and addresses in tooltips on hover/focus/click', async () => {
    const onEditServer = vi.fn()
    const props = {
      busy: '', refreshing: false,
      onRefresh: vi.fn(), onEditServer, onInstallSingbox: vi.fn(), onUninstallSingbox: vi.fn(),
      onInstallAgent: vi.fn(), onUninstallAgent: vi.fn(), onImport: vi.fn(),
      onEditConfig: vi.fn(), onRestart: vi.fn(),
    }
    function ServerSummary({ server }: { server: Server }) {
      return <>
        <ServerOverviewCard server={server} {...props} />
        <HostUsage server={server} />
      </>
    }
    const { container, rerender } = render(
      <ServerSummary
        server={{
          ...server,
          public_ip: '69.63.207.36',
          public_ipv6: '2001:db8::1',
          ipv6_mode: 'custom',
          address_v6: 'v6.example.com',
        }}
      />,
    )
    expect(screen.getByText('Backup exit').className).toBe('sd-remark')
    expect(screen.queryByRole('button', { name: '导出节点' })).toBeNull()
    expect(screen.queryByRole('button', { name: /显示连接地址|隐藏连接地址/ })).toBeNull()
    expect(screen.queryByText(/fra\./)).toBeNull()

    const ipv4Tag = screen.getByRole('button', { name: 'IPv4' })
    const ipv6Tag = screen.getByRole('button', { name: 'IPv6' })
    expect(ipv4Tag.closest('section')?.getAttribute('aria-label')).toBe('整机网卡')
    expect(ipv6Tag.closest('section')).toBe(ipv4Tag.closest('section'))
    expect(container.querySelector('.ui-addr-sep')?.textContent).toBe('·')

    fireEvent.focus(ipv4Tag)
    const v4Tip = await screen.findByRole('tooltip')
    expect(v4Tip.textContent).toContain('域名')
    expect(v4Tip.textContent).toContain('fra.example.com')
    expect(v4Tip.textContent).toContain('地址')
    expect(v4Tip.textContent).toContain('69.63.207.36')
    fireEvent.blur(ipv4Tag)
    await waitFor(() => expect(screen.queryByRole('tooltip')).toBeNull())

    // Mouse hover reveals tooltip and pointer leave closes it.
    fireEvent.pointerMove(ipv4Tag, { pointerType: 'mouse' })
    expect((await screen.findByRole('tooltip')).textContent).toContain('fra.example.com')
    fireEvent(ipv4Tag, Object.assign(new MouseEvent('pointerleave', { clientX: 0, clientY: -10 }), { pointerType: 'mouse' }))
    fireEvent(document, Object.assign(new MouseEvent('pointermove', { bubbles: true, clientX: -50, clientY: -50 }), { pointerType: 'mouse' }))
    await waitFor(() => expect(screen.queryByRole('tooltip')).toBeNull())

    fireEvent.pointerDown(ipv6Tag, { pointerType: 'touch' })
    fireEvent.click(ipv6Tag)
    const v6Tip = await screen.findByRole('tooltip')
    expect(v6Tip.textContent).toContain('域名')
    expect(v6Tip.textContent).toContain('v6.example.com')
    expect(v6Tip.textContent).toContain('地址')
    expect(v6Tip.textContent).toContain('2001:db8::1')
    fireEvent.pointerDown(ipv6Tag, { pointerType: 'touch' })
    fireEvent.click(ipv6Tag)
    await waitFor(() => expect(screen.queryByRole('tooltip')).toBeNull())

    expect(screen.getByRole('button', { name: /维护/ }).className).toContain('ui-btn-default')
    fireEvent.keyDown(screen.getByRole('button', { name: /维护/ }), { key: 'Enter' })
    fireEvent.click(await screen.findByRole('menuitem', { name: '编辑节点' }))
    expect(onEditServer).toHaveBeenCalledTimes(1)

    // IPv4-only / disabled-IPv6 server omits IPv6 tag and separator, ignoring inactive address_v6 and detected public_ipv6.
    rerender(
      <ServerSummary
        server={{
          ...server,
          address: '69.63.207.36',
          public_ip: '69.63.207.36',
          ipv6_mode: '',
          address_v6: 'v6.example.com',
          public_ipv6: '2001:db8::1',
          remark: '  ',
        }}
      />,
    )
    expect(container.querySelector('.sd-remark')).toBeNull()
    expect(screen.getByRole('button', { name: 'IPv4' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'IPv6' })).toBeNull()
    expect(container.querySelector('.ui-addr-sep')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'IPv4' }))
    const dedupedTip = await screen.findByRole('tooltip')
    expect(dedupedTip.textContent?.match(/69\.63\.207\.36/g)?.length).toBe(1)
    fireEvent.keyDown(dedupedTip, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('tooltip')).toBeNull())

    // Distinct custom IPv4 entry and detected public IP both appear in tooltip.
    rerender(
      <ServerSummary
        server={{ ...server, id: 4, address: '1.2.3.4', public_ip: '69.63.207.36' }}
      />,
    )
    fireEvent.focus(screen.getByRole('button', { name: 'IPv4' }))
    const splitV4Tip = await screen.findByRole('tooltip')
    expect(splitV4Tip.textContent).toContain('连接地址')
    expect(splitV4Tip.textContent).toContain('1.2.3.4')
    expect(splitV4Tip.textContent).toContain('公网 IP')
    expect(splitV4Tip.textContent).toContain('69.63.207.36')

    // Detected IPv6 alone is hidden while ipv6_mode is disabled, and appears when auto IPv6 is enabled.
    rerender(
      <ServerSummary
        server={{ ...server, id: 3, address: '', public_ip: '', public_ipv6: '2001:db8::9' }}
      />,
    )
    expect(container.querySelector('.ui-addr')).toBeNull()

    rerender(
      <ServerSummary
        server={{ ...server, id: 3, address: '', public_ip: '', ipv6_mode: 'auto', public_ipv6: '2001:db8::9' }}
      />,
    )
    expect(screen.queryByRole('tooltip')).toBeNull()
    expect(screen.queryByRole('button', { name: 'IPv4' })).toBeNull()
    fireEvent.focus(screen.getByRole('button', { name: 'IPv6' }))
    expect((await screen.findByRole('tooltip')).textContent).toContain('2001:db8::9')

    // Explicitly configured IPv6 primary address still displays without exposing unconfigured detected public_ipv6.
    rerender(
      <ServerSummary
        server={{ ...server, id: 6, address: '2001:db8::5', public_ip: '', ipv6_mode: '', public_ipv6: '2001:db8::9' }}
      />,
    )
    fireEvent.focus(screen.getByRole('button', { name: 'IPv6' }))
    const primaryV6Tip = await screen.findByRole('tooltip')
    expect(primaryV6Tip.textContent).toContain('2001:db8::5')
    expect(primaryV6Tip.textContent).not.toContain('2001:db8::9')

    rerender(
      <ServerSummary
        server={{ ...server, id: 5, address: '', public_ip: '', public_ipv6: '' }}
      />,
    )
    expect(container.querySelector('.ui-addr')).toBeNull()
  })

  it('shows IPv4 and IPv6 tooltip tags in the server list without triggering row navigation', async () => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([
      {
        ...server,
        public_ip: '69.63.207.36',
        ipv6_mode: 'custom',
        address_v6: 'v6.example.com',
        public_ipv6: '2001:db8::1',
      } as Server,
      {
        ...server,
        id: 3,
        name: 'Tokyo',
        address: '',
        public_ip: '',
        public_ipv6: '2001:db8::3',
      } as Server,
      {
        ...server,
        id: 4,
        name: 'Singapore',
        address: 'sg.example.com',
        public_ip: '198.51.100.2',
        public_ipv6: '2001:db8::4',
      } as Server,
    ]))

    render(
      <MemoryRouter initialEntries={['/admin/servers']}>
        <Routes>
          <Route path="/admin/servers" element={<Servers />} />
          <Route path="/admin/servers/:id" element={<div>server-detail-page</div>} />
        </Routes>
      </MemoryRouter>,
    )

    const frankfurtRow = (await screen.findByText('Frankfurt')).closest('.srv-row')!
    const tokyoRow = screen.getByText('Tokyo').closest('.srv-row')!
    const singaporeRow = screen.getByText('Singapore').closest('.srv-row')!
    const ipv4Tag = frankfurtRow.querySelector('button.ui-addr-tag') as HTMLButtonElement
    const ipv6Tag = frankfurtRow.querySelectorAll('button.ui-addr-tag')[1] as HTMLButtonElement
    expect(frankfurtRow.querySelector('.srv-name .ui-addr-sep')?.textContent).toBe('·')
    expect(tokyoRow.querySelectorAll('button.ui-addr-tag').length).toBe(0)
    expect(Array.from(singaporeRow.querySelectorAll('button.ui-addr-tag')).map((el) => el.textContent)).toEqual(['IPv4'])
    expect(screen.getByText('未设置地址')).toBeTruthy()
    expect(screen.queryByText(/fra\.\*\*\*\.com/)).toBeNull()

    fireEvent.click(ipv4Tag)
    const ipv4Tip = await screen.findByRole('tooltip')
    expect(ipv4Tip.textContent).toContain('域名fra.example.com')
    expect(ipv4Tip.textContent).toContain('地址69.63.207.36')

    const visibleTipValue = document.body.querySelector('.ui-addr-tip dd')
    expect(visibleTipValue).toBeTruthy()
    fireEvent.click(visibleTipValue!)
    expect(screen.queryByText('server-detail-page')).toBeNull()

    fireEvent.click(ipv6Tag)
    const ipv6Tip = await screen.findByRole('tooltip')
    expect(ipv6Tip.textContent).toContain('域名v6.example.com')
    expect(ipv6Tip.textContent).toContain('地址2001:db8::1')
    expect(screen.queryByText('server-detail-page')).toBeNull()

    fireEvent.click(screen.getByText('未设置地址'))
    expect(await screen.findByText('server-detail-page')).toBeTruthy()
  })

  it('preserves the detected primary endpoint on legacy IPv6-only servers', async () => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([{
      ...server, address: '', public_ip: '', public_ipv6: '2001:db8::9', ipv6_mode: '',
    }]))
    render(<MemoryRouter><Servers /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '编辑 Frankfurt' }))
    fireEvent.click(screen.getByRole('button', { name: '确定' }))
    await waitFor(() => expect(updateServer).toHaveBeenCalledWith(2, expect.objectContaining({
      address: '', ipv6_mode: '', address_v6: '',
    })))
  })

  it.each([
    ['custom', 'v6.example.com', '  ', 'auto', ''],
    ['auto', 'old.example.com', ' 2001:db8::2 ', 'custom', '2001:db8::2'],
    ['', 'old.example.com', ' v6.example.com ', 'custom', 'v6.example.com'],
  ] as const)('infers IPv6 mode from the address when editing %s', async (mode, saved, input, expectedMode, expectedV6) => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([{
      ...server, public_ip: '192.0.2.1', public_ipv6: '2001:db8::9', ipv6_mode: mode, address_v6: saved,
    }]))
    render(<MemoryRouter><Servers /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: '编辑 Frankfurt' }))
    expect(screen.queryByText('IPv6 入口')).toBeNull()
    const primary = screen.getByLabelText('IPv4 连接地址') as HTMLInputElement
    const v6 = screen.getByLabelText('IPv6 连接地址') as HTMLInputElement
    expect(primary.placeholder).toBe('留空时自动识别')
    expect(v6.placeholder).toBe('留空时自动识别')
    expect(v6.value).toBe(mode === 'custom' ? saved : '')
    fireEvent.change(primary, { target: { value: '  ' } })
    fireEvent.change(v6, { target: { value: input } })
    fireEvent.click(screen.getByRole('button', { name: '确定' }))
    await waitFor(() => expect(updateServer).toHaveBeenCalledWith(2, expect.objectContaining({
      address: '', ipv6_mode: expectedMode, address_v6: expectedV6,
    })))
  })
})

function InstallModalHarness({ open, serverOS, presetMethod }: { open: boolean; serverOS?: string; presetMethod?: string }) {
  const [form] = Form.useForm()
  const appliedRef = useRef(false)
  if (presetMethod && !appliedRef.current) {
    appliedRef.current = true
    form.setFieldsValue({ method: presetMethod })
  }
  useEffect(() => {
    if (presetMethod && !appliedRef.current) {
      appliedRef.current = true
      form.setFieldsValue({ method: presetMethod })
    }
  }, [presetMethod, form])
  return <InstallSingboxModal open={open} form={form} serverOS={serverOS} onCancel={vi.fn()} onConfirm={vi.fn()} />
}

describe('Alpine sing-box install method guard', () => {
  it('forces script method and disables APT/DNF options on Alpine nodes', async () => {
    const { rerender } = render(<InstallModalHarness open serverOS="Alpine Linux v3.22" presetMethod="apt" />)

    await waitFor(() => expect(screen.getByText('Alpine 节点使用官方脚本安装（自动适配 APK / musl）')).toBeTruthy())
    const methodSelect = screen.getByRole('combobox', { name: '安装方式' })
    await waitFor(() => expect(methodSelect.textContent).toContain('官方脚本'))

    fireEvent.click(methodSelect)
    const aptOption = await screen.findByRole('option', { name: 'APT 源' })
    const dnfOption = screen.getByRole('option', { name: 'DNF 源' })
    expect(aptOption.getAttribute('aria-disabled')).toBe('true')
    expect(dnfOption.getAttribute('aria-disabled')).toBe('true')
    fireEvent.click(screen.getByRole('option', { name: '官方脚本' }))

    rerender(<InstallModalHarness open serverOS="Debian GNU/Linux 12 (bookworm)" />)
    expect(screen.queryByText('Alpine 节点使用官方脚本安装（自动适配 APK / musl）')).toBeNull()
    fireEvent.click(screen.getByRole('combobox', { name: '安装方式' }))
    expect((await screen.findByRole('option', { name: 'APT 源' })).getAttribute('aria-disabled')).not.toBe('true')
    expect(screen.getByRole('option', { name: 'DNF 源' }).getAttribute('aria-disabled')).not.toBe('true')
  })

  it('disables APT and DNF when all online servers are Alpine', async () => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([
      { ...server, id: 10, name: 'AlpineNode', online: true, load1: 0.1, os: 'Alpine Linux v3.22' } as Server,
      { ...server, id: 11, name: 'OfflineDebian', online: false, load1: 0, os: 'Debian GNU/Linux 12' } as Server,
    ]))

    render(<MemoryRouter><Servers /></MemoryRouter>)
    await screen.findByText('AlpineNode')

    fireEvent.keyDown(screen.getByRole('button', { name: /批量维护/ }), { key: 'Enter' })
    fireEvent.click(await screen.findByRole('menuitem', { name: '更新 sing-box' }))

    expect(await screen.findByText('在线节点均为 Alpine，请使用官方安装脚本（自动适配 APK / musl）')).toBeTruthy()
    fireEvent.click(screen.getByRole('combobox', { name: '安装方式' }))
    expect((await screen.findByRole('option', { name: '官方 APT 源' })).getAttribute('aria-disabled')).toBe('true')
    expect(screen.getByRole('option', { name: '官方 DNF 源' }).getAttribute('aria-disabled')).toBe('true')
  })

  it('warns on APT updates when online servers include both Alpine and Debian', async () => {
    vi.mocked(getServersSummary).mockResolvedValue(metadata([
      { ...server, id: 10, name: 'AlpineNode', online: true, load1: 0.1, os: 'Alpine Linux v3.22' } as Server,
      { ...server, id: 11, name: 'DebianNode', online: true, load1: 0.2, os: 'Debian GNU/Linux 12' } as Server,
    ]))

    render(<MemoryRouter><Servers /></MemoryRouter>)
    await screen.findByText('DebianNode')

    fireEvent.keyDown(screen.getByRole('button', { name: /批量维护/ }), { key: 'Enter' })
    fireEvent.click(await screen.findByRole('menuitem', { name: '更新 sing-box' }))
    fireEvent.click(await screen.findByRole('combobox', { name: '安装方式' }))
    const mixedAptOption = await screen.findByRole('option', { name: '官方 APT 源' })
    expect(mixedAptOption.getAttribute('aria-disabled')).not.toBe('true')
    fireEvent.click(mixedAptOption)
    expect(await screen.findByText('在线节点包含 Alpine，选择 APT/DNF 时 Alpine 节点会失败，建议使用官方安装脚本')).toBeTruthy()
  })
})
