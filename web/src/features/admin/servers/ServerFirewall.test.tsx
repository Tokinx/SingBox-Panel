import { useState } from 'react'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import ServerDetail from './ServerDetail'
import ServerFirewall from './ServerFirewall'
import { ServerOverviewCard } from './ServerOverviewCard'
import { DialogHost } from '../../../ui/dialogs'
import {
  confirmFirewallTransaction,
  createFirewallRule,
  deleteFirewallRule,
  getServer,
  getServerFirewall,
  getServerTraffic,
  installFirewall,
  listForwards,
  listRoutingNodes,
  listRules,
  listRuleSets,
  rollbackFirewallTransaction,
  setFirewallState,
  syncFirewallPorts,
  updateFirewallRule,
  updateServerFirewallSettings,
} from '../../../api'
import type { FirewallMutationResult, FirewallResponse, FirewallRule, Server } from '../../../types'

vi.mock('../../../api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../api')>()
  return {
    ...actual,
    getServer: vi.fn(),
    getServerTraffic: vi.fn(),
    listForwards: vi.fn(),
    listRoutingNodes: vi.fn(),
    listRuleSets: vi.fn(),
    listRules: vi.fn(),
    getServerFirewall: vi.fn(),
    updateServerFirewallSettings: vi.fn(),
    createFirewallRule: vi.fn(),
    updateFirewallRule: vi.fn(),
    deleteFirewallRule: vi.fn(),
    syncFirewallPorts: vi.fn(),
    setFirewallState: vi.fn(),
    installFirewall: vi.fn(),
    confirmFirewallTransaction: vi.fn(),
    rollbackFirewallTransaction: vi.fn(),
  }
})

vi.mock('../../../useSSE', () => ({
  useSSE: () => ({ connected: false }),
}))

const baseServer: Server = {
  id: 1,
  name: 'Tokyo Edge',
  address: 'jp.example.com',
  remark: '',
  region: 'JP',
  online: true,
  last_seen: null,
  hostname: 'jp-01',
  os: 'Debian GNU/Linux 12',
  arch: 'amd64',
  kernel: '6.1',
  public_ip: '198.51.100.1',
  agent_version: '1.2.0',
  singbox_installed: true,
  singbox_version: '1.11.0',
  singbox_active: true,
  uptime: 100,
  load1: 0.1,
  mem_used: 128,
  mem_total: 1024,
  final_outbound: 'direct',
  config_mode: 'managed',
  agent_url: '',
  firewall_state: 'active',
  firewall_backend: 'ufw',
  firewall_active: true,
  firewall_mode: 'observe',
  firewall_auto_sync: false,
  inbounds: [],
  created_at: '2026-11-01T00:00:00Z',
  updated_at: '2026-11-01T00:00:00Z',
}

const sampleRules: FirewallRule[] = [
  {
    id: 'panel-443',
    backend: 'ufw',
    origin: 'panel',
    direction: 'in',
    action: 'allow',
    protocol: 'tcp',
    port: '443',
    comment: 'singbox-panel:vless-443',
    editable: true,
    deletable: true,
  },
  {
    id: 'user-22',
    backend: 'ufw',
    origin: 'user',
    direction: 'in',
    action: 'allow',
    protocol: 'tcp',
    port: '22',
    comment: 'SSH access',
    editable: true,
    deletable: true,
    protected: true,
  },
  {
    id: 'sys-docker',
    backend: 'ufw',
    origin: 'system',
    direction: 'forward',
    action: 'allow',
    protocol: 'any',
    raw: 'Chain DOCKER-USER (1 references)\nACCEPT all -- * * 0.0.0.0/0 0.0.0.0/0',
    editable: false,
    deletable: false,
  },
]

function makeActiveResponse(overrides?: Partial<FirewallResponse>): FirewallResponse {
  return {
    snapshot: {
      summary: {
        state: 'active',
        backend: 'ufw',
        active: true,
        installed_backends: ['ufw'],
        can_manage: true,
        default_inbound_policy: 'deny',
        protected_ssh_ports: [22],
      },
      ruleset_hash: 'hash-v1',
      rules: sampleRules,
    },
    required_ports: [
      { port: 443, protocol: 'tcp', tag: 'vless-443', source_type: 'inbound' },
      { port: 8443, protocol: 'udp', tag: 'hy2-8443', source_type: 'inbound' },
    ],
    port_diagnostics: [
      { port: 443, protocol: 'tcp', tag: 'vless-443', status: 'allowed', rule_id: 'panel-443' },
      { port: 8443, protocol: 'udp', tag: 'hy2-8443', status: 'blocked', reason: '入站默认拒绝且无放行规则' },
    ],
    firewall_mode: 'observe',
    firewall_auto_sync: false,
    agent_unsupported: false,
    warnings: [],
    ...overrides,
  }
}

const originalScrollIntoView = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollIntoView')

beforeEach(() => {
  vi.stubGlobal('matchMedia', () => ({
    matches: false,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }))
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  })
  Object.defineProperty(Element.prototype, 'scrollIntoView', { configurable: true, writable: true, value: vi.fn() })
  vi.mocked(getServer).mockResolvedValue({ server: baseServer, install_command: '', public_url: '' })
  vi.mocked(listRoutingNodes).mockResolvedValue([])
  vi.mocked(listRules).mockResolvedValue([])
  vi.mocked(listRuleSets).mockResolvedValue([])
  vi.mocked(listForwards).mockResolvedValue([])
  vi.mocked(getServerTraffic).mockResolvedValue({
    available: false,
    range: '24h',
    step_seconds: 3600,
    traffic_reset_day: 1,
    updated_at: null,
    upload: 0,
    download: 0,
    upload_rate: 0,
    download_rate: 0,
    tcp_connections: 0,
    udp_connections: 0,
    points: [],
    ports: [],
  })
})

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.clearAllMocks()
  vi.unstubAllGlobals()
  if (originalScrollIntoView) Object.defineProperty(Element.prototype, 'scrollIntoView', originalScrollIntoView)
  else Reflect.deleteProperty(Element.prototype, 'scrollIntoView')
})

function renderFirewallStandalone(server = baseServer, onServerUpdated = vi.fn()) {
  return render(
    <>
      <DialogHost />
      <ServerFirewall server={server} onServerUpdated={onServerUpdated} />
    </>,
  )
}

describe('ServerOverviewCard firewall meta', () => {
  it('renders concise firewall status badges in the overview meta row', () => {
    const props = {
      busy: '',
      refreshing: false,
      onRefresh: vi.fn(),
      onInstallSingbox: vi.fn(),
      onUninstallSingbox: vi.fn(),
      onInstallAgent: vi.fn(),
      onUninstallAgent: vi.fn(),
      onImport: vi.fn(),
      onEditConfig: vi.fn(),
      onRestart: vi.fn(),
    }

    const { rerender } = render(
      <ServerOverviewCard server={{ ...baseServer, firewall_state: 'active', firewall_backend: 'ufw' }} {...props} />,
    )
    expect(screen.getByText('UFW · 已启用')).toBeTruthy()

    rerender(
      <ServerOverviewCard
        server={{ ...baseServer, firewall_state: 'inactive', firewall_backend: 'firewalld' }}
        {...props}
      />,
    )
    expect(screen.getByText('firewalld · 未启用')).toBeTruthy()

    rerender(
      <ServerOverviewCard server={{ ...baseServer, firewall_state: 'none', firewall_backend: 'none' }} {...props} />,
    )
    expect(screen.getByText('未检测防火墙')).toBeTruthy()

    rerender(
      <ServerOverviewCard
        server={{ ...baseServer, firewall_state: 'conflict', firewall_conflict: 'ufw, firewalld' }}
        {...props}
      />,
    )
    expect(screen.getByText('防火墙冲突')).toBeTruthy()
  })
})

describe('ServerDetail firewall tab integration', () => {
  it('renders the 防火墙 tab in ServerDetail and loads ServerFirewall', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue(makeActiveResponse())

    render(
      <MemoryRouter initialEntries={['/admin/servers/1/firewall']}>
        <DialogHost />
        <Routes>
          <Route path="/admin/servers/:id/:section?" element={<ServerDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByRole('tab', { name: '防火墙' })).toBeTruthy()
    expect((await screen.findAllByText('UFW · 已启用')).length).toBeGreaterThanOrEqual(2)
    expect(await screen.findByText('singbox-panel:vless-443')).toBeTruthy()
  })
})

describe('ServerFirewall states and workflows', () => {
  it('renders offline notice and agent_unsupported notice', async () => {
    const { rerender } = renderFirewallStandalone({ ...baseServer, online: false })
    expect(screen.getByText('节点当前离线，无法获取或修改本机防火墙状态')).toBeTruthy()
    expect(getServerFirewall).not.toHaveBeenCalled()

    vi.mocked(getServerFirewall).mockResolvedValue({
      snapshot: null,
      required_ports: [],
      port_diagnostics: [],
      firewall_mode: 'observe',
      firewall_auto_sync: false,
      agent_unsupported: true,
      message: '请升级 Agent 至支持防火墙管理的新版本',
    })
    rerender(
      <>
        <DialogHost />
        <ServerFirewall server={baseServer} onServerUpdated={vi.fn()} />
      </>,
    )
    expect(await screen.findByText('当前 Agent 版本不支持本机防火墙管理')).toBeTruthy()
    expect(screen.getByText('请升级 Agent 至支持防火墙管理的新版本')).toBeTruthy()
  })

  it('locks all write actions in conflict state and displays grouped read-only rules', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue({
      snapshot: {
        summary: {
          state: 'conflict',
          backend: 'ufw',
          active: true,
          conflict_backends: ['ufw', 'firewalld'],
          conflict_reason: 'ufw 与 firewalld 同时处于运行状态',
          can_manage: false,
        },
        ruleset_hash: 'conflict-hash',
        rules: [],
        conflict_rules: {
          ufw: [sampleRules[0]],
          firewalld: [
            {
              id: 'fwd-ssh',
              backend: 'firewalld',
              origin: 'system',
              direction: 'in',
              action: 'allow',
              protocol: 'tcp',
              port: '22',
              raw: 'rule service name="ssh" accept',
              editable: false,
              deletable: false,
            },
          ],
        },
      },
      required_ports: [],
      port_diagnostics: [],
      firewall_mode: 'observe',
      firewall_auto_sync: false,
      agent_unsupported: false,
    })

    renderFirewallStandalone()

    expect(await screen.findByText('检测到多个防火墙后端同时生效，已锁定所有写入操作')).toBeTruthy()
    expect(screen.getByText('ufw 与 firewalld 同时处于运行状态')).toBeTruthy()
    expect(screen.getByText('UFW 只读规则快照')).toBeTruthy()
    expect(screen.getByText('firewalld 只读规则快照')).toBeTruthy()
    expect(screen.queryByRole('button', { name: '新增规则' })).toBeNull()
    expect(screen.queryByRole('button', { name: /编辑规则/ })).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: '查看原文 fwd-ssh' }))
    expect(screen.getByTestId('rule-raw-fwd-ssh').textContent).toContain('service name="ssh"')
  })

  it('handles none state safe install workflow with custom ports and 60s countdown', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue({
      snapshot: {
        summary: {
          state: 'none',
          backend: 'none',
          active: false,
          recommended_install: 'ufw',
          install_options: ['ufw', 'nftables'],
          can_manage: true,
          protected_ssh_ports: [22, 2222],
        },
        ruleset_hash: '',
        rules: [],
      },
      required_ports: [{ port: 443, protocol: 'tcp', tag: 'vless-main', source_type: 'inbound' }],
      port_diagnostics: [],
      firewall_mode: 'observe',
      firewall_auto_sync: false,
    })

    const mutationResult: FirewallMutationResult = {
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: true,
      transaction_id: 'tx-install-1',
      rollback_seconds: 60,
      expires_at: Math.floor(Date.now() / 1000) + 58,
      warnings: ['请确认 SSH 与面板访问正常'],
    }
    vi.mocked(installFirewall).mockResolvedValue(mutationResult)
    vi.mocked(confirmFirewallTransaction).mockResolvedValue({
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: false,
    })

    renderFirewallStandalone()

    fireEvent.click(await screen.findByRole('button', { name: '一键安装并安全启用' }))
    expect(await screen.findByText('安装并安全启用本机防火墙')).toBeTruthy()
    expect(screen.getByText('22/tcp')).toBeTruthy()
    expect(screen.getByText('2222/tcp')).toBeTruthy()

    // Select nftables and add extra custom ports
    fireEvent.click(screen.getByRole('radio', { name: 'nftables' }))
    fireEvent.change(screen.getByLabelText('额外自定义放行端口'), { target: { value: '80/tcp, 8443/udp' } })
    fireEvent.click(screen.getByRole('button', { name: '安装并启用' }))

    await waitFor(() =>
      expect(installFirewall).toHaveBeenCalledWith(1, {
        backend: 'nftables',
        enable: true,
        allow_ports: [
          { port: 443, protocol: 'tcp', tag: 'vless-main', source_type: 'inbound' },
          { port: 80, protocol: 'tcp', source_type: 'custom' },
          { port: 8443, protocol: 'udp', source_type: 'custom' },
        ],
      }),
    )

    // 60s dead-man's switch confirmation modal pops up
    expect(await screen.findByText('确认防火墙变更（自动回滚倒计时）')).toBeTruthy()
    expect(screen.getByText('tx-install-1')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: '确认保留' }))

    await waitFor(() =>
      expect(confirmFirewallTransaction).toHaveBeenCalledWith(1, { transaction_id: 'tx-install-1' }),
    )
    await waitFor(() => expect(screen.queryByText('确认防火墙变更（自动回滚倒计时）')).toBeNull())
  })

  it('handles inactive state safe enable preview and read-only rules', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue({
      snapshot: {
        summary: {
          state: 'inactive',
          backend: 'firewalld',
          active: false,
          can_manage: true,
          protected_ssh_ports: [22],
        },
        ruleset_hash: 'hash-inactive',
        rules: [sampleRules[0]],
      },
      required_ports: [{ port: 8443, protocol: 'udp', tag: 'hy2', source_type: 'inbound' }],
      port_diagnostics: [],
      firewall_mode: 'observe',
      firewall_auto_sync: false,
    })

    vi.mocked(setFirewallState).mockResolvedValue({
      snapshot: {
        summary: {
          state: 'active',
          backend: 'firewalld',
          active: true,
          can_manage: true,
          default_inbound_policy: 'deny',
          protected_ssh_ports: [22],
        },
        ruleset_hash: 'hash-active',
        rules: sampleRules,
      },
      pending_confirm: true,
      transaction_id: 'tx-enable-1',
      rollback_seconds: 60,
    })

    renderFirewallStandalone()

    expect(await screen.findByText('已安装 firewalld，当前未启用')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: '安全启用' }))
    expect(await screen.findByText('安全启用 firewalld')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: '预放行并安全启用' }))

    await waitFor(() =>
      expect(setFirewallState).toHaveBeenCalledWith(1, {
        enabled: true,
        default_inbound_policy: 'deny',
        allow_ports: [{ port: 8443, protocol: 'udp', tag: 'hy2', source_type: 'inbound' }],
        expected_hash: 'hash-inactive',
        high_risk_confirmed: true,
      }),
    )
    expect(await screen.findByText('tx-enable-1')).toBeTruthy()
  })

  it('supports active mode switching, port sync, rule filtering, rule creation, and SSH protected high-risk delete', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue(makeActiveResponse())
    vi.mocked(updateServerFirewallSettings).mockResolvedValue({
      ok: true,
      firewall_mode: 'managed',
      firewall_auto_sync: false,
    })
    vi.mocked(syncFirewallPorts).mockResolvedValue({
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: false,
      port_diagnostics: [
        { port: 443, protocol: 'tcp', tag: 'vless-443', status: 'allowed' },
        { port: 8443, protocol: 'udp', tag: 'hy2-8443', status: 'allowed' },
      ],
    })
    vi.mocked(createFirewallRule).mockResolvedValue({
      snapshot: {
        ...makeActiveResponse().snapshot!,
        ruleset_hash: 'hash-v2',
        rules: [
          ...sampleRules,
          {
            id: 'panel-8080',
            backend: 'ufw',
            origin: 'panel',
            direction: 'in',
            action: 'allow',
            protocol: 'tcp',
            port: '8080',
            source: '10.0.0.0/8',
            comment: 'panel-admin',
            editable: true,
            deletable: true,
          },
        ],
      },
      pending_confirm: false,
    })
    vi.mocked(deleteFirewallRule).mockResolvedValue({
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: true,
      transaction_id: 'tx-del-ssh',
      rollback_seconds: 60,
    })

    renderFirewallStandalone()

    // Observe mode initially disables mutations & shows blocked diagnostic
    expect(await screen.findByText('检测到 1 个业务端口未放行')).toBeTruthy()
    expect((screen.getByRole('button', { name: '新增规则' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: '一键放行缺失端口' }) as HTMLButtonElement).disabled).toBe(true)

    // Filter to read-only port rules and expand raw rule
    fireEvent.click(screen.getByRole('tab', { name: /只读端口/ }))
    expect(screen.queryByText('singbox-panel:vless-443')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: '查看原文 sys-docker' }))
    expect(screen.getByTestId('rule-raw-sys-docker').textContent).toContain('Chain DOCKER-USER')

    // Switch back to all and enable managed mode
    fireEvent.click(screen.getByRole('tab', { name: /全部/ }))
    fireEvent.click(screen.getByRole('radio', { name: '面板托管' }))
    await waitFor(() =>
      expect(updateServerFirewallSettings).toHaveBeenCalledWith(1, {
        firewall_mode: 'managed',
        firewall_auto_sync: false,
      }),
    )

    // One-click allow blocked port
    await waitFor(() =>
      expect((screen.getByRole('button', { name: '一键放行缺失端口' }) as HTMLButtonElement).disabled).toBe(false),
    )
    fireEvent.click(screen.getByRole('button', { name: '一键放行缺失端口' }))
    await waitFor(() =>
      expect(syncFirewallPorts).toHaveBeenCalledWith(1, {
        ports: [
          { port: 443, protocol: 'tcp', tag: 'vless-443', source_type: 'inbound' },
          { port: 8443, protocol: 'udp', tag: 'hy2-8443', source_type: 'inbound' },
        ],
        expected_hash: 'hash-v1',
      }),
    )

    // Add a new rule (no direction selector, port required)
    fireEvent.click(screen.getByRole('button', { name: '新增规则' }))
    expect(await screen.findByText('新增入站端口规则')).toBeTruthy()
    expect(screen.queryByLabelText('规则方向')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: '添加规则' }))
    expect(await screen.findByText('请输入端口或端口范围（如 443 或 10000:20000）')).toBeTruthy()
    expect(createFirewallRule).not.toHaveBeenCalled()

    fireEvent.change(screen.getByLabelText('端口或范围'), { target: { value: '8080' } })
    fireEvent.change(screen.getByLabelText('来源 IP / CIDR'), { target: { value: '10.0.0.0/8' } })
    fireEvent.change(screen.getByLabelText('备注'), { target: { value: 'panel-admin' } })
    fireEvent.click(screen.getByRole('button', { name: '添加规则' }))

    await waitFor(() =>
      expect(createFirewallRule).toHaveBeenCalledWith(1, {
        expected_hash: 'hash-v1',
        high_risk_confirmed: undefined,
        spec: {
          direction: 'in',
          action: 'allow',
          protocol: 'tcp',
          port: '8080',
          source: '10.0.0.0/8',
          family: undefined,
          comment: 'panel-admin',
        },
      }),
    )

    // Delete protected SSH rule triggers secondary high-risk confirmation
    fireEvent.click(screen.getByRole('button', { name: '删除规则 user-22' }))
    expect(await screen.findByText('高危确认：删除受保护 SSH 规则')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: '确认删除并启动回滚保护' }))

    await waitFor(() =>
      expect(deleteFirewallRule).toHaveBeenCalledWith(1, 'user-22', {
        expected_hash: 'hash-v2',
        high_risk_confirmed: true,
      }),
    )
  })

  it('auto-opens pending transaction countdown on load, supports rollback, and auto-refreshes on timeout', async () => {
    vi.useFakeTimers()
    const nowSec = Math.floor(Date.now() / 1000)
    vi.mocked(getServerFirewall).mockResolvedValue(
      makeActiveResponse({
        snapshot: {
          ...makeActiveResponse().snapshot!,
          summary: {
            ...makeActiveResponse().snapshot!.summary,
            pending_transaction_id: 'tx-pending-99',
            pending_expires_at: nowSec + 3,
          },
        },
      }),
    )
    vi.mocked(rollbackFirewallTransaction).mockResolvedValue({
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: false,
    })

    renderFirewallStandalone()

    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(screen.getByText('确认防火墙变更（自动回滚倒计时）')).toBeTruthy()
    expect(screen.getByTestId('fw-rollback-countdown').textContent).toBe('3s')

    await act(async () => {
      vi.advanceTimersByTime(1000)
    })
    expect(screen.getByTestId('fw-rollback-countdown').textContent).toBe('2s')

    await act(async () => {
      vi.advanceTimersByTime(2000)
      await Promise.resolve()
    })
    expect(screen.getByTestId('fw-rollback-countdown').textContent).toBe('0s')
    expect(getServerFirewall).toHaveBeenCalledTimes(2)

    fireEvent.click(screen.getByRole('button', { name: '立即回滚' }))
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(rollbackFirewallTransaction).toHaveBeenCalledWith(1, { transaction_id: 'tx-pending-99' })
  })

  it('supports rule editing, security settings policy/disable, and custom port validation', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue(
      makeActiveResponse({ firewall_mode: 'managed' }),
    )
    vi.mocked(updateFirewallRule).mockResolvedValue({
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: false,
    })
    vi.mocked(setFirewallState).mockResolvedValue({
      snapshot: makeActiveResponse().snapshot!,
      pending_confirm: true,
      transaction_id: 'tx-sec-1',
      rollback_seconds: 60,
    })

    renderFirewallStandalone({ ...baseServer, firewall_mode: 'managed' })

    expect(await screen.findByText('singbox-panel:vless-443')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: '编辑规则 panel-443' }))
    expect(await screen.findByText('编辑入站端口规则')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('端口或范围'), { target: { value: '8443' } })
    fireEvent.click(screen.getByRole('button', { name: '保存规则' }))

    await waitFor(() =>
      expect(updateFirewallRule).toHaveBeenCalledWith(1, 'panel-443', {
        expected_hash: 'hash-v1',
        high_risk_confirmed: undefined,
        spec: {
          direction: 'in',
          action: 'allow',
          protocol: 'tcp',
          port: '8443',
          source: undefined,
          family: undefined,
          comment: 'singbox-panel:vless-443',
        },
      }),
    )

    fireEvent.click(screen.getByRole('button', { name: '安全设置' }))
    expect(await screen.findByText('防火墙安全设置')).toBeTruthy()
    fireEvent.click(screen.getByRole('switch', { name: '启用或停用防火墙' }))
    fireEvent.click(screen.getByRole('button', { name: '确认停用防火墙' }))

    await waitFor(() =>
      expect(setFirewallState).toHaveBeenCalledWith(1, {
        enabled: false,
        default_inbound_policy: undefined,
        allow_ports: undefined,
        expected_hash: 'hash-v1',
        high_risk_confirmed: true,
      }),
    )
    expect(await screen.findByText('tx-sec-1')).toBeTruthy()
  })

  it('does not loop getServerFirewall when parent passes an unmemoized onServerUpdated callback', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue(makeActiveResponse())

    function ParentHarness() {
      const [srv, setSrv] = useState<Server>({ ...baseServer })
      const [ticks, setTicks] = useState(0)
      return (
        <div>
          <button type="button" onClick={() => setTicks((v) => v + 1)}>
            rerender-{ticks}
          </button>
          <ServerFirewall
            server={srv}
            onServerUpdated={(patch) => {
              if (patch) setSrv((prev) => ({ ...prev, ...patch }))
            }}
          />
        </div>
      )
    }

    render(<ParentHarness />)
    expect(await screen.findByText(/UFW · 已启用/)).toBeTruthy()

    // Trigger extra parent re-renders with new inline callback identities.
    fireEvent.click(screen.getByRole('button', { name: 'rerender-0' }))
    fireEvent.click(screen.getByRole('button', { name: 'rerender-1' }))

    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(getServerFirewall).toHaveBeenCalledTimes(1)
  })

  it('hides read-only filter tab when all rules are editable port rules and limits protocol options to TCP/UDP', async () => {
    const portOnlyRules = sampleRules.filter((r) => r.origin !== 'system')
    vi.mocked(getServerFirewall).mockResolvedValue(
      makeActiveResponse({
        firewall_mode: 'managed',
        snapshot: {
          ...makeActiveResponse().snapshot!,
          rules: portOnlyRules,
        },
      }),
    )

    renderFirewallStandalone({ ...baseServer, firewall_mode: 'managed' })
    expect(await screen.findByText('singbox-panel:vless-443')).toBeTruthy()
    expect(screen.queryByRole('tab', { name: /只读端口/ })).toBeNull()
    expect(screen.getByRole('tab', { name: /已有端口规则/ })).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: '新增规则' }))
    expect(await screen.findByText('新增入站端口规则')).toBeTruthy()
    expect(screen.queryByText('ICMP')).toBeNull()
    expect(screen.queryByText('任意 (any)')).toBeNull()
  })

  it('displays dual-stack IPv4/IPv6 labels, custom subchain badge, and 1Panel coexistence notice', async () => {
    vi.mocked(getServerFirewall).mockResolvedValue(
      makeActiveResponse({
        snapshot: {
          summary: {
            state: 'active',
            backend: 'iptables',
            active: true,
            can_manage: true,
            default_inbound_policy: 'deny',
            protected_ssh_ports: [22],
          },
          ruleset_hash: 'hash-1panel',
          rules: [
            {
              id: 'ipt-v4-443',
              backend: 'iptables',
              origin: 'user',
              direction: 'in',
              action: 'allow',
              protocol: 'tcp',
              port: '443',
              family: 'ipv4',
              chain: '1PANEL_INPUT',
              editable: true,
              deletable: true,
            },
            {
              id: 'ipt-v6-443',
              backend: 'iptables',
              origin: 'user',
              direction: 'in',
              action: 'allow',
              protocol: 'tcp',
              port: '443',
              family: 'ipv6',
              chain: '1PANEL_INPUT',
              editable: true,
              deletable: true,
            },
          ],
        },
      }),
    )

    renderFirewallStandalone()
    expect(await screen.findByText(/iptables · 已启用/)).toBeTruthy()
    expect(screen.getAllByText('1PANEL_INPUT')).toHaveLength(2)
    expect(screen.getByText('任意 (IPv4)')).toBeTruthy()
    expect(screen.getByText('任意 (IPv6)')).toBeTruthy()
    expect(screen.getByText(/检测到 1Panel 防火墙子链/)).toBeTruthy()
  })
})
