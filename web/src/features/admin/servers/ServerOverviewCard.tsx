import { Button, Dropdown } from '../../../ui'
import { TooltipProvider } from '../../../components/ui/tooltip'
import { ChevronDown, RotateCw } from 'lucide-react'
import type { FirewallBackend, Server } from '../../../types'
import { PageHeader, Status } from '../../../ui/Page'
import { ServerAddressTags } from './ServerAddressTags'

const FIREWALL_BACKEND_LABELS: Record<FirewallBackend, string> = {
  ufw: 'UFW',
  firewalld: 'firewalld',
  nftables: 'nftables',
  iptables: 'iptables',
  none: '',
}

export function formatFirewallBackendLabel(backend?: string): string {
  if (!backend) return ''
  return FIREWALL_BACKEND_LABELS[backend as FirewallBackend] ?? backend
}

export function formatServerFirewallMeta(server: Server): { text: string; tone?: 'ok' | 'warn' | 'error' } | null {
  const state = server.firewall_state
  if (!state) return null
  if (state === 'conflict' || server.firewall_conflict) {
    return { text: '防火墙冲突', tone: 'error' }
  }
  if (state === 'none') {
    return { text: '未检测防火墙', tone: 'warn' }
  }
  const backendLabel = formatFirewallBackendLabel(server.firewall_backend) || '防火墙'
  if (state === 'inactive') {
    return { text: `${backendLabel} · 未启用`, tone: 'warn' }
  }
  if (state === 'active') {
    return { text: `${backendLabel} · 已启用`, tone: 'ok' }
  }
  return null
}

/** Server detail heading: name, one meta line and the server-level actions. */
export function ServerOverviewCard({
  server, busy, refreshing,
  onRefresh, onEditServer, onInstallSingbox, onUninstallSingbox, onInstallAgent, onUninstallAgent,
  onImport, onEditConfig, onRestart,
}: {
  server: Server
  busy: string
  refreshing: boolean
  onRefresh: () => void
  onEditServer?: () => void
  onInstallSingbox: () => void
  onUninstallSingbox: () => void
  onInstallAgent: () => void
  onUninstallAgent: () => void
  onImport: () => void
  onEditConfig: () => void
  onRestart: () => void
}) {
  const firewallMeta = formatServerFirewallMeta(server)
  return <PageHeader
    title={server.name}
    meta={<>
      <Status tone={server.online ? 'ok' : 'off'}>{server.online ? '在线' : '离线'}</Status>
      <TooltipProvider delayDuration={150}>
        <ServerAddressTags server={server} />
      </TooltipProvider>
      <span>
        {server.singbox_installed ? `sing-box ${server.singbox_version || ''}` : '未安装 sing-box'}
        {server.singbox_has_update && <span className="sd-up" title={`可升级至 ${server.singbox_latest_version || ''}`}> ↑</span>}
      </span>
      <span>Agent {server.agent_version || '—'}{server.agent_has_update && <span className="sd-up"> ↑</span>}</span>
      {server.os && <span>{server.os}</span>}
      {firewallMeta && (
        <span className={`sd-fw-meta${firewallMeta.tone ? ` is-${firewallMeta.tone}` : ''}`}>
          {firewallMeta.text}
        </span>
      )}
      {server.remark?.trim() && <span className="sd-remark">{server.remark}</span>}
    </>}
    actions={<>
      <Button icon={<RotateCw />} loading={refreshing} onClick={onRefresh} aria-label="刷新状态" title="刷新状态" />
      <Button onClick={onEditConfig}>配置文件</Button>
      <Dropdown placement="bottomRight" menu={{ items: [
        ...(onEditServer ? [
          { key: 'edit', label: '编辑节点', disabled: !!busy, onClick: onEditServer },
          { type: 'divider' as const },
        ] : []),
        { key: 'restart', label: '重启 sing-box', disabled: !server.online || !!busy, onClick: onRestart },
        { key: 'import', label: '识别现有配置', disabled: !!busy, onClick: onImport },
        { type: 'divider' },
        { key: 'singbox', label: '安装 / 升级 sing-box', disabled: !!busy, onClick: onInstallSingbox },
        { key: 'agent', label: '安装 / 升级 Agent', disabled: !!busy, onClick: onInstallAgent },
        { type: 'divider' },
        { key: 'uninstall-singbox', label: '卸载 sing-box', danger: true, disabled: !server.online || !server.singbox_installed || !!busy, onClick: onUninstallSingbox },
        { key: 'uninstall-agent', label: '卸载 Agent', danger: true, disabled: !server.online || !!busy, onClick: onUninstallAgent },
      ] }}>
        <Button loading={!!busy}>维护 <ChevronDown style={{ fontSize: 10 }} /></Button>
      </Dropdown>
    </>}
  />
}
