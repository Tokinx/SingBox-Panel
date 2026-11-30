import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import axios from 'axios'
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from 'lucide-react'
import {
  Alert,
  Button,
  Checkbox,
  Form,
  Input,
  Modal,
  Segmented,
  Select,
  Spin,
  Switch,
  Table,
  message,
} from '../../../ui'
import type { ColumnsType } from '../../../ui/table'
import { Pills } from '../../../ui/Page'
import { MODAL_MD, MODAL_SM } from '../../../ui/modal'
import {
  confirmFirewallTransaction,
  createFirewallRule,
  deleteFirewallRule,
  errMsg,
  getServerFirewall,
  installFirewall,
  isCanceledRequest,
  rollbackFirewallTransaction,
  setFirewallState,
  syncFirewallPorts,
  updateFirewallRule,
  updateServerFirewallSettings,
} from '../../../api'
import type {
  FirewallAction,
  FirewallBackend,
  FirewallMode,
  FirewallMutationResult,
  FirewallPortDiagnostic,
  FirewallPortSpec,
  FirewallProtocol,
  FirewallResponse,
  FirewallRule,
  FirewallRuleOrigin,
  FirewallRuleSpec,
  FirewallSnapshot,
  FirewallSummary,
  Server,
} from '../../../types'
import { formatFirewallBackendLabel } from './ServerOverviewCard'

type RuleOriginFilter = 'all' | FirewallRuleOrigin

interface PendingTransaction {
  transactionId: string
  expiresAt: number
  rollbackSeconds: number
  warnings: string[]
}

const INSTALL_OPTION_META: Record<string, { label: string; hint: string }> = {
  ufw: { label: 'UFW', hint: '命令简洁直观，适合 Debian / Ubuntu / Arch 节点' },
  firewalld: { label: 'firewalld', hint: '支持运行时与永久规则分离，适合 RHEL / Rocky / Fedora 节点' },
  nftables: { label: 'nftables', hint: '原生内核表规则，轻量高效，适合 Alpine 及极简环境' },
}

const ORIGIN_LABELS: Record<FirewallRuleOrigin, string> = {
  panel: 'Panel 托管',
  user: '已有端口规则',
  system: '只读端口',
}

const ACTION_LABELS: Record<FirewallAction, string> = {
  allow: '放行',
  deny: '拒绝',
  reject: '拒收 (Reject)',
}

const POLICY_LABELS: Record<string, string> = {
  deny: '默认拒绝入站 (deny)',
  drop: '默认丢弃入站 (drop)',
  reject: '默认拒收入站 (reject)',
  allow: '默认放行入站 (allow)',
}

function getApiErrorInfo(error: unknown): {
  status?: number
  code?: string
  highRiskRequired: boolean
  message: string
} {
  const msg = errMsg(error)
  if (!axios.isAxiosError(error)) {
    return { highRiskRequired: false, message: msg }
  }
  const data = error.response?.data as
    | { error?: string; code?: string; high_risk_required?: boolean }
    | undefined
  return {
    status: error.response?.status,
    code: data?.code,
    highRiskRequired: Boolean(data?.high_risk_required),
    message: msg,
  }
}

function isRulesetChangedError(error: unknown): boolean {
  const info = getApiErrorInfo(error)
  return info.code === 'ruleset_changed' || /ruleset changed|hash/i.test(info.message)
}

function normalizeExpiresAt(expiresAt?: number, rollbackSeconds?: number): number {
  if (expiresAt && expiresAt > 0) {
    return expiresAt > 1e12 ? Math.floor(expiresAt / 1000) : expiresAt
  }
  return Math.floor(Date.now() / 1000) + (rollbackSeconds && rollbackSeconds > 0 ? rollbackSeconds : 60)
}

function portKey(port: number, protocol: string): string {
  return `${port}/${(protocol || 'tcp').toLowerCase()}`
}

function parseExtraPorts(raw: string): { ports: FirewallPortSpec[]; error?: string } {
  const trimmed = raw.trim()
  if (!trimmed) return { ports: [] }
  const tokens = trimmed
    .split(/[\s,，;；]+/)
    .map((item) => item.trim())
    .filter(Boolean)
  const parsed: FirewallPortSpec[] = []
  for (const token of tokens) {
    const match = token.match(/^(\d{1,5})(?:\/(tcp|udp))?$/i)
    if (!match) {
      return { ports: [], error: `端口格式无效：「${token}」，请使用如 80/tcp 或 443/udp` }
    }
    const port = Number(match[1])
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return { ports: [], error: `端口号超出范围：「${token}」（有效范围 1-65535）` }
    }
    parsed.push({
      port,
      protocol: (match[2] || 'tcp').toLowerCase(),
      source_type: 'custom',
    })
  }
  return { ports: parsed }
}

function mergePortSpecs(selected: FirewallPortSpec[], extra: FirewallPortSpec[]): FirewallPortSpec[] {
  const map = new Map<string, FirewallPortSpec>()
  for (const item of [...selected, ...extra]) {
    const key = portKey(item.port, item.protocol)
    if (!map.has(key)) map.set(key, item)
  }
  return Array.from(map.values())
}

function validateRulePort(portRaw?: string): string | null {
  const value = (portRaw || '').trim()
  if (!value) {
    return '请输入端口或端口范围（如 443 或 10000:20000）'
  }
  const match = value.match(/^(\d{1,5})(?::(\d{1,5}))?$/)
  if (!match) {
    return '端口格式应为 1-65535 或 start:end（例如 443 或 10000:20000）'
  }
  const start = Number(match[1])
  const end = match[2] ? Number(match[2]) : start
  if (start < 1 || start > 65535 || end < 1 || end > 65535) {
    return '端口范围必须在 1 到 65535 之间'
  }
  if (start > end) {
    return '起始端口不能大于结束端口'
  }
  return null
}

function validateSourceCIDR(raw?: string): string | null {
  const value = (raw || '').trim()
  if (!value) return null
  if (/[\s\r\n;|&$`]/.test(value)) {
    return '来源地址不能包含空白或特殊控制字符'
  }
  if (!/^[0-9a-fA-F.:/]+$/.test(value)) {
    return '请输入合法的 IPv4/IPv6 地址或 CIDR（如 203.0.113.0/24）'
  }
  return null
}

function serverPatchFromSummary(
  summary: FirewallSummary,
  mode?: FirewallMode,
  autoSync?: boolean,
): Partial<Server> {
  return {
    firewall_state: summary.state,
    firewall_backend: summary.backend,
    firewall_active: summary.active,
    firewall_conflict: summary.conflict_backends?.join(', ') || '',
    ...(mode !== undefined ? { firewall_mode: mode } : {}),
    ...(autoSync !== undefined ? { firewall_auto_sync: autoSync } : {}),
  }
}

function ProtectedSSHBanner({ ports }: { ports?: number[] }) {
  const displayPorts = ports && ports.length > 0 ? ports : [22]
  return (
    <div className="sd-fw-modal-section">
      <div className="sd-fw-modal-label">
        <span className="inline-flex items-center gap-1.5">
          <Lock className="size-3.5" />
          受保护 SSH 端口（不可取消）
        </span>
        <span className="sd-fw-hint">始终保持放行，防止管理锁死</span>
      </div>
      <div className="sd-fw-ports">
        {displayPorts.map((port) => (
          <span key={port} className="sd-fw-port-chip">
            <Lock className="size-3" />
            <span className="mono">{port}/tcp</span>
            <small>{ports?.length ? '已探测 sshd' : '默认 SSH'}</small>
          </span>
        ))}
      </div>
    </div>
  )
}

function RequiredPortsChecklist({
  requiredPorts,
  selectedKeys,
  onChange,
  extraPortsText,
  onExtraPortsChange,
  extraError,
}: {
  requiredPorts: FirewallPortSpec[]
  selectedKeys: string[]
  onChange: (keys: string[]) => void
  extraPortsText: string
  onExtraPortsChange: (value: string) => void
  extraError?: string
}) {
  return (
    <>
      <div className="sd-fw-modal-section">
        <div className="sd-fw-modal-label">
          <span>业务所需端口</span>
          <span className="sd-fw-hint">来自当前启用的入站与端口转发</span>
        </div>
        {requiredPorts.length === 0 ? (
          <div className="sd-fw-hint">当前节点暂无启用中的入站或转发端口。</div>
        ) : (
          <div className="sd-fw-check-list">
            {requiredPorts.map((item) => {
              const key = portKey(item.port, item.protocol)
              const checked = selectedKeys.includes(key)
              return (
                <div key={key} className="sd-fw-check-item">
                  <Checkbox
                    checked={checked}
                    onChange={(event) => {
                      if (event.target.checked) {
                        onChange([...selectedKeys, key])
                      } else {
                        onChange(selectedKeys.filter((k) => k !== key))
                      }
                    }}
                  >
                    <span className="mono">{item.port}/{item.protocol.toUpperCase()}</span>
                  </Checkbox>
                  {(item.tag || item.source_type) && (
                    <span className="sd-fw-check-item-meta truncate" title={item.tag || item.source_type}>
                      {item.tag || item.source_type}
                    </span>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>
      <div className="sd-fw-modal-section">
        <div className="sd-fw-modal-label">
          <label htmlFor="sd-fw-extra-ports">额外自定义放行端口</label>
          <span className="sd-fw-hint">可选，多个端口用逗号分隔</span>
        </div>
        <Input
          id="sd-fw-extra-ports"
          className="mono"
          value={extraPortsText}
          onChange={(event) => onExtraPortsChange(event.target.value)}
          placeholder="例如: 80/tcp, 443/tcp, 8443/udp"
        />
        {extraError && (
          <p className="ui-form-item-explain" role="alert">
            {extraError}
          </p>
        )}
      </div>
    </>
  )
}

function formatRuleSourceLabel(rule: FirewallRule) {
  if (rule.source) {
    return <span className="mono">{rule.source}</span>
  }
  if (rule.family === 'ipv4') {
    return <span className="faint">任意 (IPv4)</span>
  }
  if (rule.family === 'ipv6') {
    return <span className="faint">任意 (IPv6)</span>
  }
  return <span className="faint">任意</span>
}

function isCustomSubchain(chain?: string): boolean {
  if (!chain) return false
  return chain !== 'INPUT' && chain !== 'input' && chain !== 'singbox_panel'
}

function FirewallRuleTable({
  rules,
  emptyText,
  canEdit,
  expandedRawIds,
  onToggleRaw,
  onEdit,
  onDelete,
  ariaLabel = '防火墙规则列表',
}: {
  rules: FirewallRule[]
  emptyText: string
  canEdit: boolean
  expandedRawIds: Set<string>
  onToggleRaw: (id: string) => void
  onEdit?: (rule: FirewallRule) => void
  onDelete?: (rule: FirewallRule) => void
  ariaLabel?: string
}) {
  const columns: ColumnsType<FirewallRule> = [
    {
      title: '来源',
      width: 140,
      nowrap: true,
      render: (_, rule) => (
        <span className="sd-fw-origin">
          <span className="ui-tag">{ORIGIN_LABELS[rule.origin] || rule.origin}</span>
          {isCustomSubchain(rule.chain) && (
            <span className="ui-tag mono" title={`规则所在链：${rule.chain}`}>
              {rule.chain}
            </span>
          )}
          {rule.protected && (
            <span className="ui-tag sd-fw-tag-protected" title="受保护的 SSH 端口规则">
              <Lock className="size-3 mr-1" />
              SSH 保护
            </span>
          )}
        </span>
      ),
    },
    {
      title: '动作',
      dataIndex: 'action',
      width: 110,
      nowrap: true,
      render: (value: FirewallAction) => (
        <span className={`ui-tag sd-fw-tag-${value}`}>{ACTION_LABELS[value] || value}</span>
      ),
    },
    {
      title: '协议 / 端口',
      width: 150,
      nowrap: true,
      render: (_, rule) => (
        <span className="mono">
          {rule.protocol.toUpperCase()}
          {rule.port ? ` : ${rule.port}` : ''}
        </span>
      ),
    },
    {
      title: '来源地址',
      dataIndex: 'source',
      width: 160,
      render: (_, rule) => formatRuleSourceLabel(rule),
    },
    {
      title: '备注 / 原文',
      render: (_, rule) => {
        const isExpanded = expandedRawIds.has(rule.id)
        return (
          <div>
            {rule.comment ? (
              <span className="muted">{rule.comment}</span>
            ) : (
              <span className="faint">—</span>
            )}
            {isExpanded && rule.raw && (
              <pre className="sd-fw-raw" data-testid={`rule-raw-${rule.id}`}>
                {rule.raw}
              </pre>
            )}
          </div>
        )
      },
    },
    {
      title: <span className="sr-only">操作</span>,
      width: canEdit ? 128 : 96,
      align: 'right',
      nowrap: true,
      render: (_, rule) => {
        const isExpanded = expandedRawIds.has(rule.id)
        return (
          <span className="ui-row-actions">
            {rule.raw && (
              <Button
                size="small"
                type="text"
                aria-expanded={isExpanded}
                aria-label={`${isExpanded ? '收起' : '查看'}原文 ${rule.id}`}
                icon={isExpanded ? <ChevronUp /> : <ChevronDown />}
                onClick={() => onToggleRaw(rule.id)}
              />
            )}
            {canEdit && rule.editable && onEdit && (
              <Button
                size="small"
                type="text"
                aria-label={`编辑规则 ${rule.id}`}
                icon={<Pencil />}
                onClick={() => onEdit(rule)}
              />
            )}
            {canEdit && rule.deletable && onDelete && (
              <Button
                size="small"
                type="text"
                aria-label={`删除规则 ${rule.id}`}
                icon={<Trash2 />}
                onClick={() => onDelete(rule)}
              />
            )}
          </span>
        )
      },
    },
  ]

  return (
    <Table
      rowKey="id"
      ariaLabel={ariaLabel}
      scroll={{ x: 820 }}
      dataSource={rules}
      locale={{ emptyText }}
      columns={columns}
    />
  )
}

export default function ServerFirewall({
  server,
  onServerUpdated,
}: {
  server: Server
  onServerUpdated?: (patch?: Partial<Server>) => void
}) {
  const [data, setData] = useState<FirewallResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [busyAction, setBusyAction] = useState('')
  const [originFilter, setOriginFilter] = useState<RuleOriginFilter>('all')
  const [expandedRawIds, setExpandedRawIds] = useState<Set<string>>(() => new Set())

  // Install modal state
  const [installOpen, setInstallOpen] = useState(false)
  const [installBackend, setInstallBackend] = useState<FirewallBackend>('ufw')
  const [installSelectedKeys, setInstallSelectedKeys] = useState<string[]>([])
  const [installExtraPorts, setInstallExtraPorts] = useState('')
  const [installExtraError, setInstallExtraError] = useState('')

  // Enable preview modal state (inactive -> active)
  const [enableOpen, setEnableOpen] = useState(false)
  const [enableSelectedKeys, setEnableSelectedKeys] = useState<string[]>([])
  const [enableExtraPorts, setEnableExtraPorts] = useState('')
  const [enableExtraError, setEnableExtraError] = useState('')

  // Rule add/edit modal
  const [ruleModalOpen, setRuleModalOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<FirewallRule | null>(null)
  const [ruleForm] = Form.useForm<FirewallRuleSpec>()

  // Security settings modal (default inbound policy / disable firewall)
  const [securityOpen, setSecurityOpen] = useState(false)
  const [securityEnabled, setSecurityEnabled] = useState(true)
  const [securityPolicy, setSecurityPolicy] = useState('deny')

  // 60s Dead-man's Switch transaction modal
  const [pendingTx, setPendingTx] = useState<PendingTransaction | null>(null)
  const [countdownSeconds, setCountdownSeconds] = useState(0)
  const [txBusy, setTxBusy] = useState<'confirm' | 'rollback' | ''>('')
  const timeoutRefreshTriggeredRef = useRef<string | null>(null)

  const abortRef = useRef<AbortController | null>(null)
  const generationRef = useRef(0)
  const serverIdRef = useRef(server.id)
  serverIdRef.current = server.id
  const onServerUpdatedRef = useRef(onServerUpdated)
  onServerUpdatedRef.current = onServerUpdated

  const syncPendingTransactionFromSummary = useCallback((summary?: FirewallSummary | null) => {
    if (summary?.pending_transaction_id) {
      const txId = summary.pending_transaction_id
      const expiresAt = normalizeExpiresAt(summary.pending_expires_at, 60)
      setPendingTx((prev) =>
        prev && prev.transactionId === txId
          ? prev
          : { transactionId: txId, expiresAt, rollbackSeconds: 60, warnings: [] },
      )
      return
    }
    setPendingTx(null)
  }, [])

  const applyMutationResult = useCallback(
    (result: FirewallMutationResult) => {
      setData((prev) => ({
        snapshot: result.snapshot,
        required_ports: result.required_ports ?? prev?.required_ports ?? [],
        port_diagnostics: result.port_diagnostics ?? prev?.port_diagnostics ?? [],
        firewall_mode: result.firewall_mode ?? prev?.firewall_mode ?? (server.firewall_mode || 'observe'),
        firewall_auto_sync:
          result.firewall_auto_sync ?? prev?.firewall_auto_sync ?? Boolean(server.firewall_auto_sync),
        agent_unsupported: false,
        warnings: result.warnings ?? prev?.warnings ?? [],
      }))

      onServerUpdatedRef.current?.(
        serverPatchFromSummary(
          result.snapshot.summary,
          result.firewall_mode,
          result.firewall_auto_sync,
        ),
      )

      if (result.pending_confirm && (result.transaction_id || result.snapshot.summary.pending_transaction_id)) {
        const txId = result.transaction_id || result.snapshot.summary.pending_transaction_id || ''
        const expiresAt = normalizeExpiresAt(
          result.expires_at ?? result.snapshot.summary.pending_expires_at,
          result.rollback_seconds,
        )
        timeoutRefreshTriggeredRef.current = null
        setPendingTx({
          transactionId: txId,
          expiresAt,
          rollbackSeconds: result.rollback_seconds || 60,
          warnings: result.warnings || [],
        })
      } else {
        syncPendingTransactionFromSummary(result.snapshot.summary)
      }
    },
    [server.firewall_auto_sync, server.firewall_mode, syncPendingTransactionFromSummary],
  )

  const loadFirewall = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!server.online) {
        setData(null)
        setLoadError(null)
        setLoading(false)
        return
      }
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      const gen = ++generationRef.current
      const targetSid = server.id
      if (!opts?.silent) setLoading(true)
      setLoadError(null)
      try {
        const resp = await getServerFirewall(targetSid, controller.signal)
        if (gen !== generationRef.current || serverIdRef.current !== targetSid) return
        setData(resp)
        if (resp.snapshot?.summary) {
          onServerUpdatedRef.current?.(
            serverPatchFromSummary(resp.snapshot.summary, resp.firewall_mode, resp.firewall_auto_sync),
          )
          syncPendingTransactionFromSummary(resp.snapshot.summary)
        } else {
          setPendingTx(null)
        }
      } catch (error) {
        if (isCanceledRequest(error) || gen !== generationRef.current || serverIdRef.current !== targetSid) return
        setLoadError(errMsg(error))
      } finally {
        if (gen === generationRef.current && serverIdRef.current === targetSid) {
          abortRef.current = null
          setLoading(false)
        }
      }
    },
    [server.id, server.online, syncPendingTransactionFromSummary],
  )

  useEffect(() => {
    void loadFirewall()
    return () => {
      generationRef.current += 1
      abortRef.current?.abort()
    }
  }, [loadFirewall])

  // Countdown timer for 60s dead-man's switch
  useEffect(() => {
    if (!pendingTx) {
      setCountdownSeconds(0)
      return
    }
    const updateRemaining = () => {
      const rem = Math.max(0, pendingTx.expiresAt - Math.floor(Date.now() / 1000))
      setCountdownSeconds(rem)
      if (rem === 0 && timeoutRefreshTriggeredRef.current !== pendingTx.transactionId) {
        timeoutRefreshTriggeredRef.current = pendingTx.transactionId
        message.info('确认超时，正在刷新节点防火墙状态以检查自动回滚结果')
        void loadFirewall({ silent: true })
      }
    }
    updateRemaining()
    const timer = window.setInterval(updateRemaining, 1000)
    return () => window.clearInterval(timer)
  }, [loadFirewall, pendingTx])

  const snapshot: FirewallSnapshot | null = data?.snapshot ?? null
  const summary = snapshot?.summary ?? null
  const requiredPorts = data?.required_ports ?? []
  const portDiagnostics = data?.port_diagnostics ?? []
  const firewallMode: FirewallMode = data?.firewall_mode ?? (server.firewall_mode === 'managed' ? 'managed' : 'observe')
  const firewallAutoSync = data?.firewall_auto_sync ?? Boolean(server.firewall_auto_sync)
  const isConflict = summary?.state === 'conflict'
  const isManaged = firewallMode === 'managed'
  const canMutateRules = Boolean(summary && summary.state === 'active' && summary.can_manage && isManaged && !isConflict)

  const blockedDiagnostics = useMemo(
    () => portDiagnostics.filter((item) => item.status === 'blocked'),
    [portDiagnostics],
  )

  const rules = snapshot?.rules ?? []
  const has1PanelSubchain = useMemo(
    () => rules.some((rule) => (rule.chain || '').toUpperCase().startsWith('1PANEL_')),
    [rules],
  )
  const originCounts = useMemo(() => {
    const counts = { all: rules.length, panel: 0, user: 0, system: 0 }
    for (const rule of rules) {
      if (rule.origin === 'panel') counts.panel += 1
      else if (rule.origin === 'user') counts.user += 1
      else if (rule.origin === 'system') counts.system += 1
    }
    return counts
  }, [rules])

  const filteredRules = useMemo(
    () => (originFilter === 'all' ? rules : rules.filter((rule) => rule.origin === originFilter)),
    [originFilter, rules],
  )

  const toggleRaw = (id: string) => {
    setExpandedRawIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const handleMutationError = useCallback(
    (error: unknown) => {
      message.error(errMsg(error))
      if (isRulesetChangedError(error)) {
        void loadFirewall({ silent: true })
      }
    },
    [loadFirewall],
  )

  const runWithHighRiskRetry = useCallback(
    async (
      actionName: string,
      execute: (highRiskConfirmed: boolean) => Promise<FirewallMutationResult>,
      successText: string,
      onDone?: () => void,
    ) => {
      setBusyAction(actionName)
      try {
        const res = await execute(false)
        applyMutationResult(res)
        if (!res.pending_confirm) message.success(successText)
        onDone?.()
      } catch (error) {
        const info = getApiErrorInfo(error)
        if (info.highRiskRequired) {
          Modal.confirm({
            title: '高危防火墙变更确认',
            content: info.message || '此操作可能影响 SSH 或关键管理端口连通性，执行后将开启 60 秒自动回滚保护。确认继续吗？',
            okText: '确认执行',
            okType: 'danger',
            onOk: async () => {
              const confirmedRes = await execute(true)
              applyMutationResult(confirmedRes)
              if (!confirmedRes.pending_confirm) message.success(successText)
              onDone?.()
            },
          })
          return
        }
        handleMutationError(error)
      } finally {
        setBusyAction('')
      }
    },
    [applyMutationResult, handleMutationError],
  )

  const handleSettingsChange = async (nextMode: FirewallMode, nextAutoSync: boolean) => {
    if (isConflict) return
    setBusyAction('settings')
    try {
      const resp = await updateServerFirewallSettings(server.id, {
        firewall_mode: nextMode,
        firewall_auto_sync: nextAutoSync,
      })
      setData((prev) =>
        prev
          ? { ...prev, firewall_mode: resp.firewall_mode, firewall_auto_sync: resp.firewall_auto_sync }
          : prev,
      )
      onServerUpdatedRef.current?.({
        firewall_mode: resp.firewall_mode,
        firewall_auto_sync: resp.firewall_auto_sync,
      })
      message.success('防火墙托管设置已更新')
    } catch (error) {
      message.error(errMsg(error))
    } finally {
      setBusyAction('')
    }
  }

  const handleSyncPorts = async () => {
    if (!canMutateRules || !snapshot) return
    setBusyAction('sync')
    try {
      const res = await syncFirewallPorts(server.id, {
        ports: requiredPorts,
        expected_hash: snapshot.ruleset_hash,
      })
      applyMutationResult(res)
      message.success('已同步节点入站与转发端口至防火墙')
    } catch (error) {
      handleMutationError(error)
    } finally {
      setBusyAction('')
    }
  }

  const openInstallModal = () => {
    const options = (summary?.install_options ?? []).filter(
      (opt): opt is FirewallBackend => opt !== 'iptables' && opt !== 'none',
    )
    const defaultBackend =
      (summary?.recommended_install && options.includes(summary.recommended_install)
        ? summary.recommended_install
        : options[0]) || 'ufw'
    setInstallBackend(defaultBackend)
    setInstallSelectedKeys(requiredPorts.map((p) => portKey(p.port, p.protocol)))
    setInstallExtraPorts('')
    setInstallExtraError('')
    setInstallOpen(true)
  }

  const submitInstall = async () => {
    const parsedExtra = parseExtraPorts(installExtraPorts)
    if (parsedExtra.error) {
      setInstallExtraError(parsedExtra.error)
      return
    }
    setInstallExtraError('')
    const selected = requiredPorts.filter((p) => installSelectedKeys.includes(portKey(p.port, p.protocol)))
    const allowPorts = mergePortSpecs(selected, parsedExtra.ports)

    setBusyAction('install')
    try {
      const res = await installFirewall(server.id, {
        backend: installBackend,
        allow_ports: allowPorts,
        enable: true,
      })
      applyMutationResult(res)
      setInstallOpen(false)
      if (!res.pending_confirm) message.success('防火墙已安装并安全启用')
    } catch (error) {
      message.error(errMsg(error))
      throw error
    } finally {
      setBusyAction('')
    }
  }

  const openEnableModal = () => {
    setEnableSelectedKeys(requiredPorts.map((p) => portKey(p.port, p.protocol)))
    setEnableExtraPorts('')
    setEnableExtraError('')
    setEnableOpen(true)
  }

  const submitEnable = async () => {
    const parsedExtra = parseExtraPorts(enableExtraPorts)
    if (parsedExtra.error) {
      setEnableExtraError(parsedExtra.error)
      return
    }
    setEnableExtraError('')
    const selected = requiredPorts.filter((p) => enableSelectedKeys.includes(portKey(p.port, p.protocol)))
    const allowPorts = mergePortSpecs(selected, parsedExtra.ports)

    setBusyAction('enable')
    try {
      const res = await setFirewallState(server.id, {
        enabled: true,
        default_inbound_policy: 'deny',
        allow_ports: allowPorts,
        expected_hash: snapshot?.ruleset_hash,
        high_risk_confirmed: true,
      })
      applyMutationResult(res)
      setEnableOpen(false)
      if (!res.pending_confirm) message.success('防火墙已安全启用')
    } catch (error) {
      handleMutationError(error)
      throw error
    } finally {
      setBusyAction('')
    }
  }

  const openSecurityModal = () => {
    setSecurityEnabled(summary?.active ?? true)
    setSecurityPolicy(summary?.default_inbound_policy || 'deny')
    setSecurityOpen(true)
  }

  const submitSecuritySettings = async () => {
    if (!snapshot) return
    setBusyAction('state')
    try {
      const res = await setFirewallState(server.id, {
        enabled: securityEnabled,
        default_inbound_policy: securityEnabled ? securityPolicy : undefined,
        allow_ports: securityEnabled ? requiredPorts : undefined,
        expected_hash: snapshot.ruleset_hash,
        high_risk_confirmed: true,
      })
      applyMutationResult(res)
      setSecurityOpen(false)
      if (!res.pending_confirm) {
        message.success(securityEnabled ? '默认入站策略已更新' : '防火墙已停用')
      }
    } catch (error) {
      handleMutationError(error)
      throw error
    } finally {
      setBusyAction('')
    }
  }

  const openCreateRuleModal = () => {
    setEditingRule(null)
    ruleForm.resetFields()
    ruleForm.setFieldsValue({
      direction: 'in',
      action: 'allow',
      protocol: 'tcp',
      port: '',
      source: '',
      family: '',
      comment: '',
    })
    setRuleModalOpen(true)
  }

  const openEditRuleModal = (rule: FirewallRule) => {
    setEditingRule(rule)
    ruleForm.resetFields()
    const editableProto: FirewallProtocol =
      rule.protocol === 'udp' ? 'udp' : 'tcp'
    ruleForm.setFieldsValue({
      direction: 'in',
      action: rule.action || 'allow',
      protocol: editableProto,
      port: rule.port || '',
      source: rule.source || '',
      family: rule.family || '',
      comment: rule.comment || '',
    })
    setRuleModalOpen(true)
  }

  const submitRuleForm = async () => {
    if (!snapshot) return
    const values = await ruleForm.validateFields()
    const spec: FirewallRuleSpec = {
      direction: 'in',
      action: values.action || 'allow',
      protocol: values.protocol === 'udp' ? 'udp' : 'tcp',
      port: (values.port || '').trim(),
      source: (values.source || '').trim() || undefined,
      family: values.family || undefined,
      comment: (values.comment || '').trim() || undefined,
    }

    const execute = (highRiskConfirmed: boolean) => {
      const body = {
        expected_hash: snapshot.ruleset_hash,
        high_risk_confirmed: highRiskConfirmed || undefined,
        spec,
      }
      return editingRule
        ? updateFirewallRule(server.id, editingRule.id, body)
        : createFirewallRule(server.id, body)
    }

    await runWithHighRiskRetry(
      'rule',
      execute,
      editingRule ? '防火墙规则已更新' : '防火墙规则已添加',
      () => setRuleModalOpen(false),
    )
  }

  const handleDeleteRule = (rule: FirewallRule) => {
    if (!snapshot) return
    const targetPort = rule.port ? `${rule.protocol.toUpperCase()} : ${rule.port}` : rule.protocol.toUpperCase()

    if (rule.protected) {
      Modal.confirm({
        title: '高危确认：删除受保护 SSH 规则',
        content: (
          <div>
            <p>
              规则 <span className="mono">{targetPort}</span> 正在保护当前节点的 SSH 管理访问。删除后可能导致 SSH 断连或无法登录。
            </p>
            <p className="fm-warn">
              执行后系统将启动 60 秒自动回滚保护，如未在倒计时内确认则自动恢复。
            </p>
          </div>
        ),
        okText: '确认删除并启动回滚保护',
        okType: 'danger',
        onOk: async () => {
          const res = await deleteFirewallRule(server.id, rule.id, {
            expected_hash: snapshot.ruleset_hash,
            high_risk_confirmed: true,
          })
          applyMutationResult(res)
          if (!res.pending_confirm) message.success('规则已删除')
        },
      })
      return
    }

    Modal.confirm({
      title: '确认删除此防火墙规则？',
      content: `将删除入站规则 · ${ACTION_LABELS[rule.action] || rule.action} · ${targetPort}`,
      okText: '删除',
      okType: 'danger',
      onOk: () =>
        runWithHighRiskRetry(
          'delete',
          (highRiskConfirmed) =>
            deleteFirewallRule(server.id, rule.id, {
              expected_hash: snapshot.ruleset_hash,
              high_risk_confirmed: highRiskConfirmed || undefined,
            }),
          '规则已删除',
        ),
    })
  }

  const handleConfirmTransaction = async () => {
    if (!pendingTx) return
    setTxBusy('confirm')
    try {
      const res = await confirmFirewallTransaction(server.id, { transaction_id: pendingTx.transactionId })
      setPendingTx(null)
      applyMutationResult(res)
      message.success('防火墙变更已确认并持久化')
    } catch (error) {
      handleMutationError(error)
    } finally {
      setTxBusy('')
    }
  }

  const handleRollbackTransaction = async () => {
    if (!pendingTx) return
    setTxBusy('rollback')
    try {
      const res = await rollbackFirewallTransaction(server.id, { transaction_id: pendingTx.transactionId })
      setPendingTx(null)
      applyMutationResult(res)
      message.info('已立即回滚防火墙变更')
    } catch (error) {
      handleMutationError(error)
    } finally {
      setTxBusy('')
    }
  }

  // ---- Render states ----
  if (!server.online) {
    return (
      <div className="sd-fw">
        <Alert
          type="warning"
          showIcon
          message="节点当前离线，无法获取或修改本机防火墙状态"
          description={
            server.firewall_state
              ? `上次记录状态：${formatFirewallBackendLabel(server.firewall_backend) || '防火墙'} (${server.firewall_state})`
              : '请待节点重新上线后再操作防火墙规则。'
          }
        />
      </div>
    )
  }

  if (loading && !data) {
    return (
      <div className="sd-fw">
        <div className="ui-card sd-fw-card flex items-center justify-center py-10">
          <Spin size="small" />
        </div>
      </div>
    )
  }

  if (loadError && !data) {
    return (
      <div className="sd-fw">
        <Alert
          type="error"
          showIcon
          message="读取防火墙状态失败"
          description={loadError}
          action={
            <Button size="small" icon={<RotateCw />} onClick={() => void loadFirewall()}>
              重试
            </Button>
          }
        />
      </div>
    )
  }

  if (data?.agent_unsupported) {
    return (
      <div className="sd-fw">
        <Alert
          type="warning"
          showIcon
          message="当前 Agent 版本不支持本机防火墙管理"
          description={
            data.message ||
            `节点 Agent (${server.agent_version || '未知版本'}) 暂未支持防火墙探测与规则下发，请先在右上角「维护 → 安装 / 升级 Agent」升级到最新版本。`
          }
          action={
            <Button size="small" icon={<RotateCw />} loading={loading} onClick={() => void loadFirewall()}>
              刷新
            </Button>
          }
        />
      </div>
    )
  }

  const installOptionKeys = ((summary?.install_options ?? []).filter(
    (item) => item !== 'iptables' && item !== 'none',
  ) as FirewallBackend[])
  const selectableInstallBackends: FirewallBackend[] =
    installOptionKeys.length > 0 ? installOptionKeys : ['ufw', 'nftables']

  const conflictEntries = Object.entries(snapshot?.conflict_rules || {})

  return (
    <div className="sd-fw">
      {/* Conflict state */}
      {summary?.state === 'conflict' && (
        <>
          <Alert
            type="error"
            showIcon
            message="检测到多个防火墙后端同时生效，已锁定所有写入操作"
            description={
              <div>
                <div>
                  冲突后端：
                  <span className="mono font-medium">
                    {(summary.conflict_backends || []).map((b) => formatFirewallBackendLabel(b) || b).join(' / ') || '多个防火墙引擎'}
                  </span>
                </div>
                {summary.conflict_reason && <div className="mt-1">{summary.conflict_reason}</div>}
                <div className="mt-1">
                  为避免规则互相覆盖导致断网或锁死，面板已禁止写入操作。请通过 SSH 登录服务器停用其中一个防火墙后点击右侧刷新。
                </div>
              </div>
            }
            action={
              <Button size="small" icon={<RotateCw />} loading={loading} onClick={() => void loadFirewall()}>
                刷新检测
              </Button>
            }
          />

          <div className="sd-fw-conflict-list">
            {conflictEntries.length > 0 ? (
              conflictEntries.map(([backendKey, backendRules]) => (
                <section key={backendKey} className="sd-fw-conflict-group">
                  <div className="sd-fw-conflict-head">
                    <span>{formatFirewallBackendLabel(backendKey) || backendKey} 只读规则快照</span>
                    <span className="ui-tag mono">{backendRules.length} 条</span>
                  </div>
                  <FirewallRuleTable
                    rules={backendRules}
                    emptyText="该后端暂无规则"
                    canEdit={false}
                    expandedRawIds={expandedRawIds}
                    onToggleRaw={toggleRaw}
                    ariaLabel={`${backendKey} 规则列表`}
                  />
                </section>
              ))
            ) : (
              <FirewallRuleTable
                rules={rules}
                emptyText="未获取到冲突规则详情"
                canEdit={false}
                expandedRawIds={expandedRawIds}
                onToggleRaw={toggleRaw}
                ariaLabel="冲突防火墙只读规则列表"
              />
            )}
          </div>
        </>
      )}

      {/* None state */}
      {summary?.state === 'none' && (
        <section className="ui-card sd-fw-card">
          <div className="sd-fw-head">
            <div className="sd-fw-head-main">
              <div className="sd-fw-title-row">
                <ShieldOff className="size-4 text-muted-foreground" />
                <h3 className="sd-fw-title">未检测到本机防火墙</h3>
                <span className="ui-tag">未安装 / 无活动规则</span>
              </div>
              <div className="sd-fw-facts">
                <span className="sd-fw-fact">
                  <span className="sd-fw-fact-label">推荐方案</span>
                  <span className="mono">
                    {formatFirewallBackendLabel(summary.recommended_install || selectableInstallBackends[0]) || 'UFW'}
                  </span>
                </span>
                <span className="sd-fw-fact">
                  <span className="sd-fw-fact-label">受保护 SSH 端口</span>
                  <span className="mono">
                    {(summary.protected_ssh_ports?.length ? summary.protected_ssh_ports : [22]).join(', ')}
                  </span>
                </span>
              </div>
            </div>
            <div className="sd-fw-actions">
              <Button icon={<RotateCw />} loading={loading} onClick={() => void loadFirewall()}>
                刷新
              </Button>
              <Button type="primary" icon={<Shield />} onClick={openInstallModal}>
                一键安装并安全启用
              </Button>
            </div>
          </div>
          {requiredPorts.length > 0 && (
            <div className="sd-fw-ports">
              {requiredPorts.map((item) => (
                <span key={portKey(item.port, item.protocol)} className="sd-fw-port-chip">
                  <span className="mono">{item.port}/{item.protocol.toUpperCase()}</span>
                  {item.tag && <small>{item.tag}</small>}
                </span>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Inactive state */}
      {summary?.state === 'inactive' && (
        <>
          <section className="ui-card sd-fw-card">
            <div className="sd-fw-head">
              <div className="sd-fw-head-main">
                <div className="sd-fw-title-row">
                  <ShieldAlert className="size-4 text-muted-foreground" />
                  <h3 className="sd-fw-title">
                    已安装 {formatFirewallBackendLabel(summary.backend) || '防火墙'}，当前未启用
                  </h3>
                  <span className="ui-tag">未启用</span>
                </div>
                <div className="sd-fw-facts">
                  <span className="sd-fw-fact">
                    <span className="sd-fw-fact-label">受保护 SSH 端口</span>
                    <span className="mono">
                      {(summary.protected_ssh_ports?.length ? summary.protected_ssh_ports : [22]).join(', ')}
                    </span>
                  </span>
                  <span className="sd-fw-fact">
                    <span className="sd-fw-fact-label">待放行服务端口</span>
                    <span className="mono">{requiredPorts.length} 个</span>
                  </span>
                </div>
              </div>
              <div className="sd-fw-actions">
                <Button icon={<RotateCw />} loading={loading} onClick={() => void loadFirewall()}>
                  刷新
                </Button>
                <Button type="primary" icon={<ShieldCheck />} onClick={openEnableModal}>
                  安全启用
                </Button>
              </div>
            </div>
          </section>

          <FirewallRuleTable
            rules={rules}
            emptyText="当前无已配置的防火墙规则"
            canEdit={false}
            expandedRawIds={expandedRawIds}
            onToggleRaw={toggleRaw}
            ariaLabel="未启用防火墙已有规则"
          />
        </>
      )}

      {/* Active state */}
      {summary?.state === 'active' && (
        <>
          <section className="ui-card sd-fw-card">
            <div className="sd-fw-head">
              <div className="sd-fw-head-main">
                <div className="sd-fw-title-row">
                  <ShieldCheck className="size-4" />
                  <h3 className="sd-fw-title">
                    {formatFirewallBackendLabel(summary.backend) || '本机防火墙'} · 已启用
                  </h3>
                  <span className="ui-tag">
                    {POLICY_LABELS[summary.default_inbound_policy || ''] ||
                      `默认入站：${summary.default_inbound_policy || '默认'}`}
                  </span>
                </div>
                <div className="sd-fw-facts">
                  <span className="sd-fw-fact">
                    <span className="sd-fw-fact-label">受保护 SSH 端口</span>
                    <span className="mono">
                      {(summary.protected_ssh_ports?.length ? summary.protected_ssh_ports : [22]).join(', ')}
                    </span>
                  </span>
                  <span className="sd-fw-fact">
                    <span className="sd-fw-fact-label">规则总数</span>
                    <span className="mono">{rules.length}</span>
                  </span>
                </div>
              </div>

              <div className="sd-fw-actions">
                <Button
                  icon={<RotateCw />}
                  loading={loading}
                  disabled={!!busyAction}
                  onClick={() => void loadFirewall()}
                >
                  刷新
                </Button>
                <Button
                  icon={<RefreshCw />}
                  loading={busyAction === 'sync'}
                  disabled={!canMutateRules || (!!busyAction && busyAction !== 'sync')}
                  onClick={() => void handleSyncPorts()}
                >
                  一键同步缺失端口
                </Button>
                <Button
                  icon={<Settings2 />}
                  disabled={!summary.can_manage || !!busyAction}
                  onClick={openSecurityModal}
                >
                  安全设置
                </Button>
                <Button
                  type="primary"
                  icon={<Plus />}
                  disabled={!canMutateRules || !!busyAction}
                  onClick={openCreateRuleModal}
                >
                  新增规则
                </Button>
              </div>
            </div>

            <div className="sd-fw-controls">
              <div className="sd-fw-control">
                <span className="sd-fw-control-label">托管模式</span>
                <Segmented<FirewallMode>
                  aria-label="防火墙托管模式"
                  value={firewallMode}
                  options={[
                    { label: '只读观察', value: 'observe' },
                    { label: '面板托管', value: 'managed' },
                  ]}
                  onChange={(nextMode) => {
                    if (nextMode !== firewallMode && busyAction !== 'settings') {
                      void handleSettingsChange(nextMode, nextMode === 'observe' ? false : firewallAutoSync)
                    }
                  }}
                />
              </div>

              <div className="sd-fw-control">
                <label htmlFor="sd-fw-auto-sync" className="sd-fw-control-label">
                  自动同步入站端口
                </label>
                <Switch
                  id="sd-fw-auto-sync"
                  size="small"
                  checked={firewallAutoSync}
                  disabled={!isManaged || busyAction === 'settings'}
                  aria-label="自动同步入站端口"
                  onChange={(checked) => void handleSettingsChange(firewallMode, checked)}
                />
                {!isManaged && <span className="sd-fw-hint">切换到「面板托管」后可开启写操作与自动同步</span>}
              </div>
            </div>
            <p className="sd-fw-hint mt-2 mb-0">
              仅接管入站端口放行/拒绝规则；系统基线、Docker、NAT 与出站/转发等其他规则保持原样不变。
            </p>
            {has1PanelSubchain && (
              <p className="sd-fw-hint mt-1 mb-0">
                检测到 1Panel 防火墙子链，通过本面板修改会立即在内核生效；若后续在 1Panel 中重载或重置防火墙，可能会按 1Panel 自身记录覆盖。
              </p>
            )}
          </section>

          {blockedDiagnostics.length > 0 && (
            <Alert
              type="warning"
              showIcon
              message={`检测到 ${blockedDiagnostics.length} 个业务端口未放行`}
              description={
                <div>
                  <div>以下节点入站或转发端口可能被当前入站策略拦截：</div>
                  <div className="sd-fw-ports">
                    {blockedDiagnostics.map((item) => (
                      <span key={portKey(item.port, item.protocol)} className="sd-fw-port-chip is-blocked">
                        <AlertTriangle className="size-3" />
                        <span className="mono">{item.port}/{item.protocol.toUpperCase()}</span>
                        {item.tag && <small>{item.tag}</small>}
                        {item.reason && <small>· {item.reason}</small>}
                      </span>
                    ))}
                  </div>
                </div>
              }
              action={
                <Button
                  size="small"
                  type="primary"
                  loading={busyAction === 'sync'}
                  disabled={!canMutateRules || !!busyAction}
                  onClick={() => void handleSyncPorts()}
                >
                  一键放行缺失端口
                </Button>
              }
            />
          )}

          {portDiagnostics.length > 0 && blockedDiagnostics.length === 0 && (
            <div className="sd-fw-ports">
              {portDiagnostics.map((item: FirewallPortDiagnostic) => (
                <span key={portKey(item.port, item.protocol)} className="sd-fw-port-chip is-allowed">
                  <span className="mono">{item.port}/{item.protocol.toUpperCase()}</span>
                  {item.tag && <small>{item.tag}</small>}
                  <small>{item.status === 'allowed' ? '已放行' : item.status}</small>
                </span>
              ))}
            </div>
          )}

          <div className="sd-fw-toolbar">
            <Pills
              label="规则来源筛选"
              active={originFilter}
              onChange={(key) => setOriginFilter(key as RuleOriginFilter)}
              items={[
                { key: 'all', label: '全部', count: originCounts.all },
                { key: 'panel', label: 'Panel 托管', count: originCounts.panel },
                { key: 'user', label: '已有端口规则', count: originCounts.user },
                ...(originCounts.system > 0
                  ? [{ key: 'system', label: '只读端口', count: originCounts.system }]
                  : []),
              ]}
            />
          </div>

          <FirewallRuleTable
            rules={filteredRules}
            emptyText="当前筛选下暂无防火墙规则"
            canEdit={canMutateRules}
            expandedRawIds={expandedRawIds}
            onToggleRaw={toggleRaw}
            onEdit={openEditRuleModal}
            onDelete={handleDeleteRule}
          />
        </>
      )}

      {/* Install Modal (state === 'none') */}
      <Modal
        className="fm-modal"
        title="安装并安全启用本机防火墙"
        open={installOpen}
        width={MODAL_MD}
        okText="安装并启用"
        confirmLoading={busyAction === 'install'}
        onCancel={() => setInstallOpen(false)}
        onOk={submitInstall}
      >
        <div className="sd-fw-modal-section">
          <div className="sd-fw-modal-label">
            <span>选择防火墙后端</span>
            <span className="sd-fw-hint">已根据系统环境自动匹配推荐方案</span>
          </div>
          <Segmented<FirewallBackend>
            aria-label="选择防火墙后端"
            value={installBackend}
            options={selectableInstallBackends.map((backend) => ({
              value: backend,
              label:
                backend === summary?.recommended_install
                  ? `${formatFirewallBackendLabel(backend) || backend} (推荐)`
                  : formatFirewallBackendLabel(backend) || backend,
            }))}
            onChange={(value) => setInstallBackend(value)}
          />
          {INSTALL_OPTION_META[installBackend] && (
            <p className="sd-fw-hint mt-2 mb-0">{INSTALL_OPTION_META[installBackend].hint}</p>
          )}
        </div>

        <ProtectedSSHBanner ports={summary?.protected_ssh_ports} />

        <RequiredPortsChecklist
          requiredPorts={requiredPorts}
          selectedKeys={installSelectedKeys}
          onChange={setInstallSelectedKeys}
          extraPortsText={installExtraPorts}
          onExtraPortsChange={(val) => {
            setInstallExtraPorts(val)
            if (installExtraError) setInstallExtraError('')
          }}
          extraError={installExtraError}
        />

        <p className="fm-warn mb-0">
          启用后将开启 60 秒自动回滚保护（Dead-man&apos;s Switch），确认管理连接正常后才会永久保留规则。
        </p>
      </Modal>

      {/* Enable Preview Modal (state === 'inactive') */}
      <Modal
        className="fm-modal"
        title={`安全启用 ${formatFirewallBackendLabel(summary?.backend) || '防火墙'}`}
        open={enableOpen}
        width={MODAL_MD}
        okText="预放行并安全启用"
        confirmLoading={busyAction === 'enable'}
        onCancel={() => setEnableOpen(false)}
        onOk={submitEnable}
      >
        <div className="sd-fw-modal-section">
          <p className="m-0 text-sm text-muted-foreground">
            启用防火墙前将预先放行以下 SSH 与业务端口，并设置默认入站拒绝策略，同时触发 60 秒自动回滚保护。
          </p>
        </div>

        <ProtectedSSHBanner ports={summary?.protected_ssh_ports} />

        <RequiredPortsChecklist
          requiredPorts={requiredPorts}
          selectedKeys={enableSelectedKeys}
          onChange={setEnableSelectedKeys}
          extraPortsText={enableExtraPorts}
          onExtraPortsChange={(val) => {
            setEnableExtraPorts(val)
            if (enableExtraError) setEnableExtraError('')
          }}
          extraError={enableExtraError}
        />
      </Modal>

      {/* Add / Edit Rule Modal */}
      <Modal
        className="fm-modal"
        title={editingRule ? '编辑入站端口规则' : '新增入站端口规则'}
        open={ruleModalOpen}
        width={MODAL_MD}
        okText={editingRule ? '保存规则' : '添加规则'}
        confirmLoading={busyAction === 'rule'}
        onCancel={() => setRuleModalOpen(false)}
        onOk={submitRuleForm}
      >
        <Form form={ruleForm} layout="vertical" className="fm-form">
          <div className="sd-fw-modal-section">
            <p className="m-0 text-xs text-muted-foreground">
              仅管理入站 (IN) 端口放行或拒绝规则，不影响出站、转发、Docker 或系统基线规则。
            </p>
          </div>
          <div className="fm-grid">
            <Form.Item name="action" label="动作" initialValue="allow">
              <Segmented<FirewallAction>
                aria-label="规则动作"
                options={[
                  { label: '放行', value: 'allow' },
                  { label: '拒绝', value: 'deny' },
                  { label: '拒收', value: 'reject' },
                ]}
              />
            </Form.Item>

            <Form.Item name="protocol" label="协议" initialValue="tcp">
              <Select
                aria-label="协议"
                options={[
                  { label: 'TCP', value: 'tcp' },
                  { label: 'UDP', value: 'udp' },
                ]}
              />
            </Form.Item>

            <Form.Item
              name="port"
              label="端口或范围"
              rules={[
                {
                  validator: async (_, val) => {
                    const err = validateRulePort(val)
                    if (err) throw new Error(err)
                  },
                },
              ]}
            >
              <Input
                className="mono"
                placeholder="如 443 或 10000:20000"
              />
            </Form.Item>

            <Form.Item
              name="source"
              label="来源 IP / CIDR"
              rules={[
                {
                  validator: async (_, val) => {
                    const err = validateSourceCIDR(val)
                    if (err) throw new Error(err)
                  },
                },
              ]}
            >
              <Input className="mono" placeholder="留空表示任意来源，如 203.0.113.0/24" />
            </Form.Item>

            <Form.Item name="family" label="IP 协议族" initialValue="">
              <Select
                aria-label="IP 协议族"
                options={[
                  { label: '自动 / 双栈', value: '' },
                  { label: 'IPv4', value: 'ipv4' },
                  { label: 'IPv6', value: 'ipv6' },
                ]}
              />
            </Form.Item>

            <Form.Item
              name="comment"
              label="备注"
              className="fm-full"
              rules={[
                {
                  validator: async (_, val) => {
                    if (val && /[\r\n]/.test(val)) throw new Error('备注不能包含换行符')
                  },
                },
              ]}
            >
              <Input maxLength={128} placeholder="可选备注，便于识别规则用途" />
            </Form.Item>
          </div>
        </Form>
      </Modal>

      {/* Security Settings Modal (default inbound policy / disable firewall) */}
      <Modal
        className="fm-modal"
        title="防火墙安全设置"
        open={securityOpen}
        width={MODAL_SM}
        okText={securityEnabled ? '应用策略' : '确认停用防火墙'}
        okButtonProps={{ danger: !securityEnabled || securityPolicy !== 'deny' }}
        confirmLoading={busyAction === 'state'}
        onCancel={() => setSecurityOpen(false)}
        onOk={submitSecuritySettings}
      >
        <div className="sd-fw-modal-section">
          <div className="sd-fw-modal-label">
            <label htmlFor="sd-fw-enable-switch">防火墙开关</label>
            <Switch
              id="sd-fw-enable-switch"
              checked={securityEnabled}
              onChange={setSecurityEnabled}
              aria-label="启用或停用防火墙"
            />
          </div>
          <p className="sd-fw-hint m-0">
            {securityEnabled
              ? '保持防火墙开启，可调整默认入站策略。'
              : '停用防火墙将暴露所有监听端口，操作后将进入 60 秒确认保护。'}
          </p>
        </div>

        {securityEnabled && (
          <div className="sd-fw-modal-section">
            <div className="sd-fw-modal-label">
              <span>默认入站策略</span>
            </div>
            <Select
              aria-label="默认入站策略"
              value={securityPolicy}
              onChange={(val) => setSecurityPolicy(val)}
              options={[
                { label: '默认拒绝 (deny) · 推荐', value: 'deny' },
                { label: '默认拒收 (reject)', value: 'reject' },
                { label: '默认放行 (allow)', value: 'allow' },
              ]}
            />
            <p className="fm-warn mt-2 mb-0">
              修改默认策略或停用防火墙均属于高危操作，执行后将启动 60 秒自动回滚保护。
            </p>
          </div>
        )}
      </Modal>

      {/* 60-second Dead-man's Switch Confirmation Modal */}
      <Modal
        className="fm-modal"
        title="确认防火墙变更（自动回滚倒计时）"
        open={!!pendingTx}
        width={MODAL_SM}
        maskClosable={false}
        closable={false}
        keyboard={false}
        footer={
          <>
            <Button
              danger
              loading={txBusy === 'rollback'}
              disabled={txBusy === 'confirm'}
              onClick={() => void handleRollbackTransaction()}
            >
              立即回滚
            </Button>
            <Button
              type="primary"
              loading={txBusy === 'confirm'}
              disabled={txBusy === 'rollback'}
              onClick={() => void handleConfirmTransaction()}
            >
              确认保留
            </Button>
          </>
        }
      >
        {pendingTx && (
          <div>
            <div className="sd-fw-countdown">
              <span className="sd-fw-countdown-num" data-testid="fw-rollback-countdown">
                {countdownSeconds}s
              </span>
              <span className="sd-fw-countdown-label">后未确认将自动回滚至变更前快照</span>
            </div>
            <p className="m-0 text-sm text-muted-foreground">
              新的防火墙规则已临时生效。请确认当前面板与 SSH 连接仍可正常访问，然后点击「确认保留」以持久化规则。
            </p>
            <div className="mt-2 text-xs text-muted-foreground">
              事务 ID：<span className="mono">{pendingTx.transactionId}</span>
            </div>
            {pendingTx.warnings.length > 0 && (
              <ul className="sd-fw-warnings">
                {pendingTx.warnings.map((warn, index) => (
                  <li key={index}>{warn}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </Modal>
    </div>
  )
}
