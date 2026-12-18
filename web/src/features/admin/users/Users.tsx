import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Table } from '../../../ui'
import type { ColumnsType } from '../../../ui'
import { ChevronRight } from 'lucide-react'
import { errMsg, listUsers } from '../../../api'
import type { User } from '../../../types'
import { formatBytes, relativeTime } from '../../../util'
import { RequestState } from '../../../components/RequestState'
import '../../../styles/users.css'

export default function Users() {
  const navigate = useNavigate()
  const [users, setUsers] = useState<User[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const userLoadRef = useRef<{ generation: number; controller: AbortController | null }>({ generation: 0, controller: null })
  const load = () => {
    userLoadRef.current.controller?.abort()
    const controller = new AbortController()
    const generation = ++userLoadRef.current.generation
    userLoadRef.current.controller = controller
    setLoading(true)
    setLoadError(null)
    listUsers(controller.signal)
      .then((next) => {
        if (generation === userLoadRef.current.generation) setUsers(next)
      })
      .catch((e) => {
        if (generation === userLoadRef.current.generation && !controller.signal.aborted) setLoadError(errMsg(e))
      })
      .finally(() => {
        if (generation === userLoadRef.current.generation) {
          userLoadRef.current.controller = null
          setLoading(false)
        }
      })
  }
  useEffect(() => {
    load()
    return () => {
      userLoadRef.current.generation++
      userLoadRef.current.controller?.abort()
    }
  }, [])

  const lastActive = (u: User) => {
    const login = u.last_login_at ? new Date(u.last_login_at).getTime() : 0
    const sub = u.last_sub_at ? new Date(u.last_sub_at).getTime() : 0
    if (!login && !sub) return null
    return sub >= login
      ? { at: u.last_sub_at!, what: `更新订阅${u.last_sub_client ? ` · ${u.last_sub_client}` : ''}`, ip: u.last_sub_ip }
      : { at: u.last_login_at!, what: '登录面板', ip: u.last_login_ip }
  }


  const columns: ColumnsType<User> = [
    {
      title: '用户',
      key: 'email',
      render: (_, u) => (
        <span className="um-user">
          <Link className="um-user-name um-user-link" to={`/admin/users/${u.id}`} aria-label={`管理 ${u.email}`} onClick={(event) => event.stopPropagation()}>{u.email}</Link>
          {u.role === 'admin' ? <span className="ui-tag">管理员</span> : null}
        </span>
      ),
    },
    {
      title: '节点',
      key: 'nodes',
      responsive: ['sm'],
      render: (_, u) => {
        // Panel nodes by server, external nodes by group; no per-node detail.
        const chips = [
          ...(u.server_names ?? []).map((name) => ({ key: `s-${name}`, label: name, external: false })),
          ...(u.external_groups ?? []).map((group) => ({ key: `g-${group}`, label: group, external: true })),
        ]
        if (!chips.length) return <span className="faint">未分配</span>
        const shown = chips.slice(0, 3)
        return (
          <span className="um-chips" title={chips.map((c) => c.label).join('、')}>
            {shown.map((c) => <span key={c.key} className={`ui-tag${c.external ? ' um-chip-ext' : ''}`}>{c.label}</span>)}
            {chips.length > shown.length && <span className="faint">+{chips.length - shown.length}</span>}
          </span>
        )
      },
    },
    {
      title: '近 30 天',
      key: 'traffic',
      width: 120,
      responsive: ['md'],
      render: (_, u) => (u.traffic_upload_30d ?? 0) + (u.traffic_download_30d ?? 0) > 0 ? (
        <span className="mono um-stack">
          <span>↓ {formatBytes(u.traffic_download_30d ?? 0)}</span>
          <small>↑ {formatBytes(u.traffic_upload_30d ?? 0)}</small>
        </span>
      ) : <span className="faint">—</span>,
    },
    {
      title: '最近活动',
      key: 'active',
      width: 150,
      responsive: ['lg'],
      render: (_, u) => {
        const active = lastActive(u)
        if (!active) return <span className="faint">—</span>
        return (
          <span className="um-stack" title={`${new Date(active.at).toLocaleString('zh-CN')}${active.ip ? ` · ${active.ip}` : ''}`}>
            <span>{relativeTime(active.at)}</span>
            <small>{active.what}</small>
          </span>
        )
      },
    },
    {
      title: <span className="sr-only">查看详情</span>,
      key: 'actions',
      width: 44,
      align: 'right',
      render: () => <ChevronRight className="um-row-chevron" aria-hidden="true" />,
    },
  ]

  return (
    <>
      <RequestState loading={loading} error={loadError} hasData={users.length > 0} empty={!loading && !loadError && users.length === 0} emptyDescription="暂无用户" onRetry={load}>
        <Table<User>
          rowKey="id"
          className="um-table"
          rowClassName="um-clickable-row"
          onRow={(user) => ({ onClick: (event) => {
            if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || window.getSelection()?.toString()) return
            navigate(`/admin/users/${user.id}`)
          } })}
          dataSource={users}
          columns={columns}
          scroll={{ x: 'max-content' }}
        />
      </RequestState>
    </>
  )
}
