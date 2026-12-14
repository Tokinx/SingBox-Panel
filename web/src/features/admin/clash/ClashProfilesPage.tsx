import { useCallback, useEffect, useState } from 'react'
import { Copy, Pencil, Plus, Trash2 } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import {
  createClashProfile,
  deleteClashProfile,
  errMsg,
  listClashProfiles,
} from '../../../api'
import { RequestState } from '../../../components/RequestState'
import type { ClashProfile } from '../../../types'
import { Button, Modal, message } from '../../../ui'
import { PageHeader } from '../../../ui/Page'
import '../../../styles/clash.css'

const GROUP_MODE_LABEL: Record<string, string> = {
  off: '不生成国家组',
  select: '国家手动选择',
  'url-test': '国家自动测速',
}

export default function ClashProfilesPage() {
  const navigate = useNavigate()
  const [profiles, setProfiles] = useState<ClashProfile[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const [busyId, setBusyId] = useState<number | null>(null)

  const load = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    listClashProfiles(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setProfiles(res.profiles ?? [])
        }
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setError(errMsg(cause))
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [reloadKey])

  const duplicateProfile = async (profile: ClashProfile) => {
    if (busyId !== null) return
    setBusyId(profile.id)
    try {
      const created = await createClashProfile({
        name: `${profile.name}（副本）`,
        remark: profile.remark,
        template_yaml: profile.template_yaml,
        options: profile.options,
        routing: profile.routing,
        override_yaml: profile.override_yaml,
      })
      message.success('已复制配置')
      navigate(`/admin/clash-configs/${created.id}`)
    } catch (cause) {
      message.error(errMsg(cause))
    } finally {
      setBusyId(null)
    }
  }

  const removeProfile = (profile: ClashProfile) => {
    Modal.confirm({
      title: '删除配置',
      content: `确认删除「${profile.name}」？已使用该配置参数（config=${profile.id}）的 ClashMeta 订阅链接将自动回退为仅导出节点。`,
      okText: '删除',
      okType: 'danger',
      onOk: async () => {
        await deleteClashProfile(profile.id)
        message.success('配置已删除')
        load()
      },
    })
  }

  return (
    <div className="um-page">
      <PageHeader
        title="配置"
        actions={
          <Button
            type="primary"
            icon={<Plus />}
            onClick={() => navigate('/admin/clash-configs/new')}
          >
            新建配置
          </Button>
        }
      />

      <RequestState loading={loading} error={error} hasData onRetry={load}>
        <section className="clash-card">
          <header className="clash-card-head">
            <div className="clash-card-title">
              <h3>Clash.Meta 配置列表</h3>
              <span className="clash-card-count">{profiles.length}</span>
            </div>
          </header>
          <div className="clash-card-body clash-card-body-flush">
            {profiles.length === 0 ? (
              <div className="clash-row-empty">
                暂无配置；未选择配置时，ClashMeta 订阅仅导出节点列表。点击右上角「新建配置」创建模板与订阅规则。
              </div>
            ) : (
              <div className="clash-tpl-list">
                {profiles.map((profile) => {
                  const providerCount = profile.routing.rule_providers.filter((item) => item.enabled).length
                  const ruleCount = profile.routing.rules.filter((item) => item.enabled).length
                  const hasOverride = profile.override_yaml.trim().length > 0
                  return (
                    <div className="clash-tpl-item" key={profile.id}>
                      <div className="clash-tpl-main">
                        <div className="clash-tpl-name-row">
                          <span className="clash-tpl-name">{profile.name}</span>
                          <span className="ui-tag">
                            {profile.options.node_list ? '仅节点' : '完整配置'}
                          </span>
                          {!profile.options.node_list && (
                            <span className="ui-tag">
                              {GROUP_MODE_LABEL[profile.options.country_group_mode] ?? '国家手动选择'}
                            </span>
                          )}
                          {profile.options.auto_flag && <span className="ui-tag">自动国旗</span>}
                          {profile.options.ipv4_prefer && <span className="ui-tag">IPv4 优先</span>}
                        </div>
                        <div className="clash-tpl-meta">
                          {profile.remark && <span>{profile.remark}</span>}
                          <span>ID #{profile.id}</span>
                          <span>Rule Providers {providerCount}</span>
                          <span>自定义规则 {ruleCount}</span>
                          {hasOverride && <span>含 YAML 覆写</span>}
                        </div>
                      </div>
                      <div className="clash-tpl-actions">
                        <Button
                          size="small"
                          icon={<Copy />}
                          loading={busyId === profile.id}
                          onClick={() => void duplicateProfile(profile)}
                        >
                          复制
                        </Button>
                        <Button
                          size="small"
                          icon={<Pencil />}
                          onClick={() => navigate(`/admin/clash-configs/${profile.id}`)}
                        >
                          编辑
                        </Button>
                        <Button
                          size="small"
                          type="text"
                          icon={<Trash2 />}
                          aria-label={`删除 ${profile.name}`}
                          onClick={() => removeProfile(profile)}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </section>
      </RequestState>
    </div>
  )
}
