import { useEffect, useRef, useState } from 'react'
import { Copy, Eye } from 'lucide-react'
import { errMsg, listClashProfiles, previewClashConfig } from '../../api'
import type { ClashPreviewResponse, ClashProfile } from '../../types'
import { Button, Modal, Typography, message } from '../../ui'
import { MODAL_SM } from '../../ui/modal'
import { copyToClipboard } from '../../util'
import { ClashPreviewModal } from '../admin/clash/ClashPreviewModal'
import '../../styles/settings-user.css'
import '../../styles/clash.css'

const CLIENTS = [
  { kind: 'surge', label: 'Surge', logo: 'surge.png', target: 'surge' },
  { kind: 'clashmeta', label: 'ClashMeta', logo: 'clashmeta.png', target: 'clash' },
  { kind: 'shadowrocket', label: 'Shadowrocket', logo: 'shadowrocket.png', target: 'shadowrocket' },
] as const

export function SubscriptionLinks({
  url,
  userId,
  userEmail,
  pending = false,
}: {
  url: string
  userId?: number
  userEmail?: string
  pending?: boolean
}) {
  const [profiles, setProfiles] = useState<ClashProfile[] | null>(null)
  const [loadingProfiles, setLoadingProfiles] = useState(false)
  const [pickerOpen, setPickerOpen] = useState(false)

  const [previewOpen, setPreviewOpen] = useState(false)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [previewResult, setPreviewResult] = useState<ClashPreviewResponse | null>(null)
  const [previewTitle, setPreviewTitle] = useState('Clash 配置预览')
  const previewAbort = useRef<AbortController | null>(null)

  useEffect(() => {
    if (!url) return
    const controller = new AbortController()
    listClashProfiles(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setProfiles(res.profiles ?? [])
      })
      .catch(() => {
        // Keep null so clicking ClashMeta can retry or degrade cleanly.
      })
    return () => {
      controller.abort()
      previewAbort.current?.abort()
    }
  }, [url])

  const copyLink = async (link: string, label: string) => {
    try {
      await copyToClipboard(link)
      message.success(`已复制 ${label} 订阅链接${pending ? '，请保存节点更改后再更新订阅' : ''}`)
    } catch {
      Modal.info({
        title: `${label} 订阅链接`,
        width: 640,
        content: (
          <Typography.Paragraph
            copyable
            code
            style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
          >
            {link}
          </Typography.Paragraph>
        ),
      })
    }
  }

  const handleClientClick = async (client: typeof CLIENTS[number]) => {
    if (client.kind !== 'clashmeta') {
      await copyLink(`${url}?target=${client.target}`, client.label)
      return
    }

    let available = profiles
    if (available === null) {
      setLoadingProfiles(true)
      try {
        const res = await listClashProfiles()
        available = res.profiles ?? []
        setProfiles(available)
      } catch {
        available = []
      } finally {
        setLoadingProfiles(false)
      }
    }

    if (available.length === 0) {
      await copyLink(`${url}?target=clash`, 'ClashMeta（仅节点）')
      return
    }
    setPickerOpen(true)
  }

  const openPreview = async (profileId?: number, label?: string) => {
    if (!userId) return
    previewAbort.current?.abort()
    const controller = new AbortController()
    previewAbort.current = controller
    const titlePrefix = userEmail ? `${userEmail} · ` : ''
    setPreviewTitle(`${titlePrefix}${label || '仅导出节点'}`)
    setPreviewOpen(true)
    setPreviewLoading(true)
    setPreviewError(null)
    setPreviewResult(null)
    try {
      const res = await previewClashConfig(
        {
          user_id: userId,
          ...(profileId ? { profile_id: profileId } : {}),
        },
        controller.signal,
      )
      if (!controller.signal.aborted) setPreviewResult(res)
    } catch (cause) {
      if (!controller.signal.aborted) setPreviewError(errMsg(cause))
    } finally {
      if (!controller.signal.aborted) setPreviewLoading(false)
    }
  }

  return (
    <>
      <div className="sub-clients">
        {CLIENTS.map((client) => (
          <button
            key={client.kind}
            type="button"
            className="sub-client"
            disabled={!url || (client.kind === 'clashmeta' && loadingProfiles)}
            onClick={() => void handleClientClick(client)}
            aria-label={`复制 ${client.label} 订阅链接`}
          >
            <span className="sub-client-logo" aria-hidden="true">
              <img
                src={`/logos/${client.logo}?v=20260906-2`}
                alt=""
                width={28}
                height={28}
                draggable={false}
              />
            </span>
            <span className="sub-client-name">{client.label}</span>
            <span className="sub-client-copy">
              <Copy /> 复制
            </span>
          </button>
        ))}
      </div>

      <Modal
        open={pickerOpen}
        title="选择 ClashMeta 配置"
        width={MODAL_SM}
        onCancel={() => setPickerOpen(false)}
        footer={null}
      >
        <div className="clash-copy-list">
          {(profiles ?? []).map((profile) => (
            <div className="clash-copy-row" key={profile.id}>
              <button
                type="button"
                className="clash-copy-pick"
                onClick={() => {
                  setPickerOpen(false)
                  void copyLink(
                    `${url}?target=clash&config=${profile.id}`,
                    `ClashMeta（${profile.name}）`,
                  )
                }}
              >
                <span className="clash-copy-main">
                  <strong>{profile.name}</strong>
                  <small>
                    {profile.remark ||
                      (profile.options.node_list ? '仅节点列表' : '完整配置')}
                  </small>
                </span>
                <span className="clash-copy-action">
                  <Copy /> 复制
                </span>
              </button>
              {userId && (
                <Button
                  type="text"
                  size="small"
                  icon={<Eye />}
                  aria-label={`预览 ${profile.name}`}
                  title="预览"
                  onClick={() => void openPreview(profile.id, profile.name)}
                />
              )}
            </div>
          ))}

          <div className="clash-copy-row">
            <button
              type="button"
              className="clash-copy-pick"
              onClick={() => {
                setPickerOpen(false)
                void copyLink(`${url}?target=clash`, 'ClashMeta（仅节点）')
              }}
            >
              <span className="clash-copy-main">
                <strong>仅导出节点</strong>
                <small>只输出 proxies 节点列表，不应用模板与规则</small>
              </span>
              <span className="clash-copy-action">
                <Copy /> 复制
              </span>
            </button>
            {userId && (
              <Button
                type="text"
                size="small"
                icon={<Eye />}
                aria-label="预览 仅导出节点"
                title="预览"
                onClick={() => void openPreview(undefined, '仅导出节点')}
              />
            )}
          </div>
        </div>
      </Modal>

      <ClashPreviewModal
        open={previewOpen}
        onCancel={() => {
          previewAbort.current?.abort()
          setPreviewOpen(false)
        }}
        loading={previewLoading}
        error={previewError}
        result={previewResult}
        title={previewTitle}
      />
    </>
  )
}
