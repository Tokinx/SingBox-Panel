import { useCallback, useEffect, useRef, useState } from 'react'
import { Eye, Save } from 'lucide-react'
import {
  errMsg,
  getUserClashConfig,
  listClashTemplates,
  previewClashConfig,
  updateUserClashConfig,
} from '../../../api'
import { RequestState } from '../../../components/RequestState'
import type {
  ClashConfig,
  ClashPreviewResponse,
  ClashTemplatesResponse,
} from '../../../types'
import { Button, Segmented, message } from '../../../ui'
import { ClashConfigEditor } from './ClashConfigEditor'
import { ClashPreviewModal } from './ClashPreviewModal'
import { createDefaultClashConfig, normalizeClashConfig } from './clashConfigDefaults'
import '../../../styles/clash.css'

export function UserClashConfigSection({
  userId,
  userEmail,
}: {
  userId: number
  userEmail: string
}) {
  const [mode, setMode] = useState<'inherit' | 'custom'>('inherit')
  const [config, setConfig] = useState<ClashConfig>(() => createDefaultClashConfig())
  const [savedState, setSavedState] = useState<{ mode: 'inherit' | 'custom'; config: ClashConfig }>({
    mode: 'inherit',
    config: createDefaultClashConfig(),
  })
  const [templates, setTemplates] = useState<ClashTemplatesResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const [previewOpen, setPreviewOpen] = useState(false)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [previewResult, setPreviewResult] = useState<ClashPreviewResponse | null>(null)
  const previewAbort = useRef<AbortController | null>(null)

  const load = useCallback(() => {
    const controller = new AbortController()
    setLoading(true)
    setError(null)
    Promise.all([
      getUserClashConfig(userId, controller.signal),
      listClashTemplates(controller.signal).catch(() => null),
    ])
      .then(([res, tplRes]) => {
        if (controller.signal.aborted) return
        const nextMode = res.mode === 'custom' ? 'custom' : 'inherit'
        const nextConfig = normalizeClashConfig(res.config)
        setMode(nextMode)
        setConfig(nextConfig)
        setSavedState({ mode: nextMode, config: nextConfig })
        if (tplRes) setTemplates(tplRes)
        setLoaded(true)
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setError(errMsg(cause))
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [userId])

  useEffect(() => {
    const abort = load()
    return () => {
      abort()
      previewAbort.current?.abort()
    }
  }, [load])

  const isDirty =
    mode !== savedState.mode ||
    (mode === 'custom' && JSON.stringify(config) !== JSON.stringify(savedState.config))

  const handleSave = async () => {
    if (saving || !loaded) return
    setSaving(true)
    try {
      const updated = await updateUserClashConfig(userId, { mode, config })
      const nextMode = updated.mode === 'custom' ? 'custom' : 'inherit'
      const nextConfig = normalizeClashConfig(updated.config)
      setMode(nextMode)
      setConfig(nextConfig)
      setSavedState({ mode: nextMode, config: nextConfig })
      message.success('Clash 配置已保存')
    } catch (cause) {
      message.error(errMsg(cause))
    } finally {
      setSaving(false)
    }
  }

  const runPreview = async () => {
    previewAbort.current?.abort()
    const controller = new AbortController()
    previewAbort.current = controller
    setPreviewOpen(true)
    setPreviewLoading(true)
    setPreviewError(null)
    setPreviewResult(null)
    try {
      const res = await previewClashConfig(
        {
          user_id: userId,
          config: { mode, config },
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
    <RequestState loading={loading} error={error} hasData={loaded} onRetry={load}>
      <div className="clash-user-head">
        <Segmented<'inherit' | 'custom'>
          aria-label="Clash 配置模式"
          value={mode}
          onChange={(next) => {
            if (!saving) setMode(next)
          }}
          options={[
            { label: '跟随全局默认', value: 'inherit', disabled: saving },
            { label: '自定义配置', value: 'custom', disabled: saving },
          ]}
        />
      </div>

      {mode === 'inherit' ? (
        <div className="clash-inherit-box">
          当前用户跟随全局默认 Clash 订阅配置，可在「模板 → 默认订阅配置」中统一修改，或点击下方「预览配置」查看当前实际渲染结果。
        </div>
      ) : (
        <ClashConfigEditor
          value={config}
          onChange={setConfig}
          templates={templates}
          disabled={saving}
        />
      )}

      <div className="clash-bar-footer">
        <span className={isDirty ? 'clash-mode-note' : 'muted'} role="status">
          {isDirty ? 'Clash 配置有未保存更改' : 'Clash 配置已同步'}
        </span>
        <div className="clash-bar-actions">
          <Button icon={<Eye />} onClick={() => void runPreview()}>
            预览配置
          </Button>
          <Button
            type="primary"
            icon={<Save />}
            loading={saving}
            disabled={!isDirty}
            onClick={() => void handleSave()}
          >
            保存配置
          </Button>
        </div>
      </div>

      <ClashPreviewModal
        open={previewOpen}
        onCancel={() => {
          previewAbort.current?.abort()
          setPreviewOpen(false)
        }}
        loading={previewLoading}
        error={previewError}
        result={previewResult}
        title={`${userEmail} · Clash 配置预览`}
        filename={`${userEmail}-clash.yaml`}
        onRetry={() => void runPreview()}
      />
    </RequestState>
  )
}
