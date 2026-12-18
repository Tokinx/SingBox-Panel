import { useCallback, useEffect, useRef, useState } from 'react'
import { ArrowLeft, Eye, Save } from 'lucide-react'
import {
  Link,
  useBeforeUnload,
  useBlocker,
  useNavigate,
  useParams,
} from 'react-router-dom'
import {
  createClashProfile,
  errMsg,
  getClashProfile,
  listClashProfiles,
  listUserOptions,
  previewClashConfig,
  updateClashProfile,
} from '../../../api'
import { RequestState } from '../../../components/RequestState'
import type {
  ClashPreviewResponse,
  ClashProfileInput,
  User,
} from '../../../types'
import { Button, Input, Modal, Select, message } from '../../../ui'
import { MODAL_SM } from '../../../ui/modal'
import { PageHeader } from '../../../ui/Page'
import { ClashConfigEditor } from './ClashConfigEditor'
import { ClashPreviewModal } from './ClashPreviewModal'
import {
  createDefaultClashProfileInput,
  normalizeClashProfileInput,
} from './clashConfigDefaults'
import '../../../styles/clash.css'

export default function ClashProfileDetailPage() {
  const { id } = useParams()
  const isNew = !id
  const parsedId = id ? Number(id) : 0
  const invalidId = !isNew && (!/^\d+$/.test(id ?? '') || !Number.isSafeInteger(parsedId) || parsedId <= 0)

  const navigate = useNavigate()
  const [profile, setProfile] = useState<ClashProfileInput>(() => createDefaultClashProfileInput())
  const [savedSnapshot, setSavedSnapshot] = useState<string>('')
  const [defaultTemplateYaml, setDefaultTemplateYaml] = useState('')
  const [users, setUsers] = useState<Pick<User, 'id' | 'email'>[]>([])
  const [previewUserId, setPreviewUserId] = useState<number>(0)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [reloadKey, setReloadKey] = useState(0)
  const [saving, setSaving] = useState(false)

  const [previewOpen, setPreviewOpen] = useState(false)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [previewResult, setPreviewResult] = useState<ClashPreviewResponse | null>(null)
  const previewAbort = useRef<AbortController | null>(null)

  const reload = useCallback(() => setReloadKey((k) => k + 1), [])

  useEffect(() => {
    if (invalidId) return
    const controller = new AbortController()
    setLoading(true)
    setError(null)

    const loadProfile = isNew
      ? listClashProfiles(controller.signal).then((res) => {
          const initial = createDefaultClashProfileInput(res.default_template_yaml)
          return {
            profile: initial,
            defaultTpl: res.default_template_yaml,
          }
        })
      : Promise.all([
          getClashProfile(parsedId, controller.signal),
          listClashProfiles(controller.signal).catch(() => null),
        ]).then(([row, listRes]) => {
          const fallbackTpl = listRes?.default_template_yaml ?? ''
          return {
            profile: normalizeClashProfileInput(row, fallbackTpl),
            defaultTpl: fallbackTpl,
          }
        })

    Promise.all([
      loadProfile,
      listUserOptions(controller.signal).catch(() => [] as Pick<User, 'id' | 'email'>[]),
    ])
      .then(([{ profile: loadedProfile, defaultTpl }, userList]) => {
        if (controller.signal.aborted) return
        setDefaultTemplateYaml(defaultTpl)
        setProfile(loadedProfile)
        setSavedSnapshot(JSON.stringify(loadedProfile))
        setUsers(userList)
        setPreviewUserId((prev) =>
          prev && userList.some((u) => u.id === prev) ? prev : userList[0]?.id ?? 0,
        )
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setError(errMsg(cause))
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })

    return () => {
      controller.abort()
      previewAbort.current?.abort()
    }
  }, [invalidId, isNew, parsedId, reloadKey])

  const isDirty = !loading && !error && JSON.stringify(profile) !== savedSnapshot
  const blocker = useBlocker(isDirty || saving)
  useBeforeUnload(
    useCallback(
      (event) => {
        if (!isDirty && !saving) return
        event.preventDefault()
        event.returnValue = ''
      },
      [isDirty, saving],
    ),
  )

  if (invalidId) {
    return (
      <div className="um-page">
        <Link to="/admin/clash-configs" className="um-back">
          <ArrowLeft /> 返回配置
        </Link>
        <p role="alert">配置不存在</p>
      </div>
    )
  }

  const handleSave = async () => {
    if (saving) return
    const trimmedName = profile.name.trim()
    if (!trimmedName) {
      message.error('请填写配置名称')
      return
    }
    if (!profile.template_yaml.trim()) {
      message.error('模板 YAML 不能为空')
      return
    }
    setSaving(true)
    try {
      const payload: ClashProfileInput = {
        ...profile,
        name: trimmedName,
        remark: profile.remark.trim(),
      }
      if (isNew) {
        const created = await createClashProfile(payload)
        const normalized = normalizeClashProfileInput(created, defaultTemplateYaml)
        setProfile(normalized)
        setSavedSnapshot(JSON.stringify(normalized))
        message.success('配置已创建')
        navigate(`/admin/clash-configs/${created.id}`, { replace: true })
      } else {
        const updated = await updateClashProfile(parsedId, payload)
        const normalized = normalizeClashProfileInput(updated, defaultTemplateYaml)
        setProfile(normalized)
        setSavedSnapshot(JSON.stringify(normalized))
        message.success('配置已保存')
      }
    } catch (cause) {
      message.error(errMsg(cause))
    } finally {
      setSaving(false)
    }
  }

  const runPreview = async () => {
    if (!previewUserId) {
      message.warning('请先选择一个用户用于预览')
      return
    }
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
          user_id: previewUserId,
          profile,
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

  const title = isNew ? '新建配置' : `编辑配置：${profile.name || `#${parsedId}`}`

  return (
    <div className="um-page">
      <Link to="/admin/clash-configs" className="um-back">
        <ArrowLeft /> 返回配置
      </Link>
      <PageHeader title={title} />

      <RequestState loading={loading} error={error} hasData={!loading && !error} onRetry={reload}>
        <div className="clash-editor">
          <section className="clash-card">
            <header className="clash-card-head">
              <div className="clash-card-title">
                <h3>基本信息</h3>
              </div>
            </header>
            <div className="clash-card-body">
              <div className="clash-meta-grid">
                <div className="clash-field">
                  <label className="clash-field-label" htmlFor="clash-profile-name">
                    配置名称
                  </label>
                  <Input
                    id="clash-profile-name"
                    aria-label="配置名称"
                    placeholder="如：主力分流"
                    maxLength={128}
                    disabled={saving}
                    value={profile.name}
                    onChange={(event) => setProfile({ ...profile, name: event.target.value })}
                  />
                </div>
                <div className="clash-field">
                  <label className="clash-field-label" htmlFor="clash-profile-remark">
                    备注（可选）
                  </label>
                  <Input
                    id="clash-profile-remark"
                    aria-label="配置备注"
                    placeholder="简短说明用途"
                    maxLength={255}
                    disabled={saving}
                    value={profile.remark}
                    onChange={(event) => setProfile({ ...profile, remark: event.target.value })}
                  />
                </div>
              </div>
            </div>
          </section>

          <ClashConfigEditor
            value={profile}
            onChange={setProfile}
            defaultTemplateYaml={defaultTemplateYaml}
            disabled={saving}
          />
        </div>

        <div className="clash-bar-footer">
          <div className="clash-bar-preview-user">
            <span className="clash-field-label">预览用户</span>
            <Select
              showSearch
              aria-label="预览用户"
              value={previewUserId || undefined}
              placeholder={users.length ? '选择用户' : '暂无可用用户'}
              disabled={users.length === 0}
              options={users.map((user) => ({
                value: user.id,
                label: user.email,
              }))}
              onChange={(userId: number) => setPreviewUserId(userId)}
            />
          </div>
          <div className="clash-bar-actions">
            <Button
              icon={<Eye />}
              disabled={!previewUserId}
              onClick={() => void runPreview()}
            >
              预览配置
            </Button>
            <Button
              type="primary"
              icon={<Save />}
              loading={saving}
              disabled={!isNew && !isDirty}
              onClick={() => void handleSave()}
            >
              {isNew ? '创建配置' : '保存配置'}
            </Button>
          </div>
        </div>
      </RequestState>

      <ClashPreviewModal
        open={previewOpen}
        onCancel={() => {
          previewAbort.current?.abort()
          setPreviewOpen(false)
        }}
        loading={previewLoading}
        error={previewError}
        result={previewResult}
        title={`${profile.name.trim() || '新配置'} · 预览`}
        onRetry={() => void runPreview()}
      />

      <Modal
        open={blocker.state === 'blocked'}
        title={saving ? '正在保存配置' : '放弃未保存的更改？'}
        width={MODAL_SM}
        onCancel={() => blocker.state === 'blocked' && blocker.reset()}
        footer={
          <>
            <Button onClick={() => blocker.state === 'blocked' && blocker.reset()}>
              继续编辑
            </Button>
            <Button
              danger
              disabled={saving}
              onClick={() => blocker.state === 'blocked' && blocker.proceed()}
            >
              放弃并离开
            </Button>
          </>
        }
      >
        {saving ? '请等待保存完成后再离开，避免丢失操作结果。' : '离开会丢弃当前尚未保存的配置修改。'}
      </Modal>
    </div>
  )
}
