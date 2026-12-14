import { useCallback, useEffect, useRef, useState } from 'react'
import { Copy, Eye, Pencil, Plus, RotateCcw, Save, Trash2 } from 'lucide-react'
import {
  createClashTemplate,
  deleteClashTemplate,
  errMsg,
  getClashDefaultConfig,
  listClashTemplates,
  listUsers,
  previewClashConfig,
  resetClashTemplate,
  updateClashDefaultConfig,
  updateClashTemplate,
} from '../../../api'
import { RequestState } from '../../../components/RequestState'
import type {
  ClashBuiltinTemplate,
  ClashConfig,
  ClashCustomTemplate,
  ClashPreviewResponse,
  ClashTemplatesResponse,
  User,
} from '../../../types'
import { Alert, Button, Form, Input, Modal, Select, message } from '../../../ui'
import { MODAL_LG } from '../../../ui/modal'
import { PageHeader, Pills, Section } from '../../../ui/Page'
import { ClashConfigEditor } from './ClashConfigEditor'
import { ClashPreviewModal } from './ClashPreviewModal'
import { createDefaultClashConfig, normalizeClashConfig } from './clashConfigDefaults'
import '../../../styles/clash.css'

type TemplatesTab = 'templates' | 'default-config'

type EditingTemplate =
  | { kind: 'builtin'; template: ClashBuiltinTemplate }
  | { kind: 'create'; initial?: { name: string; remark: string; content: string } }
  | { kind: 'custom'; template: ClashCustomTemplate }

const DEFAULT_CUSTOM_TEMPLATE_YAML = `mixed-port: 7890
allow-lan: true
mode: Rule
log-level: info
ipv6: true
proxies: []
proxy-groups:
  - name: 节点选择
    type: select
    proxies:
      - <countries>
      - <all>
      - DIRECT
rules:
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,节点选择
`

export default function ClashTemplatesPage() {
  const [tab, setTab] = useState<TemplatesTab>('templates')

  const [templates, setTemplates] = useState<ClashTemplatesResponse | null>(null)
  const [tplLoading, setTplLoading] = useState(true)
  const [tplError, setTplError] = useState<string | null>(null)

  const [defaultConfig, setDefaultConfig] = useState<ClashConfig>(() => createDefaultClashConfig())
  const [savedDefaultConfig, setSavedDefaultConfig] = useState<ClashConfig>(() => createDefaultClashConfig())
  const [cfgLoading, setCfgLoading] = useState(true)
  const [cfgLoaded, setCfgLoaded] = useState(false)
  const [cfgError, setCfgError] = useState<string | null>(null)
  const [cfgSaving, setCfgSaving] = useState(false)

  const [users, setUsers] = useState<User[]>([])
  const [previewUserId, setPreviewUserId] = useState<number | undefined>()
  const [previewOpen, setPreviewOpen] = useState(false)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [previewResult, setPreviewResult] = useState<ClashPreviewResponse | null>(null)
  const previewAbort = useRef<AbortController | null>(null)

  const [editing, setEditing] = useState<EditingTemplate | null>(null)
  const [tplSaving, setTplSaving] = useState(false)
  const [templateForm] = Form.useForm()

  const loadTemplates = useCallback(() => {
    const controller = new AbortController()
    setTplLoading(true)
    setTplError(null)
    listClashTemplates(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setTemplates(res)
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setTplError(errMsg(cause))
      })
      .finally(() => {
        if (!controller.signal.aborted) setTplLoading(false)
      })
    return () => controller.abort()
  }, [])

  const loadDefaultConfig = useCallback(() => {
    const controller = new AbortController()
    setCfgLoading(true)
    setCfgError(null)
    Promise.all([getClashDefaultConfig(controller.signal), listUsers(controller.signal).catch(() => [] as User[])])
      .then(([cfg, userList]) => {
        if (controller.signal.aborted) return
        const normalized = normalizeClashConfig(cfg)
        setDefaultConfig(normalized)
        setSavedDefaultConfig(normalized)
        setCfgLoaded(true)
        setUsers(userList)
        setPreviewUserId((current) => {
          if (current && userList.some((u) => u.id === current)) return current
          return userList[0]?.id
        })
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setCfgError(errMsg(cause))
      })
      .finally(() => {
        if (!controller.signal.aborted) setCfgLoading(false)
      })
    return () => controller.abort()
  }, [])

  useEffect(() => {
    const abortTpl = loadTemplates()
    const abortCfg = loadDefaultConfig()
    return () => {
      abortTpl()
      abortCfg()
      previewAbort.current?.abort()
    }
  }, [loadTemplates, loadDefaultConfig])

  const openCreateModal = (initial?: { name: string; remark: string; content: string }) => {
    const seed = initial ?? {
      name: '',
      remark: '',
      content: templates?.builtin[0]?.content || DEFAULT_CUSTOM_TEMPLATE_YAML,
    }
    setEditing({ kind: 'create', initial: seed })
    templateForm.resetFields()
    templateForm.setFieldsValue(seed)
  }

  const openBuiltinModal = (tpl: ClashBuiltinTemplate) => {
    setEditing({ kind: 'builtin', template: tpl })
    templateForm.resetFields()
    templateForm.setFieldsValue({
      name: tpl.name,
      remark: '',
      content: tpl.content,
    })
  }

  const openCustomModal = (tpl: ClashCustomTemplate) => {
    setEditing({ kind: 'custom', template: tpl })
    templateForm.resetFields()
    templateForm.setFieldsValue({
      name: tpl.name,
      remark: tpl.remark || '',
      content: tpl.content,
    })
  }

  const handleSaveTemplate = async () => {
    if (!editing || tplSaving) return
    const values = await templateForm.validateFields()
    setTplSaving(true)
    try {
      if (editing.kind === 'builtin') {
        await updateClashTemplate(editing.template.id, {
          content: String(values.content ?? ''),
        })
        message.success('内置模板已更新')
      } else if (editing.kind === 'create') {
        await createClashTemplate({
          name: String(values.name ?? '').trim(),
          remark: String(values.remark ?? '').trim(),
          content: String(values.content ?? ''),
        })
        message.success('自定义模板已创建')
      } else {
        await updateClashTemplate(editing.template.id, {
          name: String(values.name ?? '').trim(),
          remark: String(values.remark ?? '').trim(),
          content: String(values.content ?? ''),
        })
        message.success('自定义模板已更新')
      }
      setEditing(null)
      loadTemplates()
    } finally {
      setTplSaving(false)
    }
  }

  const handleResetBuiltin = (tpl: ClashBuiltinTemplate) => {
    Modal.confirm({
      title: '恢复内置模板默认内容？',
      content: `确认将「${tpl.name}」恢复为出厂默认 YAML？当前自定义修改将被清除。`,
      okText: '恢复默认',
      okType: 'danger',
      onOk: async () => {
        await resetClashTemplate(tpl.id)
        message.success('已恢复默认模板')
        loadTemplates()
      },
    })
  }

  const handleDeleteCustom = (tpl: ClashCustomTemplate) => {
    Modal.confirm({
      title: '删除自定义模板',
      content: `确认删除「${tpl.name}」？使用该模板的订阅将自动回退到内置默认模板。`,
      okText: '删除',
      okType: 'danger',
      onOk: async () => {
        await deleteClashTemplate(tpl.id)
        message.success('模板已删除')
        loadTemplates()
      },
    })
  }

  const handleSaveDefaultConfig = async () => {
    if (cfgSaving) return
    setCfgSaving(true)
    try {
      const saved = await updateClashDefaultConfig(defaultConfig)
      const normalized = normalizeClashConfig(saved)
      setDefaultConfig(normalized)
      setSavedDefaultConfig(normalized)
      message.success('默认订阅配置已保存')
    } catch (cause) {
      message.error(errMsg(cause))
    } finally {
      setCfgSaving(false)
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
          config: { mode: 'custom', config: defaultConfig },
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

  const isDefaultDirty = JSON.stringify(defaultConfig) !== JSON.stringify(savedDefaultConfig)

  const modalTitle =
    editing?.kind === 'builtin'
      ? `编辑内置模板：${editing.template.name}`
      : editing?.kind === 'custom'
        ? `编辑模板：${editing.template.name}`
        : '新建模板'

  return (
    <div className="um-page">
      <PageHeader title="模板" />

      <Pills
        label="模板管理视图"
        active={tab}
        onChange={(next) => setTab(next as TemplatesTab)}
        items={[
          { key: 'templates', label: '模板管理' },
          { key: 'default-config', label: '默认订阅配置' },
        ]}
      />

      {tab === 'templates' ? (
        <RequestState
          loading={tplLoading}
          error={tplError}
          hasData={!!templates}
          onRetry={loadTemplates}
        >
          {templates && (
            <>
              <Section title="内置模板">
                <div className="ui-card clash-tpl-list">
                  {templates.builtin.map((tpl) => (
                    <div className="clash-tpl-item" key={tpl.id}>
                      <div className="clash-tpl-main">
                        <div className="clash-tpl-name-row">
                          <span className="clash-tpl-name">{tpl.name}</span>
                          <span className="ui-tag">内置</span>
                          {tpl.is_modified && (
                            <span className="ui-tag clash-tag-modified">已修改</span>
                          )}
                        </div>
                        <div className="clash-tpl-meta">
                          <span className="mono">{tpl.id}</span>
                        </div>
                      </div>
                      <div className="clash-tpl-actions">
                        <Button
                          size="small"
                          icon={<Pencil />}
                          onClick={() => openBuiltinModal(tpl)}
                        >
                          编辑
                        </Button>
                        <Button
                          size="small"
                          icon={<RotateCcw />}
                          disabled={!tpl.is_modified}
                          onClick={() => handleResetBuiltin(tpl)}
                        >
                          恢复默认
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              </Section>

              <Section
                title="自定义模板"
                actions={
                  <Button
                    type="primary"
                    size="small"
                    icon={<Plus />}
                    onClick={() => openCreateModal()}
                  >
                    新建模板
                  </Button>
                }
              >
                <div className="ui-card clash-tpl-list">
                  {templates.custom.length === 0 ? (
                    <div className="clash-row-empty">暂无自定义模板</div>
                  ) : (
                    templates.custom.map((tpl) => (
                      <div className="clash-tpl-item" key={tpl.id}>
                        <div className="clash-tpl-main">
                          <div className="clash-tpl-name-row">
                            <span className="clash-tpl-name">{tpl.name}</span>
                            <span className="ui-tag mono">#{tpl.id}</span>
                          </div>
                          <div className="clash-tpl-meta">
                            {tpl.remark && <span>{tpl.remark}</span>}
                            <span>
                              更新于{' '}
                              {new Date(tpl.updated_at).toLocaleString('zh-CN', {
                                month: '2-digit',
                                day: '2-digit',
                                hour: '2-digit',
                                minute: '2-digit',
                              })}
                            </span>
                          </div>
                        </div>
                        <div className="clash-tpl-actions">
                          <Button
                            size="small"
                            icon={<Copy />}
                            onClick={() =>
                              openCreateModal({
                                name: `${tpl.name} 副本`,
                                remark: tpl.remark || '',
                                content: tpl.content,
                              })
                            }
                          >
                            复制
                          </Button>
                          <Button
                            size="small"
                            icon={<Pencil />}
                            onClick={() => openCustomModal(tpl)}
                          >
                            编辑
                          </Button>
                          <Button
                            size="small"
                            type="text"
                            danger
                            icon={<Trash2 />}
                            aria-label={`删除 ${tpl.name}`}
                            title="删除"
                            onClick={() => handleDeleteCustom(tpl)}
                          />
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </Section>
            </>
          )}
        </RequestState>
      ) : (
        <RequestState
          loading={cfgLoading}
          error={cfgError}
          hasData={cfgLoaded}
          onRetry={loadDefaultConfig}
        >
          <ClashConfigEditor
            value={defaultConfig}
            onChange={setDefaultConfig}
            templates={templates}
            disabled={cfgSaving}
          />
          <div className="clash-bar-footer">
            <div className="clash-bar-preview-user">
              <span className="clash-field-label">预览用户</span>
              <Select
                aria-label="预览用户"
                showSearch
                optionFilterProp="label"
                placeholder={users.length ? '选择用户' : '暂无用户'}
                disabled={users.length === 0}
                value={previewUserId}
                options={users.map((u) => ({ value: u.id, label: u.email }))}
                onChange={(val: number) => setPreviewUserId(val)}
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
                loading={cfgSaving}
                disabled={!isDefaultDirty}
                onClick={() => void handleSaveDefaultConfig()}
              >
                保存
              </Button>
            </div>
          </div>
        </RequestState>
      )}

      <Modal
        open={!!editing}
        title={modalTitle}
        width={MODAL_LG}
        okText="保存"
        cancelText="取消"
        confirmLoading={tplSaving}
        onCancel={() => {
          if (!tplSaving) setEditing(null)
        }}
        onOk={handleSaveTemplate}
      >
        <Form form={templateForm} layout="vertical">
          {editing?.kind === 'builtin' ? (
            <Alert
              className="mb-4"
              type="info"
              showIcon
              message={`正在编辑内置模板（${editing.template.id}）`}
              description="内置模板名称固定；保存后将标记为「已修改」，可随时点击「恢复默认」还原。"
            />
          ) : (
            <div className="um-form-grid">
              <Form.Item
                name="name"
                label="模板名称"
                rules={[{ required: true, whitespace: true, message: '请输入模板名称' }]}
              >
                <Input placeholder="例如：自用分流模板" maxLength={128} />
              </Form.Item>
              <Form.Item name="remark" label="备注">
                <Input placeholder="可选说明" maxLength={255} />
              </Form.Item>
            </div>
          )}

          <Form.Item
            name="content"
            label="模板 YAML"
            rules={[{ required: true, whitespace: true, message: '请输入模板 YAML 内容' }]}
          >
            <Input.TextArea
              className="clash-code"
              aria-label="模板 YAML"
              rows={14}
              spellCheck={false}
            />
          </Form.Item>

          <div className="clash-hint">
            <span>占位符说明：</span>
            <code>&lt;all&gt;</code>
            <span>全部节点</span>
            <code>&lt;countries&gt;</code>
            <span>全部国家分组</span>
            <code>&lt;hk&gt;</code>
            <span>香港分组</span>
            <code>&lt;us&gt;</code>
            <span>美国分组（支持 2 位国家/地区代码）</span>
          </div>
        </Form>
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
        title="默认订阅 Clash 配置预览"
        filename="clash-default.yaml"
        onRetry={() => void runPreview()}
      />
    </div>
  )
}
