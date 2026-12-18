import { useEffect, useState } from 'react'
import { manageKey, type KeyAction } from '../../auth/passkey'
import { changePassword, errMsg, passkeySettings, type PasskeySettings } from '../../../api'
import { beginRotation } from '../../../realtime/adminLive'
import { useAuth } from '../../../store'
import { Button, Form, Input, Modal, message } from '../../../ui'
import { MODAL_SM } from '../../../ui/modal'

function PasswordSettings() {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const save = async () => {
    if (busy) return
    const fields = await form.validateFields()
    if (fields.next !== fields.confirm) return message.error('两次输入的新密码不一致')
    setBusy(true)
    const finishRotation = beginRotation()
    try {
      const { token } = await changePassword(fields.current, fields.next)
      const { user, setAuth } = useAuth.getState()
      if (user) setAuth(token, user)
      setOpen(false)
      message.success('密码已修改，其他设备已退出登录')
    } catch (e) {
      message.error(errMsg(e))
    } finally {
      finishRotation()
      setBusy(false)
    }
  }
  return <div className="settings-row">
    <div className="settings-row-main"><b>密码登录</b></div>
    <Button onClick={() => { form.resetFields(); setOpen(true) }}>修改密码</Button>
    {open && <Modal title="修改密码" width={MODAL_SM} open onCancel={() => setOpen(false)} onOk={save} confirmLoading={busy}>
      <Form form={form} layout="vertical">
        <Form.Item name="current" label="当前密码" rules={[{ required: true }]}>
          <Input.Password autoComplete="current-password" />
        </Form.Item>
        <Form.Item name="next" label="新密码" rules={[{ required: true }]}>
          <Input.Password autoComplete="new-password" />
        </Form.Item>
        <Form.Item name="confirm" label="确认新密码" rules={[{ required: true }]}>
          <Input.Password autoComplete="new-password" />
        </Form.Item>
      </Form>
    </Modal>}
  </div>
}

export default function LoginSecurity() {
  const [data, setData] = useState<PasskeySettings>()
  const [error, setError] = useState('')
  const [action, setAction] = useState<KeyAction>()
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  const load = () => {
    setError('')
    passkeySettings().then(setData).catch(e => setError(errMsg(e)))
  }
  useEffect(load, [])
  if (!data) return error ? <Button onClick={load}>{error}，点击重试</Button> : <span>正在读取登录方式…</span>
  const active = data.keys.length > 0
  const available = data.origin === location.origin && !!window.PublicKeyCredential && window.isSecureContext
  const open = (next: KeyAction, id = '') => {
    form.resetFields()
    setTarget(id)
    setAction(next)
  }
  const submit = async () => {
    if (!action || busy) return
    setBusy(true)
    const finishRotation = beginRotation()
    try {
      const fields = action === 'add' ? await form.validateFields() : { target }
      const { token: current, user, setAuth, logout } = useAuth.getState()
      const result = await manageKey(action, fields)
      if (current !== useAuth.getState().token) return
      if (action === 'add' && result.token && user) {
        setAuth(result.token, user)
        setAction(undefined)
        message.success('已添加通行密钥')
        setData(undefined)
        load()
        return
      }
      logout()
      location.replace('/login')
    } catch (e) {
      if (e && typeof e === 'object' && 'errorFields' in e) return
      message.error(errMsg(e))
    } finally {
      finishRotation()
      setBusy(false)
    }
  }
  const addLabel = active ? '添加通行密钥' : '启用 Passkey'
  const title = action === 'disable' ? '恢复密码登录' : action === 'remove' ? '删除通行密钥' : addLabel
  return <>
    <div className="ui-card settings-card settings-rows">
      {!active && <PasswordSettings />}
      <div className="settings-row">
        <div className="settings-row-main">
          <b>通行密钥</b>
          <span className="settings-row-meta">{active ? '已禁用密码登录' : '启用后只能使用 Passkey 登录'}</span>
        </div>
        <div className="settings-actions">
          <Button disabled={!available || data.keys.length >= 10} onClick={() => open('add')}>{addLabel}</Button>
          {active && <Button disabled={!available} onClick={() => open('disable')}>恢复密码登录</Button>}
        </div>
      </div>
      {data.keys.map(k => <div className="settings-row" key={k.id}>
        <div className="settings-row-main">
          <b className="break-all">{k.name}</b>
          <span className="settings-row-meta">创建于 {new Date(k.created).toLocaleDateString()} · {k.last_used ? '最后使用 ' + new Date(k.last_used).toLocaleString() : '尚未使用'}</span>
        </div>
        {data.keys.length > 1 && <Button disabled={!available} onClick={() => open('remove', k.id)}>删除</Button>}
      </div>)}
    </div>
    {!available && <p className="settings-note">
      {data.origin ? '请使用支持通行密钥的浏览器访问 ' + data.origin + '。' : '请先设置面板的 HTTPS 域名。'}
    </p>}
    {action && <Modal title={title} open width={MODAL_SM} onCancel={() => { if (!busy) setAction(undefined) }}
      onOk={submit} confirmLoading={busy} okText={action === 'add' ? '添加' : action === 'disable' ? '确认恢复' : '删除'}>
      {action === 'add' ? <Form form={form} layout="vertical">
        <Form.Item name="name" label="密钥名称" rules={[{ required: true, whitespace: true }]}>
          <Input maxLength={64} placeholder="例如 MacBook" autoComplete="off" />
        </Form.Item>
      </Form> : <p>{action === 'disable'
        ? '验证 Passkey 后将移除已添加的全部通行密钥，恢复原密码登录。'
        : '验证后将删除「' + data.keys.find(k => k.id === target)?.name + '」。'}
        所有设备都需重新登录。</p>}
    </Modal>}
  </>
}
