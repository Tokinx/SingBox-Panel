import { useState } from 'react'
import { changePassword, errMsg } from '../../../api'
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
    try {
      const { token } = await changePassword(fields.current, fields.next)
      const { user, setAuth } = useAuth.getState()
      if (user) setAuth(token, user)
      setOpen(false)
      message.success('密码已修改，其他设备已退出登录')
    } catch (e) {
      message.error(errMsg(e))
    } finally {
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
  return <div className="ui-card settings-card settings-rows"><PasswordSettings /></div>
}
