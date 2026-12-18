import { useEffect, useState } from 'react'
import { Button, Form, Input, message } from '../../ui'
import { useNavigate } from 'react-router-dom'
import { loginWithKey } from './passkey'
import { Fingerprint } from 'lucide-react'
import { errMsg, login, loginMode } from '../../api'
import { useAuth } from '../../store'
import './Login.css'
import logo from '../../assets/logo.svg'

export default function Login() {
  const setAuth = useAuth((s) => s.setAuth)
  const nav = useNavigate()
  const [loading, setLoading] = useState(false)

  const [mode, setMode] = useState<'pending' | 'password' | 'passkey' | 'error'>('pending')
  const loadMode = () => {
    setMode('pending')
    loginMode().then(active => setMode(active ? 'passkey' : 'password')).catch(() => setMode('error'))
  }
  useEffect(loadMode, [])

  const doLogin = async (v?: { username: string; password: string }) => {
    setLoading(true)
    try {
      const { token, user } = await (v ? login(v.username, v.password) : loginWithKey())
      setAuth(token, user)
      nav('/admin/servers')
    } catch (e) {
      message.error(errMsg(e))
      loginMode().then(active => setMode(active ? 'passkey' : 'password')).catch(() => undefined)
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="login-page" aria-labelledby="login-title">
      <div className="login-card">
        <header className="login-head">
          <img className="login-logo" src={logo} alt="" aria-hidden="true" />
          <h1 id="login-title">SingBox Panel</h1>
        </header>

        {mode === 'passkey' ? (
          <Button className="login-submit" type="primary" block size="large" loading={loading}
            icon={<Fingerprint />} onClick={() => doLogin()}>使用 Passkey 登录</Button>
        ) : mode !== 'password' ? (
          <Button block size="large" loading={mode === 'pending'} onClick={loadMode}>
            {mode === 'pending' ? '读取登录方式' : '读取失败，点击重试'}
          </Button>
        ) : <Form name="login" layout="vertical" onFinish={doLogin} requiredMark={false}>
          <Form.Item name="username" label="用户名" rules={[{ required: true, whitespace: true, message: '请输入用户名' }]}>
            <Input size="large" autoComplete="username" autoCapitalize="none" spellCheck={false} />
          </Form.Item>
          <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password
              size="large"
              autoComplete="current-password"
            />
          </Form.Item>
          <Button className="login-submit" type="primary" htmlType="submit" block size="large" loading={loading}>
            {loading ? '正在登录' : '登录'}
          </Button>
        </Form>}
      </div>
    </main>
  )
}
