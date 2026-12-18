import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { startAuthentication, startRegistration } from '@simplewebauthn/browser'
import { login, loginMode, passkeySettings, passkeyStep } from '../../api'
import LoginSecurity from '../admin/settings/LoginSecurity'
import Login from './Login'

vi.mock('@simplewebauthn/browser', () => ({ startAuthentication: vi.fn(), startRegistration: vi.fn() }))
vi.mock('../../api', () => ({
  login: vi.fn(), loginMode: vi.fn(), passkeySettings: vi.fn(), passkeyStep: vi.fn(), errMsg: String,
}))
afterEach(() => {
  cleanup()
  vi.resetAllMocks()
  vi.unstubAllGlobals()
})

it('keeps the username after a failed password attempt and failed mode refresh', async () => {
  vi.mocked(loginMode).mockResolvedValueOnce(false).mockRejectedValueOnce(new Error())
  vi.mocked(login).mockRejectedValueOnce(new Error())
  render(<MemoryRouter><Login /></MemoryRouter>)
  const username = await screen.findByRole('textbox')
  fireEvent.change(username, { target: { value: 'admin' } })
  fireEvent.change(document.querySelector('input[type=password]')!, { target: { value: 'wrong' } })
  fireEvent.click(screen.getByRole('button', { name: '登录' }))
  await waitFor(() => expect(loginMode).toHaveBeenCalledTimes(2))
  expect(screen.getByRole('textbox')).toBe(username)
  expect((username as HTMLInputElement).value).toBe('admin')
})

it('only shows passkey login when enabled', async () => {
  vi.mocked(loginMode).mockResolvedValue(true)
  render(<MemoryRouter><Login /></MemoryRouter>)
  await screen.findByText('使用 Passkey 登录')
  expect(document.querySelector('input')).toBeNull()
})

it('requires separate clicks for each authenticator prompt', async () => {
  vi.stubGlobal('isSecureContext', true)
  vi.stubGlobal('PublicKeyCredential', class {})
  vi.mocked(passkeySettings).mockResolvedValue({
    origin: location.origin, keys: [{ id: '1', name: 'existing', created: '2026-01-01', last_used: null }],
  })
  for (const step of ['verify', 'register', 'confirm']) {
    vi.mocked(passkeyStep).mockResolvedValueOnce({ step, ticket: step, options: { publicKey: {} } })
  }
  render(<LoginSecurity />)
  fireEvent.click(await screen.findByText('添加通行密钥'))
  expect(screen.queryByText('修改密码')).toBeNull()
  const modal = within(await screen.findByRole('dialog'))
  fireEvent.click(modal.getByText('继续'))
  await waitFor(() => expect(modal.getByRole('button', { name: '继续' }).hasAttribute('disabled')).toBe(false))
  expect(passkeyStep).not.toHaveBeenCalled()
  fireEvent.change(modal.getByRole('textbox'), { target: { value: 'backup' } })
  fireEvent.click(modal.getByText('继续'))
  const verify = await modal.findByText('验证已有密钥')
  expect(startAuthentication).not.toHaveBeenCalled()
  fireEvent.click(verify)
  const create = await modal.findByText('创建新密钥')
  expect(startAuthentication).toHaveBeenCalledTimes(1)
  expect(startRegistration).not.toHaveBeenCalled()
  fireEvent.click(create)
  await modal.findByText('验证新密钥')
  expect(startRegistration).toHaveBeenCalledTimes(1)
  expect(startAuthentication).toHaveBeenCalledTimes(1)
})
