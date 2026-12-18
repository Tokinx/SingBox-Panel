import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, expect, it, vi } from 'vitest'
import { startAuthentication, startRegistration } from '@simplewebauthn/browser'
import { login, loginMode, passkeySettings, passkeyStep } from '../../api'
import LoginSecurity from '../admin/settings/LoginSecurity'
import Login from './Login'
import { useAuth } from '../../store'
import type { User } from '../../types'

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

const key = { id: '1', name: 'existing', created: '2026-01-01', last_used: null }

function security(keys: typeof key[]) {
  vi.stubGlobal('isSecureContext', true)
  vi.stubGlobal('PublicKeyCredential', class {})
  vi.mocked(passkeySettings).mockResolvedValue({ origin: location.origin, keys })
  render(<LoginSecurity />)
}

it.each([false, true])('adds a key in one prompt (existing key: %s)', async active => {
  useAuth.getState().setAuth('original', { id: 1, role: 'admin' } as User)
  security(active ? [key] : [])
  vi.mocked(passkeyStep)
    .mockResolvedValueOnce({ step: 'register', ticket: 'create', options: { publicKey: {} } })
    .mockResolvedValueOnce({ ok: true, token: 'renewed' })
  fireEvent.click(await screen.findByText(active ? '添加通行密钥' : '启用 Passkey'))
  const modal = within(await screen.findByRole('dialog'))
  expect(modal.queryByLabelText('当前密码')).toBeNull()
  fireEvent.change(modal.getByRole('textbox'), { target: { value: 'backup' } })
  fireEvent.click(modal.getByText('添加'))
  await waitFor(() => expect(useAuth.getState().token).toBe('renewed'))
  expect(passkeyStep).toHaveBeenCalledTimes(2)
  expect(passkeyStep).toHaveBeenNthCalledWith(1, false, { action: 'add', name: 'backup' })
  expect(startRegistration).toHaveBeenCalledTimes(1)
  expect(startAuthentication).not.toHaveBeenCalled()
  useAuth.getState().logout()
})

it('warns about removing all passkeys before restoring password login', async () => {
  security([key])
  fireEvent.click(await screen.findByText('恢复密码登录'))
  const modal = within(await screen.findByRole('dialog'))
  expect(modal.getByText(/移除已添加的全部通行密钥/)).toBeTruthy()
  expect(screen.queryByText(/建议绑定两把/)).toBeNull()
  expect(screen.queryByText('修改密码')).toBeNull()
  fireEvent.click(modal.getByText('取消'))
  expect(passkeyStep).not.toHaveBeenCalled()
})
