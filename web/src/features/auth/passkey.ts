import {
  startAuthentication, startRegistration,
  type PublicKeyCredentialCreationOptionsJSON, type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser'
import { passkeyStep } from '../../api'
import type { User } from '../../types'

type Challenge = { ticket: string } & (
  | { step: 'register'; options: { publicKey: PublicKeyCredentialCreationOptionsJSON } }
  | { step: 'verify' | 'confirm'; options: { publicKey: PublicKeyCredentialRequestOptionsJSON } }
)
type Login = { token: string; user: User }
export type KeyAction = 'add' | 'remove' | 'disable'

async function run<T extends Login | { ok: true }>(action: KeyAction | 'login', fields: object) {
  if (!window.isSecureContext || !window.PublicKeyCredential) throw new Error('请用支持通行密钥的浏览器访问面板 HTTPS 域名')
  const login = action === 'login'
  let result = await passkeyStep<Challenge | T>(login, { action, ...fields })
  while ('ticket' in result) {
    const { ticket, step, options } = result
    const response = step === 'register'
      ? await startRegistration({ optionsJSON: options.publicKey })
      : await startAuthentication({ optionsJSON: options.publicKey })
    result = await passkeyStep<Challenge | T>(login, { ticket, response })
  }
  return result
}

export const loginWithKey = () => run<Login>('login', {})
export const manageKeys = (action: KeyAction, fields: object) => run<{ ok: true }>(action, fields)
