import {
  startAuthentication, startRegistration,
  type PublicKeyCredentialCreationOptionsJSON, type PublicKeyCredentialRequestOptionsJSON,
} from '@simplewebauthn/browser'
import { passkeyStep } from '../../api'
import type { User } from '../../types'

type Challenge = { ticket: string } & (
  | { step: 'register'; options: { publicKey: PublicKeyCredentialCreationOptionsJSON } }
  | { step: 'verify'; options: { publicKey: PublicKeyCredentialRequestOptionsJSON } }
)
type Login = { token: string; user: User }
export type KeyAction = 'add' | 'remove' | 'disable'

async function respond({ ticket, step, options }: Challenge) {
  try {
    const response = step === 'register'
      ? await startRegistration({ optionsJSON: options.publicKey })
      : await startAuthentication({ optionsJSON: options.publicKey })
    return { ticket, response }
  } catch (e) {
    if (e instanceof Error && e.name === 'NotAllowedError') throw new Error('验证已取消或超时，请重试')
    throw e
  }
}

export async function loginWithKey() {
  if (!window.isSecureContext || !window.PublicKeyCredential) throw new Error('请用支持通行密钥的浏览器访问面板 HTTPS 域名')
  const challenge = await passkeyStep<Challenge>(true, { action: 'login' })
  return passkeyStep<Login>(true, await respond(challenge))
}

export async function manageKey(action: KeyAction, fields: object) {
  const challenge = await passkeyStep<Challenge>(false, { action, ...fields })
  return passkeyStep<{ ok: true; token?: string }>(false, await respond(challenge))
}
