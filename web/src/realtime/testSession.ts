import { act, renderHook } from '@testing-library/react'
import { vi } from 'vitest'
import { useAuth } from '../store'
import type { User } from '../types'
import { useAdminLiveSession } from './adminLive'

// Standalone page tests omit the protected layout and exercise HTTP/SSE.
export async function mountFallbackSession() {
  vi.stubGlobal('WebSocket', undefined)
  useAuth.getState().setAuth('test', { id: 1, role: 'admin' } as User)
  const layout = renderHook(useAdminLiveSession)
  await act(async () => {})
  return () => {
    layout.unmount()
    useAuth.getState().logout()
  }
}
