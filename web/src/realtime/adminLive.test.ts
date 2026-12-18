import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { getServersSummary } from '../api'
import { useAuth } from '../store'
import { useSSE } from '../useSSE'
import { beginRotation, useServerLive, useServersSummary } from './adminLive'

vi.mock('../api', () => ({ getServersSummary: vi.fn(), errMsg: String }))
vi.mock('../useSSE', () => ({ useSSE: vi.fn(() => ({ connected: false })) }))
const sockets: FakeSocket[] = []
class FakeSocket {
  readyState = 0
  sent: any[] = []
  onopen = () => {}
  onclose = (_: { code: number }) => {}
  onmessage = (_: { data: string }) => {}
  constructor(public url: URL) { sockets.push(this) }
  send(s: string) { this.sent.push(JSON.parse(s)) }
  open() { this.readyState = 1; this.onopen() }
  emit(type: string, fields = {}) { this.onmessage({ data: JSON.stringify({ type, ...fields }) }) }
  close() { this.readyState = 3 }
  drop(code = 1006) { this.close(); this.onclose({ code }) }
}
const visibility = (hidden: boolean) => {
  Object.defineProperty(document, 'hidden', { value: hidden, configurable: true })
  document.dispatchEvent(new Event('visibilitychange'))
}
beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('WebSocket', FakeSocket)
  useAuth.setState({ token: 'old' })
  visibility(false)
})
afterEach(() => {
  cleanup()
  useAuth.setState({ token: null })
  Reflect.deleteProperty(document, 'hidden')
  sockets.length = 0
  vi.clearAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})
it('shares subscriptions and applies order, deletions and a fresh snapshot after 4408', () => {
  const first = renderHook(useServersSummary)
  const second = renderHook(useServersSummary)
  const traffic = renderHook(() => useServerLive('server_traffic', 2, true, vi.fn()))
  expect(sockets).toHaveLength(1)
  const s = sockets[0]
  act(() => {
    s.open()
    s.emit('auth_ok')
    s.emit('summary_snapshot', { data: { servers: [{ id: 1 }, { id: 2 }] } })
    s.emit('summary_delta', { servers: [{ id: 3 }], order: [3, 2] })
  })
  expect(s.url.search).toBe('')
  expect(s.sent[0].subscriptions).toHaveLength(2)
  expect(first.result.current.summary?.servers).toEqual([{ id: 3 }, { id: 2 }])
  first.unmount()
  expect(s.readyState).toBe(1)
  act(() => { s.drop(4408); vi.advanceTimersByTime(1000) })
  act(() => {
    sockets[1].open()
    sockets[1].emit('auth_ok')
    sockets[1].emit('summary_snapshot', { data: { servers: [{ id: 9 }] } })
  })
  expect(second.result.current.summary?.servers).toEqual([{ id: 9 }])
  second.unmount()
  traffic.unmount()
  expect(sockets[1].readyState).toBe(3)
})
it('pauses after 30s hidden and resumes on visibility', () => {
  renderHook(useServersSummary)
  act(() => { sockets[0].open(); sockets[0].emit('auth_ok'); visibility(true); vi.advanceTimersByTime(29999) })
  expect(sockets[0].readyState).toBe(1)
  act(() => vi.advanceTimersByTime(1))
  expect(sockets[0].readyState).toBe(3)
  act(() => visibility(false))
  expect(sockets).toHaveLength(2)
})
it('falls back after three failed handshakes, never overlaps polls and probes after 60s', () => {
  vi.mocked(getServersSummary).mockImplementation(() => new Promise(() => {}))
  const hook = renderHook(useServersSummary)
  renderHook(() => useServerLive('server_traffic', 1, true, vi.fn()))
  act(() => {
    sockets[0].drop(); vi.advanceTimersByTime(1000)
    sockets[1].drop(); vi.advanceTimersByTime(2000)
    sockets[2].drop(); vi.advanceTimersByTime(59999)
  })
  expect(hook.result.current.fallback).toBe(true)
  expect(vi.mocked(useSSE).mock.lastCall?.[1]).toBe(true)
  expect(getServersSummary).toHaveBeenCalledTimes(1)
  expect(sockets).toHaveLength(3)
  act(() => { vi.advanceTimersByTime(1); sockets[3].open(); sockets[3].emit('auth_ok') })
  expect(hook.result.current.fallback).toBe(false)
  expect(vi.mocked(getServersSummary).mock.calls[0][0]?.aborted).toBe(true)
})
it('reauthenticates rotated tokens and retries if the old connection gets 4401', async () => {
  renderHook(useServersSummary)
  const s = sockets[0]
  act(() => { s.open(); s.emit('auth_ok'); useAuth.setState({ token: 'new' }) })
  expect(s.sent[1]).toMatchObject({ type: 'reauth', token: 'new' })
  await act(async () => { s.drop(4401) })
  act(() => sockets[1].open())
  expect(sockets[1].sent[0].token).toBe('new')
  await act(async () => { sockets[1].drop(4401) })
  expect(useAuth.getState().token).toBeNull()
})
it('waits for the password response when the old socket is revoked first', async () => {
  renderHook(useServersSummary)
  const finish = beginRotation()
  await act(async () => { sockets[0].open(); sockets[0].emit('auth_ok'); sockets[0].drop(4401) })
  expect(useAuth.getState().token).toBe('old')
  await act(async () => { useAuth.setState({ token: 'replacement' }); finish() })
  expect(sockets).toHaveLength(2)
  expect(useAuth.getState().token).toBe('replacement')
})

it('isolates log sessions and shares one SSE reader with traffic during fallback', () => {
  const traffic = vi.fn()
  const logs = vi.fn()
  const hook = renderHook(() => {
    useServerLive('server_traffic', 1, true, traffic)
    useServerLive('server_logs', 1, true, logs, 200)
  })
  const s = sockets[0]
  const event = { kind: 'log', ts: 3, data: { msg: 'sample' } }
  act(() => {
    s.open()
    s.emit('auth_ok')
    s.emit('log_batch', { server_id: 1, session_id: 'other', events: [event] })
    s.emit('log_batch', { server_id: 1, session_id: s.sent[0].subscriptions[1].session_id, events: [event] })
  })
  expect(logs).toHaveBeenCalledTimes(1)
  expect(traffic).not.toHaveBeenCalled()
  act(() => {
    s.drop(); vi.advanceTimersByTime(1000)
    sockets[1].drop(); vi.advanceTimersByTime(2000)
    sockets[2].drop(); vi.advanceTimersByTime(4000)
    sockets[3].drop()
  })
  const readers = vi.mocked(useSSE).mock.calls.slice(-2)
  expect(readers.map(call => call[1])).toEqual([true, false])
  act(() => readers[0][2](event))
  expect(logs).toHaveBeenCalledTimes(2)
  hook.unmount()
})
it('requests a fresh connection on online and cancels the previous retry', () => {
  renderHook(useServersSummary)
  act(() => {
    sockets[0].drop()
    window.dispatchEvent(new Event('online'))
    sockets[1].open()
    sockets[1].emit('auth_ok')
    vi.advanceTimersByTime(5000)
  })
  expect(sockets).toHaveLength(2)
})
