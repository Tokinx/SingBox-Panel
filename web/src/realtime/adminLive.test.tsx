import { StrictMode } from 'react'
import { Link, MemoryRouter, Route, Routes, useParams } from 'react-router-dom'
import { act, cleanup, fireEvent, render, renderHook, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { getServer, getServerTraffic, getServersSummary, serverLogs } from '../api'
import { useAuth } from '../store'
import { useSSE } from '../useSSE'
import Layout from '../components/Layout'
import { ThemePreferenceProvider } from '../themePreference'
import ServerDetail from '../features/admin/servers/ServerDetail'
import { TooltipProvider } from '../components/ui/tooltip'
import type { Server, User } from '../types'
import { beginRotation, useAdminLiveSession, useServerLive, useServersSummary } from './adminLive'

vi.mock('../api', async (importOriginal) => ({
  ...await importOriginal<typeof import('../api')>(),
  getServersSummary: vi.fn(), getServer: vi.fn(), getServerTraffic: vi.fn(), serverLogs: vi.fn(),
}))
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
  useAuth.getState().setAuth('old', { id: 1, role: 'admin' } as User)
  visibility(false)
})
afterEach(() => {
  cleanup()
  useAuth.getState().logout()
  Reflect.deleteProperty(document, 'hidden')
  sockets.length = 0
  vi.clearAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})
async function startSession() {
  const layout = renderHook(useAdminLiveSession)
  await act(async () => {})
  return layout
}

it('shares subscriptions and applies order, deletions and a fresh snapshot after 4408', async () => {
  const layout = await startSession()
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
  expect(sockets[1].readyState).toBe(1)
  layout.unmount()
  expect(sockets[1].readyState).toBe(3)
})
it('releases live telemetry while hidden without dropping the summary socket', async () => {
  await startSession()
  renderHook(useServersSummary)
  renderHook(() => useServerLive('server_traffic', 2, true, vi.fn()))
  const ws = sockets[0]
  act(() => { ws.open(); ws.emit('auth_ok'); visibility(true) })
  expect(ws.sent[ws.sent.length - 1].subscriptions).toEqual([{ topic: 'servers_summary' }])
  act(() => visibility(false))
  expect(ws.sent[ws.sent.length - 1].subscriptions).toContainEqual({ topic: 'server_traffic', server_id: 2 })
  expect(sockets).toHaveLength(1)
})

it('pauses after 30s hidden and resumes on visibility', async () => {
  await startSession()
  renderHook(useServersSummary)
  act(() => { sockets[0].open(); sockets[0].emit('auth_ok'); visibility(true); vi.advanceTimersByTime(29999) })
  expect(sockets[0].readyState).toBe(1)
  act(() => vi.advanceTimersByTime(1))
  expect(sockets[0].readyState).toBe(3)
  act(() => visibility(false))
  expect(sockets).toHaveLength(2)
})
it('falls back after three failed handshakes, never overlaps polls and probes after 60s', async () => {
  await startSession()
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
  await startSession()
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
  await startSession()
  renderHook(useServersSummary)
  const finish = beginRotation()
  await act(async () => { sockets[0].open(); sockets[0].emit('auth_ok'); sockets[0].drop(4401) })
  expect(useAuth.getState().token).toBe('old')
  await act(async () => { useAuth.setState({ token: 'replacement' }); finish() })
  expect(sockets).toHaveLength(2)
  expect(useAuth.getState().token).toBe('replacement')
})

it('isolates log sessions and shares one SSE reader with traffic during fallback', async () => {
  await startSession()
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
it('requests a fresh connection on online and cancels the previous retry', async () => {
  await startSession()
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

function List() {
  const { summary } = useServersSummary()
  return <Link to="/admin/servers/2">详情 {summary?.users_total}</Link>
}
function Detail() {
  const id = Number(useParams().id)
  useServerLive('server_traffic', id, true, vi.fn())
  useServerLive('server_logs', id, true, vi.fn(), 200)
  return <Link to="/admin/servers/3">换服务器</Link>
}

it('keeps one socket across list, details, server switches and idle admin pages in StrictMode', async () => {
  vi.stubGlobal('scrollTo', vi.fn())
  render(<StrictMode><MemoryRouter initialEntries={['/admin/servers']}><ThemePreferenceProvider>
    <Routes><Route element={<Layout />}>
      <Route path="/admin/servers" element={<List />} />
      <Route path="/admin/servers/:id" element={<Detail />} />
      <Route path="/admin/users" element={<div>用户页</div>} />
      <Route path="/admin/settings" element={<div>设置页</div>} />
    </Route></Routes>
  </ThemePreferenceProvider></MemoryRouter></StrictMode>)
  await act(async () => {})
  expect(sockets).toHaveLength(1)
  const ws = sockets[0]
  const summary = { topic: 'servers_summary' }
  act(() => {
    ws.open()
    ws.emit('auth_ok')
    ws.emit('summary_snapshot', { data: { servers: [], users_total: 7 } })
  })
  expect(ws.sent[0]).toMatchObject({ type: 'auth', subscriptions: [summary] })
  async function navigate(label: string) {
    await act(async () => { fireEvent.click(screen.getByRole('link', { name: label })) })
    expect(sockets).toHaveLength(1)
    expect(ws.readyState).toBe(1)
  }
  await navigate('详情 7')
  await navigate('换服务器')
  for (const id of [2, 3]) {
    expect(ws.sent[id - 1]).toMatchObject({ type: 'subscribe', subscriptions: [
      summary, { topic: 'server_traffic', server_id: id }, { topic: 'server_logs', server_id: id },
    ] })
  }
  await navigate('服务器')
  expect(screen.getByText('详情 7')).toBeTruthy()
  expect(ws.sent[3]).toEqual({ type: 'subscribe', subscriptions: [summary] })
  await navigate('用户')
  expect(ws.sent[4]).toEqual({ type: 'subscribe', subscriptions: [] })
  await navigate('设置')
  act(() => {
    ws.emit('summary_snapshot', { data: { servers: [], users_total: 8 } })
    vi.advanceTimersByTime(120000)
  })
  expect(ws.sent).toHaveLength(5)
  expect(getServersSummary).not.toHaveBeenCalled()
  await navigate('服务器')
  expect(ws.sent[5]).toEqual({ type: 'subscribe', subscriptions: [summary] })
  expect(screen.getByText('详情')).toBeTruthy()
  act(() => useAuth.getState().logout())
  expect(ws.readyState).toBe(3)
  act(() => { window.dispatchEvent(new Event('online')); vi.advanceTimersByTime(60000) })
  expect(sockets).toHaveLength(1)
})

it('authenticates, reconnects and honors revocation even with no topics', async () => {
  await startSession()
  const ws = sockets[0]
  act(() => { ws.open(); ws.emit('auth_ok'); ws.drop(); vi.advanceTimersByTime(1000) })
  expect(ws.sent).toEqual([{ type: 'auth', token: 'old', subscriptions: [] }])
  const next = sockets[1]
  act(() => { next.open(); next.emit('auth_ok'); useAuth.setState({ token: 'new' }); next.emit('auth_ok') })
  expect(next.sent[1]).toEqual({ type: 'reauth', token: 'new', subscriptions: [] })
  await act(async () => { next.drop(4401) })
  expect(useAuth.getState().token).toBeNull()
  act(() => vi.advanceTimersByTime(60000))
  expect(sockets).toHaveLength(2)
})

it('cancels fallback polling on idle pages and restarts it only for summary subscribers', async () => {
  vi.stubGlobal('WebSocket', undefined)
  vi.mocked(getServersSummary).mockImplementation(() => new Promise(() => {}))
  await startSession()
  expect(getServersSummary).not.toHaveBeenCalled()
  const hook = renderHook(useServersSummary)
  await act(async () => {})
  expect(getServersSummary).toHaveBeenCalledTimes(1)
  await act(async () => { hook.unmount() })
  expect(vi.mocked(getServersSummary).mock.calls[0][0]?.aborted).toBe(true)
  act(() => vi.advanceTimersByTime(30000))
  expect(getServersSummary).toHaveBeenCalledTimes(1)
  renderHook(useServersSummary)
  await act(async () => {})
  expect(getServersSummary).toHaveBeenCalledTimes(2)
})

it('ignores a revoked socket waiting for rotation after logout and a new login', async () => {
  const auth = useAuth.getState()
  auth.logout()
  await startSession()
  expect(sockets).toHaveLength(0)
  await act(async () => { auth.setAuth('old', { id: 1, role: 'admin' } as User) })
  const old = sockets[0]
  const finish = beginRotation()
  await act(async () => { old.open(); old.emit('auth_ok'); old.drop(4401) })
  act(() => auth.logout())
  await act(async () => { auth.setAuth('next', { id: 2, role: 'admin' } as User) })
  const next = sockets[1]
  act(() => { next.open(); next.emit('auth_ok'); next.drop() })
  await act(async () => { finish() })
  expect(sockets).toHaveLength(2)
  expect(useAuth.getState().token).toBe('next')
  act(() => auth.logout())
  act(() => vi.advanceTimersByTime(60000))
  expect(sockets).toHaveLength(2)
})

it('releases the previous chart and log subscriptions when switching the real server detail route', async () => {
  vi.stubGlobal('scrollTo', vi.fn())
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }))
  vi.mocked(getServer).mockImplementation(async id => ({
    server: { id, name: 'Mock ' + id, online: true, inbounds: [] } as unknown as Server,
    rules_count: 0, install_command: '', public_url: '',
  }))
  vi.mocked(serverLogs).mockResolvedValue('')
  vi.mocked(getServerTraffic).mockImplementation(() => new Promise(() => {}))
  render(<MemoryRouter initialEntries={['/admin/servers/1/logs']}><ThemePreferenceProvider><TooltipProvider>
    <Link to="/admin/servers/2/logs">next server</Link>
    <Routes><Route element={<Layout />}>
      <Route path="/admin/servers/:id/:section" element={<ServerDetail />} />
      <Route path="/admin/users" element={<div>用户页</div>} />
    </Route></Routes>
  </TooltipProvider></ThemePreferenceProvider></MemoryRouter>)
  await act(async () => {})
  const ws = sockets[0]
  act(() => { ws.open(); ws.emit('auth_ok') })
  const topics = () => ws.sent[ws.sent.length - 1].subscriptions.map((t: { topic: string; server_id?: number }) => [t.topic, t.server_id])
  expect(topics()).toEqual([['servers_summary', undefined], ['server_traffic', 1], ['server_logs', 1]])
  await act(async () => { fireEvent.click(screen.getByText('next server')) })
  expect(topics()).toEqual([['servers_summary', undefined], ['server_traffic', 2], ['server_logs', 2]])
  await act(async () => { fireEvent.click(screen.getByRole('link', { name: '用户' })) })
  expect(topics()).toEqual([])
  expect(getServerTraffic).toHaveBeenCalledTimes(2)
  expect(sockets).toHaveLength(1)
})
