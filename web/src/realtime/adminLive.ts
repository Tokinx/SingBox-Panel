import { useEffect, useRef, useSyncExternalStore } from 'react'
import { errMsg, getServersSummary } from '../api'
import { useAuth } from '../store'
import type { ServersSummary } from '../types'
import { useSSE, type SSEMessage } from '../useSSE'

type Topic = 'server_traffic' | 'server_logs' | 'servers_summary'
type Listener = { topic: Topic; server_id?: number; session_id?: string; lines?: number; receive?: (event: SSEMessage) => void }
type State = { paused?: boolean; trafficID?: number; trafficConnected?: boolean; summary?: ServersSummary; error?: string; connected: boolean; fallback: boolean }
const empty: State = { connected: false, fallback: false }
const listeners = new Set<Listener>()
const observers = new Set<() => void>()
let state = empty
const observe = (cb: () => void) => { observers.add(cb); return () => { observers.delete(cb) } }
const snapshot = () => state
// Summary changes should not rerender the chart or reparse the log viewer.
let transport = empty
const transportSnapshot = () => transport
function update(change: Partial<State>) {
  state = { ...state, ...change }
  if (state.paused !== transport.paused || state.connected !== transport.connected || state.fallback !== transport.fallback ||
      state.trafficID !== transport.trafficID || state.trafficConnected !== transport.trafficConnected) {
    const { paused, connected, fallback, trafficID, trafficConnected } = state
    transport = { paused, connected, fallback, trafficID, trafficConnected }
  }
  observers.forEach(cb => cb())
}

let socket: WebSocket | undefined
let retry: number | undefined
let hidden: number | undefined
let timeout: number | undefined
let stable: number | undefined
let poll: number | undefined
let request: AbortController | undefined
let failures = 0
let attempts = 0
let paused = false
let session: { userID: number } | undefined
let sentTopics = ''
let pendingSync = false
let acknowledged = ''
let sent = ''
const awaitingAuth: string[] = []
let rotation: Promise<void> | undefined

// The password/passkey transaction can close the old socket before its HTTP
// response reaches the browser. Let the caller install the replacement first.
export function beginRotation() {
  let finish!: () => void
  const pending = new Promise<void>(resolve => { finish = resolve })
  rotation = pending
  return () => { if (rotation === pending) rotation = undefined; finish() }
}

function topics() {
  const unique = new Map<Topic, Listener>()
  listeners.forEach(l => unique.set(l.topic, l))
  return [...unique.values()]
}
function send(type: 'auth' | 'reauth' | 'subscribe') {
  if (socket?.readyState !== 1) return
  if (type !== 'subscribe') {
    sent = useAuth.getState().token ?? ''
    awaitingAuth.push(sent)
  }
  // Background tabs release high-frequency telemetry immediately. Keep
  // summary and log subscriptions during the normal disconnect grace period.
  const subscriptions = topics().filter(t => !document.hidden || t.topic !== 'server_traffic')
  const key = JSON.stringify(subscriptions)
  if (type === 'subscribe' && key === sentTopics) return
  sentTopics = key
  socket.send(JSON.stringify({ type, token: type === 'subscribe' ? undefined : sent, subscriptions }))
}
function wantsSummary() {
  return topics().some(t => t.topic === 'servers_summary')
}
function stopPolling() {
  window.clearInterval(poll)
  poll = undefined
  request?.abort()
  request = undefined
}
export async function refreshSummary() {
  if (!session || request || document.hidden || !wantsSummary()) return
  if (!state.fallback && socket) return
  const controller = new AbortController()
  request = controller
  try {
    const summary = await getServersSummary(controller.signal)
    if (!controller.signal.aborted) update({ summary, error: undefined })
  } catch (e) {
    if (!controller.signal.aborted) update({ error: errMsg(e) })
  } finally {
    if (request === controller) request = undefined
  }
}
function fallback() {
  update({ fallback: true })
  startPolling()
}
function startPolling() {
  if (state.fallback && !document.hidden && wantsSummary() && poll === undefined) {
    void refreshSummary()
    poll = window.setInterval(refreshSummary, 10_000)
  }
}
function disconnect() {
  window.clearTimeout(retry)
  window.clearTimeout(timeout)
  retry = undefined
  window.clearTimeout(stable)
  const old = socket
  socket = undefined
  acknowledged = sent = sentTopics = ''
  awaitingAuth.length = 0
  old?.close()
  update({ connected: false, paused })
}
function reconnect(handshakeFailed = true) {
  if (!session || paused || document.hidden) return
  if (handshakeFailed && ++failures >= 3) fallback()
  const delay = state.fallback ? 60_000 : Math.min(30_000, 1000 * 2 ** attempts++)
  retry = window.setTimeout(connect, delay)
}
function deliver(id: number, event: SSEMessage, logSession?: string) {
  for (const l of listeners) {
    if (l.server_id !== id) continue
    const log = event.kind === 'log' || event.kind === 'log_error'
    if (log !== (l.topic === 'server_logs') || (logSession && l.session_id !== logSession)) continue
    l.receive?.(event)
  }
}
function connect() {
  window.clearTimeout(retry)
  retry = undefined
  const owner = session
  if (!owner || socket || document.hidden || paused) return
  if (typeof WebSocket === 'undefined') { fallback(); return }
  const url = new URL('/api/admin/live/ws', location.href)
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
  let ws: WebSocket
  try { ws = new WebSocket(url) } catch { reconnect(); return }
  socket = ws
  timeout = window.setTimeout(() => {
    if (socket === ws) { disconnect(); reconnect() }
  }, 8000)
  ws.onopen = () => { if (socket === ws) send('auth') }
  ws.onmessage = ({ data }) => {
    if (socket !== ws) return
    let m
    try { m = JSON.parse(data) } catch { ws.close(); return }
    if (m.type === 'auth_ok') {
      window.clearTimeout(timeout)
      acknowledged = awaitingAuth.shift() ?? sent
      failures = 0
      window.clearTimeout(stable)
      stable = window.setTimeout(() => { attempts = 0 }, 30_000)
      stopPolling()
      update({ connected: true, fallback: false, error: undefined })
      return
    }
    if (!state.connected) return
    if ((m.type === 'summary_snapshot' || m.type === 'summary_delta') && !wantsSummary()) return
    if (m.type === 'summary_snapshot') update({ summary: m.data })
    else if (m.type === 'summary_delta' && state.summary) {
      const rows = new Map(state.summary.servers.map(s => [s.id, s]))
      for (const row of m.servers) rows.set(row.id, row)
      const order: number[] = m.order ?? [...rows.keys()]
      update({ summary: { users_total: m.users_total, latest_agent_version: m.latest_agent_version,
        servers: order.map(id => rows.get(id)!).filter(Boolean) } })
    } else if (m.type === 'log_error') {
      deliver(m.server_id, { kind: 'log_error', ts: Date.now(), data: null })
    } else {
      if (m.type === 'traffic_backlog') deliver(m.server_id, { kind: 'reset', ts: Date.now(), data: null })
      for (const event of m.events ?? (m.event ? [m.event] : [])) deliver(m.server_id, event, m.session_id)
      if (m.dropped) deliver(m.server_id, { kind: 'log', ts: Date.now(), data: { msg: '已跳过 ' + m.dropped + ' 条日志' } }, m.session_id)
    }
  }
  ws.onclose = async ({ code }) => {
    if (socket !== ws) return
    const old = acknowledged || awaitingAuth[0] || sent
    const ready = state.connected
    disconnect()
    if (code === 4401) {
      await rotation
      if (session !== owner || socket) return
      const auth = useAuth.getState()
      if (auth.token && auth.token !== old) connect()
      else auth.logout()
      return
    }
    reconnect(!ready)
  }
}
function resume() {
  window.clearTimeout(hidden)
  if (sentTopics) send('subscribe')
  if (document.hidden) {
    if (state.fallback) {
      paused = true
      disconnect()
      stopPolling()
      return
    }
    hidden = window.setTimeout(() => { paused = true; disconnect(); stopPolling() }, 30_000)
    return
  }
  paused = false
  if (state.paused) update({ paused: false })
  startPolling()
  connect()
}
function endSession() {
  session = undefined
  rotation = undefined
  window.clearTimeout(hidden)
  document.removeEventListener('visibilitychange', resume)
  window.removeEventListener('online', resume)
  stopPolling()
  paused = false
  failures = attempts = 0
  state = transport = empty
  disconnect()
}

// The protected layout owns the transport. Routes only own their topics.
export function useAdminLiveSession() {
  useEffect(() => {
    function syncAuth() {
      const { token, user } = useAuth.getState()
      if (!token || user?.role !== 'admin') {
        if (session) endSession()
        return
      }
      if (session && session.userID === user.id) {
        if (socket?.readyState === 1) send('reauth')
        else connect()
        return
      }
      if (session) endSession()
      const owner = { userID: user.id }
      session = owner
      const traffic = topics().find(t => t.topic === 'server_traffic')
      if (traffic) update({ trafficID: traffic.server_id, trafficConnected: false })
      document.addEventListener('visibilitychange', resume)
      window.addEventListener('online', resume)
      // StrictMode can mount and immediately dispose the first effect.
      queueMicrotask(() => { if (session === owner) resume() })
    }
    const unwatch = useAuth.subscribe((next, prev) => {
      if (next.token !== prev.token || next.user?.id !== prev.user?.id || next.user?.role !== prev.user?.role) syncAuth()
    })
    syncAuth()
    return () => {
      unwatch()
      endSession()
    }
  }, [])
}

// React cleans up the outgoing route before mounting the next one. Send only
// the final set so a shared summary keeps its delta stream across that gap.
function syncTopics() {
  if (pendingSync) return
  pendingSync = true
  queueMicrotask(() => {
    pendingSync = false
    if (!session) return
    if (!wantsSummary()) {
      stopPolling()
      if (state.summary || state.error) update({ summary: undefined, error: undefined })
    } else startPolling()
    send('subscribe')
  })
}
function subscribe(l: Listener) {
  listeners.add(l)
  if (l.topic === 'server_traffic') update({ trafficID: l.server_id, trafficConnected: false })
  syncTopics()
  return () => {
    listeners.delete(l)
    if (l.topic === 'server_traffic') update({ trafficID: topics().find(t => t.topic === 'server_traffic')?.server_id, trafficConnected: false })
    syncTopics()
  }
}

// Keep a committed drag order visible while its matching delta is in flight.
// Never overwrite a concurrently added or deleted row.
export function applySavedOrder(ids: number[]) {
  if (!state.summary || state.summary.servers.length !== ids.length) return
  const rows = new Map(state.summary.servers.map(row => [row.id, row]))
  if (!ids.every(id => rows.has(id))) return
  update({ summary: { ...state.summary, servers: ids.map(id => rows.get(id)!) } })
}

export function useServersSummary() {
  const current = useSyncExternalStore(observe, snapshot)
  useEffect(() => subscribe({ topic: 'servers_summary' }), [])
  return { ...current, refresh: refreshSummary }
}

export function useServerLive(topic: 'server_traffic' | 'server_logs', id: number | null, enabled: boolean,
  receive: (event: SSEMessage) => void, lines?: number) {
  const callback = useRef(receive)
  callback.current = receive
  const current = useSyncExternalStore(observe, transportSnapshot)
  useEffect(() => {
    if (!enabled || !id) return
    return subscribe({ topic, server_id: id, lines, receive: e => callback.current(e),
      session_id: topic === 'server_logs' ? crypto.randomUUID?.() ?? 'logs-' + Date.now() + Math.random().toString(36).slice(2) : undefined })
  }, [topic, id, enabled, lines])
  const traffic = current.trafficID === id
  const sse = useSSE('/api/admin/servers/' + id + '/traffic/live',
    enabled && !!id && !current.paused && current.fallback && (topic === 'server_traffic' || !traffic), e => { if (id) deliver(id, e) })
  useEffect(() => {
    if (enabled && topic === 'server_traffic' && current.fallback) update({ trafficConnected: sse.connected })
  }, [enabled, topic, current.fallback, sse.connected, id])
  const connected = topic === 'server_logs' && traffic ? !!current.trafficConnected : sse.connected
  return { connected: !current.paused && (current.fallback ? connected : current.connected), fallback: !!current.fallback && !current.paused }
}
