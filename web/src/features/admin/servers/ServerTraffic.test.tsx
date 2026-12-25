import { mountFallbackSession } from '../../../realtime/testSession'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { getServerTraffic } from '../../../api'
import type { TrafficPoint, TrafficRange, TrafficSeries } from '../../../types'
import { useSSE, type SSEMessage } from '../../../useSSE'
import ServerTraffic, { TrafficTrend } from './ServerTraffic'

vi.mock('../../../api', () => ({
  getServerTraffic: vi.fn(),
  errMsg: (error: Error) => error.message,
  isCanceledRequest: () => false,
}))
vi.mock('../../../useSSE', () => ({ useSSE: vi.fn() }))

const SERVER_TS = Date.UTC(2026, 9, 25, 10, 0, 0)
const rates = { upload_rate: 512, download_rate: 1024 }
let monotonicMs = 0
let onTraffic: (message: SSEMessage) => void

beforeEach(mountFallbackSession)
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
  vi.setSystemTime(SERVER_TS)
  monotonicMs = 1000
  vi.spyOn(performance, 'now').mockImplementation(() => monotonicMs)
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  })
  vi.mocked(getServerTraffic).mockImplementation(() => new Promise(() => {}))
  vi.mocked(useSSE).mockImplementation((_url, _enabled, onMessage) => {
    onTraffic = onMessage
    return { connected: true }
  })
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

function emit(message: Partial<SSEMessage> = {}) {
  act(() => onTraffic({ kind: 'traffic', ts: SERVER_TS, age_ms: 0, data: rates, ...message }))
}

function advance(milliseconds: number) {
  act(() => {
    monotonicMs += milliseconds
    vi.advanceTimersByTime(milliseconds)
  })
}

function expectRates(active: boolean) {
  const card = screen.getByRole('group', { name: 'sing-box 实时速率' })
  expect(within(card).getByText(active ? '↓ 1.00 KB/s' : '↓ 0 B/s')).toBeTruthy()
  expect(within(card).getByText(active ? '↑ 512 B/s' : '↑ 0 B/s')).toBeTruthy()
}

describe('live traffic freshness', () => {
  it.each([-120_000, 120_000])('expires samples after 15 seconds with browser clock offset %d ms', (offset) => {
    vi.setSystemTime(SERVER_TS + offset)
    render(<ServerTraffic serverId={1} />)
    emit()
    expectRates(true)

    advance(12_000)
    expectRates(true)
    advance(3000)
    expectRates(false)

    const chart = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    expect(within(chart).getByText('10:00:00')).toBeTruthy()
    expect(within(chart).getByText('10:00:15')).toBeTruthy()
  })

  it('ignores forward and backward changes to the browser wall clock', () => {
    render(<ServerTraffic serverId={1} />)
    emit()
    vi.setSystemTime(SERVER_TS + 12 * 60 * 60 * 1000)
    advance(6000)
    expectRates(true)

    vi.setSystemTime(SERVER_TS - 12 * 60 * 60 * 1000)
    advance(6000)
    expectRates(true)
    advance(3000)
    expectRates(false)
  })

  it('expires stale backlog immediately without refreshing its baseline with synthetic zero points', () => {
    vi.setSystemTime(SERVER_TS - 120_000)
    render(<ServerTraffic serverId={1} />)
    emit({ age_ms: 60_000 })
    expectRates(false)
    const chart = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    expect(within(chart).getByText('10:01:00')).toBeTruthy()
    expect(chart.querySelector('.tr-line-download')!.getAttribute('points')!.split(' ')).toHaveLength(2)

    advance(3000)
    expectRates(false)
    expect(within(chart).getByText('10:01:03')).toBeTruthy()
    expect(chart.querySelector('.tr-line-download')!.getAttribute('points')!.split(' ')).toHaveLength(2)

    emit({ ts: SERVER_TS + 63_000 })
    expectRates(true)
    advance(15_000)
    expectRates(false)
  })

  it.each([undefined, Number.NaN, -1])('starts freshness on receipt when server age is %s', (age) => {
    vi.setSystemTime(SERVER_TS + 120_000)
    render(<ServerTraffic serverId={1} />)
    emit({ age_ms: age })
    expectRates(true)
    advance(15_000)
    expectRates(false)
  })

  it('clears an unavailable sample immediately and accepts the next live sample', () => {
    render(<ServerTraffic serverId={1} />)
    emit()
    expectRates(true)
    emit({ data: null })
    expectRates(false)
    advance(3000)
    emit({ ts: SERVER_TS + 3000 })
    expectRates(true)
  })

  it('updates both host cards without reloading history and expires only the live gauges', async () => {
    const onDataChange = vi.fn()
    const { rerender } = render(<ServerTraffic serverId={1} onDataChange={onDataChange} />)
    const calls = onDataChange.mock.calls.length
    const host = {
      sample_at: new Date(SERVER_TS).toISOString(), cpu_percent: 23, cores: 4,
      mem_used: 1024, mem_total: 2048, load1: 0.5, tcp: 77, udp: 9,
      rate: { upload: 100, download: 200 }, traffic_reset_day: 1,
      cycle: { start: '2026-10-01', next: '2026-11-01', host: { upload: 1024, download: 2048 } },
    }
    emit({ kind: 'host', data: host, age_ms: 5_000 })
    expect(screen.getByText('23.0%')).toBeTruthy()
    expect(screen.getByText('77')).toBeTruthy()
    expect(screen.getByText('200 B/s')).toBeTruthy()
    expect(screen.getByText('3.00 KB')).toBeTruthy()
    emit({ kind: 'host', ts: SERVER_TS - 1, data: { ...host, cpu_percent: 1 } })
    expect(screen.getByText('23.0%')).toBeTruthy()
    advance(40_000)
    expect(screen.queryByText('200 B/s')).toBeNull()
    expect(screen.queryByText('23.0%')).toBeNull()
    expect(screen.getByText('3.00 KB')).toBeTruthy()
    emit({ kind: 'host', ts: SERVER_TS + 46_000, data: host })
    expect(screen.getByText('23.0%')).toBeTruthy()
    emit({ kind: 'host', ts: SERVER_TS + 47_000, data: null })
    expect(screen.queryByText('77')).toBeNull()
    expect(getServerTraffic).toHaveBeenCalledTimes(1)
    expect(onDataChange).toHaveBeenCalledTimes(calls)
    rerender(<ServerTraffic serverId={2} />)
    expect(screen.queryByText('3.00 KB')).toBeNull()
  })

  it('keeps proxy totals out of the host summary when the agent has no network sample', async () => {
    vi.mocked(getServerTraffic).mockResolvedValueOnce({
      available: false, range: '24h', step_seconds: 3600, traffic_reset_day: 1, updated_at: null,
      upload: 0, download: 0, upload_rate: 0, download_rate: 0, tcp_connections: 0, udp_connections: 0, points: [], ports: [],
      cycle: { start: '2026-10-01', next: '2026-11-01', proxy: { upload: 1024, download: 1024 } },
    })
    render(<ServerTraffic serverId={1} />)
    await act(async () => {})
    const network = within(screen.getByRole('region', { name: '整机网卡' }))
    expect(network.getByText('暂无网卡数据')).toBeTruthy()
    expect(network.queryByText('2.00 KB')).toBeNull()
    expect(screen.queryByText('2.00 KB')).toBeNull()
  })

  it('renders combined server load/memory and period traffic metrics and forwards traffic series to parent', async () => {
    const series = {
      available: true,
      cycle: { start: '2026-09-30T00:00:00Z', next: '2026-10-31T00:00:00Z', host: { upload: 1024, download: 4096 }, proxy: { upload: 1024, download: 3072 } },
      host: { rate: { download: 8192, upload: 256 }, sample_at: '2026-10-25T10:00:00Z', cpu_percent: 21, cores: 2, load1: 0.42, mem_used: 512 * 1024 * 1024, mem_total: 1024 * 1024 * 1024, uptime: 86400, disk_used: 1, disk_total: 4, swap_used: 0, swap_total: 0, tcp: 293, udp: 0 },
      range: '24h' as const,
      step_seconds: 3600,
      traffic_reset_day: 1,
      updated_at: '2026-10-25T10:00:00Z',
      upload: 1024,
      download: 2048,
      upload_rate: 0,
      download_rate: 0,
      tcp_connections: 0,
      udp_connections: 0,
      points: [],
      ports: [],
    }
    vi.mocked(getServerTraffic).mockResolvedValueOnce(series)
    const onDataChange = vi.fn()
    render(
      <ServerTraffic
        serverId={1}
        server={{ id: 1, name: 'Alpha', online: true, load1: 0.42, mem_used: 512 * 1024 * 1024, mem_total: 1024 * 1024 * 1024 } as any}
        onDataChange={onDataChange}
      />,
    )
    await act(async () => {})
    expect(onDataChange).toHaveBeenLastCalledWith(series)
    expect(screen.getByLabelText('下次重置').textContent).toBe('2026-10-31 · 6 天后')
    const network = within(screen.getByRole('region', { name: '整机网卡' }))
    expect(network.getByText('5.00 KB')).toBeTruthy()
    const upload = network.getByRole('group', { name: '上传' })
    const download = network.getByRole('group', { name: '下载' })
    const sockets = within(network.getByRole('group', { name: '整机套接字' }))
    expect(sockets.getByText('293').closest('footer')).toBe(screen.getByLabelText('下次重置').closest('footer'))
    expect(sockets.getByText('0')).toBeTruthy()
    expect(within(upload).getByText('上传')).toBeTruthy()
    expect(within(upload).getByText('1.00 KB')).toBeTruthy()
    expect(within(upload).getByText('256 B/s')).toBeTruthy()
    expect(within(download).getByText('下载')).toBeTruthy()
    expect(within(download).getByText('4.00 KB')).toBeTruthy()
    expect(within(download).getByText('8.00 KB/s')).toBeTruthy()
    expect(network.queryByText(/sing-box/)).toBeNull()
    const history = screen.getByText('历史用量').closest('section')!
    expect(screen.getByRole('heading', { name: '实时速度' })).toBeTruthy()
    expect(within(history).queryByText(/本期累计/)).toBeNull()
    expect(within(history).queryByText('4.00 KB')).toBeNull()
    expect(within(screen.getByText('CPU').parentElement!).getByText('21.0%')).toBeTruthy()
    expect(screen.getByText('2 核')).toBeTruthy()
    expect(screen.getByText('25%')).toBeTruthy()
    const periodCard = screen.getByText('合计').parentElement!
    expect(within(periodCard).getByText('3.00 KB')).toBeTruthy()
    expect(within(periodCard).getByText('2.00 KB')).toBeTruthy()
    expect(within(periodCard).getByText('1.00 KB')).toBeTruthy()
    expect(within(screen.getByText('负载')).getByText('0.42')).toBeTruthy()
    const memCard = screen.getByText('内存').parentElement!
    expect(within(memCard).getByText('50%')).toBeTruthy()
    expect(within(memCard).getByText('512.00 MB / 1.00 GB')).toBeTruthy()
    emit({ kind: 'host', ts: SERVER_TS + 3000, data: { ...series.host, cpu_percent: 67, traffic_reset_day: 1, cycle: series.cycle } })
    vi.mocked(getServerTraffic).mockResolvedValueOnce(series)
    await act(async () => { advance(60_000) })
    expect(screen.queryByText('21.0%')).toBeNull()
    expect(screen.getByText('5.00 KB')).toBeTruthy()
  })
})

function mockChartWidth(width: number, height = 250, svgHeight = height) {
  return vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    if (this.classList?.contains('tr-chart') || this.tagName.toLowerCase() === 'svg') {
      return {
        left: 0,
        top: 0,
        width,
        height: this.tagName.toLowerCase() === 'svg' ? svgHeight : height,
        right: width,
        bottom: this.tagName.toLowerCase() === 'svg' ? svgHeight : height,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      } as DOMRect
    }
    return {
      left: 0,
      top: 0,
      width: 0,
      height: 0,
      right: 0,
      bottom: 0,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect
  })
}

function makePoint(hourOffset: number, download: number, upload: number, stepSeconds = 3600): TrafficPoint {
  return {
    time: new Date(SERVER_TS + hourOffset * stepSeconds * 1000).toISOString(),
    download,
    upload,
    download_rate: 0,
    upload_rate: 0,
    tcp_connections: 0,
    udp_connections: 0,
  }
}

function makeSeries(points: TrafficPoint[], range: TrafficRange = '24h', stepSeconds = 3600): TrafficSeries {
  const download = points.reduce((sum, p) => sum + p.download, 0)
  const upload = points.reduce((sum, p) => sum + p.upload, 0)
  return {
    available: true,
    range,
    step_seconds: stepSeconds,
    traffic_reset_day: 1,
    updated_at: '2026-10-25T10:00:00Z',
    upload,
    download,
    upload_rate: 0,
    download_rate: 0,
    tcp_connections: 0,
    udp_connections: 0,
    points,
    ports: [],
  }
}

function parseBarPathBox(d: string): {
  minX: number
  maxX: number
  minY: number
  maxY: number
  width: number
  height: number
  hasArc: boolean
} {
  expect(d).not.toMatch(/NaN|Infinity/)
  const tokens = d.match(/[MAHVZ]|-?\d+(?:\.\d+)?/g) ?? []
  const xs: number[] = []
  const ys: number[] = []
  let curX = 0
  let curY = 0
  let hasArc = false
  let i = 0
  while (i < tokens.length) {
    const cmd = tokens[i]
    i += 1
    if (cmd === 'M') {
      curX = Number(tokens[i])
      curY = Number(tokens[i + 1])
      xs.push(curX)
      ys.push(curY)
      i += 2
    } else if (cmd === 'H') {
      curX = Number(tokens[i])
      xs.push(curX)
      ys.push(curY)
      i += 1
    } else if (cmd === 'V') {
      curY = Number(tokens[i])
      xs.push(curX)
      ys.push(curY)
      i += 1
    } else if (cmd === 'A') {
      hasArc = true
      curX = Number(tokens[i + 5])
      curY = Number(tokens[i + 6])
      xs.push(curX)
      ys.push(curY)
      i += 7
    }
  }
  const minX = Math.min(...xs)
  const maxX = Math.max(...xs)
  const minY = Math.min(...ys)
  const maxY = Math.max(...ys)
  return { minX, maxX, minY, maxY, width: maxX - minX, height: maxY - minY, hasArc }
}

function assertNoInvalidSvgNumbers(svg: Element) {
  const viewBox = svg.getAttribute('viewBox') ?? ''
  expect(viewBox).not.toMatch(/NaN|Infinity/)
  const numAttrs = ['d', 'x', 'y', 'x1', 'x2', 'y1', 'y2', 'width', 'height', 'cx', 'cy', 'rx', 'points']
  svg.querySelectorAll('path, rect, line, text, polyline, polygon, circle').forEach((el) => {
    numAttrs.forEach((attr) => {
      const val = el.getAttribute(attr)
      if (val === null) return
      expect(val, `${el.tagName} ${attr}="${val}"`).not.toMatch(/NaN|Infinity/)
      if (attr === 'width' || attr === 'height' || attr === 'rx') {
        expect(Number(val), `${el.tagName} ${attr}`).toBeGreaterThanOrEqual(0)
      }
    })
  })
}

function dispatchTouch(
  target: Element,
  type: 'touchstart' | 'touchmove' | 'touchend' | 'touchcancel',
  clientX?: number,
  clientY = 100,
) {
  const touches = clientX === undefined ? [] : [{ clientX, clientY }]
  const event = new Event(type, { bubbles: true, cancelable: true })
  Object.defineProperty(event, 'touches', { value: touches })
  fireEvent(target, event)
}

describe('historical usage stacked bar chart', () => {
  it('renders accessible bar chart and standalone bar legend while preserving live line legend', async () => {
    mockChartWidth(600)
    const points = [
      makePoint(0, 2048, 1024),
      makePoint(1, 4096, 2048),
      makePoint(2, 1024, 512),
    ]
    vi.mocked(getServerTraffic).mockResolvedValueOnce(makeSeries(points))
    render(<ServerTraffic serverId={1} />)
    await act(async () => {})

    const usageChart = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    expect(usageChart.querySelector('title')).toBeNull()

    const usagePanel = usageChart.closest('.tr-panel')!
    const head = usagePanel.querySelector('.tr-panel-head')!
    const legend = usagePanel.querySelector('.tr-legend.tr-legend-bar')!
    const chartWrap = usagePanel.querySelector('.tr-chart')!
    expect(head.nextElementSibling).toBe(legend)
    expect(legend.nextElementSibling).toBe(chartWrap)
    expect(head.querySelector('.tr-legend')).toBeNull()
    expect(within(head as HTMLElement).getByText('历史用量')).toBeTruthy()
    expect(within(head as HTMLElement).getByText('UTC')).toBeTruthy()
    expect(within(legend as HTMLElement).getByText('下载')).toBeTruthy()
    expect(within(legend as HTMLElement).getByText('上传')).toBeTruthy()
    const swatches = legend.querySelectorAll('i')
    expect(swatches).toHaveLength(2)
    swatches.forEach((swatch) => expect(swatch.getAttribute('aria-hidden')).toBe('true'))

    const rateChart = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    const ratePanel = rateChart.closest('.tr-panel')!
    const rateLegend = ratePanel.querySelector('.tr-panel-head .tr-legend')!
    expect(rateLegend).toBeTruthy()
    expect(rateLegend.classList.contains('tr-legend-bar')).toBe(false)
  })

  it('renders stacked bars accurately across 24h, 7d, 30d, single-bucket, zero-slot, and unmeasured states', () => {
    const mixed24h = Array.from({ length: 24 }, (_, i) => {
      if (i === 1) return makePoint(i, 4096, 0)
      if (i === 2) return makePoint(i, 0, 4096)
      if (i === 3) return makePoint(i, 0, 0)
      return makePoint(i, (i + 1) * 1024, (i + 1) * 512)
    })

    mockChartWidth(600)
    const { rerender } = render(<TrafficTrend points={mixed24h} range="24h" stepSeconds={3600} mode="usage" />)
    let svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)

    // Zero bucket (index 3) renders no bar group or paths.
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(23)
    expect(svg.querySelector('[data-bar-index="3"]')).toBeNull()

    // Download-only bucket (index 1): square-cornered download bar, no upload bar.
    const downOnly = svg.querySelector('[data-bar-index="1"]')!
    expect(downOnly.querySelector('.tr-bar-upload')).toBeNull()
    const downOnlyBox = parseBarPathBox(downOnly.querySelector('.tr-bar-download')!.getAttribute('d')!)
    expect(downOnlyBox.hasArc).toBe(false)

    // Upload-only bucket (index 2): square-cornered upload bar, no download bar.
    const upOnly = svg.querySelector('[data-bar-index="2"]')!
    expect(upOnly.querySelector('.tr-bar-download')).toBeNull()
    const upOnlyBox = parseBarPathBox(upOnly.querySelector('.tr-bar-upload')!.getAttribute('d')!)
    expect(upOnlyBox.hasArc).toBe(false)

    // Stacked bucket (index 0): download below and upload on top, both square-cornered.
    const stacked = svg.querySelector('[data-bar-index="0"]')!
    const stackedDown = parseBarPathBox(stacked.querySelector('.tr-bar-download')!.getAttribute('d')!)
    const stackedUp = parseBarPathBox(stacked.querySelector('.tr-bar-upload')!.getAttribute('d')!)
    expect(stackedDown.hasArc).toBe(false)
    expect(stackedUp.hasArc).toBe(false)
    expect(stackedDown.minY).toBeGreaterThan(stackedUp.maxY)
    expect(stackedDown.width).toBeGreaterThanOrEqual(2)
    expect(stackedDown.width).toBeLessThanOrEqual(28)

    // Edge x-axis labels clamp inside [left, left + chartWidth].
    const xLabels24h = Array.from(svg.querySelectorAll('text.tr-axis-label')).filter((el) => Number(el.getAttribute('y')) === 240)
    expect(Number(xLabels24h[0].getAttribute('x'))).toBeGreaterThanOrEqual(56)
    expect(xLabels24h[0].getAttribute('text-anchor')).toBe('start')
    expect(Number(xLabels24h[xLabels24h.length - 1].getAttribute('x'))).toBeLessThanOrEqual(574)
    expect(xLabels24h[xLabels24h.length - 1].getAttribute('text-anchor')).toBe('end')

    // 7d
    const pts7d = Array.from({ length: 7 }, (_, i) => makePoint(i, 2048 * (i + 1), 1024 * (i + 1), 86400))
    rerender(<TrafficTrend points={pts7d} range="7d" stepSeconds={86400} mode="usage" />)
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(7)

    // 30d at desktop 600px and mobile 375px
    const pts30d = Array.from({ length: 30 }, (_, i) => makePoint(i, 4096 * (i + 1), 2048 * (i + 1), 86400))
    rerender(<TrafficTrend points={pts30d} range="30d" stepSeconds={86400} mode="usage" />)
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(30)
    const slot30Desktop = (600 - 56 - 26) / 30
    const first30Desktop = parseBarPathBox(svg.querySelector('[data-bar-index="0"] .tr-bar-download')!.getAttribute('d')!)
    expect(first30Desktop.width).toBeGreaterThanOrEqual(2)
    expect(first30Desktop.width).toBeLessThanOrEqual(28)
    expect(first30Desktop.width).toBeLessThanOrEqual(slot30Desktop - 1 + 0.02)

    cleanup()
    mockChartWidth(375)
    const { rerender: rerenderMobile } = render(<TrafficTrend points={pts30d} range="30d" stepSeconds={86400} mode="usage" />)
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    const slot30Mobile = (375 - 56 - 26) / 30
    const first30Mobile = parseBarPathBox(svg.querySelector('[data-bar-index="0"] .tr-bar-download')!.getAttribute('d')!)
    expect(first30Mobile.width).toBeGreaterThanOrEqual(2)
    expect(first30Mobile.width).toBeLessThanOrEqual(28)
    expect(first30Mobile.width).toBeLessThanOrEqual(slot30Mobile - 1 + 0.02)

    // Single bucket
    rerenderMobile(<TrafficTrend points={[makePoint(0, 8192, 4096)]} range="24h" stepSeconds={3600} mode="usage" />)
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(1)
    const xLabels1 = Array.from(svg.querySelectorAll('text.tr-axis-label')).filter((el) => Number(el.getAttribute('y')) === 240)
    expect(xLabels1).toHaveLength(1)
    expect(xLabels1[0].getAttribute('text-anchor')).toBe('middle')

    // 0 points direct protection
    rerenderMobile(<TrafficTrend points={[]} range="24h" stepSeconds={3600} mode="usage" />)
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(0)

    // Unmeasured fallback width = 1
    cleanup()
    vi.restoreAllMocks()
    render(<TrafficTrend points={pts30d} range="30d" stepSeconds={86400} mode="usage" />)
    assertNoInvalidSvgNumbers(screen.getByRole('img', { name: '上传下载历史用量柱状图' }))
  })

  it('enforces >= 2px minimum visible height, 1px gap, and safe height clamping for tiny non-zero segments', () => {
    mockChartWidth(600)
    const huge = 100 * 1024 ** 3
    const tiny = 1024
    render(
      <TrafficTrend
        points={[makePoint(0, huge, tiny), makePoint(1, tiny, tiny)]}
        range="24h"
        stepSeconds={3600}
        mode="usage"
      />,
    )
    const svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })

    const bar0 = svg.querySelector('[data-bar-index="0"]')!
    const down0 = parseBarPathBox(bar0.querySelector('.tr-bar-download')!.getAttribute('d')!)
    const up0 = parseBarPathBox(bar0.querySelector('.tr-bar-upload')!.getAttribute('d')!)
    expect(down0.height).toBeGreaterThanOrEqual(2)
    expect(up0.height).toBeGreaterThanOrEqual(2)
    expect(up0.minY).toBeGreaterThanOrEqual(18)
    expect(down0.maxY).toBe(216)
    expect(down0.minY - up0.maxY).toBeCloseTo(1, 1)

    const bar1 = svg.querySelector('[data-bar-index="1"]')!
    const down1 = parseBarPathBox(bar1.querySelector('.tr-bar-download')!.getAttribute('d')!)
    const up1 = parseBarPathBox(bar1.querySelector('.tr-bar-upload')!.getAttribute('d')!)
    expect(down1.height).toBeGreaterThanOrEqual(2)
    expect(up1.height).toBeGreaterThanOrEqual(2)
    expect(up1.minY).toBeGreaterThanOrEqual(18)
    expect(down1.maxY).toBe(216)
    expect(down1.minY - up1.maxY).toBeCloseTo(1, 1)
  })

  it('renders no bars and avoids 1 B pseudo-ticks on all-zero series while supporting 0 B hover tooltip', async () => {
    mockChartWidth(600)
    const zeros = Array.from({ length: 24 }, (_, i) => makePoint(i, 0, 0))
    vi.mocked(getServerTraffic).mockResolvedValueOnce(makeSeries(zeros))
    render(<ServerTraffic serverId={1} />)
    await act(async () => {})

    const svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    expect(svg.querySelectorAll('.tr-bar-download')).toHaveLength(0)
    expect(svg.querySelectorAll('.tr-bar-upload')).toHaveLength(0)
    expect(svg.querySelectorAll('.tr-grid-line')).toHaveLength(4)
    expect(svg.querySelectorAll('.tr-grid-baseline')).toHaveLength(1)

    const yLabels = Array.from(svg.querySelectorAll('text.tr-axis-label'))
      .filter((el) => Number(el.getAttribute('y')) < 230)
      .map((el) => el.textContent)
    expect(yLabels).toEqual(['0 B'])
    expect(yLabels).not.toContain('1 B')

    fireEvent.mouseMove(svg, { clientX: 56 + 10 })
    expect(svg.querySelector('.tr-bar-slot-active')).toBeTruthy()
    const tooltip = svg.querySelector('.tr-tooltip')!
    expect(tooltip).toBeTruthy()
    expect(within(tooltip as unknown as HTMLElement).getAllByText('0 B')).toHaveLength(3)
    expect(within(tooltip as unknown as HTMLElement).getByText('合计')).toBeTruthy()
  })

  it('renders empty state text when historical series has zero points', async () => {
    vi.mocked(getServerTraffic).mockResolvedValueOnce(makeSeries([]))
    render(<ServerTraffic serverId={1} />)
    await act(async () => {})

    expect(screen.queryByRole('img', { name: '上传下载历史用量柱状图' })).toBeNull()
    const empty = screen.getByText('暂无数据')
    expect(empty.classList.contains('tr-chart-empty')).toBe(true)
  })

  it('supports hover, zero-slot hit, out-of-bounds clear, touch gestures, and tooltip boundary clamping', () => {
    const width = 320
    const left = 56
    const right = 26
    const chartWidth = width - left - right
    const points = [
      makePoint(0, 2048, 1024),
      makePoint(1, 4096, 2048),
      makePoint(2, 0, 0),
      makePoint(3, 8192, 4096),
    ]
    const slot = chartWidth / points.length

    mockChartWidth(width)
    render(<TrafficTrend points={points} range="24h" stepSeconds={3600} mode="usage" />)
    const svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })

    // Hover first bar
    fireEvent.mouseMove(svg, { clientX: left + slot * 0.5 })
    const band0 = svg.querySelector('.tr-bar-slot-active')!
    expect(Number(band0.getAttribute('x'))).toBeCloseTo(left, 1)
    expect(Number(band0.getAttribute('width'))).toBeCloseTo(slot, 1)
    expect(svg.querySelector('[data-bar-index="0"]')!.classList.contains('is-active')).toBe(true)
    expect(svg.querySelector('[data-bar-index="1"]')!.classList.contains('is-dimmed')).toBe(true)
    expect(svg.querySelector('[data-bar-index="3"]')!.classList.contains('is-dimmed')).toBe(true)
    expect(svg.querySelector('.tr-crosshair')).toBeNull()
    expect(svg.querySelector('.tr-point')).toBeNull()

    const tooltip0 = svg.querySelector('.tr-tooltip')!
    const box0 = tooltip0.querySelector('.tr-tooltip-box')!
    expect(box0.getAttribute('height')).toBe('104')
    expect(Number(box0.getAttribute('x'))).toBeGreaterThanOrEqual(4)
    expect(Number(box0.getAttribute('x')) + Number(box0.getAttribute('width'))).toBeLessThanOrEqual(width - 4)
    expect(tooltip0.querySelector('.tr-tooltip-divider')).toBeTruthy()
    expect(tooltip0.querySelectorAll('rect[width="8"][height="8"]')).toHaveLength(2)
    expect(within(tooltip0 as unknown as HTMLElement).getByText('下载')).toBeTruthy()
    expect(within(tooltip0 as unknown as HTMLElement).getByText('2.00 KB')).toBeTruthy()
    expect(within(tooltip0 as unknown as HTMLElement).getByText('上传')).toBeTruthy()
    expect(within(tooltip0 as unknown as HTMLElement).getByText('1.00 KB')).toBeTruthy()
    expect(within(tooltip0 as unknown as HTMLElement).getByText('合计')).toBeTruthy()
    expect(within(tooltip0 as unknown as HTMLElement).getByText('3.00 KB')).toBeTruthy()
    expect(tooltip0.textContent).not.toContain('/s')

    // Hover middle bar
    fireEvent.mouseMove(svg, { clientX: left + slot * 1.5 })
    expect(svg.querySelector('[data-bar-index="1"]')!.classList.contains('is-active')).toBe(true)
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getByText('6.00 KB')).toBeTruthy()

    // Hover zero-value bucket
    fireEvent.mouseMove(svg, { clientX: left + slot * 2.5 })
    expect(Number(svg.querySelector('.tr-bar-slot-active')!.getAttribute('x'))).toBeCloseTo(left + slot * 2, 1)
    expect(svg.querySelector('[data-bar-index="0"]')!.classList.contains('is-dimmed')).toBe(true)
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getAllByText('0 B')).toHaveLength(3)

    // Hover last bar (verify right boundary clamp)
    fireEvent.mouseMove(svg, { clientX: left + slot * 3.5 })
    const box3 = svg.querySelector('.tr-tooltip-box')!
    expect(Number(box3.getAttribute('x')) + Number(box3.getAttribute('width'))).toBeLessThanOrEqual(width - 4)
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getByText('12.00 KB')).toBeTruthy()

    // Move out of plot area -> clears active state
    fireEvent.mouseMove(svg, { clientX: left - 10 })
    expect(svg.querySelector('.tr-bar-slot-active')).toBeNull()
    expect(svg.querySelector('.tr-tooltip')).toBeNull()
    expect(svg.querySelector('.tr-bar-group.is-dimmed')).toBeNull()

    fireEvent.mouseMove(svg, { clientX: left + slot * 0.5 })
    expect(svg.querySelector('.tr-tooltip')).toBeTruthy()
    fireEvent.mouseMove(svg, { clientX: width - right + 10 })
    expect(svg.querySelector('.tr-tooltip')).toBeNull()

    fireEvent.mouseMove(svg, { clientX: left + slot * 0.5 })
    expect(svg.querySelector('.tr-tooltip')).toBeTruthy()
    fireEvent.mouseLeave(svg)
    expect(svg.querySelector('.tr-tooltip')).toBeNull()

    // Touch start / move / out-of-bounds / end / cancel
    dispatchTouch(svg, 'touchstart', left + slot * 0.5)
    expect(svg.querySelector('.tr-bar-slot-active')).toBeTruthy()
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getByText('3.00 KB')).toBeTruthy()

    dispatchTouch(svg, 'touchmove', left + slot * 3.5)
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getByText('12.00 KB')).toBeTruthy()

    dispatchTouch(svg, 'touchmove', left - 5)
    expect(svg.querySelector('.tr-tooltip')).toBeNull()

    dispatchTouch(svg, 'touchstart', left + slot * 0.5)
    expect(svg.querySelector('.tr-tooltip')).toBeTruthy()
    dispatchTouch(svg, 'touchend')
    expect(svg.querySelector('.tr-tooltip')).toBeNull()

    dispatchTouch(svg, 'touchstart', left + slot * 0.5)
    expect(svg.querySelector('.tr-tooltip')).toBeTruthy()
    dispatchTouch(svg, 'touchcancel')
    expect(svg.querySelector('.tr-tooltip')).toBeNull()
  })

  it('bounds long-running one-second updates to the current minute including both endpoints', () => {
    mockChartWidth(600)
    render(<ServerTraffic serverId={1} />)
    act(() => {
      for (let i = 0; i <= 600; i++) {
        onTraffic({ kind: 'traffic', ts: SERVER_TS + i * 1000, age_ms: 0, data: rates })
      }
    })
    const svg = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    expect(svg.querySelector('.tr-line-download')!.getAttribute('points')!.split(' ')).toHaveLength(61)
    expect(within(svg).getByText('10:09:00')).toBeTruthy()
    expect(within(svg).getByText('10:10:00')).toBeTruthy()
  })

  it('slides a fixed minute across mixed sample intervals and clears stalled data', () => {
    mockChartWidth(600)
    render(<ServerTraffic serverId={1} />)
    const svg = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    const positions = () => svg.querySelector('polyline.tr-line-download')?.getAttribute('points')!
      .split(' ').map(pair => Number(pair.split(',')[0]))
    emit()
    expect(svg.querySelector('circle.tr-line-download')?.getAttribute('cx')).toBe('574')
    expect(positions()).toEqual([574])
    advance(10_000)
    expect(positions()![0]).toBeCloseTo(574 - 518 / 6)
    for (const ms of [10_000, 59_000, 60_000]) emit({ ts: SERVER_TS + ms })
    expect(positions()![0]).toBe(56)
    emit({ ts: SERVER_TS + 61_000 })
    expect(positions()).toHaveLength(5)
    expect(positions()![0]).toBe(56)
    expect(positions()![1]).toBeCloseTo(56 + 518 * 9 / 60)
    expect(within(svg).getByText('10:00:01')).toBeTruthy()
    expect(within(svg).getByText('10:01:01')).toBeTruthy()
    advance(15_000)
    expectRates(false)
    advance(61_000)
    expect(svg.querySelector('.tr-line-download')).toBeNull()
    emit({ age_ms: 120_000 })
    expect(svg.querySelector('.tr-line-download')).toBeNull()
  })

  it('clips a sparse segment continuously without adding a tooltip sample', () => {
    mockChartWidth(600)
    render(<ServerTraffic serverId={1} />)
    emit({ data: { download_rate: 0 } })
    for (let seconds = 10; seconds <= 60; seconds += 10) emit({ ts: SERVER_TS + seconds * 1000 })
    const svg = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    const coords = () => svg.querySelector('.tr-line-download')!.getAttribute('points')!
      .split(' ').map(pair => pair.split(',').map(Number))
    advance(5000)
    const [edge, first] = coords()
    expect(edge).toEqual([56, 117])
    expect(first[0]).toBeCloseTo(56 + 518 * 5 / 60)
    expect(svg.querySelector('.tr-area')!.getAttribute('points')).toMatch(/^56,216 56,117 /)
    fireEvent.mouseMove(svg, { clientX: 56 })
    expect(svg.querySelector('.tr-tooltip')!.textContent).toContain('10:00:10')
    advance(100)
    expect(coords()[1][0]).toBeLessThan(first[0])
    expect(coords()[0][1]).toBeCloseTo(117 - 1.98)
    advance(4900)
    expect(coords()[0]).toEqual([56, 18])
    expect(coords()).toHaveLength(6)
  })

  it('plots idle and live samples at their actual time spacing', () => {
    mockChartWidth(600)
    render(<ServerTraffic serverId={1} />)
    for (const ms of [0, 10_000, 11_000]) emit({ ts: SERVER_TS + ms })
    const svg = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    const [a, b, c] = svg.querySelector('.tr-line-download')!.getAttribute('points')!
      .split(' ').map(pair => Number(pair.split(',')[0]))
    expect(a).toBe(56)
    expect(c).toBe(574)
    expect((b - a) / (c - b)).toBeCloseTo(10)
    fireEvent.mouseMove(svg, { clientX: b })
    expect(Number(svg.querySelector('.tr-crosshair')!.getAttribute('x1'))).toBeCloseTo(b)
  })

  it('preserves mode="rate" area/line trend chart, crosshair, circles, and /s tooltip without regression', () => {
    mockChartWidth(600)
    render(<ServerTraffic serverId={1} />)
    emit({ ts: SERVER_TS })
    emit({ ts: SERVER_TS + 3000 })

    const rateChart = screen.getByRole('img', { name: '上传下载实时速度趋势图' })
    expect(rateChart.querySelector('.tr-area')).toBeTruthy()
    expect(rateChart.querySelector('.tr-line-download')).toBeTruthy()
    expect(rateChart.querySelector('.tr-line-upload')).toBeTruthy()
    expect(rateChart.querySelectorAll('.tr-bar-download')).toHaveLength(0)
    expect(rateChart.querySelectorAll('.tr-bar-upload')).toHaveLength(0)

    fireEvent.mouseMove(rateChart, { clientX: 56 + 10 })
    expect(rateChart.querySelector('.tr-crosshair')).toBeTruthy()
    expect(rateChart.querySelectorAll('.tr-point')).toHaveLength(2)
    const tooltipBox = rateChart.querySelector('.tr-tooltip-box')!
    expect(tooltipBox.getAttribute('height')).toBe('80')
    expect(rateChart.querySelector('.tr-tooltip')!.textContent).toContain('1.00 KB/s')
    expect(rateChart.querySelector('.tr-tooltip')!.textContent).toContain('512 B/s')
  })

  it('maps mobile 315x220 hit-testing accurately under xMidYMid meet fallback and getScreenCTM', () => {
    const width = 315
    const height = 220
    const left = 56
    const right = 26
    const chartWidth = width - left - right
    const points = Array.from({ length: 30 }, (_, i) => makePoint(i, (i + 1) * 1024, (i + 1) * 512, 86400))
    const slot = chartWidth / points.length
    const scale = Math.min(width / width, height / 250)
    const offsetX = (width - width * scale) / 2
    const screenX0 = offsetX + (left + slot * 0.5) * scale
    const screenX29 = offsetX + (left + slot * 29.5) * scale
    const screenXOutLeft = offsetX + 50 * scale

    mockChartWidth(width, 250, height)
    render(<TrafficTrend points={points} range="30d" stepSeconds={86400} mode="usage" />)
    const svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' }) as unknown as SVGSVGElement

    // 1. Fallback path (jsdom has no getScreenCTM)
    fireEvent.mouseMove(svg, { clientX: screenX0, clientY: 100 })
    expect(svg.querySelector('[data-bar-index="0"]')!.classList.contains('is-active')).toBe(true)
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getByText('1.50 KB')).toBeTruthy()

    fireEvent.mouseMove(svg, { clientX: screenX29, clientY: 100 })
    expect(svg.querySelector('[data-bar-index="29"]')!.classList.contains('is-active')).toBe(true)
    expect(within(svg.querySelector('.tr-tooltip') as unknown as HTMLElement).getByText('45.00 KB')).toBeTruthy()

    fireEvent.mouseMove(svg, { clientX: screenXOutLeft, clientY: 100 })
    expect(svg.querySelector('.tr-tooltip')).toBeNull()
    expect(svg.querySelector('.tr-bar-slot-active')).toBeNull()

    dispatchTouch(svg, 'touchstart', screenX0, 100)
    expect(svg.querySelector('[data-bar-index="0"]')!.classList.contains('is-active')).toBe(true)
    dispatchTouch(svg, 'touchmove', screenX29, 100)
    expect(svg.querySelector('[data-bar-index="29"]')!.classList.contains('is-active')).toBe(true)
    dispatchTouch(svg, 'touchend')
    expect(svg.querySelector('.tr-tooltip')).toBeNull()

    // 2. getScreenCTM + createSVGPoint path
    const getScreenCTM = vi.fn(() => ({
      a: scale,
      b: 0,
      c: 0,
      d: scale,
      e: offsetX,
      f: 0,
      inverse: () => ({
        a: 1 / scale,
        b: 0,
        c: 0,
        d: 1 / scale,
        e: -offsetX / scale,
        f: 0,
      }),
    }))
    const createSVGPoint = vi.fn(() => ({
      x: 0,
      y: 0,
      matrixTransform(m: { a: number; b: number; c: number; d: number; e: number; f: number }) {
        return {
          x: m.a * this.x + m.c * this.y + m.e,
          y: m.b * this.x + m.d * this.y + m.f,
        }
      },
    }))
    Object.defineProperty(svg, 'getScreenCTM', { value: getScreenCTM, configurable: true })
    Object.defineProperty(svg, 'createSVGPoint', { value: createSVGPoint, configurable: true })

    fireEvent.mouseMove(svg, { clientX: screenX0, clientY: 100 })
    expect(getScreenCTM).toHaveBeenCalled()
    expect(createSVGPoint).toHaveBeenCalled()
    expect(svg.querySelector('[data-bar-index="0"]')!.classList.contains('is-active')).toBe(true)

    dispatchTouch(svg, 'touchmove', screenX29, 100)
    expect(svg.querySelector('[data-bar-index="29"]')!.classList.contains('is-active')).toBe(true)

    // 3. getScreenCTM without createSVGPoint (2D matrix inverse fallback)
    Object.defineProperty(svg, 'createSVGPoint', { value: undefined, configurable: true })
    fireEvent.mouseMove(svg, { clientX: screenX0, clientY: 100 })
    expect(svg.querySelector('[data-bar-index="0"]')!.classList.contains('is-active')).toBe(true)
    fireEvent.mouseMove(svg, { clientX: screenX29, clientY: 100 })
    expect(svg.querySelector('[data-bar-index="29"]')!.classList.contains('is-active')).toBe(true)
  })

  it('keeps both asymmetric segments >= 2px with exact 1px gap after deduction', () => {
    mockChartWidth(600)
    render(
      <TrafficTrend
        points={[
          makePoint(0, 19800, 0),
          makePoint(1, 290, 220),
          makePoint(2, 220, 290),
        ]}
        range="24h"
        stepSeconds={3600}
        mode="usage"
      />,
    )
    const svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })

    for (const idx of [1, 2]) {
      const bar = svg.querySelector(`[data-bar-index="${idx}"]`)!
      const down = parseBarPathBox(bar.querySelector('.tr-bar-download')!.getAttribute('d')!)
      const up = parseBarPathBox(bar.querySelector('.tr-bar-upload')!.getAttribute('d')!)
      expect(down.height).toBeGreaterThanOrEqual(2)
      expect(up.height).toBeGreaterThanOrEqual(2)
      expect(up.minY).toBeGreaterThanOrEqual(18)
      expect(down.maxY).toBe(216)
      expect(down.minY - up.maxY).toBeCloseTo(1, 2)
    }
  })

  it('guards unmeasured width=1 and ultra-narrow width=90 against reversed baselines, bar overflow, and tooltip clipping', () => {
    const pts30d = Array.from({ length: 30 }, (_, i) => makePoint(i, (i + 1) * 1024, (i + 1) * 512, 86400))

    // Unmeasured width = 1 -> no reversed baseline, bars, labels, or tooltip
    render(<TrafficTrend points={pts30d} range="30d" stepSeconds={86400} mode="usage" />)
    let svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    expect(svg.querySelectorAll('.tr-grid-line')).toHaveLength(0)
    expect(svg.querySelectorAll('.tr-grid-baseline')).toHaveLength(0)
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(0)
    expect(svg.querySelectorAll('.tr-axis-label')).toHaveLength(0)
    fireEvent.mouseMove(svg, { clientX: 0 })
    expect(svg.querySelector('.tr-bar-slot-active')).toBeNull()
    expect(svg.querySelector('.tr-tooltip')).toBeNull()

    // Ultra-narrow width = 90 (left = 44, right = 18, chartWidth = 28)
    cleanup()
    mockChartWidth(90)
    render(<TrafficTrend points={pts30d} range="30d" stepSeconds={86400} mode="usage" />)
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)

    svg.querySelectorAll('.tr-grid-line, .tr-grid-baseline').forEach((line) => {
      expect(Number(line.getAttribute('x2'))).toBeGreaterThan(Number(line.getAttribute('x1')))
    })

    const slot90 = (90 - 44 - 18) / 30
    svg.querySelectorAll('.tr-bar-group path').forEach((pathEl) => {
      const box = parseBarPathBox(pathEl.getAttribute('d')!)
      expect(box.minX).toBeGreaterThanOrEqual(44 - 0.01)
      expect(box.maxX).toBeLessThanOrEqual(72 + 0.01)
      expect(box.width).toBeLessThanOrEqual(slot90 + 0.02)
    })

    fireEvent.mouseMove(svg, { clientX: 44 + slot90 * 0.5, clientY: 100 })
    let tooltip = svg.querySelector('.tr-tooltip')!
    let box = tooltip.querySelector('.tr-tooltip-box')!
    let innerSvg = tooltip.querySelector('svg')!
    expect(Number(box.getAttribute('x'))).toBeGreaterThanOrEqual(0)
    expect(Number(box.getAttribute('x')) + Number(box.getAttribute('width'))).toBeLessThanOrEqual(90)
    expect(innerSvg.getAttribute('overflow')).toBe('hidden')
    expect(Number(innerSvg.getAttribute('width'))).toBeLessThanOrEqual(Number(box.getAttribute('width')))

    fireEvent.mouseMove(svg, { clientX: 44 + slot90 * 29.5, clientY: 100 })
    tooltip = svg.querySelector('.tr-tooltip')!
    box = tooltip.querySelector('.tr-tooltip-box')!
    innerSvg = tooltip.querySelector('svg')!
    expect(Number(box.getAttribute('x'))).toBeGreaterThanOrEqual(0)
    expect(Number(box.getAttribute('x')) + Number(box.getAttribute('width'))).toBeLessThanOrEqual(90)
    expect(Number(innerSvg.getAttribute('width'))).toBeLessThanOrEqual(Number(box.getAttribute('width')))
  })

  it('sanitizes negative/NaN/Infinity points and resets hover when switching range or serverId', async () => {
    mockChartWidth(600)
    const malformed = [
      makePoint(0, -100, Number.NaN),
      makePoint(1, Number.POSITIVE_INFINITY, 2048),
      makePoint(2, 4096, -50),
    ]
    render(<TrafficTrend points={malformed} range="24h" stepSeconds={3600} mode="usage" />)
    let svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    expect(svg.querySelector('[data-bar-index="0"]')).toBeNull()
    expect(svg.querySelector('[data-bar-index="1"] .tr-bar-download')).toBeNull()
    expect(svg.querySelector('[data-bar-index="1"] .tr-bar-upload')).toBeTruthy()
    expect(svg.querySelector('[data-bar-index="2"] .tr-bar-download')).toBeTruthy()
    expect(svg.querySelector('[data-bar-index="2"] .tr-bar-upload')).toBeNull()

    const slotMalformed = (600 - 56 - 26) / 3
    fireEvent.mouseMove(svg, { clientX: 56 + slotMalformed * 1.5, clientY: 100 })
    let tooltip = svg.querySelector('.tr-tooltip')!
    expect(within(tooltip as unknown as HTMLElement).getByText('0 B')).toBeTruthy()
    expect(within(tooltip as unknown as HTMLElement).getAllByText('2.00 KB')).toHaveLength(2)

    fireEvent.mouseMove(svg, { clientX: 56 + slotMalformed * 2.5, clientY: 100 })
    tooltip = svg.querySelector('.tr-tooltip')!
    expect(within(tooltip as unknown as HTMLElement).getByText('0 B')).toBeTruthy()
    expect(within(tooltip as unknown as HTMLElement).getAllByText('4.00 KB')).toHaveLength(2)

    // Switch range and serverId in ServerTraffic -> clears active hover cleanly
    cleanup()
    mockChartWidth(600)
    const pts24h = Array.from({ length: 24 }, (_, i) => makePoint(i, 1024 * (i + 1), 512 * (i + 1)))
    const pts7d = Array.from({ length: 7 }, (_, i) => makePoint(i, 2048 * (i + 1), 1024 * (i + 1), 86400))
    const ptsServer2 = Array.from({ length: 3 }, (_, i) => makePoint(i, 4096 * (i + 1), 2048 * (i + 1), 86400))
    vi.mocked(getServerTraffic).mockImplementation(async (id, r) => {
      if (id === 1 && r === '24h') return makeSeries(pts24h, '24h', 3600)
      if (id === 1 && r === '7d') return makeSeries(pts7d, '7d', 86400)
      return makeSeries(ptsServer2, r, 86400)
    })

    const { rerender } = render(<ServerTraffic serverId={1} />)
    await act(async () => {})

    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    const slot24 = (600 - 56 - 26) / 24
    fireEvent.mouseMove(svg, { clientX: 56 + slot24 * 20.5, clientY: 100 })
    expect(svg.querySelector('.tr-tooltip')).toBeTruthy()
    expect(svg.querySelector('.tr-bar-slot-active')).toBeTruthy()

    fireEvent.click(screen.getByRole('radio', { name: '7 天' }))
    await act(async () => {})
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    expect(svg.querySelector('.tr-tooltip')).toBeNull()
    expect(svg.querySelector('.tr-bar-slot-active')).toBeNull()
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(7)

    const slot7 = (600 - 56 - 26) / 7
    fireEvent.mouseMove(svg, { clientX: 56 + slot7 * 5.5, clientY: 100 })
    expect(svg.querySelector('.tr-tooltip')).toBeTruthy()

    rerender(<ServerTraffic serverId={2} />)
    await act(async () => {})
    svg = screen.getByRole('img', { name: '上传下载历史用量柱状图' })
    assertNoInvalidSvgNumbers(svg)
    expect(svg.querySelector('.tr-tooltip')).toBeNull()
    expect(svg.querySelector('.tr-bar-slot-active')).toBeNull()
    expect(svg.querySelectorAll('.tr-bar-group')).toHaveLength(3)
  })
})
