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
  const card = screen.getByText('实时速率').parentElement!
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
    const zeroLine = chart.querySelector('.tr-line-download')!.getAttribute('points')

    advance(3000)
    expectRates(false)
    expect(chart.querySelector('.tr-line-download')!.getAttribute('points')).toBe(zeroLine)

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

  it('renders combined server load/memory and period traffic metrics and forwards traffic series to parent', async () => {
    const series = {
      available: true,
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
    const periodCard = screen.getByText('区间流量').parentElement!
    expect(within(periodCard).getByText('3.00 KB')).toBeTruthy()
    expect(within(periodCard).getByText('↓ 2.00 KB · ↑ 1.00 KB')).toBeTruthy()
    expect(within(screen.getByText('负载').parentElement!).getByText('0.42')).toBeTruthy()
    const memCard = screen.getByText('内存').parentElement!
    expect(within(memCard).getByText('50%')).toBeTruthy()
    expect(within(memCard).getByText('512.00 MB / 1.00 GB')).toBeTruthy()
  })
})

function mockChartWidth(width: number) {
  return vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    if (this.classList?.contains('tr-chart') || this.tagName.toLowerCase() === 'svg') {
      return {
        left: 0,
        top: 0,
        width,
        height: 250,
        right: width,
        bottom: 250,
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

function dispatchTouch(target: Element, type: 'touchstart' | 'touchmove' | 'touchend' | 'touchcancel', clientX?: number) {
  const touches = clientX === undefined ? [] : [{ clientX, clientY: 100 }]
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

    // Download-only bucket (index 1): rounded download bar, no upload bar.
    const downOnly = svg.querySelector('[data-bar-index="1"]')!
    expect(downOnly.querySelector('.tr-bar-upload')).toBeNull()
    const downOnlyBox = parseBarPathBox(downOnly.querySelector('.tr-bar-download')!.getAttribute('d')!)
    expect(downOnlyBox.hasArc).toBe(true)

    // Upload-only bucket (index 2): rounded upload bar, no download bar.
    const upOnly = svg.querySelector('[data-bar-index="2"]')!
    expect(upOnly.querySelector('.tr-bar-download')).toBeNull()
    const upOnlyBox = parseBarPathBox(upOnly.querySelector('.tr-bar-upload')!.getAttribute('d')!)
    expect(upOnlyBox.hasArc).toBe(true)

    // Stacked bucket (index 0): download below with flat top, upload on top with rounded top.
    const stacked = svg.querySelector('[data-bar-index="0"]')!
    const stackedDown = parseBarPathBox(stacked.querySelector('.tr-bar-download')!.getAttribute('d')!)
    const stackedUp = parseBarPathBox(stacked.querySelector('.tr-bar-upload')!.getAttribute('d')!)
    expect(stackedDown.hasArc).toBe(false)
    expect(stackedUp.hasArc).toBe(true)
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
})
