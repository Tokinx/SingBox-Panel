import { memo, useCallback, useEffect, useMemo, useRef, useState, type TouchEvent } from 'react'
import { Grid, Segmented, Select, message } from '../../../ui'
import { errMsg, getServerTraffic, isCanceledRequest } from '../../../api'
import type { Server, TrafficBytes, TrafficPoint, TrafficRange, TrafficSeries } from '../../../types'
import { formatBytes, formatDuration } from '../../../util'
import { useServerLive } from '../../../realtime/adminLive'
import type { SSEMessage } from '../../../useSSE'
import { TooltipProvider } from '../../../components/ui/tooltip'
import { billedBytes } from './hostUsage'
import { ServerAddressTags } from './ServerAddressTags'
import { ArrowDown, ArrowUp } from 'lucide-react'
import '../../../styles/traffic-logs.css'

function rate(n: number): string {
  return `${formatBytes(n)}/s`
}

const SUB_DAY_RANGES: TrafficRange[] = ['15m', '30m', '1h', '12h', '24h']

function isDailyRange(range: TrafficRange): boolean {
  return !SUB_DAY_RANGES.includes(range)
}

const liveTime = new Intl.DateTimeFormat('zh-CN', {
  timeZone: 'UTC', hour: '2-digit', minute: '2-digit', second: '2-digit',
})

function pointLabel(time: string | number, range: TrafficRange): string {
  const date = new Date(time)
  if (Number.isNaN(date.getTime())) return ''
  if (range === '15m') {
    return liveTime.format(date)
  }
  if (!isDailyRange(range)) {
    return date.toLocaleTimeString('zh-CN', { timeZone: 'UTC', hour: '2-digit', minute: '2-digit' })
  }
  return date.toLocaleDateString('zh-CN', { timeZone: 'UTC', month: '2-digit', day: '2-digit' })
}

// Axis labels use at most one decimal so they fit the left gutter.
function axisBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  if (n < 1024) return `${Math.round(n)} B`
  const units = ['KB', 'MB', 'GB', 'TB', 'PB']
  let value = n / 1024
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024
    unit += 1
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`
}

const TRAFFIC_SERIES = [
  { key: 'download' as const, className: 'tr-line-download', legendClass: 'tr-legend-download', label: '下载' },
  { key: 'upload' as const, className: 'tr-line-upload', legendClass: 'tr-legend-upload', label: '上传' },
]

const PROTOCOL_LABELS: Record<string, string> = {
  vless: 'VLESS',
  vmess: 'VMess',
  ss: 'SS',
  shadowsocks: 'SS',
  trojan: 'Trojan',
  hysteria2: 'Hysteria2',
  hysteria: 'Hysteria',
  tuic: 'TUIC',
  anytls: 'AnyTLS',
  socks: 'SOCKS',
  socks5: 'SOCKS5',
  snell: 'Snell',
  ssh: 'SSH',
  wireguard: 'WireGuard',
  wg: 'WireGuard',
  mixed: 'Mixed',
}

// Neutral protocol pill (design A has no coloured tags).
export function ProtocolTag({ type }: { type: string }) {
  const protocol = type.trim().toLowerCase()
  return <span className="ui-tag">{PROTOCOL_LABELS[protocol] || type}</span>
}

function TrafficLegend({ variant = 'line', usage }: { variant?: 'line' | 'bar'; usage?: TrafficBytes }) {
  return (
    <div className={variant === 'bar' ? 'tr-legend tr-legend-bar' : 'tr-legend'}>
      {TRAFFIC_SERIES.map((item) => (
        <span key={item.key}>
          <i className={item.legendClass} aria-hidden="true" />
          {item.label}
          {usage && <b>{formatBytes(usage[item.key])}</b>}
        </span>
      ))}
      {usage && <span className="tr-period">合计 <b>{formatBytes(usage.download + usage.upload)}</b></span>}
    </div>
  )
}

type TrafficChartMode = 'rate' | 'usage'

function chartLabelCount(range: TrafficRange, width: number): number {
  const compact = width < 560
  if (range === '15m') return compact ? 5 : 9
  if (range === '24h') return compact ? 6 : 12
  if (range === '7d') return compact ? 4 : 7
  return compact ? 5 : 10
}

function tooltipTime(time: string, range: TrafficRange): string {
  const date = new Date(time)
  if (Number.isNaN(date.getTime())) return ''
  if (range === '15m') {
    return liveTime.format(date)
  }
  if (isDailyRange(range)) {
    return date.toLocaleDateString('zh-CN', { timeZone: 'UTC', year: 'numeric', month: '2-digit', day: '2-digit', weekday: 'short' })
  }
  return date.toLocaleString('zh-CN', {
    timeZone: 'UTC',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit',
  })
}

const MIN_BAR_HEIGHT = 2
const BAR_SEGMENT_GAP = 1
const X_EDGE_MARGIN = 22

type StackedBarItem = {
  index: number
  cx: number
  barX: number
  downPath: string | null
  upPath: string | null
}

function safeNonNegative(n: number): number {
  return Number.isFinite(n) && n > 0 ? n : 0
}

function fmtCoord(n: number): number {
  return Number.isFinite(n) ? Number(n.toFixed(2)) : 0
}

function clientToSvgX(
  svg: SVGSVGElement,
  rect: DOMRect,
  clientX: number,
  clientY: number,
  width: number,
  height: number,
): number {
  const ctm = typeof svg.getScreenCTM === 'function' ? svg.getScreenCTM() : null
  if (ctm && Number.isFinite(ctm.a) && ctm.a !== 0) {
    try {
      const det = ctm.a * ctm.d - ctm.b * ctm.c
      if (Number.isFinite(det) && det !== 0) {
        if (typeof svg.createSVGPoint === 'function' && typeof ctm.inverse === 'function') {
          const pt = svg.createSVGPoint()
          pt.x = clientX
          pt.y = clientY
          const transformed = pt.matrixTransform(ctm.inverse())
          if (Number.isFinite(transformed.x)) return transformed.x
        }
        const invX = (ctm.d * (clientX - ctm.e) - ctm.c * (clientY - ctm.f)) / det
        if (Number.isFinite(invX)) return invX
      }
    } catch {
      // Fall through to preserveAspectRatio="xMidYMid meet" mapping.
    }
  }
  const scale = Math.min(rect.width / width, rect.height / height)
  if (!Number.isFinite(scale) || scale <= 0) return Number.NaN
  const offsetX = (rect.width - width * scale) / 2
  return (clientX - rect.left - offsetX) / scale
}

function barSegmentPath(x: number, y: number, w: number, h: number): string {
  const x1 = fmtCoord(x)
  const x2 = fmtCoord(x + w)
  const y1 = fmtCoord(y)
  const y2 = fmtCoord(y + h)
  const cw = x2 - x1
  const ch = y2 - y1
  if (cw <= 0 || ch <= 0) return ''
  return `M${x1},${y1} H${x2} V${y2} H${x1} Z`
}

function computeStackedBarSegments(
  download: number,
  upload: number,
  max: number,
  top: number,
  chartHeight: number,
): { downY: number; downH: number; upY: number; upH: number } {
  const baselineY = top + chartHeight
  if (download <= 0 && upload <= 0) {
    return { downY: baselineY, downH: 0, upY: baselineY, upH: 0 }
  }
  if (download > 0 && upload <= 0) {
    const downH = Math.min(chartHeight, Math.max((download / max) * chartHeight, MIN_BAR_HEIGHT))
    return { downY: baselineY - downH, downH, upY: baselineY, upH: 0 }
  }
  if (download <= 0 && upload > 0) {
    const upH = Math.min(chartHeight, Math.max((upload / max) * chartHeight, MIN_BAR_HEIGHT))
    return { downY: baselineY, downH: 0, upY: baselineY - upH, upH }
  }

  let downH = Math.max((download / max) * chartHeight, MIN_BAR_HEIGHT)
  let upH = Math.max((upload / max) * chartHeight, MIN_BAR_HEIGHT)

  const totalH = downH + upH
  if (totalH > chartHeight) {
    const excess = totalH - chartHeight
    if (downH >= upH) {
      downH = Math.max(MIN_BAR_HEIGHT, downH - excess)
      upH = Math.max(0, Math.min(upH, chartHeight - downH))
    } else {
      upH = Math.max(MIN_BAR_HEIGHT, upH - excess)
      downH = Math.max(0, Math.min(downH, chartHeight - upH))
    }
  }

  let gap = 0
  if (downH >= MIN_BAR_HEIGHT && upH >= MIN_BAR_HEIGHT && chartHeight >= MIN_BAR_HEIGHT * 2 + BAR_SEGMENT_GAP) {
    const downSlack = Math.max(0, downH - MIN_BAR_HEIGHT)
    const upSlack = Math.max(0, upH - MIN_BAR_HEIGHT)
    if (downSlack + upSlack >= BAR_SEGMENT_GAP) {
      const downTake = Math.min(downSlack, BAR_SEGMENT_GAP / 2)
      const upTake = Math.min(upSlack, BAR_SEGMENT_GAP - downTake)
      const rem = BAR_SEGMENT_GAP - downTake - upTake
      const extraDown = Math.min(downSlack - downTake, rem)
      const extraUp = Math.min(upSlack - upTake, rem - extraDown)
      downH = Math.max(MIN_BAR_HEIGHT, downH - (downTake + extraDown))
      upH = Math.max(MIN_BAR_HEIGHT, upH - (upTake + extraUp))
      gap = BAR_SEGMENT_GAP
    } else if (downH + upH + BAR_SEGMENT_GAP <= chartHeight) {
      gap = BAR_SEGMENT_GAP
    }
  }

  const downY = baselineY - downH
  const upY = Math.max(top, downY - gap - upH)
  return { downY, downH, upY, upH }
}

// TrafficTrend renders an SVG area chart (rate) or stacked bar chart (usage).
// Memoized: geometry, axes and paths are recomputed only when inputs or container
// width change; hover/touch only updates the active overlay.
export const TrafficTrend = memo(function TrafficTrend({
  points,
  range,
  stepSeconds,
  mode,
  liveEnd,
  previous,
}: {
  previous?: TrafficPoint
  liveEnd?: number
  points: TrafficPoint[]
  range: TrafficRange
  stepSeconds: number
  mode: TrafficChartMode
}) {
  const containerRef = useRef<HTMLDivElement>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const [{ width, height }, setSize] = useState({ width: 1, height: 250 })
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null)

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const measure = () => {
      const rect = el.getBoundingClientRect()
      const width = Math.max(1, Math.floor(rect.width || el.clientWidth))
      const height = Math.floor(rect.height || el.clientHeight || 250)
      setSize(prev => prev.width === width && prev.height === height ? prev : { width, height })
    }
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  useEffect(() => {
    setHoveredIndex(null)
  }, [range, mode])

  const left = width < 260 ? 44 : 56
  const right = width < 260 ? 18 : 26
  const top = 18
  const bottom = 34
  const rawPlotWidth = width - left - right
  const hasUsagePlotArea = rawPlotWidth > 0
  const chartWidth = Math.max(1, rawPlotWidth)
  const chartHeight = height - top - bottom

  const chart = useMemo(() => {
    const isUsage = mode === 'usage'
    const valueFor = (point: TrafficPoint, key: 'upload' | 'download') => {
      if (isUsage) return safeNonNegative(point[key])
      const sampledRate = key === 'upload' ? point.upload_rate : point.download_rate
      return sampledRate > 0 ? sampledRate : point[key] / Math.max(1, stepSeconds)
    }

    if (isUsage) {
      const labelCount = Math.min(points.length, chartLabelCount(range, width))
      const labelIndices = points.length > 1
        ? Array.from({ length: labelCount }, (_, i) => Math.round((i / Math.max(1, labelCount - 1)) * (points.length - 1)))
        : [0]
      const distinctLabelIndices = points.length
        ? [...new Set(labelIndices)].filter((i) => i < points.length)
        : []

      if (!hasUsagePlotArea) {
        return {
          valueFor,
          max: 1,
          x: () => left,
          y: () => top + chartHeight,
          line: () => '',
          labels: [] as { index: number; x: number; anchor: 'start' | 'middle' | 'end'; text: string }[],
          gridLines: [] as { key: number; y: number; value: number; isBaseline: boolean; showLabel: boolean }[],
          bars: [] as StackedBarItem[],
          slot: 0,
        }
      }
      const n = points.length
      const totals = points.map((p) => safeNonNegative(p.download) + safeNonNegative(p.upload))
      const maxTotal = totals.length > 0 ? Math.max(0, ...totals) : 0
      const isAllZero = maxTotal === 0
      const max = Math.max(1, maxTotal)
      const slot = n > 0 ? chartWidth / n : chartWidth
      const barW = n > 0
        ? (slot >= 3
          ? Math.min(28, Math.max(2, slot * 0.62), slot - 1)
          : Math.min(slot, Math.max(0.5, slot * 0.62)))
        : 0
      const x = (index: number) => (n > 0 ? left + slot * (index + 0.5) : left + chartWidth / 2)
      const y = (value: number) => top + chartHeight - (value / max) * chartHeight
      const line = () => ''

      const bars: StackedBarItem[] = []
      for (let i = 0; i < n; i += 1) {
        const download = safeNonNegative(points[i].download)
        const upload = safeNonNegative(points[i].upload)
        if (download === 0 && upload === 0) continue
        const cx = x(i)
        const barX = cx - barW / 2
        const { downY, downH, upY, upH } = computeStackedBarSegments(download, upload, max, top, chartHeight)
        bars.push({
          index: i,
          cx,
          barX,
          downPath: downH > 0 ? barSegmentPath(barX, downY, barW, downH) : null,
          upPath: upH > 0 ? barSegmentPath(barX, upY, barW, upH) : null,
        })
      }

      const labels = distinctLabelIndices.map((index) => {
        const cx = x(index)
        let anchor: 'start' | 'middle' | 'end' = 'middle'
        let lx = cx
        if (n > 1) {
          if (index === 0 && cx - left < X_EDGE_MARGIN) {
            anchor = 'start'
            lx = Math.max(left, cx - barW / 2)
          } else if (index === n - 1 && left + chartWidth - cx < X_EDGE_MARGIN) {
            anchor = 'end'
            lx = Math.min(left + chartWidth, cx + barW / 2)
          }
        }
        return { index, x: lx, anchor, text: pointLabel(points[index].time, range) }
      })

      const gridLines = [0, 0.25, 0.5, 0.75, 1].map((ratio) => ({
        key: ratio,
        y: top + chartHeight * ratio,
        value: isAllZero ? 0 : max * (1 - ratio),
        isBaseline: ratio === 1,
        showLabel: !isAllZero || ratio === 1,
      }))

      return { valueFor, max, x, y, line, labels, gridLines, bars, slot }
    }

    // Fit short backlogs to their real extent. Once full, draw the part of
    // the incoming segment inside the window without inventing a hover sample.
    const times = points.map(p => Date.parse(p.time))
    const end = liveEnd ?? times[times.length - 1]
    const cutoff = end - LIVE_WINDOW_MS
    const start = previous || times.length < 2 ? cutoff : Math.min(times[0], end - 1000)
    const span = end - start
    const x = (index: number) => left + chartWidth * (times[index] - start) / span
    const boundary = previous && times[0] > start ? previous : undefined
    const edgeValue = (key: 'upload' | 'download') => {
      if (!boundary) return 0
      const before = Date.parse(boundary.time)
      const fraction = (start - before) / (times[0] - before)
      return valueFor(boundary, key) * (1 - fraction) + valueFor(points[0], key) * fraction
    }
    const max = Math.max(1, edgeValue('upload'), edgeValue('download'),
      ...points.flatMap(p => [valueFor(p, 'upload'), valueFor(p, 'download')]))
    const y = (value: number) => top + chartHeight - (value / max) * chartHeight
    const line = (key: 'upload' | 'download') => {
      const edge = boundary ? `${left},${y(edgeValue(key))} ` : ''
      return edge + points.map((point, index) => `${x(index)},${y(valueFor(point, key))}`).join(' ')
    }
    const intervals = Math.min(width < 320 ? 2 : width < 560 ? 4 : 6, Math.floor(span / 1000))
    const labels = Array.from({ length: Number.isFinite(end) ? intervals + 1 : 0 }, (_, index) => {
      const ratio = index / intervals
      const time = start + span * ratio
      return { index, x: left + chartWidth * ratio,
        anchor: 'middle' as const, text: pointLabel(time, range) }
    })
    const gridLines = [0, 0.25, 0.5, 0.75, 1].map((ratio) => ({
      key: ratio,
      y: top + chartHeight * ratio,
      value: max * (1 - ratio),
      isBaseline: false,
      showLabel: true,
    }))
    return { valueFor, max, x, y, line, labels, gridLines, bars: [] as StackedBarItem[], slot: chartWidth }
  }, [points, range, stepSeconds, mode, liveEnd, previous, width, left, top, chartWidth, chartHeight, hasUsagePlotArea])

  const activeIndex = hoveredIndex === null || points.length === 0 || (mode === 'usage' && !hasUsagePlotArea)
    ? null
    : Math.min(hoveredIndex, points.length - 1)
  const activePoint = activeIndex === null ? null : points[activeIndex]

  const choosePoint = useCallback((clientX: number, clientY = 0) => {
    const svg = svgRef.current
    const rect = svg?.getBoundingClientRect()
    if (!svg || !rect || rect.width <= 0 || points.length === 0) return
    if (mode === 'usage') {
      if (!hasUsagePlotArea) {
        setHoveredIndex(null)
        return
      }
      const plotX = clientToSvgX(svg, rect, clientX, clientY, width, height)
      if (!Number.isFinite(plotX) || plotX < left || plotX > left + chartWidth) {
        setHoveredIndex(null)
        return
      }
      const slot = chartWidth / points.length
      const idx = Math.max(0, Math.min(points.length - 1, Math.floor((plotX - left) / slot)))
      setHoveredIndex(idx)
      return
    }
    const plotX = ((clientX - rect.left) / rect.width) * width
    let nearest = 0
    for (let i = 1; i < points.length; i++) {
      if (Math.abs(chart.x(i) - plotX) < Math.abs(chart.x(nearest) - plotX)) nearest = i
    }
    setHoveredIndex(nearest)
  }, [mode, hasUsagePlotArea, points.length, width, height, left, chartWidth, chart])

  const handleTouch = useCallback((event: TouchEvent<SVGSVGElement>) => {
    const touch = event.touches[0]
    if (touch) choosePoint(touch.clientX, touch.clientY)
  }, [choosePoint])

  const tooltipWidth = mode === 'usage'
    ? Math.min(174, Math.max(0, width - 8))
    : Math.min(174, Math.max(96, width - 8))
  const tooltipHeight = mode === 'usage' ? 104 : 80
  const tooltipPad = Math.min(12, Math.floor(tooltipWidth / 8))
  const tooltipX = activeIndex === null
    ? 0
    : Math.max(4, Math.min(Math.max(4, width - tooltipWidth - 4), chart.x(activeIndex) - tooltipWidth / 2))
  const tooltipY = top + 8
  const valueLabel = (point: TrafficPoint, key: 'upload' | 'download') =>
    `${formatBytes(chart.valueFor(point, key))}${mode === 'rate' ? '/s' : ''}`

  return (
    <div className="tr-chart" ref={containerRef}>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={mode === 'rate' ? '上传下载实时速度趋势图' : '上传下载历史用量柱状图'}
        onMouseMove={(event) => choosePoint(event.clientX, event.clientY)}
        onMouseLeave={() => setHoveredIndex(null)}
        onTouchStart={handleTouch}
        onTouchMove={handleTouch}
        onTouchEnd={() => setHoveredIndex(null)}
        onTouchCancel={() => setHoveredIndex(null)}
      >
        {mode === 'usage' && hasUsagePlotArea && activeIndex !== null && points.length > 0 && (
          <rect
            x={left + activeIndex * chart.slot}
            y={top}
            width={chart.slot}
            height={chartHeight}
            rx={2}
            className="tr-bar-slot-active"
          />
        )}
        {chart.gridLines.map(({ key, y: gridY, value, isBaseline, showLabel }) => (
          <g key={key}>
            <line
              x1={left}
              x2={mode === 'usage' ? left + chartWidth : width - right}
              y1={gridY}
              y2={gridY}
              className={isBaseline ? 'tr-grid-baseline' : 'tr-grid-line'}
            />
            {showLabel && (
              <text x={left - 8} y={gridY + 4} textAnchor="end" className="tr-axis-label">{axisBytes(value)}</text>
            )}
          </g>
        ))}
        {mode === 'usage' ? (
          chart.bars.map((bar) => (
            <g
              key={bar.index}
              className={`tr-bar-group${activeIndex !== null ? (activeIndex === bar.index ? ' is-active' : ' is-dimmed') : ''}`}
              data-bar-index={bar.index}
            >
              {bar.downPath && <path d={bar.downPath} className="tr-bar-download" />}
              {bar.upPath && <path d={bar.upPath} className="tr-bar-upload" />}
            </g>
          ))
        ) : (
          <>
            {points.length === 1 && !previous && TRAFFIC_SERIES.map(item => (
              <circle key={item.key} cx={chart.x(0)} cy={chart.y(chart.valueFor(points[0], item.key))}
                r="2.5" className={`tr-point ${item.className}`} />
            ))}
            {(points.length > 1 || (previous && points.length > 0)) && (
              <polygon
                points={`${previous ? left : chart.x(0)},${top + chartHeight} ${chart.line('download')} ${chart.x(points.length - 1)},${top + chartHeight}`}
                className="tr-area"
              />
            )}
            {points.length > 0 && TRAFFIC_SERIES.map((item) => (
              <polyline key={item.key} points={chart.line(item.key)} className={`tr-line ${item.className}`} />
            ))}
          </>
        )}
        {chart.labels.map(({ index, x: labelX, anchor, text }) => (
          <text key={index} x={labelX} y={height - 10} textAnchor={anchor} className="tr-axis-label">{text}</text>
        ))}
        {activeIndex !== null && activePoint && (
          mode === 'usage' ? (
            hasUsagePlotArea && tooltipWidth > 0 && (
              <g className="tr-tooltip" pointerEvents="none">
                <rect x={tooltipX} y={tooltipY} width={tooltipWidth} height={tooltipHeight} rx="8" className="tr-tooltip-box" />
                <svg x={tooltipX} y={tooltipY} width={tooltipWidth} height={tooltipHeight} overflow="hidden">
                  <text x={tooltipPad} y={20} className="tr-tooltip-time">{tooltipTime(activePoint.time, range)}</text>
                  <rect x={tooltipPad} y={32} width={8} height={8} rx={2} className="tr-bar-download" aria-hidden="true" />
                  <text x={tooltipPad + 13} y={40} className="tr-tooltip-label">下载</text>
                  <text x={tooltipWidth - tooltipPad} y={40} textAnchor="end" className="tr-tooltip-value">
                    {formatBytes(safeNonNegative(activePoint.download))}
                  </text>
                  <rect x={tooltipPad} y={51} width={8} height={8} rx={2} className="tr-bar-upload" aria-hidden="true" />
                  <text x={tooltipPad + 13} y={59} className="tr-tooltip-label">上传</text>
                  <text x={tooltipWidth - tooltipPad} y={59} textAnchor="end" className="tr-tooltip-value">
                    {formatBytes(safeNonNegative(activePoint.upload))}
                  </text>
                  <line x1={tooltipPad} x2={tooltipWidth - tooltipPad} y1={70} y2={70} className="tr-tooltip-divider" />
                  <text x={tooltipPad} y={90} className="tr-tooltip-label">合计</text>
                  <text x={tooltipWidth - tooltipPad} y={90} textAnchor="end" className="tr-tooltip-value tr-tooltip-total">
                    {formatBytes(safeNonNegative(activePoint.download) + safeNonNegative(activePoint.upload))}
                  </text>
                </svg>
              </g>
            )
          ) : (
            <g className="tr-tooltip" pointerEvents="none">
              <line x1={chart.x(activeIndex)} x2={chart.x(activeIndex)} y1={top} y2={top + chartHeight} className="tr-crosshair" />
              <circle cx={chart.x(activeIndex)} cy={chart.y(chart.valueFor(activePoint, TRAFFIC_SERIES[0].key))} r="4" className={`tr-point ${TRAFFIC_SERIES[0].className}`} />
              <circle cx={chart.x(activeIndex)} cy={chart.y(chart.valueFor(activePoint, TRAFFIC_SERIES[1].key))} r="4" className={`tr-point ${TRAFFIC_SERIES[1].className}`} />
              <rect x={tooltipX} y={tooltipY} width={tooltipWidth} height={tooltipHeight} rx="8" className="tr-tooltip-box" />
              <text x={tooltipX + 12} y={tooltipY + 19} className="tr-tooltip-time">{tooltipTime(activePoint.time, range)}</text>
              <text x={tooltipX + 12} y={tooltipY + 43} className="tr-tooltip-value">{TRAFFIC_SERIES[0].label}　{valueLabel(activePoint, TRAFFIC_SERIES[0].key)}</text>
              <text x={tooltipX + 12} y={tooltipY + 64} className="tr-tooltip-value">{TRAFFIC_SERIES[1].label}　{valueLabel(activePoint, TRAFFIC_SERIES[1].key)}</text>
            </g>
          )
        )}
      </svg>
    </div>
  )
})

const LIVE_WINDOW_MS = 60_000
// Match the panel replay buffer, leaving room for the point before the cutoff.
const LIVE_BUFFER_SIZE = 120

// Share one server subscription. Only proxy samples belong in the rolling chart.
const LiveChart = memo(function LiveChart({ serverId, onHost }: {
  serverId: number
  onHost: (event: SSEMessage) => void
}) {
  const [livePoints, setLivePoints] = useState<TrafficPoint[]>([])
  const [sample, setSample] = useState<{ point: TrafficPoint; sampledAt: number } | null>(null)
  const [clock, setClock] = useState(() => performance.now())
  const onSSEMessage = useCallback((msg: SSEMessage) => {
    if (msg.kind === 'host') return onHost(msg)
    if (msg.kind === 'reset') { setLivePoints([]); setSample(null); return }
    if (msg.kind !== 'traffic' || !Number.isFinite(msg.ts)) return
    const date = new Date(msg.ts)
    if (Number.isNaN(date.getTime())) return
    const snap = msg.data as any
    const age = typeof msg.age_ms === 'number' && Number.isFinite(msg.age_ms) && msg.age_ms >= 0 ? msg.age_ms : 0
    const point: TrafficPoint = {
      time: date.toISOString(),
      upload: 0, download: 0,
      upload_rate: snap?.upload_rate || 0,
      download_rate: snap?.download_rate || 0,
      tcp_connections: 0, udp_connections: 0,
    }
    // The panel's age includes backlog/queue time. Local elapsed time uses a
    // monotonic clock, independent of the browser's wall clock or timezone.
    const receivedAt = performance.now()
    setClock(receivedAt)
    setSample({ point, sampledAt: receivedAt - age })
    setLivePoints((prev) => {
      const next = prev.slice(1 - LIVE_BUFFER_SIZE).filter(p => p.time < point.time)
      next.push(point)
      return next
    })
  }, [onHost])

  const { connected } = useServerLive('server_traffic', serverId, true, onSSEMessage)

  // SSE heartbeats only prove the browser can reach the panel. Old backlog
  // or a stalled Agent must not keep a nonzero current speed alive.
  const elapsed = sample ? Math.max(0, clock - sample.sampledAt) : 0
  const fresh = connected && sample && elapsed < 15_000
  // Advance even if the Agent stops reporting. Never use the browser wall
  // clock to place samples from the panel on the UTC axis.
  const liveEnd = sample ? Date.parse(sample.point.time) + elapsed : undefined
  const times = useMemo(() => livePoints.map(p => Date.parse(p.time)), [livePoints])
  const first = liveEnd == null ? -1 : times.findIndex(time => time >= liveEnd - LIVE_WINDOW_MS)
  const previous = first > 0 ? livePoints[first - 1] : undefined
  const visiblePoints = useMemo(() => first < 0 ? [] : livePoints.slice(first), [livePoints, first])

  const scrolling = visiblePoints.length > 1 || previous != null
  useEffect(() => {
    // Only animate the local chart clock. The Agent's sampling cadence is unchanged.
    const smooth = scrolling && !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    const timer = setInterval(() => {
      if (!document.hidden) setClock(performance.now())
    }, smooth ? 50 : 1000)
    return () => clearInterval(timer)
  }, [scrolling])

  useEffect(() => {
    if (sample && !fresh && elapsed <= LIVE_WINDOW_MS) {
      setLivePoints((points) => {
        const last = points[points.length - 1]
        if (!last || (last.upload_rate === 0 && last.download_rate === 0)) return points
        const zeroTime = new Date(Date.parse(sample.point.time) + elapsed)
        return [...points.slice(1 - LIVE_BUFFER_SIZE), {
          // Keep synthetic points in the server's UTC coordinate system, and
          // do not replace the real sample's freshness baseline with them.
          time: Number.isNaN(zeroTime.getTime()) ? sample.point.time : zeroTime.toISOString(),
          upload: 0, download: 0, upload_rate: 0, download_rate: 0,
          tcp_connections: 0, udp_connections: 0,
        }]
      })
    }
  }, [elapsed, fresh, sample])

  return (
    <section className="ui-card tr-panel">
      <header className="tr-panel-head">
        <h3>实时速度</h3>
        <TrafficLegend />
      </header>
      <div className="tr-proxy-rate" role="group" aria-label="sing-box 实时速率">
        <b>↓ {rate(fresh ? sample.point.download_rate : 0)}</b>
        <b>{connected ? `↑ ${rate(fresh ? sample.point.upload_rate : 0)}` : '连接中…'}</b>
      </div>
      <TrafficTrend points={visiblePoints} previous={previous} liveEnd={liveEnd} range="15m" stepSeconds={1} mode="rate" />
    </section>
  )
})

const RANGE_OPTIONS: { label: string; value: TrafficRange }[] = [
  { label: '1 小时', value: '1h' },
  { label: '12 小时', value: '12h' },
  { label: '24 小时', value: '24h' },
  { label: '7 天', value: '7d' },
  { label: '30 天', value: '30d' },
]

export function HostUsage({ server, cycle, host }: {
  server?: Server | null
  cycle?: TrafficSeries['cycle']
  host?: TrafficSeries['host']
}) {
  const speed = host?.rate
  const bytes = cycle?.host
  const download = bytes?.download ?? 0
  const upload = bytes?.upload ?? 0
  const used = bytes ? billedBytes(bytes, server?.traffic_mode) : 0
  const resetDay = cycle?.next.slice(0, 10)
  // Billing dates start at UTC midnight, regardless of the browser's timezone.
  const daysLeft = resetDay ? Math.ceil((Date.parse(resetDay) - Date.now()) / 86_400_000) : 0
  const startDay = cycle?.start.slice(0, 10)
  const firstDay = cycle?.host_first_day
  const quota = server?.traffic_quota ?? 0
  const percent = quota > 0 ? Math.min(100, Math.max(0.1, used / quota * 100)) : 0
  const percentLabel = percent.toFixed(1)
  return (
    <section className="ui-card tr-summary-panel" aria-label="整机网卡">
      <header>
        <div className="tr-network-title">
          <h3>整机网卡</h3>
          {server && <TooltipProvider delayDuration={150}>
            <ServerAddressTags server={server} />
          </TooltipProvider>}
        </div>
        {startDay && <span>
          {firstDay && firstDay > startDay
            ? `账期 ${startDay.slice(5)} 起 · ${firstDay.slice(5)} 起采集`
            : `账期 ${startDay} 起`}
        </span>}
      </header>
      <div className="tr-host-usage">
        <div className="tr-total">
          <strong>{bytes ? formatBytes(used) : '—'}</strong>
          <span>{!bytes ? '暂无网卡数据' : quota > 0 ? `/ ${formatBytes(quota)}` : '本期累计'}</span>
          {bytes && quota > 0 && <span className="tr-percent">
            {used > quota && '已超额 · '}{percentLabel === '100.0' ? '100' : percentLabel}%
          </span>}
        </div>
        <div className="tr-split" aria-hidden="true">
          {bytes && (quota > 0
            ? <i className="tr-quota" style={{ width: `${percent}%` }} />
            : download + upload > 0 && <>
              <i style={{ flexGrow: download }} />
              <i style={{ flexGrow: upload }} />
            </>)}
        </div>
        <div className="tr-directions">
          {TRAFFIC_SERIES.map(({ key, label }) => (
            <div key={key} role="group" aria-label={label}>
              <span>{key === 'download' ? <ArrowDown /> : <ArrowUp />}{label}</span>
              <b>{bytes ? formatBytes(bytes[key]) : '—'}</b>
              <small>{speed ? rate(speed[key]) : '—'}</small>
            </div>
          ))}
        </div>
      </div>
      <footer>
        {cycle ? <time dateTime={cycle.next} aria-label="下次重置">
          {resetDay}{daysLeft > 0 && ` · ${daysLeft} 天后`}
        </time> : '—'}
        {host && <div className="tr-sockets" role="group" aria-label="整机套接字">
          <span>TCP <b>{host.tcp ?? '—'}</b></span>
          <span>UDP <b>{host.udp ?? '—'}</b></span>
        </div>}
      </footer>
    </section>
  )
}

function ResourceRow({ label, percent, detail }: { label: string; percent?: number; detail: string }) {
  return <div className="tr-resource">
    <span>{label}</span>
    <div aria-hidden="true">{percent != null && <i style={{ width: `${Math.min(100, Math.max(0, percent))}%` }} />}</div>
    <b>{percent == null ? '—' : `${label === 'CPU' ? percent.toFixed(1) : Math.round(percent)}%`}</b>
    <small>{detail}</small>
  </div>
}

function storage(used = 0, total = 0) {
  return {
    percent: total ? used / total * 100 : undefined,
    detail: total ? `${formatBytes(used)} / ${formatBytes(total)}` : '—',
  }
}

type HostReading = {
  ageMs: number
  serverId: number
  ts: number
  host?: TrafficSeries['host']
  cycle?: TrafficSeries['cycle']
  resetDay?: number
}

// A slow history request must not replace a newer live reading. Expiring a
// reading clears gauges and rates, but keeps the last measured billing totals.
function useHostReading(serverId: number, data: TrafficSeries | null, server?: Server | null) {
  const [reading, setReading] = useState<HostReading>()
  const onHost = useCallback((event: SSEMessage) => {
    const host = event.data as TrafficSeries['host'] | null
    const ts = event.ts
    if (!Number.isFinite(ts) || (event.age_ms ?? 0) >= 45_000) return
    setReading(prev => {
      const current = prev?.serverId === serverId ? prev : undefined
      if (current && current.ts > ts) return current
      return { serverId, ts, ageMs: Math.max(0, event.age_ms ?? 0), host: host ?? undefined, cycle: host?.cycle ?? current?.cycle,
        resetDay: host?.traffic_reset_day ?? current?.resetDay }
    })
  }, [serverId])
  useEffect(() => {
    if (!reading?.host) return
    const timer = window.setTimeout(() => {
      setReading(current => current === reading ? { ...reading, host: undefined } : current)
    }, 45_000 - reading.ageMs)
    return () => window.clearTimeout(timer)
  }, [reading])

  const live = reading?.serverId === serverId && (!data?.host || reading.ts >= Date.parse(data.host.sample_at))
    ? reading : undefined
  const host = live ? live.host : data?.host
  const resetDay = server?.traffic_reset_day ?? data?.traffic_reset_day
  const cycle = live?.cycle && (!resetDay || resetDay === live.resetDay)
    && (!data?.cycle || Date.parse(live.cycle.start) >= Date.parse(data.cycle.start))
    ? live.cycle : data?.cycle
  return { host, cycle, onHost, metrics: host ?? (!live && server?.online ? server : undefined) }
}

// ServerTraffic renders the overview metrics and traffic trend charts for one
// node, forwarding the loaded series to the parent so the inbound table can
// display per-port usage for the active time range.
export default function ServerTraffic({
  serverId,
  server,
  reloadKey = 0,
  onDataChange,
}: {
  serverId: number
  server?: Server | null
  reloadKey?: number
  onDataChange?: (data: TrafficSeries | null) => void
}) {
  const screens = Grid.useBreakpoint()
  const compact = !screens.md
  const [data, setData] = useState<TrafficSeries | null>(null)
  const [loading, setLoading] = useState(false)
  const [range, setRange] = useState<TrafficRange>('24h')
  const loadAbortRef = useRef<AbortController | null>(null)
  const loadGenerationRef = useRef(0)
  const onDataChangeRef = useRef(onDataChange)
  onDataChangeRef.current = onDataChange

  const updateData = useCallback((next: TrafficSeries | null) => {
    setData(next)
    onDataChangeRef.current?.(next)
  }, [])

  const load = useCallback(async (quiet = false) => {
    loadAbortRef.current?.abort()
    const controller = new AbortController()
    const generation = ++loadGenerationRef.current
    loadAbortRef.current = controller
    if (!quiet) setLoading(true)
    try {
      const next = await getServerTraffic(serverId, range, controller.signal)
      if (generation === loadGenerationRef.current) updateData(next)
    } catch (error) {
      if (!quiet && !isCanceledRequest(error)) message.error(errMsg(error))
    } finally {
      if (generation === loadGenerationRef.current) {
        loadAbortRef.current = null
        if (!quiet) setLoading(false)
      }
    }
  }, [range, serverId, updateData])

  useEffect(() => {
    updateData(null)
  }, [serverId, updateData])

  useEffect(() => {
    void load()
    const timer = window.setInterval(() => void load(true), 60000)
    return () => window.clearInterval(timer)
  }, [load, server?.traffic_reset_day])

  useEffect(() => {
    if (reloadKey > 0) void load(true)
  }, [reloadKey, load])

  useEffect(() => () => {
    loadGenerationRef.current += 1
    loadAbortRef.current?.abort()
  }, [])

  const available = !!data && (!!data.available || !!data.updated_at)
  const { host, cycle, metrics, onHost } = useHostReading(serverId, data, server)

  return (
    <div className="tr-overview">
      <div className="tr-grid tr-summary">
        <HostUsage server={server} cycle={cycle} host={host} />
        <section className="ui-card tr-summary-panel">
          <header>
            <h3>服务器资源</h3>
            <div>
              {server?.arch && <span>{server.arch}</span>}
              <span>{metrics?.uptime ? `已运行 ${formatDuration(metrics.uptime)}` : '运行时间 —'}</span>
            </div>
          </header>
          <div className="tr-resources">
            <ResourceRow label="CPU" percent={host?.cpu_percent} detail={host?.cores ? `${host.cores} 核` : '—'} />
            <ResourceRow label="内存" {...storage(metrics?.mem_used, metrics?.mem_total)} />
            <ResourceRow label="根分区" {...storage(host?.disk_used, host?.disk_total)} />
            <ResourceRow label="Swap" {...(host?.swap_total === 0 ? { detail: '未启用' } : storage(host?.swap_used, host?.swap_total))} />
          </div>
          <footer>
            <span>负载 <b>{metrics?.load1?.toFixed(2) ?? '—'}</b></span>
            {host && <span>采样于 {new Date(host.sample_at).toLocaleTimeString('zh-CN', { hour12: false })}</span>}
          </footer>
        </section>
      </div>
      <div className="tr-grid">
        <LiveChart key={serverId} serverId={serverId} onHost={onHost} />
        <section className="ui-card tr-panel">
          <header className="tr-panel-head">
            <h3>
              历史用量
              <span className="tr-panel-note mono">UTC</span>
            </h3>
            <div className="tr-actions">
              {compact ? (
                <Select size="small" aria-label="历史统计范围" style={{ width: 104 }} options={RANGE_OPTIONS} value={range} onChange={setRange} />
              ) : (
                <Segmented<TrafficRange> className="tr-range" aria-label="历史统计范围" options={RANGE_OPTIONS} value={range} onChange={setRange} />
              )}
            </div>
          </header>
          <TrafficLegend variant="bar" usage={available && data ? data : undefined} />
          {data && !available ? (
            <div className="tr-chart-empty tr-unavailable">
              <strong>暂未采集到流量</strong>
              <span>重连 Agent 或重新下发配置后开始统计</span>
            </div>
          ) : data && data.points.length === 0 ? (
            <div className="tr-chart-empty">暂无数据</div>
          ) : data ? (
            <TrafficTrend key={serverId} points={data.points} range={range} stepSeconds={data.step_seconds} mode="usage" />
          ) : (
            <div className="tr-chart-empty">{loading ? '读取中…' : '暂无数据'}</div>
          )}
        </section>
      </div>
    </div>
  )
}
