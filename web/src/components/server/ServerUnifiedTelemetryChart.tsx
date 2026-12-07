import React, { useEffect, useMemo, useRef, useState } from 'react'
import { formatBytes } from '../../shared/presentation'
import type { ConnectivityResponse } from '../../connectivity-sla'
import {
  alignFailedProbePoints,
  alignUnifiedMetrics,
  buildAreaPath,
  buildLinearPath,
  buildLinePath,
  computeMaxLatency,
  DEFAULT_CONNECT_GAPS,
  DEFAULT_SMOOTH_LINES,
  DEFAULT_CLIP_SPIKES,
  suppressLatencySpikes,
  splitSeriesSegments,
  type LatencyProbeResultSample,
  type MetricSeries,
  type ServerLatencyPoint,
  type ServerResourcePoint,
} from '../../server-unified-chart'

const EMPTY_RESOURCES: ServerResourcePoint[] = []
const EMPTY_LATENCY: ServerLatencyPoint[] = []
const EMPTY_PROBES: LatencyProbeResultSample[] = []
const EMPTY_FAILURES: ConnectivityResponse['failed_probe_points'] = []

export function ServerUnifiedTelemetryChart({
  resourcePoints = EMPTY_RESOURCES,
  latencyPoints = EMPTY_LATENCY,
  regionalProbes = EMPTY_PROBES,
  failedProbePoints = EMPTY_FAILURES,
  includeResources = true,
  windowHours = 24,
  windowEndAt,
  seriesEnabled,
  onSeriesEnabledChange,
  hideLegend = false,
  bucketCount = 60,
  chartHeight = 160,
  compactOptions = false,
  aligned,
}: {
  resourcePoints?: ServerResourcePoint[]
  latencyPoints?: ServerLatencyPoint[]
  regionalProbes?: LatencyProbeResultSample[]
  failedProbePoints?: ConnectivityResponse['failed_probe_points']
  includeResources?: boolean
  windowHours?: number
  windowEndAt?: string
  seriesEnabled?: Record<string, boolean>
  onSeriesEnabledChange?: React.Dispatch<React.SetStateAction<Record<string, boolean>>>
  hideLegend?: boolean
  bucketCount?: number
  chartHeight?: number
  compactOptions?: boolean
  aligned?: ReturnType<typeof alignUnifiedMetrics>
}) {
  const fallbackEnd = useMemo(() => Date.now(), [resourcePoints, latencyPoints, regionalProbes, failedProbePoints, windowHours, windowEndAt])
  const responseEnd = windowEndAt ? new Date(windowEndAt).getTime() : fallbackEnd
  const windowEndMS = Number.isFinite(responseEnd) ? responseEnd : fallbackEnd
  const { seriesList, buckets: rawBuckets, failedBuckets } = useMemo(() => {
    if (aligned) return aligned
    return alignUnifiedMetrics({ resourcePoints, latencyPoints, regionalProbes, includeResources, windowHours, bucketCount, now: windowEndMS })
  }, [aligned, resourcePoints, latencyPoints, regionalProbes, includeResources, windowHours, windowEndMS, bucketCount])

  const [internalEnabled, setInternalEnabled] = useState<Record<string, boolean>>({})
  const [connectGaps, setConnectGaps] = useState(DEFAULT_CONNECT_GAPS)
  const [clipSpikes, setClipSpikes] = useState(DEFAULT_CLIP_SPIKES)
  const buckets = useMemo(() => clipSpikes ? suppressLatencySpikes(rawBuckets, seriesList) : rawBuckets, [rawBuckets, seriesList, clipSpikes])
  const enabledSeries = seriesEnabled ?? internalEnabled
  const setEnabledSeries = onSeriesEnabledChange ?? setInternalEnabled

  useEffect(() => {
    setEnabledSeries(prev => {
      let changed = false
      const next = { ...prev }
      seriesList.forEach(series => {
        if (next[series.id] === undefined) {
          next[series.id] = true
          changed = true
        }
      })
      return changed ? next : prev
    })
  }, [seriesList, setEnabledSeries])

  const toggleSeries = (id: string) => {
    setEnabledSeries(prev => ({ ...prev, [id]: !prev[id] }))
  }

  const toggleAll = (enable: boolean) => {
    const next: Record<string, boolean> = {}
    seriesList.forEach(series => { next[series.id] = enable })
    setEnabledSeries(next)
  }

  const maxLatency = useMemo(() => computeMaxLatency(buckets, enabledSeries), [buckets, enabledSeries])
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null)
  const svgRef = useRef<SVGSVGElement | null>(null)
  const canvasRef = useRef<HTMLDivElement | null>(null)
  const [canvasWidth, setCanvasWidth] = useState(1000)
  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const updateWidth = () => {
      const width = canvas.getBoundingClientRect().width
      if (width > 0) setCanvasWidth(Math.round(width))
    }
    updateWidth()
    const observer = new ResizeObserver(updateWidth)
    observer.observe(canvas)
    return () => observer.disconnect()
  }, [])
  const chartDescriptionID = React.useId()
  const gradientPrefix = React.useId().replace(/:/g, '')
  const hasPercentageSeries = includeResources
  const activeSeries = useMemo(() => seriesList.filter(series => enabledSeries[series.id] !== false), [seriesList, enabledSeries])
  const W = canvasWidth
  const H = chartHeight
  const padL = hasPercentageSeries ? 45 : 12
  const padR = 56
  const padT = 12
  const padB = H - 25
  const plotW = W - padL - padR
  const plotH = padB - padT
  const getX = (idx: number) => padL + (idx / Math.max(1, buckets.length - 1)) * plotW
  const getBucketStartX = (idx: number) => idx <= 0 ? padL : (getX(idx - 1) + getX(idx)) / 2
  const getBucketEndX = (idx: number) => idx >= buckets.length - 1 ? W - padR : (getX(idx) + getX(idx + 1)) / 2
  const failedProbeBuckets = useMemo(() => alignFailedProbePoints({
    points: failedProbePoints,
    windowHours,
    bucketCount: buckets.length,
    now: Number.isFinite(windowEndMS) ? windowEndMS : Date.now(),
  }), [failedProbePoints, windowHours, buckets.length, windowEndMS])
  // Failed probes per series: the public probe reports them separately, probe
  // tasks carry them in their own sample stream.
  const seriesFailures = useMemo<Record<string, { index: number; count: number }[]>>(
    () => ({ ...(failedBuckets || {}), public_latency: failedProbeBuckets }),
    [failedBuckets, failedProbeBuckets],
  )
  const failureMarkers = useMemo(() => {
    const byBucket = new Map<number, { series: MetricSeries; count: number }[]>()
    activeSeries.forEach(series => {
      if (series.unit !== 'ms') return
      ;(seriesFailures[series.id] || []).forEach(point => {
        const list = byBucket.get(point.index) || []
        list.push({ series, count: point.count })
        byBucket.set(point.index, list)
      })
    })
    return byBucket
  }, [activeSeries, seriesFailures])

  const getY = (val: number, series: MetricSeries) => {
    if (series.yAxis === 'left') {
      const clamped = Math.max(0, Math.min(100, val))
      return padB - (clamped / 100) * plotH
    }
    const clamped = Math.max(0, Math.min(maxLatency, val))
    return padB - (clamped / maxLatency) * plotH
  }

  const chartPaths = useMemo(() => (
    activeSeries.map((series, seriesIndex) => {
      const segments = splitSeriesSegments(buckets, series.id, connectGaps, (seriesFailures[series.id] || []).map(point => point.index))
      if (segments.length === 0) return null
      return (
        <g key={series.id}>
          {segments.map((segment, segmentIndex) => {
            const points = segment.points.map(point => ({ x: getX(point.index), y: getY(point.value, series) }))
            const linePath = buildLinePath(points, DEFAULT_SMOOTH_LINES)
            const areaPath = buildAreaPath(points, padB, DEFAULT_SMOOTH_LINES)
            const singlePoint = points.length === 1 ? points[0] : null
            const bridgePoints = segment.bridgeFrom && points.length > 0
              ? [
                  { x: getX(segment.bridgeFrom.index), y: getY(segment.bridgeFrom.value, series) },
                  points[0],
                ]
              : null
            return (
              <React.Fragment key={segmentIndex}>
                {bridgePoints && (
                  <>
                    <path d={buildAreaPath(bridgePoints, padB, false)} fill={`url(#${gradientPrefix}-offline)`} className="komari-chart-area" />
                    <path d={buildLinearPath(bridgePoints)} className="komari-chart-offline-bridge" fill="none" vectorEffect="non-scaling-stroke" />
                  </>
                )}
                {singlePoint ? (
                  <rect
                    x={getBucketStartX(segment.points[0].index)}
                    y={singlePoint.y}
                    width={Math.max(1, getBucketEndX(segment.points[0].index) - getBucketStartX(segment.points[0].index))}
                    height={Math.max(0, padB - singlePoint.y)}
                    fill={`url(#${gradientPrefix}-${seriesIndex})`}
                    className="komari-chart-area"
                  />
                ) : areaPath ? (
                  <path d={areaPath} fill={`url(#${gradientPrefix}-${seriesIndex})`} className="komari-chart-area" />
                ) : null}
                {singlePoint ? (
                  <circle cx={singlePoint.x} cy={singlePoint.y} r="3" fill={series.color} stroke="#ffffff" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
                ) : (
                  <path
                    d={linePath}
                    fill="none"
                    stroke={series.color}
                    strokeWidth="2.2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    className="komari-chart-polyline"
                    vectorEffect="non-scaling-stroke"
                  />
                )}
              </React.Fragment>
            )
          })}
        </g>
      )
    })
  ), [activeSeries, buckets, connectGaps, seriesFailures, maxLatency, W, H, padL, gradientPrefix])

  const handlePointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    if (!svgRef.current || !buckets.length) return
    const rect = svgRef.current.getBoundingClientRect()
    const x = event.clientX - rect.left
    const fraction = Math.max(0, Math.min(1, (x - (padL / W) * rect.width) / ((plotW / W) * rect.width)))
    setHoveredIdx(Math.round(fraction * (buckets.length - 1)))
  }

  const hoveredBucket = hoveredIdx !== null ? buckets[hoveredIdx] : null
  const hoveredFailures = hoveredIdx !== null ? failureMarkers.get(hoveredIdx) || [] : []

  return (
    <div className="komari-chart-container">
      {!hideLegend && (
        <div className="komari-chart-header">
          <div className="komari-chart-legend">
            {seriesList.map(series => {
              const active = enabledSeries[series.id] !== false
              return (
                <button
                  key={series.id}
                  type="button"
                  className={`komari-legend-chip${active ? ' active' : ''}`}
                  aria-pressed={active}
                  onClick={() => toggleSeries(series.id)}
                  title={`点击切换 ${series.label} 显示`}
                >
                  <span className="komari-legend-dot" style={{ backgroundColor: series.color }} />
                  <span>{series.label}</span>
                </button>
              )
            })}
            <div className="komari-legend-actions">
              <button type="button" className="komari-legend-action-btn" onClick={() => toggleAll(true)}>全选</button>
              <button type="button" className="komari-legend-action-btn" onClick={() => toggleAll(false)}>清空</button>
            </div>
            <ChartDrawOptions connectGaps={connectGaps} clipSpikes={clipSpikes} compact={compactOptions} onConnectGaps={setConnectGaps} onClipSpikes={setClipSpikes} />
          </div>
        </div>
      )}
      {hideLegend && (
        <div className="komari-chart-header">
          <ChartDrawOptions connectGaps={connectGaps} clipSpikes={clipSpikes} compact={compactOptions} onConnectGaps={setConnectGaps} onClipSpikes={setClipSpikes} />
        </div>
      )}
      <div ref={canvasRef} className="komari-chart-canvas-wrap">
        <svg
          ref={svgRef}
          className="komari-chart-svg"
          viewBox={`0 0 ${W} ${H}`}
          style={{ height: H }}
          preserveAspectRatio="none"
          role="img"
          aria-label="服务器监控趋势"
          aria-describedby={chartDescriptionID}
          onPointerMove={handlePointerMove}
          onPointerLeave={() => setHoveredIdx(null)}
        >
          <desc id={chartDescriptionID}>显示已选择的负载与延迟时间序列；红色竖线表示该时间桶有探测失败，曲线在失败处断开，开启断点连接后忽略失败直接相连；灰色虚线为长时间无数据时的连接。</desc>
          <defs>
            {activeSeries.map((series, index) => (
              <linearGradient key={series.id} id={`${gradientPrefix}-${index}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={series.color} stopOpacity="0.2" />
                <stop offset="88%" stopColor={series.color} stopOpacity="0.035" />
                <stop offset="100%" stopColor={series.color} stopOpacity="0" />
              </linearGradient>
            ))}
            <linearGradient id={`${gradientPrefix}-offline`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--muted, #94a3b8)" stopOpacity="0.18" />
              <stop offset="88%" stopColor="var(--muted, #94a3b8)" stopOpacity="0.03" />
              <stop offset="100%" stopColor="var(--muted, #94a3b8)" stopOpacity="0" />
            </linearGradient>
          </defs>
          {[0, 0.25, 0.5, 0.75, 1].map((pct, index) => {
            const y = padB - pct * plotH
            return (
              <g key={index}>
                <line x1={padL} y1={y} x2={W - padR} y2={y} className="komari-chart-grid-line" strokeDasharray="3 3" />
                {hasPercentageSeries && (
                  <text x={padL - 6} y={y + 3} textAnchor="end" className="komari-chart-axis-text">{Math.round(pct * 100)}%</text>
                )}
                <text x={W - padR + 6} y={y + 3} textAnchor="start" className="komari-chart-axis-text">{Math.round(pct * maxLatency)} ms</text>
              </g>
            )
          })}
          <g className="komari-loss-bands" aria-hidden="true">
            {Array.from(failureMarkers.keys()).map(index => {
              const startX = getBucketStartX(index)
              return (
                <g key={index}>
                  <rect x={startX} y={padT} width={Math.max(1, getBucketEndX(index) - startX)} height={plotH} fill="#ef4444" fillOpacity="0.08" pointerEvents="none" />
                  <line x1={getX(index)} y1={padT} x2={getX(index)} y2={padB} className="komari-failure-line" vectorEffect="non-scaling-stroke" />
                </g>
              )
            })}
          </g>
          {chartPaths}
          {hoveredIdx !== null && (
            <g>
              <line x1={getX(hoveredIdx)} y1={padT} x2={getX(hoveredIdx)} y2={padB} className="komari-crosshair" strokeDasharray="2 2" />
              {activeSeries.map(series => {
                const val = buckets[hoveredIdx]?.values[series.id]
                if (val == null) return null
                return (
                  <circle
                    key={series.id}
                    cx={getX(hoveredIdx)}
                    cy={getY(val, series)}
                    r="4.5"
                    fill={series.color}
                    stroke="#ffffff"
                    strokeWidth="2"
                    className="server-monitor-dot-glow"
                  />
                )
              })}
            </g>
          )}
          {buckets.length > 0 && (
            <g>
              <text x={padL} y={H - 6} textAnchor="start" className="komari-chart-axis-text">{buckets[0].timeLabel}</text>
              {plotW >= 360 && <text x={padL + plotW / 2} y={H - 6} textAnchor="middle" className="komari-chart-axis-text">{buckets[Math.floor(buckets.length / 2)].timeLabel}</text>}
              <text x={W - padR} y={H - 6} textAnchor="end" className="komari-chart-axis-text">{buckets[buckets.length - 1].timeLabel}</text>
            </g>
          )}
        </svg>
        {hoveredBucket && (() => {
          const crosshairPct = (getX(hoveredIdx!) / W) * 100
          const isRightSide = crosshairPct > 50
          return (
            <div
              className={`komari-tooltip-popover ${isRightSide ? 'place-left' : 'place-right'}`}
              style={{
                left: isRightSide ? `calc(${crosshairPct}% - 14px)` : `calc(${crosshairPct}% + 14px)`,
                top: '8px',
              }}
            >
              <div className="komari-tooltip-time">{hoveredBucket.timeLabel}</div>
              <div className="komari-tooltip-list">
                {hoveredFailures.map(({ series, count }) => (
                  <div key={`failed-${series.id}`} className="komari-tooltip-row is-failure">
                    <span className="komari-tooltip-label">
                      <span className="komari-legend-dot" style={{ backgroundColor: '#ef4444' }} />
                      <span className="komari-tooltip-name">{series.label}</span>
                    </span>
                    <span className="komari-tooltip-val">探测失败{count > 1 ? ` × ${count}` : ''}</span>
                  </div>
                ))}
                {activeSeries.map(series => {
                  const val = hoveredBucket.values[series.id]
                  if (val == null) return null
                  const rawValue = hoveredIdx !== null ? rawBuckets[hoveredIdx]?.values[series.id] : null
                  const originalNote = rawValue != null && rawValue !== val ? `（原始 ${Math.round(rawValue)} ms）` : ''
                  let formattedVal = series.unit === '%' ? `${val.toFixed(1)}%` : `${Math.round(val)} ms`
                  if (series.id === 'memory' && hoveredBucket.memoryUsedBytes && hoveredBucket.memoryTotalBytes) {
                    formattedVal = `${val.toFixed(1)}% (${formatBytes(hoveredBucket.memoryUsedBytes)} / ${formatBytes(hoveredBucket.memoryTotalBytes)})`
                  }
                  return (
                    <div key={series.id} className="komari-tooltip-row">
                      <span className="komari-tooltip-label">
                        <span className="komari-legend-dot" style={{ backgroundColor: series.color }} />
                        <span className="komari-tooltip-name">{series.label}</span>
                      </span>
                      <span className="komari-tooltip-val">{formattedVal}{originalNote}</span>
                    </div>
                  )
                })}
              </div>
            </div>
          )
        })()}
      </div>
    </div>
  )
}

function ChartDrawOptions({
  connectGaps,
  clipSpikes,
  compact,
  onConnectGaps,
  onClipSpikes,
}: {
  connectGaps: boolean
  clipSpikes: boolean
  compact: boolean
  onConnectGaps: (value: boolean | ((current: boolean) => boolean)) => void
  onClipSpikes: (value: boolean | ((current: boolean) => boolean)) => void
}) {
  const options = <div className="komari-chart-options" aria-label="延迟图绘制选项">
    <button
      type="button"
      className={`komari-chart-option${connectGaps ? ' active' : ''}`}
      aria-pressed={connectGaps}
      title="忽略探测失败，直接连接前后两个成功点，失败处仍以红线标出；长时间无数据时以灰色虚线连接"
      onClick={() => onConnectGaps(value => !value)}
    >断点连接</button>
    <button
      type="button"
      className={`komari-chart-option${clipSpikes ? ' active' : ''}`}
      aria-pressed={clipSpikes}
      title="去掉前后都正常、单独突然升高的异常点；持续升高和统计数据不受影响"
      onClick={() => onClipSpikes(value => !value)}
    >削峰</button>
  </div>
  if (!compact) return options
  return <details className="komari-chart-settings">
    <summary>图表设置</summary>
    <div className="komari-chart-settings-panel">{options}</div>
  </details>
}
