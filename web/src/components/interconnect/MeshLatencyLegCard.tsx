import React from 'react'
import { ArrowRight, AlertTriangle } from 'lucide-react'
import { RegionFlag } from '../ui/RegionFlag'
import type { CFMeshPeerLatencyLeg } from './types'
import './interconnect.css'

function latencyTone(ms?: number): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return ''
  if (ms < 80) return ' is-good'
  if (ms < 180) return ' is-warn'
  return ' is-bad'
}

function lossTone(rate: number): string {
  if (!Number.isFinite(rate)) return ''
  if (rate <= 0) return ' is-good'
  if (rate < 25) return ' is-warn'
  return ' is-bad'
}

function formatLatencyError(error?: string): string {
  const raw = String(error || '').trim()
  if (!raw) return '目标 Mesh 节点未响应'
  if (raw.includes('无效的目标链式端口')) {
    return '该服务器 Agent 版本过旧，暂不支持 CF Mesh 延迟探测，请先升级 Agent'
  }
  return raw
}

export function MeshLatencyLegCard({
  leg,
  sourceRegionCode,
  targetRegionCode,
}: {
  leg: CFMeshPeerLatencyLeg
  sourceRegionCode?: string
  targetRegionCode?: string
}) {
  const modeLabel = leg.mode === 'tcp' ? 'TCP' : leg.mode === 'icmp' ? 'ICMP' : ''
  const lossRate = typeof leg.loss_rate === 'number' && Number.isFinite(leg.loss_rate) ? leg.loss_rate : (leg.ok ? 0 : 100)
  const hasPartialLoss = leg.ok && lossRate > 0
  const hasValidRTT = leg.ok && leg.success_count > 0
  const avgMS = typeof leg.avg_latency_ms === 'number' ? leg.avg_latency_ms : (hasValidRTT ? 0 : undefined)
  const minMS = typeof leg.min_latency_ms === 'number' ? leg.min_latency_ms : (hasValidRTT ? 0 : undefined)
  const maxMS = typeof leg.max_latency_ms === 'number' ? leg.max_latency_ms : (hasValidRTT ? 0 : undefined)
  const statusClass = !leg.ok ? 'danger' : hasPartialLoss ? 'warning' : 'ok'
  const statusLabel = !leg.ok ? '探测失败' : hasPartialLoss ? '部分丢包' : '连通正常'

  return (
    <div className="mesh-latency-card">
      <div className="mesh-latency-card-head">
        <div className="mesh-latency-route">
          <RegionFlag code={sourceRegionCode} size={16} className="mesh-server-flag" />
          <span>{leg.source_server_name || `#${leg.source_server_id}`}</span>
          {leg.source_mesh_ip && <code className="mesh-server-ip">{leg.source_mesh_ip}</code>}
          <ArrowRight size={14} className="mesh-latency-route-arrow" aria-hidden="true" />
          <RegionFlag code={targetRegionCode} size={16} className="mesh-server-flag" />
          <span>{leg.target_server_name || `#${leg.target_server_id}`}</span>
          {leg.target_mesh_ip && <code className="mesh-server-ip">{leg.target_mesh_ip}</code>}
        </div>
        <div className="mesh-latency-badges">
          {modeLabel && <span className="status-pill">{modeLabel}</span>}
          <span className={`status-pill ${statusClass}`}>
            {statusLabel}
          </span>
        </div>
      </div>

      {leg.ok ? (
        <>
          <div className="mesh-latency-metrics">
            <div className="mesh-latency-metric">
              <span className="mesh-latency-metric-label">平均延迟</span>
              <span className={`mesh-latency-metric-value${latencyTone(avgMS)}`}>
                {avgMS !== undefined ? `${avgMS} ms` : '-'}
              </span>
            </div>
            <div className="mesh-latency-metric">
              <span className="mesh-latency-metric-label">最小 / 最大</span>
              <span className="mesh-latency-metric-value">
                {minMS !== undefined && maxMS !== undefined ? `${minMS} / ${maxMS} ms` : '-'}
              </span>
            </div>
            <div className="mesh-latency-metric">
              <span className="mesh-latency-metric-label">抖动</span>
              <span className="mesh-latency-metric-value">
                {leg.jitter_ms ?? 0} ms
              </span>
            </div>
            <div className="mesh-latency-metric">
              <span className="mesh-latency-metric-label">丢包率</span>
              <span className={`mesh-latency-metric-value${lossTone(lossRate)}`}>
                {Math.round(lossRate)}%（{leg.success_count}/{leg.sample_count}）
              </span>
            </div>
          </div>
          {Array.isArray(leg.samples_ms) && leg.samples_ms.length > 0 && (
            <div className="mesh-latency-samples">
              <span>采样：</span>
              {leg.samples_ms.map((ms, idx) => (
                <span key={idx} className="mesh-latency-sample-pill">{ms} ms</span>
              ))}
            </div>
          )}
        </>
      ) : (
        <div className="access-note danger" style={{ margin: 0 }}>
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{formatLatencyError(leg.error)}</span>
        </div>
      )}
    </div>
  )
}
