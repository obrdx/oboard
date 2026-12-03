import React from 'react'
import { ArrowRight, AlertTriangle } from 'lucide-react'
import { RegionFlag } from '../ui/RegionFlag'
import type { CFMeshPeerLatencyLeg } from './types'
import './interconnect.css'

function latencyTone(ms?: number): string {
  if (typeof ms !== 'number' || ms <= 0) return ''
  if (ms < 80) return ' is-good'
  if (ms < 180) return ' is-warn'
  return ' is-bad'
}

function lossTone(rate: number): string {
  if (rate <= 0) return ' is-good'
  if (rate < 25) return ' is-warn'
  return ' is-bad'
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
  const modeLabel = leg.mode === 'tcp' ? 'TCP' : 'ICMP'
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
          <span className="status-pill">{modeLabel}</span>
          <span className={`status-pill ${leg.ok ? 'ok' : 'danger'}`}>
            {leg.ok ? '连通正常' : '探测失败'}
          </span>
        </div>
      </div>

      {leg.ok ? (
        <>
          <div className="mesh-latency-metrics">
            <div className="mesh-latency-metric">
              <span className="mesh-latency-metric-label">平均延迟</span>
              <span className={`mesh-latency-metric-value${latencyTone(leg.avg_latency_ms)}`}>
                {leg.avg_latency_ms ?? '-'} ms
              </span>
            </div>
            <div className="mesh-latency-metric">
              <span className="mesh-latency-metric-label">最小 / 最大</span>
              <span className="mesh-latency-metric-value">
                {leg.min_latency_ms ?? '-'} / {leg.max_latency_ms ?? '-'} ms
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
              <span className={`mesh-latency-metric-value${lossTone(leg.loss_rate)}`}>
                {Math.round(leg.loss_rate)}%（{leg.success_count}/{leg.sample_count}）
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
          <span>{leg.error || '目标 Mesh 节点未响应'}</span>
        </div>
      )}
    </div>
  )
}
