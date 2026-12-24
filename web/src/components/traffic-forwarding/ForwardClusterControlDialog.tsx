import React, { useState } from 'react'
import { ArrowDownCircle, CheckCircle2, CircleAlert, GitBranch, PauseCircle, RotateCcw, ShieldAlert, X } from 'lucide-react'

import { formatBytes, formatDate } from '../../shared/presentation'
import { MotionDialogPanel } from '../ui/motion'
import {
  clusterModeLabel,
  clusterSwitchReasonLabel,
  clusterTargetStatusLabel,
  type ForwardClusterTargetStatus,
  type TrafficForward,
} from './model'

function statusTone(status: ForwardClusterTargetStatus['status']): 'success' | 'danger' | 'warning' | 'muted' {
  switch (status) {
    case 'active': return 'success'
    case 'active_exhausted': return 'warning'
    case 'traffic_exhausted':
    case 'manual_degraded':
    case 'missing_server':
      return 'danger'
    case 'latched_degraded': return 'warning'
    default: return 'muted'
  }
}

export function ForwardClusterControlDialog({
  forward,
  onClose,
  onSwitchTarget,
  onSetTargetState,
  onClearOverride,
}: {
  forward: TrafficForward
  onClose: () => void
  onSwitchTarget: (targetID: string) => Promise<void>
  onSetTargetState: (targetID: string, state: 'active' | 'degraded') => Promise<void>
  onClearOverride: () => Promise<void>
}) {
  const [busyKey, setBusyKey] = useState('')
  const [error, setError] = useState('')
  const status = forward.cluster_status
  const targets = status?.targets || []
  const hasOverride = Boolean(status?.override_target_id || (status?.manual_degraded_target_ids && status.manual_degraded_target_ids.length > 0))

  const run = async (key: string, action: () => Promise<void>) => {
    setBusyKey(key)
    setError('')
    try {
      await action()
    } catch (cause: any) {
      setError(String(cause?.message || cause))
    } finally {
      setBusyKey('')
    }
  }

  return (
    <MotionDialogPanel onCancel={() => { if (!busyKey) onClose() }} className="tf-editor-dialog tf-cluster-dialog" aria-labelledby="tf-cluster-control-title">
      <div className="tf-editor" aria-busy={Boolean(busyKey)}>
        <header className="tf-editor-head">
          <div>
            <h2 id="tf-cluster-control-title">转发簇调度管理 · {forward.name}</h2>
            <p>
              {clusterModeLabel(status?.mode || forward.cluster_mode)}
              {status ? ` · 触发阈值 ${status.quota_threshold_percent}% · ${status.auto_recover ? '配额重置后自动回切' : '保持当前生效目标'} · 配额耗尽时${status.exhausted_policy === 'pause' ? '暂停转发' : '维持转发'}` : ''}
            </p>
          </div>
          <button type="button" className="ghost icon-button dialog-close" onClick={onClose} disabled={Boolean(busyKey)} aria-label="关闭" title="关闭"><X size={17} /></button>
        </header>

        <div className="tf-editor-body">
          <div className="tf-cluster-summary">
            <div className="tf-cluster-state-line">
              <span className="tf-cluster-badge" data-tone={status?.paused ? 'danger' : status?.all_exhausted ? 'warning' : 'success'}>
                {status?.paused ? <PauseCircle size={13} aria-hidden="true" /> : status?.all_exhausted ? <ShieldAlert size={13} aria-hidden="true" /> : <GitBranch size={13} aria-hidden="true" />}
                {status?.paused ? '转发已暂停' : status?.override_target_id ? `已锁定目标：${status.override_target_id}` : `生效中 ${status?.active_target_ids?.length || 0}/${targets.length}`}
              </span>
              {status?.last_switch_reason && (
                <small className="tf-cluster-reason">
                  最近变更：{clusterSwitchReasonLabel(status.last_switch_reason)}
                  {status.last_switched_at ? ` · ${formatDate(status.last_switched_at)}` : ''}
                </small>
              )}
            </div>
          </div>

          <div className="tf-cluster-member-list">
            {targets.map(target => {
              const limit = Number(target.traffic_limit_bytes || 0)
              const used = Number(target.traffic_used_bytes || 0)
              const pct = limit > 0 ? Math.min(100, Number(target.traffic_percent || 0)) : 0
              const pinned = status?.override_target_id === target.id
              const isDegraded = Boolean(target.manual_degraded)
              return (
                <article key={target.id} className="tf-cluster-member" data-active={target.active}>
                  <div className="tf-cluster-member-head">
                    <div className="tf-cluster-member-title">
                      <strong>{target.name}</strong>
                      <code>{target.id}</code>
                      <span className="tf-cluster-badge" data-tone={statusTone(target.status)}>
                        {target.active && <CheckCircle2 size={12} aria-hidden="true" />}
                        {clusterTargetStatusLabel(target.status)}
                      </span>
                      {pinned && <span className="tf-cluster-badge" data-tone="primary">已锁定</span>}
                    </div>
                    <small className="tf-cluster-member-meta">
                      {target.target_address || '自动解析'}:{target.target_port}
                      {' · '}
                      {status?.mode === 'failover' ? `优先级 ${target.priority}` : `权重 ${target.weight}`}
                    </small>
                  </div>

                  {target.target_server_id ? (
                    <div className="tf-cluster-quota">
                      <div className="tf-cluster-quota-text">
                        <span>服务器周期配额：{limit > 0 ? `${formatBytes(used)} / ${formatBytes(limit)} (${target.traffic_percent || 0}%)` : `${formatBytes(used)} / 无限制`}</span>
                      </div>
                      {limit > 0 && (
                        <div className="tf-cluster-quota-bar" aria-hidden="true">
                          <span style={{ width: `${pct}%` }} data-exhausted={target.quota_exhausted} />
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="tf-cluster-quota">
                      <div className="tf-cluster-quota-text"><span>外部地址目标：不参与服务器配额自动评估，可通过手动操作、MCP 或插件接口控制切换。</span></div>
                    </div>
                  )}

                  <div className="tf-cluster-member-actions">
                    <button
                      type="button"
                      className="ghost"
                      disabled={Boolean(busyKey) || !target.enabled || pinned}
                      onClick={() => void run(`switch-${target.id}`, () => onSwitchTarget(target.id))}
                    >
                      {busyKey === `switch-${target.id}` ? '切换中…' : pinned ? '当前已锁定' : '锁定为目标'}
                    </button>
                    {isDegraded ? (
                      <button
                        type="button"
                        className="ghost"
                        disabled={Boolean(busyKey)}
                        onClick={() => void run(`recover-${target.id}`, () => onSetTargetState(target.id, 'active'))}
                      >
                        {busyKey === `recover-${target.id}` ? '恢复中…' : '解除降级'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="ghost"
                        disabled={Boolean(busyKey) || !target.enabled}
                        onClick={() => void run(`degrade-${target.id}`, () => onSetTargetState(target.id, 'degraded'))}
                      >
                        <ArrowDownCircle size={13} aria-hidden="true" />
                        {busyKey === `degrade-${target.id}` ? '降级中…' : '手动降级'}
                      </button>
                    )}
                  </div>
                </article>
              )
            })}
          </div>
        </div>

        <footer className="tf-editor-foot">
          <div className="tf-editor-status" role={error ? 'alert' : 'status'}>
            {error ? <><CircleAlert size={14} aria-hidden="true" />{error}</> : null}
          </div>
          <div className="tf-editor-actions">
            {hasOverride && (
              <button type="button" className="ghost" disabled={Boolean(busyKey)} onClick={() => void run('clear', onClearOverride)}>
                <RotateCcw size={14} aria-hidden="true" />
                {busyKey === 'clear' ? '恢复中…' : '恢复自动调度'}
              </button>
            )}
            <button type="button" onClick={onClose} disabled={Boolean(busyKey)}>关闭</button>
          </div>
        </footer>
      </div>
    </MotionDialogPanel>
  )
}
