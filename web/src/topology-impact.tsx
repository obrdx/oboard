import * as React from 'react'
import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  CircleMinus,
  DoorOpen,
  GitFork,
  Layers,
  Package,
  Route,
  Scissors,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlink,
} from 'lucide-react'
import './topology-impact.css'

export type TopologyNamedRef = { id: number; name: string }

export type TopologyPathImpact = {
  path_id: number
  name: string
  root_inbound_id?: number
  root_server_id?: number
  root_server_name?: string
  enabled: boolean
  effect: 'deleted' | 'truncated' | 'kept_direct'
  reason: 'root' | 'hop' | 'branch'
  from_position?: number
  removed_steps: number
  remaining_steps: number
  disabled?: boolean
  plans?: TopologyNamedRef[]
}

export type TopologyRemovalImpact = {
  paths: TopologyPathImpact[]
  deleted_path_count: number
  truncated_path_count: number
  kept_direct_count: number
  other_root_path_count: number
  removed_step_count: number
  routing_rule_count: number
  plans: TopologyNamedRef[]
  exception_count: number
  inbounds?: TopologyNamedRef[]
  port_forwards: TopologyNamedRef[]
  tunnels: TopologyNamedRef[]
  forwards_deleted: boolean
}

export type TopologyRemovalKind = 'cut' | 'unlink' | 'delete'

type PillTone = 'danger' | 'warning' | 'processing' | 'muted' | 'neutral'

const listLimit = 12

function pathEffectMeta(path: TopologyPathImpact): { label: string; tone: PillTone; extra?: string } {
  if (path.effect === 'deleted') {
    return {
      label: path.reason === 'branch' ? '分支删除' : '整条删除',
      tone: 'danger',
    }
  }
  if (path.effect === 'kept_direct') {
    return {
      label: `改为直连 · 移 ${path.removed_steps}`,
      tone: 'processing',
    }
  }
  return {
    label: `第 ${path.from_position} 跳截断 · 移 ${path.removed_steps} 留 ${path.remaining_steps}`,
    tone: 'warning',
    extra: path.disabled ? '停用' : undefined,
  }
}

export function topologyImpactSummary(impact: TopologyRemovalImpact) {
  const parts: string[] = []
  if (impact.deleted_path_count) parts.push(`删除 ${impact.deleted_path_count} 条链路`)
  if (impact.truncated_path_count) parts.push(`截断 ${impact.truncated_path_count} 条链路`)
  if (impact.kept_direct_count) parts.push(`${impact.kept_direct_count} 条链路改为直连`)
  return parts.length ? parts.join('，') : '不影响现有链路'
}

function NamedChips({
  items,
  suffix,
}: {
  items: readonly TopologyNamedRef[]
  suffix?: React.ReactNode
}) {
  const shown = items.slice(0, listLimit)
  const overflow = items.length - shown.length
  return (
    <div className="ti-chip-list">
      {shown.map(item => (
        <span className="ti-chip" key={`${item.id}-${item.name}`}>
          {item.name}
        </span>
      ))}
      {overflow > 0 && <span className="ti-chip ti-chip-muted">+{overflow} 项</span>}
      {suffix}
    </div>
  )
}

export function TopologyRemovalDialogBody({
  kind,
  targetLabel,
  targetMeta,
  targetBadge,
  impact,
  currentRootServerID,
  keepNote,
}: {
  kind: TopologyRemovalKind
  targetLabel: string
  targetMeta?: string
  targetBadge?: string
  impact?: TopologyRemovalImpact | null
  currentRootServerID?: number
  keepNote?: string
}) {
  const TargetIcon = kind === 'cut' ? Scissors : kind === 'unlink' ? Unlink : Trash2
  return (
    <div className="topology-removal">
      <div className="ti-target">
        <span className="ti-target-icon" aria-hidden="true">
          <TargetIcon size={15} />
        </span>
        <div className="ti-target-copy">
          <strong className="ti-target-label">{targetLabel}</strong>
          {targetMeta ? <span className="ti-target-meta">{targetMeta}</span> : null}
        </div>
        {targetBadge ? <span className="ti-chip ti-chip-strong">{targetBadge}</span> : null}
      </div>

      {impact ? (
        <TopologyImpactDetail impact={impact} currentRootServerID={currentRootServerID} />
      ) : null}

      {keepNote ? (
        <div className="ti-keep-note">
          <ShieldCheck size={13} aria-hidden="true" />
          <span>{keepNote}</span>
        </div>
      ) : null}
    </div>
  )
}

// Renders the impact the Controller computed for a removal. It lists disabled
// paths, branches and paths rooted at other entry servers, because those are
// exactly the effects an operator cannot see on the current canvas.
export function TopologyImpactDetail({
  impact,
  currentRootServerID,
  embedded = false,
}: {
  impact: TopologyRemovalImpact
  currentRootServerID?: number
  embedded?: boolean
}) {
  const paths = impact.paths || []
  const shown = paths.slice(0, listLimit)
  const inbounds = impact.inbounds || []
  const forwards = [...(impact.port_forwards || []), ...(impact.tunnels || [])]

  const metrics: Array<{ key: string; icon: React.ComponentType<{ size?: number; 'aria-hidden'?: boolean }>; label: string; value: number; tone: PillTone }> = []
  if (impact.deleted_path_count > 0) {
    metrics.push({ key: 'deleted', icon: Trash2, label: '删除链路', value: impact.deleted_path_count, tone: 'danger' })
  }
  if (impact.truncated_path_count > 0) {
    metrics.push({ key: 'truncated', icon: Scissors, label: '截断链路', value: impact.truncated_path_count, tone: 'warning' })
  }
  if (impact.kept_direct_count > 0) {
    metrics.push({ key: 'direct', icon: ArrowRight, label: '改为直连', value: impact.kept_direct_count, tone: 'processing' })
  }
  if (impact.removed_step_count > 0) {
    metrics.push({ key: 'steps', icon: CircleMinus, label: '移除节点', value: impact.removed_step_count, tone: 'neutral' })
  }

  const hasEffects = impact.plans.length > 0
    || inbounds.length > 0
    || impact.routing_rule_count > 0
    || impact.exception_count > 0
    || forwards.length > 0

  return (
    <div className={`topology-impact${embedded ? ' is-embedded' : ''}`}>
      {metrics.length > 0 ? (
        <div className="ti-metrics" role="list" aria-label="影响概览">
          {metrics.map(metric => {
            const Icon = metric.icon
            return (
              <div className={`ti-metric ti-metric-${metric.tone}`} role="listitem" key={metric.key}>
                <span className="ti-metric-label">
                  <Icon size={13} aria-hidden />
                  <span>{metric.label}</span>
                </span>
                <strong className="ti-metric-value">{metric.value}</strong>
              </div>
            )
          })}
        </div>
      ) : (
        <div className="ti-summary-none">
          <CheckCircle2 size={14} aria-hidden="true" />
          <span>不影响现有链路</span>
        </div>
      )}

      {shown.length > 0 && (
        <section className="ti-section">
          <div className="ti-section-head">
            <span className="ti-section-title">
              <Route size={14} aria-hidden="true" />
              <span>受影响链路</span>
              <span className="ti-count-badge">{paths.length}</span>
            </span>
            {impact.other_root_path_count > 0 && (
              <span className="ti-warn-pill">
                <AlertTriangle size={12} aria-hidden="true" />
                <span>含 {impact.other_root_path_count} 条其他入口服务器</span>
              </span>
            )}
          </div>
          <ul className="ti-path-list">
            {shown.map(path => {
              const effect = pathEffectMeta(path)
              const otherRoot = Boolean(path.root_server_id && currentRootServerID !== path.root_server_id && path.root_server_name)
              return (
                <li className="ti-path-row" key={path.path_id}>
                  <div className="ti-path-main">
                    <span className="ti-path-name">{path.name}</span>
                    {(otherRoot || !path.enabled) && (
                      <span className="ti-path-tags">
                        {otherRoot && (
                          <span className="ti-chip ti-chip-icon">
                            <Server size={11} aria-hidden="true" />
                            {path.root_server_name}
                          </span>
                        )}
                        {!path.enabled && <span className="ti-chip">已停用</span>}
                      </span>
                    )}
                  </div>
                  <div className="ti-path-effect">
                    <span className={`ti-pill ti-pill-${effect.tone}`}>{effect.label}</span>
                    {effect.extra && <span className="ti-pill ti-pill-danger">{effect.extra}</span>}
                  </div>
                </li>
              )
            })}
            {paths.length > shown.length && (
              <li className="ti-path-more">另有 {paths.length - shown.length} 条链路</li>
            )}
          </ul>
        </section>
      )}

      {hasEffects && (
        <section className="ti-section ti-effects-section">
          <div className="ti-section-head">
            <span className="ti-section-title">
              <Layers size={14} aria-hidden="true" />
              <span>关联影响</span>
            </span>
          </div>
          <dl className="ti-effects-dl">
            {impact.plans.length > 0 && (
              <div>
                <dt>
                  <Package size={13} aria-hidden="true" />
                  <span>移出套餐</span>
                </dt>
                <dd>
                  <NamedChips items={impact.plans} />
                </dd>
              </div>
            )}
            {inbounds.length > 0 && (
              <div>
                <dt>
                  <DoorOpen size={13} aria-hidden="true" />
                  <span>删除入口</span>
                </dt>
                <dd>
                  <NamedChips items={inbounds} />
                </dd>
              </div>
            )}
            {impact.routing_rule_count > 0 && (
              <div>
                <dt>
                  <GitFork size={13} aria-hidden="true" />
                  <span>分流规则</span>
                </dt>
                <dd>
                  <span className="ti-pill ti-pill-danger">移除 {impact.routing_rule_count} 条</span>
                </dd>
              </div>
            )}
            {impact.exception_count > 0 && (
              <div>
                <dt>
                  <ShieldAlert size={13} aria-hidden="true" />
                  <span>访问例外</span>
                </dt>
                <dd>
                  <span className="ti-pill ti-pill-warning">清理 {impact.exception_count} 条</span>
                </dd>
              </div>
            )}
            {forwards.length > 0 && (
              <div>
                <dt>
                  <ArrowLeftRight size={13} aria-hidden="true" />
                  <span>转发 / 隧道</span>
                </dt>
                <dd>
                  <NamedChips
                    items={forwards}
                    suffix={
                      <span className={`ti-pill ${impact.forwards_deleted ? 'ti-pill-danger' : 'ti-pill-muted'}`}>
                        {impact.forwards_deleted ? '同步删除' : '保留'}
                      </span>
                    }
                  />
                </dd>
              </div>
            )}
          </dl>
        </section>
      )}
    </div>
  )
}
