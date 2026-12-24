import React, { useId, useState } from 'react'
import { ArrowDown, ArrowLeftRight, ArrowRight, ArrowUp, Cable, CircleAlert, Network, Plus, Trash2, X } from 'lucide-react'

import { formatBytes } from '../../shared/presentation'
import type { Server } from '../proxy-path/types'
import { FormField } from '../ui/form-field'
import { MotionDialogPanel } from '../ui/motion'
import { ServerPickerSelect } from '../server/ServerPickerSelect'
import { Select } from '../ui/select'
import { Switch } from '../ui/switch'
import {
  REDACTED,
  clusterModeLabel,
  clusterModeOptions,
  defaultClusterTargets,
  firstError,
  listenLabel,
  probeOptions,
  protocolLabel,
  protocolOptions,
  serverAddress,
  suggestedForwardName,
  suggestedTunnelName,
  trafficForwardFieldErrors,
  tunnelFieldErrors,
  tunnelHasManagedKeys,
  tunnelRequiresPairEndpoints,
  type ForwardClusterExhaustedPolicy,
  type ForwardClusterMode,
  type ForwardClusterTarget,
  type ForwardProtocol,
  type ForwardingKind,
  type ProbeMode,
  type TrafficForwardDraft,
  type TunnelDraft,
} from './model'

export type ForwardingEditorState =
  | { kind: 'forward'; id?: number; draft: TrafficForwardDraft }
  | { kind: 'tunnel'; id?: number; draft: TunnelDraft }

const kindChoices: Array<{ kind: ForwardingKind; title: string; description: string; icon: React.ReactNode }> = [
  { kind: 'forward', title: '端口转发', description: '在入口服务器监听端口，将流量转发至指定服务器、外部地址或转发簇', icon: <Network size={18} aria-hidden="true" /> },
  { kind: 'tunnel', title: '服务器隧道', description: '在受管服务器之间建立 WireGuard 加密互联链路', icon: <Cable size={18} aria-hidden="true" /> },
]

function FieldError({ message, id }: { message?: string; id?: string }) {
  if (!message) return null
  return <small id={id} className="tf-field-error" role="alert">{message}</small>
}

function numberInput(value: number, onChange: (value: number) => void, props: React.InputHTMLAttributes<HTMLInputElement> & { invalid?: boolean }) {
  const { invalid, ...rest } = props
  return <input type="number" inputMode="numeric" value={value || ''} aria-invalid={invalid || undefined} onChange={event => onChange(Number(event.target.value))} {...rest} />
}

export function ForwardingEditorDialog({
  servers,
  initial,
  emptyDraft,
  onCancel,
  onSaveForward,
  onSaveTunnel,
}: {
  servers: Server[]
  initial: ForwardingEditorState
  emptyDraft: (kind: ForwardingKind, sourceServerID: number) => ForwardingEditorState
  onCancel: () => void
  onSaveForward: (draft: TrafficForwardDraft, id?: number) => Promise<void>
  onSaveTunnel: (draft: TunnelDraft, id?: number) => Promise<void>
}) {
  const [editor, setEditor] = useState<ForwardingEditorState>(initial)
  const [saving, setSaving] = useState(false)
  const [submitted, setSubmitted] = useState(false)
  const [error, setError] = useState('')
  const creating = !editor.id
  const errors: Partial<Record<string, string>> = editor.kind === 'forward' ? trafficForwardFieldErrors(editor.draft) : tunnelFieldErrors(editor.draft)
  const issue = firstError(errors)
  const shownErrors = submitted ? errors : {}

  const chooseKind = (kind: ForwardingKind) => {
    if (!creating || kind === editor.kind) return
    setEditor(emptyDraft(kind, editor.draft.source_server_id))
    setSubmitted(false)
    setError('')
  }

  const save = async () => {
    setSubmitted(true)
    if (issue || saving) return
    setSaving(true)
    setError('')
    try {
      if (editor.kind === 'forward') await onSaveForward(editor.draft, editor.id)
      else await onSaveTunnel(editor.draft, editor.id)
    } catch (cause: any) {
      setError(String(cause?.message || cause))
      setSaving(false)
    }
  }

  const title = creating ? '新建转发' : editor.kind === 'forward' ? '编辑端口转发' : '编辑服务器隧道'

  return (
    <MotionDialogPanel onCancel={() => { if (!saving) onCancel() }} className="tf-editor-dialog" aria-labelledby="tf-editor-title">
      <form className="tf-editor" aria-busy={saving} onSubmit={event => { event.preventDefault(); void save() }}>
        <header className="tf-editor-head">
          <div>
            <h2 id="tf-editor-title">{title}</h2>
            <p>保存后自动下发至关联服务器；离线服务器将在恢复连接后同步。</p>
          </div>
          <button type="button" className="ghost icon-button dialog-close" onClick={onCancel} disabled={saving} aria-label="关闭" title="关闭"><X size={17} /></button>
        </header>

        <div className="tf-editor-body">
          <fieldset className="tf-editor-fields" disabled={saving}>
          {creating && (
            <div className="tf-kind-choice" role="radiogroup" aria-label="转发类型">
              {kindChoices.map(choice => (
                <button
                  key={choice.kind}
                  type="button"
                  role="radio"
                  aria-checked={editor.kind === choice.kind}
                  className="tf-kind-option"
                  data-selected={editor.kind === choice.kind}
                  disabled={choice.kind === 'tunnel' && servers.length < 2}
                  title={choice.kind === 'tunnel' && servers.length < 2 ? '至少需要两台服务器' : undefined}
                  onClick={() => chooseKind(choice.kind)}
                >
                  <span className="tf-kind-icon">{choice.icon}</span>
                  <span><strong>{choice.title}</strong><small>{choice.description}</small></span>
                </button>
              ))}
            </div>
          )}

          {editor.kind === 'forward'
            ? <ForwardFields servers={servers} draft={editor.draft} errors={shownErrors} onChange={draft => setEditor({ ...editor, draft })} />
            : <TunnelFields servers={servers} draft={editor.draft} editing={!creating} errors={shownErrors} onChange={draft => setEditor({ ...editor, draft })} />}
          </fieldset>
        </div>

        <footer className="tf-editor-foot">
          <div className="tf-editor-status" role={error || (submitted && issue) ? 'alert' : 'status'}>
            {error ? <><CircleAlert size={14} aria-hidden="true" />{error}</> : submitted && issue ? <><CircleAlert size={14} aria-hidden="true" />{issue}</> : null}
          </div>
          <div className="tf-editor-actions">
            <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>
            <button type="submit" disabled={saving}>{saving ? '保存中…' : creating ? '创建并启用' : '保存'}</button>
          </div>
        </footer>
      </form>
    </MotionDialogPanel>
  )
}

function RoutePreview({ from, fromDetail, via, to, toDetail, bidirectional = false }: { from: string; fromDetail: string; via: string; to: string; toDetail: string; bidirectional?: boolean }) {
  return (
    <div className="tf-route-preview" aria-label="链路预览">
      <span><strong>{from}</strong><small>{fromDetail}</small></span>
      <span className="tf-route-via">{bidirectional ? <ArrowLeftRight size={15} aria-hidden="true" /> : <ArrowRight size={15} aria-hidden="true" />}<small>{via}</small></span>
      <span><strong>{to}</strong><small>{toDetail}</small></span>
    </div>
  )
}

function ForwardFields({ servers, draft, errors, onChange }: { servers: Server[]; draft: TrafficForwardDraft; errors: Partial<Record<string, string>>; onChange: (draft: TrafficForwardDraft) => void }) {
  const update = (patch: Partial<TrafficForwardDraft>) => onChange({ ...draft, ...patch })
  const source = servers.find(server => server.id === draft.source_server_id)
  const target = servers.find(server => server.id === draft.target_server_id)
  const [targetMode, setTargetMode] = useState<'server' | 'address'>(draft.target_server_id ? 'server' : 'address')
  const isCluster = draft.cluster_mode !== 'single'

  const changeTargetMode = (mode: 'server' | 'address') => {
    setTargetMode(mode)
    if (mode === 'address') update({ target_server_id: 0 })
    else update({ target_server_id: servers.find(server => server.id !== draft.source_server_id)?.id || 0, target_address: '' })
  }

  const changeClusterMode = (mode: ForwardClusterMode) => {
    if (mode === 'single') {
      update({ cluster_mode: 'single' })
      return
    }
    const targets = draft.cluster_config.targets.length > 0
      ? draft.cluster_config.targets
      : defaultClusterTargets(servers, draft.source_server_id, draft.target_port || 443)
    update({
      cluster_mode: mode,
      cluster_config: { ...draft.cluster_config, mode, targets },
    })
  }

  const updateClusterConfig = (patch: Partial<TrafficForwardDraft['cluster_config']>) => {
    update({ cluster_config: { ...draft.cluster_config, ...patch } })
  }

  const updateClusterTarget = (index: number, patch: Partial<ForwardClusterTarget>) => {
    const next = draft.cluster_config.targets.map((item, idx) => idx === index ? { ...item, ...patch } : item)
    updateClusterConfig({ targets: next })
  }

  const addClusterTarget = () => {
    const targets = draft.cluster_config.targets
    if (targets.length >= 16) return
    const usedIDs = new Set(targets.map(item => item.id))
    let nextNum = targets.length + 1
    while (usedIDs.has(`t${nextNum}`)) nextNum++
    const usedServers = new Set(targets.map(item => item.target_server_id).filter(Boolean))
    const candidate = servers.find(server => server.id !== draft.source_server_id && !usedServers.has(server.id))
    const nextTarget: ForwardClusterTarget = {
      id: `t${nextNum}`,
      name: '',
      target_server_id: Number(candidate?.id || 0),
      target_address: '',
      target_port: targets[targets.length - 1]?.target_port || 443,
      weight: 1,
      priority: (targets.length + 1) * 10,
      enabled: true,
    }
    updateClusterConfig({ targets: [...targets, nextTarget] })
  }

  const removeClusterTarget = (index: number) => {
    const targets = draft.cluster_config.targets
    if (targets.length <= 1) return
    updateClusterConfig({ targets: targets.filter((_, idx) => idx !== index) })
  }

  const moveClusterTarget = (index: number, delta: -1 | 1) => {
    const targets = [...draft.cluster_config.targets]
    const nextIndex = index + delta
    if (nextIndex < 0 || nextIndex >= targets.length) return
    const [moved] = targets.splice(index, 1)
    targets.splice(nextIndex, 0, moved)
    const reordered = targets.map((item, idx) => ({ ...item, priority: (idx + 1) * 10 }))
    updateClusterConfig({ targets: reordered })
  }

  const probe = probeOptions.find(option => option.value === draft.probe_mode)
  const clusterSummaryNames = draft.cluster_config.targets.map(member => {
    const srv = servers.find(server => server.id === member.target_server_id)
    return member.name.trim() || srv?.name || member.target_address.trim() || member.id
  })
  const previewVia = isCluster
    ? `${protocolLabel(draft.protocol)} · ${clusterModeLabel(draft.cluster_mode)}`
    : protocolLabel(draft.protocol)
  const previewTo = isCluster
    ? (clusterSummaryNames.slice(0, 3).join(' / ') || '多目标')
    : (target?.name || draft.target_address.trim() || '目标')
  const previewToDetail = isCluster
    ? `${draft.cluster_config.targets.filter(item => item.enabled).length}/${draft.cluster_config.targets.length} 个目标启用 · 阈值 ${draft.cluster_config.quota_threshold_percent}%`
    : `${draft.target_address.trim() || (target ? serverAddress(target) || '自动解析' : '—')}:${draft.target_port || '—'}`

  return (
    <>
      <RoutePreview
        from={source?.name || '入口服务器'}
        fromDetail={`${listenLabel(draft.listen_ip)}:${draft.listen_port || '—'}`}
        via={previewVia}
        to={previewTo}
        toDetail={previewToDetail}
      />

      <section className="tf-form-section">
        <h3>入口配置</h3>
        <div className="tf-form-grid">
          <FormField label="入口服务器" required>
            <><ServerPickerSelect required ariaLabel="入口服务器" servers={servers} value={draft.source_server_id} onChange={sourceID => {
              update({
                source_server_id: sourceID,
                target_server_id: sourceID === draft.target_server_id ? 0 : draft.target_server_id,
                cluster_config: {
                  ...draft.cluster_config,
                  targets: draft.cluster_config.targets.map(item => item.target_server_id === sourceID ? { ...item, target_server_id: 0 } : item),
                },
              })
            }} /><FieldError message={errors.source_server_id} /></>
          </FormField>
          <FormField label="监听端口" required hint={source ? `建议范围 ${source.port_range_start || 1}–${source.port_range_end || 65535}` : undefined}>
            <>{numberInput(draft.listen_port, listen_port => update({ listen_port }), { min: 1, max: 65535, required: true, 'aria-label': '监听端口', invalid: Boolean(errors.listen_port) })}<FieldError message={errors.listen_port} /></>
          </FormField>
        </div>
      </section>

      <section className="tf-form-section">
        <h3>目标配置</h3>
        <FormField label="转发模式" full hint={clusterModeOptions.find(option => option.value === draft.cluster_mode)?.description}>
          <Select variant="segmented" value={draft.cluster_mode} aria-label="转发模式" onChange={event => changeClusterMode(event.target.value as ForwardClusterMode)}>
            {clusterModeOptions.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
          </Select>
        </FormField>

        {!isCluster ? (
          <>
            <Select variant="segmented" value={targetMode} aria-label="目标类型" onChange={event => changeTargetMode(event.target.value as 'server' | 'address')}>
              <option value="address">自定义地址</option>
              <option value="server">受管服务器</option>
            </Select>
            <div className="tf-form-grid">
              {targetMode === 'server'
                ? <FormField label="目标服务器" required hint="目标地址按目标服务器配置及入口 IP 栈自动解析。">
                  <><ServerPickerSelect required ariaLabel="目标服务器" servers={servers.filter(server => server.id !== draft.source_server_id)} value={draft.target_server_id} onChange={target_server_id => update({ target_server_id })} /><FieldError message={errors.target_server_id || errors.target_address} /></>
                </FormField>
                : <FormField label="目标地址" required hint="支持 IPv4、IPv6 或域名。">
                  <><input required aria-label="目标地址" aria-invalid={Boolean(errors.target_address) || undefined} value={draft.target_address} onChange={event => update({ target_address: event.target.value })} placeholder="例如 203.0.113.10" /><FieldError message={errors.target_address} /></>
                </FormField>}
              <FormField label="目标端口" required>
                <>{numberInput(draft.target_port, target_port => update({ target_port }), { min: 1, max: 65535, required: true, 'aria-label': '目标端口', invalid: Boolean(errors.target_port) })}<FieldError message={errors.target_port} /></>
              </FormField>
            </div>
          </>
        ) : (
          <div className="tf-cluster-editor">
            <div className="tf-cluster-editor-head">
              <strong>转发簇成员（{draft.cluster_config.targets.length}/16）</strong>
              <button type="button" className="ghost" disabled={draft.cluster_config.targets.length >= 16} onClick={addClusterTarget}>
                <Plus size={14} aria-hidden="true" />添加成员
              </button>
            </div>
            <FieldError message={errors.cluster_targets} />
            <div className="tf-cluster-target-list">
              {draft.cluster_config.targets.map((member, index) => {
                const isServerTarget = member.target_server_id > 0
                const memberServer = servers.find(server => server.id === member.target_server_id)
                const limitBytes = Number((memberServer as Server & { traffic_limit_bytes?: number } | undefined)?.traffic_limit_bytes || 0)
                return (
                  <div key={`${member.id}-${index}`} className="tf-cluster-target-card">
                    <div className="tf-cluster-target-head">
                      <span className="tf-cluster-target-index">#{index + 1}</span>
                      <input
                        className="tf-cluster-id-input"
                        aria-label={`目标 ${index + 1} 标识`}
                        value={member.id}
                        maxLength={64}
                        placeholder={`t${index + 1}`}
                        onChange={event => updateClusterTarget(index, { id: event.target.value })}
                      />
                      <Select
                        variant="segmented"
                        aria-label={`目标 ${index + 1} 类型`}
                        value={isServerTarget ? 'server' : 'address'}
                        onChange={event => {
                          if (event.target.value === 'server') {
                            const fallback = servers.find(server => server.id !== draft.source_server_id)?.id || 0
                            updateClusterTarget(index, { target_server_id: fallback, target_address: '' })
                          } else {
                            updateClusterTarget(index, { target_server_id: 0 })
                          }
                        }}
                      >
                        <option value="server">受管服务器</option>
                        <option value="address">自定义地址</option>
                      </Select>
                      <div className="tf-cluster-target-tools">
                        <Switch checked={member.enabled} size="sm" ariaLabel={`启用目标 ${index + 1}`} onChange={enabled => updateClusterTarget(index, { enabled })} />
                        <button type="button" className="ghost icon-button" disabled={index === 0} aria-label={`上移目标 ${index + 1}`} onClick={() => moveClusterTarget(index, -1)}><ArrowUp size={13} /></button>
                        <button type="button" className="ghost icon-button" disabled={index === draft.cluster_config.targets.length - 1} aria-label={`下移目标 ${index + 1}`} onClick={() => moveClusterTarget(index, 1)}><ArrowDown size={13} /></button>
                        <button type="button" className="ghost icon-button" disabled={draft.cluster_config.targets.length <= 1} aria-label={`删除目标 ${index + 1}`} onClick={() => removeClusterTarget(index)}><Trash2 size={13} /></button>
                      </div>
                    </div>

                    <div className="tf-form-grid tf-cluster-target-grid">
                      {isServerTarget ? (
                        <FormField label="目标服务器" hint={memberServer ? (limitBytes > 0 ? `当前服务器周期配额：${formatBytes(limitBytes)}` : '该服务器未配置周期流量配额') : undefined}>
                          <ServerPickerSelect
                            ariaLabel={`目标 ${index + 1} 服务器`}
                            servers={servers.filter(server => server.id !== draft.source_server_id)}
                            value={member.target_server_id}
                            onChange={target_server_id => updateClusterTarget(index, { target_server_id })}
                          />
                        </FormField>
                      ) : (
                        <FormField label="目标地址" hint="支持 IPv4、IPv6 或域名。">
                          <input
                            aria-label={`目标 ${index + 1} 地址`}
                            value={member.target_address}
                            placeholder="例如 203.0.113.10"
                            onChange={event => updateClusterTarget(index, { target_address: event.target.value })}
                          />
                        </FormField>
                      )}
                      <FormField label="目标端口">
                        {numberInput(member.target_port, target_port => updateClusterTarget(index, { target_port }), { min: 1, max: 65535, 'aria-label': `目标 ${index + 1} 端口` })}
                      </FormField>
                      <FormField label="显示名称（可选）">
                        <input
                          aria-label={`目标 ${index + 1} 名称`}
                          value={member.name}
                          maxLength={128}
                          placeholder={memberServer?.name || '留空则使用服务器名称'}
                          onChange={event => updateClusterTarget(index, { name: event.target.value })}
                        />
                      </FormField>
                      {draft.cluster_mode === 'failover' ? (
                        <FormField label="优先级" hint="数值越小，优先级越高。">
                          {numberInput(member.priority, priority => updateClusterTarget(index, { priority }), { min: 1, max: 10000, 'aria-label': `目标 ${index + 1} 优先级` })}
                        </FormField>
                      ) : (
                        <FormField label="权重" hint="Realm 负载均衡权重（1–1000）。">
                          {numberInput(member.weight, weight => updateClusterTarget(index, { weight }), { min: 1, max: 1000, 'aria-label': `目标 ${index + 1} 权重` })}
                        </FormField>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>

            <div className="tf-form-grid tf-cluster-policy-grid">
              <FormField label="配额触发阈值（%）" hint="当受管目标服务器周期流量达到该阈值比例时，触发自动降级或移出活动集。">
                <>{numberInput(draft.cluster_config.quota_threshold_percent, quota_threshold_percent => updateClusterConfig({ quota_threshold_percent }), { min: 1, max: 100, 'aria-label': '配额触发阈值', invalid: Boolean(errors.quota_threshold_percent) })}<FieldError message={errors.quota_threshold_percent} /></>
              </FormField>
              <FormField label="配额耗尽策略" hint="全部目标均达配额上限时的处理方式。">
                <Select
                  variant="segmented"
                  aria-label="配额耗尽策略"
                  value={draft.cluster_config.exhausted_policy}
                  onChange={event => updateClusterConfig({ exhausted_policy: event.target.value as ForwardClusterExhaustedPolicy })}
                >
                  <option value="fallback">维持转发</option>
                  <option value="pause">暂停转发</option>
                </Select>
              </FormField>
              <FormField label="配额重置后自动回切" full hint="关闭时，切换至备用目标后将保持当前目标，直至手动恢复或当前目标亦达配额上限。">
                <Switch
                  checked={draft.cluster_config.auto_recover}
                  onChange={auto_recover => updateClusterConfig({ auto_recover })}
                  ariaLabel="配额重置后自动回切"
                />
              </FormField>
            </div>
          </div>
        )}

        <div className="tf-form-grid">
          <FormField label="协议" full>
            <Select variant="segmented" value={draft.protocol} aria-label="协议" onChange={event => update({ protocol: event.target.value as ForwardProtocol })}>
              {protocolOptions.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
            </Select>
          </FormField>
          <FormField label="名称" full hint="留空时按入口和目标自动命名。">
            <><input aria-label="名称" maxLength={128} value={draft.name} onChange={event => update({ name: event.target.value })} placeholder={suggestedForwardName(draft, servers)} /><FieldError message={errors.name} /></>
          </FormField>
        </div>
      </section>

      <details className="tf-advanced" open={Boolean(errors.priority || errors.probe_interval_seconds || errors.config_json) || undefined}>
        <summary>高级设置<small>监听地址、健康检查、优先级</small></summary>
        <div className="tf-form-grid">
          <FormField label="监听 IP" hint="留空按入口服务器的监听模式自动选择。">
            <input aria-label="监听 IP" value={draft.listen_ip} onChange={event => update({ listen_ip: event.target.value })} placeholder="自动" />
          </FormField>
          {!isCluster && targetMode === 'server' && <FormField label="覆盖目标地址" hint="可选，填写后不再自动解析目标服务器地址。">
            <input aria-label="覆盖目标地址" value={draft.target_address} onChange={event => update({ target_address: event.target.value })} placeholder="自动解析" />
          </FormField>}
          <FormField label="健康检查" hint={probe?.description}>
            <Select value={draft.probe_mode} aria-label="健康检查" onChange={event => update({ probe_mode: event.target.value as ProbeMode })}>
              {probeOptions.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
            </Select>
          </FormField>
          {draft.probe_mode === 'periodic' && <FormField label="检查间隔（秒）" hint="最短 300 秒。">
            <>{numberInput(draft.probe_interval_seconds, probe_interval_seconds => update({ probe_interval_seconds }), { min: 300, step: 60, 'aria-label': '检查间隔', invalid: Boolean(errors.probe_interval_seconds) })}<FieldError message={errors.probe_interval_seconds} /></>
          </FormField>}
          <FormField label="优先级" hint="数值越小，优先级越高。">
            <>{numberInput(draft.priority, priority => update({ priority }), { min: 1, step: 1, 'aria-label': '优先级', invalid: Boolean(errors.priority) })}<FieldError message={errors.priority} /></>
          </FormField>
          <FormField label="JSON 配置" full hint="仅用于 OBoard 已支持的参数，通常保持 {}。转发由入口服务器上随 Agent 安装的 OBoard Realm 执行。">
            <><textarea aria-label="JSON 配置" rows={3} spellCheck={false} value={draft.config_json} onChange={event => update({ config_json: event.target.value })} /><FieldError message={errors.config_json} /></>
          </FormField>
        </div>
      </details>
    </>
  )
}

function SecretInput({ label, value, editing, invalid, onChange }: { label: string; value: string; editing: boolean; invalid: boolean; onChange: (value: string) => void }) {
  const kept = editing && value === REDACTED
  return <input
    type="password"
    autoComplete="off"
    aria-label={label}
    aria-invalid={invalid || undefined}
    value={kept ? '' : value}
    placeholder={kept ? '已保存，留空保持不变' : undefined}
    onChange={event => onChange(event.target.value || (editing ? REDACTED : ''))}
  />
}

function TunnelFields({ servers, draft, editing, errors, onChange }: { servers: Server[]; draft: TunnelDraft; editing: boolean; errors: Partial<Record<string, string>>; onChange: (draft: TunnelDraft) => void }) {
  const errorId = useId()
  const update = (patch: Partial<TunnelDraft>) => onChange({ ...draft, ...patch })
  const source = servers.find(server => server.id === draft.source_server_id)
  const target = servers.find(server => server.id === draft.target_server_id)
  const wireguard = draft.type === 'wireguard'
  const managedKeys = tunnelHasManagedKeys(draft)
  const pairedEndpoints = tunnelRequiresPairEndpoints(draft)
  const swap = () => update({ source_server_id: draft.target_server_id, target_server_id: draft.source_server_id })
  const addresses = (
    <>
      <FormField label="本端地址" required={pairedEndpoints} hint="源服务器的隧道 CIDR，例如 10.10.0.1/30。">
        <input aria-label="本端地址" aria-required={pairedEndpoints || undefined} aria-invalid={Boolean(errors.local_address) || undefined} aria-describedby={errors.local_address ? `${errorId}-local` : undefined} value={draft.local_address} onChange={event => update({ local_address: event.target.value })} placeholder="10.10.0.1/30" />
        <FieldError id={`${errorId}-local`} message={errors.local_address} />
      </FormField>
      <FormField label="对端地址" required={pairedEndpoints} hint="目标服务器的隧道 CIDR，例如 10.10.0.2/30。">
        <input aria-label="对端地址" aria-required={pairedEndpoints || undefined} aria-invalid={Boolean(errors.peer_address) || undefined} aria-describedby={errors.peer_address ? `${errorId}-peer` : undefined} value={draft.peer_address} onChange={event => update({ peer_address: event.target.value })} placeholder="10.10.0.2/30" />
        <FieldError id={`${errorId}-peer`} message={errors.peer_address} />
      </FormField>
    </>
  )
  const targetPort = (
    <FormField label={pairedEndpoints ? '目标 UDP 端口' : '目标端口'} required={pairedEndpoints} hint={pairedEndpoints ? '填写目标服务器上可用的 UDP 监听端口。' : '留空自动选择。'}>
      {numberInput(draft.target_port, target_port => update({ target_port }), {
        min: pairedEndpoints ? 1 : 0, max: 65535, placeholder: pairedEndpoints ? '例如 51820' : '自动',
        'aria-label': pairedEndpoints ? '目标 UDP 端口' : '隧道目标端口',
        'aria-required': pairedEndpoints || undefined, 'aria-describedby': errors.target_port ? `${errorId}-port` : undefined,
        invalid: Boolean(errors.target_port),
      })}
      <FieldError id={`${errorId}-port`} message={errors.target_port} />
    </FormField>
  )

  return (
    <>
      <RoutePreview
        from={source?.name || '源服务器'}
        fromDetail={draft.local_address.trim() || '隧道本端'}
        via={wireguard ? 'WireGuard' : 'SSH'}
        to={target?.name || '目标服务器'}
        toDetail={`${draft.target_endpoint.trim() || serverAddress(target) || '自动'}:${draft.target_port || '自动'}`}
        bidirectional
      />

      <section className="tf-form-section">
        <h3>隧道端点</h3>
        <div className="tf-form-grid tf-pair-grid">
          <FormField label="源服务器" required>
            <><ServerPickerSelect required ariaLabel="源服务器" servers={servers} value={draft.source_server_id} onChange={sourceID => {
              update({ source_server_id: sourceID, target_server_id: sourceID === draft.target_server_id ? (servers.find(server => server.id !== sourceID)?.id || 0) : draft.target_server_id })
            }} /><FieldError message={errors.source_server_id} /></>
          </FormField>
          <button type="button" className="ghost icon-button tf-swap" onClick={swap} aria-label="交换源和目标" title="交换源和目标"><ArrowLeftRight size={15} /></button>
          <FormField label="目标服务器" required>
            <><ServerPickerSelect required ariaLabel="目标服务器" servers={servers.filter(server => server.id !== draft.source_server_id)} value={draft.target_server_id} onChange={target_server_id => update({ target_server_id })} /><FieldError message={errors.target_server_id} /></>
          </FormField>
        </div>
      </section>

      {wireguard && <section className="tf-form-section">
        <h3>密钥</h3>
        {!editing && <Select variant="segmented" aria-label="WireGuard 密钥方式" value={draft.generate_keys ? 'automatic' : 'manual'} onChange={event => update({ generate_keys: event.target.value === 'automatic' })}>
          <option value="automatic">自动生成</option>
          <option value="manual">手动填写</option>
        </Select>}
        {(draft.generate_keys || managedKeys) && <p className="tf-key-note">{managedKeys ? '两端密钥由 Controller 管理。' : '创建时生成两端密钥，并随隧道配置下发。'}</p>}
        <div className="tf-form-grid">
          {!draft.generate_keys && !managedKeys && <>
            <FormField label="本机私钥" required hint="保存后不会再显示。">
              <><SecretInput label="本机私钥" value={draft.private_key} editing={editing} invalid={Boolean(errors.private_key)} onChange={private_key => update({ private_key })} /><FieldError message={errors.private_key} /></>
            </FormField>
            <FormField label="对端公钥" required>
              <><SecretInput label="对端公钥" value={draft.peer_public_key} editing={editing} invalid={Boolean(errors.peer_public_key)} onChange={peer_public_key => update({ peer_public_key })} /><FieldError message={errors.peer_public_key} /></>
            </FormField>
          </>}
          {pairedEndpoints && <>{addresses}{targetPort}</>}
          <FormField label="名称" full hint="留空时按两端服务器自动命名。">
            <><input aria-label="名称" maxLength={128} value={draft.name} onChange={event => update({ name: event.target.value })} placeholder={suggestedTunnelName(draft, servers)} /><FieldError message={errors.name} /></>
          </FormField>
        </div>
      </section>}

      {!wireguard && <section className="tf-form-section">
        <div className="tf-form-grid">
          <FormField label="名称" full>
            <><input aria-label="名称" maxLength={128} value={draft.name} onChange={event => update({ name: event.target.value })} placeholder={suggestedTunnelName(draft, servers)} /><FieldError message={errors.name} /></>
          </FormField>
        </div>
      </section>}

      <details className="tf-advanced" open={Boolean(errors.listen_port || (!pairedEndpoints && errors.target_port) || errors.priority || errors.persistent_keepalive || errors.mtu) || undefined}>
        <summary>高级设置<small>地址、端口、保活、MTU、优先级</small></summary>
        <div className="tf-form-grid">
          {wireguard && !draft.generate_keys && !managedKeys && <FormField label="允许 IP" full hint="多个 CIDR 用逗号分隔。">
            <input aria-label="允许 IP" value={draft.allowed_ips} onChange={event => update({ allowed_ips: event.target.value })} placeholder="例如 10.10.0.0/30" />
          </FormField>}
          {!pairedEndpoints && addresses}
          <FormField label="监听端口" hint="留空自动选择。">
            <>{numberInput(draft.listen_port, listen_port => update({ listen_port }), { min: 0, max: 65535, placeholder: '自动', 'aria-label': '隧道监听端口', invalid: Boolean(errors.listen_port) })}<FieldError message={errors.listen_port} /></>
          </FormField>
          <FormField label="目标端点" hint="可选主机或 IP，留空使用目标服务器地址。">
            <input aria-label="目标端点" value={draft.target_endpoint} onChange={event => update({ target_endpoint: event.target.value })} placeholder="自动" />
          </FormField>
          {!pairedEndpoints && targetPort}
          {wireguard && <FormField label="保活间隔（秒）" hint="0 表示关闭。">
            <><input type="number" min={0} max={65535} aria-label="保活间隔" value={draft.persistent_keepalive} onChange={event => update({ persistent_keepalive: Number(event.target.value) })} /><FieldError message={errors.persistent_keepalive} /></>
          </FormField>}
          {wireguard && <FormField label="隧道 MTU" hint="留空默认 1420（1280–9000），不依赖网卡 Jumbo MTU。">
            <>{numberInput(draft.mtu, mtu => update({ mtu }), { min: 1280, max: 9000, placeholder: '默认 1420', 'aria-label': '隧道 MTU', invalid: Boolean(errors.mtu) })}<FieldError message={errors.mtu} /></>
          </FormField>}
          <FormField label="优先级" hint="数值越小，优先级越高。">
            <>{numberInput(draft.priority, priority => update({ priority }), { min: 1, step: 1, 'aria-label': '隧道优先级', invalid: Boolean(errors.priority) })}<FieldError message={errors.priority} /></>
          </FormField>
        </div>
      </details>
    </>
  )
}
