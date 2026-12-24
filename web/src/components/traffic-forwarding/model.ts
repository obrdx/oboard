import type { Server } from '../proxy-path/types'

export type ForwardProtocol = 'tcp' | 'udp' | 'tcp_udp'
export type ProbeMode = 'never' | 'apply' | 'periodic'
export type TunnelType = 'wireguard' | 'ssh'
export type ForwardingKind = 'forward' | 'tunnel'
export type ForwardClusterMode = 'single' | 'roundrobin' | 'iphash' | 'failover'
export type ForwardClusterExhaustedPolicy = 'fallback' | 'pause'

export type ForwardClusterTarget = {
  id: string
  name: string
  target_server_id: number
  target_address: string
  target_port: number
  weight: number
  priority: number
  enabled: boolean
}

export type ForwardClusterConfig = {
  mode: Exclude<ForwardClusterMode, 'single'>
  auto_recover: boolean
  exhausted_policy: ForwardClusterExhaustedPolicy
  quota_threshold_percent: number
  targets: ForwardClusterTarget[]
}

export type ForwardClusterState = {
  active_target_ids?: string[]
  override_target_id?: string
  manual_degraded_target_ids?: string[]
  latched_degraded_ids?: string[]
  all_exhausted?: boolean
  paused?: boolean
  last_switch_reason?: string
  last_switch_source?: string
  last_switched_at?: string
}

export type ForwardClusterTargetStatus = {
  id: string
  name: string
  target_server_id?: number
  target_server_name?: string
  target_address: string
  target_port: number
  weight: number
  priority: number
  enabled: boolean
  active: boolean
  status: 'active' | 'active_exhausted' | 'standby' | 'traffic_exhausted' | 'manual_degraded' | 'latched_degraded' | 'disabled' | 'missing_server'
  manual_degraded?: boolean
  quota_exhausted?: boolean
  traffic_used_bytes?: number
  traffic_limit_bytes?: number
  traffic_percent?: number
}

export type ForwardClusterStatus = {
  mode: ForwardClusterMode
  auto_recover: boolean
  exhausted_policy: ForwardClusterExhaustedPolicy
  quota_threshold_percent: number
  balance_strategy?: 'roundrobin' | 'iphash'
  active_target_ids: string[]
  override_target_id?: string
  manual_degraded_target_ids?: string[]
  all_exhausted: boolean
  paused: boolean
  last_switch_reason?: string
  last_switch_source?: string
  last_switched_at?: string
  targets: ForwardClusterTargetStatus[]
}

export type TrafficForward = {
  id: number
  name: string
  source_server_id: number
  target_server_id?: number
  listen_ip: string
  listen_port: number
  target_address: string
  target_port: number
  protocol: ForwardProtocol
  backend: 'realm'
  probe_mode: ProbeMode
  probe_interval_seconds: number
  priority: number
  config_json: string
  cluster_mode?: ForwardClusterMode
  cluster_config?: ForwardClusterConfig
  cluster_state?: ForwardClusterState
  cluster_status?: ForwardClusterStatus
  enabled: boolean
  created_at?: string
  updated_at?: string
}

export type TrafficForwardProbe = {
  id: number
  port_forward_id: number
  server_id: number
  mode: string
  available: boolean
  latency_ms: number
  sample_count: number
  error: string
  result_json: string
  created_at: string
}

export type TrafficForwardTraffic = {
  port_forward_id: number
  server_id: number
  upload_bytes: number
  download_bytes: number
  total_bytes: number
  last_reported_at?: string
  reset_at?: string
}

export type TrafficTunnel = {
  id: number
  name: string
  source_server_id: number
  target_server_id: number
  type: TunnelType
  local_address: string
  peer_address: string
  listen_port: number
  target_endpoint: string
  target_port: number
  priority: number
  config_json: string
  enabled: boolean
  created_at?: string
  updated_at?: string
}

export type TrafficForwardDraft = Omit<TrafficForward, 'id' | 'target_server_id' | 'cluster_mode' | 'cluster_config' | 'cluster_state' | 'cluster_status' | 'created_at' | 'updated_at'> & {
  target_server_id: number
  cluster_mode: ForwardClusterMode
  cluster_config: ForwardClusterConfig
}

export type TunnelDraft = Omit<TrafficTunnel, 'id' | 'created_at' | 'updated_at' | 'config_json'> & {
  generate_keys: boolean
  private_key: string
  peer_public_key: string
  allowed_ips: string
  persistent_keepalive: number
  mtu: number
  // Config keys the form does not edit (including redacted secrets) are sent
  // back unchanged; the Controller restores redacted values on update.
  extra_config: Record<string, unknown>
}

export type HealthTone = 'success' | 'danger' | 'neutral' | 'off'
export type ForwardingHealth = { tone: HealthTone; label: string; detail: string }

export type ForwardingItem =
  | { kind: 'forward'; key: string; item: TrafficForward; probe?: TrafficForwardProbe; traffic?: TrafficForwardTraffic; health: ForwardingHealth }
  | { kind: 'tunnel'; key: string; item: TrafficTunnel; health: ForwardingHealth }

export const REDACTED = '<redacted>'

export const protocolOptions: Array<{ value: ForwardProtocol; label: string }> = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp_udp', label: 'TCP + UDP' },
]

export const clusterModeOptions: Array<{ value: ForwardClusterMode; label: string; description: string }> = [
  { value: 'single', label: '单目标', description: '转发至单个受管服务器或指定目标地址。' },
  { value: 'roundrobin', label: '加权轮询', description: '基于 Realm 加权轮询多目标，配额耗尽的成员自动移出活动集。' },
  { value: 'iphash', label: 'IP 哈希', description: '基于 Realm 源 IP 哈希保持会话，配额耗尽的成员自动移出活动集。' },
  { value: 'failover', label: '主备降级', description: '按优先级选择主目标，配额耗尽后自动切换至备用目标。' },
]

export function isForwardCluster(forward: Pick<TrafficForward, 'cluster_mode'>) {
  return Boolean(forward.cluster_mode && forward.cluster_mode !== 'single')
}

export function clusterModeLabel(mode?: ForwardClusterMode) {
  return clusterModeOptions.find(option => option.value === (mode || 'single'))?.label || '单目标'
}

export function clusterTargetStatusLabel(status: ForwardClusterTargetStatus['status']) {
  switch (status) {
    case 'active': return '生效中'
    case 'active_exhausted': return '维持生效（已达配额）'
    case 'standby': return '待命'
    case 'traffic_exhausted': return '配额已耗尽'
    case 'manual_degraded': return '手动降级'
    case 'latched_degraded': return '已降级（待恢复）'
    case 'disabled': return '已停用'
    case 'missing_server': return '关联服务器缺失'
    default: return status
  }
}

export function clusterSwitchReasonLabel(reason?: string) {
  switch (reason) {
    case 'target_traffic_exhausted': return '目标服务器配额耗尽，已自动降级'
    case 'target_traffic_recovered': return '目标服务器配额重置，已自动回切'
    case 'all_targets_exhausted_fallback': return '全部目标已达配额上限，维持转发'
    case 'all_targets_exhausted_paused': return '全部目标已达配额上限，已暂停转发'
    case 'no_eligible_targets_paused': return '无可用目标成员，已暂停转发'
    case 'manual_switch': return '已手动锁定目标成员'
    case 'manual_degrade': return '已手动降级目标成员'
    case 'manual_recover': return '已解除目标成员降级状态'
    case 'clear_override': return '已清除手动覆盖，恢复自动调度'
    case 'cluster_initialized': return '转发簇已完成初始化'
    default: return reason || ''
  }
}

export const probeOptions: Array<{ value: ProbeMode; label: string; description: string }> = [
  { value: 'periodic', label: '周期检查', description: '部署时检查，并按间隔持续复检。' },
  { value: 'apply', label: '部署时检查', description: '仅在配置下发后检查一次。' },
  { value: 'never', label: '不自动检查', description: '仍可在列表中手动检查。' },
]

export function protocolLabel(value: ForwardProtocol) {
  return protocolOptions.find(option => option.value === value)?.label || value
}

export function tunnelTypeLabel(value: TunnelType) {
  return value === 'wireguard' ? 'WireGuard' : 'SSH'
}

export function serverAddress(server?: Server) {
  if (!server) return ''
  return server.entry_address || server.public_ipv4 || server.public_ipv6 || server.interface_ipv6 || ''
}

export function listenLabel(value: string) {
  const trimmed = value.trim()
  return trimmed && trimmed !== '0.0.0.0' ? trimmed : '*'
}

function parseObject(raw: string): Record<string, unknown> {
  try {
    const value = JSON.parse(raw || '{}')
    return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
  } catch {
    return {}
  }
}

function timestamp(value?: string) {
  const parsed = value ? new Date(value).getTime() : 0
  return Number.isFinite(parsed) ? parsed : 0
}

export function parseProbeDetails(probe?: TrafficForwardProbe) {
  if (!probe) return { successCount: 0, p95: 0, jitter: 0, forwardUpdatedAt: '' }
  const raw = parseObject(probe.result_json)
  return {
    successCount: Number(raw.success_count ?? (probe.available ? probe.sample_count : 0)),
    p95: Number(raw.p95_latency_ms || 0),
    jitter: Number(raw.jitter_ms || 0),
    forwardUpdatedAt: String(raw.forward_updated_at || ''),
  }
}

// latestProbes keeps only the newest probe that still describes the current
// forward revision, so a late result from before an edit is never shown.
export function latestProbes(probes: TrafficForwardProbe[], forwards: TrafficForward[]) {
  const result = new Map<number, TrafficForwardProbe>()
  const forwardByID = new Map(forwards.map(forward => [forward.id, forward]))
  probes.forEach(probe => {
    const forward = forwardByID.get(probe.port_forward_id)
    if (!forward) return
    const probeAt = timestamp(probe.created_at)
    const forwardUpdatedAt = timestamp(forward.updated_at)
    const reportedUpdatedAt = timestamp(parseProbeDetails(probe).forwardUpdatedAt)
    if (reportedUpdatedAt && forwardUpdatedAt && reportedUpdatedAt !== forwardUpdatedAt) return
    if (forwardUpdatedAt && (!probeAt || probeAt < forwardUpdatedAt)) return
    const current = result.get(probe.port_forward_id)
    if (!current || probeAt > timestamp(current.created_at)) result.set(probe.port_forward_id, probe)
  })
  return result
}

export function forwardHealth(forward: TrafficForward, probe?: TrafficForwardProbe): ForwardingHealth {
  if (!forward.enabled) return { tone: 'off', label: '已停用', detail: '不再监听端口' }
  if (!probe) return { tone: 'neutral', label: '等待检查', detail: forward.probe_mode === 'never' ? '可手动检查' : '同步后自动检查' }
  if (!probe.available) return { tone: 'danger', label: '不可达', detail: probe.error || '目标无响应' }
  const details = parseProbeDetails(probe)
  return { tone: 'success', label: `${probe.latency_ms || 0} ms`, detail: details.p95 ? `P95 ${details.p95} ms · 抖动 ${details.jitter} ms` : '最近检查正常' }
}

export function tunnelHealth(tunnel: TrafficTunnel): ForwardingHealth {
  if (!tunnel.enabled) return { tone: 'off', label: '已停用', detail: '链路已断开' }
  const keepalive = Number(parseObject(tunnel.config_json).persistent_keepalive || 0)
  return { tone: 'neutral', label: '已启用', detail: keepalive ? `保活 ${keepalive} 秒` : '未开启保活' }
}

export function buildForwardingItems(
  forwards: TrafficForward[],
  probes: TrafficForwardProbe[],
  tunnels: TrafficTunnel[],
  trafficList: TrafficForwardTraffic[] = [],
): ForwardingItem[] {
  const probeByForward = latestProbes(probes, forwards)
  const trafficByForward = new Map(trafficList.map(entry => [entry.port_forward_id, entry]))
  const items: ForwardingItem[] = [
    ...forwards.map(forward => {
      const probe = probeByForward.get(forward.id)
      const traffic = trafficByForward.get(forward.id)
      return { kind: 'forward' as const, key: `forward-${forward.id}`, item: forward, probe, traffic, health: forwardHealth(forward, probe) }
    }),
    ...tunnels.map(tunnel => ({ kind: 'tunnel' as const, key: `tunnel-${tunnel.id}`, item: tunnel, health: tunnelHealth(tunnel) })),
  ]
  return items.sort((left, right) => (left.item.priority - right.item.priority) || left.item.name.localeCompare(right.item.name, 'zh-CN'))
}

export function sumForwardTraffic(items: ForwardingItem[]) {
  let upload = 0
  let download = 0
  items.forEach(entry => {
    if (entry.kind !== 'forward' || !entry.traffic) return
    upload += Math.max(0, Number(entry.traffic.upload_bytes) || 0)
    download += Math.max(0, Number(entry.traffic.download_bytes) || 0)
  })
  return { upload, download, total: upload + download }
}

export function itemTargetServerID(entry: ForwardingItem) {
  return Number(entry.item.target_server_id || 0)
}

export function itemMatchesServer(entry: ForwardingItem, serverID: number) {
  if (!serverID) return true
  if (entry.item.source_server_id === serverID || itemTargetServerID(entry) === serverID) return true
  if (entry.kind === 'forward' && entry.item.cluster_config?.targets?.some(target => target.target_server_id === serverID)) return true
  return false
}

export function itemSearchText(entry: ForwardingItem, servers: Server[]) {
  const source = servers.find(server => server.id === entry.item.source_server_id)
  const target = servers.find(server => server.id === itemTargetServerID(entry))
  const clusterTerms = entry.kind === 'forward' && isForwardCluster(entry.item)
    ? [
      '转发簇',
      clusterModeLabel(entry.item.cluster_mode),
      ...(entry.item.cluster_config?.targets || []).flatMap(member => {
        const srv = servers.find(server => server.id === member.target_server_id)
        return [member.id, member.name, member.target_address, member.target_port, srv?.name]
      }),
    ]
    : []
  const parts = entry.kind === 'forward'
    ? [entry.item.name, source?.name, target?.name, entry.item.target_address, entry.item.listen_port, entry.item.target_port, protocolLabel(entry.item.protocol), '端口转发', ...clusterTerms]
    : [entry.item.name, source?.name, target?.name, entry.item.target_endpoint, entry.item.listen_port, entry.item.target_port, entry.item.local_address, entry.item.peer_address, tunnelTypeLabel(entry.item.type), '隧道']
  return parts.map(value => String(value ?? '')).join(' ').toLocaleLowerCase('zh-CN')
}

function validPort(value: number) {
  return Number.isInteger(value) && value >= 1 && value <= 65535
}

function validOptionalPort(value: number) {
  return value === 0 || validPort(value)
}

function nextListenPort(server: Server | undefined, forwards: TrafficForward[]) {
  if (!server) return 10000
  const used = new Set(forwards.filter(forward => forward.source_server_id === server.id).map(forward => forward.listen_port))
  const preferred = server.port_range_start > 0 ? server.port_range_start : 10000
  for (let port = Math.max(1, preferred); port <= 65535; port++) if (!used.has(port)) return port
  for (let port = 10000; port < preferred; port++) if (!used.has(port)) return port
  return 10000
}

export function defaultClusterTargets(servers: Server[], sourceServerID: number, defaultPort = 443): ForwardClusterTarget[] {
  const candidates = servers.filter(server => server.id !== sourceServerID)
  const firstServer = candidates[0]
  const secondServer = candidates[1]
  return [
    {
      id: 't1',
      name: '',
      target_server_id: Number(firstServer?.id || 0),
      target_address: '',
      target_port: defaultPort,
      weight: 1,
      priority: 10,
      enabled: true,
    },
    {
      id: 't2',
      name: '',
      target_server_id: Number(secondServer?.id || 0),
      target_address: '',
      target_port: defaultPort,
      weight: 1,
      priority: 20,
      enabled: true,
    },
  ]
}

export function emptyTrafficForwardDraft(servers: Server[], forwards: TrafficForward[], sourceServerID?: number): TrafficForwardDraft {
  const source = servers.find(server => server.id === sourceServerID) || servers[0]
  const sourceID = Number(source?.id || 0)
  return {
    name: '',
    source_server_id: sourceID,
    target_server_id: 0,
    listen_ip: '',
    listen_port: nextListenPort(source, forwards),
    target_address: '',
    target_port: 443,
    protocol: 'tcp',
    backend: 'realm',
    probe_mode: 'periodic',
    probe_interval_seconds: 300,
    priority: 100,
    config_json: '{}',
    cluster_mode: 'single',
    cluster_config: {
      mode: 'failover',
      auto_recover: true,
      exhausted_policy: 'fallback',
      quota_threshold_percent: 100,
      targets: defaultClusterTargets(servers, sourceID, 443),
    },
    enabled: true,
  }
}

export function trafficForwardDraftFromForward(forward: TrafficForward, servers: Server[] = []): TrafficForwardDraft {
  const { id: _id, created_at: _createdAt, updated_at: _updatedAt, cluster_state: _state, cluster_status: _status, ...draft } = forward
  const clusterMode: ForwardClusterMode = forward.cluster_mode && forward.cluster_mode !== 'single' ? forward.cluster_mode : 'single'
  const clusterConfig: ForwardClusterConfig = forward.cluster_config && forward.cluster_config.targets?.length
    ? {
      mode: clusterMode === 'single' ? 'failover' : clusterMode,
      auto_recover: forward.cluster_config.auto_recover ?? true,
      exhausted_policy: forward.cluster_config.exhausted_policy || 'fallback',
      quota_threshold_percent: Number(forward.cluster_config.quota_threshold_percent || 100),
      targets: forward.cluster_config.targets.map((target, index) => ({
        id: target.id || `t${index + 1}`,
        name: target.name || '',
        target_server_id: Number(target.target_server_id || 0),
        target_address: target.target_address || '',
        target_port: Number(target.target_port || 443),
        weight: Number(target.weight || 1),
        priority: Number(target.priority || (index + 1) * 10),
        enabled: target.enabled ?? true,
      })),
    }
    : {
      mode: 'failover',
      auto_recover: true,
      exhausted_policy: 'fallback',
      quota_threshold_percent: 100,
      targets: defaultClusterTargets(servers, forward.source_server_id, forward.target_port || 443),
    }
  return { ...draft, target_server_id: Number(draft.target_server_id || 0), cluster_mode: clusterMode, cluster_config: clusterConfig }
}

export function suggestedForwardName(draft: TrafficForwardDraft, servers: Server[]) {
  const source = servers.find(server => server.id === draft.source_server_id)
  if (draft.cluster_mode !== 'single') {
    const labels = draft.cluster_config.targets.slice(0, 3).map(target => {
      const srv = servers.find(server => server.id === target.target_server_id)
      return target.name.trim() || srv?.name || target.target_address.trim() || target.id
    }).filter(Boolean)
    const targetSummary = labels.length ? labels.join('/') : '多目标'
    return `${source?.name || '入口'}:${draft.listen_port || ''} → ${targetSummary}`
  }
  const target = servers.find(server => server.id === draft.target_server_id)
  const to = target?.name || draft.target_address.trim() || '目标'
  return `${source?.name || '入口'}:${draft.listen_port || ''} → ${to}`
}

export function trafficForwardPayload(draft: TrafficForwardDraft, servers: Server[] = []) {
  const base = {
    name: draft.name.trim() || suggestedForwardName(draft, servers),
    source_server_id: draft.source_server_id,
    listen_ip: draft.listen_ip.trim(),
    listen_port: draft.listen_port,
    protocol: draft.protocol,
    backend: draft.backend,
    probe_mode: draft.probe_mode,
    probe_interval_seconds: draft.probe_interval_seconds,
    priority: draft.priority,
    config_json: draft.config_json.trim() || '{}',
    enabled: draft.enabled,
  }
  if (draft.cluster_mode !== 'single') {
    const targets = draft.cluster_config.targets.map((target, index) => ({
      id: target.id.trim() || `t${index + 1}`,
      name: target.name.trim(),
      target_server_id: Number(target.target_server_id || 0),
      target_address: target.target_address.trim(),
      target_port: Number(target.target_port || 0),
      weight: Math.max(1, Number(target.weight || 1)),
      priority: Math.max(1, Number(target.priority || (index + 1) * 10)),
      enabled: Boolean(target.enabled),
    }))
    return {
      ...base,
      target_server_id: 0,
      target_address: targets[0]?.target_address || '',
      target_port: targets[0]?.target_port || 443,
      cluster_mode: draft.cluster_mode,
      cluster_config: {
        mode: draft.cluster_mode,
        auto_recover: Boolean(draft.cluster_config.auto_recover),
        exhausted_policy: draft.cluster_config.exhausted_policy || 'fallback',
        quota_threshold_percent: Number(draft.cluster_config.quota_threshold_percent || 100),
        targets,
      },
    }
  }
  return {
    ...base,
    target_server_id: draft.target_server_id,
    target_address: draft.target_address.trim(),
    target_port: draft.target_port,
    cluster_mode: 'single' as const,
  }
}

export type TrafficForwardField = 'name' | 'source_server_id' | 'target_server_id' | 'listen_port' | 'target_address' | 'target_port' | 'priority' | 'probe_interval_seconds' | 'config_json' | 'cluster_targets' | 'quota_threshold_percent'

export function trafficForwardFieldErrors(draft: TrafficForwardDraft): Partial<Record<TrafficForwardField, string>> {
  const errors: Partial<Record<TrafficForwardField, string>> = {}
  if (draft.name.trim().length > 128) errors.name = '名称不能超过 128 个字符。'
  if (!draft.source_server_id) errors.source_server_id = '请选择入口服务器。'
  if (!validPort(draft.listen_port)) errors.listen_port = '监听端口必须是 1–65535。'
  if (draft.cluster_mode !== 'single') {
    const pct = draft.cluster_config.quota_threshold_percent
    if (!Number.isInteger(pct) || pct < 1 || pct > 100) errors.quota_threshold_percent = '配额触发阈值必须是 1–100 的整数。'
    const targets = draft.cluster_config.targets || []
    if (targets.length === 0) {
      errors.cluster_targets = '请至少添加一个转发目标。'
    } else if (targets.length > 16) {
      errors.cluster_targets = '每个转发簇最多支持 16 个目标。'
    } else {
      const seenIDs = new Set<string>()
      for (let i = 0; i < targets.length; i++) {
        const target = targets[i]
        const label = `目标 #${i + 1}`
        const id = target.id.trim()
        if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(id)) {
          errors.cluster_targets = `${label} 的标识仅支持字母、数字、下划线和短横线。`
          break
        }
        if (seenIDs.has(id)) {
          errors.cluster_targets = `目标标识「${id}」重复。`
          break
        }
        seenIDs.add(id)
        if (target.target_server_id && target.target_server_id === draft.source_server_id) {
          errors.cluster_targets = `${label} 不可与入口服务器相同。`
          break
        }
        if (!target.target_server_id && !target.target_address.trim()) {
          errors.cluster_targets = `${label} 请选择目标服务器或填写目标地址。`
          break
        }
        if (/\s/.test(target.target_address.trim())) {
          errors.cluster_targets = `${label} 目标地址不能包含空格。`
          break
        }
        if (!validPort(target.target_port)) {
          errors.cluster_targets = `${label} 的目标端口必须是 1–65535。`
          break
        }
        if (!Number.isInteger(target.weight) || target.weight < 1 || target.weight > 1000) {
          errors.cluster_targets = `${label} 的权重必须是 1–1000 的整数。`
          break
        }
        if (!Number.isInteger(target.priority) || target.priority < 1 || target.priority > 10000) {
          errors.cluster_targets = `${label} 的优先级必须是 1–10000 的整数。`
          break
        }
      }
    }
  } else {
    if (draft.target_server_id && draft.source_server_id === draft.target_server_id) errors.target_server_id = '入口服务器与目标服务器不可相同。'
    if (!draft.target_server_id && !draft.target_address.trim()) errors.target_address = '请填写目标地址，或选择一台目标服务器。'
    else if (/\s/.test(draft.target_address.trim())) errors.target_address = '目标地址不能包含空格。'
    if (!validPort(draft.target_port)) errors.target_port = '目标端口必须是 1–65535。'
  }
  if (!Number.isInteger(draft.priority) || draft.priority < 1) errors.priority = '优先级必须是大于 0 的整数。'
  if (draft.probe_mode === 'periodic' && (!Number.isInteger(draft.probe_interval_seconds) || draft.probe_interval_seconds < 300)) errors.probe_interval_seconds = '检查间隔不能少于 300 秒。'
  const parsed = (() => { try { return JSON.parse(draft.config_json.trim() || '{}') } catch { return undefined } })()
  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') errors.config_json = '高级配置必须是 JSON 对象。'
  return errors
}

export function emptyTunnelDraft(servers: Server[], sourceServerID?: number): TunnelDraft {
  const source = servers.find(server => server.id === sourceServerID) || servers[0]
  const target = servers.find(server => server.id !== source?.id)
  return {
    name: '',
    source_server_id: Number(source?.id || 0),
    target_server_id: Number(target?.id || 0),
    type: 'wireguard',
    local_address: '',
    peer_address: '',
    listen_port: 0,
    target_endpoint: '',
    target_port: 0,
    priority: 100,
    enabled: true,
    generate_keys: true,
    private_key: '',
    peer_public_key: '',
    allowed_ips: '',
    persistent_keepalive: 25,
    mtu: 0,
    extra_config: {},
  }
}

export function tunnelDraftFromTunnel(tunnel: TrafficTunnel): TunnelDraft {
  const { private_key, peer_public_key, allowed_ips, persistent_keepalive, mtu, ...extra } = parseObject(tunnel.config_json)
  return {
    name: tunnel.name,
    source_server_id: tunnel.source_server_id,
    target_server_id: tunnel.target_server_id,
    type: tunnel.type,
    local_address: tunnel.local_address || '',
    peer_address: tunnel.peer_address || '',
    listen_port: Number(tunnel.listen_port || 0),
    target_endpoint: tunnel.target_endpoint || '',
    target_port: Number(tunnel.target_port || 0),
    priority: Number(tunnel.priority || 100),
    enabled: tunnel.enabled,
    generate_keys: false,
    private_key: String(private_key ?? ''),
    peer_public_key: String(peer_public_key ?? ''),
    allowed_ips: Array.isArray(allowed_ips) ? allowed_ips.join(', ') : '',
    persistent_keepalive: Number(persistent_keepalive ?? 0),
    mtu: Number(mtu ?? 0),
    extra_config: extra,
  }
}

export function suggestedTunnelName(draft: TunnelDraft, servers: Server[]) {
  const source = servers.find(server => server.id === draft.source_server_id)
  const target = servers.find(server => server.id === draft.target_server_id)
  return `${source?.name || '源'} ⇄ ${target?.name || '目标'}`
}

export function tunnelPayload(draft: TunnelDraft, servers: Server[] = []) {
  const { generate_keys, private_key, peer_public_key, allowed_ips, persistent_keepalive, mtu, extra_config, ...rest } = draft
  const generateKeys = draft.type === 'wireguard' && generate_keys
  const config: Record<string, unknown> = { ...extra_config }
  if (draft.type === 'wireguard') {
    if (!generateKeys && !tunnelHasManagedKeys(draft)) {
      config.private_key = private_key.trim()
      config.peer_public_key = peer_public_key.trim()
      config.allowed_ips = allowed_ips.split(/[\n,]/).map(value => value.trim()).filter(Boolean)
    }
    config.persistent_keepalive = persistent_keepalive
    if (mtu > 0) config.mtu = mtu
  }
  return {
    ...rest,
    ...(generateKeys ? { generate_keys: true } : {}),
    name: draft.name.trim() || suggestedTunnelName(draft, servers),
    local_address: draft.local_address.trim(),
    peer_address: draft.peer_address.trim(),
    target_endpoint: draft.target_endpoint.trim(),
    config_json: JSON.stringify(config),
  }
}

export function tunnelHasManagedKeys(draft: TunnelDraft) {
  return draft.extra_config.managed_pair === true
}

export function tunnelRequiresPairEndpoints(draft: TunnelDraft) {
  return draft.type === 'wireguard' && (draft.generate_keys || (
    tunnelHasManagedKeys(draft) && !draft.extra_config.source_address && !draft.extra_config.target_address
  ))
}

export type TunnelField = 'name' | 'source_server_id' | 'target_server_id' | 'private_key' | 'peer_public_key' | 'local_address' | 'peer_address' | 'persistent_keepalive' | 'mtu' | 'listen_port' | 'target_port' | 'priority'

export function tunnelFieldErrors(draft: TunnelDraft): Partial<Record<TunnelField, string>> {
  const errors: Partial<Record<TunnelField, string>> = {}
  if (draft.name.trim().length > 128) errors.name = '名称不能超过 128 个字符。'
  if (!draft.source_server_id) errors.source_server_id = '请选择源服务器。'
  if (!draft.target_server_id) errors.target_server_id = '请选择目标服务器。'
  else if (draft.source_server_id === draft.target_server_id) errors.target_server_id = '源服务器与目标服务器不可相同。'
  if (draft.type === 'wireguard') {
    if (!draft.generate_keys && !tunnelHasManagedKeys(draft)) {
      if (!draft.private_key.trim()) errors.private_key = '请填写本机私钥。'
      if (!draft.peer_public_key.trim()) errors.peer_public_key = '请填写对端公钥。'
    }
    if (tunnelRequiresPairEndpoints(draft)) {
      if (!draft.local_address.trim()) errors.local_address = '请填写本端 CIDR。'
      if (!draft.peer_address.trim()) errors.peer_address = '请填写对端 CIDR。'
    }
    if (!Number.isInteger(draft.persistent_keepalive) || draft.persistent_keepalive < 0 || draft.persistent_keepalive > 65535) errors.persistent_keepalive = '保活间隔必须是 0–65535 秒。'
    if (draft.mtu !== 0 && (!Number.isInteger(draft.mtu) || draft.mtu < 1280 || draft.mtu > 9000)) errors.mtu = '隧道 MTU 必须是 1280–9000（留空默认 1420）。'
  }
  if (!validOptionalPort(draft.listen_port)) errors.listen_port = '监听端口必须是 0（自动）或 1–65535。'
  if (tunnelRequiresPairEndpoints(draft)) {
    if (!validPort(draft.target_port)) errors.target_port = '请填写目标服务器的 UDP 端口（1–65535）。'
  } else if (!validOptionalPort(draft.target_port)) errors.target_port = '目标端口必须是 0（自动）或 1–65535。'
  if (!Number.isInteger(draft.priority) || draft.priority < 1) errors.priority = '优先级必须是大于 0 的整数。'
  return errors
}

export function firstError(errors: Partial<Record<string, string>>) {
  return Object.values(errors).find(Boolean) || ''
}
