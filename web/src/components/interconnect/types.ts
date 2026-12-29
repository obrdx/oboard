export type InterconnectManagedScope = {
  manage_device_profile: boolean
  manage_connectivity: boolean
  manage_gateway_proxy: boolean
  manage_gateway_policy: boolean
  tos_accepted: boolean
  client_channel?: 'stable' | 'beta' | string
  warp_memory_limit_mb?: number
  device_profile_id?: string
  device_profile_name?: string
  gateway_rule_id?: string
  gateway_rule_name?: string
  adopted_connectivity?: boolean
  adopted_gateway_proxy?: boolean
}

export type InterconnectNetwork = {
  id: number
  name: string
  provider: string
  account_id: string
  organization: string
  token_configured: boolean
  mesh_cidr: string
  managed_scope: InterconnectManagedScope
  status: 'pending' | 'ready' | 'conflict' | 'error' | string
  last_checked_at?: string
  last_error?: string
  member_count?: number
  active_count?: number
  created_at?: string
  updated_at?: string
}

export type ServerMeshMember = {
  server_id: number
  server_name?: string
  network_id: number
  network_name?: string
  organization?: string
  desired_state: string
  activation_state: 'inactive' | 'activating' | 'active' | 'disabled' | 'disable_pending' | 'removing' | 'error' | string
  cf_node_id?: string
  cf_node_name?: string
  actual_identity?: string
  mesh_ip?: string
  mesh_ipv6?: string
  mesh_interface?: string
  client_version?: string
  client_channel?: 'stable' | 'beta' | string
  warp_memory_bytes?: number
  warp_rss_bytes?: number
  warp_swap_bytes?: number
  warp_memory_limit_mb?: number
  config_generation: number
  connection_state: 'unknown' | 'connected' | 'disconnected' | 'error' | string
  online: boolean
  report_stale: boolean
  route_verified: boolean
  dns_verified: boolean
  distro_supported: boolean
  unsupported_reason?: string
  conflict_reason?: string
  reference_count: number
  pending_cloud_cleanup?: boolean
  last_reported_at?: string
  last_checked_at?: string
  last_error?: string
  failure_code?: string
  failed_stage?: string
  retryable?: boolean
  installer_ready?: boolean
  peer_verification_state?: 'unverified' | 'verified' | 'failed' | string
  active_operation_id?: string
  active_operation_stage?: string
  created_at?: string
  updated_at?: string
}

export type MeshOperationStep = {
  stage: string
  status: string
  message?: string
  error?: string
  started_at?: string
  completed_at?: string
}

export type MeshOperation = {
  id: string
  kind: string
  network_id: number
  server_id: number
  target_server_id?: number
  stage: string
  status: string
  cf_node_id?: string
  agent_task_id?: number
  steps: MeshOperationStep[]
  attempt_count: number
  last_error?: string
  failure_code?: string
  failed_stage?: string
  retryable?: boolean
  cleanup_state?: string
  created_by?: string
  created_at?: string
  updated_at?: string
  completed_at?: string
}

export type MeshCloudCleanup = {
  id: number
  network_id: number
  server_id?: number | null
  cf_node_id: string
  reason: string
  status: string
  attempts: number
  last_error?: string
  created_at?: string
  updated_at?: string
}

export type MeshLinkProbe = {
  id: number
  network_id: number
  source_server_id: number
  target_server_id: number
  step_id?: number
  target_mesh_ip?: string
  target_port?: number
  protocol?: string
  status: 'ok' | 'failed' | string
  latency_ms?: number
  exit_ip?: string
  error?: string
  checked_at: string
}

export type CFMeshPeerLatencyLeg = {
  source_server_id: number
  source_server_name: string
  source_mesh_ip?: string
  target_server_id: number
  target_server_name: string
  target_mesh_ip?: string
  mode?: 'icmp' | 'tcp' | string
  ok: boolean
  sample_count: number
  success_count: number
  loss_rate: number
  min_latency_ms?: number
  avg_latency_ms?: number
  max_latency_ms?: number
  jitter_ms?: number
  samples_ms?: number[]
  checked_at?: string
  error?: string
}

export type CFMeshPeerLatencyResult = {
  network_id: number
  network_name?: string
  forward: CFMeshPeerLatencyLeg
  reverse?: CFMeshPeerLatencyLeg | null
}

export function unwrapInterconnectOperation<T = any>(res: any): T | undefined {
  if (res && typeof res === 'object' && Array.isArray(res.operations)) {
    return res.operations[0] as T | undefined
  }
  return res as T | undefined
}

function isValidPeerLatencyLeg(leg: any): leg is CFMeshPeerLatencyLeg {
  return Boolean(
    leg &&
    typeof leg === 'object' &&
    typeof leg.source_server_id === 'number' &&
    typeof leg.target_server_id === 'number' &&
    typeof leg.ok === 'boolean',
  )
}

export function parseCFMeshPeerLatencyResult(res: any): CFMeshPeerLatencyResult {
  const payload = unwrapInterconnectOperation<Partial<CFMeshPeerLatencyResult>>(res)
  if (!payload || typeof payload !== 'object' || !isValidPeerLatencyLeg(payload.forward)) {
    throw new Error('延迟测试结果格式异常，请稍后重试')
  }
  if (payload.reverse != null && !isValidPeerLatencyLeg(payload.reverse)) {
    throw new Error('延迟测试反向结果格式异常，请稍后重试')
  }
  const normalizeLeg = (leg: CFMeshPeerLatencyLeg): CFMeshPeerLatencyLeg => ({
    ...leg,
    loss_rate: typeof leg.loss_rate === 'number' && Number.isFinite(leg.loss_rate) ? leg.loss_rate : (leg.ok ? 0 : 100),
    sample_count: typeof leg.sample_count === 'number' ? leg.sample_count : 0,
    success_count: typeof leg.success_count === 'number' ? leg.success_count : 0,
  })
  return {
    network_id: Number(payload.network_id || 0),
    network_name: payload.network_name,
    forward: normalizeLeg(payload.forward),
    reverse: payload.reverse ? normalizeLeg(payload.reverse) : null,
  }
}

export type MeshStepReference = {
  path_id: number
  path_name: string
  path_enabled: boolean
  step_id: number
  position: number
  source_server_id: number
  target_server_id: number
  network_id: number
  pending_deploy?: boolean
}

export type CFMeshStepPreflight = {
  eligible: boolean
  enabled: boolean
  reason_code?: string
  reason?: string
  action_server_ids?: number[]
  source_server_id?: number
  target_server_id?: number
  network_id?: number
  network_name?: string
  source_mesh_ip?: string
  target_mesh_ip?: string
  source_online: boolean
  target_online: boolean
  last_probe?: MeshLinkProbe | null
}

export type CFMeshAccountChange = {
  resource: string
  action: string
  detail: string
  applied: boolean
}

export type CFMeshAccountCheckResult = {
  ok: boolean
  applied: boolean
  ready: boolean
  token_id?: string
  changes: CFMeshAccountChange[]
  conflicts: string[]
  managed_scope: InterconnectManagedScope
  error?: string
}

export type StepInterconnectConfig = {
  type: 'cloudflare_mesh' | string
  network_id: number
}

export function parseStepInterconnect(configJSON?: string): StepInterconnectConfig | null {
  if (!configJSON) return null
  try {
    const parsed = JSON.parse(configJSON)
    const ic = parsed?.interconnect
    if (ic && typeof ic === 'object' && ic.type === 'cloudflare_mesh' && Number(ic.network_id) > 0) {
      return { type: 'cloudflare_mesh', network_id: Number(ic.network_id) }
    }
  } catch {}
  return null
}

export function meshActivationLabel(state?: string): string {
  switch (state) {
    case 'active': return '已激活'
    case 'activating': return '激活中'
    case 'disabled': return '已停用'
    case 'disable_pending': return '停用待确认'
    case 'removing': return '移除中'
    case 'error': return '异常'
    default: return '未激活'
  }
}

export function meshStageLabel(stage?: string): string {
  switch (stage) {
    case 'env_check': return '环境检查'
    case 'create_node': return '创建节点'
    case 'fetch_token': return '获取凭据'
    case 'install_client': return '安装客户端'
    case 'upgrade_client': return '升级/切换客户端'
    case 'configure_memory_guard': return '配置内存保护'
    case 'register_node': return '注册节点'
    case 'connect': return '建立连接'
    case 'verify_state': return '状态核验'
    case 'waiting_agent': return '等待 Agent 上线'
    case 'disconnect': return '断开客户端'
    case 'remove': return '移除本机注册'
    case 'probe_link': return '协议连接验证'
    case 'completed': return '已完成'
    case 'failed': return '失败'
    default: return stage || '-'
  }
}

export function meshFailureLabel(code?: string): string {
  switch (code) {
    case 'missing_dependency': return '缺依赖'
    case 'install_failed': return '安装失败'
    case 'installer_unavailable': return '安装组件待升级'
    case 'apt_busy': return 'APT 锁忙'
    case 'apt_signature_failed': return '签名校验失败'
    case 'create_node_failed': return '创建节点失败'
    case 'create_node_reconcile_required': return '创建超时待对账'
    case 'create_node_ambiguous': return '云端节点不唯一'
    case 'fetch_token_failed': return '获取凭据失败'
    case 'register_failed': return '注册失败'
    case 'route_verification_failed': return '路由核验失败'
    case 'conflict': return '客户端冲突'
    case 'unsupported_system': return '系统不支持'
    case 'permission_denied': return '权限不足'
    default: return ''
  }
}

export function meshPeerVerificationLabel(state?: string): string {
  switch (state) {
    case 'verified': return '对端链路已验证'
    case 'failed': return '对端验证失败'
    case 'unverified': return '对端待验证'
    default: return ''
  }
}

export function meshChannelLabel(channel?: string): string {
  switch ((channel || '').toLowerCase()) {
    case 'beta': return 'Beta'
    case 'stable': return 'Stable'
    default: return ''
  }
}

export function formatMeshMemoryMiB(bytes?: number): string {
  if (!bytes || bytes <= 0) return '-'
  const mib = bytes / (1024 * 1024)
  if (mib >= 1024) return `${(mib / 1024).toFixed(2)} GiB`
  return `${Math.round(mib)} MiB`
}
