import type { GraphFocusScope } from './graph-topology'
import type { ExternalOutbound, Inbound, ProxyPath, ProxyPathStep, Server } from './types'

export type TopologyPortAllocation = {
  kind: string
  scope_key: string
  server_id: number
  port: number
  network?: string
  state?: string
}

export type GraphNodeRoleTone = 'transparent' | 'processing' | 'relay' | 'mixed'

export type GraphNodeRoleBadge = {
  kind: 'transparent_relay' | 'protocol_processor' | 'chain_relay' | 'tunnel_hop' | 'mixed'
  label: string
  detail?: string
  tooltip?: string
  tone: GraphNodeRoleTone
  /** True when the role is narrowed to a currently focused/hovered path or entry. */
  scoped?: boolean
  processingCount?: number
  transparentCount?: number
}

export type RootServerPathRole = {
  kind: 'transparent_relay' | 'protocol_processor'
  protocolLabel: string
}

export type RootServerRoleModel = {
  byPathID: Record<number, RootServerPathRole>
  byEntryID: Record<number, RootServerPathRole>
  processingCount: number
  transparentCount: number
}

export type EntryTopologySemantics = {
  protocolLabel: string
  clientEndpoint: string
  hasExternalForward: boolean
  ownerServerName: string
  ownerEndpoint: string
  isRemoteTermination: boolean
  terminationServerID: number
  terminationServerName: string
  terminationPort: number
  terminationEndpoint: string
  serverHandleLabel: string
  serverHandleTitle: string
  belongsEdgeKind: 'direct' | 'port_forward'
  belongsEdgeLabel: string
}

function parseStepConfig(raw?: string): Record<string, unknown> {
  if (!raw) return {}
  try {
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : {}
  } catch {
    return {}
  }
}

function normalizeHost(value?: string): string {
  return String(value || '').trim().toLowerCase().replace(/^\[|\]$/g, '')
}

function formatEndpoint(host: string, port: number): string {
  const cleanHost = host.trim()
  if (!cleanHost) return port > 0 ? `:${port}` : ''
  const bracketed = cleanHost.includes(':') && !cleanHost.startsWith('[') ? `[${cleanHost}]` : cleanHost
  return port > 0 ? `${bracketed}:${port}` : bracketed
}

function findActiveAllocation(
  allocations: readonly TopologyPortAllocation[],
  kind: string,
  scopeKey: string,
  serverID: number,
): TopologyPortAllocation | undefined {
  let fallback: TopologyPortAllocation | undefined
  for (const item of allocations) {
    if (item.kind !== kind || item.scope_key !== scopeKey || item.server_id !== serverID || item.port <= 0) continue
    if (item.state === 'active') return item
    if (item.state !== 'retired' && item.state !== 'stale' && !fallback) fallback = item
  }
  return fallback
}

function chainServiceScopeKey(step: ProxyPathStep): string {
  const cfg = parseStepConfig(step.config_json)
  const protocol = String(cfg.chain_protocol || 'oproto').trim().toLowerCase()
  let base = ''
  if (protocol === 'shadowsocks') {
    base = String(cfg.chain_method || '2022-blake3-aes-128-gcm').trim()
  } else if (protocol === 'vless') {
    const host = String(cfg.reality_handshake_server || 'cdn.icloud-content.com').trim()
    const port = Number(cfg.reality_handshake_port || 443)
    base = `vless:reality:${host}:${port}`
  } else if (protocol === 'mieru') {
    base = 'mieru:tcp'
  } else if (protocol === 'socks') {
    base = 'socks:socks5'
  } else {
    base = 'oproto:v1'
  }
  const interconnect = cfg.interconnect as Record<string, unknown> | undefined
  const networkID = Number(interconnect?.network_id || 0)
  if (interconnect?.type === 'cloudflare_mesh' && networkID > 0) {
    return `cf_mesh:${networkID}:${base}`
  }
  return base
}

export function transparentForwardNetworkLabel(inbound: Pick<Inbound, 'protocol' | 'config_json'>): 'TCP' | 'UDP' | 'TCP/UDP' {
  const protocol = String(inbound.protocol || '').toLowerCase()
  if (protocol === 'hy2') return 'UDP'
  if (protocol === 'vless' || protocol === 'anytls' || protocol === 'snell' || protocol === 'ssh') return 'TCP'
  const cfg = parseStepConfig(inbound.config_json)
  if (protocol === 'shadowsocks' || protocol === 'socks') {
    const net = String(cfg.network || '').trim().toLowerCase()
    if (net === 'tcp') return 'TCP'
    if (net === 'udp') return 'UDP'
    return 'TCP/UDP'
  }
  if (protocol === 'mieru') {
    return String(cfg.transport || 'TCP').trim().toUpperCase() === 'UDP' ? 'UDP' : 'TCP'
  }
  return 'TCP'
}

export function stepTargetServerID(step: ProxyPathStep, inboundByID: Map<number, Inbound>): number {
  if (step.node_type !== 'server_inbound') return 0
  if (step.server_id) return step.server_id
  return step.inbound_id ? inboundByID.get(step.inbound_id)?.server_id || 0 : 0
}

export function resolveStepTargetPort(
  step: ProxyPathStep,
  rootInboundID: number,
  inboundByID: Map<number, Inbound>,
  externalByID: Map<number, ExternalOutbound>,
  portAllocations: readonly TopologyPortAllocation[],
): number {
  if (step.node_type === 'imported' && step.external_outbound_id) {
    return Number(externalByID.get(step.external_outbound_id)?.target_port || 0)
  }
  if (step.node_type !== 'server_inbound') return 0
  if (step.inbound_id) {
    return Number(inboundByID.get(step.inbound_id)?.port || 0)
  }
  const targetServerID = stepTargetServerID(step, inboundByID)
  if (!targetServerID) return 0
  const mode = step.transport_mode || 'singbox'
  if (mode === 'port_forward') {
    const shared = rootInboundID > 0
      ? findActiveAllocation(portAllocations, 'internal_inbound', `inbound:${rootInboundID}:${step.position}`, targetServerID)
      : undefined
    if (shared?.port) return shared.port
    const perPath = findActiveAllocation(portAllocations, 'internal_inbound', `${step.path_id}:${step.position}`, targetServerID)
    if (perPath?.port) return perPath.port
    const cfg = parseStepConfig(step.config_json)
    return Number(cfg.target_port || cfg.listen_port || 0)
  }
  if (mode === 'singbox') {
    const chain = findActiveAllocation(portAllocations, 'chain_service', chainServiceScopeKey(step), targetServerID)
    if (chain?.port) return chain.port
    const perPath = findActiveAllocation(portAllocations, 'internal_inbound', `${step.path_id}:${step.position}`, targetServerID)
    if (perPath?.port) return perPath.port
    return 0
  }
  if (mode === 'tunnel') {
    const cfg = parseStepConfig(step.config_json)
    const tunnelType = String(cfg.type || 'ssh').trim().toLowerCase()
    if (tunnelType === 'ssh') return Number(cfg.ssh_port || 0)
    return 0
  }
  return 0
}

export function resolveEntryTopologySemantics(input: {
  entry: Inbound
  clientHost: string
  clientPort: number
  protocolLabel: string
  serverByID: Map<number, Server>
  inboundByID: Map<number, Inbound>
  externalByID: Map<number, ExternalOutbound>
  pathsForEntry: readonly ProxyPath[]
  stepsByPath: Map<number, ProxyPathStep[]>
  portAllocations: readonly TopologyPortAllocation[]
}): EntryTopologySemantics {
  const {
    entry,
    clientHost,
    clientPort,
    protocolLabel,
    serverByID,
    inboundByID,
    externalByID,
    pathsForEntry,
    stepsByPath,
    portAllocations,
  } = input
  const ownerServer = serverByID.get(entry.server_id)
  const ownerServerName = ownerServer?.name || `服务器 ${entry.server_id}`
  const ownerEndpoint = `${ownerServerName}:${entry.port}`
  const clientEndpoint = formatEndpoint(clientHost, clientPort || entry.port)

  const normalizedClientHost = normalizeHost(clientHost)
  const serverKnownHosts = new Set(
    [ownerServer?.entry_address, ownerServer?.public_ipv4, ownerServer?.public_ipv6, ownerServer?.entry_ddns_domain]
      .map(normalizeHost)
      .filter(Boolean),
  )
  const portDiffers = clientPort > 0 && entry.port > 0 && clientPort !== entry.port
  const customHostDiffers = entry.entry_ip_mode === 'custom'
    && Boolean(normalizeHost(entry.external_ip))
    && (!serverKnownHosts.size || !serverKnownHosts.has(normalizeHost(entry.external_ip)))
  const externalHostDiffers = customHostDiffers
    || (Boolean(normalizedClientHost) && entry.entry_ip_mode === 'custom' && !serverKnownHosts.has(normalizedClientHost))
  const hasExternalForward = portDiffers || externalHostDiffers

  let processingStep: ProxyPathStep | undefined
  for (const path of pathsForEntry) {
    if (path.enabled === false) continue
    const ordered = (stepsByPath.get(path.id) || []).slice().sort((a, b) => (a.position - b.position) || (a.id - b.id))
    const found = ordered.find(step => step.transport_mode === 'port_forward' && step.processing_role === true && stepTargetServerID(step, inboundByID) > 0)
    if (found) {
      processingStep = found
      break
    }
  }

  const isRemoteTermination = Boolean(processingStep)
  const terminationServerID = processingStep ? stepTargetServerID(processingStep, inboundByID) : entry.server_id
  const terminationServer = serverByID.get(terminationServerID)
  const terminationServerName = terminationServer?.name || `服务器 ${terminationServerID}`
  const terminationPort = processingStep
    ? resolveStepTargetPort(processingStep, entry.id, inboundByID, externalByID, portAllocations)
    : entry.port
  const terminationEndpoint = terminationPort > 0
    ? `${terminationServerName}:${terminationPort}`
    : `${terminationServerName} (端口待分配)`

  const serverHandleLabel = isRemoteTermination
    ? `L4 :${entry.port}`
    : `${protocolLabel}:${entry.port}`
  const serverHandleTitle = isRemoteTermination
    ? `${entry.name || `入口 ${entry.id}`} · L4 透明接入 :${entry.port} → ${terminationEndpoint} 解密 ${protocolLabel}`
    : `${entry.name || `入口 ${entry.id}`} · ${protocolLabel}:${entry.port}`

  const net = transparentForwardNetworkLabel(entry)
  const belongsEdgeKind = isRemoteTermination ? 'port_forward' : 'direct'
  const belongsEdgeLabel = hasExternalForward
    ? `外部转发 → :${entry.port}`
    : isRemoteTermination
      ? `L4 ${net} → :${entry.port}`
      : `接入 :${entry.port}`

  return {
    protocolLabel,
    clientEndpoint,
    hasExternalForward,
    ownerServerName,
    ownerEndpoint,
    isRemoteTermination,
    terminationServerID,
    terminationServerName,
    terminationPort,
    terminationEndpoint,
    serverHandleLabel,
    serverHandleTitle,
    belongsEdgeKind,
    belongsEdgeLabel,
  }
}

export function resolveStepNodeRole(
  step: ProxyPathStep,
  rootInbound: Inbound | undefined,
  protocolLabelFn: (protocol: string) => string,
): GraphNodeRoleBadge {
  const mode = step.transport_mode || 'singbox'
  if (mode === 'port_forward') {
    if (step.processing_role === true) {
      const protocol = rootInbound ? protocolLabelFn(rootInbound.protocol) : '客户端协议'
      return {
        kind: 'protocol_processor',
        label: `协议处理 · ${protocol} 解密`,
        detail: '认证 / 路由',
        tooltip: `${protocol} 密文在此节点终止，执行解密、认证、分流与流量统计`,
        tone: 'processing',
      }
    }
    return {
      kind: 'transparent_relay',
      label: 'L4 透明中继',
      detail: '不解密',
      tooltip: '仅按端口转发原始密文流，不解析客户端代理协议',
      tone: 'transparent',
    }
  }
  if (mode === 'tunnel') {
    const cfg = parseStepConfig(step.config_json)
    const tunnelType = String(cfg.type || 'ssh').trim().toLowerCase()
    const isWG = tunnelType === 'wireguard' || tunnelType === 'wg'
    return {
      kind: 'tunnel_hop',
      label: isWG ? 'WireGuard 中继' : 'SSH 隧道中继',
      tooltip: isWG ? '经 WireGuard 组网承接代理流量' : '经 SSH 隧道承接代理流量',
      tone: 'relay',
    }
  }
  return {
    kind: 'chain_relay',
    label: 'L7 链式代理',
    tooltip: '承接上游代理处理后的链式转发流量',
    tone: 'relay',
  }
}

export function buildRootServerRoleModel(input: {
  rootServerID: number
  entries: readonly Inbound[]
  visiblePaths: readonly ProxyPath[]
  stepsByPath: Map<number, ProxyPathStep[]>
  inboundByID: Map<number, Inbound>
  protocolLabelFn: (protocol: string) => string
}): RootServerRoleModel {
  const { rootServerID, entries, visiblePaths, stepsByPath, inboundByID, protocolLabelFn } = input
  const byPathID: Record<number, RootServerPathRole> = {}
  const byEntryID: Record<number, RootServerPathRole> = {}
  let processingCount = 0
  let transparentCount = 0

  entries
    .filter(entry => entry.server_id === rootServerID && entry.enabled !== false)
    .forEach(entry => {
      const protocolLabel = protocolLabelFn(entry.protocol)
      const paths = visiblePaths.filter(path => path.inbound_id === entry.id)
      if (!paths.length) {
        byEntryID[entry.id] = { kind: 'protocol_processor', protocolLabel }
        processingCount++
        return
      }
      let entryRemote = false
      paths.forEach(path => {
        const ordered = (stepsByPath.get(path.id) || []).slice().sort((a, b) => (a.position - b.position) || (a.id - b.id))
        const hasRemoteProcessor = ordered.some(
          step => step.transport_mode === 'port_forward' && step.processing_role === true && stepTargetServerID(step, inboundByID) > 0,
        )
        const role: RootServerPathRole = hasRemoteProcessor
          ? { kind: 'transparent_relay', protocolLabel }
          : { kind: 'protocol_processor', protocolLabel }
        byPathID[path.id] = role
        if (hasRemoteProcessor) {
          entryRemote = true
          transparentCount++
        } else {
          processingCount++
        }
      })
      byEntryID[entry.id] = entryRemote
        ? { kind: 'transparent_relay', protocolLabel }
        : { kind: 'protocol_processor', protocolLabel }
    })

  return { byPathID, byEntryID, processingCount, transparentCount }
}

function summarizeRootRoleSet(roles: readonly RootServerPathRole[], scoped: boolean): GraphNodeRoleBadge | undefined {
  if (!roles.length) return undefined
  const transparent = roles.filter(role => role.kind === 'transparent_relay')
  const processing = roles.filter(role => role.kind === 'protocol_processor')
  if (transparent.length > 0 && processing.length === 0) {
    const protocols = Array.from(new Set(transparent.map(item => item.protocolLabel)))
    return {
      kind: 'transparent_relay',
      label: 'L4 透明中继',
      detail: '不解密',
      tooltip: protocols.length === 1
        ? `当前路径仅做 L4 透明转发，不解密 ${protocols[0]} 流量`
        : '当前路径仅做 L4 透明转发，不解密客户端流量',
      tone: 'transparent',
      scoped,
    }
  }
  if (processing.length > 0 && transparent.length === 0) {
    const protocols = Array.from(new Set(processing.map(item => item.protocolLabel)))
    const label = scoped && protocols.length === 1
      ? `协议处理 · ${protocols[0]} 解密`
      : '协议处理节点'
    return {
      kind: 'protocol_processor',
      label,
      detail: scoped ? '本机终止' : undefined,
      tooltip: scoped && protocols.length === 1
        ? `当前路径在本机终止 ${protocols[0]} 协议（解密、认证、路由）`
        : '所有已配置路径均在本机终止客户端协议',
      tone: 'processing',
      scoped,
    }
  }
  return {
    kind: 'mixed',
    label: `协议处理 ×${processing.length} · L4 透明 ×${transparent.length}`,
    tooltip: '此服务器同时承载本地解密路径与 L4 透明转发路径；选中或悬停具体路径可查看单项角色',
    tone: 'mixed',
    scoped: false,
    processingCount: processing.length,
    transparentCount: transparent.length,
  }
}

export function resolveRootServerRoleForFocus(
  model: RootServerRoleModel | undefined,
  focus: GraphFocusScope | undefined,
): GraphNodeRoleBadge | undefined {
  if (!model) return undefined
  if (focus?.kind === 'direct-entry') {
    const entryRole = model.byEntryID[focus.entryID]
    if (entryRole) return summarizeRootRoleSet([entryRole], true)
  }
  if (focus?.kind === 'paths' && focus.pathIDs.length > 0) {
    const matched = focus.pathIDs.map(pathID => model.byPathID[pathID]).filter(Boolean)
    if (matched.length > 0) return summarizeRootRoleSet(matched, true)
  }
  if (model.processingCount > 0 && model.transparentCount > 0) {
    return {
      kind: 'mixed',
      label: `协议处理 ×${model.processingCount} · L4 透明 ×${model.transparentCount}`,
      tooltip: '此服务器同时承载本地解密路径与 L4 透明转发路径；选中或悬停具体路径可查看单项角色',
      tone: 'mixed',
      scoped: false,
      processingCount: model.processingCount,
      transparentCount: model.transparentCount,
    }
  }
  if (model.transparentCount > 0) {
    return {
      kind: 'transparent_relay',
      label: 'L4 透明接入',
      detail: '全部透传',
      tooltip: '此服务器上的所有路径均以 L4 透明转发到下游节点解密',
      tone: 'transparent',
      scoped: false,
    }
  }
  if (model.processingCount > 0) {
    return {
      kind: 'protocol_processor',
      label: '协议处理节点',
      tooltip: '此服务器上的所有路径均在本机解密客户端协议',
      tone: 'processing',
      scoped: false,
    }
  }
  return undefined
}

export function resolveStepEdgeLabel(input: {
  step: ProxyPathStep
  rootInbound: Inbound | undefined
  inboundByID: Map<number, Inbound>
  externalByID: Map<number, ExternalOutbound>
  portAllocations: readonly TopologyPortAllocation[]
  protocolLabelFn: (protocol: string) => string
  externalProtocolLabelFn: (external: ExternalOutbound) => string
}): string {
  const { step, rootInbound, inboundByID, externalByID, portAllocations, protocolLabelFn, externalProtocolLabelFn } = input
  if (step.node_type === 'warp') return 'WARP 出站'
  if (step.node_type === 'vpngate') return 'VPNGate 出站'
  if (step.node_type === 'imported' && step.external_outbound_id) {
    const external = externalByID.get(step.external_outbound_id)
    if (!external) return '第三方代理'
    const proto = externalProtocolLabelFn(external)
    const endpoint = formatEndpoint(external.target_address, external.target_port)
    return endpoint ? `${proto} → ${endpoint}` : proto
  }
  const mode = step.transport_mode || 'singbox'
  const rootInboundID = rootInbound?.id || 0
  const port = resolveStepTargetPort(step, rootInboundID, inboundByID, externalByID, portAllocations)
  if (mode === 'port_forward') {
    const net = rootInbound ? transparentForwardNetworkLabel(rootInbound) : 'TCP'
    return port > 0 ? `L4 ${net} → :${port}` : `L4 ${net} · 待分配`
  }
  if (mode === 'tunnel') {
    const cfg = parseStepConfig(step.config_json)
    const tunnelType = String(cfg.type || 'ssh').trim().toLowerCase()
    if (tunnelType === 'wireguard' || tunnelType === 'wg') return port > 0 ? `WireGuard → :${port}` : 'WireGuard 组网'
    return port > 0 ? `SSH → :${port}` : 'SSH 隧道'
  }
  if (step.inbound_id) {
    const targetInbound = inboundByID.get(step.inbound_id)
    if (targetInbound) {
      return `${protocolLabelFn(targetInbound.protocol)} → :${targetInbound.port}`
    }
  }
  const cfg = parseStepConfig(step.config_json)
  const protocol = String(cfg.chain_protocol || 'oproto').trim().toLowerCase()
  const shortLabel = protocol === 'oproto'
    ? 'OProto'
    : protocol === 'vless'
      ? 'VLESS Reality'
      : protocol === 'mieru'
        ? 'Mieru TCP'
        : protocol === 'socks'
          ? 'SOCKS5H'
          : 'SS 2022'
  return port > 0 ? `${shortLabel} → :${port}` : shortLabel
}
