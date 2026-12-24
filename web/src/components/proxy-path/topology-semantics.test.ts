import { describe, expect, it } from 'vitest'
import {
  buildRootServerRoleModel,
  resolveEntryTopologySemantics,
  resolveRootServerRoleForFocus,
  resolveStepEdgeLabel,
  resolveStepNodeRole,
  type TopologyPortAllocation,
} from './topology-semantics'
import type { ExternalOutbound, Inbound, ProxyPath, ProxyPathStep, Server } from './types'

const server = (id: number, name: string, publicIPv4: string): Server => ({
  id,
  name,
  entry_address: '',
  public_ipv4: publicIPv4,
  public_ipv6: '',
  interface_ipv6: '',
  region_code: 'HK',
  detected_region_code: 'HK',
  region_mode: 'manual',
  entry_ip_mode: 'auto',
  listen_ip: '0.0.0.0',
  listen_mode: 'auto',
  ip_stack: 'auto',
  udp_inbound_mode: 'allow',
  status: 'online',
} as Server)

const inbound = (patch: Partial<Inbound> & Pick<Inbound, 'id' | 'server_id' | 'name' | 'protocol' | 'port'>): Inbound => ({
  listen_ip: '0.0.0.0',
  advertise_port: 0,
  entry_ip_mode: 'auto',
  external_ip: '',
  dns_sync_enabled: false,
  dns_domain: '',
  dns_proxy_enabled: false,
  dns_record_types: 'auto',
  dns_sync_status: '',
  dns_sync_error: '',
  tls: false,
  config_json: '{}',
  enabled: true,
  ...patch,
})

const path = (id: number, inboundID: number, name: string): ProxyPath => ({
  id,
  kind: 'chain',
  name,
  name_mode: 'auto',
  name_template: [],
  inbound_id: inboundID,
  exit_region_mode: 'auto',
  exit_region_code: '',
  enabled: true,
})

const protocolLabel = (protocol: string) => ({
  snell: 'Snell',
  vless: 'VLESS',
  hy2: 'Hysteria2',
  shadowsocks: 'Shadowsocks',
  socks: 'SOCKS5',
}[protocol] || protocol.toUpperCase())

describe('topology-semantics', () => {
  const yt = server(1, 'YT CNIX', '198.51.100.10')
  const yh = server(2, 'YH', '198.51.100.20')
  const telia = server(3, 'Telia', '198.51.100.30')
  const serverByID = new Map<number, Server>([[1, yt], [2, yh], [3, telia]])

  const snellInbound = inbound({
    id: 100,
    server_id: 1,
    name: 'Snell Telia',
    protocol: 'snell',
    port: 10054,
    advertise_port: 11003,
    entry_ip_mode: 'custom',
    external_ip: '8.163.115.216',
  })
  const vlessInbound = inbound({
    id: 200,
    server_id: 1,
    name: 'YT VLESS',
    protocol: 'vless',
    port: 443,
  })
  const inboundByID = new Map<number, Inbound>([[100, snellInbound], [200, vlessInbound]])

  const fxxkClient: ExternalOutbound = {
    id: 50,
    name: 'Telia FxxkClient',
    protocol: 'socks',
    scope: 'global',
    target_address: '127.0.0.1',
    target_port: 1080,
    config_json: '{}',
    region_mode: 'auto',
    region_code: '',
    expose_to_users: false,
    enabled: true,
  }
  const externalByID = new Map<number, ExternalOutbound>([[50, fxxkClient]])

  const teliaPath = path(10, 100, 'SDWAN → Telia')
  const localPaths = [1, 2, 3, 4, 5, 6].map(n => path(20 + n, 200, `YT Local ${n}`))

  const teliaSteps: ProxyPathStep[] = [
    { id: 1001, path_id: 10, position: 1, node_type: 'server_inbound', transport_mode: 'port_forward', processing_role: false, server_id: 2, config_json: '{}' },
    { id: 1002, path_id: 10, position: 2, node_type: 'server_inbound', transport_mode: 'port_forward', processing_role: true, server_id: 3, config_json: '{}' },
    { id: 1003, path_id: 10, position: 3, node_type: 'imported', transport_mode: 'singbox', processing_role: false, external_outbound_id: 50, config_json: '{}' },
  ]
  const localStep: ProxyPathStep = {
    id: 2001,
    path_id: 21,
    position: 1,
    node_type: 'server_inbound',
    transport_mode: 'singbox',
    processing_role: false,
    server_id: 2,
    config_json: '{"chain_protocol":"oproto"}',
  }

  const stepsByPath = new Map<number, ProxyPathStep[]>([
    [10, teliaSteps],
    ...localPaths.map(item => [item.id, item.id === 21 ? [localStep] : []] as [number, ProxyPathStep[]]),
  ])

  const portAllocations: TopologyPortAllocation[] = [
    { kind: 'internal_inbound', scope_key: 'inbound:100:1', server_id: 2, port: 52101, state: 'active' },
    { kind: 'internal_inbound', scope_key: 'inbound:100:2', server_id: 3, port: 12061, state: 'active' },
    { kind: 'chain_service', scope_key: 'oproto:v1', server_id: 2, port: 31002, state: 'active' },
  ]

  it('separates client access, inbound owner, and remote protocol termination for transparent chains', () => {
    const semantics = resolveEntryTopologySemantics({
      entry: snellInbound,
      clientHost: '8.163.115.216',
      clientPort: 11003,
      protocolLabel: 'Snell',
      serverByID,
      inboundByID,
      externalByID,
      pathsForEntry: [teliaPath],
      stepsByPath,
      portAllocations,
    })

    expect(semantics.clientEndpoint).toBe('8.163.115.216:11003')
    expect(semantics.hasExternalForward).toBe(true)
    expect(semantics.ownerEndpoint).toBe('YT CNIX:10054')
    expect(semantics.isRemoteTermination).toBe(true)
    expect(semantics.terminationEndpoint).toBe('Telia:12061')
    expect(semantics.serverHandleLabel).toBe('L4 :10054')
    expect(semantics.belongsEdgeKind).toBe('port_forward')
    expect(semantics.belongsEdgeLabel).toBe('外部转发 → :10054')
  })

  it('keeps local termination concise and labels root handle with the client protocol', () => {
    const semantics = resolveEntryTopologySemantics({
      entry: vlessInbound,
      clientHost: '198.51.100.10',
      clientPort: 443,
      protocolLabel: 'VLESS',
      serverByID,
      inboundByID,
      externalByID,
      pathsForEntry: localPaths,
      stepsByPath,
      portAllocations,
    })

    expect(semantics.clientEndpoint).toBe('198.51.100.10:443')
    expect(semantics.hasExternalForward).toBe(false)
    expect(semantics.isRemoteTermination).toBe(false)
    expect(semantics.terminationEndpoint).toBe('YT CNIX:443')
    expect(semantics.serverHandleLabel).toBe('VLESS:443')
    expect(semantics.belongsEdgeKind).toBe('direct')
  })

  it('assigns exact step roles to transparent relays, protocol processors, and chain hops', () => {
    const yhRole = resolveStepNodeRole(teliaSteps[0], snellInbound, protocolLabel)
    const teliaRole = resolveStepNodeRole(teliaSteps[1], snellInbound, protocolLabel)
    const chainRole = resolveStepNodeRole(localStep, vlessInbound, protocolLabel)

    expect(yhRole).toMatchObject({ kind: 'transparent_relay', label: 'L4 透明中继', detail: '不解密', tone: 'transparent' })
    expect(teliaRole).toMatchObject({ kind: 'protocol_processor', label: '协议处理 · Snell 解密', detail: '认证 / 路由', tone: 'processing' })
    expect(chainRole).toMatchObject({ kind: 'chain_relay', label: 'L7 链式代理', tone: 'relay' })
  })

  it('computes root server role per path and switches cleanly between overview and focused paths', () => {
    const model = buildRootServerRoleModel({
      rootServerID: 1,
      entries: [snellInbound, vlessInbound],
      visiblePaths: [teliaPath, ...localPaths],
      stepsByPath,
      inboundByID,
      protocolLabelFn: protocolLabel,
    })

    const overview = resolveRootServerRoleForFocus(model, undefined)
    expect(overview).toMatchObject({
      kind: 'mixed',
      processingCount: 6,
      transparentCount: 1,
      label: '协议处理 ×6 · L4 透明 ×1',
    })

    const onTeliaPath = resolveRootServerRoleForFocus(model, { kind: 'paths', pathIDs: [10] })
    expect(onTeliaPath).toMatchObject({
      kind: 'transparent_relay',
      label: 'L4 透明中继',
      detail: '不解密',
      scoped: true,
    })

    const onLocalPath = resolveRootServerRoleForFocus(model, { kind: 'paths', pathIDs: [21] })
    expect(onLocalPath).toMatchObject({
      kind: 'protocol_processor',
      label: '协议处理 · VLESS 解密',
      scoped: true,
    })
  })

  it('formats active edge labels with actual transport protocol and target port', () => {
    const common = {
      inboundByID,
      externalByID,
      portAllocations,
      protocolLabelFn: protocolLabel,
      externalProtocolLabelFn: (ext: ExternalOutbound) => ext.protocol.toUpperCase(),
    }

    expect(resolveStepEdgeLabel({ ...common, step: teliaSteps[0], rootInbound: snellInbound })).toBe('L4 TCP → :52101')
    expect(resolveStepEdgeLabel({ ...common, step: teliaSteps[1], rootInbound: snellInbound })).toBe('L4 TCP → :12061')
    expect(resolveStepEdgeLabel({ ...common, step: teliaSteps[2], rootInbound: snellInbound })).toBe('SOCKS → 127.0.0.1:1080')
    expect(resolveStepEdgeLabel({ ...common, step: localStep, rootInbound: vlessInbound })).toBe('OProto → :31002')
  })
})
