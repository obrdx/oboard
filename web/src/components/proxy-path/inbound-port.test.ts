import { describe, expect, it } from 'vitest'

import {
  DEFAULT_PUBLIC_PORT_END,
  DEFAULT_PUBLIC_PORT_START,
  collectUsedServerPublicPorts,
  inboundPortHint,
  nextAvailableInboundPort,
  randomAvailableInboundPort,
  serverPublicPortPool,
} from './inbound-port'

describe('inbound port selection', () => {
  it('picks sequentially from the start of a wide port pool instead of jumping to preset ports', () => {
    const wideServer = { id: 1, port_range_start: 400, port_range_end: 50000 }
    expect(nextAvailableInboundPort({ inbounds: [], port_allocations: [] }, wideServer, 443)).toBe(400)
    expect(nextAvailableInboundPort({ inbounds: [], port_allocations: [] }, wideServer, 8388)).toBe(400)
    expect(nextAvailableInboundPort({ inbounds: [], port_allocations: [] }, wideServer, 25250)).toBe(400)

    const defaultRangeServer = { id: 2, port_range_start: 10000, port_range_end: 20000 }
    expect(nextAvailableInboundPort({ inbounds: [], port_allocations: [] }, defaultRangeServer, 443)).toBe(10000)
  })

  it('skips used ports sequentially and fills gaps in order', () => {
    const server = { id: 1, port_range_start: 10000, port_range_end: 10010 }
    const data = {
      inbounds: [
        { id: 10, server_id: 1, port: 10000, protocol: 'vless' as const, config_json: '{}' },
        { id: 11, server_id: 1, port: 10002, protocol: 'hy2' as const, config_json: '{}' },
        { id: 12, server_id: 2, port: 10001, protocol: 'vless' as const, config_json: '{}' },
      ],
      port_allocations: [
        { server_id: 1, pool: 'public', port: 10003 },
        { server_id: 1, pool: 'internal', port: 10001 },
      ],
    }

    expect(nextAvailableInboundPort(data, server, 443)).toBe(10001)

    const with10001Used = {
      ...data,
      inbounds: [...data.inbounds, { id: 13, server_id: 1, port: 10001, protocol: 'shadowsocks' as const, config_json: '{}' }],
    }
    expect(nextAvailableInboundPort(with10001Used, server, 443)).toBe(10004)
  })

  it('respects excludeInboundID, Mieru extra listen_ports, non-loopback forwards, and tunnels', () => {
    const server = { id: 1, port_range_start: 10000, port_range_end: 10010 }
    const data = {
      inbounds: [
        { id: 20, server_id: 1, port: 10000, protocol: 'mieru' as const, config_json: JSON.stringify({ listen_ports: ['10001-10002', '10003'] }) },
      ],
      port_forwards: [
        { source_server_id: 1, listen_ip: '0.0.0.0', listen_port: 10004 },
        { source_server_id: 1, listen_ip: '127.0.0.1', listen_port: 10005 },
      ],
      tunnels: [
        { source_server_id: 1, target_server_id: 2, type: 'wireguard', listen_port: 10006, target_port: 10007 },
        { source_server_id: 2, target_server_id: 1, type: 'wireguard', listen_port: 10008, target_port: 10009 },
        { source_server_id: 1, target_server_id: 2, type: 'ssh', listen_port: 10005 },
      ],
    }

    const used = collectUsedServerPublicPorts(data, 1)
    expect(Array.from(used).sort((a, b) => a - b)).toEqual([10000, 10001, 10002, 10003, 10004, 10006, 10009])
    expect(nextAvailableInboundPort(data, server, 443)).toBe(10005)
    expect(nextAvailableInboundPort(data, server, 443, 20)).toBe(10000)
  })

  it('falls back to product default pool when server range is unset, and outside pool when exhausted', () => {
    expect(serverPublicPortPool({ port_range_start: 0, port_range_end: 0 })).toEqual({
      start: DEFAULT_PUBLIC_PORT_START,
      end: DEFAULT_PUBLIC_PORT_END,
      configured: false,
    })

    const tinyServer = { id: 1, port_range_start: 10000, port_range_end: 10001 }
    const data = {
      inbounds: [
        { id: 1, server_id: 1, port: 10000, protocol: 'vless' as const, config_json: '{}' },
        { id: 2, server_id: 1, port: 10001, protocol: 'vless' as const, config_json: '{}' },
      ],
    }
    expect(nextAvailableInboundPort(data, tinyServer, 443)).toBe(443)
  })

  it('picks a random unused port within the server pool and avoids repeating the current port', () => {
    const server = { id: 1, port_range_start: 10000, port_range_end: 10004 }
    const data = {
      inbounds: [
        { id: 1, server_id: 1, port: 10001, protocol: 'vless' as const, config_json: '{}' },
        { id: 2, server_id: 1, port: 10003, protocol: 'vless' as const, config_json: '{}' },
      ],
    }
    // Free ports are [10000, 10002, 10004]. Avoiding 10000 leaves [10002, 10004].
    expect(randomAvailableInboundPort(data, server, { avoidPort: 10000, random: () => 0 })).toBe(10002)
    expect(randomAvailableInboundPort(data, server, { avoidPort: 10000, random: () => 0.99 })).toBe(10004)
  })

  it('returns the only remaining free port in the pool even when it matches avoidPort', () => {
    const server = { id: 1, port_range_start: 10000, port_range_end: 10001 }
    const data = {
      inbounds: [{ id: 1, server_id: 1, port: 10000, protocol: 'vless' as const, config_json: '{}' }],
    }
    expect(randomAvailableInboundPort(data, server, { avoidPort: 10001, random: () => 0.5 })).toBe(10001)
  })

  it('formats accurate hints for sequential, random, manual, exhausted, and Mieru states', () => {
    const server = { port_range_start: 10000, port_range_end: 20000 }
    expect(inboundPortHint({ portMode: 'auto', server, port: 10000, protocol: 'vless' })).toBe('已按服务器端口池（10000–20000）顺序选择空闲端口。')
    expect(inboundPortHint({ portMode: 'random', server, port: 15234, protocol: 'vless' })).toBe('已从服务器端口池（10000–20000）随机选择空闲端口。')
    expect(inboundPortHint({ portMode: 'manual', server, port: 443, protocol: 'mieru' })).toBe('已手动指定。这是 Mieru 主端口，额外端口在协议参数里填写。')
    expect(inboundPortHint({ portMode: 'auto', server, port: 443, protocol: 'vless' })).toBe('服务器端口池（10000–20000）已满，已选择其他空闲端口。')
    expect(inboundPortHint({ portMode: 'existing', server, port: 443, protocol: 'vless' })).toBe('当前监听端口。')
  })
})
