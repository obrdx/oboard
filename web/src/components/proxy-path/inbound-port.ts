import type { Inbound, Protocol, Server } from './types'

export const DEFAULT_PUBLIC_PORT_START = 10000
export const DEFAULT_PUBLIC_PORT_END = 20000
const MIN_PORT = 1
const MAX_PORT = 65535

export type InboundPortSelectionMode = 'auto' | 'random' | 'manual'
export type InboundPortDisplayMode = InboundPortSelectionMode | 'existing'

export type ServerPublicPortPool = {
  start: number
  end: number
  configured: boolean
}

export type InboundPortData = {
  inbounds?: Array<Pick<Inbound, 'id' | 'server_id' | 'port' | 'protocol' | 'config_json'>>
  port_allocations?: Array<{ server_id: number; pool?: string; port: number }>
  port_forwards?: Array<{ source_server_id: number; listen_ip?: string; listen_port: number }>
  tunnels?: Array<{ source_server_id: number; target_server_id?: number; type?: string; listen_port?: number; target_port?: number }>
}

export type RandomInboundPortOptions = {
  fallbackPort?: number
  excludeInboundID?: number
  avoidPort?: number
  random?: () => number
}

function isValidPort(port: number): boolean {
  return Number.isInteger(port) && port >= MIN_PORT && port <= MAX_PORT
}

function isLoopbackListenIP(ip?: string): boolean {
  const normalized = String(ip || '').trim().toLowerCase()
  return normalized === '127.0.0.1' || normalized === '::1' || normalized === 'localhost'
}

function addMieruExtraPorts(configJSON: string | undefined, used: Set<number>) {
  if (!configJSON) return
  let parsed: any
  try {
    parsed = JSON.parse(configJSON)
  } catch {
    return
  }
  const raw = parsed?.listen_ports
  const entries = Array.isArray(raw)
    ? raw.map(item => String(item || '').trim())
    : typeof raw === 'string'
      ? raw.split(',').map(item => item.trim())
      : []
  for (const entry of entries) {
    if (!entry) continue
    const rangeMatch = /^(\d+)\s*-\s*(\d+)$/.exec(entry)
    if (rangeMatch) {
      const start = Number(rangeMatch[1])
      const end = Number(rangeMatch[2])
      if (isValidPort(start) && isValidPort(end) && start <= end) {
        for (let port = start; port <= end; port++) used.add(port)
      }
      continue
    }
    const single = Number(entry)
    if (isValidPort(single)) used.add(single)
  }
}

export function serverPublicPortPool(server?: Pick<Server, 'port_range_start' | 'port_range_end'>): ServerPublicPortPool {
  const start = Number(server?.port_range_start || 0)
  const end = Number(server?.port_range_end || 0)
  if (isValidPort(start) && isValidPort(end) && end >= start) {
    return { start, end, configured: true }
  }
  return { start: DEFAULT_PUBLIC_PORT_START, end: DEFAULT_PUBLIC_PORT_END, configured: false }
}

export function collectUsedServerPublicPorts(
  data: InboundPortData | null | undefined,
  serverID: number,
  excludeInboundID = 0,
): Set<number> {
  const used = new Set<number>()
  if (!data || !serverID) return used

  for (const inbound of data.inbounds || []) {
    if (inbound.server_id !== serverID || inbound.id === excludeInboundID) continue
    const port = Number(inbound.port)
    if (isValidPort(port)) used.add(port)
    if (inbound.protocol === 'mieru') addMieruExtraPorts(inbound.config_json, used)
  }

  for (const allocation of data.port_allocations || []) {
    if (allocation.server_id !== serverID || allocation.pool === 'internal') continue
    const port = Number(allocation.port)
    if (isValidPort(port)) used.add(port)
  }

  for (const forward of data.port_forwards || []) {
    if (forward.source_server_id !== serverID || isLoopbackListenIP(forward.listen_ip)) continue
    const port = Number(forward.listen_port)
    if (isValidPort(port)) used.add(port)
  }

  for (const tunnel of data.tunnels || []) {
    if (tunnel.source_server_id === serverID && tunnel.type !== 'ssh') {
      const listenPort = Number(tunnel.listen_port || 0)
      if (isValidPort(listenPort)) used.add(listenPort)
    }
    if (tunnel.type === 'wireguard' && tunnel.target_server_id === serverID) {
      const targetPort = Number(tunnel.target_port || 0)
      if (isValidPort(targetPort)) used.add(targetPort)
    }
  }

  return used
}

export function nextAvailableInboundPort(
  data: InboundPortData | null | undefined,
  server: Pick<Server, 'id' | 'port_range_start' | 'port_range_end'> | undefined,
  fallbackPort = 443,
  excludeInboundID = 0,
): number {
  const safeFallback = isValidPort(fallbackPort) ? fallbackPort : DEFAULT_PUBLIC_PORT_START
  if (!server) return safeFallback
  const pool = serverPublicPortPool(server)
  const used = collectUsedServerPublicPorts(data, server.id, excludeInboundID)

  for (let port = pool.start; port <= pool.end; port++) {
    if (!used.has(port)) return port
  }
  if (!used.has(safeFallback)) return safeFallback
  for (let port = DEFAULT_PUBLIC_PORT_START; port <= MAX_PORT; port++) {
    if (!used.has(port)) return port
  }
  for (let port = MIN_PORT; port < DEFAULT_PUBLIC_PORT_START; port++) {
    if (!used.has(port)) return port
  }
  return safeFallback
}

function pickRandomUnusedPortInRange(
  start: number,
  end: number,
  used: Set<number>,
  avoidPort: number,
  random: () => number,
): number {
  const available: number[] = []
  for (let port = start; port <= end; port++) {
    if (!used.has(port)) available.push(port)
  }
  if (!available.length) return 0
  const candidates = available.length > 1 && isValidPort(avoidPort)
    ? available.filter(port => port !== avoidPort)
    : available
  const raw = Number(random())
  const normalized = Number.isFinite(raw) ? Math.min(Math.max(raw, 0), 0.999999999999) : 0
  const index = Math.floor(normalized * candidates.length)
  return candidates[index] ?? candidates[0]
}

export function randomAvailableInboundPort(
  data: InboundPortData | null | undefined,
  server: Pick<Server, 'id' | 'port_range_start' | 'port_range_end'> | undefined,
  options: RandomInboundPortOptions = {},
): number {
  const fallbackPort = isValidPort(Number(options.fallbackPort)) ? Number(options.fallbackPort) : 443
  const excludeInboundID = Number(options.excludeInboundID || 0)
  const avoidPort = Number(options.avoidPort || 0)
  const random = options.random ?? Math.random

  if (!server) {
    return pickRandomUnusedPortInRange(DEFAULT_PUBLIC_PORT_START, DEFAULT_PUBLIC_PORT_END, new Set(), avoidPort, random) || fallbackPort
  }

  const pool = serverPublicPortPool(server)
  const used = collectUsedServerPublicPorts(data, server.id, excludeInboundID)

  const fromPool = pickRandomUnusedPortInRange(pool.start, pool.end, used, avoidPort, random)
  if (fromPool) return fromPool

  const fromHighRange = pickRandomUnusedPortInRange(DEFAULT_PUBLIC_PORT_START, MAX_PORT, used, avoidPort, random)
  if (fromHighRange) return fromHighRange

  const fromLowRange = pickRandomUnusedPortInRange(MIN_PORT, DEFAULT_PUBLIC_PORT_START - 1, used, avoidPort, random)
  if (fromLowRange) return fromLowRange

  return nextAvailableInboundPort(data, server, fallbackPort, excludeInboundID)
}

export function inboundPortHint({
  portMode,
  server,
  port,
  protocol,
}: {
  portMode: InboundPortDisplayMode
  server?: Pick<Server, 'port_range_start' | 'port_range_end'>
  port: number
  protocol: Protocol
}): string {
  const pool = server ? serverPublicPortPool(server) : null
  const poolLabel = pool ? `${pool.start}–${pool.end}` : ''
  const inPool = Boolean(pool && port >= pool.start && port <= pool.end)

  let base: string
  if (portMode === 'manual') {
    base = '已手动指定。'
  } else if (portMode === 'existing') {
    base = '当前监听端口。'
  } else if (portMode === 'random') {
    base = pool
      ? inPool
        ? `已从服务器端口池（${poolLabel}）随机选择空闲端口。`
        : `服务器端口池（${poolLabel}）已满，已随机选择其他空闲端口。`
      : '已随机选择空闲端口。'
  } else {
    base = pool
      ? inPool
        ? `已按服务器端口池（${poolLabel}）顺序选择空闲端口。`
        : `服务器端口池（${poolLabel}）已满，已选择其他空闲端口。`
      : '已按端口池顺序选择空闲端口。'
  }

  return `${base}${protocol === 'mieru' ? '这是 Mieru 主端口，额外端口在协议参数里填写。' : ''}`
}
