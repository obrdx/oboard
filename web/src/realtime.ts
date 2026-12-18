import { useEffect, useRef, useState } from 'react'

export type RealtimeStatus = 'connecting' | 'open' | 'fallback'

export type ServerTelemetrySnapshot = {
  id: number
  status?: string
  public_ipv4?: string
  public_ipv6?: string
  interface_ipv6?: string
  detected_region_code?: string
  os?: string
  distro_id?: string
  distro_version?: string
  distro_name?: string
  libc?: string
  service_manager?: string
  package_manager?: string
  arch?: string
  kernel?: string
  cpu?: string
  cpu_cores?: number
  host_booted_at?: string
  memory_bytes?: number
  agent_version?: string
  agent_build?: string
  sing_box_version?: string
  tcp_fastopen_state?: string
  tcp_fastopen_value?: number
  cpu_usage_percent?: number
  memory_used_bytes?: number
  memory_total_bytes?: number
  swap_used_bytes?: number
  swap_total_bytes?: number
  agent_memory_bytes?: number
  disk_bytes?: number
  disk_total_bytes?: number
  tcp_connection_count?: number
  udp_connection_count?: number
  process_count?: number
  network_upload_bps?: number
  network_download_bps?: number
  traffic_upload_bytes?: number
  traffic_download_bytes?: number
  proxy_traffic_upload_bytes?: number
  proxy_traffic_download_bytes?: number
  proxy_upload_bps?: number
  proxy_download_bps?: number
  connectivity_status?: string
  connectivity_latency_ms?: number
  connectivity_checked_at?: string
  connectivity_error?: string
  telemetry_updated_at?: string
  last_seen_at?: string
}

export type ServerTelemetryPatch = {
  server_id: number
  fields: Record<string, any>
}

const SERVER_TELEMETRY_KEYS: readonly (keyof ServerTelemetrySnapshot)[] = [
  'status',
  'public_ipv4',
  'public_ipv6',
  'interface_ipv6',
  'detected_region_code',
  'os',
  'distro_id',
  'distro_version',
  'distro_name',
  'libc',
  'service_manager',
  'package_manager',
  'arch',
  'kernel',
  'cpu',
  'cpu_cores',
  'host_booted_at',
  'memory_bytes',
  'agent_version',
  'agent_build',
  'sing_box_version',
  'tcp_fastopen_state',
  'tcp_fastopen_value',
  'cpu_usage_percent',
  'memory_used_bytes',
  'memory_total_bytes',
  'swap_used_bytes',
  'swap_total_bytes',
  'agent_memory_bytes',
  'disk_bytes',
  'disk_total_bytes',
  'tcp_connection_count',
  'udp_connection_count',
  'process_count',
  'network_upload_bps',
  'network_download_bps',
  'traffic_upload_bytes',
  'traffic_download_bytes',
  'proxy_traffic_upload_bytes',
  'proxy_traffic_download_bytes',
  'proxy_upload_bps',
  'proxy_download_bps',
  'connectivity_status',
  'connectivity_latency_ms',
  'connectivity_checked_at',
  'connectivity_error',
  'telemetry_updated_at',
  'last_seen_at',
]

// Fields pushed only by explicit server_patch WebSocket events (never copied
// from page-data server snapshots into latestTelemetryRef).
const SERVER_PATCH_EXTRA_KEYS = [
  'agent_health',
  'expires_at',
  'last_auto_renewed_at',
  'traffic_period_start',
  'traffic_period_end',
] as const

function pickAllowedFields(source: Record<string, any> | null | undefined, keys: readonly string[]) {
  const picked: Record<string, any> = {}
  if (!source || typeof source !== 'object') return picked
  for (const key of keys) {
    if (Object.prototype.hasOwnProperty.call(source, key) && source[key] !== undefined) {
      picked[key] = source[key]
    }
  }
  return picked
}

export function pickServerTelemetrySnapshot(source: Record<string, any>): ServerTelemetrySnapshot | null {
  const id = Number(source?.id)
  if (!Number.isFinite(id) || id <= 0) return null
  return { id, ...pickAllowedFields(source, SERVER_TELEMETRY_KEYS) }
}

export function extractServerTelemetrySnapshots(servers: Array<Record<string, any>> | null | undefined): ServerTelemetrySnapshot[] {
  if (!Array.isArray(servers) || !servers.length) return []
  const out: ServerTelemetrySnapshot[] = []
  for (const server of servers) {
    const snapshot = pickServerTelemetrySnapshot(server)
    if (snapshot) out.push(snapshot)
  }
  return out
}

export function applyServerTelemetryPatches(
  current: ServerTelemetrySnapshot[],
  patches: ServerTelemetryPatch[],
): { nextTelemetry: ServerTelemetrySnapshot[]; updates: Array<Record<string, any>> } {
  const known = new Map<number, ServerTelemetrySnapshot>()
  for (const snapshot of current) {
    const clean = pickServerTelemetrySnapshot(snapshot)
    if (clean) known.set(clean.id, clean)
  }
  const updates: Array<Record<string, any>> = []
  for (const patch of patches) {
    const serverID = Number(patch?.server_id)
    if (!Number.isFinite(serverID) || serverID <= 0) continue
    const telemetryFields = pickAllowedFields(patch.fields, SERVER_TELEMETRY_KEYS)
    const extraFields = pickAllowedFields(patch.fields, SERVER_PATCH_EXTRA_KEYS)
    const nextSnapshot: ServerTelemetrySnapshot = { ...(known.get(serverID) || { id: serverID }), ...telemetryFields, id: serverID }
    known.set(serverID, nextSnapshot)
    if (Object.keys(telemetryFields).length || Object.keys(extraFields).length) {
      updates.push({ id: serverID, ...telemetryFields, ...extraFields })
    }
  }
  return { nextTelemetry: Array.from(known.values()), updates }
}

export function mergeServerTelemetryData<T extends Record<string, any>>(
  current: T,
  snapshots: Array<Record<string, any>>,
  options?: { allowPatchExtras?: boolean },
): T {
  if (!Array.isArray(current?.servers) || !snapshots.length) return current
  const keys: readonly string[] = options?.allowPatchExtras
    ? [...SERVER_TELEMETRY_KEYS, ...SERVER_PATCH_EXTRA_KEYS]
    : SERVER_TELEMETRY_KEYS
  const updates = new Map<number, Record<string, any>>()
  for (const snapshot of snapshots) {
    const id = Number(snapshot?.id)
    if (!Number.isFinite(id) || id <= 0) continue
    const fields = pickAllowedFields(snapshot, keys)
    if (Object.keys(fields).length) updates.set(id, fields)
  }
  if (!updates.size) return current
  let changed = false
  const servers = current.servers.map((server: Record<string, any>) => {
    const fields = updates.get(Number(server?.id))
    if (!fields) return server
    changed = true
    return { ...server, ...fields }
  })
  return changed ? { ...current, servers } : current
}

export type RealtimeEvent = {
  type: 'ready' | 'invalidate' | 'resync_required' | 'server_snapshot' | 'server_patch'
  protocol?: number
  sequence: number
  resources?: string[]
  server_snapshots?: ServerTelemetrySnapshot[]
  server_patches?: ServerTelemetryPatch[]
  reconnected?: boolean
}

export type PollRequest = (path: string, init?: RequestInit) => Promise<RealtimeEvent>

export const realtimeHandshakeTimeoutMS = 4_000

export function usePollingEvents(enabled: boolean, request: PollRequest, onEvent: (event: RealtimeEvent) => void): RealtimeStatus {
  const [status, setStatus] = useState<RealtimeStatus>(enabled ? 'connecting' : 'fallback')
  const callbackRef = useRef(onEvent)
  const enabledRef = useRef(enabled)
  const enabling = enabled && !enabledRef.current
  callbackRef.current = onEvent

  useEffect(() => {
    if (!enabled) {
      setStatus('fallback')
      return
    }

    let disposed = false
    let sequence = 0
    let attempt = 0
    let retryTimer: number | undefined
    let controller: AbortController | null = null
    let failed = false
    const isPageVisible = () => document.visibilityState === 'visible'

    const poll = async () => {
      if (disposed || controller || !isPageVisible() || !navigator.onLine) return
      controller = new AbortController()
      try {
        const event = await request(`/poll-events?since=${sequence}`, { signal: controller.signal })
        if (disposed) return
        const reconnected = failed
        failed = false
        attempt = 0
        sequence = Number(event.sequence || 0)
        setStatus('open')
        if (event.type !== 'ready' || reconnected) callbackRef.current({ ...event, reconnected })
      } catch (error: any) {
        if (disposed || error?.name === 'AbortError') return
        failed = true
        setStatus('fallback')
        const base = Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5))
        const delay = Math.round(base * (0.8 + Math.random() * 0.4))
        attempt++
        retryTimer = window.setTimeout(() => {
          retryTimer = undefined
          void poll()
        }, delay)
      } finally {
        controller = null
        if (!disposed && retryTimer === undefined && isPageVisible() && navigator.onLine) void poll()
      }
    }

    const reconnectNow = () => {
      if (disposed || controller || !isPageVisible()) return
      if (retryTimer !== undefined) window.clearTimeout(retryTimer)
      retryTimer = undefined
      attempt = 0
      void poll()
    }

    const handleVisibilityChange = () => {
      if (isPageVisible()) {
        if (retryTimer !== undefined) {
          window.clearTimeout(retryTimer)
          retryTimer = undefined
        }
        attempt = 0
        void poll()
        return
      }
      if (retryTimer !== undefined) {
        window.clearTimeout(retryTimer)
        retryTimer = undefined
      }
      controller?.abort()
    }

    window.addEventListener('online', reconnectNow)
    document.addEventListener('visibilitychange', handleVisibilityChange)
    void poll()
    return () => {
      disposed = true
      window.removeEventListener('online', reconnectNow)
      document.removeEventListener('visibilitychange', handleVisibilityChange)
      if (retryTimer !== undefined) window.clearTimeout(retryTimer)
      controller?.abort()
    }
  }, [enabled, request])

  useEffect(() => {
    enabledRef.current = enabled
  }, [enabled])

  if (!enabled) return 'fallback'
  return enabling ? 'connecting' : status
}

export function useServerTelemetry(enabled: boolean, url: string, onEvent: (event: RealtimeEvent) => void): RealtimeStatus {
  const [status, setStatus] = useState<RealtimeStatus>(enabled ? 'connecting' : 'fallback')
  const callbackRef = useRef(onEvent)
  const enabledRef = useRef(enabled)
  const enabling = enabled && !enabledRef.current
  callbackRef.current = onEvent

  useEffect(() => {
    if (!enabled) {
      setStatus('fallback')
      return
    }

    let disposed = false
    let socket: WebSocket | null = null
    let reconnectTimer: number | undefined
    let handshakeTimer: number | undefined
    let attempt = 0
    let connectionFailed = false
    let openedOnce = false
    let lastSequence = 0
    const isPageVisible = () => document.visibilityState === 'visible'

    const clearHandshakeTimer = () => {
      if (handshakeTimer === undefined) return
      window.clearTimeout(handshakeTimer)
      handshakeTimer = undefined
    }

    const scheduleReconnect = () => {
      if (disposed || reconnectTimer !== undefined || !isPageVisible()) return
      connectionFailed = true
      setStatus('fallback')
      const base = Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5))
      const delay = Math.round(base * (0.8 + Math.random() * 0.4))
      attempt++
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined
        connect()
      }, delay)
    }

    const connect = () => {
      if (disposed || socket || !isPageVisible()) return
      if (!connectionFailed && !openedOnce) setStatus('connecting')
      let next: WebSocket
      try {
        next = new WebSocket(url)
      } catch {
        scheduleReconnect()
        return
      }
      socket = next
      let ready = false
      handshakeTimer = window.setTimeout(() => {
        if (disposed || socket !== next || ready) return
        connectionFailed = true
        setStatus('fallback')
        next.close(1000, 'telemetry handshake timeout')
      }, realtimeHandshakeTimeoutMS)
      next.onmessage = message => {
        let event: RealtimeEvent
        try {
          event = JSON.parse(String(message.data)) as RealtimeEvent
        } catch {
          next.close(1002, 'invalid event')
          return
        }
        if (event.type === 'ready') {
          if (event.protocol !== 2) {
            next.close(1002, 'unsupported protocol')
            return
          }
          ready = true
          clearHandshakeTimer()
          const reconnected = connectionFailed || openedOnce
          attempt = 0
          openedOnce = true
          lastSequence = Number(event.sequence || 0)
          setStatus('open')
          callbackRef.current({ ...event, reconnected })
          return
        }
        if (!ready || (event.type !== 'server_snapshot' && event.type !== 'server_patch')) {
          next.close(1002, ready ? 'telemetry event required' : 'ready event required')
          return
        }
        if (event.type === 'server_patch' && Number(event.sequence) !== lastSequence + 1) {
          connectionFailed = true
          callbackRef.current({ type: 'resync_required', sequence: Number(event.sequence || 0) })
          next.close(1000, 'telemetry sequence gap')
          return
        }
        lastSequence = Number(event.sequence || lastSequence)
        callbackRef.current(event)
      }
      next.onerror = () => next.close()
      next.onclose = () => {
        clearHandshakeTimer()
        if (socket === next) socket = null
        if (isPageVisible()) scheduleReconnect()
      }
    }

    const reconnectNow = () => {
      if (disposed || socket || !isPageVisible() || !navigator.onLine) return
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer)
      reconnectTimer = undefined
      attempt = 0
      connect()
    }

    const handleVisibilityChange = () => {
      if (isPageVisible()) {
        if (reconnectTimer !== undefined) {
          window.clearTimeout(reconnectTimer)
          reconnectTimer = undefined
        }
        attempt = 0
        connect()
        return
      }
      if (reconnectTimer !== undefined) {
        window.clearTimeout(reconnectTimer)
        reconnectTimer = undefined
      }
      clearHandshakeTimer()
      if (socket) {
        const closing = socket
        socket.onerror = null
        socket.onmessage = null
        socket.onclose = null
        socket = null
        closing.close(1000, 'sleep')
      }
    }

    window.addEventListener('online', reconnectNow)
    document.addEventListener('visibilitychange', handleVisibilityChange)
    connect()
    return () => {
      disposed = true
      window.removeEventListener('online', reconnectNow)
      document.removeEventListener('visibilitychange', handleVisibilityChange)
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer)
      clearHandshakeTimer()
      if (socket) {
        socket.onerror = null
        socket.onmessage = null
        socket.onclose = null
        socket.close(1000, 'session closed')
      }
    }
  }, [enabled, url])

  useEffect(() => {
    enabledRef.current = enabled
  }, [enabled])

  if (!enabled) return 'fallback'
  return enabling ? 'connecting' : status
}
