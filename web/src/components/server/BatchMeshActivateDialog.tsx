import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Activity, ArrowLeftRight, ArrowUpCircle, CheckCircle2, Network, Search, X, XCircle } from 'lucide-react'
import { FormField } from '../ui/form-field'
import { MotionDialogPanel } from '../ui/motion'
import { RegionFlag, regionFlagEmoji, regionLabel, serverRegionCode } from '../ui/RegionFlag'
import { Select } from '../ui/select'
import type { Server } from '../proxy-path/types'
import {
  formatMeshMemoryMiB,
  meshActivationLabel,
  meshChannelLabel,
  meshFailureLabel,
  parseCFMeshPeerLatencyResult,
  unwrapInterconnectOperation,
  type CFMeshPeerLatencyResult,
  type InterconnectNetwork,
  type ServerMeshMember,
} from '../interconnect/types'
import { MeshLatencyLegCard } from '../interconnect/MeshLatencyLegCard'
import '../interconnect/interconnect.css'

type BatchItemResult = {
  server_id: number
  ok: boolean
  skipped?: boolean
  operation_id?: string
  failure_code?: string
  retryable?: boolean
  error?: string
}

type DialogTab = 'activate' | 'upgrade' | 'latency'
type StatusFilter = 'all' | 'eligible' | 'active' | 'pending_upgrade' | 'error' | 'offline'

function activationTone(state?: string): string {
  if (state === 'active') return 'ok'
  if (state === 'error') return 'danger'
  if (state === 'activating' || state === 'disable_pending' || state === 'removing') return 'warning'
  return ''
}

function normalizeBoolMap(raw: any): Record<number, boolean> | null {
  if (!raw || typeof raw !== 'object') return null
  const out: Record<number, boolean> = {}
  for (const [k, v] of Object.entries(raw)) {
    out[Number(k)] = Boolean(v)
  }
  return out
}

export function BatchMeshActivateDialog({
  servers,
  client,
  notify,
  canManage = true,
  onClose,
  onDone,
}: {
  servers: Server[]
  client: any
  notify: (message: string, tone?: any) => void
  canManage?: boolean
  onClose: () => void
  onDone?: () => void
}) {
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState<DialogTab>(canManage ? 'activate' : 'latency')
  const [networks, setNetworks] = useState<InterconnectNetwork[]>([])
  const [members, setMembers] = useState<Record<number, ServerMeshMember>>({})
  const [installerReadyByServer, setInstallerReadyByServer] = useState<Record<number, boolean> | null>(null)
  const [cfMeshReadyByServer, setCFMeshReadyByServer] = useState<Record<number, boolean> | null>(null)
  const [clientManageReadyByServer, setClientManageReadyByServer] = useState<Record<number, boolean> | null>(null)
  const [latencyReadyByServer, setLatencyReadyByServer] = useState<Record<number, boolean> | null>(null)
  const [installerSkippedStealth, setInstallerSkippedStealth] = useState<Record<number, boolean>>({})
  const [networkID, setNetworkID] = useState<number>(0)
  const [selected, setSelected] = useState<Record<number, boolean>>({})
  const [submitting, setSubmitting] = useState(false)
  const [results, setResults] = useState<BatchItemResult[] | null>(null)
  const [retryingIDs, setRetryingIDs] = useState<Record<number, boolean>>({})
  const [retryingFailedBatch, setRetryingFailedBatch] = useState(false)

  // Batch client upgrade & memory guard state
  const [upgradeSelected, setUpgradeSelected] = useState<Record<number, boolean>>({})
  const [upgradeChannel, setUpgradeChannel] = useState<'stable' | 'beta'>('beta')
  const [upgradeMemoryMode, setUpgradeMemoryMode] = useState<'keep' | 'set' | 'disable'>('set')
  const [upgradeMemoryLimitMB, setUpgradeMemoryLimitMB] = useState<number>(384)
  const [upgradeSubmitting, setUpgradeSubmitting] = useState(false)
  const [upgradeResults, setUpgradeResults] = useState<BatchItemResult[] | null>(null)

  // Search & filter state for server selection
  const [searchQuery, setSearchQuery] = useState('')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [regionFilter, setRegionFilter] = useState<string>('all')

  // Peer latency test state
  const [latencySourceID, setLatencySourceID] = useState<number>(0)
  const [latencyTargetID, setLatencyTargetID] = useState<number>(0)
  const [latencySamples, setLatencySamples] = useState<number>(4)
  const [latencyBidirectional, setLatencyBidirectional] = useState<boolean>(true)
  const [testingLatency, setTestingLatency] = useState<boolean>(false)
  const [latencyResult, setLatencyResult] = useState<CFMeshPeerLatencyResult | null>(null)
  const [latencyError, setLatencyError] = useState<string>('')

  const overviewSeqRef = useRef(0)
  const latencyReqSeqRef = useRef(0)

  const refreshOverview = useCallback(async (initial = false) => {
    const seq = ++overviewSeqRef.current
    if (initial) setLoading(true)
    try {
      const res = await client.requestV2('/interconnect/servers')
      if (seq !== overviewSeqRef.current) return
      const nets: InterconnectNetwork[] = Array.isArray(res?.networks) ? res.networks : []
      const memList: ServerMeshMember[] = Array.isArray(res?.members) ? res.members : []
      const map: Record<number, ServerMeshMember> = {}
      for (const m of memList) map[m.server_id] = m
      setNetworks(nets)
      setMembers(map)
      setInstallerReadyByServer(normalizeBoolMap(res?.server_installer_ready))
      setCFMeshReadyByServer(normalizeBoolMap(res?.server_cf_mesh_ready))
      setClientManageReadyByServer(normalizeBoolMap(res?.server_cf_mesh_client_manage_ready))
      setLatencyReadyByServer(normalizeBoolMap(res?.server_cf_mesh_latency_ready))
      setInstallerSkippedStealth(normalizeBoolMap(res?.server_installer_skipped_stealth) || {})
      setNetworkID(prev => (prev && nets.some(n => n.id === prev) ? prev : (nets[0]?.id || 0)))
    } catch (err: any) {
      if (seq === overviewSeqRef.current && initial) {
        notify(err?.message || '读取互联网络信息失败', 'error')
      }
    } finally {
      if (seq === overviewSeqRef.current && initial) setLoading(false)
    }
  }, [client, notify])

  useEffect(() => {
    void refreshOverview(true)
    return () => {
      overviewSeqRef.current += 1
      latencyReqSeqRef.current += 1
    }
  }, [refreshOverview])

  const isMemberInOtherNetwork = (serverID: number) => {
    const m = members[serverID]
    return Boolean(
      m &&
      networkID > 0 &&
      m.network_id > 0 &&
      m.network_id !== networkID &&
      m.activation_state !== 'inactive',
    )
  }

  const isActiveInCurrentNetwork = (serverID: number) => {
    const m = members[serverID]
    if (m?.activation_state !== 'active') return false
    if (networkID > 0 && m.network_id && m.network_id !== networkID) return false
    return true
  }

  const isInProgressState = (serverID: number) => {
    const st = members[serverID]?.activation_state
    return st === 'activating' || st === 'removing' || st === 'disable_pending'
  }

  const isInstallerPending = (serverID: number) =>
    installerReadyByServer !== null &&
    installerReadyByServer[serverID] !== true &&
    members[serverID]?.activation_state !== 'active'

  const isServerEligible = (serverID: number) =>
    !isActiveInCurrentNetwork(serverID) &&
    !isMemberInOtherNetwork(serverID) &&
    !isInProgressState(serverID) &&
    !isInstallerPending(serverID)

  const serverByID = useMemo(() => {
    const map: Record<number, Server> = {}
    for (const s of servers) map[s.id] = s
    return map
  }, [servers])

  const regionOptions = useMemo(() => {
    const counts = new Map<string, number>()
    let unknownCount = 0
    for (const s of servers) {
      const code = serverRegionCode(s)
      if (code) {
        counts.set(code, (counts.get(code) || 0) + 1)
      } else {
        unknownCount++
      }
    }
    const items = [...counts.entries()]
      .sort((a, b) => b[1] - a[1] || regionLabel(a[0]).localeCompare(regionLabel(b[0]), 'zh-CN'))
      .map(([code, count]) => ({ code, label: `${regionFlagEmoji(code)} ${regionLabel(code)}（${count}）` }))
    if (items.length > 0 && unknownCount > 0) {
      items.push({ code: '__unknown__', label: `未知地区（${unknownCount}）` })
    }
    return items
  }, [servers])

  useEffect(() => {
    if (regionFilter !== 'all' && !regionOptions.some(opt => opt.code === regionFilter)) {
      setRegionFilter('all')
    }
  }, [regionFilter, regionOptions])

  const statusCounts = useMemo(() => {
    let eligible = 0
    let activeCount = 0
    let pendingUpgrade = 0
    let errorCount = 0
    let offlineCount = 0
    for (const s of servers) {
      const m = members[s.id]
      if (isActiveInCurrentNetwork(s.id)) activeCount++
      if (isInstallerPending(s.id)) pendingUpgrade++
      if (isServerEligible(s.id)) eligible++
      if (m?.activation_state === 'error') errorCount++
      if (s.status !== 'online') offlineCount++
    }
    return {
      all: servers.length,
      eligible,
      active: activeCount,
      pending_upgrade: pendingUpgrade,
      error: errorCount,
      offline: offlineCount,
    }
  }, [servers, members, installerReadyByServer, networkID])

  const filteredServers = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return servers.filter(s => {
      const m = members[s.id]

      if (statusFilter === 'eligible' && !isServerEligible(s.id)) return false
      if (statusFilter === 'active' && !isActiveInCurrentNetwork(s.id)) return false
      if (statusFilter === 'pending_upgrade' && !isInstallerPending(s.id)) return false
      if (statusFilter === 'error' && m?.activation_state !== 'error') return false
      if (statusFilter === 'offline' && s.status === 'online') return false

      const code = serverRegionCode(s)
      if (regionFilter !== 'all') {
        if (regionFilter === '__unknown__') {
          if (code !== '') return false
        } else if (code !== regionFilter) {
          return false
        }
      }

      if (q) {
        const haystacks = [
          s.name,
          code,
          code ? regionLabel(code) : '',
          s.entry_address,
          s.public_ipv4,
          s.public_ipv6,
          m?.mesh_ip,
          m?.mesh_ipv6,
          m?.cf_node_name,
        ]
        if (!haystacks.some(v => v && v.toLowerCase().includes(q))) return false
      }
      return true
    })
  }, [servers, members, installerReadyByServer, networkID, statusFilter, regionFilter, searchQuery])

  const activeMeshServers = useMemo(() => {
    return servers
      .filter(s => isActiveInCurrentNetwork(s.id))
      .sort((a, b) => {
        const score = (s: Server) => {
          const m = members[s.id]
          let v = 0
          if (s.status === 'online') v += 4
          if (m?.online && !m.report_stale && m.mesh_ip) v += 4
          if (latencyReadyByServer === null || latencyReadyByServer[s.id] === true) v += 2
          return v
        }
        return score(b) - score(a)
      })
  }, [servers, members, networkID, latencyReadyByServer])

  useEffect(() => {
    if (activeMeshServers.length === 0) {
      setLatencySourceID(0)
      setLatencyTargetID(0)
      return
    }
    const ids = new Set(activeMeshServers.map(s => s.id))
    const nextSrc = ids.has(latencySourceID) ? latencySourceID : activeMeshServers[0].id
    const nextDst = ids.has(latencyTargetID) && latencyTargetID !== nextSrc
      ? latencyTargetID
      : (activeMeshServers.find(s => s.id !== nextSrc)?.id || 0)
    if (nextSrc !== latencySourceID) setLatencySourceID(nextSrc)
    if (nextDst !== latencyTargetID) setLatencyTargetID(nextDst)
  }, [activeMeshServers, latencySourceID, latencyTargetID])

  const isUpgradeEligible = (serverID: number) => {
    const srv = serverByID[serverID]
    if (!srv || srv.status !== 'online') return false
    if (!isActiveInCurrentNetwork(serverID)) return false
    if (installerReadyByServer !== null && installerReadyByServer[serverID] !== true) return false
    if (clientManageReadyByServer !== null && clientManageReadyByServer[serverID] !== true) return false
    return true
  }

  const upgradeEligibleServers = activeMeshServers.filter(s => isUpgradeEligible(s.id))
  const upgradeSelectedIDs = upgradeEligibleServers.filter(s => upgradeSelected[s.id]).map(s => s.id)
  const allUpgradeEligibleSelected = upgradeEligibleServers.length > 0 && upgradeEligibleServers.every(s => upgradeSelected[s.id])

  const visibleEligibleServers = filteredServers.filter(s => isServerEligible(s.id))
  const allVisibleEligibleSelected = visibleEligibleServers.length > 0 && visibleEligibleServers.every(s => selected[s.id])
  const selectedIDs = servers.filter(s => selected[s.id] && isServerEligible(s.id)).map(s => s.id)
  const isFiltered = searchQuery.trim() !== '' || statusFilter !== 'all' || regionFilter !== 'all'
  const anyRetrying = Object.values(retryingIDs).some(Boolean)
  const isBusy = submitting || upgradeSubmitting || retryingFailedBatch || anyRetrying || testingLatency
  const close = () => { if (!isBusy) onClose() }

  const toggleAllEligible = () => {
    setSelected(prev => {
      const next = { ...prev }
      if (allVisibleEligibleSelected) {
        for (const s of visibleEligibleServers) delete next[s.id]
      } else {
        for (const s of visibleEligibleServers) next[s.id] = true
      }
      return next
    })
  }

  const clearFilters = () => {
    setSearchQuery('')
    setStatusFilter('all')
    setRegionFilter('all')
  }

  const runBatch = async () => {
    if (!networkID || selectedIDs.length === 0 || submitting) return
    setSubmitting(true)
    try {
      const raw = await client.requestV2('/interconnect/servers/batch-activate', {
        method: 'POST',
        body: JSON.stringify({ network_id: networkID, server_ids: selectedIDs }),
      })
      const res = unwrapInterconnectOperation(raw)
      if (!res || !Array.isArray(res.results)) {
        throw new Error('批量激活返回结果格式异常，请刷新后核对服务器状态')
      }
      const items: BatchItemResult[] = res.results
      setResults(items)
      const skippedPart = res.skipped ? `，跳过 ${res.skipped} 台` : ''
      notify(`已提交 ${res.succeeded || 0} 台激活，失败 ${res.failed || 0} 台${skippedPart}`, res.failed ? 'warning' : 'success')
      void refreshOverview(false)
      onDone?.()
    } catch (err: any) {
      notify(err?.message || '批量激活失败', 'error')
    } finally {
      setSubmitting(false)
    }
  }

  const retryOne = async (serverID: number) => {
    if (!networkID || retryingIDs[serverID] || retryingFailedBatch) return
    setRetryingIDs(prev => ({ ...prev, [serverID]: true }))
    try {
      const raw = await client.requestV2('/interconnect/servers/batch-activate', {
        method: 'POST',
        body: JSON.stringify({
          network_id: networkID,
          server_ids: [serverID],
          retry_failed_only: true,
        }),
      })
      const res = unwrapInterconnectOperation(raw)
      const updatedItem: BatchItemResult | undefined = Array.isArray(res?.results)
        ? res.results.find((it: BatchItemResult) => it.server_id === serverID) || res.results[0]
        : undefined
      if (updatedItem) {
        setResults(prev => prev ? prev.map(item => item.server_id === serverID ? updatedItem : item) : prev)
        if (updatedItem.ok) {
          notify(`服务器 ${serverByID[serverID]?.name || serverID} 已重新发起激活`, 'success')
        } else {
          notify(updatedItem.error || '重试失败', 'error')
        }
      } else {
        throw new Error('重试返回结果格式异常')
      }
      void refreshOverview(false)
      onDone?.()
    } catch (err: any) {
      setResults(prev => prev ? prev.map(item => item.server_id === serverID ? { ...item, ok: false, error: err?.message || '重试失败' } : item) : prev)
    } finally {
      setRetryingIDs(prev => {
        const next = { ...prev }
        delete next[serverID]
        return next
      })
    }
  }

  const retryableFailedIDs = (results || [])
    .filter(item => !item.ok && item.retryable !== false)
    .map(item => item.server_id)

  const retryFailedOnly = async () => {
    if (!networkID || retryableFailedIDs.length === 0 || retryingFailedBatch) return
    setRetryingFailedBatch(true)
    try {
      const raw = await client.requestV2('/interconnect/servers/batch-activate', {
        method: 'POST',
        body: JSON.stringify({
          network_id: networkID,
          server_ids: retryableFailedIDs,
          retry_failed_only: true,
        }),
      })
      const res = unwrapInterconnectOperation(raw)
      if (!res || !Array.isArray(res.results)) {
        throw new Error('重试失败节点返回格式异常')
      }
      const updatedItems: BatchItemResult[] = res.results
      const byID = new Map(updatedItems.map(item => [item.server_id, item]))
      setResults(prev => prev ? prev.map(item => byID.get(item.server_id) || item) : updatedItems)
      notify(`已仅重试 ${retryableFailedIDs.length} 台失败节点：成功 ${res.succeeded || 0} 台，失败 ${res.failed || 0} 台`, res.failed ? 'warning' : 'success')
      void refreshOverview(false)
      onDone?.()
    } catch (err: any) {
      notify(err?.message || '重试失败节点失败', 'error')
    } finally {
      setRetryingFailedBatch(false)
    }
  }

  const toggleAllUpgradeEligible = () => {
    setUpgradeSelected(prev => {
      const next = { ...prev }
      if (allUpgradeEligibleSelected) {
        for (const s of upgradeEligibleServers) delete next[s.id]
      } else {
        for (const s of upgradeEligibleServers) next[s.id] = true
      }
      return next
    })
  }

  const runBatchUpgrade = async () => {
    if (upgradeSelectedIDs.length === 0 || upgradeSubmitting) return
    setUpgradeSubmitting(true)
    try {
      const payload: Record<string, any> = {
        server_ids: upgradeSelectedIDs,
        channel: upgradeChannel,
      }
      if (upgradeMemoryMode === 'set') {
        payload.warp_memory_limit_mb = upgradeMemoryLimitMB
      } else if (upgradeMemoryMode === 'disable') {
        payload.warp_memory_limit_mb = 0
      }
      const raw = await client.requestV2('/interconnect/servers/batch-upgrade-client', {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      const res = unwrapInterconnectOperation(raw)
      if (!res || !Array.isArray(res.results)) {
        throw new Error('批量升级客户端返回结果格式异常')
      }
      setUpgradeResults(res.results as BatchItemResult[])
      notify(`已提交 ${res.succeeded || 0} 台客户端升级，失败 ${res.failed || 0} 台`, res.failed ? 'warning' : 'success')
      void refreshOverview(false)
      onDone?.()
    } catch (err: any) {
      notify(err?.message || '批量升级客户端失败', 'error')
    } finally {
      setUpgradeSubmitting(false)
    }
  }

  const swapLatencyEndpoints = () => {
    setLatencySourceID(latencyTargetID)
    setLatencyTargetID(latencySourceID)
    setLatencyResult(null)
    setLatencyError('')
  }

  const runLatencyTest = async () => {
    if (!latencySourceID || !latencyTargetID || latencySourceID === latencyTargetID || testingLatency) return
    const seq = ++latencyReqSeqRef.current
    setTestingLatency(true)
    setLatencyError('')
    try {
      const raw = await client.requestV2('/interconnect/links/latency', {
        method: 'POST',
        readOnly: true,
        body: JSON.stringify({
          source_server_id: latencySourceID,
          target_server_id: latencyTargetID,
          sample_count: latencySamples,
          bidirectional: latencyBidirectional,
        }),
      })
      if (seq !== latencyReqSeqRef.current) return
      setLatencyResult(parseCFMeshPeerLatencyResult(raw))
    } catch (err: any) {
      if (seq !== latencyReqSeqRef.current) return
      const msg = err?.message || '测试 CF Mesh 节点延迟失败'
      setLatencyError(msg)
      notify(msg, 'error')
    } finally {
      if (seq === latencyReqSeqRef.current) setTestingLatency(false)
    }
  }

  const statusFilterPills: Array<{ key: StatusFilter; label: string; count: number; alwaysShow?: boolean }> = [
    { key: 'all', label: '全部', count: statusCounts.all, alwaysShow: true },
    { key: 'eligible', label: '可激活', count: statusCounts.eligible, alwaysShow: true },
    { key: 'active', label: '已激活', count: statusCounts.active, alwaysShow: true },
    { key: 'pending_upgrade', label: '待升级', count: statusCounts.pending_upgrade, alwaysShow: true },
    { key: 'error', label: '异常', count: statusCounts.error },
    { key: 'offline', label: '离线', count: statusCounts.offline },
  ]

  const formatServerOption = (s: Server) => {
    const code = serverRegionCode(s)
    const flag = code ? `${regionFlagEmoji(code)} ` : ''
    const m = members[s.id]
    const ip = m?.mesh_ip ? ` (${m.mesh_ip})` : ''
    const hints: string[] = []
    if (s.status !== 'online') hints.push('离线')
    else if (!m?.online || m.report_stale || !m.mesh_ip) hints.push('Mesh 未连接')
    if (latencyReadyByServer && latencyReadyByServer[s.id] === false) hints.push('Agent 需升级')
    const suffix = hints.length > 0 ? ` [${hints.join(' · ')}]` : ''
    return `${flag}${s.name}${ip}${suffix}`
  }

  const rowStatusMeta = (s: Server): { label: string; tone: string; tooltip?: string } => {
    const m = members[s.id]
    if (isMemberInOtherNetwork(s.id)) {
      return {
        label: '已加入其他网络',
        tone: 'warning',
        tooltip: `当前已归属互联网络 ${m?.network_name || `#${m?.network_id}`}，第一版不支持同机多网络注册`,
      }
    }
    if (isInstallerPending(s.id)) {
      if (installerSkippedStealth[s.id]) {
        return {
          label: '安全进程未部署组件',
          tone: 'warning',
          tooltip: '安全进程模式不会自动部署 CF Mesh 安装服务',
        }
      }
      if (cfMeshReadyByServer !== null && cfMeshReadyByServer[s.id] === false) {
        return {
          label: 'Agent 待升级',
          tone: 'warning',
          tooltip: '当前 Agent 版本过旧，请先升级 Agent',
        }
      }
      return {
        label: '安装组件待升级',
        tone: 'warning',
        tooltip: '请先升级 Agent 以部署 oboard-cf-mesh-installer 安装服务',
      }
    }
    if (isInProgressState(s.id)) {
      return {
        label: meshActivationLabel(m?.activation_state),
        tone: 'warning',
        tooltip: '该服务器已有进行中的 CF Mesh 操作，请等待完成',
      }
    }
    return {
      label: meshActivationLabel(m?.activation_state),
      tone: activationTone(m?.activation_state),
    }
  }

  return (
    <MotionDialogPanel
      className="mesh-dialog mesh-batch-dialog"
      onCancel={close}
      aria-labelledby="batch-mesh-dialog-title"
      ariaLabel="批量激活 CF Mesh"
    >
      <header className="dialog-head">
        <div>
          <h2 id="batch-mesh-dialog-title" className="mesh-dialog-head-title">
            <Network size={18} aria-hidden="true" />
            <span>{activeTab === 'latency' ? 'CF Mesh 节点延迟测试' : activeTab === 'upgrade' ? 'CF Mesh 客户端升级与内存保护' : '批量激活 CF Mesh'}</span>
          </h2>
          <p className="muted">
            {activeTab === 'latency'
              ? '实时探测两台已激活 CF Mesh 节点之间的隧道往返延迟、抖动与丢包率。测试不会改变现有代理拓扑路径。'
              : activeTab === 'upgrade'
                ? '按节点选择切换 Cloudflare 官方通道（Stable / Beta）并升级客户端，可选同步配置 warp-svc systemd 内存上限保护，建议先在单个低影响节点灰度验证后再批量推广。'
                : '每台服务器独立执行并记录结果。部分失败时已成功服务器保留激活状态，失败项可单独重试。激活不会改变任何现有代理拓扑路径。'}
          </p>
        </div>
        <button
          type="button"
          className="ghost dialog-close icon-button"
          onClick={close}
          disabled={isBusy}
          aria-label="关闭"
          title="关闭"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </header>

      <div className="dialog-body mesh-dialog-body">
        {canManage && (
          <div className="mesh-dialog-tabs" role="tablist" aria-label="CF Mesh 操作模式">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'activate'}
              className={`mesh-dialog-tab${activeTab === 'activate' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('activate')}
              disabled={isBusy}
            >
              <Network size={14} aria-hidden="true" />
              <span>批量激活</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'upgrade'}
              className={`mesh-dialog-tab${activeTab === 'upgrade' ? ' is-active' : ''}`}
              onClick={() => {
                setActiveTab('upgrade')
                void refreshOverview(false)
              }}
              disabled={isBusy}
            >
              <ArrowUpCircle size={14} aria-hidden="true" />
              <span>客户端维护</span>
              {activeMeshServers.length > 0 && (
                <span className="mesh-dialog-tab-count">{activeMeshServers.length}</span>
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'latency'}
              className={`mesh-dialog-tab${activeTab === 'latency' ? ' is-active' : ''}`}
              onClick={() => {
                setActiveTab('latency')
                void refreshOverview(false)
              }}
              disabled={isBusy}
            >
              <Activity size={14} aria-hidden="true" />
              <span>节点延迟测试</span>
              {activeMeshServers.length > 0 && (
                <span className="mesh-dialog-tab-count">{activeMeshServers.length}</span>
              )}
            </button>
          </div>
        )}

        <FormField label="目标互联网络" full>
          <Select
            id="batch-mesh-network"
            aria-label="目标互联网络"
            value={networkID}
            onChange={e => {
              setNetworkID(Number(e.target.value))
              setSelected({})
              setUpgradeSelected({})
              setUpgradeResults(null)
              setLatencyResult(null)
              setLatencyError('')
            }}
            disabled={isBusy || loading || networks.length === 0 || (activeTab === 'activate' && results !== null)}
          >
            {loading && networks.length === 0 ? (
              <option value={0}>正在加载互联网络…</option>
            ) : networks.length === 0 ? (
              <option value={0}>尚未配置互联网络</option>
            ) : (
              networks.map(n => <option key={n.id} value={n.id}>{n.name}（{n.organization}）</option>)
            )}
          </Select>
        </FormField>

        {activeTab === 'activate' ? (
          !results ? (
            <>
              <div className="mesh-filter-controls">
                <div className="mesh-filter-row">
                  <div className="mesh-search-box">
                    <Search size={14} className="mesh-search-icon" aria-hidden="true" />
                    <input
                      type="search"
                      className="mesh-search-input"
                      aria-label="搜索服务器"
                      placeholder="搜索服务器名称、地区或 IP…"
                      value={searchQuery}
                      onChange={e => setSearchQuery(e.target.value)}
                      disabled={submitting}
                    />
                    {searchQuery && (
                      <button
                        type="button"
                        className="mesh-search-clear"
                        aria-label="清空搜索"
                        onClick={() => setSearchQuery('')}
                      >
                        <X size={13} aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  {regionOptions.length > 0 && (
                    <div className="mesh-region-filter">
                      <Select
                        aria-label="按地区筛选"
                        value={regionFilter}
                        onChange={e => setRegionFilter(e.target.value)}
                        disabled={submitting}
                      >
                        <option value="all">全部地区</option>
                        {regionOptions.map(opt => (
                          <option key={opt.code} value={opt.code}>{opt.label}</option>
                        ))}
                      </Select>
                    </div>
                  )}
                </div>

                <div className="mesh-filter-pills" role="group" aria-label="按状态筛选">
                  {statusFilterPills
                    .filter(pill => pill.alwaysShow || pill.count > 0)
                    .map(pill => (
                      <button
                        key={pill.key}
                        type="button"
                        className={`mesh-filter-pill${statusFilter === pill.key ? ' is-active' : ''}`}
                        onClick={() => setStatusFilter(pill.key)}
                        disabled={submitting}
                      >
                        <span>{pill.label}</span>
                        <span>{pill.count}</span>
                      </button>
                    ))}
                </div>
              </div>

              <div className="mesh-batch-toolbar">
                <span className="mesh-batch-count">
                  已选 {selectedIDs.length} / {servers.length} 台服务器
                  {isFiltered ? ` · 匹配 ${filteredServers.length} 台` : ''}
                </span>
                <button
                  type="button"
                  className="ghost mesh-batch-select-all"
                  onClick={toggleAllEligible}
                  disabled={submitting || visibleEligibleServers.length === 0}
                >
                  {isFiltered
                    ? (allVisibleEligibleSelected ? '取消当前全选' : '全选当前可激活')
                    : (allVisibleEligibleSelected ? '取消全选' : '全选未激活服务器')}
                </button>
              </div>

              <div className="mesh-server-list">
                {filteredServers.length === 0 ? (
                  <div className="mesh-server-empty">
                    <span>没有符合筛选条件的服务器</span>
                    {isFiltered && (
                      <button type="button" className="ghost" onClick={clearFilters}>
                        清除筛选
                      </button>
                    )}
                  </div>
                ) : (
                  filteredServers.map(s => {
                    const m = members[s.id]
                    const eligible = isServerEligible(s.id)
                    const isDisabled = !eligible
                    const isSelected = Boolean(selected[s.id]) && eligible
                    const statusMeta = rowStatusMeta(s)
                    const regionCode = serverRegionCode(s)
                    return (
                      <label
                        key={s.id}
                        title={statusMeta.tooltip}
                        className={`mesh-server-row${isSelected ? ' is-selected' : ''}${isDisabled ? ' is-disabled' : ''}`}
                      >
                        <span className="mesh-server-main">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            disabled={submitting || isDisabled}
                            onChange={e => setSelected(prev => ({ ...prev, [s.id]: e.target.checked }))}
                          />
                          <RegionFlag code={regionCode} size={16} className="mesh-server-flag" />
                          <span className="mesh-server-name">{s.name}</span>
                          <span className="mesh-server-presence">
                            <span className={`mesh-presence-dot${s.status === 'online' ? ' is-online' : ''}`} aria-hidden="true" />
                            {s.status === 'online' ? '在线' : '离线'}
                          </span>
                          {m?.mesh_ip && <code className="mesh-server-ip">{m.mesh_ip}</code>}
                        </span>
                        <span className={`status-pill${statusMeta.tone ? ` ${statusMeta.tone}` : ''}`}>
                          {statusMeta.label}
                        </span>
                      </label>
                    )
                  })
                )}
              </div>
            </>
          ) : (
            <div className="mesh-result-list">
              {results.map(item => (
                <div key={item.server_id} className="mesh-result-row">
                  <div className="mesh-result-main">
                    {item.ok
                      ? <CheckCircle2 size={15} className="mesh-result-ok" aria-hidden="true" />
                      : <XCircle size={15} className="mesh-result-fail" aria-hidden="true" />}
                    <div>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <RegionFlag code={serverRegionCode(serverByID[item.server_id])} size={15} className="mesh-server-flag" />
                        <strong>{serverByID[item.server_id]?.name || `服务器 #${item.server_id}`}</strong>
                      </span>
                      {!item.ok && meshFailureLabel(item.failure_code) && (
                        <span className="status-pill danger" style={{ marginLeft: 6 }}>{meshFailureLabel(item.failure_code)}</span>
                      )}
                      <div className="muted mesh-result-detail">
                        {item.ok ? (item.skipped ? '已激活或激活中，已跳过' : '已进入持久化激活流程') : item.error}
                      </div>
                    </div>
                  </div>
                  {!item.ok && (
                    <button
                      type="button"
                      className="ghost"
                      disabled={Boolean(retryingIDs[item.server_id]) || retryingFailedBatch || item.retryable === false}
                      title={item.retryable === false ? '该失败需先人工处理后再试' : undefined}
                      onClick={() => void retryOne(item.server_id)}
                    >
                      {retryingIDs[item.server_id] ? '重试中…' : item.retryable === false ? '需人工处理' : '重试'}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )
        ) : activeTab === 'upgrade' ? (
          !upgradeResults ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                <div style={{ minWidth: 190 }}>
                  <Select
                    aria-label="批量目标通道"
                    value={upgradeChannel}
                    onChange={e => setUpgradeChannel(e.target.value === 'beta' ? 'beta' : 'stable')}
                    disabled={upgradeSubmitting}
                  >
                    <option value="beta">Beta（官方测试版，含内存修复）</option>
                    <option value="stable">Stable（官方正式版）</option>
                  </Select>
                </div>
                <div style={{ minWidth: 160 }}>
                  <Select
                    aria-label="批量内存保护策略"
                    value={upgradeMemoryMode}
                    onChange={e => setUpgradeMemoryMode(e.target.value as 'keep' | 'set' | 'disable')}
                    disabled={upgradeSubmitting}
                  >
                    <option value="set">同步设置 warp-svc 内存上限</option>
                    <option value="keep">保留节点当前内存上限设置</option>
                    <option value="disable">关闭 warp-svc 内存上限</option>
                  </Select>
                </div>
                {upgradeMemoryMode === 'set' && (
                  <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <input
                      type="number"
                      aria-label="批量 warp-svc 内存上限 MiB"
                      min={128}
                      max={8192}
                      step={32}
                      style={{ width: 96 }}
                      value={upgradeMemoryLimitMB}
                      onChange={e => setUpgradeMemoryLimitMB(Math.max(128, Math.min(8192, Number(e.target.value) || 384)))}
                      disabled={upgradeSubmitting}
                    />
                    <span className="muted" style={{ fontSize: 12 }}>MiB</span>
                  </div>
                )}
              </div>
              <div className="mesh-batch-toolbar">
                <span className="mesh-batch-count">
                  已选 {upgradeSelectedIDs.length} / {activeMeshServers.length} 台已激活节点（可升级 {upgradeEligibleServers.length} 台）
                </span>
                <button
                  type="button"
                  className="ghost mesh-batch-select-all"
                  onClick={toggleAllUpgradeEligible}
                  disabled={upgradeSubmitting || upgradeEligibleServers.length === 0}
                >
                  {allUpgradeEligibleSelected ? '取消全选' : '全选可升级节点'}
                </button>
              </div>
              <div className="mesh-server-list">
                {activeMeshServers.length === 0 ? (
                  <div className="mesh-server-empty">
                    <span>当前互联网络下暂无已激活的 CF Mesh 服务器</span>
                  </div>
                ) : (
                  activeMeshServers.map(s => {
                    const m = members[s.id]
                    const eligible = isUpgradeEligible(s.id)
                    const isSelected = Boolean(upgradeSelected[s.id]) && eligible
                    const regionCode = serverRegionCode(s)
                    const chLabel = meshChannelLabel(m?.client_channel)
                    const reason = s.status !== 'online'
                      ? '离线'
                      : clientManageReadyByServer !== null && clientManageReadyByServer[s.id] !== true
                        ? 'Agent 待升级'
                        : installerReadyByServer !== null && installerReadyByServer[s.id] !== true
                          ? (installerSkippedStealth[s.id] ? '安全进程未部署安装组件' : '安装组件待升级')
                          : ''
                    return (
                      <label
                        key={s.id}
                        className={`mesh-server-row${isSelected ? ' is-selected' : ''}${!eligible ? ' is-disabled' : ''}`}
                      >
                        <span className="mesh-server-main">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            disabled={upgradeSubmitting || !eligible}
                            onChange={e => setUpgradeSelected(prev => ({ ...prev, [s.id]: e.target.checked }))}
                          />
                          <RegionFlag code={regionCode} size={16} className="mesh-server-flag" />
                          <span className="mesh-server-name">{s.name}</span>
                          {m?.client_version && <code className="mesh-server-ip">{m.client_version}</code>}
                          {chLabel && <span className={`status-pill ${m?.client_channel === 'beta' ? 'warning' : ''}`}>{chLabel}</span>}
                          <span className="muted" style={{ fontSize: 12 }}>
                            内存 {formatMeshMemoryMiB(m?.warp_memory_bytes)}
                            {m?.warp_memory_limit_mb ? ` / 上限 ${m.warp_memory_limit_mb}M` : ''}
                          </span>
                        </span>
                        <span className={`status-pill ${reason ? 'warning' : 'ok'}`}>
                          {reason || '可升级'}
                        </span>
                      </label>
                    )
                  })
                )}
              </div>
            </div>
          ) : (
            <div className="mesh-result-list">
              {upgradeResults.map(item => (
                <div key={item.server_id} className="mesh-result-row">
                  <div className="mesh-result-main">
                    {item.ok
                      ? <CheckCircle2 size={15} className="mesh-result-ok" aria-hidden="true" />
                      : <XCircle size={15} className="mesh-result-fail" aria-hidden="true" />}
                    <div>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <RegionFlag code={serverRegionCode(serverByID[item.server_id])} size={15} className="mesh-server-flag" />
                        <strong>{serverByID[item.server_id]?.name || `服务器 #${item.server_id}`}</strong>
                      </span>
                      <div className="muted mesh-result-detail">
                        {item.ok ? `已下发客户端升级任务（${upgradeChannel === 'beta' ? 'Beta' : 'Stable'} 通道）` : item.error}
                      </div>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )
        ) : (
          <div className="mesh-latency-panel">
            {activeMeshServers.length < 2 ? (
              <div className="mesh-server-empty" style={{ border: '1px solid var(--border)', borderRadius: 'var(--radius-md)' }}>
                <span>当前互联网络下至少需要 2 台已激活的 CF Mesh 服务器才能测试节点间延迟（当前已激活 {activeMeshServers.length} 台）。</span>
              </div>
            ) : (
              <>
                <div className="mesh-latency-endpoints">
                  <div className="mesh-latency-endpoint-field">
                    <span className="mesh-latency-endpoint-label">
                      <RegionFlag code={serverRegionCode(serverByID[latencySourceID])} size={15} className="mesh-server-flag" />
                      <span>源节点（A）</span>
                    </span>
                    <Select
                      id="mesh-latency-source"
                      aria-label="源节点"
                      value={latencySourceID}
                      onChange={e => {
                        const next = Number(e.target.value)
                        setLatencySourceID(next)
                        setLatencyResult(null)
                        setLatencyError('')
                        if (next === latencyTargetID) {
                          const alt = activeMeshServers.find(s => s.id !== next)
                          if (alt) setLatencyTargetID(alt.id)
                        }
                      }}
                      disabled={testingLatency}
                    >
                      {activeMeshServers.map(s => (
                        <option key={s.id} value={s.id}>{formatServerOption(s)}</option>
                      ))}
                    </Select>
                  </div>

                  <button
                    type="button"
                    className="ghost mesh-latency-swap"
                    onClick={swapLatencyEndpoints}
                    disabled={testingLatency || !latencySourceID || !latencyTargetID}
                    aria-label="交换源与目标服务器"
                    title="交换源与目标服务器"
                  >
                    <ArrowLeftRight size={15} aria-hidden="true" />
                  </button>

                  <div className="mesh-latency-endpoint-field">
                    <span className="mesh-latency-endpoint-label">
                      <RegionFlag code={serverRegionCode(serverByID[latencyTargetID])} size={15} className="mesh-server-flag" />
                      <span>目标节点（B）</span>
                    </span>
                    <Select
                      id="mesh-latency-target"
                      aria-label="目标节点"
                      value={latencyTargetID}
                      onChange={e => {
                        const next = Number(e.target.value)
                        setLatencyTargetID(next)
                        setLatencyResult(null)
                        setLatencyError('')
                        if (next === latencySourceID) {
                          const alt = activeMeshServers.find(s => s.id !== next)
                          if (alt) setLatencySourceID(alt.id)
                        }
                      }}
                      disabled={testingLatency}
                    >
                      {activeMeshServers.map(s => (
                        <option key={s.id} value={s.id}>{formatServerOption(s)}</option>
                      ))}
                    </Select>
                  </div>
                </div>

                <div className="mesh-latency-options">
                  <label className="mesh-latency-option-group" style={{ cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={latencyBidirectional}
                      onChange={e => setLatencyBidirectional(e.target.checked)}
                      disabled={testingLatency}
                    />
                    <span>双向测试（A → B 与 B → A）</span>
                  </label>
                  <div className="mesh-latency-option-group">
                    <span className="muted">采样次数</span>
                    <div className="mesh-latency-samples-select">
                      <Select
                        aria-label="采样次数"
                        value={latencySamples}
                        onChange={e => setLatencySamples(Number(e.target.value))}
                        disabled={testingLatency}
                      >
                        <option value={4}>4 次</option>
                        <option value={6}>6 次</option>
                        <option value={10}>10 次</option>
                      </Select>
                    </div>
                  </div>
                </div>

                {latencyError && (
                  <div className="access-note danger" style={{ margin: 0 }}>
                    <XCircle size={15} aria-hidden="true" />
                    <span>{latencyError}</span>
                  </div>
                )}

                {latencyResult && (
                  <div className="mesh-latency-results">
                    <MeshLatencyLegCard
                      leg={latencyResult.forward}
                      sourceRegionCode={serverRegionCode(serverByID[latencyResult.forward.source_server_id])}
                      targetRegionCode={serverRegionCode(serverByID[latencyResult.forward.target_server_id])}
                    />
                    {latencyResult.reverse && (
                      <MeshLatencyLegCard
                        leg={latencyResult.reverse}
                        sourceRegionCode={serverRegionCode(serverByID[latencyResult.reverse.source_server_id])}
                        targetRegionCode={serverRegionCode(serverByID[latencyResult.reverse.target_server_id])}
                      />
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>

      <footer className="dialog-actions">
        <button type="button" className="ghost" onClick={close} disabled={isBusy}>关闭</button>
        {activeTab === 'latency' ? (
          <button
            type="button"
            disabled={testingLatency || activeMeshServers.length < 2 || !latencySourceID || !latencyTargetID || latencySourceID === latencyTargetID}
            onClick={() => void runLatencyTest()}
          >
            {testingLatency ? '正在测试延迟…' : '开始测试延迟'}
          </button>
        ) : activeTab === 'upgrade' ? (
          !upgradeResults ? (
            <button
              type="button"
              disabled={upgradeSubmitting || upgradeSelectedIDs.length === 0}
              onClick={() => void runBatchUpgrade()}
            >
              {upgradeSubmitting ? '提交中…' : `升级所选客户端（${upgradeSelectedIDs.length} 台）`}
            </button>
          ) : (
            <button
              type="button"
              className="ghost"
              disabled={isBusy}
              onClick={() => {
                setUpgradeResults(null)
                setUpgradeSelected({})
                void refreshOverview(false)
              }}
            >
              返回列表
            </button>
          )
        ) : !results ? (
          <button
            type="button"
            disabled={submitting || !networkID || selectedIDs.length === 0}
            onClick={() => void runBatch()}
          >
            {submitting ? '提交中…' : `开始激活（${selectedIDs.length} 台）`}
          </button>
        ) : (
          <>
            <button
              type="button"
              className="ghost"
              disabled={isBusy}
              onClick={() => {
                setResults(null)
                setSelected({})
                void refreshOverview(false)
              }}
            >
              返回列表
            </button>
            {retryableFailedIDs.length > 0 && (
              <button
                type="button"
                disabled={retryingFailedBatch || anyRetrying}
                onClick={() => void retryFailedOnly()}
              >
                {retryingFailedBatch ? '正在重试失败节点…' : `仅重试失败节点（${retryableFailedIDs.length} 台）`}
              </button>
            )}
          </>
        )}
      </footer>
    </MotionDialogPanel>
  )
}
