import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence } from 'motion/react'
import { Activity, AlertTriangle, ArrowUpCircle, CheckCircle2, Network, RefreshCw, ShieldAlert, X } from 'lucide-react'
import { MotionDialogPanel } from '../ui/motion'
import { serverRegionCode as resolveServerRegionCode } from '../ui/RegionFlag'
import { Select } from '../ui/select'
import type { Server } from '../proxy-path/types'
import {
  formatMeshMemoryMiB,
  meshActivationLabel,
  meshChannelLabel,
  meshFailureLabel,
  meshPeerVerificationLabel,
  meshStageLabel,
  parseCFMeshPeerLatencyResult,
  type CFMeshPeerLatencyResult,
  type InterconnectNetwork,
  type MeshOperation,
  type MeshStepReference,
  type ServerMeshMember,
} from '../interconnect/types'
import { MeshLatencyLegCard } from '../interconnect/MeshLatencyLegCard'
import '../interconnect/interconnect.css'

export function ServerMeshSection({
  serverId,
  serverRegionCode,
  servers,
  client,
  notify,
  editable = true,
  canDiagnose,
}: {
  serverId: number
  serverRegionCode?: string
  servers?: Server[]
  client: any
  notify?: (message: string, tone?: any) => void
  editable?: boolean
  canDiagnose?: boolean
}) {
  const allowDiagnose = canDiagnose ?? editable
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [busy, setBusy] = useState('')
  const [networks, setNetworks] = useState<InterconnectNetwork[]>([])
  const [member, setMember] = useState<ServerMeshMember | null>(null)
  const [references, setReferences] = useState<MeshStepReference[]>([])
  const [operations, setOperations] = useState<MeshOperation[]>([])
  const [selectedNetworkID, setSelectedNetworkID] = useState<number>(0)
  const [impactAction, setImpactAction] = useState<'deactivate' | 'remove' | null>(null)
  const [installerReady, setInstallerReady] = useState<boolean>(true)
  const [agentCFMeshReady, setAgentCFMeshReady] = useState<boolean>(true)
  const [clientManageReady, setClientManageReady] = useState<boolean>(false)
  const [installerSkippedStealth, setInstallerSkippedStealth] = useState(false)

  const [maintainOpen, setMaintainOpen] = useState(false)
  const [targetChannel, setTargetChannel] = useState<'stable' | 'beta'>('beta')
  const [targetMemoryLimitMB, setTargetMemoryLimitMB] = useState<number>(384)
  const [syncMemoryOnUpgrade, setSyncMemoryOnUpgrade] = useState<boolean>(true)

  const [latencyOpen, setLatencyOpen] = useState(false)
  const [peerMembers, setPeerMembers] = useState<ServerMeshMember[]>([])
  const [peerLatencyReady, setPeerLatencyReady] = useState<Record<number, boolean> | null>(null)
  const [loadingPeers, setLoadingPeers] = useState(false)
  const [latencyPeerID, setLatencyPeerID] = useState<number>(0)
  const [latencyBidirectional, setLatencyBidirectional] = useState(true)
  const [testingLatency, setTestingLatency] = useState(false)
  const [latencyResult, setLatencyResult] = useState<CFMeshPeerLatencyResult | null>(null)
  const [latencyError, setLatencyError] = useState('')

  const refreshSeqRef = useRef(0)
  const latencyReqSeqRef = useRef(0)

  const serverRegionByID = useMemo(() => {
    const map: Record<number, string> = {}
    if (serverRegionCode) map[serverId] = serverRegionCode
    if (Array.isArray(servers)) {
      for (const s of servers) {
        map[s.id] = resolveServerRegionCode(s)
      }
    }
    return map
  }, [serverId, serverRegionCode, servers])

  useEffect(() => {
    refreshSeqRef.current += 1
    latencyReqSeqRef.current += 1
    setMember(null)
    setReferences([])
    setOperations([])
    setLoadError('')
    setImpactAction(null)
    setInstallerReady(true)
    setAgentCFMeshReady(true)
    setClientManageReady(false)
    setInstallerSkippedStealth(false)
    setMaintainOpen(false)
    setLatencyOpen(false)
    setPeerMembers([])
    setPeerLatencyReady(null)
    setLatencyPeerID(0)
    setLatencyResult(null)
    setLatencyError('')
    setTestingLatency(false)
  }, [serverId])

  const refresh = useCallback(async (silent = false) => {
    const seq = ++refreshSeqRef.current
    if (!silent) setLoading(true)
    try {
      const [detail, netRes] = await Promise.all([
        client.requestV2(`/interconnect/servers/${serverId}`),
        client.requestV2('/interconnect/networks'),
      ])
      if (seq !== refreshSeqRef.current) return
      const nets: InterconnectNetwork[] = Array.isArray(netRes?.networks) ? netRes.networks : []
      setNetworks(nets)
      setMember(detail?.member || null)
      setReferences(Array.isArray(detail?.references) ? detail.references : [])
      setOperations(Array.isArray(detail?.operations) ? detail.operations : [])
      setInstallerSkippedStealth(detail?.installer_skipped_stealth === true)
      if (typeof detail?.installer_ready === 'boolean') {
        setInstallerReady(detail.installer_ready)
      }
      if (typeof detail?.agent_cf_mesh_ready === 'boolean') {
        setAgentCFMeshReady(detail.agent_cf_mesh_ready)
      }
      if (typeof detail?.agent_cf_mesh_client_manage_ready === 'boolean') {
        setClientManageReady(detail.agent_cf_mesh_client_manage_ready)
      }
      if (!silent) {
        const memObj = detail?.member as ServerMeshMember | null
        if (memObj?.client_channel === 'beta' || memObj?.client_channel === 'stable') {
          setTargetChannel(memObj.client_channel)
        }
        if (memObj && typeof memObj.warp_memory_limit_mb === 'number' && memObj.warp_memory_limit_mb > 0) {
          setTargetMemoryLimitMB(memObj.warp_memory_limit_mb)
        }
      }
      setLoadError('')
      setSelectedNetworkID(prev => {
        if (detail?.member?.network_id) return Number(detail.member.network_id)
        if (prev && nets.some(n => n.id === prev)) return prev
        return nets[0]?.id || 0
      })
    } catch (err: any) {
      if (seq !== refreshSeqRef.current) return
      const status = Number(err?.status || err?.statusCode || 0)
      if (status !== 403 && status !== 404 && !silent) {
        setLoadError(err?.message || '读取 CF Mesh 状态失败')
      }
    } finally {
      if (seq === refreshSeqRef.current && !silent) setLoading(false)
    }
  }, [client, serverId])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const latestOp = operations[0] || null
  const isTransitioning = Boolean(
    member && (
      member.activation_state === 'activating' ||
      member.activation_state === 'removing' ||
      member.activation_state === 'disable_pending'
    ) ||
    (latestOp && (latestOp.status === 'running' || latestOp.status === 'waiting')),
  )

  useEffect(() => {
    if (!isTransitioning) return
    const timer = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return
      void refresh(true)
    }, 2500)
    return () => window.clearInterval(timer)
  }, [isTransitioning, refresh])

  const activate = async () => {
    if (busy) return
    if (!selectedNetworkID) {
      notify?.('请先在“设置 → 节点 → 互联网络”中创建 Cloudflare Mesh 网络', 'warning')
      return
    }
    setBusy('activate')
    try {
      await client.requestV2(`/interconnect/servers/${serverId}/activate`, {
        method: 'POST',
        body: JSON.stringify({ network_id: selectedNetworkID }),
      })
      notify?.('已发起 CF Mesh 激活流程（不影响现有拓扑路径）', 'success')
      await refresh()
    } catch (err: any) {
      notify?.(err?.message || '发起 CF Mesh 激活失败', 'error')
    } finally {
      setBusy('')
    }
  }

  const retry = async () => {
    if (busy) return
    setBusy('retry')
    try {
      await client.requestV2(`/interconnect/servers/${serverId}/retry`, { method: 'POST', body: '{}' })
      notify?.('已重试 CF Mesh 激活（自动复用现有独立节点）', 'success')
      await refresh()
    } catch (err: any) {
      notify?.(err?.message || '重试激活失败', 'error')
    } finally {
      setBusy('')
    }
  }

  const checkStatus = async () => {
    if (busy) return
    setBusy('check')
    try {
      await client.requestV2(`/interconnect/servers/${serverId}/check`, { method: 'POST', body: '{}' })
      notify?.('已下发 CF Mesh 连接与路由核验任务', 'success')
      await refresh()
    } catch (err: any) {
      notify?.(err?.message || '发起连接检测失败', 'error')
    } finally {
      setBusy('')
    }
  }

  const togglePeerLatency = async () => {
    if (latencyOpen) {
      setLatencyOpen(false)
      return
    }
    setLatencyOpen(true)
    setLatencyError('')
    setLoadingPeers(true)
    try {
      const res = await client.requestV2('/interconnect/servers')
      const allMembers: ServerMeshMember[] = Array.isArray(res?.members) ? res.members : []
      let latencyMap: Record<number, boolean> | null = null
      if (res?.server_cf_mesh_latency_ready && typeof res.server_cf_mesh_latency_ready === 'object') {
        latencyMap = {}
        for (const [k, v] of Object.entries(res.server_cf_mesh_latency_ready)) {
          latencyMap[Number(k)] = Boolean(v)
        }
      }
      setPeerLatencyReady(latencyMap)
      const peers = allMembers
        .filter(m =>
          m.server_id !== serverId &&
          m.activation_state === 'active' &&
          (!member?.network_id || m.network_id === member.network_id),
        )
        .sort((a, b) => {
          const aHealthy = Number(Boolean(a.online && !a.report_stale && a.mesh_ip))
          const bHealthy = Number(Boolean(b.online && !b.report_stale && b.mesh_ip))
          return bHealthy - aHealthy
        })
      setPeerMembers(peers)
      setLatencyPeerID(prev => (prev && peers.some(p => p.server_id === prev) ? prev : (peers[0]?.server_id || 0)))
    } catch (err: any) {
      setLatencyError(err?.message || '读取同网络 CF Mesh 对端列表失败')
    } finally {
      setLoadingPeers(false)
    }
  }

  const runPeerLatency = async () => {
    if (!latencyPeerID || testingLatency) return
    const seq = ++latencyReqSeqRef.current
    setTestingLatency(true)
    setLatencyError('')
    try {
      const raw = await client.requestV2('/interconnect/links/latency', {
        method: 'POST',
        readOnly: true,
        body: JSON.stringify({
          source_server_id: serverId,
          target_server_id: latencyPeerID,
          sample_count: 4,
          bidirectional: latencyBidirectional,
        }),
      })
      if (seq !== latencyReqSeqRef.current) return
      setLatencyResult(parseCFMeshPeerLatencyResult(raw))
    } catch (err: any) {
      if (seq !== latencyReqSeqRef.current) return
      const msg = err?.message || '测试 CF Mesh 对端延迟失败'
      setLatencyError(msg)
      notify?.(msg, 'error')
    } finally {
      if (seq === latencyReqSeqRef.current) setTestingLatency(false)
    }
  }

  const runDeactivateOrRemove = async (action: 'deactivate' | 'remove', forceDisablePaths: boolean) => {
    setBusy(action)
    try {
      await client.requestV2(`/interconnect/servers/${serverId}/${action}`, {
        method: 'POST',
        body: JSON.stringify({ force_disable_paths: forceDisablePaths }),
      })
      notify?.(action === 'deactivate' ? '已发起停用 CF Mesh（保留节点身份）' : '已发起移除 CF Mesh 注册并撤销云端节点', 'success')
      setImpactAction(null)
      await refresh()
    } catch (err: any) {
      notify?.(err?.message || '操作失败', 'error')
    } finally {
      setBusy('')
    }
  }

  const runUpgradeClient = async () => {
    if (busy) return
    setBusy('upgrade')
    try {
      const payload: Record<string, any> = {
        channel: targetChannel,
      }
      if (syncMemoryOnUpgrade) {
        payload.warp_memory_limit_mb = targetMemoryLimitMB
      }
      await client.requestV2(`/interconnect/servers/${serverId}/upgrade-client`, {
        method: 'POST',
        body: JSON.stringify(payload),
      })
      notify?.(`已下发 Cloudflare 客户端切换/升级任务（${targetChannel === 'beta' ? 'Beta' : 'Stable'} 通道）`, 'success')
      await refresh()
    } catch (err: any) {
      notify?.(err?.message || '发起客户端升级失败', 'error')
    } finally {
      setBusy('')
    }
  }

  const runConfigureMemoryGuard = async (limitMB: number) => {
    if (busy) return
    setBusy('memory_guard')
    try {
      await client.requestV2(`/interconnect/servers/${serverId}/memory-guard`, {
        method: 'POST',
        body: JSON.stringify({ warp_memory_limit_mb: limitMB, restart_service: true }),
      })
      notify?.(limitMB > 0 ? `已下发 warp-svc 内存上限保护（${limitMB} MiB）并重启生效` : '已下发关闭 warp-svc 内存上限保护任务', 'success')
      await refresh()
    } catch (err: any) {
      notify?.(err?.message || '配置 warp-svc 内存保护失败', 'error')
    } finally {
      setBusy('')
    }
  }

  const active = member && member.activation_state !== 'inactive'
  const failureCode = member?.failure_code || (latestOp?.status === 'failed' ? latestOp.failure_code || '' : '')
  const failedStage = member?.failed_stage || (latestOp?.status === 'failed' ? latestOp.failed_stage || '' : '')
  const failureLabel = meshFailureLabel(failureCode)
  const hasFailure = Boolean(member?.last_error || failureCode || latestOp?.status === 'failed')
  const peerLabel = meshPeerVerificationLabel(member?.peer_verification_state)
  const isRetryable = member?.activation_state === 'disabled'
    ? true
    : typeof member?.retryable === 'boolean' && (member.failure_code || member.failed_stage)
      ? member.retryable
      : typeof latestOp?.retryable === 'boolean' && latestOp.status === 'failed'
        ? latestOp.retryable
        : true

  return (
    <div className="setting-group" style={{ marginTop: 12 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <Network size={15} aria-hidden="true" />
          <strong>CF Mesh</strong>
          <span className={`status-pill ${member?.activation_state === 'active' ? 'ok' : member?.activation_state === 'error' ? 'danger' : member?.activation_state === 'activating' || member?.activation_state === 'disable_pending' ? 'warning' : ''}`}>
            {meshActivationLabel(member?.activation_state)}
          </span>
          {!installerReady && member?.activation_state !== 'active' && (
            <span className="status-pill warning">{installerSkippedStealth ? '安全进程未部署组件' : agentCFMeshReady ? '安装组件待升级' : 'Agent 待升级'}</span>
          )}
          {active && (
            <span className={`status-pill ${member?.online ? 'ok' : 'warning'}`}>
              {member?.online ? '在线' : member?.report_stale ? '状态过期' : '离线'}
            </span>
          )}
          {active && member?.route_verified && (
            <span className="status-pill ok">限定路由正常</span>
          )}
          {active && peerLabel && (
            <span className={`status-pill ${member?.peer_verification_state === 'verified' ? 'ok' : member?.peer_verification_state === 'failed' ? 'danger' : 'warning'}`}>
              {peerLabel}
            </span>
          )}
        </div>
        <button type="button" className="ghost" style={{ padding: '4px 8px', fontSize: 12 }} onClick={() => void refresh()} disabled={loading}>
          <RefreshCw size={12} aria-hidden="true" />刷新
        </button>
      </div>

      {loadError && (
        <div className="access-note danger" style={{ marginBottom: 8 }}>
          <AlertTriangle size={15} aria-hidden="true" />
          <span>{loadError}</span>
        </div>
      )}

      {loading && !member ? (
        <p className="muted" style={{ fontSize: 13 }}>正在读取 CF Mesh 状态…</p>
      ) : !active ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)' }}>
          <div className="mesh-inline-activate">
            <span className="mesh-inline-activate-label">互联网络</span>
            <div className="mesh-inline-activate-select">
              <Select
                value={selectedNetworkID}
                onChange={e => setSelectedNetworkID(Number(e.target.value))}
                disabled={!editable || networks.length === 0}
                aria-label="CF Mesh 互联网络"
              >
                {networks.length === 0 ? <option value={0}>尚未配置互联网络</option> : networks.map(n => <option key={n.id} value={n.id}>{n.name}（{n.organization}）</option>)}
              </Select>
            </div>
            {editable && (
              <button type="button" disabled={Boolean(busy) || !selectedNetworkID || !installerReady} onClick={() => void activate()}>
                {busy === 'activate' ? '激活中…' : '激活 CF Mesh'}
              </button>
            )}
          </div>
          {!installerReady && (
            <div className="access-note warning">
              <AlertTriangle size={15} />
              <span>{installerSkippedStealth ? '安全进程模式不会自动部署 CF Mesh 安装服务；重复升级不会补装该服务。' : agentCFMeshReady ? '安装组件待升级：请先升级该服务器的 Agent 以部署 oboard-cf-mesh-installer 服务，升级期间不会自动安装 Cloudflare 客户端或连接 Mesh。' : '请先升级该服务器的 Agent 至支持 CF Mesh 与安装服务的版本。'}</span>
            </div>
          )}
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            激活服务器不会改变任何现有代理路径；两端均激活并在线后，才可在代理拓扑连接线右键菜单中勾选“通过 CF Mesh 连接”。
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, padding: '12px 14px', borderRadius: 10, border: '1px solid var(--border)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '8px 16px', fontSize: 13 }}>
            <div><span className="muted">互联网络：</span><strong>{member.network_name || `#${member.network_id}`}</strong></div>
            <div><span className="muted">Mesh 地址：</span><code>{member.mesh_ip || '等待分配'}</code></div>
            <div>
              <span className="muted">客户端版本：</span>
              <span>{member.client_version || '-'}</span>
              {meshChannelLabel(member.client_channel) && (
                <span className={`status-pill ${member.client_channel === 'beta' ? 'warning' : ''}`} style={{ marginLeft: 6 }}>
                  {meshChannelLabel(member.client_channel)}
                </span>
              )}
            </div>
            <div>
              <span className="muted">warp-svc 内存：</span>
              <span
                title={member.warp_rss_bytes || member.warp_swap_bytes ? `RSS ${formatMeshMemoryMiB(member.warp_rss_bytes)} / Swap ${formatMeshMemoryMiB(member.warp_swap_bytes)}` : undefined}
                style={{ fontWeight: (member.warp_memory_bytes || 0) >= 300 * 1024 * 1024 ? 600 : undefined, color: (member.warp_memory_bytes || 0) >= 300 * 1024 * 1024 ? 'var(--warning)' : undefined }}
              >
                {formatMeshMemoryMiB(member.warp_memory_bytes)}
              </span>
              {member.warp_memory_limit_mb ? (
                <span className="status-pill ok" style={{ marginLeft: 6 }}>上限 {member.warp_memory_limit_mb} MiB</span>
              ) : (
                <span className="muted" style={{ marginLeft: 6, fontSize: 12 }}>无上限</span>
              )}
            </div>
            <div><span className="muted">最近检查：</span><span>{member.last_reported_at ? new Date(member.last_reported_at).toLocaleString() : '暂无上报'}</span></div>
            <div><span className="muted">引用连接：</span><strong>{references.length} 条</strong></div>
          </div>

          {member.activation_state === 'active' && member.online && member.peer_verification_state === 'unverified' && (
            <div className="access-note warning">
              <AlertTriangle size={15} />
              <span>本机管理路由与公网出口核验通过，对端链式协议尚未验证；现有代理路径未切换。请在第二台节点就绪后在拓扑连接上执行协议探测。</span>
            </div>
          )}
          {member.unsupported_reason && (
            <div className="access-note warning"><AlertTriangle size={15} /><span>{member.unsupported_reason}</span></div>
          )}
          {member.conflict_reason && (
            <div className="access-note danger"><ShieldAlert size={15} /><span>{member.conflict_reason}</span></div>
          )}
          {(member.last_error || failureLabel) && (
            <div className="access-note danger" style={{ alignItems: 'flex-start' }}>
              <ShieldAlert size={15} style={{ flexShrink: 0, marginTop: 2 }} />
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                {(failureLabel || failedStage) && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                    {failureLabel && <span className="status-pill danger">{failureLabel}</span>}
                    {failedStage && <span className="muted" style={{ fontSize: 12 }}>失败步骤：{meshStageLabel(failedStage)}</span>}
                    <span className={`status-pill ${isRetryable ? 'warning' : 'danger'}`}>
                      {isRetryable ? '可重试' : '需先人工处理'}
                    </span>
                  </div>
                )}
                {member.last_error && <span>{member.last_error}</span>}
              </div>
            </div>
          )}

          {latestOp && (latestOp.status === 'running' || latestOp.status === 'waiting' || latestOp.status === 'failed') && (
            <div style={{ fontSize: 12, padding: '8px 10px', borderRadius: 8, background: 'var(--surface-2)' }}>
              <div>
                <strong>最近操作：</strong>
                {meshStageLabel(latestOp.status === 'failed' && latestOp.failed_stage ? latestOp.failed_stage : latestOp.stage)}
                {latestOp.status === 'failed' && meshFailureLabel(latestOp.failure_code) ? ` · ${meshFailureLabel(latestOp.failure_code)}` : ''}
                {' · '}
                {latestOp.status}
              </div>
              {latestOp.steps?.length > 0 && (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 4 }}>
                  {latestOp.steps.map((st, idx) => (
                    <span key={idx} className="muted">{meshStageLabel(st.stage)}({st.status})</span>
                  ))}
                </div>
              )}
            </div>
          )}

          {(allowDiagnose || editable) && (
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {allowDiagnose && (
                <button type="button" className="ghost" disabled={Boolean(busy)} onClick={() => void checkStatus()}>
                  {busy === 'check' ? '检测中…' : '检测连接'}
                </button>
              )}
              {allowDiagnose && ((member.activation_state === 'active' && member.online) || latencyOpen) && (
                <button type="button" className="ghost" onClick={() => void togglePeerLatency()}>
                  <Activity size={13} aria-hidden="true" style={{ marginRight: 4 }} />
                  {latencyOpen ? '收起延迟测试' : '测试对端延迟'}
                </button>
              )}
              {editable && (
                <button type="button" className="ghost" onClick={() => setMaintainOpen(v => !v)}>
                  <ArrowUpCircle size={13} aria-hidden="true" style={{ marginRight: 4 }} />
                  {maintainOpen ? '收起版本与内存保护' : '版本升级 / 内存保护'}
                </button>
              )}
              {editable && (member.activation_state === 'error' || member.activation_state === 'disabled' || hasFailure) && (
                <button
                  type="button"
                  disabled={Boolean(busy) || !isRetryable || !installerReady}
                  title={!installerReady ? '安装组件待升级或安全进程未部署组件' : !isRetryable ? '当前失败原因需先在主机上处理冲突或系统限制后再重试' : undefined}
                  onClick={() => void retry()}
                >
                  {busy === 'retry' ? '重试中…' : member.activation_state === 'disabled' ? '重新激活' : '重试激活'}
                </button>
              )}
              {editable && member.activation_state !== 'disabled' && member.activation_state !== 'removing' && (
                <button
                  type="button"
                  className="ghost"
                  disabled={Boolean(busy)}
                  onClick={() => {
                    if (references.length > 0) setImpactAction('deactivate')
                    else void runDeactivateOrRemove('deactivate', false)
                  }}
                >
                  停用
                </button>
              )}
              {editable && (
                <button
                  type="button"
                  className="ghost danger-text"
                  disabled={Boolean(busy)}
                  onClick={() => setImpactAction('remove')}
                >
                  移除注册
                </button>
              )}
            </div>
          )}

          {maintainOpen && editable && (
            <div className="mesh-inline-latency-box" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {!clientManageReady && (
                <div className="access-note warning" style={{ margin: 0 }}>
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>该服务器的 Agent 尚未升级至支持 CF Mesh 客户端通道切换与内存保护的版本，请先升级 Agent。</span>
                </div>
              )}
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                <span className="mesh-inline-activate-label">客户端通道</span>
                <div style={{ minWidth: 180 }}>
                  <Select
                    aria-label="CF Mesh 客户端目标通道"
                    value={targetChannel}
                    onChange={e => setTargetChannel(e.target.value === 'beta' ? 'beta' : 'stable')}
                    disabled={Boolean(busy) || !clientManageReady || !installerReady}
                  >
                    <option value="stable">Stable（官方正式版）</option>
                    <option value="beta">Beta（官方测试版，含内存修复）</option>
                  </Select>
                </div>
                <label className="mesh-latency-option-group" style={{ cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={syncMemoryOnUpgrade}
                    onChange={e => setSyncMemoryOnUpgrade(e.target.checked)}
                    disabled={Boolean(busy)}
                  />
                  <span>升级时同步应用下方内存上限</span>
                </label>
                <button
                  type="button"
                  disabled={Boolean(busy) || !clientManageReady || !installerReady}
                  title={!installerReady ? (installerSkippedStealth ? '安全进程模式未部署安装组件，无法在线升级软件包' : '安装组件待升级') : undefined}
                  onClick={() => void runUpgradeClient()}
                >
                  {busy === 'upgrade' ? '升级中…' : `切换并更新（${targetChannel === 'beta' ? 'Beta' : 'Stable'}）`}
                </button>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                <span className="mesh-inline-activate-label">内存上限</span>
                <input
                  type="number"
                  aria-label="warp-svc 内存上限 MiB"
                  min={0}
                  max={8192}
                  step={32}
                  style={{ width: 110 }}
                  value={targetMemoryLimitMB}
                  onChange={e => setTargetMemoryLimitMB(Math.max(0, Math.min(8192, Number(e.target.value) || 0)))}
                  disabled={Boolean(busy) || !clientManageReady}
                />
                <span className="muted" style={{ fontSize: 12 }}>MiB（0 为关闭，推荐 384）</span>
                <button
                  type="button"
                  className="ghost"
                  disabled={Boolean(busy) || !clientManageReady}
                  onClick={() => void runConfigureMemoryGuard(targetMemoryLimitMB)}
                >
                  {busy === 'memory_guard' ? '应用中…' : targetMemoryLimitMB > 0 ? '仅应用内存上限并重启 warp-svc' : '关闭内存上限'}
                </button>
              </div>
              <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                升级或变更内存上限后会重启 warp-svc 并自动重新核验 Mesh 路由与主控连通性（保留现有节点注册，不影响代理拓扑配置）。
              </p>
            </div>
          )}

          {latencyOpen && member.activation_state === 'active' && (
            <div className="mesh-inline-latency-box">
              <div className="mesh-inline-latency-controls">
                <span className="mesh-inline-activate-label">对端节点</span>
                <div className="mesh-inline-latency-select">
                  <Select
                    aria-label="选择 CF Mesh 对端节点"
                    value={latencyPeerID}
                    onChange={e => {
                      setLatencyPeerID(Number(e.target.value))
                      setLatencyResult(null)
                      setLatencyError('')
                    }}
                    disabled={loadingPeers || testingLatency || peerMembers.length === 0}
                  >
                    {loadingPeers ? (
                      <option value={0}>正在加载同网络节点…</option>
                    ) : peerMembers.length === 0 ? (
                      <option value={0}>同网络下暂无其他已激活节点</option>
                    ) : (
                      peerMembers.map(p => (
                        <option key={p.server_id} value={p.server_id}>
                          {(p.server_name || `服务器 #${p.server_id}`)}
                          {p.mesh_ip ? ` (${p.mesh_ip})` : ''}
                          {!p.online || p.report_stale ? ' [离线]' : ''}
                          {peerLatencyReady && peerLatencyReady[p.server_id] === false ? ' [Agent 需升级]' : ''}
                        </option>
                      ))
                    )}
                  </Select>
                </div>
                <label className="mesh-latency-option-group" style={{ cursor: 'pointer', fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={latencyBidirectional}
                    onChange={e => setLatencyBidirectional(e.target.checked)}
                    disabled={testingLatency}
                  />
                  <span>双向</span>
                </label>
                <button
                  type="button"
                  disabled={testingLatency || loadingPeers || !latencyPeerID}
                  onClick={() => void runPeerLatency()}
                >
                  {testingLatency ? '测试中…' : '开始测试'}
                </button>
              </div>
              {latencyError && (
                <div className="access-note danger" style={{ margin: 0 }}>
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>{latencyError}</span>
                </div>
              )}
              {latencyResult && (
                <div className="mesh-latency-results">
                  <MeshLatencyLegCard
                    leg={latencyResult.forward}
                    sourceRegionCode={serverRegionByID[latencyResult.forward.source_server_id]}
                    targetRegionCode={serverRegionByID[latencyResult.forward.target_server_id]}
                  />
                  {latencyResult.reverse && (
                    <MeshLatencyLegCard
                      leg={latencyResult.reverse}
                      sourceRegionCode={serverRegionByID[latencyResult.reverse.source_server_id]}
                      targetRegionCode={serverRegionByID[latencyResult.reverse.target_server_id]}
                    />
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      <AnimatePresence>
        {impactAction && (
          <MotionDialogPanel
            className="mesh-dialog"
            onCancel={() => { if (!busy) setImpactAction(null) }}
            aria-labelledby="server-mesh-impact-title"
            ariaLabel="CF Mesh 影响确认"
          >
            <header className="dialog-head">
              <div>
                <h2 id="server-mesh-impact-title">
                  {impactAction === 'deactivate' ? '停用 CF Mesh 影响确认' : '移除 CF Mesh 注册确认'}
                </h2>
                <p className="muted">
                  {impactAction === 'deactivate'
                    ? '停用将断开本机 CF Mesh 客户端并保留节点身份。'
                    : '移除注册将删除本机注册并撤销 Cloudflare 云端节点，重新激活需重新核验身份。'}
                </p>
              </div>
              <button
                type="button"
                className="ghost dialog-close icon-button"
                onClick={() => setImpactAction(null)}
                disabled={Boolean(busy)}
                aria-label="关闭"
                title="关闭"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </header>
            <div className="dialog-body mesh-dialog-body">
              {references.length > 0 ? (
                <>
                  <div className="access-note warning">
                    <AlertTriangle size={15} aria-hidden="true" />
                    <span>检测到 {references.length} 条代理路径正在引用该服务器的 CF Mesh（含禁用或待部署路径）。系统不会自动改回公网直连：你可以先在拓扑中解除引用，或显式停用受影响路径后再继续。</span>
                  </div>
                  <div className="mesh-ref-list">
                    {references.map(ref => (
                      <div key={ref.step_id} className="mesh-ref-item">
                        <strong>{ref.path_name}</strong> · 第 {ref.position} 跳 · {ref.path_enabled ? '已启用' : '已禁用'}
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <div className="access-note ok">
                  <CheckCircle2 size={15} aria-hidden="true" />
                  <span>当前没有任何代理路径引用该服务器的 CF Mesh。</span>
                </div>
              )}
            </div>
            <footer className="dialog-actions">
              <button type="button" className="ghost" onClick={() => setImpactAction(null)} disabled={Boolean(busy)}>取消</button>
              {references.length > 0 ? (
                <button type="button" className="danger-button" disabled={Boolean(busy)} onClick={() => void runDeactivateOrRemove(impactAction, true)}>
                  {busy ? '处理中…' : '停用受影响路径并继续'}
                </button>
              ) : (
                <button
                  type="button"
                  className={impactAction === 'remove' ? 'danger-button' : undefined}
                  disabled={Boolean(busy)}
                  onClick={() => void runDeactivateOrRemove(impactAction, false)}
                >
                  {busy ? '处理中…' : impactAction === 'remove' ? '确认移除注册' : '确认停用'}
                </button>
              )}
            </footer>
          </MotionDialogPanel>
        )}
      </AnimatePresence>
    </div>
  )
}
