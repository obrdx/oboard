import React, { useEffect, useState } from 'react'
import { CheckCircle2, Network, X, XCircle } from 'lucide-react'
import { FormField } from '../ui/form-field'
import { MotionDialogPanel } from '../ui/motion'
import { Select } from '../ui/select'
import type { Server } from '../proxy-path/types'
import { meshActivationLabel, meshFailureLabel, type InterconnectNetwork, type ServerMeshMember } from '../interconnect/types'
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

function activationTone(state?: string): string {
  if (state === 'active') return 'ok'
  if (state === 'error') return 'danger'
  if (state === 'activating' || state === 'disable_pending') return 'warning'
  return ''
}

export function BatchMeshActivateDialog({
  servers,
  client,
  notify,
  onClose,
  onDone,
}: {
  servers: Server[]
  client: any
  notify: (message: string, tone?: any) => void
  onClose: () => void
  onDone?: () => void
}) {
  const [loading, setLoading] = useState(true)
  const [networks, setNetworks] = useState<InterconnectNetwork[]>([])
  const [members, setMembers] = useState<Record<number, ServerMeshMember>>({})
  const [installerReadyByServer, setInstallerReadyByServer] = useState<Record<number, boolean> | null>(null)
  const [installerSkippedStealth, setInstallerSkippedStealth] = useState<Record<number, boolean>>({})
  const [networkID, setNetworkID] = useState<number>(0)
  const [selected, setSelected] = useState<Record<number, boolean>>({})
  const [submitting, setSubmitting] = useState(false)
  const [results, setResults] = useState<BatchItemResult[] | null>(null)
  const [retryingID, setRetryingID] = useState<number>(0)
  const [retryingFailedBatch, setRetryingFailedBatch] = useState(false)

  useEffect(() => {
    let active = true
    setLoading(true)
    void (async () => {
      try {
        const res = await client.requestV2('/interconnect/servers')
        if (!active) return
        const nets: InterconnectNetwork[] = Array.isArray(res?.networks) ? res.networks : []
        const memList: ServerMeshMember[] = Array.isArray(res?.members) ? res.members : []
        const map: Record<number, ServerMeshMember> = {}
        for (const m of memList) map[m.server_id] = m
        setNetworks(nets)
        setMembers(map)
        if (res?.server_installer_ready && typeof res.server_installer_ready === 'object') {
          const readyMap: Record<number, boolean> = {}
          for (const [k, v] of Object.entries(res.server_installer_ready)) {
            readyMap[Number(k)] = Boolean(v)
          }
          setInstallerReadyByServer(readyMap)
        } else {
          setInstallerReadyByServer(null)
        }
        setInstallerSkippedStealth(res?.server_installer_skipped_stealth || {})
        setNetworkID(nets[0]?.id || 0)
      } catch (err: any) {
        if (active) notify(err?.message || '读取互联网络信息失败', 'error')
      } finally {
        if (active) setLoading(false)
      }
    })()
    return () => { active = false }
  }, [client, notify])

  const isInstallerPending = (serverID: number) =>
    installerReadyByServer !== null && installerReadyByServer[serverID] === false && members[serverID]?.activation_state !== 'active'
  const eligibleServers = servers.filter(s => members[s.id]?.activation_state !== 'active' && !isInstallerPending(s.id))
  const allEligibleSelected = eligibleServers.length > 0 && eligibleServers.every(s => selected[s.id])
  const selectedIDs = servers.filter(s => selected[s.id]).map(s => s.id)
  const serverNameByID = Object.fromEntries(servers.map(s => [s.id, s.name]))
  const close = () => { if (!submitting) onClose() }

  const toggleAllEligible = () => {
    const next: Record<number, boolean> = {}
    if (!allEligibleSelected) {
      for (const s of eligibleServers) next[s.id] = true
    }
    setSelected(next)
  }

  const runBatch = async () => {
    if (!networkID || selectedIDs.length === 0 || submitting) return
    setSubmitting(true)
    try {
      const res = await client.requestV2('/interconnect/servers/batch-activate', {
        method: 'POST',
        body: JSON.stringify({ network_id: networkID, server_ids: selectedIDs }),
      })
      const items: BatchItemResult[] = Array.isArray(res?.results) ? res.results : []
      setResults(items)
      notify(`已提交 ${res?.succeeded || 0} 台激活，失败 ${res?.failed || 0} 台`, res?.failed ? 'warning' : 'success')
      onDone?.()
    } catch (err: any) {
      notify(err?.message || '批量激活失败', 'error')
    } finally {
      setSubmitting(false)
    }
  }

  const retryOne = async (serverID: number) => {
    setRetryingID(serverID)
    try {
      const res = await client.requestV2(`/interconnect/servers/${serverID}/retry`, {
        method: 'POST',
        body: '{}',
      })
      setResults(prev => prev ? prev.map(item => item.server_id === serverID ? { server_id: serverID, ok: true, operation_id: res?.operation?.id } : item) : prev)
      notify(`服务器 ${serverNameByID[serverID] || serverID} 已重新发起激活`, 'success')
      onDone?.()
    } catch (err: any) {
      setResults(prev => prev ? prev.map(item => item.server_id === serverID ? { ...item, ok: false, error: err?.message || '重试失败' } : item) : prev)
    } finally {
      setRetryingID(0)
    }
  }

  const retryableFailedIDs = (results || [])
    .filter(item => !item.ok && item.retryable !== false)
    .map(item => item.server_id)

  const retryFailedOnly = async () => {
    if (!networkID || retryableFailedIDs.length === 0 || retryingFailedBatch) return
    setRetryingFailedBatch(true)
    try {
      const res = await client.requestV2('/interconnect/servers/batch-activate', {
        method: 'POST',
        body: JSON.stringify({
          network_id: networkID,
          server_ids: retryableFailedIDs,
          retry_failed_only: true,
        }),
      })
      const updatedItems: BatchItemResult[] = Array.isArray(res?.results) ? res.results : []
      const byID = new Map(updatedItems.map(item => [item.server_id, item]))
      setResults(prev => prev ? prev.map(item => byID.get(item.server_id) || item) : updatedItems)
      notify(`已仅重试 ${retryableFailedIDs.length} 台失败节点：成功 ${res?.succeeded || 0} 台，失败 ${res?.failed || 0} 台`, res?.failed ? 'warning' : 'success')
      onDone?.()
    } catch (err: any) {
      notify(err?.message || '重试失败节点失败', 'error')
    } finally {
      setRetryingFailedBatch(false)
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
            <span>批量激活 CF Mesh</span>
          </h2>
          <p className="muted">
            每台服务器独立执行并记录结果。部分失败时已成功服务器保留激活状态，失败项可单独重试。激活不会改变任何现有代理拓扑路径。
          </p>
        </div>
        <button
          type="button"
          className="ghost dialog-close icon-button"
          onClick={close}
          disabled={submitting}
          aria-label="关闭"
          title="关闭"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </header>

      <div className="dialog-body mesh-dialog-body">
        <FormField label="目标互联网络" full>
          <Select
            id="batch-mesh-network"
            aria-label="目标互联网络"
            value={networkID}
            onChange={e => setNetworkID(Number(e.target.value))}
            disabled={submitting || loading || networks.length === 0}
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

        {!results ? (
          <>
            <div className="mesh-batch-toolbar">
              <span className="mesh-batch-count">已选 {selectedIDs.length} / {servers.length} 台服务器</span>
              <button
                type="button"
                className="ghost mesh-batch-select-all"
                onClick={toggleAllEligible}
                disabled={submitting || eligibleServers.length === 0}
              >
                {allEligibleSelected ? '取消全选' : '全选未激活服务器'}
              </button>
            </div>
            <div className="mesh-server-list">
              {servers.map(s => {
                const m = members[s.id]
                const isActive = m?.activation_state === 'active'
                const pendingInstaller = isInstallerPending(s.id)
                const isDisabled = isActive || pendingInstaller
                const isSelected = Boolean(selected[s.id])
                const tone = pendingInstaller ? 'warning' : activationTone(m?.activation_state)
                return (
                  <label
                    key={s.id}
                    className={`mesh-server-row${isSelected ? ' is-selected' : ''}${isDisabled ? ' is-disabled' : ''}`}
                  >
                    <span className="mesh-server-main">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        disabled={submitting || isDisabled}
                        onChange={e => setSelected(prev => ({ ...prev, [s.id]: e.target.checked }))}
                      />
                      <span className="mesh-server-name">{s.name}</span>
                      <span className="mesh-server-presence">
                        <span className={`mesh-presence-dot${s.status === 'online' ? ' is-online' : ''}`} aria-hidden="true" />
                        {s.status === 'online' ? '在线' : '离线'}
                      </span>
                    </span>
                    <span className={`status-pill${tone ? ` ${tone}` : ''}`}>
                      {pendingInstaller ? (installerSkippedStealth[s.id] ? '安全进程未部署组件' : '安装组件待升级') : meshActivationLabel(m?.activation_state)}
                    </span>
                  </label>
                )
              })}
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
                    <strong>{serverNameByID[item.server_id] || `服务器 #${item.server_id}`}</strong>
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
                    disabled={retryingID === item.server_id || retryingFailedBatch || item.retryable === false}
                    title={item.retryable === false ? '该失败需先人工处理后再试' : undefined}
                    onClick={() => void retryOne(item.server_id)}
                  >
                    {retryingID === item.server_id ? '重试中…' : item.retryable === false ? '需人工处理' : '重试'}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <footer className="dialog-actions">
        <button type="button" className="ghost" onClick={close} disabled={submitting || retryingFailedBatch}>关闭</button>
        {!results ? (
          <button
            type="button"
            disabled={submitting || !networkID || selectedIDs.length === 0}
            onClick={() => void runBatch()}
          >
            {submitting ? '提交中…' : `开始激活（${selectedIDs.length} 台）`}
          </button>
        ) : retryableFailedIDs.length > 0 ? (
          <button
            type="button"
            disabled={retryingFailedBatch || retryingID !== 0}
            onClick={() => void retryFailedOnly()}
          >
            {retryingFailedBatch ? '正在重试失败节点…' : `仅重试失败节点（${retryableFailedIDs.length} 台）`}
          </button>
        ) : null}
      </footer>
    </MotionDialogPanel>
  )
}
