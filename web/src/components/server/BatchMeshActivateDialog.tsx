import React, { useEffect, useState } from 'react'
import { CheckCircle2, Network, XCircle } from 'lucide-react'
import { MotionDialogPanel } from '../ui/motion'
import type { Server } from '../proxy-path/types'
import { meshActivationLabel, type InterconnectNetwork, type ServerMeshMember } from '../interconnect/types'

type BatchItemResult = {
  server_id: number
  ok: boolean
  operation_id?: string
  error?: string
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
  const [networks, setNetworks] = useState<InterconnectNetwork[]>([])
  const [members, setMembers] = useState<Record<number, ServerMeshMember>>({})
  const [networkID, setNetworkID] = useState<number>(0)
  const [selected, setSelected] = useState<Record<number, boolean>>({})
  const [submitting, setSubmitting] = useState(false)
  const [results, setResults] = useState<BatchItemResult[] | null>(null)
  const [retryingID, setRetryingID] = useState<number>(0)

  useEffect(() => {
    void (async () => {
      try {
        const res = await client.requestV2('/interconnect/servers')
        const nets: InterconnectNetwork[] = Array.isArray(res?.networks) ? res.networks : []
        const memList: ServerMeshMember[] = Array.isArray(res?.members) ? res.members : []
        const map: Record<number, ServerMeshMember> = {}
        for (const m of memList) map[m.server_id] = m
        setNetworks(nets)
        setMembers(map)
        setNetworkID(nets[0]?.id || 0)
      } catch (err: any) {
        notify(err?.message || '读取互联网络信息失败', 'error')
      }
    })()
  }, [client, notify])

  const selectedIDs = servers.filter(s => selected[s.id]).map(s => s.id)
  const serverNameByID = Object.fromEntries(servers.map(s => [s.id, s.name]))

  const toggleAllEligible = () => {
    const eligible = servers.filter(s => members[s.id]?.activation_state !== 'active')
    const allChecked = eligible.length > 0 && eligible.every(s => selected[s.id])
    const next: Record<number, boolean> = {}
    if (!allChecked) {
      for (const s of eligible) next[s.id] = true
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
      const res = await client.requestV2(`/interconnect/servers/${serverID}/activate`, {
        method: 'POST',
        body: JSON.stringify({ network_id: networkID }),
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

  return (
    <MotionDialogPanel className="modal-panel" onCancel={() => { if (!submitting) onClose() }} ariaLabel="批量激活 CF Mesh">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 560, width: '100%' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Network size={18} aria-hidden="true" />
            <h3 style={{ margin: 0 }}>批量激活 CF Mesh</h3>
          </div>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            每台服务器独立执行并记录结果。部分失败时已成功服务器保留激活状态，失败项可单独重试。激活不会改变任何现有代理拓扑路径。
          </p>

          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <label htmlFor="batch-mesh-network" style={{ fontSize: 13 }}>目标互联网络</label>
            <select id="batch-mesh-network" value={networkID} onChange={e => setNetworkID(Number(e.target.value))} disabled={submitting || networks.length === 0}>
              {networks.length === 0 ? <option value={0}>尚未配置互联网络</option> : networks.map(n => <option key={n.id} value={n.id}>{n.name}（{n.organization}）</option>)}
            </select>
          </div>

          {!results ? (
            <>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: 12 }}>
                <span className="muted">已选 {selectedIDs.length} / {servers.length} 台服务器</span>
                <button type="button" className="link" onClick={toggleAllEligible}>全选未激活服务器</button>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 260, overflowY: 'auto' }}>
                {servers.map(s => {
                  const m = members[s.id]
                  const isActive = m?.activation_state === 'active'
                  return (
                    <label key={s.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 10px', borderRadius: 8, border: '1px solid var(--border)', cursor: 'pointer', fontSize: 13 }}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <input
                          type="checkbox"
                          checked={Boolean(selected[s.id])}
                          disabled={isActive}
                          onChange={e => setSelected(prev => ({ ...prev, [s.id]: e.target.checked }))}
                        />
                        <strong>{s.name}</strong>
                        <span className="muted" style={{ fontSize: 12 }}>{s.status === 'online' ? '在线' : '离线'}</span>
                      </span>
                      <span className={`status-pill ${isActive ? 'ok' : ''}`}>{meshActivationLabel(m?.activation_state)}</span>
                    </label>
                  )
                })}
              </div>
            </>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 280, overflowY: 'auto' }}>
              {results.map(item => (
                <div key={item.server_id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, padding: '8px 10px', borderRadius: 8, border: '1px solid var(--border)', fontSize: 13 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    {item.ok ? <CheckCircle2 size={15} className="ok-text" /> : <XCircle size={15} className="danger-text" />}
                    <div>
                      <strong>{serverNameByID[item.server_id] || `服务器 #${item.server_id}`}</strong>
                      <div className="muted" style={{ fontSize: 12 }}>{item.ok ? '已进入持久化激活流程' : item.error}</div>
                    </div>
                  </div>
                  {!item.ok && (
                    <button type="button" className="ghost" disabled={retryingID === item.server_id} onClick={() => void retryOne(item.server_id)}>
                      {retryingID === item.server_id ? '重试中…' : '重试'}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <button type="button" className="ghost" onClick={onClose} disabled={submitting}>关闭</button>
            {!results && (
              <button type="button" className="btn primary" disabled={submitting || !networkID || selectedIDs.length === 0} onClick={() => void runBatch()}>
                {submitting ? '提交中…' : `开始激活（${selectedIDs.length} 台）`}
              </button>
            )}
          </div>
        </div>
      </MotionDialogPanel>
  )
}
