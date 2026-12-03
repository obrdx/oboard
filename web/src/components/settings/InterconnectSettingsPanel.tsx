import React, { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, Network, Plus, RefreshCw, ShieldAlert, Trash2, Wrench } from 'lucide-react'
import { MotionDialogPanel } from '../ui/motion'
import { SettingsGroup, SettingsRow } from './SettingsLayout'
import type {
  CFMeshAccountCheckResult,
  InterconnectManagedScope,
  InterconnectNetwork,
  MeshCloudCleanup,
} from '../interconnect/types'

const defaultScope: InterconnectManagedScope = {
  manage_device_profile: true,
  manage_connectivity: true,
  manage_gateway_proxy: true,
  manage_gateway_policy: true,
  tos_accepted: false,
}

type NetworkDraft = {
  id?: number
  name: string
  account_id: string
  organization: string
  api_token: string
  mesh_cidr: string
  managed_scope: InterconnectManagedScope
}

function emptyDraft(): NetworkDraft {
  return {
    name: '主网络',
    account_id: '',
    organization: '',
    api_token: '',
    mesh_cidr: '100.96.0.0/12',
    managed_scope: { ...defaultScope },
  }
}

function networkStatusMeta(status: string): { label: string; tone: string } {
  switch (status) {
    case 'ready': return { label: '已就绪', tone: 'ok' }
    case 'conflict': return { label: '策略冲突', tone: 'danger' }
    case 'error': return { label: '检查失败', tone: 'danger' }
    default: return { label: '待初始化', tone: 'warning' }
  }
}

export function InterconnectSettingsPanel({
  client,
  notify,
  confirm,
}: {
  client: any
  notify: (message: string, tone?: 'success' | 'warning' | 'danger' | 'error' | 'info') => void
  confirm?: (options: any) => Promise<boolean>
}) {
  const [networks, setNetworks] = useState<InterconnectNetwork[]>([])
  const [cleanups, setCleanups] = useState<MeshCloudCleanup[]>([])
  const [loading, setLoading] = useState(true)
  const [editorOpen, setEditorOpen] = useState(false)
  const [draft, setDraft] = useState<NetworkDraft>(() => emptyDraft())
  const [saving, setSaving] = useState(false)
  const [checkModal, setCheckModal] = useState<{
    network: InterconnectNetwork
    loading: boolean
    applying: boolean
    result: CFMeshAccountCheckResult | null
    error: string
  } | null>(null)
  const [retryingCleanupID, setRetryingCleanupID] = useState<number>(0)

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const res = await client.requestV2('/interconnect/networks')
      setNetworks(Array.isArray(res?.networks) ? res.networks : [])
      setCleanups(Array.isArray(res?.cleanups) ? res.cleanups : [])
    } catch (err: any) {
      notify(err?.message || '读取互联网络配置失败', 'error')
    } finally {
      setLoading(false)
    }
  }, [client, notify])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const openCreate = () => {
    setDraft(emptyDraft())
    setEditorOpen(true)
  }

  const openEdit = (net: InterconnectNetwork) => {
    setDraft({
      id: net.id,
      name: net.name,
      account_id: net.account_id,
      organization: net.organization,
      api_token: '',
      mesh_cidr: net.mesh_cidr || '100.96.0.0/12',
      managed_scope: {
        ...defaultScope,
        ...(net.managed_scope || {}),
      },
    })
    setEditorOpen(true)
  }

  const saveDraft = async (e: React.FormEvent) => {
    e.preventDefault()
    if (saving) return
    setSaving(true)
    try {
      const payload: Record<string, any> = {
        name: draft.name.trim(),
        account_id: draft.account_id.trim(),
        organization: draft.organization.trim(),
        mesh_cidr: draft.mesh_cidr.trim() || '100.96.0.0/12',
        managed_scope: draft.managed_scope,
      }
      if (draft.api_token.trim()) {
        payload.api_token = draft.api_token.trim()
      }
      if (draft.id) {
        await client.requestV2(`/interconnect/networks/${draft.id}`, {
          method: 'PATCH',
          body: JSON.stringify(payload),
        })
        notify('互联网络配置已更新', 'success')
      } else {
        await client.requestV2('/interconnect/networks', {
          method: 'POST',
          body: JSON.stringify(payload),
        })
        notify('互联网络配置已创建，请执行初始化检查', 'success')
      }
      setEditorOpen(false)
      await refresh()
    } catch (err: any) {
      notify(err?.message || '保存互联网络配置失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const runCheck = async (net: InterconnectNetwork, apply: boolean) => {
    setCheckModal(prev => ({
      network: net,
      loading: !apply,
      applying: apply,
      result: prev?.network.id === net.id ? prev.result : null,
      error: '',
    }))
    try {
      const res = await client.requestV2(`/interconnect/networks/${net.id}/check`, {
        method: 'POST',
        body: JSON.stringify({ apply }),
      })
      const checkResult = (res?.check || res) as CFMeshAccountCheckResult
      setCheckModal({
        network: res?.network || net,
        loading: false,
        applying: false,
        result: checkResult,
        error: checkResult?.error || '',
      })
      if (apply && checkResult?.ready) {
        notify(`互联网络「${net.name}」初始化已完成`, 'success')
      }
      await refresh()
    } catch (err: any) {
      setCheckModal(prev => prev ? { ...prev, loading: false, applying: false, error: err?.message || '检查失败' } : null)
      await refresh()
    }
  }

  const removeNetwork = async (net: InterconnectNetwork) => {
    const ok = confirm
      ? await confirm({
          title: `删除互联网络「${net.name}」？`,
          message: '仅允许删除未被任何服务器成员或代理路径引用的互联网络配置。',
          confirmText: '删除',
          danger: true,
        })
      : window.confirm(`确定删除互联网络「${net.name}」？`)
    if (!ok) return
    try {
      await client.requestV2(`/interconnect/networks/${net.id}`, { method: 'DELETE' })
      notify('互联网络已删除', 'success')
      await refresh()
    } catch (err: any) {
      notify(err?.message || '删除互联网络失败', 'error')
    }
  }

  const retryCleanup = async (item: MeshCloudCleanup) => {
    setRetryingCleanupID(item.id)
    try {
      await client.requestV2(`/interconnect/cleanups/${item.id}/retry`, { method: 'POST', body: '{}' })
      notify(`云端节点 ${item.cf_node_id} 已清理`, 'success')
      await refresh()
    } catch (err: any) {
      notify(err?.message || '重试云端清理失败', 'error')
      await refresh()
    } finally {
      setRetryingCleanupID(0)
    }
  }

  return (
    <section id="settings-panel-interconnect" className="settings-card">
      <SettingsGroup
        title="互联网络（Cloudflare Mesh）"
        description="将 Cloudflare Mesh 配置为服务器间可选互联通道。使用独立的 Mesh 专用 API Token，不复用 DNS 凭据；新服务器默认不自动激活。"
        actions={
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="ghost" onClick={() => void refresh()} disabled={loading}>
              <RefreshCw size={14} aria-hidden="true" />刷新
            </button>
            <button type="button" className="btn primary" onClick={openCreate}>
              <Plus size={14} aria-hidden="true" />新建互联网络
            </button>
          </div>
        }
      >
        {loading && !networks.length ? (
          <p className="muted">正在加载互联网络配置…</p>
        ) : !networks.length ? (
          <div className="access-note">
            <Network size={16} />
            <div>
              <strong>尚未配置 Cloudflare Mesh 互联网络</strong>
              <span>创建配置并完成账户初始化检查后，管理员可在服务器设置中主动激活单台或批量服务器，随后在代理拓扑连接线右键菜单中勾选“通过 CF Mesh 连接”。</span>
            </div>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {networks.map(net => {
              const badge = networkStatusMeta(net.status)
              return (
                <div key={net.id} className="surface-card" style={{ padding: '14px 16px', borderRadius: 12, border: '1px solid var(--border)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                      <strong>{net.name}</strong>
                      <span className={`status-pill ${badge.tone}`}>{badge.label}</span>
                      <span className="muted" style={{ fontSize: 12 }}>组织：{net.organization} · 网段：{net.mesh_cidr}</span>
                      <span className="muted" style={{ fontSize: 12 }}>成员：{net.active_count || 0} 已激活 / {net.member_count || 0} 总计</span>
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <button type="button" className="ghost" onClick={() => void runCheck(net, false)}>
                        <Wrench size={14} aria-hidden="true" />初始化检查
                      </button>
                      <button type="button" className="ghost" onClick={() => openEdit(net)}>编辑</button>
                      <button type="button" className="ghost danger-text" onClick={() => void removeNetwork(net)}>
                        <Trash2 size={14} aria-hidden="true" />删除
                      </button>
                    </div>
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 8, display: 'flex', gap: 16, flexWrap: 'wrap' }}>
                    <span>Account ID：{net.account_id}</span>
                    <span>API Token：{net.token_configured ? '已加密配置' : '未配置'}</span>
                    <span>官方条款：{net.managed_scope?.tos_accepted ? '已确认' : '未确认（激活前需确认）'}</span>
                    {net.last_checked_at && <span>最近检查：{new Date(net.last_checked_at).toLocaleString()}</span>}
                  </div>
                  {net.last_error && (
                    <div className="access-note danger" style={{ marginTop: 10 }}>
                      <ShieldAlert size={15} />
                      <span>{net.last_error}</span>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </SettingsGroup>

      {cleanups.length > 0 && (
        <SettingsGroup
          title="待清理云端节点"
          description="激活失败、移除注册或删除服务器时未能立即撤销的 Cloudflare Mesh 节点会保留在此并持续追踪重试。"
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {cleanups.map(item => (
              <div key={item.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)' }}>
                <div style={{ fontSize: 13 }}>
                  <div><strong>{item.cf_node_id}</strong> <span className="muted">（原因：{item.reason} · 重试 {item.attempts} 次）</span></div>
                  {item.last_error && <div className="danger-text" style={{ fontSize: 12, marginTop: 2 }}>{item.last_error}</div>}
                </div>
                <button type="button" className="ghost" disabled={retryingCleanupID === item.id} onClick={() => void retryCleanup(item)}>
                  {retryingCleanupID === item.id ? '清理中…' : '重试清理'}
                </button>
              </div>
            ))}
          </div>
        </SettingsGroup>
      )}

      {editorOpen && (
        <MotionDialogPanel className="modal-panel" onCancel={() => { if (!saving) setEditorOpen(false) }} ariaLabel="互联网络配置">
          <form onSubmit={saveDraft} style={{ display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 560, width: '100%' }}>
              <div>
                <h3 style={{ margin: 0 }}>{draft.id ? '编辑 Cloudflare Mesh 互联网络' : '新建 Cloudflare Mesh 互联网络'}</h3>
                <p className="muted" style={{ margin: '4px 0 0', fontSize: 13 }}>请使用具备 Cloudflare One Connectors 与 Zero Trust 设备/策略权限的专用 API Token，不要复用普通 DNS Token。</p>
              </div>
              <SettingsRow label="名称">
                <input required value={draft.name} onChange={e => setDraft(d => ({ ...d, name: e.target.value }))} placeholder="例如 主网络" />
              </SettingsRow>
              <SettingsRow label="Cloudflare Account ID">
                <input required value={draft.account_id} onChange={e => setDraft(d => ({ ...d, account_id: e.target.value }))} placeholder="32 位账户 ID" />
              </SettingsRow>
              <SettingsRow label="Zero Trust 组织名">
                <input required value={draft.organization} onChange={e => setDraft(d => ({ ...d, organization: e.target.value }))} placeholder="例如 my-team（不含 .cloudflareaccess.com）" />
              </SettingsRow>
              <SettingsRow label="专用 API Token" description={draft.id ? '留空表示保留当前已加密保存的 Token。' : '仅加密保存在 Controller，永不返回前端或下发给 Agent。'}>
                <input
                  type="password"
                  required={!draft.id}
                  value={draft.api_token}
                  onChange={e => setDraft(d => ({ ...d, api_token: e.target.value }))}
                  placeholder={draft.id ? '留空保持不变' : '粘贴专用 Cloudflare API Token'}
                  autoComplete="new-password"
                />
              </SettingsRow>
              <SettingsRow label="Mesh 私有网段" description="仅该网段经 CF Mesh 传输（Include Split Tunnel），默认 100.96.0.0/12。">
                <input value={draft.mesh_cidr} onChange={e => setDraft(d => ({ ...d, mesh_cidr: e.target.value }))} placeholder="100.96.0.0/12" />
              </SettingsRow>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '10px 12px', borderRadius: 10, border: '1px solid var(--border)' }}>
                <strong style={{ fontSize: 13 }}>OBoard 托管范围与确认</strong>
                <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13 }}>
                  <input type="checkbox" checked={draft.managed_scope.manage_device_profile} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_device_profile: e.target.checked } }))} />
                  管理 OBoard 专用设备配置（MASQUE + 仅包含 Mesh 网段的 Include Split Tunnel）
                </label>
                <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13 }}>
                  <input type="checkbox" checked={draft.managed_scope.manage_connectivity} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_connectivity: e.target.checked } }))} />
                  管理账户设备可达设置（offramp_warp_enabled）
                </label>
                <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13 }}>
                  <input type="checkbox" checked={draft.managed_scope.manage_gateway_policy} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_gateway_policy: e.target.checked } }))} />
                  管理 OBoard 专用 Gateway Mesh 成员放行规则
                </label>
                <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 13, fontWeight: 500 }}>
                  <input type="checkbox" checked={draft.managed_scope.tos_accepted} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, tos_accepted: e.target.checked } }))} />
                  我已阅读并确认 Cloudflare 官方客户端服务条款（允许后续服务器无交互注册）
                </label>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="ghost" onClick={() => setEditorOpen(false)} disabled={saving}>取消</button>
                <button type="submit" className="btn primary" disabled={saving}>{saving ? '保存中…' : '保存'}</button>
              </div>
            </form>
          </MotionDialogPanel>
      )}

      {checkModal && (
        <MotionDialogPanel className="modal-panel" onCancel={() => { if (!checkModal.applying) setCheckModal(null) }} ariaLabel="账户初始化检查">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, maxWidth: 560, width: '100%' }}>
              <h3 style={{ margin: 0 }}>账户初始化检查：{checkModal.network.name}</h3>
              {checkModal.loading ? (
                <p className="muted">正在检查 Cloudflare 账户权限、设备配置与潜在策略冲突…</p>
              ) : (
                <>
                  {checkModal.error && (
                    <div className="access-note danger"><ShieldAlert size={15} /><span>{checkModal.error}</span></div>
                  )}
                  {checkModal.result?.conflicts && checkModal.result.conflicts.length > 0 && (
                    <div className="access-note danger">
                      <ShieldAlert size={15} />
                      <div>
                        <strong>检测到账户级策略冲突，已阻止自动修改</strong>
                        {checkModal.result.conflicts.map((c, i) => <div key={i}>{c}</div>)}
                      </div>
                    </div>
                  )}
                  {checkModal.result && checkModal.result.changes.length === 0 && !checkModal.error && (
                    <div className="access-note ok">
                      <CheckCircle2 size={15} />
                      <span>Cloudflare 账户配置已满足 OBoard CF Mesh 要求，无需额外修改。</span>
                    </div>
                  )}
                  {checkModal.result && checkModal.result.changes.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <strong style={{ fontSize: 13 }}>将创建或更新的托管配置（不会覆盖无关业务规则）：</strong>
                      {checkModal.result.changes.map((ch, idx) => (
                        <div key={idx} style={{ padding: '8px 10px', borderRadius: 8, border: '1px solid var(--border)', fontSize: 13 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                            <strong>{ch.resource}</strong>
                            <span className={`status-pill ${ch.applied ? 'ok' : 'warning'}`}>{ch.applied ? '已应用' : '待应用'}</span>
                          </div>
                          <div className="muted" style={{ marginTop: 4 }}>{ch.detail}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </>
              )}
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                <button type="button" className="ghost" onClick={() => setCheckModal(null)} disabled={checkModal.applying}>关闭</button>
                {!checkModal.loading && checkModal.result && !checkModal.result.ready && (!checkModal.result.conflicts || checkModal.result.conflicts.length === 0) && (
                  <button type="button" className="btn primary" disabled={checkModal.applying} onClick={() => void runCheck(checkModal.network, true)}>
                    {checkModal.applying ? '应用中…' : '确认并初始化'}
                  </button>
                )}
              </div>
            </div>
          </MotionDialogPanel>
      )}
    </section>
  )
}
