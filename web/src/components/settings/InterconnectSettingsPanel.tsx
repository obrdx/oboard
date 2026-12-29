import React, { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence } from 'motion/react'
import { CheckCircle2, Network, Plus, RefreshCw, ShieldAlert, Trash2, Wrench, X } from 'lucide-react'
import { FormField } from '../ui/form-field'
import { MotionDialogPanel } from '../ui/motion'
import { Select } from '../ui/select'
import { SettingsGroup } from './SettingsLayout'
import {
  meshChannelLabel,
  unwrapInterconnectOperation,
  type CFMeshAccountCheckResult,
  type InterconnectManagedScope,
  type InterconnectNetwork,
  type MeshCloudCleanup,
} from '../interconnect/types'
import '../interconnect/interconnect.css'

const defaultScope: InterconnectManagedScope = {
  manage_device_profile: true,
  manage_connectivity: true,
  manage_gateway_proxy: true,
  manage_gateway_policy: true,
  tos_accepted: false,
  client_channel: 'stable',
  warp_memory_limit_mb: 384,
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
  const [deletingID, setDeletingID] = useState<number>(0)
  const checkReqSeqRef = useRef<number>(0)

  const closeCheckModal = () => {
    checkReqSeqRef.current += 1
    setCheckModal(null)
  }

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
        client_channel: net.managed_scope?.client_channel || 'stable',
        warp_memory_limit_mb: typeof net.managed_scope?.warp_memory_limit_mb === 'number' ? net.managed_scope.warp_memory_limit_mb : 0,
      },
    })
    setEditorOpen(true)
  }

  const saveDraft = async (e: React.FormEvent) => {
    e.preventDefault()
    if (saving) return
    const name = draft.name.trim()
    const accountID = draft.account_id.trim()
    const organization = draft.organization.trim().replace(/^https?:\/\//i, '').replace(/\.cloudflareaccess\.com\/?$/i, '').trim()
    const apiToken = draft.api_token.trim()
    if (!name || !accountID || !organization || (!draft.id && !apiToken)) {
      notify('请填写完整的互联网络名称、Account ID、组织名与 API Token', 'warning')
      return
    }
    setSaving(true)
    try {
      const payload: Record<string, any> = {
        name,
        account_id: accountID,
        organization,
        mesh_cidr: draft.mesh_cidr.trim() || '100.96.0.0/12',
        managed_scope: draft.managed_scope,
      }
      if (apiToken) {
        payload.api_token = apiToken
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
    const seq = ++checkReqSeqRef.current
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
        ...(apply ? {} : { readOnly: true }),
      })
      if (seq !== checkReqSeqRef.current) return
      const operation = unwrapInterconnectOperation(res)
      const check: Partial<CFMeshAccountCheckResult> | undefined = operation?.check
      if (
        typeof check?.ready !== 'boolean' ||
        !Array.isArray(check.changes) ||
        !check.changes.every(change => typeof change?.resource === 'string' &&
          typeof change.detail === 'string' && typeof change.applied === 'boolean') ||
        !Array.isArray(check.conflicts) ||
        !check.conflicts.every(conflict => typeof conflict === 'string') ||
        (check.error !== undefined && typeof check.error !== 'string')
      ) {
        throw new Error('检查结果格式异常，无法确认初始化状态。请重新检查。')
      }
      const checkResult = check as CFMeshAccountCheckResult
      setCheckModal(prev => prev && prev.network.id === net.id ? {
        network: operation.network?.id === net.id ? operation.network : net,
        loading: false,
        applying: false,
        result: checkResult,
        error: checkResult.conflicts.length > 0 ? '' : (checkResult.error || ''),
      } : prev)
      if (apply && checkResult.ready) {
        notify(`互联网络「${net.name}」初始化已完成`, 'success')
      }
      await refresh()
    } catch (err: any) {
      if (seq !== checkReqSeqRef.current) return
      setCheckModal(prev => prev && prev.network.id === net.id ? {
        ...prev,
        loading: false,
        applying: false,
        result: null,
        error: err?.message || '检查失败',
      } : prev)
      await refresh()
    }
  }

  const removeNetwork = async (net: InterconnectNetwork) => {
    if (deletingID === net.id) return
    const ok = confirm
      ? await confirm({
          title: `删除互联网络「${net.name}」？`,
          message: '仅允许删除未被任何服务器成员或代理路径引用的互联网络配置。',
          confirmText: '删除',
          tone: 'danger',
        })
      : window.confirm(`确定删除互联网络「${net.name}」？`)
    if (!ok) return
    setDeletingID(net.id)
    try {
      await client.requestV2(`/interconnect/networks/${net.id}`, { method: 'DELETE' })
      notify('互联网络已删除', 'success')
      await refresh()
    } catch (err: any) {
      notify(err?.message || '删除互联网络失败', 'error')
    } finally {
      setDeletingID(0)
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
            <button type="button" onClick={openCreate}>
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
                      <button type="button" className="ghost danger-text" disabled={deletingID === net.id} onClick={() => void removeNetwork(net)}>
                        <Trash2 size={14} aria-hidden="true" />{deletingID === net.id ? '删除中…' : '删除'}
                      </button>
                    </div>
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginTop: 8, display: 'flex', gap: 16, flexWrap: 'wrap' }}>
                    <span>Account ID：{net.account_id}</span>
                    <span>API Token：{net.token_configured ? '已加密配置' : '未配置'}</span>
                    <span>默认通道：{meshChannelLabel(net.managed_scope?.client_channel) || 'Stable'}</span>
                    <span>warp-svc 内存上限：{net.managed_scope?.warp_memory_limit_mb ? `${net.managed_scope.warp_memory_limit_mb} MiB` : '未限制'}</span>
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

      <AnimatePresence>
        {editorOpen && (
          <MotionDialogPanel
            className="mesh-dialog"
            onCancel={() => { if (!saving) setEditorOpen(false) }}
            aria-labelledby="interconnect-network-editor-title"
            ariaLabel="互联网络配置"
          >
            <header className="dialog-head">
              <div>
                <h2 id="interconnect-network-editor-title">
                  {draft.id ? '编辑 Cloudflare Mesh 互联网络' : '新建 Cloudflare Mesh 互联网络'}
                </h2>
                <p className="muted">
                  请使用具备 Cloudflare One Connectors 与 Zero Trust 设备/策略权限的专用 API Token，不要复用普通 DNS Token。
                </p>
              </div>
              <button
                type="button"
                className="ghost dialog-close icon-button"
                onClick={() => setEditorOpen(false)}
                disabled={saving}
                aria-label="关闭"
                title="关闭"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </header>
            <div className="dialog-body mesh-dialog-body">
              <form id="interconnect-network-form" className="form labeled-form" onSubmit={saveDraft}>
                <details
                  open={!draft.id}
                  className="mesh-scope-box"
                  style={{ gridColumn: '1 / -1', fontSize: 12, lineHeight: 1.65 }}
                >
                  <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
                    Cloudflare API Token 权限与参数获取指引
                  </summary>
                  <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <div>
                      <strong>1. 创建入口：</strong>Cloudflare 控制台 → 右上角头像 <code>My Profile → API Tokens → Create Token → Create Custom Token</code>（也支持 <code>Manage Account → Account API Tokens</code>）。不要复用普通 DNS Token。
                    </div>
                    <div>
                      <strong>2. 所需权限（Permissions，均选 Account 级别）：</strong>
                      <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
                        <li><code>Account</code> → <code>Cloudflare One Connector: WARP</code> → <strong>Edit</strong>（若列表显示为 <code>Cloudflare One Connectors</code> 则选 <strong>Edit</strong>）：用于创建/删除服务器独立 Mesh 节点并获取 Connector Token。</li>
                        <li><code>Account</code> → <code>Zero Trust</code> → <strong>Edit</strong>：用于管理 OBoard 专用设备配置（MASQUE + Include Split Tunnel）、开启设备可达（<code>offramp_warp_enabled</code>）与 Gateway 放行规则。</li>
                      </ul>
                    </div>
                    <div>
                      <strong>3. 账户范围（Account Resources）：</strong>选择 <code>Include → 目标 Cloudflare 账户</code>。
                    </div>
                    <div>
                      <strong>4. 参数获取位置：</strong>
                      <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
                        <li><strong>Account ID</strong>：Cloudflare 控制台网址 <code>dash.cloudflare.com/&lt;Account ID&gt;/...</code> 中的 32 位十六进制字符串。</li>
                        <li><strong>Zero Trust 组织名</strong>：Zero Trust 控制台 → <code>Settings → Custom Pages / Team domain</code> 中 <code>&lt;组织名&gt;.cloudflareaccess.com</code> 的前缀部分。</li>
                      </ul>
                    </div>
                  </div>
                </details>
                <FormField label="名称" required full>
                  <input required value={draft.name} onChange={e => setDraft(d => ({ ...d, name: e.target.value }))} placeholder="例如 主网络" />
                </FormField>
                <FormField label="Cloudflare Account ID" required full hint="位于 dash.cloudflare.com/<Account ID> 地址栏或账户概览右侧。">
                  <input required value={draft.account_id} onChange={e => setDraft(d => ({ ...d, account_id: e.target.value }))} placeholder="32 位账户 ID" />
                </FormField>
                <FormField label="Zero Trust 组织名" required full hint="仅填写 <组织名>.cloudflareaccess.com 的前缀部分。">
                  <input required value={draft.organization} onChange={e => setDraft(d => ({ ...d, organization: e.target.value }))} placeholder="例如 my-team（不含 .cloudflareaccess.com）" />
                </FormField>
                <FormField
                  label="专用 API Token"
                  required={!draft.id}
                  full
                  hint={draft.id ? '留空表示保留当前已加密保存的 Token；需要 Account 级 Cloudflare One Connector: WARP (Edit) 与 Zero Trust (Edit) 权限。' : '需要 Account 级 Cloudflare One Connector: WARP (Edit) 与 Zero Trust (Edit) 权限；仅加密保存在 Controller，永不返回前端或下发给 Agent。'}
                >
                  <input
                    type="password"
                    required={!draft.id}
                    value={draft.api_token}
                    onChange={e => setDraft(d => ({ ...d, api_token: e.target.value }))}
                    placeholder={draft.id ? '留空保持不变' : '粘贴专用 Cloudflare API Token'}
                    autoComplete="new-password"
                  />
                </FormField>
                <FormField label="Mesh 私有网段" full hint="仅该网段经 CF Mesh 传输（Include Split Tunnel），默认 100.96.0.0/12。">
                  <input value={draft.mesh_cidr} onChange={e => setDraft(d => ({ ...d, mesh_cidr: e.target.value }))} placeholder="100.96.0.0/12" />
                </FormField>
                <FormField label="默认客户端通道" hint="新激活服务器默认安装的 Cloudflare 官方通道；已激活服务器可在节点设置中单独切换或批量升级（如灰度试用 Beta 修复内存增长）。">
                  <Select
                    aria-label="默认客户端通道"
                    value={draft.managed_scope.client_channel || 'stable'}
                    onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, client_channel: e.target.value } }))}
                  >
                    <option value="stable">Stable（官方正式版）</option>
                    <option value="beta">Beta（官方测试版，含最新内存修复）</option>
                  </Select>
                </FormField>
                <FormField label="warp-svc 内存上限（MiB）" hint="通过 systemd drop-in 限制 MemoryMax/MemoryHigh/MemorySwapMax 并在超限时自动重启 warp-svc；填 0 表示不限制，推荐 384。">
                  <input
                    type="number"
                    min={0}
                    max={8192}
                    step={32}
                    value={draft.managed_scope.warp_memory_limit_mb ?? 0}
                    onChange={e => {
                      const v = Math.max(0, Math.min(8192, Number(e.target.value) || 0))
                      setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, warp_memory_limit_mb: v } }))
                    }}
                    placeholder="384（0 为关闭）"
                  />
                </FormField>
                <div className="mesh-scope-box" style={{ gridColumn: '1 / -1' }}>
                  <strong>OBoard 托管范围与确认</strong>
                  <label className="mesh-scope-option">
                    <input type="checkbox" checked={draft.managed_scope.manage_device_profile} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_device_profile: e.target.checked } }))} />
                    <span>管理 OBoard 专用设备配置（MASQUE + 仅包含 Mesh 网段的 Include Split Tunnel）</span>
                  </label>
                  <label className="mesh-scope-option">
                    <input type="checkbox" checked={draft.managed_scope.manage_connectivity} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_connectivity: e.target.checked } }))} />
                    <span>管理账户设备可达与 ICMP 代理设置（offramp_warp_enabled / icmp_proxy_enabled）</span>
                  </label>
                  <label className="mesh-scope-option">
                    <input type="checkbox" checked={draft.managed_scope.manage_gateway_proxy} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_gateway_proxy: e.target.checked } }))} />
                    <span>管理账户 Gateway TCP/UDP 代理开关（gateway_proxy_enabled / gateway_udp_proxy_enabled）</span>
                  </label>
                  <label className="mesh-scope-option">
                    <input type="checkbox" checked={draft.managed_scope.manage_gateway_policy} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, manage_gateway_policy: e.target.checked } }))} />
                    <span>管理 OBoard 专用 Gateway Mesh 成员放行规则</span>
                  </label>
                  <label className="mesh-scope-option is-emphasis">
                    <input type="checkbox" checked={draft.managed_scope.tos_accepted} onChange={e => setDraft(d => ({ ...d, managed_scope: { ...d.managed_scope, tos_accepted: e.target.checked } }))} />
                    <span>我已阅读并确认 Cloudflare 官方客户端服务条款（允许后续服务器无交互注册）</span>
                  </label>
                </div>
              </form>
            </div>
            <footer className="dialog-actions">
              <button type="button" className="ghost" onClick={() => setEditorOpen(false)} disabled={saving}>取消</button>
              <button type="submit" form="interconnect-network-form" disabled={saving}>{saving ? '保存中…' : '保存'}</button>
            </footer>
          </MotionDialogPanel>
        )}
      </AnimatePresence>

      <AnimatePresence>
        {checkModal && (
          <MotionDialogPanel
            className="mesh-dialog"
            onCancel={() => { if (!checkModal.applying) closeCheckModal() }}
            aria-labelledby="interconnect-account-check-title"
            ariaLabel="账户初始化检查"
          >
            <header className="dialog-head">
              <div>
                <h2 id="interconnect-account-check-title">账户初始化检查：{checkModal.network.name}</h2>
                <p className="muted">校验 Cloudflare 账户权限、设备配置与潜在策略冲突。</p>
              </div>
              <button
                type="button"
                className="ghost dialog-close icon-button"
                onClick={closeCheckModal}
                disabled={checkModal.applying}
                aria-label="关闭"
                title="关闭"
              >
                <X size={16} aria-hidden="true" />
              </button>
            </header>
            <div className="dialog-body mesh-dialog-body">
              {checkModal.loading ? (
                <p className="muted">正在检查 Cloudflare 账户权限、设备配置与潜在策略冲突…</p>
              ) : (
                <>
                  {checkModal.error && (
                    <div className="access-note danger"><ShieldAlert size={15} aria-hidden="true" /><span>{checkModal.error}</span></div>
                  )}
                  {checkModal.result?.conflicts && checkModal.result.conflicts.length > 0 && (
                    <div className="access-note danger">
                      <ShieldAlert size={15} aria-hidden="true" />
                      <div>
                        <strong>检测到账户级策略冲突，已阻止自动修改</strong>
                        {checkModal.result.conflicts.map((c, i) => <div key={i}>{c}</div>)}
                      </div>
                    </div>
                  )}
                  {checkModal.result && checkModal.result.ready && checkModal.result.changes.length === 0 && checkModal.result.conflicts.length === 0 && !checkModal.error && (
                    <div className="access-note ok">
                      <CheckCircle2 size={15} aria-hidden="true" />
                      <span>Cloudflare 账户配置已满足 OBoard CF Mesh 要求，无需额外修改。</span>
                    </div>
                  )}
                  {checkModal.result && checkModal.result.changes.length > 0 && (
                    <>
                      <strong style={{ fontSize: 13 }}>
                        {checkModal.result.applied && checkModal.result.ready
                          ? '已完成以下托管配置变更：'
                          : '将创建或更新的托管配置（不会覆盖无关业务规则）：'}
                      </strong>
                      <div className="mesh-change-list">
                        {checkModal.result.changes.map((ch, idx) => (
                          <div key={idx} className="mesh-change-item">
                            <div className="mesh-change-head">
                              <strong>{ch.resource}</strong>
                              <span className={`status-pill ${ch.applied ? 'ok' : 'warning'}`}>{ch.applied ? '已应用' : '待应用'}</span>
                            </div>
                            <div className="muted mesh-change-detail">{ch.detail}</div>
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </>
              )}
            </div>
            <footer className="dialog-actions">
              <button type="button" className="ghost" onClick={closeCheckModal} disabled={checkModal.applying}>关闭</button>
              {!checkModal.loading && !checkModal.error && checkModal.result && !checkModal.result.ready && checkModal.result.conflicts.length === 0 && (
                <button type="button" disabled={checkModal.applying} onClick={() => void runCheck(checkModal.network, true)}>
                  {checkModal.applying ? '应用中…' : '确认并初始化'}
                </button>
              )}
            </footer>
          </MotionDialogPanel>
        )}
      </AnimatePresence>
    </section>
  )
}
