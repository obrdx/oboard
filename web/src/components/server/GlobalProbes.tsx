import { useErrorToast, type ToastNotify } from "../ui/use-error-toast"
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { makeUUID } from "../../shared/browser-utils"
import { createPortal } from "react-dom"
import { Activity, ArrowRight, ChevronRight, Globe, Loader2, Plus, Route as RouteIcon, Search, ShieldAlert, Sparkles, Square, Trash2, Waypoints } from "lucide-react"
import { useRegisterPageRefresh } from "../../page-refresh-context"
import { Dialog } from "../ui/dialog"
import { FormField } from "../ui/form-field"
import { Select } from "../ui/select"
import type { Server } from "../proxy-path/types"
import { RegionFlag, serverRegionCode } from "../ui/RegionFlag"

type Client = { request: (path: string, init?: RequestInit & { readOnly?: boolean }) => Promise<any>; requestV2?: (path: string, init?: RequestInit & { readOnly?: boolean }) => Promise<any> }
type Kind = "ping" | "trace" | "best_path"
type Destination = { kind: "server" | "target"; server_id?: number; target?: string }
type ProbeRequest = { kind: Kind; target?: string; ip_family?: string; mode?: string; port?: number; all_servers?: boolean; server_ids?: number[]; source_server_id?: number; destination?: Destination; max_relays?: number; relay_penalty_ms?: number; relay_port?: number; count?: number }
type ServerResult = { server_id: number; server_name: string; status: string; error?: string; result?: any; finished_at: string }
export type GlobalProbeRun = { id: number; kind: Kind; request: ProbeRequest; status: string; error?: string; progress: { done: number; total: number }; result?: any; server_ids: number[]; requested_by: string; created_at: string; finished_at?: string; server_results?: ServerResult[] }
type TraceHop = { hop: number; address?: string; rtt_ms?: number; timeout: boolean; asn?: string; owner?: string; isp?: string; country?: string; province?: string; city?: string; source?: string }
type TraceSummary = { target: string; resolved_ip?: string; reached: boolean; truncated: boolean; hops: TraceHop[]; asn_path?: string[]; intercepted?: boolean }
type PathNode = { kind: "server" | "target"; server_id?: number; name: string; address: string }
type PathLeg = { from: number; to: number; avg_rtt_ms: number; loss_percent: number; method?: string; port?: number; port_fallback?: boolean }

const legMethod = (leg: PathLeg) => leg.method === "tcp" ? `TCP${leg.port ? ` :${leg.port}` : ""}${leg.port_fallback ? "（参考）" : ""}` : "ICMP"
type Tier = "excellent" | "good" | "fair"
type PathRoute = { rank: number; direct: boolean; nodes: PathNode[]; legs: PathLeg[]; total_ms: number; score: number; relays: number; improvement_ms?: number; tier?: Tier }
type Excluded = { server_id: number; name: string; reason: string }
type PathTrace = { leg: number; server_id: number; status: string; error?: string; trace?: TraceSummary }
type BestPathResult = { family: string; source: PathNode; destination: PathNode; max_relays: number; relay_penalty_ms: number; direct?: { avg_ms: number; loss_percent: number }; routes: PathRoute[]; traces: PathTrace[]; candidates: number; measured: number; mesh_size: number; excluded: Excluded[]; untrusted?: Excluded[]; unreachable?: Excluded[]; route_limit?: number; measured_at: string }

const kindMeta: Record<Kind, { title: string; description: string; icon: typeof Activity }> = {
  ping: { title: "Ping", description: "多台服务器同时测到目标的延迟与丢包", icon: Activity },
  trace: { title: "路由追踪", description: "逐跳路由与 ASN 归属，按路径归类", icon: Waypoints },
  best_path: { title: "最优路径", description: "经中转找到延迟最低的路线", icon: Sparkles },
}
const runStatusText: Record<string, string> = { running: "进行中", completed: "已完成", partial: "部分完成", failed: "失败", cancelled: "已取消" }
const runStatusTone: Record<string, string> = { completed: "online", partial: "warning", failed: "offline" }
const serverStatusText: Record<string, string> = { ok: "完成", failed: "失败", offline: "服务器离线", unsupported: "需要更新 Agent", busy: "诊断繁忙", timeout: "超时", cancelled: "已取消", intercepted: "疑似透明代理" }
const tierText: Record<Tier, string> = { excellent: "优", good: "良", fair: "一般" }
const tierHint: Record<Tier, string> = { excellent: "接近最优", good: "快于直连", fair: "慢于直连" }
const familyText: Record<string, string> = { auto: "自动", ipv4: "IPv4", ipv6: "IPv6" }
const protocolText: Record<string, string> = { oproto: "OProto", shadowsocks: "Shadowsocks", vless: "VLESS Reality", mieru: "Mieru", socks: "SOCKS5" }
const date = (value?: string) => value ? new Date(value).toLocaleString() : "—"
const ms = (value?: number) => value === undefined || value === null ? "—" : `${Math.round(value * 10) / 10} ms`
const loss = (value?: number) => value === undefined ? "—" : `${Math.round(value * 10) / 10}%`
const tone = (value: number) => value < 80 ? "good" : value < 200 ? "fair" : "slow"
const relative = (value: string) => {
  const seconds = Math.round((Date.now() - new Date(value).getTime()) / 1000)
  if (!Number.isFinite(seconds) || seconds < 0) return date(value)
  if (seconds < 60) return "刚刚"
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`
  return date(value)
}
const isOnline = (server?: Server) => Boolean(server?.agent_id) && server?.status === "online"

function runTarget(run: GlobalProbeRun, serverName: (id: number, fallback?: string) => string) {
  const r = run.request
  if (run.kind === "best_path") {
    const dest = r.destination?.kind === "server" ? serverName(r.destination.server_id || 0, run.result?.destination?.name) : r.destination?.target
    return `${serverName(r.source_server_id || 0, run.result?.source?.name)} → ${dest || "—"}`
  }
  const target = r.destination?.kind === "server"
    ? serverName(r.destination.server_id || 0, run.result?.destination?.name)
    : (r.destination?.target || r.target || "—")
  return `${target}${r.mode === "tcp" ? `:${r.port} · TCP` : " · ICMP"}`
}

function runScopeCount(run: GlobalProbeRun) {
  if (run.kind !== "best_path" && run.request.destination?.kind === "server" && run.request.destination.server_id) {
    return run.server_ids.filter(id => id !== run.request.destination!.server_id).length
  }
  return run.server_ids.length
}

export function GlobalProbes({ client, servers, canManage, toolbarSlot, notify }: { client: Client; servers: Server[]; canManage: boolean; toolbarSlot?: HTMLElement | null; notify?: ToastNotify }) {
  const [runs, setRuns] = useState<GlobalProbeRun[]>([])
  const [loading, setLoading] = useState(true)
  const [, setError] = useErrorToast(notify)
  const [creating, setCreating] = useState(false)
  const [deleting, setDeleting] = useState<GlobalProbeRun | null>(null)
  const [clearing, setClearing] = useState(false)
  const [busy, setBusy] = useState(false)
  const busyRef = useRef(false)
  const [detailID, setDetailID] = useState<number | null>(null)
  const [query, setQuery] = useState("")
  const request = useCallback(async (path: string, init?: RequestInit) => {
    if (client.requestV2) return client.requestV2(path, init)
    const result = await client.request(path, init); return result.data ?? result
  }, [client])
  const refresh = useCallback(async (signal?: AbortSignal) => {
    try { const result = await request("/global-probes", { signal }); if (!signal?.aborted) { setRuns(result.runs || []); setError("") } }
    catch (e: any) { if (!signal?.aborted) setError(e.message || "拨测记录加载失败") }
    finally { if (!signal?.aborted) setLoading(false) }
  }, [request, setError])
  useRegisterPageRefresh(() => refresh())
  const anyRunning = runs.some(run => run.status === "running")
  useEffect(() => {
    const abort = new AbortController(); void refresh(abort.signal)
    const timer = window.setInterval(() => { if (!document.hidden) void refresh(abort.signal) }, anyRunning ? 3000 : 15000)
    return () => { abort.abort(); window.clearInterval(timer) }
  }, [refresh, anyRunning])
  const serverByID = useMemo(() => new Map(servers.map(server => [server.id, server])), [servers])
  const serverName = useCallback((id: number, fallback?: string) => serverByID.get(id)?.name || fallback || `#${id}`, [serverByID])

  const guard = async (action: () => Promise<void>) => {
    if (busyRef.current) return
    busyRef.current = true; setBusy(true); setError("")
    try { await action() } catch (e: any) { setError(e.message || "操作失败，请重试") } finally { busyRef.current = false; setBusy(false) }
  }
  const start = (input: ProbeRequest) => guard(async () => {
    const result = await request("/global-probes", { method: "POST", body: JSON.stringify({ action: "run", request_id: makeUUID(), input }) })
    setCreating(false)
    notify?.("拨测已开始，结果会陆续显示。", "success")
    await refresh()
    if (result?.id) setDetailID(result.id)
  })
  const cancel = (run: GlobalProbeRun) => guard(async () => {
    await request("/global-probes", { method: "POST", body: JSON.stringify({ action: "cancel", request_id: makeUUID(), input: { id: run.id } }) })
    notify?.("已取消拨测，已完成的结果会保留。", "success")
    await refresh()
  })
  const remove = (run: GlobalProbeRun) => guard(async () => {
    await request("/global-probes", { method: "POST", body: JSON.stringify({ action: "delete", request_id: makeUUID(), input: { id: run.id } }) })
    setDeleting(null)
    if (detailID === run.id) setDetailID(null)
    notify?.("已删除拨测结果。", "success")
    await refresh()
  })
  const clearAll = () => guard(async () => {
    const result = await request("/global-probes", { method: "POST", body: JSON.stringify({ action: "clear", request_id: makeUUID(), input: {} }) })
    setClearing(false)
    if (detailID !== null && runs.some(run => run.id === detailID && run.status !== "running")) setDetailID(null)
    const deleted = typeof result?.deleted === "number" ? result.deleted : 0
    notify?.(deleted > 0 ? `已删除 ${deleted} 条拨测结果。` : "没有可删除的拨测结果。", "success")
    await refresh()
  })

  const needle = query.trim().toLowerCase()
  const visible = needle ? runs.filter(run => `${kindMeta[run.kind].title} ${runTarget(run, serverName)} ${run.requested_by}`.toLowerCase().includes(needle)) : runs
  const runningCount = runs.filter(run => run.status === "running").length
  const finishedCount = runs.length - runningCount
  const toolbar = <>
    <button type="button" className="primary" disabled={!canManage} onClick={() => { setError(""); setCreating(true) }}><Plus size={15} aria-hidden="true" />发起拨测</button>
    {runs.length > 0 && <button type="button" className="ghost danger" disabled={!canManage || busy || finishedCount === 0} title={finishedCount === 0 ? "进行中的拨测需先取消才能删除" : undefined} onClick={() => { setError(""); setClearing(true) }}><Trash2 size={15} aria-hidden="true" />清空结果</button>}
  </>

  return <section aria-label="全球拨测" aria-busy={loading} className="return-latency-tasks gp">
    {toolbarSlot ? createPortal(toolbar, toolbarSlot) : <div className="return-latency-toolbar">{toolbar}</div>}
    {runs.length > 0 && <div className="return-latency-filters">
      <div className="return-latency-search"><Search size={15} aria-hidden="true" /><input type="search" aria-label="搜索拨测记录" placeholder="搜索目标、服务器或发起人" value={query} onChange={event => setQuery(event.target.value)} /></div>
    </div>}
    {loading && !runs.length ? <p className="muted" role="status">正在加载拨测记录…</p> : !runs.length ? <div className="gp-empty">
      <div className="gp-empty-kinds">{(Object.keys(kindMeta) as Kind[]).map(kind => { const Icon = kindMeta[kind].icon; return <div key={kind} className="gp-empty-kind"><span className="gp-kind-icon"><Icon size={16} aria-hidden="true" /></span><strong>{kindMeta[kind].title}</strong><small className="muted">{kindMeta[kind].description}</small></div> })}</div>
      <p className="muted">一次性发起，不定时执行；结果按监控数据保留天数保存。</p>
      <button type="button" className="primary" disabled={!canManage} onClick={() => setCreating(true)}><Plus size={15} aria-hidden="true" />发起拨测</button>
    </div> : !visible.length ? <div className="latency-empty-state"><p>没有匹配的记录</p><button type="button" className="ghost" onClick={() => setQuery("")}>清除筛选</button></div> : <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="拨测记录"><table className="network-probe-table gp-runs">
      <thead><tr><th scope="col">拨测</th><th scope="col">范围</th><th scope="col">状态</th><th scope="col">发起</th><th scope="col" className="network-probe-actions-heading">操作</th></tr></thead>
      <tbody>{visible.map(run => { const Icon = kindMeta[run.kind].icon; return <tr key={run.id} className="probe-task-card gp-run-row" onClick={event => { if (!(event.target as HTMLElement).closest("button")) setDetailID(run.id) }}>
        <td><div className="gp-run-title"><span className="gp-kind-icon"><Icon size={16} aria-hidden="true" /></span><span><strong>{kindMeta[run.kind].title}</strong><span className="probe-task-target">{runTarget(run, serverName)}</span></span></div></td>
        <td data-label="范围">{runScopeCount(run)} 台</td>
        <td data-label="状态"><RunStatus run={run} /></td>
        <td data-label="发起"><span title={date(run.created_at)}>{relative(run.created_at)}</span><small className="muted gp-block">{run.requested_by}</small></td>
        <td><div className="probe-task-card-actions">
          <button type="button" className="ghost" aria-label={`查看拨测 #${run.id} 的结果`} onClick={() => setDetailID(run.id)}>结果<ChevronRight size={14} aria-hidden="true" /></button>
          {run.status === "running"
            ? <button type="button" className="ghost danger" disabled={!canManage || busy} onClick={() => void cancel(run)}><Square size={14} aria-hidden="true" />取消</button>
            : <button type="button" className="ghost danger" aria-label={`删除拨测 #${run.id} 的结果`} disabled={!canManage || busy} onClick={() => { setError(""); setDeleting(run) }}><Trash2 size={14} aria-hidden="true" />删除</button>}
        </div></td>
      </tr> })}</tbody>
    </table></div>}

    <Dialog isOpen={creating} onClose={() => { if (!busy) setCreating(false) }} title="发起拨测" size="lg" className="probe-task-dialog gp-form-dialog" busy={busy} footer={<>
      <button type="button" className="ghost" disabled={busy} onClick={() => setCreating(false)}>取消</button>
      <button type="submit" form="gp-probe-form" className="primary" disabled={busy}>{busy && <Loader2 size={15} className="spin" aria-hidden="true" />}{busy ? "正在发起…" : "开始拨测"}</button>
    </>}>
      {creating && <ProbeForm servers={servers} busy={busy} onSubmit={input => void start(input)} />}
    </Dialog>
    <Dialog isOpen={Boolean(deleting)} onClose={() => { if (!busy) setDeleting(null) }} title="删除拨测结果" size="sm" busy={busy} footer={<>
      <button type="button" className="ghost" disabled={busy} onClick={() => setDeleting(null)}>取消</button>
      <button type="button" className="danger" disabled={busy} onClick={() => deleting && void remove(deleting)}>{busy ? "删除中…" : "确认删除"}</button>
    </>}>
      {deleting && <p>删除「{kindMeta[deleting.kind].title} · {runTarget(deleting, serverName)}」的拨测结果？删除后不可恢复。</p>}
    </Dialog>
    <Dialog isOpen={clearing} onClose={() => { if (!busy) setClearing(false) }} title="清空拨测结果" size="sm" busy={busy} footer={<>
      <button type="button" className="ghost" disabled={busy} onClick={() => setClearing(false)}>取消</button>
      <button type="button" className="danger" disabled={busy} onClick={() => void clearAll()}>{busy ? "清空中…" : "确认清空"}</button>
    </>}>
      <p>{runs.length >= 100 ? "删除全部已结束的全球拨测结果？删除后不可恢复。" : `删除全部 ${finishedCount} 条已结束的全球拨测结果？删除后不可恢复。`}</p>
      {runningCount > 0 && <p className="muted">当前有 {runningCount} 条拨测正在进行中，不会被删除。</p>}
    </Dialog>
    {detailID !== null && <RunDetail id={detailID} request={request} serverByID={serverByID} canManage={canManage} serverName={serverName} notify={notify} onClose={() => setDetailID(null)} />}
  </section>
}

function RunStatus({ run }: { run: GlobalProbeRun }) {
  if (run.status === "running") {
    const percent = run.progress.total > 0 ? Math.round(run.progress.done / run.progress.total * 100) : 0
    return <span className="gp-progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} aria-label="拨测进度">
      <span className="gp-progress-label"><Loader2 size={12} className="spin" aria-hidden="true" />进行中<small className="muted">{run.progress.done}/{run.progress.total || "…"}</small></span>
      <span className="gp-progress-track"><span style={{ width: `${Math.max(percent, 4)}%` }} /></span>
    </span>
  }
  return <span className="gp-status">
    <span className={`probe-task-badge ${runStatusTone[run.status] || ""}`.trim()}>{runStatusText[run.status] || run.status}</span>
    {run.error && <small className="muted">{run.error}</small>}
  </span>
}

function KindPicker({ value, onChange }: { value: Kind; onChange: (kind: Kind) => void }) {
  return <div className="gp-kind-grid" role="radiogroup" aria-label="拨测类型">
    {(Object.keys(kindMeta) as Kind[]).map(kind => { const meta = kindMeta[kind]; const Icon = meta.icon; return <button key={kind} type="button" role="radio" aria-checked={value === kind} className={`gp-kind-card${value === kind ? " active" : ""}`} onClick={() => onChange(kind)}>
      <span className="gp-kind-icon"><Icon size={16} aria-hidden="true" /></span>
      <strong>{meta.title}</strong>
      <small>{meta.description}</small>
    </button> })}
  </div>
}

function ServerPicker({ servers, all, selected, onAll, onSelected, label }: { servers: Server[]; all: boolean; selected: number[]; onAll: (all: boolean) => void; onSelected: (ids: number[]) => void; label: string }) {
  const [filter, setFilter] = useState("")
  const needle = filter.trim().toLowerCase()
  const shown = servers.filter(server => !needle || `${server.name} ${server.public_ipv4 || ""} ${server.public_ipv6 || ""}`.toLowerCase().includes(needle))
  const onlineCount = servers.filter(isOnline).length
  return <FormField label={label} required full>
    <div className="gp-picker">
      <div className="gp-picker-head">
        <Select variant="segmented" aria-label={`${label}范围`} value={all ? "all" : "selected"} onChange={event => onAll(event.target.value === "all")}>
          <option value="all">全部</option><option value="selected">手动选择</option>
        </Select>
        <small className="muted">{all ? `${onlineCount} 台在线参与${servers.length > onlineCount ? `，${servers.length - onlineCount} 台离线将跳过` : ""}` : `已选 ${selected.length} 台`}</small>
      </div>
      {!all && <>
        <div className="gp-picker-tools">
          <div className="return-latency-search"><Search size={15} aria-hidden="true" /><input type="search" aria-label="搜索服务器" placeholder="搜索名称或 IP" value={filter} onChange={event => setFilter(event.target.value)} /></div>
          <button type="button" className="ghost" onClick={() => onSelected(Array.from(new Set([...selected, ...shown.filter(isOnline).map(server => server.id)])))}>选中在线</button>
          <button type="button" className="ghost" disabled={!selected.length} onClick={() => onSelected([])}>清空</button>
        </div>
        <div className="gp-chip-grid">{shown.map(server => { const checked = selected.includes(server.id); return <label key={server.id} className={`gp-server-chip${checked ? " checked" : ""}${isOnline(server) ? "" : " offline"}`}>
          <input type="checkbox" checked={checked} onChange={event => onSelected(event.target.checked ? [...selected, server.id] : selected.filter(id => id !== server.id))} />
          <RegionFlag code={serverRegionCode(server)} size={16} />
          <span className="gp-chip-name">{server.name}</span>
          <span className={`gp-dot${isOnline(server) ? " on" : ""}`} aria-label={isOnline(server) ? "在线" : "离线"} />
        </label> })}{!shown.length && <p className="muted">没有匹配的服务器</p>}</div>
      </>}
    </div>
  </FormField>
}

function ProbeForm({ servers, busy, onSubmit }: { servers: Server[]; busy: boolean; onSubmit: (input: ProbeRequest) => void }) {
  const [kind, setKind] = useState<Kind>("ping")
  const [targetKind, setTargetKind] = useState<"target" | "server">("target")
  const [targetServer, setTargetServer] = useState(0)
  const [target, setTarget] = useState("")
  const [mode, setMode] = useState("icmp")
  const [port, setPort] = useState(443)
  const [family, setFamily] = useState("auto")
  const [count, setCount] = useState(4)
  const [all, setAll] = useState(true)
  const [selected, setSelected] = useState<number[]>([])
  const [source, setSource] = useState(0)
  const [destKind, setDestKind] = useState<"server" | "target">("server")
  const [destServer, setDestServer] = useState(0)
  const [maxRelays, setMaxRelays] = useState(3)
  const [penalty, setPenalty] = useState(2)
  const [destPort, setDestPort] = useState("")
  const [relayPort, setRelayPort] = useState("")
  const [attempted, setAttempted] = useState(false)
  const best = kind === "best_path"
  const excludedServerIDs = useMemo(() => {
    const ids = new Set<number>()
    if (best) {
      if (source) ids.add(source)
      if (destKind === "server" && destServer) ids.add(destServer)
    } else if (targetKind === "server" && targetServer) {
      ids.add(targetServer)
    }
    return ids
  }, [best, source, destKind, destServer, targetKind, targetServer])
  const pickerServers = useMemo(
    () => servers.filter(server => !excludedServerIDs.has(server.id)),
    [servers, excludedServerIDs],
  )
  const effectiveSelected = useMemo(
    () => selected.filter(id => !excludedServerIDs.has(id)),
    [selected, excludedServerIDs],
  )
  const portInvalid = !best && mode === "tcp" && (!Number.isInteger(port) || port < 1 || port > 65535)
  const penaltyInvalid = !(penalty >= 0 && penalty <= 100)
  const scopeInvalid = !all && effectiveSelected.length === 0
  const validPort = (value: string, required: boolean) => value.trim() === "" ? !required : Number.isInteger(Number(value)) && Number(value) >= 1 && Number(value) <= 65535
  const destPortInvalid = best && !validPort(destPort, false)
  const relayPortInvalid = best && !validPort(relayPort, false)
  const destinationProblem = destKind === "server" ? (!destServer ? "请选择终点服务器" : destServer === source ? "终点不能是出发服务器" : "") : !target.trim() ? "请填写终点 IP 或域名" : ""
  const targetProblem = targetKind === "server"
    ? (!targetServer ? "请选择目标服务器" : pickerServers.length === 0 ? "除目标服务器外没有其他可拨测的服务器" : "")
    : (!target.trim() ? "请填写目标 IP 或域名" : "")
  const problem = best
    ? !source ? "请选择出发服务器" : destinationProblem ? destinationProblem : destPortInvalid ? "终点端口需在 1-65535 之间" : relayPortInvalid ? "中转端口需在 1-65535 之间" : penaltyInvalid ? "中转加计需在 0-100 ms" : scopeInvalid ? "请至少选择一台候选服务器" : ""
    : targetProblem ? targetProblem : portInvalid ? "请填写 1-65535 的端口" : scopeInvalid ? "请至少选择一台服务器" : !(count >= 1 && count <= 5) ? "次数需在 1-5 之间" : ""
  const submit = () => {
    setAttempted(true)
    if (problem || busy) return
    const scope = all ? { all_servers: true } : { server_ids: effectiveSelected }
    if (best) onSubmit({ kind, ip_family: family, port: Number(destPort) || 0, relay_port: Number(relayPort) || 0, source_server_id: source, destination: destKind === "server" ? { kind: "server", server_id: destServer } : { kind: "target", target: target.trim() }, max_relays: maxRelays, relay_penalty_ms: penalty, ...scope })
    else onSubmit({ kind, ...(targetKind === "server" ? { destination: { kind: "server", server_id: targetServer } } : { target: target.trim() }), ip_family: family, mode, port: mode === "tcp" ? port : 0, ...(kind === "ping" ? { count } : {}), ...scope })
  }
  const serverOptions = (exclude: number) => servers.filter(server => server.id !== exclude).map(server => <option key={server.id} value={server.id}>{server.name}{isOnline(server) ? "" : "（离线）"}</option>)
  return <form id="gp-probe-form" className="probe-task-form gp-form" onSubmit={event => { event.preventDefault(); submit() }}>
    <fieldset disabled={busy} className="return-latency-fields">
      <KindPicker value={kind} onChange={setKind} />
      {best ? <div className="gp-form-section">
        <div className="gp-route-row">
          <FormField label="出发服务器" required>
            <Select aria-label="出发服务器" value={String(source)} onChange={event => {
              const nextSource = Number(event.target.value)
              setSource(nextSource)
              if (nextSource && destServer === nextSource) setDestServer(0)
              if (nextSource) setSelected(current => current.filter(id => id !== nextSource))
            }}>
              <option value="0">选择服务器</option>{serverOptions(0)}
            </Select>
          </FormField>
          <span className="gp-route-arrow" aria-hidden="true"><ArrowRight size={16} /></span>
          <FormField label="终点" required>
            <div className="gp-dest">
              <Select variant="segmented" aria-label="终点类型" value={destKind} onChange={event => {
                const nextKind = event.target.value as "server" | "target"
                setDestKind(nextKind)
                if (nextKind !== "server") setDestServer(0)
              }}>
                <option value="server">服务器</option><option value="target">IP / 域名</option>
              </Select>
              {destKind === "server" ? <Select aria-label="终点服务器" value={String(destServer)} onChange={event => {
                const nextDest = Number(event.target.value)
                setDestServer(nextDest)
                if (nextDest) setSelected(current => current.filter(id => id !== nextDest))
              }}>
                <option value="0">选择服务器</option>{serverOptions(source)}
              </Select> : <input aria-label="终点 IP / 域名" maxLength={253} placeholder="example.com 或 1.1.1.1" value={target} onChange={event => setTarget(event.target.value)} />}
            </div>
          </FormField>
        </div>
        <div className="gp-form-grid">
          <FormField label="终点 TCP 端口" hint={destKind === "server" ? "选填。留空用终点服务器的代理入站，没有时依次试 22、80、443。" : "选填。留空依次试 22、80、443。"}>
            <input aria-label="终点端口" aria-invalid={attempted && destPortInvalid} type="number" min={1} max={65535} placeholder="自动" value={destPort} onChange={event => setDestPort(event.target.value)} />
          </FormField>
          <FormField label="中转 TCP 端口" hint="选填。留空用各服务器的代理入站，没有时依次试 22、80、443。">
            <input aria-label="中转测量端口" aria-invalid={attempted && relayPortInvalid} type="number" min={1} max={65535} placeholder="自动" value={relayPort} onChange={event => setRelayPort(event.target.value)} />
          </FormField>
          <p className="muted gp-form-note">每段先用 ICMP 测量；ICMP 不通、丢包或被代理拦截时改用 TCP，一条路径可以混用两种方式。上面的端口只在需要 TCP 时使用。</p>
        </div>
        <div className="gp-form-grid">
          <FormField label="最多中转" hint="中转服务器数量上限，默认 3。">
            <Select variant="segmented" aria-label="最多中转" value={String(maxRelays)} onChange={event => setMaxRelays(Number(event.target.value))}>
              {[1, 2, 3, 4, 5].map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
          </FormField>
          <FormField label="每个中转加计" hint="代表中转处理开销；延迟接近时优先少中转。">
            <div className="gp-unit-input"><input aria-label="每个中转加计" aria-invalid={attempted && penaltyInvalid} type="number" min={0} max={100} step={0.5} value={penalty} onChange={event => setPenalty(Number(event.target.value))} /><span>ms</span></div>
          </FormField>
          <FormField label="IP 协议">
            <Select variant="segmented" aria-label="IP 协议" value={family} onChange={event => setFamily(event.target.value)}>
              <option value="auto">自动</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option>
            </Select>
          </FormField>
        </div>
      </div> : <div className="gp-form-section">
        <div className="gp-target-row">
          <FormField label="目标" required hint={targetKind === "server" ? "测试到该服务器公网 IP 的连通性，目标服务器本身不参与拨测。" : "只接受公网 IP 或域名。"}>
            <div className="gp-dest">
              <Select variant="segmented" aria-label="目标类型" value={targetKind} onChange={event => {
                const nextKind = event.target.value as "target" | "server"
                setTargetKind(nextKind)
                if (nextKind !== "server") setTargetServer(0)
              }}>
                <option value="target">IP / 域名</option><option value="server">服务器</option>
              </Select>
              {targetKind === "server" ? <Select aria-label="目标服务器" value={String(targetServer)} onChange={event => {
                const nextTarget = Number(event.target.value)
                setTargetServer(nextTarget)
                if (nextTarget) setSelected(current => current.filter(id => id !== nextTarget))
              }}>
                <option value="0">选择服务器</option>{serverOptions(0)}
              </Select> : <input aria-label="目标 IP / 域名" maxLength={253} placeholder="example.com 或 1.1.1.1" value={target} onChange={event => setTarget(event.target.value)} />}
            </div>
          </FormField>
          <FormField label="协议">
            <Select variant="segmented" aria-label="协议" value={mode} onChange={event => setMode(event.target.value)}>
              <option value="icmp">ICMP</option><option value="tcp">TCP</option>
            </Select>
          </FormField>
        </div>
        <div className="gp-form-grid">
          {mode === "tcp" && <FormField label="TCP 端口" required>
            <input aria-label="TCP 端口" aria-invalid={attempted && portInvalid} type="number" min={1} max={65535} value={port || ""} onChange={event => setPort(Number(event.target.value))} />
          </FormField>}
          {kind === "ping" && <FormField label="每台次数">
            <Select variant="segmented" aria-label="每台次数" value={String(count)} onChange={event => setCount(Number(event.target.value))}>
              {[1, 2, 3, 4, 5].map(value => <option key={value} value={value}>{value}</option>)}
            </Select>
          </FormField>}
          <FormField label="IP 协议">
            <Select variant="segmented" aria-label="IP 协议" value={family} onChange={event => setFamily(event.target.value)}>
              <option value="auto">自动</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option>
            </Select>
          </FormField>
        </div>
      </div>}
      <ServerPicker servers={pickerServers} all={all} selected={effectiveSelected} onAll={setAll} onSelected={setSelected} label={best ? "候选中转" : "拨测服务器"} />
      <p className="muted gp-note">{best ? "出发服务器先测终点与候选，候选再测终点，表现最好的候选之间互测，最后追踪最优路径每一段的路由。测得的延迟不含中转处理代理的开销。" : "每台服务器同一时间只执行一个网络诊断，忙碌时稍后重试。只保存结果摘要。"}</p>
      {attempted && problem && <p className="danger-text" role="alert">{problem}</p>}
    </fieldset>
  </form>
}

function RunDetail({ id, request, serverByID, canManage, serverName, notify, onClose }: { id: number; request: (path: string, init?: RequestInit & { readOnly?: boolean }) => Promise<any>; serverByID: Map<number, Server>; canManage: boolean; serverName: (id: number, fallback?: string) => string; notify?: ToastNotify; onClose: () => void }) {
  const [run, setRun] = useState<GlobalProbeRun | null>(null)
  const [, setError] = useErrorToast(notify)
  const [pathRank, setPathRank] = useState<number | null>(null)
  useEffect(() => {
    const abort = new AbortController()
    let timer = 0
    const load = async () => {
      if (typeof document !== "undefined" && document.hidden) {
        if (!abort.signal.aborted) timer = window.setTimeout(() => void load(), 2500)
        return
      }
      try {
        const result = await request(`/global-probes/${id}`, { signal: abort.signal })
        if (abort.signal.aborted) return
        setRun(result.run)
        if (result.run?.status === "running") timer = window.setTimeout(() => void load(), 1500)
      } catch (e: any) { if (!abort.signal.aborted) setError(e.message || "拨测结果加载失败") }
    }
    void load()
    return () => { abort.abort(); window.clearTimeout(timer) }
  }, [id, request, setError])
  const Icon = run ? kindMeta[run.kind].icon : Activity
  const title = run ? <span className="gp-drawer-title"><span className="gp-kind-icon"><Icon size={16} aria-hidden="true" /></span><span>{kindMeta[run.kind].title}<small className="muted gp-block">{runTarget(run, serverName)}</small></span></span> : "拨测结果"
  const duration = run?.finished_at ? Math.max(0, Math.round((new Date(run.finished_at).getTime() - new Date(run.created_at).getTime()) / 1000)) : null
  return <Dialog isOpen onClose={onClose} title={title} size="xl" placement="right" drawerSize="wide" className="gp-drawer">
    {!run ? <p className="muted" role="status">正在加载…</p> : <div className="gp-detail">
      <div className="gp-meta">
        <RunStatus run={run} />
        <span>{run.kind === "best_path" && run.result?.family ? familyText[run.result.family] : familyText[run.request.ip_family || "auto"]}</span>
        <span>{run.kind === "best_path" ? "ICMP / TCP 自动" : (run.request.mode || "icmp").toUpperCase()}{run.request.mode === "tcp" && run.request.port ? ` :${run.request.port}` : ""}</span>
        <span title={date(run.created_at)}>{date(run.created_at)}</span>
        {duration !== null && <span>用时 {duration} 秒</span>}
        <span>{run.requested_by}</span>
      </div>
      {run.kind === "ping" && <PingResults run={run} serverByID={serverByID} />}
      {run.kind === "trace" && <TraceResults run={run} serverByID={serverByID} />}
      {run.kind === "best_path" && <BestPathResults run={run} serverByID={serverByID} canManage={canManage} onCreatePath={setPathRank} />}
    </div>}
    {run && pathRank !== null && <CreatePathDialog run={run} rank={pathRank} request={request} serverByID={serverByID} notify={notify} onClose={() => setPathRank(null)} />}
  </Dialog>
}

function ServerName({ id, name, serverByID }: { id: number; name: string; serverByID: Map<number, Server> }) {
  return <span className="probe-monitor-server"><RegionFlag code={serverRegionCode(serverByID.get(id))} size={16} />{name}</span>
}

function Stat({ label, value, hint, tone: toneName }: { label: string; value: ReactNode; hint?: ReactNode; tone?: string }) {
  return <div className={`gp-stat${toneName ? ` ${toneName}` : ""}`}><span>{label}</span><strong>{value}</strong>{hint && <small className="muted">{hint}</small>}</div>
}

function PingResults({ run, serverByID }: { run: GlobalProbeRun; serverByID: Map<number, Server> }) {
  const rows = run.server_results || []
  const measured = rows.filter(row => row.status === "ok" && row.result?.received > 0).sort((a, b) => a.result.avg_rtt_ms - b.result.avg_rtt_ms)
  const silent = rows.filter(row => row.status === "ok" && !(row.result?.received > 0))
  const intercepted = rows.filter(row => row.status === "intercepted")
  const failed = rows.filter(row => row.status !== "ok" && row.status !== "intercepted")
  if (!rows.length) return <p className="muted">{run.status === "running" ? "等待服务器返回结果…" : "没有结果。"}</p>
  const max = Math.max(...measured.map(row => row.result.max_rtt_ms || row.result.avg_rtt_ms), 1)
  const median = measured.length ? measured[Math.floor((measured.length - 1) / 2)].result.avg_rtt_ms : undefined
  const lossy = measured.filter(row => row.result.loss_percent > 0).length + silent.length
  const unchecked = rows.filter(row => row.result && row.status !== "intercepted" && row.result.interception_checked === false).length
  return <div className="gp-section">
    <div className="gp-stats">
      <Stat label="有效回应" value={`${measured.length}/${rows.length}`} hint={failed.length ? `${failed.length} 台未完成` : undefined} />
      <Stat label="最快" value={measured[0] ? ms(measured[0].result.avg_rtt_ms) : "—"} hint={measured[0]?.server_name} tone={measured[0] ? tone(measured[0].result.avg_rtt_ms) : undefined} />
      <Stat label="中位数" value={ms(median)} />
      {intercepted.length > 0 ? <Stat label="疑似透明代理" value={`${intercepted.length} 台`} hint="已排除，不参与统计" tone="slow" /> : <Stat label="有丢包" value={`${lossy} 台`} tone={lossy ? "fair" : "good"} />}
    </div>
    <ol className="gp-ping-list" aria-label="Ping 结果">
      {measured.map(row => { const r = row.result; return <li key={row.server_id}>
        <div className="gp-ping-name"><ServerName id={row.server_id} name={row.server_name} serverByID={serverByID} /><small className="muted">{r.resolved_ip}</small></div>
        <div className="gp-bar" title={`最小 ${ms(r.min_rtt_ms)} · 最大 ${ms(r.max_rtt_ms)}`}>
          <span className="gp-bar-range" style={{ left: `${r.min_rtt_ms / max * 100}%`, width: `${Math.max((r.max_rtt_ms - r.min_rtt_ms) / max * 100, 0.6)}%` }} />
          <span className={`gp-bar-avg ${tone(r.avg_rtt_ms)}`} style={{ left: `${r.avg_rtt_ms / max * 100}%` }} />
        </div>
        <div className="gp-ping-value"><strong className={`gp-tone ${tone(r.avg_rtt_ms)}`}>{ms(r.avg_rtt_ms)}</strong><small className="muted">{ms(r.min_rtt_ms)} – {ms(r.max_rtt_ms)}</small></div>
        <div className="gp-ping-loss">{r.loss_percent > 0 ? <span className="probe-task-badge warning">丢包 {loss(r.loss_percent)}</span> : <span className="muted">无丢包</span>}</div>
      </li> })}
      {silent.map(row => <li key={row.server_id} className="is-muted">
        <div className="gp-ping-name"><ServerName id={row.server_id} name={row.server_name} serverByID={serverByID} /><small className="muted">{row.result?.resolved_ip}</small></div>
        <div className="gp-bar empty" />
        <div className="gp-ping-value"><strong>无回应</strong></div>
        <div className="gp-ping-loss"><span className="probe-task-badge offline">丢包 100%</span></div>
      </li>)}
      {intercepted.map(row => <li key={row.server_id} className="is-flagged">
        <div className="gp-ping-name"><ServerName id={row.server_id} name={row.server_name} serverByID={serverByID} /><small className="muted">{row.result?.resolved_ip}</small></div>
        <div className="gp-ping-reason">回应不是来自目标，测得的 {ms(row.result?.avg_rtt_ms)} 不可信</div>
        <div className="gp-ping-loss"><span className="probe-task-badge offline">疑似透明代理</span></div>
      </li>)}
      {failed.map(row => <li key={row.server_id} className="is-muted">
        <div className="gp-ping-name"><ServerName id={row.server_id} name={row.server_name} serverByID={serverByID} /></div>
        <div className="gp-ping-reason">{row.error || serverStatusText[row.status] || row.status}</div>
        <div className="gp-ping-loss"><span className="probe-task-badge">{serverStatusText[row.status] || row.status}</span></div>
      </li>)}
    </ol>
    {unchecked > 0 && <p className="muted gp-note">{unchecked} 台服务器的 Agent 版本较旧，未做透明代理检测，结果可能来自代理。</p>}
  </div>
}

function ASNChips({ path, empty = "ASN 路径未知" }: { path?: string[]; empty?: string }) {
  if (!path?.length) return <span className="muted">{empty}</span>
  return <span className="gp-asn-path">{path.map((asn, index) => <span key={`${asn}-${index}`} className="gp-asn-step">{index > 0 && <ChevronRight size={12} aria-hidden="true" />}<span className="gp-asn">{asn}</span></span>)}</span>
}

function TraceHops({ trace }: { trace: TraceSummary }) {
  return <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="路由跳数明细"><table className="network-probe-table gp-hops">
    <thead><tr><th scope="col">跳</th><th scope="col">地址</th><th scope="col">延迟</th><th scope="col">归属</th><th scope="col">位置</th></tr></thead>
    <tbody>{trace.hops.map(hop => <tr key={hop.hop} className={hop.timeout && !hop.address ? "is-muted" : ""}>
      <td data-label="跳">{hop.hop}</td>
      <td data-label="地址" className="gp-mono">{hop.address || <span className="muted">*</span>}</td>
      <td data-label="延迟">{hop.timeout ? <span className="muted">超时</span> : <span className={`gp-tone ${tone(hop.rtt_ms || 0)}`}>{ms(hop.rtt_ms)}</span>}</td>
      <td data-label="归属">{hop.asn ? <><span className="gp-asn">{hop.asn}</span> <span>{hop.owner || hop.isp}</span></> : <span className="muted">—</span>}</td>
      <td data-label="位置">{[hop.country, hop.province, hop.city].filter(Boolean).join(" · ") || <span className="muted">—</span>}</td>
    </tr>)}</tbody>
  </table></div>
}

// traceLatency is the RTT to the target for a trace that reached it; a trace
// that did not reach the target sorts after every one that did.
const traceLatency = (trace?: TraceSummary) => {
  if (!trace) return Number.POSITIVE_INFINITY
  const last = [...trace.hops].reverse().find(hop => !hop.timeout && hop.rtt_ms)
  if (!last) return Number.POSITIVE_INFINITY
  return trace.reached ? last.rtt_ms! : 1e9 + last.rtt_ms!
}

function TraceResults({ run, serverByID }: { run: GlobalProbeRun; serverByID: Map<number, Server> }) {
  const rows = run.server_results || []
  const groups = (run.result?.route_groups || []) as { asn_path: string[]; server_ids: number[]; reached: number }[]
  const byServer = new Map(rows.map(row => [row.server_id, row]))
  const failed = rows.filter(row => row.status !== "ok" && row.status !== "intercepted")
  const intercepted = rows.filter(row => row.status === "intercepted")
  if (!rows.length) return <p className="muted">{run.status === "running" ? "等待服务器返回结果…" : "没有结果。"}</p>
  const ok = rows.filter(row => row.status === "ok")
  const latencyOf = (id: number) => traceLatency(byServer.get(id)?.result as TraceSummary | undefined)
  const shownGroups = (groups.length ? groups : ok.length ? [{ asn_path: [], server_ids: ok.map(row => row.server_id), reached: 0 }] : [])
    .map(group => ({ ...group, server_ids: [...group.server_ids].sort((a, b) => latencyOf(a) - latencyOf(b)) }))
    .sort((a, b) => latencyOf(a.server_ids[0]) - latencyOf(b.server_ids[0]))
  const fastest = ok.map(row => ({ row, latency: traceLatency(row.result as TraceSummary) })).filter(item => item.latency < 1e9).sort((a, b) => a.latency - b.latency)[0]
  return <div className="gp-section">
    <div className="gp-stats">
      <Stat label="完成" value={`${ok.length}/${rows.length}`} />
      <Stat label="最快到达" value={fastest ? ms(fastest.latency) : "—"} hint={fastest?.row.server_name} tone={fastest ? tone(fastest.latency) : undefined} />
      <Stat label="不同 ASN 路径" value={groups.length || "—"} />
      <Stat label="到达目标" value={groups.length ? `${groups.reduce((sum, group) => sum + group.reached, 0)} 台` : "—"} />
    </div>
    {shownGroups.map((group, index) => <section key={index} className="gp-card">
      <header className="gp-card-head"><ASNChips path={group.asn_path} empty={groups.length ? "ASN 路径未知" : "已返回的路由"} /><small className="muted">{group.server_ids.length} 台{groups.length ? ` · ${group.reached} 台到达` : ""}{latencyOf(group.server_ids[0]) < 1e9 ? ` · 最快 ${ms(latencyOf(group.server_ids[0]))}` : ""}</small></header>
      <div className="gp-trace-servers">{group.server_ids.map(id => {
        const row = byServer.get(id)
        const trace = row?.result as TraceSummary | undefined
        if (!row || !trace) return null
        const last = [...trace.hops].reverse().find(hop => !hop.timeout)
        return <details key={id} className="gp-disclosure">
          <summary><ChevronRight size={14} className="gp-caret" aria-hidden="true" /><ServerName id={id} name={row.server_name} serverByID={serverByID} /><span className={`probe-task-badge ${trace.reached ? "online" : "warning"}`}>{trace.reached ? "已到达" : "未到达"}</span><small className="muted gp-push">{trace.hops.length} 跳</small><strong className={`gp-trace-rtt ${trace.reached && last ? `gp-tone ${tone(last.rtt_ms || 0)}` : "muted"}`}>{last ? (trace.reached ? ms(last.rtt_ms) : `末跳 ${ms(last.rtt_ms)}`) : "—"}</strong></summary>
          <TraceHops trace={trace} />
        </details>
      })}</div>
    </section>)}
    {intercepted.length > 0 && <UntrustedCard title="疑似透明代理，已排除" items={intercepted.map(row => ({ server_id: row.server_id, name: row.server_name, reason: row.error || "第一跳就是目标" }))} serverByID={serverByID} />}
    {failed.length > 0 && <p className="muted">未完成：{failed.map(row => `${row.server_name}（${row.error || serverStatusText[row.status] || row.status}）`).join("、")}</p>}
  </div>
}

function UntrustedCard({ title, items, serverByID }: { title: string; items: Excluded[]; serverByID: Map<number, Server> }) {
  return <section className="gp-card gp-untrusted" aria-label={title}>
    <header className="gp-card-head"><ShieldAlert size={16} aria-hidden="true" /><strong>{title}</strong><small className="muted">这些服务器的出口经过本地或上游代理，探测得到的是代理的回应而不是目标的，不能作为出口或中转。</small></header>
    <ul>{items.map(item => <li key={item.server_id}><ServerName id={item.server_id} name={item.name} serverByID={serverByID} /><small className="muted">{item.reason}</small></li>)}</ul>
  </section>
}

function PathStrip({ route, serverByID }: { route: PathRoute; serverByID: Map<number, Server> }) {
  return <ol className="gp-path" aria-label="路径">
    {route.nodes.map((node, index) => <li key={index} className="gp-path-item">
      <span className={`gp-node${index === 0 ? " source" : index === route.nodes.length - 1 ? " dest" : " relay"}`}>
        {node.kind === "server" ? <RegionFlag code={serverRegionCode(serverByID.get(node.server_id || 0))} size={16} /> : <Globe size={14} aria-hidden="true" />}
        <span><strong>{node.name}</strong><small>{index === 0 ? "出发" : index === route.nodes.length - 1 ? "终点" : `中转 ${index}`}</small></span>
      </span>
      {index < route.legs.length && <span className={`gp-link ${tone(route.legs[index].avg_rtt_ms)}`}>
        <span className="gp-link-label">{ms(route.legs[index].avg_rtt_ms)}{route.legs[index].loss_percent > 0 && <em> · 丢 {loss(route.legs[index].loss_percent)}</em>}<small className="gp-link-method">{legMethod(route.legs[index])}</small></span>
        <span className="gp-link-line" aria-hidden="true" />
      </span>}
    </li>)}
  </ol>
}

function RouteChain({ route }: { route: PathRoute }) {
  return <span className="gp-chain">{route.nodes.map((node, index) => <span key={index} className="gp-chain-step">
    {index > 0 && <span className={`gp-chain-leg ${tone(route.legs[index - 1].avg_rtt_ms)}`} title={legMethod(route.legs[index - 1])}>{Math.round(route.legs[index - 1].avg_rtt_ms)}<ChevronRight size={11} aria-hidden="true" /></span>}
    <span className="gp-chain-node">{node.name}</span>
  </span>)}</span>
}

function BestPathResults({ run, serverByID, canManage, onCreatePath }: { run: GlobalProbeRun; serverByID: Map<number, Server>; canManage: boolean; onCreatePath: (rank: number) => void }) {
  const result = run.result as BestPathResult | undefined
  const [filter, setFilter] = useState<"all" | Tier>("all")
  if (!result) return run.status === "running" ? <div className="gp-waiting"><Loader2 size={18} className="spin" aria-hidden="true" /><p>正在测量候选与中转…</p><small className="muted">{run.progress.done}/{run.progress.total || "…"} 项任务已完成</small></div> : <p className="muted">{run.error || "没有结果。"}</p>
  const routes = Array.isArray(result.routes) ? result.routes : []
  const traces = Array.isArray(result.traces) ? result.traces : []
  const excluded = Array.isArray(result.excluded) ? result.excluded : []
  const best = routes[0]
  const direct = result.direct && result.direct.loss_percent < 100 ? result.direct.avg_ms : undefined
  const gain = best && direct !== undefined && !best.direct ? direct - best.total_ms : undefined
  const counts = { excellent: 0, good: 0, fair: 0 } as Record<Tier, number>
  routes.forEach(route => { if (route.tier) counts[route.tier]++ })
  const listed = routes.filter(route => filter === "all" || route.tier === filter)
  const untrusted = Array.isArray(result.untrusted) ? result.untrusted : []
  const unreachable = Array.isArray(result.unreachable) ? result.unreachable : []
  return <div className="gp-section">
    {run.status === "failed" && run.error && <p className="danger-text" role="alert">{run.error}</p>}
    {best && <div className="gp-hero">
      <div><span>最优路线</span><strong>{ms(best.total_ms)}</strong><small className="muted">{best.direct ? "直连最快" : `经 ${best.relays} 个中转`}</small></div>
      <div><span>直连</span><strong>{direct !== undefined ? ms(direct) : "不可达"}</strong><small className="muted">{result.direct?.loss_percent ? `丢包 ${loss(result.direct.loss_percent)}` : "无丢包"}</small></div>
      <div><span>提升</span><strong className={gain && gain > 0 ? "gp-tone good" : ""}>{gain !== undefined ? (gain > 0 ? `−${ms(gain)}` : "—") : "—"}</strong><small className="muted">{gain && gain > 0 && direct ? `快 ${Math.round(gain / direct * 100)}%` : "没有更快的中转"}</small></div>
    </div>}
    {untrusted.length > 0 && <UntrustedCard title={`${untrusted.length} 台服务器的出口疑似透明代理，已排除`} items={untrusted} serverByID={serverByID} />}
    {best && <div className="gp-routes">{routes.slice(0, 3).map(route => <section key={route.rank} className={`gp-card gp-route${route.rank === 1 ? " is-best" : ""}`} aria-label={`第 ${route.rank} 条路径`}>
      <header className="gp-card-head">
        <span className="gp-rank">{route.rank}</span>
        <strong>{route.direct ? "直连" : `经 ${route.relays} 个中转`}</strong>
        <span className="gp-total">{ms(route.total_ms)}</span>
        {route.improvement_ms !== undefined && <span className={`probe-task-badge ${route.improvement_ms > 0 ? "online" : ""}`.trim()}>{route.improvement_ms > 0 ? `比直连快 ${ms(route.improvement_ms)}` : `比直连慢 ${ms(-route.improvement_ms)}`}</span>}
        <button type="button" className={`${route.rank === 1 ? "primary" : "ghost"} gp-push`} disabled={!canManage} onClick={() => onCreatePath(route.rank)}><RouteIcon size={14} aria-hidden="true" />创建代理路径</button>
      </header>
      <PathStrip route={route} serverByID={serverByID} />
    </section>)}</div>}
    {routes.length > 0 && <section className="gp-card" aria-label="全部路径">
      <header className="gp-card-head">
        <strong>全部路径</strong><small className="muted">{routes.length} 条{result.route_limit && routes.length >= result.route_limit ? `（只列出最好的 ${result.route_limit} 条）` : ""}</small>
        <div className="gp-tier-filter gp-push" role="radiogroup" aria-label="按评级筛选">
          {(["all", "excellent", "good", "fair"] as const).map(value => <button key={value} type="button" role="radio" aria-checked={filter === value} className={filter === value ? "active" : ""} disabled={value !== "all" && !counts[value]} onClick={() => setFilter(value)}>{value === "all" ? `全部 ${routes.length}` : `${tierText[value]} ${counts[value]}`}</button>)}
        </div>
      </header>
      <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="全部路径列表"><table className="network-probe-table gp-all-routes">
        <thead><tr><th scope="col">#</th><th scope="col">评级</th><th scope="col">路径</th><th scope="col">总延迟</th><th scope="col">对比直连</th><th scope="col" className="network-probe-actions-heading"><span className="sr-only">操作</span></th></tr></thead>
        <tbody>{listed.map(route => <tr key={route.rank}>
          <td data-label="#">{route.rank}</td>
          <td data-label="评级">{route.tier ? <span className={`gp-tier ${route.tier}`} title={tierHint[route.tier]}>{tierText[route.tier]}</span> : "—"}</td>
          <td data-label="路径"><RouteChain route={route} /><small className="muted gp-block">{route.direct ? "直连" : `${route.relays} 个中转`}{route.legs.some(leg => leg.loss_percent > 0) ? " · 有丢包" : ""}</small></td>
          <td data-label="总延迟"><strong className="gp-total">{ms(route.total_ms)}</strong></td>
          <td data-label="对比直连">{route.direct ? <span className="muted">—</span> : route.improvement_ms === undefined ? <span className="muted">直连不可达</span> : <span className={route.improvement_ms > 0 ? "gp-tone good" : "gp-tone slow"}>{route.improvement_ms > 0 ? `快 ${ms(route.improvement_ms)}` : `慢 ${ms(-route.improvement_ms)}`}</span>}</td>
          <td><button type="button" className="ghost" disabled={!canManage} aria-label={`用第 ${route.rank} 条路径创建代理路径`} onClick={() => onCreatePath(route.rank)}><RouteIcon size={14} aria-hidden="true" />创建</button></td>
        </tr>)}</tbody>
      </table></div>
    </section>}
    {best && traces.length > 0 && <section className="gp-card">
      <header className="gp-card-head"><strong>最优路线各段路由</strong></header>
      <div className="gp-trace-servers">{traces.map(item => {
        const leg = best.legs?.[item.leg]
        const fromNode = leg ? best.nodes?.[leg.from] : undefined
        const toNode = leg ? best.nodes?.[leg.to] : undefined
        const legLabel = fromNode && toNode ? `${fromNode.name} → ${toNode.name}` : `第 ${item.leg + 1} 段`
        return <details key={item.leg} className="gp-disclosure" open={item.leg === 0}>
          <summary><ChevronRight size={14} className="gp-caret" aria-hidden="true" /><span className="gp-leg-name">{legLabel}</span>{item.trace ? <ASNChips path={item.trace.asn_path} /> : <span className="probe-task-badge offline">{serverStatusText[item.status] || item.status}</span>}{item.trace?.intercepted && <span className="probe-task-badge offline">疑似透明代理</span>}<small className="muted gp-push">{item.trace ? `${item.trace.hops.length} 跳` : item.error}</small></summary>
          {item.trace && <TraceHops trace={item.trace} />}
        </details>
      })}</div>
    </section>}
    {!best && !untrusted.length && !unreachable.length && !excluded.length && run.status !== "failed" && <p className="muted">没有可用路径结果。</p>}
    {(result.candidates != null || result.measured != null || unreachable.length > 0 || excluded.length > 0) && <p className="muted gp-note">候选 {result.candidates ?? 0} 台，出发服务器可达 {result.measured ?? 0} 台{result.mesh_size ? `，其中 ${result.mesh_size} 台互测` : ""}；最多 {result.max_relays ?? 0} 个中转，每个中转加计 {result.relay_penalty_ms ?? 0} ms。评级：优＝接近最优，良＝快于直连，一般＝慢于直连。测量于 {date(result.measured_at)}。{unreachable.length > 0 && <> 无法经过：{unreachable.map(item => `${item.name}（${item.reason}）`).join("、")}。</>}{excluded.length > 0 && <> 未参与：{excluded.map(item => `${item.name}（${item.reason}）`).join("、")}。</>}</p>}
  </div>
}

type HopSettings = { server_id?: number; target_kind?: string; target_inbound_id?: number; chain_protocol?: string; transport_mode?: string; tunnel_type?: string; ssh_port?: number; mtu?: number; address_family?: string }
type InboundOption = { id: number; name: string; protocol: string; port: number; enabled: boolean }
type Preview = { route: PathRoute; hops: { server_id: number; name: string; exit: boolean; inbounds: InboundOption[]; avg_rtt_ms: number; loss_percent: number }[]; options: { entry_inbounds: InboundOption[] }; validation: { ok: boolean; error?: string; impact?: { affected_servers?: number[]; warnings?: string[] } }; measured_at: string; stale: boolean; exit_note: string }

function CreatePathDialog({ run, rank, request, serverByID, notify, onClose }: { run: GlobalProbeRun; rank: number; request: (path: string, init?: RequestInit & { readOnly?: boolean }) => Promise<any>; serverByID: Map<number, Server>; notify?: ToastNotify; onClose: () => void }) {
  const [entry, setEntry] = useState(0)
  const [defaults, setDefaults] = useState<HopSettings>({ target_kind: "generated", chain_protocol: "oproto", transport_mode: "singbox", tunnel_type: "ssh", address_family: "" })
  const [hops, setHops] = useState<Record<number, HopSettings>>({})
  const [name, setName] = useState("")
  const [exitMode, setExitMode] = useState("auto")
  const [exitCode, setExitCode] = useState("")
  const [preview, setPreview] = useState<Preview | null>(null)
  const [previewError, setPreviewError] = useState("")
  const [checking, setChecking] = useState(true)
  const [busy, setBusy] = useState(false)
  const selection = useMemo(() => {
    const clean = (value: HopSettings) => Object.fromEntries(Object.entries(value).filter(([key, v]) => v !== "" && v !== undefined && v !== 0 && !(key === "tunnel_type" && value.transport_mode !== "tunnel") && !(key === "ssh_port" && (value.transport_mode !== "tunnel" || value.tunnel_type === "wireguard")) && !(key === "mtu" && (value.transport_mode !== "tunnel" || value.tunnel_type !== "wireguard"))))
    return { entry_inbound_id: entry, defaults: clean(defaults), hops: Object.entries(hops).map(([id, value]) => ({ ...clean(value), server_id: Number(id) })), name: name.trim(), exit_region_mode: exitMode, exit_region_code: exitMode === "manual" ? exitCode.trim().toUpperCase() : "" }
  }, [entry, defaults, hops, name, exitMode, exitCode])
  useEffect(() => {
    const abort = new AbortController()
    setChecking(true)
    const timer = window.setTimeout(() => {
      void request(`/global-probes/${run.id}/paths/${rank}/preview`, { method: "POST", readOnly: true, body: JSON.stringify(selection), signal: abort.signal })
        .then(result => { if (!abort.signal.aborted) { setPreview(result); setPreviewError("") } })
        .catch(e => { if (!abort.signal.aborted) setPreviewError(e.message || "预览失败") })
        .finally(() => { if (!abort.signal.aborted) setChecking(false) })
    }, 250)
    return () => { abort.abort(); window.clearTimeout(timer) }
  }, [request, run.id, rank, selection])
  useEffect(() => {
    if (!entry && preview?.options.entry_inbounds.length === 1) setEntry(preview.options.entry_inbounds[0].id)
  }, [entry, preview])
  const create = async () => {
    setBusy(true)
    try {
      await request(`/global-probes/${run.id}/paths/${rank}/create`, { method: "POST", body: JSON.stringify({ ...selection, request_id: makeUUID() }) })
      notify?.("代理路径已创建，部署后生效。", "success")
      onClose()
    } catch (e: any) { setPreviewError(e.message || "创建失败，请重试") } finally { setBusy(false) }
  }
  const setHop = (id: number, patch: HopSettings) => setHops(current => ({ ...current, [id]: { ...current[id], ...patch } }))
  const tunnel = defaults.transport_mode === "tunnel"
  const ok = preview?.validation.ok && !busy && !checking
  const callout = previewError ? { kind: "error", text: previewError } : !preview || checking ? { kind: "pending", text: "正在校验…" } : preview.validation.ok ? { kind: "ok", text: `可以创建 · 涉及 ${preview.validation.impact?.affected_servers?.length || 0} 台服务器，创建后需要部署才会生效。` } : { kind: "error", text: preview.validation.error || "无法创建" }
  return <Dialog isOpen onClose={() => { if (!busy) onClose() }} title={`从第 ${rank} 条路径创建代理路径`} size="xl" className="probe-task-dialog gp-path-dialog" busy={busy} footer={<>
    <div className={`gp-callout ${callout.kind}`} role={callout.kind === "error" ? "alert" : "status"}>{callout.kind === "pending" && <Loader2 size={14} className="spin" aria-hidden="true" />}{callout.kind === "ok" && <span className="probe-task-badge online">可以创建</span>}<span>{callout.kind === "ok" ? callout.text.replace(/^可以创建 · /, "") : callout.text}</span></div>
    <button type="button" className="ghost" disabled={busy} onClick={onClose}>取消</button>
    <button type="button" className="primary" disabled={!ok} onClick={() => void create()}>{busy && <Loader2 size={15} className="spin" aria-hidden="true" />}{busy ? "创建中…" : "创建代理路径"}</button>
  </>}>
    <div className="probe-task-form gp-path-form">
      {preview && <div className="gp-card gp-path-preview"><PathStrip route={preview.route} serverByID={serverByID} />{(preview.exit_note || preview.stale) && <p className="muted gp-note">{preview.exit_note}{preview.stale && <span className="warning-text"> 测量于 {date(preview.measured_at)}，延迟数据可能已过期。</span>}</p>}</div>}
      <section className="gp-form-section">
        <h4>入口</h4>
        <FormField label="出发服务器上的入站" required full hint="用户从这里接入代理路径。">
          <Select aria-label="入口" value={String(entry)} onChange={event => setEntry(Number(event.target.value))}>
            <option value="0">请选择入口</option>
            {preview?.options.entry_inbounds.map(item => <option key={item.id} value={item.id} disabled={!item.enabled}>{item.name} · {item.protocol} :{item.port}{item.enabled ? "" : "（已停用）"}</option>)}
          </Select>
          {preview && !preview.options.entry_inbounds.length && <small className="muted">出发服务器还没有入站，请先在入站管理中创建。</small>}
        </FormField>
      </section>
      {preview && preview.hops.length > 0 && <section className="gp-form-section">
        <h4>中转</h4>
        <div className="gp-form-grid">
          <FormField label="自动生成协议">
            <Select aria-label="链路协议" value={defaults.chain_protocol} onChange={event => setDefaults({ ...defaults, chain_protocol: event.target.value })}>
              {Object.entries(protocolText).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </FormField>
          <FormField label="传输">
            <Select variant="segmented" aria-label="传输" value={defaults.transport_mode} onChange={event => setDefaults({ ...defaults, transport_mode: event.target.value })}>
              <option value="singbox">sing-box</option><option value="tunnel">隧道</option>
            </Select>
          </FormField>
          <FormField label="上一跳连接方式">
            <Select aria-label="上一跳连接方式" value={defaults.address_family} onChange={event => setDefaults({ ...defaults, address_family: event.target.value })}>
              <option value="">自动</option><option value="prefer_ipv4">优先 IPv4</option><option value="prefer_ipv6">优先 IPv6</option><option value="ipv4_only">仅 IPv4</option><option value="ipv6_only">仅 IPv6</option>
            </Select>
          </FormField>
          {tunnel && <FormField label="隧道类型">
            <Select variant="segmented" aria-label="隧道类型" value={defaults.tunnel_type} onChange={event => setDefaults({ ...defaults, tunnel_type: event.target.value })}>
              <option value="ssh">SSH</option><option value="wireguard">WireGuard</option>
            </Select>
          </FormField>}
          {tunnel && defaults.tunnel_type === "ssh" && <FormField label="SSH 隧道端口" required hint="目标服务器上 OBoard 隧道服务的端口。">
            <input aria-label="SSH 隧道端口" type="number" min={1} max={65535} value={defaults.ssh_port || ""} onChange={event => setDefaults({ ...defaults, ssh_port: Number(event.target.value) })} />
          </FormField>}
          {tunnel && defaults.tunnel_type === "wireguard" && <FormField label="WireGuard 隧道 MTU" hint="留空默认 1420（1280-9000），不依赖网卡 Jumbo MTU。">
            <input aria-label="WireGuard 隧道 MTU" type="number" min={1280} max={9000} placeholder="默认 1420" value={defaults.mtu || ""} onChange={event => setDefaults({ ...defaults, mtu: Number(event.target.value) })} />
          </FormField>}
        </div>
        <ol className="gp-hop-list" aria-label="逐跳设置">{preview.hops.map((hop, index) => {
          const own = hops[hop.server_id] || {}
          const target = own.target_kind === "existing" && own.target_inbound_id ? String(own.target_inbound_id) : own.target_kind === "generated" ? "generated" : ""
          return <li key={hop.server_id}>
            <span className="gp-rank">{index + 1}</span>
            <div className="gp-hop-name"><ServerName id={hop.server_id} name={hop.name} serverByID={serverByID} /><small className="muted">{hop.exit ? "出口 · " : ""}上一段 {ms(hop.avg_rtt_ms)}</small></div>
            <Select aria-label={`${hop.name} 的目标`} value={target} onChange={event => {
              const value = event.target.value
              setHop(hop.server_id, value === "" ? { target_kind: "", target_inbound_id: 0 } : value === "generated" ? { target_kind: "generated", target_inbound_id: 0 } : { target_kind: "existing", target_inbound_id: Number(value) })
            }}>
              <option value="">默认：自动生成 {protocolText[defaults.chain_protocol || "oproto"]}</option>
              <option value="generated">自动生成链路服务</option>
              {hop.inbounds.map(item => <option key={item.id} value={item.id} disabled={!item.enabled}>已有入站：{item.name} · {item.protocol} :{item.port}</option>)}
            </Select>
            <Select aria-label={`${hop.name} 的传输`} value={own.transport_mode || ""} onChange={event => setHop(hop.server_id, { transport_mode: event.target.value })}>
              <option value="">默认传输</option><option value="singbox">sing-box</option><option value="tunnel">隧道</option>
            </Select>
          </li>
        })}</ol>
      </section>}
      <section className="gp-form-section">
        <h4>路径</h4>
        <div className="gp-form-grid">
          <FormField label="名称" hint="留空自动命名。">
            <input aria-label="路径名称" maxLength={128} value={name} onChange={event => setName(event.target.value)} />
          </FormField>
          <FormField label="出口地区">
            <div className="gp-inline">
              <Select aria-label="出口地区" value={exitMode} onChange={event => setExitMode(event.target.value)}><option value="auto">自动检测</option><option value="manual">手动指定</option></Select>
              {exitMode === "manual" && <input aria-label="地区代码" maxLength={2} placeholder="JP" value={exitCode} onChange={event => setExitCode(event.target.value)} />}
            </div>
          </FormField>
        </div>
      </section>
    </div>
  </Dialog>
}
