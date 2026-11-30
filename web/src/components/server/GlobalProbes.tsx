import { useErrorToast, type ToastNotify } from "../ui/use-error-toast"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { createPortal } from "react-dom"
import { ListTree, Loader2, Plus, Route as RouteIcon, Search, Square } from "lucide-react"
import { useRegisterPageRefresh } from "../../page-refresh-context"
import { Dialog } from "../ui/dialog"
import { FormField } from "../ui/form-field"
import { Select } from "../ui/select"
import { Switch } from "../ui/switch"
import type { Server } from "../proxy-path/types"
import { RegionFlag, serverRegionCode } from "../ui/RegionFlag"

type Client = { request: (path: string, init?: RequestInit) => Promise<any>; requestV2?: (path: string, init?: RequestInit) => Promise<any> }
type Kind = "ping" | "trace" | "best_path"
type Destination = { kind: "server" | "target"; server_id?: number; target?: string }
type ProbeRequest = { kind: Kind; target?: string; ip_family?: string; mode?: string; port?: number; all_servers?: boolean; server_ids?: number[]; source_server_id?: number; destination?: Destination; max_relays?: number; relay_penalty_ms?: number; count?: number }
type ServerResult = { server_id: number; server_name: string; status: string; error?: string; result?: any; finished_at: string }
export type GlobalProbeRun = { id: number; kind: Kind; request: ProbeRequest; status: string; error?: string; progress: { done: number; total: number }; result?: any; server_ids: number[]; requested_by: string; created_at: string; finished_at?: string; server_results?: ServerResult[] }
type TraceHop = { hop: number; address?: string; rtt_ms?: number; timeout: boolean; asn?: string; owner?: string; isp?: string; country?: string; province?: string; city?: string; source?: string }
type TraceSummary = { target: string; resolved_ip?: string; reached: boolean; truncated: boolean; hops: TraceHop[]; asn_path?: string[] }
type PathNode = { kind: "server" | "target"; server_id?: number; name: string; address: string }
type PathLeg = { from: number; to: number; avg_rtt_ms: number; loss_percent: number }
type PathRoute = { rank: number; direct: boolean; nodes: PathNode[]; legs: PathLeg[]; total_ms: number; score: number; relays: number; improvement_ms?: number }
type PathTrace = { leg: number; server_id: number; status: string; error?: string; trace?: TraceSummary }
type BestPathResult = { family: string; source: PathNode; destination: PathNode; max_relays: number; relay_penalty_ms: number; direct?: { avg_ms: number; loss_percent: number }; routes: PathRoute[]; traces: PathTrace[]; candidates: number; measured: number; mesh_size: number; excluded: { server_id: number; name: string; reason: string }[]; measured_at: string }

const kindText: Record<Kind, string> = { ping: "Ping", trace: "路由追踪", best_path: "最优路径" }
const runStatusText: Record<string, string> = { running: "进行中", completed: "已完成", partial: "部分完成", failed: "失败", cancelled: "已取消" }
const runStatusTone: Record<string, string> = { completed: "online", partial: "warning", failed: "offline" }
const serverStatusText: Record<string, string> = { ok: "完成", failed: "失败", offline: "服务器离线", unsupported: "需要更新 Agent", busy: "诊断繁忙", timeout: "超时", cancelled: "已取消" }
const familyText: Record<string, string> = { auto: "自动", ipv4: "IPv4", ipv6: "IPv6" }
const date = (value?: string) => value ? new Date(value).toLocaleString() : "—"
const ms = (value?: number) => value === undefined || value === null ? "—" : `${Math.round(value * 10) / 10} ms`
const loss = (value?: number) => value === undefined ? "—" : `${Math.round(value * 10) / 10}%`

function runTarget(run: GlobalProbeRun, serverName: (id: number) => string) {
  const r = run.request
  if (run.kind === "best_path") {
    const dest = r.destination?.kind === "server" ? serverName(r.destination.server_id || 0) : r.destination?.target
    return `${serverName(r.source_server_id || 0)} → ${dest || "—"}`
  }
  return `${r.target}${r.mode === "tcp" ? `:${r.port} · TCP` : " · ICMP"}`
}

export function GlobalProbes({ client, servers, canManage, toolbarSlot, notify }: { client: Client; servers: Server[]; canManage: boolean; toolbarSlot?: HTMLElement | null; notify?: ToastNotify }) {
  const [runs, setRuns] = useState<GlobalProbeRun[]>([])
  const [loading, setLoading] = useState(true)
  const [, setError] = useErrorToast(notify)
  const [creating, setCreating] = useState(false)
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
  const serverName = useCallback((id: number) => servers.find(server => server.id === id)?.name || `#${id}`, [servers])

  const guard = async (action: () => Promise<void>) => {
    if (busyRef.current) return
    busyRef.current = true; setBusy(true); setError("")
    try { await action() } catch (e: any) { setError(e.message || "操作失败，请重试") } finally { busyRef.current = false; setBusy(false) }
  }
  const start = (input: ProbeRequest) => guard(async () => {
    const result = await request("/global-probes", { method: "POST", body: JSON.stringify({ action: "run", request_id: crypto.randomUUID(), input }) })
    setCreating(false)
    notify?.("拨测已开始，结果会陆续显示。", "success")
    await refresh()
    if (result?.id) setDetailID(result.id)
  })
  const cancel = (run: GlobalProbeRun) => guard(async () => {
    await request("/global-probes", { method: "POST", body: JSON.stringify({ action: "cancel", request_id: crypto.randomUUID(), input: { id: run.id } }) })
    notify?.("已取消拨测，已完成的结果会保留。", "success")
    await refresh()
  })

  const needle = query.trim().toLowerCase()
  const visible = needle ? runs.filter(run => `${kindText[run.kind]} ${runTarget(run, serverName)} ${run.requested_by}`.toLowerCase().includes(needle)) : runs
  const toolbar = <button type="button" className="primary" disabled={!canManage} onClick={() => { setError(""); setCreating(true) }}><Plus size={15} aria-hidden="true" />发起拨测</button>

  return <section aria-label="全球拨测" aria-busy={loading} className="return-latency-tasks global-probes">
    {toolbarSlot ? createPortal(toolbar, toolbarSlot) : <div className="return-latency-toolbar">{toolbar}</div>}
    {runs.length > 0 && <div className="return-latency-filters">
      <div className="return-latency-search"><Search size={15} aria-hidden="true" /><input type="search" aria-label="搜索拨测记录" placeholder="搜索目标、服务器或发起人" value={query} onChange={event => setQuery(event.target.value)} /></div>
    </div>}
    {loading && !runs.length ? <p className="muted" role="status">正在加载拨测记录…</p> : !runs.length ? <div className="latency-empty-state">
      <p>还没有拨测记录</p>
      <p className="muted">一次性从全部或选定服务器 Ping、追踪路由，或从一台服务器出发找出延迟最低的中转路径。结果按监控数据保留天数保存。</p>
      <button type="button" className="primary" disabled={!canManage} onClick={() => setCreating(true)}><Plus size={15} aria-hidden="true" />发起拨测</button>
    </div> : !visible.length ? <div className="latency-empty-state"><p>没有匹配的记录</p><button type="button" className="ghost" onClick={() => setQuery("")}>清除筛选</button></div> : <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="拨测记录"><table className="network-probe-table">
      <thead><tr><th scope="col">类型 / 目标</th><th scope="col">服务器</th><th scope="col">状态</th><th scope="col">发起</th><th scope="col" className="network-probe-actions-heading">操作</th></tr></thead>
      <tbody>{visible.map(run => <tr key={run.id} className="probe-task-card">
        <td><strong>{kindText[run.kind]}</strong><span className="probe-task-target">{runTarget(run, serverName)}</span></td>
        <td data-label="服务器">{run.server_ids.length} 台</td>
        <td data-label="状态"><RunStatus run={run} /></td>
        <td data-label="发起">{date(run.created_at)}<small className="muted">{run.requested_by}</small></td>
        <td><div className="probe-task-card-actions">
          <button type="button" className="ghost" aria-label={`查看拨测 #${run.id} 的结果`} onClick={() => setDetailID(run.id)}><ListTree size={14} aria-hidden="true" />结果</button>
          {run.status === "running" && <button type="button" className="ghost danger" disabled={!canManage || busy} onClick={() => void cancel(run)}><Square size={14} aria-hidden="true" />取消</button>}
        </div></td>
      </tr>)}</tbody>
    </table></div>}

    <Dialog isOpen={creating} onClose={() => { if (!busy) setCreating(false) }} title="发起拨测" size="lg" className="probe-task-dialog" busy={busy}>
      {creating && <ProbeForm servers={servers} busy={busy} onCancel={() => setCreating(false)} onSubmit={input => void start(input)} />}
    </Dialog>
    {detailID !== null && <RunDetail id={detailID} request={request} servers={servers} canManage={canManage} serverName={serverName} notify={notify} onClose={() => setDetailID(null)} />}
  </section>
}

function RunStatus({ run }: { run: GlobalProbeRun }) {
  return <span className="global-probe-status">
    <span className={`probe-task-badge ${runStatusTone[run.status] || ""}`.trim()}>{run.status === "running" && <Loader2 size={12} className="spin" aria-hidden="true" />}{runStatusText[run.status] || run.status}</span>
    {run.status === "running" && run.progress.total > 0 && <small className="muted">{run.progress.done}/{run.progress.total}</small>}
    {run.error && run.status !== "running" && <small className="muted">{run.error}</small>}
  </span>
}

function ServerPicker({ servers, all, selected, onAll, onSelected, label }: { servers: Server[]; all: boolean; selected: number[]; onAll: (all: boolean) => void; onSelected: (ids: number[]) => void; label: string }) {
  const [filter, setFilter] = useState("")
  const needle = filter.trim().toLowerCase()
  const shown = servers.filter(server => !needle || `${server.name} ${server.public_ipv4 || ""} ${server.public_ipv6 || ""}`.toLowerCase().includes(needle))
  const online = (server: Server) => Boolean(server.agent_id) && server.status === "online"
  return <FormField label={label} required full>
    <Select variant="segmented" className="full-width" aria-label={`${label}范围`} value={all ? "all" : "selected"} onChange={event => onAll(event.target.value === "all")}>
      <option value="all">全部服务器</option><option value="selected">选择服务器</option>
    </Select>
    {!all && <div className="global-probe-picker">
      <div className="return-latency-search"><Search size={15} aria-hidden="true" /><input type="search" aria-label="搜索服务器" placeholder="搜索名称或 IP" value={filter} onChange={event => setFilter(event.target.value)} /></div>
      <div className="global-probe-picker-actions"><button type="button" className="ghost" onClick={() => onSelected(Array.from(new Set([...selected, ...shown.filter(online).map(server => server.id)])))}>选中在线</button><button type="button" className="ghost" onClick={() => onSelected([])}>清空</button><small className="muted">已选 {selected.length} 台</small></div>
      <ul className="global-probe-picker-list">{shown.map(server => <li key={server.id}><label>
        <input type="checkbox" checked={selected.includes(server.id)} onChange={event => onSelected(event.target.checked ? [...selected, server.id] : selected.filter(id => id !== server.id))} />
        <RegionFlag code={serverRegionCode(server)} size={16} /><span>{server.name}</span>{!online(server) && <small className="muted">离线</small>}
      </label></li>)}</ul>
    </div>}
  </FormField>
}

function ProbeForm({ servers, busy, onCancel, onSubmit }: { servers: Server[]; busy: boolean; onCancel: () => void; onSubmit: (input: ProbeRequest) => void }) {
  const [kind, setKind] = useState<Kind>("ping")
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
  const best = kind === "best_path"
  const portInvalid = !best && mode === "tcp" && (!Number.isInteger(port) || port < 1 || port > 65535)
  const relaysInvalid = !Number.isInteger(maxRelays) || maxRelays < 1 || maxRelays > 5
  const penaltyInvalid = !(penalty >= 0 && penalty <= 100)
  const scopeInvalid = !all && selected.length === 0
  const valid = best
    ? source > 0 && (destKind === "server" ? destServer > 0 && destServer !== source : target.trim() !== "") && !relaysInvalid && !penaltyInvalid && !scopeInvalid
    : target.trim() !== "" && !portInvalid && !scopeInvalid && count >= 1 && count <= 5
  const submit = () => {
    const scope = all ? { all_servers: true } : { server_ids: selected }
    if (best) {
      onSubmit({ kind, ip_family: family, source_server_id: source, destination: destKind === "server" ? { kind: "server", server_id: destServer } : { kind: "target", target: target.trim() }, max_relays: maxRelays, relay_penalty_ms: penalty, ...scope })
    } else {
      onSubmit({ kind, target: target.trim(), ip_family: family, mode, port: mode === "tcp" ? port : 0, ...(kind === "ping" ? { count } : {}), ...scope })
    }
  }
  return <form className="probe-task-form" onSubmit={event => { event.preventDefault(); if (valid && !busy) submit() }}>
    <fieldset disabled={busy} className="return-latency-fields">
      <div className="probe-task-form-grid">
        <FormField label="拨测类型" required full>
          <Select variant="segmented" className="full-width" aria-label="拨测类型" value={kind} onChange={event => setKind(event.target.value as Kind)}>
            <option value="ping">Ping</option><option value="trace">路由追踪</option><option value="best_path">最优路径</option>
          </Select>
        </FormField>
        {best ? <>
          <FormField label="出发服务器" required>
            <Select aria-label="出发服务器" value={String(source)} onChange={event => setSource(Number(event.target.value))}>
              <option value="0">请选择服务器</option>
              {servers.map(server => <option key={server.id} value={server.id}>{server.name}</option>)}
            </Select>
          </FormField>
          <FormField label="终点类型" required>
            <Select variant="segmented" className="full-width" aria-label="终点类型" value={destKind} onChange={event => setDestKind(event.target.value as "server" | "target")}>
              <option value="server">服务器</option><option value="target">IP 或域名</option>
            </Select>
          </FormField>
          {destKind === "server" ? <FormField label="终点服务器" required full>
            <Select aria-label="终点服务器" value={String(destServer)} onChange={event => setDestServer(Number(event.target.value))}>
              <option value="0">请选择服务器</option>
              {servers.filter(server => server.id !== source).map(server => <option key={server.id} value={server.id}>{server.name}</option>)}
            </Select>
          </FormField> : <FormField label="终点 IP / 域名" required full hint="只接受公网地址。">
            <input aria-label="终点 IP / 域名" maxLength={253} placeholder="例如 example.com 或 1.1.1.1" value={target} onChange={event => setTarget(event.target.value)} />
          </FormField>}
          <FormField label="最多中转" required hint="1-5 台，默认 3。">
            <input aria-label="最多中转" aria-invalid={relaysInvalid} type="number" min={1} max={5} value={maxRelays} onChange={event => setMaxRelays(Number(event.target.value))} />
          </FormField>
          <FormField label="每个中转加计（ms）" hint="代表中转处理开销，延迟接近时优先少中转。">
            <input aria-label="每个中转加计" aria-invalid={penaltyInvalid} type="number" min={0} max={100} step={0.5} value={penalty} onChange={event => setPenalty(Number(event.target.value))} />
          </FormField>
        </> : <>
          <FormField label="目标 IP / 域名" required full hint="只接受公网地址。">
            <input aria-label="目标 IP / 域名" maxLength={253} placeholder="例如 example.com 或 1.1.1.1" value={target} onChange={event => setTarget(event.target.value)} />
          </FormField>
          <FormField label="协议" required>
            <Select variant="segmented" className="full-width" aria-label="协议" value={mode} onChange={event => setMode(event.target.value)}>
              <option value="icmp">ICMP</option><option value="tcp">TCP</option>
            </Select>
          </FormField>
          {mode === "tcp" ? <FormField label="TCP 端口" required>
            <input aria-label="TCP 端口" aria-invalid={portInvalid} type="number" min={1} max={65535} value={port || ""} onChange={event => setPort(Number(event.target.value))} />
          </FormField> : kind === "ping" ? <FormField label="每台次数" hint="1-5 次。">
            <input aria-label="每台次数" type="number" min={1} max={5} value={count} onChange={event => setCount(Number(event.target.value))} />
          </FormField> : null}
        </>}
        <FormField label="IP 协议">
          <Select aria-label="IP 协议" value={family} onChange={event => setFamily(event.target.value)}>
            <option value="auto">自动</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option>
          </Select>
        </FormField>
        <ServerPicker servers={best ? servers.filter(server => server.id !== source && server.id !== destServer) : servers} all={all} selected={selected} onAll={setAll} onSelected={setSelected} label={best ? "候选中转服务器" : "拨测服务器"} />
      </div>
      <p className="muted">{best ? "出发服务器先测到终点与各候选的延迟，再让候选测到终点，并在表现最好的候选之间互测，最后对最优路径的每一段做路由追踪。ICMP 延迟不含中转节点处理代理的开销。" : "每台服务器同一时间只执行一个网络诊断，忙碌的服务器会稍后重试。只保存结果摘要，不保存逐包数据。"}</p>
      <div className="return-latency-form-actions">
        <button type="button" className="ghost" onClick={onCancel}>取消</button>
        <button type="submit" className="primary" disabled={!valid || busy}>{busy && <Loader2 size={15} className="spin" aria-hidden="true" />}{busy ? "正在发起…" : "开始拨测"}</button>
      </div>
    </fieldset>
  </form>
}

function RunDetail({ id, request, servers, canManage, serverName, notify, onClose }: { id: number; request: (path: string, init?: RequestInit) => Promise<any>; servers: Server[]; canManage: boolean; serverName: (id: number) => string; notify?: ToastNotify; onClose: () => void }) {
  const [run, setRun] = useState<GlobalProbeRun | null>(null)
  const [, setError] = useErrorToast(notify)
  const [pathRank, setPathRank] = useState<number | null>(null)
  useEffect(() => {
    const abort = new AbortController()
    let timer = 0
    const load = async () => {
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
  const title = run ? `${kindText[run.kind]} · ${runTarget(run, serverName)}` : "拨测结果"
  return <Dialog isOpen onClose={onClose} title={title} size="xl" className="probe-monitor-detail-dialog">
    {!run ? <p className="muted" role="status">正在加载…</p> : <div className="probe-monitor-detail">
      <dl className="probe-monitor-meta">
        <div><dt>状态</dt><dd><RunStatus run={run} /></dd></div>
        <div><dt>IP 协议</dt><dd>{run.kind === "best_path" && run.result?.family ? familyText[run.result.family] : familyText[run.request.ip_family || "auto"]}</dd></div>
        <div><dt>发起</dt><dd>{date(run.created_at)}</dd></div>
        <div><dt>完成</dt><dd>{date(run.finished_at)}</dd></div>
      </dl>
      {run.kind === "ping" && <PingResults run={run} servers={servers} />}
      {run.kind === "trace" && <TraceResults run={run} servers={servers} />}
      {run.kind === "best_path" && <BestPathResults run={run} canManage={canManage} onCreatePath={setPathRank} />}
    </div>}
    {run && pathRank !== null && <CreatePathDialog run={run} rank={pathRank} request={request} notify={notify} onClose={() => setPathRank(null)} />}
  </Dialog>
}

function ServerLabel({ id, name, servers }: { id: number; name: string; servers: Server[] }) {
  return <span className="probe-monitor-server"><RegionFlag code={serverRegionCode(servers.find(server => server.id === id))} size={16} />{name}</span>
}

function PingResults({ run, servers }: { run: GlobalProbeRun; servers: Server[] }) {
  const rows = [...(run.server_results || [])].sort((a, b) => {
    const av = a.status === "ok" && a.result?.received ? a.result.avg_rtt_ms : Number.POSITIVE_INFINITY
    const bv = b.status === "ok" && b.result?.received ? b.result.avg_rtt_ms : Number.POSITIVE_INFINITY
    return av - bv || a.server_name.localeCompare(b.server_name)
  })
  if (!rows.length) return <p className="muted">{run.status === "running" ? "等待服务器返回结果…" : "没有结果。"}</p>
  return <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="Ping 结果"><table className="network-probe-table">
    <thead><tr><th scope="col">服务器</th><th scope="col">解析 IP</th><th scope="col">丢包</th><th scope="col">最小 / 平均 / 最大</th><th scope="col">状态</th></tr></thead>
    <tbody>{rows.map(row => <tr key={row.server_id}>
      <td><ServerLabel id={row.server_id} name={row.server_name} servers={servers} /></td>
      <td data-label="解析 IP">{row.result?.resolved_ip || "—"}</td>
      <td data-label="丢包">{row.result ? loss(row.result.loss_percent) : "—"}</td>
      <td data-label="延迟">{row.result?.received ? `${ms(row.result.min_rtt_ms)} / ${ms(row.result.avg_rtt_ms)} / ${ms(row.result.max_rtt_ms)}` : row.result ? "无回应" : "—"}</td>
      <td data-label="状态"><span className={`probe-task-badge ${row.status === "ok" ? "online" : row.status === "failed" || row.status === "offline" ? "offline" : ""}`.trim()}>{serverStatusText[row.status] || row.status}</span>{row.error && <small className="muted">{row.error}</small>}</td>
    </tr>)}</tbody>
  </table></div>
}

function TraceHops({ trace }: { trace: TraceSummary }) {
  return <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="路由跳数明细"><table className="network-probe-table probe-route-hops">
    <thead><tr><th scope="col">跳</th><th scope="col">IP</th><th scope="col">延迟</th><th scope="col">ASN / 运营商</th><th scope="col">位置</th></tr></thead>
    <tbody>{trace.hops.map(hop => <tr key={hop.hop}>
      <td data-label="跳">{hop.hop}</td>
      <td data-label="IP">{hop.address || <span className="muted">未回应</span>}</td>
      <td data-label="延迟">{hop.timeout ? "超时" : ms(hop.rtt_ms)}</td>
      <td data-label="ASN / 运营商">{[hop.asn, hop.owner, hop.isp].filter(Boolean).join(" · ") || <span className="muted">未知</span>}</td>
      <td data-label="位置">{[hop.country, hop.province, hop.city].filter(Boolean).join(" · ") || <span className="muted">未知</span>}</td>
    </tr>)}</tbody>
  </table></div>
}

function TraceResults({ run, servers }: { run: GlobalProbeRun; servers: Server[] }) {
  const rows = run.server_results || []
  const groups = (run.result?.route_groups || []) as { asn_path: string[]; server_ids: number[]; reached: number }[]
  const byServer = new Map(rows.map(row => [row.server_id, row]))
  const failed = rows.filter(row => row.status !== "ok")
  if (!rows.length) return <p className="muted">{run.status === "running" ? "等待服务器返回结果…" : "没有结果。"}</p>
  const pending = run.status === "running" ? rows.filter(row => row.status === "ok") : []
  const shownGroups = groups.length ? groups : pending.length ? [{ asn_path: [], server_ids: pending.map(row => row.server_id), reached: 0 }] : []
  return <div className="probe-route-history">
    <h4>{groups.length ? "按 ASN 路径归类" : "已返回的路由"}</h4>
    {shownGroups.map((group, index) => <details key={index} className="probe-route-version" open={index === 0}>
      <summary><span className="probe-route-path">{group.asn_path.length ? group.asn_path.join(" → ") : "ASN 路径未知"}</span><small className="muted">{group.server_ids.length} 台服务器{groups.length ? ` · ${group.reached} 台到达目标` : ""}</small></summary>
      {group.server_ids.map(id => {
        const row = byServer.get(id)
        const trace = row?.result as TraceSummary | undefined
        return trace ? <details key={id} className="probe-route-version">
          <summary><ServerLabel id={id} name={row!.server_name} servers={servers} /><small className="muted">{trace.reached ? "已到达" : "未到达"} · {trace.hops.length} 跳</small></summary>
          <TraceHops trace={trace} />
        </details> : null
      })}
    </details>)}
    {failed.length > 0 && <p className="muted">未完成：{failed.map(row => `${row.server_name}（${serverStatusText[row.status] || row.status}）`).join("、")}</p>}
  </div>
}

function RouteChain({ route }: { route: PathRoute }) {
  return <ol className="global-probe-chain">
    {route.nodes.map((node, index) => <li key={index}>
      <span className="global-probe-node"><strong>{node.name}</strong><small className="muted">{node.address}</small></span>
      {index < route.legs.length && <span className="global-probe-leg">{ms(route.legs[index].avg_rtt_ms)}{route.legs[index].loss_percent > 0 && <small className="muted"> · 丢包 {loss(route.legs[index].loss_percent)}</small>}</span>}
    </li>)}
  </ol>
}

function BestPathResults({ run, canManage, onCreatePath }: { run: GlobalProbeRun; canManage: boolean; onCreatePath: (rank: number) => void }) {
  const result = run.result as BestPathResult | undefined
  if (!result) return <p className="muted">{run.status === "running" ? `正在测量…（${run.progress.done}/${run.progress.total}）` : run.error || "没有结果。"}</p>
  const best = result.routes[0]
  return <div className="probe-route-history">
    <p className="muted">候选 {result.candidates} 台，出发服务器可达 {result.measured} 台{result.mesh_size ? `，其中 ${result.mesh_size} 台互测` : ""}；直连 {result.direct && result.direct.loss_percent < 100 ? ms(result.direct.avg_ms) : "不可达"}。最多 {result.max_relays} 个中转，每个中转加计 {result.relay_penalty_ms} ms。</p>
    <div className="global-probe-routes">{result.routes.map(route => <section key={route.rank} className="global-probe-route" aria-label={`第 ${route.rank} 条路径`}>
      <header>
        <strong>#{route.rank} {route.direct ? "直连" : `经 ${route.relays} 个中转`}</strong>
        <span className="probe-task-badge online">{ms(route.total_ms)}</span>
        {route.improvement_ms !== undefined && <small className={route.improvement_ms > 0 ? "" : "muted"}>{route.improvement_ms > 0 ? `比直连快 ${ms(route.improvement_ms)}` : `比直连慢 ${ms(-route.improvement_ms)}`}</small>}
        <button type="button" className="ghost" disabled={!canManage} onClick={() => onCreatePath(route.rank)}><RouteIcon size={14} aria-hidden="true" />创建代理路径</button>
      </header>
      <RouteChain route={route} />
    </section>)}</div>
    {best && result.traces.length > 0 && <>
      <h4>最优路径各段路由</h4>
      {result.traces.map(item => {
        const leg = best.legs[item.leg]
        return <details key={item.leg} className="probe-route-version" open={item.leg === 0}>
          <summary><span className="probe-route-path">{best.nodes[leg.from].name} → {best.nodes[leg.to].name}</span><small className="muted">{item.trace?.asn_path?.length ? item.trace.asn_path.join(" → ") : serverStatusText[item.status] || item.status}{item.error ? ` · ${item.error}` : ""}</small></summary>
          {item.trace && <TraceHops trace={item.trace} />}
        </details>
      })}
    </>}
    {result.excluded.length > 0 && <p className="muted">未参与：{result.excluded.map(item => `${item.name}（${item.reason}）`).join("、")}</p>}
  </div>
}

type HopSettings = { server_id?: number; target_kind?: string; target_inbound_id?: number; chain_protocol?: string; transport_mode?: string; tunnel_type?: string; ssh_port?: number; address_family?: string }
type InboundOption = { id: number; name: string; protocol: string; port: number; enabled: boolean }
type Preview = { route: PathRoute; hops: { server_id: number; name: string; exit: boolean; inbounds: InboundOption[]; avg_rtt_ms: number; loss_percent: number }[]; options: { entry_inbounds: InboundOption[] }; validation: { ok: boolean; error?: string; impact?: { affected_servers?: number[]; warnings?: string[] } }; measured_at: string; stale: boolean; exit_note: string }
const protocolText: Record<string, string> = { shadowsocks: "Shadowsocks", vless: "VLESS Reality", mieru: "Mieru", socks: "SOCKS5" }

function CreatePathDialog({ run, rank, request, notify, onClose }: { run: GlobalProbeRun; rank: number; request: (path: string, init?: RequestInit) => Promise<any>; notify?: ToastNotify; onClose: () => void }) {
  const [entry, setEntry] = useState(0)
  const [defaults, setDefaults] = useState<HopSettings>({ target_kind: "generated", chain_protocol: "shadowsocks", transport_mode: "singbox", tunnel_type: "ssh", address_family: "" })
  const [hops, setHops] = useState<Record<number, HopSettings>>({})
  const [name, setName] = useState("")
  const [enabled, setEnabled] = useState(false)
  const [exitMode, setExitMode] = useState("auto")
  const [exitCode, setExitCode] = useState("")
  const [preview, setPreview] = useState<Preview | null>(null)
  const [previewError, setPreviewError] = useState("")
  const [busy, setBusy] = useState(false)
  const selection = useMemo(() => {
    const clean = (value: HopSettings) => Object.fromEntries(Object.entries(value).filter(([key, v]) => v !== "" && v !== undefined && v !== 0 && !(key === "tunnel_type" && value.transport_mode !== "tunnel") && !(key === "ssh_port" && value.transport_mode !== "tunnel")))
    return { entry_inbound_id: entry, defaults: clean(defaults), hops: Object.entries(hops).map(([id, value]) => ({ ...clean(value), server_id: Number(id) })), name: name.trim(), enabled, exit_region_mode: exitMode, exit_region_code: exitMode === "manual" ? exitCode.trim().toUpperCase() : "" }
  }, [entry, defaults, hops, name, enabled, exitMode, exitCode])
  useEffect(() => {
    const abort = new AbortController()
    const timer = window.setTimeout(() => {
      void request(`/global-probes/${run.id}/paths/${rank}/preview`, { method: "POST", body: JSON.stringify(selection), signal: abort.signal })
        .then(result => { if (!abort.signal.aborted) { setPreview(result); setPreviewError("") } })
        .catch(e => { if (!abort.signal.aborted) setPreviewError(e.message || "预览失败") })
    }, 250)
    return () => { abort.abort(); window.clearTimeout(timer) }
  }, [request, run.id, rank, selection])
  useEffect(() => {
    if (!entry && preview?.options.entry_inbounds.length === 1) setEntry(preview.options.entry_inbounds[0].id)
  }, [entry, preview])
  const create = async () => {
    setBusy(true)
    try {
      await request(`/global-probes/${run.id}/paths/${rank}/create`, { method: "POST", body: JSON.stringify({ ...selection, request_id: crypto.randomUUID() }) })
      notify?.(enabled ? "代理路径已创建，部署后生效。" : "代理路径已创建（未启用），可在代理路径页调整后启用。", "success")
      onClose()
    } catch (e: any) { setPreviewError(e.message || "创建失败，请重试") } finally { setBusy(false) }
  }
  const setHop = (id: number, patch: HopSettings) => setHops(current => ({ ...current, [id]: { ...current[id], ...patch } }))
  const tunnel = defaults.transport_mode === "tunnel"
  const ok = preview?.validation.ok && !busy
  return <Dialog isOpen onClose={() => { if (!busy) onClose() }} title={`从第 ${rank} 条路径创建代理路径`} size="xl" className="probe-task-dialog global-probe-path-dialog" busy={busy} footer={<>
    <button type="button" className="ghost" disabled={busy} onClick={onClose}>取消</button>
    <button type="button" className="primary" disabled={!ok} onClick={() => void create()}>{busy && <Loader2 size={15} className="spin" aria-hidden="true" />}{busy ? "创建中…" : "创建代理路径"}</button>
  </>}>
    <div className="probe-task-form">
      {preview && <RouteChain route={preview.route} />}
      {preview?.stale && <p className="warning-text" role="status">测量时间为 {date(preview.measured_at)}，延迟数据可能已过期。</p>}
      {preview?.exit_note && <p className="muted">{preview.exit_note}</p>}
      <div className="probe-task-form-grid">
        <FormField label="入口" required full hint="出发服务器上的入站，用户从这里接入。">
          <Select aria-label="入口" value={String(entry)} onChange={event => setEntry(Number(event.target.value))}>
            <option value="0">请选择入口</option>
            {preview?.options.entry_inbounds.map(item => <option key={item.id} value={item.id} disabled={!item.enabled}>{item.name} · {item.protocol} :{item.port}{item.enabled ? "" : "（已停用）"}</option>)}
          </Select>
          {preview && !preview.options.entry_inbounds.length && <small className="muted">出发服务器还没有入站，请先在入站管理中创建。</small>}
        </FormField>
        {preview && preview.hops.length > 0 && <>
          <FormField label="中转方式" hint="默认为每一跳自动生成链路服务，可逐跳改用已有入站。">
            <Select aria-label="链路协议" value={defaults.chain_protocol} onChange={event => setDefaults({ ...defaults, chain_protocol: event.target.value })}>
              {Object.entries(protocolText).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </FormField>
          <FormField label="传输">
            <Select variant="segmented" className="full-width" aria-label="传输" value={defaults.transport_mode} onChange={event => setDefaults({ ...defaults, transport_mode: event.target.value })}>
              <option value="singbox">sing-box</option><option value="tunnel">隧道</option>
            </Select>
          </FormField>
          {tunnel && <FormField label="隧道类型">
            <Select aria-label="隧道类型" value={defaults.tunnel_type} onChange={event => setDefaults({ ...defaults, tunnel_type: event.target.value })}>
              <option value="ssh">SSH</option><option value="wireguard">WireGuard</option>
            </Select>
          </FormField>}
          {tunnel && defaults.tunnel_type === "ssh" && <FormField label="SSH 隧道端口" required hint="目标服务器上 OBoard 隧道服务使用的端口。">
            <input aria-label="SSH 隧道端口" type="number" min={1} max={65535} value={defaults.ssh_port || ""} onChange={event => setDefaults({ ...defaults, ssh_port: Number(event.target.value) })} />
          </FormField>}
          <FormField label="上一跳连接方式">
            <Select aria-label="上一跳连接方式" value={defaults.address_family} onChange={event => setDefaults({ ...defaults, address_family: event.target.value })}>
              <option value="">自动</option><option value="prefer_ipv4">优先 IPv4</option><option value="prefer_ipv6">优先 IPv6</option><option value="ipv4_only">仅 IPv4</option><option value="ipv6_only">仅 IPv6</option>
            </Select>
          </FormField>
        </>}
      </div>
      {preview && preview.hops.length > 0 && <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="逐跳设置"><table className="network-probe-table">
        <thead><tr><th scope="col">跳</th><th scope="col">服务器</th><th scope="col">延迟</th><th scope="col">目标</th><th scope="col">传输</th></tr></thead>
        <tbody>{preview.hops.map((hop, index) => {
          const own = hops[hop.server_id] || {}
          const target = own.target_kind === "existing" && own.target_inbound_id ? String(own.target_inbound_id) : own.target_kind === "generated" ? "generated" : ""
          return <tr key={hop.server_id}>
            <td data-label="跳">{index + 1}{hop.exit && <small className="muted"> 出口</small>}</td>
            <td data-label="服务器">{hop.name}</td>
            <td data-label="延迟">{ms(hop.avg_rtt_ms)}</td>
            <td data-label="目标"><Select aria-label={`${hop.name} 的目标`} value={target} onChange={event => {
              const value = event.target.value
              setHop(hop.server_id, value === "" ? { target_kind: "", target_inbound_id: 0 } : value === "generated" ? { target_kind: "generated", target_inbound_id: 0 } : { target_kind: "existing", target_inbound_id: Number(value) })
            }}>
              <option value="">跟随默认（自动生成 {protocolText[defaults.chain_protocol || "shadowsocks"]}）</option>
              <option value="generated">自动生成链路服务</option>
              {hop.inbounds.map(item => <option key={item.id} value={item.id} disabled={!item.enabled}>已有：{item.name} · {item.protocol} :{item.port}</option>)}
            </Select></td>
            <td data-label="传输"><Select aria-label={`${hop.name} 的传输`} value={own.transport_mode || ""} onChange={event => setHop(hop.server_id, { transport_mode: event.target.value })}>
              <option value="">跟随默认</option><option value="singbox">sing-box</option><option value="tunnel">隧道</option>
            </Select></td>
          </tr>
        })}</tbody>
      </table></div>}
      <div className="probe-task-form-grid">
        <FormField label="路径名称" hint="留空自动命名。">
          <input aria-label="路径名称" maxLength={128} value={name} onChange={event => setName(event.target.value)} />
        </FormField>
        <FormField label="出口地区">
          <div className="global-probe-inline">
            <Select aria-label="出口地区" value={exitMode} onChange={event => setExitMode(event.target.value)}><option value="auto">自动检测</option><option value="manual">手动指定</option></Select>
            {exitMode === "manual" && <input aria-label="地区代码" maxLength={2} placeholder="如 JP" value={exitCode} onChange={event => setExitCode(event.target.value)} />}
          </div>
        </FormField>
      </div>
      <label className="return-latency-switch-row">
        <span><strong>创建后启用</strong><small className="muted">关闭时只保存路径，不影响现有流量。分流规则请在代理路径页绑定。</small></span>
        <Switch checked={enabled} ariaLabel="创建后启用" onChange={setEnabled} />
      </label>
      <section className="global-probe-preview" aria-live="polite">
        <h4>预览</h4>
        {previewError ? <p className="danger-text" role="alert">{previewError}</p> : !preview ? <p className="muted">正在校验…</p> : preview.validation.ok ? <>
          <p><span className="probe-task-badge online">可以创建</span> 涉及 {preview.validation.impact?.affected_servers?.length || 0} 台服务器，创建后需要部署才会生效。</p>
          {!!preview.validation.impact?.warnings?.length && <ul className="muted">{preview.validation.impact.warnings.map(item => <li key={item}>{item}</li>)}</ul>}
        </> : <p className="danger-text" role="alert">{preview.validation.error}</p>}
      </section>
    </div>
  </Dialog>
}
