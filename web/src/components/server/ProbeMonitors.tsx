import { useErrorToast, type ToastNotify } from "../ui/use-error-toast"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { makeUUID } from "../../shared/browser-utils"
import { createPortal } from "react-dom"
import { Activity, ChevronDown, ChevronRight, ListTree, Loader2, Pencil, Plus, Search, Trash2 } from "lucide-react"
import { useRegisterPageRefresh } from "../../page-refresh-context"
import { Dialog } from "../ui/dialog"
import { FormField } from "../ui/form-field"
import { Select } from "../ui/select"
import { Switch } from "../ui/switch"
import type { LatencyProbePreset, LatencyProbeTask, Server } from "../proxy-path/types"
import { ipDataProviderName, ipDataStatusText, ipDataStatusTone } from "../ip-data/labels"
import { RegionFlag, regionLabel, serverRegionCode } from "../ui/RegionFlag"
import { targetLabel } from "./ReturnLatencyTaskForm"

type Client = { request: (path: string, init?: RequestInit) => Promise<any>; requestV2?: (path: string, init?: RequestInit) => Promise<any> }
type Monitor = { id: number; server_id: number; revision: number; name: string; kind: "route" | "ip_quality"; target: string; mode: string; port: number; interval_seconds: number; enabled: boolean; checked_at?: string; status?: string; error?: string; result?: any }
type Geography = { address: string; source?: string; asn?: string; owner?: string; isp?: string; country?: string; province?: string; city?: string; prefix?: string; router?: Record<string, string[]> }
type Trace = { provider?: string; geography_error?: string; hops: { hop: number; addresses: string[]; probes: { address?: string; rtt_ms?: number; timeout: boolean }[]; geography?: Geography[] }[] }
type RouteNetworkHop = { hop: number; address: string; asn?: string; code: string; label: string; category: string }
type RouteAnalysis = { summary?: string; line?: string; networks: string[]; transits?: string[]; complete: boolean; hops?: RouteNetworkHop[] }
type Route = { id: number; checked_at: string; last_seen_at: string; asn_path: string[]; route?: RouteAnalysis; trace: Trace }
type Source = { provider: string; status: string; error?: string; keyed?: boolean; asn?: string; as_name?: string; organization?: string; country_code?: string; country?: string; region?: string; city?: string; proxy?: boolean; vpn?: boolean; tor?: boolean; hosting?: boolean; abuser?: boolean; risk?: number; confidence?: number; abuse_score?: number; reports?: number; checked_at?: string }
type Agreement = { agree: number; total: number }
type Attribution = { status: string; primary?: string; asn?: string; as_name?: string; country_code?: string; country?: string; region?: string; city?: string; field_sources?: Record<string, string>; asn_agreement?: Agreement; country_agreement?: Agreement; conflicts?: { provider: string; field: string; value: string }[]; sources?: Source[] }
type Verdict = { state: string; positive: number; negative: number; flagged_by?: string[] }
type GoogleRegion = { status: string; country_code?: string; sent_to_china?: boolean; error?: string }
type Quality = { status: string; proxy?: Verdict; vpn?: Verdict; tor?: Verdict; hosting?: Verdict; abuser?: Verdict; risk?: number; risk_source?: string; abuse_score?: number; abuse_source?: string; reports?: number; sources?: Source[] }

const CARRIER_PRIORITY = ["中国电信", "中国联通", "中国移动", "中国广电", "教育网"]
const PREMIUM_ROUTE_LABELS = new Set(["CN2 GIA", "CN2", "CTG", "9929", "CUG", "CMIN2", "CMI"])
const BACKBONE_ROUTE_LABELS = new Set(["163", "4837", "CMNET", "CERNET", "CERNET2", "CSTNET", "CBN"])
const statusText: Record<string, string> = { pending: "等待执行", running: "执行中", ok: "已获取", partial: "部分可用", unknown: "结果不完整", offline: "服务器离线", unsupported: "需要更新 Agent", not_configured: "未配置", failed: "执行失败", unavailable: "查询失败", quota_exhausted: "额度用完" }
const statusTone: Record<string, string> = { ok: "online", failed: "offline", offline: "offline", unavailable: "offline", quota_exhausted: "offline" }
const providerName = ipDataProviderName
const date = (value?: string) => value ? new Date(value).toLocaleString() : "—"
const flag = (value?: boolean) => value === undefined || value === null ? "未知" : value ? "是" : "否"
const score = (value?: number) => value === undefined || value === null ? "未知" : `${value} / 100`
const formatInterval = (seconds: number) => seconds % 86400 === 0 ? `${seconds / 86400} 天` : seconds % 3600 === 0 ? `${seconds / 3600} 小时` : `${Math.round(seconds / 60)} 分钟`
const presets = { route: [300, 900, 1800, 3600, 21600], ip_quality: [3600, 21600, 86400, 604800] }
const minimumMinutes = { route: 5, ip_quality: 60 }
const MAX_MINUTES = 10080

function routeAnalysisOf(result: any): RouteAnalysis | undefined {
  if (result?.route && Array.isArray(result.route.networks)) return result.route as RouteAnalysis
  return undefined
}

function routeTraceOf(result: any): Trace | null {
  if (result?.trace && Array.isArray(result.trace.hops)) return result.trace as Trace
  if (result && Array.isArray(result.hops)) return result as Trace
  return null
}

function routeBadgeClass(label: string, category?: string) {
  if (category === "china_mixed" || label === "CN2 GT") return "probe-task-badge warning"
  if (category === "china_premium" || PREMIUM_ROUTE_LABELS.has(label)) return "probe-task-badge online"
  if (category === "china_backbone" || BACKBONE_ROUTE_LABELS.has(label)) return "probe-task-badge"
  return "probe-task-badge is-on"
}

function RouteNetworkChips({ route, partial }: { route?: RouteAnalysis; partial?: boolean }) {
  if (!route?.networks?.length) return null
  const categoryByLabel = new Map<string, string>()
  route.hops?.forEach(hop => { if (!categoryByLabel.has(hop.label)) categoryByLabel.set(hop.label, hop.category) })
  return <span className={`probe-route-chain${partial ? " is-partial" : ""}`} title={route.summary || route.networks.join(" → ")}>
    {route.networks.map((label, index) => <span key={`${label}-${index}`} className="probe-route-step">
      {index > 0 && <ChevronRight size={12} aria-hidden="true" />}
      <span className={routeBadgeClass(label, categoryByLabel.get(label))}>{label}</span>
    </span>)}
  </span>
}

function isLikelyPublicRouteHost(value: string) {
  const host = value.trim().toLowerCase()
  if (!host || /[\s/?#]/.test(host) || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return false
  if (host.includes(":")) {
    return !host.startsWith("::1") && !host.startsWith("fe80:") && !host.startsWith("fc") && !host.startsWith("fd") && host !== "::"
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])]
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224) return false
    return true
  }
  return host.includes(".")
}

function StatusBadge({ task }: { task: Monitor }) {
  if (!task.enabled) return <span className="probe-task-badge">已停用</span>
  const status = task.status || "pending"
  return <span className={`probe-task-badge ${statusTone[status] || ""}`.trim()}>{statusText[status] || status}</span>
}

export function ProbeMonitors({ client, servers, kind, canManage, toolbarSlot, notify, presets: carrierPresets, presetsLoading, presetsError, onReloadPresets, latencyTasks }: {
  client: Client
  servers: Server[]
  kind: Monitor["kind"]
  canManage: boolean
  toolbarSlot?: HTMLElement | null
  notify?: ToastNotify
  presets?: LatencyProbePreset[]
  presetsLoading?: boolean
  presetsError?: string
  onReloadPresets?: () => void
  latencyTasks?: LatencyProbeTask[]
}) {
  const [items, setItems] = useState<Monitor[]>([])
  const [providers, setProviders] = useState<Record<string, boolean>>({})
  const [, setError] = useErrorToast(notify)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const busyRef = useRef(false)
  const [query, setQuery] = useState("")
  const [editing, setEditing] = useState<Monitor | null>(null)
  const [deleting, setDeleting] = useState<Monitor | null>(null)
  const [detailID, setDetailID] = useState<number | null>(null)
  const [versions, setVersions] = useState<Route[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [, setHistoryError] = useErrorToast(notify)
  const [more, setMore] = useState(false)
  const request = useCallback(async (path: string, init?: RequestInit) => {
    if (client.requestV2) return client.requestV2(path, init)
    const result = await client.request(path, init); return result.data ?? result
  }, [client])
  const refresh = useCallback(async (signal?: AbortSignal) => {
    try { const result = await request("/probe-monitors", { signal }); if (!signal?.aborted) { setItems(result.monitors || []); setProviders(result.providers || {}); setError("") } }
    catch (e: any) { if (!signal?.aborted) setError(e.message || "监控任务加载失败") }
    finally { if (!signal?.aborted) setLoading(false) }
  }, [request])
  useRegisterPageRefresh(() => refresh())
  useEffect(() => { const abort = new AbortController(); void refresh(abort.signal); const timer = window.setInterval(() => { if (!document.hidden) void refresh(abort.signal) }, 15000); return () => { abort.abort(); window.clearInterval(timer) } }, [refresh])
  const mutate = async (action: string, task: Monitor) => {
    if (busyRef.current) return
    busyRef.current = true; setBusy(true); setError("")
    try {
      const input = action === "save" ? { id: task.id, server_id: task.server_id, revision: task.revision, name: task.name.trim(), kind: task.kind, target: task.target.trim(), mode: task.mode, port: task.port, interval_seconds: task.interval_seconds, enabled: task.enabled } : { id: task.id, server_id: task.server_id, revision: task.revision }
      await request("/probe-monitors", { method: "POST", body: JSON.stringify({ action, request_id: makeUUID(), input }) })
      setEditing(null); setDeleting(null)
      notify?.(action === "run" ? `已安排「${task.name}」在下一轮检测${kind === "ip_quality" ? "，缓存期内的 IP 数据会复用" : ""}。` : action === "delete" ? "任务已删除。" : "任务已保存。", "success")
      await refresh()
    } catch (e: any) { setError(e.message || "操作失败，请重试") } finally { setBusy(false); busyRef.current = false }
  }
  const detail = detailID === null ? null : items.find(item => item.id === detailID) || null
  const historyID = detail?.kind === "route" ? detail.id : 0
  const historyServer = detail?.server_id || 0
  const historyGenRef = useRef(0)
  useEffect(() => {
    const gen = ++historyGenRef.current
    setVersions([]); setMore(false); setHistoryError(""); setHistoryLoading(false)
    if (!historyID) return
    const abort = new AbortController(); setHistoryLoading(true)
    void request(`/probe-monitors?id=${historyID}&server_id=${historyServer}`, { signal: abort.signal }).then(result => { if (!abort.signal.aborted && gen === historyGenRef.current) { setVersions(result.versions || []); setMore(result.versions?.length === 100) } }).catch(e => { if (!abort.signal.aborted && gen === historyGenRef.current) setHistoryError(e.message || "路由历史加载失败") }).finally(() => { if (!abort.signal.aborted && gen === historyGenRef.current) setHistoryLoading(false) })
    return () => { historyGenRef.current += 1; abort.abort() }
  }, [historyID, historyServer, request])
  const loadMore = async () => {
    if (!detail || historyLoading) return
    const gen = historyGenRef.current
    setHistoryLoading(true); setHistoryError("")
    try {
      const result = await request(`/probe-monitors?id=${detail.id}&server_id=${detail.server_id}&before=${versions[versions.length - 1]?.id}`)
      if (gen !== historyGenRef.current) return
      setVersions(old => [...old, ...(result.versions || [])])
      setMore(result.versions?.length === 100)
    } catch (e: any) {
      if (gen === historyGenRef.current) setHistoryError(e.message || "路由历史加载失败")
    } finally {
      if (gen === historyGenRef.current) setHistoryLoading(false)
    }
  }

  const serverName = (id: number) => servers.find(server => server.id === id)?.name || `#${id}`
  const title = kind === "route" ? "路由监控" : "IP 质量"
  const all = useMemo(() => items.filter(item => item.kind === kind), [items, kind])
  const needle = query.trim().toLowerCase()
  const visible = needle ? all.filter(item => {
    const routeInfo = item.kind === "route" ? routeAnalysisOf(item.result) : undefined
    const asnText = item.kind === "route" && Array.isArray(item.result?.asn_path) ? item.result.asn_path.join(" ") : ""
    const routeText = routeInfo ? `${routeInfo.line || ""} ${routeInfo.summary || ""} ${routeInfo.networks.join(" ")}` : ""
    return `${item.name} ${item.target} ${serverName(item.server_id)} ${routeText} ${asnText}`.toLowerCase().includes(needle)
  }) : all
  const missingProviders = kind === "ip_quality" && !loading ? ["ipinfo", "abuseipdb"].filter(name => providers[name] === false) : []
  const create = () => { setError(""); setEditing({ id: 0, revision: 0, server_id: servers.length === 1 ? servers[0].id : 0, name: "", kind, target: "", mode: kind === "route" ? "icmp" : "", port: 0, interval_seconds: kind === "route" ? 900 : 86400, enabled: true }) }
  const targetText = (task: Monitor) => `${task.target || "服务器公网 IPv4"}${task.mode === "tcp" ? `:${task.port} · TCP` : task.mode === "icmp" ? " · ICMP" : ""}`
  const detailRoute = detail?.kind === "route"
    ? (detail.status === "ok" ? routeAnalysisOf(detail.result) || versions[0]?.route : versions[0]?.route || routeAnalysisOf(detail.result))
    : undefined

  const toolbar = <>
    <button type="button" className="primary" disabled={!canManage} onClick={create}><Plus size={15} aria-hidden="true" />创建{title}任务</button>
  </>

  return <section aria-label={title} aria-busy={loading} className="return-latency-tasks probe-monitors">
    {toolbarSlot ? createPortal(toolbar, toolbarSlot) : <div className="return-latency-toolbar">{toolbar}</div>}
    {missingProviders.length > 0 && <p className="muted probe-monitor-note">{missingProviders.map(name => providerName[name]).join("、")} 未填写 Key，已自动使用备用来源。管理员可在“设置 › 节点 › IP 与路由数据”中填写。</p>}
    {all.length > 0 && <div className="return-latency-filters">
      <div className="return-latency-search"><Search size={15} aria-hidden="true" /><input type="search" aria-label={`搜索${title}任务`} placeholder={kind === "route" ? "搜索名称、目标、服务器或网络（如 CN2、9929、CMIN2）" : "搜索名称、目标或服务器"} value={query} onChange={event => setQuery(event.target.value)} /></div>
    </div>}
    {loading && !items.length ? <p className="muted" role="status">正在加载{title}任务…</p> : !all.length ? <div className="latency-empty-state">
      <p>还没有{title}任务</p>
      <p className="muted">{kind === "route" ? "由所选服务器定期跟踪到目标的路由，自动识别所经网络并在路径或线路变化时保留记录。" : "定期汇总服务器或指定公网 IP 的代理、机房与滥用风险标记。"}</p>
      <button type="button" className="primary" disabled={!canManage} onClick={create}><Plus size={15} aria-hidden="true" />创建{title}任务</button>
    </div> : !visible.length ? <div className="latency-empty-state"><p>没有匹配的任务</p><button type="button" className="ghost" onClick={() => setQuery("")}>清除筛选</button></div> : <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label={`${title}列表`}><table className="network-probe-table">
      <thead><tr><th scope="col">名称 / 目标</th><th scope="col">服务器</th><th scope="col">间隔</th><th scope="col">最近结果</th><th scope="col">检测时间</th><th scope="col" className="network-probe-actions-heading">操作</th></tr></thead>
      <tbody>{visible.map(task => <tr key={task.id} className="probe-task-card">
        <td><strong>{task.name}</strong><span className="probe-task-target">{targetText(task)}</span></td>
        <td data-label="服务器"><span className="probe-monitor-server" title={serverName(task.server_id)}><RegionFlag code={serverRegionCode(servers.find(server => server.id === task.server_id))} size={16} /><span>{serverName(task.server_id)}</span></span></td>
        <td data-label="间隔">{formatInterval(task.interval_seconds)}</td>
        <td data-label="最近结果">{task.enabled && hasQualityScore(task) ? <QualityScore task={task} /> : task.enabled && hasRouteSummary(task) ? <RouteResultCell task={task} /> : <><StatusBadge task={task} />{task.enabled && <ResultSummary task={task} />}</>}</td>
        <td data-label="检测时间">{date(task.checked_at)}</td>
        <td><div className="probe-task-card-actions">
          <button type="button" className="ghost" aria-label={`查看 ${task.name} 的结果`} onClick={() => { setError(""); setDetailID(task.id) }}><ListTree size={14} aria-hidden="true" />结果</button>
          <button type="button" className="ghost" aria-label={`立即检测 ${task.name}`} disabled={!canManage || busy || !task.enabled} onClick={() => void mutate("run", task)}><Activity size={14} aria-hidden="true" />立即检测</button>
          <button type="button" className="ghost" aria-label={`编辑 ${task.name}`} disabled={!canManage || busy} onClick={() => { setError(""); setEditing({ ...task }) }}><Pencil size={14} aria-hidden="true" />编辑</button>
          <button type="button" className="ghost" disabled={!canManage || busy} onClick={() => void mutate("save", { ...task, enabled: !task.enabled })}>{task.enabled ? "停用" : "启用"}</button>
          <button type="button" className="ghost danger" aria-label={`删除 ${task.name}`} disabled={!canManage || busy} onClick={() => { setError(""); setDeleting(task) }}><Trash2 size={14} aria-hidden="true" />删除</button>
        </div></td>
      </tr>)}</tbody>
    </table></div>}

    <Dialog isOpen={Boolean(editing)} onClose={() => { if (!busy) setEditing(null) }} title={`${editing?.id ? "编辑" : "创建"}${title}任务`} size="lg" className="probe-task-dialog" busy={busy}>
      {editing && <MonitorForm
        key={`${editing.id}-${editing.kind}`}
        task={editing}
        servers={servers}
        busy={busy}
        carrierPresets={carrierPresets}
        presetsLoading={presetsLoading}
        presetsError={presetsError}
        onReloadPresets={onReloadPresets}
        latencyTasks={latencyTasks}
        onChange={setEditing}
        onCancel={() => setEditing(null)}
        onSubmit={() => void mutate("save", editing)}
      />}
    </Dialog>
    <Dialog isOpen={Boolean(deleting)} onClose={() => { if (!busy) setDeleting(null) }} title="删除监控任务" size="sm" busy={busy} footer={<>
      <button type="button" className="ghost" disabled={busy} onClick={() => setDeleting(null)}>取消</button>
      <button type="button" className="danger" disabled={busy} onClick={() => deleting && void mutate("delete", deleting)}>{busy ? "删除中…" : "确认删除"}</button>
    </>}>
      <p>删除「{deleting?.name}」{kind === "route" ? "及其全部路由历史" : "及其检测结果"}？</p>
    </Dialog>
    <Dialog isOpen={Boolean(detail)} onClose={() => setDetailID(null)} title={detail ? `${detail.name} · 检测结果` : "检测结果"} size="xl" className="probe-monitor-detail-dialog">
      {detail && <div className="probe-monitor-detail">
        <dl className="probe-monitor-meta">
          <div><dt>服务器</dt><dd>{serverName(detail.server_id)}</dd></div>
          <div><dt>目标</dt><dd>{targetText(detail)}</dd></div>
          <div><dt>最近结果</dt><dd><StatusBadge task={detail} /></dd></div>
          <div><dt>检测时间</dt><dd>{date(detail.checked_at)}</dd></div>
          {detail.kind === "route" && detailRoute?.networks.length ? <div className="probe-monitor-meta-wide"><dt>识别网络</dt><dd><RouteNetworkChips route={detailRoute} partial={!detailRoute.complete} /></dd></div> : null}
        </dl>
        {detail.error && !hasQualityScore(detail) && <p className="muted" role="status">{detail.error}</p>}
        {detail.kind === "route" ? <RouteHistory detail={detail} versions={versions} loading={historyLoading} more={more} onMore={() => void loadMore()} /> : <QualityResult result={detail.result} />}
      </div>}
    </Dialog>
  </section>
}

const hasRouteSummary = (task: Monitor) => task.kind === "route" && task.status === "ok" && Boolean(routeAnalysisOf(task.result)?.networks.length)

function RouteResultCell({ task }: { task: Monitor }) {
  const route = routeAnalysisOf(task.result)
  const asnPath = Array.isArray(task.result?.asn_path) ? task.result.asn_path as string[] : []
  return <div className="probe-route-summary">
    <RouteNetworkChips route={route} />
    {asnPath.length > 0 && <small className="muted">{asnPath.join(" → ")}</small>}
  </div>
}

function ResultSummary({ task }: { task: Monitor }) {
  const route = task.kind === "route" ? routeAnalysisOf(task.result) : undefined
  if (task.error) {
    return <>
      {route?.networks.length ? <div className="probe-route-summary"><RouteNetworkChips route={route} partial /></div> : null}
      <small className="muted">{task.error}</small>
    </>
  }
  if (task.kind === "route" && Array.isArray(task.result?.asn_path)) return <small className="muted">{task.result.asn_path.join(" → ")}</small>
  if (task.kind === "ip_quality" && task.result?.ip) return <small className="muted">{task.result.ip}</small>
  return null
}

const hasQualityScore = (task: Monitor) => task.kind === "ip_quality" && (task.status === "ok" || task.status === "partial") && Boolean(task.result?.quality)
const scoreTone = (value: number) => value >= 67 ? "offline" : value >= 34 ? "warning" : "online"

function QualityScore({ task }: { task: Monitor }) {
  const q = task.result.quality as Quality
  const items = ([["风险", q.risk, q.risk_source], ["滥用", q.abuse_score, q.abuse_source]] as const).filter(([, value]) => typeof value === "number")
  return <div className="probe-quality-score">
    {items.length ? items.map(([label, value, source]) => <span key={label} className={`probe-task-badge ${scoreTone(value as number)}`} title={source ? `${providerName[source] || source} 评分，越低越好` : "越低越好"}>{label} {value}</span>) : <span className="probe-task-badge">评分未知</span>}
    {(task.result.google as GoogleRegion | undefined)?.sent_to_china && <span className="probe-task-badge offline" title="Google 将该 IP 判定为中国大陆">Google 送中</span>}
  </div>
}

function defaultRoutePresetFamily(server?: Server): "ipv4" | "ipv6" {
  if (!server) return "ipv4"
  if (server.ip_stack === "ipv6_only" || (!server.public_ipv4?.trim() && Boolean(server.public_ipv6?.trim()))) return "ipv6"
  return "ipv4"
}

function MonitorForm({ task, servers, busy, carrierPresets, presetsLoading, presetsError, onReloadPresets, latencyTasks, onChange, onCancel, onSubmit }: {
  task: Monitor
  servers: Server[]
  busy: boolean
  carrierPresets?: LatencyProbePreset[]
  presetsLoading?: boolean
  presetsError?: string
  onReloadPresets?: () => void
  latencyTasks?: LatencyProbeTask[]
  onChange: (task: Monitor) => void
  onCancel: () => void
  onSubmit: () => void
}) {
  const route = task.kind === "route"
  const locked = task.id > 0
  const [minutes, setMinutes] = useState<number | "">(Math.round(task.interval_seconds / 60))
  const [autoName, setAutoName] = useState("")
  const [presetOpen, setPresetOpen] = useState(false)
  const [province, setProvince] = useState("")
  const [carrier, setCarrier] = useState("")
  const [presetQuery, setPresetQuery] = useState("")
  const [familyTouched, setFamilyTouched] = useState(false)
  const [presetFamily, setPresetFamily] = useState<"ipv4" | "ipv6">(() => defaultRoutePresetFamily(servers.find(s => s.id === task.server_id)))
  const selectedServer = useMemo(() => servers.find(s => s.id === task.server_id), [servers, task.server_id])
  const effectiveFamily = familyTouched ? presetFamily : defaultRoutePresetFamily(selectedServer)
  const presetList = carrierPresets || []
  const showPresetPicker = route && !locked && (carrierPresets !== undefined || Boolean(presetsLoading) || Boolean(presetsError) || Boolean(latencyTasks?.length))

  const provinces = useMemo(() => Array.from(new Set(presetList.map(item => item.province))).sort((a, b) => a.localeCompare(b, "zh-CN")), [presetList])
  const carriers = useMemo(() => {
    const pool = province ? presetList.filter(item => item.province === province) : presetList
    return Array.from(new Set(pool.map(item => item.carrier))).sort((a, b) => {
      const ia = CARRIER_PRIORITY.indexOf(a)
      const ib = CARRIER_PRIORITY.indexOf(b)
      if (ia !== -1 && ib !== -1) return ia - ib
      if (ia !== -1) return -1
      if (ib !== -1) return 1
      return a.localeCompare(b, "zh-CN")
    })
  }, [presetList, province])

  const presetByID = useMemo(() => new Map(presetList.map(item => [item.id, item])), [presetList])

  const quickTaskTargets = useMemo(() => {
    if (!route || !latencyTasks?.length) return [] as { host: string; label: string; family: "ipv4" | "ipv6" | "auto" }[]
    const seen = new Set<string>()
    const out: { host: string; label: string; family: "ipv4" | "ipv6" | "auto" }[] = []
    for (const item of latencyTasks) {
      if (item.preset_id) {
        const preset = presetByID.get(item.preset_id)
        if (!preset) continue
        const preferred = item.family === "ipv6" ? "ipv6" : item.family === "ipv4" ? "ipv4" : effectiveFamily
        const target = preset.targets.find(t => t.family === preferred) || preset.targets[0]
        if (!target || seen.has(target.host)) continue
        seen.add(target.host)
        const base = item.name.trim() || targetLabel(preset.province, preset.carrier)
        out.push({ host: target.host, label: base, family: target.family })
        continue
      }
      const host = item.address.trim()
      if (item.method === "http" || !isLikelyPublicRouteHost(host) || seen.has(host)) continue
      seen.add(host)
      out.push({ host, label: item.name.trim() || host, family: item.family || "auto" })
    }
    return out.slice(0, 12)
  }, [route, latencyTasks, presetByID, effectiveFamily])

  const visiblePresetTargets = useMemo(() => {
    const needle = presetQuery.trim().toLowerCase()
    const out: { key: string; preset: LatencyProbePreset; host: string; family: "ipv4" | "ipv6"; label: string }[] = []
    for (const preset of presetList) {
      if (province && preset.province !== province) continue
      if (carrier && preset.carrier !== carrier) continue
      const shortCarrier = preset.carrier.replace(/^中国/, "")
      for (const target of preset.targets) {
        if (target.family !== effectiveFamily) continue
        const label = `${targetLabel(preset.province, preset.carrier)}${target.family === "ipv6" ? " IPv6" : ""}`
        if (needle) {
          const haystack = `${preset.province} ${preset.carrier} ${preset.province}${shortCarrier} ${preset.id} ${target.host}`.toLowerCase()
          if (!haystack.includes(needle)) continue
        }
        out.push({ key: target.id, preset, host: target.host, family: target.family, label })
      }
    }
    return out
  }, [presetList, province, carrier, effectiveFamily, presetQuery])

  const pickTarget = (host: string, suggestedName: string) => {
    const nextName = suggestedName.slice(0, 60)
    const shouldFillName = !locked && (task.name.trim() === "" || (autoName !== "" && task.name === autoName))
    if (shouldFillName) setAutoName(nextName)
    onChange({ ...task, target: host, ...(shouldFillName ? { name: nextName } : {}) })
    setPresetOpen(false)
  }

  const minMinutes = minimumMinutes[task.kind]
  const intervalInvalid = minutes === "" || !Number.isInteger(minutes) || minutes < minMinutes || minutes > MAX_MINUTES
  const portInvalid = route && task.mode === "tcp" && (!Number.isInteger(task.port) || task.port < 1 || task.port > 65535)
  const nameInvalid = route && task.name.trim() === ""
  const canSubmit = !busy && task.server_id > 0 && !nameInvalid && (!route || task.target.trim() !== "") && !intervalInvalid && !portInvalid
  const setInterval = (value: number | "") => { setMinutes(value); if (value !== "") onChange({ ...task, interval_seconds: value * 60 }) }
  return <form className="probe-task-form probe-monitor-form" onSubmit={event => { event.preventDefault(); if (canSubmit) onSubmit() }}>
    <fieldset disabled={busy} className="return-latency-fields">
      <div className="probe-task-form-grid">
        <FormField label="任务名称" required={route} hint={route ? undefined : "留空默认「IP 质量拨测」。"}>
          <input aria-label="任务名称" aria-invalid={nameInvalid} required={route} maxLength={60} placeholder={route ? "例如：到上海电信的回程" : "IP 质量拨测"} value={task.name} onChange={event => onChange({ ...task, name: event.target.value })} />
        </FormField>
        <FormField label="执行服务器" required hint={locked ? "创建后不可更换，请新建任务。" : route ? "路由从该服务器向目标发起探测，服务器需要在线。" : "未填写目标 IP 时检测该服务器的公网 IPv4。"}>
          <Select aria-label="执行服务器" value={String(task.server_id)} disabled={locked} onChange={event => onChange({ ...task, server_id: Number(event.target.value) })}>
            <option value="0">请选择服务器</option>
            {servers.map(server => <option key={server.id} value={server.id}>{server.name}</option>)}
          </Select>
        </FormField>
        {route && <FormField label="路由协议" required full>
          <Select variant="segmented" className="full-width" aria-label="路由协议" disabled={locked} value={task.mode} onChange={event => onChange({ ...task, mode: event.target.value, port: event.target.value === "tcp" ? (task.port || 443) : 0 })}>
            <option value="icmp">ICMP</option><option value="tcp">TCP</option>
          </Select>
        </FormField>}
        <FormField label={route ? "目标 IP / 域名" : "目标 IP"} required={route} full={!route || task.mode !== "tcp"}>
          <input aria-label={route ? "目标 IP / 域名" : "目标 IP"} aria-describedby="probe-monitor-target-hint" required={route} maxLength={253} disabled={locked} placeholder={route ? "例如 example.com 或 1.1.1.1" : "留空使用服务器公网 IPv4"} value={task.target} onChange={event => onChange({ ...task, target: event.target.value })} />
          <small id="probe-monitor-target-hint" className="muted">{locked ? "更换目标或协议请新建任务，以保留原有记录。" : route ? "只接受公网地址。" : "只接受公网 IP。"}</small>
        </FormField>
        {route && task.mode === "tcp" && <FormField label="TCP 端口" required>
          <input aria-label="TCP 端口" aria-invalid={portInvalid} required type="number" min={1} max={65535} disabled={locked} value={task.port || ""} onChange={event => onChange({ ...task, port: event.target.value === "" ? 0 : Number(event.target.value) })} />
        </FormField>}
        {showPresetPicker && <div className="probe-preset-picker probe-monitor-preset-picker">
          <button type="button" className="probe-preset-toggle" aria-expanded={presetOpen} aria-controls="probe-monitor-presets" onClick={() => setPresetOpen(open => !open)}>
            {presetOpen ? "收起运营商预设" : "从拨测预设选择运营商域名"}<ChevronDown size={16} aria-hidden="true" />
          </button>
          {presetOpen && <section id="probe-monitor-presets" aria-label="运营商预设域名" className="probe-preset-panel">
            {quickTaskTargets.length > 0 && <div className="probe-route-quick-tasks" role="group" aria-label="已有拨测任务目标">
              <span className="muted">已有拨测任务</span>
              <div className="probe-task-interval-presets">
                {quickTaskTargets.map(item => <button key={`${item.host}-${item.label}`} type="button" className={`latency-pill-btn${task.target === item.host ? " active" : ""}`} title={item.host} onClick={() => pickTarget(item.host, item.label)}>{item.label}</button>)}
              </div>
            </div>}
            {(presetsLoading || presetList.length > 0) && <>
              <div className="probe-route-preset-controls">
                <div className="probe-preset-filters">
                  <Select aria-label="运营商省份" value={province} onChange={event => { setProvince(event.target.value); setCarrier("") }}>
                    <option value="">全部省份</option>
                    {provinces.map(item => <option key={item} value={item}>{item}</option>)}
                  </Select>
                  <Select aria-label="运营商" value={carrier} onChange={event => setCarrier(event.target.value)}>
                    <option value="">全部运营商</option>
                    {carriers.map(item => <option key={item} value={item}>{item}</option>)}
                  </Select>
                </div>
                <div className="probe-task-interval-presets" role="group" aria-label="运营商目标地址族">
                  {(["ipv4", "ipv6"] as const).map(family => <button key={family} type="button" className={`latency-pill-btn${effectiveFamily === family ? " active" : ""}`} aria-pressed={effectiveFamily === family} onClick={() => { setFamilyTouched(true); setPresetFamily(family) }}>{family === "ipv4" ? "IPv4" : "IPv6"}</button>)}
                </div>
              </div>
              <div className="return-latency-search">
                <Search size={15} aria-hidden="true" />
                <input type="search" aria-label="搜索运营商预设" placeholder="搜索省份、运营商或域名（如 上海电信）" value={presetQuery} onChange={event => setPresetQuery(event.target.value)} />
              </div>
            </>}
            <div className="probe-preset-results">
              {presetsLoading ? <p className="muted" role="status">正在加载运营商预设…</p> : !visiblePresetTargets.length ? <p className="muted">
                {presetsError ? <>运营商预设暂不可用，仍可手动填写目标。{onReloadPresets && <button type="button" className="ghost" onClick={onReloadPresets}>重试</button>}</> : "没有匹配的运营商目标。"}
              </p> : visiblePresetTargets.map(item => <button type="button" className="probe-preset-option" key={item.key} aria-pressed={task.target === item.host} onClick={() => pickTarget(item.host, item.label)}>
                <strong>{item.label}</strong>
                <span>{item.host}</span>
              </button>)}
            </div>
          </section>}
        </div>}
        <FormField label="检测间隔（分钟）" required full hint={`${minMinutes} 分钟至 7 天。`}>
          <div className="probe-task-interval">
            <input aria-label="检测间隔（分钟）" aria-invalid={intervalInvalid} required type="number" min={minMinutes} max={MAX_MINUTES} step={1} value={minutes} onChange={event => setInterval(event.target.value === "" ? "" : Number(event.target.value))} />
            <div className="probe-task-interval-presets">
              {presets[task.kind].map(preset => <button key={preset} type="button" className={`latency-pill-btn${task.interval_seconds === preset && minutes !== "" ? " active" : ""}`} onClick={() => setInterval(preset / 60)}>{formatInterval(preset)}</button>)}
            </div>
          </div>
        </FormField>
      </div>
      {!locked && <label className="return-latency-switch-row">
        <span><strong>启用该任务</strong><small className="muted">停用后保留配置与历史，但不再执行检测。</small></span>
        <Switch checked={task.enabled} ariaLabel="启用该任务" onChange={enabled => onChange({ ...task, enabled })} />
      </label>}
      <p className="muted">{route ? "以 NextTrace 归属数据为主，缺失的跳由主控 NextTrace 与 IP 归属数据源补全，并自动识别 CN2、CTG、9929、CUG、CMI、CMIN2、163、4837、GSL、RETN、Akari 等网络线路。首次结果作为基线，之后在 ASN 路径或识别网络变化时新增记录；有未回应跳或归属仍无法补全时不判定变化。" : "归属信息以 IPinfo 为准并与其他来源交叉校验；质量信息由多个来源投票。任一来源不可用时自动降级。检测服务器自身公网 IP 时，还会由该服务器访问 Google 判断是否送中。"}</p>
      <div className="return-latency-form-actions">
        <button type="button" className="ghost" onClick={onCancel}>取消</button>
        <button type="submit" className="primary" disabled={!canSubmit}>{busy && <Loader2 size={15} className="spin" aria-hidden="true" />}{busy ? "保存中…" : locked ? "保存任务" : "创建任务"}</button>
      </div>
    </fieldset>
  </form>
}

function routeChangeNote(current: Route, previous?: Route) {
  if (!previous) return ""
  const prevSummary = previous.route?.summary || ""
  const currSummary = current.route?.summary || ""
  if (prevSummary && currSummary && prevSummary !== currSummary) {
    return `网络变化：${prevSummary} → ${currSummary}`
  }
  if (previous.asn_path.join(">") !== current.asn_path.join(">")) {
    return "ASN 路径变化"
  }
  return "路径变化"
}

function RouteHistory({ detail, versions, loading, more, onMore }: { detail: Monitor; versions: Route[]; loading: boolean; more: boolean; onMore: () => void }) {
  const pendingTrace = detail.result && !detail.result.asn_path ? routeTraceOf(detail.result) : null
  const pendingRoute = detail.result && !detail.result.asn_path ? routeAnalysisOf(detail.result) : undefined
  return <div className="probe-route-history" aria-busy={loading}>
    {pendingTrace && <details className="probe-route-version is-pending">
      <summary>
        <span className="probe-route-version-head">
          <span>最近一次未完整确认的路径</span>
          {pendingRoute?.networks.length ? <RouteNetworkChips route={pendingRoute} partial /> : null}
        </span>
        <small className="muted">不参与变化判定</small>
      </summary>
      <RouteHops trace={pendingTrace} route={pendingRoute} />
    </details>}
    <h4>路由与 ASN 路径记录</h4>
    {!versions.length ? <p className="muted">{loading ? "正在读取路由历史…" : "尚无完整的路由路径记录。"}</p> : versions.map((version, index) => {
      const change = routeChangeNote(version, versions[index + 1])
      return <details key={version.id} className="probe-route-version" open={index === 0}>
        <summary>
          {version.route?.networks.length ? <span className="probe-route-version-head"><RouteNetworkChips route={version.route} /></span> : null}
          <span className={version.route?.networks.length ? "probe-route-asn muted" : "probe-route-path"}>{version.asn_path.join(" → ")}</span>
          <small className="muted">{index === 0 ? "当前" : "历史"} · 首次 {date(version.checked_at)} · 最近确认 {date(version.last_seen_at)}{change ? ` · ${change}` : ""}</small>
        </summary>
        <RouteHops trace={version.trace} route={version.route} />
      </details>
    })}
    {more && <button type="button" className="ghost" disabled={loading} onClick={onMore}>{loading ? "加载中…" : "加载更早记录"}</button>}
  </div>
}

const verdictText: Record<string, string> = { yes: "是", no: "否", conflict: "来源不一致", unknown: "未知" }
const verdictTone: Record<string, string> = { yes: "offline", no: "online", conflict: "warning" }
const agreementText = (value?: Agreement) => value && value.total > 0 ? `${value.agree}/${value.total} 来源一致` : "无可比来源"
const agreementClass = (value?: Agreement) => value && value.total > 0 && value.agree < value.total ? "probe-quality-value is-warning" : "probe-quality-value"
const qualityScoreClass = (value?: number) => typeof value !== "number" ? "probe-quality-value muted" : value >= 67 ? "probe-quality-value probe-quality-num is-danger" : value >= 34 ? "probe-quality-value probe-quality-num is-warning" : "probe-quality-value probe-quality-num"

function formatLocation(region?: string, city?: string) {
  const r = region?.trim() || ""
  const c = city?.trim() || ""
  if (r && c) return r.toLowerCase() === c.toLowerCase() ? r : `${r} · ${c}`
  return r || c
}

function SourceBadge({ status }: { status: string }) {
  return <span className={`probe-task-badge ${ipDataStatusTone[status] || ""}`.trim()}>{ipDataStatusText[status] || statusText[status] || status}</span>
}

function SourceList({ sources, quality }: { sources?: Source[]; quality?: boolean }) {
  if (!sources?.length) return null
  return <details className="probe-quality-sources">
    <summary>
      <ChevronRight size={14} className="probe-quality-caret" aria-hidden="true" />
      <span>各来源原始结果</span>
      <span className="probe-quality-source-count">{sources.length}</span>
    </summary>
    <ul>{sources.map(source => <li key={source.provider}>
      <div className="probe-quality-source-head">
        <strong>{providerName[source.provider] || source.provider}</strong>
        <SourceBadge status={source.status} />
      </div>
      <span className="muted probe-quality-source-detail">{source.status === "ok"
        ? quality
          ? [source.proxy !== undefined && `代理 ${flag(source.proxy)}`, source.vpn !== undefined && `VPN ${flag(source.vpn)}`, source.tor !== undefined && `Tor ${flag(source.tor)}`, source.hosting !== undefined && `机房 ${flag(source.hosting)}`, source.abuser !== undefined && `滥用 ${flag(source.abuser)}`, source.risk !== undefined && `风险 ${source.risk}`, source.abuse_score !== undefined && `滥用置信度 ${source.abuse_score}`].filter(Boolean).join(" · ") || "无质量字段"
          : [source.asn, source.as_name || source.organization, source.country_code || source.country, formatLocation(source.region, source.city)].filter(Boolean).join(" · ")
        : source.error || ""}</span>
    </li>)}</ul>
  </details>
}

const googleStatusText: Record<string, string> = { offline: "服务器离线", unsupported: "需要更新 Agent", not_applicable: "不适用", failed: "检测失败", unknown: "结果未知" }

function GoogleRegionCard({ google }: { google: GoogleRegion }) {
  const known = google.status === "ok" && google.country_code
  return <section className="probe-quality-card probe-quality-card-wide" aria-label="Google 送中检测">
    <div className="probe-quality-google-row">
      <header>
        <h4>Google 送中检测</h4>
        {known ? <span className={`probe-task-badge ${google.sent_to_china ? "offline" : "online"}`}>{google.sent_to_china ? "已送中" : "未送中"}</span> : <span className="probe-task-badge">{googleStatusText[google.status] || google.status}</span>}
      </header>
      <dl className="probe-quality-metrics probe-quality-google-metrics">
        <div>
          <dt>Google 判定地区</dt>
          <dd>{known ? <span className="probe-monitor-server"><RegionFlag code={google.country_code} size={16} />{regionLabel(google.country_code)} {google.country_code}</span> : <span className="muted">未知</span>}</dd>
        </div>
      </dl>
    </div>
    {!known && google.error && <p className="probe-quality-notice">{google.error}</p>}
    {google.sent_to_china && <p className="probe-quality-notice is-danger">Google 将该 IP 视为中国大陆，Google 搜索、YouTube 等服务可能跳转到 google.cn 或不可用。</p>}
  </section>
}

function QualityResult({ result }: { result?: { ip?: string; attribution?: Attribution; quality?: Quality; google?: GoogleRegion } }) {
  const a = result?.attribution, q = result?.quality, google = result?.google
  if (!a && !q) return <p className="muted">尚无检测结果。</p>
  const sourceLabel = (field: string) => {
    const provider = a?.field_sources?.[field]
    return provider ? <span className="probe-quality-source"> {providerName[provider] || provider}</span> : null
  }
  const countryText = a ? [a.country_code, a.country].filter(Boolean).join(" ") : ""
  const locationText = a ? formatLocation(a.region, a.city) : ""
  return <div className="probe-quality-results">
    {result?.ip && <div className="probe-quality-ip">
      <span className="muted">检测 IP</span>
      <code>{result.ip}</code>
    </div>}
    <div className="probe-quality-grid">
      {a && <section className="probe-quality-card" aria-label="IP 归属信息">
        <header><h4>归属信息</h4><SourceBadge status={a.status} /></header>
        <dl className="probe-quality-metrics probe-quality-kv">
          <div>
            <dt>ASN</dt>
            <dd>
              <span className={a.asn ? "probe-quality-value probe-quality-mono" : "probe-quality-value muted"}>{a.asn || "未知"}</span>
              {a.asn ? sourceLabel("asn") : null}
            </dd>
          </div>
          <div>
            <dt>组织</dt>
            <dd><span className={a.as_name ? "probe-quality-value" : "probe-quality-value muted"}>{a.as_name || "未知"}</span></dd>
          </div>
          <div>
            <dt>国家 / 地区</dt>
            <dd>
              {countryText
                ? <span className="probe-quality-value probe-monitor-server">{a.country_code ? <RegionFlag code={a.country_code} size={15} /> : null}<span>{countryText}</span></span>
                : <span className="probe-quality-value muted">未知</span>}
              {a.country_code ? sourceLabel("country") : null}
            </dd>
          </div>
          <div>
            <dt>位置</dt>
            <dd>
              <span className={locationText ? "probe-quality-value" : "probe-quality-value muted"}>{locationText || "未知"}</span>
              {locationText ? sourceLabel("region") : null}
            </dd>
          </div>
          <div>
            <dt>ASN 校验</dt>
            <dd><span className={agreementClass(a.asn_agreement)}>{agreementText(a.asn_agreement)}</span></dd>
          </div>
          <div>
            <dt>国家校验</dt>
            <dd><span className={agreementClass(a.country_agreement)}>{agreementText(a.country_agreement)}</span></dd>
          </div>
        </dl>
        {a.status === "degraded" && <p className="probe-quality-notice is-warning">IPinfo 暂不可用，结果由其余来源投票得出。</p>}
        {a.status === "offline" && <p className="probe-quality-notice">在线来源均不可用，仅有离线库的国家与地区，无 ASN。</p>}
        {!!a.conflicts?.length && <p className="probe-quality-notice is-warning">不一致：{a.conflicts.map(c => `${providerName[c.provider] || c.provider} ${c.field === "asn" ? "ASN" : "国家"} ${c.value}`).join("；")}</p>}
        <SourceList sources={a.sources} />
      </section>}
      {q && <section className="probe-quality-card" aria-label="IP 质量信息">
        <header><h4>质量信息</h4><SourceBadge status={q.status} /></header>
        <dl className="probe-quality-metrics probe-quality-flags">
          {([["proxy", "代理"], ["vpn", "VPN"], ["tor", "Tor"], ["hosting", "机房"], ["abuser", "滥用"]] as const).map(([key, label]) => {
            const v = q[key]
            return <div key={key}>
              <dt>{label}</dt>
              <dd>
                <span className={`probe-task-badge ${verdictTone[v?.state || ""] || ""}`.trim()} title={v && v.positive + v.negative > 0 ? `${v.positive} 个来源判定是，${v.negative} 个判定否` : undefined}>{verdictText[v?.state || "unknown"]}</span>
                {v && v.positive + v.negative > 1 ? <small className="probe-quality-vote"> {v.positive}/{v.positive + v.negative}</small> : null}
              </dd>
            </div>
          })}
        </dl>
        <dl className="probe-quality-metrics probe-quality-kv probe-quality-scores">
          <div>
            <dt>风险分</dt>
            <dd>
              <span className={qualityScoreClass(q.risk)}>{score(q.risk)}</span>
              {q.risk_source ? <span className="probe-quality-source"> {providerName[q.risk_source] || q.risk_source}</span> : null}
            </dd>
          </div>
          <div>
            <dt>滥用置信度</dt>
            <dd>
              <span className={qualityScoreClass(q.abuse_score)}>{score(q.abuse_score)}</span>
              {q.reports !== undefined
                ? <span className="probe-quality-source"> 30 天 {q.reports} 次举报</span>
                : q.abuse_score !== undefined && q.abuse_source
                  ? <span className="probe-quality-source"> {providerName[q.abuse_source] || q.abuse_source}</span>
                  : null}
            </dd>
          </div>
        </dl>
        <SourceList sources={q.sources} quality />
      </section>}
      {google && <GoogleRegionCard google={google} />}
    </div>
  </div>
}

function RouteHops({ trace, route }: { trace: Trace; route?: RouteAnalysis }) {
  const tagByHopAddr = useMemo(() => {
    const map = new Map<string, RouteNetworkHop>()
    route?.hops?.forEach(item => map.set(`${item.hop}:${item.address}`, item))
    return map
  }, [route])
  return <>
    <p className="muted">归属来源：NextTrace 为主{trace.hops?.some(hop => hop.geography?.some(geo => geo.source)) ? "，部分跳由备用来源补全" : ""}{trace.geography_error ? ` · ${trace.geography_error}` : ""}</p>
    <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="路由跳数明细"><table className="network-probe-table probe-route-hops">
      <thead><tr><th scope="col">跳</th><th scope="col">IP</th><th scope="col">延迟</th><th scope="col">ASN / 运营商</th><th scope="col">位置 / 路由标注</th></tr></thead>
      <tbody>{trace.hops?.map(hop => {
        const unmatchedTags = !hop.geography?.length
          ? (hop.addresses || []).map(address => tagByHopAddr.get(`${hop.hop}:${address}`)).filter(Boolean) as RouteNetworkHop[]
          : []
        return <tr key={hop.hop}>
          <td data-label="跳">{hop.hop}</td>
          <td data-label="IP">{hop.addresses?.join(" / ") || <span className="muted">未回应</span>}</td>
          <td data-label="延迟">{hop.probes?.map(probe => probe.timeout ? "超时" : `${probe.rtt_ms ?? "—"} ms`).join(" / ")}</td>
          <td data-label="ASN / 运营商">{hop.geography?.length ? hop.geography.map(geo => {
            const tag = tagByHopAddr.get(`${hop.hop}:${geo.address}`)
            return <div key={geo.address} className="probe-route-hop-asn">
              {tag && <span className={routeBadgeClass(tag.label, tag.category)}>{tag.label}</span>}
              <span>{[geo.asn, geo.owner, geo.isp].filter(Boolean).join(" · ") || "未知"}{geo.source ? <small className="muted"> · {providerName[geo.source] || geo.source}</small> : null}</span>
            </div>
          }) : unmatchedTags.length ? unmatchedTags.map(tag => <div key={tag.address} className="probe-route-hop-asn">
            <span className={routeBadgeClass(tag.label, tag.category)}>{tag.label}</span>
          </div>) : <span className="muted">未知</span>}</td>
          <td data-label="位置 / 路由标注">{hop.geography?.length ? hop.geography.map(geo => <div key={geo.address}>{[geo.country, geo.province, geo.city].filter(Boolean).join(" · ") || "未知"}{Object.entries(geo.router || {}).map(([key, values]) => <small className="muted" key={key}>{key}：{values.join(" · ")}</small>)}</div>) : <span className="muted">未知</span>}</td>
        </tr>
      })}</tbody>
    </table></div>
  </>
}
