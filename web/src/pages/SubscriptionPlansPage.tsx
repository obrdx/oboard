import * as React from 'react'
import './subscription-signal.css'
import { Badge } from '../components/ui/badge'
import { AuthorizationStatusBadge, deriveAccessChangeStatus } from '../components/authorization/AuthorizationStatusBadge'
import { Button } from '../components/ui/button'
import { Dialog } from '../components/ui/dialog'
import { Select } from '../components/ui/select'
import { Input } from '../components/ui/input'
import { Plus, Trash2, RefreshCw, RotateCcw, Ban, Copy, X, Eye, Edit3, SlidersHorizontal, History, GripVertical, Save, Users, Search } from 'lucide-react'
import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent } from '@dnd-kit/core'
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import { FormField, TrafficLimitInput } from '../components/ui/form-field'
import { Switch } from '../components/ui/switch'
import { PlanNodeOrderingPanel, type OrderingPlan } from '../components/node-ordering/PlanNodeOrderingPanel'
import { Skeleton } from '../components/ui/skeleton'
import { PlanNodeNameDialog, type PlanNameNode } from '../components/node-assignment/PlanNodeNameDialog'
import { AssignPlanUsersDialog } from '../components/node-assignment/AssignPlanUsersDialog'
import { formatPlanVersion } from '../lib/plan-version'
import { useRegisterPageRefresh } from '../page-refresh-context'
import { isIndeterminateMutationFailure } from '../mutation-outcome'

type AnyClient = { request<T = any>(path: string, init?: RequestInit): Promise<T> }

type Plan = {
  id: number
  name: string
  description: string
  enabled: boolean
  revision: number
  lock_version: number
  current_revision_id: number
  latest_revision_id: number
  pending_revision_id?: number
  latest_version_created_at?: string
  node_count?: number
  member_count?: number
  active_revision_id?: number
  draft_revision_id?: number
  speed_limit_mbps: number
  traffic_limit_bytes: number
  traffic_reset_mode: string
  traffic_reset_day: number
  created_at?: string
  updated_at?: string
}

type PlanNode = {
  node_type: string
  node_id: number
  display_group?: string
  name?: string
  source_name?: string
  global_name?: string
  display_name_override?: string | null
  exit_region?: string
  entry_server_name?: string
  entry_protocol?: string
  source_type?: 'explicit' | 'rule'
  source_rule_id?: number
}
type Revision = { id: number; revision: number; version_no: number; status: string; change_kind?: string; change_summary?: string; speed_limit_mbps: number; traffic_limit_bytes: number; traffic_reset_mode: string; traffic_reset_day: number; activated_at?: string; created_at: string }
type AccessChange = {
  id: number
  change_type: string
  kind?: string
  completion?: string
  pending_reason?: string
  source_plan_id?: number
  candidate_revision_id?: number
  status: 'preparing' | 'activating' | 'finalizing' | 'finalized' | 'failed' | 'cancelled'
  affected_user_count: number
  activate_at?: string
  error?: string
  created_at: string
  activated_at?: string
  finalized_at?: string
  failed_at?: string
  targets: { server_id: number; prepare_task_id?: number; finalize_task_id?: number; status: string; error?: string }[]
}

type CatalogNode = {
  type: string
  id: number
  key: string
  name: string
  source_name?: string
  effective_global_name?: string
  entry_server_name?: string
  entry_protocol?: string
  exit_region?: string
  status: string
}

type CatalogPage = {
  nodes: CatalogNode[]
  total: number
  page: number
  page_size: number
}

type NodeChangePreview = {
  preview: any
  expected_lock_version: number
  base_revision_id: number
  node_count: number
  ordering_preview?: {
    nodes: any[]
    added_count: number
    pending_count: number
    warnings: any[]
    insertion_details: any[]
  }
}

type OrderingState = {
  base_revision_id: number
  lock_version: number
  policy: Record<string, any>
  nodes?: { key: string; manual_position?: number }[]
}

const changeTypeLabels: Record<string, string> = {
  plan_publish: '套餐发布',
  plan_restore: '版本回滚',
  plan_disable: '套餐停用',
  plan_delete: '套餐删除',
  user_bindings: '用户换绑',
  exceptions: '节点例外',
}
const changeStatusLabels: Record<string, { label: string; variant: 'secondary' | 'success' | 'warning' | 'destructive' | 'outline' }> = {
  preparing: { label: '准备中', variant: 'secondary' },
  activating: { label: '激活中', variant: 'warning' },
  finalizing: { label: '收尾中', variant: 'warning' },
  finalized: { label: '已完成', variant: 'success' },
  failed: { label: '失败', variant: 'destructive' },
  cancelled: { label: '已取消', variant: 'outline' },
}
const changeKindLabels: Record<string, string> = {
  create: '创建',
  settings: '套餐设置',
  nodes: '节点调整',
  ordering: '排序调整',
  presentation: '展示调整',
  mixed: '综合调整',
  restore: '版本恢复',
  clone: '复制',
  legacy_draft_migration: '草稿迁移',
}
const revisionStatusLabels: Record<string, { label: string; variant: 'success' | 'warning' | 'secondary' | 'outline' }> = {
  current: { label: '当前生效', variant: 'success' },
  latest: { label: '最新保存', variant: 'secondary' },
  applying: { label: '正在应用', variant: 'warning' },
  historical: { label: '历史版本', variant: 'outline' },
}

function fmtBytes(v: number) {
  if (!v || v <= 0) return '不限量'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let n = v
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++ }
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[i]}`
}

function fmtDate(v?: string) {
  if (!v) return '—'
  return new Date(v).toLocaleString()
}

function resetModeLabel(mode: string, day: number) {
  switch (mode) {
    case 'month_day': return `每月 ${day || 1} 日`
    case 'anniversary_month': return '循环每月'
    case 'never': return '不重置'
    default: return '自然月'
  }
}

function revisionStatus(r: Revision, plan: Plan) {
  if (r.id === plan.pending_revision_id) return 'applying'
  if (r.id === plan.current_revision_id) return 'current'
  if (r.id === plan.latest_revision_id) return 'latest'
  return 'historical'
}

function nodeKey(n: PlanNode) { return `${n.node_type}:${n.node_id}` }

const PLAN_NODE_SORTABLE_PREFIX = 'plan-node:'

function planNodeSortableId(key: string) { return `${PLAN_NODE_SORTABLE_PREFIX}${key}` }

function planNodeKeyFromSortableId(id: string) {
  return id.startsWith(PLAN_NODE_SORTABLE_PREFIX) ? id.slice(PLAN_NODE_SORTABLE_PREFIX.length) : id
}

function isolateSortableAction(event: React.SyntheticEvent) {
  event.stopPropagation()
}

function sortPlanNodesByOrder(nodes: PlanNode[], orderKeys: string[]) {
  if (orderKeys.length === 0 || nodes.length < 2) return nodes
  const rank = new Map(orderKeys.map((key, index) => [key, index]))
  return nodes.slice().sort((a, b) => {
    const aRank = rank.get(nodeKey(a))
    const bRank = rank.get(nodeKey(b))
    if (aRank !== undefined && bRank !== undefined && aRank !== bRank) return aRank - bRank
    if (aRank !== undefined && bRank === undefined) return -1
    if (aRank === undefined && bRank !== undefined) return 1
    return 0
  })
}

async function loadAssignableNodeCatalog(client: AnyClient): Promise<CatalogNode[]> {
  const firstPage = await client.request<CatalogPage>('/assignable-nodes?page=1&page_size=200')
  const pageSize = firstPage.page_size || 200
  const pageCount = Math.ceil((firstPage.total || 0) / pageSize)
  const remainingPages = pageCount > 1
    ? await Promise.all(Array.from({ length: pageCount - 1 }, (_, index) => client.request<CatalogPage>(`/assignable-nodes?page=${index + 2}&page_size=${pageSize}`)))
    : []
  return [...(firstPage.nodes || []), ...remainingPages.flatMap(page => page.nodes || [])]
}

function SortablePlanNodeRow({ node, children, disabled }: { node: PlanNode; children: React.ReactNode; disabled?: boolean }) {
  const id = planNodeSortableId(nodeKey(node))
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id, disabled })
  return (
    <tr
      ref={setNodeRef}
      className={`table-row-hover plan-node-row${isDragging ? ' is-dragging' : ''}`}
      style={{ transform: CSS.Transform.toString(transform), transition }}
    >
      <td className="plan-node-drag-cell">
        <button
          ref={setActivatorNodeRef}
          type="button"
          className="sortable-handle"
          aria-label={`拖拽调整 ${node.name || id} 的顺序`}
          title={disabled ? '请先保存节点变更再调整顺序' : '拖拽调整订阅顺序'}
          disabled={disabled}
          {...attributes}
          {...listeners}
        >
          <GripVertical size={15} />
        </button>
      </td>
      {children}
    </tr>
  )
}

function regionFlagEmoji(code?: string) {
  const value = String(code || '').toUpperCase()
  if (!/^[A-Z]{2}$/.test(value)) return '🌐'
  const offset = 127397
  return String.fromCodePoint(...value.split('').map(char => char.charCodeAt(0) + offset))
}

function PlanDetailShell({ inline, open, onClose, title, status, children }: { inline?: boolean; open: boolean; onClose: () => void; title: string; status?: React.ReactNode; children: React.ReactNode }) {
  if (inline) return open ? <section className="plan-detail-inline" aria-label={title}>{children}</section> : null
  return <Dialog isOpen={open} onClose={onClose} title={<span className="signal-plan-title">{title}{status}</span>} placement="right" drawerSize="wide" className="signal-plan-detail">{children}</Dialog>
}

function PlanNodeSearchBar({ query, busy, placeholder, onQueryChange, onSearch }: { query: string; busy: boolean; placeholder: string; onQueryChange: (value: string) => void; onSearch: () => void }) {
  return (
    <div className="plan-form-dialog-toolbar">
      <label className="plan-node-search">
        <Search size={16} aria-hidden="true" />
        <input value={query} onChange={e => onQueryChange(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); onSearch() } }} placeholder={placeholder} aria-label="搜索节点" />
      </label>
      <Button variant="outline" busy={busy} onClick={onSearch}>搜索</Button>
    </div>
  )
}

function PlanNodePickList({ nodes, selected, busy, emptyText, onToggle }: { nodes: CatalogNode[]; selected: PlanNode[]; busy: boolean; emptyText: string; onToggle: (node: CatalogNode) => void }) {
  const selectedKeys = new Set(selected.map(nodeKey))
  return (
    <div className="plan-form-dialog-list">
      {nodes.map(n => {
        const checked = selectedKeys.has(n.key)
        return (
          <label key={n.key} className={`plan-node-option${checked ? ' is-checked' : ''}`}>
            <input type="checkbox" checked={checked} onChange={() => onToggle(n)} />
            <span className="plan-node-option-name">{n.name}</span>
            <span className="plan-node-option-meta">{[n.entry_protocol, n.exit_region].filter(Boolean).join(' · ')}</span>
          </label>
        )
      })}
      {nodes.length === 0 && !busy && <p className="plan-node-empty">{emptyText}</p>}
    </div>
  )
}

export function SubscriptionPlansPage({ data, client, load, notify, embedded = false, selectedPlanID = 0 }: { data: any; client: AnyClient; load: () => Promise<void>; notify?: (message: string, tone?: any) => void; embedded?: boolean; selectedPlanID?: number }) {
  const [plans, setPlans] = React.useState<Plan[]>(data.subscription_plans || [])
  const [selectedID, setSelectedID] = React.useState<number>(0)
  const [detail, setDetail] = React.useState<any>(null)
  const [detailLoading, setDetailLoading] = React.useState(false)
  const [detailOpen, setDetailOpen] = React.useState(false)
  const [detailError, setDetailError] = React.useState('')
  const [retryingChangeID, setRetryingChangeID] = React.useState<number | null>(null)
  const [orderingOpen, setOrderingOpen] = React.useState(false)
  const [orderingDirty, setOrderingDirty] = React.useState(false)
  const [orderingBusy, setOrderingBusy] = React.useState(false)
  const [discardDetailOpen, setDiscardDetailOpen] = React.useState(false)
  const [discardOrderingOpen, setDiscardOrderingOpen] = React.useState(false)
  const closeOrdering = () => {
    if (orderingBusy) return
    if (orderingDirty) { setDiscardOrderingOpen(true); return }
    setOrderingOpen(false)
  }
  const [createBusy, setCreateBusy] = React.useState(false)
  const [historyOpen, setHistoryOpen] = React.useState(false)
  const [createOpen, setCreateOpen] = React.useState(false)
  const [deleteOpen, setDeleteOpen] = React.useState(false)
  const [deleteBusy, setDeleteBusy] = React.useState(false)
  const [createDraft, setCreateDraft] = React.useState({ name: '', description: '', enabled: true, speed_limit_mbps: 0, traffic_limit_bytes: 0, traffic_reset_mode: 'anniversary_month', traffic_reset_day: 1 })
  const [createNodes, setCreateNodes] = React.useState<PlanNode[]>([])
  const [editOpen, setEditOpen] = React.useState(false)
  const [editDraft, setEditDraft] = React.useState({ name: '', description: '', enabled: true, speed_limit_mbps: 0, traffic_limit_bytes: 0, traffic_reset_mode: 'monthly', traffic_reset_day: 1 })
  const [pickerQuery, setPickerQuery] = React.useState('')
  const [pickerResults, setPickerResults] = React.useState<CatalogNode[]>([])
  const [pickerBusy, setPickerBusy] = React.useState(false)
  const [workingSettings, setWorkingSettings] = React.useState<Plan | null>(null)
  const [workingNodes, setWorkingNodes] = React.useState<PlanNode[]>([])
  const [nodeNames, setNodeNames] = React.useState<Record<string, string>>({})
  const [nodeApplyBusy, setNodeApplyBusy] = React.useState(false)
  const [orderBusy, setOrderBusy] = React.useState(false)
  const [autoRuleCount, setAutoRuleCount] = React.useState<number | null>(null)
  const [convertRulesOpen, setConvertRulesOpen] = React.useState(false)
  const [convertRulesBusy, setConvertRulesBusy] = React.useState(false)
  const [saveBusy, setSaveBusy] = React.useState(false)
  const planMutationQueueRef = React.useRef(Promise.resolve())
  const plansReadRef = React.useRef(0)
  const nodeSaveGenerationRef = React.useRef(new Map<number, number>())
  const planVersionsRef = React.useRef(new Map<number, Plan>())
  const blockedNodeSavesRef = React.useRef(new Set<number>())
  const detailReadRef = React.useRef(0)
  const pickerReadRef = React.useRef(0)
  const editSessionRef = React.useRef(0)
  const editDraftRef = React.useRef(editDraft)
  editDraftRef.current = editDraft
  const settingsSaveRef = React.useRef(false)
  const workingNodesRef = React.useRef(workingNodes)
  const selectedIDRef = React.useRef(selectedID)
  const detailOpenRef = React.useRef(detailOpen)
  workingNodesRef.current = workingNodes
  selectedIDRef.current = selectedID
  detailOpenRef.current = detailOpen

  const [nodeSaveStatus, setNodeSaveStatus] = React.useState<'idle'|'saving'|'saved'|'error'>('idle')
  const [changes, setChanges] = React.useState<AccessChange[]>([])
  const [message, setMessage] = React.useState('')
  const [viewRevision, setViewRevision] = React.useState<any>(null)
  const [viewBusy, setViewBusy] = React.useState(false)
  const [nameNode, setNameNode] = React.useState<PlanNameNode | null>(null)
  const [nameBusy, setNameBusy] = React.useState(false)
  const [nameError, setNameError] = React.useState('')
  const [assignOpen, setAssignOpen] = React.useState(false)
  const [users, setUsers] = React.useState<any[] | null>(null)
  const [userLoadBusy, setUserLoadBusy] = React.useState(false)

  const ensureUsers = async () => {
    if (users) return users
    try {
      const res = await client.request<{ users: any[] }>('/users')
      setUsers(res.users || [])
      return res.users || []
    } catch (reason: any) {
      setMessage('用户列表加载失败：' + (reason?.message || String(reason)))
      return null
    }
  }

  const openUserAssignment = async () => {
    setUserLoadBusy(true)
    setMessage('')
    const loadedUsers = await ensureUsers()
    setUserLoadBusy(false)
    if (loadedUsers) setAssignOpen(true)
  }

  const refreshPlans = async () => {
    const read = ++plansReadRef.current
    const res = await client.request<{ subscription_plans: Plan[] }>('/subscription-plans')
    if (read === plansReadRef.current) setPlans(res.subscription_plans || [])
  }

  const loadDetail = React.useCallback(async (id: number) => {
    if (selectedIDRef.current !== id || !detailOpenRef.current) return
    const read = ++detailReadRef.current
    const generation = nodeSaveGenerationRef.current.get(id)
    const isCurrent = () => read === detailReadRef.current && selectedIDRef.current === id && detailOpenRef.current && generation === nodeSaveGenerationRef.current.get(id)
    setDetailError('')
    setDetailLoading(true)
    try {
      const [res, ordering, membership] = await Promise.all([
        client.request<any>(`/subscription-plans/${id}`),
        client.request<OrderingState>(`/subscription-plans/${id}/ordering`).catch(() => null),
        client.request<{ rules?: unknown[] }>(`/subscription-plans/${id}/membership-rules`).catch(() => null),
      ])
      if (!isCurrent()) return
      const knownVersion = planVersionsRef.current.get(id)?.lock_version || 0
      if ((res.subscription_plan?.lock_version || 0) < knownVersion) return
      const names: Record<string, string> = {}
      // Prefer enriched nodes from new API to avoid full catalog download
      const enriched = res.enriched_latest_nodes || res.enriched_nodes || []
      const enrichedByKey = new Map<string, any>()
      for (const n of enriched) {
        const key = n.key || `${n.node_type}:${n.node_id}`
        enrichedByKey.set(key, n)
        names[key] = n.effective_global_name || n.name || key
      }
      // Fallback: if no enriched, use latest_nodes directly
      const sourceNodes = enriched.length > 0 ? enriched : (res.latest_nodes || [])
      setNodeNames(names)
      planVersionsRef.current.set(id, res.subscription_plan)
      setDetail(res)
      setAutoRuleCount(membership?.rules?.length ?? null)
      setWorkingSettings(res.subscription_plan)
      const nextNodes = (sourceNodes || []).flatMap((n: any) => {
        const key = n.key || `${n.node_type}:${n.node_id}`
        if (!n.node_type || !n.node_id) return []
        const globalName = n.effective_global_name || n.name || n.global_name || key
        return [{
          node_type: n.node_type,
          node_id: n.node_id,
          display_group: n.display_group || '',
          display_name_override: n.display_name_override ?? null,
          name: n.display_name_override || globalName,
          global_name: globalName,
          source_name: n.source_name || globalName,
          exit_region: n.exit_region,
          entry_server_name: n.entry_server_name,
          entry_protocol: n.entry_protocol,
          source_type: n.source_type || 'explicit',
          source_rule_id: n.source_rule_id,
          runtime_state: n.runtime_state || 'ready',
        }]
      })
      const orderKeys = (ordering?.nodes || []).map((node: any) => String(node.key || ''))
      if (!blockedNodeSavesRef.current.has(id)) setWorkingNodes(sortPlanNodesByOrder(nextNodes, orderKeys))
    } catch (e: any) {
      if (isCurrent()) setDetailError(e?.message || String(e))
    } finally {
      if (read === detailReadRef.current) setDetailLoading(false)
    }
  }, [client])

  const loadChanges = React.useCallback(async () => {
    try {
      const res = await client.request<{ access_changes: AccessChange[] }>('/access-changes?limit=50')
      setChanges(res.access_changes || [])
    } catch { /* 访问变更列表失败时静默，页面主体不受影响 */ }
  }, [client])

  React.useEffect(() => {
    void refreshPlans()
  }, [data.subscription_plans])
  React.useEffect(() => {
    void loadChanges()
  }, [])
  useRegisterPageRefresh(async () => {
    await Promise.all([
      refreshPlans(),
      loadChanges(),
      users
        ? client.request<{ users: any[] }>('/users').then(res => { setUsers(res.users || []) }).catch(() => undefined)
        : Promise.resolve(),
    ])
    if (selectedIDRef.current && detailOpenRef.current) await loadDetail(selectedIDRef.current)
  })
  React.useEffect(() => {
    if (selectedID && detailOpen) void loadDetail(selectedID)
  }, [selectedID, detailOpen, loadDetail])

  React.useEffect(() => {
    if (!embedded || selectedPlanID <= 0 || selectedPlanID === selectedID) return
    selectedIDRef.current = selectedPlanID
    detailOpenRef.current = true
    blockedNodeSavesRef.current.delete(selectedPlanID)
    setNodeSaveStatus('idle')
    setSelectedID(selectedPlanID)
    setDetail(null)
    setAutoRuleCount(null)
    setMessage('')
    setDetailOpen(true)
  }, [embedded, selectedPlanID, selectedID])

  React.useEffect(() => {
    const currentPlan = detail?.subscription_plan as Plan | undefined
    if (!detailOpen || !selectedID || !currentPlan || currentPlan.current_revision_id === currentPlan.latest_revision_id || nodeSaveStatus === 'saving' || nodeSaveStatus === 'error') return
    let disposed = false
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      if (typeof document !== 'undefined' && document.hidden) {
        if (!disposed) timer = setTimeout(poll, 3000)
        return
      }
      const generation = nodeSaveGenerationRef.current.get(selectedID)
      try {
        const [fresh, recent] = await Promise.all([
          client.request<any>(`/subscription-plans/${selectedID}`),
          client.request<{ access_changes: AccessChange[] }>('/access-changes?limit=50'),
        ])
        if (disposed || generation !== nodeSaveGenerationRef.current.get(selectedID)) return
        const updated = fresh.subscription_plan as Plan
        planVersionsRef.current.set(selectedID, updated)
        setDetail(fresh)
        setPlans(items => items.map(item => item.id === selectedID ? { ...item, ...updated } : item))
        setChanges(recent.access_changes || [])
        if (fresh.reconcile_state?.status === 'failed') {
          setMessage('后台同步失败：' + (fresh.reconcile_state.blocked_reason || '请查看变更记录'))
          return
        }
        if (updated.current_revision_id !== updated.latest_revision_id) timer = setTimeout(poll, 2000)
      } catch {
        if (!disposed) timer = setTimeout(poll, 5000)
      }
    }
    timer = setTimeout(poll, 1500)
    return () => { disposed = true; clearTimeout(timer) }
  }, [client, selectedID, detailOpen, nodeSaveStatus, detail?.subscription_plan?.current_revision_id, detail?.subscription_plan?.latest_revision_id])

  const selectPlan = (id: number) => {
    selectedIDRef.current = id
    detailOpenRef.current = true
    blockedNodeSavesRef.current.delete(id)
    setNodeSaveStatus('idle')
    setSelectedID(id)
    setDetail(null)
    setAutoRuleCount(null)
    setMessage('')
    setDetailOpen(true)
  }

  const closeDetail = () => {
    selectedIDRef.current = 0
    detailOpenRef.current = false
    detailReadRef.current++
    editSessionRef.current++
    setEditOpen(false)
    setDetailOpen(false)
    setOrderingOpen(false)
    setOrderingDirty(false)
    setNodeSaveStatus('idle')
    setSelectedID(0)
    setDetail(null)
    setAutoRuleCount(null)
    setConvertRulesOpen(false)
    setMessage('')
  }

  const openCreate = () => {
    setPickerPlanMode('create')
    setCreateDraft({ name: '', description: '', enabled: true, speed_limit_mbps: 0, traffic_limit_bytes: 0, traffic_reset_mode: 'anniversary_month', traffic_reset_day: 1 })
    setCreateNodes([])
    setPickerQuery('')
    setPickerResults([])
    setCreateOpen(true)
    void runPickerSearch('')
  }

  const openEdit = () => {
    if (!plan) return
    editSessionRef.current++
    setEditDraft({
      name: plan.name || '',
      description: plan.description || '',
      enabled: plan.enabled ?? true,
      speed_limit_mbps: plan.speed_limit_mbps || 0,
      traffic_limit_bytes: plan.traffic_limit_bytes || 0,
      traffic_reset_mode: plan.traffic_reset_mode || 'monthly',
      traffic_reset_day: plan.traffic_reset_day || 1,
    })
    setEditOpen(true)
  }

  const runPickerSearch = async (query: string) => {
    const read = ++pickerReadRef.current
    setPickerBusy(true)
    try {
      const params = new URLSearchParams({ page: '1', page_size: '200' })
      if (query) params.set('query', query)
      const res = await client.request<{ nodes: CatalogNode[] }>('/assignable-nodes?' + params.toString())
      if (read === pickerReadRef.current) setPickerResults(res.nodes || [])
    } catch (e: any) {
      if (read === pickerReadRef.current) setMessage('节点搜索失败：' + (e?.message || String(e)))
    } finally {
      if (read === pickerReadRef.current) setPickerBusy(false)
    }
  }

  const togglePickerNode = (n: CatalogNode) => {
    if (pickerPlanMode === 'create') {
      setCreateNodes(list => {
        const exists = list.some(x => x.node_type === n.type && x.node_id === n.id)
        return exists ? list.filter(x => !(x.node_type === n.type && x.node_id === n.id)) : [...list, { node_type: n.type, node_id: n.id, name: n.name, global_name: n.effective_global_name || n.name, source_name: n.source_name || n.name, exit_region: n.exit_region, entry_server_name: n.entry_server_name }]
      })
      return
    }
    const currentPlan = detail?.subscription_plan as Plan | undefined
    if (!currentPlan) {
      setWorkingNodes(list => {
        const exists = list.some(x => x.node_type === n.type && x.node_id === n.id)
        return exists ? list.filter(x => !(x.node_type === n.type && x.node_id === n.id)) : [...list, { node_type: n.type, node_id: n.id, display_group: '', name: n.name, global_name: n.effective_global_name || n.name, source_name: n.source_name || n.name, exit_region: n.exit_region, entry_server_name: n.entry_server_name }]
      })
      return
    }
    const list = workingNodesRef.current
    const exists = list.some(x => x.node_type === n.type && x.node_id === n.id)
    const nextNodes: PlanNode[] = exists
      ? list.filter(x => !(x.node_type === n.type && x.node_id === n.id))
      : [...list, { node_type: n.type, node_id: n.id, display_group: '', name: n.name, global_name: n.effective_global_name || n.name, source_name: n.source_name || n.name, exit_region: n.exit_region, entry_server_name: n.entry_server_name }]
    workingNodesRef.current = nextNodes
    setWorkingNodes(nextNodes)
    void enqueueNodeListSave(nextNodes)
  }

  const enqueueNodeListSave = (nextNodes: PlanNode[]) => {
    const planID = selectedID
    const generation = (nodeSaveGenerationRef.current.get(planID) || 0) + 1
    nodeSaveGenerationRef.current.set(planID, generation)
    const isLatest = () => nodeSaveGenerationRef.current.get(planID) === generation
    const isVisible = () => selectedIDRef.current === planID && isLatest()
    setNodeSaveStatus('saving')
    const task = async () => {
      if (!isLatest()) return
      if (blockedNodeSavesRef.current.has(planID)) {
        if (isVisible()) setNodeSaveStatus('error')
        return
      }
      try {
        let savedPlan = planVersionsRef.current.get(planID)
        if (!savedPlan) {
          savedPlan = (await client.request<any>(`/subscription-plans/${planID}`)).subscription_plan as Plan
        }
        const save = (base: Plan) => client.request<any>(`/subscription-plans/${planID}/nodes/apply`, {
          method: 'POST',
          body: JSON.stringify({
            op: 'replace',
            nodes: nextNodes.map(x => ({ node_type: x.node_type, node_id: x.node_id, display_group: x.display_group || '' })),
            base_revision_id: base.latest_revision_id,
            expected_lock_version: base.lock_version,
            change_summary: '调整套餐节点集合',
          }),
        })
        const result = await save(savedPlan)
        const updated = result.subscription_plan || { ...savedPlan,
          lock_version: result.lock_version || savedPlan.lock_version,
          latest_revision_id: result.latest_revision_id || savedPlan.latest_revision_id }
        planVersionsRef.current.set(planID, updated)
        setPlans(items => items.map(item => item.id === planID ? { ...item, ...updated, node_count: nextNodes.length } : item))
        if (isVisible()) {
          setDetail((current: any) => current?.subscription_plan?.id === planID ? {
            ...current, subscription_plan: updated, latest_nodes: nextNodes,
            revisions: result.revision ? [result.revision, ...(current.revisions || []).filter((r: Revision) => r.id !== result.revision.id)] : current.revisions,
          } : current)
          setNodeSaveStatus('saved')
        }
      } catch (error: any) {
        blockedNodeSavesRef.current.add(planID)
        const reason = error?.message || String(error)
        const conflict = error?.status === 409 || reason.includes('409') || reason.includes('conflict')
        const message = conflict
          ? '套餐已被其他人修改。你的节点选择已保留；重新打开套餐查看最新内容后再修改。'
          : isIndeterminateMutationFailure(error)
          ? '提交结果未知，后续节点保存已暂停。请重新打开套餐核对结果，不要重复提交。'
          : `节点保存失败：${reason}。你的选择已保留，请重新打开套餐后再修改。`
        if (selectedIDRef.current === planID && detailOpenRef.current) {
          setNodeSaveStatus('error')
          setMessage(message)
        } else {
          notify?.(message, 'error')
        }
      }
    }
    planMutationQueueRef.current = planMutationQueueRef.current.then(task)
    return planMutationQueueRef.current
  }

  const createPlan = async () => {
    if (!createDraft.name.trim()) { setMessage('请输入套餐名称'); return }
    if (createBusy) return
    setCreateBusy(true)
    setMessage('')
    try {
      await client.request('/subscription-plans', { method: 'POST', body: JSON.stringify({ ...createDraft, nodes: createNodes.map(n => ({ node_type: n.node_type, node_id: n.node_id })) }) })
      setCreateOpen(false)
      await refreshPlans()
      await load()
      notify?.('套餐已创建', 'success')
    } catch (e: any) {
      setMessage('创建失败：' + (e?.message || String(e)))
    } finally {
      setCreateBusy(false)
    }
  }

  const saveSettings = async () => {
    if (!detail || !editDraft || settingsSaveRef.current) return
    const planID = selectedID
    const session = editSessionRef.current
    const snapshot = editDraft
    settingsSaveRef.current = true
    setSaveBusy(true)
    setMessage('')
    try {
      await client.request(`/subscription-plans/${selectedID}`, {
        method: 'PATCH',
        body: JSON.stringify({
          expected_revision: detail.subscription_plan.lock_version || detail.subscription_plan.revision,
          name: editDraft.name,
          description: editDraft.description,
          enabled: editDraft.enabled,
          speed_limit_mbps: editDraft.speed_limit_mbps,
          traffic_limit_bytes: editDraft.traffic_limit_bytes,
          traffic_reset_mode: editDraft.traffic_reset_mode,
          traffic_reset_day: editDraft.traffic_reset_day,
        }),
      })
      if (selectedIDRef.current === planID && editSessionRef.current === session) {
        if (JSON.stringify(editDraftRef.current) === JSON.stringify(snapshot)) setEditOpen(false)
        else setMessage('已保存提交的内容；当前还有未保存的修改。')
        void loadDetail(planID)
      }
      void refreshPlans().catch(() => undefined)
    } catch (e: any) {
      const err = e?.message || String(e)
      if (selectedIDRef.current === planID && editSessionRef.current === session) setMessage(err.includes('conflict') || err.includes('409') ? '套餐已被其他人修改，你的输入已保留。请关闭编辑并查看最新内容后再保存。' : isIndeterminateMutationFailure(e) ? '提交结果未知，你的输入已保留。请核对套餐信息后再操作。' : '保存失败：' + err)
    } finally {
      settingsSaveRef.current = false
      setSaveBusy(false)
    }
  }

  const applyNodeChange = async () => {
    if (!detail || !plan) return
    setNodeApplyBusy(true)
    setMessage('')
    try {
      await enqueueNodeListSave(workingNodesRef.current)
    } finally {
      setNodeApplyBusy(false)
    }
  }

  const latestNodesByKey = new Map<string, any>((detail?.latest_nodes || []).map((node: any) => [`${node.node_type}:${node.node_id}`, node]))
  const membershipChanged = workingNodes.length !== latestNodesByKey.size || workingNodes.some(node => {
    const latest = latestNodesByKey.get(nodeKey(node))
    return !latest || (node.display_group || '') !== (latest.display_group || '')
  })

  const orderSensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 8 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  )

  const [excludingRuleKey, setExcludingRuleKey] = React.useState('')

  const saveDraggedOrder = async (event: DragEndEvent) => {
    const { active, over } = event
    if (!over || active.id === over.id || orderBusy) return
    const targetPlanID = selectedID
    const oldIndex = workingNodes.findIndex(node => nodeKey(node) === planNodeKeyFromSortableId(String(active.id)))
    const newIndex = workingNodes.findIndex(node => nodeKey(node) === planNodeKeyFromSortableId(String(over.id)))
    if (oldIndex < 0 || newIndex < 0) return
    const previous = workingNodes
    const next = arrayMove(workingNodes, oldIndex, newIndex)
    setWorkingNodes(next)
    setOrderBusy(true)
    setMessage('')
    try {
      const ordering = await client.request<OrderingState>(`/subscription-plans/${targetPlanID}/ordering`)
      if (selectedIDRef.current !== targetPlanID) return
      const currentMode = ordering.policy.mode === 'entry' ? 'entry' : 'exit_region'
      const previousManualLength = (ordering.nodes || []).reduce((length, node) => Math.max(length, (node.manual_position ?? -1) + 1), 0)
      const manualLength = Math.max(oldIndex + 1, newIndex + 1, previousManualLength)
      await client.request(`/subscription-plans/${targetPlanID}/ordering/versions`, {
        method: 'POST',
        body: JSON.stringify({
          base_revision_id: ordering.base_revision_id,
          expected_lock_version: ordering.lock_version,
          policy: { ...ordering.policy, version: 2, mode: 'manual', manual_seed: ordering.policy.manual_seed || currentMode },
          manual_node_order: next.slice(0, manualLength).map(nodeKey),
        }),
      })
      notify?.('节点顺序已保存', 'success')
      if (selectedIDRef.current === targetPlanID) await loadDetail(targetPlanID)
      await refreshPlans()
    } catch (reason: any) {
      if (selectedIDRef.current === targetPlanID) {
        setWorkingNodes(previous)
        const error = reason?.message || String(reason)
        setMessage(error.includes('409') || error.includes('conflict') ? '排序保存失败：方案已发生变化，请重新加载后重试' : `排序保存失败：${error}`)
      }
    } finally {
      setOrderBusy(false)
    }
  }

  const excludeRuleNode = async (node: PlanNode) => {
    if (!plan || excludingRuleKey || orderBusy) return
    const key = nodeKey(node)
    setExcludingRuleKey(key)
    setMessage('')
    try {
      const policy = await client.request<any>(`/subscription-plans/${plan.id}/membership-rules`)
      const exclusions = [...(policy.exclusions || []).filter((item: any) => `${item.node_type}:${item.node_id}` !== key), { node_type: node.node_type, node_id: node.node_id }]
      await client.request(`/subscription-plans/${plan.id}/membership-rules/versions`, {
        method: 'POST',
        body: JSON.stringify({ base_revision_id: plan.latest_revision_id, expected_lock_version: plan.lock_version, rules: policy.rules || [], exclusions, change_summary: `排除规则节点 ${key}` }),
      })
      setMessage('已保存持续排除，节点变更正在按授权流程应用。')
      await loadDetail(plan.id)
      await refreshPlans()
    } catch (reason: any) {
      const text = reason?.message || String(reason)
      setMessage(text.includes('409') ? '保存失败：方案已发生变化，请重新加载后重试' : `保存失败：${text}`)
    } finally {
      setExcludingRuleKey('')
    }
  }

  const convertAutoRules = async () => {
    if (!plan || convertRulesBusy || nodeSaveStatus === 'saving' || nodeSaveStatus === 'error' || orderBusy) return
    const planID = plan.id
    let nodesPinned = false
    setConvertRulesBusy(true)
    setMessage('')
    try {
      await planMutationQueueRef.current
      const policy = await client.request<any>(`/subscription-plans/${planID}/membership-rules`)
      if ((policy.rules || []).length === 0) {
        setAutoRuleCount(0)
        setConvertRulesOpen(false)
        return
      }
      const ruleNodes = workingNodesRef.current.filter(node => node.source_type === 'rule')
      if (ruleNodes.length > 0) {
        await client.request(`/subscription-plans/${planID}/nodes/apply`, {
          method: 'POST',
          body: JSON.stringify({
            op: 'add',
            nodes: ruleNodes.map(node => ({ node_type: node.node_type, node_id: node.node_id, display_group: node.display_group || '' })),
            base_revision_id: policy.base_revision_id,
            expected_lock_version: policy.lock_version,
            change_summary: '保留自动加入的节点',
          }),
        })
        nodesPinned = true
      }
      const current = nodesPinned ? await client.request<any>(`/subscription-plans/${planID}/membership-rules`) : policy
      await client.request(`/subscription-plans/${planID}/membership-rules/versions`, {
        method: 'POST',
        body: JSON.stringify({
          base_revision_id: current.base_revision_id,
          expected_lock_version: current.lock_version,
          rules: [],
          exclusions: [],
          change_summary: '停用自动节点规则',
        }),
      })
      setAutoRuleCount(0)
      setConvertRulesOpen(false)
      notify?.('已保留当前节点并停用自动加入', 'success')
      await loadDetail(planID)
      await refreshPlans()
    } catch (reason: any) {
      setConvertRulesOpen(false)
      setMessage(`${nodesPinned ? '当前节点已保留，但自动加入尚未停用；请重试。' : '停用自动加入失败。'}${reason?.message ? ` ${reason.message}` : ''}`)
      await loadDetail(planID)
    } finally {
      setConvertRulesBusy(false)
    }
  }

  const editPlanNodeName = (node: PlanNode) => {
    setNameError('')
    setNameNode({
      key: nodeKey(node),
      effective_name: node.name || nodeKey(node),
      global_name: node.global_name || node.name || nodeKey(node),
      source_name: node.source_name || node.global_name || node.name || nodeKey(node),
      display_name_override: node.display_name_override,
    })
  }

  const savePlanNodeName = async (displayNameOverride: string | null, targetNode: PlanNameNode | null = nameNode) => {
    if (!detail || !targetNode) return
    setNameBusy(true)
    setNameError('')
    try {
      const result = await client.request<{ no_change?: boolean }>(`/subscription-plans/${selectedID}/node-presentation/versions`, {
        method: 'POST',
        body: JSON.stringify({
          base_revision_id: detail.subscription_plan.latest_revision_id,
          expected_lock_version: detail.subscription_plan.lock_version,
          nodes: [{ node_key: targetNode.key, display_name_override: displayNameOverride }],
          change_summary: displayNameOverride == null ? '恢复节点继承全局名称' : '修改方案内节点名称',
        }),
      })
      notify?.(result.no_change ? '节点名称没有变化' : displayNameOverride == null ? '已恢复继承全局名称' : '方案内节点名称已保存', result.no_change ? 'warning' : 'success')
      setNameNode(null)
      await loadDetail(selectedID)
      await refreshPlans()
    } catch (reason: any) {
      const error = reason?.message || String(reason)
      setNameError(error.includes('409') || error.includes('conflict') ? '方案已被其他操作更新，请重新加载后再试。' : error)
    } finally {
      setNameBusy(false)
    }
  }

  const disablePlan = async () => {
    if (!detail) return
    setMessage('')
    try {
      const res = await client.request<any>(`/subscription-plans/${selectedID}/disable`, {
        method: 'POST',
        body: JSON.stringify({ expected_revision: detail.subscription_plan.lock_version || detail.subscription_plan.revision }),
      })
      if (res.access_change_id) {
        await loadChanges()
        notify?.(`停用已开始（变更 #${res.access_change_id}）`, 'success')
      } else {
        notify?.('套餐已停用', 'success')
      }
      await loadDetail(selectedID)
      await refreshPlans()
      await load()
    } catch (e: any) {
      setMessage('停用失败：' + (e?.message || String(e)))
    }
  }

  const deletePlan = async () => {
    if (!selectedID) return
    setDeleteBusy(true)
    setMessage('')
    try {
      const res = await client.request<{ deleted?: boolean; access_change_id?: number; unbound_user_count?: number }>(`/subscription-plans/${selectedID}`, { method: 'DELETE' })
      setDeleteOpen(false)
      if (res.access_change_id) {
        await loadChanges()
        notify?.(`已开始删除，正在为 ${res.unbound_user_count || 0} 个用户移除套餐（变更 #${res.access_change_id}）`, 'success')
      } else {
        notify?.('套餐已删除', 'success')
      }
      closeDetail()
      await refreshPlans()
      await load()
    } catch (e: any) {
      setMessage('删除失败：' + (e?.message || String(e)))
    } finally {
      setDeleteBusy(false)
    }
  }

  const clonePlan = async () => {
    setMessage('')
    try {
      await client.request(`/subscription-plans/${selectedID}/clone`, { method: 'POST', body: '{}' })
      await refreshPlans()
      await load()
      notify?.('已创建副本', 'success')
    } catch (e: any) {
      setMessage('复制失败：' + (e?.message || String(e)))
    }
  }

  const restoreRevision = async (revisionID: number) => {
    if (!detail) return
    setMessage('')
    try {
      const res = await client.request<{ access_change_id?: number; revision?: Revision }>(`/subscription-plans/${selectedID}/revisions/${revisionID}/restore`, {
        method: 'POST',
        body: JSON.stringify({ expected_lock_version: detail.subscription_plan.lock_version || detail.subscription_plan.revision, change_summary: '基于历史版本恢复' }),
      })
      if (res.access_change_id) {
        await loadChanges()
        notify?.(`已创建恢复版本，正在应用变更 #${res.access_change_id}`, 'success')
      } else {
        notify?.(`已创建版本 ${formatPlanVersion(res.revision?.created_at)}`, 'success')
      }
      await loadDetail(selectedID)
      await refreshPlans()
    } catch (e: any) {
      const err = e?.message || String(e)
      setMessage(err.includes('conflict') || err.includes('409') ? '回滚失败：套餐已发生变化（冲突），请重新加载后重试' : '回滚失败：' + err)
    }
  }

  const openRevision = async (revisionID: number) => {
    setViewBusy(true)
    setMessage('')
    try {
      const res = await client.request<any>(`/subscription-plans/${selectedID}/revisions/${revisionID}`)
      setViewRevision(res)
    } catch (e: any) {
      setMessage('查看失败：' + (e?.message || String(e)))
    } finally {
      setViewBusy(false)
    }
  }

  const retryChange = async (id: number) => {
    if (retryingChangeID !== null) return
    setRetryingChangeID(id)
    setMessage('')
    try {
      await client.request(`/access-changes/${id}/retry`, { method: 'POST', body: '{}' })
      notify?.(`变更 #${id} 已重试`, 'success')
    } catch (e: any) {
      const error = e?.message || String(e)
      setMessage(error.includes('only failed access changes can be retried')
        ? '变更状态已更新，当前不能重试。已刷新详情，请查看最新同步状态。'
        : '重试失败：' + error)
    } finally {
      await Promise.all([loadChanges(), loadDetail(selectedID), refreshPlans()])
      setRetryingChangeID(null)
    }
  }

  const cancelChange = async (id: number) => {
    try {
      const failed = changes.some(change => change.id === id && change.status === 'failed')
      await client.request(`/access-changes/${id}/cancel`, { method: 'POST', body: '{}' })
      await loadChanges()
      await loadDetail(selectedID)
      await refreshPlans()
      notify?.(failed ? `已放弃失败变更 #${id}，现在可以重新保存节点` : `变更 #${id} 已取消`, 'success')
    } catch (e: any) {
      setMessage('取消失败：' + (e?.message || String(e)))
    }
  }

  const plan = detail?.subscription_plan as Plan | undefined
  const latestRevision = (detail?.revisions || []).find((revision: Revision) => revision.id === plan?.latest_revision_id) as Revision | undefined
  const latestVersionCreatedAt = latestRevision?.created_at
  const planChanges = changes.filter(c => c.source_plan_id === selectedID)
  const hasPendingRevision = Boolean(plan?.pending_revision_id)
  const failedPendingChange = hasPendingRevision ? planChanges.find(change => change.status === 'failed' && !change.activated_at && change.candidate_revision_id === plan?.pending_revision_id) : undefined
  const applying = hasPendingRevision && !failedPendingChange
  const orderingPlan: OrderingPlan | null = plan ? {
    id: plan.id,
    name: plan.name,
    lock_version: plan.lock_version,
    current_revision_id: plan.current_revision_id,
    latest_revision_id: plan.latest_revision_id,
    pending_revision_id: plan.pending_revision_id,
    pending_change_failed: Boolean(failedPendingChange),
  } : null
  const [pickerPlanMode, setPickerPlanMode] = React.useState<'create' | 'nodes'>('create')
  const [pickerOpen, setPickerOpen] = React.useState(false)
  const latestNodeKeys = new Set<string>((detail?.latest_nodes || []).map((node: any) => `${node.node_type}:${node.node_id}`))
  const pendingAddedNodes = workingNodes.filter(node => !latestNodeKeys.has(nodeKey(node)))
  const pendingRegionCounts = pendingAddedNodes.reduce<Record<string, number>>((counts, node) => {
    const region = node.exit_region || '未知'
    counts[region] = (counts[region] || 0) + 1
    return counts
  }, {})
  const pendingFailureForPlan = (item: Plan) => item.pending_revision_id
    ? changes.find(change => change.source_plan_id === item.id && change.candidate_revision_id === item.pending_revision_id && change.status === 'failed' && !change.activated_at)
    : undefined

  return (
    <div className={`signal-plans ${embedded ? 'subscription-plans-embedded' : 'panel subscription-plans-panel'}`}>
      <div className="panel-body">

        {!embedded && <div className="section-toolbar">
          <span className="muted">{plans.length} 个套餐</span>
          <Button onClick={openCreate}><Plus size={14} /> 新建套餐</Button>
        </div>}

        {!embedded && <div className="signal-plan-list">
          <table aria-label="套餐列表">
            <thead><tr><th>套餐</th><th>状态</th><th>最新保存版本</th><th>节点 / 用户</th><th>速度 / 流量额度</th><th>操作</th></tr></thead>
            <tbody>{plans.map(p => <tr key={p.id}>
              <td data-label="套餐"><strong>{p.name}</strong>{p.description && <small>{p.description}</small>}</td>
              <td data-label="状态"><Badge variant={p.enabled ? 'success' : 'secondary'}>{p.enabled ? '启用' : '已停用'}</Badge>{pendingFailureForPlan(p)
                ? <Badge variant="destructive">应用失败</Badge>
                : p.pending_revision_id ? <Badge variant="warning">正在应用</Badge> : null}</td>
              <td data-label="最新保存版本">{formatPlanVersion(p.latest_version_created_at)}</td>
              <td data-label="节点 / 用户">{p.node_count ?? '—'} 节点 / {p.member_count ?? '—'} 用户</td>
              <td data-label="速度 / 流量额度"><span>{p.speed_limit_mbps > 0 ? `${p.speed_limit_mbps} Mbps` : '不限速'}</span><small>{fmtBytes(p.traffic_limit_bytes)}</small></td>
              <td className="signal-plan-list-action"><Button variant="outline" size="sm" onClick={() => selectPlan(p.id)}>编辑</Button></td>
            </tr>)}</tbody>
          </table>
          {plans.length === 0 && <p className="signal-plan-empty">还没有套餐，点击“新建套餐”开始。</p>}
        </div>}
      </div>

      <PlanDetailShell inline={embedded} open={detailOpen && selectedID > 0} onClose={() => {
        if (nodeSaveStatus === 'saving' || orderBusy || orderingBusy) return
        if (membershipChanged || nodeSaveStatus === 'error' || orderingDirty) { setDiscardDetailOpen(true); return }
        closeDetail()
      }} title={plan ? `方案详情：${plan.name}` : '方案详情'} status={plan && <><Badge variant={plan.enabled ? 'success' : 'secondary'}>{plan.enabled ? '启用' : '已停用'}</Badge>{detail?.plan_phase?.phase === 'blocked' ? <Badge variant="destructive">已阻塞</Badge> : detail?.plan_phase?.phase === 'draft' ? <Badge variant="secondary">草稿</Badge> : detail?.plan_phase?.phase === 'published' ? <Badge variant="success">已发布</Badge> : failedPendingChange ? <Badge variant="destructive">应用失败</Badge> : applying ? <Badge variant="warning">正在应用</Badge> : null}</>}>
        <div className="signal-plan-detail-body">
          {detailError && <p style={{ color: 'var(--color-danger)', margin: 0 }}>{detailError}</p>}
          {message && <p role="status" style={{ color: 'var(--text-strong)', margin: 0 }}>{message}</p>}

          {detailLoading && !detail && (
            <div className="animate-page-in" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="signal-plan-overview">
                <div className="signal-plan-overview-main">
                  <Skeleton className="skeleton-line" style={{ width: 180, height: 28 }} />
                  <Skeleton className="skeleton-line" style={{ width: 150, height: 20 }} />
                </div>
                <Skeleton className="skeleton-line" style={{ width: 220, height: 16 }} />
              </div>
              <div className="section-toolbar" style={{ gap: 8 }}>
                {[1, 2, 3].map(i => <Skeleton key={i} className="skeleton-line" style={{ width: 100, height: 32 }} />)}
              </div>
            </div>
          )}

          {plan && detail && (
            <div className="signal-plan-content">
              <div className="signal-plan-overview">
                {embedded && <div className="signal-plan-inline-title"><h3>{plan.name}</h3><Badge variant={plan.enabled ? 'success' : 'secondary'}>{plan.enabled ? '启用' : '已停用'}</Badge>{failedPendingChange ? <Badge variant="destructive">应用失败</Badge> : applying ? <Badge variant="warning">正在应用</Badge> : null}</div>}
                <div className="signal-plan-overview-main">
                  <div className="signal-plan-overview-counts">
                    <div><strong>{detail.member_count ?? '—'}</strong><span>位用户</span></div>
                    <div><strong>{workingNodes.length}</strong><span>个节点</span></div>
                  </div>
                  <div className="signal-plan-overview-limits">
                    <strong>套餐限制</strong>
                    <span>{plan.speed_limit_mbps > 0 ? `${plan.speed_limit_mbps} Mbps` : '不限速'} · {plan.traffic_limit_bytes > 0 ? fmtBytes(plan.traffic_limit_bytes) : '不限量'}</span>
                    {plan.traffic_limit_bytes > 0 && <small>流量重置：{resetModeLabel(plan.traffic_reset_mode, plan.traffic_reset_day)}</small>}
                  </div>
                </div>
                <div className="signal-plan-overview-version">
                  <span>{detail?.plan_phase?.detail || (plan.current_revision_id === plan.latest_revision_id ? '当前已生效' : applying ? '正在应用最新保存版本' : '最新保存版本尚未生效')}</span>
                  <time dateTime={latestVersionCreatedAt}>{formatPlanVersion(latestVersionCreatedAt)}</time>
                  {plan.current_revision_id !== plan.latest_revision_id && <small>当前生效：{formatPlanVersion((detail.revisions || []).find((r: Revision) => r.id === plan.current_revision_id)?.created_at)}</small>}
                </div>
              </div>
              <div className="section-toolbar signal-plan-actions-toolbar">
                <div className="plan-detail-actions" style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {embedded && <Button size="sm" onClick={openCreate}><Plus size={14} /> 新建方案</Button>}
                  <Button variant="outline" size="sm" busy={userLoadBusy} onClick={() => void openUserAssignment()}><Users size={14} /> 分配用户</Button>
                  <Button variant="outline" size="sm" onClick={openEdit}><Edit3 size={14} /> 修改套餐</Button>
                  <Button variant="outline" size="sm" onClick={() => setHistoryOpen(true)}><History size={14} /> 版本历史</Button>
                  <details className="signal-plan-more"><summary>更多操作</summary><div>
                  <Button variant="outline" size="sm" onClick={() => void clonePlan()}><Copy size={14} /> 复制</Button>
                  {plan.enabled && <Button variant="outline" size="sm" onClick={() => void disablePlan()}><Ban size={14} /> 停用</Button>}
                  <Button variant="destructive" size="sm" disabled={applying} onClick={() => setDeleteOpen(true)}><Trash2 size={14} /> 删除</Button>
                  </div></details>
                </div>
              </div>

              <div className="animate-page-in" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {failedPendingChange ? (
                  <div className="plan-detail-failure" role="alert" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', padding: '10px 12px', border: '1px solid var(--color-danger)', borderRadius: 'var(--radius-sm)' }}>
                    <div>
                      <strong style={{ color: 'var(--color-danger)' }}>上一次节点变更应用失败</strong>
                      <p style={{ margin: '2px 0 0', fontSize: 12 }}>{failedPendingChange.error || `变更 #${failedPendingChange.id} 未能完成`}。你可以重试原变更，也可以直接修改并保存；新保存会自动取代这次失败，不会被它阻塞。</p>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <Button variant="outline" size="sm" busy={retryingChangeID === failedPendingChange.id} disabled={retryingChangeID !== null} onClick={() => void retryChange(failedPendingChange.id)}>重试原变更</Button>
                      <Button variant="outline" size="sm" onClick={() => void cancelChange(failedPendingChange.id)}>放弃失败变更</Button>
                    </div>
                  </div>
                ) : null}
                {autoRuleCount === null && <div className="signal-plan-rule-notice" role="status">无法确认旧自动规则状态。<Button variant="outline" size="sm" onClick={() => void loadDetail(plan.id)}>重试</Button></div>}
                {autoRuleCount !== null && autoRuleCount > 0 && (
                  <div className="signal-plan-rule-notice">
                    <span>此方案仍有 {autoRuleCount} 条旧自动规则，会继续自动加入节点。</span>
                    <Button variant="outline" size="sm" disabled={nodeSaveStatus === 'saving' || nodeSaveStatus === 'error' || orderBusy} onClick={() => setConvertRulesOpen(true)}>保留当前节点并停用</Button>
                  </div>
                )}
                <div className="section-toolbar">
                  <div>
                    <h3 style={{ margin: 0 }}>节点顺序（{workingNodes.length}）</h3>
                    <p className="muted" style={{ margin: '2px 0 0', fontSize: 12 }}>按排序规则排列；拖拽可调整部分节点的顺序。</p>
                  </div>
                  <div style={{ display: 'flex', gap: 6 }}>
                    {orderingPlan && (
                      <Button variant="outline" size="sm" onClick={() => setOrderingOpen(true)} aria-haspopup="dialog">
                        <SlidersHorizontal size={14} /> 设置排序规则
                      </Button>
                    )}
                    <Button size="sm" onClick={() => { setPickerPlanMode('nodes'); setPickerOpen(true); setPickerQuery(''); setPickerResults([]); setMessage(''); void runPickerSearch('') }}>
                      <Plus size={14} /> 添加节点
                    </Button>
                  </div>
                </div>

                <div className="card-custom plan-node-table-wrap" aria-busy={orderBusy}>
                  <table className="user-data-table plan-node-table" style={{ width: '100%' }}>
                    <thead>
                      <tr>
                        <th className="plan-node-drag-cell"><span className="sr-only">排序</span></th>
                        <th style={{ minWidth: 200 }}>节点名称</th>
                        <th style={{ minWidth: 140 }}>入口服务器</th>
                        <th style={{ minWidth: 90 }}>出口地区</th>
                        <th style={{ minWidth: 140 }}>展示分组</th>
                        <th style={{ textAlign: 'right', minWidth: 110 }}>操作</th>
                      </tr>
                    </thead>
                    <DndContext id="plan-node-table" sensors={orderSensors} collisionDetection={closestCenter} onDragEnd={saveDraggedOrder}>
                    <SortableContext items={workingNodes.map(node => planNodeSortableId(nodeKey(node)))} strategy={verticalListSortingStrategy}>
                    <tbody>
                      {workingNodes.map(n => {
                        const key = nodeKey(n)
                        const hasOverride = n.display_name_override != null
                        const effectiveName = n.display_name_override || n.global_name || n.name || key
                        const isCustomName = hasOverride

                        return (
                          <SortablePlanNodeRow key={key} node={n} disabled={orderBusy}>
                            <td>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                <strong style={{ fontWeight: 600, fontSize: 13, color: 'var(--text-strong)' }}>
                                  {effectiveName}
                                </strong>
                                {isCustomName && (
                                  <Badge variant="secondary" style={{ fontSize: 10, padding: '1px 6px' }}>
                                    方案自定义
                                  </Badge>
                                )}
                                {n.source_type === 'rule' && <Badge variant="outline" style={{ fontSize: 10, padding: '1px 6px' }}>自动加入</Badge>}
                              </div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: 'var(--muted)', marginTop: 2 }}>
                                <span style={{ fontFamily: 'var(--font-mono)' }}>{key}</span>
                                {isCustomName && (
                                  <span>全局: {n.global_name || n.name}</span>
                                )}
                              </div>
                            </td>
                            <td>
                              <span style={{ fontWeight: 500 }}>{n.entry_server_name || '—'}</span>
                              {n.entry_protocol && (
                                <span className="muted" style={{ fontSize: 11, marginLeft: 4, fontFamily: 'var(--font-mono)' }}>
                                  ({n.entry_protocol})
                                </span>
                              )}
                            </td>
                            <td>
                              {n.exit_region ? (
                                <Badge variant="outline" style={{ fontSize: 11, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                                  <span>{regionFlagEmoji(n.exit_region)}</span>
                                  <span>{n.exit_region}</span>
                                </Badge>
                              ) : (
                                <span className="muted">—</span>
                              )}
                            </td>
                            <td>
                              <Input
                                aria-label={`${effectiveName} 的展示分组`}
                                value={n.display_group || ''}
                                onChange={e => {
                                  setWorkingNodes(list => list.map(x => nodeKey(x) === key ? { ...x, display_group: e.target.value } : x))
                                }}
                                onBlur={() => enqueueNodeListSave(workingNodes)}
                                placeholder="展示分组（可选）"
                                style={{ maxWidth: 160, height: 30, fontSize: 12 }}
                              />
                            </td>
                            <td className="table-actions" style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                onPointerDown={isolateSortableAction}
                                onClick={() => editPlanNodeName(n)}
                                title="修改在该套餐内的显示名称"
                                aria-label={`重命名 ${effectiveName}`}
                                style={{ height: 28, width: 28 }}
                              >
                                <Edit3 size={14} />
                              </Button>
                              {hasOverride && (
                                <Button
                                  type="button"
                                  variant="ghost"
                                  size="icon"
                                  disabled={nameBusy}
                                  onPointerDown={isolateSortableAction}
                                  onClick={() => void savePlanNodeName(null, { key: key, effective_name: n.name || key, global_name: n.global_name || n.name || key, source_name: n.source_name || n.global_name || n.name || key, display_name_override: n.display_name_override })}
                                  title="恢复继承全局名称"
                                  aria-label={`恢复 ${n.name || key} 的全局名称`}
                                  style={{ height: 28, width: 28 }}
                                >
                                  <RotateCcw size={14} />
                                </Button>
                              )}
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                onPointerDown={isolateSortableAction}
                                onClick={() => {
                                  if (n.source_type === 'rule') { void excludeRuleNode(n); return }
                                  const next = workingNodes.filter(x => nodeKey(x) !== key)
                                  setWorkingNodes(next)
                                  enqueueNodeListSave(next)
                                }}
                                title="移出套餐"
                                aria-label={`移除 ${n.name || key}`}
                                style={{ height: 28, width: 28, color: 'var(--color-danger)' }}
                              >
                                <Trash2 size={14} />
                              </Button>
                            </td>
                          </SortablePlanNodeRow>
                        )
                      })}
                      {workingNodes.length === 0 && (
                        <tr><td colSpan={6} className="muted" style={{ textAlign: 'center', padding: 24 }}>节点集合为空</td></tr>
                      )}
                    </tbody>
                    </SortableContext>
                    </DndContext>
                  </table>
                </div>

                <div className="plan-node-save-row">
                  <span className="muted">{
                    nodeSaveStatus === 'saving' ? '保存中…' :
                    nodeSaveStatus === 'saved' ? '✓ 已保存' :
                    nodeSaveStatus === 'error' ? '需要确认' :
                    orderBusy ? '正在保存节点顺序...' :
                    membershipChanged ? '有未保存的节点变更' : '✓ 已保存 · 拖拽可直接调整顺序'
                  }</span>
                  <Button size="sm" busy={nodeApplyBusy} onClick={() => void applyNodeChange()} disabled={nodeApplyBusy}>
                    <Save size={14} /> 保存节点变更
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>
      </PlanDetailShell>

      <Dialog isOpen={convertRulesOpen} onClose={() => { if (!convertRulesBusy) setConvertRulesOpen(false) }} title="改为手动管理节点？" size="sm" footer={<>
        <Button variant="outline" disabled={convertRulesBusy} onClick={() => setConvertRulesOpen(false)}>取消</Button>
        <Button busy={convertRulesBusy} onClick={() => void convertAutoRules()}>保留节点并停用规则</Button>
      </>}>
        <p>当前列表中的节点会保留。停用后，新节点需要手动添加；排序规则仍会决定它们的排列位置。</p>
      </Dialog>

      <Dialog
        isOpen={Boolean(orderingPlan) && orderingOpen}
        onClose={closeOrdering}
        title={plan ? `节点排序：${plan.name}` : '节点排序'}
        placement="right"
        drawerSize="wide"
        className="signal-ordering-drawer"
      >
        {orderingPlan && <PlanNodeOrderingPanel plan={orderingPlan} data={data} client={client} notify={notify} onDirtyChange={setOrderingDirty} onBusyChange={setOrderingBusy} onSaved={() => { void loadDetail(selectedID); void refreshPlans() }} />}
      </Dialog>

      <Dialog isOpen={discardOrderingOpen} onClose={() => setDiscardOrderingOpen(false)} title="放弃未保存的排序？" size="sm" footer={<>
        <Button variant="outline" onClick={() => setDiscardOrderingOpen(false)}>继续编辑</Button>
        <Button variant="destructive" onClick={() => { setDiscardOrderingOpen(false); setOrderingDirty(false); setOrderingOpen(false) }}>放弃更改</Button>
      </>}><p>未保存的排序规则或手动顺序将丢失，已保存的版本不受影响。</p></Dialog>

      <Dialog isOpen={discardDetailOpen} onClose={() => setDiscardDetailOpen(false)} title="放弃未保存的更改？" size="sm" footer={<>
        <Button variant="outline" onClick={() => setDiscardDetailOpen(false)}>继续编辑</Button>
        <Button variant="destructive" onClick={() => { setDiscardDetailOpen(false); closeDetail() }}>放弃更改</Button>
      </>}><p>未保存的节点或排序更改将丢失，已保存的版本不受影响。</p></Dialog>

      <Dialog
        isOpen={createOpen}
        onClose={() => { if (!createBusy) setCreateOpen(false) }}
        title="新建套餐"
        size="lg"
        className="plan-form-dialog"
        footer={(
          <>
            <Button variant="outline" disabled={createBusy} onClick={() => setCreateOpen(false)}>取消</Button>
            <Button busy={createBusy} disabled={!createDraft.name.trim()} type="submit" form="create-plan-form">创建套餐</Button>
          </>
        )}
      >
        <div className="plan-form-dialog-stack">
          <div className="plan-form-dialog-fields">
            <form id="create-plan-form" className="form plan-form-dialog-form" onSubmit={e => { e.preventDefault(); void createPlan() }}>
              <FormField label="名称" required><Input value={createDraft.name} onChange={e => setCreateDraft(d => ({ ...d, name: e.target.value }))} placeholder="例如：标准套餐" /></FormField>
              <FormField label="描述"><Input value={createDraft.description} onChange={e => setCreateDraft(d => ({ ...d, description: e.target.value }))} placeholder="可选" /></FormField>
              <FormField label="速度上限" hint="0 表示不限速。">
                <div className="input-with-unit">
                  <Input
                    type="number"
                    min={0}
                    placeholder="0"
                    value={(createDraft.speed_limit_mbps as any) === '' || createDraft.speed_limit_mbps === 0 ? '' : createDraft.speed_limit_mbps}
                    onChange={e => setCreateDraft(d => ({ ...d, speed_limit_mbps: e.target.value === '' ? ('' as any) : Math.max(0, Number(e.target.value)) }))}
                    onBlur={e => {
                      if (e.target.value !== '' && Number(e.target.value) < 0) setCreateDraft(d => ({ ...d, speed_limit_mbps: 0 }))
                    }}
                  />
                  <span>Mbps</span>
                </div>
              </FormField>
              <FormField label="流量额度" hint="0 表示不限量。"><TrafficLimitInput bytes={createDraft.traffic_limit_bytes} onChange={v => setCreateDraft(d => ({ ...d, traffic_limit_bytes: v }))} /></FormField>
              <FormField label="重置方式" hint="新分配的循环每月套餐按下一整点重置。例如 14:11 分配，下月 15:00 重置。">
                <Select value={createDraft.traffic_reset_mode} onChange={e => setCreateDraft(d => ({ ...d, traffic_reset_mode: e.target.value }))}>
                  <option value="anniversary_month">循环每月</option>
                  <option value="monthly">自然月</option>
                  <option value="month_day">每月指定日</option>
                  <option value="never">不重置</option>
                </Select>
              </FormField>
              {createDraft.traffic_reset_mode === 'month_day' && <FormField label="重置日" hint="短月使用当月最后一天。">
                <div className="input-with-unit">
                  <Input
                    type="number"
                    min={1}
                    max={31}
                    placeholder="1"
                    value={(createDraft.traffic_reset_day as any) === '' ? '' : (createDraft.traffic_reset_day ?? '')}
                    onChange={e => setCreateDraft(d => ({ ...d, traffic_reset_day: e.target.value === '' ? ('' as any) : Number(e.target.value) }))}
                    onBlur={e => {
                      const n = Number(e.target.value)
                      if (!e.target.value || isNaN(n) || n < 1) setCreateDraft(d => ({ ...d, traffic_reset_day: 1 }))
                      else if (n > 31) setCreateDraft(d => ({ ...d, traffic_reset_day: 31 }))
                    }}
                  />
                  <span>日</span>
                </div>
              </FormField>}
            </form>
            <div className="plan-form-dialog-section">
              <h3>初始节点<span>{createNodes.length > 0 ? `已选 ${createNodes.length}` : '可留空'}</span></h3>
              <p>选择该套餐可分配的节点，创建后也可以继续添加。</p>
            </div>
            <PlanNodeSearchBar query={pickerQuery} busy={pickerBusy} placeholder="搜索节点名称、协议或地区" onQueryChange={setPickerQuery} onSearch={() => void runPickerSearch(pickerQuery)} />
            {createNodes.length > 0 && (
              <div className="plan-form-dialog-chips">
                {createNodes.map(n => (
                  <Badge key={nodeKey(n)} variant="secondary">
                    {n.name || nodeKey(n)}
                    <button type="button" className="ghost icon-button" style={{ width: 16, height: 16, minHeight: 16, minWidth: 16 }} aria-label={`移除 ${n.name || nodeKey(n)}`} onClick={() => togglePickerNode({ type: n.node_type, id: n.node_id, key: nodeKey(n), name: n.name || '', status: '' })}><X size={12} /></button>
                  </Badge>
                ))}
              </div>
            )}
            {message && <p style={{ color: 'var(--color-danger)', margin: 0 }}>{message}</p>}
          </div>
          <PlanNodePickList nodes={pickerResults} selected={createNodes} busy={pickerBusy} emptyText="没有匹配的节点，可留空稍后添加。" onToggle={togglePickerNode} />
        </div>
      </Dialog>

      <Dialog isOpen={deleteOpen} onClose={() => { if (!deleteBusy) setDeleteOpen(false) }} title={`删除套餐：${plan?.name || ''}`} size="sm">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <p style={{ margin: 0 }}>确认删除套餐「{plan?.name}」？绑定该套餐的用户只会移除套餐，用户本身不会被删除。</p>
          <p className="muted" style={{ margin: 0 }}>
            {detail?.member_count > 0
              ? `当前有 ${detail.member_count} 个绑定用户。删除后这些用户将变为无套餐，节点授权会按变更流程收回。`
              : '当前没有绑定用户，套餐会立即删除。'}
          </p>
          {message && message.includes('删除失败') && <p style={{ color: 'var(--color-danger)', margin: 0 }}>{message}</p>}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <Button variant="outline" disabled={deleteBusy} onClick={() => setDeleteOpen(false)}>取消</Button>
            <Button variant="destructive" busy={deleteBusy} onClick={() => void deletePlan()}>删除套餐</Button>
          </div>
        </div>
      </Dialog>

      <Dialog isOpen={editOpen} onClose={() => { editSessionRef.current++; setEditOpen(false) }} title={`修改套餐：${plan?.name || ''}`} placement="right" drawerSize="wide" className="signal-plan-form">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <form id="edit-plan-form" className="form" onSubmit={e => { e.preventDefault(); void saveSettings() }}>
            <FormField label="名称" required>
              <Input value={editDraft.name} onChange={e => setEditDraft(d => ({ ...d, name: e.target.value }))} placeholder="例如：标准套餐" />
            </FormField>
            <FormField label="描述" hint="仅管理端可见的备注。">
              <Input value={editDraft.description} onChange={e => setEditDraft(d => ({ ...d, description: e.target.value }))} placeholder="可选" />
            </FormField>
            <FormField label="速度上限" hint="0 表示不限速。">
              <div className="input-with-unit">
                <Input
                  type="number"
                  min={0}
                  placeholder="0"
                  value={(editDraft.speed_limit_mbps as any) === '' || editDraft.speed_limit_mbps === 0 ? '' : editDraft.speed_limit_mbps}
                  onChange={e => setEditDraft(d => ({ ...d, speed_limit_mbps: e.target.value === '' ? ('' as any) : Math.max(0, Number(e.target.value)) }))}
                  onBlur={e => {
                    if (e.target.value !== '' && Number(e.target.value) < 0) setEditDraft(d => ({ ...d, speed_limit_mbps: 0 }))
                  }}
                />
                <span>Mbps</span>
              </div>
            </FormField>
            <FormField label="流量额度" hint="0 表示不限量，按重置周期统计。">
              <TrafficLimitInput bytes={editDraft.traffic_limit_bytes} onChange={v => setEditDraft(d => ({ ...d, traffic_limit_bytes: v }))} />
            </FormField>
            <FormField label="重置方式" hint="新分配的循环每月套餐按下一整点重置。例如 14:11 分配，下月 15:00 重置。">
              <Select value={editDraft.traffic_reset_mode} onChange={e => setEditDraft(d => ({ ...d, traffic_reset_mode: e.target.value }))}>
                <option value="anniversary_month">循环每月</option>
                <option value="monthly">自然月</option>
                <option value="month_day">每月指定日</option>
                <option value="never">不重置</option>
              </Select>
            </FormField>
            {editDraft.traffic_reset_mode === 'month_day' && <FormField label="重置日" hint="1–31；短月使用当月最后一天。">
              <div className="input-with-unit">
                <Input
                  type="number"
                  min={1}
                  max={31}
                  placeholder="1"
                  value={(editDraft.traffic_reset_day as any) === '' ? '' : (editDraft.traffic_reset_day ?? '')}
                  onChange={e => setEditDraft(d => ({ ...d, traffic_reset_day: e.target.value === '' ? ('' as any) : Number(e.target.value) }))}
                  onBlur={e => {
                    const n = Number(e.target.value)
                    if (!e.target.value || isNaN(n) || n < 1) setEditDraft(d => ({ ...d, traffic_reset_day: 1 }))
                    else if (n > 31) setEditDraft(d => ({ ...d, traffic_reset_day: 31 }))
                  }}
                />
                <span>日</span>
              </div>
            </FormField>}
            <div className="switch-form-row" style={{ marginTop: 8 }}>
              <span className="switch-form-label">启用套餐</span>
              <Switch checked={editDraft.enabled} onChange={checked => setEditDraft(d => ({ ...d, enabled: checked }))} />
            </div>
          </form>
          {message && <p style={{ color: 'var(--color-danger)' }}>{message}</p>}
          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
            <Button variant="outline" onClick={() => { editSessionRef.current++; setEditOpen(false) }}>关闭</Button>
            <Button disabled={!editDraft.name.trim()} busy={saveBusy} type="submit" form="edit-plan-form">保存修改</Button>
          </div>
        </div>
      </Dialog>

      <Dialog
        isOpen={pickerOpen}
        onClose={() => setPickerOpen(false)}
        title="添加节点"
        size="lg"
        className="plan-form-dialog"
        footer={(
          <>
            <Button variant="outline" onClick={() => setPickerOpen(false)}>关闭</Button>
            <Button onClick={() => setPickerOpen(false)}>{pickerPlanMode === 'nodes' && pendingAddedNodes.length > 0 ? `完成（新增 ${pendingAddedNodes.length}）` : '完成'}</Button>
          </>
        )}
      >
        <div className="plan-form-dialog-stack">
          <div className="plan-form-dialog-fields">
            {pickerPlanMode === 'nodes' && pendingAddedNodes.length > 0 && (
              <div className="membership-picker-summary" role="status">
                <strong>本次新增 {pendingAddedNodes.length} 个节点</strong>
                <div>{Object.entries(pendingRegionCounts).sort(([a], [b]) => a.localeCompare(b)).map(([region, count]) => <Badge key={region} variant="outline">{region} {count}</Badge>)}</div>
              </div>
            )}
            <PlanNodeSearchBar query={pickerQuery} busy={pickerBusy} placeholder="搜索节点名称、协议或地区" onQueryChange={setPickerQuery} onSearch={() => void runPickerSearch(pickerQuery)} />
          </div>
          <PlanNodePickList nodes={pickerResults} selected={pickerPlanMode === 'create' ? createNodes : workingNodes} busy={pickerBusy} emptyText="没有匹配的节点。" onToggle={togglePickerNode} />
        </div>
      </Dialog>

      <AssignPlanUsersDialog
        open={assignOpen}
        defaultPlanID={selectedID}
        plans={plans}
        users={users || []}
        client={client}
        notify={notify || (() => undefined)}
        onClose={() => setAssignOpen(false)}
        onDone={async () => {
          await loadDetail(selectedID)
          await refreshPlans()
          await load()
        }}
      />

      <PlanNodeNameDialog node={nameNode} busy={nameBusy} error={nameError} onClose={() => setNameNode(null)} onSave={value => savePlanNodeName(value)} />

      <Dialog isOpen={viewRevision !== null} onClose={() => setViewRevision(null)} title={viewRevision ? `版本 ${formatPlanVersion(viewRevision.revision?.created_at)} 详情` : ''} placement="right" drawerSize="wide">
        {viewRevision && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <p className="muted" style={{ margin: 0 }}>
              {changeKindLabels[viewRevision.revision?.change_kind || ''] || '版本'} · {fmtDate(viewRevision.revision?.created_at)} · {viewRevision.nodes?.length || 0} 个节点
              {viewRevision.revision?.change_summary ? ` · ${viewRevision.revision.change_summary}` : ''}
            </p>
            <div className="card-custom" style={{ maxHeight: 360, overflow: 'auto' }}>
              <table className="user-data-table" style={{ width: '100%' }}>
                <thead><tr><th>节点</th><th>类型</th><th>分组</th></tr></thead>
                <tbody>
                  {(viewRevision.nodes || []).map((n: any) => (
                    <tr key={`${n.node_type}:${n.node_id}`}>
                      <td style={{ fontWeight: 600 }}>{n.display_name_override || nodeNames[`${n.node_type}:${n.node_id}`] || `${n.node_type}:${n.node_id}`}</td>
                      <td className="muted" style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>{n.node_type}</td>
                      <td className="muted">{n.display_group || '—'}</td>
                    </tr>
                  ))}
                  {(viewRevision.nodes || []).length === 0 && <tr><td colSpan={3} className="muted" style={{ textAlign: 'center', padding: 16 }}>该版本没有节点</td></tr>}
                </tbody>
              </table>
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <Button variant="outline" onClick={() => setViewRevision(null)}><X size={14} /> 关闭</Button>
            </div>
          </div>
        )}
      </Dialog>

      <Dialog isOpen={historyOpen} onClose={() => setHistoryOpen(false)} title={plan ? `版本历史与变更：${plan.name}` : '版本历史'} placement="right" drawerSize="wide">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div>
            <h4 style={{ marginTop: 0, marginBottom: 8 }}>版本历史</h4>
            <div className="card-custom" style={{ overflow: 'auto', maxHeight: 280 }}>
              <table className="user-data-table" style={{ width: '100%' }}>
                <thead><tr><th>版本</th><th>状态</th><th>类型</th><th>摘要</th><th>限速</th><th>流量</th><th>保存时间</th><th style={{ textAlign: 'right' }}>操作</th></tr></thead>
                <tbody>
                  {(detail?.revisions || []).map((r: Revision) => {
                    const st = revisionStatusLabels[plan ? revisionStatus(r, plan) : 'historical'] || revisionStatusLabels.historical
                    return (
                      <tr key={r.id}>
                        <td style={{ fontFamily: 'var(--font-mono)', fontVariantNumeric: 'tabular-nums' }}>{formatPlanVersion(r.created_at)}</td>
                        <td><Badge variant={st.variant}>{st.label}</Badge></td>
                        <td>{changeKindLabels[r.change_kind || ''] || r.change_kind || '—'}</td>
                        <td className="muted">{r.change_summary || '—'}</td>
                        <td>{r.speed_limit_mbps > 0 ? `${r.speed_limit_mbps} Mbps` : '不限'}</td>
                        <td>{fmtBytes(r.traffic_limit_bytes)}</td>
                        <td className="muted">{fmtDate(r.created_at)}</td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <Button variant="ghost" size="sm" busy={viewBusy} onClick={() => void openRevision(r.id)} style={{ height: 28, padding: '0 8px', fontSize: 12 }}><Eye size={13} style={{ marginRight: 4 }} /> 查看</Button>
                          <Button variant="outline" size="sm" disabled={r.id === plan?.latest_revision_id} onClick={() => { setHistoryOpen(false); void restoreRevision(r.id) }} style={{ height: 28, padding: '0 8px', fontSize: 12 }}><RotateCcw size={13} style={{ marginRight: 4 }} /> 恢复</Button>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div>
            <div className="section-toolbar">
              <div><h4 style={{ margin: 0 }}>部署变更</h4><p className="muted" style={{ fontSize: 12, margin: '2px 0 0' }}>套餐相关的两阶段下发记录。</p></div>
              <Button variant="ghost" size="sm" aria-label="刷新部署变更" onClick={() => void loadChanges()}><RefreshCw size={14} /></Button>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 260, overflow: 'auto', marginTop: 8 }}>
              {planChanges.length === 0 && <p className="muted" style={{ padding: 12, margin: 0 }}>暂无变更记录</p>}
              {planChanges.map(c => {
                const st = changeStatusLabels[c.status] || { label: c.status, variant: 'outline' as const }
                return (
                  <div key={c.id} className="card-custom" style={{ padding: 12 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span style={{ fontWeight: 600 }}>#{c.id} {changeTypeLabels[c.change_type] || c.change_type}</span>
                      <Badge variant={st.variant}>{st.label}</Badge>
                      <AuthorizationStatusBadge status={deriveAccessChangeStatus({ status: c.status, kind: c.kind, completion: c.completion, pending_reason: c.pending_reason })} />
                      <span className="muted" style={{ fontSize: 12 }}>{c.affected_user_count} 用户 · {fmtDate(c.created_at)}</span>
                    </div>
                    {c.error && <p style={{ color: 'var(--color-danger)', fontSize: 12, margin: '6px 0 0' }}>{c.error}</p>}
                    {(c.targets || []).length > 0 && (
                      <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
                        {c.targets.map(t => (
                          <div key={t.server_id} style={{ fontSize: 12, display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                            <span className="muted">服务器 #{t.server_id}</span>
                            <span>{t.status}</span>
                          </div>
                        ))}
                      </div>
                    )}
                    {(c.status === 'failed') && <Button variant="outline" size="sm" busy={retryingChangeID === c.id} disabled={retryingChangeID !== null} style={{ marginTop: 8 }} onClick={() => void retryChange(c.id)}>重试</Button>}
                    {(c.status === 'failed' && !c.activated_at && c.candidate_revision_id && (c.change_type === 'plan_publish' || c.change_type === 'plan_restore')) && <Button variant="ghost" size="sm" style={{ marginTop: 8 }} onClick={() => void cancelChange(c.id)}>放弃</Button>}
                    {(c.status === 'preparing' || c.status === 'activating') && <Button variant="ghost" size="sm" style={{ marginTop: 8 }} onClick={() => void cancelChange(c.id)}>取消</Button>}
                  </div>
                )
              })}
            </div>
          </div>
        </div>
      </Dialog>
    </div>
  )
}
