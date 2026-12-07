import * as React from 'react'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { FieldHelp } from '../ui/form-field'
import { Input } from '../ui/input'
import { Select } from '../ui/select'
import { Switch } from '../ui/switch'
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  closestCenter,
  useSensor,
  useSensors,
  type DragEndEvent,
  type UniqueIdentifier,
} from '@dnd-kit/core'
import {
  SortableContext,
  arrayMove,
  sortableKeyboardCoordinates,
  useSortable,
  verticalListSortingStrategy,
} from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import { ArrowDown, ArrowUp, ChevronDown, ChevronUp, Copy, GripVertical, MoveDown, MoveUp, Plus, RefreshCw, Save, Sparkles, Trash2 } from 'lucide-react'
import { Dialog } from '../ui/dialog'
import { formatPlanVersion } from '../../lib/plan-version'

type AnyClient = { request<T = any>(path: string, init?: RequestInit): Promise<T> }

export type OrderingPlan = {
  id: number
  name: string
  lock_version: number
  current_revision_id: number
  latest_revision_id: number
  pending_revision_id?: number
  pending_change_failed?: boolean
}

type OrderingPolicy = {
  version: number
  mode: string
  manual_seed?: string
  exit_region_order: string[]
  entry_region_order_mode: string
  entry_region_order: string[]
  entry_order: string[]
  new_node_placement: 'by_template' | 'append' | 'pending'
  unmatched_placement: 'append' | 'pending'
  group_by_landing?: boolean
}

type OrderingNode = {
  key: string
  node_type: string
  node_id: number
  name: string
  group: string
  entry_key?: string
  entry_name?: string
  entry_protocol?: string
  entry_port?: number
  entry_server_id?: number
  entry_region?: string
  exit_server_id?: number
  exit_external_outbound_id?: number
  exit_name?: string
  exit_region?: string
  manual_position?: number
  effective_position: number
  renderable: boolean
  warning?: string
}

type OrderingState = {
  plan_id: number
  lock_version: number
  base_revision_id: number
  revision_id: number
  version_created_at: string
  read_only: boolean
  is_current: boolean
  is_latest: boolean
  pending_revision_id: number
  policy: OrderingPolicy
  nodes: OrderingNode[]
  unplaced_count: number
  warnings: string[]
  order_source_plan_id?: number
  order_source_revision_id?: number
  order_source_mode?: string
  order_source_plan?: { id: number; name: string }
}

const MODE_LABELS: Record<string, string> = {
  legacy_group_name: '兼容排序',
  exit_region: '出口地区',
  entry: '入口',
  manual: '手动',
}

const MODES = ['exit_region', 'entry', 'manual'] as const

function emptyPolicy(mode: string): OrderingPolicy {
  return {
    version: 2,
    mode,
    manual_seed: 'exit_region',
    exit_region_order: [],
    entry_region_order_mode: 'inherit_exit',
    entry_region_order: [],
    entry_order: [],
    new_node_placement: 'by_template',
    unmatched_placement: 'append',
    group_by_landing: true,
  }
}

function normalizeOrderingPolicy(policy: OrderingPolicy): OrderingPolicy {
  return {
    ...policy,
    exit_region_order: policy.exit_region_order || [],
    entry_region_order: policy.entry_region_order || [],
    entry_order: policy.entry_order || [],
    new_node_placement: policy.new_node_placement || 'pending',
    unmatched_placement: policy.unmatched_placement || 'pending',
    group_by_landing: Boolean(policy.group_by_landing),
  }
}

function landingKey(node: OrderingNode) {
  if (node.exit_server_id) return `server:${node.exit_server_id}`
  if (node.exit_external_outbound_id) return `external:${node.exit_external_outbound_id}`
  return ''
}

function normalizeRegion(code: string) {
  return (code || '').trim().toUpperCase()
}

function moveItem<T>(list: T[], index: number, delta: number): T[] {
  const next = list.slice()
  const target = index + delta
  if (target < 0 || target >= next.length) return next
  const [item] = next.splice(index, 1)
  next.splice(target, 0, item)
  return next
}

function isolateSortableAction(event: React.SyntheticEvent) {
  event.stopPropagation()
}

export function PlanNodeOrderingPanel({ plan, data, client, notify, onSaved, onDirtyChange, onBusyChange }: {
  plan: OrderingPlan
  data: any
  client: AnyClient
  notify?: (message: string, tone?: 'success' | 'error' | 'warning') => void
  onSaved?: () => void
  onDirtyChange?: (dirty: boolean) => void
  onBusyChange?: (busy: boolean) => void
}) {
  const landingSwitchID = React.useId()
  const [state, setState] = React.useState<OrderingState | null>(null)
  const [loading, setLoading] = React.useState(false)
  const [busy, setBusy] = React.useState(false)
  const [error, setError] = React.useState('')
  const [workingPolicy, setWorkingPolicy] = React.useState<OrderingPolicy | null>(null)
  const [manualOrder, setManualOrder] = React.useState<string[]>([])
  const [previewNodes, setPreviewNodes] = React.useState<OrderingNode[] | null>(null)
  const [previewWarnings, setPreviewWarnings] = React.useState<string[]>([])
  const [previewUnplaced, setPreviewUnplaced] = React.useState(0)
  const [regionInput, setRegionInput] = React.useState('')
  const [previewing, setPreviewing] = React.useState(false)
  const [copyOpen, setCopyOpen] = React.useState(false)
  const [copySourcePlanID, setCopySourcePlanID] = React.useState(0)
  const [copyMode, setCopyMode] = React.useState('copy_rules_preserve_manual')
  const [copyPreview, setCopyPreview] = React.useState<{ nodes: OrderingNode[]; warnings: string[] } | null>(null)

  const loadSeqRef = React.useRef(0)
  const previewSeqRef = React.useRef(0)

  const loadOrdering = React.useCallback(async () => {
    const seq = ++loadSeqRef.current
    previewSeqRef.current += 1
    setLoading(true)
    setError('')
    try {
      // Defaults to the latest saved version: the editor's working base.
      const res = await client.request<OrderingState>(`/subscription-plans/${plan.id}/ordering`)
      if (seq !== loadSeqRef.current) return
      setState(res)
      setWorkingPolicy(normalizeOrderingPolicy(JSON.parse(JSON.stringify(res.policy))))
      const placed = (res.nodes || []).filter(n => n.manual_position !== undefined).sort((a, b) => (a.manual_position ?? 0) - (b.manual_position ?? 0))
      setManualOrder(placed.map(n => n.key))
      setPreviewNodes(null)
      setPreviewWarnings([])
      setPreviewUnplaced(0)
    } catch (e: any) {
      if (seq !== loadSeqRef.current) return
      setError(e?.message || String(e))
      setState(null)
      setWorkingPolicy(null)
    } finally {
      if (seq === loadSeqRef.current) setLoading(false)
    }
  }, [plan.id, client])

  React.useEffect(() => {
    void loadOrdering()
    return () => {
      loadSeqRef.current += 1
      previewSeqRef.current += 1
    }
  }, [loadOrdering])
  React.useEffect(() => {
    const originalOrder = (state?.nodes || []).filter(node => node.manual_position !== undefined).sort((a, b) => (a.manual_position ?? 0) - (b.manual_position ?? 0)).map(node => node.key)
    onDirtyChange?.(Boolean(state && workingPolicy && (JSON.stringify(normalizeOrderingPolicy(state.policy)) !== JSON.stringify(workingPolicy) || JSON.stringify(originalOrder) !== JSON.stringify(manualOrder))))
  }, [state, workingPolicy, manualOrder, onDirtyChange])
  React.useEffect(() => { onBusyChange?.(busy || previewing) }, [busy, previewing, onBusyChange])

  const setMode = (mode: string) => {
    if (!workingPolicy) return
    const previousMode = workingPolicy.mode
    const next: OrderingPolicy = {
      ...workingPolicy,
      version: 2,
      mode,
      manual_seed: mode === 'manual' && (previousMode === 'exit_region' || previousMode === 'entry') ? previousMode : workingPolicy.manual_seed || 'exit_region',
      new_node_placement: workingPolicy.new_node_placement || 'pending',
      unmatched_placement: workingPolicy.unmatched_placement || 'pending',
    }
    if (mode === 'manual' && previousMode !== 'manual') {
      setManualOrder((state?.nodes || []).slice().sort((a, b) => a.effective_position - b.effective_position).map(node => node.key))
      notify?.('已进入自定义排序；以后新增节点仍按当前规则处理', 'success')
    }
    setWorkingPolicy(next)
    setPreviewNodes(null)
  }

  const setRegionList = (field: 'exit_region_order' | 'entry_region_order', list: string[]) => {
    if (!workingPolicy) return
    setWorkingPolicy({ ...workingPolicy, [field]: list })
    setPreviewNodes(null)
  }

  const addRegion = (field: 'exit_region_order' | 'entry_region_order') => {
    if (!workingPolicy) return
    const code = normalizeRegion(regionInput)
    if (!code || workingPolicy[field].includes(code)) return
    setRegionList(field, [...workingPolicy[field], code])
    setRegionInput('')
  }

  const serverName = (id?: number) => {
    const server = (data.servers || []).find((s: any) => s.id === id)
    return server?.name || (id ? `服务器 #${id}` : '')
  }

  const entryLabel = (node: OrderingNode) => {
    const region = node.entry_region ? `[${node.entry_region}] ` : ''
    const name = node.entry_name || serverName(node.entry_server_id) || node.entry_key || '未解析入口'
    const detail = [node.entry_protocol, node.entry_port ? String(node.entry_port) : ''].filter(Boolean).join(' · ')
    return `${region}${name}${detail ? ` · ${detail}` : ''}`
  }

  const entryKeys = React.useMemo(() => {
    const seen = new Set<string>()
    const out: { key: string; label: string; count: number }[] = []
    for (const node of state?.nodes || []) {
      const key = node.entry_key
      if (!key || seen.has(key)) continue
      seen.add(key)
      const count = (state?.nodes || []).filter(n => n.entry_key === key).length
      out.push({ key, label: entryLabel(node), count })
    }
    const order = new Map(workingPolicy?.entry_order.map((k, i) => [k, i]) || [])
    out.sort((a, b) => {
      const ai = order.get(a.key), bi = order.get(b.key)
      if (ai !== undefined && bi !== undefined) return ai - bi
      if (ai !== undefined) return -1
      if (bi !== undefined) return 1
      return a.key.localeCompare(b.key)
    })
    return out
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state, workingPolicy])

  const setEntryOrder = (list: string[]) => {
    if (!workingPolicy) return
    setWorkingPolicy({ ...workingPolicy, entry_order: list })
    setPreviewNodes(null)
  }

  const entryKeyList = React.useMemo(() => entryKeys.map(e => e.key), [entryKeys])

  const runPreview = async (policyOverride?: OrderingPolicy, manualOverride?: string[]) => {
    if (!state) return
    const seq = ++previewSeqRef.current
    setPreviewing(true)
    setError('')
    try {
      const policy = policyOverride || workingPolicy || emptyPolicy('exit_region')
      const order = manualOverride !== undefined ? manualOverride : manualOrder
      const res = await client.request<{ nodes: OrderingNode[]; unplaced_count: number; warnings: string[] }>(`/subscription-plans/${plan.id}/ordering/preview`, {
        method: 'POST',
        body: JSON.stringify({ base_revision_id: state.base_revision_id, policy, manual_node_order: order }),
      })
      if (seq !== previewSeqRef.current) return
      setPreviewNodes(res.nodes || [])
      setPreviewUnplaced(res.unplaced_count || 0)
      setPreviewWarnings(res.warnings || [])
    } catch (e: any) {
      if (seq === previewSeqRef.current) setError(e?.message || String(e))
    } finally {
      if (seq === previewSeqRef.current) setPreviewing(false)
    }
  }

  const generateManualSeed = async () => {
    if (!workingPolicy) return
    const seq = ++previewSeqRef.current
    const seedPolicy: OrderingPolicy = { ...workingPolicy, mode: 'manual', manual_seed: workingPolicy.manual_seed || 'exit_region' }
    setPreviewing(true)
    setError('')
    try {
      const res = await client.request<{ nodes: OrderingNode[] }>(`/subscription-plans/${plan.id}/ordering/preview`, {
        method: 'POST',
        body: JSON.stringify({ base_revision_id: state?.base_revision_id || 0, policy: seedPolicy, manual_node_order: [] }),
      })
      if (seq !== previewSeqRef.current) return
      const ordered = (res.nodes || []).map(n => n.key)
      setManualOrder(ordered)
      setWorkingPolicy(seedPolicy)
      setPreviewNodes(null)
      notify?.('已按规则生成手动顺序，保存为新版本后生效', 'success')
    } catch (e: any) {
      setError(e?.message || String(e))
    } finally {
      setPreviewing(false)
    }
  }

  const moveManual = (key: string, delta: number) => {
    setManualOrder(prev => {
      const index = prev.indexOf(key)
      if (index < 0) return prev
      return moveItem(prev, index, delta)
    })
  }

  const moveManualToEdge = (key: string, top: boolean) => {
    setManualOrder(prev => {
      const index = prev.indexOf(key)
      if (index < 0) return prev
      const next = prev.slice()
      const [item] = next.splice(index, 1)
      if (top) next.unshift(item)
      else next.push(item)
      return next
    })
  }

  const removeManual = (key: string) => {
    setManualOrder(prev => prev.filter(k => k !== key))
  }

  const appendUnplaced = (key: string) => {
    setManualOrder(prev => (prev.includes(key) ? prev : [...prev, key]))
  }

  const appendAllUnplaced = () => {
    const placed = new Set(manualOrder)
    const unplaced = (state?.nodes || []).map(n => n.key).filter(k => !placed.has(k))
    setManualOrder(prev => [...prev, ...unplaced])
  }

  const saveOrdering = async () => {
    if (!state || !workingPolicy) return
    setBusy(true)
    setError('')
    try {
      const res = await client.request<{ revision?: { created_at: string }; effective_immediately: boolean; no_change?: boolean }>(`/subscription-plans/${plan.id}/ordering/versions`, {
        method: 'POST',
        body: JSON.stringify({
          base_revision_id: state.base_revision_id,
          expected_lock_version: state.lock_version,
          policy: workingPolicy,
          manual_node_order: workingPolicy.mode === 'manual' ? manualOrder : [],
        }),
      })
      if (res.no_change) {
        notify?.('排序没有变化，未创建新版本', 'warning')
      } else {
        notify?.(`已保存版本 ${formatPlanVersion(res.revision?.created_at)}${res.effective_immediately ? '，订阅立即生效' : '，等待生效'}`, 'success')
      }
      await loadOrdering()
      onSaved?.()
    } catch (e: any) {
      const message = e?.message || String(e)
      setError(message.includes('conflict') || message.includes('409') ? '套餐已发生变化（版本冲突），请重新加载后重试' : message)
    } finally {
      setBusy(false)
    }
  }

  const previewCopy = async () => {
    if (!state || !copySourcePlanID) return
    setBusy(true)
    setError('')
    try {
      const result = await client.request<{ nodes: OrderingNode[]; warnings: string[] }>(`/subscription-plans/${plan.id}/ordering/copy-preview`, {
        method: 'POST', body: JSON.stringify({ source_plan_id: copySourcePlanID, base_revision_id: state.base_revision_id, mode: copyMode }),
      })
      setCopyPreview(result)
    } catch (reason: any) { setError(reason?.message || String(reason)) } finally { setBusy(false) }
  }

  const applyCopy = async () => {
    if (!state || !copySourcePlanID) return
    setBusy(true)
    setError('')
    try {
      const sourceName = (data.subscription_plans || []).find((item: any) => item.id === copySourcePlanID)?.name || `#${copySourcePlanID}`
      const result = await client.request<{ no_change?: boolean }>(`/subscription-plans/${plan.id}/ordering/copy-from-plan`, {
        method: 'POST', body: JSON.stringify({ source_plan_id: copySourcePlanID, base_revision_id: state.base_revision_id, expected_lock_version: state.lock_version, mode: copyMode, change_summary: `从方案「${sourceName}」复制排序` }),
      })
      notify?.(result.no_change ? '排序没有变化' : `已复制「${sourceName}」的排序快照`, result.no_change ? 'warning' : 'success')
      setCopyOpen(false)
      setCopyPreview(null)
      await loadOrdering()
      onSaved?.()
    } catch (reason: any) {
      const message = reason?.message || String(reason)
      setError(message.includes('409') || message.includes('conflict') ? '方案已被其他操作更新，请重新加载后重试。' : message)
    } finally { setBusy(false) }
  }

  const placedKeys = new Set(manualOrder)
  const isManual = workingPolicy?.mode === 'manual'
  const unplacedNodes = isManual ? (state?.nodes || []).filter(n => !placedKeys.has(n.key)) : []
  const applying = Boolean(state?.pending_revision_id && !plan.pending_change_failed)
  const policyDirty = Boolean(state && workingPolicy && JSON.stringify(normalizeOrderingPolicy(state.policy)) !== JSON.stringify(workingPolicy))
  const editable = Boolean(state && workingPolicy && !loading && !state.read_only)

  // Rule modes show their resulting order live: every policy edit refreshes the
  // preview after a short pause, so the list on the right is always the order
  // that saving would publish.
  const policyKey = workingPolicy ? JSON.stringify(workingPolicy) : ''
  React.useEffect(() => {
    if (!editable || isManual || !policyDirty) return
    const timer = window.setTimeout(() => { void runPreview() }, 350)
    return () => window.clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policyKey, editable, isManual, policyDirty])

  const resultNodes = policyDirty ? previewNodes : state?.nodes || []
  const setGroupByLanding = (checked: boolean) => {
    if (!workingPolicy) return
    setWorkingPolicy({ ...workingPolicy, version: 2, group_by_landing: checked })
    setPreviewNodes(null)
  }
  const landingLabel = (node: OrderingNode) => node.exit_name || (node.exit_server_id ? serverName(node.exit_server_id) : '') || '未解析落地'

  const landingSwitch = (
    <div className="plan-ordering-switch">
      <Switch id={landingSwitchID} size="sm" checked={Boolean(workingPolicy?.group_by_landing)} onChange={setGroupByLanding} ariaLabel="按落地节点分组" />
      <span className="plan-ordering-switch-label">
        <label htmlFor={landingSwitchID}>按落地节点分组</label>
        <FieldHelp label="按落地节点分组" hint="同一出口地区内，经不同入口到达同一台落地服务器或导入节点的路径会相邻排列，不改变地区顺序。" />
      </span>
    </div>
  )

  return (
    <div className="plan-ordering-panel">
      {state && (
        <p className="muted plan-ordering-meta">
          最新 <span style={{ fontFamily: 'var(--font-mono)', fontVariantNumeric: 'tabular-nums' }}>{formatPlanVersion(state.version_created_at)}</span> · {state.nodes.length} 个节点
          {state.is_current ? ' · 当前生效' : ''}
          {state.is_latest && !state.is_current ? ' · 最新保存' : ''}
          {applying ? ' · 有版本正在应用' : ''}
          {!state.is_latest ? ' · 只读（历史版本）' : ''}
        </p>
      )}

      {error && <p role="alert" style={{ color: 'var(--color-danger)', margin: 0 }}>{error}</p>}
      {loading && <p className="muted">正在加载排序状态...</p>}
      {applying && (
        <p style={{ color: 'var(--color-warning)', margin: 0 }}>
          有版本正在同步，仍可继续编辑排序，保存后会自动收敛到最新版本。
        </p>
      )}

      {state && workingPolicy && !loading && state.read_only && (
        <p className="muted">当前查看的是历史版本，只读；编辑默认基于最新保存版本。</p>
      )}

      {editable && state && workingPolicy && (
        <div className="plan-ordering-layout">
          <section className="plan-ordering-settings" aria-label="排序设置">
            <div className="plan-order-template-status plan-ordering-status">
              <div>
                <span className="muted">规则来源</span>
                <strong>{state.order_source_plan?.name || '本方案设置'}</strong>
                {state.order_source_revision_id && <small>复制自版本 #{state.order_source_revision_id} · 快照</small>}
              </div>
              <div>
                <span className="muted">新增节点</span>
                <strong>{{ by_template: '按规则自动插入', append: '追加到末尾', pending: '进入待排区' }[workingPolicy.new_node_placement || 'pending']}</strong>
              </div>
              <div className="plan-order-template-actions">
                <Button variant="outline" size="sm" onClick={() => { setCopyOpen(true); setCopyPreview(null) }}><Copy size={14} /> 从其他方案复制</Button>
              </div>
            </div>

            <div className="plan-ordering-group">
              <h4>排序模式</h4>
              <div className="plan-ordering-modes" role="group" aria-label="排序模式">
                {MODES.map(mode => (
                  <Button key={mode} aria-pressed={workingPolicy.mode === mode} variant={workingPolicy.mode === mode ? 'default' : 'outline'} size="sm" onClick={() => setMode(mode)}>
                    {MODE_LABELS[mode]}
                  </Button>
                ))}
              </div>
              {workingPolicy.mode === 'legacy_group_name' && (
                <p className="muted">当前使用兼容排序（分组 → 名称）。切换到出口地区、入口或手动排序后，订阅节点顺序将发生变化。</p>
              )}
            </div>

            {workingPolicy.mode === 'exit_region' && (
              <>
                <div className="plan-ordering-group">
                  <h4>出口地区顺序</h4>
                  <p className="muted">已配置的地区优先，未配置的有效地区按代码排序，未解析地区最后。</p>
                  <RegionOrderEditor list={workingPolicy.exit_region_order} onChange={list => setRegionList('exit_region_order', list)} />
                  <div className="plan-ordering-add-region">
                    <Input value={regionInput} onChange={e => setRegionInput(e.target.value)} placeholder="如 JP" onKeyDown={e => { if (e.key === 'Enter') addRegion('exit_region_order') }} />
                    <Button variant="outline" size="sm" onClick={() => addRegion('exit_region_order')}><Plus size={14} /> 添加地区</Button>
                  </div>
                </div>
                <div className="plan-ordering-group">{landingSwitch}</div>
              </>
            )}

            {workingPolicy.mode === 'entry' && (
              <>
                <div className="plan-ordering-group">
                  <h4>入口地区顺序</h4>
                  <label className="plan-ordering-inline-switch">
                    <Switch
                      size="sm"
                      checked={workingPolicy.entry_region_order_mode !== 'custom'}
                      onChange={checked => setWorkingPolicy({ ...workingPolicy, entry_region_order_mode: checked ? 'inherit_exit' : 'custom' })}
                      ariaLabel="入口地区顺序跟随出口地区顺序"
                    />
                    入口地区顺序跟随出口地区顺序
                  </label>
                  {workingPolicy.entry_region_order_mode === 'custom' && (
                    <>
                      <RegionOrderEditor list={workingPolicy.entry_region_order} onChange={list => setRegionList('entry_region_order', list)} />
                      <div className="plan-ordering-add-region">
                        <Input value={regionInput} onChange={e => setRegionInput(e.target.value)} placeholder="如 JP" onKeyDown={e => { if (e.key === 'Enter') addRegion('entry_region_order') }} />
                        <Button variant="outline" size="sm" onClick={() => addRegion('entry_region_order')}><Plus size={14} /> 添加地区</Button>
                      </div>
                    </>
                  )}
                </div>
                <div className="plan-ordering-group">
                  <h4>同地区内入口顺序</h4>
                  <p className="muted">拖拽调整每个入口组的顺序；入口不能跨越地区。</p>
                  {entryKeys.length === 0 ? (
                    <p className="muted">没有可排序的入口。</p>
                  ) : (
                    <SortableList items={entryKeyList} onReorder={setEntryOrder} renderRow={(key, index) => {
                      const entry = entryKeys.find(e => e.key === key)
                      return (
                        <>
                          <span className="plan-ordering-index">{index + 1}</span>
                          <span className="plan-ordering-row-name" title={entry?.label}>{entry?.label || key}</span>
                          <span className="muted" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{entry?.count || 0} 个</span>
                          <Button type="button" variant="ghost" size="icon" disabled={index === 0} onPointerDown={isolateSortableAction} onClick={() => setEntryOrder(moveItem(entryKeyList, index, -1))} aria-label="上移"><ChevronUp size={14} /></Button>
                          <Button type="button" variant="ghost" size="icon" disabled={index === entryKeyList.length - 1} onPointerDown={isolateSortableAction} onClick={() => setEntryOrder(moveItem(entryKeyList, index, 1))} aria-label="下移"><ChevronDown size={14} /></Button>
                        </>
                      )
                    }} />
                  )}
                </div>
              </>
            )}

            {workingPolicy.mode === 'manual' && (
              <>
                <div className="plan-ordering-group">
                  <h4>基础规则</h4>
                  <p className="muted">生成手动顺序和放置未排节点时使用。</p>
                  <Select value={workingPolicy.manual_seed || 'exit_region'} onChange={e => setWorkingPolicy({ ...workingPolicy, manual_seed: e.target.value })}>
                    <option value="exit_region">按出口地区</option>
                    <option value="entry">按入口</option>
                  </Select>
                  {(workingPolicy.manual_seed || 'exit_region') === 'exit_region' && landingSwitch}
                  <div className="plan-ordering-add-region">
                    <Button variant="outline" size="sm" busy={previewing} onClick={() => void generateManualSeed()}><Sparkles size={14} /> 按规则生成手动顺序</Button>
                  </div>
                </div>
                <div className="plan-ordering-group manual-placement-settings">
                  <h4>新增节点处理</h4>
                  <div className="template-radio-list" role="radiogroup" aria-label="新增节点处理方式">
                    <label><input type="radio" name="plan-new-placement" checked={workingPolicy.new_node_placement === 'by_template'} onChange={() => setWorkingPolicy({ ...workingPolicy, version: 2, new_node_placement: 'by_template' })} /> 按当前规则自动插入</label>
                    <label><input type="radio" name="plan-new-placement" checked={workingPolicy.new_node_placement === 'append'} onChange={() => setWorkingPolicy({ ...workingPolicy, version: 2, new_node_placement: 'append' })} /> 追加到末尾</label>
                    <label><input type="radio" name="plan-new-placement" checked={workingPolicy.new_node_placement === 'pending'} onChange={() => setWorkingPolicy({ ...workingPolicy, version: 2, new_node_placement: 'pending' })} /> 进入待排区</label>
                  </div>
                  {workingPolicy.new_node_placement === 'by_template' && (
                    <label className="template-unmatched">无法识别的新节点
                      <Select value={workingPolicy.unmatched_placement || 'append'} onChange={event => setWorkingPolicy({ ...workingPolicy, version: 2, unmatched_placement: event.target.value as 'append' | 'pending' })}>
                        <option value="append">追加到已排序节点末尾</option>
                        <option value="pending">进入待排区</option>
                      </Select>
                    </label>
                  )}
                </div>
              </>
            )}
          </section>

          <section className="plan-ordering-result" aria-label="排序结果">
            <div className="plan-ordering-result-head">
              <div>
                <h4>{isManual ? '手动顺序' : '订阅中的顺序'}</h4>
                <p className="muted">
                  {isManual
                    ? `按住手柄拖拽，或使用行内按钮移动${manualOrder.length ? ` · ${manualOrder.length} 个已排` : ''}`
                    : previewing ? '正在按新规则重新排列…' : policyDirty ? '规则已修改，保存后按此顺序发布' : '当前保存版本的顺序'}
                </p>
              </div>
              {isManual && unplacedNodes.length > 0 && (
                <Button variant="ghost" size="sm" onClick={appendAllUnplaced}><MoveDown size={14} /> 全部追加</Button>
              )}
            </div>

            {isManual ? (
              <>
                {manualOrder.length === 0 ? (
                  <p className="muted">尚未放置节点，点击“按规则生成手动顺序”开始。</p>
                ) : (
                  <SortableList items={manualOrder} onReorder={setManualOrder} renderRow={(key, index) => {
                    const node = (state.nodes || []).find(n => n.key === key)
                    if (!node) return null
                    return (
                      <>
                        <span className="plan-ordering-index">{index + 1}</span>
                        <span className="plan-ordering-row-name" title={node.name}>
                          {node.name}
                          <small className="muted">{[node.exit_region && `出口 ${node.exit_region}`, landingKey(node) && `落地 ${landingLabel(node)}`].filter(Boolean).join(' · ')}</small>
                        </span>
                        <Button type="button" variant="ghost" size="icon" disabled={index === 0} onPointerDown={isolateSortableAction} onClick={() => moveManualToEdge(key, true)} aria-label="移到顶部"><MoveUp size={14} /></Button>
                        <Button type="button" variant="ghost" size="icon" disabled={index === 0} onPointerDown={isolateSortableAction} onClick={() => moveManual(key, -1)} aria-label="上移"><ArrowUp size={14} /></Button>
                        <Button type="button" variant="ghost" size="icon" disabled={index === manualOrder.length - 1} onPointerDown={isolateSortableAction} onClick={() => moveManual(key, 1)} aria-label="下移"><ArrowDown size={14} /></Button>
                        <Button type="button" variant="ghost" size="icon" disabled={index === manualOrder.length - 1} onPointerDown={isolateSortableAction} onClick={() => moveManualToEdge(key, false)} aria-label="移到底部"><MoveDown size={14} /></Button>
                        <Button type="button" variant="ghost" size="icon" onPointerDown={isolateSortableAction} onClick={() => removeManual(key)} aria-label="移出顺序"><Trash2 size={14} /></Button>
                      </>
                    )
                  }} />
                )}
                {unplacedNodes.length > 0 && (
                  <div className="plan-ordering-unplaced">
                    <h4>待排节点（{unplacedNodes.length}）</h4>
                    {unplacedNodes.map(node => (
                      <div key={node.key} className="plan-ordering-result-row">
                        <span className="plan-ordering-row-name">{node.name} <Badge variant="outline">待排</Badge></span>
                        <Button variant="outline" size="sm" onClick={() => appendUnplaced(node.key)}>追加到末尾</Button>
                      </div>
                    ))}
                  </div>
                )}
              </>
            ) : resultNodes ? (
              <OrderingResultList
                nodes={resultNodes}
                groupByRegion={workingPolicy.mode === 'exit_region'}
                groupByLanding={workingPolicy.mode === 'exit_region' && Boolean(workingPolicy.group_by_landing)}
                landingLabel={landingLabel}
                entryLabel={node => node.entry_name || serverName(node.entry_server_id) || node.entry_key || '未解析入口'}
              />
            ) : (
              <p className="muted">正在生成新顺序…</p>
            )}

            {previewWarnings.length > 0 && (
              <div className="plan-ordering-warnings">
                {previewWarnings.map((w, i) => <p key={i} className="muted">{w}</p>)}
              </div>
            )}
          </section>
        </div>
      )}

      {editable && (
        <div className="plan-ordering-actions">
          {applying && <span className="muted">正在同步，可继续保存</span>}
          {isManual && <Button variant="outline" size="sm" busy={previewing} onClick={() => void runPreview()}><RefreshCw size={14} /> 预览最终顺序</Button>}
          <Button size="sm" busy={busy} onClick={() => void saveOrdering()}><Save size={14} /> 保存为新版本</Button>
        </div>
      )}

      {isManual && previewNodes && (
        <Dialog isOpen onClose={() => setPreviewNodes(null)} title={`最终顺序（${previewNodes.length} 个节点${previewUnplaced > 0 ? `，${previewUnplaced} 个待排` : ''}）`} size="lg">
          <OrderingResultList nodes={previewNodes} groupByRegion={false} groupByLanding={false} landingLabel={landingLabel} entryLabel={node => node.entry_name || serverName(node.entry_server_id) || node.entry_key || '未解析入口'} showUnplaced />
        </Dialog>
      )}

      <Dialog isOpen={copyOpen} onClose={() => { if (!busy) setCopyOpen(false) }} title="从其他方案复制排序" size="lg" className="signal-order-dialog">
        {error && <p role="alert" className="danger-text">{error}</p>}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 5 }}><span>来源方案</span><Select value={copySourcePlanID} onChange={event => { setCopySourcePlanID(Number(event.target.value)); setCopyPreview(null) }}><option value={0}>选择方案</option>{(data.subscription_plans || []).filter((item: any) => item.id !== plan.id).map((item: any) => <option key={item.id} value={item.id}>{item.name}</option>)}</Select></label>
          <fieldset style={{ border: 0, padding: 0, margin: 0, display: 'grid', gap: 8 }}><legend style={{ fontWeight: 600, marginBottom: 6 }}>复制方式</legend>
            <label><input type="radio" name="copy-order-mode" checked={copyMode === 'copy_rules_preserve_manual'} onChange={() => { setCopyMode('copy_rules_preserve_manual'); setCopyPreview(null) }} /> 复制底层规则，保留本方案人工顺序</label>
            <label><input type="radio" name="copy-order-mode" checked={copyMode === 'copy_rules_rebuild'} onChange={() => { setCopyMode('copy_rules_rebuild'); setCopyPreview(null) }} /> 复制底层规则，并重新排列本方案</label>
            <label><input type="radio" name="copy-order-mode" checked={copyMode === 'copy_effective_order'} onChange={() => { setCopyMode('copy_effective_order'); setCopyPreview(null) }} /> 接受来源方案当前人工调整</label>
          </fieldset>
          {copyPreview && <div className="card-custom" style={{ padding: 10, maxHeight: 280, overflow: 'auto' }}><strong>复制后顺序</strong>{copyPreview.warnings?.map((warning, index) => <p key={index} style={{ color: 'var(--color-warning)', margin: '6px 0' }}>{warning}</p>)}<ol style={{ margin: '8px 0 0', paddingLeft: 28 }}>{copyPreview.nodes.map(node => <li key={node.key}>{node.name}</li>)}</ol></div>}
          <div className="dialog-actions"><Button variant="ghost" disabled={busy} onClick={() => setCopyOpen(false)}>取消</Button><Button variant="outline" busy={busy} disabled={!copySourcePlanID} onClick={() => void previewCopy()}><RefreshCw size={14} /> 预览</Button><Button busy={busy} disabled={!copySourcePlanID || !copyPreview} onClick={() => void applyCopy()}><Copy size={14} /> 应用快照</Button></div>
        </div>
      </Dialog>
    </div>
  )
}

function OrderingResultList({ nodes, groupByRegion, groupByLanding, landingLabel, entryLabel, showUnplaced }: {
  nodes: OrderingNode[]
  groupByRegion: boolean
  groupByLanding: boolean
  landingLabel: (node: OrderingNode) => string
  entryLabel: (node: OrderingNode) => string
  showUnplaced?: boolean
}) {
  if (nodes.length === 0) return <p className="muted">方案中还没有节点。</p>
  const landingCounts = new Map<string, number>()
  for (const node of nodes) {
    const key = `${node.exit_region || ''}|${landingKey(node)}`
    if (landingKey(node)) landingCounts.set(key, (landingCounts.get(key) || 0) + 1)
  }
  const rows: React.ReactNode[] = []
  let lastRegion: string | null = null
  let lastLanding: string | null = null
  nodes.forEach((node, index) => {
    const region = node.exit_region || ''
    if (groupByRegion && region !== lastRegion) {
      const count = nodes.filter(n => (n.exit_region || '') === region).length
      rows.push(
        <div key={`region-${region}-${index}`} className="plan-ordering-region-head">
          <span>{regionFlagEmoji(region)}</span>
          <strong>{region || '未解析地区'}</strong>
          <span className="muted">{count} 个</span>
        </div>,
      )
      lastRegion = region
      lastLanding = null
    }
    const landing = landingKey(node)
    const landingGroupKey = `${region}|${landing}`
    const multi = groupByLanding && landing !== '' && (landingCounts.get(landingGroupKey) || 0) > 1
    if (multi && landingGroupKey !== lastLanding) {
      rows.push(
        <div key={`landing-${landingGroupKey}-${index}`} className="plan-ordering-landing-head">
          落地 {landingLabel(node)} · {landingCounts.get(landingGroupKey)} 条路径
        </div>,
      )
    }
    lastLanding = multi ? landingGroupKey : null
    rows.push(
      <div key={node.key} className={`plan-ordering-result-row${multi ? ' is-landing-member' : ''}${!node.renderable ? ' is-unassigned' : ''}`}>
        <span className="plan-ordering-index">{index + 1}</span>
        <span className="plan-ordering-row-name" title={node.name}>
          {node.name}
          <small className="muted">{entryLabel(node)} → {landingKey(node) ? landingLabel(node) : node.exit_region || '未解析落地'}</small>
        </span>
        {showUnplaced && node.manual_position === undefined && <Badge variant="outline">待排</Badge>}
        {!node.renderable && <Badge variant="secondary">未分配</Badge>}
        {node.renderable && node.warning && <Badge variant="secondary">{node.warning}</Badge>}
      </div>,
    )
  })
  return <div className="plan-ordering-result-list">{rows}</div>
}

function regionFlagEmoji(code?: string) {
  const value = String(code || '').toUpperCase()
  if (!/^[A-Z]{2}$/.test(value)) return '🌐'
  const offset = 127397
  return String.fromCodePoint(...value.split('').map(char => char.charCodeAt(0) + offset))
}

function RegionOrderEditor({ list, onChange }: { list: string[]; onChange: (list: string[]) => void }) {
  if (list.length === 0) return <p className="muted" style={{ margin: '8px 0' }}>未配置自定义顺序。</p>
  return (
    <SortableList items={list} onReorder={onChange} renderRow={(code, index) => (
      <>
        <div style={{ flex: 1, display: 'flex', alignItems: 'center', gap: 6 }}>
          <Badge variant="outline" style={{ fontFamily: 'var(--font-mono)', fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 5, padding: '3px 8px' }}>
            <span>{regionFlagEmoji(code)}</span>
            <strong>{code}</strong>
          </Badge>
        </div>
        <Button type="button" variant="ghost" size="icon" disabled={index === 0} onPointerDown={isolateSortableAction} onClick={() => onChange(moveItem(list, index, -1))} aria-label={`上移 ${code}`} title="上移" style={{ width: 28, height: 28 }}><ChevronUp size={14} /></Button>
        <Button type="button" variant="ghost" size="icon" disabled={index === list.length - 1} onPointerDown={isolateSortableAction} onClick={() => onChange(moveItem(list, index, 1))} aria-label={`下移 ${code}`} title="下移" style={{ width: 28, height: 28 }}><ChevronDown size={14} /></Button>
        <Button type="button" variant="ghost" size="icon" onPointerDown={isolateSortableAction} onClick={() => onChange(list.filter(c => c !== code))} aria-label={`移除 ${code}`} title="移除" style={{ width: 28, height: 28, color: 'var(--color-danger)' }}><Trash2 size={14} /></Button>
      </>
    )} />
  )
}

function SortableList({ items, onReorder, renderRow }: {
  items: string[]
  onReorder: (next: string[]) => void
  renderRow: (item: string, index: number) => React.ReactNode
}) {
  const listId = React.useId()
  const sortableId = React.useCallback((item: string) => `${listId}::${item}`, [listId])
  const itemFromSortableId = React.useCallback((id: UniqueIdentifier) => {
    const raw = String(id)
    const prefix = `${listId}::`
    return raw.startsWith(prefix) ? raw.slice(prefix.length) : raw
  }, [listId])
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 8 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  )
  const handleDragEnd = (event: DragEndEvent) => {
    const { active, over } = event
    if (!over || active.id === over.id) return
    const oldIndex = items.indexOf(itemFromSortableId(active.id))
    const newIndex = items.indexOf(itemFromSortableId(over.id))
    if (oldIndex === -1 || newIndex === -1) return
    onReorder(arrayMove(items, oldIndex, newIndex))
  }
  return (
    <DndContext id={listId} sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
      <SortableContext items={items.map(sortableId)} strategy={verticalListSortingStrategy}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {items.map((item, index) => (
            <SortableRow key={item} id={sortableId(item)}>{renderRow(item, index)}</SortableRow>
          ))}
        </div>
      </SortableContext>
    </DndContext>
  )
}

function SortableRow({ id, children }: { id: string; children: React.ReactNode }) {
  const { attributes, listeners, setNodeRef, setActivatorNodeRef, transform, transition, isDragging } = useSortable({ id })
  return (
    <div
      ref={setNodeRef}
      className="sortable-row"
      style={{
        display: 'flex',
        flexDirection: 'row',
        alignItems: 'center',
        gap: 8,
        padding: '6px 12px',
        minHeight: 38,
        borderRadius: 'var(--radius-md)',
        background: 'var(--surface-solid)',
        border: '1px solid var(--border)',
        transform: CSS.Transform.toString(transform),
        transition,
        opacity: isDragging ? 0.6 : 1,
        position: 'relative',
        zIndex: isDragging ? 20 : undefined,
      }}
    >
      <button
        ref={setActivatorNodeRef}
        type="button"
        className="sortable-handle"
        aria-label="拖拽排序"
        title="拖拽排序；也可使用上移/下移按钮"
        {...attributes}
        {...listeners}
      >
        <GripVertical size={14} />
      </button>
      {children}
    </div>
  )
}
