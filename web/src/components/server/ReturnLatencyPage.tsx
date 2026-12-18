import type { ToastNotify } from "../ui/use-error-toast"
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Activity, History, Pencil, Plus, Search, Settings2, Trash2 } from 'lucide-react'
import { Dialog } from '../ui/dialog'
import { ProbeMonitors } from './ProbeMonitors'
import { ProbeDDNS } from './ProbeDDNS'
import { GlobalProbes } from './GlobalProbes'
import { Select } from '../ui/select'
import type { LatencyProbePreset, LatencyProbeTask, Server } from '../proxy-path/types'
import { ReturnLatencySettings, type LatencyProbeTaskAssignmentChange } from './ReturnLatencySettings'
import { ReturnLatencyTaskForm, familyApplicable, familyName, targetLabel } from './ReturnLatencyTaskForm'
import { RegionFlag, serverRegionCode } from '../ui/RegionFlag'
import { useRegisterPageRefresh } from '../../page-refresh-context'
import { readTabViewOption, writeTabViewOption } from '../../browser-storage'

type Client = { request: (path: string, init?: RequestInit) => Promise<any>; requestV2?: (path: string, init?: RequestInit) => Promise<any> }
type Notice = { kind: 'success' | 'error'; text: string }

const formatInterval = (seconds: number) => {
  if (!seconds) return '未设置'
  if (seconds % 3600 === 0) return `${seconds / 3600} 小时`
  if (seconds % 60 === 0) return `${seconds / 60} 分钟`
  return `${seconds} 秒`
}

const probeTabs = ['targets', 'nodes', 'global', 'routes', 'quality', 'ddns'] as const
type ProbeTab = typeof probeTabs[number]

export function ReturnLatencyPage({ servers, client, loading, canManage, onRefresh, renderHistory, credentials = [], notify }: {
  notify?: ToastNotify
  servers: Server[]
  client: Client
  loading?: boolean
  canManage: boolean
  onRefresh: () => void | Promise<unknown>
  renderHistory: (server: Server, onClose: () => void) => ReactNode
  credentials?: { id: number; name: string; provider: string; enabled: boolean; verified_at?: string; zones?: { zone_name: string }[] }[]
}) {
  const [tasks, setTasks] = useState<LatencyProbeTask[]>([])
  const [tasksState, setTasksState] = useState<{ loading: boolean; error: string }>({ loading: true, error: '' })
  const [resource, setResource] = useState<{ presets: LatencyProbePreset[]; loading: boolean; error: string }>({ presets: [], loading: true, error: '' })
  const [resourceRevision, setResourceRevision] = useState(0)
  const [taskRevision, setTaskRevision] = useState(0)
  const [editing, setEditing] = useState<{ open: boolean; task: LatencyProbeTask | null }>({ open: false, task: null })
  const [settingsServer, setSettingsServer] = useState<Server | null>(null)
  const [historyID, setHistoryID] = useState<number | null>(null)
  const [view, setViewState] = useState<ProbeTab>(() => readTabViewOption('return-latency.view', probeTabs, 'targets'))
  const setView = (next: ProbeTab) => {
    setViewState(next)
    writeTabViewOption('return-latency.view', next)
  }
  const [monitorToolbar, setMonitorToolbar] = useState<HTMLDivElement | null>(null)
  const monitorView = view === 'routes' || view === 'quality' || view === 'global'
  const [taskQuery, setTaskQuery] = useState('')
  const [methodFilter, setMethodFilter] = useState('all')
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState('all')
  const [notice, setNotice] = useState<Notice | null>(null)
  const [busy, setBusy] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<LatencyProbeTask | null>(null)
  const busyRef = useRef(false)
  // Success feedback is transient; only errors stay on the page until the next action.
  const report = useCallback((next: Notice) => {
    if (notify && next.kind === 'success') { setNotice(null); notify(next.text, 'success') }
    else setNotice(next)
  }, [notify])
  useEffect(() => {
    setNotice(null)
    document.getElementById(`probe-${view}-tab`)?.scrollIntoView?.({ inline: 'nearest', block: 'nearest' })
  }, [view])

  const online = useCallback((server: Server) => Boolean(server.agent_id) && server.status === 'online', [])
  const historyServer = servers.find(server => server.id === historyID)
  const serverByID = useMemo(() => new Map(servers.map(server => [server.id, server])), [servers])

  useEffect(() => {
    const controller = new AbortController()
    setResource(current => ({ ...current, loading: true, error: '' }))
    void client.request('/latency-probe-resource', { signal: controller.signal }).then(result => {
      if (!controller.signal.aborted) setResource({ presets: result.presets || [], loading: false, error: '' })
    }).catch(error => {
      if (!controller.signal.aborted) setResource(current => ({ ...current, loading: false, error: error?.message || '目标资源加载失败' }))
    })
    return () => controller.abort()
  }, [client, resourceRevision])

  useEffect(() => {
    const controller = new AbortController()
    setTasksState({ loading: true, error: '' })
    void client.request('/latency-probe-tasks', { signal: controller.signal }).then(result => {
      if (controller.signal.aborted) return
      setTasks(result.latency_probe_tasks || [])
      setTasksState({ loading: false, error: '' })
    }).catch(error => {
      if (!controller.signal.aborted) setTasksState({ loading: false, error: error?.message || '探测任务加载失败' })
    })
    return () => controller.abort()
  }, [client, taskRevision])

  const reloadTasks = () => setTaskRevision(current => current + 1)
  useRegisterPageRefresh(() => {
    reloadTasks()
    setResourceRevision(current => current + 1)
  })
  const guard = async (action: () => Promise<void>) => {
    if (busyRef.current) return
    busyRef.current = true
    setBusy(true)
    try { await action() } finally { busyRef.current = false; setBusy(false) }
  }

  const saveTask = async (payload: Omit<LatencyProbeTask, 'id' | 'created_at' | 'updated_at'>) => {
    const target = editing.task
    await client.request(target ? `/latency-probe-tasks/${target.id}` : '/latency-probe-tasks', {
      method: target ? 'PATCH' : 'POST',
      body: JSON.stringify(payload),
    })
    setEditing({ open: false, task: null })
    report({ kind: 'success', text: target ? '任务已更新，等待 Agent 同步。' : '任务已创建，等待 Agent 同步。' })
    reloadTasks()
  }

  const deleteTask = (task: LatencyProbeTask) => void guard(async () => {
    try {
      await client.request(`/latency-probe-tasks/${task.id}`, { method: 'DELETE' })
      report({ kind: 'success', text: `已删除任务「${task.name}」。` })
      setDeleteTarget(null)
      reloadTasks()
    } catch (error: any) {
      setNotice({ kind: 'error', text: error?.message || '删除失败，请重试' })
    }
  })

  const toggleTask = (task: LatencyProbeTask) => void guard(async () => {
    try {
      await client.request(`/latency-probe-tasks/${task.id}`, { method: 'PATCH', body: JSON.stringify({ enabled: !task.enabled }) })
      reloadTasks()
    } catch (error: any) {
      setNotice({ kind: 'error', text: error?.message || '操作失败，请重试' })
    }
  })

  const saveServerSettings = async (server: Server, patch: Partial<Server>, taskChanges?: LatencyProbeTaskAssignmentChange) => {
    await client.request(`/servers/${server.id}`, { method: 'PATCH', body: JSON.stringify(patch) })
    if (taskChanges) {
      const applyMembership = async (taskID: number, addServer: boolean) => {
        const task = tasks.find(item => item.id === taskID)
        if (!task) return
        const serverIDs = addServer ? [...task.server_ids, server.id] : task.server_ids.filter(id => id !== server.id)
        await client.request(`/latency-probe-tasks/${taskID}`, { method: 'PATCH', body: JSON.stringify({ server_ids: serverIDs }) })
      }
      for (const taskID of taskChanges.addTaskIDs) await applyMembership(taskID, true)
      for (const taskID of taskChanges.removeTaskIDs) await applyMembership(taskID, false)
      reloadTasks()
    }
    setSettingsServer(null)
    report({ kind: 'success', text: `已保存 ${server.name} 的探测参数。` })
    await onRefresh()
  }

  const probeNow = (server: Server) => void guard(async () => {
    try {
      const result = await client.request(`/servers/${server.id}/latency-probe`, { method: 'POST', body: JSON.stringify({}) })
      report({ kind: 'success', text: `${server.name}：${result.existing ? '已有探测任务' : '探测已排队'} #${result.task_id}` })
    } catch (error: any) {
      setNotice({ kind: 'error', text: `${server.name}：${error?.message || '探测失败，请重试'}` })
    }
  })

  const runAll = () => void guard(async () => {
    const eligible = servers.filter(server => online(server) && server.latency_probe_enabled && tasks.some(task => task.enabled && task.server_ids.includes(server.id)))
    if (!eligible.length) {
      setNotice({ kind: 'error', text: '没有可立即执行的服务器：请确认 Agent 在线、已启用自动探测，并已被任务选中。' })
      return
    }
    let ok = 0
    let failed = 0
    for (const server of eligible) {
      try { await client.request(`/servers/${server.id}/latency-probe`, { method: 'POST', body: JSON.stringify({}) }); ok += 1 } catch { failed += 1 }
    }
    report({ kind: failed ? 'error' : 'success', text: `已触发 ${ok} 台服务器的探测${failed ? `，${failed} 台失败` : ''}。` })
    await onRefresh()
  })

  const taskCountByServer = useMemo(() => {
    const counts = new Map<number, number>()
    tasks.forEach(task => task.server_ids.forEach(id => counts.set(id, (counts.get(id) || 0) + 1)))
    return counts
  }, [tasks])

  const visibleServers = servers.filter(server => {
    const matches = `${server.name} ${server.id} ${server.public_ipv4 || ''} ${server.public_ipv6 || ''}`.toLowerCase().includes(query.trim().toLowerCase())
    if (!matches) return false
    if (filter === 'online') return online(server)
    if (filter === 'enabled') return server.latency_probe_enabled
    if (filter === 'disabled') return !server.latency_probe_enabled
    if (filter === 'assigned') return (taskCountByServer.get(server.id) || 0) > 0
    return true
  })

  const visibleTasks = tasks.filter(task => (methodFilter === 'all' || task.method === methodFilter) && `${task.name} ${task.address} ${task.province} ${task.carrier}`.toLowerCase().includes(taskQuery.trim().toLowerCase()))
  return <section className="panel return-latency-page" aria-label="拨测任务">
    <div className="panel-body">
      <div className="network-probe-header">
        <div className="network-probe-tabs" role="tablist" aria-label="拨测任务视图">
          {probeTabs.map((tab, index) => <button key={tab} id={`probe-${tab}-tab`} type="button" role="tab" aria-selected={view === tab} aria-controls={`probe-${tab}-panel`} tabIndex={view === tab ? 0 : -1} onClick={() => setView(tab)} onKeyDown={event => {
            if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return
            event.preventDefault()
            const next = probeTabs[event.key === 'Home' ? 0 : event.key === 'End' ? probeTabs.length - 1 : (index + (event.key === 'ArrowRight' ? 1 : probeTabs.length - 1)) % probeTabs.length]
            setView(next); document.getElementById(`probe-${next}-tab`)?.focus()
          }}>{{ targets: '连通性', nodes: '服务器', global: '全球拨测', routes: '路由监控', quality: 'IP 质量', ddns: 'DDNS' }[tab]}</button>)}
        </div>
        {(view === 'targets' || view === 'nodes') && <div className="return-latency-toolbar">
          <button type="button" className="primary" disabled={!canManage} onClick={() => setEditing({ open: true, task: null })}><Plus size={15} aria-hidden="true" />创建探测任务</button>
          <button type="button" className="ghost" disabled={busy || !canManage || !tasks.length} onClick={runAll}><Activity size={15} aria-hidden="true" />立即探测</button>
        </div>}
        {(monitorView || view === 'ddns') && <div className="return-latency-toolbar" ref={setMonitorToolbar} />}
      </div>
      {(view === 'targets' || view === 'nodes') && notice && <p className={notice.kind === 'error' ? 'danger-text' : 'muted'} role="status">{notice.text}</p>}
      {view === 'targets' && resource.error && <p className="muted" role="status">预设目标暂不可用，仍可手动创建任务。 <button type="button" className="ghost" disabled={resource.loading} onClick={() => setResourceRevision(current => current + 1)}>重新加载</button></p>}
      {view === 'targets' && <section id="probe-targets-panel" role="tabpanel" aria-labelledby="probe-targets-tab" className="return-latency-tasks">
        <div className="return-latency-filters">
          <div className="return-latency-search"><Search size={15} aria-hidden="true" /><input type="search" aria-label="搜索探测任务" placeholder="搜索名称或目标地址" value={taskQuery} onChange={event => setTaskQuery(event.target.value)} /></div>
          <Select aria-label="探测方式筛选" value={methodFilter} onChange={event => setMethodFilter(event.target.value)}><option value="all">全部方式</option><option value="tcp">TCP</option><option value="icmp">Ping</option><option value="http">HTTP</option></Select>
        </div>
        {tasksState.error && <p className="danger-text" role="alert">{tasksState.error} <button type="button" className="ghost" onClick={reloadTasks}>重试</button></p>}
        {tasksState.loading && !tasks.length ? <p className="muted" role="status">正在加载探测任务…</p> : tasksState.error && !tasks.length ? null : !tasks.length ? <div className="latency-empty-state">
          <p>还没有探测任务</p>
          <p className="muted">填写目标地址，选择 TCP、Ping 或 HTTP，再指定执行节点和探测间隔。</p>
          <button type="button" className="primary" disabled={!canManage} onClick={() => setEditing({ open: true, task: null })}><Plus size={15} aria-hidden="true" />创建探测任务</button>
        </div> : !visibleTasks.length ? <div className="latency-empty-state"><p>没有匹配的探测任务</p><button type="button" className="ghost" onClick={() => { setTaskQuery(''); setMethodFilter('all') }}>清除筛选</button></div> : <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="探测任务列表"><table className="network-probe-table">
          <thead><tr><th scope="col">名称 / 目标地址</th><th scope="col">方式</th><th scope="col">间隔</th><th scope="col">执行节点</th><th scope="col">任务状态</th><th scope="col" className="network-probe-actions-heading">操作</th></tr></thead>
          <tbody>{visibleTasks.map(task => {
            const assigned = task.server_ids.map(id => serverByID.get(id)).filter(Boolean) as Server[]
            const inapplicable = assigned.filter(server => !familyApplicable(server, task.family)).length
            const live = assigned.filter(server => online(server) && server.latency_probe_enabled && familyApplicable(server, task.family)).length
            return <tr key={task.id} className="probe-task-card">
              <td><strong>{task.name}</strong><span className="probe-task-target">{task.address ? `${task.address}${task.method === 'tcp' ? `:${task.port}` : ''}` : task.preset_id ? targetLabel(task.province, task.carrier) : '预设已下线，请编辑后重新选择'}</span></td>
              <td data-label="方式"><span className="probe-task-badge">{task.method === 'http' ? 'HTTP' : task.method === 'icmp' ? 'Ping' : 'TCP'}</span><span className="probe-task-badge">{familyName(task.family)}</span></td>
              <td data-label="间隔">{formatInterval(task.interval_seconds)}</td>
              <td data-label="执行节点" title={assigned.map(server => server.name).join('、')}>{assigned.length} 台<small className="muted">{live} 台可执行{inapplicable ? ` · ${inapplicable} 台不适用` : ''}</small></td>
              <td data-label="任务状态"><span className={`probe-task-badge ${task.enabled ? assigned.length ? 'online' : 'warning' : 'unregistered'}`}>{task.enabled ? assigned.length ? '已启用' : '待分配' : '已停用'}</span></td>
              <td><div className="probe-task-card-actions">
                <button type="button" className="ghost" aria-label={`编辑 ${task.name}`} disabled={!canManage || busy} onClick={() => setEditing({ open: true, task })}><Pencil size={14} aria-hidden="true" />编辑</button>
                <button type="button" className="ghost" disabled={!canManage || busy} onClick={() => toggleTask(task)}>{task.enabled ? '停用' : '启用'}</button>
                <button type="button" className="ghost danger" aria-label={`删除 ${task.name}`} disabled={!canManage || busy} onClick={() => setDeleteTarget(task)}><Trash2 size={14} aria-hidden="true" />删除</button>
              </div></td>
            </tr>
          })}</tbody>
        </table></div>}
      </section>}

      {(view === 'routes' || view === 'quality') && <section id={`probe-${view}-panel`} role="tabpanel" aria-labelledby={`probe-${view}-tab`}><ProbeMonitors key={view} client={client} servers={servers} kind={view === 'routes' ? 'route' : 'ip_quality'} canManage={canManage} toolbarSlot={monitorToolbar} notify={notify} presets={view === 'routes' ? resource.presets : undefined} presetsLoading={view === 'routes' ? resource.loading : false} presetsError={view === 'routes' ? resource.error : ''} onReloadPresets={view === 'routes' ? () => setResourceRevision(current => current + 1) : undefined} latencyTasks={view === 'routes' ? tasks : undefined} /></section>}
      {view === 'global' && <section id="probe-global-panel" role="tabpanel" aria-labelledby="probe-global-tab"><GlobalProbes client={client} servers={servers} canManage={canManage} toolbarSlot={monitorToolbar} notify={notify} /></section>}
      {view === 'ddns' && <section id="probe-ddns-panel" role="tabpanel" aria-labelledby="probe-ddns-tab"><ProbeDDNS toolbarSlot={monitorToolbar} notify={notify} client={client} servers={servers} credentials={credentials} canManage={canManage} /></section>}
      {view === 'nodes' && <section id="probe-nodes-panel" role="tabpanel" aria-labelledby="probe-nodes-tab" className="return-latency-servers">
        <div className="return-latency-filters">
          <div className="return-latency-search">
            <Search size={15} aria-hidden="true" />
            <input type="search" aria-label="搜索服务器" placeholder="搜索名称、IP 或编号" value={query} onChange={event => setQuery(event.target.value)} />
          </div>
          <Select aria-label="服务器筛选" value={filter} onChange={event => setFilter(event.target.value)}>
            <option value="all">全部服务器</option>
            <option value="assigned">已分配任务</option>
            <option value="online">Agent 在线</option>
            <option value="enabled">已启用探测</option>
            <option value="disabled">未启用探测</option>
          </Select>
        </div>
        <div className="return-latency-server-list" aria-busy={loading}>
          {loading && !servers.length ? <p className="muted" role="status">正在加载服务器…</p> : !servers.length ? <p className="muted">暂无服务器，请先在服务器管理中添加。</p> : !visibleServers.length ? <div className="latency-empty-state">
            <p>没有匹配的服务器</p>
            <button type="button" className="ghost" onClick={() => { setQuery(''); setFilter('all') }}>清除筛选</button>
          </div> : <div className="network-probe-table-scroll" tabIndex={0} role="region" aria-label="节点状态列表"><table className="network-probe-table">
            <thead><tr><th scope="col">节点</th><th scope="col">连接状态</th><th scope="col">公网探测</th><th scope="col">任务</th><th scope="col">自动探测</th><th scope="col" className="network-probe-actions-heading">操作</th></tr></thead>
            <tbody>{visibleServers.map(server => <tr className="return-latency-server" key={server.id}>
              <td>
                <div className="return-latency-server-cell" title={server.public_ipv4 || server.public_ipv6 || undefined}>
                  <RegionFlag code={serverRegionCode(server)} size={18} />
                  <strong>{server.name}</strong>
                </div>
              </td>
              <td data-label="连接状态"><span className={`probe-server-status ${online(server) ? 'online' : server.agent_id ? 'offline' : 'unregistered'}`}>{online(server) ? '在线' : server.agent_id ? '离线' : '未接入'}</span></td>
              <td data-label="公网探测">{!online(server) ? '—' : !server.latency_probe_enabled ? '未启用' : server.connectivity_status === 'available' ? `${server.connectivity_latency_ms ?? 0} ms` : server.connectivity_status === 'unavailable' ? '不可达' : '等待结果'}</td>
              <td data-label="任务">{taskCountByServer.get(server.id) || 0} 个</td>
              <td data-label="自动探测">{server.latency_probe_enabled ? '已启用' : '已关闭'}</td>
              <td><div className="return-latency-row-actions">
                <button type="button" className="ghost" disabled={!canManage || busy} onClick={() => setSettingsServer(server)}><Settings2 size={14} aria-hidden="true" />探测参数</button>
                <button type="button" className="ghost" disabled={!canManage || busy || !online(server) || !server.latency_probe_enabled} onClick={() => probeNow(server)}><Activity size={14} aria-hidden="true" />立即探测</button>
                <button type="button" className="ghost" onClick={() => setHistoryID(server.id)}><History size={14} aria-hidden="true" />历史</button>
              </div></td>
            </tr>)}</tbody>
          </table></div>}
        </div>
      </section>}
    </div>
    <Dialog isOpen={editing.open} onClose={() => setEditing({ open: false, task: null })} title={editing.task ? '编辑探测任务' : '创建探测任务'} size="xl" className="probe-task-dialog probe-task-editor-dialog">
      <ReturnLatencyTaskForm
        key={editing.task?.id ?? 'new'}
        task={editing.task}
        presets={resource.presets}
        servers={servers}
        loading={resource.loading}
        error={resource.error}
        disabled={!canManage}
        onSubmit={saveTask}
        onCancel={() => setEditing({ open: false, task: null })}
      />
    </Dialog>
    <Dialog isOpen={Boolean(settingsServer)} onClose={() => setSettingsServer(null)} title={settingsServer ? `${settingsServer.name} · 探测参数` : '探测参数'} size="lg" className="probe-settings-dialog">
      {settingsServer && <ReturnLatencySettings key={settingsServer.id} server={settingsServer} tasks={tasks} disabled={!canManage} onSave={(patch, taskChanges) => saveServerSettings(settingsServer, patch, taskChanges)} onCancel={() => setSettingsServer(null)} />}
    </Dialog>
    <Dialog isOpen={Boolean(deleteTarget)} onClose={() => { if (!busy) setDeleteTarget(null) }} title="删除探测任务" footer={<>
      <button type="button" className="ghost" disabled={busy} onClick={() => setDeleteTarget(null)}>取消</button>
      <button type="button" className="danger" disabled={busy} onClick={() => { if (deleteTarget) deleteTask(deleteTarget) }}>{busy ? '删除中…' : '确认删除'}</button>
    </>}>
      <p>删除「{deleteTarget?.name}」及其节点分配？</p>
      {notice?.kind === 'error' && <p className="danger-text" role="alert">{notice.text}</p>}
    </Dialog>
    {historyServer && renderHistory(historyServer, () => setHistoryID(null))}
  </section>
}
