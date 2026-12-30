import React, { useEffect, useState } from 'react'
import { Select } from '../../ui/select'
import { makeUUID } from '../../../shared/browser-utils'

type Policy = { mode: string; monitor: boolean; medium: boolean; deny: string[] }
type Event = { id: string; at: string; last: string; risk: string; reason: string; rpc: string; result: string; count: number; sha256?: string }
type View = {
  desired: { revision: number; policy: Policy }
  status?: { service: string; journal: string; protection: string; channel: boolean; version: string; revision: number; dropped: number }
  online: boolean; received_at?: string; task_status?: string; task_id?: number
  events: Event[]; before?: number
}
const labels: Record<string, string> = {
  missing: '未安装', stopped: '已停止', running: '运行中', off: '未开启', unavailable: '监测不可用', partial: '日志可读 · 部分覆盖',
  configured: '配置已核对，RPC 效果待验证', drift: '防护异常', observe: '仅监测', recommended: '推荐防护', readonly: '严格只读', custom: '自定义',
  high: '高危', medium: '中危', low: '低危', info: '恢复',
}
const controls: Record<string, string> = {
  password: '修改密码', keys_read: '读取授权公钥', keys_add: '添加授权公钥', keys_remove: '删除授权公钥',
  shutdown: '关机与重启', time: '修改系统时间', freeze: '冻结与解冻文件系统',
}
const requiredBlocks = ['exec', 'file_read', 'file_write']
const recommended = [...requiredBlocks, 'password', 'keys_read', 'keys_add', 'keys_remove']
const date = (value: string) => new Date(value).toLocaleString()

export function SystemQGATab({ serverID, client }: { serverID: number; client: { requestV2: (path: string, init?: RequestInit & {readOnly?: boolean}) => Promise<any> } }) {
  const [view, setView] = useState<View>()
  const [draft, setDraft] = useState<Policy>()
  const [page, setPage] = useState(0)
  const [refresh, setRefresh] = useState(0)
  const [risk, setRisk] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const path = '/servers/' + serverID + '/qga'
  useEffect(() => {
    const abort = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    async function load() {
      try {
        const next: View = await client.requestV2('/query', {method: 'POST', readOnly: true, signal: abort.signal, body: JSON.stringify({capability:'servers.qga.read', arguments:{server_id:serverID, ...(page ? {before:page} : {})}})})
        if (abort.signal.aborted) return
        setView(next)
        setError('')
        if (!page && next.online) timer = setTimeout(load, ['running','pending'].includes(next.task_status || '') ? 3000 : 15000)
      } catch (e) { if (!abort.signal.aborted) setError(e instanceof Error ? e.message : '读取失败') }
    }
    void load()
    return () => { abort.abort(); clearTimeout(timer) }
  }, [client, serverID, page, refresh])
  useEffect(() => { setDraft(undefined); setConfirmed(false) }, [view?.desired.revision])
  const reload = () => { setPage(0); setRefresh(v => v+1) }
  if (!view) return <section className="server-detail-section"><p role="status">{error || '正在读取 QGA 状态…'}</p>{error && <button onClick={reload}>重试</button>}</section>
  const {status, desired, task_status: task} = view
  const policy = draft || desired.policy
  const change = (value: Partial<Policy>) => { setDraft({...policy, ...value}); setConfirmed(false) }
  const pending = task === 'pending' || task === 'running'
  const protect = policy.mode !== 'observe' || desired.policy.mode !== 'observe' || status?.protection === 'configured'
  const save = async () => {
    setBusy(true); setError('')
    try {
      await client.requestV2(path, {method:'POST', body:JSON.stringify({request_id:makeUUID(), policy, revision:desired.revision})})
      setConfirmed(false)
      reload()
    } catch (e) { setError(e instanceof Error ? e.message : '策略提交失败') }
    finally { setBusy(false) }
  }
  const events = view.events.filter(event => !risk || risk === event.risk)
  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify({server_id:serverID,events},null,2)],{type:'application/json'}))
    const a = document.createElement('a')
    a.href = url; a.download = 'qga-'+serverID+'-'+Date.now()+'.json'; a.click()
    setTimeout(() => URL.revokeObjectURL(url),1000)
  }
  return <div className="server-system-settings-tab" aria-busy={busy}>
    <section className="server-detail-section">
      <h3>QEMU Guest Agent</h3>
      {!view.online && <p role="status">Agent 离线，以下为上次上报结果。</p>}
      {!status ? <p>暂无报告，请确认 Linux Agent 已更新并在线。</p> : <>
        <div className="server-detail-grid">
          {Object.entries({'服务':labels[status.service] || '未知','版本':status.version || '未知','默认 virtio 通道':status.channel ? '存在' : '未发现','journald':labels[status.journal],'防护':labels[status.protection],'队列丢弃':String(status.dropped)}).map(([name,value]) =>
            <div className="server-about-item" key={name}><span className="server-about-label">{name}</span><span>{value}</span></div>)}
        </div>
        <p className="muted">最后上报 {view.received_at && date(view.received_at)} · 日志可能缺少调用或返回结果。</p>
        {status.revision !== desired.revision && <p role="status">Agent 尚未确认当前策略版本。</p>}
      </>}
      {error && <p role="alert">{error}</p>}
      <div className="server-workspace-actions"><button className="ghost" onClick={reload}>刷新最新记录</button></div>
    </section>
    <section className="server-detail-section">
      <h3>监测与防护 · 期望模式为{labels[desired.policy.mode]}</h3>
      <label><input type="checkbox" checked={policy.monitor} onChange={e=>change({monitor:e.target.checked})}/> 实时监测 QGA 日志</label>
      <p className="muted">请在管理员的 Telegram 等通知渠道勾选「QGA 安全事件」，接收高危事件、监测异常与恢复。</p>
      <label><input type="checkbox" checked={policy.medium} onChange={e=>change({medium:e.target.checked})}/> 同时通知中危事件</label>
      <Select aria-label="QGA 防护模式" value={policy.mode} onChange={e=>change({mode:e.target.value,deny:e.target.value==='custom' ? recommended : []})}>
        {['observe','recommended','readonly','custom'].map(k=><option key={k} value={k}>{labels[k]}</option>)}
      </Select>
      {policy.mode==='custom' && <fieldset><legend>禁止以下操作</legend>
        <p>始终禁用程序执行和通用文件读写，防止绕过细分权限。</p>
        <div className="server-detail-grid">{Object.entries(controls).map(([k,title])=><label key={k}>
          <input type="checkbox" checked={policy.deny.includes(k)} onChange={e=>change({deny:e.target.checked ? [...policy.deny,k] : policy.deny.filter(v=>v!==k)})}/> {title}
        </label>)}</div>
      </fieldset>}
      {policy.mode==='recommended' && <p>禁止程序与脚本执行、文件读写、密码修改及 SSH 授权公钥读写。</p>}
      {policy.mode==='readonly' && <p>仅允许指定信息查询和同步握手。云平台关机、时间校准及快照冻结可能失效。</p>}
      {protect && <>
        <p>防护变更可能重启 QGA，影响云平台管理和备份。仅支持默认 systemd 服务，需本机管理员预先授权 /etc/qemu/oboard-qga.allow，并保留现有管理员配置。</p>
        <label><input type="checkbox" checked={confirmed} onChange={e=>setConfirmed(e.target.checked)}/> 已了解影响，确认变更防护策略</label>
      </>}
      <div className="server-workspace-actions"><button disabled={!view.online || !status || busy || pending || (protect && !confirmed)} onClick={save}>应用策略</button></div>
      {pending && <p role="status">任务 #{view.task_id} 等待 Agent 执行</p>}
      {task==='failed' && <p role="alert">任务 #{view.task_id} 失败，请检查任务记录和本机授权。</p>}
    </section>
    <section className="server-detail-section">
      <h3>安全事件 · 按接收顺序</h3>
      <div className="server-workspace-actions">
        <Select aria-label="筛选本页风险" value={risk} onChange={e=>setRisk(e.target.value)}>
          <option value="">本页全部级别</option>{['high','medium','low','info'].map(k=><option key={k} value={k}>{labels[k]}</option>)}
        </Select>
        <button disabled={!events.length} className="ghost" onClick={download}>导出本页脱敏记录</button>
      </div>
      {!events.length && <p className="muted">本页没有匹配的事件。</p>}
      {events.map(e=><details key={e.id} style={{overflowWrap:'anywhere',marginBlock:12}}>
        <summary>{date(e.at)} · <strong>{labels[e.risk]} · {e.reason}</strong> · {e.result}{e.count>1 && ' × '+e.count}</summary>
        <p>{e.rpc} · 最后发生于 {date(e.last)}</p>
        {e.sha256 && <p>解码内容 SHA-256 · <code>{e.sha256}</code></p>}
        <p className="muted">事件 ID · {e.id}</p>
      </details>)}
      {view.before && <button className="ghost" onClick={()=>setPage(view.before!)}>更早的事件</button>}
    </section>
  </div>
}
