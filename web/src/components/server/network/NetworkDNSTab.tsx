import React, { useEffect, useRef, useState } from 'react'
import { Select } from '../../ui/select'
import { Switch } from '../../ui/switch'
import { FormField } from '../../ui/form-field'
import { dnsPolicyErrorText, dnsPolicyStatus, dnsPolicyStatusLabel } from '../../../dns-status'
import { DNSResolverFields, dnsResolverDraft, dnsResolverPayload } from './DNSResolverFields'
import type { Server } from '../../proxy-path/types'

type DNSList = { id:number; name:string; kind:string; revision:number; candidates:any[]; enabled:boolean; protected?:boolean; owner_server_id?:number }
type ServerDNSPolicy = { server_id:number; encrypted_list_id:number; bootstrap_list_id:number; encrypted_source?:string; bootstrap_source?:string; encrypted_candidates?:any[]|null; bootstrap_candidates?:any[]|null; revision:number; strategy:string; auto_test:string; test_interval_seconds:number; encrypted_selected:any[]|null; bootstrap_selected:any[]|null; last_success_at?:string; last_error:string }
type DNSBenchmarkResult = { encrypted:any; bootstrap:any; status:string; error:string; created_at:string }

function labelValue(v:any){ const m:Record<string,string>={ auto:'跟随服务器', prefer_ipv4:'优先 IPv4', prefer_ipv6:'优先 IPv6', ipv4_only:'仅 IPv4', ipv6_only:'仅 IPv6'}; return m[String(v)]||String(v) }
function formatTableTime(v:string){ const d=new Date(v); if(Number.isNaN(d.getTime())) return v; const pad=(n:number)=>String(n).padStart(2,'0'); return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}` }
function dnsTransportLabel(t:string){ const m:Record<string,string>={ udp:'UDP', tcp:'TCP', dot:'DoT', doh:'DoH', doq:'DoQ'}; return m[t]||t }

function dnsPolicyDraft(policy?: ServerDNSPolicy, lists: DNSList[]=[]){
  return dnsResolverDraft(policy, lists)
}
function DNSGroupStatus({ title, selected, group }: { title:string; selected:any[]|null; group?: any }){
  const best = group?.best_tags?.join(' · ') || '—'
  return <div className="dns-group-status"><strong>{title}</strong><span>当前首选：{selected && selected.length ? selected.map((c:any)=>c.tag||c.server).join(' · ') : '—'}</span><span>测试推荐：{best}</span></div>
}

type NetworkDNSTabProps = { server: Server; policy?: ServerDNSPolicy; lists: DNSList[]; benchmarks: DNSBenchmarkResult[]; client:any; notify?:(m:string,t?:string)=>void; disabled?:boolean; disabledReason?:string }

export function NetworkDNSTab(props: NetworkDNSTabProps) {
  return <NetworkDNSSession key={props.server.id} {...props} />
}

function NetworkDNSSession({ server, policy, lists, benchmarks, client, notify, disabled, disabledReason }: NetworkDNSTabProps) {
  const [draft, setDraft]=useState(()=> dnsPolicyDraft(policy, lists))
  const [baseline, setBaseline]=useState(draft)
  const dirty = JSON.stringify(draft) !== JSON.stringify(baseline)
  const observedRevision = useRef(policy?.revision || 0)
  const [conflict, setConflict] = useState(false)
  const [error, setError] = useState('')
  const busy = useRef(false)
  const active = useRef(true)
  const [working, setWorking]=useState('')
  useEffect(() => { active.current = true; return () => { active.current = false } }, [])
  const latest = benchmarks[0]
  const encryptedList = lists.find(l=> l.id===draft.encryptedListID)
  const bootstrapList = lists.find(l=> l.id===draft.bootstrapListID)
  const status = policy ? dnsPolicyStatus(policy as any, lists) : 'untested'
  const stale = status === 'stale'

  useEffect(() => {
    const revision = policy?.revision || 0
    if (revision < observedRevision.current) return
    if (dirty || busy.current) {
      if (revision !== observedRevision.current) setConflict(true)
      return
    }
    const next = dnsPolicyDraft(policy, lists)
    setDraft(next)
    setBaseline(next)
    observedRevision.current = revision
  }, [policy?.revision, lists])

  const useLatest = () => {
    const next = dnsPolicyDraft(policy, lists)
    setDraft(next)
    setBaseline(next)
    observedRevision.current = policy?.revision || 0
    setConflict(false)
    setError('')
  }

  const save = async()=>{
    const response = await client.request(`/servers/${server.id}/dns-policy`, { method:'PUT', body: JSON.stringify(dnsResolverPayload(draft))})
    return response.dns_policy as ServerDNSPolicy
  }
  const run = async(action:'save'|'test'|'test_and_apply')=>{
    if(busy.current || disabled || conflict) return
    busy.current = true
    setWorking(action)
    setError('')
    const snapshot = draft
    try{
      const saved = await save()
      if (active.current) {
        observedRevision.current = saved.revision
        setBaseline(snapshot)
        setConflict(false)
      }
      if(action!=='save'){
        const result = await client.request(`/servers/${server.id}/dns-test`, { method:'POST', body: JSON.stringify({ action })})
        if (!active.current) return
        if(result.task?.status==='failed'){
          const f = JSON.parse(result.task.result_json||'{}')
          throw new Error(f?.error||f?.message||'暂时无法测试解析服务')
        }
        notify?.(action==='test' ? '解析测试已开始':'解析测试已开始，成功后会自动应用配置','success')
      } else if (active.current) {
        notify?.('服务器 DNS 策略已保存','success')
      }
    } catch(e:unknown){
      if (active.current) setError(e instanceof Error ? e.message : '未能确认本次操作结果，请刷新状态后核实。输入已保留。')
    } finally{ busy.current = false; if (active.current) setWorking('') }
  }

  return (
    <div className="server-dns-tab">
      <div className="dns-status-strip">
        <span className={status==='failed' ? 'has-error':''}><strong>{dnsPolicyStatusLabel(status)}</strong><small>{policy?.last_success_at ? `最后成功 ${formatTableTime(policy.last_success_at)}` : '保存后会按列表顺序使用'}</small></span>
        <span><strong>{draft.hourlyTest ? '每小时自动测试' : '关闭自动测试'}</strong><small>自动测试只更新测试结果，不会修改配置</small></span>
        <span className={status==='failed' ? 'has-error':''}><strong>{status==='degraded' ? '已降级为系统解析' : policy?.last_error ? '最近一次测试失败' : latest?.status==='stale' ? '测试结果已过期':'无异常'}</strong><small>{dnsPolicyErrorText(policy?.last_error, policy) || dnsPolicyErrorText(latest?.error, policy) || '—'}</small></span>
      </div>
      {stale && <div className="access-note warning"><strong>解析服务列表已更新，需要重新测试</strong><span>旧的测试结果已停止使用。</span></div>}
      <div className="dns-group-grid">{policy?.encrypted_list_id ? <DNSGroupStatus title={policy.encrypted_source==='custom' ? '加密解析（自定义）' : '加密解析'} selected={policy?.encrypted_selected||[]} group={latest?.encrypted} /> : <div className="dns-group-status"><strong>加密解析</strong><span>未启用</span><span>仅使用普通解析</span></div>}<DNSGroupStatus title={policy?.bootstrap_source==='custom' ? '基础解析（自定义）' : '基础解析'} selected={policy?.bootstrap_selected||[]} group={latest?.bootstrap} /></div>
      {conflict && <div role="status" className="access-note warning"><strong>DNS 策略已在其他位置更新</strong><span>您的输入已保留。请先查看最新配置，再重新编辑，避免覆盖他人的修改。</span><button type="button" className="ghost" disabled={Boolean(working)} onClick={useLatest}>放弃当前草稿，载入最新配置</button></div>}
      {error && <p role="alert" className="danger-text">{error}</p>}
      <div className="form dns-settings-form labeled-form">
        <DNSResolverFields draft={draft} setDraft={setDraft} lists={lists} policy={policy} disabled={disabled} />
        <FormField label="IP 类型">
          <Select value={draft.strategy} onChange={e=> setDraft({...draft, strategy: e.target.value})} disabled={disabled}>
            <option value="auto">跟随服务器</option>
            <option value="prefer_ipv4">优先 IPv4</option>
            <option value="prefer_ipv6">优先 IPv6</option>
            <option value="ipv4_only">仅 IPv4</option>
            <option value="ipv6_only">仅 IPv6</option>
          </Select>
        </FormField>
        <FormField label="每小时自动测试">
          <Switch checked={draft.hourlyTest} onChange={checked=> setDraft({...draft, hourlyTest: checked})} disabled={disabled} ariaLabel="每小时自动测试" />
        </FormField>
        <div className="dns-list-preview"><span>{encryptedList?.candidates.map((c:any)=> dnsTransportLabel(c.transport)).join(' · ')}</span><span>{bootstrapList?.candidates.map((c:any)=> dnsTransportLabel(c.transport)).join(' · ')}</span></div>
        {disabled && <small className="muted">{disabledReason}</small>}
      </div>
      <div className="server-workspace-actions">
        <button className="ghost" disabled={Boolean(working) || disabled || conflict} onClick={()=> void run('save')}>{working==='save'? '保存中...':'仅保存'}</button>
        <button className="ghost" disabled={Boolean(working) || disabled || conflict} onClick={()=> void run('test')}>{working==='test'? '测试中...':'重新测试'}</button>
        <button disabled={Boolean(working) || disabled || conflict} onClick={()=> void run('test_and_apply')}>{working==='test_and_apply'? '测试中...':'测试并应用'}</button>
      </div>
    </div>
  )
}
