import { useState } from 'react'
import { useCoalescedReadRequest } from './request-coalesce'
import type { AuditClient } from './audit-changes'
type Status = { status: string; pending_event_count: number | null; pending_inbox_reports: number | null; pending_evaluations: number | null; pending_notifications: number | null; last_snapshot_time: string | null; degradation: string[]; collection_mode: string; audit_enabled: boolean }
export function AuditStatus({ client, enabled, revision }: { client: AuditClient; enabled: boolean; revision: number }) {
 const [value,setValue]=useState<Status|null>(null)
 const [error,setError]=useState(false)
 useCoalescedReadRequest(`audit-status:${revision}`,signal=>client.request('/audit/status',{signal}),{onSuccess:(v:Status)=>{setValue(v);setError(false)},onError:()=>setError(true)},{enabled})
 if(error)return <section className="audit-console-banner audit-console-status"><div><p role="alert">采集状态暂不可用，不代表没有积压或风险。</p></div></section>
 if(!value)return <section className="audit-console-banner audit-console-status"><div><p role="status">正在读取采集状态…</p></div></section>
 const degradation:Record<string,string>={snapshots_missing:'尚无快照',snapshots_stale_or_incomplete:'快照已过期或采集不完整',snapshot_read_budget_exceeded:'快照统计容量受限',pending_event_count_read_budget_exceeded:'待处理事件统计容量受限',pending_evaluations_read_budget_exceeded:'待评估账号统计容量受限',evaluation_read_budget_exceeded:'待评估账号统计容量受限',pending_notifications_read_budget_exceeded:'待发送通知统计容量受限',inbox_read_budget_exceeded:'待接收报告统计容量受限',inbox_capacity_reached:'待接收报告已达到容量上限'}
 const collectionMode = value.collection_mode==='light'?'轻量采集':value.collection_mode==='standard'?'标准采集':'临时诊断'
 const title = value.audit_enabled ? `行为审计已启用 · ${collectionMode} · 仅告警` : '行为审计已关闭 · 历史只读'
 return <section aria-label="审计状态" className="audit-console-banner audit-console-status"><div><strong>{title}</strong><p>记录异常并通知管理员，不因行为评分自动限制账号。已有访问限制、配额和独立请求限流不受影响。</p><div className="audit-console-status-meta"><span>最新快照：</span><time>{value.last_snapshot_time||'待评估'}</time></div><dl className="audit-console-status-stats">{[['待处理事件：',value.pending_event_count],['待接收报告：',value.pending_inbox_reports],['待评估账号：',value.pending_evaluations],['待发送通知：',value.pending_notifications]].map(([label,n])=><div key={String(label)}><dt>{label}</dt><dd>{n??'不可用'}</dd></div>)}</dl>{value.degradation?.length>0&&<p className="audit-console-status-note">采集提示：{value.degradation.map(r=>degradation[r]||r).join('；')}</p>}</div></section>
}
