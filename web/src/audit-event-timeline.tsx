import { useState } from 'react'
import { useCoalescedReadRequest } from './request-coalesce'
import type { AuditClient } from './audit-changes'
export function AuditEventTimeline({ client, eventID, revision }: { client: AuditClient; eventID: number; revision: number }) {
  const [items, setItems] = useState<Array<{ id: number; actor: string; reason: string; status: string; created_at: number; execution_status: string }>>([])
  const [offset, setOffset] = useState(0)
  const [next, setNext] = useState<number | null>(null)
  const [error, setError] = useState(false)
  const [loading, setLoading] = useState(false)
  const path = `/audit/executions?event_id=${eventID}&limit=20&offset=${offset}`
  useCoalescedReadRequest(`${path}&revision=${revision}`, signal => client.request(path, { signal }), { onStart: () => { setLoading(true); setError(false); setItems([]); setNext(null) }, onSuccess: result => { setItems(result.items || []); setNext(result.next_offset) }, onError: () => setError(true), onSettled: () => setLoading(false) })
  const names: Record<string, string> = { pending: '待确认', observing: '观察中', handled: '已处置', closed: '已关闭', false_positive: '误报' }
  return <section className="audit-config-section audit-detail-section" aria-labelledby={`audit-timeline-title-${eventID}`}>
    <header className="audit-config-head"><div><h3 id={`audit-timeline-title-${eventID}`}>处理时间线</h3></div></header>
    {loading ? <p role="status" className="audit-config-muted">正在读取处理记录…</p> : error ? <p role="alert" className="form-error">时间线读取失败。</p> : !items.length ? <p className="audit-config-empty">暂无人工处理记录。</p> : (
      <ol className="audit-timeline-list">
        {items.map(i => (
          <li key={i.id}>
            <div className="audit-timeline-meta">
              <time>{new Date(i.created_at * 1000).toLocaleString()}</time>
              <span className="audit-timeline-actor">{i.actor}</span>
              <span className="audit-facts-badge is-unknown">{names[i.status] || '未知状态'}</span>
            </div>
            <p className="audit-timeline-reason">{i.reason}</p>
            <small className="audit-config-muted">{i.execution_status === 'applied' ? '处理记录已保存（不代表节点访问限制）' : i.execution_status}</small>
          </li>
        ))}
      </ol>
    )}
    <footer className="audit-config-actions">
      <button type="button" className="ghost" disabled={loading || !offset} onClick={() => setOffset(Math.max(0, offset - 20))}>较新记录</button>
      <button type="button" className="ghost" disabled={loading || next == null} onClick={() => setOffset(next!)}>较早记录</button>
    </footer>
  </section>
}
