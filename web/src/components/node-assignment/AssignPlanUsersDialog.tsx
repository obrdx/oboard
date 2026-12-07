import * as React from 'react'
import { Badge } from '../ui/badge'
import { Button } from '../ui/button'
import { Dialog } from '../ui/dialog'
import { Select } from '../ui/select'
import { Input } from '../ui/input'
import { DateTimePicker } from '../ui/datetime-picker'
import { UserPicker, type UserOption } from './UserPicker'

type AnyClient = { request<T = any>(path: string, init?: RequestInit & { readOnly?: boolean }): Promise<T> }

type PlanChangePreview = {
  users_affected: number
  users_unchanged: number
  nodes_added: string[]
  nodes_removed: string[]
  nodes_unchanged: number
  affected_servers: number[]
  affected_paths: number
  task_count: number
  offline_servers: number[]
  capacity_issues: string[]
}

function toLocalInputValue(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function fromLocalInputValue(value: string): string | undefined {
  if (!value) return undefined
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

function fmtDate(iso?: string) {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

export function AssignPlanUsersDialog({ open, defaultPlanID, plans, users, client, notify, onClose, onDone }: {
  open: boolean
  defaultPlanID: number
  plans: { id: number; name: string; enabled?: boolean }[]
  users: UserOption[]
  client: AnyClient
  notify: (message: string, tone?: 'success' | 'error' | 'warning') => void
  onClose: () => void
  onDone: () => void | Promise<void>
}) {
  const [planID, setPlanID] = React.useState(defaultPlanID)
  const [userIDs, setUserIDs] = React.useState<Set<number>>(new Set())
  const [startsAt, setStartsAt] = React.useState('')
  const [expiresAt, setExpiresAt] = React.useState('')
  const [preview, setPreview] = React.useState<PlanChangePreview | null>(null)
  const [expectedPlans, setExpectedPlans] = React.useState<Record<string, number> | null>(null)
  const [previewBusy, setPreviewBusy] = React.useState(false)
  const [applyBusy, setApplyBusy] = React.useState(false)
  const [message, setMessage] = React.useState('')
  const [messageTone, setMessageTone] = React.useState<'success' | 'error' | 'warning'>('success')

  const showMessage = (text: string, tone: 'success' | 'error' | 'warning' = 'error') => {
    setMessage(text)
    setMessageTone(tone)
  }

  const invalidatePreview = () => {
    setPreview(null)
    setExpectedPlans(null)
  }

  React.useEffect(() => {
    if (open) {
      setPlanID(defaultPlanID)
      setUserIDs(new Set())
      setStartsAt('')
      setExpiresAt('')
      setPreview(null)
      setExpectedPlans(null)
      setMessage('')
      setMessageTone('success')
    }
  }, [open, defaultPlanID])

  const runPreview = async () => {
    if (!planID) { showMessage('请先选择套餐', 'warning'); return }
    if (userIDs.size === 0) { showMessage('请先选择用户', 'warning'); return }
    setPreviewBusy(true)
    setMessage('')
    try {
      const res = await client.request<{ preview: PlanChangePreview; current_plan_ids?: Record<string, number> }>('/users/plan-assignment/preview', {
        method: 'POST',
        readOnly: true,
        body: JSON.stringify({
          user_ids: [...userIDs],
          plan_id: planID,
          starts_at: fromLocalInputValue(startsAt),
          expires_at: fromLocalInputValue(expiresAt),
        }),
      })
      setPreview(res.preview || null)
      // Captured with the preview so the apply below is conditional on the
      // users still being on the plans this preview was computed from.
      setExpectedPlans(res.current_plan_ids || null)
    } catch (e: any) {
      showMessage('预览失败：' + (e?.message || String(e)), 'error')
    } finally {
      setPreviewBusy(false)
    }
  }

  const applyAssignment = async () => {
    if (!planID || !preview) return
    setApplyBusy(true)
    setMessage('')
    try {
      const res = await client.request<{ applied: boolean; affected_users: number; access_change_id: number; status: string; queued_tasks: number; activate_at?: string; skipped_users?: number; conflict_user_ids?: number[] }>('/users/plan-assignment/apply', {
        method: 'POST',
        body: JSON.stringify({
          user_ids: [...userIDs],
          plan_id: planID,
          starts_at: fromLocalInputValue(startsAt),
          expires_at: fromLocalInputValue(expiresAt),
          ...(expectedPlans ? { expected_plan_ids: expectedPlans } : {}),
        }),
      })
      const skipped = res.skipped_users || 0
      const skippedNames = (res.conflict_user_ids || [])
        .map(id => users.find(user => user.id === id)?.username || `#${id}`)
        .join('、')
      const summary = res.status === 'scheduled'
        ? `已排定套餐分配：变更 #${res.access_change_id}，将于 ${fmtDate(res.activate_at)} 生效`
        : `已提交套餐分配：变更 #${res.access_change_id}（${res.status}），排队 ${res.queued_tasks} 个任务`
      if (skipped > 0) {
        // Partially applied: the users somebody else moved in between are named
        // rather than folded into a clean success.
        notify?.(`${summary}；${skipped} 个用户的套餐已被其他人修改，未包含在本次分配：${skippedNames}`, 'warning')
      } else {
        notify?.(summary, 'success')
      }
      setPreview(null)
      setExpectedPlans(null)
      await onDone()
    } catch (e: any) {
      if (e?.status === 409) {
        setPreview(null)
        setExpectedPlans(null)
        showMessage('这些用户的套餐已被其他人修改，请重新预览后再提交', 'warning')
      } else {
        showMessage('应用失败：' + (e?.message || String(e)), 'error')
      }
    } finally {
      setApplyBusy(false)
    }
  }

  return (
    <Dialog isOpen={open} onClose={onClose} title="将此套餐分配给用户" size="lg">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        <p className="muted" style={{ margin: 0 }}>批量把用户绑定到套餐。每个用户最多绑定一个有效套餐；绑定通过 access-change 两阶段生效。</p>
        <div className="section-toolbar" style={{ gap: 8, flexWrap: 'wrap' }}>
          <Select value={planID} onChange={e => { setPlanID(Number(e.target.value)); invalidatePreview() }} style={{ minWidth: 200 }} aria-label="选择套餐">
            <option value={0}>选择套餐</option>
            {plans.map(p => <option key={p.id} value={p.id}>{p.name}{p.enabled === false ? '（已停用）' : ''}</option>)}
          </Select>
        </div>
        <UserPicker users={users} selected={userIDs} onChange={next => { setUserIDs(next); invalidatePreview() }} />
        <div className="section-toolbar" style={{ gap: 8, flexWrap: 'wrap' }}>
          <DateTimePicker value={startsAt} onChange={next => { setStartsAt(next); invalidatePreview() }} placeholder="开始时间（可选）" aria-label="开始时间（可选）" title="开始时间（可选）" style={{ maxWidth: 200 }} />
          <DateTimePicker value={expiresAt} onChange={next => { setExpiresAt(next); invalidatePreview() }} placeholder="到期时间（按下一整点）" aria-label="到期时间（可选）" title="到期时间按下一整点计算" style={{ maxWidth: 200 }} />
          <Button variant="outline" size="sm" busy={previewBusy} onClick={() => void runPreview()}>预览影响</Button>
        </div>
        {message && <p role="status" aria-live="polite" style={{ margin: 0, color: messageTone === 'error' ? 'var(--color-danger)' : messageTone === 'warning' ? 'var(--color-warning, #d97706)' : 'var(--color-success, #16a34a)' }}>{message}</p>}
        {preview && (
          <div className="card-custom" style={{ padding: 12, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <p className="muted" style={{ margin: 0 }}>
              受影响用户 {preview.users_affected} · 不变 {preview.users_unchanged} · 新增节点 {preview.nodes_added?.length || 0} · 移除节点 {preview.nodes_removed?.length || 0} · 部署任务 {preview.task_count}
            </p>
            {(preview.capacity_issues || []).length > 0 && <p style={{ color: 'var(--color-danger)', margin: 0 }}>{preview.capacity_issues.join('；')}</p>}
            {preview.offline_servers?.length > 0 && <p className="muted" style={{ margin: 0 }}>离线服务器 {preview.offline_servers.join('、')} 的节点将排队等待上线后下发。</p>}
            <div style={{ display: 'flex', gap: 8 }}>
              <Button size="sm" busy={applyBusy} onClick={() => void applyAssignment()}>保存分配</Button>
              <Button size="sm" variant="ghost" onClick={() => setPreview(null)}>取消</Button>
            </div>
          </div>
        )}
        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <Button variant="outline" onClick={onClose}>关闭</Button>
        </div>
      </div>
    </Dialog>
  )
}
