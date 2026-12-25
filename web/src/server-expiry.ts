export type ServerExpiryTone = 'muted' | 'ok' | 'warning' | 'danger'

export type ServerExpiryStatus = {
  label: string
  tone: ServerExpiryTone
}

function pad(value: number) {
  return String(value).padStart(2, '0')
}

export function serverExpiryInputValue(iso?: string) {
  if (!iso) return ''
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return ''
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

export function serverExpiryOutputValue(date: string) {
  const trimmed = String(date || '').trim()
  if (!trimmed) return undefined
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const [year, month, day] = trimmed.split('-').map(Number)
    if (!year || !month || !day) return undefined
    return new Date(year, month - 1, day, 0, 0, 0, 0).toISOString()
  }
  const parsed = new Date(trimmed)
  return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString()
}

export function serverExpiryStatusValue(expiresAt?: string, autoRenewEnabled = false, now = new Date(), longTerm = false): ServerExpiryStatus {
  if (longTerm) return { label: '长期', tone: 'ok' }
  if (!expiresAt) return { label: '未设置', tone: 'muted' }
  const date = new Date(expiresAt)
  if (Number.isNaN(date.getTime())) return { label: '未设置', tone: 'muted' }
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate())
  const expiry = new Date(date.getFullYear(), date.getMonth(), date.getDate())
  const days = Math.round((expiry.getTime() - today.getTime()) / 86400000)
  if (days < 0) {
    return autoRenewEnabled
      ? { label: '等待自动续期', tone: 'warning' }
      : { label: '已到期', tone: 'danger' }
  }
  if (days === 0) return { label: '今天到期', tone: 'danger' }
  if (days < 7) return { label: `${days} 天后到期`, tone: 'danger' }
  if (days < 15) return { label: `${days} 天后到期`, tone: 'warning' }
  return { label: `${days} 天后到期`, tone: 'ok' }
}

export function serverExpiryDateLabel(iso?: string, longTerm = false) {
  if (longTerm) return '长期（无固定到期日）'
  if (!iso) return '未设置'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '未设置'
  return date.toLocaleDateString('zh-CN', { year: 'numeric', month: '2-digit', day: '2-digit' })
}

export function addDaysToExpiryDate(value: string, days: number) {
  const date = value ? new Date(`${value}T00:00:00`) : new Date()
  date.setDate(date.getDate() + days)
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

// Calendar-month extension: same day of the target month, clamped to its last day.
export function addMonthsToExpiryDate(value: string, months: number) {
  const base = value ? new Date(`${value}T00:00:00`) : new Date()
  const target = new Date(base.getFullYear(), base.getMonth() + months, 1)
  const lastDay = new Date(target.getFullYear(), target.getMonth() + 1, 0).getDate()
  target.setDate(Math.min(base.getDate(), lastDay))
  return `${target.getFullYear()}-${pad(target.getMonth() + 1)}-${pad(target.getDate())}`
}

export type ServerExpiryExtension = { days: number; months?: never } | { months: number; days?: never }

export const serverExpiryQuickExtensions: ServerExpiryExtension[] = [{ days: 3 }, { days: 7 }, { months: 1 }, { months: 3 }, { months: 12 }]

export function applyServerExpiryExtension(value: string, extension: ServerExpiryExtension) {
  return extension.months ? addMonthsToExpiryDate(value, extension.months) : addDaysToExpiryDate(value, extension.days || 0)
}

export function serverExpiryExtensionLabel(extension: ServerExpiryExtension) {
  if (!extension.months) return `${extension.days} 天`
  return extension.months % 12 === 0 ? `${extension.months / 12} 年` : `${extension.months} 个月`
}

export function billingAnchorResetDay(anchor: unknown): number {
  const day = Number(String(anchor || '').split('-')[2])
  return Number.isFinite(day) && day >= 1 && day <= 31 ? day : 0
}

export function applyBillingAnchorReset(old: any, patch: Record<string, any>): any {
  const next: any = { ...old, ...patch }
  if ('traffic_reset_mode' in patch || 'traffic_reset_day' in patch) return next
  if (!('service_start_at' in patch) && !('expires_at' in patch)) return next
  const day = billingAnchorResetDay(next.service_start_at || next.expires_at)
  if (!day) return next
  const mode = old.traffic_reset_mode || 'monthly'
  const currentDay = Number(old.traffic_reset_day || 1)
  const previousDay = billingAnchorResetDay(old.service_start_at || old.expires_at)
  const looksAuto = (mode === 'monthly' && currentDay === 1) || (mode === 'month_day' && previousDay > 0 && currentDay === previousDay)
  if (!looksAuto) return next
  next.traffic_reset_mode = 'month_day'
  next.traffic_reset_day = day
  return next
}

export function effectiveServerTrafficResetDay(mode?: string | null, day?: number | string | null): number {
  if (String(mode || 'monthly').trim().toLowerCase() !== 'month_day') return 1
  const parsed = Number(day)
  if (!Number.isFinite(parsed) || parsed < 1) return 1
  if (parsed > 31) return 31
  return Math.floor(parsed)
}

export function serverTrafficCycleChanged(
  before: { traffic_reset_mode?: string | null; traffic_reset_day?: number | string | null },
  after: { traffic_reset_mode?: string | null; traffic_reset_day?: number | string | null },
): boolean {
  return effectiveServerTrafficResetDay(before.traffic_reset_mode, before.traffic_reset_day)
    !== effectiveServerTrafficResetDay(after.traffic_reset_mode, after.traffic_reset_day)
}

export function serverTrafficCycleLabel(mode?: string | null, day?: number | string | null): string {
  if (String(mode || 'monthly').trim().toLowerCase() !== 'month_day') return '自然月（每月 1 日）'
  return `每月 ${effectiveServerTrafficResetDay(mode, day)} 日`
}
