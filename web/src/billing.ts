export type BillingCycle = 'monthly' | 'quarterly' | 'semiannual' | 'annual'

export type BillingCurrencyOption = {
  code: string
  symbol: string
  name: string
  defaultRateToCNY: number
}

export const BILLING_CURRENCIES: BillingCurrencyOption[] = [
  { code: 'CNY', symbol: '¥', name: '人民币', defaultRateToCNY: 1 },
  { code: 'USD', symbol: '$', name: '美元', defaultRateToCNY: 7.25 },
  { code: 'EUR', symbol: '€', name: '欧元', defaultRateToCNY: 7.85 },
  { code: 'HKD', symbol: 'HK$', name: '港币', defaultRateToCNY: 0.93 },
  { code: 'GBP', symbol: '£', name: '英镑', defaultRateToCNY: 9.20 },
  { code: 'JPY', symbol: 'JP¥', name: '日元', defaultRateToCNY: 0.048 },
  { code: 'SGD', symbol: 'S$', name: '新加坡元', defaultRateToCNY: 5.40 },
  { code: 'TWD', symbol: 'NT$', name: '新台币', defaultRateToCNY: 0.225 },
  { code: 'CAD', symbol: 'CA$', name: '加元', defaultRateToCNY: 5.25 },
  { code: 'AUD', symbol: 'A$', name: '澳元', defaultRateToCNY: 4.75 },
  { code: 'KRW', symbol: '₩', name: '韩元', defaultRateToCNY: 0.0052 },
]

const currencyMap = new Map(BILLING_CURRENCIES.map(item => [item.code, item]))

export function normalizeBillingCurrencyCode(raw?: string | null): string {
  const code = String(raw || '').trim().toUpperCase()
  return /^[A-Z]{3}$/.test(code) ? code : 'CNY'
}

export function billingCurrencySymbol(code?: string | null): string {
  const normalized = normalizeBillingCurrencyCode(code)
  return currencyMap.get(normalized)?.symbol || `${normalized} `
}

export function billingCurrencyName(code?: string | null): string {
  const normalized = normalizeBillingCurrencyCode(code)
  const item = currencyMap.get(normalized)
  return item ? `${item.name} (${item.code})` : normalized
}

export function billingCycleMonths(cycle?: string | null): number {
  switch (cycle) {
    case 'quarterly': return 3
    case 'semiannual': return 6
    case 'annual': return 12
    default: return 1
  }
}

export function billingCycleLabel(cycle?: string | null): string {
  switch (cycle) {
    case 'quarterly': return '季付'
    case 'semiannual': return '半年付'
    case 'annual': return '年付'
    default: return '月付'
  }
}

export function billingCycleUnit(cycle?: string | null): string {
  switch (cycle) {
    case 'quarterly': return '季'
    case 'semiannual': return '半年'
    case 'annual': return '年'
    default: return '月'
  }
}

export function formatBillingMoney(amount: number, currency?: string | null, options?: { compact?: boolean }): string {
  const safe = Number.isFinite(amount) ? amount : 0
  const symbol = billingCurrencySymbol(currency)
  const decimals = options?.compact && Math.abs(safe - Math.round(safe)) < 0.005 ? 0 : 2
  const formatted = safe.toLocaleString('zh-CN', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: 2,
  })
  return `${symbol}${formatted}`
}

export function formatServerPriceTag(price?: number | null, currency?: string | null, cycle?: string | null): string {
  if (price === undefined || price === null || !Number.isFinite(Number(price))) return ''
  const num = Number(price)
  if (num === 0) return '零费用'
  return `${formatBillingMoney(num, currency, { compact: true })}/${billingCycleUnit(cycle)}`
}

export function parseBillingPriceInput(raw: string | number | null | undefined): number | null {
  if (raw === null || raw === undefined) return null
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < 0) return null
    return Math.round(raw * 100) / 100
  }
  const trimmed = raw.trim()
  if (!trimmed) return null
  const parsed = Number(trimmed)
  if (!Number.isFinite(parsed) || parsed < 0) return null
  return Math.round(parsed * 100) / 100
}

export function billingPriceInputValue(price?: number | null): string {
  if (price === undefined || price === null || !Number.isFinite(Number(price))) return ''
  return String(price)
}

export type BillingTotals = {
  daily: number
  monthly: number
  quarterly: number
  semiannual: number
  annual: number
}

export type BillingCurrencyBreakdown = {
  currency: string
  server_count: number
  monthly_total: number
  annual_total: number
  converted_monthly_total: number
  share_percent: number
  rate_missing?: boolean
}

export type BillingCycleBreakdown = {
  cycle: BillingCycle
  server_count: number
  converted_monthly_total: number
  converted_annual_total: number
  share_percent: number
}

export type BillingRegionBreakdown = {
  region_code: string
  server_count: number
  converted_monthly_total: number
  converted_annual_total: number
  share_percent: number
}

export type BillingServerItem = {
  server_id: number
  name: string
  status: string
  region_code: string
  billing_price?: number | null
  billing_currency: string
  renewal_cycle: BillingCycle
  auto_renew_enabled: boolean
  service_start_at?: string
  expires_at?: string
  monthly_original: number
  converted_price: number
  converted_monthly: number
  converted_annual: number
  share_percent: number
  rate_missing?: boolean
}

export type BillingForecastItem = {
  server_id: number
  name: string
  region_code: string
  due_date: string
  billing_price: number
  billing_currency: string
  converted_amount: number
  renewal_cycle: BillingCycle
  auto_renew_enabled: boolean
}

export type BillingMonthForecast = {
  month: string
  total_amount: number
  server_count: number
  items: BillingForecastItem[]
}

export type BillingUpcomingRenewal = {
  server_id: number
  name: string
  region_code: string
  expires_at: string
  days_remaining: number
  overdue: boolean
  billing_price: number
  billing_currency: string
  converted_amount: number
  renewal_cycle: BillingCycle
  auto_renew_enabled: boolean
  rate_missing?: boolean
}

export type BillingSummary = {
  display_currency: string
  effective_rates: Record<string, number>
  custom_rates: Record<string, number>
  missing_currencies: string[]
  total_servers: number
  priced_servers: number
  unpriced_servers: number
  free_servers: number
  unconverted_servers: number
  forecast_excluded_count: number
  totals: BillingTotals
  upcoming_30d_total: number
  upcoming_30d_count: number
  by_currency: BillingCurrencyBreakdown[]
  by_cycle: BillingCycleBreakdown[]
  by_region: BillingRegionBreakdown[]
  by_server: BillingServerItem[]
  monthly_forecast: BillingMonthForecast[]
  upcoming_renewals: BillingUpcomingRenewal[]
}
