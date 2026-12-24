import React, { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, CalendarClock, Coins, Pencil, RotateCcw, Search, Server as ServerIcon, SlidersHorizontal } from 'lucide-react'
import {
  BILLING_CURRENCIES,
  billingCurrencyName,
  billingCurrencySymbol,
  billingCycleLabel,
  billingCycleMonths,
  billingPriceInputValue,
  formatBillingMoney,
  formatServerPriceTag,
  normalizeBillingCurrencyCode,
  parseBillingPriceInput,
  type BillingCycle,
  type BillingMonthForecast,
  type BillingServerItem,
  type BillingSummary,
} from '../../billing'
import { serverExpiryDateLabel, serverExpiryInputValue, serverExpiryOutputValue, serverExpiryStatusValue } from '../../server-expiry'
import { RegionFlag } from '../ui/RegionFlag'
import { Select } from '../ui/select'
import { MotionDialogPanel } from '../ui/motion'
import { FormField } from '../ui/form-field'
import './billing.css'

type ShareDimension = 'server' | 'region' | 'cycle' | 'currency'
type ServerFilter = 'all' | 'priced' | 'unpriced'
type ServerSort = 'monthly_desc' | 'price_desc' | 'expiry_asc'

type ShareSlice = {
  key: string
  label: string
  amount: number
  percent: number
  count?: number
  regionCode?: string
  colorVar: string
}

const CAT_COLORS = [
  'var(--bill-cat-0)',
  'var(--bill-cat-1)',
  'var(--bill-cat-2)',
  'var(--bill-cat-3)',
  'var(--bill-cat-4)',
  'var(--bill-cat-5)',
  'var(--bill-cat-6)',
  'var(--bill-cat-7)',
]

function regionDisplayName(code?: string): string {
  const v = String(code || '').trim().toUpperCase()
  if (!v) return '未识别地区'
  const overrides: Record<string, string> = { CN: '中国', HK: '香港', MO: '澳门', TW: '台湾' }
  if (overrides[v]) return overrides[v]
  try {
    const dn = new (Intl as any).DisplayNames(['zh-CN'], { type: 'region' })
    const label = dn?.of(v)
    return label && label !== v ? label : v
  } catch {
    return v
  }
}

function buildShareSlices(summary: BillingSummary, dimension: ShareDimension): ShareSlice[] {
  const total = summary.totals.monthly
  if (total <= 0) return []

  let raw: Array<{ key: string; label: string; amount: number; count?: number; regionCode?: string }> = []
  if (dimension === 'server') {
    raw = summary.by_server
      .filter(item => item.billing_price != null && !item.rate_missing && item.converted_monthly > 0)
      .map(item => ({
        key: `server-${item.server_id}`,
        label: item.name || `服务器 #${item.server_id}`,
        amount: item.converted_monthly,
        regionCode: item.region_code,
      }))
  } else if (dimension === 'region') {
    raw = summary.by_region
      .filter(item => item.converted_monthly_total > 0)
      .map(item => ({
        key: `region-${item.region_code || 'unknown'}`,
        label: regionDisplayName(item.region_code),
        amount: item.converted_monthly_total,
        count: item.server_count,
        regionCode: item.region_code,
      }))
  } else if (dimension === 'cycle') {
    raw = summary.by_cycle
      .filter(item => item.converted_monthly_total > 0)
      .map(item => ({
        key: `cycle-${item.cycle}`,
        label: billingCycleLabel(item.cycle),
        amount: item.converted_monthly_total,
        count: item.server_count,
      }))
  } else {
    raw = summary.by_currency
      .filter(item => !item.rate_missing && item.converted_monthly_total > 0)
      .map(item => ({
        key: `currency-${item.currency}`,
        label: billingCurrencyName(item.currency),
        amount: item.converted_monthly_total,
        count: item.server_count,
      }))
  }

  raw.sort((a, b) => b.amount - a.amount)

  const maxSlices = 7
  const merged = raw.length > maxSlices
    ? [
        ...raw.slice(0, maxSlices - 1),
        {
          key: 'other',
          label: `其他 (${raw.length - (maxSlices - 1)} 项)`,
          amount: raw.slice(maxSlices - 1).reduce((acc, item) => acc + item.amount, 0),
          count: raw.slice(maxSlices - 1).reduce((acc, item) => acc + (item.count ?? 1), 0),
        },
      ]
    : raw

  const sliceSum = merged.reduce((acc, item) => acc + item.amount, 0) || total
  return merged.map((item, index) => ({
    ...item,
    percent: Math.round((item.amount / sliceSum) * 1000) / 10,
    colorVar: CAT_COLORS[index % CAT_COLORS.length],
  }))
}

function SpendingShareChart({
  summary,
  dimension,
  onDimensionChange,
}: {
  summary: BillingSummary
  dimension: ShareDimension
  onDimensionChange: (next: ShareDimension) => void
}) {
  const slices = useMemo(() => buildShareSlices(summary, dimension), [summary, dimension])
  const [activeKey, setActiveKey] = useState<string | null>(null)
  const activeSlice = slices.find(s => s.key === activeKey) || null

  const radius = 76
  const circumference = 2 * Math.PI * radius
  const totalAmount = slices.reduce((acc, s) => acc + s.amount, 0)

  let offset = 0
  const arcs = slices.map(slice => {
    const ratio = totalAmount > 0 ? slice.amount / totalAmount : 0
    const arcLen = Math.max(0, ratio * circumference)
    const gap = slices.length > 1 ? Math.min(3, arcLen * 0.25) : 0
    const dashArray = `${Math.max(0.5, arcLen - gap)} ${circumference}`
    const dashOffset = -offset
    offset += arcLen
    return { ...slice, dashArray, dashOffset }
  })

  return (
    <section className="billing-panel" aria-label="消费占比图表">
      <header className="billing-panel-head">
        <div className="billing-panel-title">
          <h2>月度消费占比</h2>
          <p>按各实例续费周期折算为月度等值支出</p>
        </div>
        <div className="billing-seg" role="tablist" aria-label="消费占比维度">
          {([
            ['server', '按实例'],
            ['region', '按地区'],
            ['cycle', '按周期'],
            ['currency', '按币种'],
          ] as [ShareDimension, string][]).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={dimension === key}
              className={dimension === key ? 'is-active' : ''}
              onClick={() => { setDimension(key); setActiveKey(null) }}
            >
              {label}
            </button>
          ))}
        </div>
      </header>

      {slices.length === 0 ? (
        <div className="billing-empty">
          <Coins size={22} aria-hidden="true" />
          <span>暂无已定价实例，在下方为服务器填写价格后即可生成消费占比图表。</span>
        </div>
      ) : (
        <div className="billing-donut-layout" onMouseLeave={() => setActiveKey(null)}>
          <div className="billing-donut-wrap">
            <svg className="billing-donut-svg" viewBox="0 0 200 200" role="img" aria-label="月度消费占比环形图">
              <circle className="billing-donut-track" cx="100" cy="100" r={radius} />
              {arcs.map(arc => (
                <circle
                  key={arc.key}
                  className={`billing-donut-seg${activeKey ? (activeKey === arc.key ? ' is-active' : ' is-dim') : ''}`}
                  cx="100"
                  cy="100"
                  r={radius}
                  stroke={arc.colorVar}
                  strokeDasharray={arc.dashArray}
                  strokeDashoffset={arc.dashOffset}
                  onMouseEnter={() => setActiveKey(arc.key)}
                />
              ))}
            </svg>
            <div className="billing-donut-center">
              <span>{activeSlice ? activeSlice.label : '折合月度'}</span>
              <strong>{formatBillingMoney(activeSlice ? activeSlice.amount : summary.totals.monthly, summary.display_currency)}</strong>
              <small>{activeSlice ? `占比 ${activeSlice.percent.toFixed(1)}%` : `${summary.priced_servers} 台已定价`}</small>
            </div>
          </div>

          <ul className="billing-legend">
            {slices.map(slice => (
              <li
                key={slice.key}
                className={`billing-legend-item${activeKey ? (activeKey === slice.key ? ' is-active' : ' is-dim') : ''}`}
                onMouseEnter={() => setActiveKey(slice.key)}
                onMouseLeave={() => setActiveKey(null)}
              >
                <span className="billing-legend-dot" style={{ background: slice.colorVar }} aria-hidden="true" />
                <span className="billing-legend-name">
                  {slice.regionCode !== undefined && dimension !== 'currency' ? <RegionFlag code={slice.regionCode} size={15} /> : null}
                  <span title={slice.label}>{slice.label}</span>
                  {slice.count !== undefined ? <span className="billing-legend-count">{slice.count} 台</span> : null}
                </span>
                <span className="billing-legend-amount">{formatBillingMoney(slice.amount, summary.display_currency)}</span>
                <span className="billing-legend-pct">{slice.percent.toFixed(1)}%</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  )

  function setDimension(next: ShareDimension) {
    onDimensionChange(next)
  }
}

function formatMonthAxis(ym: string): string {
  const parts = ym.split('-')
  if (parts.length !== 2) return ym
  return `${Number(parts[1])}月`
}

function RenewalForecastChart({ summary }: { summary: BillingSummary }) {
  const months: BillingMonthForecast[] = summary.monthly_forecast || []
  const maxVal = useMemo(() => Math.max(0, ...months.map(m => m.total_amount)), [months])
  const forecastTotal = useMemo(() => months.reduce((acc, m) => acc + m.total_amount, 0), [months])
  const avgVal = months.length > 0 ? forecastTotal / months.length : 0

  const defaultSelectedIndex = useMemo(() => {
    const firstNonZero = months.findIndex(m => m.total_amount > 0)
    return firstNonZero >= 0 ? firstNonZero : 0
  }, [months])
  const [selectedIndex, setSelectedIndex] = useState<number>(defaultSelectedIndex)
  useEffect(() => {
    setSelectedIndex(defaultSelectedIndex)
  }, [defaultSelectedIndex])

  const activeMonth = months[selectedIndex] || months[0]
  const scaleMax = maxVal > 0 ? maxVal * 1.15 : 100
  const avgTopPercent = maxVal > 0 ? Math.max(4, Math.min(96, (1 - avgVal / scaleMax) * 100)) : null

  return (
    <section className="billing-panel" aria-label="未来 12 个月续费现金流预测">
      <header className="billing-panel-head">
        <div className="billing-panel-title">
          <h2>未来 12 个月续费预测</h2>
          <p>按各实例到期日与续费周期推算实际付款月份</p>
        </div>
        <span className="billing-orig-chip">
          12 个月预计 {formatBillingMoney(forecastTotal, summary.display_currency)}
        </span>
      </header>

      {maxVal <= 0 ? (
        <div className="billing-empty">
          <CalendarClock size={22} aria-hidden="true" />
          <span>暂无可预测的续费计划，请为实例同时设置价格与到期日。</span>
        </div>
      ) : (
        <div className="billing-forecast-wrap">
          <div className="billing-bar-chart">
            <div className="billing-bar-yaxis" aria-hidden="true">
              <span>{formatBillingMoney(scaleMax, summary.display_currency, { compact: true })}</span>
              <span>{formatBillingMoney(scaleMax / 2, summary.display_currency, { compact: true })}</span>
              <span>0</span>
            </div>
            <div className="billing-bar-plot">
              <div className="billing-bar-grid" aria-hidden="true">
                <i />
                <i />
                <i />
              </div>
              {avgTopPercent !== null ? (
                <div
                  className="billing-bar-avg"
                  style={{ top: `calc(${avgTopPercent}% - 10px)` }}
                  title={`12 个月月均 ${formatBillingMoney(avgVal, summary.display_currency)}`}
                  aria-hidden="true"
                />
              ) : null}
              <div className="billing-bar-columns" role="list" aria-label="各月续费金额">
                {months.map((item, idx) => {
                  const pct = scaleMax > 0 ? Math.max(0, Math.min(100, (item.total_amount / scaleMax) * 100)) : 0
                  const active = idx === selectedIndex
                  return (
                    <button
                      key={item.month}
                      type="button"
                      className={`billing-bar-col${active ? ' is-active' : ''}`}
                      onMouseEnter={() => setSelectedIndex(idx)}
                      onFocus={() => setSelectedIndex(idx)}
                      onClick={() => setSelectedIndex(idx)}
                      aria-label={`${item.month}：${formatBillingMoney(item.total_amount, summary.display_currency)}，${item.server_count} 台续费`}
                    >
                      <span className="billing-bar-track">
                        <span
                          className={`billing-bar-fill${item.total_amount <= 0 ? ' is-zero' : ''}`}
                          style={{ height: `${item.total_amount > 0 ? Math.max(4, pct) : 0}%` }}
                        />
                      </span>
                      <span className="billing-bar-label">{formatMonthAxis(item.month)}</span>
                    </button>
                  )
                })}
              </div>
            </div>
          </div>

          {activeMonth ? (
            <div className="billing-forecast-detail" aria-live="polite">
              <div className="billing-forecast-detail-head">
                <strong>{activeMonth.month}</strong>
                <span>
                  {activeMonth.server_count > 0
                    ? `${activeMonth.server_count} 笔续费 · 共 ${formatBillingMoney(activeMonth.total_amount, summary.display_currency)}`
                    : '本月无预计续费'}
                </span>
              </div>
              {activeMonth.items.length > 0 ? (
                <div className="billing-forecast-detail-items">
                  {activeMonth.items.map(entry => (
                    <span key={`${activeMonth.month}-${entry.server_id}-${entry.due_date}`}>
                      {entry.name}（{entry.due_date.slice(5)} · {formatBillingMoney(entry.billing_price, entry.billing_currency, { compact: true })}/{billingCycleLabel(entry.renewal_cycle)}）
                    </span>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}

          {summary.forecast_excluded_count > 0 ? (
            <p className="billing-forecast-note">
              注：另有 {summary.forecast_excluded_count} 台已定价实例未设置到期日，未计入按月续费现金流预测（已计入折合周期消费）。
            </p>
          ) : null}
        </div>
      )}
    </section>
  )
}

function QuickPriceDialog({
  item,
  onCancel,
  onSave,
}: {
  item: BillingServerItem
  onCancel: () => void
  onSave: (payload: { billing_price: number | null; clear_billing_price: boolean; billing_currency: string; renewal_cycle: BillingCycle; expires_at: string | null; clear_expires_at: boolean }) => Promise<void>
}) {
  const [price, setPrice] = useState(() => billingPriceInputValue(item.billing_price))
  const [currency, setCurrency] = useState(() => normalizeBillingCurrencyCode(item.billing_currency))
  const [cycle, setCycle] = useState<BillingCycle>(() => item.renewal_cycle || 'monthly')
  const [expiresAt, setExpiresAt] = useState(() => serverExpiryInputValue(item.expires_at))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const parsedPrice = parseBillingPriceInput(price)
  const priceInvalid = price.trim() !== '' && parsedPrice === null

  const submit = async () => {
    if (saving || priceInvalid) return
    setSaving(true)
    setError('')
    try {
      await onSave({
        billing_price: parsedPrice,
        clear_billing_price: parsedPrice === null,
        billing_currency: normalizeBillingCurrencyCode(currency),
        renewal_cycle: cycle,
        expires_at: expiresAt ? (serverExpiryOutputValue(expiresAt) ?? null) : null,
        clear_expires_at: !expiresAt,
      })
    } catch (err: any) {
      setError(String(err?.message || err || '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <MotionDialogPanel onCancel={saving ? () => undefined : onCancel} className="server-dialog" surfaceMotion="form" ariaLabel={`设置实例价格 · ${item.name}`}>
      <header className="dialog-head">
        <div>
          <h2>实例价格 · {item.name || `服务器 #${item.server_id}`}</h2>
          <p className="muted">仅用于主控费用统计，不触发配置下发或 Agent 任务</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭">×</button>
      </header>
      <div className="dialog-body">
        <div className="form labeled-form">
          <FormField label="计费周期">
            <Select value={cycle} onChange={e => setCycle(e.target.value as BillingCycle)} aria-label="计费周期">
              <option value="monthly">月付（1 个月）</option>
              <option value="quarterly">季付（3 个月）</option>
              <option value="semiannual">半年付（6 个月）</option>
              <option value="annual">年付（12 个月）</option>
            </Select>
          </FormField>
          <FormField
            label="每周期价格"
            hint={(() => {
              if (priceInvalid) return '请输入大于等于 0 的有效数字'
              if (parsedPrice === null) return '留空表示未设置价格；填 0 表示免费实例'
              if (parsedPrice === 0) return '当前将标记为免费实例'
              const months = billingCycleMonths(cycle)
              return months > 1
                ? `折合 ${formatBillingMoney(parsedPrice / months, currency)} / 月`
                : `每周期 ${formatBillingMoney(parsedPrice, currency)}`
            })()}
          >
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <Select value={currency} onChange={e => setCurrency(e.target.value)} aria-label="计费币种" style={{ width: 132, flexShrink: 0 }}>
                {BILLING_CURRENCIES.map(c => <option key={c.code} value={c.code}>{c.code} ({c.symbol})</option>)}
              </Select>
              <input
                type="number"
                min={0}
                max={10000000}
                step="0.01"
                value={price}
                onChange={e => setPrice(e.target.value)}
                placeholder={`例如 ${billingCurrencySymbol(currency)}29.90`}
                aria-label="实例价格"
              />
            </div>
          </FormField>
          <FormField label="到期日" hint="用于计算未来 12 个月续费现金流与到期提醒，留空不追踪">
            <input type="date" value={expiresAt} onChange={e => setExpiresAt(e.target.value)} aria-label="到期日" />
          </FormField>
          {error ? <p className="ss-error" role="alert">{error}</p> : null}
        </div>
      </div>
      <footer className="dialog-actions">
        {item.billing_price != null ? (
          <button type="button" className="ghost" disabled={saving} onClick={() => setPrice('')}>清空价格</button>
        ) : null}
        <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>
        <button type="button" onClick={() => void submit()} disabled={saving || priceInvalid}>{saving ? '保存中…' : '保存'}</button>
      </footer>
    </MotionDialogPanel>
  )
}

function BillingSettingsDialog({
  summary,
  onCancel,
  onSave,
}: {
  summary: BillingSummary
  onCancel: () => void
  onSave: (payload: { billing_display_currency: string; billing_exchange_rates: Record<string, number> }) => Promise<void>
}) {
  const [defaultCurrency, setDefaultCurrency] = useState(() => normalizeBillingCurrencyCode(summary.display_currency))
  const [rates, setRates] = useState<Record<string, string>>(() => {
    const out: Record<string, string> = {}
    const codes = new Set<string>([
      ...BILLING_CURRENCIES.filter(c => c.code !== 'CNY').map(c => c.code),
      ...Object.keys(summary.custom_rates || {}),
      ...(summary.missing_currencies || []),
    ])
    for (const code of codes) {
      if (code === 'CNY') continue
      const val = summary.custom_rates?.[code] ?? summary.effective_rates?.[code]
      out[code] = val ? String(val) : ''
    }
    return out
  })
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const codes = Object.keys(rates).sort()

  const resetDefaults = () => {
    const next: Record<string, string> = {}
    for (const c of BILLING_CURRENCIES) {
      if (c.code === 'CNY') continue
      next[c.code] = String(c.defaultRateToCNY)
    }
    setRates(next)
  }

  const submit = async () => {
    if (saving) return
    const customPayload: Record<string, number> = {}
    for (const [code, raw] of Object.entries(rates)) {
      const trimmed = raw.trim()
      if (!trimmed) continue
      const num = Number(trimmed)
      if (!Number.isFinite(num) || num <= 0 || num > 1_000_000) {
        setError(`${code} 汇率必须大于 0`)
        return
      }
      const preset = BILLING_CURRENCIES.find(c => c.code === code)
      if (!preset || Math.abs(num - preset.defaultRateToCNY) > 1e-6) {
        customPayload[code] = num
      }
    }
    setSaving(true)
    setError('')
    try {
      await onSave({
        billing_display_currency: defaultCurrency,
        billing_exchange_rates: customPayload,
      })
    } catch (err: any) {
      setError(String(err?.message || err || '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <MotionDialogPanel onCancel={saving ? () => undefined : onCancel} className="server-dialog" surfaceMotion="form" ariaLabel="币种与汇率设置">
      <header className="dialog-head">
        <div>
          <h2>币种与汇率设置</h2>
          <p className="muted">设置默认结算币种及各币种对人民币 (CNY) 的折算汇率</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭">×</button>
      </header>
      <div className="dialog-body">
        <div className="form labeled-form">
          <FormField label="默认结算币种" hint="费用统计页和 MCP 默认按该币种汇总折算">
            <Select value={defaultCurrency} onChange={e => setDefaultCurrency(e.target.value)} aria-label="默认结算币种">
              {BILLING_CURRENCIES.map(c => <option key={c.code} value={c.code}>{c.name} ({c.code} · {c.symbol})</option>)}
            </Select>
          </FormField>
          <FormField label="参考汇率（1 单位外币 = ? CNY）" hint="离线内置参考汇率，可按实际扣款汇率自定义调整">
            <div className="billing-rates-grid">
              {codes.map(code => (
                <div className="billing-rate-row" key={code}>
                  <label htmlFor={`rate-${code}`}>1 {code}</label>
                  <input
                    id={`rate-${code}`}
                    type="number"
                    min={0.0001}
                    max={1000000}
                    step="any"
                    value={rates[code] ?? ''}
                    onChange={e => setRates(prev => ({ ...prev, [code]: e.target.value }))}
                    aria-label={`${code} 对 CNY 汇率`}
                  />
                </div>
              ))}
            </div>
          </FormField>
          {error ? <p className="ss-error" role="alert">{error}</p> : null}
        </div>
      </div>
      <footer className="dialog-actions">
        <button type="button" className="ghost" onClick={resetDefaults} disabled={saving}>
          <RotateCcw size={14} aria-hidden="true" />恢复参考汇率
        </button>
        <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>
        <button type="button" onClick={() => void submit()} disabled={saving}>{saving ? '保存中…' : '保存设置'}</button>
      </footer>
    </MotionDialogPanel>
  )
}

export function BillingPage({
  initialSummary,
  client,
  loading,
  canManage,
  isAdmin,
  notify,
  onNavigateServers,
}: {
  initialSummary?: BillingSummary
  client: { request: (path: string, init?: RequestInit) => Promise<any> }
  loading?: boolean
  canManage: boolean
  isAdmin: boolean
  notify?: (message: string, tone?: 'info' | 'success' | 'warning' | 'error') => void
  onNavigateServers?: () => void
}) {
  const [summary, setSummary] = useState<BillingSummary | undefined>(initialSummary)
  const [currencyOverride, setCurrencyOverride] = useState<string>('')
  const [fetching, setFetching] = useState(false)
  const [dimension, setDimension] = useState<ShareDimension>('server')
  const [serverFilter, setServerFilter] = useState<ServerFilter>('all')
  const [serverSort, setServerSort] = useState<ServerSort>('monthly_desc')
  const [search, setSearch] = useState('')
  const [editingItem, setEditingItem] = useState<BillingServerItem | null>(null)
  const [settingsOpen, setSettingsOpen] = useState(false)

  useEffect(() => {
    if (!currencyOverride && initialSummary) {
      setSummary(initialSummary)
    }
  }, [initialSummary, currencyOverride])

  const fetchSummary = async (currency?: string) => {
    setFetching(true)
    try {
      const q = currency ? `?currency=${encodeURIComponent(currency)}` : ''
      const res = await client.request(`/billing/summary${q}`)
      if (res?.billing) setSummary(res.billing as BillingSummary)
    } catch (err: any) {
      notify?.(String(err?.message || err || '加载费用统计失败'), 'error')
    } finally {
      setFetching(false)
    }
  }

  useEffect(() => {
    if (!summary && !loading) {
      void fetchSummary(currencyOverride)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const handleCurrencyChange = (next: string) => {
    setCurrencyOverride(next)
    void fetchSummary(next)
  }

  const handleQuickPriceSave = async (
    item: BillingServerItem,
    payload: { billing_price: number | null; clear_billing_price: boolean; billing_currency: string; renewal_cycle: BillingCycle; expires_at: string | null; clear_expires_at: boolean },
  ) => {
    await client.request(`/servers/${item.server_id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    })
    setEditingItem(null)
    notify?.(`已更新 ${item.name} 的计费设置`, 'success')
    await fetchSummary(currencyOverride)
  }

  const handleSettingsSave = async (payload: { billing_display_currency: string; billing_exchange_rates: Record<string, number> }) => {
    await client.request('/settings', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    setSettingsOpen(false)
    setCurrencyOverride('')
    notify?.('币种与汇率设置已保存', 'success')
    await fetchSummary('')
  }

  const filteredServers = useMemo(() => {
    const items = summary?.by_server || []
    const q = search.trim().toLowerCase()
    const list = items.filter(item => {
      if (serverFilter === 'priced' && item.billing_price == null) return false
      if (serverFilter === 'unpriced' && item.billing_price != null) return false
      if (q) {
        const hay = `${item.name} #${item.server_id} ${item.region_code} ${item.billing_currency}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
    return [...list].sort((a, b) => {
      if (serverSort === 'price_desc') {
        const ap = a.converted_price || 0
        const bp = b.converted_price || 0
        if (ap !== bp) return bp - ap
      } else if (serverSort === 'expiry_asc') {
        const ae = a.expires_at ? new Date(a.expires_at).getTime() : Number.POSITIVE_INFINITY
        const be = b.expires_at ? new Date(b.expires_at).getTime() : Number.POSITIVE_INFINITY
        if (ae !== be) return ae - be
      } else {
        const aPriced = a.billing_price != null ? 1 : 0
        const bPriced = b.billing_price != null ? 1 : 0
        if (aPriced !== bPriced) return bPriced - aPriced
        if (a.converted_monthly !== b.converted_monthly) return b.converted_monthly - a.converted_monthly
      }
      return a.server_id - b.server_id
    })
  }, [summary?.by_server, serverFilter, serverSort, search])

  if (!summary) {
    return (
      <section className="panel">
        <div className="panel-body billing-page">
          <div className="billing-empty">{loading || fetching ? '正在加载费用统计…' : '暂无费用统计数据'}</div>
        </div>
      </section>
    )
  }

  const displayCurrency = summary.display_currency || 'CNY'
  const hasOverdue = (summary.upcoming_renewals || []).some(item => item.overdue)
  const multiCurrency = (summary.by_currency || []).length > 1

  return (
    <section className="panel">
      <div className="panel-body billing-page">
        <div className="billing-toolbar">
          <div className="billing-toolbar-left">
            <label className="billing-currency-select">
              <span>折算币种</span>
              <Select
                value={currencyOverride || displayCurrency}
                onChange={e => handleCurrencyChange(e.target.value)}
                aria-label="折算币种"
              >
                {BILLING_CURRENCIES.map(c => (
                  <option key={c.code} value={c.code}>{c.code} · {c.name}</option>
                ))}
              </Select>
            </label>
          </div>
          <div className="billing-toolbar-right">
            {isAdmin ? (
              <button type="button" className="ghost" onClick={() => setSettingsOpen(true)}>
                <SlidersHorizontal size={15} aria-hidden="true" />
                <span>汇率与默认币种</span>
              </button>
            ) : null}
            {onNavigateServers ? (
              <button type="button" className="ghost" onClick={onNavigateServers}>
                <ServerIcon size={15} aria-hidden="true" />
                <span>管理服务器</span>
              </button>
            ) : null}
          </div>
        </div>

        {(summary.missing_currencies || []).length > 0 ? (
          <div className="billing-warning-banner" role="status">
            <span className="billing-warning-copy">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>
                以下币种缺少对 CNY 的参考汇率，未计入折算总额：{summary.missing_currencies.join('、')}
              </span>
            </span>
            {isAdmin ? (
              <button type="button" className="ghost" onClick={() => setSettingsOpen(true)}>配置汇率</button>
            ) : null}
          </div>
        ) : null}

        <section className="billing-kpi-strip" aria-label="周期消费总览">
          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">月度消费</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.totals.monthly, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span>约 {formatBillingMoney(summary.totals.daily, displayCurrency)} / 天</span>
            </div>
            {multiCurrency ? (
              <div className="billing-orig-chips">
                {summary.by_currency.map(cur => (
                  <span key={cur.currency} className="billing-orig-chip" title={`${cur.currency} 原币种月度汇总`}>
                    {formatBillingMoney(cur.monthly_total, cur.currency, { compact: true })}/月
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">季度消费</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.totals.quarterly, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span>半年折算 {formatBillingMoney(summary.totals.semiannual, displayCurrency)}</span>
            </div>
          </div>

          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">年度消费</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.totals.annual, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span>已定价 {summary.priced_servers} / {summary.total_servers} 台</span>
              {summary.free_servers > 0 ? <span>· 含 {summary.free_servers} 台免费</span> : null}
            </div>
          </div>

          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">近 30 天待续费</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.upcoming_30d_total, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span className={hasOverdue ? 'is-danger' : summary.upcoming_30d_count > 0 ? 'is-warn' : ''}>
                {summary.upcoming_30d_count > 0
                  ? `${summary.upcoming_30d_count} 台${hasOverdue ? '即将到期或已逾期' : '即将到期'}`
                  : '未来 30 天无待续费实例'}
              </span>
            </div>
          </div>
        </section>

        <section className="billing-charts-grid">
          <SpendingShareChart summary={summary} dimension={dimension} onDimensionChange={setDimension} />
          <RenewalForecastChart summary={summary} />
        </section>

        {(summary.upcoming_renewals || []).length > 0 ? (
          <section className="billing-panel" aria-label="近期到期与续费">
            <header className="billing-panel-head">
              <div className="billing-panel-title">
                <h2>近 30 天待续费明细</h2>
                <p>按到期先后排序，含已逾期的已定价实例</p>
              </div>
            </header>
            <div className="billing-upcoming-list">
              {summary.upcoming_renewals.map(item => (
                <div key={item.server_id} className="billing-upcoming-item">
                  <div className="billing-upcoming-left">
                    <span className="billing-upcoming-name">
                      <RegionFlag code={item.region_code} size={15} />
                      <span>{item.name}</span>
                    </span>
                    <span className="billing-upcoming-meta">
                      <span className={item.overdue || item.days_remaining <= 7 ? 'is-danger' : 'is-warning'}>
                        {item.overdue
                          ? `已逾期 ${Math.abs(item.days_remaining)} 天`
                          : item.days_remaining === 0
                            ? '今日到期'
                            : `${item.days_remaining} 天后到期`}
                      </span>
                      {' · '}
                      {serverExpiryDateLabel(item.expires_at)}
                      {item.auto_renew_enabled ? ' · 自动续期' : ''}
                    </span>
                  </div>
                  <div className="billing-upcoming-right">
                    <strong>{formatBillingMoney(item.billing_price, item.billing_currency)}</strong>
                    <small>{billingCycleLabel(item.renewal_cycle)}</small>
                  </div>
                </div>
              ))}
            </div>
          </section>
        ) : null}

        <section className="billing-panel" aria-label="实例费用明细">
          <header className="billing-panel-head">
            <div className="billing-panel-title">
              <h2>实例费用明细</h2>
              <p>共 {summary.total_servers} 台服务器，已定价 {summary.priced_servers} 台，未定价 {summary.unpriced_servers} 台</p>
            </div>
            <div className="billing-table-controls">
              <div className="billing-seg" role="tablist" aria-label="筛选定价状态">
                <button type="button" role="tab" aria-selected={serverFilter === 'all'} className={serverFilter === 'all' ? 'is-active' : ''} onClick={() => setServerFilter('all')}>
                  全部 ({summary.total_servers})
                </button>
                <button type="button" role="tab" aria-selected={serverFilter === 'priced'} className={serverFilter === 'priced' ? 'is-active' : ''} onClick={() => setServerFilter('priced')}>
                  已定价 ({summary.priced_servers})
                </button>
                <button type="button" role="tab" aria-selected={serverFilter === 'unpriced'} className={serverFilter === 'unpriced' ? 'is-active' : ''} onClick={() => setServerFilter('unpriced')}>
                  未定价 ({summary.unpriced_servers})
                </button>
              </div>
              <div className="billing-table-filters">
                <label className="billing-search">
                  <Search size={14} aria-hidden="true" />
                  <input
                    type="search"
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                    placeholder="搜索服务器或地区"
                    aria-label="搜索费用明细"
                  />
                </label>
                <Select value={serverSort} onChange={e => setServerSort(e.target.value as ServerSort)} aria-label="排序方式">
                  <option value="monthly_desc">按月费从高到低</option>
                  <option value="price_desc">按周期原价从高到低</option>
                  <option value="expiry_asc">按到期日从近到远</option>
                </Select>
              </div>
            </div>
          </header>

          {filteredServers.length === 0 ? (
            <div className="billing-empty">
              <span>{summary.total_servers === 0 ? '暂无服务器，请先添加服务器。' : '没有符合筛选条件的服务器。'}</span>
            </div>
          ) : (
            <div className="billing-table-wrap">
              <table className="billing-table">
                <thead>
                  <tr>
                    <th>实例</th>
                    <th>周期原价</th>
                    <th className="is-num">折合月费 ({displayCurrency})</th>
                    <th>消费占比</th>
                    <th>到期状态</th>
                    {canManage ? <th className="is-num">操作</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {filteredServers.map(item => {
                    const priced = item.billing_price != null
                    const expiry = serverExpiryStatusValue(item.expires_at, item.auto_renew_enabled)
                    const priceTag = formatServerPriceTag(item.billing_price, item.billing_currency, item.renewal_cycle)
                    return (
                      <tr key={item.server_id}>
                        <td>
                          <span className="billing-server-cell">
                            <RegionFlag code={item.region_code} size={17} />
                            <span className={`billing-status-dot${item.status === 'online' ? ' is-online' : item.status === 'offline' ? ' is-offline' : ''}`} aria-hidden="true" />
                            <span className="billing-server-name">{item.name || `服务器 #${item.server_id}`}</span>
                          </span>
                        </td>
                        <td>
                          {priced ? (
                            <>
                              <span>{priceTag}</span>
                              <span className="billing-cycle-pill">{billingCycleLabel(item.renewal_cycle)}</span>
                            </>
                          ) : (
                            <span className="muted">未设置</span>
                          )}
                        </td>
                        <td className="is-num">
                          {!priced ? (
                            <span className="muted">—</span>
                          ) : item.rate_missing ? (
                            <span className="muted" title="缺少该币种汇率">缺少汇率</span>
                          ) : (
                            <strong>{formatBillingMoney(item.converted_monthly, displayCurrency)}</strong>
                          )}
                        </td>
                        <td>
                          {priced && !item.rate_missing && summary.totals.monthly > 0 ? (
                            <span className="billing-share-cell">
                              <span className="billing-share-track" aria-hidden="true">
                                <span className="billing-share-fill" style={{ width: `${Math.min(100, Math.max(item.share_percent > 0 ? 2 : 0, item.share_percent))}%` }} />
                              </span>
                              <span className="billing-share-text">{item.share_percent.toFixed(1)}%</span>
                            </span>
                          ) : (
                            <span className="muted">—</span>
                          )}
                        </td>
                        <td>
                          <span className={`tone-${expiry.tone}`}>{expiry.label}</span>
                          {item.expires_at ? <span className="muted"> · {serverExpiryDateLabel(item.expires_at)}</span> : null}
                        </td>
                        {canManage ? (
                          <td className="is-num">
                            <button type="button" className="ghost" onClick={() => setEditingItem(item)}>
                              <Pencil size={13} aria-hidden="true" />
                              <span>{priced ? '调整' : '设置价格'}</span>
                            </button>
                          </td>
                        ) : null}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {editingItem ? (
          <QuickPriceDialog
            item={editingItem}
            onCancel={() => setEditingItem(null)}
            onSave={payload => handleQuickPriceSave(editingItem, payload)}
          />
        ) : null}

        {settingsOpen ? (
          <BillingSettingsDialog
            summary={summary}
            onCancel={() => setSettingsOpen(false)}
            onSave={handleSettingsSave}
          />
        ) : null}
      </div>
    </section>
  )
}
