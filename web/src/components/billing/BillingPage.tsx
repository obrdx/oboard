import React, { useEffect, useMemo, useState } from 'react'
import { AlertTriangle, CalendarClock, Coins, Pencil, RotateCcw, Search, Server as ServerIcon, SlidersHorizontal } from 'lucide-react'
import {
  BILLING_CURRENCIES,
  billingCurrencyName,
  billingCurrencySymbol,
  billingCycleLabel,
  billingPriceInputValue,
  billingTermInvalid,
  formatBillingMoney,
  formatBillingPriceHint,
  formatServerPriceTag,
  isOneTimeBillingCycle,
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
    <section className="billing-panel" aria-label="月度支出占比图表">
      <header className="billing-panel-head">
        <div className="billing-panel-title">
          <h2>月度支出占比</h2>
          <p>基于各实例计费周期折算为月度标准支出</p>
        </div>
        <div className="billing-seg" role="tablist" aria-label="支出占比维度">
          {([
            ['server', '实例'],
            ['region', '地区'],
            ['cycle', '周期'],
            ['currency', '币种'],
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
          <span>暂无已计价实例。在下方实例明细中配置价格后将自动生成占比分布。</span>
        </div>
      ) : (
        <div className="billing-donut-layout" onMouseLeave={() => setActiveKey(null)}>
          <div className="billing-donut-wrap">
            <svg className="billing-donut-svg" viewBox="0 0 200 200" role="img" aria-label="月度支出占比环形图">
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
              <span>{activeSlice ? activeSlice.label : '月度合计'}</span>
              <strong>{formatBillingMoney(activeSlice ? activeSlice.amount : summary.totals.monthly, summary.display_currency)}</strong>
              <small>{activeSlice ? `占比 ${activeSlice.percent.toFixed(1)}%` : `已计价 ${summary.priced_servers} 台`}</small>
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
    <section className="billing-panel" aria-label="未来 12 个月续费计划">
      <header className="billing-panel-head">
        <div className="billing-panel-title">
          <h2>未来 12 个月续费计划</h2>
          <p>依据实例到期日期与续费周期推算各月应付金额</p>
        </div>
        <span className="billing-orig-chip">
          12 个月合计 {formatBillingMoney(forecastTotal, summary.display_currency)}
        </span>
      </header>

      {maxVal <= 0 ? (
        <div className="billing-empty">
          <CalendarClock size={22} aria-hidden="true" />
          <span>暂无可推算的续费计划。需同时配置实例价格与到期日期。</span>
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
                    ? `${activeMonth.server_count} 项续费 · 合计 ${formatBillingMoney(activeMonth.total_amount, summary.display_currency)}`
                    : '当月无计划续费'}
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
              说明：另有 {summary.forecast_excluded_count} 台已计价实例未配置到期日期，未纳入按月续费计划（已计入周期折算支出）。
            </p>
          ) : null}
          {(summary.long_term_count ?? 0) > 0 ? (
            <p className="billing-forecast-note">
              说明：另有 {summary.long_term_count} 台长期（弹性/按量计费）实例无固定到期日，未纳入按月续费计划（已计入周期折算支出）。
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
  onSave: (payload: {
    billing_price: number | null
    clear_billing_price: boolean
    billing_currency: string
    renewal_cycle: BillingCycle
    auto_renew_enabled?: boolean
    service_start_at: string | null
    clear_service_start_at: boolean
    expires_at: string | null
    clear_expires_at: boolean
    expiry_long_term: boolean
  }) => Promise<void>
}) {
  const [price, setPrice] = useState(() => billingPriceInputValue(item.billing_price))
  const [currency, setCurrency] = useState(() => normalizeBillingCurrencyCode(item.billing_currency))
  const [cycle, setCycle] = useState<BillingCycle>(() => item.renewal_cycle || 'monthly')
  const [serviceStartAt, setServiceStartAt] = useState(() => serverExpiryInputValue(item.service_start_at))
  const [expiresAt, setExpiresAt] = useState(() => serverExpiryInputValue(item.expires_at))
  const [longTerm, setLongTerm] = useState(() => Boolean(item.expiry_long_term))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const oneTime = isOneTimeBillingCycle(cycle)
  const effectiveExpiresAt = longTerm ? '' : expiresAt
  const parsedPrice = parseBillingPriceInput(price)
  const priceInvalid = price.trim() !== '' && parsedPrice === null
  const termInvalid = billingTermInvalid(cycle, serviceStartAt, effectiveExpiresAt)

  const submit = async () => {
    if (saving || priceInvalid || termInvalid) return
    setSaving(true)
    setError('')
    try {
      await onSave({
        billing_price: parsedPrice,
        clear_billing_price: parsedPrice === null,
        billing_currency: normalizeBillingCurrencyCode(currency),
        renewal_cycle: cycle,
        ...(oneTime || longTerm ? { auto_renew_enabled: false } : {}),
        service_start_at: serviceStartAt ? (serverExpiryOutputValue(serviceStartAt) ?? null) : null,
        clear_service_start_at: !serviceStartAt,
        expires_at: longTerm ? null : (expiresAt ? (serverExpiryOutputValue(expiresAt) ?? null) : null),
        clear_expires_at: longTerm || !expiresAt,
        expiry_long_term: longTerm,
      })
    } catch (err: any) {
      setError(String(err?.message || err || '保存失败'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <MotionDialogPanel onCancel={saving ? () => undefined : onCancel} className="server-dialog" surfaceMotion="form" ariaLabel={`计费配置 · ${item.name}`}>
      <header className="dialog-head">
        <div>
          <h2>计费配置 · {item.name || `服务器 #${item.server_id}`}</h2>
          <p className="muted">仅作用于主控财务统计，不触发节点配置下发或 Agent 任务。</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭">×</button>
      </header>
      <div className="dialog-body">
        <div className="form labeled-form">
          <FormField label="计费周期" hint={oneTime ? '一次性付费不自动续期，配置开始与到期日期后按区间天数折算月度支出。' : undefined}>
            <Select value={cycle} onChange={e => setCycle(e.target.value as BillingCycle)} aria-label="计费周期">
              <option value="monthly">月付（1 个月）</option>
              <option value="quarterly">季付（3 个月）</option>
              <option value="semiannual">半年付（6 个月）</option>
              <option value="annual">年付（12 个月）</option>
              <option value="one_time">一次性（按起止区间）</option>
            </Select>
          </FormField>
          <FormField
            label={oneTime ? '一次性总价' : '周期价格'}
            hint={oneTime ? '一次性付款总额；留空为未配置，填写 0 表示零费用实例。' : '每个计费周期的实例费用；留空为未配置，填写 0 表示零费用实例。'}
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
                placeholder={`输入${oneTime ? '总' : '周期'}金额，如 ${billingCurrencySymbol(currency)}29.90`}
                aria-label="实例价格"
              />
            </div>
          </FormField>
          <FormField label="到期方式" hint="弹性实例或按量计费服务器可选择「长期」，不追踪固定到期时间。">
            <Select
              variant="segmented"
              value={longTerm ? 'long_term' : 'date'}
              onChange={e => {
                const nextLongTerm = e.target.value === 'long_term'
                setLongTerm(nextLongTerm)
                if (nextLongTerm) setExpiresAt('')
              }}
              aria-label="到期方式"
            >
              <option value="date">指定日期</option>
              <option value="long_term">长期（弹性 / 按量）</option>
            </Select>
          </FormField>
          <div className="billing-date-range">
            <FormField label="开始日期" hint={oneTime ? '一次性计费区间的起始日期。' : '可选，用于推导流量重置日。'}>
              <input type="date" value={serviceStartAt} onChange={e => setServiceStartAt(e.target.value)} aria-label="开始日期" />
            </FormField>
            {!longTerm ? (
              <FormField label="到期日期" hint={oneTime ? '一次性计费区间的结束日期。' : '用于推算未来 12 个月续费计划。'}>
                <input type="date" value={expiresAt} onChange={e => setExpiresAt(e.target.value)} aria-label="到期日" />
              </FormField>
            ) : (
              <FormField label="到期日期">
                <input type="text" value="长期有效" readOnly disabled aria-label="到期日" />
              </FormField>
            )}
          </div>
          {priceInvalid ? (
            <p className="ss-error" role="alert">请输入不小于 0 的有效数值。</p>
          ) : termInvalid ? (
            <p className="ss-error" role="alert">到期日期必须晚于开始日期。</p>
          ) : (
            <p className="billing-form-calc">{formatBillingPriceHint(parsedPrice, currency, cycle, serviceStartAt, effectiveExpiresAt)}</p>
          )}
          {error ? <p className="ss-error" role="alert">{error}</p> : null}
        </div>
      </div>
      <footer className="dialog-actions">
        {item.billing_price != null ? (
          <button type="button" className="ghost" disabled={saving} onClick={() => setPrice('')}>清除价格</button>
        ) : null}
        <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>
        <button type="button" onClick={() => void submit()} disabled={saving || priceInvalid || termInvalid}>{saving ? '保存中…' : '保存'}</button>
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
    <MotionDialogPanel onCancel={saving ? () => undefined : onCancel} className="server-dialog" surfaceMotion="form" ariaLabel="币种与汇率配置">
      <header className="dialog-head">
        <div>
          <h2>币种与汇率配置</h2>
          <p className="muted">配置默认统计币种及各币种对人民币 (CNY) 的折算汇率。</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭">×</button>
      </header>
      <div className="dialog-body">
        <div className="form labeled-form">
          <FormField label="默认统计币种" hint="费用统计视图与 MCP 接口默认采用该币种进行汇总折算。">
            <Select value={defaultCurrency} onChange={e => setDefaultCurrency(e.target.value)} aria-label="默认统计币种">
              {BILLING_CURRENCIES.map(c => <option key={c.code} value={c.code}>{c.name} ({c.code} · {c.symbol})</option>)}
            </Select>
          </FormField>
          <FormField label="折算汇率（1 单位外币折合 CNY）" hint="默认使用内置离线参考汇率，可依据实际结算汇率覆盖。">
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
          <RotateCcw size={14} aria-hidden="true" />重置默认汇率
        </button>
        <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>
        <button type="button" onClick={() => void submit()} disabled={saving}>{saving ? '保存中…' : '保存配置'}</button>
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
    payload: {
      billing_price: number | null
      clear_billing_price: boolean
      billing_currency: string
      renewal_cycle: BillingCycle
      auto_renew_enabled?: boolean
      service_start_at: string | null
      clear_service_start_at: boolean
      expires_at: string | null
      clear_expires_at: boolean
      expiry_long_term: boolean
    },
  ) => {
    await client.request(`/servers/${item.server_id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    })
    setEditingItem(null)
    notify?.(`已保存 ${item.name} 的计费配置`, 'success')
    await fetchSummary(currencyOverride)
  }

  const handleSettingsSave = async (payload: { billing_display_currency: string; billing_exchange_rates: Record<string, number> }) => {
    await client.request('/settings', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    setSettingsOpen(false)
    setCurrencyOverride('')
    notify?.('币种与汇率配置已保存', 'success')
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
      <div className="billing-page">
        <div className="billing-panel">
          <div className="billing-empty">{loading || fetching ? '正在加载费用统计…' : '暂无费用统计数据'}</div>
        </div>
      </div>
    )
  }

  const displayCurrency = summary.display_currency || 'CNY'
  const hasOverdue = (summary.upcoming_renewals || []).some(item => item.overdue)
  const multiCurrency = (summary.by_currency || []).length > 1

  return (
    <div className="billing-page">
      <div className="billing-toolbar">
          <div className="billing-toolbar-left">
            <label className="billing-currency-select">
              <span>统计币种</span>
              <Select
                value={currencyOverride || displayCurrency}
                onChange={e => handleCurrencyChange(e.target.value)}
                aria-label="统计币种"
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
                <span>汇率配置</span>
              </button>
            ) : null}
            {onNavigateServers ? (
              <button type="button" className="ghost" onClick={onNavigateServers}>
                <ServerIcon size={15} aria-hidden="true" />
                <span>服务器列表</span>
              </button>
            ) : null}
          </div>
        </div>

        {(summary.missing_currencies || []).length > 0 ? (
          <div className="billing-warning-banner" role="status">
            <span className="billing-warning-copy">
              <AlertTriangle size={16} aria-hidden="true" />
              <span>
                以下币种缺少对 CNY 的折算汇率，未纳入汇总总额：{summary.missing_currencies.join('、')}
              </span>
            </span>
            {isAdmin ? (
              <button type="button" className="ghost" onClick={() => setSettingsOpen(true)}>配置汇率</button>
            ) : null}
          </div>
        ) : null}

        <section className="billing-kpi-strip" aria-label="周期支出总览">
          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">月度支出</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.totals.monthly, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span>日均 {formatBillingMoney(summary.totals.daily, displayCurrency)}</span>
            </div>
            {multiCurrency ? (
              <div className="billing-orig-chips">
                {summary.by_currency.map(cur => (
                  <span key={cur.currency} className="billing-orig-chip" title={`${cur.currency} 原币种月度汇总`}>
                    {formatBillingMoney(cur.monthly_total, cur.currency, { compact: true })} / 月
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">季度支出</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.totals.quarterly, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span>半年度 {formatBillingMoney(summary.totals.semiannual, displayCurrency)}</span>
            </div>
          </div>

          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">年度支出</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.totals.annual, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span>已计价 {summary.priced_servers} / {summary.total_servers} 台</span>
              {summary.free_servers > 0 ? <span>· 含 {summary.free_servers} 台零费用</span> : null}
              {(summary.one_time_count ?? 0) > 0 ? (
                <span>· 一次性 {summary.one_time_count} 台（合计 {formatBillingMoney(summary.one_time_total || 0, displayCurrency)}）</span>
              ) : null}
            </div>
          </div>

          <div className="billing-kpi-cell">
            <span className="billing-kpi-label">30 日内待续费</span>
            <strong className="billing-kpi-value">{formatBillingMoney(summary.upcoming_30d_total, displayCurrency)}</strong>
            <div className="billing-kpi-sub">
              <span className={hasOverdue ? 'is-danger' : summary.upcoming_30d_count > 0 ? 'is-warn' : ''}>
                {summary.upcoming_30d_count > 0
                  ? `${summary.upcoming_30d_count} 台待续费${hasOverdue ? '（含已逾期）' : ''}`
                  : '30 日内无待续费实例'}
              </span>
            </div>
          </div>
        </section>

        <section className="billing-charts-grid">
          <SpendingShareChart summary={summary} dimension={dimension} onDimensionChange={setDimension} />
          <RenewalForecastChart summary={summary} />
        </section>

        {(summary.upcoming_renewals || []).length > 0 ? (
          <section className="billing-panel" aria-label="30 日内待续费实例">
            <header className="billing-panel-head">
              <div className="billing-panel-title">
                <h2>30 日内待续费实例</h2>
                <p>按到期时间升序排列，包含已逾期且已计价实例</p>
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
                          ? `逾期 ${Math.abs(item.days_remaining)} 日`
                          : item.days_remaining === 0
                            ? '当日到期'
                            : `剩余 ${item.days_remaining} 日`}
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

        <section className="billing-panel" aria-label="实例计费明细">
          <header className="billing-panel-head">
            <div className="billing-panel-title">
              <h2>实例计费明细</h2>
              <p>共计 {summary.total_servers} 台实例：已计价 {summary.priced_servers} 台，未计价 {summary.unpriced_servers} 台</p>
            </div>
            <div className="billing-table-controls">
              <div className="billing-seg" role="tablist" aria-label="筛选计价状态">
                <button type="button" role="tab" aria-selected={serverFilter === 'all'} className={serverFilter === 'all' ? 'is-active' : ''} onClick={() => setServerFilter('all')}>
                  全部 ({summary.total_servers})
                </button>
                <button type="button" role="tab" aria-selected={serverFilter === 'priced'} className={serverFilter === 'priced' ? 'is-active' : ''} onClick={() => setServerFilter('priced')}>
                  已计价 ({summary.priced_servers})
                </button>
                <button type="button" role="tab" aria-selected={serverFilter === 'unpriced'} className={serverFilter === 'unpriced' ? 'is-active' : ''} onClick={() => setServerFilter('unpriced')}>
                  未计价 ({summary.unpriced_servers})
                </button>
              </div>
              <div className="billing-table-filters">
                <label className="billing-search">
                  <Search size={14} aria-hidden="true" />
                  <input
                    type="search"
                    value={search}
                    onChange={e => setSearch(e.target.value)}
                    placeholder="检索实例名称或地区"
                    aria-label="检索计费明细"
                  />
                </label>
                <Select value={serverSort} onChange={e => setServerSort(e.target.value as ServerSort)} aria-label="排序方式">
                  <option value="monthly_desc">月度支出降序</option>
                  <option value="price_desc">周期原价降序</option>
                  <option value="expiry_asc">到期时间升序</option>
                </Select>
              </div>
            </div>
          </header>

          {filteredServers.length === 0 ? (
            <div className="billing-empty">
              <span>{summary.total_servers === 0 ? '当前无受管服务器实例。' : '无匹配筛选条件的实例。'}</span>
            </div>
          ) : (
            <div className="billing-table-wrap">
              <table className="billing-table">
                <thead>
                  <tr>
                    <th>实例</th>
                    <th>周期价格</th>
                    <th className="is-num">月度折算 ({displayCurrency})</th>
                    <th>支出占比</th>
                    <th>到期状态</th>
                    {canManage ? <th className="is-num">操作</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {filteredServers.map(item => {
                    const priced = item.billing_price != null
                    const expiry = serverExpiryStatusValue(item.expires_at, item.auto_renew_enabled, undefined, Boolean(item.expiry_long_term))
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
                            <div className="billing-price-cell">
                              <div>
                                <span>{priceTag}</span>
                                <span className="billing-cycle-pill">{billingCycleLabel(item.renewal_cycle)}</span>
                              </div>
                              {isOneTimeBillingCycle(item.renewal_cycle) && item.term_days && item.term_days > 0 ? (
                                <small className="billing-term-meta">
                                  {serverExpiryInputValue(item.service_start_at)} 至 {serverExpiryInputValue(item.expires_at)} · {item.term_days} 日
                                </small>
                              ) : null}
                            </div>
                          ) : (
                            <span className="muted">未配置</span>
                          )}
                        </td>
                        <td className="is-num">
                          {!priced ? (
                            <span className="muted">—</span>
                          ) : item.rate_missing ? (
                            <span className="muted" title="缺少该币种折算汇率">缺少汇率</span>
                          ) : isOneTimeBillingCycle(item.renewal_cycle) && !item.amortized ? (
                            <span className="muted" title="未配置完整起止日期，不折算月度支出">未设区间</span>
                          ) : (
                            <strong title={isOneTimeBillingCycle(item.renewal_cycle) && item.term_days ? `按 ${item.term_days} 日区间折算` : undefined}>
                              {formatBillingMoney(item.converted_monthly, displayCurrency)}
                            </strong>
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
                              <span>{priced ? '编辑' : '配置价格'}</span>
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
  )
}
