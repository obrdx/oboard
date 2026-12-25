// @vitest-environment jsdom
import * as React from 'react'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { BillingPage } from './BillingPage'
import type { BillingSummary } from '../../billing'

let host: HTMLDivElement
let root: Root

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
})

afterEach(async () => {
  await act(async () => root.unmount())
  host.remove()
  vi.unstubAllGlobals()
})

const sampleSummary: BillingSummary = {
  display_currency: 'CNY',
  effective_rates: { CNY: 1, USD: 7.2, EUR: 7.85 },
  custom_rates: { USD: 7.2 },
  missing_currencies: [],
  total_servers: 3,
  priced_servers: 2,
  unpriced_servers: 1,
  free_servers: 0,
  unconverted_servers: 0,
  forecast_excluded_count: 0,
  totals: { daily: 3.12, monthly: 95, quarterly: 285, semiannual: 570, annual: 1140 },
  upcoming_30d_total: 30,
  upcoming_30d_count: 1,
  by_currency: [
    { currency: 'USD', server_count: 1, monthly_total: 9.03, annual_total: 108.33, converted_monthly_total: 65, share_percent: 68.4 },
    { currency: 'CNY', server_count: 1, monthly_total: 30, annual_total: 360, converted_monthly_total: 30, share_percent: 31.6 },
  ],
  by_cycle: [
    { cycle: 'monthly', server_count: 1, converted_monthly_total: 30, converted_annual_total: 360, share_percent: 31.6 },
    { cycle: 'quarterly', server_count: 1, converted_monthly_total: 65, converted_annual_total: 780, share_percent: 68.4 },
  ],
  by_region: [
    { region_code: 'US', server_count: 1, converted_monthly_total: 65, converted_annual_total: 780, share_percent: 68.4 },
    { region_code: 'HK', server_count: 1, converted_monthly_total: 30, converted_annual_total: 360, share_percent: 31.6 },
  ],
  by_server: [
    {
      server_id: 2, name: 'us-edge', status: 'online', region_code: 'US',
      billing_price: 27.08, billing_currency: 'USD', renewal_cycle: 'quarterly',
      auto_renew_enabled: true, expires_at: '2027-02-15T00:00:00Z',
      monthly_original: 9.03, converted_price: 195, converted_monthly: 65, converted_annual: 780, share_percent: 68.4,
    },
    {
      server_id: 1, name: 'hk-core', status: 'online', region_code: 'HK',
      billing_price: 30, billing_currency: 'CNY', renewal_cycle: 'monthly',
      auto_renew_enabled: true, expires_at: '2027-01-05T00:00:00Z',
      monthly_original: 30, converted_price: 30, converted_monthly: 30, converted_annual: 360, share_percent: 31.6,
    },
    {
      server_id: 3, name: 'jp-unpriced', status: 'offline', region_code: 'JP',
      billing_price: null, billing_currency: 'CNY', renewal_cycle: 'monthly',
      auto_renew_enabled: false,
      monthly_original: 0, converted_price: 0, converted_monthly: 0, converted_annual: 0, share_percent: 0,
    },
  ],
  monthly_forecast: [
    { month: '2026-12', total_amount: 0, server_count: 0, items: [] },
    { month: '2027-01', total_amount: 30, server_count: 1, items: [{ server_id: 1, name: 'hk-core', region_code: 'HK', due_date: '2027-01-05', billing_price: 30, billing_currency: 'CNY', converted_amount: 30, renewal_cycle: 'monthly', auto_renew_enabled: true }] },
    { month: '2027-02', total_amount: 225, server_count: 2, items: [{ server_id: 1, name: 'hk-core', region_code: 'HK', due_date: '2027-02-05', billing_price: 30, billing_currency: 'CNY', converted_amount: 30, renewal_cycle: 'monthly', auto_renew_enabled: true }, { server_id: 2, name: 'us-edge', region_code: 'US', due_date: '2027-02-15', billing_price: 27.08, billing_currency: 'USD', converted_amount: 195, renewal_cycle: 'quarterly', auto_renew_enabled: true }] },
  ],
  upcoming_renewals: [
    {
      server_id: 1, name: 'hk-core', region_code: 'HK', expires_at: '2027-01-05T00:00:00Z',
      days_remaining: 12, overdue: false, billing_price: 30, billing_currency: 'CNY',
      converted_amount: 30, renewal_cycle: 'monthly', auto_renew_enabled: true,
    },
  ],
}

describe('BillingPage', () => {
  it('renders periodic totals, share donut dimensions, forecast chart, and server table', async () => {
    const client = { request: vi.fn(async () => ({ billing: sampleSummary })) }
    await act(async () => {
      root.render(<BillingPage initialSummary={sampleSummary} client={client} canManage isAdmin />)
    })

    expect(host.textContent).toContain('¥95.00')
    expect(host.textContent).toContain('¥285.00')
    expect(host.textContent).toContain('¥1,140.00')
    expect(host.textContent).toContain('30 日内待续费')
    expect(host.querySelectorAll('.billing-donut-seg')).toHaveLength(2)

    // Switch share dimension to cycle
    const cycleTab = [...host.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(btn => btn.textContent === '周期')!
    await act(async () => cycleTab.click())
    expect(host.textContent).toContain('季付')
    expect(host.textContent).toContain('月付')

    // Filter table to unpriced only
    const unpricedTab = [...host.querySelectorAll<HTMLButtonElement>('[role="tab"]')].find(btn => btn.textContent?.startsWith('未计价'))!
    await act(async () => unpricedTab.click())
    const rows = host.querySelectorAll('tbody tr')
    expect(rows).toHaveLength(1)
    expect(rows[0].textContent).toContain('jp-unpriced')
  })

  it('opens quick price dialog and patches server billing fields', async () => {
    const client = { request: vi.fn(async () => ({ billing: sampleSummary })) }
    const notify = vi.fn()
    await act(async () => {
      root.render(<BillingPage initialSummary={sampleSummary} client={client} canManage isAdmin notify={notify} />)
    })

    const setPriceBtn = [...host.querySelectorAll<HTMLButtonElement>('tbody button')].find(btn => btn.textContent?.includes('配置价格'))!
    await act(async () => setPriceBtn.click())

    const priceInput = document.querySelector<HTMLInputElement>('input[aria-label="实例价格"]')!
    expect(priceInput).not.toBeNull()
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
    await act(async () => {
      setValue.call(priceInput, '45.5')
      priceInput.dispatchEvent(new Event('input', { bubbles: true }))
    })

    const saveBtn = [...document.querySelectorAll<HTMLButtonElement>('.dialog-actions button')].find(btn => btn.textContent === '保存')!
    await act(async () => saveBtn.click())

    expect(client.request).toHaveBeenCalledWith('/servers/3', expect.objectContaining({ method: 'PATCH' }))
    const patchBody = JSON.parse((client.request.mock.calls[0][1] as RequestInit).body as string)
    expect(patchBody).toMatchObject({ billing_price: 45.5, clear_billing_price: false, billing_currency: 'CNY' })
  })

  it('supports configuring one-time billing cycle with start and expiry date range', async () => {
    const client = { request: vi.fn(async () => ({ billing: sampleSummary })) }
    await act(async () => {
      root.render(<BillingPage initialSummary={sampleSummary} client={client} canManage isAdmin />)
    })

    const setPriceBtn = [...host.querySelectorAll<HTMLButtonElement>('tbody button')].find(btn => btn.textContent?.includes('配置价格'))!
    await act(async () => setPriceBtn.click())

    const cycleTrigger = document.querySelector<HTMLButtonElement>('[role="combobox"][aria-label="计费周期"]')!
    await act(async () => cycleTrigger.click())
    const oneTimeOption = [...document.querySelectorAll<HTMLElement>('[role="option"]')].find(opt => opt.textContent?.includes('一次性'))!
    await act(async () => oneTimeOption.click())

    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
    const priceInput = document.querySelector<HTMLInputElement>('input[aria-label="实例价格"]')!
    const startInput = document.querySelector<HTMLInputElement>('input[aria-label="开始日期"]')!
    const endInput = document.querySelector<HTMLInputElement>('input[aria-label="到期日"]')!
    await act(async () => {
      setValue.call(priceInput, '720')
      priceInput.dispatchEvent(new Event('input', { bubbles: true }))
      setValue.call(startInput, '2026-01-01')
      startInput.dispatchEvent(new Event('input', { bubbles: true }))
      setValue.call(endInput, '2028-01-01')
      endInput.dispatchEvent(new Event('input', { bubbles: true }))
    })

    expect(document.body.textContent).toContain('区间 730 日')

    const saveBtn = [...document.querySelectorAll<HTMLButtonElement>('.dialog-actions button')].find(btn => btn.textContent === '保存')!
    await act(async () => saveBtn.click())

    const patchBody = JSON.parse((client.request.mock.calls[0][1] as RequestInit).body as string)
    expect(patchBody).toMatchObject({
      billing_price: 720,
      renewal_cycle: 'one_time',
      auto_renew_enabled: false,
      clear_service_start_at: false,
      clear_expires_at: false,
      expiry_long_term: false,
    })
  })

  it('supports configuring long-term expiry for elastic / pay-as-you-go instances', async () => {
    const client = { request: vi.fn(async () => ({ billing: sampleSummary })) }
    await act(async () => {
      root.render(<BillingPage initialSummary={sampleSummary} client={client} canManage isAdmin />)
    })

    const setPriceBtn = [...host.querySelectorAll<HTMLButtonElement>('tbody button')].find(btn => btn.textContent?.includes('配置价格'))!
    await act(async () => setPriceBtn.click())

    const longTermRadio = [...document.querySelectorAll<HTMLButtonElement>('[role="radio"]')].find(btn => btn.textContent?.includes('长期'))!
    await act(async () => longTermRadio.click())

    const saveBtn = [...document.querySelectorAll<HTMLButtonElement>('.dialog-actions button')].find(btn => btn.textContent === '保存')!
    await act(async () => saveBtn.click())

    const patchBody = JSON.parse((client.request.mock.calls[0][1] as RequestInit).body as string)
    expect(patchBody).toMatchObject({
      expiry_long_term: true,
      expires_at: null,
      clear_expires_at: true,
      auto_renew_enabled: false,
    })
  })
})
