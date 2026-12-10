// @vitest-environment jsdom
import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DialogContext } from '../../ui/dialog-context'
import { PageRefreshProvider } from '../../../page-refresh-context'
import { CertificateSettingsPage } from './CertificateSettingsPage'

let root: Root
let host: HTMLDivElement
const confirm = vi.fn(async () => true)
const notify = vi.fn()
const load = vi.fn(async () => undefined)
const refreshResources = vi.fn(async () => undefined)

beforeEach(() => {
  ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  confirm.mockReset().mockResolvedValue(true)
  notify.mockReset()
  load.mockReset().mockResolvedValue(undefined)
  refreshResources.mockReset().mockResolvedValue(undefined)
})

afterEach(() => {
  act(() => root.unmount())
  host.remove()
  document.body.innerHTML = ''
  ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = false
})

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const proto = input.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
  Object.getOwnPropertyDescriptor(proto, 'value')?.set?.call(input, value)
  input.dispatchEvent(new Event('input', { bubbles: true }))
  input.dispatchEvent(new Event('change', { bubbles: true }))
}

function makeFixtureData(overrides: Record<string, any> = {}) {
  return {
    settings: {
      certificate_auto_match_enabled: true,
      certificate_default_preference: 'subdomain',
      certificate_auto_issue_acme_ca: 'letsencrypt',
      certificate_auto_issue_google_eab_credential_id: 0,
      auto_sni_enabled: false,
      auto_sni_base_domain: 'example.com',
      auto_sni_subdomain_prefix: 'edge',
      auto_sni_template: '{region}-{server}',
      auto_sni_unique_per_inbound: false,
    },
    servers: [{ id: 1, name: '香港节点', region_mode: 'manual', region_code: 'HK' }],
    dns_credentials: [
      {
        id: 11,
        name: 'Cloudflare',
        provider: 'cloudflare',
        enabled: true,
        verified_at: '2026-01-01T00:00:00Z',
        zones: [{ id: 101, zone_name: 'example.com' }],
      },
    ],
    google_eab_credentials: [
      { id: 21, key_id: 'eab-key-prod', remark: '生产', usage_count: 1, created_at: '2026-01-10T00:00:00Z' },
      { id: 22, key_id: 'eab-key-idle', remark: '备用', usage_count: 0, created_at: '2026-02-10T00:00:00Z' },
    ],
    inbounds: [
      { id: 301, server_id: 1, name: 'VLESS-WS', protocol: 'vless', port: 443, certificate_id: 1, certificate_domain: 'hk.example.com' },
    ],
    certificates: [
      {
        id: 1,
        name: '主站泛域名',
        primary_domain: '*.example.com',
        domains: ['*.example.com', 'example.com'],
        wildcard: true,
        challenge_type: 'dns01',
        dns_credential_id: 11,
        acme_ca: 'letsencrypt',
        account_email: 'admin@example.com',
        status: 'ready',
        not_before: '2026-10-01T00:00:00Z',
        not_after: '2027-02-16T00:00:00Z',
        auto_renew: true,
      },
      {
        id: 2,
        name: '自动证书 cdt.example.com',
        primary_domain: 'cdt.example.com',
        domains: ['cdt.example.com'],
        wildcard: false,
        challenge_type: 'dns01',
        dns_credential_id: 11,
        acme_ca: 'google',
        google_eab_credential_id: 21,
        eab_configured: true,
        account_email: 'admin@example.com',
        status: 'ready',
        issuance_origin: 'inbound',
        not_after: '2027-02-17T00:00:00Z',
        auto_renew: true,
      },
      {
        id: 3,
        name: '待验证手动证书',
        primary_domain: 'manual.example.com',
        domains: ['manual.example.com'],
        wildcard: false,
        challenge_type: 'dns01_manual',
        acme_ca: 'letsencrypt',
        account_email: 'admin@example.com',
        status: 'awaiting_dns',
        auto_renew: false,
        validation_records: [{ name: '_acme-challenge.manual.example.com', content: 'txt-token-123' }],
      },
      {
        id: 4,
        name: '自动证书 old.example.com',
        primary_domain: 'old.example.com',
        domains: ['old.example.com'],
        wildcard: false,
        challenge_type: 'dns01',
        acme_ca: 'letsencrypt',
        account_email: 'admin@example.com',
        status: 'archived',
        issuance_origin: 'inbound',
        not_after: '2026-11-01T00:00:00Z',
        auto_renew: false,
      },
    ],
    ...overrides,
  }
}

async function renderPage(data: any, request: any) {
  await act(async () => {
    root.render(
      <PageRefreshProvider register={() => () => undefined} refresh={load} refreshing={false} refreshResources={refreshResources}>
        <DialogContext.Provider value={{ confirm, alert: vi.fn(), prompt: vi.fn() }}>
          <CertificateSettingsPage data={data} client={{ request }} load={load} notify={notify} />
        </DialogContext.Provider>
      </PageRefreshProvider>,
    )
  })
}

describe('CertificateSettingsPage', () => {
  it('displays visible policy cards, saves auto-issue changes, and quick-toggles configured auto-SNI', async () => {
    const request = vi.fn(async () => ({}))
    await renderPage(makeFixtureData(), request)

    // Both policy cards are immediately visible without opening collapsed disclosures
    expect(host.textContent).toContain('自动匹配与签发')
    expect(host.textContent).toContain('自动 SNI')
    expect(host.textContent).toContain('*.edge.example.com')

    // Change preference to wildcard and save
    const radios = Array.from(host.querySelectorAll<HTMLButtonElement>('[role="radio"]'))
    const wildcardRadio = radios.find(el => el.textContent?.trim() === '泛域名')!
    await act(async () => { wildcardRadio.click() })

    const saveBtn = Array.from(host.querySelectorAll<HTMLButtonElement>('button')).find(el => el.textContent?.trim() === '保存设置')!
    expect(saveBtn.disabled).toBe(false)
    await act(async () => { saveBtn.click() })

    expect(request).toHaveBeenCalledWith(
      '/settings',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          certificate_auto_match_enabled: true,
          certificate_default_preference: 'wildcard',
          certificate_auto_issue_acme_ca: 'letsencrypt',
          certificate_auto_issue_google_eab_credential_id: 0,
        }),
      }),
    )

    // Quick-toggle Auto SNI switch when base domain is already configured
    const autoSNISwitch = host.querySelector<HTMLInputElement>('input[aria-label="切换自动 SNI"]')!
    await act(async () => { autoSNISwitch.click() })

    expect(request).toHaveBeenCalledWith(
      '/settings',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          auto_sni_enabled: true,
          auto_sni_base_domain: 'example.com',
          auto_sni_subdomain_prefix: 'edge',
          auto_sni_template: '{region}-{server}',
          auto_sni_unique_per_inbound: false,
        }),
      }),
    )
    expect(notify).toHaveBeenCalledWith('自动 SNI 已开启', 'success')
  })

  it('sorts attention certificates first, avoids redundant auto names, filters/searches, and confirms manual DNS', async () => {
    const request = vi.fn(async () => ({}))
    await renderPage(makeFixtureData(), request)

    const rows = Array.from(host.querySelectorAll('[role="listitem"]'))
    expect(rows).toHaveLength(4)
    // Order: awaiting_dns -> ready wildcard -> ready single -> archived
    expect(rows[0].textContent).toContain('manual.example.com')
    expect(rows[0].textContent).toContain('_acme-challenge.manual.example.com')
    expect(rows[0].textContent).toContain('txt-token-123')
    expect(rows[1].textContent).toContain('*.example.com')
    expect(rows[1].textContent).toContain('1 个入口')
    expect(rows[2].textContent).toContain('cdt.example.com')
    expect(rows[2].textContent).not.toContain('自动证书 cdt.example.com')
    expect(rows[3].textContent).toContain('old.example.com')

    // Confirm DNS action directly on awaiting_dns row
    const confirmBtn = Array.from(rows[0].querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent?.trim() === '已解析')!
    await act(async () => { confirmBtn.click() })
    expect(request).toHaveBeenCalledWith('/certificates/3/confirm-dns', { method: 'POST', body: '{}' })

    // Filter to archived only
    const archivedTab = Array.from(host.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find(b => b.textContent?.includes('已归档'))!
    await act(async () => { archivedTab.click() })
    expect(host.querySelectorAll('[role="listitem"]')).toHaveLength(1)
    expect(host.querySelector('[role="listitem"]')?.textContent).toContain('old.example.com')

    // Switch back to all and search by domain
    const allTab = Array.from(host.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find(b => b.textContent?.includes('全部'))!
    await act(async () => { allTab.click() })
    const searchInput = host.querySelector<HTMLInputElement>('input[aria-label="搜索证书"]')!
    await act(async () => { setInputValue(searchInput, 'cdt.') })
    expect(host.querySelectorAll('[role="listitem"]')).toHaveLength(1)
    expect(host.querySelector('[role="listitem"]')?.textContent).toContain('cdt.example.com')
  })

  it('opens certificate detail drawer with bound inbounds and toggles auto-renew', async () => {
    const request = vi.fn(async () => ({}))
    await renderPage(makeFixtureData(), request)

    const domainLink = Array.from(host.querySelectorAll<HTMLButtonElement>('.cert-domain-link')).find(b => b.textContent === '*.example.com')!
    await act(async () => { domainLink.click() })

    expect(document.body.textContent).toContain('香港节点 · VLESS-WS')
    expect(document.body.textContent).toContain('Cloudflare')

    const autoRenewSwitch = document.querySelector<HTMLInputElement>('input[aria-label="到期自动续签"]')!
    await act(async () => { autoRenewSwitch.click() })
    expect(request).toHaveBeenCalledWith('/certificates/1', { method: 'PATCH', body: JSON.stringify({ auto_renew: false }) })
  })

  it('opens EAB manager directly, blocks deletion of referenced credentials, and deletes unused ones', async () => {
    const request = vi.fn(async () => ({ deleted: true }))
    await renderPage(makeFixtureData(), request)

    const eabBtn = Array.from(host.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent?.includes('Google EAB'))!
    await act(async () => { eabBtn.click() })

    const inUseDelete = document.querySelector<HTMLButtonElement>('button[aria-label="删除 EAB eab-key-prod"]')!
    const idleDelete = document.querySelector<HTMLButtonElement>('button[aria-label="删除 EAB eab-key-idle"]')!
    expect(inUseDelete.disabled).toBe(true)
    expect(idleDelete.disabled).toBe(false)

    await act(async () => { idleDelete.click() })
    expect(request).toHaveBeenCalledWith('/google-eab-credentials/22', { method: 'DELETE' })
  })

  it('opens Auto-SNI drawer pre-enabled when quick-toggling without a base domain', async () => {
    const request = vi.fn(async () => ({}))
    const data = makeFixtureData({
      settings: {
        ...makeFixtureData().settings,
        auto_sni_enabled: false,
        auto_sni_base_domain: '',
        auto_sni_subdomain_prefix: '',
      },
    })
    await renderPage(data, request)

    const autoSNISwitch = host.querySelector<HTMLInputElement>('input[aria-label="切换自动 SNI"]')!
    await act(async () => { autoSNISwitch.click() })

    // Should open drawer instead of firing an invalid /settings POST
    expect(request).not.toHaveBeenCalledWith('/settings', expect.anything())
    expect(document.querySelector('[aria-label="自动 SNI 设置"]')).not.toBeNull()
    const drawerToggle = document.querySelector<HTMLInputElement>('input[aria-label="启用自动 SNI"]')!
    expect(drawerToggle.checked).toBe(true)
  })

  it('creates and auto-issues a certificate, and imports PEM certificates', async () => {
    const request = vi.fn(async (path: string) => {
      if (path === '/certificates') return { certificate: { id: 99, name: '新证书' } }
      return {}
    })
    await renderPage(makeFixtureData(), request)

    // Open apply dialog
    const applyBtn = Array.from(host.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent?.includes('申请证书'))!
    await act(async () => { applyBtn.click() })

    const nameInput = document.querySelector<HTMLInputElement>('input[aria-label="证书名称"]')!
    const domainInput = document.querySelector<HTMLInputElement>('input[aria-label="证书域名"]')!
    await act(async () => {
      setInputValue(nameInput, '测试通配')
      setInputValue(domainInput, '*.test.example.com')
    })

    // Select DNS credential via CustomSelect button + option
    const dnsSelectTrigger = document.querySelector<HTMLButtonElement>('button[aria-label="DNS 账号"]')!
    await act(async () => { dnsSelectTrigger.click() })
    const cfOption = Array.from(document.querySelectorAll<HTMLElement>('[role="option"]')).find(el => el.textContent?.includes('Cloudflare'))!
    await act(async () => { cfOption.click() })

    const submitApply = Array.from(document.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent?.trim() === '提交并签发')!
    expect(submitApply.disabled).toBe(false)
    await act(async () => { submitApply.click() })

    expect(request).toHaveBeenCalledWith('/certificates', expect.objectContaining({ method: 'POST' }))
    expect(request).toHaveBeenCalledWith('/certificates/99/issue', { method: 'POST', body: '{}' })

    // Open import dialog and submit PEM
    const importBtn = Array.from(host.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent?.trim() === '导入')!
    await act(async () => { importBtn.click() })
    await act(async () => {
      setInputValue(document.querySelector<HTMLTextAreaElement>('textarea[aria-label="证书 PEM"]')!, '-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----')
      setInputValue(document.querySelector<HTMLTextAreaElement>('textarea[aria-label="私钥 PEM"]')!, '-----BEGIN PRIVATE KEY-----\nBBB\n-----END PRIVATE KEY-----')
    })
    const submitImport = Array.from(document.querySelectorAll<HTMLButtonElement>('button[type="submit"]')).find(b => b.textContent?.trim() === '导入')!
    expect(submitImport.disabled).toBe(false)
    await act(async () => { submitImport.click() })

    expect(request).toHaveBeenCalledWith('/certificates/import', expect.objectContaining({ method: 'POST' }))
  })
})
