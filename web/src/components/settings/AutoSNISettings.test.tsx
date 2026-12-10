// @vitest-environment jsdom
import React, { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AutoSNISettings } from './AutoSNISettings'

afterEach(() => {
  vi.useRealTimers()
  document.body.innerHTML = ''
  ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = false
})

function setInputValue(input: HTMLInputElement, value: string) {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')
  descriptor?.set?.call(input, value)
  input.dispatchEvent(new Event('input', { bubbles: true }))
  input.dispatchEvent(new Event('change', { bubbles: true }))
}

describe('AutoSNISettings', () => {
  it('auto-selects the first configured DNS zone on enable, previews, and saves settings', async () => {
    vi.useFakeTimers()
    ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true
    const host = document.createElement('div')
    document.body.appendChild(host)
    const root = createRoot(host)

    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/inbounds/auto-sni/preview') {
        const payload = JSON.parse(String(init?.body || '{}'))
        const prefix = payload.subdomain_prefix ? `${payload.subdomain_prefix}.` : ''
        const suffix = `${prefix}${payload.base_domain}`
        return {
          configured: true,
          enabled: true,
          domain: `hk-s3.${suffix}`,
          label: 'hk-s3',
          suffix,
          wildcard_domain: `*.${suffix}`,
          template_has_random: false,
          template_uses_port: false,
          dns_sync_created: false,
          certificate_preference: 'wildcard',
          issuance_domain: `*.${suffix}`,
          covered_by_certificate: null,
          root_wildcard_not_covering: Boolean(payload.subdomain_prefix),
          dns_credential: { id: 1, name: 'Cloudflare', provider: 'cloudflare' },
          sample_server: false,
        }
      }
      return {}
    })
    const load = vi.fn(async () => {})
    const notify = vi.fn()

    const data = {
      settings: {
        auto_sni_enabled: false,
        auto_sni_base_domain: '',
        auto_sni_subdomain_prefix: '',
        auto_sni_template: '{region}-{server}',
        auto_sni_unique_per_inbound: false,
      },
      servers: [{ id: 3, name: '香港主力', region_mode: 'manual', region_code: 'HK' }],
      dns_credentials: [{ id: 1, name: 'Cloudflare', enabled: true, verified_at: '2026-01-01T00:00:00Z', zones: [{ id: 10, zone_name: 'aaa.com' }] }],
    }

    await act(async () => {
      root.render(<AutoSNISettings data={data} client={{ request }} load={load} notify={notify} />)
    })

    // Expand the collapsible section
    const summary = host.querySelector('summary')!
    await act(async () => {
      summary.click()
    })

    // Turn on auto-SNI -> auto-fills aaa.com from the first DNS zone
    const toggle = host.querySelector<HTMLInputElement>('input[aria-label="启用自动 SNI"]')!
    await act(async () => {
      toggle.click()
    })

    // Fill subdomain prefix "speedtest"
    const prefixInput = host.querySelector<HTMLInputElement>('input[aria-label="次级域名前缀"]')!
    await act(async () => {
      setInputValue(prefixInput, 'speedtest')
    })

    // Flush debounce timer for preview
    await act(async () => {
      await vi.advanceTimersByTimeAsync(220)
    })

    expect(request).toHaveBeenCalledWith(
      '/inbounds/auto-sni/preview',
      expect.objectContaining({
        method: 'POST',
        readOnly: true,
        body: JSON.stringify({
          server_id: 3,
          port: 443,
          avoid_domain: '',
          base_domain: 'aaa.com',
          subdomain_prefix: 'speedtest',
          template: '{region}-{server}',
          unique_per_inbound: false,
        }),
      }),
    )
    expect(host.textContent).toContain('hk-s3.speedtest.aaa.com')
    expect(host.textContent).toContain('不创建 A / AAAA 记录')
    expect(host.textContent).toContain('已有 *.aaa.com 不覆盖三级域名')

    // Warning text and inline code must live inside one span next to the icon so grid/flex never splits them into columns
    const warnEl = host.querySelector('.auto-sni-preview-warn')!
    expect(warnEl.children).toHaveLength(2)
    expect(warnEl.children[1].tagName).toBe('SPAN')

    // Simulate a realtime/background page-data refresh with fresh data/dns_credentials/servers references:
    // unsaved form edits (enabled, baseDomain, subdomainPrefix) must NOT reset back to initial state
    const refreshedData = {
      settings: { ...data.settings },
      servers: [{ ...data.servers[0] }],
      dns_credentials: [{ ...data.dns_credentials[0], zones: [{ id: 10, zone_name: 'aaa.com' }] }],
    }
    await act(async () => {
      root.render(<AutoSNISettings data={refreshedData} client={{ request }} load={load} notify={notify} />)
    })
    expect(host.querySelector<HTMLInputElement>('input[aria-label="次级域名前缀"]')!.value).toBe('speedtest')
    expect(host.querySelector<HTMLInputElement>('input[aria-label="启用自动 SNI"]')!.checked).toBe(true)

    // Click save button
    const saveButton = Array.from(host.querySelectorAll('button')).find(button => button.textContent?.includes('保存自动 SNI 设置'))!
    expect(saveButton.disabled).toBe(false)
    await act(async () => {
      saveButton.click()
    })

    expect(request).toHaveBeenCalledWith(
      '/settings',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify({
          auto_sni_enabled: true,
          auto_sni_base_domain: 'aaa.com',
          auto_sni_subdomain_prefix: 'speedtest',
          auto_sni_template: '{region}-{server}',
          auto_sni_unique_per_inbound: false,
        }),
      }),
    )
    expect(load).toHaveBeenCalledTimes(1)
    expect(notify).toHaveBeenCalledWith('自动 SNI 设置已保存', 'success')

    act(() => root.unmount())
  })
})
