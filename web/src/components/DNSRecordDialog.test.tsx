// @vitest-environment jsdom

import React, { act, useState } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { DNSRecordDialog, dnsRecordDraftFromRecord, dnsRecordPayload, type DNSRecordDraft } from './DNSRecordDialog'

vi.mock('./ui/motion', () => ({
  MotionDialogPanel: ({ children }: { children: React.ReactNode }) => <section>{children}</section>,
}))

describe('DNSRecordDialog', () => {
  let container: HTMLDivElement
  let root: Root

  beforeEach(() => {
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
  })

  afterEach(() => {
    act(() => root.unmount())
    container.remove()
    document.body.querySelectorAll('.custom-select-menu').forEach(element => element.remove())
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('shows every editable record parameter together', () => {
    const initial = dnsRecordDraftFromRecord({ type: 'AAAA', name: 'edge.example.com', content: '2001:db8::1', comment: '边缘入口', ttl: 120, proxied: true })
    const onSubmit = vi.fn(async () => {})
    function Harness() {
      const [draft, setDraft] = useState<DNSRecordDraft>(initial)
      return <DNSRecordDialog
        zoneOptions={[{ credential: { name: '生产域名', provider: 'cloudflare' }, zone: { id: 7, zone_name: 'example.com' } }]}
        zoneID={7}
        setZoneID={() => {}}
        draft={draft}
        setDraft={setDraft}
        serverName={() => ''}
        editing
        saving={false}
        onCancel={() => {}}
        onSubmit={onSubmit}
      />
    }

    act(() => root.render(<Harness />))

    expect(container.textContent).toContain('编辑解析记录')
    expect(container.querySelector<HTMLButtonElement>('[aria-label="域名"]')?.disabled).toBe(true)
    expect(container.querySelector('[aria-label="记录类型"]')).not.toBeNull()
    expect(container.querySelector<HTMLInputElement>('[aria-label="主机记录"]')?.value).toBe('edge')
    expect(container.querySelector<HTMLInputElement>('[aria-label="记录值"]')?.value).toBe('2001:db8::1')
    expect(container.querySelector<HTMLInputElement>('[aria-label="TTL"]')?.value).toBe('1')
    expect(container.querySelector<HTMLInputElement>('[aria-label="解析备注"]')?.value).toBe('边缘入口')
    expect(container.querySelector<HTMLInputElement>('[aria-label="Cloudflare 代理"]')?.checked).toBe(true)
    expect(container.querySelector('button[type="submit"]')?.textContent).toBe('保存修改')

    act(() => container.querySelector<HTMLButtonElement>('button[type="submit"]')?.click())
    expect(onSubmit).toHaveBeenCalledTimes(1)
  })

  it('keeps record ownership metadata in a full edit payload', () => {
    const draft = dnsRecordDraftFromRecord({ type: 'a', name: 'edge.example.com', content: '192.0.2.1', comment: '入口', ttl: 60, proxied: false })
    expect(dnsRecordPayload(draft, { id: 'record-1', server_id: 9, inbound_id: 12, enabled: false })).toEqual({
      id: 'record-1',
      server_id: 9,
      inbound_id: 12,
      enabled: false,
      type: 'A',
      name: 'edge.example.com',
      content: '192.0.2.1',
      comment: '入口',
      ttl: 60,
      proxied: false,
    })
    expect(dnsRecordPayload({ ...draft, ttl: '' as unknown as number }).ttl).toBe(300)
  })

  it('clears Cloudflare proxied and restores default TTL when switching to a non-Cloudflare zone', () => {
    const latestDraft = { current: null as DNSRecordDraft | null }
    function Harness() {
      const [zoneID, setZoneID] = useState(7)
      const [draft, setDraft] = useState<DNSRecordDraft>(() =>
        dnsRecordDraftFromRecord({ type: 'A', name: 'edge.example.com', content: '192.0.2.1', ttl: 1, proxied: true }),
      )
      latestDraft.current = draft
      return <>
        <button type="button" data-testid="switch-zone" onClick={() => setZoneID(8)}>switch</button>
        <DNSRecordDialog
          zoneOptions={[
            { credential: { name: 'CF', provider: 'cloudflare' }, zone: { id: 7, zone_name: 'example.com' } },
            { credential: { name: 'Aliyun', provider: 'aliyun' }, zone: { id: 8, zone_name: 'aliyun.example' } },
          ]}
          zoneID={zoneID}
          setZoneID={setZoneID}
          draft={draft}
          setDraft={setDraft}
          serverName={() => ''}
          editing={false}
          saving={false}
          onCancel={() => {}}
          onSubmit={async () => {}}
        />
      </>
    }

    act(() => root.render(<Harness />))
    expect(latestDraft.current?.proxied).toBe(true)
    expect(latestDraft.current?.ttl).toBe(1)

    act(() => container.querySelector<HTMLButtonElement>('[data-testid="switch-zone"]')?.click())
    expect(latestDraft.current?.proxied).toBe(false)
    expect(latestDraft.current?.ttl).toBe(300)
  })

  it('shows Huawei Cloud line picker, loads live lines, and clears line when switching away', async () => {
    const latestDraft = { current: null as DNSRecordDraft | null }
    const request = vi.fn(async (path: string) => {
      if (path.startsWith('/dns-lines?dns_zone_id=9')) {
        return {
          provider: 'huawei_cloud',
          supported: true,
          source: 'live',
          lines: [
            { id: 'default_view', name: '全网默认', category: 'default' },
            { id: 'Dianxin', name: '电信', category: 'isp' },
            { id: 'Dianxin_Guangdong', name: '广东', category: 'isp', parent_id: 'Dianxin' },
            { id: 'cust_vip', name: 'VIP 专享', category: 'custom' },
          ],
        }
      }
      return { provider: 'cloudflare', supported: false, source: 'unsupported', lines: [] }
    })
    function Harness() {
      const [zoneID, setZoneID] = useState(9)
      const [draft, setDraft] = useState<DNSRecordDraft>(() =>
        dnsRecordDraftFromRecord({ type: 'A', name: 'edge.example.com', content: '203.0.113.10', ttl: 300, line: 'Dianxin' }),
      )
      latestDraft.current = draft
      return <>
        <button type="button" data-testid="switch-to-cf" onClick={() => setZoneID(7)}>switch</button>
        <DNSRecordDialog
          zoneOptions={[
            { credential: { name: '华为云', provider: 'huawei_cloud' }, zone: { id: 9, zone_name: 'example.com' } },
            { credential: { name: 'CF', provider: 'cloudflare' }, zone: { id: 7, zone_name: 'cf.example' } },
          ]}
          zoneID={zoneID}
          setZoneID={setZoneID}
          draft={draft}
          setDraft={setDraft}
          serverName={() => ''}
          editing={false}
          saving={false}
          onCancel={() => {}}
          onSubmit={async () => {}}
          client={{ request }}
        />
      </>
    }

    await act(async () => root.render(<Harness />))
    expect(request).toHaveBeenCalledWith('/dns-lines?dns_zone_id=9')
    const trigger = container.querySelector<HTMLButtonElement>('[aria-label="解析线路"]')
    expect(trigger).not.toBeNull()
    expect(trigger?.textContent).toContain('电信')

    await act(async () => trigger!.click())
    const subOption = [...document.body.querySelectorAll<HTMLButtonElement>('[role="option"]')].find(item => item.textContent?.includes('电信 · 广东'))
    expect(subOption).not.toBeUndefined()
    await act(async () => subOption!.click())
    expect(latestDraft.current?.line).toBe('Dianxin_Guangdong')
    expect(dnsRecordPayload(latestDraft.current!).line).toBe('Dianxin_Guangdong')

    await act(async () => container.querySelector<HTMLButtonElement>('[data-testid="switch-to-cf"]')?.click())
    expect(latestDraft.current?.line).toBe('')
    expect(container.querySelector('[aria-label="解析线路"]')).toBeNull()
  })

  it('supports AliDNS and Tencent DNSPod lines, resets line across providers, and hides line picker on Tencent ESA', async () => {
    const latestDraft = { current: null as DNSRecordDraft | null }
    const request = vi.fn(async (path: string) => {
      if (path.startsWith('/dns-lines?dns_zone_id=10')) {
        return {
          provider: 'alidns',
          supported: true,
          source: 'live',
          lines: [
            { id: 'default', name: '默认', category: 'default' },
            { id: 'telecom', name: '中国电信', category: 'isp' },
            { id: 'unicom', name: '中国联通', category: 'isp' },
          ],
        }
      }
      if (path.startsWith('/dns-lines?dns_zone_id=11')) {
        return {
          provider: 'tencent_dns',
          supported: true,
          source: 'live',
          lines: [
            { id: '默认', name: '默认', category: 'default' },
            { id: '电信', name: '电信', category: 'isp' },
            { id: '10=0-1', name: '广东', category: 'isp', parent_id: '电信' },
          ],
        }
      }
      return { provider: 'tencent_esa', supported: false, source: 'unsupported', lines: [] }
    })
    function Harness() {
      const [zoneID, setZoneID] = useState(10)
      const [draft, setDraft] = useState<DNSRecordDraft>(() =>
        dnsRecordDraftFromRecord({ type: 'A', name: 'edge.ali.example', content: '203.0.113.10', ttl: 300, line: 'telecom' }),
      )
      latestDraft.current = draft
      return <>
        <button type="button" data-testid="switch-to-pod" onClick={() => setZoneID(11)}>pod</button>
        <button type="button" data-testid="switch-to-esa" onClick={() => setZoneID(12)}>esa</button>
        <DNSRecordDialog
          zoneOptions={[
            { credential: { name: '阿里云', provider: 'alidns' }, zone: { id: 10, zone_name: 'ali.example' } },
            { credential: { name: 'DNSPod', provider: 'tencent_dns' }, zone: { id: 11, zone_name: 'pod.example' } },
            { credential: { name: 'ESA', provider: 'tencent_esa' }, zone: { id: 12, zone_name: 'esa.example' } },
          ]}
          zoneID={zoneID}
          setZoneID={setZoneID}
          draft={draft}
          setDraft={setDraft}
          serverName={() => ''}
          editing={false}
          saving={false}
          onCancel={() => {}}
          onSubmit={async () => {}}
          client={{ request }}
        />
      </>
    }

    await act(async () => root.render(<Harness />))
    expect(request).toHaveBeenCalledWith('/dns-lines?dns_zone_id=10')
    expect(container.querySelector<HTMLButtonElement>('[aria-label="解析线路"]')?.textContent).toContain('中国电信')

    // Switching from AliDNS -> Tencent DNSPod resets line to '默认' instead of carrying 'telecom'
    await act(async () => container.querySelector<HTMLButtonElement>('[data-testid="switch-to-pod"]')?.click())
    expect(request).toHaveBeenCalledWith('/dns-lines?dns_zone_id=11')
    expect(latestDraft.current?.line).toBe('默认')

    await act(async () => container.querySelector<HTMLButtonElement>('[aria-label="解析线路"]')!.click())
    const gdOption = [...document.body.querySelectorAll<HTMLButtonElement>('[role="option"]')].find(item => item.textContent?.includes('电信 · 广东'))
    expect(gdOption).not.toBeUndefined()
    await act(async () => gdOption!.click())
    expect(latestDraft.current?.line).toBe('10=0-1')

    // Switching to Tencent ESA hides the line picker and clears line
    await act(async () => container.querySelector<HTMLButtonElement>('[data-testid="switch-to-esa"]')?.click())
    expect(latestDraft.current?.line).toBe('')
    expect(container.querySelector('[aria-label="解析线路"]')).toBeNull()
  })
})
