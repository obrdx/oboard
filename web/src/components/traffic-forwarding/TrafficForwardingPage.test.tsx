// @vitest-environment jsdom

import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Server } from '../proxy-path/types'
import { DialogContext, type DialogApi } from '../ui/dialog-context'
import { TrafficForwardingPage } from './TrafficForwardingPage'
import { REDACTED, type TrafficForward, type TrafficForwardTraffic, type TrafficTunnel } from './model'

vi.mock('../ui/motion', () => ({
  MotionDialogPanel: ({ children }: { children: React.ReactNode }) => <section data-testid="dialog">{children}</section>,
}))

const servers = [
  { id: 1, name: '香港入口', status: 'online', public_ipv4: '203.0.113.1', port_range_start: 10000, port_range_end: 10010 },
  { id: 2, name: '东京应用', status: 'online', public_ipv4: '203.0.113.2', port_range_start: 20000, port_range_end: 20010 },
] as unknown as Server[]

const forwards: TrafficForward[] = [{
  id: 11, name: '转发-A', source_server_id: 1, target_server_id: 2, listen_ip: '', listen_port: 10000, target_address: '', target_port: 443,
  protocol: 'tcp', backend: 'realm', probe_mode: 'periodic', probe_interval_seconds: 300, priority: 100, config_json: '{}', enabled: true,
}]

const tunnels: TrafficTunnel[] = [{
  id: 7, name: '隧道-B', source_server_id: 2, target_server_id: 1, type: 'wireguard', local_address: '', peer_address: '', listen_port: 0,
  target_endpoint: '', target_port: 0, priority: 100, config_json: JSON.stringify({ private_key: REDACTED, peer_public_key: REDACTED, allowed_ips: [], persistent_keepalive: 25 }), enabled: true,
}]

function setInput(element: HTMLInputElement | null, value: string) {
  if (!element) throw new Error('input missing')
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(element, value)
  element.dispatchEvent(new Event('input', { bubbles: true }))
}

describe('TrafficForwardingPage', () => {
  let container: HTMLDivElement
  let root: Root
  let client: { request: ReturnType<typeof vi.fn> }
  let load: ReturnType<typeof vi.fn>

  const dialogs: DialogApi = {
    alert: vi.fn(async () => undefined),
    confirm: vi.fn(async () => true),
    prompt: vi.fn(async () => null),
  } as unknown as DialogApi

  const render = (traffic: TrafficForwardTraffic[] = []) => act(() => root.render(
    <DialogContext.Provider value={dialogs}>
      <TrafficForwardingPage data={{ servers, port_forwards: forwards, port_forward_probes: [], port_forward_traffic: traffic, tunnels }} client={client} load={load} />
    </DialogContext.Provider>,
  ))

  beforeEach(() => {
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    client = { request: vi.fn(async () => ({})) }
    load = vi.fn(async () => undefined)
  })

  afterEach(() => {
    act(() => root.unmount())
    container.remove()
    document.body.querySelectorAll('.custom-select-menu').forEach(element => element.remove())
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('lists forwards and tunnels together, grouped by entry server', () => {
    render()
    const groups = Array.from(container.querySelectorAll('.tf-group'))
    expect(groups.map(group => group.getAttribute('aria-label'))).toEqual(['入口 香港入口', '入口 东京应用'])
    expect(groups[0].textContent).toContain('转发-A')
    expect(groups[1].textContent).toContain('隧道-B')
    expect(container.textContent).toContain('端口转发 1 · 隧道 1')
  })

  it('narrows the list by search and offers to clear filters', () => {
    render()
    act(() => setInput(container.querySelector<HTMLInputElement>('[aria-label="搜索转发"]'), 'wireguard'))
    expect(container.textContent).toContain('隧道-B')
    expect(container.textContent).not.toContain('转发-A')
    act(() => setInput(container.querySelector<HTMLInputElement>('[aria-label="搜索转发"]'), 'nothing-matches'))
    expect(container.textContent).toContain('没有符合条件的转发')
  })

  it('creates a port forward to an arbitrary address with an automatic name', async () => {
    render()
    act(() => Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(button => button.textContent?.includes('新建转发'))?.click())
    expect(container.querySelector('[data-testid="dialog"]')?.textContent).toContain('新建转发')
    act(() => setInput(container.querySelector<HTMLInputElement>('[aria-label="目标地址"]'), '198.51.100.9'))
    await act(async () => {
      container.querySelector<HTMLButtonElement>('button[type="submit"]')?.click()
      await Promise.resolve()
    })
    expect(client.request).toHaveBeenCalledWith('/port-forwards', expect.objectContaining({ method: 'POST' }))
    const body = JSON.parse(client.request.mock.calls[0][1].body)
    expect(body).toMatchObject({ source_server_id: 1, listen_port: 10001, target_address: '198.51.100.9', name: '香港入口:10001 → 198.51.100.9', enabled: true })
    expect(load).toHaveBeenCalled()
  })

  it('requires keys when the operator chooses manual entry', async () => {
    render()
    act(() => Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(button => button.textContent?.includes('新建转发'))?.click())
    act(() => container.querySelector<HTMLButtonElement>('.tf-kind-option[aria-checked="false"]')?.click())
    act(() => Array.from(container.querySelectorAll<HTMLButtonElement>('button[role="radio"]')).find(button => button.textContent === '手动填写')?.click())
    expect(container.textContent).toContain('本机私钥')
    await act(async () => {
      container.querySelector<HTMLButtonElement>('button[type="submit"]')?.click()
      await Promise.resolve()
    })
    expect(client.request).not.toHaveBeenCalled()
    expect(container.textContent).toContain('请填写本机私钥')
  })

  it('creates a tunnel with automatic keys and the selected endpoints', async () => {
    render()
    act(() => Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(button => button.textContent?.includes('新建转发'))?.click())
    act(() => container.querySelector<HTMLButtonElement>('.tf-kind-option[aria-checked="false"]')?.click())
    expect(container.querySelector('[aria-label="WireGuard 密钥方式"] [aria-checked="true"]')?.textContent).toBe('自动生成')
    expect(container.querySelector('[aria-label="本机私钥"]')).toBeNull()
    act(() => container.querySelector<HTMLButtonElement>('button[type="submit"]')?.click())
    expect(client.request).not.toHaveBeenCalled()
    expect(container.textContent).toContain('请填写目标服务器的 UDP 端口')
    act(() => {
      setInput(container.querySelector('[aria-label="本端地址"]'), '10.10.0.1/30')
      setInput(container.querySelector('[aria-label="对端地址"]'), '10.10.0.2/30')
      setInput(container.querySelector('[aria-label="目标 UDP 端口"]'), '20003')
    })
    await act(async () => {
      container.querySelector<HTMLButtonElement>('button[type="submit"]')?.click()
    })
    expect(client.request).toHaveBeenCalledWith('/tunnels', expect.objectContaining({ method: 'POST' }))
    const body = JSON.parse(client.request.mock.calls[0][1].body)
    expect(body).toMatchObject({ generate_keys: true, local_address: '10.10.0.1/30', peer_address: '10.10.0.2/30', target_port: 20003 })
    expect(JSON.parse(body.config_json)).toEqual({ persistent_keepalive: 25 })
  })

  it('toggles a tunnel by sending its redacted keys back unchanged', async () => {
    render()
    await act(async () => {
      container.querySelector<HTMLInputElement>('[aria-label="停用 隧道-B"]')?.click()
      await Promise.resolve()
    })
    expect(client.request).toHaveBeenCalledWith('/tunnels/7', expect.objectContaining({ method: 'PATCH' }))
    const body = JSON.parse(client.request.mock.calls[0][1].body)
    expect(body.enabled).toBe(false)
    expect(JSON.parse(body.config_json)).toMatchObject({ private_key: REDACTED, peer_public_key: REDACTED })
  })

  it('displays per-forward traffic consumption and resets it after confirmation', async () => {
    render([{
      port_forward_id: 11,
      server_id: 1,
      upload_bytes: 2 * 1024 * 1024,
      download_bytes: 3 * 1024 * 1024,
      total_bytes: 5 * 1024 * 1024,
      last_reported_at: '2026-11-30T12:00:00Z',
    }])
    expect(container.textContent).toContain('累计流量')
    expect(container.textContent).toContain('5.0 MB')
    expect(container.textContent).toContain('↑ 2.0 MB · ↓ 3.0 MB')

    act(() => container.querySelector<HTMLButtonElement>('[aria-label="转发-A 的更多操作"]')?.click())
    act(() => Array.from(document.body.querySelectorAll<HTMLButtonElement>('button')).find(button => button.textContent?.includes('清零流量'))?.click())
    expect(dialogs.confirm).toHaveBeenCalled()
    const confirmCall = vi.mocked(dialogs.confirm).mock.calls.at(-1)?.[0] as { onConfirm: () => Promise<void> }
    await act(async () => {
      await confirmCall.onConfirm()
    })
    expect(client.request).toHaveBeenCalledWith('/port-forwards/11/reset-traffic', expect.objectContaining({ method: 'POST' }))
    expect(load).toHaveBeenCalled()
  })

  it('creates a failover forward cluster and controls target switching from the cluster dialog', async () => {
    const clusterServers = [
      { id: 1, name: '入口A', status: 'online', public_ipv4: '203.0.113.1', port_range_start: 10000, port_range_end: 10100 },
      { id: 2, name: 'IX1', status: 'online', public_ipv4: '203.0.113.10', traffic_limit_bytes: 1024 * 1024 * 1024 },
      { id: 3, name: 'IX2', status: 'online', public_ipv4: '203.0.113.20', traffic_limit_bytes: 2 * 1024 * 1024 * 1024 },
    ] as unknown as Server[]
    const clusterForwards: TrafficForward[] = [{
      id: 21,
      name: 'A-IX1/2-B',
      source_server_id: 1,
      listen_ip: '0.0.0.0',
      listen_port: 10005,
      target_address: '',
      target_port: 20001,
      protocol: 'tcp_udp',
      backend: 'realm',
      probe_mode: 'never',
      probe_interval_seconds: 300,
      priority: 100,
      config_json: '{}',
      enabled: true,
      cluster_mode: 'failover',
      cluster_config: {
        mode: 'failover',
        auto_recover: true,
        exhausted_policy: 'fallback',
        quota_threshold_percent: 100,
        targets: [
          { id: 'ix1', name: 'IX1', target_server_id: 2, target_address: '', target_port: 20001, weight: 1, priority: 10, enabled: true },
          { id: 'ix2', name: 'IX2', target_server_id: 3, target_address: '', target_port: 20002, weight: 1, priority: 20, enabled: true },
        ],
      },
      cluster_status: {
        mode: 'failover',
        auto_recover: true,
        exhausted_policy: 'fallback',
        quota_threshold_percent: 100,
        active_target_ids: ['ix1'],
        all_exhausted: false,
        paused: false,
        targets: [
          { id: 'ix1', name: 'IX1', target_server_id: 2, target_server_name: 'IX1', target_address: '203.0.113.10', target_port: 20001, weight: 1, priority: 10, enabled: true, active: true, status: 'active', traffic_used_bytes: 512 * 1024 * 1024, traffic_limit_bytes: 1024 * 1024 * 1024, traffic_percent: 50 },
          { id: 'ix2', name: 'IX2', target_server_id: 3, target_server_name: 'IX2', target_address: '203.0.113.20', target_port: 20002, weight: 1, priority: 20, enabled: true, active: false, status: 'standby', traffic_used_bytes: 0, traffic_limit_bytes: 2 * 1024 * 1024 * 1024, traffic_percent: 0 },
        ],
      },
    }]

    act(() => root.render(
      <DialogContext.Provider value={dialogs}>
        <TrafficForwardingPage data={{ servers: clusterServers, port_forwards: clusterForwards, port_forward_probes: [], port_forward_traffic: [], tunnels: [] }} client={client} load={load} />
      </DialogContext.Provider>,
    ))

    expect(container.textContent).toContain('A-IX1/2-B')
    expect(container.textContent).toContain('自动降级簇')
    expect(container.textContent).toContain('激活 1/2')

    // Open cluster control dialog and switch to IX2.
    act(() => container.querySelector<HTMLButtonElement>('[aria-label="调度控制 A-IX1/2-B"]')?.click())
    expect(container.textContent).toContain('转发簇调度控制 · A-IX1/2-B')
    const switchButtons = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).filter(btn => btn.textContent?.includes('切换并固定至此'))
    expect(switchButtons.length).toBe(2)
    await act(async () => {
      switchButtons[1].click()
      await Promise.resolve()
    })
    expect(client.request).toHaveBeenCalledWith('/port-forwards/21/switch-target', expect.objectContaining({ method: 'POST', body: JSON.stringify({ target_id: 'ix2' }) }))
    expect(load).toHaveBeenCalled()

    // Close control dialog and create a roundrobin cluster from the editor.
    act(() => container.querySelector<HTMLButtonElement>('[aria-label="关闭"]')?.click())
    act(() => Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(btn => btn.textContent?.includes('新建转发'))?.click())
    act(() => Array.from(container.querySelectorAll<HTMLButtonElement>('[aria-label="转发模式"] button[role="radio"]')).find(btn => btn.textContent === '轮询簇')?.click())
    expect(container.textContent).toContain('转发簇目标节点（2/16）')
    await act(async () => {
      container.querySelector<HTMLButtonElement>('button[type="submit"]')?.click()
      await Promise.resolve()
    })
    const postCall = client.request.mock.calls.find(([path, init]) => path === '/port-forwards' && init?.method === 'POST')
    expect(postCall).toBeTruthy()
    const payload = JSON.parse(postCall![1].body)
    expect(payload.cluster_mode).toBe('roundrobin')
    expect(payload.cluster_config.mode).toBe('roundrobin')
    expect(payload.cluster_config.targets).toHaveLength(2)
  })
})
