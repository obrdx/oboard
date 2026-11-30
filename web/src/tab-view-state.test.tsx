// @vitest-environment jsdom
import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { LazyMotion, domAnimation } from 'motion/react'
import type { ReactFlowProps } from 'reactflow'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  clearTabViewState,
  readTabViewNumber,
  readTabViewOption,
  SETTINGS_LOCATION_KEY,
  writeSessionValue,
  writeTabViewNumber,
  writeTabViewOption,
} from './browser-storage'
import { ProxyPathsWorkspace } from './main'
import { AuditCenter } from './audit-center'
import { ReturnLatencyPage } from './components/server/ReturnLatencyPage'
import { Tasks } from './features/tasks/Tasks'
import { DialogContext } from './components/ui/dialog-context'
import type { Inbound, Server } from './components/proxy-path/types'

const flow = vi.hoisted(() => ({ props: {} as ReactFlowProps }))
vi.mock('reactflow', async importOriginal => {
  const actual = await importOriginal<typeof import('reactflow')>()
  return {
    ...actual,
    default: (props: ReactFlowProps) => { flow.props = props; return <div data-testid="flow" /> },
    BaseEdge: ({ id, path, markerEnd, markerStart }: any) => <path data-testid={id} d={path} markerEnd={markerEnd} markerStart={markerStart} />,
    EdgeLabelRenderer: ({ children }: React.PropsWithChildren) => <>{children}</>,
  }
})

const makeServer = (id: number, name: string): Server => ({
  id,
  name,
  status: 'online',
  public_ipv4: `203.0.113.${id}`,
  entry_address: '',
  public_ipv6: '',
  interface_ipv6: '',
  region_code: 'JP',
  detected_region_code: 'JP',
  region_mode: 'manual',
  entry_ip_mode: 'auto',
  listen_ip: '0.0.0.0',
  listen_mode: 'auto',
  ip_stack: 'auto',
  udp_inbound_mode: 'allow',
} as Server)

const makeInbound = (id: number, serverID: number, name: string): Inbound => ({
  id,
  server_id: serverID,
  name,
  protocol: 'socks',
  port: 1080,
  listen_ip: '0.0.0.0',
  enabled: true,
  config_json: '{}',
} as Inbound)

describe('per-tab view state storage', () => {
  beforeEach(() => {
    localStorage.clear()
    sessionStorage.clear()
  })

  it('stores tab view state in sessionStorage without touching localStorage', () => {
    writeTabViewNumber('proxy-paths.server', 42)
    writeTabViewOption('audit.view', 'operations')
    writeSessionValue(SETTINGS_LOCATION_KEY, JSON.stringify({ category: 'database', sections: { database: 'retention' } }))

    expect(readTabViewNumber('proxy-paths.server')).toBe(42)
    expect(readTabViewOption('audit.view', ['events', 'operations'] as const, 'events')).toBe('operations')
    expect(localStorage.length).toBe(0)
  })

  it('clears tab view state on logout while keeping auth keys intact until removed separately', () => {
    sessionStorage.setItem('oboard.token', 'cookie')
    writeTabViewNumber('proxy-paths.server', 42)
    writeSessionValue(SETTINGS_LOCATION_KEY, '{"category":"database"}')

    clearTabViewState()

    expect(readTabViewNumber('proxy-paths.server')).toBe(0)
    expect(sessionStorage.getItem(SETTINGS_LOCATION_KEY)).toBeNull()
    expect(sessionStorage.getItem('oboard.token')).toBe('cookie')
  })
})

describe('per-tab view restoration across page switches', () => {
  let container: HTMLDivElement
  let topbarTarget: HTMLDivElement
  let root: Root

  beforeEach(() => {
    ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: false,
      media: query,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }))
    localStorage.clear()
    sessionStorage.clear()
    container = document.createElement('div')
    topbarTarget = document.createElement('div')
    document.body.appendChild(topbarTarget)
    document.body.appendChild(container)
    root = createRoot(container)
  })

  afterEach(() => {
    act(() => root.unmount())
    container.remove()
    topbarTarget.remove()
    localStorage.clear()
    sessionStorage.clear()
    document.body.style.overflow = ''
  })

  const renderInRoot = async (element: React.ReactNode) => {
    await act(async () => {
      root.render(
        <LazyMotion features={domAnimation}>
          <DialogContext.Provider value={{ confirm: async () => true, alert: async () => undefined, prompt: async () => null }}>
            {element}
          </DialogContext.Provider>
        </LazyMotion>,
      )
    })
  }

  it('keeps the selected topology server when returning within the same tab, and isolates a new tab', async () => {
    const servers = [makeServer(1, '港美'), makeServer(2, '沪日')]
    const inbounds = [makeInbound(10, 1, '港美入口'), makeInbound(20, 2, '沪日入口')]
    const pageData = {
      session: { role: 'admin' },
      servers,
      inbounds,
      proxy_paths: [],
      proxy_path_steps: [],
      external_outbounds: [],
      routing_rules: [],
      port_forwards: [],
      tunnels: [],
      warp_profiles: [],
    }
    const client = { request: vi.fn(async () => ({})) }
    const load = vi.fn(async () => undefined)

    await renderInRoot(<ProxyPathsWorkspace data={pageData} client={client} load={load} loading={false} topbarTarget={topbarTarget} />)
    expect(topbarTarget.textContent).toContain('港美')

    // Open the entry server selector and choose 沪日.
    const trigger = topbarTarget.querySelector<HTMLButtonElement>('button[aria-label="入口服务器"]')
    expect(trigger).toBeTruthy()
    await act(async () => trigger!.click())
    const option = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="option"]')).find(item => item.textContent?.includes('沪日'))
    expect(option).toBeTruthy()
    await act(async () => option!.click())
    expect(topbarTarget.textContent).toContain('沪日')
    expect(localStorage.getItem('oboard.tab-view.proxy-paths.server')).toBeNull()

    // Leave the topology page (e.g. switch to Settings) by unmounting it, then return in the same tab.
    await renderInRoot(<div>设置页</div>)
    await renderInRoot(<ProxyPathsWorkspace data={pageData} client={client} load={load} loading={false} topbarTarget={topbarTarget} />)
    expect(topbarTarget.textContent).toContain('沪日')

    // Also survives a cold load where servers arrive asynchronously after mount.
    await renderInRoot(<div>设置页</div>)
    await renderInRoot(<ProxyPathsWorkspace data={{ ...pageData, servers: [], inbounds: [] }} client={client} load={load} loading={true} topbarTarget={topbarTarget} />)
    await renderInRoot(<ProxyPathsWorkspace data={pageData} client={client} load={load} loading={false} topbarTarget={topbarTarget} />)
    expect(topbarTarget.textContent).toContain('沪日')

    // Falls back cleanly if 沪日 no longer exists.
    await renderInRoot(<div>设置页</div>)
    await renderInRoot(<ProxyPathsWorkspace data={{ ...pageData, servers: [servers[0]], inbounds: [inbounds[0]] }} client={client} load={load} loading={false} topbarTarget={topbarTarget} />)
    expect(topbarTarget.textContent).toContain('港美')

    // Re-select 沪日, then simulate opening a different browser tab (empty sessionStorage).
    await renderInRoot(<ProxyPathsWorkspace data={pageData} client={client} load={load} loading={false} topbarTarget={topbarTarget} />)
    const trigger2 = topbarTarget.querySelector<HTMLButtonElement>('button[aria-label="入口服务器"]')
    await act(async () => trigger2!.click())
    const option2 = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="option"]')).find(item => item.textContent?.includes('沪日'))
    await act(async () => option2!.click())
    expect(topbarTarget.textContent).toContain('沪日')

    await renderInRoot(null)
    sessionStorage.clear()
    await renderInRoot(<ProxyPathsWorkspace data={pageData} client={client} load={load} loading={false} topbarTarget={topbarTarget} />)
    expect(topbarTarget.textContent).toContain('港美')
  })

  it('honors an explicit inbound focusRequest and then preserves subsequent user selection', async () => {
    const servers = [makeServer(1, '港美'), makeServer(2, '沪日')]
    const inbounds = [makeInbound(10, 1, '港美入口'), makeInbound(20, 2, '沪日入口')]
    const pageData = {
      session: { role: 'admin' },
      servers,
      inbounds,
      proxy_paths: [],
      proxy_path_steps: [],
      external_outbounds: [],
      routing_rules: [],
      port_forwards: [],
      tunnels: [],
      warp_profiles: [],
    }
    const client = { request: vi.fn(async () => ({})) }
    const load = vi.fn(async () => undefined)

    writeTabViewNumber('proxy-paths.server', 2)
    await renderInRoot(
      <ProxyPathsWorkspace
        data={pageData}
        client={client}
        load={load}
        loading={false}
        topbarTarget={topbarTarget}
        focusRequest={{ inboundID: 10, requestID: 1 }}
      />,
    )
    expect(topbarTarget.textContent).toContain('港美')
    expect(readTabViewNumber('proxy-paths.server')).toBe(1)
  })

  it('preserves ReturnLatencyPage active sub-tab within the same browser tab', async () => {
    const client = {
      request: vi.fn(async (path: string) => {
        if (path === '/latency-probe-resource') return { presets: [] }
        if (path === '/latency-probe-tasks') return { latency_probe_tasks: [] }
        return {}
      }),
    }
    const props = {
      servers: [makeServer(1, '沪日')],
      client,
      loading: false,
      canManage: true,
      onRefresh: () => undefined,
      renderHistory: () => null,
    }

    await renderInRoot(<ReturnLatencyPage {...props} />)
    const nodesTab = container.querySelector<HTMLButtonElement>('#probe-nodes-tab')
    expect(nodesTab).toBeTruthy()
    await act(async () => nodesTab!.click())
    expect(nodesTab!.getAttribute('aria-selected')).toBe('true')

    // Unmount and remount in the same tab.
    await renderInRoot(<div>其他页面</div>)
    await renderInRoot(<ReturnLatencyPage {...props} />)
    const restoredTab = container.querySelector<HTMLButtonElement>('#probe-nodes-tab')
    expect(restoredTab?.getAttribute('aria-selected')).toBe('true')

    // Different tab starts back on the default tab.
    await renderInRoot(null)
    sessionStorage.clear()
    await renderInRoot(<ReturnLatencyPage {...props} />)
    const defaultTab = container.querySelector<HTMLButtonElement>('#probe-targets-tab')
    expect(defaultTab?.getAttribute('aria-selected')).toBe('true')
  })

  it('preserves AuditCenter and Tasks sub-tabs within the same browser tab', async () => {
    const auditClient = { request: vi.fn(async () => ({ items: [], audit_logs: [] })) }
    const auditProps = { client: auditClient, isAdmin: true, enabled: true, settings: <div />, renderLogs: () => <div data-testid="logs" /> }

    await renderInRoot(<AuditCenter {...auditProps} />)
    const opsBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('nav[aria-label="审计视图"] button')).find(btn => btn.textContent === '操作日志')
    expect(opsBtn).toBeTruthy()
    await act(async () => opsBtn!.click())
    expect(opsBtn!.getAttribute('aria-current')).toBe('page')

    await renderInRoot(<div>其他页面</div>)
    await renderInRoot(<AuditCenter {...auditProps} />)
    const restoredOpsBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('nav[aria-label="审计视图"] button')).find(btn => btn.textContent === '操作日志')
    expect(restoredOpsBtn?.getAttribute('aria-current')).toBe('page')

    const tasksClient = { request: vi.fn(async () => ({ tasks: [], operations: [] })) }
    await renderInRoot(<Tasks tasks={[]} servers={[]} client={tasksClient} loading={false} />)
    const categoryButtons = Array.from(container.querySelectorAll<HTMLButtonElement>('[aria-label="任务分类"] button'))
    expect(categoryButtons.length).toBeGreaterThan(1)
    const secondLabel = categoryButtons[1].textContent
    await act(async () => categoryButtons[1].click())
    expect(categoryButtons[1].getAttribute('aria-pressed')).toBe('true')

    await renderInRoot(<div>其他页面</div>)
    await renderInRoot(<Tasks tasks={[]} servers={[]} client={tasksClient} loading={false} />)
    const restoredCategory = Array.from(container.querySelectorAll<HTMLButtonElement>('[aria-label="任务分类"] button')).find(btn => btn.textContent === secondLabel)
    expect(restoredCategory?.getAttribute('aria-pressed')).toBe('true')
  })
})
