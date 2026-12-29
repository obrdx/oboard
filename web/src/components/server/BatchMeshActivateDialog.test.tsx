// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { BatchMeshActivateDialog } from './BatchMeshActivateDialog'
import type { Server } from '../proxy-path/types'

let host: HTMLDivElement
let root: Root

beforeEach(() => {
  ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
})

afterEach(() => {
  act(() => root.unmount())
  host.remove()
})

it('renders standard dialog chrome and uses a secondary select-all toggle', async () => {
  const client = {
    requestV2: vi.fn(async () => ({
      networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
      members: [{ server_id: 2, activation_state: 'active' }],
    })),
  }
  const servers = [
    { id: 1, name: 'OPTAGE', status: 'online' },
    { id: 2, name: '9929', status: 'online' },
    { id: 3, name: 'Softbank', status: 'offline' },
  ] as Server[]

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={vi.fn()}
        onClose={vi.fn()}
      />,
    )
  })

  const dialog = document.body.querySelector('.dialog.mesh-dialog')
  expect(dialog).not.toBeNull()
  expect(dialog?.classList.contains('modal-panel')).toBe(false)
  expect(dialog?.querySelector('header.dialog-head')).not.toBeNull()
  expect(dialog?.querySelector('.dialog-body.mesh-dialog-body')).not.toBeNull()
  expect(dialog?.querySelector('footer.dialog-actions')).not.toBeNull()
  expect(dialog?.querySelector('header.dialog-head .dialog-close')).not.toBeNull()

  const selectAllButton = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('全选未激活服务器'))
  expect(selectAllButton).not.toBeUndefined()
  expect(selectAllButton?.classList.contains('ghost')).toBe(true)
  expect(selectAllButton?.classList.contains('link')).toBe(false)

  await act(async () => { selectAllButton?.click() })
  expect(document.body.textContent).toContain('已选 2 / 3 台服务器')
  expect(selectAllButton?.textContent).toBe('取消全选')

  await act(async () => { selectAllButton?.click() })
  expect(document.body.textContent).toContain('已选 0 / 3 台服务器')
  expect(selectAllButton?.textContent).toBe('全选未激活服务器')
})

it('marks servers lacking cf_mesh_installer_v1 as pending upgrade and disables selection', async () => {
  const client = {
    requestV2: vi.fn(async () => ({
      networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
      members: [],
      server_installer_skipped_stealth: { 3: true },
      server_installer_ready: { 1: true, 2: false, 3: false },
    })),
  }
  const servers = [
    { id: 1, name: 'KT-ready', status: 'online' },
    { id: 2, name: 'Debian-legacy', status: 'online' },
    { id: 3, name: 'Security-process layout', status: 'online' },
  ] as Server[]

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={vi.fn()}
        onClose={vi.fn()}
      />,
    )
  })

  expect(document.body.textContent).toContain('安装组件待升级')
  expect(document.body.textContent).toContain('安全进程未部署组件')
  const checkboxes = [...document.body.querySelectorAll('input[type="checkbox"]')] as HTMLInputElement[]
  expect(checkboxes[0].disabled).toBe(false)
  expect(checkboxes[1].disabled).toBe(true)
  expect(checkboxes[2].disabled).toBe(true)
})

it('retries only retryable failed nodes after a partial batch activation failure', async () => {
  const calls: Array<{ path: string; body?: any }> = []
  const client = {
    requestV2: vi.fn(async (path: string, init?: { method?: string; body?: string }) => {
      calls.push({ path, body: init?.body ? JSON.parse(init.body) : undefined })
      if (path === '/interconnect/servers') {
        return {
          networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
          members: [],
          server_installer_ready: { 1: true, 2: true, 3: true },
        }
      }
      if (path === '/interconnect/servers/batch-activate' && init?.body) {
        const req = JSON.parse(init.body)
        if (!req.retry_failed_only) {
          return {
            operations: [{
              succeeded: 1,
              failed: 2,
              results: [
                { server_id: 1, ok: true, operation_id: 'mop_1' },
                { server_id: 2, ok: false, failure_code: 'apt_busy', retryable: true, error: 'APT 锁忙' },
                { server_id: 3, ok: false, failure_code: 'apt_signature_failed', retryable: false, error: '签名失败' },
              ],
            }],
          }
        }
        return {
          operations: [{
            succeeded: 1,
            failed: 0,
            results: [{ server_id: 2, ok: true, operation_id: 'mop_2_retry' }],
          }],
        }
      }
      return {}
    }),
  }
  const servers = [
    { id: 1, name: 'Node-OK', status: 'online' },
    { id: 2, name: 'Node-Busy', status: 'online' },
    { id: 3, name: 'Node-SigFail', status: 'online' },
  ] as Server[]

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={vi.fn()}
        onClose={vi.fn()}
      />,
    )
  })

  const selectAll = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('全选未激活服务器'))
  await act(async () => { selectAll?.click() })
  const submit = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('开始激活'))
  await act(async () => { submit?.click() })

  expect(document.body.textContent).toContain('APT 锁忙')
  expect(document.body.textContent).toContain('签名校验失败')

  const retryFailedBtn = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('仅重试失败节点（1 台）'))
  expect(retryFailedBtn).not.toBeUndefined()
  await act(async () => { retryFailedBtn?.click() })

  const retryCall = calls.filter(c => c.path === '/interconnect/servers/batch-activate')[1]
  expect(retryCall?.body).toEqual({
    network_id: 1,
    server_ids: [2],
    retry_failed_only: true,
  })
})

it('renders region flags and supports search, region filter, and status filter with scoped select-all', async () => {
  const client = {
    requestV2: vi.fn(async () => ({
      networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
      members: [
        { server_id: 2, network_id: 1, activation_state: 'active', mesh_ip: '100.96.0.2', online: true },
      ],
      server_installer_ready: { 1: true, 2: true, 3: true, 4: false },
    })),
  }
  const servers = [
    { id: 1, name: 'OPTAGE-Tokyo', status: 'online', region_code: 'JP', public_ipv4: '203.0.113.1' },
    { id: 2, name: 'HKT-Core', status: 'online', region_code: 'HK', public_ipv4: '203.0.113.2' },
    { id: 3, name: 'Softbank-JP', status: 'online', detected_region_code: 'JP', public_ipv4: '203.0.113.3' },
    { id: 4, name: 'CDT-Legacy', status: 'online', region_code: 'SG', public_ipv4: '203.0.113.4' },
  ] as Server[]

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={vi.fn()}
        onClose={vi.fn()}
      />,
    )
  })

  // Flags are rendered for every server row
  const flags = document.body.querySelectorAll('.mesh-server-row img.region-flag')
  expect(flags.length).toBe(4)

  // Search by localized region name ("日本") matches OPTAGE-Tokyo and Softbank-JP
  const searchInput = document.body.querySelector('input[aria-label="搜索服务器"]') as HTMLInputElement
  expect(searchInput).not.toBeNull()
  const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
  await act(async () => {
    nativeSetter?.call(searchInput, '日本')
    searchInput.dispatchEvent(new Event('input', { bubbles: true }))
  })
  let rows = [...document.body.querySelectorAll('.mesh-server-row')]
  expect(rows.length).toBe(2)
  expect(document.body.textContent).toContain('匹配 2 台')

  // Select-all only selects currently filtered eligible servers (both JP nodes)
  const selectAll = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('全选当前可激活'))
  await act(async () => { selectAll?.click() })
  expect(document.body.textContent).toContain('已选 2 / 4 台服务器')

  // Clear search and filter by status "待升级"
  const clearBtn = document.body.querySelector('button[aria-label="清空搜索"]') as HTMLButtonElement
  await act(async () => { clearBtn?.click() })
  const pendingPill = [...document.body.querySelectorAll('.mesh-filter-pill')].find(btn => btn.textContent?.includes('待升级')) as HTMLButtonElement
  await act(async () => { pendingPill?.click() })
  rows = [...document.body.querySelectorAll('.mesh-server-row')]
  expect(rows.length).toBe(1)
  expect(rows[0].textContent).toContain('CDT-Legacy')

  // Reset status to 全部 and filter by region HK via CustomSelect trigger + option
  const allPill = [...document.body.querySelectorAll('.mesh-filter-pill')].find(btn => btn.textContent?.includes('全部')) as HTMLButtonElement
  await act(async () => { allPill?.click() })
  const regionTrigger = document.body.querySelector('button[aria-label="按地区筛选"]') as HTMLButtonElement
  expect(regionTrigger).not.toBeNull()
  await act(async () => { regionTrigger.click() })
  const hkOption = [...document.body.querySelectorAll('[role="option"]')].find(el => el.textContent?.includes('香港')) as HTMLElement
  expect(hkOption).not.toBeUndefined()
  await act(async () => { hkOption.click() })
  rows = [...document.body.querySelectorAll('.mesh-server-row')]
  expect(rows.length).toBe(1)
  expect(rows[0].textContent).toContain('HKT-Core')
  expect(rows[0].textContent).toContain('100.96.0.2')
})

it('tests bidirectional latency between two active CF Mesh servers from the latency tab', async () => {
  const calls: Array<{ path: string; body?: any }> = []
  const client = {
    requestV2: vi.fn(async (path: string, init?: { method?: string; body?: string }) => {
      calls.push({ path, body: init?.body ? JSON.parse(init.body) : undefined })
      if (path === '/interconnect/servers') {
        return {
          networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
          members: [
            { server_id: 1, network_id: 1, activation_state: 'active', mesh_ip: '100.96.0.10', online: true },
            { server_id: 2, network_id: 1, activation_state: 'active', mesh_ip: '100.96.0.20', online: true },
            { server_id: 3, network_id: 1, activation_state: 'inactive' },
          ],
          server_installer_ready: { 1: true, 2: true, 3: true },
        }
      }
      if (path === '/interconnect/links/latency') {
        return {
          operations: [{
            network_id: 1,
            network_name: '主网络',
            forward: {
              source_server_id: 1,
              source_server_name: 'Tokyo-A',
              source_mesh_ip: '100.96.0.10',
              target_server_id: 2,
              target_server_name: 'Singapore-B',
              target_mesh_ip: '100.96.0.20',
              mode: 'icmp',
              ok: true,
              sample_count: 4,
              success_count: 4,
              loss_rate: 0,
              min_latency_ms: 22,
              avg_latency_ms: 24,
              max_latency_ms: 27,
              jitter_ms: 2,
              samples_ms: [22, 24, 23, 27],
            },
            reverse: {
              source_server_id: 2,
              source_server_name: 'Singapore-B',
              source_mesh_ip: '100.96.0.20',
              target_server_id: 1,
              target_server_name: 'Tokyo-A',
              target_mesh_ip: '100.96.0.10',
              mode: 'icmp',
              ok: true,
              sample_count: 4,
              success_count: 4,
              loss_rate: 0,
              min_latency_ms: 23,
              avg_latency_ms: 25,
              max_latency_ms: 28,
              jitter_ms: 1,
              samples_ms: [23, 25, 24, 28],
            },
          }],
        }
      }
      return {}
    }),
  }
  const servers = [
    { id: 1, name: 'Tokyo-A', status: 'online', region_code: 'JP' },
    { id: 2, name: 'Singapore-B', status: 'online', region_code: 'SG' },
    { id: 3, name: 'Idle-Node', status: 'online', region_code: 'US' },
  ] as Server[]

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={vi.fn()}
        onClose={vi.fn()}
      />,
    )
  })

  const latencyTab = [...document.body.querySelectorAll('[role="tab"]')].find(btn => btn.textContent?.includes('节点延迟测试')) as HTMLButtonElement
  expect(latencyTab).not.toBeUndefined()
  await act(async () => { latencyTab.click() })

  const startBtn = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('开始测试延迟')) as HTMLButtonElement
  expect(startBtn).not.toBeUndefined()
  expect(startBtn.disabled).toBe(false)
  await act(async () => { startBtn.click() })

  const latencyCall = calls.find(c => c.path === '/interconnect/links/latency')
  expect(latencyCall?.body).toEqual({
    source_server_id: 1,
    target_server_id: 2,
    sample_count: 4,
    bidirectional: true,
  })
  expect(document.body.textContent).toContain('24 ms')
  expect(document.body.textContent).toContain('25 ms')
  expect(document.body.textContent).toContain('22 / 27 ms')
  expect(document.body.textContent).toContain('0%（4/4）')
})

it('shows an error instead of crashing when latency response envelope is malformed', async () => {
  const client = {
    requestV2: vi.fn(async (path: string) => {
      if (path === '/interconnect/servers') {
        return {
          networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
          members: [
            { server_id: 1, network_id: 1, activation_state: 'active', mesh_ip: '100.96.0.10', online: true },
            { server_id: 2, network_id: 1, activation_state: 'active', mesh_ip: '100.96.0.20', online: true },
          ],
          server_installer_ready: { 1: true, 2: true },
        }
      }
      return { operations: [] }
    }),
  }
  const servers = [
    { id: 1, name: 'Tokyo-A', status: 'online', region_code: 'JP' },
    { id: 2, name: 'Singapore-B', status: 'online', region_code: 'SG' },
  ] as Server[]
  const notify = vi.fn()

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={notify}
        onClose={vi.fn()}
      />,
    )
  })

  const latencyTab = [...document.body.querySelectorAll('[role="tab"]')].find(btn => btn.textContent?.includes('节点延迟测试')) as HTMLButtonElement
  await act(async () => { latencyTab.click() })
  const startBtn = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('开始测试延迟')) as HTMLButtonElement
  await act(async () => { startBtn.click() })

  expect(document.body.textContent).toContain('延迟测试结果格式异常')
  expect(notify).toHaveBeenCalledWith('延迟测试结果格式异常，请稍后重试', 'error')
})

it('supports batch upgrading CF Mesh clients to beta channel with warp-svc memory guard', async () => {
  const calls: Array<{ path: string; body?: any }> = []
  const client = {
    requestV2: vi.fn(async (path: string, init?: { method?: string; body?: string }) => {
      calls.push({ path, body: init?.body ? JSON.parse(init.body) : undefined })
      if (path === '/interconnect/servers') {
        return {
          networks: [{ id: 1, name: '主网络', organization: 'my-org' }],
          members: [
            {
              server_id: 1,
              network_id: 1,
              activation_state: 'active',
              mesh_ip: '100.96.0.10',
              client_version: '2026.9.3927.0',
              client_channel: 'stable',
              warp_memory_bytes: 559 * 1024 * 1024,
              warp_memory_limit_mb: 0,
              online: true,
            },
            {
              server_id: 2,
              network_id: 1,
              activation_state: 'active',
              mesh_ip: '100.96.0.20',
              client_version: '2026.9.3927.0',
              client_channel: 'stable',
              warp_memory_bytes: 708 * 1024 * 1024,
              warp_memory_limit_mb: 384,
              online: true,
            },
          ],
          server_installer_ready: { 1: true, 2: true },
          server_cf_mesh_client_manage_ready: { 1: true, 2: false },
        }
      }
      if (path === '/interconnect/servers/batch-upgrade-client') {
        return {
          operations: [{
            succeeded: 1,
            failed: 0,
            results: [{ server_id: 1, ok: true, operation_id: 'mop_upg_1' }],
          }],
        }
      }
      return {}
    }),
  }
  const servers = [
    { id: 1, name: 'Telia', status: 'online', region_code: 'SE' },
    { id: 2, name: 'YT', status: 'online', region_code: 'HK' },
  ] as Server[]
  const notify = vi.fn()

  await act(async () => {
    root.render(
      <BatchMeshActivateDialog
        servers={servers}
        client={client}
        notify={notify}
        onClose={vi.fn()}
      />,
    )
  })

  const upgradeTab = [...document.body.querySelectorAll('[role="tab"]')].find(btn => btn.textContent?.includes('客户端维护')) as HTMLButtonElement
  expect(upgradeTab).not.toBeUndefined()
  await act(async () => { upgradeTab.click() })

  expect(document.body.textContent).toContain('559 MiB')
  expect(document.body.textContent).toContain('708 MiB')
  expect(document.body.textContent).toContain('上限 384M')
  expect(document.body.textContent).toContain('Agent 待升级')

  const selectAll = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('全选可升级节点')) as HTMLButtonElement
  await act(async () => { selectAll.click() })
  const submit = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('升级所选客户端（1 台）')) as HTMLButtonElement
  expect(submit).not.toBeUndefined()
  await act(async () => { submit.click() })

  const upgCall = calls.find(c => c.path === '/interconnect/servers/batch-upgrade-client')
  expect(upgCall?.body).toEqual({
    server_ids: [1],
    channel: 'beta',
    warp_memory_limit_mb: 384,
  })
  expect(document.body.textContent).toContain('已下发客户端升级任务（Beta 通道）')
})
