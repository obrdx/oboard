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
            succeeded: 1,
            failed: 2,
            results: [
              { server_id: 1, ok: true, operation_id: 'mop_1' },
              { server_id: 2, ok: false, failure_code: 'apt_busy', retryable: true, error: 'APT 锁忙' },
              { server_id: 3, ok: false, failure_code: 'apt_signature_failed', retryable: false, error: '签名失败' },
            ],
          }
        }
        return {
          succeeded: 1,
          failed: 0,
          results: [{ server_id: 2, ok: true, operation_id: 'mop_2_retry' }],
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
