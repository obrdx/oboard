// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { InterconnectSettingsPanel } from './InterconnectSettingsPanel'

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

it('renders create network modal with standard dialog chrome and form fields', async () => {
  const client = {
    requestV2: vi.fn(async () => ({ networks: [], cleanups: [] })),
  }

  await act(async () => {
    root.render(<InterconnectSettingsPanel client={client} notify={vi.fn()} />)
  })

  const createBtn = [...document.body.querySelectorAll('button')].find(btn => btn.textContent?.includes('新建互联网络'))
  expect(createBtn).not.toBeUndefined()
  await act(async () => { createBtn?.click() })

  const dialog = document.body.querySelector('.dialog.mesh-dialog')
  expect(dialog).not.toBeNull()
  expect(dialog?.classList.contains('modal-panel')).toBe(false)
  expect(dialog?.querySelector('header.dialog-head .dialog-close')).not.toBeNull()
  expect(dialog?.querySelector('.dialog-body.mesh-dialog-body')).not.toBeNull()
  expect(dialog?.querySelector('footer.dialog-actions button[type="submit"][form="interconnect-network-form"]')).not.toBeNull()
  expect(dialog?.querySelectorAll('.form-field').length).toBeGreaterThanOrEqual(5)
  expect(dialog?.querySelector('.settings-row')).toBeNull()
})

const meshNetwork = { id: 1, name: '测试 Mesh', status: 'pending', mesh_cidr: '100.96.0.0/12' }
const meshChange = {
  resource: 'devices/policy',
  action: 'create_device_profile',
  detail: '准备 Mesh 专用设备配置',
  applied: false,
}
const previewResult = {
  operations: [{
    network: meshNetwork,
    check: { ok: true, ready: false, applied: false, conflicts: [], changes: [meshChange] },
  }],
}

function findButton(label: string) {
  return [...document.body.querySelectorAll('button')].find(button => button.textContent?.trim() === label)
}

it('previews Mesh changes before applying them through the changeset route', async () => {
  const client = {
    requestV2: vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/interconnect/networks') return { networks: [meshNetwork], cleanups: [] }
      if (init?.body === '{"apply":false}') return previewResult
      return {
        operations: [{
          network: { ...meshNetwork, status: 'ready' },
          check: { ok: true, ready: true, applied: true, conflicts: [], changes: [{ ...meshChange, applied: true }] },
        }],
      }
    }),
  }
  const notify = vi.fn()
  await act(async () => root.render(<InterconnectSettingsPanel client={client} notify={notify} />))

  await act(async () => findButton('初始化检查')?.click())
  expect(document.body.querySelector('.mesh-change-detail')?.textContent).toBe(meshChange.detail)
  expect(client.requestV2).toHaveBeenCalledWith('/interconnect/networks/1/check', { method: 'POST', body: '{"apply":false}', readOnly: true })
  expect(notify).not.toHaveBeenCalled()

  await act(async () => findButton('确认并初始化')?.click())
  expect(client.requestV2).toHaveBeenCalledWith('/interconnect/networks/1/check', { method: 'POST', body: '{"apply":true}' })
  expect(document.body.querySelector('.mesh-change-head .status-pill')?.textContent).toBe('已应用')
  expect(notify).toHaveBeenCalledWith('互联网络「测试 Mesh」初始化已完成', 'success')
  expect(findButton('确认并初始化')).toBeUndefined()
})

it.each([
  { name: 'an incomplete preview', afterPreview: false, response: { operations: [{ check: { ready: false } }] } },
  { name: 'a malformed apply result', afterPreview: true, response: { operations: [] } },
])('shows an error and removes the confirmation action after $name', async ({ afterPreview, response }) => {
  const client = {
    requestV2: vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/interconnect/networks') return { networks: [meshNetwork], cleanups: [] }
      return afterPreview && init?.body === '{"apply":false}' ? previewResult : response
    }),
  }
  const notify = vi.fn()
  await act(async () => root.render(<InterconnectSettingsPanel client={client} notify={notify} />))

  await act(async () => findButton('初始化检查')?.click())
  if (afterPreview) {
    expect(findButton('确认并初始化')).toBeDefined()
    await act(async () => findButton('确认并初始化')?.click())
  }

  expect(document.body.querySelector('.mesh-dialog .access-note.danger')?.textContent).toContain('检查结果格式异常')
  expect(document.body.querySelector('.mesh-change-detail')).toBeNull()
  expect(findButton('确认并初始化')).toBeUndefined()
  expect(notify).not.toHaveBeenCalled()
})
