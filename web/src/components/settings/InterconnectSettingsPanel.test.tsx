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
