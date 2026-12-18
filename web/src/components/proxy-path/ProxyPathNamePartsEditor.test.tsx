// @vitest-environment jsdom

import * as React from 'react'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { LazyMotion, domAnimation } from 'motion/react'
import { ProxyPathNameDialog } from '../../main'
import { DialogContext } from '../ui/dialog-context'
import { reorderDraftNameParts, type DraftProxyPathNamePart } from './ProxyPathNamePartsEditor'

const dndMocks = vi.hoisted(() => ({
  lastOnDragEnd: null as null | ((event: any) => void),
}))

vi.mock('@dnd-kit/core', async () => {
  const actual = await vi.importActual<typeof import('@dnd-kit/core')>('@dnd-kit/core')
  return {
    ...actual,
    DndContext: ({ onDragEnd, children }: any) => {
      dndMocks.lastOnDragEnd = onDragEnd
      return React.createElement('div', { 'data-testid': 'dnd-context' }, children)
    },
  }
})

describe('ProxyPathNameDialog separator and drag-and-drop', () => {
  let container: HTMLDivElement
  let root: Root

  beforeEach(() => {
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    dndMocks.lastOnDragEnd = null
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
  })

  afterEach(() => {
    act(() => root.unmount())
    container.remove()
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('reorders draft name parts cleanly via helper', () => {
    const items: DraftProxyPathNamePart[] = [
      { id: 'a', part: { kind: 'server', server_id: 1 } },
      { id: 'b', part: { kind: 'separator', value: '｜' } },
      { id: 'c', part: { kind: 'server', server_id: 2 } },
    ]
    const next = reorderDraftNameParts(items, 'c', 'a')
    expect(next.map(item => item.id)).toEqual(['c', 'a', 'b'])
  })

  it('adds separators without manual typing, switches presets, supports drag reorder, and saves', async () => {
    const request = vi.fn(async () => ({}))
    const onClose = vi.fn()
    const data = {
      servers: [
        { id: 1, name: '香港', region_code: 'HK' },
        { id: 2, name: '日本', region_code: 'JP' },
      ],
      inbounds: [
        { id: 10, server_id: 1, name: 'hk-in', protocol: 'vless', port: 443, enabled: true },
      ],
      external_outbounds: [],
      proxy_paths: [
        { id: 9, kind: 'chain', inbound_id: 10, name: '香港｜日本', name_mode: 'auto', name_template: [], exit_region_mode: 'auto', exit_region_code: '', effective_exit_region_code: 'JP', enabled: true },
      ],
      proxy_path_steps: [
        { id: 101, path_id: 9, position: 1, node_type: 'server_inbound', server_id: 2, transport_mode: 'singbox' },
      ],
    }

    await act(async () => {
      root.render(
        <LazyMotion features={domAnimation}>
          <DialogContext.Provider value={{ confirm: async () => true, alert: async () => undefined, prompt: async () => null }}>
            <ProxyPathNameDialog path={data.proxy_paths[0] as any} data={data} client={{ request } as any} load={async () => undefined} onClose={onClose} />
          </DialogContext.Provider>
        </LazyMotion>,
      )
    })

    // Switch to custom template mode (MotionDialogPanel renders in document.body).
    const dialog = document.querySelector('.proxy-path-name-dialog') as HTMLElement
    expect(dialog).toBeTruthy()
    const customOption = Array.from(dialog.querySelectorAll<HTMLButtonElement>('button')).find(btn => btn.textContent?.trim() === '自定义模板')
    expect(customOption).toBeTruthy()
    await act(async () => { customOption!.click() })

    // Default custom template has 3 rows: server 1, separator ｜, server 2, each with a drag handle.
    const initialRows = dialog.querySelectorAll('.proxy-path-name-part')
    expect(initialRows).toHaveLength(3)
    expect(initialRows[1].getAttribute('data-part-kind')).toBe('separator')
    expect(dialog.querySelectorAll('.proxy-path-name-part .sortable-handle')).toHaveLength(3)
    expect(dialog.querySelector('.proxy-path-name-preview strong')?.textContent).toBe('香港｜日本')

    // Click "添加分隔符" to append a separator with default ｜ without typing.
    const addSepBtn = dialog.querySelector<HTMLButtonElement>('button[aria-label="添加分隔符"]')
    expect(addSepBtn).toBeTruthy()
    await act(async () => { addSepBtn!.click() })
    expect(dialog.querySelectorAll('.proxy-path-name-part')).toHaveLength(4)
    expect(dialog.querySelector('.proxy-path-name-preview strong')?.textContent).toBe('香港｜日本｜')

    // Click preset "→" on the newly added separator row.
    const rowsAfterSep = dialog.querySelectorAll('.proxy-path-name-part')
    const arrowPreset = Array.from(rowsAfterSep[3].querySelectorAll<HTMLButtonElement>('.proxy-path-name-separator-preset')).find(btn => btn.textContent?.trim() === '→')
    expect(arrowPreset).toBeTruthy()
    await act(async () => { arrowPreset!.click() })
    expect(dialog.querySelector('.proxy-path-name-preview strong')?.textContent).toBe('香港｜日本→')

    // Add literal text "专线".
    const addTextBtn = dialog.querySelector<HTMLButtonElement>('button[aria-label="添加文字"]')
    expect(addTextBtn).toBeTruthy()
    await act(async () => { addTextBtn!.click() })
    const literalInput = dialog.querySelector<HTMLInputElement>('.proxy-path-name-part[data-part-kind="literal"] input')
    expect(literalInput).toBeTruthy()
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
      setter?.call(literalInput, '专线')
      literalInput!.dispatchEvent(new Event('input', { bubbles: true }))
    })
    expect(dialog.querySelector('.proxy-path-name-preview strong')?.textContent).toBe('香港｜日本→专线')

    // Drag the last literal item ("专线") to the first position via DndContext onDragEnd.
    expect(dndMocks.lastOnDragEnd).toBeTypeOf('function')
    await act(async () => {
      dndMocks.lastOnDragEnd!({ active: { id: 'name-part-5' }, over: { id: 'name-part-1' } })
    })
    expect(dialog.querySelector('.proxy-path-name-preview strong')?.textContent).toBe('专线香港｜日本→')

    // Save and verify PATCH payload preserves kind: 'separator' and dragged order.
    const saveBtn = Array.from(dialog.querySelectorAll<HTMLButtonElement>('.dialog-actions button')).find(btn => btn.textContent?.trim() === '保存')
    expect(saveBtn).toBeTruthy()
    await act(async () => { saveBtn!.click() })

    expect(request).toHaveBeenCalledTimes(1)
    const [reqPath, reqInit] = request.mock.calls[0] as unknown as [string, RequestInit]
    expect(reqPath).toBe('/proxy-paths/9')
    expect(reqInit.method).toBe('PATCH')
    const payload = JSON.parse(String(reqInit.body))
    expect(payload.name_mode).toBe('custom')
    expect(payload.name_template).toEqual([
      { kind: 'literal', value: '专线' },
      { kind: 'server', server_id: 1 },
      { kind: 'separator', value: '｜' },
      { kind: 'server', server_id: 2 },
      { kind: 'separator', value: '→' },
    ])
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})
