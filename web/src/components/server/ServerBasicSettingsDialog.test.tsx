// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { ServerBasicSettingsDialog } from './ServerBasicSettingsDialog'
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

it('keeps a server save visibly pending and prevents another submission', async () => {
  let finish!: () => void
  const onSubmit = vi.fn(() => new Promise<void>(resolve => { finish = resolve }))
  const onCancel = vi.fn()
  await act(async () => root.render(<ServerBasicSettingsDialog server={{ id: 4, name: 'Tokyo' } as Server} onSubmit={onSubmit} onCancel={onCancel} />))

  const save = [...document.body.querySelectorAll('button')].find(button => button.textContent?.includes('保存修改'))!
  await act(async () => { save.click() })

  expect(onSubmit).toHaveBeenCalledTimes(1)
  expect(save.disabled).toBe(true)
  expect(save.getAttribute('aria-busy')).toBe('true')
  expect(save.textContent).toContain('保存中')
  await act(async () => { save.click() })
  expect(onSubmit).toHaveBeenCalledTimes(1)
  expect(document.body.textContent).toContain('Tokyo')

  await act(async () => { finish() })
  expect(save.disabled).toBe(false)
  expect(onCancel).not.toHaveBeenCalled()
})

it('prompts to reset or recalculate traffic when expiry date changes the derived reset day', async () => {
  const onSubmit = vi.fn(async () => {})
  const server = {
    id: 5,
    name: 'Osaka',
    expires_at: '2027-01-05T00:00:00Z',
    traffic_reset_mode: 'month_day',
    traffic_reset_day: 5,
  } as Server
  await act(async () => root.render(<ServerBasicSettingsDialog server={server} onSubmit={onSubmit} onCancel={vi.fn()} />))

  const dateInputs = [...document.body.querySelectorAll<HTMLInputElement>('input[type="date"]')]
  const expiryInput = dateInputs[1]
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
  await act(async () => {
    setValue.call(expiryInput, '2027-01-18')
    expiryInput.dispatchEvent(new Event('input', { bubbles: true }))
    expiryInput.dispatchEvent(new Event('change', { bubbles: true }))
  })

  const save = [...document.body.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('保存修改'))!
  await act(async () => { save.click() })
  expect(onSubmit).not.toHaveBeenCalled()
  expect(document.body.textContent).toContain('是否重置当前周期流量？')

  const recalc = [...document.body.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent === '不重置，重新计算')!
  await act(async () => { recalc.click() })
  expect(onSubmit).toHaveBeenCalledTimes(1)
  expect(onSubmit.mock.calls[0][0]).toMatchObject({
    traffic_reset_mode: 'month_day',
    traffic_reset_day: 18,
    reset_traffic_on_cycle_change: false,
  })
})
