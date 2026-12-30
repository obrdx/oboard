// @vitest-environment jsdom
import * as React from 'react'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { expect, it, vi } from 'vitest'
import { BillingPanel, parseRate } from './Billing'

it('rejects out-of-range and fractional hundredths', () => {
  expect(['0', '-1', 'NaN', '1e2', '0.001', '100.01'].map(parseRate)).toEqual([0, 0, 0, 0, 0, 0])
  expect(['0.01', '1', '1.5', '100.00'].map(parseRate)).toEqual([1, 100, 150, 10000])
})
it('previews before updating and carries the preview fingerprint', async () => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true })
  const element = document.createElement('div')
  document.body.appendChild(element)
  const root = createRoot(element)
  const request = vi.fn(async (path: string, init: RequestInit) => {
    if (path.endsWith('matrix'))
      return {
        version: 3,
        plans: [],
        matrix: {},
        config: { groups: {}, nodes: {}, users: {}, revisions: {} },
        items: [
          {
            key: 'inbound:1',
            node_type: 'inbound',
            node_id: 1,
            name: '日本',
            supported: true,
            default: { rate_x100: 100, source: 'default' },
          },
        ],
      }
    if (path.endsWith('preview'))
      return {
        fingerprint: 'verified',
        affected_users: 1,
        affected_servers: 1,
        changed_bindings: 1,
        sample: {},
      }
    return { change_id: 4, billing_confirmed: false }
  })
  try {
    await act(async () =>
      root.render(<BillingPanel client={{ request }} mode="nodes" keys={['inbound:1']} />),
    )
    const click = async (label: string) => {
      await act(async () => {
        Array.from(element.querySelectorAll('button'))
          .find((el) => el.textContent === label)!
          .click()
      })
    }
    const reason = element.querySelector('input')!
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(reason, '改为默认')
      reason.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await click('预览调整')
    expect(request.mock.calls.length).toBe(2)
    expect(element.textContent).toContain('确认变更')
    await click('确认保存')
    expect(JSON.parse(String(request.mock.calls[2][1].body))).toMatchObject({
      version: 3,
      fingerprint: 'verified',
    })
    expect(element.textContent).toContain('等待执行端确认')
  } finally {
    act(() => root.unmount())
    element.remove()
  }
})
