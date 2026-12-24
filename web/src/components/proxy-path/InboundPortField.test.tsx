// @vitest-environment jsdom

import React, { act, useRef, useState } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { InboundPortField } from './InboundPortField'
import type { InboundPortDisplayMode } from './inbound-port'

function PortFieldHarness({
  initialPort = 10001,
  initialMode = 'auto',
  randomValues = [0.5, 0],
}: {
  initialPort?: number
  initialMode?: InboundPortDisplayMode
  randomValues?: number[]
}) {
  const [port, setPort] = useState(initialPort)
  const [portMode, setPortMode] = useState<InboundPortDisplayMode>(initialMode)
  const cursor = useRef(0)
  const random = () => {
    const value = randomValues[Math.min(cursor.current, randomValues.length - 1)]
    cursor.current += 1
    return value
  }

  return (
    <InboundPortField
      value={port}
      portMode={portMode}
      server={{ id: 1, port_range_start: 10000, port_range_end: 10005 }}
      data={{
        inbounds: [
          { id: 1, server_id: 1, port: 10000, protocol: 'vless', config_json: '{}' },
        ],
      }}
      protocol="vless"
      fallbackPort={443}
      onChange={(nextPort, nextMode) => {
        setPort(nextPort)
        setPortMode(nextMode)
      }}
      random={random}
    />
  )
}

describe('InboundPortField', () => {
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
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('supports switching between random and sequential port selection from the server pool', () => {
    act(() => root.render(<PortFieldHarness initialPort={10001} initialMode="auto" randomValues={[0.5, 0]} />))

    const input = container.querySelector<HTMLInputElement>('input[aria-label="监听端口"]')!
    const helpButton = container.querySelector<HTMLButtonElement>('button[aria-label="监听端口说明"]')!
    const buttons = Array.from(container.querySelectorAll<HTMLButtonElement>('button'))
    const sequentialButton = buttons.find(button => button.textContent === '顺序')!
    const randomButton = buttons.find(button => button.textContent === '随机')!

    expect(input.value).toBe('10001')
    act(() => helpButton.click())
    expect(document.body.querySelector('[role="tooltip"]')?.textContent).toBe('已按服务器端口池（10000–10005）顺序选择空闲端口。')

    // Free ports are [10001, 10002, 10003, 10004, 10005]. Avoiding 10001 leaves [10002, 10003, 10004, 10005]; 0.5 -> index 2 -> 10004.
    act(() => randomButton.click())
    expect(input.value).toBe('10004')
    expect(document.body.querySelector('[role="tooltip"]')?.textContent).toBe('已从服务器端口池（10000–10005）随机选择空闲端口。')

    // Clicking random again avoids 10004: candidates [10001, 10002, 10003, 10005]; 0 -> 10001.
    act(() => randomButton.click())
    expect(input.value).toBe('10001')

    // Clicking sequential picks the first free port in order (10001) and restores sequential hint.
    act(() => sequentialButton.click())
    expect(input.value).toBe('10001')
    expect(document.body.querySelector('[role="tooltip"]')?.textContent).toBe('已按服务器端口池（10000–10005）顺序选择空闲端口。')
  })
})
