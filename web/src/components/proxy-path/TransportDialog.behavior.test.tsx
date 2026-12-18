// @vitest-environment jsdom

import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { TransportDialog, type ProxyPathReusePreview, type ProxyPathReuseRequest } from './TransportDialog'

vi.mock('../ui/motion', () => ({
  MotionDialogPanel: ({ children }: { children: React.ReactNode }) => <section>{children}</section>,
}))

describe('TransportDialog preview', () => {
  let container: HTMLDivElement
  let root: Root

  beforeEach(() => {
    vi.useFakeTimers()
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
  })

  afterEach(() => {
    act(() => root.unmount())
    container.remove()
    vi.useRealTimers()
    vi.restoreAllMocks()
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('keeps an in-flight topology preview across parent rerenders', async () => {
    let resolvePreview!: (preview: ProxyPathReusePreview) => void
    const firstPreview = vi.fn((_request: ProxyPathReuseRequest) => new Promise<ProxyPathReusePreview>(resolve => { resolvePreview = resolve }))
    const refreshedPreview = vi.fn(async (_request: ProxyPathReuseRequest): Promise<ProxyPathReusePreview> => previewResult)
    const target = {
      sourceLabel: '入口 A',
      targetLabel: '服务器 B',
      targetServerID: 20,
      targetInboundID: 30,
      sources: [{ inbound_id: 10 }],
    }
    const renderDialog = (onPreview: (request: ProxyPathReuseRequest) => Promise<ProxyPathReusePreview>) => (
      <TransportDialog
        target={{ ...target, sources: target.sources.map(source => ({ ...source })) }}
        currentMode="singbox"
        chainMethods={[]}
        onPreview={onPreview}
        onCancel={() => {}}
        onSubmit={() => {}}
      />
    )

    act(() => root.render(renderDialog(firstPreview)))
    await act(async () => { vi.advanceTimersByTime(120); await Promise.resolve() })
    expect(firstPreview).toHaveBeenCalledTimes(1)
    expect(container.textContent).toContain('正在检查拓扑')

    act(() => root.render(renderDialog(refreshedPreview)))
    await act(async () => { vi.advanceTimersByTime(120); await Promise.resolve() })
    expect(firstPreview).toHaveBeenCalledTimes(1)
    expect(refreshedPreview).not.toHaveBeenCalled()

    await act(async () => { resolvePreview(previewResult); await Promise.resolve() })
    expect(container.textContent).toContain('拓扑检查通过')
    expect(container.textContent).not.toContain('正在检查拓扑')
  })

  const button = (text: string) => Array.from(container.querySelectorAll('button')).find(node => node.textContent === text)!
  const flushPreview = async () => { await act(async () => { vi.advanceTimersByTime(120) }) }
  const reuseTarget = { sourceLabel: 'A', targetLabel: 'B', targetServerID: 20, targetInboundID: 30, sources: [{ inbound_id: 10 }] }

  it('requires a matching preview and ignores an obsolete response', async () => {
    const pending: Array<(value: ProxyPathReusePreview) => void> = []
    const onPreview = vi.fn(() => new Promise<ProxyPathReusePreview>(resolve => pending.push(resolve)))
    const onSubmit = vi.fn()
    act(() => root.render(<TransportDialog target={reuseTarget} chainMethods={[]} onPreview={onPreview} onCancel={() => {}} onSubmit={onSubmit} />))
    await flushPreview()
    await act(async () => pending[0](previewResult))
    expect(button('确定').disabled).toBe(false)
    act(() => button('全部分支').click())
    expect(button('确定').disabled).toBe(true)
    await flushPreview()
    act(() => button('不复制').click())
    await flushPreview()
    await act(async () => pending[1](previewResult))
    expect(button('确定').disabled).toBe(true)
    await act(async () => pending[2](previewResult))
    expect(button('确定').disabled).toBe(false)
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('retries request failures and explains invalid previews', async () => {
    const onPreview = vi.fn().mockRejectedValueOnce(new Error('网络不可用')).mockResolvedValueOnce({ ...previewResult, valid: false }).mockResolvedValue(previewResult)
    act(() => root.render(<TransportDialog target={reuseTarget} chainMethods={[]} onPreview={onPreview} onCancel={() => {}} onSubmit={() => {}} />))
    await flushPreview()
    expect(container.textContent).toContain('网络不可用')
    act(() => button('重试检查').click())
    await flushPreview()
    expect(container.textContent).toContain('拓扑检查未通过')
    expect(button('确定').disabled).toBe(true)
    act(() => button('全部分支').click())
    await flushPreview()
    expect(button('确定').disabled).toBe(false)
  })

  it('retains branch choices while asking for a single branch', async () => {
    const onPreview = vi.fn().mockResolvedValue({ ...previewResult, branch_options: [{ path_id: 7, name: '分支七', kind: 'direct', eligible: true, step_count: 0 }] })
    act(() => root.render(<TransportDialog target={reuseTarget} chainMethods={[]} onPreview={onPreview} onCancel={() => {}} onSubmit={() => {}} />))
    await flushPreview()
    act(() => button('不复制').dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true })))
    expect(document.activeElement).toBe(button('单条分支'))
    expect(button('单条分支').tabIndex).toBe(0)
    expect(button('不复制').tabIndex).toBe(-1)
    expect(button('单条分支').getAttribute('aria-checked')).toBe('true')
    expect(button('不复制').getAttribute('aria-checked')).toBe('false')
    expect(container.textContent).toContain('请选择一条可复制的分支')
    expect(button('确定').disabled).toBe(true)
    act(() => container.querySelector<HTMLInputElement>('input[name="branch-path"]')!.click())
    await flushPreview()
    expect(onPreview.mock.lastCall?.[0].branch_path_id).toBe(7)
    expect(button('确定').disabled).toBe(false)
  })

  it('prevents duplicate saves and cancellation and retains save failures', async () => {
    let reject!: (error: Error) => void
    const onSubmit = vi.fn().mockImplementationOnce(() => new Promise<void>((_resolve, fail) => { reject = fail })).mockResolvedValue(undefined)
    const onCancel = vi.fn()
    act(() => root.render(<TransportDialog target={{ sourceLabel: 'A', targetLabel: 'B', editing: true }} chainMethods={[]} onCancel={onCancel} onSubmit={onSubmit} />))
    const confirm = button('确定')
    act(() => { confirm.click(); confirm.click() })
    expect(onSubmit).toHaveBeenCalledTimes(1)
    expect(button('取消').disabled).toBe(true)
    expect(container.querySelector<HTMLButtonElement>('[aria-label="关闭"]')!.disabled).toBe(true)
    act(() => button('取消').click())
    expect(onCancel).not.toHaveBeenCalled()
    await act(async () => reject(new Error('保存被拒绝')))
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('保存被拒绝')
    expect(button('取消').disabled).toBe(false)
    await act(async () => button('确定').click())
    expect(onSubmit).toHaveBeenCalledTimes(2)
  })

  it('keeps a stored address family when editing and inherits it for new segments', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    act(() => root.render(<TransportDialog target={{ sourceLabel: 'A', targetLabel: 'B', editing: true }} current={JSON.stringify({ chain_protocol: 'mieru', address_family: 'prefer_ipv6' })} inheritedAddressFamily="ipv4_only" chainMethods={[]} onCancel={() => {}} onSubmit={onSubmit} />))
    expect(container.querySelector('select')).toBeNull()
    expect(container.textContent).toContain('优先 IPv6')
    await act(async () => button('确定').click())
    expect(JSON.parse(onSubmit.mock.calls[0][0].config_json)).toMatchObject({ chain_protocol: 'mieru', address_family: 'prefer_ipv6' })

    const onCreate = vi.fn().mockResolvedValue(undefined)
    act(() => root.render(<TransportDialog key="new" target={{ sourceLabel: 'A', targetLabel: 'C' }} inheritedAddressFamily="prefer_ipv6" chainMethods={[]} onCancel={() => {}} onSubmit={onCreate} />))
    await act(async () => button('确定').click())
    expect(JSON.parse(onCreate.mock.calls[0][0].config_json)).toMatchObject({ chain_protocol: 'oproto', address_family: 'prefer_ipv6' })
  })

  it('never stores a family when the caller fixes the family', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    act(() => root.render(<TransportDialog target={{ sourceLabel: 'A', targetLabel: 'B' }} allowAddressFamily={false} inheritedAddressFamily="ipv6_only" chainMethods={[]} onCancel={() => {}} onSubmit={onSubmit} />))
    await act(async () => button('确定').click())
    expect(JSON.parse(onSubmit.mock.calls[0][0].config_json).address_family).toBeUndefined()
  })

  it('keeps the mode settings region stable while switching transport modes', () => {
    act(() => root.render(
      <TransportDialog
        target={{ sourceLabel: '入口 A', targetLabel: '服务器 B' }}
        currentMode="singbox"
        chainMethods={[]}
        onCancel={() => {}}
        onSubmit={() => {}}
      />,
    ))

    const modeButtons = Array.from(container.querySelectorAll<HTMLButtonElement>('[role="radio"]'))
    const settings = container.querySelector('.transport-mode-settings')
    expect(modeButtons).toHaveLength(3)
    expect(modeButtons[0].getAttribute('aria-checked')).toBe('true')
    expect(settings).not.toBeNull()

    act(() => modeButtons[2].click())
    expect(modeButtons[2].getAttribute('aria-checked')).toBe('true')
    expect(container.querySelector('.transport-mode-settings')).toBe(settings)
    expect(settings?.textContent).toContain('隧道类型')

    act(() => modeButtons[1].click())
    expect(modeButtons[1].getAttribute('aria-checked')).toBe('true')
    expect(container.querySelector('.transport-mode-settings')).toBe(settings)
    expect(settings?.textContent).toBe('')
  })

  it('configures generated OProto UDP and QUIC policies cleanly', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    act(() => root.render(
      <TransportDialog
        target={{
          sourceLabel: '沪日',
          targetLabel: 'Softbank',
          editing: true,
          staticTargetOptions: [
            { kind: 'generated', protocol: 'oproto', label: 'OProto', visibility: 'system_hidden', active_reuse_count: 2, eligible: true },
            { kind: 'generated', protocol: 'shadowsocks', chain_method: '2022-blake3-aes-128-gcm', label: 'SS 2022-128', visibility: 'system_hidden', active_reuse_count: 9, eligible: true },
          ],
        }}
        currentMode="singbox"
        chainMethods={[]}
        onCancel={() => {}}
        onSubmit={onSubmit}
      />,
    ))

    const oprotoBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('.transport-target-group button'))
      .find(node => node.textContent?.includes('OProto'))!
    expect(oprotoBtn).toBeTruthy()
    act(() => oprotoBtn.click())

    const selects = Array.from(container.querySelectorAll<HTMLSelectElement>('.transport-oproto-settings select'))
    const maxLinksInput = container.querySelector<HTMLInputElement>('.transport-oproto-settings input[type="number"]')!
    expect(selects).toHaveLength(3)
    expect(maxLinksInput).toBeTruthy()
    act(() => {
      selects[0].value = 'uot'
      selects[0].dispatchEvent(new Event('change', { bubbles: true }))
    })
    act(() => {
      selects[1].value = 'reject_on_uot'
      selects[1].dispatchEvent(new Event('change', { bubbles: true }))
    })
    act(() => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
      setter.call(maxLinksInput, '12')
      maxLinksInput.dispatchEvent(new Event('input', { bubbles: true }))
    })
    act(() => {
      selects[2].value = 'random'
      selects[2].dispatchEvent(new Event('change', { bubbles: true }))
    })
    expect(container.querySelector('.transport-preview strong')?.textContent).toContain('OProto（UoT / UoT 拒 QUIC / 12 链路 / 随机填充）')

    await act(async () => button('确定').click())
    expect(JSON.parse(onSubmit.mock.calls[0][0].config_json)).toMatchObject({
      chain_protocol: 'oproto',
      oproto_udp: 'uot',
      oproto_quic_mode: 'reject_on_uot',
      oproto_max_links: 12,
      oproto_padding_mode: 'random',
    })
  })

  it('uses a scrollable div around the disabled fieldset instead of scrolling on fieldset', () => {
    const onSubmit = vi.fn(() => new Promise<void>(() => {}))
    act(() => root.render(
      <TransportDialog
        target={{ sourceLabel: 'A', targetLabel: 'B', editing: true }}
        chainMethods={[]}
        onCancel={() => {}}
        onSubmit={onSubmit}
      />,
    ))

    const body = container.querySelector('.dialog-body.transport-dialog-body')
    const fieldset = body?.querySelector<HTMLFieldSetElement>('fieldset.transport-dialog-fields')
    expect(body?.tagName).toBe('DIV')
    expect(fieldset).not.toBeNull()
    expect(fieldset?.disabled).toBe(false)

    act(() => button('确定').click())
    expect(fieldset?.disabled).toBe(true)
  })

  it('places tunnel settings ahead of OProto settings and validates WireGuard keepalive cleanly', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined)
    act(() => root.render(
      <TransportDialog
        target={{ sourceLabel: '沪日', targetLabel: 'NB TYO', editing: true }}
        currentMode="tunnel"
        current={JSON.stringify({ chain_protocol: 'oproto', type: 'wireguard', persistent_keepalive: null })}
        chainMethods={[]}
        onCancel={() => {}}
        onSubmit={onSubmit}
      />,
    ))

    const rows = Array.from(container.querySelectorAll('.transport-mode-settings .transport-settings-row'))
    expect(rows).toHaveLength(2)
    expect(rows[0].classList.contains('transport-tunnel-settings')).toBe(true)
    expect(rows[1].classList.contains('transport-oproto-settings')).toBe(true)
    expect(rows[0].querySelector('.transport-settings-title')?.textContent).toBe('隧道设置')
    expect(rows[1].querySelector('.transport-settings-title')?.textContent).toBe('OProto 链路参数')
    expect(rows[0].textContent).toContain('目标端 UDP 监听端口由系统从目标服务器公网端口范围自动分配')

    const numberInputs = rows[0].querySelectorAll<HTMLInputElement>('input[type="number"]')
    const keepaliveInput = numberInputs[0]
    const mtuInput = numberInputs[1]
    expect(keepaliveInput.value).toBe('25')
    expect(mtuInput.value).toBe('')
    expect(button('确定').disabled).toBe(false)

    const setInputValue = (input: HTMLInputElement, value: string) => {
      act(() => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
        setter.call(input, value)
        input.dispatchEvent(new Event('input', { bubbles: true }))
      })
    }

    setInputValue(keepaliveInput, '')
    expect(keepaliveInput.getAttribute('aria-invalid')).toBe('true')
    expect(button('确定').disabled).toBe(true)

    setInputValue(keepaliveInput, '0')
    expect(keepaliveInput.getAttribute('aria-invalid')).toBe('false')
    expect(button('确定').disabled).toBe(false)

    setInputValue(mtuInput, '1000')
    expect(mtuInput.getAttribute('aria-invalid')).toBe('true')
    expect(button('确定').disabled).toBe(true)

    setInputValue(mtuInput, '1420')
    expect(mtuInput.getAttribute('aria-invalid')).toBe('false')
    expect(button('确定').disabled).toBe(false)

    await act(async () => button('确定').click())
    expect(JSON.parse(onSubmit.mock.calls[0][0].config_json)).toMatchObject({
      chain_protocol: 'oproto',
      type: 'wireguard',
      persistent_keepalive: 0,
      mtu: 1420,
    })
  })
})

const previewResult: ProxyPathReusePreview = {
  target_options: [{
    kind: 'existing',
    inbound_id: 30,
    protocol: 'vless',
    label: '已有入口',
    visibility: 'existing_visible',
    active_reuse_count: 0,
    eligible: true,
  }],
  branch_options: [],
  valid: true,
  result_path_count: 1,
}
