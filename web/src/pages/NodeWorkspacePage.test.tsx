// @vitest-environment jsdom

import * as React from 'react'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DialogContext, type DialogApi } from '../components/ui/dialog-context'
import { NodeWorkspacePage } from './NodeWorkspacePage'

vi.mock('motion/react', async importOriginal => ({
  ...await importOriginal<typeof import('motion/react')>(),
  AnimatePresence: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}))

const tabLabel = (tab: Element) => Array.from(tab.childNodes).filter(node => node.nodeType === Node.TEXT_NODE).map(node => node.textContent).join('')

async function flushEffects() {
  await act(async () => { await new Promise(resolve => window.setTimeout(resolve, 0)) })
}

function renderWithDialogs(root: Root, node: React.ReactNode, dialogs: DialogApi) {
  root.render(<DialogContext.Provider value={dialogs}>{node}</DialogContext.Provider>)
}

describe('NodeWorkspacePage', () => {
  let container: HTMLDivElement
  let root: Root
  let dialogs: DialogApi

  beforeEach(() => {
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    container = document.createElement('div')
    document.body.appendChild(container)
    root = createRoot(container)
    dialogs = {
      alert: vi.fn(async () => undefined),
      confirm: vi.fn(async () => true),
      prompt: vi.fn(async () => null),
    }
  })

  afterEach(() => {
    act(() => root.unmount())
    container.remove()
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('loads a role-none user workspace and exposes the three accessible tabs', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [
        { id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 1 },
        { id: 2, kind: 'manual', name: '机场 B', node_count: 2 },
        { id: 3, kind: 'manual', name: '自建 C', node_count: 3 },
      ],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1, 2, 3] }],
    }
    const request = vi.fn(async (path: string) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [{ id: 'proxy_path:1', group_id: 1, name: '香港 01', protocol: 'vless', source: 'oboard', copyable: true }] }
      throw new Error(`unexpected request: ${path}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()

    const tabs = Array.from(document.querySelectorAll('[role="tab"]'))
    expect(tabs.map(tabLabel)).toEqual(['节点库', '节点组', '组合订阅'])
    expect(tabs.map(tab => tab.querySelector('.nw-tab-count')?.textContent)).toEqual(['1', '3', '1'])
    expect(tabs[0].getAttribute('aria-selected')).toBe('true')
    expect(document.body.textContent).toContain('香港 01')
    expect(Array.from(container.querySelectorAll('.nw-library-table th'), header => header.textContent)).toEqual(['节点', '节点组', '协议', '来源', '操作'])
    expect(Array.from(container.querySelector('.nw-library-table tbody tr')?.children || [], cell => cell.textContent).slice(0, 4)).toEqual(['香港 01', 'OBoard', 'vless', 'OBoard'])

    act(() => (tabs[1] as HTMLButtonElement).click())
    expect(tabs[1].getAttribute('aria-selected')).toBe('true')
    expect(document.body.textContent).toContain('系统组')

    act(() => (tabs[2] as HTMLButtonElement).click())
    expect(document.body.textContent).toContain('默认组合')
    expect(document.body.textContent).toContain('复制订阅')
    expect(Array.from(document.querySelectorAll('[aria-label="输出节点组"] li > span'), item => item.textContent)).toEqual(['OBoard', '机场 B', '自建 C'])
    expect(document.querySelector('.nw-output-group-row')).toBeNull()
    act(() => (Array.from(document.querySelectorAll('button')).find(button => button.textContent?.includes('编辑组合')) as HTMLButtonElement).click())
    expect(Array.from(document.querySelectorAll('.nw-output-group-row > span')).map(item => item.textContent)).toEqual(['1. OBoard', '2. 机场 B', '3. 自建 C'])
    act(() => (document.querySelector('[aria-label="上移 自建 C"]') as HTMLButtonElement).click())
    expect(Array.from(document.querySelectorAll('.nw-output-group-row > span')).map(item => item.textContent)).toEqual(['1. OBoard', '2. 自建 C', '3. 机场 B'])
  })

  it('edits subscription output filters and shows preview filter stats', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [
        { id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 1 },
        { id: 2, kind: 'manual', name: '机场 B', node_count: 2 },
      ],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1, 2], filters: [{ type: 'drop_name', value: '广告' }] }],
    }
    const patched: any[] = []
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [] }
      if (path === '/subscription-outputs/2' && init?.method === 'PATCH') {
        patched.push(JSON.parse(String(init.body)))
        return { subscription_output: workspace.subscription_outputs[0] }
      }
      if (path === '/subscription-outputs/2/preview') {
        return {
          preview: {
            nodes: [{ id: 'private:1', name: '香港 01' }],
            content: '{}',
            filter_dropped: 1,
            filter_stats: [{ type: 'drop_name', value: '广告', matched: 1, dropped: 1, remaining: 1 }],
          },
          deduplicated_count: 0,
        }
      }
      throw new Error(`unexpected request: ${path} ${init?.method || ''}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()
    act(() => (Array.from(document.querySelectorAll('[role="tab"]'))[2] as HTMLButtonElement).click())

    act(() => (Array.from(document.querySelectorAll('button')).find(button => button.textContent?.includes('编辑组合')) as HTMLButtonElement).click())
    expect(document.body.textContent).toContain('过滤规则')
    expect(document.querySelectorAll('.nw-output-filter-row').length).toBe(1)
    expect(document.querySelector('.nw-output-filter-row input')?.getAttribute('value')).toBe('广告')

    const valueInput = () => document.querySelector('.nw-output-filter-row input') as HTMLInputElement
    act(() => {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')!.set!.call(valueInput(), '广告|测试')
      valueInput().dispatchEvent(new window.Event('input', { bubbles: true }))
    })
    act(() => (Array.from(document.querySelectorAll('button')).find(button => button.textContent?.includes('添加规则')) as HTMLButtonElement).click())
    expect(document.querySelectorAll('.nw-output-filter-row').length).toBe(2)
    act(() => (document.querySelectorAll('.nw-output-filter-row select')[1] as HTMLSelectElement).value = 'drop_protocol')
    act(() => (document.querySelectorAll('.nw-output-filter-row select')[1] as HTMLSelectElement).dispatchEvent(new window.Event('change', { bubbles: true })))
    act(() => (document.querySelectorAll('.nw-output-filter-row select')[2] as HTMLSelectElement).value = 'trojan')
    act(() => (document.querySelectorAll('.nw-output-filter-row select')[2] as HTMLSelectElement).dispatchEvent(new window.Event('change', { bubbles: true })))
    act(() => (Array.from(document.querySelectorAll('.dialog-chrome-foot button')).find(button => button.textContent?.includes('保存')) as HTMLButtonElement).click())
    await flushEffects()

    expect(patched.length).toBe(1)
    expect(patched[0].filters).toEqual([{ type: 'drop_name', value: '广告|测试' }, { type: 'drop_protocol', value: 'trojan' }])
    expect(patched[0].group_ids).toEqual([1, 2])

    expect(Array.from(document.querySelectorAll('[aria-label="过滤规则"] li'), item => item.textContent)).toEqual(['名字正则排除广告'])
    act(() => (Array.from(document.querySelectorAll('.nw-output-deliver button')).find(button => button.textContent?.includes('预览')) as HTMLButtonElement).click())
    await flushEffects()
    const stats = Object.fromEntries(Array.from(document.querySelectorAll('.nw-preview-stats > div'), item => [item.querySelector('dt')?.textContent, item.querySelector('dd')?.textContent]))
    expect(stats).toMatchObject({ 输出节点: '1', 规则过滤: '1', 去重: '0' })
    expect(document.querySelector('.nw-filter-stat')?.textContent).toContain('名字正则排除')
  })

  it('edits a manual node and previews a remote subscription URL', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [
        { id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 0 },
        { id: 2, kind: 'manual', name: '机场 B', node_count: 1 },
      ],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1, 2] }],
    }
    const requests: Array<{ path: string; body?: string; method?: string }> = []
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      requests.push({ path, body: String(init?.body || ''), method: init?.method })
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [{ id: 'private:1', group_id: 2, name: '香港 01', protocol: 'trojan', source: 'private', copyable: true, editable: true }] }
      if (path === '/node-library/share' && init?.method === 'POST') return { url: 'trojan://saved-hongkong' }
      if (path === '/node-library/private:1' && init?.method === 'PATCH') return { node: { id: 'private:1', name: '香港 02', protocol: 'trojan', enabled: true } }
      if (path === '/node-import-preview') return { nodes: [{ name: '预览节点', protocol: 'vless', fingerprint: 'fp' }], issues: [] }
      throw new Error(`unexpected request: ${path} ${init?.method || ''}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()

    act(() => (document.querySelector('[aria-label="编辑 香港 01"]') as HTMLButtonElement).click())
    await flushEffects()
    expect((document.querySelector('.nw-node-edit textarea') as HTMLTextAreaElement).value).toBe('trojan://saved-hongkong')
    const nameInput = document.querySelector('.nw-node-edit input') as HTMLInputElement
    act(() => {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')!.set!.call(nameInput, '香港 02')
      nameInput.dispatchEvent(new window.Event('input', { bubbles: true }))
    })
    act(() => (Array.from(document.querySelectorAll('.nw-node-edit button')).find(button => button.textContent?.includes('保存')) as HTMLButtonElement).click())
    await flushEffects()
    expect(requests).toContainEqual({ path: '/node-library/private:1', body: JSON.stringify({ name: '香港 02', content: '' }), method: 'PATCH' })

    act(() => (Array.from(document.querySelectorAll('[role="tab"]'))[1] as HTMLButtonElement).click())
    expect(document.querySelector('.nw-group-create')).toBeNull()
    act(() => (Array.from(document.querySelectorAll('button')).find(button => button.textContent?.includes('添加节点组')) as HTMLButtonElement).click())
    const urlInput = document.querySelector('.nw-group-create input[type="url"]') as HTMLInputElement
    act(() => {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')!.set!.call(urlInput, 'https://example.com/sub')
      urlInput.dispatchEvent(new window.Event('input', { bubbles: true }))
    })
    act(() => (Array.from(document.querySelectorAll('.nw-group-create button')).find(button => button.textContent?.includes('预览')) as HTMLButtonElement).click())
    await flushEffects()
    expect(requests).toContainEqual({ path: '/node-import-preview', body: JSON.stringify({ url: 'https://example.com/sub' }), method: 'POST' })
    expect(document.body.textContent).toContain('可导入 1 个节点')
  })

  it('switches to the administrator global view when the session role arrives after mount', async () => {
    const workspace = {
      subject: { id: 1, username: 'admin' },
      node_groups: [{ id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 0 }],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1] }],
    }
    const request = vi.fn(async (path: string) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [] }
      if (path.startsWith('/assignable-nodes?')) return { nodes: [], total: 0, page: 1, page_size: 50 }
      throw new Error(`unexpected request: ${path}`)
    })
    const load = vi.fn().mockResolvedValue(undefined)
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ current_user: { id: 1 } }} client={{ request }} load={load} />, dialogs)
    })
    await flushEffects()
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'admin' }, current_user: { id: 1 }, users: [{ id: 1, username: 'admin', status: 'active' }], servers: [], subscription_plans: [] }} client={{ request }} load={load} />, dialogs)
    })
    await flushEffects()

    expect(document.querySelector('[role="tab"][aria-selected="true"]')?.textContent).toBe('节点目录')
    expect(Array.from(document.querySelectorAll('[role="tab"]'), tab => tab.textContent)).toEqual(['节点目录', '计费组', '订阅分发', '用户节点'])
    expect(request.mock.calls.every(([path]) => !String(path).startsWith('/node-workspace'))).toBe(true)
  })

  it('never shows the platform-user layout before the administrator page data arrives', async () => {
    const request = vi.fn(async (path: string) => {
      if (path.startsWith('/assignable-nodes?')) return { nodes: [], total: 0, page: 1, page_size: 50 }
      throw new Error(`unexpected request: ${path}`)
    })
    const load = vi.fn().mockResolvedValue(undefined)
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{}} client={{ request }} load={load} sessionUser={{ role: 'admin' }} />, dialogs)
    })
    await flushEffects()

    expect(document.querySelector('[role="tab"][aria-selected="true"]')?.textContent).toBe('节点目录')
    expect(document.body.textContent).not.toContain('节点库')
    expect(request.mock.calls.every(([path]) => !String(path).startsWith('/node-workspace') && !String(path).startsWith('/node-library'))).toBe(true)

    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'admin' }, current_user: { id: 1 }, users: [], servers: [], subscription_plans: [] }} client={{ request }} load={load} sessionUser={{ role: 'admin' }} />, dialogs)
    })
    await flushEffects()

    expect(document.querySelector('[role="tab"][aria-selected="true"]')?.textContent).toBe('节点目录')
    expect(request.mock.calls.every(([path]) => !String(path).startsWith('/node-workspace') && !String(path).startsWith('/node-library'))).toBe(true)
  })

  it('waits for the role instead of rendering the platform-user layout when it is unknown', async () => {
    const request = vi.fn(async (path: string) => { throw new Error(`unexpected request: ${path}`) })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()

    expect(document.querySelector('[role="tablist"]')).toBeNull()
    expect(document.body.textContent).toContain('正在加载节点')
    expect(request).not.toHaveBeenCalled()
  })

  it('edits node groups including remote subscription URLs and manual node links', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [
        { id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 1 },
        { id: 2, kind: 'manual', name: '机场 B', node_count: 1 },
        { id: 3, kind: 'remote', name: 'DDG', node_count: 0 },
      ],
      node_sources: [{ id: 9, group_id: 3, url_display: 'https://mweujowynb.rini.ma/...', status: 'ready', last_success_at: null }],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1] }],
    }
    const patched: Array<Record<string, unknown>> = []
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [] }
      if (path.startsWith('/node-groups/') && init?.method === 'PATCH') {
        const payload = JSON.parse(String(init.body)) as Record<string, unknown>
        patched.push({ path, ...payload })
        return { node_group: { id: Number(path.split('/')[2]) } }
      }
      throw new Error(`unexpected request: ${path} ${init?.method || ''}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()
    act(() => (Array.from(document.querySelectorAll('[role="tab"]'))[1] as HTMLButtonElement).click())

    expect(document.body.textContent).toContain('DDG')
    act(() => (document.querySelector('[aria-label="编辑 DDG"]') as HTMLButtonElement).click())
    const remoteForm = document.querySelector('.nw-group-edit') as HTMLFormElement
    expect(remoteForm).not.toBeNull()
    expect(remoteForm.textContent).toContain('HTTPS 订阅 URL')
    expect(remoteForm.textContent).toContain('当前 https://mweujowynb.rini.ma/...')
    const remoteURLInput = remoteForm.querySelector('input[type="url"]') as HTMLInputElement
    act(() => {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')!.set!.call(remoteURLInput, 'https://new.example.com/sub')
      remoteURLInput.dispatchEvent(new window.Event('input', { bubbles: true }))
    })
    act(() => (Array.from(remoteForm.querySelectorAll('button')).find(button => button.textContent?.includes('保存')) as HTMLButtonElement).click())
    await flushEffects()
    expect(patched).toContainEqual({ path: '/node-groups/3', name: 'DDG', url: 'https://new.example.com/sub' })
    expect(document.querySelector('.nw-group-edit')).toBeNull()

    act(() => (document.querySelector('[aria-label="编辑 机场 B"]') as HTMLButtonElement).click())
    const manualForm = document.querySelector('.nw-group-edit') as HTMLFormElement
    expect(manualForm.textContent).toContain('新增节点链接')
    expect(manualForm.querySelector('input[type="url"]')).toBeNull()
    const textarea = manualForm.querySelector('textarea') as HTMLTextAreaElement
    act(() => {
      Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')!.set!.call(textarea, 'ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:443#Extra-One')
      textarea.dispatchEvent(new window.Event('input', { bubbles: true }))
    })
    act(() => (Array.from(manualForm.querySelectorAll('button')).find(button => button.textContent?.includes('保存')) as HTMLButtonElement).click())
    await flushEffects()
    expect(patched).toContainEqual({ path: '/node-groups/2', name: '机场 B', content: 'ss://YWVzLTEyOC1nY206cGFzcw@1.1.1.1:443#Extra-One' })

    act(() => (document.querySelector('[aria-label="编辑 OBoard"]') as HTMLButtonElement).click())
    const systemForm = document.querySelector('.nw-group-edit') as HTMLFormElement
    expect(systemForm.querySelector('input[type="url"]')).toBeNull()
    expect(systemForm.querySelector('textarea')).toBeNull()
    act(() => (Array.from(systemForm.querySelectorAll('button')).find(button => button.textContent?.includes('取消')) as HTMLButtonElement).click())
    await flushEffects()
    expect(document.querySelector('.nw-group-edit')).toBeNull()
    expect(document.querySelectorAll('[aria-label^="编辑 "]').length).toBe(3)
  })

  it('shows saved nodes in a group and updates one manual node from its current link', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [
        { id: 2, kind: 'manual', name: '外部连接组 A', node_count: 1 },
        { id: 3, kind: 'remote', name: '远程组', node_count: 1 },
      ],
      node_sources: [{ id: 9, group_id: 3, url_display: 'https://example.com/sub', status: 'ready', last_success_at: null }],
      subscription_outputs: [],
    }
    const nodes = [
      { id: 'private:1', group_id: 2, name: '节点 A', protocol: 'vless', source: 'private', copyable: true, editable: true },
      { id: 'private:2', group_id: 3, name: '节点 B', protocol: 'trojan', source: 'private', copyable: true, editable: false },
    ]
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes }
      if (path === '/node-library/share' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { node_id?: string }
        return { url: body.node_id === 'private:1' ? 'vless://saved-node-a' : 'trojan://saved-node-b' }
      }
      if (path === '/node-library/private:1' && init?.method === 'PATCH') return { node: { id: 'private:1', name: '节点 A', protocol: 'vless' } }
      throw new Error(`unexpected request: ${path} ${init?.method || ''}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()
    act(() => (Array.from(document.querySelectorAll('[role="tab"]'))[1] as HTMLButtonElement).click())
    act(() => (document.querySelector('[aria-label="编辑 外部连接组 A"]') as HTMLButtonElement).click())

    const manualForm = document.querySelector('.nw-group-edit') as HTMLFormElement
    expect(manualForm.textContent).toContain('节点 A')
    expect(manualForm.textContent).toContain('新增节点链接')
    expect(manualForm.querySelector('[aria-label="节点链接"]')).toBeNull()
    act(() => (manualForm.querySelector('[aria-label="修改 节点 A"]') as HTMLButtonElement).click())
    await flushEffects()
    const link = document.querySelector('[aria-label="节点链接"]') as HTMLTextAreaElement
    expect(manualForm.contains(link)).toBe(false)
    expect(link.value).toBe('vless://saved-node-a')
    expect(link.readOnly).toBe(false)
    act(() => {
      Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value')!.set!.call(link, 'vless://edited-node-a')
      link.dispatchEvent(new window.Event('input', { bubbles: true }))
    })
    act(() => (Array.from(document.querySelectorAll('button')).find(button => button.textContent?.includes('保存这个节点')) as HTMLButtonElement).click())
    await flushEffects()
    expect(request.mock.calls).toContainEqual(['/node-library/private:1', expect.objectContaining({ method: 'PATCH', body: JSON.stringify({ name: '节点 A', content: 'vless://edited-node-a' }) })])

    act(() => (document.querySelector('[aria-label="编辑 远程组"]') as HTMLButtonElement).click())
    const remoteForm = document.querySelector('.nw-group-edit') as HTMLFormElement
    expect(remoteForm.textContent).toContain('节点 B')
    expect(remoteForm.querySelector('[aria-label="修改 节点 B"]')).toBeNull()
    act(() => (remoteForm.querySelector('[aria-label="查看 节点 B"]') as HTMLButtonElement).click())
    await flushEffects()
    const remoteLink = document.querySelector('[aria-label="已保存的节点链接"]') as HTMLTextAreaElement
    expect(remoteLink.value).toBe('trojan://saved-node-b')
    expect(remoteLink.readOnly).toBe(true)
    expect(remoteForm.textContent).toContain('不能单独修改')
  })

  it('waits for shared confirmation before deleting a node group', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [
        { id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 1 },
        { id: 2, kind: 'manual', name: '机场 B', node_count: 2 },
      ],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1, 2] }],
    }
    let resolveConfirm!: (value: boolean) => void
    dialogs.confirm = vi.fn(() => new Promise<boolean>(resolve => { resolveConfirm = resolve }))
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [] }
      if (path === '/node-groups/2' && init?.method === 'DELETE') return {}
      throw new Error(`unexpected request: ${path} ${init?.method || ''}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()
    act(() => (Array.from(document.querySelectorAll('[role="tab"]'))[1] as HTMLButtonElement).click())
    act(() => (document.querySelector('[aria-label="删除 机场 B"]') as HTMLButtonElement).click())

    expect(dialogs.confirm).toHaveBeenCalledWith(expect.objectContaining({ title: '删除节点组“机场 B”？', tone: 'danger' }))
    expect(request.mock.calls.some(([path, init]) => path === '/node-groups/2' && init?.method === 'DELETE')).toBe(false)

    await act(async () => {
      resolveConfirm(true)
      await new Promise(resolve => window.setTimeout(resolve, 0))
    })
    await flushEffects()
    expect(request.mock.calls.some(([path, init]) => path === '/node-groups/2' && init?.method === 'DELETE')).toBe(true)
  })

  it('creates a combination from the shared prompt result', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [{ id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 1 }],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1] }],
    }
    dialogs.prompt = vi.fn(async () => '新组合')
    const created: Array<Record<string, unknown>> = []
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/node-workspace') return workspace
      if (path === '/node-library') return { nodes: [] }
      if (path === '/subscription-outputs' && init?.method === 'POST') {
        created.push(JSON.parse(String(init.body)))
        return {}
      }
      throw new Error(`unexpected request: ${path} ${init?.method || ''}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} />, dialogs)
    })
    await flushEffects()
    act(() => (Array.from(document.querySelectorAll('[role="tab"]'))[2] as HTMLButtonElement).click())
    act(() => (document.querySelector('[aria-label="新建组合"]') as HTMLButtonElement).click())
    await flushEffects()

    expect(dialogs.prompt).toHaveBeenCalledWith(expect.objectContaining({ title: '新建组合订阅', confirmText: '创建' }))
    expect(created).toEqual([{ name: '新组合', group_ids: [1] }])
  })

  it('opens combination subscriptions when an output has no groups', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: null, filters: null }],
    }
    const request = vi.fn(async (path: string) => {
      if (path.startsWith('/assignable-nodes?')) return { nodes: [], total: 0, page: 1, page_size: 50 }
      if (path === '/node-workspace?user_id=7') return workspace
      if (path === '/node-library?user_id=7') return { nodes: [] }
      throw new Error(`unexpected request: ${path}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'admin' }, current_user: { id: 7 }, users: [{ id: 7, username: 'alice', status: 'active' }], servers: [], subscription_plans: [] }} client={{ request }} load={vi.fn()} />, dialogs)
    })
    await flushEffects()

    act(() => (Array.from(document.querySelectorAll('[role="tab"]')).find(tab => tab.textContent === '用户节点') as HTMLButtonElement).click())
    await flushEffects()
    act(() => (Array.from(document.querySelectorAll('[aria-label="节点工作台"] [role="tab"]'))[2] as HTMLButtonElement).click())
    expect(container.querySelector('[aria-label="组合订阅"]')?.textContent).toContain('未选择节点组')
    expect(container.querySelector('.nw-output-list-meta')?.textContent).toContain('0 个节点组 · 0 条规则')
  })

  it('keeps a rejected node edit open with its input and error', async () => {
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (init?.method === 'PATCH') throw Object.assign(new Error('名称不可用'), { status: 400 })
      if (path === '/node-workspace') return { subject: { id: 7, username: 'alice' }, node_groups: [], node_sources: [], subscription_outputs: [] }
      return { nodes: [{ id: 'private:1', name: '节点 A', protocol: 'vless', editable: true, copyable: true }] }
    })
    await act(async () => renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn()} />, dialogs))
    await flushEffects()
    act(() => container.querySelector<HTMLButtonElement>('[aria-label="编辑 节点 A"]')!.click())
    const name = document.querySelector<HTMLInputElement>('.nw-node-edit input')!
    act(() => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(name, '新的名称')
      name.dispatchEvent(new Event('input', { bubbles: true }))
    })
    act(() => Array.from(document.querySelectorAll('.nw-node-edit button')).find(button => button.textContent?.includes('保存'))?.dispatchEvent(new MouseEvent('click', { bubbles: true })))
    await flushEffects()
    expect(document.querySelector<HTMLInputElement>('.nw-node-edit input')?.value).toBe('新的名称')
    expect(document.querySelector('.nw-node-edit [role="alert"]')?.textContent).toBe('名称不可用')
  })

  it('does not close a node draft typed after submission or duplicate a double click', async () => {
    let finish!: () => void
    const pending = new Promise<void>(resolve => { finish = resolve })
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (init?.method === 'PATCH') { await pending; return {} }
      if (path === '/node-workspace') return { subject: { id: 7, username: 'alice' }, node_groups: [], node_sources: [], subscription_outputs: [] }
      return { nodes: [{ id: 'private:1', name: '节点 A', protocol: 'vless', editable: true, copyable: true }] }
    })
    await act(async () => renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn()} />, dialogs))
    await flushEffects()
    act(() => container.querySelector<HTMLButtonElement>('[aria-label="编辑 节点 A"]')!.click())
    const name = document.querySelector<HTMLInputElement>('.nw-node-edit input')!
    const save = Array.from(document.querySelectorAll<HTMLButtonElement>('.nw-node-edit button')).find(button => button.textContent?.includes('保存'))!
    act(() => { save.click(); save.click() })
    act(() => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(name, '继续输入')
      name.dispatchEvent(new Event('input', { bubbles: true }))
    })
    await act(async () => { finish(); await pending })
    await flushEffects()
    expect(request.mock.calls.filter(([, init]) => init?.method === 'PATCH')).toHaveLength(1)
    expect(document.querySelector<HTMLInputElement>('.nw-node-edit input')?.value).toBe('继续输入')
    expect(document.querySelector('.nw-node-edit [role="status"]')?.textContent).toContain('未保存')
  })

  it('scopes the administrator user view to the selected user and keeps distribution separate', async () => {
    const workspace = {
      subject: { id: 7, username: 'alice' },
      node_groups: [{ id: 1, kind: 'oboard', system_key: 'oboard', name: 'OBoard', node_count: 1 }],
      node_sources: [],
      subscription_outputs: [{ id: 2, name: '默认组合', is_default: true, enabled: true, group_ids: [1] }],
    }
    const request = vi.fn(async (path: string) => {
      if (path.startsWith('/assignable-nodes?')) return { nodes: [], total: 0, page: 1, page_size: 50 }
      if (path === '/node-workspace?user_id=7') return workspace
      if (path === '/node-library?user_id=7') return { nodes: [{ id: 'proxy_path:1', group_id: 1, name: '东京 01', protocol: 'vless', source: 'oboard', copyable: true }] }
      throw new Error(`unexpected request: ${path}`)
    })
    const data = { session: { role: 'admin' }, current_user: { id: 1 }, users: [{ id: 1, username: 'admin', status: 'active' }, { id: 7, username: 'alice', status: 'active' }], servers: [], subscription_plans: [] }
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={data} client={{ request }} load={vi.fn().mockResolvedValue(undefined)} legacySubscriptions={<div className="legacy-distribution">分发面板</div>} />, dialogs)
    })
    await flushEffects()
    expect(document.querySelector('.legacy-distribution')).toBeNull()

    act(() => (Array.from(document.querySelectorAll('[role="tab"]')).find(tab => tab.textContent === '订阅分发') as HTMLButtonElement).click())
    expect(document.querySelector('.legacy-distribution')?.textContent).toBe('分发面板')

    act(() => (Array.from(document.querySelectorAll('[role="tab"]')).find(tab => tab.textContent === '用户节点') as HTMLButtonElement).click())
    await flushEffects()
    const picker = document.querySelector('[aria-label="选择用户视角"]') as HTMLSelectElement
    await act(async () => {
      picker.value = '7'
      picker.dispatchEvent(new window.Event('change', { bubbles: true }))
    })
    await flushEffects()

    expect(document.body.textContent).toContain('正在代管 alice 的节点')
    expect(document.body.textContent).toContain('东京 01')
    expect(document.querySelector('.legacy-distribution')).toBeNull()
    expect(Array.from(document.querySelectorAll('[aria-label="节点工作台"] [role="tab"]'), tabLabel)).toEqual(['节点库', '节点组', '组合订阅'])
  })

  it('gives a platform user a dedicated subscription link tab', async () => {
    const request = vi.fn(async (path: string) => {
      if (path === '/node-workspace') return { subject: { id: 7, username: 'alice' }, node_groups: [], node_sources: [], subscription_outputs: [] }
      if (path === '/node-library') return { nodes: [] }
      throw new Error(`unexpected request: ${path}`)
    })
    await act(async () => {
      renderWithDialogs(root, <NodeWorkspacePage data={{ session: { role: 'none' }, current_user: { id: 7 } }} client={{ request }} load={vi.fn()} legacySubscriptions={<div className="my-subscription">我的订阅</div>} />, dialogs)
    })
    await flushEffects()
    const tabs = Array.from(document.querySelectorAll('[role="tab"]'))
    expect(tabs.map(tabLabel)).toEqual(['节点库', '节点组', '组合订阅', '订阅链接'])
    expect(document.querySelector('.my-subscription')).toBeNull()
    act(() => (tabs[3] as HTMLButtonElement).click())
    expect(document.querySelector('.my-subscription')?.textContent).toBe('我的订阅')
  })

})
