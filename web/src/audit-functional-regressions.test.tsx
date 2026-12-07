// @vitest-environment jsdom
import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DialogContext } from './components/ui/dialog-context'
import { SearchableMultiSelect } from './components/ui/SearchableMultiSelect'
import { ServerBasicSettingsDialog } from './components/server/ServerBasicSettingsDialog'
import { NetworkSettingsTab } from './components/server/network/NetworkSettingsTab'
import { MCPPrivilegedAccess } from './components/mcp/MCPPrivilegedAccess'
import { AssignPlanUsersDialog } from './components/node-assignment/AssignPlanUsersDialog'
import { AuditPolicySettings } from './audit-policy-settings'
import { AuditCollectionSettings } from './audit-collection-settings'
import { PluginEditor } from './features/plugins/PluginEditor'
import { FamilySplitTemplateEditor } from './components/proxy-path/FamilySplitTemplateEditor'
import type { Server } from './components/proxy-path/types'

vi.mock('./components/ui/motion', () => ({
  MotionDialogPanel: ({ children, className }: { children: React.ReactNode; className?: string }) => (
    <div role="dialog" className={className}>{children}</div>
  ),
}))

async function flush() {
  await act(async () => {
    await new Promise(resolve => window.setTimeout(resolve, 0))
  })
}

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const proto = input instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')!.set!
  setter.call(input, value)
  input.dispatchEvent(new Event('input', { bubbles: true }))
  input.dispatchEvent(new Event('change', { bubbles: true }))
}

describe('PR 1 functional regression tests', () => {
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
    document.querySelectorAll('.custom-select-menu, .dialog-root, .searchable-multi-select-menu').forEach(el => el.remove())
    container.remove()
    document.body.style.overflow = ''
    vi.restoreAllMocks()
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('H1+L3: ServerBasicSettingsDialog preserves ISO expiry and resolves manual region code', async () => {
    const onSubmit = vi.fn(async () => {})
    const server = {
      id: 9,
      name: 'edge-1',
      region_mode: 'auto',
      region_code: '',
      detected_region_code: 'JP',
      expires_at: '2026-10-01T00:00:00Z',
    } as Server

    await act(async () => {
      root.render(<ServerBasicSettingsDialog server={server} onCancel={() => {}} onSubmit={onSubmit} />)
    })

    // Switch region mode to manual via the Custom Select popup
    const modeTrigger = container.querySelector<HTMLButtonElement>('.custom-select-trigger')!
    await act(async () => { modeTrigger.click() })
    const manualOption = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.custom-select-option'))
      .find(opt => opt.textContent?.includes('手动指定'))!
    await act(async () => { manualOption.click() })

    const saveBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '保存修改')!
    await act(async () => { saveBtn.click() })

    expect(onSubmit).toHaveBeenCalledTimes(1)
    const submitted = onSubmit.mock.calls[0][0]
    expect(submitted.region_mode).toBe('manual')
    expect(submitted.region_code).toBe('JP')
    expect(submitted.expires_at).toBeTruthy()
  })

  it('M7: SearchableMultiSelect enforces disabled prop', async () => {
    const onChange = vi.fn()
    await act(async () => {
      root.render(
        <SearchableMultiSelect
          disabled
          value={['1']}
          onChange={onChange}
          options={[{ value: '1', label: 'Node A' }, { value: '2', label: 'Node B' }]}
          placeholder="选择节点"
        />,
      )
    })

    const trigger = container.querySelector<HTMLButtonElement>('.searchable-multi-select-trigger')!
    expect(trigger.disabled).toBe(true)
    await act(async () => { trigger.click() })
    expect(document.body.querySelector('.searchable-multi-select-menu')).toBeNull()
  })

  it('L4: NetworkSettingsTab PortRangeInput resyncs text on Reset', async () => {
    const server = {
      id: 1,
      name: 's1',
      port_range_start: 10000,
      port_range_end: 20000,
      internal_port_range_start: 30000,
      internal_port_range_end: 59999,
    } as Server
    await act(async () => {
      root.render(<NetworkSettingsTab server={server} onSave={async () => {}} />)
    })

    const inputs = container.querySelectorAll<HTMLInputElement>('input[aria-label="端口范围"]')
    expect(inputs[0].value).toBe('10000-20000')
    await act(async () => { setInputValue(inputs[0], '12000-15000') })
    expect(inputs[0].value).toBe('12000-15000')

    const resetBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '重置')!
    await act(async () => { resetBtn.click() })
    expect(inputs[0].value).toBe('10000-20000')
  })

  it('M13: MCPPrivilegedAccess preserves existing timed grant TTL when editing scope', async () => {
    const futureExpiry = new Date(Date.now() + 3_600_000).toISOString()
    const request = vi.fn(async (path: string, init?: RequestInit) => {
      if (path === '/servers') return [{ id: 1, name: 'hk-1' }]
      if (path.endsWith('/privileged-access') && !init?.method) {
        return {
          privileged_access: {
            capabilities: ['remote_operations'],
            resource_boundary: { resources: { server: { selection: 'all', include_future: true } } },
            expires_at: futureExpiry,
          },
        }
      }
      if (path.endsWith('/privileged-access') && init?.method === 'PUT') return { ok: true }
      return {}
    })
    const notify = vi.fn()
    await act(async () => {
      root.render(
        <MCPPrivilegedAccess
          grant={{ id: 'g1', client_name: 'Hermes' } as any}
          request={request}
          notify={notify}
          confirm={vi.fn(async () => true)}
          onClose={() => {}}
        />,
      )
    })
    await flush()

    const saveBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '保存授权')!
    await act(async () => { saveBtn.click() })
    await flush()

    const putCall = request.mock.calls.find(([p, init]) => p.endsWith('/privileged-access') && init?.method === 'PUT')
    expect(putCall).toBeTruthy()
    const body = JSON.parse(String(putCall![1]?.body))
    expect(body.until_revoked).toBe(false)
    expect(body.expires_at).toBe(futureExpiry)
  })

  it('M5: AssignPlanUsersDialog invalidates stale preview when inputs change', async () => {
    const request = vi.fn(async (path: string, init?: RequestInit & { readOnly?: boolean }) => {
      if (path === '/users/plan-assignment/preview') {
        expect(init?.readOnly).toBe(true)
        return {
          preview: {
            users_affected: 1,
            users_unchanged: 0,
            nodes_added: ['HK'],
            nodes_removed: [],
            nodes_unchanged: 0,
            affected_servers: [1],
            affected_paths: 0,
            task_count: 1,
            offline_servers: [],
            capacity_issues: [],
          },
          expected_plan_ids: { '1': 0 },
        }
      }
      return {}
    })
    const users = [
      { id: 1, username: 'alice', status: 'active' },
      { id: 2, username: 'bob', status: 'active' },
    ]
    const plans = [
      { id: 10, name: 'Plan A', enabled: true },
      { id: 20, name: 'Plan B', enabled: true },
    ]

    await act(async () => {
      root.render(
        <AssignPlanUsersDialog
          open
          defaultPlanID={10}
          plans={plans}
          users={users}
          client={{ request }}
          notify={vi.fn()}
          onClose={() => {}}
          onDone={() => {}}
        />,
      )
    })

    // Select alice
    const userCheckbox = document.body.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')[0]
    await act(async () => { userCheckbox.click() })

    // Run preview
    const previewBtn = Array.from(document.body.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent?.includes('预览影响'))!
    await act(async () => { previewBtn.click() })
    await flush()
    expect(document.body.textContent).toContain('影响用户')

    // Toggle bob -> preview must be invalidated immediately so apply cannot run against stale preview
    const bobCheckbox = document.body.querySelectorAll<HTMLInputElement>('input[type="checkbox"]')[1]
    await act(async () => { bobCheckbox.click() })
    expect(document.body.textContent).not.toContain('影响用户')
  })

  it('L6: AuditPolicySettings keeps sibling resource bound when clearing one bound', async () => {
    const client = {
      request: vi.fn(async (path: string) => {
        if (path === '/audit/policy') {
          return {
            revision: 1,
            source: { version: 'v1', epoch: 1, ipv4_prefix_bits: 24, ipv6_prefix_bits: 56 },
            source_grouping: { ipv4_prefix_bits: 24, ipv6_prefix_bits: 56, epoch: 1 },
            policy: {
              version: 'v1',
              activity_sources: { start: 2, full: 4 },
              activity_minutes: { start: 5, full: 15 },
              exposure_sources: { start: 3, full: 8 },
              source_capacity: 32,
              minimum_bytes: 1024,
              minimum_slices: 2,
            },
            resources: {
              request_rate: { start: 10, full: 50, unit: 'requests/second' },
              connections: null,
              traffic_rate: null,
            },
            resource_measurement: 'ok',
          }
        }
        return {}
      }),
    }

    await act(async () => { root.render(<AuditPolicySettings client={client} />) })
    await flush()

    const startInput = container.querySelector<HTMLInputElement>('input[aria-label="请求速率开始计分"]')!
    const fullInput = container.querySelector<HTMLInputElement>('input[aria-label="请求速率贡献上限"]')!
    expect(startInput.value).toBe('10')
    expect(fullInput.value).toBe('50')

    await act(async () => { setInputValue(fullInput, '') })
    // Clearing full must NOT wipe start!
    expect(startInput.value).toBe('10')
    expect(fullInput.value).toBe('')

    const validateBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '校验判定规则')!
    await act(async () => { validateBtn.click() })
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('资源起点与贡献上限须同时填写')
  })

  it('L6: AuditCollectionSettings prevents adding duplicate (scope, id) diagnostics', async () => {
    const client = {
      request: vi.fn(async () => ({
        mode: 'light',
        revision: 1,
        diagnostics: [{ scope: 'user', id: 42, until: '2026-12-01T00:00:00Z' }],
      })),
    }

    await act(async () => { root.render(<AuditCollectionSettings client={client} />) })
    await flush()

    const targetInput = container.querySelector<HTMLInputElement>('input[aria-label="诊断对象 ID"]')!
    await act(async () => { setInputValue(targetInput, '42') })

    const addBtn = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '加入诊断')!
    expect(addBtn.disabled).toBe(true)
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('已存在')
  })

  it('L7: PluginEditor prompts confirmation before discarding dirty changes on close', async () => {
    const onClose = vi.fn()
    const request = vi.fn(async () => ({ valid: true, issues: [], permissions: [] }))

    await act(async () => {
      root.render(
        <PluginEditor
          request={request}
          servers={[]}
          customTypes={[]}
          canPublish={false}
          notify={vi.fn()}
          onSaved={vi.fn()}
          onPublished={vi.fn()}
          onClose={onClose}
        />,
      )
    })

    const textarea = document.body.querySelector<HTMLTextAreaElement>('textarea.plugin-code-editor')!
    await act(async () => { setInputValue(textarea, 'export default function() { return 1 }') })

    const closeBtn = Array.from(document.body.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '关闭')!
    await act(async () => { closeBtn.click() })
    expect(onClose).not.toHaveBeenCalled()
    expect(document.body.textContent).toContain('放弃未保存的修改')

    const discardBtn = Array.from(document.body.querySelectorAll<HTMLButtonElement>('button')).find(b => b.textContent === '放弃并关闭')!
    await act(async () => { discardBtn.click() })
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('H5: FamilySplitTemplateEditor does not snap back bind mode and treats imported steps as terminal', async () => {
    const request = vi.fn(async () => ({}))
    const dialogs = {
      alert: vi.fn(async () => {}),
      confirm: vi.fn(async () => true),
      prompt: vi.fn(async () => null),
    }
    const data = {
      servers: [
        { id: 1, name: 'relay-a', status: 'online' },
        { id: 2, name: 'exit-b', status: 'online' },
      ],
      external_outbounds: [{ id: 10, name: 'imp-1', protocol: 'vless' }],
      family_split_templates: [{ id: 5, name: 'Dual', ipv4_path_id: 101, ipv6_path_id: 102 }],
      proxy_paths: [
        { id: 101, name: 'Dual IPv4' },
        { id: 102, name: 'Dual IPv6' },
      ],
      proxy_path_steps: [
        { id: 1, path_id: 101, position: 1, node_type: 'server_inbound', server_id: 1, config_json: '{}' },
        { id: 2, path_id: 102, position: 1, node_type: 'imported', external_outbound_id: 10, config_json: '{}' },
      ],
    }

    await act(async () => {
      root.render(
        <DialogContext.Provider value={dialogs}>
          <FamilySplitTemplateEditor
            data={data}
            client={{ request }}
            load={async () => {}}
            chainMethods={[]}
            initialTemplateID={5}
            onClose={() => {}}
          />
        </DialogContext.Provider>,
      )
    })

    // IPv6 branch ends with imported step -> treated as terminal (no 添加节点 button on IPv6, only 1 on IPv4)
    const addButtons = Array.from(container.querySelectorAll<HTMLButtonElement>('button')).filter(b => b.textContent?.includes('添加节点'))
    expect(addButtons).toHaveLength(1)

    // Switch IPv4 exit bind mode to 源地址前缀: must not snap back to 'none' or immediately PATCH
    const bindTriggers = Array.from(container.querySelectorAll<HTMLButtonElement>('.custom-select-trigger'))
    const bindTrigger = bindTriggers.find(btn => btn.textContent?.trim() === '默认')!
    await act(async () => { bindTrigger.click() })
    const prefixOpt = Array.from(document.body.querySelectorAll<HTMLButtonElement>('.custom-select-option'))
      .find(opt => opt.textContent?.includes('源地址前缀'))!
    await act(async () => { prefixOpt.click() })

    expect(container.textContent).toContain('保存出站绑定')
    expect(request).not.toHaveBeenCalled()
  })
})
