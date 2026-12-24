// @vitest-environment jsdom

import * as React from 'react'
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DialogHost } from './main'
import type { DialogState } from './components/ui/dialog-context'
import { TopologyImpactDetail, TopologyRemovalDialogBody, type TopologyRemovalImpact } from './topology-impact'

describe('TopologyRemovalDialogBody & TopologyImpactDetail', () => {
  let host: HTMLDivElement
  let root: Root

  beforeEach(() => {
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true
    host = document.createElement('div')
    document.body.appendChild(host)
    root = createRoot(host)
  })

  afterEach(async () => {
    await act(async () => root.unmount())
    host.remove()
    document.querySelectorAll('.dialog-layer').forEach(el => el.remove())
    document.body.style.overflow = ''
    document.body.style.paddingRight = ''
    ;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = false
  })

  it('renders structured zones (target, metrics, paths, related plans) with subtitle in DialogHost', async () => {
    const impact: TopologyRemovalImpact = {
      paths: [
        { path_id: 205, name: '路径 205', root_server_id: 1, root_server_name: '广州', enabled: true, effect: 'deleted', reason: 'root', removed_steps: 1, remaining_steps: 0 },
      ],
      deleted_path_count: 1,
      truncated_path_count: 0,
      kept_direct_count: 0,
      other_root_path_count: 0,
      removed_step_count: 1,
      routing_rule_count: 0,
      plans: [{ id: 1, name: '管理员' }, { id: 2, name: 'Friends' }],
      exception_count: 0,
      inbounds: [],
      port_forwards: [],
      tunnels: [],
      forwards_deleted: false,
    }
    const dialog: DialogState = {
      id: 11,
      kind: 'confirm',
      title: '移除后续节点',
      subtitle: '仅从链路移除节点，服务器与入口保留',
      message: (
        <TopologyRemovalDialogBody
          kind="cut"
          targetLabel="广州 IX | Telia / 第 1 跳"
          targetBadge="含后续节点"
          impact={impact}
          currentRootServerID={1}
        />
      ),
      confirmText: '移除后续节点',
      pendingText: '删除中…',
      tone: 'danger',
      resolve: vi.fn(),
    }

    await act(async () => root.render(<DialogHost dialog={dialog} onClose={() => undefined} />))

    const panel = document.querySelector<HTMLElement>('[role="dialog"]')!
    expect(panel.querySelector('.dialog-chrome-subtitle')?.textContent).toBe('仅从链路移除节点，服务器与入口保留')
    expect(panel.querySelector('.ti-target-label')?.textContent).toBe('广州 IX | Telia / 第 1 跳')
    expect(panel.querySelectorAll('.ti-metric')).toHaveLength(2)
    expect(panel.querySelector('.ti-path-name')?.textContent).toBe('路径 205')
    expect(panel.querySelector('.ti-pill-danger')?.textContent).toBe('整条删除')
    const planChips = Array.from(panel.querySelectorAll('.ti-effects-dl .ti-chip')).map(el => el.textContent)
    expect(planChips).toEqual(['管理员', 'Friends'])
  })

  it('shows truncated/direct/other-root indicators and all secondary impacts', async () => {
    const impact: TopologyRemovalImpact = {
      paths: [
        { path_id: 1, name: '香港-日本', root_server_id: 9, root_server_name: '香港', enabled: false, effect: 'truncated', reason: 'hop', from_position: 2, removed_steps: 2, remaining_steps: 1, disabled: true },
        { path_id: 2, name: '直连备用', root_server_id: 1, root_server_name: '广州', enabled: true, effect: 'kept_direct', reason: 'hop', removed_steps: 1, remaining_steps: 0 },
      ],
      deleted_path_count: 0,
      truncated_path_count: 1,
      kept_direct_count: 1,
      other_root_path_count: 1,
      removed_step_count: 3,
      routing_rule_count: 2,
      plans: [{ id: 1, name: '基础套餐' }],
      exception_count: 1,
      inbounds: [{ id: 10, name: 'VLESS-443' }],
      port_forwards: [{ id: 20, name: '中转 8443' }],
      tunnels: [],
      forwards_deleted: false,
    }

    await act(async () => root.render(<TopologyImpactDetail impact={impact} currentRootServerID={1} embedded />))

    const container = host.querySelector<HTMLElement>('.topology-impact')!
    expect(container.classList.contains('is-embedded')).toBe(true)
    expect(container.querySelector('.ti-warn-pill')?.textContent).toContain('其他入口服务器')
    expect(container.textContent).toContain('已停用')
    expect(container.textContent).toContain('第 2 跳截断 · 移 2 留 1')
    expect(container.textContent).toContain('改为直连 · 移 1')
    expect(container.textContent).toContain('移除 2 条')
    expect(container.textContent).toContain('清理 1 条')
    expect(container.textContent).toContain('VLESS-443')
    expect(container.textContent).toContain('中转 8443')
    expect(container.textContent).toContain('保留')
  })

  it('renders clean empty impact state when no paths are affected', async () => {
    const impact: TopologyRemovalImpact = {
      paths: [],
      deleted_path_count: 0,
      truncated_path_count: 0,
      kept_direct_count: 0,
      other_root_path_count: 0,
      removed_step_count: 0,
      routing_rule_count: 0,
      plans: [],
      exception_count: 0,
      inbounds: [],
      port_forwards: [],
      tunnels: [],
      forwards_deleted: false,
    }

    await act(async () => root.render(<TopologyImpactDetail impact={impact} />))
    expect(host.querySelector('.ti-summary-none')?.textContent).toContain('不影响现有链路')
    expect(host.querySelector('.ti-path-list')).toBeNull()
    expect(host.querySelector('.ti-effects-dl')).toBeNull()
  })
})
