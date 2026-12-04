// @vitest-environment jsdom
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import React, { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { LazyMotion, domAnimation } from 'motion/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { OnboardingDashboardCard, OnboardingProvider, OnboardingTopbarButton } from './OnboardingProvider'
import { onboardingContent, onboardingTours } from './content'
import type { OnboardingItemKey, OnboardingView } from './types'

const requiredKeys: OnboardingItemKey[] = ['password', 'controller_url', 'agent_link', 'node_defaults', 'server', 'entry', 'access', 'subscription']
const recommendedKeys: OnboardingItemKey[] = ['two_factor', 'backup', 'notifications', 'dns_credentials', 'updates', 'audit', 'security', 'retention']

function makeView(overrides: Partial<OnboardingView> = {}): OnboardingView {
  return {
    state: { status: 'pending', password_rotated: false, skipped: [], confirmed: [] },
    mode: 'fresh',
    show_welcome: true,
    items: [
      ...requiredKeys.map(key => ({ key, level: 'required' as const, status: 'pending' as const })),
      ...recommendedKeys.map(key => ({ key, level: 'recommended' as const, status: 'pending' as const })),
    ],
    required_total: requiredKeys.length,
    required_done: 0,
    recommended_total: recommendedKeys.length,
    recommended_done: 0,
    can_complete: false,
    tours: {},
    bootstrap_admin: true,
    ...overrides,
  }
}

let container: HTMLDivElement
let root: Root

beforeEach(() => {
  ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  sessionStorage.clear()
})

afterEach(() => {
  act(() => root.unmount())
  container.remove()
  document.body.innerHTML = ''
  vi.restoreAllMocks()
})

async function settle() {
  for (let index = 0; index < 8; index++) {
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)) })
  }
}

async function waitFor(check: () => boolean) {
  for (let index = 0; index < 50; index++) {
    if (check()) return
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)) })
  }
  throw new Error('condition not met')
}

function render(view: OnboardingView, settings: Record<string, any> = {}) {
  const calls: Array<{ path: string; body?: any }> = []
  const client = {
    request: vi.fn(async (path: string, init?: RequestInit) => {
      const body = init?.body ? JSON.parse(String(init.body)) : undefined
      calls.push({ path, body })
      if (path === '/onboarding' && body?.action === 'start') {
        return { ...view, show_welcome: false, mode: 'tracked', state: { ...view.state, status: 'in_progress' } }
      }
      if (path === '/onboarding/tours') {
        return { tours: { ...view.tours, [body.key]: body.status } }
      }
      if (path === '/settings') {
        return {
          settings: {
            server_default_bbr_qdisc: 'fq',
            server_default_bbr_cake_bandwidth_mbit: 0,
            server_default_tcp_tuning_enabled: 'true',
            server_default_mtu_mode: 'detect',
            server_default_time_correction_mode: 'auto',
            ...settings,
          },
        }
      }
      return view
    }),
  }
  const navigate = vi.fn()
  act(() => root.render(
    <LazyMotion features={domAnimation}>
      <OnboardingProvider client={client} isAdmin navigate={navigate} notify={vi.fn()} realtimeRevision={0}>
        <OnboardingTopbarButton />
        <OnboardingDashboardCard />
      </OnboardingProvider>
    </LazyMotion>,
  ))
  return { calls, navigate }
}

const text = () => document.body.textContent || ''

it('opens the two-phase setup guide from the welcome screen on a new panel', async () => {
  const { calls } = render(makeView())
  await settle()
  await waitFor(() => text().includes('欢迎使用 OBoard'))
  expect(document.querySelector('.onboarding-card')).not.toBeNull()

  const start = [...document.querySelectorAll('button')].find(button => button.textContent?.includes('开始配置'))!
  await act(async () => start.click())
  await settle()
  await waitFor(() => Boolean(document.querySelector('.onboarding-guide')))
  expect(calls.some(call => call.body?.action === 'start')).toBe(true)
  expect(text()).not.toContain('欢迎使用 OBoard')
  expect(document.querySelector('.onboarding-step.is-active')?.textContent).toContain('修改初始密码')
  expect(document.querySelectorAll('.onboarding-step')).toHaveLength(requiredKeys.length)
  expect(text()).toContain('安全与通信基座')
  expect(text()).toContain('节点接入与业务打通')
})

it('shows reverse-proxy diagnostics in controller_url and CAKE bandwidth when CAKE is chosen', async () => {
  const view = makeView({
    mode: 'tracked',
    show_welcome: false,
    state: { status: 'in_progress', password_rotated: true, skipped: [], confirmed: [] },
    items: [
      { key: 'password', level: 'required', status: 'done' },
      {
        key: 'controller_url',
        level: 'required',
        status: 'pending',
        detail: {
          url: '',
          https: false,
          reverse_proxy: { peer_ip: '172.18.0.2', peer_trusted: false, forwarded_for_present: true, https: false },
        },
      },
      ...requiredKeys.slice(2).map(key => ({ key, level: 'required' as const, status: 'pending' as const })),
      ...recommendedKeys.map(key => ({ key, level: 'recommended' as const, status: 'pending' as const })),
    ],
    required_done: 1,
  })
  render(view)
  await settle()
  await waitFor(() => Boolean(document.querySelector('.onboarding-guide')))
  expect(text()).toContain('上游代理未受信')

  const defaultsStep = [...document.querySelectorAll<HTMLButtonElement>('.onboarding-step')].find(btn => btn.textContent?.includes('节点默认参数'))!
  await act(async () => defaultsStep.click())
  await settle()
  await waitFor(() => Boolean(document.querySelector('button[aria-label="拥塞控制"]')))
  expect(document.querySelector('input[aria-label="CAKE 出站带宽"]')).toBeNull()

  const trigger = document.querySelector<HTMLButtonElement>('button[aria-label="拥塞控制"]')!
  await act(async () => trigger.click())
  await settle()
  const cakeOption = [...document.querySelectorAll<HTMLElement>('[role="option"]')].find(item => item.textContent?.includes('CAKE'))!
  await act(async () => cakeOption.click())
  await settle()
  expect(document.querySelector('input[aria-label="CAKE 出站带宽"]')).not.toBeNull()
})

it('keeps an established panel quiet, exposes all 4 tutorials, and launches interactive player', async () => {
  const { calls } = render(makeView({ mode: 'established', show_welcome: false }))
  await settle()
  expect(text()).not.toContain('欢迎使用 OBoard')
  expect(document.querySelector('.onboarding-card')).toBeNull()
  expect(document.querySelector('.onboarding-resume')).toBeNull()

  const entry = document.querySelector<HTMLButtonElement>('.onboarding-topbar-button')!
  expect(entry.getAttribute('aria-label')).toBe('初始化与教程')
  await act(async () => entry.click())
  await settle()
  await waitFor(() => Boolean(document.querySelector('.onboarding-guide')))
  expect(document.querySelector('.onboarding-tabs [aria-selected="true"]')?.textContent).toContain('使用教程')
  expect(document.querySelectorAll('.onboarding-tutorial-card')).toHaveLength(onboardingTours.length)

  const watchBtn = document.querySelector<HTMLButtonElement>('.onboarding-tutorial-card button')!
  await act(async () => watchBtn.click())
  await settle()
  await waitFor(() => Boolean(document.querySelector('.pd-player')))
  expect(calls.some(call => call.path === '/onboarding/tours' && call.body?.key === 'architecture' && call.body?.status === 'started')).toBe(true)
})

it('describes every checklist item accurately including alert-only audit policy', () => {
  for (const key of [...requiredKeys, ...recommendedKeys]) {
    const content = onboardingContent[key]
    expect(content.title, key).toBeTruthy()
    expect(content.shortTitle, key).toBeTruthy()
    expect(content.summary, key).toBeTruthy()
    expect(content.description, key).toBeTruthy()
  }
  expect(onboardingContent.audit.description).toContain('仅告警')
  expect(onboardingContent.audit.description).not.toContain('暂停对应设备')
})

it('renders the top-bar onboarding entry only on the dashboard page', () => {
  const mainSource = readFileSync(resolve(__dirname, '../../main.tsx'), 'utf8')
  const matches = mainSource.match(/<OnboardingTopbarButton\b[^>]*\/>/g) || []
  expect(matches).toHaveLength(1)
  expect(mainSource).toContain("{tab === 'dashboard' && <OnboardingTopbarButton />}")
})

it('locks setup guide height and reserves independent scrollbars to prevent layout shift', () => {
  const css = readFileSync(resolve(__dirname, './onboarding.css'), 'utf8')
  const demoCss = readFileSync(resolve(__dirname, './demo/demo.css'), 'utf8')
  expect(css).toContain('height: min(88dvh, 820px);')
  expect(css).toMatch(/\.onboarding-rail\s*\{[^}]*overflow-y:\s*auto;[^}]*scrollbar-gutter:\s*stable;/s)
  expect(css).toMatch(/\.onboarding-detail-stage\s*\{[^}]*overflow-y:\s*auto;[^}]*scrollbar-gutter:\s*stable;/s)
  expect(demoCss).not.toContain('border-left: 3px solid')
})
