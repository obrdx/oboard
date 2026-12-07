import { describe, expect, it } from 'vitest'

import { realtimeInvalidatedPages } from './realtime-pages'

describe('realtime page invalidation', () => {
  it('invalidates only configuration surfaces for another session save', () => {
    const pages = realtimeInvalidatedPages(
      { type: 'invalidate', sequence: 9, resources: ['configuration'] },
      'servers',
      ['servers', 'notifications', 'settings'],
    )
    expect([...pages].sort()).toEqual(['dashboard', 'dns', 'nodes', 'plans', 'proxy-paths', 'servers', 'tasks', 'users'])
    expect(pages.has('notifications')).toBe(false)
    expect(pages.has('settings')).toBe(false)
  })

  it('invalidates every cached page plus the active page after a sequence resync', () => {
    const pages = realtimeInvalidatedPages(
      { type: 'resync_required', sequence: 10 },
      'servers',
      ['dashboard', 'notifications'],
    )
    expect([...pages].sort()).toEqual(['dashboard', 'notifications', 'servers'])
  })

  it('ignores transport readiness without a reconnect', () => {
    expect(realtimeInvalidatedPages({ type: 'ready', sequence: 1 }, 'servers', ['dashboard']).size).toBe(0)
  })

  it('does not trigger full page reloads for streaming server_metrics or dashboard audit presence', () => {
    expect(realtimeInvalidatedPages({ type: 'invalidate', sequence: 11, resources: ['server_metrics'] }, 'servers', ['dashboard', 'servers']).size).toBe(0)
    const auditPages = realtimeInvalidatedPages({ type: 'invalidate', sequence: 12, resources: ['audit'] }, 'dashboard', ['dashboard', 'audit'])
    expect([...auditPages]).toEqual(['audit'])
    expect(realtimeInvalidatedPages({ type: 'invalidate', sequence: 13, resources: ['agent-updates'] }, 'settings', ['settings']).has('settings')).toBe(true)
    expect(realtimeInvalidatedPages({ type: 'invalidate', sequence: 13, resources: ['agent_updates'] }, 'settings', ['settings']).has('settings')).toBe(true)
    expect([...realtimeInvalidatedPages({ type: 'invalidate', sequence: 14, resources: ['plugins'] }, 'plugins', []).values()].sort()).toEqual(['plugin-runs', 'plugins'])
    expect(realtimeInvalidatedPages({ type: 'invalidate', sequence: 15, resources: ['tasks'] }, 'tasks', []).has('tasks')).toBe(true)
    expect([...realtimeInvalidatedPages({ type: 'invalidate', sequence: 16, resources: ['authorization'] }, 'users', []).values()].sort()).toEqual(['dashboard', 'nodes', 'plans', 'servers', 'users'])
    expect([...realtimeInvalidatedPages({ type: 'invalidate', sequence: 17, resources: ['latency_probes'] }, 'servers', []).values()].sort()).toEqual(['return-latency', 'servers'])
    expect([...realtimeInvalidatedPages({ type: 'invalidate', sequence: 18, resources: ['subscriptions'] }, 'nodes', []).values()].sort()).toEqual(['account', 'dashboard', 'nodes', 'plans', 'subscriptions'])
  })
})
