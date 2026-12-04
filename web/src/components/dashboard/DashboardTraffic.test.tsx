// @vitest-environment jsdom
import { act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { DashboardLiveTotals } from '../../dashboard-traffic'
import { LiveRateChart, type DashboardLiveRates } from './DashboardTraffic'

let host: HTMLDivElement
let root: Root

beforeEach(() => {
  vi.useFakeTimers()
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true)
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
})

afterEach(async () => {
  await act(async () => root.unmount())
  host.remove()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

const liveTotals: DashboardLiveTotals = {
  reporting: 2,
  tcp: 1591,
  udp: 198,
  connections: 1789,
  uploadBps: 7_400,
  downloadBps: 183_000,
  hostUploadBps: 466_000,
  hostDownloadBps: 413_000,
}

function makeHistory(count: number, startMs = Date.parse('2026-12-04T14:21:00Z')): DashboardLiveRates {
  return {
    interval_ms: 3000,
    max_samples: 120,
    samples: Array.from({ length: count }, (_, index) => ({
      sampled_at: new Date(startMs + index * 3000).toISOString(),
      proxy_upload_bps: 7_000 + index * 10,
      proxy_download_bps: 180_000 + index * 100,
      host_upload_bps: 450_000,
      host_download_bps: 400_000,
    })),
  }
}

describe('LiveRateChart', () => {
  it('renders recent server history immediately on load without waiting for client sampling', async () => {
    await act(async () => {
      root.render(<LiveRateChart live={liveTotals} unknown={false} history={makeHistory(120)} />)
    })

    expect(host.querySelector('.dash-live-waiting')).toBeNull()
    const svg = host.querySelector('svg[role="img"]')
    expect(svg).not.toBeNull()
    const downPath = svg!.querySelector('.dash-live-line.is-download')?.getAttribute('d') || ''
    // Full 120-sample history spans from x=0 (6 minutes ago) to x=100 (now).
    expect(downPath.startsWith('M 0.0,')).toBe(true)
    expect(downPath).toContain(' 100.0,')
  })

  it('hydrates when history arrives after initial loading and continues appending live samples', async () => {
    const emptyLive: DashboardLiveTotals = { reporting: 0, tcp: 0, udp: 0, connections: 0, uploadBps: 0, downloadBps: 0, hostUploadBps: 0, hostDownloadBps: 0 }
    await act(async () => {
      root.render(<LiveRateChart live={emptyLive} unknown history={undefined} />)
    })
    expect(host.querySelector('.dash-live-waiting')).not.toBeNull()

    const history = makeHistory(60)
    await act(async () => {
      root.render(<LiveRateChart live={liveTotals} unknown={false} history={history} />)
    })
    expect(host.querySelector('.dash-live-waiting')).toBeNull()
    const beforePath = host.querySelector('.dash-live-line.is-download')?.getAttribute('d') || ''
    expect(beforePath).toBeTruthy()

    // Advancing one interval appends a new live point without losing server history.
    const boostedLive: DashboardLiveTotals = { ...liveTotals, downloadBps: 500_000 }
    await act(async () => {
      root.render(<LiveRateChart live={boostedLive} unknown={false} history={history} />)
    })
    await act(async () => {
      vi.advanceTimersByTime(3000)
    })
    const afterPath = host.querySelector('.dash-live-line.is-download')?.getAttribute('d') || ''
    expect(afterPath).not.toBe(beforePath)
  })

  it('syncs to newer server snapshots and ignores older snapshots', async () => {
    const initial = makeHistory(10, Date.parse('2026-12-04T14:25:00Z'))
    await act(async () => {
      root.render(<LiveRateChart live={liveTotals} unknown={false} history={initial} />)
    })
    const initialPath = host.querySelector('.dash-live-line.is-download')?.getAttribute('d') || ''

    const newer = makeHistory(120, Date.parse('2026-12-04T14:21:00Z'))
    await act(async () => {
      root.render(<LiveRateChart live={liveTotals} unknown={false} history={newer} />)
    })
    const newerPath = host.querySelector('.dash-live-line.is-download')?.getAttribute('d') || ''
    expect(newerPath).not.toBe(initialPath)
    expect(newerPath.startsWith('M 0.0,')).toBe(true)

    const stale = makeHistory(5, Date.parse('2026-12-04T14:20:00Z'))
    await act(async () => {
      root.render(<LiveRateChart live={liveTotals} unknown={false} history={stale} />)
    })
    expect(host.querySelector('.dash-live-line.is-download')?.getAttribute('d')).toBe(newerPath)
  })

  it('falls back to client sampling when server history is empty', async () => {
    await act(async () => {
      root.render(<LiveRateChart live={liveTotals} unknown={false} history={{ interval_ms: 3000, max_samples: 120, samples: [] }} />)
    })
    expect(host.querySelector('.dash-live-waiting')).not.toBeNull()

    await act(async () => {
      vi.advanceTimersByTime(3000)
    })
    expect(host.querySelector('.dash-live-waiting')).toBeNull()
    expect(host.querySelector('svg[role="img"]')).not.toBeNull()
  })
})
