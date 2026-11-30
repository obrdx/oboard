// @vitest-environment jsdom
import React, { act } from "react"
import { createRoot, type Root } from "react-dom/client"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import { GlobalProbes } from "./GlobalProbes"
import type { Server } from "../proxy-path/types"

let host: HTMLDivElement
let root: Root
beforeEach(() => { (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true; host = document.createElement("div"); document.body.appendChild(host); root = createRoot(host) })
afterEach(() => { act(() => root.unmount()); host.remove(); vi.restoreAllMocks(); (globalThis as any).IS_REACT_ACT_ENVIRONMENT = false })
const servers = [{ id: 1, name: "Tokyo", agent_id: "a", status: "online" }, { id: 2, name: "HK", agent_id: "b", status: "online" }, { id: 3, name: "LA", agent_id: "c", status: "online" }] as Server[]
const button = (name: string) => [...document.body.querySelectorAll<HTMLButtonElement>("button")].find(item => item.textContent?.trim() === name)!
const choose = async (label: string, option: string) => {
  const segmented = document.querySelector<HTMLElement>(`[role="radiogroup"][aria-label="${label}"]`)
  if (segmented) {
    await act(async () => [...segmented.querySelectorAll<HTMLButtonElement>('[role="radio"]')].find(item => item.textContent?.startsWith(option))!.click())
    return
  }
  await act(async () => document.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`)!.click())
  await act(async () => [...document.querySelectorAll<HTMLElement>('[role="option"]')].find(item => item.textContent?.includes(option))!.click())
}

it("starts a best-path probe to a server with the default relay limit", async () => {
  const requestV2 = vi.fn(async (path: string, init?: RequestInit) => init?.method === "POST" ? { id: 9, status: "running" } : path === "/global-probes" ? { runs: [] } : { run: { id: 9, kind: "best_path", request: {}, status: "running", progress: { done: 0, total: 1 }, server_ids: [], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" } })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("发起拨测").click())
  await choose("拨测类型", "最优路径")
  await choose("出发服务器", "Tokyo")
  await choose("终点服务器", "LA")
  await act(async () => button("开始拨测").click())
  const call = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  expect(JSON.parse(String(call[1]?.body))).toMatchObject({ action: "run", input: { kind: "best_path", source_server_id: 1, destination: { kind: "server", server_id: 3 }, max_relays: 3, relay_penalty_ms: 2, all_servers: true } })
})

it("shows ranked routes, leg routes, and opens the path dialog with a preview", async () => {
  const route = { rank: 1, direct: false, relays: 1, total_ms: 45, score: 47, improvement_ms: 135, tier: "excellent", nodes: [{ kind: "server", server_id: 1, name: "Tokyo", address: "198.51.100.1" }, { kind: "server", server_id: 2, name: "HK", address: "198.51.100.2" }, { kind: "server", server_id: 3, name: "LA", address: "198.51.100.3" }], legs: [{ from: 0, to: 1, avg_rtt_ms: 20, loss_percent: 0 }, { from: 1, to: 2, avg_rtt_ms: 25, loss_percent: 0 }] }
  const run = { id: 4, kind: "best_path", request: { kind: "best_path", source_server_id: 1, destination: { kind: "server", server_id: 3 } }, status: "completed", progress: { done: 5, total: 5 }, server_ids: [1, 2, 3], requested_by: "admin", created_at: "2026-12-01T00:00:00Z", result: { family: "ipv4", source: route.nodes[0], destination: route.nodes[2], max_relays: 3, relay_penalty_ms: 2, direct: { avg_ms: 180, loss_percent: 0 }, routes: [route], traces: [{ leg: 0, server_id: 1, status: "ok", trace: { target: "198.51.100.2", reached: true, truncated: false, hops: [{ hop: 1, address: "198.51.100.2", rtt_ms: 20, timeout: false, asn: "AS9929" }], asn_path: ["AS9929"] } }], candidates: 1, measured: 1, mesh_size: 0, excluded: [], untrusted: [{ server_id: 2, name: "HK", reason: "出口疑似透明代理" }], unreachable: [], route_limit: 100, measured_at: "2026-12-01T00:00:00Z" } }
  const preview = { route, hops: [{ server_id: 2, name: "HK", exit: false, inbounds: [], avg_rtt_ms: 20, loss_percent: 0 }, { server_id: 3, name: "LA", exit: true, inbounds: [], avg_rtt_ms: 25, loss_percent: 0 }], options: { entry_inbounds: [{ id: 11, name: "entry", protocol: "vless", port: 443, enabled: true }] }, validation: { ok: true, impact: { affected_servers: [1, 2, 3], warnings: [] } }, measured_at: run.result.measured_at, stale: false, exit_note: "" }
  const requestV2 = vi.fn(async (path: string) => path === "/global-probes" ? { runs: [run] } : path.endsWith("/preview") ? preview : { run })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("结果").click())
  expect(document.body.textContent).toContain("比直连快 135 ms")
  expect(document.body.textContent).toContain("Tokyo → HK")
  expect(document.body.textContent).toContain("AS9929")
  expect(document.body.textContent).toContain("1 台服务器的出口疑似透明代理，已排除")
  expect(document.querySelector('[aria-label="全部路径"] .gp-tier')?.textContent).toBe("优")
  await act(async () => button("创建代理路径").click())
  const settle = async () => { await act(async () => { await new Promise(resolve => setTimeout(resolve, 60)) }) }
  await vi.waitFor(async () => { await settle(); expect(requestV2.mock.calls.some(([path]) => String(path).endsWith("/preview"))).toBe(true) }, { timeout: 2000 })
  const previewCall = requestV2.mock.calls.find(([path]) => String(path).endsWith("/preview"))!
  expect(previewCall[0]).toBe("/global-probes/4/paths/1/preview")
  expect(JSON.parse(String(previewCall[1]?.body))).toMatchObject({ defaults: { target_kind: "generated", chain_protocol: "shadowsocks", transport_mode: "singbox" }, enabled: false })
  await vi.waitFor(async () => { await settle(); expect(document.body.textContent).toContain("可以创建") }, { timeout: 3000 })
  expect(JSON.parse(String(requestV2.mock.calls.filter(([path]) => String(path).endsWith("/preview")).pop()![1]?.body))).toMatchObject({ entry_inbound_id: 11 })
})
