// @vitest-environment jsdom
import { readFileSync } from "node:fs"
import path from "node:path"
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
  const route = { rank: 1, direct: false, relays: 1, total_ms: 45, score: 47, improvement_ms: 135, tier: "excellent", nodes: [{ kind: "server", server_id: 1, name: "Tokyo", address: "198.51.100.1" }, { kind: "server", server_id: 2, name: "HK", address: "198.51.100.2" }, { kind: "server", server_id: 3, name: "LA", address: "198.51.100.3" }], legs: [{ from: 0, to: 1, avg_rtt_ms: 20, loss_percent: 0, method: "tcp", port: 80, port_fallback: true }, { from: 1, to: 2, avg_rtt_ms: 25, loss_percent: 0, method: "icmp" }] }
  const run = { id: 4, kind: "best_path", request: { kind: "best_path", source_server_id: 1, destination: { kind: "server", server_id: 3 } }, status: "completed", progress: { done: 5, total: 5 }, server_ids: [1, 2, 3], requested_by: "admin", created_at: "2026-12-01T00:00:00Z", result: { family: "ipv4", source: route.nodes[0], destination: route.nodes[2], max_relays: 3, relay_penalty_ms: 2, direct: { avg_ms: 180, loss_percent: 0 }, routes: [route], traces: [{ leg: 0, server_id: 1, status: "ok", trace: { target: "198.51.100.2", reached: true, truncated: false, hops: [{ hop: 1, address: "198.51.100.2", rtt_ms: 20, timeout: false, asn: "AS9929" }], asn_path: ["AS9929"] } }], candidates: 1, measured: 1, mesh_size: 0, excluded: [], untrusted: [{ server_id: 2, name: "HK", reason: "出口疑似透明代理" }], unreachable: [], route_limit: 100, measured_at: "2026-12-01T00:00:00Z" } }
  const preview = { route, hops: [{ server_id: 2, name: "HK", exit: false, inbounds: [], avg_rtt_ms: 20, loss_percent: 0 }, { server_id: 3, name: "LA", exit: true, inbounds: [], avg_rtt_ms: 25, loss_percent: 0 }], options: { entry_inbounds: [{ id: 11, name: "entry", protocol: "vless", port: 443, enabled: true }] }, validation: { ok: true, impact: { affected_servers: [1, 2, 3], warnings: [] } }, measured_at: run.result.measured_at, stale: false, exit_note: "" }
  const requestV2 = vi.fn(async (path: string) => path === "/global-probes" ? { runs: [run] } : path.endsWith("/preview") ? preview : { run })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("结果").click())
  expect(document.body.textContent).toContain("比直连快 135 ms")
  expect(document.body.textContent).toContain("Tokyo → HK")
  expect(document.body.textContent).toContain("AS9929")
  expect(document.body.textContent).toContain("TCP :80（参考）")
  expect([...document.querySelectorAll(".gp-link-method")].map(item => item.textContent)).toContain("ICMP")
  expect(document.body.textContent).toContain("1 台服务器的出口疑似透明代理，已排除")
  expect(document.querySelector('[aria-label="全部路径"] .gp-tier')?.textContent).toBe("优")
  await act(async () => button("创建代理路径").click())
  const settle = async () => { await act(async () => { await new Promise(resolve => setTimeout(resolve, 60)) }) }
  await vi.waitFor(async () => { await settle(); expect(requestV2.mock.calls.some(([path]) => String(path).endsWith("/preview"))).toBe(true) }, { timeout: 2000 })
  const previewCall = requestV2.mock.calls.find(([path]) => String(path).endsWith("/preview"))!
  expect(previewCall[0]).toBe("/global-probes/4/paths/1/preview")
  expect(JSON.parse(String(previewCall[1]?.body))).toMatchObject({ defaults: { target_kind: "generated", chain_protocol: "oproto", transport_mode: "singbox" } })
  expect(JSON.parse(String(previewCall[1]?.body))).not.toHaveProperty("enabled")
  await vi.waitFor(async () => { await settle(); expect(document.body.textContent).toContain("可以创建") }, { timeout: 3000 })
  expect(JSON.parse(String(requestV2.mock.calls.filter(([path]) => String(path).endsWith("/preview")).pop()![1]?.body))).toMatchObject({ entry_inbound_id: 11 })
})

it("sorts route traces by latency, fastest group first", async () => {
  const trace = (rtt: number, reached = true) => ({ target: "t", reached, truncated: false, hops: [{ hop: 1, address: "100.64.0.1", rtt_ms: 1, timeout: false }, { hop: 2, address: "9.9.9.9", rtt_ms: rtt, timeout: false }] })
  const run = { id: 5, kind: "trace", request: { kind: "trace", target: "9.9.9.9", mode: "icmp" }, status: "completed", progress: { done: 3, total: 3 }, server_ids: [1, 2, 3], requested_by: "admin", created_at: "2026-12-01T00:00:00Z",
    result: { route_groups: [{ asn_path: ["AS1"], server_ids: [1, 2], reached: 2 }, { asn_path: ["AS2"], server_ids: [3], reached: 1 }] },
    server_results: [{ server_id: 1, server_name: "Tokyo", status: "ok", result: trace(50) }, { server_id: 2, server_name: "HK", status: "ok", result: trace(10) }, { server_id: 3, server_name: "LA", status: "ok", result: trace(5) }] }
  const requestV2 = vi.fn(async (path: string) => path === "/global-probes" ? { runs: [run] } : { run })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("结果").click())
  const order = [...document.querySelectorAll(".gp-trace-servers .probe-monitor-server")].map(item => item.textContent)
  expect(order).toEqual(["LA", "HK", "Tokyo"])
  expect(document.body.textContent).toContain("最快到达")
})

it("sends a best path without a protocol choice and with optional ports", async () => {
  const requestV2 = vi.fn(async (path: string, init?: RequestInit) => init?.method === "POST" ? { id: 9, status: "running" } : path === "/global-probes" ? { runs: [] } : { run: { id: 9, kind: "best_path", request: {}, status: "running", progress: { done: 0, total: 1 }, server_ids: [], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" } })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("发起拨测").click())
  await choose("拨测类型", "最优路径")
  await choose("出发服务器", "Tokyo")
  await choose("终点类型", "IP / 域名")
  expect(document.querySelector('[aria-label="最优路径协议"]')).toBeNull()
  const setInput = async (label: string, value: string) => {
    const input = document.querySelector<HTMLInputElement>(`input[aria-label="${label}"]`)!
    await act(async () => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value); input.dispatchEvent(new Event("input", { bubbles: true })) })
  }
  await setInput("终点 IP / 域名", "1.1.1.1")
  await setInput("终点端口", "443")
  await act(async () => button("开始拨测").click())
  const call = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  expect(JSON.parse(String(call[1]?.body)).input).not.toHaveProperty("mode")
  expect(JSON.parse(String(call[1]?.body)).input).toMatchObject({ kind: "best_path", port: 443, relay_port: 0, destination: { kind: "target", target: "1.1.1.1" } })
})

it("deletes a single finished run and clears all finished runs while keeping running probes", async () => {
  let runs = [
    { id: 10, kind: "ping", request: { kind: "ping", target: "1.1.1.1", mode: "icmp" }, status: "running", progress: { done: 1, total: 2 }, server_ids: [1, 2], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" },
    { id: 11, kind: "trace", request: { kind: "trace", target: "9.9.9.9", mode: "icmp" }, status: "completed", progress: { done: 2, total: 2 }, server_ids: [1, 2], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" },
    { id: 12, kind: "best_path", request: { kind: "best_path", source_server_id: 1, destination: { kind: "server", server_id: 3 } }, status: "failed", error: "没有找到可达路径", progress: { done: 2, total: 2 }, server_ids: [1, 3], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" },
  ]
  const requestV2 = vi.fn(async (path: string, init?: RequestInit) => {
    if (path === "/global-probes" && init?.method === "POST") {
      const payload = JSON.parse(String(init.body))
      if (payload.action === "delete") {
        runs = runs.filter(item => item.id !== payload.input.id)
        return { id: payload.input.id, deleted: true }
      }
      if (payload.action === "clear") {
        const before = runs.length
        runs = runs.filter(item => item.status === "running")
        return { deleted: before - runs.length }
      }
    }
    if (path === "/global-probes") return { runs }
    return { run: runs[0] }
  })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  expect(document.querySelector('button[aria-label="删除拨测 #10 的结果"]')).toBeNull()
  const deleteRow11 = document.querySelector<HTMLButtonElement>('button[aria-label="删除拨测 #11 的结果"]')!
  expect(deleteRow11).not.toBeNull()
  await act(async () => deleteRow11.click())
  expect(document.body.textContent).toContain("删除拨测结果")
  await act(async () => button("确认删除").click())
  const deleteCall = requestV2.mock.calls.find(([, init]) => init?.method === "POST" && JSON.parse(String(init.body)).action === "delete")!
  expect(JSON.parse(String(deleteCall[1]?.body))).toMatchObject({ action: "delete", input: { id: 11 } })
  expect(document.querySelector('button[aria-label="删除拨测 #11 的结果"]')).toBeNull()
  expect(document.querySelector('button[aria-label="删除拨测 #12 的结果"]')).not.toBeNull()

  await act(async () => button("清空结果").click())
  expect(document.body.textContent).toContain("当前有 1 条拨测正在进行中，不会被删除。")
  await act(async () => button("确认清空").click())
  const clearCall = requestV2.mock.calls.find(([, init]) => init?.method === "POST" && JSON.parse(String(init.body)).action === "clear")!
  expect(JSON.parse(String(clearCall[1]?.body))).toMatchObject({ action: "clear", input: {} })
  expect(document.querySelector('button[aria-label="删除拨测 #12 的结果"]')).toBeNull()
  expect(button("清空结果").disabled).toBe(true)
})

it("renders a failed best_path detail safely when result omits routes array", async () => {
  const failedRun = {
    id: 20,
    kind: "best_path",
    request: { kind: "best_path", source_server_id: 1, destination: { kind: "server", server_id: 3 } },
    status: "failed",
    error: "没有找到可达路径",
    progress: { done: 2, total: 2 },
    server_ids: [1, 3],
    requested_by: "admin",
    created_at: "2026-12-01T00:00:00Z",
    result: {},
  }
  const requestV2 = vi.fn(async (path: string) => path === "/global-probes" ? { runs: [failedRun] } : { run: failedRun })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => document.querySelector<HTMLButtonElement>('button[aria-label="查看拨测 #20 的结果"]')!.click())
  expect(document.body.textContent).toContain("没有找到可达路径")
})

it("starts a ping probe targeting a server and excludes it from probing servers", async () => {
  const requestV2 = vi.fn(async (path: string, init?: RequestInit) => init?.method === "POST"
    ? { id: 30, status: "running" }
    : path === "/global-probes"
      ? { runs: [] }
      : { run: { id: 30, kind: "ping", request: { kind: "ping", destination: { kind: "server", server_id: 3 }, mode: "icmp" }, status: "running", progress: { done: 0, total: 2 }, server_ids: [1, 2, 3], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" } })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("发起拨测").click())
  await choose("目标类型", "服务器")
  await choose("目标服务器", "LA")
  expect(document.body.textContent).toContain("2 台在线参与")
  await act(async () => button("开始拨测").click())
  const pingCall = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  const pingPayload = JSON.parse(String(pingCall[1]?.body))
  expect(pingPayload).toMatchObject({ action: "run", input: { kind: "ping", destination: { kind: "server", server_id: 3 }, mode: "icmp", port: 0, count: 4, all_servers: true } })
  expect(pingPayload.input).not.toHaveProperty("target")
})

it("starts a TCP trace probe targeting a server and hides the target in manual server picker", async () => {
  const requestV2 = vi.fn(async (path: string, init?: RequestInit) => init?.method === "POST"
    ? { id: 32, status: "running" }
    : path === "/global-probes"
      ? { runs: [] }
      : { run: { id: 32, kind: "trace", request: { kind: "trace", destination: { kind: "server", server_id: 2 }, mode: "tcp", port: 443 }, status: "running", progress: { done: 0, total: 1 }, server_ids: [1, 2], requested_by: "admin", created_at: "2026-12-01T00:00:00Z" } })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  await act(async () => button("发起拨测").click())
  await choose("拨测类型", "路由追踪")
  await choose("目标类型", "服务器")
  await choose("目标服务器", "HK")
  await choose("协议", "TCP")
  await choose("拨测服务器范围", "手动选择")
  const chipNames = [...document.querySelectorAll(".gp-chip-name")].map(el => el.textContent)
  expect(chipNames).toEqual(["Tokyo", "LA"])
  const tokyoCheckbox = [...document.querySelectorAll<HTMLLabelElement>(".gp-server-chip")].find(el => el.textContent?.includes("Tokyo"))!.querySelector<HTMLInputElement>("input")!
  await act(async () => tokyoCheckbox.click())
  await act(async () => button("开始拨测").click())
  const traceCall = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  expect(JSON.parse(String(traceCall[1]?.body))).toMatchObject({ action: "run", input: { kind: "trace", destination: { kind: "server", server_id: 2 }, mode: "tcp", port: 443, server_ids: [1] } })
})

it("displays server target name and probing server count in runs table and detail", async () => {
  const run = {
    id: 31,
    kind: "ping",
    request: { kind: "ping", destination: { kind: "server", server_id: 3 }, mode: "icmp" },
    status: "completed",
    progress: { done: 2, total: 2 },
    server_ids: [1, 2, 3],
    requested_by: "admin",
    created_at: "2026-12-01T00:00:00Z",
    result: { kind: "ping", ok: 2, destination: { kind: "server", server_id: 3, name: "LA", address: "198.51.100.3" } },
    server_results: [
      { server_id: 1, server_name: "Tokyo", status: "ok", result: { resolved_ip: "198.51.100.3", sent: 4, received: 4, loss_percent: 0, min_rtt_ms: 95, avg_rtt_ms: 100, max_rtt_ms: 105 }, finished_at: "2026-12-01T00:00:01Z" },
      { server_id: 2, server_name: "HK", status: "ok", result: { resolved_ip: "198.51.100.3", sent: 4, received: 4, loss_percent: 0, min_rtt_ms: 135, avg_rtt_ms: 140, max_rtt_ms: 145 }, finished_at: "2026-12-01T00:00:01Z" },
    ],
  }
  const requestV2 = vi.fn(async (path: string) => path === "/global-probes" ? { runs: [run] } : { run })
  await act(async () => root.render(<GlobalProbes client={{ request: vi.fn(), requestV2 }} servers={servers} canManage />))
  expect(document.querySelector(".probe-task-target")?.textContent).toBe("LA · ICMP")
  expect(document.querySelector('td[data-label="范围"]')?.textContent).toBe("2 台")
  await act(async () => document.querySelector<HTMLButtonElement>('button[aria-label="查看拨测 #31 的结果"]')!.click())
  expect(document.querySelector(".gp-drawer-title")?.textContent).toContain("LA · ICMP")
})

it("prevents clipped selection borders via inset active rings and dialog body bleed", () => {
  const styleCSS = readFileSync(path.resolve(__dirname, "../../style.css"), "utf8")
  const surfaceCSS = readFileSync(path.resolve(__dirname, "../../styles/surface-system.css"), "utf8")
  const tfCSS = readFileSync(path.resolve(__dirname, "../traffic-forwarding/TrafficForwarding.css"), "utf8")
  expect(styleCSS).toMatch(/\.gp-kind-card\.active\s*\{[^}]*box-shadow:\s*inset 0 0 0 1px var\(--primary\)/)
  expect(styleCSS).toMatch(/\.routing-rule-card\.is-editing\s*\{[^}]*box-shadow:\s*inset 0 0 0 1px var\(--primary\)/)
  expect(styleCSS).toMatch(/\.routing-action-card-btn\.selected\s*\{[^}]*box-shadow:\s*inset 0 0 0 1px var\(--primary\)/)
  expect(styleCSS).toMatch(/\.sub-format-card\.active[\s\S]*?box-shadow:\s*inset 0 0 0 1px var\(--primary\)/)
  expect(tfCSS).toMatch(/\.tf-summary-tile\[data-active="true"\]\s*\{[^}]*box-shadow:\s*inset 0 0 0 1px var\(--primary\)/)
  expect(surfaceCSS).toMatch(/:where\(\.dialog-layer:not\(\[data-modal-placement="right"\]\) > \.dialog-panel\) > \.dialog-chrome-body\s*\{[^}]*margin:\s*-6px;[^}]*padding:\s*6px;/s)
})
