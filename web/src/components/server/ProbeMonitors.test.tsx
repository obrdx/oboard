// @vitest-environment jsdom
import React, { act } from "react"
import { createRoot, type Root } from "react-dom/client"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import { ProbeMonitors } from "./ProbeMonitors"
import type { Server } from "../proxy-path/types"

let host: HTMLDivElement
let root: Root
beforeEach(() => { (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true; host = document.createElement("div"); document.body.appendChild(host); root = createRoot(host) })
afterEach(() => { act(() => root.unmount()); host.remove(); vi.restoreAllMocks(); (globalThis as any).IS_REACT_ACT_ENVIRONMENT = false })
const task = { id: 7, server_id: 1, revision: 2, name: "Route A", kind: "route", target: "1.1.1.1", mode: "icmp", port: 0, interval_seconds: 900, enabled: true, status: "unknown", error: "ASN 查询不完整" }
const servers = [{ id: 1, name: "A" }] as Server[]
const button = (name: string) => [...document.body.querySelectorAll<HTMLButtonElement>("button")].find(item => item.textContent === name)!
it("queues a scoped run and preserves old route history when latest result is unknown", async () => {
  const requestV2 = vi.fn(async (path: string, init?: RequestInit) => init?.method === "POST" ? { applied: true } : path.includes("?id=") ? { versions: [{ id: 3, checked_at: "2026-10-14T00:00:00Z", last_seen_at: "2026-10-14T01:00:00Z", asn_path: ["AS13335", "AS15169"], trace: { hops: [{ hop: 1, addresses: ["1.1.1.1"], probes: [{ rtt_ms: 3, timeout: false }] }] } }] } : { monitors: [task], providers: { ipinfo: true } })
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="route" canManage />))
  await act(async () => button("立即检测").click())
  const call = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  expect(JSON.parse(String(call[1]?.body))).toMatchObject({ action: "run", input: { id: 7, server_id: 1, revision: 2 } })
  await act(async () => button("结果").click())
  expect(document.body.textContent).toContain("AS13335 → AS15169")
  expect(document.body.textContent).toContain("ASN 查询不完整")
  expect(document.body.textContent).toContain("1.1.1.1")
})
it("shows attribution and quality separately, with votes and degraded sources", async () => {
  const unknown = { state: "unknown", positive: 0, negative: 0, flagged_by: [] }
  const result = {
    ip: "1.1.1.1",
    attribution: { status: "degraded", primary: "ipapi_is", asn: "AS13335", as_name: "Cloudflare", country_code: "US", region: "Kowloon", city: "Kowloon", field_sources: { asn: "ipapi_is", country: "ipapi_is", region: "ipapi_is" }, asn_agreement: { agree: 2, total: 2 }, country_agreement: { agree: 2, total: 3 }, conflicts: [{ provider: "ipwhois", field: "country", value: "AU" }], sources: [{ provider: "ipinfo", status: "invalid_key", error: "API Key 无效或无权限" }] },
    quality: { status: "partial", proxy: { state: "no", positive: 0, negative: 2, flagged_by: [] }, vpn: unknown, tor: unknown, hosting: { state: "yes", positive: 2, negative: 0, flagged_by: ["proxycheck", "ipapi_is"] }, abuser: { state: "conflict", positive: 1, negative: 1, flagged_by: ["ipapi_is"] }, risk: 33, risk_source: "proxycheck", sources: [{ provider: "abuseipdb", status: "not_configured", error: "未配置 API Key" }] },
  }
  const requestV2 = vi.fn(async () => ({ monitors: [{ ...task, kind: "ip_quality", result }], providers: { ipinfo: false } }))
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="ip_quality" canManage={false} />))
  expect(button("立即检测").disabled).toBe(true)
  expect(document.body.textContent).toContain("IPinfo 未填写 Key")
  await act(async () => button("结果").click())
  const metric = (label: string) => [...document.body.querySelectorAll(".probe-quality-metrics div")].find(item => item.querySelector("dt")?.textContent === label)?.querySelector("dd")?.textContent
  expect(metric("ASN")).toBe("AS13335 ipapi.is")
  expect(metric("位置")).toBe("Kowloon ipapi.is")
  expect(metric("国家校验")).toBe("2/3 来源一致")
  expect(metric("VPN")).toBe("未知")
  expect(metric("机房")).toBe("是 2/2")
  expect(metric("滥用")).toBe("来源不一致 1/2")
  expect(metric("风险分")).toBe("33 / 100 Proxycheck")
  expect(document.body.textContent).toContain("IPinfo 暂不可用")
  expect(document.body.textContent).toContain("IPWhois 国家 AU")
  expect(document.body.textContent).toContain("未配置 API Key")
  expect(document.body.textContent).not.toContain("不合成纯净度总分")
})
it("scores the latest IP quality result and flags the server without describing sources", async () => {
  const quality = { status: "partial", risk: 72, risk_source: "proxycheck", abuse_score: 0, abuse_source: "abuseipdb" }
  const monitor = { ...task, kind: "ip_quality", target: "", status: "partial", error: "部分数据源未配置或查询失败，已自动使用备用来源", result: { ip: "1.1.1.1", attribution: { status: "degraded" }, quality, google: { status: "ok", country_code: "CN", sent_to_china: true } } }
  const requestV2 = vi.fn(async () => ({ monitors: [monitor], providers: {} }))
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={[{ id: 1, name: "A", region_mode: "auto", region_code: "", detected_region_code: "JP" }] as Server[]} kind="ip_quality" canManage />))
  const row = document.body.querySelector("tbody tr")!
  expect(row.querySelector('[data-label="服务器"] img')?.getAttribute("alt")).toBe("日本")
  const cell = row.querySelector('[data-label="最近结果"]')!
  expect([...cell.querySelectorAll(".probe-task-badge")].map(item => [item.textContent, item.className])).toEqual([["风险 72", "probe-task-badge offline"], ["滥用 0", "probe-task-badge online"], ["Google 送中", "probe-task-badge offline"]])
  expect(cell.textContent).not.toContain("数据源")
  expect(cell.textContent).not.toContain("部分可用")
  expect(cell.textContent).not.toContain("1.1.1.1")
  await act(async () => button("结果").click())
  expect(document.body.textContent).not.toContain("部分数据源未配置")
  const google = document.body.querySelector('[aria-label="Google 送中检测"]')!
  expect(google.querySelector("header .probe-task-badge")?.textContent).toBe("已送中")
  expect(google.textContent).toContain("中国 CN")
})

it("lists no Google pill when the IP is not sent to China and explains a skipped check", async () => {
  const monitor = { ...task, kind: "ip_quality", target: "198.51.100.7", status: "ok", error: "", result: { ip: "198.51.100.7", attribution: { status: "ok" }, quality: { status: "ok", risk: 0 }, google: { status: "not_applicable", sent_to_china: false, error: "仅能检测服务器自身的公网 IP" } } }
  const requestV2 = vi.fn(async () => ({ monitors: [monitor], providers: {} }))
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="ip_quality" canManage />))
  expect(document.body.querySelector('[data-label="最近结果"]')?.textContent).toBe("风险 0")
  await act(async () => button("结果").click())
  const google = document.body.querySelector('[aria-label="Google 送中检测"]')!
  expect(google.querySelector("header .probe-task-badge")?.textContent).toBe("不适用")
  expect(google.textContent).toContain("仅能检测服务器自身的公网 IP")
})

it.each(["route", "ip_quality"] as const)("toasts a failed %s edit while preserving its draft", async kind => {
  const notify = vi.fn()
  const requestV2 = vi.fn(async (_path: string, init?: RequestInit) => {
    if (init?.method === "POST") throw new Error("任务保存失败")
    return { monitors: [{ ...task, kind, interval_seconds: 3600 }], providers: {} }
  })
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind={kind} canManage notify={notify} />))
  await act(async () => button("编辑").click())
  await act(async () => document.body.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })))
  expect(notify).toHaveBeenCalledWith("任务保存失败", "error")
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="任务名称"]')?.value).toBe(task.name)
  expect(document.body.textContent).not.toContain("任务保存失败")
})

it("creates an IP quality task without a name and relies on the default", async () => {
  const requestV2 = vi.fn(async (_path: string, init?: RequestInit) => init?.method === "POST" ? { applied: true } : { monitors: [], providers: {} })
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="ip_quality" canManage />))
  await act(async () => button("创建IP 质量任务").click())
  const name = document.body.querySelector<HTMLInputElement>('[aria-label="任务名称"]')!
  expect(name.required).toBe(false)
  expect(name.value).toBe("")
  expect(name.placeholder).toBe("IP 质量拨测")
  await act(async () => button("创建任务").click())
  const call = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  expect(JSON.parse(String(call[1]?.body)).input).toMatchObject({ name: "", kind: "ip_quality", server_id: 1 })
})
it("keeps the route task name required", async () => {
  const requestV2 = vi.fn(async () => ({ monitors: [], providers: {} }))
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="route" canManage />))
  await act(async () => button("创建路由监控任务").click())
  const name = document.body.querySelector<HTMLInputElement>('[aria-label="任务名称"]')!
  expect(name.required).toBe(true)
  expect(button("创建任务").disabled).toBe(true)
})

it("lets route tasks quickly pick carrier preset domains and existing latency probe targets", async () => {
  const requestV2 = vi.fn(async (_path: string, init?: RequestInit) => init?.method === "POST" ? { applied: true } : { monitors: [], providers: {} })
  const carrierPresets = [
    { id: "sh-ct", province: "上海", carrier: "中国电信", targets: [{ id: "sh-ct-v4", family: "ipv4" as const, host: "sh-ct-v4.ip.zstaticcdn.com" }, { id: "sh-ct-v6", family: "ipv6" as const, host: "sh-ct-v6.ip.zstaticcdn.com" }] },
    { id: "bj-cu", province: "北京", carrier: "中国联通", targets: [{ id: "bj-cu-v4", family: "ipv4" as const, host: "bj-cu-v4.ip.zstaticcdn.com" }] },
  ]
  const latencyTasks = [
    { id: 1, name: "北京联通延迟", method: "tcp" as const, family: "ipv4" as const, address: "", port: 80, preset_id: "bj-cu", province: "北京", carrier: "中国联通", interval_seconds: 300, enabled: true, server_ids: [1] },
  ]
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="route" canManage presets={carrierPresets} latencyTasks={latencyTasks} />))
  await act(async () => button("创建路由监控任务").click())
  await act(async () => button("从拨测预设选择运营商域名").click())
  expect(document.body.textContent).toContain("北京联通延迟")
  expect(document.body.textContent).toContain("sh-ct-v4.ip.zstaticcdn.com")
  const search = document.body.querySelector<HTMLInputElement>('[aria-label="搜索运营商预设"]')!
  const setInput = (el: HTMLInputElement, value: string) => {
    const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!
    desc.set!.call(el, value)
    el.dispatchEvent(new Event("input", { bubbles: true }))
  }
  await act(async () => setInput(search, "上海电信"))
  expect(document.body.textContent).toContain("sh-ct-v4.ip.zstaticcdn.com")
  expect(document.body.textContent).not.toContain("bj-cu-v4.ip.zstaticcdn.com")
  await act(async () => button("IPv6").click())
  expect(document.body.textContent).toContain("sh-ct-v6.ip.zstaticcdn.com")
  const option = [...document.body.querySelectorAll<HTMLButtonElement>("button.probe-preset-option")].find(el => el.textContent?.includes("sh-ct-v6.ip.zstaticcdn.com"))!
  await act(async () => option.click())
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="目标 IP / 域名"]')?.value).toBe("sh-ct-v6.ip.zstaticcdn.com")
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="任务名称"]')?.value).toBe("上海 · 中国电信 IPv6")

  // Picking an existing latency task target while name is still auto-filled updates both target and name.
  await act(async () => button("从拨测预设选择运营商域名").click())
  await act(async () => button("北京联通延迟").click())
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="目标 IP / 域名"]')?.value).toBe("bj-cu-v4.ip.zstaticcdn.com")
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="任务名称"]')?.value).toBe("北京联通延迟")
  await act(async () => button("创建任务").click())
  const call = requestV2.mock.calls.find(([, init]) => init?.method === "POST")!
  expect(JSON.parse(String(call[1]?.body)).input).toMatchObject({ name: "北京联通延迟", target: "bj-cu-v4.ip.zstaticcdn.com", kind: "route", mode: "icmp" })
})

it("displays classified route networks in list, history diffs, and hop rows", async () => {
  const giaRoute = {
    summary: "Akari → CTG → CN2 GIA",
    line: "CTG → CN2 GIA",
    networks: ["Akari", "CTG", "CN2 GIA"],
    transits: ["Akari"],
    complete: true,
    hops: [
      { hop: 1, address: "103.1.2.3", asn: "AS983", code: "akari", label: "Akari", category: "transit" },
      { hop: 2, address: "202.123.1.1", asn: "AS23764", code: "ctg", label: "CTG", category: "china_premium" },
      { hop: 3, address: "59.43.130.1", asn: "AS4809", code: "cn2_gia", label: "CN2 GIA", category: "china_premium" },
    ],
  }
  const gtRoute = {
    summary: "Akari → CTG → CN2 GT → 163",
    line: "CTG → CN2 GT",
    networks: ["Akari", "CTG", "CN2 GT", "163"],
    transits: ["Akari"],
    complete: true,
    hops: [
      { hop: 1, address: "103.1.2.3", asn: "AS983", code: "akari", label: "Akari", category: "transit" },
      { hop: 2, address: "202.123.1.1", asn: "AS23764", code: "ctg", label: "CTG", category: "china_premium" },
      { hop: 3, address: "59.43.130.1", asn: "AS4809", code: "cn2_gt", label: "CN2 GT", category: "china_mixed" },
      { hop: 4, address: "202.97.33.1", asn: "AS4134", code: "ct_163", label: "163", category: "china_backbone" },
    ],
  }
  const routeMonitor = {
    ...task,
    status: "ok",
    error: "",
    name: "上海电信回程",
    target: "sh-ct-v4.ip.zstaticcdn.com",
    result: { asn_path: ["AS983", "AS23764", "AS4809", "AS4134"], route: gtRoute, trace: { hops: [] } },
  }
  const requestV2 = vi.fn(async (path: string) => path.includes("?id=") ? {
    versions: [
      { id: 9, checked_at: "2026-10-14T02:00:00Z", last_seen_at: "2026-10-14T03:00:00Z", asn_path: ["AS983", "AS23764", "AS4809", "AS4134"], route: gtRoute, trace: { hops: [{ hop: 1, addresses: ["103.1.2.3"], probes: [{ rtt_ms: 2, timeout: false }], geography: [{ address: "103.1.2.3", asn: "AS983", owner: "akari.hk" }] }, { hop: 4, addresses: ["202.97.33.1"], probes: [{ rtt_ms: 35, timeout: false }], geography: [{ address: "202.97.33.1", asn: "AS4134", owner: "chinatelecom.cn" }] }] } },
      { id: 8, checked_at: "2026-10-14T00:00:00Z", last_seen_at: "2026-10-14T01:00:00Z", asn_path: ["AS983", "AS23764", "AS4809", "AS4134"], route: giaRoute, trace: { hops: [] } },
    ],
  } : { monitors: [routeMonitor], providers: {} })
  await act(async () => root.render(<ProbeMonitors client={{ request: vi.fn(), requestV2 }} servers={servers} kind="route" canManage />))
  const resultCell = document.body.querySelector('[data-label="最近结果"]')!
  expect(resultCell.textContent).toContain("Akari")
  expect(resultCell.textContent).toContain("CN2 GT")
  expect(resultCell.textContent).toContain("163")
  await act(async () => button("结果").click())
  expect(document.body.textContent).toContain("识别网络")
  expect(document.body.textContent).toContain("网络变化：Akari → CTG → CN2 GIA → Akari → CTG → CN2 GT → 163")
  expect(document.body.textContent).toContain("AS983 · akari.hk")
})
