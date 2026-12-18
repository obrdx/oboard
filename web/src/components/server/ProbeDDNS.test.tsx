// @vitest-environment jsdom
import React, { act } from "react"
import { createRoot, type Root } from "react-dom/client"
import { afterEach, beforeEach, expect, it, vi } from "vitest"
import { ProbeDDNS, ProbeDDNSForm } from "./ProbeDDNS"
import type { Server } from "../proxy-path/types"

let host: HTMLDivElement
let root: Root
beforeEach(() => { (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true; host = document.createElement("div"); document.body.appendChild(host); root = createRoot(host) })
afterEach(() => { act(() => root.unmount()); host.remove(); vi.restoreAllMocks(); (globalThis as any).IS_REACT_ACT_ENVIRONMENT = false })
const record = (id: number, server_id: number, name: string) => ({ id, server_id, revision: 1, name, domain: `${name}.example.com`, record_types: "a", proxy_enabled: false, interval_seconds: 300, enabled: true, exclude_private: false, status: "ok" })
const servers = [{ id: 1, name: "Tokyo", agent_id: "a", status: "online" }, { id: 2, name: "Osaka" }, { id: 3, name: "Seoul" }] as Server[]
const groupNames = () => [...document.body.querySelectorAll(".probe-ddns-group")].map(item => item.getAttribute("aria-label"))

it("groups DDNS records under their server and hides servers without records by default", async () => {
  const requestV2 = vi.fn(async () => ({ records: [record(1, 1, "a"), record(2, 3, "b"), record(3, 1, "c"), record(4, 9, "d")] }))
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={servers} credentials={[]} canManage />))
  expect(groupNames()).toEqual(["Tokyo", "Seoul", "服务器 #9"])
  const tokyo = document.body.querySelector('.probe-ddns-group[aria-label="Tokyo"]')!
  expect([...tokyo.querySelectorAll(".probe-ddns-row strong")].map(item => item.textContent)).toEqual(["a #1", "c #3"])
  await act(async () => document.body.querySelector<HTMLButtonElement>('[aria-label="服务器范围"]')!.click())
  await act(async () => [...document.body.querySelectorAll<HTMLButtonElement>('[role="option"]')].find(item => item.textContent === "全部服务器")!.click())
  expect(groupNames()).toEqual(["Tokyo", "Osaka", "Seoul", "服务器 #9"])
  const toggle = tokyo.querySelector<HTMLButtonElement>(".probe-ddns-group-toggle")!
  await act(async () => toggle.click())
  expect(toggle.getAttribute("aria-expanded")).toBe("false")
  expect(tokyo.querySelector(".probe-ddns-rows")).toBeNull()
})

it("shows every resolved address on its own line", async () => {
  const requestV2 = vi.fn(async () => ({ records: [{ ...record(1, 1, "a"), current_address: "A 13.231.255.51，AAAA 2406:da14::1" }] }))
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={servers} credentials={[]} canManage />))
  expect([...document.body.querySelectorAll(".probe-ddns-addresses > span")].map(item => item.textContent)).toEqual(["A13.231.255.51", "AAAA2406:da14::1"])
})

it("omits the record-type column for plain IP addresses and marks failed status as danger", async () => {
  const requestV2 = vi.fn(async () => ({ records: [{ ...record(1, 1, "a"), current_address: "45.32.51.88", status: "failed", error: "provider error" }] }))
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={servers} credentials={[]} canManage />))
  const addrs = document.body.querySelector(".probe-ddns-addresses")!
  expect(addrs.classList.contains("is-plain")).toBe(true)
  expect(addrs.querySelector(".probe-ddns-type")).toBeNull()
  expect(addrs.textContent).toBe("45.32.51.88")
  const badge = document.body.querySelector(".probe-ddns-row .probe-task-badge")!
  expect(badge.classList.contains("offline")).toBe(true)
})

it("picks the DDNS server by region and lists verified DNS accounts", async () => {
  const regional = [{ id: 1, name: "Tokyo", status: "online", region_mode: "manual", region_code: "JP" }, { id: 2, name: "Osaka", region_mode: "manual", region_code: "JP" }, { id: 3, name: "Seoul", region_mode: "manual", region_code: "KR" }] as Server[]
  const credentials = [{ id: 7, name: "cf-main", provider: "cloudflare", enabled: true, verified_at: "2026-01-01T00:00:00Z" }, { id: 8, name: "unverified", provider: "cloudflare", enabled: true }]
  await act(async () => root.render(<ProbeDDNSForm record={{ id: 0, server_id: 0, revision: 0, name: "", domain: "", record_types: "a", proxy_enabled: false, interval_seconds: 300, enabled: true, exclude_private: false }} servers={regional} credentials={credentials} client={{ request: vi.fn() }} busy={false} canManage onCancel={vi.fn()} onSubmit={vi.fn()} />))
  const optionNames = () => [...document.body.querySelectorAll('[role="option"] .entry-server-name')].map(item => item.textContent)
  await act(async () => document.body.querySelector<HTMLButtonElement>('[aria-label="DDNS 服务器"]')!.click())
  expect(optionNames()).toEqual(["Osaka", "Tokyo", "Seoul"])
  expect([...document.body.querySelectorAll('.custom-select-group-label .server-picker-group-name')].map(item => item.textContent)).toEqual(["日本", "韩国"])
  await act(async () => document.body.querySelector<HTMLButtonElement>('[aria-label="按地区筛选DDNS 服务器"] button[title^="韩国"]')!.click())
  expect(optionNames()).toEqual(["Seoul"])
  await act(async () => document.body.querySelector<HTMLButtonElement>('[role="option"]')!.click())
  expect(document.body.querySelector('[aria-label="DDNS 服务器"] .entry-server-name')?.textContent).toBe("Seoul")
  await act(async () => document.body.querySelector<HTMLButtonElement>('[aria-label="域名服务账号"]')!.click())
  expect([...document.body.querySelectorAll('[role="option"]')].map(item => item.textContent)).toEqual(["选择账号", "cf-main"])
})

 it("preserves prefix mode when editing and submits CIDR instead of a pinned address", async () => {
  const submit = vi.fn(async () => {})
  await act(async () => root.render(<ProbeDDNSForm record={{ ...record(1, 1, "carrier"), record_types: "a", interface_name: "eth0", interface_prefix: "203.0.113.0/24" }} servers={servers} credentials={[]} client={{ request: vi.fn() }} busy={false} canManage onCancel={vi.fn()} onSubmit={submit} />))
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="地址前缀"]')?.value).toBe("203.0.113.0/24")
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })))
  expect(submit).toHaveBeenCalledWith(expect.objectContaining({ interface_prefix: "203.0.113.0/24", interface_address: "", record_types: "a" }))
 })

it("creates a prefix from an existing NIC address and submits the selected interface", async () => {
  const submit = vi.fn(async () => {})
  const request = vi.fn(async () => ({ task: { id: 1, status: "succeeded", result_json: JSON.stringify({ interfaces: [
    { name: "eth1", up: true, running: true, loopback: false, addresses: ["203.0.113.138/25", "2001:db8:1234:abcd::8/48"] },
  ] }) } }))
  await act(async () => root.render(<ProbeDDNSForm record={{ ...record(1, 1, "carrier"), record_types: "a", interface_name: "eth0", interface_prefix: "198.51.100.0/24" }} servers={servers} credentials={[]} client={{ request }} busy={false} canManage onCancel={vi.fn()} onSubmit={submit} />))
  await act(async () => [...host.querySelectorAll<HTMLButtonElement>("button")].find(button => button.textContent === "读取网卡")!.click())
  await act(async () => host.querySelector<HTMLButtonElement>('[aria-label="从现有 IP 生成前缀"]')!.click())
  await act(async () => [...document.body.querySelectorAll<HTMLButtonElement>('[role="option"]')].find(option => option.textContent?.includes("2001:db8:1234:abcd::8/48"))!.click())
  expect(host.querySelector<HTMLInputElement>('[aria-label="地址前缀"]')?.value).toBe("2001:db8:1234::/48")
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })))
  expect(submit).toHaveBeenCalledWith(expect.objectContaining({ interface_name: "eth1", interface_prefix: "2001:db8:1234::/48", interface_address: "", address_family: "ipv6", record_types: "aaaa" }))
})

it("toasts a failed edit once and keeps the DDNS form open", async () => {
  const notify = vi.fn()
  const requestV2 = vi.fn(async (_path: string, init?: RequestInit) => {
    if (init?.method === "POST") throw new Error("DDNS 保存失败")
    return { records: [{ ...record(1, 1, "a"), dns_credential_id: 1 }] }
  })
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={servers} credentials={[]} canManage notify={notify} />))
  await act(async () => document.body.querySelector<HTMLButtonElement>('[aria-label="编辑 a"]')!.click())
  await act(async () => document.body.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })))
  expect(notify).toHaveBeenCalledTimes(1)
  expect(notify).toHaveBeenCalledWith("DDNS 保存失败", "error")
  expect(document.body.querySelector<HTMLInputElement>('[aria-label="DDNS 名称"]')?.value).toBe("a")
  expect(document.body.textContent).not.toContain("DDNS 保存失败")
})

it("keeps a server's default entry DDNS from being deleted or disabled", async () => {
  const entryServers = [{ id: 1, name: "Tokyo", entry_ip_mode: "ddns", entry_ddns_record_id: 1, entry_ddns_domain: "a.example.com" }] as Server[]
  const requestV2 = vi.fn(async () => ({ records: [record(1, 1, "a"), record(2, 1, "b")] }))
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={entryServers} credentials={[]} canManage />))
  const rows = [...document.body.querySelectorAll(".probe-ddns-row")]
  expect(rows[0].textContent).toContain("默认入口")
  expect(rows[1].textContent).not.toContain("默认入口")
  expect(document.body.querySelector<HTMLButtonElement>('[aria-label="删除 a"]')!.disabled).toBe(true)
  expect(document.body.querySelector<HTMLButtonElement>('[aria-label="删除 b"]')!.disabled).toBe(false)
  act(() => root.unmount())
  root = createRoot(host)
  await act(async () => root.render(<ProbeDDNSForm record={record(1, 1, "a") as any} servers={entryServers} credentials={[]} client={{ request: vi.fn() }} busy={false} canManage onCancel={vi.fn()} onSubmit={vi.fn()} />))
  expect(document.body.textContent).toContain("这是服务器的默认入口")
})

it("supports selecting Huawei Cloud ISP lines in ProbeDDNSForm and shows line badges in the list", async () => {
  const submit = vi.fn(async () => {})
  const request = vi.fn(async (path: string) => {
    if (path.startsWith("/dns-lines?dns_credential_id=2")) {
      return {
        provider: "huawei_cloud",
        supported: true,
        source: "live",
        lines: [
          { id: "default_view", name: "全网默认", category: "default" },
          { id: "Dianxin", name: "电信", category: "isp" },
          { id: "Liantong", name: "联通", category: "isp" },
        ],
      }
    }
    return {}
  })
  const credentials = [
    { id: 1, name: "cf-main", provider: "cloudflare", enabled: true, verified_at: "2026-01-01T00:00:00Z" },
    { id: 2, name: "hw-main", provider: "huawei_cloud", enabled: true, verified_at: "2026-01-01T00:00:00Z" },
  ]
  await act(async () => root.render(
    <ProbeDDNSForm
      record={{ ...record(0, 1, "电信节点"), dns_credential_id: 2, domain: "edge.example.com" } as any}
      servers={servers}
      credentials={credentials}
      client={{ request }}
      busy={false}
      canManage
      onCancel={vi.fn()}
      onSubmit={submit}
    />,
  ))
  expect(request).toHaveBeenCalledWith("/dns-lines?dns_credential_id=2")
  await act(async () => host.querySelector<HTMLButtonElement>('[aria-label="DDNS 解析线路"]')!.click())
  const telecomOption = [...document.body.querySelectorAll<HTMLButtonElement>('[role="option"]')].find(item => item.textContent?.includes("电信"))
  await act(async () => telecomOption!.click())
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })))
  expect(submit).toHaveBeenCalledWith(expect.objectContaining({ line: "Dianxin" }))

  act(() => root.unmount())
  root = createRoot(host)
  const requestV2 = vi.fn(async () => ({ records: [{ ...record(1, 1, "电信"), line: "Dianxin" }] }))
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={servers} credentials={credentials} canManage />))
  expect(document.body.querySelector(".probe-ddns-row")?.textContent).toContain("电信")
})

it("supports AliDNS and Tencent DNSPod ISP lines in ProbeDDNSForm with domain-scoped discovery", async () => {
  const submit = vi.fn(async () => {})
  const request = vi.fn(async (path: string) => {
    if (path.startsWith("/dns-lines?dns_credential_id=3")) {
      return {
        provider: "alidns",
        supported: true,
        source: "live",
        lines: [
          { id: "default", name: "默认", category: "default" },
          { id: "telecom", name: "中国电信", category: "isp" },
          { id: "unicom", name: "中国联通", category: "isp" },
        ],
      }
    }
    if (path.startsWith("/dns-lines?dns_credential_id=4")) {
      return {
        provider: "tencent_dns",
        supported: true,
        source: "live",
        lines: [
          { id: "默认", name: "默认", category: "default" },
          { id: "电信", name: "电信", category: "isp" },
          { id: "移动", name: "移动", category: "isp" },
        ],
      }
    }
    return {}
  })
  const credentials = [
    { id: 3, name: "ali-main", provider: "alidns", enabled: true, verified_at: "2026-01-01T00:00:00Z", zones: [{ zone_name: "ali.example" }] },
    { id: 4, name: "pod-main", provider: "tencent_dns", enabled: true, verified_at: "2026-01-01T00:00:00Z", zones: [{ zone_name: "pod.example" }] },
  ]
  await act(async () => root.render(
    <ProbeDDNSForm
      record={{ ...record(0, 1, "阿里电信"), dns_credential_id: 3, domain: "edge.ali.example" } as any}
      servers={servers}
      credentials={credentials}
      client={{ request }}
      busy={false}
      canManage
      onCancel={vi.fn()}
      onSubmit={submit}
    />,
  ))
  expect(request).toHaveBeenCalledWith("/dns-lines?dns_credential_id=3&domain=ali.example")
  await act(async () => host.querySelector<HTMLButtonElement>('[aria-label="DDNS 解析线路"]')!.click())
  const aliTelecom = [...document.body.querySelectorAll<HTMLButtonElement>('[role="option"]')].find(item => item.textContent?.includes("中国电信"))
  await act(async () => aliTelecom!.click())
  await act(async () => host.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })))
  expect(submit).toHaveBeenCalledWith(expect.objectContaining({ line: "telecom" }))

  // Render list with AliDNS and DNSPod badges
  act(() => root.unmount())
  root = createRoot(host)
  const requestV2 = vi.fn(async () => ({
    records: [
      { ...record(1, 1, "阿里节点"), dns_credential_id: 3, line: "telecom" },
      { ...record(2, 1, "腾讯节点"), dns_credential_id: 4, line: "移动" },
    ],
  }))
  await act(async () => root.render(<ProbeDDNS client={{ request: vi.fn(), requestV2 }} servers={servers} credentials={credentials} canManage />))
  const rows = [...document.body.querySelectorAll(".probe-ddns-row")]
  expect(rows[0].textContent).toContain("中国电信")
  expect(rows[1].textContent).toContain("移动")
})
