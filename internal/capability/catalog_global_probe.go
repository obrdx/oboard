package capability

import "github.com/OboardProject/oboard/internal/mcpauth"

// globalProbeDescriptors describe one-shot global probes. Runs are never
// scheduled; results are summaries kept for the monitoring retention period.
func globalProbeDescriptors(id, text, boolean map[string]any) []Descriptor {
	integer := map[string]any{"type": "integer"}
	jsonValue := map[string]any{"type": []string{"string", "number", "integer", "boolean", "array", "object", "null"}}
	freeObject := map[string]any{"type": "object", "additionalProperties": jsonValue}
	family := map[string]any{"type": "string", "enum": []string{"auto", "ipv4", "ipv6"}}
	destination := closedObject(map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"server", "target"}}, "server_id": id, "target": map[string]any{"type": "string", "maxLength": 253}}, "kind")
	request := map[string]any{
		"kind":             map[string]any{"type": "string", "enum": []string{"ping", "trace", "best_path"}},
		"target":           map[string]any{"type": "string", "maxLength": 253},
		"ip_family":        family,
		"mode":             map[string]any{"type": "string", "enum": []string{"icmp", "tcp", "auto"}},
		"port":             map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
		"all_servers":      boolean,
		"server_ids":       idArray(0, 200),
		"source_server_id": id,
		"destination":      destination,
		"max_relays":       map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
		"relay_penalty_ms": map[string]any{"type": "number", "minimum": 0, "maximum": 100},
		"count":            map[string]any{"type": "integer", "minimum": 0, "maximum": 5},
		"relay_port":       map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
	}
	serverResult := closedObject(map[string]any{"server_id": integer, "server_name": text, "status": text, "error": text, "result": jsonValue, "finished_at": text})
	run := closedObject(map[string]any{
		"id": integer, "kind": text, "request": closedObject(request), "status": text, "error": text,
		"progress": closedObject(map[string]any{"done": integer, "total": integer}),
		"result":   jsonValue, "server_ids": arrayOf(integer), "requested_by": text, "created_at": text, "finished_at": text,
		"server_results": arrayOf(serverResult),
	})
	hop := closedObject(map[string]any{
		"server_id": id, "target_kind": map[string]any{"type": "string", "enum": []string{"generated", "existing"}}, "target_inbound_id": id,
		"chain_protocol": map[string]any{"type": "string", "enum": []string{"oproto", "shadowsocks", "vless", "mieru", "socks"}, "default": "oproto"}, "chain_method": map[string]any{"type": "string", "maxLength": 64},
		"reality_handshake_server": map[string]any{"type": "string", "maxLength": 253}, "reality_handshake_port": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
		"oproto_udp": map[string]any{"type": "string", "enum": []string{"auto", "native", "uot", "off"}}, "oproto_quic_mode": map[string]any{"type": "string", "enum": []string{"allow", "reject_on_uot", "reject"}}, "oproto_max_links": map[string]any{"type": "integer", "minimum": 0, "maximum": 32}, "oproto_padding_mode": map[string]any{"type": "string", "enum": []string{"off", "random", "bucket"}},
		"transport_mode": map[string]any{"type": "string", "enum": []string{"singbox", "tunnel"}}, "tunnel_type": map[string]any{"type": "string", "enum": []string{"ssh", "wireguard"}},
		"ssh_port": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}, "persistent_keepalive": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}, "mtu": map[string]any{"type": "integer", "minimum": 0, "maximum": 9000},
		"address_family": proxyPathAddressFamilySchema(),
	})
	selection := map[string]any{
		"run_id": id, "rank": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "request_id": text,
		"entry_inbound_id": integer, "defaults": hop, "hops": map[string]any{"type": "array", "maxItems": 6, "items": hop},
		"name":             map[string]any{"type": "string", "maxLength": 128},
		"exit_region_mode": map[string]any{"type": "string", "enum": []string{"auto", "manual"}}, "exit_region_code": map[string]any{"type": "string", "maxLength": 2},
	}
	descriptions := map[string]string{
		"list":         "列出授权范围内最近的一次性全球拨测（Ping、路由追踪、最优路径）及状态，不含结果",
		"get":          "读取一次全球拨测：逐服务器的 Ping 摘要（intercepted 表示疑似透明代理）或路由追踪（每跳一个地址、最佳 RTT 与 ASN 归属），最优路径的前 3 条路径、每段延迟与最优路径各段路由。只保存结果，不保存逐包采样与测量矩阵",
		"run":          "发起一次性全球拨测。ping/trace：从全部或选定服务器测量公网 target，或用 destination（kind=server 指定 server_id，或 kind=target 指定公网 IP/域名；不可与 target 同时填写）测试目标服务器（目标服务器本身不参与拨测）；best_path：从 source_server_id 出发，destination 为服务器或公网 IP/域名，在候选服务器中逐段自动选择测量方式（mode 省略或 auto；ping/trace 的 mode 为 icmp 或 tcp）：每段先用 ICMP，ICMP 不通、丢包或被拦截时再用 TCP，取可信的一种，同一路径可以混用；TCP 端口依次为 port（终点）/ relay_port（统一指定）、服务器第一个启用的 VLESS/AnyTLS/Shadowsocks/SOCKS5/Snell 公网入站端口、22/80/443 中先连上的参考端口。每段 legs[].method 与 port 记录实际方式与端口，路由追踪按该段方式进行。结果给出经过至多 max_relays（默认 3，1-5）个中转的全部可达路径（最多 100 条，按得分排序，每多一个中转加 relay_penalty_ms，默认 2），每条带 tier：excellent 接近最优、good 快于直连、fair 慢于直连。Agent 支持 network_ping_intercept_v1 时每个目标额外做透明代理检测（TTL 1 的 ICMP 回显、TCP 时连接随机关闭端口），主控再比对服务器之间的双向延迟；被代理拦截的测量会被丢弃，相关服务器列入 untrusted，出发服务器被拦截时整次拨测失败。Ping 结果中 status=intercepted 表示回应不是来自目标。返回运行 ID，结果随后用 global_probes.get 读取",
		"cancel":       "取消一次进行中的全球拨测；已测得的服务器结果保留",
		"delete":       "删除一条已结束的全球拨测记录及其结果；进行中的拨测需先取消",
		"clear":        "一键删除授权范围内所有已结束的全球拨测记录及其结果；进行中的拨测不受影响",
		"path_preview": "把最优路径结果中的第 rank 条路径转换为代理路径草稿并预演校验：返回入口与各跳可选入站、topology_write_input 与影响。创建请把 topology_write_input 作为 topology.write 提交 Changeset；不写入任何数据",
	}
	out := []Descriptor{}
	for _, action := range []string{"list", "get", "run", "cancel", "delete", "clear", "path_preview"} {
		var input, output = schemaObject(map[string]any{}), schemaObject(map[string]any{})
		refs := noRefs
		switch action {
		case "list":
			output = schemaObject(map[string]any{"runs": arrayOf(run)}, "runs")
		case "get":
			input = schemaObject(map[string]any{"id": id}, "id")
			output = schemaObject(map[string]any{"run": run}, "run")
		case "run":
			input = schemaObject(request, "kind")
			output = schemaObject(map[string]any{"id": id, "status": text}, "id", "status")
			refs = globalProbeRunRefs
		case "cancel":
			input = schemaObject(map[string]any{"id": id}, "id")
			output = schemaObject(map[string]any{"id": id, "cancelled": boolean}, "id", "cancelled")
		case "delete":
			input = schemaObject(map[string]any{"id": id}, "id")
			output = schemaObject(map[string]any{"id": id, "deleted": boolean}, "id", "deleted")
		case "clear":
			output = schemaObject(map[string]any{"deleted": map[string]any{"type": "integer", "minimum": 0}}, "deleted")
		case "path_preview":
			input = schemaObject(selection, "run_id", "rank", "defaults")
			output = rawSchema(freeObject)
		}
		read := action == "list" || action == "get" || action == "path_preview"
		d := Descriptor{Name: "global_probes." + action, Description: descriptions[action], InputSchema: input, OutputSchema: output, RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: read, Idempotent: read || action == "delete" || action == "clear", DataClassification: DataInternal, MCPEnabled: true, Executable: !read, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: refs}
		if !read {
			d.RequiredScopes = []string{"servers:write"}
			d.MinimumAccess = mcpauth.AccessOperate
			d.RiskClass = 2
			d.ApprovalPolicy = "required"
			d.RBACPermission = "servers.update"
		}
		if action == "delete" || action == "clear" {
			d.Destructive = true
		}
		out = append(out, d)
	}
	return out
}
