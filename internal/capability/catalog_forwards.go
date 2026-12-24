package capability

import (
	"context"
	"encoding/json"
	"maps"
	"strconv"

	"github.com/OboardProject/oboard/internal/mcpauth"
)

// forwardsDescriptors builds the port-forward and tunnel capability set
// mirroring the panel's 端口转发 / 隧道 tabs. Topology changes carry risk 3.

func forwardsDescriptors(positiveID map[string]any, stringValue, boolValue map[string]any, nullableString, nullableInteger func() map[string]any) []Descriptor {
	clusterTargetInput := closedObject(map[string]any{
		"id":               map[string]any{"type": "string", "maxLength": 64},
		"name":             map[string]any{"type": "string", "maxLength": 128},
		"target_server_id": nullableInteger(),
		"target_address":   map[string]any{"type": "string", "maxLength": 255},
		"target_port":      map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
		"weight":           map[string]any{"type": "integer", "minimum": 1, "maximum": 1000},
		"priority":         map[string]any{"type": "integer", "minimum": 1, "maximum": 10000},
		"enabled":          boolValue,
	})
	clusterConfigInput := closedObject(map[string]any{
		"mode":                    map[string]any{"type": "string", "enum": []string{"roundrobin", "iphash", "failover"}},
		"auto_recover":            boolValue,
		"exhausted_policy":        map[string]any{"type": "string", "enum": []string{"fallback", "pause"}},
		"quota_threshold_percent": map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
		"targets":                 map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "items": clusterTargetInput},
	})
	nullableObject := func() map[string]any { return map[string]any{"type": []string{"object", "null"}} }

	portForward := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "name": stringValue,
		"source_server_id": positiveID, "target_server_id": nullableInteger(),
		"listen_ip": stringValue, "listen_port": map[string]any{"type": "integer"},
		"target_address": stringValue, "target_port": map[string]any{"type": "integer"},
		"protocol": stringValue, "backend": stringValue, "probe_mode": stringValue,
		"probe_interval_seconds": map[string]any{"type": "integer"},
		"priority":               map[string]any{"type": "integer"}, "enabled": boolValue,
		"cluster_mode":       stringValue,
		"cluster_config":     nullableObject(),
		"cluster_state":      nullableObject(),
		"cluster_status":     nullableObject(),
		"upload_bytes":       map[string]any{"type": "integer", "minimum": 0},
		"download_bytes":     map[string]any{"type": "integer", "minimum": 0},
		"total_bytes":        map[string]any{"type": "integer", "minimum": 0},
		"traffic_updated_at": nullableString(),
		"created_at":         stringValue, "updated_at": stringValue,
	})
	portForwardFields := closedObject(map[string]any{
		"name":                   map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"source_server_id":       positiveID,
		"target_server_id":       nullableInteger(),
		"listen_ip":              map[string]any{"type": "string", "maxLength": 255},
		"listen_port":            map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
		"target_address":         map[string]any{"type": "string", "maxLength": 255},
		"target_port":            map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
		"protocol":               map[string]any{"type": "string", "enum": []string{"tcp", "udp", "tcp_udp"}},
		"backend":                map[string]any{"type": "string", "enum": []string{"realm"}},
		"probe_mode":             map[string]any{"type": "string", "enum": []string{"never", "apply", "periodic"}},
		"probe_interval_seconds": map[string]any{"type": "integer", "minimum": 300},
		"priority":               map[string]any{"type": "integer", "minimum": 0},
		"config_json":            map[string]any{"type": "string", "maxLength": 65536},
		"cluster_mode":           map[string]any{"type": "string", "enum": []string{"single", "roundrobin", "iphash", "failover"}},
		"cluster_config":         clusterConfigInput,
		"enabled":                boolValue,
	})
	tunnel := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "name": stringValue,
		"source_server_id": positiveID, "target_server_id": positiveID, "type": stringValue,
		"local_address": stringValue, "peer_address": stringValue,
		"listen_port": map[string]any{"type": "integer"}, "target_endpoint": stringValue,
		"target_port": map[string]any{"type": "integer"}, "priority": map[string]any{"type": "integer"},
		"enabled": boolValue, "created_at": stringValue, "updated_at": stringValue,
	})
	tunnelProperties := map[string]any{
		"name":             map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"source_server_id": positiveID,
		"target_server_id": positiveID,
		"type":             map[string]any{"type": "string", "enum": []string{"wireguard", "ssh"}},
		"local_address":    map[string]any{"type": "string", "maxLength": 255},
		"peer_address":     map[string]any{"type": "string", "maxLength": 255},
		"listen_port":      map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
		"target_endpoint":  map[string]any{"type": "string", "maxLength": 255},
		"target_port":      map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
		"priority":         map[string]any{"type": "integer", "minimum": 0},
		"config_json":      map[string]any{"type": "string", "maxLength": 65536},
		"enabled":          boolValue,
	}
	tunnelCreateProperties := maps.Clone(tunnelProperties)
	tunnelCreateProperties["generate_keys"] = map[string]any{
		"type":        "boolean",
		"description": "For WireGuard between managed servers, generate both key pairs on create. Supply local_address and peer_address as CIDRs and target_port as a UDP port. config_json may set persistent_keepalive and mtu (1280-9000, default 1420) only.",
	}
	reads := []Descriptor{
		{Name: "port_forwards.list", Description: "列出全部端口转发规则与转发簇状态", InputSchema: schemaObject(nil), OutputSchema: rawSchema(arrayOf(portForward)), RequiredScopes: []string{"port_forwards:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "tunnels.list", Description: "列出全部 WireGuard / SSH 服务器间隧道", InputSchema: schemaObject(nil), OutputSchema: rawSchema(arrayOf(tunnel)), RequiredScopes: []string{"tunnels:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
	}
	writes := []struct {
		name, description string
		input, output     json.RawMessage
		risk              int
		destructive       bool
	}{
		{"port_forwards.create", "创建端口转发规则或转发簇（支持 single / roundrobin / iphash / failover 模式）", schemaObject(map[string]any{"port_forward": portForwardFields}, "port_forward"), schemaObject(map[string]any{"port_forward": portForward}, "port_forward"), 3, false},
		{"port_forwards.update", "修改端口转发规则或转发簇配置", schemaObject(map[string]any{"port_forward_id": positiveID, "changes": portForwardFields}, "port_forward_id", "changes"), schemaObject(map[string]any{"port_forward": portForward, "changed_fields": stringArray(1, 32)}, "port_forward"), 3, false},
		{"port_forwards.delete", "删除端口转发规则或转发簇", schemaObject(map[string]any{"port_forward_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "port_forward_id", "confirm"), schemaObject(map[string]any{"deleted": boolValue, "port_forward_id": positiveID}, "deleted"), 3, true},
		{"port_forwards.reset_traffic", "清零指定端口转发的累计流量记录", schemaObject(map[string]any{"port_forward_id": positiveID}, "port_forward_id"), schemaObject(map[string]any{
			"port_forward_id": positiveID,
			"server_id":       positiveID,
			"upload_bytes":    map[string]any{"type": "integer", "minimum": 0},
			"download_bytes":  map[string]any{"type": "integer", "minimum": 0},
			"total_bytes":     map[string]any{"type": "integer", "minimum": 0},
		}, "port_forward_id", "server_id", "upload_bytes", "download_bytes", "total_bytes"), 1, false},
		{"port_forwards.cluster.switch_target", "将指定转发簇的激活目标手动切换并固定到指定成员", schemaObject(map[string]any{
			"port_forward_id": positiveID,
			"target_id":       map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"reason":          map[string]any{"type": "string", "maxLength": 200},
		}, "port_forward_id", "target_id"), schemaObject(map[string]any{"port_forward": portForward}, "port_forward"), 3, false},
		{"port_forwards.cluster.set_target_state", "手动降级或恢复转发簇中的指定目标成员", schemaObject(map[string]any{
			"port_forward_id": positiveID,
			"target_id":       map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"state":           map[string]any{"type": "string", "enum": []string{"active", "degraded"}},
			"reason":          map[string]any{"type": "string", "maxLength": 200},
		}, "port_forward_id", "target_id", "state"), schemaObject(map[string]any{"port_forward": portForward}, "port_forward"), 3, false},
		{"port_forwards.cluster.clear_override", "清除转发簇的手动固定和手动降级状态，恢复自动调度", schemaObject(map[string]any{
			"port_forward_id": positiveID,
			"reason":          map[string]any{"type": "string", "maxLength": 200},
		}, "port_forward_id"), schemaObject(map[string]any{"port_forward": portForward}, "port_forward"), 3, false},
		{"tunnels.create", "创建 WireGuard / SSH 服务器间隧道，WireGuard 支持自动生成两端密钥", schemaObject(map[string]any{"tunnel": closedObject(tunnelCreateProperties)}, "tunnel"), schemaObject(map[string]any{"tunnel": tunnel}, "tunnel"), 3, false},
		{"tunnels.update", "修改服务器间隧道", schemaObject(map[string]any{"tunnel_id": positiveID, "changes": closedObject(tunnelProperties)}, "tunnel_id", "changes"), schemaObject(map[string]any{"tunnel": tunnel, "changed_fields": stringArray(1, 32)}, "tunnel"), 3, false},
		{"tunnels.delete", "删除服务器间隧道", schemaObject(map[string]any{"tunnel_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "tunnel_id", "confirm"), schemaObject(map[string]any{"deleted": boolValue, "tunnel_id": positiveID}, "deleted"), 3, true},
	}
	for _, write := range writes {
		reads = append(reads, Descriptor{
			Name: write.name, Description: write.description, InputSchema: write.input, OutputSchema: write.output,
			RequiredScopes: []string{forwardScopeFor(write.name)}, ResourceTypes: []string{"server"},
			ResourceEvaluator: "server_ids", RiskClass: write.risk, ApprovalPolicy: "required", Idempotent: true,
			DataClassification: DataInternal, Destructive: write.destructive, MCPEnabled: true, Executable: true,
			MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: forwardWriteResolver(write.name),
		})
	}
	return reads
}

func forwardScopeFor(name string) string {
	if name == "tunnels.create" || name == "tunnels.update" || name == "tunnels.delete" {
		return "tunnels:write"
	}
	return "port_forwards:write"
}

func forwardWriteResolver(name string) func(context.Context, any) ([]mcpauth.ResourceRef, error) {
	return func(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
		object, err := canonicalMap(input)
		if err != nil {
			return nil, err
		}
		refs := []mcpauth.ResourceRef{}
		seen := map[int64]bool{}
		addServerID := func(id int64) {
			if id > 0 && !seen[id] {
				seen[id] = true
				refs = append(refs, mcpauth.ResourceRef{Type: "server", ID: strconv.FormatInt(id, 10)})
			}
		}
		addServers := func(nested map[string]any) {
			for _, field := range []string{"source_server_id", "target_server_id"} {
				if id, ok := int64Value(nested[field]); ok {
					addServerID(id)
				}
			}
			if clusterCfg, ok := nested["cluster_config"].(map[string]any); ok {
				if targets, ok := clusterCfg["targets"].([]any); ok {
					for _, rawTarget := range targets {
						if target, ok := rawTarget.(map[string]any); ok {
							if id, ok := int64Value(target["target_server_id"]); ok {
								addServerID(id)
							}
						}
					}
				}
			}
		}
		switch name {
		case "port_forwards.create":
			nested, _ := object["port_forward"].(map[string]any)
			addServers(nested)
		case "port_forwards.update":
			changes, _ := object["changes"].(map[string]any)
			addServers(changes)
		case "tunnels.create":
			nested, _ := object["tunnel"].(map[string]any)
			addServers(nested)
		case "tunnels.update":
			changes, _ := object["changes"].(map[string]any)
			addServers(changes)
		}
		return refs, nil
	}
}
