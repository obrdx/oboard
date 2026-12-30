package capability

import "github.com/OboardProject/oboard/internal/mcpauth"

func qgaDescriptors(id, text, boolean map[string]any) []Descriptor {
	number := map[string]any{"type": "integer", "minimum": 0}
	policy := schemaObject(map[string]any{"mode": map[string]any{"type": "string", "enum": []string{"observe", "recommended", "readonly", "custom"}}, "monitor": boolean, "medium": boolean, "deny": stringArray(0, 10)}, "mode", "monitor", "medium", "deny")
	status := closedObject(map[string]any{"service": text, "version": text, "channel": boolean, "journal": text, "protection": text, "revision": number, "dropped": number, "checked": text})
	event := closedObject(map[string]any{"id": text, "at": text, "last": text, "count": id, "rpc": text, "risk": text, "reason": text, "result": text, "sha256": text})
	view := schemaObject(map[string]any{"server_id": id, "online": boolean, "desired": closedObject(map[string]any{"policy": policy, "revision": number}), "status": status, "received_at": text, "task_status": text, "task_id": id, "events": map[string]any{"type": "array", "maxItems": 100, "items": event}, "before": id})
	read := Descriptor{Name: "servers.qga.read", Description: "分页读取 QGA 监测状态、防护策略及脱敏事件，使用返回的 before 查询更早记录", InputSchema: schemaObject(map[string]any{"server_id": id, "before": id}, "server_id"), OutputSchema: view, RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, AdminOnly: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, RBACPermission: "servers.read", ResolveResourceRefs: serverRefFromServerID}
	update := Descriptor{Name: "servers.qga.update", Description: "按当前 revision 更新 QGA 监测和中危通知；防护变化需本机授权并可能重启 QGA。custom 必须禁用 exec、file_read、file_write，可增选 password、keys_read、keys_add、keys_remove、time、shutdown、freeze。其他模式 deny 为空数组。", InputSchema: schemaObject(map[string]any{"server_id": id, "revision": number, "policy": policy}, "server_id", "revision", "policy"), OutputSchema: schemaObject(map[string]any{"server_id": id, "revision": id, "task_id": id}), RequiredScopes: []string{"servers:write"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", AdminOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, RBACPermission: "servers.update", ResolveResourceRefs: serverRefFromServerID, ApprovalPolicy: "required", RiskClass: 4}
	return []Descriptor{read, update}
}
