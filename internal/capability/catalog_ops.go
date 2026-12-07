package capability

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/OboardProject/oboard/internal/mcpauth"
)

// opsDescriptors builds the task-center and host-operations capability set:
// agent task reads, diagnostics, agent updates, log collection, deployment
// failure dismissal, and inbound / egress probes.

func opsDescriptors(positiveID map[string]any, stringValue, boolValue map[string]any, nullableString, nullableInteger func() map[string]any) []Descriptor {
	agentTask := closedObject(map[string]any{
		"id": positiveID, "server_id": positiveID, "type": stringValue, "status": stringValue,
		"config_version": map[string]any{"type": "integer"}, "created_at": stringValue,
		"completed_at": nullableString(), "result_summary": stringValue, "error": stringValue,
		"operations": arrayOf(closedObject(map[string]any{"id": stringValue, "total": map[string]any{"type": "integer"}, "pending": map[string]any{"type": "integer"}, "running": map[string]any{"type": "integer"}, "succeeded": map[string]any{"type": "integer"}, "failed": map[string]any{"type": "integer"}, "unknown": map[string]any{"type": "integer"}})),
	})
	syncProblem := closedObject(map[string]any{"code": stringValue, "category": stringValue, "retry_policy": stringValue, "message": stringValue, "resources": arrayOf(closedObject(map[string]any{"type": stringValue, "id": stringValue}))})
	syncState := closedObject(map[string]any{"server_id": positiveID, "desired_revision": map[string]any{"type": "integer"}, "state": stringValue, "config_version": map[string]any{"type": "integer"}, "task_id": map[string]any{"type": "integer"}, "retry_count": map[string]any{"type": "integer"}, "error": stringValue, "problems": map[string]any{"type": "array", "maxItems": 16, "items": syncProblem}, "changed_at": stringValue, "updated_at": stringValue, "next_retry_at": stringValue, "agent_reachable": boolValue})
	operation := closedObject(map[string]any{"id": stringValue, "kind": stringValue, "source": stringValue, "actor_principal": stringValue, "actor_user_id": nullableInteger(), "created_at": stringValue, "attempts": arrayOf(closedObject(map[string]any{"target_type": stringValue, "target_id": stringValue, "task_id": nullableInteger(), "attempt": map[string]any{"type": "integer"}, "config_version": nullableInteger(), "actual_revision": nullableInteger(), "execution_kind": stringValue, "state": stringValue})), "targets": arrayOf(closedObject(map[string]any{"target_type": stringValue, "target_id": stringValue, "state": stringValue, "cause_code": stringValue, "desired_revision": nullableInteger(), "updated_at": stringValue}))})
	reads := []Descriptor{
		{Name: "task_operations.list", Description: "分页读取完整授权的操作及全部目标结果，包括未入队失败", InputSchema: schemaObject(map[string]any{"before_time": stringValue, "before_id": stringValue, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}}), OutputSchema: schemaObject(map[string]any{"operations": arrayOf(operation)}, "operations"), RequiredScopes: []string{"tasks:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "task_operations.get", Description: "读取完整授权的操作及全部目标结果", InputSchema: schemaObject(map[string]any{"id": stringValue}, "id"), OutputSchema: rawSchema(operation), RequiredScopes: []string{"tasks:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "configuration_sync.get", Description: "读取服务器的配置同步状态与结构化问题", InputSchema: schemaObject(map[string]any{"server_id": positiveID}, "server_id"), OutputSchema: rawSchema(syncState), RequiredScopes: []string{"tasks:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromServerID},
		{Name: "agent_tasks.list", Description: "列出 Agent 任务（部署、检测、日志等），已脱敏不包含秘密", InputSchema: schemaObject(map[string]any{"server_id": nullableInteger(), "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 500}}), OutputSchema: schemaObject(map[string]any{"tasks": arrayOf(agentTask), "count": map[string]any{"type": "integer"}}, "tasks"), RequiredScopes: []string{"tasks:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "agent_tasks.get", Description: "读取单个 Agent 任务详情，已脱敏不包含秘密", InputSchema: schemaObject(map[string]any{"task_id": positiveID}, "task_id"), OutputSchema: rawSchema(agentTask), RequiredScopes: []string{"tasks:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
	}
	writes := []struct {
		name, description string
		input, output     json.RawMessage
		risk              int
		admin             bool
	}{
		{"servers.diagnose", "对指定服务器发起网络诊断任务", schemaObject(map[string]any{"server_id": positiveID}, "server_id"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue, "entry_target_count": map[string]any{"type": "integer"}}, "task_id"), 2, true},
		{"servers.update_agent", "升级指定服务器的 Agent 与内核", schemaObject(map[string]any{"server_id": positiveID, "source": stringValue, "github_repo": stringValue}, "server_id"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue, "existing": boolValue}, "task_id"), 2, true},
		{"servers.uninstall_agent", "远程卸载指定服务器的 Agent 与内核，成功后删除服务器记录", schemaObject(map[string]any{"server_id": positiveID}, "server_id"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue, "existing": boolValue}, "task_id"), 3, true},
		{"agents.update_all", "手动滚动更新所有待更新服务器的 Agent 与内核；每台本轮仅尝试一次，离线节点上线后继续", schemaObject(nil), schemaObject(map[string]any{"summary": closedObject(map[string]any{"total": map[string]any{"type": "integer"}, "created": map[string]any{"type": "integer"}, "existing": map[string]any{"type": "integer"}, "skipped": map[string]any{"type": "integer"}, "failed": map[string]any{"type": "integer"}}), "created_count": map[string]any{"type": "integer"}}, "summary"), 2, true},
		{"servers.runtime.refresh", "强制重建全部已接入 Agent 的运行配置并重启内核；授权凭证、运行时用户、延迟探测计划与流量策略都会以新版本号重新下发。连接会短暂中断。需要 confirm=true。不要用普通 deployments.apply 代替", schemaObject(map[string]any{"confirm": map[string]any{"type": "boolean", "const": true}}, "confirm"), schemaObject(map[string]any{"config_version": map[string]any{"type": "integer"}, "traffic_policy_revision": map[string]any{"type": "integer"}, "queued_tasks": map[string]any{"type": "integer"}, "queued_servers": map[string]any{"type": "integer"}, "failed_immediate": map[string]any{"type": "integer"}, "delivery_retried": map[string]any{"type": "integer"}, "reissued_servers": map[string]any{"type": "integer"}, "skipped_unenrolled": map[string]any{"type": "integer"}, "server_ids": map[string]any{"type": "array", "items": positiveID}}, "config_version"), 3, true},
		{"servers.collect_logs", "拉取指定服务器的 Agent/内核日志", schemaObject(map[string]any{"server_id": positiveID, "services": map[string]any{"type": "string", "enum": []string{"all", "agent", "core"}}, "lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 2000}}, "server_id"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue}, "task_id"), 2, true},
		{"servers.manage_logs", "轮转或清空指定服务器的日志", schemaObject(map[string]any{"server_id": positiveID, "action": map[string]any{"type": "string", "enum": []string{"rotate", "clear"}}, "services": map[string]any{"type": "string", "enum": []string{"all", "agent", "core"}}}, "server_id", "action"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue}, "task_id"), 2, true},
		{"servers.list_network_interfaces", "读取指定服务器的网卡及地址列表", schemaObject(map[string]any{"server_id": positiveID}, "server_id"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue}, "task_id"), 2, false},
		{"deployments.dismiss_failure", "忽略当前最新部署失败的提醒", schemaObject(nil), schemaObject(map[string]any{"dismissed": boolValue, "deployment_status": stringValue}, "dismissed"), 2, false},
		{"configuration_sync.retry", "重试已失败的配置自动同步", schemaObject(map[string]any{"server_ids": map[string]any{"type": "array", "minItems": 1, "maxItems": 100, "items": positiveID}}, "server_ids"), schemaObject(map[string]any{"retried": map[string]any{"type": "integer", "minimum": 1}, "server_ids": map[string]any{"type": "array", "items": positiveID}}, "retried"), 2, false},
		{"servers.delivery.retry", "重试服务器授权租约与运行时用户下发", schemaObject(map[string]any{"server_id": positiveID}, "server_id"), schemaObject(map[string]any{"retried": boolValue, "server_id": positiveID}, "retried"), 2, false},
		{"inbounds.probe", "对指定入口发起本地与公网探测任务", schemaObject(map[string]any{"inbound_id": positiveID}, "inbound_id"), schemaObject(map[string]any{"task_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "entry_target_count": map[string]any{"type": "integer"}}, "task_ids"), 2, false},
		{"proxy_paths.probe_egress", "对已部署的代理分支手动重探测出口地区", schemaObject(map[string]any{"path_id": positiveID}, "path_id"), schemaObject(map[string]any{"task_id": positiveID, "region_code": stringValue, "status": stringValue}, "task_id"), 2, false},
		{"servers.probe_latency", "对指定服务器发起延迟测试", schemaObject(map[string]any{"server_id": positiveID}, "server_id"), schemaObject(map[string]any{"task_id": positiveID, "task_status": stringValue, "target_count": map[string]any{"type": "integer"}, "existing": boolValue}, "task_id"), 2, false},
	}
	for _, write := range writes {
		descriptor := Descriptor{
			Name: write.name, Description: write.description, InputSchema: write.input, OutputSchema: write.output,
			RequiredScopes: []string{opsScopeFor(write.name)}, ResourceTypes: []string{"server", "inbound", "proxy_path"},
			ResourceEvaluator: "server_ids", RiskClass: write.risk, ApprovalPolicy: "required", Idempotent: true,
			DataClassification: DataInternal, MCPEnabled: true, Executable: true,
			MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: opsWriteResolver(write.name),
		}
		if write.admin {
			descriptor.RBACPermission = "admin.settings"
		}
		if write.name == "servers.runtime.refresh" || write.name == "servers.uninstall_agent" {
			descriptor.Destructive = true
		}
		if write.name == "agents.update_all" {
			descriptor.AdminOnly = true
		}
		reads = append(reads, descriptor)
	}
	return reads
}

func opsScopeFor(name string) string {
	switch {
	case name == "agents.update_all":
		return "tasks:write"
	case name == "servers.runtime.refresh":
		return "deployments:apply"
	case name == "deployments.dismiss_failure", name == "configuration_sync.retry", name == "servers.delivery.retry":
		return "deployments:write"
	case name == "inbounds.probe":
		return "topology:write"
	case name == "proxy_paths.probe_egress":
		return "topology:write"
	case name == "servers.probe_latency":
		return "tasks:write"
	default:
		return "tasks:write"
	}
}

func opsWriteResolver(name string) func(context.Context, any) ([]mcpauth.ResourceRef, error) {
	return func(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
		object, err := canonicalMap(input)
		if err != nil {
			return nil, err
		}
		refs := []mcpauth.ResourceRef{}
		if id, ok := int64Value(object["server_id"]); ok && id > 0 {
			refs = append(refs, mcpauth.ResourceRef{Type: "server", ID: strconv.FormatInt(id, 10)})
		}
		if values, ok := object["server_ids"].([]any); ok {
			for _, value := range values {
				if id, ok := int64Value(value); ok && id > 0 {
					refs = append(refs, mcpauth.ResourceRef{Type: "server", ID: strconv.FormatInt(id, 10)})
				}
			}
		}
		if id, ok := int64Value(object["inbound_id"]); ok && id > 0 {
			refs = append(refs, mcpauth.ResourceRef{Type: "inbound", ID: strconv.FormatInt(id, 10)})
		}
		if id, ok := int64Value(object["path_id"]); ok && id > 0 {
			refs = append(refs, mcpauth.ResourceRef{Type: "proxy_path", ID: strconv.FormatInt(id, 10)})
		}
		return refs, nil
	}
}
