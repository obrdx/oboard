package capability

import (
	"context"
	"errors"
	"strconv"

	"github.com/OboardProject/oboard/internal/mcpauth"
)

func interconnectStepRefs(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
	object, err := canonicalMap(input)
	if err != nil {
		return nil, err
	}
	stepID, ok := int64Value(object["step_id"])
	if !ok || stepID <= 0 {
		return nil, errors.New("step_id must be a positive integer")
	}
	return []mcpauth.ResourceRef{{Type: "proxy_path_step", ID: strconv.FormatInt(stepID, 10)}}, nil
}

func interconnectServerPairRefs(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
	object, err := canonicalMap(input)
	if err != nil {
		return nil, err
	}
	srcID, ok1 := int64Value(object["source_server_id"])
	dstID, ok2 := int64Value(object["target_server_id"])
	if !ok1 || srcID <= 0 || !ok2 || dstID <= 0 {
		return nil, errors.New("source_server_id and target_server_id must be positive integers")
	}
	return []mcpauth.ResourceRef{
		{Type: "server", ID: strconv.FormatInt(srcID, 10)},
		{Type: "server", ID: strconv.FormatInt(dstID, 10)},
	}, nil
}

func interconnectDescriptors(id, text, boolean map[string]any) []Descriptor {
	object := rawSchema(map[string]any{"type": "object"})
	managedScopeSchema := schemaObject(map[string]any{
		"manage_device_profile": boolean,
		"manage_connectivity":   boolean,
		"manage_gateway_proxy":  boolean,
		"manage_gateway_policy": boolean,
		"tos_accepted":          boolean,
		"client_channel":        map[string]any{"type": "string", "enum": []string{"stable", "beta"}},
		"warp_memory_limit_mb":  map[string]any{"type": "integer", "minimum": 0, "maximum": 8192},
	})
	networkWriteProps := map[string]any{
		"id":            id,
		"name":          map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		"account_id":    map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"organization":  map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		"api_token":     map[string]any{"type": "string", "maxLength": 512},
		"mesh_cidr":     map[string]any{"type": "string", "maxLength": 64},
		"managed_scope": managedScopeSchema,
	}
	read := func(d Descriptor) Descriptor {
		d.RequiredScopes = []string{"servers:read"}
		d.MinimumAccess = mcpauth.AccessRead
		d.ReadOnly = true
		d.Idempotent = true
		d.MCPEnabled = true
		d.DataClassification = DataInternal
		if d.ResolveResourceRefs == nil {
			d.ResolveResourceRefs = noRefs
		}
		return d
	}
	adminWrite := func(d Descriptor) Descriptor {
		d.RequiredScopes = []string{"servers:write"}
		d.MinimumAccess = mcpauth.AccessOperate
		d.RiskClass = 3
		d.ApprovalPolicy = "required"
		d.RBACPermission = "interconnect.manage"
		d.AdminOnly = true
		d.Executable = true
		d.MCPEnabled = true
		d.DataClassification = DataInternal
		if d.ResolveResourceRefs == nil {
			d.ResolveResourceRefs = noRefs
		}
		return d
	}
	opWrite := func(d Descriptor) Descriptor {
		d.RequiredScopes = []string{"servers:write"}
		d.MinimumAccess = mcpauth.AccessOperate
		d.RiskClass = 2
		d.ApprovalPolicy = "required"
		d.RBACPermission = "servers.update"
		d.Executable = true
		d.MCPEnabled = true
		d.DataClassification = DataInternal
		if d.ResolveResourceRefs == nil {
			d.ResolveResourceRefs = noRefs
		}
		return d
	}
	return []Descriptor{
		read(Descriptor{
			Name:        "interconnect.networks.list",
			Description: "列出已配置的互联网络（Cloudflare Mesh 配置与初始化状态，不返回 API Token 原文）及云端待清理节点",
			InputSchema: schemaObject(map[string]any{}),
			OutputSchema: object,
		}),
		adminWrite(Descriptor{
			Name:        "interconnect.networks.create",
			Description: "创建 Cloudflare Mesh 互联网络配置（专用 API Token 加密存储，不复用意图不明的 DNS Token）",
			InputSchema: schemaObject(networkWriteProps, "name", "account_id", "organization", "api_token"),
			OutputSchema: object,
			SealedInput: []string{"api_token"},
		}),
		adminWrite(Descriptor{
			Name:        "interconnect.networks.update",
			Description: "更新 Cloudflare Mesh 互联网络配置（省略 api_token 时保留现有加密凭据）",
			InputSchema: schemaObject(networkWriteProps, "id"),
			OutputSchema: object,
			Idempotent:  true,
			SealedInput: []string{"api_token"},
		}),
		adminWrite(Descriptor{
			Name:        "interconnect.networks.check",
			Description: "检查 Cloudflare Mesh 账户级配置（MASQUE、Include Split Tunnel、设备可达、Gateway 策略）与冲突；apply=true 时仅应用 OBoard 托管范围的变更",
			InputSchema: schemaObject(map[string]any{"id": id, "apply": boolean}, "id"),
			OutputSchema: object,
		}),
		adminWrite(Descriptor{
			Name:        "interconnect.networks.delete",
			Description: "删除未被任何服务器成员或拓扑路径引用的互联网络配置",
			InputSchema: schemaObject(map[string]any{"id": id}, "id"),
			OutputSchema: schemaObject(map[string]any{"id": id}, "id"),
			Destructive: true,
			Idempotent:  true,
		}),
		read(Descriptor{
			Name:              "servers.mesh.list",
			Description:       "列出当前可见服务器的 CF Mesh 激活状态、在线状态、Mesh 地址、引用连接数及最近操作",
			InputSchema:       schemaObject(map[string]any{}),
			OutputSchema:      object,
			ResourceTypes:     []string{"server"},
			ResourceEvaluator: "server_ids",
		}),
		read(Descriptor{
			Name:                "servers.mesh.get",
			Description:         "查看单台服务器的 CF Mesh 激活/在线状态、引用连接明细与操作记录",
			InputSchema:         schemaObject(map[string]any{"server_id": id}, "server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		adminWrite(Descriptor{
			Name:                "servers.mesh.activate",
			Description:         "主动激活单台服务器的 CF Mesh（建立持久化激活工作流，不改变现有拓扑路径）",
			InputSchema:         schemaObject(map[string]any{"server_id": id, "network_id": id}, "server_id", "network_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		adminWrite(Descriptor{
			Name:                "servers.mesh.batch_activate",
			Description:         "批量激活多台服务器的 CF Mesh，每台服务器独立记录结果，部分失败不影响已成功服务器；支持 retry_failed_only 仅重试失败节点",
			InputSchema:         schemaObject(map[string]any{"network_id": id, "server_ids": map[string]any{"type": "array", "items": id, "minItems": 1, "maxItems": 100}, "retry_failed_only": boolean}, "network_id", "server_ids"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefsFromIDs,
		}),
		adminWrite(Descriptor{
			Name:                "servers.mesh.retry",
			Description:         "重试单台服务器的 CF Mesh 激活（自动复用已创建的独立 CF 节点，避免重复创建）",
			InputSchema:         schemaObject(map[string]any{"server_id": id}, "server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		opWrite(Descriptor{
			Name:                "servers.mesh.check",
			Description:         "立即检查单台服务器的 CF Mesh 本机身份、连接状态、限定路由与 DNS",
			InputSchema:         schemaObject(map[string]any{"server_id": id}, "server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		adminWrite(Descriptor{
			Name:                "servers.mesh.deactivate",
			Description:         "停用单台服务器的 CF Mesh（断开本机客户端并保留节点身份）；存在引用连接时需先解除或显式停用受影响路径，不自动改回公网直连",
			InputSchema:         schemaObject(map[string]any{"server_id": id, "force_disable_paths": boolean}, "server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		adminWrite(Descriptor{
			Name:                "servers.mesh.remove",
			Description:         "移除单台服务器的 CF Mesh 本机注册并撤销对应云端节点；存在引用连接时先阻断",
			InputSchema:         schemaObject(map[string]any{"server_id": id, "force_disable_paths": boolean}, "server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			Destructive:         true,
			ResolveResourceRefs: serverRefFromServerID,
		}),
		adminWrite(Descriptor{
			Name:        "servers.mesh.upgrade_client",
			Description: "切换单台服务器 Cloudflare Mesh 客户端通道（stable/beta）并升级或回退客户端版本，可选同步配置 warp-svc systemd 内存上限保护",
			InputSchema: schemaObject(map[string]any{
				"server_id":            id,
				"channel":              map[string]any{"type": "string", "enum": []string{"stable", "beta"}},
				"warp_memory_limit_mb": map[string]any{"type": "integer", "minimum": 0, "maximum": 8192},
				"restart_service":      boolean,
			}, "server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		adminWrite(Descriptor{
			Name:        "servers.mesh.batch_upgrade_client",
			Description: "批量切换多台服务器 Cloudflare Mesh 客户端通道（stable/beta）并升级客户端版本，每台服务器独立记录结果，可选同步配置 warp-svc 内存上限保护",
			InputSchema: schemaObject(map[string]any{
				"server_ids":           map[string]any{"type": "array", "items": id, "minItems": 1, "maxItems": 100},
				"channel":              map[string]any{"type": "string", "enum": []string{"stable", "beta"}},
				"warp_memory_limit_mb": map[string]any{"type": "integer", "minimum": 0, "maximum": 8192},
				"restart_service":      boolean,
			}, "server_ids"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefsFromIDs,
		}),
		adminWrite(Descriptor{
			Name:        "servers.mesh.configure_memory_guard",
			Description: "配置或关闭单台服务器 warp-svc 的 systemd 内存上限保护（MemoryHigh/MemoryMax/MemorySwapMax + 自动重启），不改动软件源",
			InputSchema: schemaObject(map[string]any{
				"server_id":            id,
				"warp_memory_limit_mb": map[string]any{"type": "integer", "minimum": 0, "maximum": 8192},
				"restart_service":      boolean,
			}, "server_id", "warp_memory_limit_mb"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: serverRefFromServerID,
		}),
		read(Descriptor{
			Name:              "interconnect.operations.list",
			Description:       "列出 CF Mesh 激活/停用/移除/链路探测持久化操作记录",
			InputSchema:       schemaObject(map[string]any{"server_id": id, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 200}}),
			OutputSchema:      object,
			ResourceTypes:     []string{"server"},
			ResourceEvaluator: "server_ids",
		}),
		adminWrite(Descriptor{
			Name:        "interconnect.cleanups.retry",
			Description: "重试一条云端待清理 CF Mesh 节点的撤销操作",
			InputSchema: schemaObject(map[string]any{"id": id}, "id"),
			OutputSchema: object,
		}),
		opWrite(Descriptor{
			Name:                "interconnect.links.probe",
			Description:         "从源服务器向目标服务器 Mesh 地址发起真实链式协议连接验证",
			InputSchema:         schemaObject(map[string]any{"source_server_id": id, "target_server_id": id, "step_id": id}, "source_server_id", "target_server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: interconnectServerPairRefs,
		}),
		opWrite(Descriptor{
			Name:                "interconnect.links.latency_test",
			Description:         "测试两台已激活并在线的 CF Mesh 服务器之间的网络延迟（最小/平均/最大/抖动/丢包率，支持双向测试）",
			InputSchema:         schemaObject(map[string]any{"source_server_id": id, "target_server_id": id, "sample_count": map[string]any{"type": "integer", "minimum": 1, "maximum": 10}, "bidirectional": boolean}, "source_server_id", "target_server_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"server"},
			ResourceEvaluator:   "server_ids",
			ResolveResourceRefs: interconnectServerPairRefs,
		}),
		read(Descriptor{
			Name:                "proxy_paths.steps.interconnect.preflight",
			Description:         "预检代理拓扑中单个连接段是否满足通过 CF Mesh 连接的全部条件及具体阻塞原因",
			InputSchema:         schemaObject(map[string]any{"step_id": id, "network_id": id}, "step_id"),
			OutputSchema:        object,
			ResourceTypes:       []string{"proxy_path_step"},
			ResolveResourceRefs: interconnectStepRefs,
		}),
		opWrite(Descriptor{
			Name:                "proxy_paths.steps.interconnect.update",
			Description:         "勾选或取消代理拓扑中单个连接段的 CF Mesh 互联（仅作用于当前连接段，不自动激活服务器）",
			InputSchema:         schemaObject(map[string]any{"step_id": id, "enabled": boolean, "network_id": id, "verify_before_switch": boolean}, "step_id", "enabled"),
			OutputSchema:        object,
			ResourceTypes:       []string{"proxy_path_step"},
			ResolveResourceRefs: interconnectStepRefs,
		}),
	}
}
