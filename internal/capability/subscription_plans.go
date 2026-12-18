package capability

import (
	"context"
	"errors"
	"strconv"

	"github.com/OboardProject/oboard/internal/mcpauth"
)

func subscriptionPlanRefFromID(ctx context.Context, input any) ([]mcpauth.ResourceRef, error) {
	return refsFromSingleID(ctx, input, "id", "subscription_plan")
}

func subscriptionPlanRefFromPlanID(ctx context.Context, input any) ([]mcpauth.ResourceRef, error) {
	return refsFromSingleID(ctx, input, "plan_id", "subscription_plan")
}

func subscriptionPlanDeleteRefs(ctx context.Context, input any) ([]mcpauth.ResourceRef, error) {
	return refsFromSingleID(ctx, input, "plan_id", "subscription_plan")
}

func subscriptionPlanCopyOrderingRefs(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
	object, err := canonicalMap(input)
	if err != nil {
		return nil, err
	}
	planID, ok := int64Value(object["plan_id"])
	if !ok || planID <= 0 {
		return nil, errors.New("plan_id must be a positive integer ID")
	}
	sourcePlanID, ok := int64Value(object["source_plan_id"])
	if !ok || sourcePlanID <= 0 {
		return nil, errors.New("source_plan_id must be a positive integer ID")
	}
	return []mcpauth.ResourceRef{
		{Type: "subscription_plan", ID: strconv.FormatInt(planID, 10)},
		{Type: "subscription_plan", ID: strconv.FormatInt(sourcePlanID, 10)},
	}, nil
}

func subscriptionNodeOrderPolicySchema() map[string]any {
	regionCode := map[string]any{"type": "string", "minLength": 2, "maxLength": 2}
	entryKey := map[string]any{"type": "string", "minLength": 3, "maxLength": 64}
	return closedObject(map[string]any{
		"version":                 map[string]any{"type": "integer", "minimum": 1, "maximum": 2},
		"mode":                    map[string]any{"type": "string", "enum": []string{"exit_region", "entry", "manual", "legacy_group_name"}, "description": "排序模式：exit_region（按出口地区）、entry（按入口）、manual（手动顺序）、legacy_group_name（兼容分组名称）"},
		"manual_seed":             map[string]any{"type": "string", "enum": []string{"exit_region", "entry"}, "description": "手动模式下生成初始顺序或排列未排节点的基础规则"},
		"exit_region_order":       map[string]any{"type": "array", "maxItems": 128, "items": regionCode, "description": "出口地区优先级顺序（两位 ISO 国家/地区代码，如 [\"HK\",\"JP\",\"SG\"]）"},
		"entry_region_order_mode": map[string]any{"type": "string", "enum": []string{"inherit_exit", "custom"}, "description": "入口地区顺序模式：inherit_exit 跟随出口地区顺序，custom 使用 entry_region_order"},
		"entry_region_order":      map[string]any{"type": "array", "maxItems": 128, "items": regionCode, "description": "自定义入口地区优先级顺序（entry_region_order_mode=custom 时生效）"},
		"entry_order":             map[string]any{"type": "array", "maxItems": 256, "items": entryKey, "description": "同入口地区内的入口组顺序，元素为 inbound:<id>"},
		"new_node_placement":      map[string]any{"type": "string", "enum": []string{"by_template", "append", "pending"}, "description": "手动模式下新增节点的处理方式"},
		"unmatched_placement":     map[string]any{"type": "string", "enum": []string{"append", "pending"}, "description": "无法匹配当前规则的新增节点放置方式"},
		"group_by_landing":        map[string]any{"type": "boolean", "description": "按出口地区排序时，是否把同一落地服务器或导入节点的多条路径相邻分组"},
	}, "mode")
}

func subscriptionPlanOrderingNodeSchema(positiveID, stringValue, boolValue map[string]any, nullableString, nullableInteger func() map[string]any) map[string]any {
	return closedObject(map[string]any{
		"key":                       stringValue,
		"node_type":                 stringValue,
		"node_id":                   positiveID,
		"name":                      stringValue,
		"source_name":               stringValue,
		"global_name":               stringValue,
		"plan_name_override":        nullableString(),
		"has_plan_name_override":    boolValue,
		"group":                     stringValue,
		"entry_key":                 stringValue,
		"entry_name":                stringValue,
		"entry_protocol":            stringValue,
		"entry_port":                map[string]any{"type": "integer"},
		"entry_server_id":           map[string]any{"type": "integer"},
		"entry_region":              stringValue,
		"exit_server_id":            map[string]any{"type": "integer"},
		"exit_external_outbound_id": map[string]any{"type": "integer"},
		"exit_name":                 stringValue,
		"exit_region":               stringValue,
		"manual_position":           nullableInteger(),
		"effective_position":        map[string]any{"type": "integer"},
		"renderable":                boolValue,
		"warning":                   stringValue,
	})
}

func subscriptionPlanOrderingDescriptors(positiveID, stringValue, boolValue map[string]any, nullableString, nullableInteger func() map[string]any) []Descriptor {
	policySchema := subscriptionNodeOrderPolicySchema()
	nodeViewSchema := subscriptionPlanOrderingNodeSchema(positiveID, stringValue, boolValue, nullableString, nullableInteger)
	manualOrderSchema := map[string]any{
		"type":        "array",
		"maxItems":    512,
		"items":       map[string]any{"type": "string", "minLength": 3, "maxLength": 64},
		"description": "手动顺序节点 key 列表（仅 mode=manual 时生效），元素格式为 proxy_path:<id>、inbound:<id> 或 external_outbound:<id>",
	}
	return []Descriptor{
		{
			Name:        "subscription_plans.ordering.get",
			Description: "读取订阅套餐的节点排序策略、当前生效节点顺序、节点 key 与待排数量",
			InputSchema: schemaObject(map[string]any{
				"plan_id":     positiveID,
				"revision_id": map[string]any{"type": "integer", "minimum": 1, "description": "可选；省略时读取最新保存版本"},
			}, "plan_id"),
			OutputSchema: schemaObject(map[string]any{
				"plan_id":                  positiveID,
				"lock_version":             positiveID,
				"base_revision_id":         positiveID,
				"revision_id":              positiveID,
				"version_no":               map[string]any{"type": "integer"},
				"version_created_at":       stringValue,
				"read_only":                boolValue,
				"is_current":               boolValue,
				"is_latest":                boolValue,
				"pending_revision_id":      map[string]any{"type": "integer", "minimum": 0},
				"policy":                   policySchema,
				"nodes":                    arrayOf(nodeViewSchema),
				"unplaced_count":           map[string]any{"type": "integer", "minimum": 0},
				"warnings":                 stringArray(0, 512),
				"order_source_plan_id":     nullableInteger(),
				"order_source_revision_id": nullableInteger(),
				"order_source_mode":        stringValue,
			}, "plan_id", "lock_version", "base_revision_id", "revision_id", "policy", "nodes"),
			RequiredScopes:      []string{"subscription_plans:read"},
			ResourceTypes:       []string{"subscription_plan"},
			ResourceEvaluator:   "subscription_plan_ids",
			ReadOnly:            true,
			Idempotent:          true,
			DataClassification:  DataInternal,
			MCPEnabled:          true,
			MinimumAccess:       mcpauth.AccessRead,
			RBACPermission:      "admin.settings",
			ResolveResourceRefs: subscriptionPlanRefFromPlanID,
		},
		{
			Name:        "subscription_plans.ordering.preview",
			Description: "按指定排序策略或手动顺序预览订阅套餐的最终节点排列，不保存版本也不触发部署",
			InputSchema: schemaObject(map[string]any{
				"plan_id":           positiveID,
				"base_revision_id":  positiveID,
				"policy":            policySchema,
				"manual_node_order": manualOrderSchema,
			}, "plan_id", "policy"),
			OutputSchema: schemaObject(map[string]any{
				"plan_id":            positiveID,
				"base_revision_id":   positiveID,
				"version_no":         map[string]any{"type": "integer"},
				"version_created_at": stringValue,
				"policy":             policySchema,
				"nodes":              arrayOf(nodeViewSchema),
				"unplaced_count":     map[string]any{"type": "integer", "minimum": 0},
				"warnings":           stringArray(0, 512),
			}, "plan_id", "base_revision_id", "policy", "nodes"),
			RequiredScopes:      []string{"subscription_plans:read"},
			ResourceTypes:       []string{"subscription_plan"},
			ResourceEvaluator:   "subscription_plan_ids",
			ReadOnly:            true,
			Idempotent:          true,
			DataClassification:  DataInternal,
			MCPEnabled:          true,
			MinimumAccess:       mcpauth.AccessRead,
			RBACPermission:      "admin.settings",
			ResolveResourceRefs: subscriptionPlanRefFromPlanID,
		},
		{
			Name:        "subscription_plans.ordering.update",
			Description: "保存订阅套餐的节点排序策略与手动顺序（支持按出口地区、按入口、按落地节点分组与手动拖拽顺序）；纯展示变更，立即生效且不触发 Agent 部署",
			InputSchema: schemaObject(map[string]any{
				"plan_id":               positiveID,
				"policy":                policySchema,
				"manual_node_order":     manualOrderSchema,
				"base_revision_id":      positiveID,
				"expected_lock_version": positiveID,
				"change_summary":        map[string]any{"type": "string", "maxLength": 500},
			}, "plan_id", "policy"),
			OutputSchema: schemaObject(map[string]any{
				"plan_id":               positiveID,
				"no_change":             boolValue,
				"revision_id":           positiveID,
				"version_no":            map[string]any{"type": "integer"},
				"effective_immediately": boolValue,
				"current_revision_id":   positiveID,
				"latest_revision_id":    positiveID,
				"lock_version":          positiveID,
				"policy":                policySchema,
				"node_count":            map[string]any{"type": "integer", "minimum": 0},
				"unplaced_count":        map[string]any{"type": "integer", "minimum": 0},
			}, "plan_id", "effective_immediately", "lock_version"),
			RequiredScopes:      []string{"subscription_plans:write"},
			ResourceTypes:       []string{"subscription_plan"},
			ResourceEvaluator:   "subscription_plan_ids",
			RiskClass:           2,
			ApprovalPolicy:      "required",
			Idempotent:          true,
			DataClassification:  DataInternal,
			MCPEnabled:          true,
			Executable:          true,
			MinimumAccess:       mcpauth.AccessOperate,
			RBACPermission:      "admin.settings",
			ResolveResourceRefs: subscriptionPlanRefFromPlanID,
		},
		{
			Name:        "subscription_plans.ordering.copy",
			Description: "从另一个订阅套餐复制节点排序规则或生效顺序快照到目标套餐；立即生效且不触发 Agent 部署",
			InputSchema: schemaObject(map[string]any{
				"plan_id":               positiveID,
				"source_plan_id":        positiveID,
				"mode":                  map[string]any{"type": "string", "enum": []string{"copy_rules_preserve_manual", "copy_rules_rebuild", "copy_effective_order"}},
				"source_revision_id":    positiveID,
				"base_revision_id":      positiveID,
				"expected_lock_version": positiveID,
				"change_summary":        map[string]any{"type": "string", "maxLength": 500},
			}, "plan_id", "source_plan_id", "mode"),
			OutputSchema: schemaObject(map[string]any{
				"plan_id":               positiveID,
				"source_plan_id":        positiveID,
				"source_revision_id":    positiveID,
				"mode":                  stringValue,
				"no_change":             boolValue,
				"revision_id":           positiveID,
				"version_no":            map[string]any{"type": "integer"},
				"effective_immediately": boolValue,
				"latest_revision_id":    positiveID,
				"lock_version":          positiveID,
				"warnings":              stringArray(0, 512),
			}, "plan_id", "source_plan_id", "mode", "effective_immediately", "lock_version"),
			RequiredScopes:      []string{"subscription_plans:write"},
			ResourceTypes:       []string{"subscription_plan"},
			ResourceEvaluator:   "subscription_plan_ids",
			RiskClass:           2,
			ApprovalPolicy:      "required",
			Idempotent:          true,
			DataClassification:  DataInternal,
			MCPEnabled:          true,
			Executable:          true,
			MinimumAccess:       mcpauth.AccessOperate,
			RBACPermission:      "admin.settings",
			ResolveResourceRefs: subscriptionPlanCopyOrderingRefs,
		},
	}
}

func subscriptionPlanNodesUpdateRefs(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
	object, err := canonicalMap(input)
	if err != nil {
		return nil, err
	}
	planID, ok := int64Value(object["plan_id"])
	if !ok || planID <= 0 {
		return nil, errors.New("plan_id must be a positive integer ID")
	}
	refs := []mcpauth.ResourceRef{{Type: "subscription_plan", ID: strconv.FormatInt(planID, 10)}}
	nodes, ok := object["nodes"].([]any)
	if !ok {
		return nil, errors.New("nodes must be an array")
	}
	for _, raw := range nodes {
		node, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("each node must be an object")
		}
		nodeType, _ := node["node_type"].(string)
		nodeID, valid := int64Value(node["node_id"])
		if !valid || nodeID <= 0 {
			return nil, errors.New("each node requires a positive node_id")
		}
		switch nodeType {
		case "inbound", "proxy_path", "external_outbound":
			refs = append(refs, mcpauth.ResourceRef{Type: nodeType, ID: strconv.FormatInt(nodeID, 10)})
		default:
			return nil, errors.New("invalid node_type")
		}
	}
	return refs, nil
}
