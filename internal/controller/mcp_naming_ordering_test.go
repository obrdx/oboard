package controller

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/OboardProject/oboard/internal/model"
)

func decodeMCPToolText(t *testing.T, result *mcp.CallToolResult) map[string]any {
	t.Helper()
	if result == nil {
		t.Fatal("nil tool result")
	}
	if result.StructuredContent != nil {
		raw, err := json.Marshal(result.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal structured content: %v (%s)", err, raw)
		}
		return out
	}
	var text strings.Builder
	for _, content := range result.Content {
		if item, ok := content.(*mcp.TextContent); ok {
			text.WriteString(item.Text)
		}
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text.String()), &out); err != nil {
		t.Fatalf("unmarshal text content: %v (%s)", err, text.String())
	}
	return out
}

func TestMCPProxyPathNamingCapabilitiesResourcesAndFastPath(t *testing.T) {
	db, _, session, _, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	ctx := context.Background()
	entrySrv := &model.Server{Name: "香港入口", RegionMode: "manual", RegionCode: "HK", EntryIPMode: "custom", EntryAddress: "203.0.113.10", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, entrySrv); err != nil {
		t.Fatal(err)
	}
	exitSrv := &model.Server{Name: "日本落地", RegionMode: "manual", RegionCode: "JP", EntryIPMode: "custom", EntryAddress: "203.0.113.11", ListenIP: "0.0.0.0", PortRangeStart: 10020, PortRangeEnd: 10030, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, exitSrv); err != nil {
		t.Fatal(err)
	}
	inb := &model.Inbound{ServerID: entrySrv.ID, Name: "hk-vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, inb); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{Kind: model.ProxyPathKindChain, NameMode: model.ProxyPathNameAuto, InboundID: inb.ID, ExitRegionMode: "auto", Secret: "naming-secret", Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	step := &model.ProxyPathStep{PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &exitSrv.ID, ConfigJSON: `{}`}
	if err := db.CreateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}

	// 1. Read via proxy_paths.naming.get tool.
	getRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("proxy_paths.naming.get"),
		Arguments: map[string]any{"path_id": path.ID},
	})
	if err != nil || getRes.IsError {
		t.Fatalf("proxy_paths.naming.get failed: err=%v res=%#v", err, getRes)
	}
	getEnv := decodeMCPToolText(t, getRes)
	getData := getEnv["data"].(map[string]any)
	if getData["name_mode"] != "auto" || getData["name"] != "香港入口｜日本落地" || getData["default_separator"] != "｜" {
		t.Fatalf("unexpected naming get payload: %#v", getData)
	}
	refs := getData["available_references"].([]any)
	if len(refs) != 2 {
		t.Fatalf("expected 2 available references, got %#v", refs)
	}

	// 2. Read via oboard://proxy-paths/{id}/naming resource.
	resRead, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "oboard://proxy-paths/" + itoa(path.ID) + "/naming"})
	if err != nil || len(resRead.Contents) == 0 || !strings.Contains(resRead.Contents[0].Text, `"default_separator":"｜"`) {
		t.Fatalf("read naming resource failed: err=%v res=%#v", err, resRead)
	}

	// 3. Update via proxy_paths.naming.update with explicit separator part (default value) + literal + custom separator.
	updateRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: mcpCapabilityToolName("proxy_paths.naming.update"),
		Arguments: map[string]any{
			"capability_input": map[string]any{
				"path_id":   path.ID,
				"name_mode": "custom",
				"name_template": []any{
					map[string]any{"kind": "server", "server_id": entrySrv.ID},
					map[string]any{"kind": "separator"},
					map[string]any{"kind": "literal", "value": "IEPL"},
					map[string]any{"kind": "separator", "value": " → "},
					map[string]any{"kind": "server", "server_id": exitSrv.ID},
				},
			},
			"reason":          "set custom chain name with separators",
			"idempotency_key": "mcp-naming-explicit-sep-01",
		},
	})
	if err != nil || updateRes.IsError {
		t.Fatalf("proxy_paths.naming.update failed: err=%v res=%#v", err, updateRes)
	}
	updateEnv := decodeMCPToolText(t, updateRes)
	if updateEnv["status"] != "succeeded" {
		t.Fatalf("expected succeeded workflow, got %#v", updateEnv)
	}

	// Verify persisted template kept separators distinct from literals and resolved name matches.
	afterRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("proxy_paths.naming.get"),
		Arguments: map[string]any{"path_id": path.ID},
	})
	if err != nil || afterRes.IsError {
		t.Fatalf("proxy_paths.naming.get after update failed: %v", err)
	}
	afterData := decodeMCPToolText(t, afterRes)["data"].(map[string]any)
	if afterData["name"] != "香港入口｜IEPL → 日本落地" || afterData["name_mode"] != "custom" {
		t.Fatalf("unexpected resolved custom name: %#v", afterData)
	}
	parts := afterData["name_template"].([]any)
	if len(parts) != 5 || parts[1].(map[string]any)["kind"] != "separator" || parts[1].(map[string]any)["value"] != "｜" {
		t.Fatalf("expected 5 distinct parts with default separator, got %#v", parts)
	}

	// 4. Fast Path oboard_task + oboard_commit_task with top-level separator auto-insertion.
	prepareRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_task",
		Arguments: map[string]any{
			"goal":        "修改链路命名并添加分隔符",
			"target_refs": []string{"proxy_path:" + itoa(path.ID)},
			"params": map[string]any{
				"name_mode": "custom",
				"separator": " · ",
				"name_template": []any{
					map[string]any{"kind": "server", "server_id": entrySrv.ID},
					map[string]any{"kind": "server", "server_id": exitSrv.ID},
					map[string]any{"kind": "literal", "value": "专线"},
				},
			},
		},
	})
	if err != nil || prepareRes.IsError {
		t.Fatalf("oboard_task naming prepare failed: err=%v res=%#v", err, prepareRes)
	}
	prepareEnv := decodeMCPToolText(t, prepareRes)
	if prepareEnv["status"] != "ready" {
		t.Fatalf("expected ready from oboard_task, got %#v", prepareEnv)
	}
	prepData := prepareEnv["data"].(map[string]any)
	if prepData["intent"] != "proxy_path.naming.manage" {
		t.Fatalf("unexpected intent: %#v", prepData)
	}
	summary := prepData["summary"].(map[string]any)
	if summary["resolved_name"] != "香港入口 · 日本落地 · 专线" {
		t.Fatalf("unexpected summary preview: %#v", summary)
	}
	commitRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_commit_task",
		Arguments: map[string]any{
			"prepared_id":     prepData["prepared_id"],
			"idempotency_key": "mcp-naming-fastpath-commit-01",
		},
	})
	if err != nil || commitRes.IsError {
		t.Fatalf("oboard_commit_task naming failed: err=%v res=%#v", err, commitRes)
	}
	commitEnv := decodeMCPToolText(t, commitRes)
	if commitEnv["status"] != "succeeded" {
		t.Fatalf("expected succeeded commit, got %#v", commitEnv)
	}

	// Verify topology.read also carries name_mode and name_template.
	topoRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("topology.read"),
		Arguments: map[string]any{},
	})
	if err != nil || topoRes.IsError {
		t.Fatalf("topology.read failed: %v", err)
	}
	topoData := decodeMCPToolText(t, topoRes)["data"].(map[string]any)
	topoPaths := topoData["proxy_paths"].([]any)
	if len(topoPaths) != 1 || topoPaths[0].(map[string]any)["name"] != "香港入口 · 日本落地 · 专线" || topoPaths[0].(map[string]any)["name_mode"] != "custom" {
		t.Fatalf("topology.read missing updated naming: %#v", topoPaths)
	}

	// 5. Switch back to auto naming via Fast Path.
	autoPrep, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_task",
		Arguments: map[string]any{
			"goal":        "恢复链路自动命名",
			"target_refs": []string{"proxy_path:" + itoa(path.ID)},
		},
	})
	if err != nil || autoPrep.IsError {
		t.Fatalf("auto naming prepare failed: %v", err)
	}
	autoPrepEnv := decodeMCPToolText(t, autoPrep)
	if autoPrepEnv["status"] != "ready" {
		t.Fatalf("expected ready for auto naming, got %#v", autoPrepEnv)
	}
	autoCommit, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_commit_task",
		Arguments: map[string]any{
			"prepared_id":     autoPrepEnv["data"].(map[string]any)["prepared_id"],
			"idempotency_key": "mcp-naming-auto-commit-01",
		},
	})
	if err != nil || autoCommit.IsError || decodeMCPToolText(t, autoCommit)["status"] != "succeeded" {
		t.Fatalf("auto naming commit failed: err=%v res=%#v", err, autoCommit)
	}
	finalRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("proxy_paths.naming.get"),
		Arguments: map[string]any{"path_id": path.ID},
	})
	if err != nil || finalRes.IsError {
		t.Fatalf("final naming get failed: %v", err)
	}
	finalData := decodeMCPToolText(t, finalRes)["data"].(map[string]any)
	if finalData["name_mode"] != "auto" || finalData["name"] != "香港入口｜日本落地" {
		t.Fatalf("expected restored auto name, got %#v", finalData)
	}

	// 6. Fast Path read query + imported external_outbound reference in template.
	readQuery, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_task",
		Arguments: map[string]any{
			"goal":        "查看链路命名",
			"target_refs": []string{"proxy_path:" + itoa(path.ID)},
		},
	})
	if err != nil || readQuery.IsError || decodeMCPToolText(t, readQuery)["status"] != "succeeded" {
		t.Fatalf("fast path naming read failed: err=%v res=%#v", err, readQuery)
	}
	ext := &model.ExternalOutbound{Name: "NTT落地", Protocol: model.ProtocolHTTP, Scope: model.ExternalOutboundScopeGlobal, TargetAddress: "198.51.100.1", TargetPort: 8080, ConfigJSON: `{}`, RegionMode: "manual", RegionCode: "JP", Enabled: true}
	if err := db.CreateExternalOutbound(ctx, ext); err != nil {
		t.Fatal(err)
	}
	extPath := &model.ProxyPath{Kind: model.ProxyPathKindChain, NameMode: model.ProxyPathNameAuto, InboundID: inb.ID, ExitRegionMode: "auto", Secret: "ext-secret", Enabled: true}
	if err := db.CreateProxyPath(ctx, extPath); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: extPath.ID, Position: 1, NodeType: model.ProxyPathStepImported, TransportMode: model.ProxyPathTransportSingBox, ExternalOutboundID: &ext.ID, ConfigJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	extPrep, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_task",
		Arguments: map[string]any{
			"goal":        "修改链路命名",
			"target_refs": []string{"proxy_path:" + itoa(extPath.ID)},
			"params": map[string]any{
				"name_mode": "custom",
				"separator": "｜",
				"name_template": []any{
					map[string]any{"kind": "server", "server_id": entrySrv.ID},
					map[string]any{"kind": "external_outbound", "external_outbound_id": ext.ID},
				},
			},
		},
	})
	if err != nil || extPrep.IsError || decodeMCPToolText(t, extPrep)["status"] != "ready" {
		t.Fatalf("ext naming prepare failed: err=%v res=%#v", err, extPrep)
	}
	extCommit, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_commit_task",
		Arguments: map[string]any{
			"prepared_id":     decodeMCPToolText(t, extPrep)["data"].(map[string]any)["prepared_id"],
			"idempotency_key": "mcp-naming-ext-fastpath-01",
		},
	})
	if err != nil || extCommit.IsError || decodeMCPToolText(t, extCommit)["status"] != "succeeded" {
		t.Fatalf("ext naming commit failed: err=%v res=%#v", err, extCommit)
	}
}

func TestMCPSubscriptionPlanOrderingCapabilitiesResourcesAndFastPath(t *testing.T) {
	db, _, session, _, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	ctx := context.Background()
	jpSrv := &model.Server{Name: "东京", RegionMode: "manual", RegionCode: "JP", EntryIPMode: "custom", EntryAddress: "203.0.113.20", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline}
	sgSrv := &model.Server{Name: "新加坡", RegionMode: "manual", RegionCode: "SG", EntryIPMode: "custom", EntryAddress: "203.0.113.21", ListenIP: "0.0.0.0", PortRangeStart: 10020, PortRangeEnd: 10030, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, jpSrv); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, sgSrv); err != nil {
		t.Fatal(err)
	}
	inbJP := &model.Inbound{ServerID: jpSrv.ID, Name: "jp-vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	inbSG := &model.Inbound{ServerID: sgSrv.ID, Name: "sg-vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 8443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, inbJP); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateInbound(ctx, inbSG); err != nil {
		t.Fatal(err)
	}
	pathJP := &model.ProxyPath{Kind: model.ProxyPathKindDirect, NameMode: model.ProxyPathNameAuto, InboundID: inbJP.ID, ExitRegionMode: "auto", Secret: "jp-sec", Enabled: true}
	pathSG := &model.ProxyPath{Kind: model.ProxyPathKindChain, NameMode: model.ProxyPathNameAuto, InboundID: inbJP.ID, ExitRegionMode: "auto", Secret: "sg-sec", Enabled: true}
	if err := db.CreateProxyPath(ctx, pathJP); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPath(ctx, pathSG); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: pathSG.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &sgSrv.ID, ConfigJSON: `{}`}); err != nil {
		t.Fatal(err)
	}

	planA := &model.SubscriptionPlan{Name: "标准套餐", Enabled: true, TrafficResetMode: "monthly", TrafficResetDay: 1}
	planANodes := []model.SubscriptionPlanNode{
		{NodeType: model.AssignableNodeProxyPath, NodeID: pathJP.ID, DisplayGroup: "default", Enabled: true},
		{NodeType: model.AssignableNodeProxyPath, NodeID: pathSG.ID, DisplayGroup: "default", Enabled: true},
	}
	if err := db.CreateSubscriptionPlan(ctx, planA, planANodes); err != nil {
		t.Fatal(err)
	}
	planB := &model.SubscriptionPlan{Name: "高级套餐", Enabled: true, TrafficResetMode: "monthly", TrafficResetDay: 1}
	planBNodes := []model.SubscriptionPlanNode{
		{NodeType: model.AssignableNodeProxyPath, NodeID: pathJP.ID, DisplayGroup: "default", Enabled: true},
		{NodeType: model.AssignableNodeProxyPath, NodeID: pathSG.ID, DisplayGroup: "default", Enabled: true},
		{NodeType: model.AssignableNodeInbound, NodeID: inbSG.ID, DisplayGroup: "default", Enabled: true},
	}
	if err := db.CreateSubscriptionPlan(ctx, planB, planBNodes); err != nil {
		t.Fatal(err)
	}

	jpKey := "proxy_path:" + itoa(pathJP.ID)
	sgKey := "proxy_path:" + itoa(pathSG.ID)

	// 1. Read ordering via capability tool + resource URI.
	getRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("subscription_plans.ordering.get"),
		Arguments: map[string]any{"plan_id": planA.ID},
	})
	if err != nil || getRes.IsError {
		t.Fatalf("ordering.get failed: err=%v res=%#v", err, getRes)
	}
	getData := decodeMCPToolText(t, getRes)["data"].(map[string]any)
	nodes := getData["nodes"].([]any)
	if len(nodes) != 2 || nodes[0].(map[string]any)["key"] != jpKey {
		t.Fatalf("expected JP first by default alphabetical exit_region, got %#v", nodes)
	}
	resRead, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "oboard://subscription-plans/" + itoa(planA.ID) + "/ordering"})
	if err != nil || len(resRead.Contents) == 0 || !strings.Contains(resRead.Contents[0].Text, jpKey) {
		t.Fatalf("read plan ordering resource failed: err=%v res=%#v", err, resRead)
	}

	// 2. Preview ordering (SG before JP) without mutating stored state.
	previewRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: mcpCapabilityToolName("subscription_plans.ordering.preview"),
		Arguments: map[string]any{
			"plan_id": planA.ID,
			"policy": map[string]any{
				"mode":              "exit_region",
				"exit_region_order": []string{"SG", "JP"},
				"group_by_landing":  true,
			},
		},
	})
	if err != nil || previewRes.IsError {
		t.Fatalf("ordering.preview failed: err=%v res=%#v", err, previewRes)
	}
	previewNodes := decodeMCPToolText(t, previewRes)["data"].(map[string]any)["nodes"].([]any)
	if previewNodes[0].(map[string]any)["key"] != sgKey {
		t.Fatalf("expected SG first in preview, got %#v", previewNodes)
	}

	// 3. Update ordering to manual (SG first, JP second) via capability write tool.
	updateRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: mcpCapabilityToolName("subscription_plans.ordering.update"),
		Arguments: map[string]any{
			"capability_input": map[string]any{
				"plan_id": planA.ID,
				"policy": map[string]any{
					"mode":               "manual",
					"manual_seed":        "exit_region",
					"exit_region_order":  []string{"SG", "JP"},
					"new_node_placement": "by_template",
				},
				"manual_node_order": []string{sgKey, jpKey},
				"change_summary":    "置顶新加坡节点",
			},
			"reason":          "manual reorder plan A",
			"idempotency_key": "mcp-ordering-manual-update-01",
		},
	})
	if err != nil || updateRes.IsError {
		t.Fatalf("ordering.update failed: err=%v res=%#v", err, updateRes)
	}
	updateEnv := decodeMCPToolText(t, updateRes)
	if updateEnv["status"] != "succeeded" {
		t.Fatalf("expected succeeded ordering update, got %#v", updateEnv)
	}

	// Confirm persisted order is SG -> JP.
	afterGet, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("subscription_plans.ordering.get"),
		Arguments: map[string]any{"plan_id": planA.ID},
	})
	if err != nil || afterGet.IsError {
		t.Fatalf("ordering.get after update failed: %v", err)
	}
	afterNodes := decodeMCPToolText(t, afterGet)["data"].(map[string]any)["nodes"].([]any)
	if afterNodes[0].(map[string]any)["key"] != sgKey || afterNodes[1].(map[string]any)["key"] != jpKey {
		t.Fatalf("expected SG then JP after update, got %#v", afterNodes)
	}

	// 4. Copy effective order from planA to planB via subscription_plans.ordering.copy.
	copyRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: mcpCapabilityToolName("subscription_plans.ordering.copy"),
		Arguments: map[string]any{
			"capability_input": map[string]any{
				"plan_id":        planB.ID,
				"source_plan_id": planA.ID,
				"mode":           "copy_effective_order",
			},
			"reason":          "copy ordering from plan A to plan B",
			"idempotency_key": "mcp-ordering-copy-01",
		},
	})
	if err != nil || copyRes.IsError || decodeMCPToolText(t, copyRes)["status"] != "succeeded" {
		t.Fatalf("ordering.copy failed: err=%v res=%#v", err, copyRes)
	}
	planBGet, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("subscription_plans.ordering.get"),
		Arguments: map[string]any{"plan_id": planB.ID},
	})
	if err != nil || planBGet.IsError {
		t.Fatalf("planB ordering.get failed: %v", err)
	}
	planBData := decodeMCPToolText(t, planBGet)["data"].(map[string]any)
	if planBData["nodes"].([]any)[0].(map[string]any)["key"] != sgKey || planBData["order_source_mode"] != "copy_effective_order" {
		t.Fatalf("unexpected planB copied ordering: %#v", planBData)
	}

	// 5. Fast Path oboard_task + oboard_commit_task for subscription_plan.ordering.manage.
	fastPrep, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_task",
		Arguments: map[string]any{
			"goal":        "调整套餐节点排序，按出口地区 JP 在前 SG 在后",
			"target_refs": []string{"subscription_plan:" + itoa(planA.ID)},
			"params": map[string]any{
				"mode":              "exit_region",
				"exit_region_order": []string{"JP", "SG"},
				"group_by_landing":  true,
			},
		},
	})
	if err != nil || fastPrep.IsError {
		t.Fatalf("oboard_task ordering prepare failed: err=%v res=%#v", err, fastPrep)
	}
	fastPrepEnv := decodeMCPToolText(t, fastPrep)
	if fastPrepEnv["status"] != "ready" || fastPrepEnv["data"].(map[string]any)["intent"] != "subscription_plan.ordering.manage" {
		t.Fatalf("unexpected ordering fast path prepare: %#v", fastPrepEnv)
	}
	fastCommit, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "oboard_commit_task",
		Arguments: map[string]any{
			"prepared_id":     fastPrepEnv["data"].(map[string]any)["prepared_id"],
			"idempotency_key": "mcp-ordering-fastpath-01",
		},
	})
	if err != nil || fastCommit.IsError || decodeMCPToolText(t, fastCommit)["status"] != "succeeded" {
		t.Fatalf("oboard_commit_task ordering failed: err=%v res=%#v", err, fastCommit)
	}
	finalA, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      mcpCapabilityToolName("subscription_plans.ordering.get"),
		Arguments: map[string]any{"plan_id": planA.ID},
	})
	if err != nil || finalA.IsError {
		t.Fatalf("final ordering.get failed: %v", err)
	}
	finalAData := decodeMCPToolText(t, finalA)["data"].(map[string]any)
	if finalAData["policy"].(map[string]any)["mode"] != "exit_region" || finalAData["nodes"].([]any)[0].(map[string]any)["key"] != jpKey {
		t.Fatalf("expected exit_region with JP first, got %#v", finalAData)
	}
}
