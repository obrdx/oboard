package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

func TestForwardClusterRESTEvaluatorAndMCP(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	ctx := context.Background()

	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	entry := &model.Server{Name: "Entry-A", AgentID: "agent-a", AgentTokenHash: security.HashSecret("tok-a"), PublicIPv4: "203.0.113.1", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10100, Status: model.ServerOnline}
	ix1 := &model.Server{Name: "IX-1", AgentID: "agent-ix1", AgentTokenHash: security.HashSecret("tok-ix1"), PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", TrafficLimitBytes: 1000, TrafficResetMode: "monthly", TrafficResetDay: 1, Status: model.ServerOnline}
	ix2 := &model.Server{Name: "IX-2", AgentID: "agent-ix2", AgentTokenHash: security.HashSecret("tok-ix2"), PublicIPv4: "203.0.113.20", ListenIP: "0.0.0.0", TrafficLimitBytes: 2000, TrafficResetMode: "monthly", TrafficResetDay: 1, Status: model.ServerOnline}
	for _, s := range []*model.Server{entry, ix1, ix2} {
		if err := db.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	// Create a failover forward cluster via REST: A -> IX1 / IX2.
	created := request(t, h, http.MethodPost, "/api/v1/ui/port-forwards", token, map[string]any{
		"name":             "A-IX1/2-B",
		"source_server_id": entry.ID,
		"listen_ip":        "0.0.0.0",
		"listen_port":      10001,
		"protocol":         "tcp_udp",
		"probe_mode":       "never",
		"cluster_mode":     "failover",
		"cluster_config": map[string]any{
			"mode":                    "failover",
			"auto_recover":            true,
			"exhausted_policy":        "fallback",
			"quota_threshold_percent": 100,
			"targets": []map[string]any{
				{"id": "ix1", "name": "IX1主线", "target_server_id": ix1.ID, "target_port": 20001, "weight": 1, "priority": 10, "enabled": true},
				{"id": "ix2", "name": "IX2备线", "target_server_id": ix2.ID, "target_port": 20002, "weight": 1, "priority": 20, "enabled": true},
			},
		},
	}, http.StatusCreated)["port_forward"].(map[string]any)
	forwardID := int64(created["id"].(float64))
	status := created["cluster_status"].(map[string]any)
	activeIDs := status["active_target_ids"].([]any)
	if len(activeIDs) != 1 || activeIDs[0] != "ix1" {
		t.Fatalf("initial active_target_ids = %#v, want [ix1]", activeIDs)
	}

	// Simulate IX-1 server traffic reaching its 1000-byte limit. Telemetry write
	// itself must NOT advance configuration_revision.
	revBeforeTelemetry, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	window := model.ServerTrafficWindow{Key: "2026-12", Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := db.SetServerTrafficUsed(ctx, ix1.ID, 1000, window); err != nil {
		t.Fatal(err)
	}
	revAfterTelemetry, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revAfterTelemetry != revBeforeTelemetry {
		t.Fatalf("server telemetry write advanced configuration_revision from %d to %d", revBeforeTelemetry, revAfterTelemetry)
	}

	// Running the periodic cluster evaluator automatically switches active target to IX-2.
	changed, err := srv.evaluateForwardClustersAt(ctx, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	if err != nil || changed != 1 {
		t.Fatalf("evaluateForwardClustersAt changed=%d err=%v", changed, err)
	}
	revAfterSwitch, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revAfterSwitch <= revAfterTelemetry {
		t.Fatalf("expected failover transition to advance configuration_revision (%d -> %d)", revAfterTelemetry, revAfterSwitch)
	}

	// Verify compiled PortForwardPlan now routes A -> IX-2.
	servers, err := db.ListServers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	forwards, err := db.ListPortForwards(ctx)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := core.BuildPortForwardPlanAt(1, *entry, servers, forwards, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	if err != nil || len(plan.Rules) != 1 || plan.Rules[0].TargetAddress != "203.0.113.20" || plan.Rules[0].TargetPort != 20002 {
		t.Fatalf("unexpected failover plan: rules=%+v err=%v", plan.Rules, err)
	}

	// Second evaluator pass with unchanged traffic is a strict no-op.
	changed, err = srv.evaluateForwardClustersAt(ctx, time.Date(2026, 12, 24, 12, 1, 0, 0, time.UTC))
	if err != nil || changed != 0 {
		t.Fatalf("steady evaluator should be no-op: changed=%d err=%v", changed, err)
	}

	// Resetting IX-1 traffic recovers IX-1 on next evaluation.
	if err := db.SetServerTrafficUsed(ctx, ix1.ID, 0, window); err != nil {
		t.Fatal(err)
	}
	changed, err = srv.evaluateForwardClustersAt(ctx, time.Date(2026, 12, 24, 12, 2, 0, 0, time.UTC))
	if err != nil || changed != 1 {
		t.Fatalf("recovery evaluator changed=%d err=%v", changed, err)
	}
	pf, err := db.GetPortForward(ctx, forwardID)
	if err != nil || pf.ClusterState == nil || !slices.Equal(pf.ClusterState.ActiveTargetIDs, []string{"ix1"}) {
		t.Fatalf("expected recovery to ix1, got %+v err=%v", pf, err)
	}

	// MCP cluster control: switch_target -> set_target_state -> clear_override.
	principal := trafficAutomationPrincipal(t, srv, "admin")
	switchInput, _ := json.Marshal(map[string]any{"port_forward_id": forwardID, "target_id": "ix2", "reason": "mcp switch"})
	applyAutomationChangeset(t, srv, principal, "fc-switch", automation.OperationRequest{
		Capability: "port_forwards.cluster.switch_target",
		Input:      switchInput,
	})
	pf, _ = db.GetPortForward(ctx, forwardID)
	if pf.ClusterState == nil || pf.ClusterState.OverrideTargetID != "ix2" || !slices.Equal(pf.ClusterState.ActiveTargetIDs, []string{"ix2"}) {
		t.Fatalf("after MCP switch_target: %+v", pf.ClusterState)
	}

	degradeInput, _ := json.Marshal(map[string]any{"port_forward_id": forwardID, "target_id": "ix2", "state": "degraded", "reason": "mcp degrade"})
	applyAutomationChangeset(t, srv, principal, "fc-degrade", automation.OperationRequest{
		Capability: "port_forwards.cluster.set_target_state",
		Input:      degradeInput,
	})
	pf, _ = db.GetPortForward(ctx, forwardID)
	if pf.ClusterState == nil || !slices.Contains(pf.ClusterState.ManualDegradedTargetIDs, "ix2") || !slices.Equal(pf.ClusterState.ActiveTargetIDs, []string{"ix1"}) {
		t.Fatalf("after MCP set_target_state(degraded): %+v", pf.ClusterState)
	}

	clearInput, _ := json.Marshal(map[string]any{"port_forward_id": forwardID, "reason": "mcp clear"})
	applyAutomationChangeset(t, srv, principal, "fc-clear", automation.OperationRequest{
		Capability: "port_forwards.cluster.clear_override",
		Input:      clearInput,
	})
	pf, _ = db.GetPortForward(ctx, forwardID)
	if pf.ClusterState == nil || pf.ClusterState.OverrideTargetID != "" || len(pf.ClusterState.ManualDegradedTargetIDs) != 0 {
		t.Fatalf("after MCP clear_override: %+v", pf.ClusterState)
	}

	// REST switch-target and clear-override endpoints also work.
	switched := request(t, h, http.MethodPost, "/api/v1/ui/port-forwards/"+itoa(forwardID)+"/switch-target", token, map[string]any{"target_id": "ix2", "reason": "ui pin"}, http.StatusOK)["port_forward"].(map[string]any)
	if switched["cluster_status"].(map[string]any)["override_target_id"] != "ix2" {
		t.Fatalf("REST switch-target mismatch: %#v", switched["cluster_status"])
	}
	cleared := request(t, h, http.MethodPost, "/api/v1/ui/port-forwards/"+itoa(forwardID)+"/clear-override", token, map[string]any{}, http.StatusOK)["port_forward"].(map[string]any)
	if cleared["cluster_status"].(map[string]any)["override_target_id"] != nil && cleared["cluster_status"].(map[string]any)["override_target_id"] != "" {
		t.Fatalf("REST clear-override mismatch: %#v", cleared["cluster_status"])
	}

	// Verify MCP port_forwards.list returns cluster_mode and cluster_status.
	mcpList, err := srv.application.ListPortForwards(ctx, principal)
	if err != nil || len(mcpList) != 1 {
		t.Fatalf("mcpList=%#v err=%v", mcpList, err)
	}
	if mcpList[0]["cluster_mode"] != model.ForwardClusterModeFailover || mcpList[0]["cluster_status"] == nil {
		t.Fatalf("unexpected MCP cluster view: %#v", mcpList[0])
	}
}
