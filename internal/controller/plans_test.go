package controller

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func TestPlanAssignmentAPIRoundsExpiryAndMarksNewCycle(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	user := request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "hourly-user", "password": "long-user-password", "role": "viewer", "status": "active"}, http.StatusCreated)["user"].(map[string]any)
	plan := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{"name": "hourly-plan", "enabled": true, "traffic_reset_mode": "anniversary_month"}, http.StatusCreated)["subscription_plan"].(map[string]any)
	userID := int64(user["id"].(float64))
	applied := request(t, h, http.MethodPost, "/api/v1/ui/users/plan-assignment/apply", token, map[string]any{"user_ids": []int64{userID}, "plan_id": int64(plan["id"].(float64)), "expires_at": "2026-11-14T14:11:00+08:00"}, http.StatusOK)
	if applied["applied"] != true {
		t.Fatalf("assignment = %#v", applied)
	}
	bindings, err := srv.store.ListEnabledUserPlanBindings(context.Background(), []int64{userID})
	wantExpiry, _ := time.Parse(time.RFC3339, "2026-11-14T15:00:00+08:00")
	if err != nil || len(bindings) != 1 || !bindings[0].TrafficResetHourAligned || bindings[0].ExpiresAt == nil || !bindings[0].ExpiresAt.Equal(wantExpiry) {
		t.Fatalf("saved binding = %#v, %v", bindings, err)
	}
}

func TestSubscriptionPlansAndAssignmentAPI(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	server := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "s1", "entry_ip_mode": "custom", "entry_address": "203.0.113.1", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 10010}, http.StatusCreated)["server"].(map[string]any)
	serverID := int64(server["id"].(float64))
	inbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	inboundID := int64(inbound["id"].(float64))
	path := request(t, h, http.MethodPost, "/api/v1/ui/proxy-paths", token, map[string]any{"inbound_id": inboundID, "enabled": true}, http.StatusCreated)["proxy_path"].(map[string]any)
	pathID := int64(path["id"].(float64))
	user := request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "alice", "password": "long-user-password", "role": "viewer", "status": "active"}, http.StatusCreated)["user"].(map[string]any)
	userID := int64(user["id"].(float64))

	// The catalog lists the standalone inbound and the new path.
	catalog := request(t, h, http.MethodGet, "/api/v1/ui/assignable-nodes", token, nil, http.StatusOK)
	nodes := catalog["nodes"].([]any)
	if len(nodes) != 2 {
		t.Fatalf("catalog nodes = %d, want 2: %#v", len(nodes), nodes)
	}
	if int(catalog["total"].(float64)) != 2 {
		t.Fatalf("catalog total = %#v", catalog["total"])
	}

	// Create a plan and attach the path node.
	created := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{
		"name": "premium", "enabled": true, "speed_limit_mbps": 100,
		"nodes": []map[string]any{{"node_type": "proxy_path", "node_id": pathID}},
	}, http.StatusCreated)
	plan := created["subscription_plan"].(map[string]any)
	planID := int64(plan["id"].(float64))
	detail := request(t, h, http.MethodGet, "/api/v1/ui/subscription-plans/"+itoa(planID), token, nil, http.StatusOK)
	if len(detail["nodes"].([]any)) != 1 {
		t.Fatalf("plan nodes = %#v", detail["nodes"])
	}
	revisions := detail["revisions"].([]any)
	latestCreatedAt := revisions[0].(map[string]any)["created_at"]
	list := request(t, h, http.MethodGet, "/api/v1/ui/subscription-plans", token, nil, http.StatusOK)
	listedPlan := list["subscription_plans"].([]any)[0].(map[string]any)
	if listedPlan["latest_version_created_at"] != latestCreatedAt {
		t.Fatalf("latest version timestamp = %#v, want %#v", listedPlan["latest_version_created_at"], latestCreatedAt)
	}

	// Preview the assignment, then apply it.
	preview := request(t, h, http.MethodPost, "/api/v1/ui/users/plan-assignment/preview", token, map[string]any{"user_ids": []int64{userID}, "plan_id": planID}, http.StatusOK)["preview"].(map[string]any)
	if len(preview["nodes_added"].([]any)) != 1 {
		t.Fatalf("preview = %#v", preview)
	}
	applied := request(t, h, http.MethodPost, "/api/v1/ui/users/plan-assignment/apply", token, map[string]any{"user_ids": []int64{userID}, "plan_id": planID, "deploy": false}, http.StatusOK)
	if applied["applied"] != true {
		t.Fatalf("apply response = %#v", applied)
	}
	driveAccessChange(t, srv, token, int64(applied["access_change_id"].(float64)))

	// The user's effective nodes now contain the path.
	userNodes := request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	nodeList := userNodes["nodes"].([]any)
	if len(nodeList) != 1 {
		t.Fatalf("user nodes = %#v", nodeList)
	}
	first := nodeList[0].(map[string]any)
	if first["source"] != "plan" || first["node_type"] != "proxy_path" {
		t.Fatalf("user node = %#v", first)
	}

	// Catalog node detail traces the user back to the plan.
	detail = request(t, h, http.MethodGet, "/api/v1/ui/assignable-nodes/proxy_path/"+itoa(pathID), token, nil, http.StatusOK)
	users := detail["users"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["username"] != "alice" {
		t.Fatalf("node users = %#v", users)
	}

	// Replace plan nodes with nothing: the plan node change preview reports it.
	preview = request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/preview", token, map[string]any{"op": "replace", "nodes": []map[string]any{}}, http.StatusOK)["preview"].(map[string]any)
	if len(preview["nodes_removed"].([]any)) != 1 {
		t.Fatalf("replace preview = %#v", preview)
	}
	request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/sync", token, map[string]any{"op": "replace", "nodes": []map[string]any{}}, http.StatusOK)
	published := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/publish", token, map[string]any{}, http.StatusOK)
	driveAccessChange(t, srv, token, int64(published["access_change_id"].(float64)))

	// Removing a node that is no longer in the catalog (e.g. a deleted path)
	// must still work so stale plan membership can be cleaned up.
	request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/sync", token, map[string]any{
		"op": "add", "nodes": []map[string]any{{"node_type": "proxy_path", "node_id": pathID}},
	}, http.StatusOK)
	request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/sync", token, map[string]any{
		"op": "remove", "nodes": []map[string]any{{"node_type": "proxy_path", "node_id": 999999}},
	}, http.StatusOK)

	// Add a deny exception: the user loses the node but stays traceable.
	request(t, h, http.MethodPost, "/api/v1/ui/user-node-exceptions", token, map[string]any{
		"user_id": userID, "node_type": "proxy_path", "node_id": pathID, "effect": "deny", "reason": "违规使用", "expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	}, http.StatusCreated)
	userNodes = request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	if len(userNodes["nodes"].([]any)) != 0 {
		t.Fatalf("user nodes after deny = %#v", userNodes["nodes"])
	}
	detail = request(t, h, http.MethodGet, "/api/v1/ui/assignable-nodes/proxy_path/"+itoa(pathID), token, nil, http.StatusOK)
	users = detail["users"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["source"] != "exception_deny" {
		t.Fatalf("node users after deny = %#v", users)
	}

	// Exceptions without a reason or with an expired date are rejected.
	request(t, h, http.MethodPost, "/api/v1/ui/user-node-exceptions", token, map[string]any{
		"user_id": userID, "node_type": "proxy_path", "node_id": pathID, "effect": "allow", "reason": "", "expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	}, http.StatusBadRequest)
	request(t, h, http.MethodPost, "/api/v1/ui/user-node-exceptions", token, map[string]any{
		"user_id": userID, "node_type": "proxy_path", "node_id": pathID, "effect": "allow", "reason": "过期", "expires_at": time.Now().Add(-time.Hour).Format(time.RFC3339),
	}, http.StatusBadRequest)
	// Non-assignable nodes are rejected too.
	request(t, h, http.MethodPost, "/api/v1/ui/user-node-exceptions", token, map[string]any{
		"user_id": userID, "node_type": "proxy_path", "node_id": 999999, "effect": "allow", "reason": "x", "expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	}, http.StatusBadRequest)
}

func setupPlansAPITestServer(t *testing.T) (http.Handler, *Server, string) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	token := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)
	return h, srv, token
}

// driveAccessChange runs the worker until the change reaches a terminal state.
func driveAccessChange(t *testing.T, srv *Server, token string, changeID int64) map[string]any {
	t.Helper()
	var change map[string]any
	for i := 0; i < 10; i++ {
		srv.reconcileAccessChanges(t.Context())
		change = request(t, srv.Handler(), http.MethodGet, "/api/v1/ui/access-changes/"+itoa(changeID), token, nil, http.StatusOK)["access_change"].(map[string]any)
		switch change["status"] {
		case "finalized", "failed", "cancelled":
			return change
		}
	}
	t.Fatalf("access change %d did not reach a terminal state: %#v", changeID, change)
	return nil
}

// TestPlanModeAccessChangeFlow drives the prepare -> activate -> finalize
// state machine through the HTTP API with the worker reconcile functions, and
// asserts the runtime invariants: credentials are prepared before activation,
// the durable state flips only at activation, and stale previews conflict.
func TestPlanModeAccessChangeFlow(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	server := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "s1", "entry_ip_mode": "custom", "entry_address": "203.0.113.1", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 10010}, http.StatusCreated)["server"].(map[string]any)
	serverID := int64(server["id"].(float64))
	inbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	inboundID := int64(inbound["id"].(float64))
	path := request(t, h, http.MethodPost, "/api/v1/ui/proxy-paths", token, map[string]any{"inbound_id": inboundID, "enabled": true}, http.StatusCreated)["proxy_path"].(map[string]any)
	pathID := int64(path["id"].(float64))
	user := request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "alice", "password": "long-user-password", "role": "viewer", "status": "active"}, http.StatusCreated)["user"].(map[string]any)
	userID := int64(user["id"].(float64))
	created := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{
		"name": "premium", "enabled": true, "speed_limit_mbps": 100,
		"nodes": []map[string]any{{"node_type": "proxy_path", "node_id": pathID}},
	}, http.StatusCreated)
	planID := int64(created["subscription_plan"].(map[string]any)["id"].(float64))

	// Apply the assignment: the binding must stay pending until activation and
	// the runtime must not grant the node before the change finalizes.
	applied := request(t, h, http.MethodPost, "/api/v1/ui/users/plan-assignment/apply", token, map[string]any{"user_ids": []int64{userID}, "plan_id": planID, "deploy": true}, http.StatusOK)
	changeID := int64(applied["access_change_id"].(float64))
	if applied["status"] != "preparing" {
		t.Fatalf("apply status = %#v", applied)
	}
	userNodes := request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	if len(userNodes["nodes"].([]any)) != 0 {
		t.Fatalf("user must not hold nodes before activation: %#v", userNodes["nodes"])
	}
	change := request(t, h, http.MethodGet, "/api/v1/ui/access-changes/"+itoa(changeID), token, nil, http.StatusOK)["access_change"].(map[string]any)
	if change["status"] != "preparing" {
		t.Fatalf("change status = %#v", change)
	}

	// Drive the worker: prepare -> activate -> finalize. The test server has
	// no agent, so phases complete without Agent tasks.
	change = driveAccessChange(t, srv, token, changeID)
	if change["status"] != "finalized" {
		t.Fatalf("change status after reconcile = %#v", change)
	}
	userNodes = request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	if len(userNodes["nodes"].([]any)) != 1 {
		t.Fatalf("user nodes after finalize = %#v", userNodes["nodes"])
	}

	// Node change creates a pending version + access change; previewing the
	// pending version reports the change, and a stale hash must conflict.
	path2Inbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless2", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 8443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	path2 := request(t, h, http.MethodPost, "/api/v1/ui/proxy-paths", token, map[string]any{"inbound_id": int64(path2Inbound["id"].(float64)), "enabled": true}, http.StatusCreated)["proxy_path"].(map[string]any)
	path2ID := int64(path2["id"].(float64))
	appliedNodes := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/apply", token, map[string]any{
		"op": "add", "nodes": []map[string]any{{"node_type": "proxy_path", "node_id": path2ID, "display_group": "HK"}},
	}, http.StatusOK)
	publishChangeID := reconcileSavedPlanChange(t, srv, appliedNodes)
	preview := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/changes/preview", token, map[string]any{}, http.StatusOK)
	hash := preview["preview_hash"].(string)
	expectedActive := int64(preview["expected_active_revision_id"].(float64))
	if hash == "" || expectedActive == 0 {
		t.Fatalf("preview = %#v", preview)
	}
	request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/changes/apply", token, map[string]any{
		"preview_hash": "stale", "expected_active_revision_id": expectedActive,
	}, http.StatusConflict)
	change = driveAccessChange(t, srv, token, publishChangeID)
	if change["status"] != "finalized" {
		t.Fatalf("publish change status = %#v", change)
	}
	detail := request(t, h, http.MethodGet, "/api/v1/ui/subscription-plans/"+itoa(planID), token, nil, http.StatusOK)
	planAfter := detail["subscription_plan"].(map[string]any)
	pendingAfter, _ := planAfter["pending_revision_id"].(float64)
	currentAfter, _ := planAfter["current_revision_id"].(float64)
	if pendingAfter != 0 || currentAfter == 0 {
		t.Fatalf("plan after publish = %#v", detail)
	}

	// Allow exception: stored pending, activated by its change.
	ex := request(t, h, http.MethodPost, "/api/v1/ui/user-node-exceptions", token, map[string]any{
		"user_id": userID, "node_type": "proxy_path", "node_id": pathID, "effect": "allow", "reason": "临时", "expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	}, http.StatusCreated)
	exChangeID := int64(ex["access_change_id"].(float64))
	exceptionID := int64(ex["user_node_exception"].(map[string]any)["id"].(float64))
	if ex["access_change_status"] != "preparing" {
		t.Fatalf("exception change status = %#v", ex)
	}
	change = driveAccessChange(t, srv, token, exChangeID)
	if change["status"] != "finalized" {
		t.Fatalf("exception change status = %#v", change)
	}
	userNodes = request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	if len(userNodes["nodes"].([]any)) != 2 {
		t.Fatalf("user nodes with allow exception = %#v", userNodes["nodes"])
	}

	// Deny replaces the same row (one exception per user+node): the effect is
	// active immediately so subscriptions hide the node, while the change
	// revokes the credential.
	deny := request(t, h, http.MethodPatch, "/api/v1/ui/user-node-exceptions/"+itoa(exceptionID), token, map[string]any{
		"effect": "deny", "reason": "违规",
	}, http.StatusOK)
	userNodes = request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	if len(userNodes["nodes"].([]any)) != 1 {
		t.Fatalf("deny must hide the node immediately: %#v", userNodes["nodes"])
	}
	denyChangeID := int64(deny["access_change_id"].(float64))
	change = driveAccessChange(t, srv, token, denyChangeID)
	if change["status"] != "finalized" {
		t.Fatalf("deny change status = %#v", change)
	}
}

func TestDeleteSubscriptionPlanUnbindsUsersAndKeepsAccounts(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	server := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "s1", "entry_ip_mode": "custom", "entry_address": "203.0.113.1", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 10010}, http.StatusCreated)["server"].(map[string]any)
	serverID := int64(server["id"].(float64))
	inbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	path := request(t, h, http.MethodPost, "/api/v1/ui/proxy-paths", token, map[string]any{"inbound_id": int64(inbound["id"].(float64)), "enabled": true}, http.StatusCreated)["proxy_path"].(map[string]any)
	user := request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "alice", "password": "long-user-password", "role": "viewer", "status": "active"}, http.StatusCreated)["user"].(map[string]any)
	userID := int64(user["id"].(float64))
	created := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{
		"name": "to-delete", "enabled": true, "nodes": []map[string]any{{"node_type": "proxy_path", "node_id": int64(path["id"].(float64))}},
	}, http.StatusCreated)
	planID := int64(created["subscription_plan"].(map[string]any)["id"].(float64))
	applied := request(t, h, http.MethodPost, "/api/v1/ui/users/plan-assignment/apply", token, map[string]any{"user_ids": []int64{userID}, "plan_id": planID}, http.StatusOK)
	driveAccessChange(t, srv, token, int64(applied["access_change_id"].(float64)))

	deleted := request(t, h, http.MethodDelete, "/api/v1/ui/subscription-plans/"+itoa(planID), token, nil, http.StatusOK)
	if deleted["deleted"] == true {
		t.Fatalf("bound plan must go through access change: %#v", deleted)
	}
	changeID := int64(deleted["access_change_id"].(float64))
	if int(deleted["unbound_user_count"].(float64)) != 1 {
		t.Fatalf("unbound_user_count = %#v", deleted["unbound_user_count"])
	}
	change := driveAccessChange(t, srv, token, changeID)
	if change["status"] != "finalized" {
		t.Fatalf("delete change status = %#v", change)
	}
	request(t, h, http.MethodGet, "/api/v1/ui/subscription-plans/"+itoa(planID), token, nil, http.StatusNotFound)
	kept := request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID), token, nil, http.StatusOK)["user"].(map[string]any)
	if kept["username"] != "alice" {
		t.Fatalf("user was deleted with the plan: %#v", kept)
	}
	userNodes := request(t, h, http.MethodGet, "/api/v1/ui/users/"+itoa(userID)+"/nodes", token, nil, http.StatusOK)
	if len(userNodes["nodes"].([]any)) != 0 {
		t.Fatalf("user still has plan nodes after plan delete: %#v", userNodes["nodes"])
	}

	empty := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{"name": "empty", "enabled": true}, http.StatusCreated)
	emptyID := int64(empty["subscription_plan"].(map[string]any)["id"].(float64))
	immediate := request(t, h, http.MethodDelete, "/api/v1/ui/subscription-plans/"+itoa(emptyID), token, nil, http.StatusOK)
	if immediate["deleted"] != true {
		t.Fatalf("empty plan should delete immediately: %#v", immediate)
	}
}

func TestPlanNodeSavesCoalesceBeforePreparingConfiguration(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	node := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "queued-node", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 20000}, http.StatusCreated)["server"].(map[string]any)
	inbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": node["id"], "name": "queued-entry", "protocol": "vless", "port": 10443, "config_json": "{}", "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	inboundID := int64(inbound["id"].(float64))
	plan := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{"name": "queued-plan", "enabled": true}, http.StatusCreated)["subscription_plan"].(map[string]any)
	id := int64(plan["id"].(float64))
	var last map[string]any
	for _, op := range []string{"add", "remove", "add"} {
		last = request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(id)+"/nodes/apply", token, map[string]any{"op": op, "nodes": []map[string]any{{"node_type": "inbound", "node_id": inboundID}}}, http.StatusOK)
		if last["reconcile_queued"] != (op == "add") {
			t.Fatalf("missing async state: %#v", last)
		}
		if op == "remove" && last["pending_revision_id"].(float64) != 0 {
			t.Fatalf("unsent reversal left a stale pending revision: %#v", last)
		}
		detail := request(t, h, http.MethodGet, "/api/v1/ui/assignable-nodes/inbound/"+itoa(inboundID), token, nil, http.StatusOK)
		wantPlanCount := 1
		if op == "remove" {
			wantPlanCount = 0
		}
		if got := len(detail["plans"].([]any)); got != wantPlanCount {
			t.Fatalf("detail plans after saved %s = %d, want %d: %#v", op, got, wantPlanCount, detail["plans"])
		}
		list := request(t, h, http.MethodGet, "/api/v1/ui/subscription-plans", token, nil, http.StatusOK)
		listedPlan := list["subscription_plans"].([]any)[0].(map[string]any)
		if got := int(listedPlan["node_count"].(float64)); got != wantPlanCount {
			t.Fatalf("list node_count after saved %s = %d, want %d", op, got, wantPlanCount)
		}
	}
	changes, err := srv.store.ListAccessChanges(t.Context(), 10)
	if err != nil || len(changes) != 0 {
		t.Fatalf("save blocked on configuration generation: %#v, %v", changes, err)
	}
	srv.reconcilePlans(t.Context())
	changes, err = srv.store.ListAccessChanges(t.Context(), 10)
	if err != nil || len(changes) != 1 || changes[0].CandidateRevisionID != int64(last["latest_revision_id"].(float64)) {
		t.Fatalf("latest save not coalesced: %#v, %v", changes, err)
	}
	current := last["subscription_plan"].(map[string]any)["current_revision_id"]
	reversed := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(id)+"/nodes/apply", token, map[string]any{"op": "remove", "nodes": []map[string]any{{"node_type": "inbound", "node_id": inbound["id"]}}}, http.StatusOK)
	if reversed["reconcile_queued"] != true || reversed["subscription_plan"].(map[string]any)["current_revision_id"] != current {
		t.Fatalf("reversal overtook in-flight authorization: %#v", reversed)
	}

}

// A plan publish that keeps failing on a broken server must not make that
// server undeletable: the delete supersedes the stuck version instead of
// reporting "plan version is still applying" forever.
func TestDeleteServerSupersedesFailedPlanVersion(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	server := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"auto_renew_enabled": false, "name": "broken", "entry_ip_mode": "custom", "entry_address": "203.0.113.9", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 10010}, http.StatusCreated)["server"].(map[string]any)
	serverID := int64(server["id"].(float64))
	first := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	second := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless2", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 8443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	created := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{
		"name": "premium", "enabled": true,
		"nodes": []map[string]any{{"node_type": "inbound", "node_id": first["id"]}},
	}, http.StatusCreated)
	planID := int64(created["subscription_plan"].(map[string]any)["id"].(float64))

	saved := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/apply", token, map[string]any{
		"op": "add", "nodes": []map[string]any{{"node_type": "inbound", "node_id": second["id"]}},
	}, http.StatusOK)
	changeID := reconcileSavedPlanChange(t, srv, saved)
	if err := srv.store.UpdateAccessChangeStatus(t.Context(), changeID, []model.AccessChangeStatus{model.AccessChangePreparing, model.AccessChangeActivating, model.AccessChangeFinalizing}, model.AccessChangeFailed, "server unavailable"); err != nil {
		t.Fatal(err)
	}
	stuck, err := srv.store.GetSubscriptionPlan(t.Context(), planID)
	if err != nil || stuck.PendingRevisionID == 0 {
		t.Fatalf("plan is not pinned by the failed version: %#v, %v", stuck, err)
	}

	deleteServerConfirmed(t, h, token, serverID, http.StatusOK)

	after, err := srv.store.GetSubscriptionPlan(t.Context(), planID)
	if err != nil || after.PendingRevisionID != 0 {
		t.Fatalf("plan still pinned after the server was deleted: %#v, %v", after, err)
	}
	nodes, err := srv.store.ListActivePlanNodes(t.Context(), planID)
	if err != nil || len(nodes) != 0 {
		t.Fatalf("deleted inbounds survive in the plan: %#v, %v", nodes, err)
	}
}

func reconcileSavedPlanChange(t *testing.T, srv *Server, saved map[string]any) int64 {
	t.Helper()
	if saved["reconcile_queued"] != true {
		t.Fatalf("expected saved revision queued: %#v", saved)
	}
	srv.reconcilePlans(t.Context())
	plan := saved["subscription_plan"].(map[string]any)
	revision, err := srv.store.GetPlanRevision(t.Context(), int64(plan["id"].(float64)), int64(saved["latest_revision_id"].(float64)))
	if err != nil || revision.ActivationChangeID == nil {
		t.Fatalf("missing prepared access change: %#v, %v", revision, err)
	}
	return *revision.ActivationChangeID
}

func TestPlanDisableUsesSavedLockVersion(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "metadata", true: "pending_settings"}[pending], func(t *testing.T) {
			h, srv, token := setupPlansAPITestServer(t)
			created := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{"name": "ordinary", "enabled": true}, http.StatusCreated)["subscription_plan"].(map[string]any)
			id := int64(created["id"].(float64))
			url := "/api/v1/ui/subscription-plans/" + itoa(id)
			patch := map[string]any{"description": "updated"}
			if pending {
				patch["speed_limit_mbps"] = 100
			}
			saved := request(t, h, http.MethodPatch, url, token, patch, http.StatusOK)["subscription_plan"].(map[string]any)
			if saved["lock_version"] == saved["revision"] {
				t.Fatal("expected divergent version counters after save")
			}
			request(t, h, http.MethodPost, url+"/disable", token, map[string]any{"expected_revision": created["lock_version"]}, http.StatusConflict)
			current, err := srv.store.GetSubscriptionPlan(t.Context(), id)
			if err != nil || !current.Enabled {
				t.Fatalf("stale disable changed plan: %#v, %v", current, err)
			}
			result := request(t, h, http.MethodPost, url+"/disable", token, map[string]any{"expected_revision": saved["lock_version"]}, http.StatusOK)
			change := driveAccessChange(t, srv, token, int64(result["access_change_id"].(float64)))
			if change["status"] != "finalized" {
				t.Fatalf("disable failed: %#v", change)
			}
			current, err = srv.store.GetSubscriptionPlan(t.Context(), id)
			if err != nil || current.Enabled {
				t.Fatalf("plan not disabled: %#v, %v", current, err)
			}
		})
	}
}

func TestPlanReconcileConvergesAfterCoalescedSaves(t *testing.T) {
	_, srv, token := setupPlansAPITestServer(t)
	ctx := t.Context()
	plan := &model.SubscriptionPlan{Name: "coalesced", Enabled: true}
	if err := srv.store.CreateSubscriptionPlan(ctx, plan, nil); err != nil {
		t.Fatal(err)
	}
	for _, speed := range []int{100, 200} {
		if _, err := srv.store.CreatePlanVersion(ctx, plan.ID, store.PlanVersionMutation{Settings: &store.PlanSettingsMutation{SpeedLimitMbps: &speed}}); err != nil {
			t.Fatal(err)
		}
	}
	srv.reconcilePlans(ctx)
	current, err := srv.store.GetSubscriptionPlan(ctx, plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current.PendingRevisionID == current.LatestRevisionID {
		t.Fatal("expected older pending pointer")
	}
	revision, err := srv.store.GetPlanRevision(ctx, plan.ID, current.LatestRevisionID)
	if err != nil || revision.ActivationChangeID == nil {
		t.Fatalf("missing access change: %#v, %v", revision, err)
	}
	change := driveAccessChange(t, srv, token, *revision.ActivationChangeID)
	if change["status"] != "finalized" {
		t.Fatalf("publish failed: %#v", change)
	}
	srv.reconcilePlans(ctx)
	current, err = srv.store.GetSubscriptionPlan(ctx, plan.ID)
	if err != nil || current.CurrentRevisionID != current.LatestRevisionID || current.PendingRevisionID != 0 {
		t.Fatalf("plan did not converge: %#v, %v", current, err)
	}
	state, err := srv.store.GetPlanReconcileState(ctx, plan.ID)
	if err != nil || state.Status != "idle" || state.ApplyingRevisionID != nil {
		t.Fatalf("stale reconciliation: %#v, %v", state, err)
	}
}

// When prepare finishes and finalize has zero tasks to queue (such as adding a
// new node where prepare == finalize), a single worker pass must transition
// preparing -> finalizing -> finalized immediately instead of leaving the
// change idle in finalizing until the 30-60s recovery timer fires.
func TestAccessChangeImmediateFinalizeWhenNoTasksQueued(t *testing.T) {
	h, srv, token := setupPlansAPITestServer(t)
	ctx := t.Context()
	server := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "fast-node", "entry_ip_mode": "custom", "entry_address": "203.0.113.50", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 10010}, http.StatusCreated)["server"].(map[string]any)
	serverID := int64(server["id"].(float64))
	inbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": serverID, "name": "vless", "protocol": "vless", "listen_ip": "0.0.0.0", "port": 443, "config_json": `{}`, "enabled": true}, http.StatusCreated)["inbound"].(map[string]any)
	plan := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans", token, map[string]any{"name": "Friends", "enabled": true}, http.StatusCreated)["subscription_plan"].(map[string]any)
	planID := int64(plan["id"].(float64))

	saved := request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/"+itoa(planID)+"/nodes/apply", token, map[string]any{
		"op": "add", "nodes": []map[string]any{{"node_type": "inbound", "node_id": inbound["id"]}},
	}, http.StatusOK)
	changeID := reconcileSavedPlanChange(t, srv, saved)

	// One single reconcile pass must finish both activation and finalize.
	srv.reconcileAccessChanges(ctx)
	change, err := srv.store.GetAccessChange(ctx, changeID)
	if err != nil {
		t.Fatal(err)
	}
	if change.Status != model.AccessChangeFinalized {
		t.Fatalf("expected immediate finalized status after single reconcile pass, got %q", change.Status)
	}
}
