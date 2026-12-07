package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/subrelay"
)

func TestAuditFixesSubTraffic_AccessChangeDeliveryViewPreservesTerminalStates(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret-key-at-least-32-chars", "")

	node := &model.Server{Name: "srv-1", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	// Make the server's live fast lanes look completely healthy and retryable=true.
	now := time.Now().UTC()
	eval, seq, err := db.EvaluateAuthorizationDesiredWithSequence(ctx, node.ID, 1, "digest-1", nil, now, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordAuthorizationConfirmation(ctx, node.ID, eval.State.DesiredRevision, seq, "digest-1", "boot-1"); err != nil {
		t.Fatal(err)
	}

	plan := &model.SubscriptionPlan{Name: "p1", Enabled: true, TrafficResetMode: model.TrafficResetMonthly, TrafficResetDay: 1}
	if err := db.CreateSubscriptionPlan(ctx, plan, nil); err != nil {
		t.Fatal(err)
	}
	speed1 := 100
	v1, err := db.CreatePlanVersion(ctx, plan.ID, store.PlanVersionMutation{Settings: &store.PlanSettingsMutation{SpeedLimitMbps: &speed1}})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Failed active change: must report failed/failed/failed + error, NOT confirmed/applied from live lane.
	failedChange := &model.AccessChange{
		ChangeType:               model.AccessChangePlanPublish,
		SourcePlanID:             plan.ID,
		CandidateRevisionID:      v1.Revision.ID,
		ExpectedActiveRevisionID: plan.CurrentRevisionID,
		Status:                   model.AccessChangePreparing,
		PayloadJSON:              "{}",
		PrepareProjectionJSON:    "{}",
		FinalizeProjectionJSON:   "{}",
	}
	if _, err := db.CreateAccessChange(ctx, failedChange, []int64{node.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAccessChangeStatus(ctx, failedChange.ID, []model.AccessChangeStatus{model.AccessChangePreparing}, model.AccessChangeFailed, "server 1 task 99 failed"); err != nil {
		t.Fatal(err)
	}
	loadedFailed, err := db.GetAccessChange(ctx, failedChange.ID)
	if err != nil {
		t.Fatal(err)
	}
	failedView := srv.accessChangeDeliveryView(ctx, loadedFailed)
	if failedView["completion"] != "failed" || failedView["effective_state"] != "failed" || failedView["desired_state"] != "failed" {
		t.Fatalf("failed change overwritten by live lane: %#v", failedView)
	}
	if failedView["last_error"] != "server 1 task 99 failed" {
		t.Fatalf("failed change last_error lost: %#v", failedView)
	}
	if failedView["retryable"] != true {
		t.Fatalf("latest failed change should be retryable: %#v", failedView)
	}

	// 2. Finalized change: must report retryable=false even though live lane has Retryable=true.
	finalizedChange := &model.AccessChange{
		ChangeType:               model.AccessChangePlanPublish,
		SourcePlanID:             plan.ID,
		CandidateRevisionID:      v1.Revision.ID,
		ExpectedActiveRevisionID: plan.CurrentRevisionID,
		Status:                   model.AccessChangeFinalizing,
		PayloadJSON:              "{}",
		PrepareProjectionJSON:    "{}",
		FinalizeProjectionJSON:   "{}",
	}
	if _, err := db.CreateAccessChange(ctx, finalizedChange, []int64{node.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAccessChangeStatus(ctx, finalizedChange.ID, []model.AccessChangeStatus{model.AccessChangeFinalizing}, model.AccessChangeFinalized, ""); err != nil {
		t.Fatal(err)
	}
	loadedFinalized, err := db.GetAccessChange(ctx, finalizedChange.ID)
	if err != nil {
		t.Fatal(err)
	}
	finalizedView := srv.accessChangeDeliveryView(ctx, loadedFinalized)
	if finalizedView["completion"] != "confirmed" || finalizedView["retryable"] != false {
		t.Fatalf("finalized change view wrong: %#v", finalizedView)
	}

	// 3. Now failedChange is superseded by newer finalizedChange on same plan/server -> retryable must be false!
	supersededView := srv.accessChangeDeliveryView(ctx, loadedFailed)
	if supersededView["retryable"] != false {
		t.Fatalf("superseded failed change should not be retryable: %#v", supersededView)
	}
	if _, _, err := srv.retryAccessChange(ctx, failedChange.ID); err == nil {
		t.Fatal("expected retryAccessChange to reject superseded change")
	}

	// 4. Cancelled change must report cancelled + retryable=false.
	cancelledChange := &model.AccessChange{
		ChangeType:             model.AccessChangePlanDisable,
		SourcePlanID:           plan.ID,
		Status:                 model.AccessChangePreparing,
		PayloadJSON:            "{}",
		PrepareProjectionJSON:  "{}",
		FinalizeProjectionJSON: "{}",
	}
	if _, err := db.CreateAccessChange(ctx, cancelledChange, []int64{node.ID}); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkAccessChangeCancelled(ctx, cancelledChange.ID); err != nil {
		t.Fatal(err)
	}
	loadedCancelled, err := db.GetAccessChange(ctx, cancelledChange.ID)
	if err != nil {
		t.Fatal(err)
	}
	cancelledView := srv.accessChangeDeliveryView(ctx, loadedCancelled)
	if cancelledView["completion"] != "cancelled" || cancelledView["effective_state"] != "cancelled" || cancelledView["retryable"] != false {
		t.Fatalf("cancelled change view wrong: %#v", cancelledView)
	}
}

func TestAuditFixesSubTraffic_AccessChangeActivationPersistsActivatedAtAndUpdatesTargets(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret-key-at-least-32-chars", "")

	node := &model.Server{Name: "srv-act", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	plan := &model.SubscriptionPlan{Name: "act-plan", Enabled: true, TrafficResetMode: model.TrafficResetMonthly, TrafficResetDay: 1}
	if err := db.CreateSubscriptionPlan(ctx, plan, nil); err != nil {
		t.Fatal(err)
	}
	speed := 150
	ver, err := db.CreatePlanVersion(ctx, plan.ID, store.PlanVersionMutation{Settings: &store.PlanSettingsMutation{SpeedLimitMbps: &speed}})
	if err != nil {
		t.Fatal(err)
	}
	// Give the change invalid FinalizeProjectionJSON so queueAccessChangePhase("finalize") fails after activation.
	change := &model.AccessChange{
		ChangeType:               model.AccessChangePlanPublish,
		SourcePlanID:             plan.ID,
		CandidateRevisionID:      ver.Revision.ID,
		ExpectedActiveRevisionID: plan.CurrentRevisionID,
		Status:                   model.AccessChangePreparing,
		PayloadJSON:              "{}",
		PrepareProjectionJSON:    "{}",
		FinalizeProjectionJSON:   "not-valid-json",
	}
	if _, err := db.CreateAccessChange(ctx, change, []int64{node.ID}); err != nil {
		t.Fatal(err)
	}
	srv.proceedAccessChangeActivation(ctx, change)

	after, err := db.GetAccessChange(ctx, change.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != model.AccessChangeFailed {
		t.Fatalf("expected failed status after finalize queue error, got %s", after.Status)
	}
	if after.ActivatedAt == nil {
		t.Fatal("activated_at must be persisted even when finalize queue fails")
	}
	if srv.accessChangeAbandonable(ctx, after) {
		t.Fatal("already-activated change must not be abandonable")
	}

	// Test target status progression during finalize on a valid change.
	plan2 := &model.SubscriptionPlan{Name: "act-plan-2", Enabled: true, TrafficResetMode: model.TrafficResetMonthly, TrafficResetDay: 1}
	if err := db.CreateSubscriptionPlan(ctx, plan2, nil); err != nil {
		t.Fatal(err)
	}
	speed2 := 200
	ver2, err := db.CreatePlanVersion(ctx, plan2.ID, store.PlanVersionMutation{Settings: &store.PlanSettingsMutation{SpeedLimitMbps: &speed2}})
	if err != nil {
		t.Fatal(err)
	}
	change2 := &model.AccessChange{
		ChangeType:               model.AccessChangePlanPublish,
		SourcePlanID:             plan2.ID,
		CandidateRevisionID:      ver2.Revision.ID,
		ExpectedActiveRevisionID: plan2.CurrentRevisionID,
		Status:                   model.AccessChangePreparing,
		PayloadJSON:              "{}",
		PrepareProjectionJSON:    "{}",
		FinalizeProjectionJSON:   "{}",
	}
	if _, err := db.CreateAccessChange(ctx, change2, []int64{node.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queueAccessChangePhase(ctx, change2, "finalize"); err != nil {
		t.Fatal(err)
	}
	targets, err := db.ListAccessChangeTargets(ctx, change2.ID)
	if err != nil || len(targets) != 1 || targets[0].Status != model.AccessChangeTargetFinalized {
		t.Fatalf("expected finalize target status finalized, got %#v err=%v", targets, err)
	}

	// Test atomic Failed -> Finalizing transition on retryAccessChange for activated change.
	if err := db.UpdateAccessChangeStatus(ctx, change2.ID, []model.AccessChangeStatus{model.AccessChangePreparing}, model.AccessChangeFinalizing, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.ActivatePlanVersionGuarded(ctx, plan2.ID, plan2.CurrentRevisionID, ver2.Revision.ID, change2.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateAccessChangeStatus(ctx, change2.ID, []model.AccessChangeStatus{model.AccessChangeFinalizing}, model.AccessChangeFailed, "finalize boom"); err != nil {
		t.Fatal(err)
	}
	phase, _, err := srv.retryAccessChange(ctx, change2.ID)
	if err != nil {
		t.Fatalf("retryAccessChange finalize failed: %v", err)
	}
	if phase != "finalize" {
		t.Fatalf("expected phase=finalize, got %q", phase)
	}
	retried, err := db.GetAccessChange(ctx, change2.ID)
	if err != nil || retried.Status != model.AccessChangeFinalizing {
		t.Fatalf("expected finalizing after retry, got %#v err=%v", retried, err)
	}

	// Test future-scheduled exception revocation activates immediately (not delayed to StartsAt).
	user := &model.User{Username: "exc-u", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111199", ProxyPassword: "pass"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: node.ID, Name: "in-exc", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 15000, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	futureStart := time.Now().UTC().Add(24 * time.Hour)
	futureEnd := futureStart.Add(48 * time.Hour)
	ex := model.UserNodeException{
		UserID: user.ID, NodeType: model.AssignableNodeInbound, NodeID: inbound.ID,
		Effect: model.UserNodeExceptionAllow, Status: model.UserNodeExceptionPending,
		StartsAt: &futureStart, ExpiresAt: &futureEnd, Reason: "scheduled",
	}
	if err := db.CreateUserNodeException(ctx, &ex); err != nil {
		t.Fatal(err)
	}
	data, err := db.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	revokeChange, err := srv.createExceptionChange(ctx, nil, data, []model.UserNodeException{ex}, nil, ex, model.UserNodeExceptionRevoked)
	if err != nil {
		t.Fatal(err)
	}
	if revokeChange.ActivateAt == nil || revokeChange.ActivateAt.After(time.Now().Add(time.Minute)) {
		t.Fatalf("revoking future exception should activate immediately, got activate_at=%v (starts_at=%v)", revokeChange.ActivateAt, futureStart)
	}
}

func TestAuditFixesSubTraffic_PlanCoalescingReconcileAndAssignmentExpiry(t *testing.T) {
	ctx := context.Background()
	h, srv, adminToken := setupPlansAPITestServer(t)

	node := &model.Server{Name: "plan-srv", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := srv.store.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	in1 := &model.Inbound{ServerID: node.ID, Name: "in-1", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 14001, ConfigJSON: `{}`, Enabled: true}
	in2 := &model.Inbound{ServerID: node.ID, Name: "in-2", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 14002, ConfigJSON: `{}`, Enabled: true}
	if err := srv.store.CreateInbound(ctx, in1); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.CreateInbound(ctx, in2); err != nil {
		t.Fatal(err)
	}
	plan := &model.SubscriptionPlan{Name: "coalesce-mcp", Enabled: true, TrafficResetMode: model.TrafficResetMonthly, TrafficResetDay: 1}
	if err := srv.store.CreateSubscriptionPlan(ctx, plan, nil); err != nil {
		t.Fatal(err)
	}

	users, err := srv.store.ListUsers(ctx)
	if err != nil || len(users) == 0 {
		t.Fatalf("list users: %v", err)
	}
	admin := users[0]
	principal := application.HumanPrincipal(admin, model.RoleAdmin, netip.MustParseAddr("127.0.0.1"))

	// First MCP save stages PendingRevisionID != 0.
	res1, err := srv.applySubscriptionPlanNodesUpdate(ctx, principal, subscriptionPlanNodesUpdateOperation{
		PlanID: plan.ID, Op: "add", Nodes: []planNodeRequest{{NodeType: model.AssignableNodeInbound, NodeID: in1.ID}},
	})
	if err != nil {
		t.Fatalf("first MCP update failed: %v", err)
	}
	_ = res1
	// Second MCP save while PendingRevisionID != 0 must coalesce instead of failing with ErrPlanVersionApplying.
	if _, err := srv.applySubscriptionPlanNodesUpdate(ctx, principal, subscriptionPlanNodesUpdateOperation{
		PlanID: plan.ID, Op: "add", Nodes: []planNodeRequest{{NodeType: model.AssignableNodeInbound, NodeID: in2.ID}},
	}); err != nil {
		t.Fatalf("second coalesced MCP update failed: %v", err)
	}

	// Reconciling once creates an access change; if it fails, subsequent reconcilePlans must NOT spawn duplicates.
	srv.reconcilePlans(ctx)
	changes, err := srv.store.ListAccessChanges(ctx, 20)
	if err != nil || len(changes) != 1 {
		t.Fatalf("expected 1 access change, got %d err=%v", len(changes), err)
	}
	if err := srv.store.UpdateAccessChangeStatus(ctx, changes[0].ID, []model.AccessChangeStatus{model.AccessChangePreparing}, model.AccessChangeFailed, "simulated failure"); err != nil {
		t.Fatal(err)
	}
	srv.reconcilePlans(ctx)
	changesAfter, err := srv.store.ListAccessChanges(ctx, 20)
	if err != nil || len(changesAfter) != 1 {
		t.Fatalf("reconcilePlans spawned duplicate access change after failure: got %d", len(changesAfter))
	}

	// planAssignmentApply must reject starts_at=10:30, expires_at=10:15 BEFORE rounding expires_at up to 11:00.
	viewer := request(t, h, http.MethodPost, "/api/v1/ui/users", adminToken, map[string]any{
		"username": "exp-viewer", "password": "long-secure-password", "role": "viewer", "status": "active",
	}, http.StatusCreated)["user"].(map[string]any)
	viewerID := int64(viewer["id"].(float64))
	baseDay := time.Now().UTC().Add(48 * time.Hour).Truncate(24 * time.Hour)
	starts := baseDay.Add(10*time.Hour + 30*time.Minute).Format(time.RFC3339)
	expires := baseDay.Add(10*time.Hour + 15*time.Minute).Format(time.RFC3339)
	request(t, h, http.MethodPost, "/api/v1/ui/subscription-plans/assignments/apply", adminToken, map[string]any{
		"plan_id":    plan.ID,
		"user_ids":   []int64{viewerID},
		"starts_at":  starts,
		"expires_at": expires,
	}, http.StatusBadRequest)
}

func TestAuditFixesSubTraffic_TrafficBoundariesAndLegalPostDisableTail(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret-key-at-least-32-chars", "")

	srvA := &model.Server{Name: "t-srv-a", PublicIPv4: "203.0.113.10", AgentID: "agent-a", AgentTokenHash: security.HashSecret("tok-a"), ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	srvB := &model.Server{Name: "t-srv-b", PublicIPv4: "203.0.113.11", AgentID: "agent-b", AgentTokenHash: security.HashSecret("tok-b"), ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, srvA); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, srvB); err != nil {
		t.Fatal(err)
	}
	inA := &model.Inbound{ServerID: srvA.ID, Name: "in-a", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: `{}`, Enabled: true}
	inB := &model.Inbound{ServerID: srvB.ID, Name: "in-b", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10444, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, inA); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateInbound(ctx, inB); err != nil {
		t.Fatal(err)
	}
	u1 := &model.User{Username: "u-tail", PasswordHash: "h", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111101", ProxyPassword: "p1"}
	u2 := &model.User{Username: "u-other", PasswordHash: "h", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111102", ProxyPassword: "p2"}
	if err := db.CreateUser(ctx, u1); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateUser(ctx, u2); err != nil {
		t.Fatal(err)
	}
	plan := &model.SubscriptionPlan{Name: "t-plan", Enabled: true, TrafficResetMode: model.TrafficResetMonthly, TrafficResetDay: 1}
	if err := db.CreateSubscriptionPlan(ctx, plan, []model.SubscriptionPlanNode{
		{NodeType: model.AssignableNodeInbound, NodeID: inA.ID, Enabled: true},
		{NodeType: model.AssignableNodeInbound, NodeID: inB.ID, Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserPlanBindings(ctx, []model.UserPlanBinding{
		{UserID: u1.ID, PlanID: plan.ID, Enabled: true},
		{UserID: u2.ID, PlanID: plan.ID, Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Active user sends initial report establishing traffic_counter_streams checkpoint on srvA.
	postReport := func(agentID, token string, payload map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/traffic-reports", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agentID)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("traffic report status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	periodKey := time.Now().UTC().Format("2006-01") + "-01"
	postReport(srvA.AgentID, "tok-a", map[string]any{
		"agent_instance_id": "inst-a",
		"period_key":        periodKey,
		"streams": []model.TrafficStreamObservation{{
			Source: "core", StreamID: "stream-u1", CounterEpoch: "ep-1", PeriodKey: periodKey,
			UserID: u1.ID, InboundID: inA.ID, CurrentUpload: 100, CurrentDownload: 200,
		}},
		"reports": []agentTrafficRangeItem{{
			ReportID: "r1", Source: "core", StreamID: "stream-u1", CounterEpoch: "ep-1", PeriodKey: periodKey,
			UserID: u1.ID, InboundID: &inA.ID, FromUpload: 0, ToUpload: 100, FromDownload: 0, ToDownload: 200,
		}},
	})
	postReport(srvB.AgentID, "tok-b", map[string]any{
		"agent_instance_id": "inst-b",
		"period_key":        periodKey,
		"reports": []agentTrafficRangeItem{{
			ReportID: "r-b1", Source: "core", StreamID: "stream-u1-b", CounterEpoch: "ep-b1", PeriodKey: periodKey,
			UserID: u1.ID, InboundID: &inB.ID, FromUpload: 0, ToUpload: 50, FromDownload: 0, ToDownload: 50,
		}},
	})

	// Disable u1 and invalidate routing snapshot so u1 is no longer in BuildEffectiveAccessSnapshot.
	u1.Status = "disabled"
	if err := db.UpdateUser(ctx, u1); err != nil {
		t.Fatal(err)
	}
	srv.invalidateRoutingSnapshot()

	// Send legal post-disable traffic tail on stream-u1 -> must be ACCEPTED and billed (NOT binding_removed!).
	tailResp := postReport(srvA.AgentID, "tok-a", map[string]any{
		"agent_instance_id": "inst-a",
		"period_key":        periodKey,
		"streams": []model.TrafficStreamObservation{{
			Source: "core", StreamID: "stream-u1", CounterEpoch: "ep-1", PeriodKey: periodKey,
			UserID: u1.ID, InboundID: inA.ID, CurrentUpload: 150, CurrentDownload: 350,
		}},
		"reports": []agentTrafficRangeItem{{
			ReportID: "r2-tail", Source: "core", StreamID: "stream-u1", CounterEpoch: "ep-1", PeriodKey: periodKey,
			UserID: u1.ID, InboundID: &inA.ID, FromUpload: 100, ToUpload: 150, FromDownload: 200, ToDownload: 350,
		}},
	})
	accepted := tailResp["accepted_reports"].([]any)
	if len(accepted) != 1 || accepted[0].(map[string]any)["status"] != "accepted" {
		t.Fatalf("legal post-disable tail was not accepted: %#v", accepted)
	}
	ledger, err := db.GetTrafficLedger(ctx, u1.ID, srvA.ID, periodKey)
	if err != nil {
		t.Fatal(err)
	}
	if ledger.Period.UploadBytes < 150 || ledger.Period.DownloadBytes < 350 {
		t.Fatalf("legal post-disable tail was not billed: %+v", ledger.Period)
	}

	// 2. MCP traffic query boundaries (server_ids + user_ids).
	if err := db.InsertTrafficReconciliationEvent(ctx, model.TrafficReconciliationEvent{
		ServerID: srvA.ID, UserID: u1.ID, Source: "core", StreamID: "s1", CounterEpoch: "e1", PeriodKey: periodKey, Kind: "checkpoint_gap", Detail: "a-u1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertTrafficReconciliationEvent(ctx, model.TrafficReconciliationEvent{
		ServerID: srvB.ID, UserID: u2.ID, Source: "core", StreamID: "s2", CounterEpoch: "e2", PeriodKey: periodKey, Kind: "checkpoint_gap", Detail: "b-u2",
	}); err != nil {
		t.Fatal(err)
	}
	filterRaw, _ := json.Marshal(map[string][]int64{
		"user_ids":   {u1.ID},
		"server_ids": {srvA.ID},
	})
	scoped := application.Principal{
		ID: "sp-scoped", Type: "service", Role: model.RoleOperator,
		ResourceFilter: filterRaw,
	}

	// Explicit disallowed server_id must fail.
	inForbidden, _ := json.Marshal(map[string]any{"user_id": u1.ID, "server_id": srvB.ID})
	if _, err := srv.queryTrafficLedgerCapability(ctx, scoped, "traffic.get_user_ledger", inForbidden); err == nil {
		t.Fatal("expected traffic.get_user_ledger to reject unauthorized server_id")
	}
	// Unspecified server_id must filter out srvB from Servers.
	inAllServers, _ := json.Marshal(map[string]any{"user_id": u1.ID})
	resLedger, err := srv.queryTrafficLedgerCapability(ctx, scoped, "traffic.get_user_ledger", inAllServers)
	if err != nil {
		t.Fatalf("traffic.get_user_ledger: %v", err)
	}
	view := resLedger.(model.TrafficLedgerView)
	for _, sItem := range view.Servers {
		if sItem.ServerID != srvA.ID {
			t.Fatalf("traffic.get_user_ledger leaked unauthorized server %d", sItem.ServerID)
		}
	}

	// traffic.list_reconciliation_issues with no explicit filter must only return authorized (user_ids, server_ids).
	resIssues, err := srv.queryTrafficLedgerCapability(ctx, scoped, "traffic.list_reconciliation_issues", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("traffic.list_reconciliation_issues: %v", err)
	}
	issues := resIssues.(map[string]any)["issues"].([]model.TrafficReconciliationEvent)
	if len(issues) != 1 || issues[0].ServerID != srvA.ID || issues[0].UserID != u1.ID {
		t.Fatalf("reconciliation issues leaked outside boundary: %#v", issues)
	}
}

func TestAuditFixesSubTraffic_SubscriptionFingerprintCacheAndCanonicalMerge(t *testing.T) {
	ctx := context.Background()
	h, srv, adminToken := setupPlansAPITestServer(t)

	// 1. Volatile server telemetry must NOT change fingerprint; ExternalOutbound edits MUST change fingerprint.
	server := &model.Server{
		Name: "fp-srv", EntryAddress: "203.0.113.55", PublicIPv4: "203.0.113.55",
		ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline,
	}
	if err := srv.store.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "fp-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: `{}`, Enabled: true}
	if err := srv.store.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	ext := &model.ExternalOutbound{Name: "ext-1", Protocol: model.ProtocolSS, TargetAddress: "198.51.100.7", TargetPort: 8388, ConfigJSON: `{"method":"aes-128-gcm","password":"secret-1"}`, Enabled: true}
	if err := srv.store.CreateExternalOutbound(ctx, ext); err != nil {
		t.Fatal(err)
	}
	data1, err := srv.store.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fp1 := buildSubscriptionNodeFingerprints(data1)
	inKey := core.NodeKeyOf(model.AssignableNodeInbound, inbound.ID)
	extKey := core.NodeKeyOf(model.AssignableNodeExternalOutbound, ext.ID)
	if fp1[extKey] == "" {
		t.Fatalf("external outbound missing from buildSubscriptionNodeFingerprints")
	}

	// Mutate volatile telemetry fields on server in data copy -> inbound fingerprint MUST stay identical!
	data2 := data1
	serversCopy := append([]model.Server(nil), data1.Servers...)
	now := time.Now().UTC()
	for i := range serversCopy {
		if serversCopy[i].ID == server.ID {
			serversCopy[i].LastSeenAt = &now
			serversCopy[i].CPUUsagePercent = 87.5
			serversCopy[i].MemoryUsedBytes = 123456789
			serversCopy[i].NetworkUploadBPS = 999999
			serversCopy[i].Status = model.ServerOffline
		}
	}
	data2.Servers = serversCopy
	fp2 := buildSubscriptionNodeFingerprints(data2)
	if fp2[inKey] != fp1[inKey] {
		t.Fatal("volatile server telemetry mutated subscription node fingerprint")
	}

	// Mutate ExternalOutbound -> external outbound fingerprint MUST change!
	ext.TargetPort = 9388
	if err := srv.store.UpdateExternalOutbound(ctx, ext); err != nil {
		t.Fatal(err)
	}
	data3, err := srv.store.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fp3 := buildSubscriptionNodeFingerprints(data3)
	if fp3[extKey] == fp1[extKey] {
		t.Fatal("editing ExternalOutbound did not change its subscription node fingerprint")
	}

	// 2. Private workspace node edits MUST invalidate published subscription cache immediately.
	created := request(t, h, http.MethodPost, "/api/v1/ui/users", adminToken, map[string]any{
		"username": "ws-cache-u", "password": "long-secure-password", "role": "viewer", "status": "active",
	}, http.StatusCreated)["user"].(map[string]any)
	userID := int64(created["id"].(float64))
	subToken := created["subscription_token"].(string)
	userToken := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{
		"username": "ws-cache-u", "password": "long-secure-password",
	}, http.StatusOK)["token"].(string)

	// Create a private group + node and attach to default output.
	group := request(t, h, http.MethodPost, "/api/v1/ui/node-groups", userToken, map[string]any{
		"name": "MyPrivate", "kind": "manual",
		"content": "ss://YWVzLTEyOC1nY206cGFzcw@198.51.100.20:8388#PrivAlpha",
	}, http.StatusCreated)["node_group"].(map[string]any)
	groupID := int64(group["id"].(float64))
	outputs := request(t, h, http.MethodGet, "/api/v1/ui/subscription-outputs", userToken, nil, http.StatusOK)["subscription_outputs"].([]any)
	outID := int64(outputs[0].(map[string]any)["id"].(float64))
	groupsResp := request(t, h, http.MethodGet, "/api/v1/ui/node-groups", userToken, nil, http.StatusOK)["node_groups"].([]any)
	groupIDs := []int64{}
	for _, g := range groupsResp {
		groupIDs = append(groupIDs, int64(g.(map[string]any)["id"].(float64)))
	}
	request(t, h, http.MethodPatch, "/api/v1/ui/subscription-outputs/"+itoa(outID), userToken, map[string]any{
		"name": "默认订阅", "group_ids": groupIDs, "enabled": true,
	}, http.StatusOK)

	pullSub := func() string {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/subscriptions/"+subToken+"?format=sing-box", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("pull status=%d body=%s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	body1 := pullSub()
	if !strings.Contains(body1, "PrivAlpha") {
		t.Fatalf("first pull missing PrivAlpha: %s", body1)
	}
	// Add a second private node directly via workspace API -> must NOT be served stale cached body1!
	request(t, h, http.MethodPatch, "/api/v1/ui/node-groups/"+itoa(groupID), userToken, map[string]any{
		"name": "MyPrivate", "content": "ss://YWVzLTEyOC1nY206cGFzczI@198.51.100.21:8389#PrivBeta",
	}, http.StatusOK)
	body2 := pullSub()
	if !strings.Contains(body2, "PrivBeta") {
		t.Fatalf("published subscription served stale cache after private node add: %s", body2)
	}

	// 3. Canonical post-merge ordering parity between live pull (mergeWorkspaceOutputNodes) and preview.
	uObj, err := srv.store.GetUser(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	defaultOut, err := srv.store.GetDefaultSubscriptionOutput(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	previewNodes, _, _, _, err := srv.workspaceSubscriptionNodesWithStats(ctx, *uObj, defaultOut)
	if err != nil {
		t.Fatal(err)
	}
	liveNodes, err := srv.mergeWorkspaceOutputNodes(ctx, *uObj, defaultOut, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(previewNodes) != len(liveNodes) {
		t.Fatalf("preview/live count mismatch: %d vs %d", len(previewNodes), len(liveNodes))
	}
	for i := range previewNodes {
		if previewNodes[i].Name != liveNodes[i].Name {
			t.Fatalf("preview/live order diverged at %d: %q vs %q", i, previewNodes[i].Name, liveNodes[i].Name)
		}
	}
}

func TestAuditFixesSubTraffic_SubscriptionRelayAgeHeaderNonceAndRateLimit(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "relay.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-session-secret-at-least-32", "")
	handler := srv.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	adminToken := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)

	// 1. Rate limit on /api/v1/subscription-relay/enroll (10/min -> 11th returns 429).
	got429 := false
	for i := 0; i < 12; i++ {
		body, _ := json.Marshal(map[string]any{"enrollment_token": "bogus-token"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/subscription-relay/enroll", bytes.NewReader(body))
		req.RemoteAddr = "198.51.100.42:12345"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected /api/v1/subscription-relay/enroll to enforce rate limiting")
	}

	// 2. Nonce TTL >= 2*MaxClockSkew and per-relay namespacing.
	t0 := time.Now()
	if !srv.consumeSubscriptionRelayNonce("1:shared-nonce-0123456789abcdef", t0) {
		t.Fatal("first nonce consume failed")
	}
	if srv.consumeSubscriptionRelayNonce("1:shared-nonce-0123456789abcdef", t0.Add(subrelay.MaxClockSkew+30*time.Second)) {
		t.Fatal("nonce expired before 2*MaxClockSkew replay window closed")
	}
	if !srv.consumeSubscriptionRelayNonce("2:shared-nonce-0123456789abcdef", t0.Add(time.Second)) {
		t.Fatal("different relay ID should have its own nonce namespace")
	}

	// 3. X-Age-Public-Key verified by withSubscriptionRelay.
	created := request(t, handler, http.MethodPost, "/api/v1/ui/subscription-relays", adminToken, map[string]any{"name": "r1", "public_url": "https://relay.example"}, http.StatusCreated)
	relayID := int64(created["subscription_relay"].(map[string]any)["id"].(float64))
	enrollTok := created["enrollment_token"].(string)
	enrollBody, _ := json.Marshal(map[string]any{"enrollment_token": enrollTok})
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/v1/subscription-relay/enroll", bytes.NewReader(enrollBody))
	enrollReq.RemoteAddr = "198.51.100.99:54321"
	enrollReq.Header.Set("Content-Type", "application/json")
	enrollRec := httptest.NewRecorder()
	handler.ServeHTTP(enrollRec, enrollReq)
	if enrollRec.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", enrollRec.Code, enrollRec.Body.String())
	}
	var enrolled map[string]any
	_ = json.Unmarshal(enrollRec.Body.Bytes(), &enrolled)
	signingSecret := enrolled["signing_secret"].(string)
	if err := db.SetSettings(ctx, map[string]string{settingSubscriptionRelayURL: "https://relay.example", settingSubscriptionControllerDirectEnabled: "false"}); err != nil {
		t.Fatal(err)
	}
	viewer := request(t, handler, http.MethodPost, "/api/v1/ui/users", adminToken, map[string]any{"username": "age-u", "password": "long-secure-password", "role": "viewer", "status": "active"}, http.StatusCreated)["user"].(map[string]any)
	subToken := viewer["subscription_token"].(string)

	agePub := "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	relayIDStr := strconv.FormatInt(relayID, 10)
	reqPath := "/api/v1/subscriptions/" + subToken + "?format=mihomo"

	// Signed WITHOUT agePub, then header injected -> MUST be rejected with 401!
	badNonce := "nonce-bad-age-0123456789abcdef"
	badReq := httptest.NewRequest(http.MethodGet, reqPath, nil)
	badReq.Header.Set("User-Agent", "mihomo/1.19")
	badReq.Header.Set(subrelay.HeaderRelayID, relayIDStr)
	badReq.Header.Set(subrelay.HeaderClientIP, "203.0.113.7")
	badReq.Header.Set(subrelay.HeaderTimestamp, ts)
	badReq.Header.Set(subrelay.HeaderNonce, badNonce)
	badReq.Header.Set(subrelay.HeaderAgePublicKey, agePub)
	badReq.Header.Set(subrelay.HeaderSignature, subrelay.Sign(signingSecret, relayIDStr, http.MethodGet, reqPath, ts, badNonce, "203.0.113.7", "mihomo/1.19", ""))
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("injected unsigned X-Age-Public-Key should fail with 401, got %d", badRec.Code)
	}

	// Signed WITH agePub -> MUST succeed with 200 and age encryption!
	goodNonce := "nonce-good-age-0123456789abcdef"
	goodReq := httptest.NewRequest(http.MethodGet, reqPath, nil)
	goodReq.Header.Set("User-Agent", "mihomo/1.19")
	goodReq.Header.Set(subrelay.HeaderRelayID, relayIDStr)
	goodReq.Header.Set(subrelay.HeaderClientIP, "203.0.113.7")
	goodReq.Header.Set(subrelay.HeaderTimestamp, ts)
	goodReq.Header.Set(subrelay.HeaderNonce, goodNonce)
	goodReq.Header.Set(subrelay.HeaderAgePublicKey, agePub)
	goodReq.Header.Set(subrelay.HeaderSignature, subrelay.Sign(signingSecret, relayIDStr, http.MethodGet, reqPath, ts, goodNonce, "203.0.113.7", "mihomo/1.19", "", agePub))
	goodRec := httptest.NewRecorder()
	handler.ServeHTTP(goodRec, goodReq)
	if goodRec.Code != http.StatusOK || goodRec.Header().Get("Subscription-Encryption") != "age" {
		t.Fatalf("signed X-Age-Public-Key relay request failed: status=%d enc=%q body=%s", goodRec.Code, goodRec.Header().Get("Subscription-Encryption"), goodRec.Body.String())
	}
}

func TestAuditFixesSubTraffic_AuthLaneRuntimeUsersAndUserDashboard(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret-key-at-least-32-chars", "")

	// 1. recordAuthorizationApplied must enforce continue_when_disconnected capability check.
	oldSrv := &model.Server{
		Name: "old-agent", PublicIPv4: "203.0.113.30", AgentID: "old-a", AgentTokenHash: security.HashSecret("old-tok"),
		Status:             model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityAuthorizationControl, model.AgentCapabilityAuthorizationLease},
	}
	if err := db.CreateServer(ctx, oldSrv); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(ctx, settingAgentContinueWhenDisconnected, "true"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	eval, seq, err := db.EvaluateAuthorizationDesiredWithSequence(ctx, oldSrv.ID, 1, "d-off", nil, now, now.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	srv.recordAuthorizationApplied(ctx, oldSrv, &model.AuthorizationAppliedSnapshot{
		Revision: eval.State.DesiredRevision, Sequence: seq, Digest: "d-off", BootID: "boot-1",
	})
	st, err := db.AuthorizationState(ctx, oldSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Confirmed() || st.PendingReason != store.AuthorizationPendingAgentUpgrade {
		t.Fatalf("recordAuthorizationApplied bypassed continue_when_disconnected check: %+v", st)
	}

	// 2. invalidateAuthorizationProjection() + reconcileAuthorizationSync(ctx, false) must push immediately.
	capSrv := &model.Server{
		Name: "cap-agent", PublicIPv4: "203.0.113.31", AgentID: "cap-a", AgentTokenHash: security.HashSecret("cap-tok"),
		Status: model.ServerOnline,
		KernelCapabilities: []string{
			model.AgentCapabilityAuthorizationControl, model.AgentCapabilityAuthorizationLease,
			"offline_service_control_v1", "offline_service_v1",
			model.AgentCapabilityRuntimeUsers, model.KernelCapabilityRuntimeUsers, model.AgentCapabilityRuntimeUsersVLESS,
		},
	}
	if err := db.CreateServer(ctx, capSrv); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(ctx, settingAgentContinueWhenDisconnected, "false"); err != nil {
		t.Fatal(err)
	}
	controlCh := make(chan any, 8)
	srv.registerAgentLive(capSrv.ID, controlCh)
	defer srv.unregisterAgentLive(capSrv.ID, controlCh)
	srv.reconcileAuthorizationSync(ctx, true)
	select {
	case msg := <-controlCh:
		env := msg.(model.AuthorizationEnvelope)
		var lease model.AuthorizationLease
		_ = json.Unmarshal([]byte(env.LeaseJSON), &lease)
		srv.recordAuthorizationAck(ctx, capSrv, model.AuthorizationAck{Revision: lease.Revision, Sequence: lease.Sequence, Digest: lease.Digest, Confirmed: true, BootID: "b1"})
	default:
		t.Fatal("initial push did not occur")
	}
	// Toggle continue_when_disconnected -> invalidateAuthorizationProjection() -> reconcileAuthorizationSync(ctx, false) must immediately push!
	if err := db.SetSetting(ctx, settingAgentContinueWhenDisconnected, "true"); err != nil {
		t.Fatal(err)
	}
	srv.invalidateAuthorizationProjection()
	srv.wakeAuthorizationSync()
	srv.reconcileAuthorizationSync(ctx, false)
	select {
	case msg := <-controlCh:
		env := msg.(model.AuthorizationEnvelope)
		var lease model.AuthorizationLease
		_ = json.Unmarshal([]byte(env.LeaseJSON), &lease)
		if !lease.ContinueWhenDisconnected {
			t.Fatalf("pushed lease did not carry continue_when_disconnected=true: %+v", lease)
		}
	default:
		t.Fatal("toggling continue_when_disconnected did not immediately push on wake")
	}

	// 3. agentUsersSnapshot must respect runtime_users_enabled == false.
	u := &model.User{Username: "ru-u", PasswordHash: "h", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111188", ProxyPassword: "pass"}
	if err := db.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	in := &model.Inbound{ServerID: capSrv.ID, Name: "ru-vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10445, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, in); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, u.ID, in.ID)
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.SetServerDeliveryFlags(ctx, store.ServerDeliveryFlags{ServerID: capSrv.ID, AuthorizationFastLane: true, RuntimeUsersEnabled: false}); err != nil {
		t.Fatal(err)
	}
	pullReq := httptest.NewRequest(http.MethodGet, "/api/v1/agent/users-snapshot", nil)
	pullReq.Header.Set("X-Agent-ID", capSrv.AgentID)
	pullReq.Header.Set("Authorization", "Bearer cap-tok")
	pullRec := httptest.NewRecorder()
	srv.agentUsersSnapshot(pullRec, pullReq)
	if pullRec.Code != http.StatusOK {
		t.Fatalf("users-snapshot status=%d body=%s", pullRec.Code, pullRec.Body.String())
	}
	var env model.UsersEnvelope
	if err := json.Unmarshal(pullRec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.UsersJSON != "" {
		t.Fatalf("agentUsersSnapshot delivered package despite runtime_users_enabled=false: %s", env.UsersJSON)
	}
	ruState, err := db.RuntimeUserState(ctx, capSrv.ID)
	if err != nil || ruState.PendingReason != store.RuntimeUsersPendingCoreConfigFallback {
		t.Fatalf("expected core_config_fallback pending reason, got %+v err=%v", ruState, err)
	}

	// 4. hasEffectiveDashboardPlanAt must ignore expired and not-yet-started bindings.
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	plans := []model.SubscriptionPlan{{ID: 10, Enabled: true, CurrentRevisionID: 1}}
	if hasEffectiveDashboardPlanAt([]model.UserPlanBinding{{UserID: 1, PlanID: 10, Enabled: true, ExpiresAt: &past}}, plans, 1, now) {
		t.Fatal("expired binding counted as active dashboard plan")
	}
	if hasEffectiveDashboardPlanAt([]model.UserPlanBinding{{UserID: 1, PlanID: 10, Enabled: true, StartsAt: &future}}, plans, 1, now) {
		t.Fatal("future-scheduled binding counted as active dashboard plan")
	}
	if !hasEffectiveDashboardPlanAt([]model.UserPlanBinding{{UserID: 1, PlanID: 10, Enabled: true, StartsAt: &past, ExpiresAt: &future}}, plans, 1, now) {
		t.Fatal("active in-window binding not counted as active dashboard plan")
	}
}

var _ = fmt.Sprintf
