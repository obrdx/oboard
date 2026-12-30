package controller

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
)

func TestBillingWebAndAutomation(t *testing.T) {
	h, s, token := setupPlansAPITestServer(t)
	call := func(op string, body any, code int) map[string]any {
		if op == "billing.matrix" {
			return request(t, h, "GET", "/api/v1/ui/billing/matrix", token, nil, code)
		}
		path := map[string]string{"billing.preview": "billing/preview", "billing_groups.create": "billing-groups"}[op]
		return request(t, h, "POST", "/api/v1/ui/"+path, token, body, code)
	}
	create := map[string]any{"operation": "billing_groups.create", "version": 0, "group": map[string]any{"name": "专线", "rate_x100": 300}, "reason": "初始化"}
	preview := call("billing.preview", create, 200)
	create["fingerprint"] = preview["fingerprint"]
	delete(create, "operation")
	result := call("billing_groups.create", create, 200)
	if result["group_id"].(float64) != 1 {
		t.Fatal(result)
	}
	call("billing_groups.create", create, 409)
	request(t, h, "GET", "/api/v1/ui/users/1/billing", token, nil, 200)
	request(t, h, "GET", "/api/v1/ui/billing/effective?user_id=1", token, nil, 200)
	request(t, h, "GET", "/api/v1/ui/billing-groups/1", token, nil, 200)
	request(t, h, "GET", "/api/v1/ui/me/billing-usage", token, nil, 200)
	_ = call("billing.matrix", map[string]any{}, 200)
	p := userAutomationPrincipal(t, s.store, 1)
	update := model.BillingInput{Version: 1, Group: model.BillingGroup{ID: 1, Name: "专线", Rate: 150}, Reason: "adjust"}
	v, err := s.runBilling(t.Context(), p, "billing_groups.update", update, false)
	if err != nil {
		t.Fatal(err)
	}
	update.Fingerprint = v["fingerprint"].(string)
	raw, _ := json.Marshal(map[string]any{"version": 1, "group": update.Group, "reason": update.Reason, "fingerprint": update.Fingerprint})
	applyAutomationChangeset(t, s, p, "billing-group-update-test", automation.OperationRequest{Capability: "billing_groups.update", Input: raw})
	state, err := s.store.BillingState(t.Context())
	if err != nil || state.Groups[1].Rate != 150 {
		t.Fatal(state, err)
	}
	p.ResourceFilter = json.RawMessage(`{"users":{"mode":"none"}}`)
	if _, err = s.queryRates(t.Context(), p, "billing.matrix", json.RawMessage("{}")); err == nil {
		t.Fatal("out of scope")
	}
}

func TestBillingAgentPolicyRoundTrip(t *testing.T) {
	db, server, in, user, h := trafficLedgerHTTPFixture(t)
	defer db.Close()
	ctx := t.Context()
	window := model.ServerTrafficWindow{Key: "now", Start: time.Now(), End: time.Now().Add(time.Hour)}
	_, _, err := db.UpsertHealthTransition(ctx, model.HealthReport{AgentID: server.AgentID, Status: model.ServerOnline, KernelCapabilities: []string{"billing_rates_control_v1", "billing_rates_v1", model.AgentCapabilityTrafficPolicy}, Timestamp: time.Now()}, window)
	if err != nil {
		t.Fatal(err)
	}
	s := newTestServer(db, "test-secret", "")
	p := userAutomationPrincipal(t, db, user.ID)
	change := func(op string, i model.BillingInput) {
		i.Reason = "test"
		v, e := s.runBilling(ctx, p, op, i, false)
		if e != nil {
			t.Fatal(e)
		}
		i.Fingerprint = v["fingerprint"].(string)
		resp, e := s.runBilling(ctx, p, op, i, true)
		if e != nil || resp["delivery_error"] != nil {
			t.Fatal(resp, e)
		}
	}
	change("billing_groups.create", model.BillingInput{Group: model.BillingGroup{Name: "group", Rate: 300}})
	change("billing_nodes.update", model.BillingInput{Version: 1, Nodes: []model.BillingNode{{Kind: "inbound", ID: in.ID, Group: 1, Rate: 250}}})
	plans, e := db.ListSubscriptionPlans(ctx)
	if e != nil || len(plans) == 0 {
		t.Fatal(e)
	}
	pl := plans[0]
	change("subscription_plans.billing.update", model.BillingInput{PlanID: pl.ID, Version: 2, BaseID: pl.LatestRevisionID, Lock: pl.LockVersion, Rules: []model.BillingRule{{Kind: "group", ID: 1, Rate: 200}}})
	issue := func(want int64) model.BillingRate {
		result := postAgentTraffic(t, h, server.AgentID, "token-a", map[string]any{"reports": []any{}}, 200)
		raw, _ := json.Marshal(result["policies"])
		var policies map[string]model.TrafficRuntimePolicy
		if e := json.Unmarshal(raw, &policies); e != nil {
			t.Fatal(e)
		}
		for _, p := range policies {
			if p.UserID == user.ID && p.Billing != nil && len(p.Billing.Rates) == 1 && p.Billing.Rates[0].Rate == want {
				return p.Billing.Rates[0]
			}
		}
		t.Fatalf("rate %d missing: %s", want, raw)
		return model.BillingRate{}
	}
	previous := issue(200)
	change("users.billing.update", model.BillingInput{Version: 3, UserID: user.ID, Rules: []model.BillingRule{{Kind: "all", Rate: 150}}})
	next := issue(150)
	body := ledgerTrafficBody(user.ID, in.ID, "billing-range", 0, 0, 0, 200)
	body["billing_ack"] = []int64{next.Revision}
	body["reports"].([]map[string]any)[0]["billing_marks"] = []model.BillingMark{{Revision: previous.Revision, Rate: 200}, {Revision: next.Revision, Rate: 150, Download: 100}}
	for range 2 {
		postAgentTraffic(t, h, server.AgentID, "token-a", body, 200)
	}
	u, e := db.GetUser(ctx, user.ID)
	if e != nil || u.TrafficUsedBytes != 350 {
		t.Fatal(u.TrafficUsedBytes, e)
	}
	rates, e := db.AppliedRates(ctx, user.ID, time.Now().Unix())
	if e != nil || rates["inbound:"+itoa(in.ID)] != 150 {
		t.Fatal(rates, e)
	}
}

func TestBillingMCPPreparedCommit(t *testing.T) {
	db, _, session, _, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()
	args := map[string]any{"goal": "创建计费组", "intent": "billing.group.manage", "params": map[string]any{"operation": "billing_groups.create", "group": map[string]any{"name": "专线", "rate_x100": 150}}}
	id := fastPathPreparedID(t, fastPathCall(t, session, "oboard_task", args))
	result := fastPathCall(t, session, "oboard_commit_task", map[string]any{"prepared_id": id, "idempotency_key": "billing-create-integration", "reason": "创建计费组"})
	wf, _ := result["workflow_id"].(string)
	if wf == "" {
		t.Fatalf("missing workflow %#v", result)
	}
	fastPathCall(t, session, "oboard_get_workflow", map[string]any{"workflow_id": wf})
	b, e := db.BillingState(t.Context())
	if e != nil || b.Groups[1].Rate != 150 {
		t.Fatal(b, e, result)
	}
}

func TestBillingMCPPlanUpdate(t *testing.T) {
	db, _, session, _, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()
	plan := model.SubscriptionPlan{Name: "高级套餐", Enabled: true}
	if e := db.CreateSubscriptionPlan(t.Context(), &plan, nil); e != nil {
		t.Fatal(e)
	}
	args := map[string]any{"goal": "将高级套餐统一设置为 1.5 倍", "intent": "subscription_plan.billing.manage", "params": map[string]any{"plan_id": plan.ID, "action": "set", "target_type": "all", "target_id": 0, "rate_x100": 150}}
	id := fastPathPreparedID(t, fastPathCall(t, session, "oboard_task", args))
	result := fastPathCall(t, session, "oboard_commit_task", map[string]any{"prepared_id": id, "idempotency_key": "billing-plan-test", "reason": "调整套餐倍率"})
	if result["workflow_id"] == nil {
		t.Fatal(result)
	}
	current, e := db.GetSubscriptionPlan(t.Context(), plan.ID)
	if e != nil {
		t.Fatal(e)
	}
	b, e := db.BillingState(t.Context())
	if e != nil || len(b.Plans[current.CurrentRevisionID]) != 1 || b.Plans[current.CurrentRevisionID][0].Rate != 150 {
		t.Fatal(e, b, result)
	}
	copy, e := db.CloneSubscriptionPlan(t.Context(), plan.ID, "副本")
	if e != nil {
		t.Fatal(e)
	}
	b, e = db.BillingState(t.Context())
	if e != nil || len(b.Plans[copy.CurrentRevisionID]) != 1 {
		t.Fatal(e, b)
	}
}

func TestBillingGroupMemberChangesRejectPreview(t *testing.T) {
	_, s, _ := setupPlansAPITestServer(t)
	p := userAutomationPrincipal(t, s.store, 1)
	ctx := t.Context()
	group := &model.UserGroup{Name: "批量组", Role: model.RoleViewer, Enabled: true}
	if e := s.store.CreateUserGroup(ctx, group); e != nil {
		t.Fatal(e)
	}
	add := func(id int64) {
		if e := s.store.CreateUserGroupMember(ctx, &model.UserGroupMember{UserID: id, GroupID: group.ID, Enabled: true}); e != nil {
			t.Fatal(e)
		}
	}
	add(1)
	i := model.BillingInput{UserGroupID: group.ID, Action: "set", Rules: []model.BillingRule{{Kind: "all", Rate: 125}}, Reason: "group test"}
	out, e := s.runBilling(ctx, p, "users.billing.batch", i, false)
	if e != nil {
		t.Fatal(e)
	}
	i.Fingerprint = out["fingerprint"].(string)
	u := &model.User{Username: "another", PasswordHash: "unused", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111117771"}
	if e := s.store.CreateUser(ctx, u); e != nil {
		t.Fatal(e)
	}
	add(u.ID)
	if _, e = s.runBilling(ctx, p, "users.billing.batch", i, true); e == nil {
		t.Fatal("stale preview applied")
	}
	s.invalidateRoutingSnapshot()
	i.Fingerprint = ""
	out, e = s.runBilling(ctx, p, "users.billing.batch", i, false)
	if e != nil {
		t.Fatal(e)
	}
	i.Fingerprint = out["fingerprint"].(string)
	if _, e = s.runBilling(ctx, p, "users.billing.batch", i, true); e != nil {
		t.Fatal(e)
	}
	b, e := s.store.BillingState(ctx)
	if e != nil || len(b.Users) != 2 {
		t.Fatal(b, e)
	}
}
