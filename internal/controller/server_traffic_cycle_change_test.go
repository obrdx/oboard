package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func applySingleAutomationOperation(t *testing.T, srv *Server, principal application.Principal, key string, op automation.OperationRequest) map[string]any {
	t.Helper()
	ctx := context.Background()
	draft, err := srv.automation.ValidateDraft(ctx, principal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{op}})
	if err != nil {
		t.Fatalf("validate draft: %v", err)
	}
	base, _ := json.Marshal(draft.ExpectedRevisions)
	cs, err := srv.automation.Create(ctx, principal, automation.CreateRequest{IdempotencyKey: key, BaseRevisions: base, Operations: []automation.OperationRequest{op}})
	if err != nil {
		t.Fatalf("create changeset: %v", err)
	}
	if _, err := srv.automation.Validate(ctx, principal, cs.ID); err != nil {
		t.Fatalf("validate changeset: %v", err)
	}
	approved, err := srv.automation.Approve(ctx, principal, cs.ID, "approved")
	if err != nil {
		t.Fatalf("approve changeset: %v", err)
	}
	applied := approved
	if applied.Status != model.ChangesetSucceeded {
		applied, err = srv.automation.Apply(ctx, principal, cs.ID)
		if err != nil {
			t.Fatalf("apply changeset: %v", err)
		}
	}
	var payload struct {
		Operations []map[string]any `json:"operations"`
	}
	if err := json.Unmarshal(applied.Result, &payload); err != nil || len(payload.Operations) != 1 {
		t.Fatalf("unexpected changeset result: %s err=%v", string(applied.Result), err)
	}
	return payload.Operations[0]
}

func TestServerPatchTrafficCycleChangeRecalculateAndReset(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "server-cycle-rest.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	ctx := context.Background()

	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	created := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":               "cycle-rest",
		"traffic_reset_mode": "monthly",
		"traffic_reset_day":  1,
	}, http.StatusCreated)["server"].(map[string]any)
	serverID := int64(created["id"].(float64))

	settings, _ := db.ListSettings(ctx)
	loc := trafficLocation(settings)
	now := time.Now().In(loc)
	today := now.Day()
	altDay := 15
	if today == 15 {
		altDay = 10
	}
	if altDay == 1 {
		altDay = 2
	}

	// Record live traffic right now (which falls inside any current monthly window).
	k1, s1, e1 := trafficWindow(now, model.TrafficResetMonthly, 1, time.Time{}, loc)
	w1 := model.ServerTrafficWindow{Key: k1, Start: s1, End: e1}
	if _, err := db.ApplyHealthReport(ctx, serverID, model.HealthReport{Status: model.ServerOnline, NetworkTotalUploadBytes: 1000, NetworkTotalDownloadBytes: 2000, Timestamp: now.Add(-2 * time.Minute)}, w1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyHealthReport(ctx, serverID, model.HealthReport{Status: model.ServerOnline, NetworkTotalUploadBytes: 1400, NetworkTotalDownloadBytes: 2900, Timestamp: now.Add(-time.Minute)}, w1); err != nil {
		t.Fatal(err)
	}

	// Mutually exclusive check.
	request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", serverID), token, map[string]any{
		"traffic_reset_day":             altDay,
		"traffic_used_bytes":            100,
		"reset_traffic_on_cycle_change": false,
	}, http.StatusBadRequest)

	// Change reset day with reset_traffic_on_cycle_change=false -> recalculates (keeps 400/900).
	recalcResp := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", serverID), token, map[string]any{
		"traffic_reset_mode":            "month_day",
		"traffic_reset_day":             altDay,
		"reset_traffic_on_cycle_change": false,
	}, http.StatusOK)
	if recalcResp["traffic_cycle_action"] != "recalculate" {
		t.Fatalf("traffic_cycle_action = %v, want recalculate", recalcResp["traffic_cycle_action"])
	}
	recalcSrv := recalcResp["server"].(map[string]any)
	if recalcSrv["traffic_upload_bytes"] != float64(400) || recalcSrv["traffic_download_bytes"] != float64(900) {
		t.Fatalf("recalculated server traffic = %v/%v, want 400/900", recalcSrv["traffic_upload_bytes"], recalcSrv["traffic_download_bytes"])
	}

	// Updating expiry to the SAME day-of-month (no effective cycle change) does NOT trigger cycle action.
	sameDayExpiry := time.Date(now.Year()+1, now.Month(), altDay, 0, 0, 0, 0, loc)
	sameDayResp := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", serverID), token, map[string]any{
		"expires_at": sameDayExpiry.UTC().Format(time.RFC3339),
	}, http.StatusOK)
	if sameDayResp["traffic_cycle_action"] != nil {
		t.Fatalf("same-day expiry unexpectedly triggered traffic_cycle_action=%v", sameDayResp["traffic_cycle_action"])
	}

	// Updating expiry to a DIFFERENT day-of-month with reset_traffic_on_cycle_change=true resets to 0.
	otherDay := altDay + 3
	if otherDay > 28 {
		otherDay = 5
	}
	otherExpiry := time.Date(now.Year()+1, now.Month(), otherDay, 0, 0, 0, 0, loc)
	resetResp := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", serverID), token, map[string]any{
		"expires_at":                    otherExpiry.UTC().Format(time.RFC3339),
		"reset_traffic_on_cycle_change": true,
	}, http.StatusOK)
	if resetResp["traffic_cycle_action"] != "reset" {
		t.Fatalf("traffic_cycle_action = %v, want reset", resetResp["traffic_cycle_action"])
	}
	resetSrv := resetResp["server"].(map[string]any)
	if resetSrv["traffic_upload_bytes"] != float64(0) || resetSrv["traffic_download_bytes"] != float64(0) {
		t.Fatalf("reset server traffic = %v/%v, want 0/0", resetSrv["traffic_upload_bytes"], resetSrv["traffic_download_bytes"])
	}
}

func TestMCPServerUpdateAndFastPathTrafficCycleChange(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	ctx := context.Background()

	admin := &model.User{Username: "admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111118", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := db.SetBootstrapAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	principal := userAutomationPrincipal(t, db, admin.ID)

	settings, _ := db.ListSettings(ctx)
	loc := trafficLocation(settings)
	now := time.Now().In(loc)
	initExpiry := time.Date(now.Year()+1, now.Month(), 5, 0, 0, 0, 0, loc)

	server := &model.Server{
		Name:             "tokyo-mcp",
		ListenIP:         "0.0.0.0",
		PortRangeStart:   12000,
		PortRangeEnd:     13000,
		ExpiresAt:        &initExpiry,
		TrafficResetMode: model.TrafficResetMonthDay,
		TrafficResetDay:  5,
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	k, s, e := trafficWindow(now, server.TrafficResetMode, server.TrafficResetDay, time.Time{}, loc)
	w := model.ServerTrafficWindow{Key: k, Start: s, End: e}
	if _, err := db.ApplyHealthReport(ctx, server.ID, model.HealthReport{Status: model.ServerOnline, NetworkTotalUploadBytes: 500, NetworkTotalDownloadBytes: 1000, Timestamp: now.Add(-2 * time.Minute)}, w); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyHealthReport(ctx, server.ID, model.HealthReport{Status: model.ServerOnline, NetworkTotalUploadBytes: 750, NetworkTotalDownloadBytes: 1600, Timestamp: now.Add(-time.Minute)}, w); err != nil {
		t.Fatal(err)
	}
	ref := fmt.Sprintf("server:%d", server.ID)

	// 1. Fast Path asks user when traffic_reset_day changes without reset_traffic_on_cycle_change.
	promptResetDay, err := srv.prepareServerManageRecipe(ctx, principal, mcpTaskInput{
		Goal:       "修改服务器流量重置日为每月 18 日",
		TargetRefs: []string{ref},
		Params:     map[string]any{"traffic_reset_day": 18},
	})
	if err != nil || promptResetDay.Status != "needs_input" || len(promptResetDay.Questions) != 1 || promptResetDay.Questions[0]["field"] != "reset_traffic_on_cycle_change" {
		t.Fatalf("expected reset_traffic_on_cycle_change prompt for reset_day change, got %#v err=%v", promptResetDay, err)
	}

	// 2. Fast Path asks user when expires_at changes the auto-derived reset day (5 -> 20).
	diffDayExpiry := time.Date(now.Year()+1, now.Month(), 20, 0, 0, 0, 0, loc)
	promptExpiry, err := srv.prepareServerManageRecipe(ctx, principal, mcpTaskInput{
		Goal:       "修改服务器到期时间",
		TargetRefs: []string{ref},
		Params:     map[string]any{"expires_at": diffDayExpiry.UTC().Format(time.RFC3339)},
	})
	if err != nil || promptExpiry.Status != "needs_input" || len(promptExpiry.Questions) != 1 || promptExpiry.Questions[0]["field"] != "reset_traffic_on_cycle_change" {
		t.Fatalf("expected reset_traffic_on_cycle_change prompt for expiry day change, got %#v err=%v", promptExpiry, err)
	}

	// 3. Fast Path does NOT prompt when expires_at stays on the same day of month (5 -> 5).
	sameDayExpiry := initExpiry.AddDate(0, 1, 0)
	noPrompt, err := srv.prepareServerManageRecipe(ctx, principal, mcpTaskInput{
		Goal:       "修改服务器到期时间",
		TargetRefs: []string{ref},
		Params:     map[string]any{"expires_at": sameDayExpiry.UTC().Format(time.RFC3339)},
	})
	if err != nil || noPrompt.Status != "ready" {
		t.Fatalf("same-day expiry should be ready without prompt, got %#v err=%v", noPrompt, err)
	}

	// 4. Answering false recalculates traffic and produces schema-valid servers.update output.
	recalcPlan, err := srv.prepareServerManageRecipe(ctx, principal, mcpTaskInput{
		Goal:       "修改服务器流量重置日为每月 18 日",
		TargetRefs: []string{ref},
		Params:     map[string]any{"traffic_reset_day": 18, "reset_traffic_on_cycle_change": false},
	})
	if err != nil || recalcPlan.Status != "ready" || recalcPlan.Summary["traffic_cycle_action"] != "recalculate" {
		t.Fatalf("recalc plan = %#v err=%v", recalcPlan, err)
	}
	recalcInput, _ := json.Marshal(recalcPlan.Operations[0].Input)
	recalcResult := applySingleAutomationOperation(t, srv, principal, "mcp-cycle-recalc", automation.OperationRequest{Capability: "servers.update", Input: recalcInput})
	assertCapabilityOutputSchema(t, srv, "servers.update", recalcResult)
	if recalcResult["traffic_cycle_action"] != "recalculate" {
		t.Fatalf("MCP recalc result = %#v", recalcResult)
	}
	afterRecalc, err := db.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterRecalc.TrafficUploadBytes != 250 || afterRecalc.TrafficDownloadBytes != 600 {
		t.Fatalf("after MCP recalc traffic = %d/%d, want 250/600", afterRecalc.TrafficUploadBytes, afterRecalc.TrafficDownloadBytes)
	}

	// 5. Answering true resets traffic to 0.
	resetPlan, err := srv.prepareServerManageRecipe(ctx, principal, mcpTaskInput{
		Goal:       "修改服务器到期时间",
		TargetRefs: []string{ref},
		Params:     map[string]any{"expires_at": diffDayExpiry.UTC().Format(time.RFC3339), "reset_traffic_on_cycle_change": true},
	})
	if err != nil || resetPlan.Status != "ready" || resetPlan.Summary["traffic_cycle_action"] != "reset" {
		t.Fatalf("reset plan = %#v err=%v", resetPlan, err)
	}
	resetInput, _ := json.Marshal(resetPlan.Operations[0].Input)
	resetResult := applySingleAutomationOperation(t, srv, principal, "mcp-cycle-reset", automation.OperationRequest{Capability: "servers.update", Input: resetInput})
	assertCapabilityOutputSchema(t, srv, "servers.update", resetResult)
	if resetResult["traffic_cycle_action"] != "reset" {
		t.Fatalf("MCP reset result = %#v", resetResult)
	}
	afterReset, err := db.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterReset.TrafficUploadBytes != 0 || afterReset.TrafficDownloadBytes != 0 {
		t.Fatalf("after MCP reset traffic = %d/%d, want 0/0", afterReset.TrafficUploadBytes, afterReset.TrafficDownloadBytes)
	}
}
