package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func newAuditMCPTestEnv(t *testing.T) (*Server, *store.Store, model.User, model.User, model.User) {
	t.Helper()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "audit-mcp-secret-key-0123456789abcdef", "")
	ctx := context.Background()

	hash, err := security.HashPassword("StrongPass123!")
	if err != nil {
		t.Fatal(err)
	}
	admin := &model.User{Username: "audit_admin", PasswordHash: hash, Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "p1"}
	operator := &model.User{Username: "audit_op", PasswordHash: hash, Role: model.RoleOperator, Status: "active", ProxyUUID: "22222222-2222-4222-8222-222222222222", ProxyPassword: "p2"}
	viewer := &model.User{Username: "audit_viewer", PasswordHash: hash, Role: model.RoleViewer, Status: "active", ProxyUUID: "33333333-3333-4333-8333-333333333333", ProxyPassword: "p3"}
	for _, u := range []*model.User{admin, operator, viewer} {
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetBootstrapAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(ctx, "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	return srv, db, *admin, *operator, *viewer
}

func makeOAuthTestContext(srv *Server, user model.User, access mcpauth.AccessLevel) (context.Context, application.Principal, mcpauth.GrantPrincipal) {
	boundary := srv.oauthRoleBoundary(user.Role)
	policy := mcpauth.GrantPolicy{
		GrantID:          "grt_test_" + user.Username,
		ClientID:         "oc_test",
		UserID:           "1",
		PrincipalID:      "oauth_test_" + user.Username,
		AccessLevel:      access,
		ResourceBoundary: boundary,
		ApprovalMaxRisk:  4,
		OfflineAccess:    true,
		IssuedAt:         time.Now().UTC(),
	}
	principal := application.Principal{
		ID:             policy.PrincipalID,
		GrantID:        policy.GrantID,
		UserID:         &user.ID,
		Name:           "TestClient / " + string(user.Role),
		Type:           model.APIPrincipalOAuth,
		Role:           user.Role,
		AccessLevel:    access,
		GrantPolicy:    &policy,
		ClientName:     "TestClient",
		SourceIP:       netip.MustParseAddr("127.0.0.1"),
		ResourceFilter: application.ResourceFilterFromBoundary(boundary),
	}
	principal.Scopes = srv.capabilities.ScopesForGrant(principal)
	gp := mcpauth.GrantPrincipal{Grant: policy, Role: user.Role, UserID: user.ID, ClientID: "oc_test"}
	ctx := context.WithValue(context.Background(), apiPrincipalContextKey{}, principal)
	ctx = context.WithValue(ctx, mcpGrantPrincipalContextKey{}, gp)
	return ctx, principal, gp
}

func TestAuditFixesMCPOperatorAdminEscalationBlocked(t *testing.T) {
	srv, _, admin, operator, _ := newAuditMCPTestEnv(t)

	// 1. capabilitySpec propagates AdminOnly into mcpauth.CapabilitySpec and Evaluator denies Operator.
	opCtx, opPrincipal, _ := makeOAuthTestContext(srv, operator, mcpauth.AccessOperate)
	adminCtx, _, _ := makeOAuthTestContext(srv, admin, mcpauth.AccessOperate)

	for _, capName := range []string{"settings.update", "api_principals.create", "servers.agent_policy.read"} {
		desc, ok := srv.capabilities.Get(capName)
		if !ok {
			t.Fatalf("missing capability %s", capName)
		}
		if !desc.AdminOnly {
			t.Fatalf("expected %s to have AdminOnly=true", capName)
		}
		spec := srv.capabilitySpec(desc)
		if !spec.AdminOnly {
			t.Fatalf("capabilitySpec dropped AdminOnly on %s", capName)
		}
		if decision := srv.authorizeCapability(opCtx, desc, map[string]any{"server_id": 1}); decision.Allowed || decision.Code != mcpauth.CodeRoleDenied {
			t.Fatalf("operator must be denied %s, got %+v", capName, decision)
		}
		if decision := srv.authorizeCapability(adminCtx, desc, map[string]any{"server_id": 1}); !decision.Allowed {
			t.Fatalf("admin should be allowed %s, got %+v", capName, decision)
		}
	}

	// 2. serviceAccountCandidate directly rejects non-admin actor/owner.
	if _, err := srv.serviceAccountCandidate(opCtx, opPrincipal, json.RawMessage(`{"service_account":{"name":"escalate","scopes":["*"]}}`), "api_principals.create"); err == nil {
		t.Fatal("expected operator serviceAccountCandidate to fail")
	}

	// 3. servers.agent_policy.read query handler directly enforces RoleAdmin.
	if _, err := srv.queryManagementCapability(opCtx, opPrincipal, "servers.agent_policy.read", json.RawMessage(`{"server_id":1}`)); err == nil {
		t.Fatal("expected operator servers.agent_policy.read to fail")
	}
}

func TestAuditFixesMCPValidateFormAuthAndSecretRedaction(t *testing.T) {
	srv, db, admin, _, viewer := newAuditMCPTestEnv(t)
	ctx := context.Background()

	node := &model.Server{Name: "form-srv", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	secretCfg := `{"method":"2022-blake3-aes-128-gcm","password":"SUPER_SECRET_SS2022_PASSWORD"}`
	in := &model.Inbound{ServerID: node.ID, Name: "ss-in", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 8443, Enabled: true, ConfigJSON: secretCfg}
	if err := db.CreateInbound(ctx, in); err != nil {
		t.Fatal(err)
	}

	// Connect an MCP client to test oboard_validate_form end-to-end via singleton server.
	viewerCtx, _, _ := makeOAuthTestContext(srv, viewer, mcpauth.AccessRead)
	adminCtx, adminPrincipal, _ := makeOAuthTestContext(srv, admin, mcpauth.AccessOperate)

	// Viewer cannot call inbound-update form via authorizePlanOperation.
	viewerDecision := srv.authorizePlanOperation(viewerCtx, "inbounds.update", map[string]any{"inbound_id": in.ID, "changes": map[string]any{"enabled": false}})
	if viewerDecision.Allowed {
		t.Fatal("viewer must not be allowed to validate inbounds.update form")
	}

	// Admin validating inbound-update without config_json must NOT echo stored ConfigJSON secrets.
	updateRaw, _ := json.Marshal(map[string]any{"inbound_id": in.ID, "changes": map[string]any{"enabled": false}})
	normalized, _, _, errs, _, err := srv.validateInboundUpdateForm(adminCtx, adminPrincipal, updateRaw)
	if err != nil || len(errs) > 0 {
		t.Fatalf("validateInboundUpdateForm failed: err=%v errs=%+v", err, errs)
	}
	encoded, _ := json.Marshal(normalized)
	if strings.Contains(string(encoded), "SUPER_SECRET_SS2022_PASSWORD") {
		t.Fatalf("validateInboundUpdateForm leaked secret in %s", string(encoded))
	}

	// Even when config_json IS patched, secret fields must be redacted.
	patchCfgRaw, _ := json.Marshal(map[string]any{"inbound_id": in.ID, "changes": map[string]any{"config_json": secretCfg}})
	normalizedPatch, _, _, _, _, err := srv.validateInboundUpdateForm(adminCtx, adminPrincipal, patchCfgRaw)
	if err != nil {
		t.Fatalf("validateInboundUpdateForm with config_json failed: %v", err)
	}
	encodedPatch, _ := json.Marshal(normalizedPatch)
	if strings.Contains(string(encodedPatch), "SUPER_SECRET_SS2022_PASSWORD") {
		t.Fatalf("validateInboundUpdateForm leaked patched secret in %s", string(encodedPatch))
	}

	// redactFormConfigJSON also strips nested Reality private_key, HY2 obfs password, and Snell PSK.
	nestedSecrets := `{"tls":{"enabled":true,"reality":{"enabled":true,"private_key":"SUPER_SECRET_REALITY_PRIVKEY","short_id":["abcd"]}},"obfs":{"type":"salamander","password":"SUPER_SECRET_OBFS_PASSWORD"},"psk":"SUPER_SECRET_SNELL_PSK"}`
	scrubbed := redactFormConfigJSON(nestedSecrets)
	for _, secret := range []string{"SUPER_SECRET_REALITY_PRIVKEY", "SUPER_SECRET_OBFS_PASSWORD", "SUPER_SECRET_SNELL_PSK"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("redactFormConfigJSON leaked %q in %s", secret, scrubbed)
		}
	}

	// Non-Snell inbound create must NOT emit bogus inbound.config_json.psk applied default.
	createRaw, _ := json.Marshal(map[string]any{"inbound": map[string]any{"server_id": node.ID, "name": "socks-in", "protocol": "socks", "port": 1080}})
	_, applied, _, errs, _, err := srv.validateInboundCreateForm(adminCtx, adminPrincipal, createRaw)
	if err != nil || len(errs) > 0 {
		t.Fatalf("validateInboundCreateForm failed: err=%v errs=%+v", err, errs)
	}
	for _, item := range applied {
		if item["field"] == "inbound.config_json.psk" {
			t.Fatalf("non-Snell inbound emitted psk default: %+v", applied)
		}
	}
}

func TestAuditFixesMCPSecretRedactionAndUsersCreateOneTime(t *testing.T) {
	srv, db, admin, _, _ := newAuditMCPTestEnv(t)
	ctx := context.Background()
	principal := userAutomationPrincipal(t, db, admin.ID)

	// 1. mcpOperationView redacts sensitive/sealed inputs.
	op := model.AutomationOperation{
		ID:         "op_1",
		Capability: "telegram_bot.update",
		Input:      json.RawMessage(`{"enabled":true,"bot_token":"123456:TOP_SECRET_TG_TOKEN"}`),
	}
	view := srv.mcpOperationView(op)
	if strings.Contains(view["input"].(string), "TOP_SECRET_TG_TOKEN") {
		t.Fatalf("mcpOperationView leaked bot_token: %s", view["input"])
	}

	// 2. users.create returns generated_password via OneTime, NOT persisted in DB result_json.
	createInput := json.RawMessage(`{"user":{"username":"onetime_user","nickname":"OneTime","role":"viewer"}}`)
	cs, err := srv.automation.Create(ctx, principal, automation.CreateRequest{
		IdempotencyKey: "onetime-users-create",
		BaseRevisions:  json.RawMessage(`{}`),
		Operations:     []automation.OperationRequest{{Capability: "users.create", Input: createInput}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.automation.Validate(ctx, principal, cs.ID); err != nil {
		t.Fatal(err)
	}
	applied, err := srv.automation.Approve(ctx, principal, cs.ID, "ok")
	if err != nil {
		t.Fatal(err)
	}
	// In-memory applied result returned by Approve/Apply carries generated_password for one-time delivery.
	if !srv.planHasExternalAction(applied) {
		t.Fatalf("expected planHasExternalAction=true for generated_password, result=%s", string(applied.Result))
	}
	// Idempotent replay of Apply returns persisted result without generated_password.
	replayed, err := srv.automation.Apply(ctx, principal, cs.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(replayed.Result), "generated_password") {
		t.Fatalf("replayed Apply leaked generated_password: %s", string(replayed.Result))
	}
	// Persisted DB changeset and operation MUST NOT contain generated_password.
	persisted, err := srv.automation.Get(ctx, cs.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(persisted.Result), "generated_password") {
		t.Fatalf("persisted changeset leaked generated_password: %s", string(persisted.Result))
	}
	for _, opItem := range persisted.Operations {
		if strings.Contains(string(opItem.Result), "generated_password") {
			t.Fatalf("persisted operation leaked generated_password: %s", string(opItem.Result))
		}
	}

	// 3. storeOneTimeExternalAction passes through uninstall_command for server enrollment.
	if err := db.SetSetting(ctx, "controller_public_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	srv.ConfigureStealthTransport(filepath.Join(t.TempDir(), "controller.sqlite"))
	if err := srv.StartStealthTransport(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	stealthAddr := unusedStealthAddress(t)
	if err := srv.updateStealthConfig(ctx, stealthTransportConfig{Enabled: true, ListenAddress: stealthAddr, PublicAddress: stealthAddr}, true); err != nil {
		t.Fatal(err)
	}
	enrollSrv := &model.Server{Name: "enroll-node", PublicIPv4: "203.0.113.20"}
	if err := db.CreateServer(ctx, enrollSrv); err != nil {
		t.Fatal(err)
	}
	wf := &model.AutomationWorkflow{ID: "wf_enroll_test", PrincipalID: principal.ID, GrantID: "grt_enroll"}
	enrollCS := &model.AutomationChangeset{
		Result: json.RawMessage(`{"operations":[{"enrollment_token":"tok_abc","enrollment_expires_at":"2099-01-01T00:00:00Z","update_command":"upd-cmd","uninstall_command":"uninst-cmd","server":{"id":` + strconv.FormatInt(enrollSrv.ID, 10) + `,"stealth_enabled":false}}]}`),
	}
	actionID, err := srv.storeOneTimeExternalAction(ctx, application.Principal{GrantID: "grt_enroll"}, wf, enrollCS)
	if err != nil || actionID == "" {
		t.Fatalf("storeOneTimeExternalAction failed: id=%q err=%v", actionID, err)
	}
	ext, err := db.GetExternalAction(ctx, actionID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := security.DecryptSecret(srv.sessionSecret, "external-action", ext.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plain, `"uninstall_command":"uninst-cmd"`) {
		t.Fatalf("uninstall_command missing from external action payload: %s", plain)
	}
}

func TestAuditFixesMCPResourcesTemplatesAndAnomalies(t *testing.T) {
	srv, db, admin, _, viewer := newAuditMCPTestEnv(t)
	ctx := context.Background()

	// 1. servers.delivery.retry RevisionResolver must be deterministic (not time.Now()).
	node := &model.Server{Name: "retry-srv", PublicIPv4: "203.0.113.11"}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	adminCtx, adminPrincipal, _ := makeOAuthTestContext(srv, admin, mcpauth.AccessOperate)
	retryInput, _ := json.Marshal(map[string]any{"server_id": node.ID})
	d1, err := srv.automation.ValidateDraft(adminCtx, adminPrincipal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "servers.delivery.retry", Input: retryInput}}})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	d2, err := srv.automation.ValidateDraft(adminCtx, adminPrincipal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "servers.delivery.retry", Input: retryInput}}})
	if err != nil {
		t.Fatal(err)
	}
	revKey := "server:" + strconv.FormatInt(node.ID, 10)
	if d1.ExpectedRevisions[revKey] == "" || d1.ExpectedRevisions[revKey] != d2.ExpectedRevisions[revKey] {
		t.Fatalf("servers.delivery.retry revision is non-deterministic: %v vs %v", d1.ExpectedRevisions, d2.ExpectedRevisions)
	}

	// 2. Dead user_device.manage recipe is removed.
	if _, ok := srv.mcpRecipeByID("user_device.manage"); ok {
		t.Fatal("dead recipe user_device.manage should be removed")
	}

	// 3. Retired audit resources/templates are removed.
	for _, def := range append(srv.mcpResourceDefs(), srv.mcpResourceTemplateDefs()...) {
		switch def.uri {
		case "oboard://audit/connection", "oboard://audit/subscriptions", "oboard://audit/risk-overview",
			"oboard://audit/users/{id}", "oboard://audit/subscriptions/users/{id}":
			t.Fatalf("retired audit resource still exposed: %s", def.uri)
		}
	}

	// 4. oboard://docs/capabilities returns full capability catalog (kind == "static").
	var docsCapDef mcpResourceDef
	for _, def := range srv.mcpResourceDefs() {
		if def.uri == "oboard://docs/capabilities" {
			docsCapDef = def
			break
		}
	}
	if docsCapDef.kind != "static" {
		t.Fatalf("oboard://docs/capabilities kind=%q want static", docsCapDef.kind)
	}
	docsPayload, err := srv.readMCPResource(adminCtx, adminPrincipal, docsCapDef, "oboard://docs/capabilities")
	if err != nil {
		t.Fatal(err)
	}
	docsMap, _ := docsPayload.(map[string]any)
	if _, ok := docsMap["capabilities"]; !ok {
		t.Fatalf("oboard://docs/capabilities did not return capabilities catalog: %#v", docsMap)
	}

	// 5. mcpCapabilityForResourceURITemplate resolves template capabilities and filters admin templates from Viewers.
	if capName := srv.mcpCapabilityForResourceURITemplate("oboard://users/{id}"); capName != "users.get" {
		t.Fatalf("mcpCapabilityForResourceURITemplate(oboard://users/{id}) = %q, want users.get", capName)
	}
	_, viewerPrincipal, _ := makeOAuthTestContext(srv, viewer, mcpauth.AccessRead)
	templates := []*mcp.ResourceTemplate{{URITemplate: "oboard://users/{id}"}, {URITemplate: "oboard://servers/{id}"}}
	filteredTemplates := srv.mcpFilterResourceTemplatesForPrincipal(templates, viewerPrincipal)
	for _, tmpl := range filteredTemplates {
		if tmpl.URITemplate == "oboard://users/{id}" {
			t.Fatal("viewer should not see oboard://users/{id} template")
		}
	}

	// 6. oboard://subscriptions/{id} returns only the requested user, not all users.
	var subTmplDef mcpResourceDef
	for _, def := range srv.mcpResourceTemplateDefs() {
		if def.uri == "oboard://subscriptions/{id}" {
			subTmplDef = def
			break
		}
	}
	if subTmplDef.kind != "query_id" {
		t.Fatalf("oboard://subscriptions/{id} kind=%q want query_id", subTmplDef.kind)
	}
	subPayload, err := srv.readMCPResource(adminCtx, adminPrincipal, subTmplDef, "oboard://subscriptions/"+strconv.FormatInt(admin.ID, 10))
	if err != nil {
		t.Fatal(err)
	}
	if _, isMap := subPayload.(map[string]any); !isMap {
		t.Fatalf("oboard://subscriptions/%d returned non-object %T", admin.ID, subPayload)
	}

	// 7. mcpResourceReadHandler preserves resource not found instead of masking as grant denial.
	var csDef mcpResourceDef
	for _, def := range srv.mcpResourceTemplateDefs() {
		if def.uri == "oboard://changesets/{id}" {
			csDef = def
			break
		}
	}
	_, err = srv.mcpResourceReadHandler(csDef)(adminCtx, &mcp.ReadResourceRequest{Params: &mcp.ReadResourceParams{URI: "oboard://changesets/cs_nonexistent"}})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected resource not found error, got %v", err)
	}

	// 8. queryManagementCapability honors limit on tool_audits.list and agent_tasks.list, and does not swallow fallbackErr.
	for i := 0; i < 5; i++ {
		srv.recordToolCall(ctx, adminPrincipal, "servers.list", map[string]any{}, "succeeded", "internal")
	}
	auditsPayload, err := srv.queryManagementCapability(adminCtx, adminPrincipal, "tool_audits.list", json.RawMessage(`{"limit":2}`))
	if err != nil {
		t.Fatal(err)
	}
	auditsMap := auditsPayload.(map[string]any)
	if auditsMap["count"].(int) != 2 {
		t.Fatalf("tool_audits.list(limit=2) returned count=%v", auditsMap["count"])
	}
	_, err = srv.queryManagementCapability(adminCtx, adminPrincipal, "configuration_sync.get", json.RawMessage(`{"server_id":0}`))
	if err == nil || strings.Contains(err.Error(), "unsupported query capability") {
		t.Fatalf("queryManagementCapability swallowed fallbackErr: %v", err)
	}

	// 9. user_devices.list_all enforces user_ids filter.
	if err := db.CreateUserDevice(ctx, &model.UserDevice{ID: "dev-a", DeviceIDHash: "devhash-a", UserID: admin.ID, Name: "admin-dev", TokenHash: "hash-a", TokenPrefix: "pref-a", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateUserDevice(ctx, &model.UserDevice{ID: "dev-v", DeviceIDHash: "devhash-v", UserID: viewer.ID, Name: "viewer-dev", TokenHash: "hash-v", TokenPrefix: "pref-v", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	restrictedPrincipal := adminPrincipal
	restrictedPrincipal.ResourceFilter = json.RawMessage(`{"users":{"mode":"selected","ids":[` + strconv.FormatInt(admin.ID, 10) + `]}}`)
	devsPayload, err := srv.queryManagementCapability(adminCtx, restrictedPrincipal, "user_devices.list_all", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	devs := devsPayload.(map[string]any)["devices"].([]model.UserDevice)
	if len(devs) != 1 || devs[0].UserID != admin.ID {
		t.Fatalf("user_devices.list_all leaked unauthorized user devices: %+v", devs)
	}
}

func TestAuditFixesOAuthDeviceRetirementStepUpAndPrivileged(t *testing.T) {
	srv, db, admin, _, viewer := newAuditMCPTestEnv(t)
	ctx := context.Background()

	// 1. buildOAuthGrantMaterial does NOT insert redundant mode=automatic approval_policies.
	client := &model.OAuthClient{ID: "oc_clean", Name: "CleanClient", RedirectURIs: []string{"http://127.0.0.1:8080/cb"}, Enabled: true}
	if err := db.CreateOAuthClient(ctx, client); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/oauth/authorize", nil)
	grant, principalRow, profile, policies, err := srv.buildOAuthGrantMaterial(req, admin, *client, []string{mcpauth.ScopeOperate, mcpauth.ScopeOffline})
	if err != nil {
		t.Fatal(err)
	}
	if len(policies) != 0 {
		t.Fatalf("expected 0 redundant OAuth approval policies, got %d", len(policies))
	}
	if err := db.CreateOAuthGrantV2(ctx, grant, principalRow, profile, policies); err != nil {
		t.Fatal(err)
	}

	// 2. device_retirement.read works for OAuth admin (boundary ResourceFilter), denies restricted admin with 403/role_denied.
	adminCtx, oauthAdminPrincipal, _ := makeOAuthTestContext(srv, admin, mcpauth.AccessOperate)
	if _, err := srv.queryDeviceRetirement(adminCtx, oauthAdminPrincipal, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("OAuth admin device_retirement.read should succeed, got %v", err)
	}
	restrictedAdmin := oauthAdminPrincipal
	restrictedAdmin.ResourceFilter = json.RawMessage(`{"users":{"mode":"selected","ids":[1]}}`)
	if _, err := srv.queryDeviceRetirement(adminCtx, restrictedAdmin, json.RawMessage(`{}`)); err == nil {
		t.Fatal("restricted admin should be denied device_retirement.read")
	} else {
		res := mcpQueryErrorResult(err)
		text := res.Content[0].(*mcp.TextContent).Text
		if !strings.Contains(text, mcpauth.CodeRoleDenied) {
			t.Fatalf("expected role_denied code for device_retirement denial, got %s", text)
		}
	}

	// 3. Per-action validation in device_retirement.
	if _, err := srv.validateDeviceRetirementForAction(adminCtx, oauthAdminPrincipal, "start", json.RawMessage(`{"confirm":true}`)); err == nil {
		t.Fatal("device_retirement.start without deadline/reason should fail")
	}
	if _, err := srv.validateDeviceRetirementForAction(adminCtx, oauthAdminPrincipal, "advance", json.RawMessage(`{"confirm":true,"batch_id":1}`)); err == nil {
		t.Fatal("device_retirement.advance without phase should fail")
	}

	// 4. Empty capabilities: [] in privileged access MUST NOT grant all 4 capabilities.
	if _, err := normalizePrivilegedGrantInput(grant, admin.ID, privilegedAccessInput{Capabilities: []string{}}, []string{"1"}); err == nil {
		t.Fatal("empty capabilities slice must be rejected rather than granting all privileged capabilities")
	}

	// 5. mcpGrantStillActiveForServer rejects demoted user and out-of-boundary server.
	pg := &model.MCPPrivilegedGrant{
		OAuthGrantID:         grant.ID,
		OAuthClientID:        client.ID,
		AuthorizedUserID:     admin.ID,
		Capabilities:         []string{model.PrivilegeRemoteInteractive},
		ResourceBoundaryJSON: json.RawMessage(`{"version":1,"resources":{"server":{"selection":"selected","ids":["10"]}}}`),
		CreatedByUserID:      admin.ID,
	}
	savedPG, err := db.UpsertMCPPrivilegedGrant(ctx, *pg)
	if err != nil {
		t.Fatal(err)
	}
	if !srv.mcpGrantStillActiveForServer(ctx, grant.ID, savedPG.ID, 10) {
		t.Fatal("expected active privileged grant for server 10")
	}
	if srv.mcpGrantStillActiveForServer(ctx, grant.ID, savedPG.ID, 99) {
		t.Fatal("expected server 99 outside privileged boundary to be rejected")
	}
	// Demoting user to viewer immediately invalidates active terminal grant.
	demoted := admin
	demoted.Role = model.RoleViewer
	if err := db.UpdateUser(ctx, &demoted); err != nil {
		t.Fatal(err)
	}
	if srv.mcpGrantStillActiveForServer(ctx, grant.ID, savedPG.ID, 10) {
		t.Fatal("demoted viewer user must fail mcpGrantStillActiveForServer")
	}
	// Restore admin role.
	if err := db.UpdateUser(ctx, &admin); err != nil {
		t.Fatal(err)
	}

	// 6. stepUpPassword enforces rate limiting.
	saw429 := false
	for i := 0; i < 15; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/ui/step-up/password", bytes.NewBufferString(`{"challenge_id":"suc_none","password":"wrong"}`))
		r.RemoteAddr = "198.51.100.55:12345"
		r.Header.Set("Content-Type", "application/json")
		viewerCopy := viewer
		r = r.WithContext(context.WithValue(r.Context(), userKey, &viewerCopy))
		w := httptest.NewRecorder()
		srv.stepUpPassword(w, r)
		if w.Code == http.StatusTooManyRequests {
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected stepUpPassword to enforce rate limiting (HTTP 429)")
	}
}

func TestAuditFixesCrossDomainMCPWiring(t *testing.T) {
	srv, db, admin, _, _ := newAuditMCPTestEnv(t)
	ctx := context.Background()
	adminCtx, adminPrincipal, _ := makeOAuthTestContext(srv, admin, mcpauth.AccessOperate)

	// 1. audit.ai_reviews.create rejects mode="all" for restricted principal.
	restricted := adminPrincipal
	restricted.ResourceFilter = json.RawMessage(`{"users":{"mode":"selected","ids":[1]},"servers":{"mode":"selected","ids":[1]}}`)
	reviewInput := json.RawMessage(`{"scope":{"users":{"mode":"all"},"servers":{"mode":"all"}},"evidence_types":["connection"],"time_range":{"mode":"preset","preset":"24h"}}`)
	if _, err := srv.auditReviewCreateCandidate(ctx, restricted, reviewInput); err == nil {
		t.Fatal("restricted principal must not create AI audit review with mode=all")
	}

	// 2. settings.update validates enums and supports connection_audit_retention_days.
	if _, err := srv.settingsUpdateCandidate(ctx, json.RawMessage(`{"changes":{"server_default_mtu_mode":"bogus"}}`), false); err == nil {
		t.Fatal("invalid server_default_mtu_mode should be rejected")
	}
	if _, err := srv.settingsUpdateCandidate(ctx, json.RawMessage(`{"changes":{"server_default_time_correction_mode":"bogus"}}`), false); err == nil {
		t.Fatal("invalid server_default_time_correction_mode should be rejected")
	}
	if _, err := srv.settingsUpdateCandidate(ctx, json.RawMessage(`{"changes":{"connection_audit_retention_days":7}}`), false); err != nil {
		t.Fatalf("connection_audit_retention_days should be accepted: %v", err)
	}

	// 3. notification_channels.delete requires confirm=true.
	ch := &model.NotificationChannel{OwnerUserID: admin.ID, Name: "test-ch", Type: "webhook", ConfigJSON: `{"url":"https://example.com/hook"}`, Enabled: true}
	if err := db.CreateNotificationChannel(ctx, ch); err != nil {
		t.Fatal(err)
	}
	noConfirmRaw, _ := json.Marshal(map[string]any{"channel_id": ch.ID})
	if _, err := srv.notificationChannelByID(ctx, adminPrincipal, noConfirmRaw, true); err == nil {
		t.Fatal("notification_channels.delete without confirm=true must fail")
	}
	confirmRaw, _ := json.Marshal(map[string]any{"channel_id": ch.ID, "confirm": true})
	if _, err := srv.notificationChannelByID(ctx, adminPrincipal, confirmRaw, true); err != nil {
		t.Fatalf("notification_channels.delete with confirm=true failed: %v", err)
	}

	// 4. user_group_members.set RevisionResolver returns non-zero timestamps.
	group := &model.UserGroup{Name: "grp-rev", Role: model.RoleViewer, Enabled: true}
	if err := db.CreateUserGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	memberInput, _ := json.Marshal(map[string]any{"group_id": group.ID, "user_id": admin.ID, "enabled": true})
	draft, err := srv.automation.ValidateDraft(adminCtx, adminPrincipal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "user_group_members.set", Input: memberInput}}})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range draft.ExpectedRevisions {
		if strings.HasPrefix(v, "0001-01-01") {
			t.Fatalf("user_group_members.set returned zero timestamp for %s: %s", k, v)
		}
	}

	// 5. snell_profiles.create defaults Enabled=true when omitted.
	snellRes, err := srv.snellProfileAutomationValidate(ctx, adminPrincipal, json.RawMessage(`{"snell_profile":{"name":"default-on","version":4}}`), "snell_profiles.create")
	if err != nil {
		t.Fatal(err)
	}
	spView := snellRes.(map[string]any)["snell_profile"].(map[string]any)
	if enabled, _ := spView["enabled"].(bool); !enabled {
		t.Fatalf("snell_profiles.create should default enabled=true, got %#v", spView)
	}

	// 6. external_outbounds.create resolves effective_region_code and region_status.
	extRes, err := srv.applyExternalOutboundOperation(ctx, adminPrincipal, json.RawMessage(`{"external_outbound":{"name":"ext-sg","protocol":"socks","scope":"global","target_address":"198.51.100.20","target_port":1080,"region_mode":"manual","region_code":"SG","enabled":true}}`), "external_outbounds.create")
	if err != nil {
		t.Fatal(err)
	}
	extView := extRes.(map[string]any)["external_outbound"].(map[string]any)
	if extView["effective_region_code"] != "SG" || extView["region_status"] == "" {
		t.Fatalf("external_outbounds.create did not resolve region: %#v", extView)
	}

	// 7. servers.mtu_detect preserves server's MTUOverheadBytes when overhead_bytes is omitted.
	mtuSrv := &model.Server{Name: "mtu-srv", PublicIPv4: "203.0.113.22", MTUProbeHost: "1.1.1.1", MTUProbePort: 443, MTUOverheadBytes: 42}
	if err := db.CreateServer(ctx, mtuSrv); err != nil {
		t.Fatal(err)
	}
	mtuInput, _ := json.Marshal(map[string]any{"server_id": mtuSrv.ID})
	mtuRes, err := srv.applyMTUDetectOperation(ctx, adminPrincipal, mtuInput)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mtuRes.(map[string]any)["task"].(map[string]any)["id"].(int64)
	task, err := db.GetTask(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(task.PayloadJSON, `"overhead_bytes":42`) {
		t.Fatalf("servers.mtu_detect clobbered server overhead_bytes=42: %s", task.PayloadJSON)
	}

	// 8. Revoked bearer token in mcpPrincipalFromRequest MUST NOT fall back to stale ctx.
	staleReq := &mcp.CallToolRequest{
		Extra: &mcp.RequestExtra{Header: http.Header{"Authorization": []string{"Bearer revoked-token-xyz"}}},
	}
	if _, err := srv.mcpPrincipalFromRequest(adminCtx, staleReq); err == nil {
		t.Fatal("revoked/invalid bearer token must not fall back to stale context principal")
	}
	if _, err := srv.mcpGrantPrincipalFromRequest(adminCtx, staleReq); err == nil {
		t.Fatal("revoked/invalid bearer token must not fall back to stale context grant")
	}
}
