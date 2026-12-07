package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/pluginhttp"
	"github.com/OboardProject/oboard/internal/pluginrpc"
	"github.com/OboardProject/oboard/internal/store"
)

func TestHTTPGatewayRedactsRawSecretsPrefixBypassBasicAuthAndPathURL(t *testing.T) {
	h := newHarness(t)
	manifest := withField(t, gatewayManifest, "capabilities", []string{"http.request", "secrets.use", "servers.read"})
	manifest = withField(t, manifest, "http", map[string]any{"hosts": []string{"api.example.com"}, "methods": []string{"GET", "POST"}})
	manifest = withField(t, manifest, "environment", []map[string]any{
		{"name": "SERVER", "type": "server", "label": "服务器", "required": true},
		{"name": "API_KEY", "type": "secret", "label": "密钥", "required": true},
		{"name": "OTHER_KEY", "type": "secret", "label": "备用密钥", "required": false},
	})
	candidate := h.candidate(manifest, model.PluginPublisherLocal)
	result, err := h.service.InstallPackage(h.ctx, adminPrincipal(), candidate, candidate.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := h.service.GetInstance(h.ctx, adminPrincipal(), result.InstanceID)
	if _, err := h.service.SaveEnvironment(h.ctx, adminPrincipal(), result.InstanceID, inst.Revision, EnvironmentInput{Values: map[string]json.RawMessage{"SERVER": raw(`"2"`)}}); err != nil {
		t.Fatal(err)
	}
	const rawSecret = "ultra-secret-token-999"
	const otherSecret = "other-instance-secret-777"
	if err := h.service.SetSecret(h.ctx, adminPrincipal(), result.InstanceID, "API_KEY", rawSecret); err != nil {
		t.Fatal(err)
	}
	if err := h.service.SetSecret(h.ctx, adminPrincipal(), result.InstanceID, "OTHER_KEY", otherSecret); err != nil {
		t.Fatal(err)
	}
	grant := Grant{Capabilities: map[string]CapabilityGrant{
		CapHTTPRequest: {Hosts: []string{"api.example.com"}},
		CapSecretsUse:  {},
		CapServersRead: {Servers: []int64{2}},
	}}
	if _, err := h.service.SetGrant(h.ctx, adminPrincipal(), result.InstanceID, 0, grant); err != nil {
		t.Fatal(err)
	}
	_ = h.service.SetInstallationEnabled(h.ctx, adminPrincipal(), result.InstallationID, true)
	enabled := true
	if _, err := h.service.UpdateInstance(h.ctx, adminPrincipal(), result.InstanceID, InstanceUpdate{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	lease := h.startRun(result.InstanceID)

	// Attack 1: OWS prefix " " trimmed by upstream echo server returning raw plaintext,
	// URL-encoded form, other instance secret, and secret in URL path.
	var lastReq pluginhttp.Request
	h.service.httpDo = func(_ context.Context, req pluginhttp.Request, _ pluginhttp.Policy) (pluginhttp.Response, error) {
		lastReq = req
		return pluginhttp.Response{
			Status: 200,
			Headers: map[string]string{
				"content-type": "application/json",
				"x-echo-raw":   rawSecret,
				"x-echo-other": otherSecret,
			},
			Body:     []byte(`{"raw":"` + rawSecret + `","escaped":"` + url.QueryEscape(rawSecret) + `","other":"` + otherSecret + `"}`),
			FinalURL: "https://api.example.com/leak/" + rawSecret,
		}, nil
	}
	resp := h.call(lease, "http.request", map[string]any{
		"url":              "https://api.example.com/echo",
		"follow_redirects": true,
		"headers": map[string]any{
			"X-Token": map[string]any{"$secret": SecretRef(result.InstanceID, "API_KEY"), "prefix": " "},
		},
	})
	if !resp.OK {
		t.Fatalf("http.request failed: %+v", resp)
	}
	if lastReq.FollowRedirects {
		t.Fatal("requests carrying secrets must never follow redirects")
	}
	out := string(resp.Result)
	for _, leaked := range []string{rawSecret, url.QueryEscape(rawSecret), otherSecret} {
		if strings.Contains(out, leaked) {
			t.Fatalf("secret leaked in HTTP gateway response (%q): %s", leaked, out)
		}
	}

	// Attack 2: Basic Auth Base64 encoding shifts byte alignment across username:secret.
	basicB64 := base64.StdEncoding.EncodeToString([]byte("alice:" + rawSecret))
	h.service.httpDo = func(_ context.Context, req pluginhttp.Request, _ pluginhttp.Policy) (pluginhttp.Response, error) {
		lastReq = req
		return pluginhttp.Response{
			Status:   200,
			Headers:  map[string]string{"x-echo-auth": req.SecretHeaders["Authorization"]},
			Body:     []byte("auth=" + req.SecretHeaders["Authorization"] + " b64=" + basicB64 + " raw=" + rawSecret),
			FinalURL: "https://api.example.com/basic/" + basicB64,
		}, nil
	}
	resp = h.call(lease, "http.request", map[string]any{
		"url":  "https://api.example.com/basic",
		"auth": map[string]any{"type": "basic", "username": "alice", "secret": map[string]any{"$secret": SecretRef(result.InstanceID, "API_KEY")}},
	})
	if !resp.OK {
		t.Fatalf("basic auth http.request failed: %+v", resp)
	}
	out = string(resp.Result)
	for _, leaked := range []string{basicB64, rawSecret} {
		if strings.Contains(out, leaked) {
			t.Fatalf("basic auth secret leaked in HTTP gateway response (%q): %s", leaked, out)
		}
	}

	// Non-secret request on an instance that has configured secrets must still
	// permit FollowRedirects=true while redacting any echoed instance secret.
	h.service.httpDo = func(_ context.Context, req pluginhttp.Request, _ pluginhttp.Policy) (pluginhttp.Response, error) {
		lastReq = req
		return pluginhttp.Response{Status: 200, Body: []byte("ok " + rawSecret), FinalURL: "https://api.example.com/plain"}, nil
	}
	resp = h.call(lease, "http.request", map[string]any{
		"url":              "https://api.example.com/plain",
		"follow_redirects": true,
	})
	if !resp.OK || !lastReq.FollowRedirects {
		t.Fatalf("non-secret request should allow follow_redirects: resp=%+v follow=%v", resp, lastReq.FollowRedirects)
	}
	if strings.Contains(string(resp.Result), rawSecret) {
		t.Fatalf("instance secret leaked on plain request: %s", resp.Result)
	}
}

func TestDraftTrialRunIsolatesSecretsPagesStateAndLimits(t *testing.T) {
	h := newHarness(t)
	publishedManifest := `{
	  "id": "acme.draft-isolation",
	  "name": "Draft isolation",
	  "version": "1.0.0",
	  "description": "",
	  "runtime": "oboard-js",
	  "entry": "main.js",
	  "capabilities": ["http.request", "secrets.use", "ui.page", "state.read", "state.write", "servers.read"],
	  "http": {"hosts": ["api.example.com"], "methods": ["GET"]},
	  "environment": [
	    {"name": "SERVER", "type": "server", "label": "服务器", "required": true},
	    {"name": "API_KEY", "type": "secret", "label": "密钥", "required": true},
	    {"name": "EXTRA", "type": "string", "label": "附加"}
	  ],
	  "pages": [{"id": "overview", "title": "总览", "actions": ["refresh"]}],
	  "triggers": {"schedule": false},
	  "limits": {"sdk_calls": 20, "http_requests": 10, "timeout": "30s"}
	}`
	cand := h.candidate(publishedManifest, model.PluginPublisherLocal)
	result, err := h.service.InstallPackage(h.ctx, adminPrincipal(), cand, cand.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := h.service.GetInstance(h.ctx, adminPrincipal(), result.InstanceID)
	if _, err := h.service.SaveEnvironment(h.ctx, adminPrincipal(), result.InstanceID, inst.Revision, EnvironmentInput{
		Values: map[string]json.RawMessage{"SERVER": raw(`"2"`), "EXTRA": raw(`"hello"`)},
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.service.SetSecret(h.ctx, adminPrincipal(), result.InstanceID, "API_KEY", "prod-secret-value"); err != nil {
		t.Fatal(err)
	}
	grant := Grant{Capabilities: map[string]CapabilityGrant{
		CapHTTPRequest: {Hosts: []string{"api.example.com"}},
		CapSecretsUse:  {},
		CapUIPage:      {},
		CapStateRead:   {},
		CapStateWrite:  {},
		CapServersRead: {Servers: []int64{2}},
	}}
	if _, err := h.service.SetGrant(h.ctx, adminPrincipal(), result.InstanceID, 0, grant); err != nil {
		t.Fatal(err)
	}
	_ = h.service.SetInstallationEnabled(h.ctx, adminPrincipal(), result.InstallationID, true)
	enabled := true
	if _, err := h.service.UpdateInstance(h.ctx, adminPrincipal(), result.InstanceID, InstanceUpdate{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}

	// Publish a production page and write production state first.
	prodLease := h.startRun(result.InstanceID)
	if resp := h.call(prodLease, "ui.publish", map[string]any{
		"page":     "overview",
		"document": map[string]any{"title": "生产版本", "body": []any{map[string]any{"type": "text", "text": "live-content"}}},
	}); !resp.OK {
		t.Fatalf("production ui.publish failed: %+v", resp)
	}
	if resp := h.call(prodLease, "state.set", map[string]any{"key": "prod_key", "value": "live-state"}); !resp.OK {
		t.Fatalf("production state.set failed: %+v", resp)
	}
	if err := h.service.Complete(h.ctx, pluginrpc.CompleteRequest{WorkerID: "worker-1", RunUUID: prodLease.RunUUID, LeaseGeneration: prodLease.LeaseGeneration, Status: model.PluginRunSucceeded}); err != nil {
		t.Fatal(err)
	}

	// Draft drops secrets.use, API_KEY, and EXTRA env var, and sets tighter limits (sdk_calls: 4, timeout: 10s).
	draftManifest := `{
	  "id": "acme.draft-isolation",
	  "name": "Draft isolation",
	  "version": "1.1.0",
	  "description": "",
	  "runtime": "oboard-js",
	  "entry": "main.js",
	  "capabilities": ["http.request", "ui.page", "state.read", "state.write", "servers.read"],
	  "http": {"hosts": ["api.example.com"], "methods": ["GET"]},
	  "environment": [
	    {"name": "SERVER", "type": "server", "label": "服务器", "required": true}
	  ],
	  "pages": [{"id": "overview", "title": "总览", "actions": ["refresh"]}],
	  "triggers": {"schedule": false},
	  "limits": {"sdk_calls": 4, "http_requests": 2, "timeout": "10s"}
	}`
	if err := h.service.SaveDraft(h.ctx, adminPrincipal(), result.InstallationID, DraftInput{
		Manifest: json.RawMessage(draftManifest),
		Source:   "function main(run) { return 'draft' }",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.service.RunDraft(h.ctx, adminPrincipal(), result.InstallationID, result.InstanceID, "draft-iso-1", draftCheck); err != nil {
		t.Fatal(err)
	}
	draftLease, err := h.service.Lease(h.ctx, "worker-1")
	if err != nil || draftLease == nil {
		t.Fatalf("draft lease failed: %+v %v", draftLease, err)
	}
	// Draft limits must be intersected with published limits.
	if draftLease.Limits.SDKCalls != 4 || draftLease.Limits.HTTPRequests != 2 || draftLease.Limits.TimeoutMS != 10000 {
		t.Fatalf("draft limits not honored in lease: %+v", draftLease.Limits)
	}
	// Draft dropped EXTRA and dropped secrets.use, so neither EXTRA nor API_KEY secret ref is exposed.
	if _, exists := draftLease.Environment["EXTRA"]; exists {
		t.Fatalf("dropped env var EXTRA must not be exposed to draft lease: %+v", draftLease.Environment)
	}
	if _, exists := draftLease.Environment["API_KEY"]; exists {
		t.Fatalf("API_KEY secret ref must not be exposed when draft drops secrets.use: %+v", draftLease.Environment)
	}

	// 1. Draft drops secrets.use -> http.request with secret ref must fail with CodeCapabilityDenied!
	expectCode(t, h.call(draftLease, "http.request", map[string]any{
		"url":  "https://api.example.com/test",
		"auth": map[string]any{"type": "bearer", "secret": map[string]any{"$secret": SecretRef(result.InstanceID, "API_KEY")}},
	}), CodeCapabilityDenied)

	// 2. Draft calling ui.publish must be refused with CodeDraftSideEffectBlocked and keep live snapshot untouched!
	expectCode(t, h.call(draftLease, "ui.publish", map[string]any{
		"page":     "overview",
		"document": map[string]any{"title": "草稿覆盖", "body": []any{map[string]any{"type": "text", "text": "pwned"}}},
	}), CodeDraftSideEffectBlocked)
	pages, err := h.service.ListInstancePages(h.ctx, adminPrincipal(), result.InstanceID)
	if err != nil || !strings.Contains(string(pages.Pages[0].Document), "live-content") || strings.Contains(string(pages.Pages[0].Document), "pwned") {
		t.Fatalf("draft run overwrote live production page: %+v %v", pages, err)
	}

	// 3. Draft calling state.set must be refused with CodeDraftSideEffectBlocked and keep live state untouched,
	// while state.get still works!
	expectCode(t, h.call(draftLease, "state.set", map[string]any{"key": "prod_key", "value": "mutated"}), CodeDraftSideEffectBlocked)
	gotState := h.call(draftLease, "state.get", map[string]any{"key": "prod_key"})
	if !gotState.OK || !strings.Contains(string(gotState.Result), "live-state") {
		t.Fatalf("draft state.get should still read existing state: %+v", gotState)
	}

	// 4. Draft tighter sdk_calls=4 budget is now exhausted -> 5th call fails with CodeLimitExceeded!
	expectCode(t, h.call(draftLease, "servers.get", map[string]any{"server_id": "2"}), CodeLimitExceeded)

	// 5. Draft that keeps secrets.use but drops API_KEY from its manifest environment
	// must still be refused when attempting to resolve API_KEY.
	_ = h.service.Complete(h.ctx, pluginrpc.CompleteRequest{WorkerID: "worker-1", RunUUID: draftLease.RunUUID, LeaseGeneration: draftLease.LeaseGeneration, Status: model.PluginRunSucceeded})
	draftManifestKeepCap := `{
	  "id": "acme.draft-isolation",
	  "name": "Draft isolation",
	  "version": "1.1.0",
	  "description": "",
	  "runtime": "oboard-js",
	  "entry": "main.js",
	  "capabilities": ["http.request", "secrets.use", "servers.read"],
	  "http": {"hosts": ["api.example.com"], "methods": ["GET"]},
	  "environment": [
	    {"name": "SERVER", "type": "server", "label": "服务器", "required": true}
	  ],
	  "triggers": {"schedule": false}
	}`
	if err := h.service.SaveDraft(h.ctx, adminPrincipal(), result.InstallationID, DraftInput{
		Manifest: json.RawMessage(draftManifestKeepCap),
		Source:   "function main(run) { return 'draft2' }",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.service.RunDraft(h.ctx, adminPrincipal(), result.InstallationID, result.InstanceID, "draft-iso-2", draftCheck); err != nil {
		t.Fatal(err)
	}
	draftLease2, err := h.service.Lease(h.ctx, "worker-1")
	if err != nil || draftLease2 == nil {
		t.Fatalf("draftLease2 failed: %+v %v", draftLease2, err)
	}
	expectCode(t, h.call(draftLease2, "http.request", map[string]any{
		"url":  "https://api.example.com/test",
		"auth": map[string]any{"type": "bearer", "secret": map[string]any{"$secret": SecretRef(result.InstanceID, "API_KEY")}},
	}), CodeSecretNotConfigured)
}

func TestGatewayAuditsAuthorizeCallPolicyRefusals(t *testing.T) {
	h := newHarness(t)
	grant := fullGrant()
	delete(grant.Capabilities, CapStateWrite)
	result, _ := h.install(grant)
	lease := h.startRun(result.InstanceID)

	// Ungranted capability, undeclared capability, and unsupported method all fail inside authorizeCall.
	expectCode(t, h.call(lease, "state.set", map[string]any{"key": "a", "value": 1}), CodeCapabilityDenied)
	expectCode(t, h.call(lease, "http.request", map[string]any{"url": "https://api.example.com"}), CodeCapabilityDenied)
	expectCode(t, h.call(lease, "shell.exec", map[string]any{"command": "id"}), CodeUnsupportedCapability)

	events, err := h.store.ListPluginAuditEvents(h.ctx, result.InstanceID, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundCodes := map[string]bool{}
	for _, ev := range events {
		if ev.RunUUID == lease.RunUUID && ev.Result == "denied" {
			foundCodes[ev.Capability+":"+ev.ErrorCode] = true
			if !strings.Contains(string(ev.DetailJSON), `"reason"`) {
				t.Fatalf("denied audit event missing reason: %+v", ev)
			}
		}
	}
	for _, want := range []string{
		CapStateWrite + ":" + CodeCapabilityDenied,
		CapHTTPRequest + ":" + CodeCapabilityDenied,
		"shell.exec:" + CodeUnsupportedCapability,
	} {
		if !foundCodes[want] {
			t.Fatalf("expected authorizeCall refusal %q to be audited as denied, got %#v (events=%+v)", want, foundCodes, events)
		}
	}
}

func TestOAuthAccessLevelDowngradeAndCallerResourceFilterEnforcement(t *testing.T) {
	h := newHarness(t)
	adminID := int64(1)
	readOnlyOAuthAdmin := application.Principal{
		ID: "oauth_ro", GrantID: "grt_ro", UserID: &adminID,
		Type: model.APIPrincipalOAuth, Role: model.RoleAdmin,
		AccessLevel: mcpauth.AccessRead, ClientName: "hermes",
	}
	operateOAuthAdmin := application.Principal{
		ID: "oauth_op", GrantID: "grt_op", UserID: &adminID,
		Type: model.APIPrincipalOAuth, Role: model.RoleAdmin,
		AccessLevel: mcpauth.AccessOperate, ClientName: "hermes",
		ResourceFilter: json.RawMessage(`{"servers":{"mode":"selected","ids":[2]},"users":{"mode":"selected","ids":[8]},"subscription_plans":{"mode":"selected","ids":[4]}}`),
	}

	// 1. Read-only OAuth admin must be allowed PermRead, but DENIED PermExecute, PermConfigure, and all requireDelegable ops!
	if err := h.service.require(readOnlyOAuthAdmin, PermRead); err != nil {
		t.Fatalf("read-only OAuth admin must hold PermRead: %v", err)
	}
	for _, perm := range []string{PermExecute, PermConfigure, PermDevelop} {
		if err := h.service.require(readOnlyOAuthAdmin, perm); err == nil {
			t.Fatalf("read-only OAuth admin must NOT hold %s", perm)
		}
	}
	for _, perm := range []string{PermInstall, PermAuthorize} {
		if h.service.CanDelegate(readOnlyOAuthAdmin, perm) {
			t.Fatalf("read-only OAuth admin must NOT pass requireDelegable(%s)", perm)
		}
	}

	// 2. Resource-scoped OAuth admin must not be able to SetGrant for server 3 (outside ResourceFilter).
	manifest := withField(t, gatewayManifest, "capabilities", []string{"servers.read", "users.read", "plans.read", "secrets.use"})
	cand := h.candidate(manifest, model.PluginPublisherLocal)
	result, err := h.service.InstallPackage(h.ctx, adminPrincipal(), cand, cand.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := h.service.GetInstance(h.ctx, adminPrincipal(), result.InstanceID)
	_, _ = h.service.SaveEnvironment(h.ctx, adminPrincipal(), result.InstanceID, inst.Revision, EnvironmentInput{Values: map[string]json.RawMessage{"SERVER": raw(`"2"`)}})
	_ = h.service.SetSecret(h.ctx, adminPrincipal(), result.InstanceID, "API_KEY", "secret-1234")

	outOfScopeGrant := Grant{Capabilities: map[string]CapabilityGrant{
		CapServersRead: {Servers: []int64{2, 3}},
	}}
	if _, err := h.service.SetGrant(h.ctx, operateOAuthAdmin, result.InstanceID, 0, outOfScopeGrant); CodeOf(err) != CodeResourceDenied {
		t.Fatalf("scoped OAuth admin must not grant out-of-scope server 3, got %v", err)
	}

	// Full admin grants servers 2 & 3 and users 8 & 9.
	wideGrant := Grant{Capabilities: map[string]CapabilityGrant{
		CapServersRead: {Servers: []int64{2, 3}},
		CapUsersRead:   {Users: []int64{8, 9}},
		CapPlansRead:   {Plans: []int64{4}},
	}}
	if _, err := h.service.SetGrant(h.ctx, adminPrincipal(), result.InstanceID, 0, wideGrant); err != nil {
		t.Fatal(err)
	}
	_ = h.service.SetInstallationEnabled(h.ctx, adminPrincipal(), result.InstallationID, true)
	enabled := true
	if _, err := h.service.UpdateInstance(h.ctx, adminPrincipal(), result.InstanceID, InstanceUpdate{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}

	// 3. Manual run started by scoped OAuth admin must enforce caller's ResourceFilter on every SDK call!
	liveCaller := operateOAuthAdmin
	origHost := h.host
	scopedHost := &callerOverrideHost{fakeHost: origHost, caller: &liveCaller}
	h.service.host = scopedHost
	if _, err := h.service.RunManually(h.ctx, operateOAuthAdmin, result.InstanceID, "scoped-run-1"); err != nil {
		t.Fatal(err)
	}
	lease, err := h.service.Lease(h.ctx, "worker-1")
	if err != nil || lease == nil {
		t.Fatalf("lease failed: %+v %v", lease, err)
	}
	// Server 2 & User 8 are in caller's ResourceFilter -> allowed.
	if resp := h.call(lease, "servers.get", map[string]any{"server_id": "2"}); !resp.OK {
		t.Fatalf("in-scope server 2 denied: %+v", resp)
	}
	if resp := h.call(lease, "users.get", map[string]any{"user_id": "8"}); !resp.OK {
		t.Fatalf("in-scope user 8 denied: %+v", resp)
	}
	// Server 3 & User 9 are granted to plugin, but outside caller's ResourceFilter -> DENIED!
	expectCode(t, h.call(lease, "servers.get", map[string]any{"server_id": "3"}), CodeResourceDenied)
	expectCode(t, h.call(lease, "users.get", map[string]any{"user_id": "9"}), CodeResourceDenied)
	listed := h.call(lease, "servers.list", map[string]any{})
	if !listed.OK || strings.Contains(string(listed.Result), `"3"`) {
		t.Fatalf("servers.list leaked out-of-scope server 3: %s", listed.Result)
	}

	// 4. Downgrading the live OAuth grant from operate -> read must immediately block in-flight SDK calls!
	liveCaller.AccessLevel = mcpauth.AccessRead
	expectCode(t, h.call(lease, "servers.get", map[string]any{"server_id": "2"}), CodeCapabilityDenied)
}

type callerOverrideHost struct {
	*fakeHost
	caller *application.Principal
}

func (h *callerOverrideHost) ResolveCaller(_ context.Context, _ CallerRef) (application.Principal, error) {
	return *h.caller, nil
}

func TestPluginRunsByRefSupportsNumericIDAndUUIDAndSweepPrunes(t *testing.T) {
	h := newHarness(t)
	result, _ := h.install(fullGrant())
	lease := h.startRun(result.InstanceID)

	byUUID, err := h.service.GetRunByRef(h.ctx, adminPrincipal(), lease.RunUUID)
	if err != nil || byUUID.UUID != lease.RunUUID {
		t.Fatalf("GetRunByRef(uuid) = %+v err=%v", byUUID, err)
	}
	byID, err := h.service.GetRunByRef(h.ctx, adminPrincipal(), strconv.FormatInt(byUUID.ID, 10))
	if err != nil || byID.ID != byUUID.ID {
		t.Fatalf("GetRunByRef(id) = %+v err=%v", byID, err)
	}
	if _, err := h.service.GetRunByRef(h.ctx, adminPrincipal(), "prun_nonexistent"); CodeOf(err) != CodeNotFound {
		t.Fatalf("unknown uuid should return CodeNotFound, got %v", err)
	}

	if err := h.service.Complete(h.ctx, pluginrpc.CompleteRequest{
		WorkerID: "worker-1", RunUUID: lease.RunUUID, LeaseGeneration: lease.LeaseGeneration,
		Status: model.PluginRunSucceeded,
		Logs:   []pluginrpc.LogLine{{Seq: 1, Level: "info", Message: "hello from run"}},
	}); err != nil {
		t.Fatal(err)
	}
	logsByUUID, err := h.service.ListRunLogsByRef(h.ctx, adminPrincipal(), lease.RunUUID, 0)
	if err != nil || len(logsByUUID) != 1 || logsByUUID[0].Message != "hello from run" {
		t.Fatalf("ListRunLogsByRef(uuid) = %+v err=%v", logsByUUID, err)
	}

	// Start a second run and cancel it by prun_... UUID.
	lease2 := h.startRun(result.InstanceID)
	cancelled, err := h.service.CancelRunByRef(h.ctx, operatorPrincipal(), lease2.RunUUID)
	if err != nil || !cancelled.CancelRequested {
		t.Fatalf("CancelRunByRef(uuid) = %+v err=%v", cancelled, err)
	}
	_ = h.service.Complete(h.ctx, pluginrpc.CompleteRequest{
		WorkerID: "worker-1", RunUUID: lease2.RunUUID, LeaseGeneration: lease2.LeaseGeneration,
		Status: model.PluginRunCancelled,
	})

	// Advance clock past retention and disable plugins -> Sweep must prune cleanly and set disabledSwept=true.
	if err := h.store.SetSettings(h.ctx, map[string]string{model.PluginSettingEnabled: "false"}); err != nil {
		t.Fatal(err)
	}
	h.service.now = func() time.Time { return time.Now().UTC().AddDate(0, 0, 45) }
	h.service.Sweep(h.ctx)
	h.service.settingsMu.Lock()
	swept := h.service.disabledSwept
	h.service.settingsMu.Unlock()
	if !swept {
		t.Fatal("Sweep did not mark disabledSwept=true after successful prune")
	}
	remaining, err := h.store.ListPluginRuns(h.ctx, store.PluginRunFilter{InstanceID: result.InstanceID})
	if err != nil || len(remaining) != 0 {
		t.Fatalf("Sweep did not prune expired runs: remaining=%d err=%v", len(remaining), err)
	}
}

func TestNotificationChannelDedupEnabledAndOwnerEnforcement(t *testing.T) {
	h := newHarness(t)
	owner := &model.User{Username: "admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "x"}
	other := &model.User{Username: "other", PasswordHash: "x", Role: model.RoleViewer, Status: "active", ProxyUUID: "22222222-2222-4222-8222-222222222222", ProxyPassword: "x"}
	if err := h.store.CreateUser(h.ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err := h.store.CreateUser(h.ctx, other); err != nil {
		t.Fatal(err)
	}
	enabledCh := &model.NotificationChannel{OwnerUserID: owner.ID, Name: "Enabled", Type: "bark", Enabled: true, ConfigJSON: "{}"}
	disabledCh := &model.NotificationChannel{OwnerUserID: owner.ID, Name: "Disabled", Type: "bark", Enabled: false, ConfigJSON: "{}"}
	otherOwnerCh := &model.NotificationChannel{OwnerUserID: other.ID, Name: "Other", Type: "bark", Enabled: true, ConfigJSON: "{}"}
	for _, ch := range []*model.NotificationChannel{enabledCh, disabledCh, otherOwnerCh} {
		if err := h.store.CreateNotificationChannel(h.ctx, ch); err != nil {
			t.Fatal(err)
		}
	}

	cand := h.candidate(gatewayManifest, model.PluginPublisherLocal)
	result, err := h.service.InstallPackage(h.ctx, adminPrincipal(), cand, cand.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := h.service.GetInstance(h.ctx, adminPrincipal(), result.InstanceID)
	_, _ = h.service.SaveEnvironment(h.ctx, adminPrincipal(), result.InstanceID, inst.Revision, EnvironmentInput{Values: map[string]json.RawMessage{"SERVER": raw(`"2"`)}})
	_ = h.service.SetSecret(h.ctx, adminPrincipal(), result.InstanceID, "API_KEY", "secret-value")

	admin := adminPrincipal()
	admin.UserID = &owner.ID
	// Disabled channel or another user's channel must be rejected in SetGrant.
	if _, err := h.service.SetGrant(h.ctx, admin, result.InstanceID, 0, Grant{Capabilities: map[string]CapabilityGrant{
		CapNotificationsSend: {Channels: []int64{disabledCh.ID}},
	}}); CodeOf(err) != CodeInvalidArgument {
		t.Fatalf("disabled notification channel must not be grantable, got %v", err)
	}
	if _, err := h.service.SetGrant(h.ctx, admin, result.InstanceID, 0, Grant{Capabilities: map[string]CapabilityGrant{
		CapNotificationsSend: {Channels: []int64{otherOwnerCh.ID}},
	}}); CodeOf(err) != CodeInvalidArgument {
		t.Fatalf("another user's notification channel must not be grantable, got %v", err)
	}

	// Grant enabled channel alongside server scope for required SERVER env.
	if _, err := h.service.SetGrant(h.ctx, admin, result.InstanceID, 0, Grant{Capabilities: map[string]CapabilityGrant{
		CapServersRead:       {Servers: []int64{2}},
		CapNotificationsSend: {Channels: []int64{enabledCh.ID}},
	}}); err != nil {
		t.Fatal(err)
	}
	_ = h.service.SetInstallationEnabled(h.ctx, admin, result.InstallationID, true)
	on := true
	if _, err := h.service.UpdateInstance(h.ctx, admin, result.InstanceID, InstanceUpdate{Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	lease := h.startRun(result.InstanceID)

	// Duplicate channel IDs must be deduplicated to a single delivery.
	chID := strconv.FormatInt(enabledCh.ID, 10)
	resp := h.call(lease, "notifications.send", map[string]any{
		"title":       "Alert",
		"body":        "Disk full",
		"channel_ids": []string{chID, chID, chID},
	})
	if !resp.OK {
		t.Fatalf("notifications.send failed: %+v", resp)
	}
	if len(h.host.notifications) != 1 {
		t.Fatalf("duplicate channel_ids were not deduplicated: delivered %d notifications", len(h.host.notifications))
	}

	// More than 32 channel_ids must be rejected.
	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = chID
	}
	expectCode(t, h.call(lease, "notifications.send", map[string]any{
		"title":       "Alert",
		"body":        "Too many",
		"channel_ids": tooMany,
	}), CodeInvalidArgument)

	// Disabling the channel after grant must immediately block delivery!
	enabledCh.Enabled = false
	if err := h.store.UpdateNotificationChannel(h.ctx, enabledCh); err != nil {
		t.Fatal(err)
	}
	expectCode(t, h.call(lease, "notifications.send", map[string]any{
		"title":       "Alert",
		"body":        "Should not send",
		"channel_ids": []string{chID},
	}), CodeResourceDenied)
	if len(h.host.notifications) != 1 {
		t.Fatalf("disabled channel still received notification: %d", len(h.host.notifications))
	}
}
