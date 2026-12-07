package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func openAuditServerTestEnv(t *testing.T) (*store.Store, *Server, http.Handler, string) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	srv := newTestServer(db, "audit-server-test-secret", "")
	t.Cleanup(srv.Close)
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{
		"username": "admin",
		"password": "very-secure-password",
	}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{
		"username": "admin",
		"password": "very-secure-password",
	}, http.StatusOK)
	return db, srv, h, login["token"].(string)
}

func TestAuditFixesServerPublicSettingsAllowlistAndTypedValues(t *testing.T) {
	db, srv, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	seed := map[string]string{
		"telegram_bot_config":                             "v1:ciphertext-bot-secret",
		"controller_backup_secret_config":                 "v1:ciphertext-backup-secret",
		"system.bootstrap_admin_user_id":                  "1",
		"system.config_version_sequence":                  "42",
		"migration.legacy_v1":                             "done",
		"scripts.retired_task":                            "legacy-script-payload",
		"plugins.internal_flag":                           "secret",
		"account_audit_policy_v1":                         `{"internal":true}`,
		"controller_backup_schedule":                      `{"enabled":true}`,
		"audit_enabled":                                   "true",
		"subscription_audit_enabled":                      "false",
		"connection_audit_enabled":                        "true",
		"certificate_auto_match_enabled":                  "false",
		"certificate_auto_issue_google_eab_credential_id": "7",
		"server_default_tcp_tuning_enabled":               "false",
		"server_metric_hourly_retention_days":             "45",
		"server_metric_daily_retention_days":              "120",
		"latency_rollup_retention_days":                   "60",
		"connection_audit_retention_days":                 "14",
		"controller_log_max_mb":                           "64",
		"controller_log_backups":                          "9",
		"notification_server_offline_after_seconds":       "120",
		"notification_server_online_after_seconds":        "30",
		"notification_server_merge_offline":               "false",
		"controller_url":                                  "https://panel.example.com/",
	}
	if err := db.SetSettings(ctx, seed); err != nil {
		t.Fatal(err)
	}

	items, err := db.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pub := srv.publicSettingsValues(ctx, items)

	for _, forbidden := range []string{
		"telegram_bot_config",
		"controller_backup_secret_config",
		"system.bootstrap_admin_user_id",
		"system.config_version_sequence",
		"migration.legacy_v1",
		"scripts.retired_task",
		"plugins.internal_flag",
		"account_audit_policy_v1",
		"controller_backup_schedule",
	} {
		if _, leaked := pub[forbidden]; leaked {
			t.Fatalf("publicSettingsValues leaked forbidden key %q: %#v", forbidden, pub[forbidden])
		}
	}

	// Verify typed values (no stringified bool/int overwrites).
	if got, ok := pub["audit_enabled"].(bool); !ok || !got {
		t.Fatalf("audit_enabled = %#v (%T), want bool true", pub["audit_enabled"], pub["audit_enabled"])
	}
	if got, ok := pub["subscription_audit_enabled"].(bool); !ok || got {
		t.Fatalf("subscription_audit_enabled = %#v (%T), want bool false", pub["subscription_audit_enabled"], pub["subscription_audit_enabled"])
	}
	if got, ok := pub["certificate_auto_match_enabled"].(bool); !ok || got {
		t.Fatalf("certificate_auto_match_enabled = %#v (%T), want bool false", pub["certificate_auto_match_enabled"], pub["certificate_auto_match_enabled"])
	}
	if got, ok := pub[settingServerDefaultTCPTuningEnabled].(bool); !ok || got {
		t.Fatalf("server_default_tcp_tuning_enabled = %#v (%T), want bool false", pub[settingServerDefaultTCPTuningEnabled], pub[settingServerDefaultTCPTuningEnabled])
	}
	if got, ok := pub[settingNotificationServerMergeOffline].(bool); !ok || got {
		t.Fatalf("notification_server_merge_offline = %#v (%T), want bool false", pub[settingNotificationServerMergeOffline], pub[settingNotificationServerMergeOffline])
	}
	if got, ok := pub[settingCertificateAutoIssueGoogleEABCredential].(int64); !ok || got != 7 {
		t.Fatalf("certificate_auto_issue_google_eab_credential_id = %#v (%T), want int64(7)", pub[settingCertificateAutoIssueGoogleEABCredential], pub[settingCertificateAutoIssueGoogleEABCredential])
	}
	for key, want := range map[string]int{
		settingMetricHourlyRetentionDays:      45,
		settingMetricDailyRetentionDays:       120,
		settingLatencyRollupRetentionDays:     60,
		settingConnectionAuditRetentionDays:   14,
		"controller_log_max_mb":               64,
		"controller_log_backups":              9,
		settingNotificationServerOfflineAfter: 120,
		settingNotificationServerOnlineAfter:  30,
	} {
		if got, ok := pub[key].(int); !ok || got != want {
			t.Fatalf("%s = %#v (%T), want int(%d)", key, pub[key], pub[key], want)
		}
	}

	// Verify HTTP endpoint omits secrets too.
	resp := request(t, h, http.MethodGet, "/api/v1/ui/settings", token, nil, http.StatusOK)
	settingsMap := resp["settings"].(map[string]any)
	if _, leaked := settingsMap["telegram_bot_config"]; leaked {
		t.Fatal("GET /api/v1/ui/settings leaked telegram_bot_config")
	}
	if settingsMap["server_default_tcp_tuning_enabled"] != false {
		t.Fatalf("GET /api/v1/ui/settings server_default_tcp_tuning_enabled = %#v", settingsMap["server_default_tcp_tuning_enabled"])
	}
}

func TestAuditFixesServerMultiHeaderClientIPHTTPSAndOriginScheme(t *testing.T) {
	_, srv, h, _ := openAuditServerTestEnv(t)

	// Multi-header X-Forwarded-For spoofing: attacker sends first header, trusted proxy appends second header.
	req := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/v1/ui/settings", nil)
	req.RemoteAddr = "127.0.0.1:44321"
	req.Header.Add("X-Forwarded-For", "1.2.3.4")
	req.Header.Add("X-Forwarded-For", "198.51.100.77")
	if got := clientIP(req); got != "198.51.100.77" {
		t.Fatalf("clientIP with multi-header X-Forwarded-For = %q, want 198.51.100.77", got)
	}

	// Multi-header X-Forwarded-Proto spoofing: attacker sends https first, trusted proxy appends http.
	reqProto := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/v1/ui/settings", nil)
	reqProto.RemoteAddr = "127.0.0.1:44321"
	reqProto.Header.Add("X-Forwarded-Proto", "https")
	reqProto.Header.Add("X-Forwarded-Proto", "http")
	if requestUsesHTTPS(reqProto) {
		t.Fatal("requestUsesHTTPS trusted spoofed first X-Forwarded-Proto header instead of proxy-appended last header")
	}
	reqProto2 := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/v1/ui/settings", nil)
	reqProto2.RemoteAddr = "127.0.0.1:44321"
	reqProto2.Header.Add("X-Forwarded-Proto", "http")
	reqProto2.Header.Add("X-Forwarded-Proto", "https")
	if !requestUsesHTTPS(reqProto2) {
		t.Fatal("requestUsesHTTPS missed proxy-appended https X-Forwarded-Proto header")
	}

	// originAllowed must verify scheme as well as host.
	httpsReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/v1/ui/settings", nil)
	httpsReq.TLS = &tls.ConnectionState{}
	httpsReq.Host = "panel.example.com"
	if srv.originAllowed(httpsReq, "http://panel.example.com") {
		t.Fatal("originAllowed accepted http:// origin on https:// panel")
	}
	if !srv.originAllowed(httpsReq, "https://panel.example.com") {
		t.Fatal("originAllowed rejected matching https:// origin")
	}
	if srv.originAllowed(httpsReq, "https://panel.example.com/extra-path") {
		t.Fatal("originAllowed accepted origin with path")
	}
	plainReq := httptest.NewRequest(http.MethodGet, "http://panel.example.com/api/v1/ui/settings", nil)
	plainReq.Host = "panel.example.com"
	if srv.originAllowed(plainReq, "https://panel.example.com") {
		t.Fatal("originAllowed accepted https:// origin on http:// panel")
	}

	// requestLogPath must redact /api/v1/ui/subscriptions/<token>.
	if got := requestLogPath("/api/v1/ui/subscriptions/secret-token-xyz"); got != "/api/v1/ui/subscriptions/[redacted]" {
		t.Fatalf("requestLogPath leaked UI subscription token: %q", got)
	}
	if got := requestLogPath("/api/v1/subscriptions/secret-token-xyz"); got != "/api/v1/subscriptions/[redacted]" {
		t.Fatalf("requestLogPath leaked subscription token: %q", got)
	}

	// OPTIONS /api/v1/mcp with forbidden origin must get 403, not 204.
	optReq := httptest.NewRequest(http.MethodOptions, "http://panel.example.com/api/v1/mcp", nil)
	optReq.Host = "panel.example.com"
	optReq.Header.Set("Origin", "https://evil.example.com")
	optRec := httptest.NewRecorder()
	h.ServeHTTP(optRec, optReq)
	if optRec.Code != http.StatusForbidden {
		t.Fatalf("OPTIONS /api/v1/mcp with forbidden Origin returned %d, want 403", optRec.Code)
	}
}

func TestAuditFixesServerSettingsRetentionUnnestedAndContinueDisconnectedWake(t *testing.T) {
	db, _, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	// Update retention fields WITHOUT sending server_monitoring_retention_days.
	resp := request(t, h, http.MethodPatch, "/api/v1/ui/settings", token, map[string]any{
		"server_metric_hourly_retention_days": 30,
		"server_metric_daily_retention_days":  180,
		"latency_rollup_retention_days":       45,
	}, http.StatusOK)
	settingsMap := resp["settings"].(map[string]any)
	if int(settingsMap["server_metric_hourly_retention_days"].(float64)) != 30 ||
		int(settingsMap["server_metric_daily_retention_days"].(float64)) != 180 ||
		int(settingsMap["latency_rollup_retention_days"].(float64)) != 45 {
		t.Fatalf("retention settings dropped when server_monitoring_retention_days omitted: %#v", settingsMap)
	}

	// Enrolled server with already-evaluated authorization state should become stale immediately when continue_when_disconnected toggles.
	srvNode := &model.Server{
		Name: "auth-wake-edge", AgentID: "agent-auth-wake", AgentTokenHash: security.HashSecret("tok-auth-wake"),
		ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, srvNode); err != nil {
		t.Fatal(err)
	}
	rev, err := db.RoutingCacheRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.EvaluateAuthorizationDesired(ctx, srvNode.ID, rev, "digest-1", []string{"u1"}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	request(t, h, http.MethodPatch, "/api/v1/ui/settings", token, map[string]any{
		"agent_continue_when_disconnected": true,
	}, http.StatusOK)
	stale, err := db.StaleAuthorizationServerIDs(ctx, rev)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range stale {
		if id == srvNode.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("toggling agent_continue_when_disconnected did not mark server %d stale for authorization sync (stale=%v)", srvNode.ID, stale)
	}
}

func TestAuditFixesServerChangesetRedactionAndServicePrincipalAdminCheck(t *testing.T) {
	db, srv, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	// Non-admin owner cannot create a service principal.
	opUser := model.User{ID: 99, Username: "op", Role: model.RoleOperator}
	if _, err := srv.newServicePrincipal(opUser, "op-sa", []string{"*"}, json.RawMessage(`{}`), nil, 60, 4, nil); err == nil {
		t.Fatal("newServicePrincipal allowed RoleOperator to create a service account")
	}

	// Create changeset containing sealed telegram bot_token and verify GET redacts it.
	admin, err := db.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	principal := application.HumanPrincipal(*admin, model.RoleAdmin, netip.MustParseAddr("127.0.0.1"))
	secretToken := "123456789:SUPER_SECRET_TELEGRAM_TOKEN"
	cs, err := srv.automation.Create(ctx, principal, automation.CreateRequest{
		IdempotencyKey: "audit-test-redact-1",
		Reason:         "configure telegram bot",
		Operations: []automation.OperationRequest{{
			Capability: "telegram_bot.update",
			Input:      json.RawMessage(fmt.Sprintf(`{"enabled":true,"bot_token":%q}`, secretToken)),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	resp := request(t, h, http.MethodGet, "/api/v1/changesets/"+cs.ID, token, nil, http.StatusOK)
	rawBytes, _ := json.Marshal(resp)
	rawText := string(rawBytes)
	if strings.Contains(rawText, secretToken) || strings.Contains(rawText, "sealed:v1:") {
		t.Fatalf("GET /api/v1/changesets/:id leaked secret or sealed ciphertext: %s", rawText)
	}
	if !strings.Contains(rawText, "[REDACTED]") {
		t.Fatalf("GET /api/v1/changesets/:id did not redact bot_token: %s", rawText)
	}
}

func TestAuditFixesServerPatchServerRawChangedFieldsIntent(t *testing.T) {
	db, _, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	node := &model.Server{
		Name: "patch-intent-edge", AgentID: "agent-patch", AgentTokenHash: security.HashSecret("tok-patch"),
		ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}

	// Patch ONLY a tracked field ("listen_ip") with an actual value change via REST.
	resp := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", node.ID), token, map[string]any{
		"listen_ip": "127.0.0.1",
	}, http.StatusOK)
	opID, _ := resp["operation_id"].(string)
	if opID == "" {
		t.Fatal("tracked listen_ip change PATCH did not record configuration operation_id")
	}
	op, err := db.GetTaskOperation(ctx, opID, []int64{node.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(op.Targets) != 1 || op.Targets[0].State != "pending" || op.Targets[0].CauseCode != "tracked_fields_only" {
		t.Fatalf("single tracked field PATCH got targets %+v, want pending/tracked_fields_only", op.Targets)
	}

	// Patch ONLY an untracked metadata field ("name") — must classify as local_saved, NOT partial_scope.
	resp2 := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", node.ID), token, map[string]any{
		"name": "patch-intent-edge-renamed",
	}, http.StatusOK)
	opID2, _ := resp2["operation_id"].(string)
	if opID2 == "" {
		t.Fatal("name-only PATCH did not record configuration operation_id")
	}
	op2, err := db.GetTaskOperation(ctx, opID2, []int64{node.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(op2.Targets) != 1 || op2.Targets[0].CauseCode != "local_saved" {
		t.Fatalf("untracked name-only PATCH got targets %+v, want cause_code=local_saved (not partial_scope)", op2.Targets)
	}

	// Patch BOTH a tracked field and an untracked field — should classify as partial_scope.
	resp3 := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/servers/%d", node.ID), token, map[string]any{
		"listen_ip": "0.0.0.0",
		"name":      "patch-intent-edge-mixed",
	}, http.StatusOK)
	opID3, _ := resp3["operation_id"].(string)
	op3, err := db.GetTaskOperation(ctx, opID3, []int64{node.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(op3.Targets) != 1 || op3.Targets[0].CauseCode != "partial_scope" {
		t.Fatalf("mixed tracked+untracked PATCH got targets %+v, want cause_code=partial_scope", op3.Targets)
	}
}

func TestAuditFixesServerDirectDeployUpdatesSyncState(t *testing.T) {
	db, srv, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	node := &model.Server{
		Name: "direct-deploy-edge", AgentID: "agent-direct", AgentTokenHash: security.HashSecret("tok-direct"),
		EntryAddress: "203.0.113.10", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0",
		PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	resp := request(t, h, http.MethodPost, "/api/v1/ui/deployments/apply", token, map[string]any{"server_id": node.ID}, http.StatusAccepted)
	version := int64(resp["config_version"].(float64))

	state, err := db.ConfigurationSyncState(ctx, node.ID)
	if err != nil {
		t.Fatalf("ConfigurationSyncState after manual deploy: %v", err)
	}
	if state.LastConfigVersion != version || state.State != "queued" {
		t.Fatalf("sync state after manual deploy = %+v, want state=queued last_config_version=%d", state, version)
	}

	// When the agent reports the task succeeded, sync state transitions cleanly to synced (no drift).
	tasks, err := db.ListTasks(ctx, 10)
	if err != nil || len(tasks) == 0 {
		t.Fatalf("ListTasks err=%v len=%d", err, len(tasks))
	}
	srv.recordConfigurationTaskResult(ctx, tasks[0], "succeeded", `{"ok":true}`)
	state, err = db.ConfigurationSyncState(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.State != "synced" || state.LastConfigVersion != version {
		t.Fatalf("sync state after result = %+v, want state=synced last_config_version=%d", state, version)
	}
}

func TestAuditFixesServerRoutingConfigWithoutProxyPathsOrderAndImmutability(t *testing.T) {
	tplID := int64(77)
	origPaths := []model.ProxyPath{
		{ID: 1, Name: "kept"},
		{ID: 2, Name: "ignored-branch", TemplateID: &tplID},
	}
	origRules := []model.RoutingRule{
		{ID: 10, Action: model.RouteActionDirect},
		{ID: 11, Action: model.RouteActionFamilySplit, FamilySplitTemplateID: &tplID},
	}
	data := store.FullRoutingConfig{
		ProxyPaths:   append([]model.ProxyPath(nil), origPaths...),
		RoutingRules: append([]model.RoutingRule(nil), origRules...),
	}
	origPathsBacking := data.ProxyPaths
	origRulesBacking := data.RoutingRules

	filtered := routingConfigWithoutProxyPaths(data, map[int64]bool{2: true})
	if len(filtered.ProxyPaths) != 1 || filtered.ProxyPaths[0].ID != 1 {
		t.Fatalf("filtered ProxyPaths = %+v, want only path 1", filtered.ProxyPaths)
	}
	if len(filtered.RoutingRules) != 1 || filtered.RoutingRules[0].ID != 10 {
		t.Fatalf("family_split rule touching ignored branch was not excluded: %+v", filtered.RoutingRules)
	}
	// Original backing slices must remain untouched.
	if len(origPathsBacking) != 2 || origPathsBacking[1].ID != 2 {
		t.Fatalf("caller ProxyPaths backing array was mutated: %+v", origPathsBacking)
	}
	if len(origRulesBacking) != 2 || origRulesBacking[1].ID != 11 {
		t.Fatalf("caller RoutingRules backing array was mutated: %+v", origRulesBacking)
	}
}

func TestAuditFixesServerDNSListsFilterPrivateAndExitRegionsAndValidation(t *testing.T) {
	db, srv, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	// 1. Live Anomaly #12: server-owned custom DNS list must NOT appear in GET /api/v1/ui/dns-lists or /dns-lists/{id}.
	node := &model.Server{
		Name: "dns-owner", EntryAddress: "203.0.113.20", PublicIPv4: "203.0.113.20",
		RegionMode: "manual", RegionCode: "JP",
		ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	privateList := &model.DNSList{
		Name: "@server/dns-owner/bootstrap", Kind: model.DNSListBootstrap,
		OwnerServerID: node.ID, Enabled: true,
		Candidates: []model.DNSCandidate{{Tag: "c1", Transport: model.DNSTransportUDP, Server: "1.1.1.1", Port: 53}},
	}
	if err := db.CreateDNSList(ctx, privateList); err != nil {
		t.Fatal(err)
	}
	listResp := request(t, h, http.MethodGet, "/api/v1/ui/dns-lists", token, nil, http.StatusOK)
	for _, raw := range listResp["dns_lists"].([]any) {
		item := raw.(map[string]any)
		if int64(item["id"].(float64)) == privateList.ID {
			t.Fatalf("GET /api/v1/ui/dns-lists exposed server-owned private list %d", privateList.ID)
		}
	}
	request(t, h, http.MethodGet, fmt.Sprintf("/api/v1/ui/dns-lists/%d", privateList.ID), token, nil, http.StatusNotFound)

	// 2. Live Anomaly #16: UI bootstrap & external/proxy-path endpoints resolve exit regions.
	ext := &model.ExternalOutbound{
		Name: "ext-jp", Protocol: model.ProtocolSocks, Scope: model.ExternalOutboundScopeGlobal,
		RegionMode: "manual", RegionCode: "JP",
		TargetAddress: "203.0.113.55", TargetPort: 1080, ConfigJSON: `{"version":"5"}`, Enabled: true,
	}
	if err := db.CreateExternalOutbound(ctx, ext); err != nil {
		t.Fatal(err)
	}
	bootExt := request(t, h, http.MethodGet, "/api/v1/ui/page-data?page=external-outbounds", token, nil, http.StatusOK)
	extItems := bootExt["external_outbounds"].([]any)
	if len(extItems) == 0 || extItems[0].(map[string]any)["effective_region_code"] != "JP" {
		t.Fatalf("page-data?page=external-outbounds did not resolve effective_region_code: %#v", extItems)
	}
	bootRouting := request(t, h, http.MethodGet, "/api/v1/ui/page-data?page=routing", token, nil, http.StatusOK)
	routingExts := bootRouting["external_outbounds"].([]any)
	if len(routingExts) == 0 || routingExts[0].(map[string]any)["effective_region_code"] != "JP" {
		t.Fatalf("page-data?page=routing did not resolve effective_region_code: %#v", routingExts)
	}
	// Also verify proxy-path exit region resolution on GET /api/v1/ui/proxy-paths and page-data?page=routing.
	inb := &model.Inbound{
		ServerID: node.ID, Name: "jp-vless", Protocol: model.ProtocolVLESS,
		ListenIP: "0.0.0.0", Port: 10001, EntryIPMode: "ipv4", ConfigJSON: `{}`, Enabled: true,
	}
	if err := db.CreateInbound(ctx, inb); err != nil {
		t.Fatal(err)
	}
	pp := &model.ProxyPath{Kind: model.ProxyPathKindDirect, Name: "pp-jp", InboundID: inb.ID, Secret: "pp-jp-secret", Enabled: true}
	if err := db.CreateProxyPath(ctx, pp); err != nil {
		t.Fatal(err)
	}
	ppList := request(t, h, http.MethodGet, "/api/v1/ui/proxy-paths", token, nil, http.StatusOK)
	ppItems := ppList["proxy_paths"].([]any)
	if len(ppItems) == 0 || ppItems[0].(map[string]any)["effective_exit_region_code"] != "JP" {
		t.Fatalf("GET /api/v1/ui/proxy-paths did not resolve effective_exit_region_code: %#v", ppItems)
	}
	bootRouting2 := request(t, h, http.MethodGet, "/api/v1/ui/page-data?page=routing", token, nil, http.StatusOK)
	routingPPs := bootRouting2["proxy_paths"].([]any)
	if len(routingPPs) == 0 || routingPPs[0].(map[string]any)["effective_exit_region_code"] != "JP" {
		t.Fatalf("page-data?page=routing did not resolve proxy_paths effective_exit_region_code: %#v", routingPPs)
	}

	// 3. Snell PSK nil bug & Tunnel default type nil bug.
	snellCfg, err := applyInboundConfigDefaults(model.ProtocolSnell, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	var snellParsed map[string]any
	if err := json.Unmarshal([]byte(snellCfg), &snellParsed); err != nil {
		t.Fatal(err)
	}
	if psk, _ := snellParsed["psk"].(string); psk == "" || psk == "<nil>" {
		t.Fatalf("Snell PSK auto-generation broken: %q", psk)
	}

	step := &model.ProxyPathStep{NodeType: model.ProxyPathStepServerInbound}
	tunnelCfg := map[string]any{"ssh_port": 2222}
	if err := normalizeProxyPathTunnelConfig(step, tunnelCfg); err != nil {
		t.Fatalf("normalizeProxyPathTunnelConfig rejected omitted type: %v", err)
	}
	if !strings.Contains(step.ConfigJSON, `"type":"ssh"`) {
		t.Fatalf("normalizeProxyPathTunnelConfig did not default to ssh: %s", step.ConfigJSON)
	}

	// 4. ExternalOutbound raw config_json bypass & unsafe host validation.
	badType := &model.ExternalOutbound{
		Name: "bad-type", Protocol: model.ProtocolVLESS, Scope: model.ExternalOutboundScopeGlobal,
		TargetAddress: "edge.example.com", TargetPort: 443, ConfigJSON: `{"type":"direct"}`, Enabled: true,
	}
	if err := srv.validateExternalOutbound(ctx, badType); err == nil {
		t.Fatal("validateExternalOutbound accepted mismatched raw type 'direct' on vless external outbound")
	}
	badHost := &model.ExternalOutbound{
		Name: "bad-host", Protocol: model.ProtocolVLESS, Scope: model.ExternalOutboundScopeGlobal,
		TargetAddress: "-oProxyCommand=evil", TargetPort: 443, ConfigJSON: `{}`, Enabled: true,
	}
	if err := srv.validateExternalOutbound(ctx, badHost); err == nil {
		t.Fatal("validateExternalOutbound accepted unsafe option-like target_address")
	}

	// 5. Operator mutating non-existent user returns 404 (not 500).
	request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{
		"username": "op-user", "password": "operator-password-123", "role": "operator", "status": "active",
	}, http.StatusCreated)
	opLogin := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{
		"username": "op-user", "password": "operator-password-123",
	}, http.StatusOK)
	opToken := opLogin["token"].(string)
	request(t, h, http.MethodPatch, "/api/v1/ui/users/999999", opToken, map[string]any{"status": "disabled"}, http.StatusNotFound)
}

func TestAuditFixesServerAgentConfigUninstallCertRecoveryAndSubscriptionBurnOrder(t *testing.T) {
	db, srv, h, token := openAuditServerTestEnv(t)
	ctx := context.Background()

	// 1. agentUninstallSupported compares against fixed agentBuildMinUninstall, not version.AgentBuild.
	if !agentUninstallSupported(&model.Server{AgentBuild: "20260821000000"}) {
		t.Fatal("agentUninstallSupported rejected 20260821000000")
	}
	if agentUninstallSupported(&model.Server{AgentBuild: "20260801000000"}) {
		t.Fatal("agentUninstallSupported accepted legacy build 20260801000000")
	}
	if !agentUninstallSupported(&model.Server{AgentBuild: ""}) || !agentUninstallSupported(&model.Server{AgentBuild: "dev"}) {
		t.Fatal("agentUninstallSupported rejected empty/dev build")
	}

	// 2. serverAgentConfig rejects non-string types on string settings.
	node := &model.Server{
		Name: "cfg-edge", AgentID: "agent-cfg", AgentTokenHash: security.HashSecret("tok-cfg"),
		ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	request(t, h, http.MethodPost, fmt.Sprintf("/api/v1/ui/servers/%d/agent-config", node.ID), token, map[string]any{
		"controller_url": 12345,
	}, http.StatusBadRequest)
	request(t, h, http.MethodPost, fmt.Sprintf("/api/v1/ui/servers/%d/agent-config", node.ID), token, map[string]any{
		"reload_command": []string{"sh", "-c", "id"},
	}, http.StatusBadRequest)

	// 3. Certificate HTTP-01 failure recovers usable cert back to ready, and server deletion unsticks issuing cert.
	certPEM, keyPEM := generateSelfSignedTestCert(t, "renew.example.com")
	encKey, err := security.EncryptSecret(srv.sessionSecret, "certificate-private-key", keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	usableCert := &model.Certificate{
		Name: "usable-http01", PrimaryDomain: "renew.example.com", Domains: []string{"renew.example.com"},
		ChallengeType: model.CertificateChallengeHTTP, IssuanceServerID: &node.ID, ACMECA: "letsencrypt",
		Status: model.CertificateStatusIssuing, CertificatePEM: certPEM, FullchainPEM: certPEM, PrivateKeyEncrypted: encKey,
	}
	if err := db.CreateCertificate(ctx, usableCert); err != nil {
		t.Fatal(err)
	}
	payloadJSON, _ := json.Marshal(model.IssueCertificateHTTPTaskPayload{CertificateID: usableCert.ID, Domains: usableCert.Domains})
	task := &model.AgentTask{ServerID: node.ID, Type: model.AgentTaskTypeIssueCertificateHTTP, PayloadJSON: string(payloadJSON), Status: "running", ConfigVersion: 1, Nonce: "n1"}
	if err := db.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	srv.handleTaskTerminalFailure(ctx, *task, `{"error":"temporary CA timeout"}`)
	reloaded, err := db.GetCertificate(ctx, usableCert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Status != model.CertificateStatusReady || !strings.Contains(reloaded.LastError, "temporary CA timeout") {
		t.Fatalf("usable cert after HTTP-01 renewal timeout = status=%q last_error=%q, want ready + error", reloaded.Status, reloaded.LastError)
	}

	// Brand-new issuing cert (no usable material) recovers to failed when issuance server is deleted.
	freshCert := &model.Certificate{
		Name: "fresh-http01", PrimaryDomain: "fresh.example.com", Domains: []string{"fresh.example.com"},
		ChallengeType: model.CertificateChallengeHTTP, IssuanceServerID: &node.ID, ACMECA: "letsencrypt",
		Status: model.CertificateStatusIssuing,
	}
	if err := db.CreateCertificate(ctx, freshCert); err != nil {
		t.Fatal(err)
	}
	srv.recoverIssuingCertificatesForServer(ctx, node.ID)
	reloadedFresh, err := db.GetCertificate(ctx, freshCert.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloadedFresh.Status != model.CertificateStatusFailed {
		t.Fatalf("fresh issuing cert after server deletion = %q, want failed", reloadedFresh.Status)
	}

	// 4. Subscription workspace revision changes immediately when private node changes.
	admin, err := db.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.EnsureNodeWorkspaceDefaultsForUser(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	out, err := db.GetDefaultSubscriptionOutput(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	revBefore, err := srv.subscriptionWorkspaceRevision(ctx, admin.ID, out)
	if err != nil || revBefore == "" {
		t.Fatalf("subscriptionWorkspaceRevision before = %q, err=%v", revBefore, err)
	}
	manualGroup := &model.NodeGroup{UserID: admin.ID, Kind: model.NodeGroupManual, Name: "Private"}
	if err := db.CreateNodeGroup(ctx, manualGroup); err != nil {
		t.Fatal(err)
	}
	if err := db.AddManualImportedNodes(ctx, admin.ID, manualGroup.ID, []model.ImportedNode{{
		UserID: admin.ID, GroupID: manualGroup.ID, Protocol: model.PrivateProtocolTrojan,
		Name: "P1", Fingerprint: "fp-cache-1", ConfigEncrypted: "enc-v1", Enabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	revAfter, err := srv.subscriptionWorkspaceRevision(ctx, admin.ID, out)
	if err != nil || revAfter == revBefore {
		t.Fatalf("subscriptionWorkspaceRevision did not change after adding private node: before=%q after=%q err=%v", revBefore, revAfter, err)
	}
}

func TestAuditFixesServerLinuxInstallAndSelfUpdateScripts(t *testing.T) {
	installScript := testAgentInstallScript(t)
	selfUpdateScript := testAgentSelfUpdateScript(t)
	shell := testPOSIXShell(t)

	// 1. Both rendered scripts pass POSIX `sh -n` syntax validation.
	for name, script := range map[string]string{"agentInstallScript": installScript, "agentSelfUpdateScript": selfUpdateScript} {
		cmd := exec.Command(shell, "-n")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s failed POSIX sh -n: %v\n%s", name, err, out)
		}
	}

	// 2. ALLOW_PANEL_UPDATE / UPDATE_SOURCE defaults honor TARGET_DEV (stable -> github, dev -> panel).
	policyHarness := strings.Join([]string{
		"set -eu",
		extractShellFunction(t, installScript, "resolve_update_policy"),
		"ALLOW_PANEL_UPDATE=; UPDATE_SOURCE=; TARGET_DEV=false; resolve_update_policy",
		`[ "$ALLOW_PANEL_UPDATE_BOOL" = false ] && [ "$UPDATE_SOURCE" = github ]`,
		"ALLOW_PANEL_UPDATE=; UPDATE_SOURCE=; TARGET_DEV=true; resolve_update_policy",
		`[ "$ALLOW_PANEL_UPDATE_BOOL" = true ] && [ "$UPDATE_SOURCE" = panel ]`,
		"echo policy-ok",
	}, "\n")
	if out, err := exec.Command(shell, "-c", policyHarness).CombinedOutput(); err != nil || !strings.Contains(string(out), "policy-ok") {
		t.Fatalf("resolve_update_policy check failed: %v\n%s", err, out)
	}

	// 3. Stealth resolve_agent_install_dir sets neutral STATE_DIR (never /var/lib/oboard-agent).
	reuseDir := filepath.Join(t.TempDir(), "stealth-state")
	if err := os.MkdirAll(reuseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stealthDirHarness := strings.Join([]string{
		"set -eu",
		extractShellFunction(t, installScript, "resolve_agent_install_dir"),
		"mkdir() { :; }",
		"mktemp() { printf '/opt/.install.abc123\\n'; }",
		"ACTION=install; STEALTH_MODE=1; STATE_DIR=/var/lib/oboard-agent; STEALTH_STATE_DIR=/nonexistent-stealth-state",
		"resolve_agent_install_dir",
		`[ "$STATE_DIR" = "/opt/.install.abc123" ]`,
		"STATE_DIR=/var/lib/oboard-agent; STEALTH_STATE_DIR=" + shellQuote(reuseDir),
		"resolve_agent_install_dir",
		`[ "$STATE_DIR" = ` + shellQuote(reuseDir) + ` ]`,
		"echo stealth-state-ok",
	}, "\n")
	if out, err := exec.Command(shell, "-c", stealthDirHarness).CombinedOutput(); err != nil || !strings.Contains(string(out), "stealth-state-ok") {
		t.Fatalf("stealth STATE_DIR check failed: %v\n%s", err, out)
	}

	// 4. Cake shaper unit is removed when reinstalling with OBOARD_INSTALL_BBR=off.
	h := newBBRHarness(t)
	if out, err := h.run(t, installScript, "cake", "500", "6.1.0", "enable_bbr_qdisc"); err != nil {
		t.Fatalf("cake install failed: %v\n%s", err, out)
	}
	unitPath := filepath.Join(h.unitDir, "oboard-cake-shaper.service")
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("cake shaper unit not created: %v", err)
	}
	if out, err := h.run(t, installScript, "off", "0", "6.1.0", "enable_bbr_qdisc"); err != nil {
		t.Fatalf("bbr=off failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(unitPath); !os.IsNotExist(err) {
		t.Fatalf("cake shaper unit survived OBOARD_INSTALL_BBR=off: %v", err)
	}

	// 5. Stealth TCP tuning uses neutral temp filename (no oboard- prefix) & non-fatal try_ensure_acme_sh.
	if !strings.Contains(installScript, ".net-params.XXXXXX") {
		t.Fatal("enable_tcp_tuning missing neutral temp filename in stealth mode")
	}
	acmeHarness := strings.Join([]string{
		"set -eu",
		extractShellFunction(t, installScript, "try_ensure_acme_sh"),
		"ensure_acme_sh() { return 1; }",
		"STEALTH_MODE=0; try_ensure_acme_sh",
		"ensure_acme_sh() { echo SHOULD_NOT_RUN; return 1; }",
		"STEALTH_MODE=1; try_ensure_acme_sh",
		"echo acme-nonfatal-ok",
	}, "\n")
	if out, err := exec.Command(shell, "-c", acmeHarness).CombinedOutput(); err != nil || !strings.Contains(string(out), "acme-nonfatal-ok") || strings.Contains(string(out), "SHOULD_NOT_RUN") {
		t.Fatalf("try_ensure_acme_sh check failed: %v\n%s", err, out)
	}

	// 6. Structural assertions on all remaining Domain B script fixes.
	for _, want := range []string{
		`if command -v pacman >/dev/null 2>&1; then`,
		`packages="$packages python"`,
		`verifier_bin="$STEALTH_AGENT_BIN"`,
		`if [ -d /proc/vz ] && [ ! -d /proc/bc ]; then`,
		`grep -qiE 'microsoft|wsl' /proc/version`,
		`wait_service_stable oboard-agent 15`,
		`rm -f "$quiet_destination"`,
	} {
		if !strings.Contains(installScript, want) {
			t.Fatalf("agentInstallScript missing %q", want)
		}
	}
	// Stealth reinstall must run BBR/TCP/time-sync unconditionally (not gated by ! -d "$STEALTH_INSTALL_DIR").
	installBranch := shellCaseBranch(t, installScript, "install)", "update)")
	if strings.Contains(installBranch, `if [ ! -d "$STEALTH_INSTALL_DIR" ]; then`) {
		t.Fatal("stealth install still skips BBR/TCP/time-sync on reinstall")
	}
	// Stealth update must guard -verify-core-runtime inside active core service check.
	updateBranch := shellCaseBranch(t, installScript, "update)", "uninstall)")
	activeIdx := strings.Index(updateBranch, `if service_active "$STEALTH_CORE_SERVICE"; then`)
	verifyIdx := strings.Index(updateBranch, `"$STEALTH_AGENT_BIN" -verify-core-runtime`)
	fiIdx := strings.Index(updateBranch[activeIdx:], "\n      fi")
	if activeIdx < 0 || verifyIdx < 0 || fiIdx < 0 || verifyIdx > activeIdx+fiIdx {
		t.Fatal("stealth update does not guard -verify-core-runtime inside service_active check")
	}
	// Self-update config.json rewrite must be atomic.
	if !strings.Contains(selfUpdateScript, "os.replace(tmp_path, path)") || !strings.Contains(selfUpdateScript, "os.fsync(") {
		t.Fatal("agentSelfUpdateScript config.json rewrite is not atomic")
	}
}

func generateSelfSignedTestCert(t *testing.T, dnsName string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}
