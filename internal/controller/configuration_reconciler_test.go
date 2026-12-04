package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func TestConfigurationSyncViewsMarkUnreachableAgents(t *testing.T) {
	states := []store.ConfigurationSyncState{
		{ServerID: 1, WantedRevision: 9, State: "queued"},
		{ServerID: 2, WantedRevision: 9, State: "pending"},
		{ServerID: 3, WantedRevision: 9, State: "running"},
	}
	views := configurationSyncViews(states, []model.Server{
		{ID: 1, Name: "offline", AgentID: "agent-offline", Status: model.ServerOffline},
		{ID: 2, Name: "unenrolled", Status: model.ServerUnknown},
		{ID: 3, Name: "online", AgentID: "agent-online", Status: model.ServerOnline},
	})
	if len(views) != 3 {
		t.Fatalf("views = %#v", views)
	}
	if views[0]["agent_reachable"] != false || views[1]["agent_reachable"] != false || views[2]["agent_reachable"] != true {
		t.Fatalf("agent reachability = %#v", views)
	}
}

func TestConfigurationMutationClassification(t *testing.T) {
	paths := []struct {
		method string
		path   string
		want   bool
	}{
		{method: "POST", path: "/api/v1/ui/servers", want: true},
		{method: "PATCH", path: "/api/v1/ui/servers/4", want: true},
		{method: "POST", path: "/api/v1/ui/servers/4/dns-policy", want: true},
		{method: "POST", path: "/api/v1/ui/servers/4/dns-test", want: false},
		{method: "POST", path: "/api/v1/ui/servers/4/agent-update", want: false},
		{method: "POST", path: "/api/v1/ui/servers/4/agent-uninstall", want: false},
		{method: "POST", path: "/api/v1/ui/servers/4/extend-expiry", want: false},
		{method: "POST", path: "/api/v1/ui/servers/4/reset-traffic", want: false},
		{method: "POST", path: "/api/v1/ui/inbounds", want: true},
		{method: "POST", path: "/api/v1/ui/inbounds/8/probe", want: false},
		{method: "POST", path: "/api/v1/ui/proxy-paths/reuse", want: true},
		{method: "POST", path: "/api/v1/ui/proxy-paths/reuse-preview", want: false},
		{method: "POST", path: "/api/v1/ui/proxy-paths/8/probe-egress", want: false},
		{method: "POST", path: "/api/v1/ui/external-outbounds/import", want: true},
		{method: "POST", path: "/api/v1/ui/routing-rules/place", want: true},
		{method: "PUT", path: "/api/v1/ui/dns-lists/3", want: true},
		{method: "POST", path: "/api/v1/ui/dns-lists/3/set-default", want: true},
		{method: "POST", path: "/api/v1/ui/routing-rule-sets/3/refresh", want: false},
		{method: "POST", path: "/api/v1/ui/port-forwards/8/probe", want: false},
		{method: "POST", path: "/api/v1/ui/port-forwards/8/reset-traffic", want: false},
		{method: "POST", path: "/api/v1/agent/port-forward-traffic", want: false},
		{method: "PATCH", path: "/api/v1/ui/tunnels/8", want: true},
		{method: "POST", path: "/api/v1/ui/subscription-plans/8/changes/apply", want: false},
		{method: "POST", path: "/api/v1/ui/deployments/refresh-runtime", want: false},
		{method: "POST", path: "/api/v1/ui/subscription-plans", want: true},
		{method: "POST", path: "/api/v1/ui/user-node-exceptions", want: false},
		{method: "POST", path: "/api/v1/changesets/cs_1/apply", want: false},
		{method: "GET", path: "/api/v1/ui/inbounds", want: false},
	}
	for _, item := range paths {
		if got := configurationMutationPath(item.path, item.method); got != item.want {
			t.Errorf("%s %s configuration mutation = %t, want %t", item.method, item.path, got, item.want)
		}
	}

}

func TestConfigurationMutationAffectedServerScope(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	first := &model.Server{Name: "scope-a", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	second := &model.Server{Name: "scope-b", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 20001, PortRangeEnd: 30000}
	third := &model.Server{Name: "scope-unrelated", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 30001, PortRangeEnd: 40000}
	for _, server := range []*model.Server{first, second, third} {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	if got := srv.configurationMutationServerIDs(ctx, "/api/v1/ui/servers/"+itoa(first.ID), "PATCH"); len(got) != 1 || got[0] != first.ID {
		t.Fatalf("server patch scope = %v", got)
	}
	if got := srv.configurationMutationServerIDs(ctx, "/api/v1/ui/servers/"+itoa(first.ID), "DELETE"); got != nil {
		t.Fatalf("server delete scope = %v, want all", got)
	}
	forward := &model.PortForward{Name: "scope-forward", SourceServerID: first.ID, TargetServerID: second.ID, ListenPort: 12000, TargetPort: 443, Protocol: model.ForwardProtocolTCP, Backend: model.ForwardBackendRealm, ProbeMode: "never", ProbeIntervalSeconds: 300, ConfigJSON: "{}", Enabled: true}
	if err := db.CreatePortForward(ctx, forward); err != nil {
		t.Fatal(err)
	}
	got := srv.configurationMutationServerIDs(ctx, "/api/v1/ui/port-forwards/"+itoa(forward.ID), "DELETE")
	if len(got) != 2 || got[0] != first.ID || got[1] != second.ID {
		t.Fatalf("forward delete scope = %v", got)
	}
	inbound := &model.Inbound{ServerID: first.ID, Name: "scoped-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{InboundID: inbound.ID, Kind: model.ProxyPathKindChain, Name: "scope-a-b", Secret: "scope-secret", Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	step := &model.ProxyPathStep{PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &second.ID, ConfigJSON: "{}"}
	if err := db.CreateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}
	for label, scoped := range map[string][]int64{
		"inbound": srv.configurationMutationServerIDs(ctx, "/api/v1/ui/inbounds/"+itoa(inbound.ID), http.MethodPatch),
		"path":    srv.configurationMutationServerIDs(ctx, "/api/v1/ui/proxy-paths/"+itoa(path.ID), http.MethodPatch),
		"step":    srv.configurationMutationServerIDs(ctx, "/api/v1/ui/proxy-path-steps/"+itoa(step.ID), http.MethodDelete),
	} {
		if len(scoped) != 2 || scoped[0] != first.ID || scoped[1] != second.ID {
			t.Fatalf("%s topology scope = %v, want [%d %d] without unrelated server %d", label, scoped, first.ID, second.ID, third.ID)
		}
	}
	response, _ := json.Marshal(map[string]any{"proxy_path_step": map[string]any{"id": step.ID, "path_id": path.ID}})
	responseScope, resolved := srv.configurationMutationResponseServerIDs(ctx, "/api/v1/ui/proxy-path-steps", response)
	if !resolved || len(responseScope) != 2 || responseScope[0] != first.ID || responseScope[1] != second.ID {
		t.Fatalf("step create response scope = %v resolved=%t", responseScope, resolved)
	}
}

func TestConfigurationReconcilerIsolatesDuplicateDirectBranchFailure(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	servers := []*model.Server{
		{Name: "broken-entry", AgentID: "broken-agent", AgentTokenHash: security.HashSecret("broken-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 19999},
		{Name: "healthy-a", AgentID: "healthy-a-agent", AgentTokenHash: security.HashSecret("healthy-a-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 20000, PortRangeEnd: 29999},
		{Name: "healthy-b", AgentID: "healthy-b-agent", AgentTokenHash: security.HashSecret("healthy-b-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 30000, PortRangeEnd: 39999},
	}
	for _, server := range servers {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	entries := make([]*model.Inbound, 0, len(servers))
	for index, server := range servers {
		inbound := &model.Inbound{ServerID: server.ID, Name: server.Name + "-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443 + index, ConfigJSON: "{}", Enabled: true}
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, inbound)
	}
	duplicatePathIDs := make([]int64, 0, 2)
	for _, name := range []string{"duplicate-a", "duplicate-b"} {
		path := &model.ProxyPath{InboundID: entries[0].ID, Kind: model.ProxyPathKindDirect, Name: name, Secret: name + "-secret", Enabled: true}
		if err := db.CreateProxyPath(ctx, path); err != nil {
			t.Fatal(err)
		}
		duplicatePathIDs = append(duplicatePathIDs, path.ID)
	}
	revision, err := db.ConfigurationRevision(ctx)
	if err != nil || revision == 0 {
		t.Fatalf("configuration revision=%d err=%v", revision, err)
	}
	serverIDs := []int64{servers[0].ID, servers[1].ID, servers[2].ID}
	if _, err := db.MarkConfigurationSyncPending(ctx, revision, serverIDs); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)
	broken, err := db.ConfigurationSyncState(ctx, servers[0].ID)
	if err != nil || broken.State != "failed" || len(broken.Problems) != 1 || broken.Problems[0].Code != "duplicate_direct_paths" || len(broken.Problems[0].Resources) != 3 || broken.Problems[0].Resources[1].ID != fmt.Sprint(duplicatePathIDs[0]) || broken.Problems[0].Resources[2].ID != fmt.Sprint(duplicatePathIDs[1]) {
		t.Fatalf("broken server state=%#v err=%v", broken, err)
	}
	for _, server := range servers[1:] {
		state, stateErr := db.ConfigurationSyncState(ctx, server.ID)
		if stateErr != nil || state.State != "queued" || state.LastTaskID == 0 {
			t.Fatalf("healthy server %s state=%#v err=%v", server.Name, state, stateErr)
		}
		task, taskErr := db.GetTask(ctx, state.LastTaskID)
		if taskErr != nil || task.ServerID != server.ID || task.Type != model.AgentTaskTypeApplyDeployment {
			t.Fatalf("healthy server %s task=%#v err=%v", server.Name, task, taskErr)
		}
	}
}

func TestConfigurationReconcilerRepairsMissingStateFromDurableRevision(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "recovery-watermark", AgentID: "recovery-agent", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "recovery-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	revision, err := db.ConfigurationRevision(ctx)
	if err != nil || revision == 0 {
		t.Fatalf("configuration watermark = %d, err=%v", revision, err)
	}
	// The desired tables committed, but no asynchronous sync-state row exists,
	// which is the state left by a crash in the post-commit handoff window.
	go srv.StartConfigurationReconciler(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		state, stateErr := db.ConfigurationSyncState(ctx, server.ID)
		if stateErr == nil && state.WantedRevision == revision {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	state, stateErr := db.ConfigurationSyncState(ctx, server.ID)
	t.Fatalf("startup repair did not restore missing desired state: %#v err=%v", state, stateErr)
}

func TestConfigurationWriteRespondsBeforeAsyncDeployment(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := newTestServer(db, "test-secret", "")
	srv.configurationDelay = 20 * time.Millisecond
	handler := srv.Handler()
	request(t, handler, "POST", "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, 201)
	login := request(t, handler, "POST", "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, 200)
	token := login["token"].(string)
	preEnrolled := &model.Server{Name: "pre-enrolled", AgentID: "pre-agent-1", AgentTokenHash: "hash", ChainSecret: "chain", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000}
	if err := db.CreateServer(ctx, preEnrolled); err != nil {
		t.Fatal(err)
	}
	created := request(t, handler, "POST", "/api/v1/ui/servers", token, map[string]any{"name": "async-save", "listen_ip": "0.0.0.0", "port_range_start": 12000, "port_range_end": 13000}, 201)
	createdServer := created["server"].(map[string]any)
	createdID := int64(createdServer["id"].(float64))
	if created["desired_revision"] == nil {
		t.Fatalf("save response missing desired_revision: %#v", created)
	}
	// The save only commits intent. No HTTP callback materializes server state
	// or queues tasks; the existing reconciler owns that handoff.
	if _, err := db.ConfigurationSyncState(ctx, createdID); err == nil {
		t.Fatalf("unenrolled server must not have a configuration_sync row, but one exists")
	}
	state, err := db.ConfigurationSyncState(ctx, preEnrolled.ID)
	if err == nil {
		t.Fatalf("HTTP save materialized configuration state: %#v", state)
	}
	if tasks, err := db.ListTasksByServer(ctx, preEnrolled.ID, 10); err != nil || len(tasks) != 0 {
		t.Fatalf("save response waited for or synchronously queued tasks = %#v err=%v", tasks, err)
	}
	done := make(chan struct{})
	go func() { defer close(done); srv.StartConfigurationReconciler(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		state, err = db.ConfigurationSyncState(ctx, preEnrolled.ID)
		if err == nil && state.State == "queued" && state.LastTaskID > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("background reconciler did not queue saved state within 2s: %#v err=%v", state, err)
}

func TestConfigurationReconcilerWaitsForCertificateWithoutBlockingOtherServers(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	waitingServer := &model.Server{Name: "certificate-waiting", AgentID: "certificate-waiting-agent", AgentTokenHash: security.HashSecret("certificate-waiting-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	readyServer := &model.Server{Name: "certificate-independent", AgentID: "certificate-independent-agent", AgentTokenHash: security.HashSecret("certificate-independent-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 20001, PortRangeEnd: 30000}
	for _, server := range []*model.Server{waitingServer, readyServer} {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	credential := &model.DNSCredential{Name: "certificate-dns", Provider: model.DNSProviderCloudflare, ZoneName: "example.com", Enabled: true}
	if err := db.CreateDNSCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	credentialID := credential.ID
	certificate := &model.Certificate{Name: "issuing certificate", PrimaryDomain: "waiting.example.com", Domains: []string{"waiting.example.com"}, ChallengeType: model.CertificateChallengeDNS, DNSCredentialID: &credentialID, ACMECA: "letsencrypt", Status: model.CertificateStatusIssuing, AutoRenew: true}
	if err := db.CreateCertificate(ctx, certificate); err != nil {
		t.Fatal(err)
	}
	waitingInbound := &model.Inbound{ServerID: waitingServer.ID, Name: "waiting entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, DNSCredentialID: &credentialID, DNSDomain: "waiting.example.com", TLS: true, ConfigJSON: `{}`, Enabled: true}
	readyInbound := &model.Inbound{ServerID: readyServer.ID, Name: "ready entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 20443, ConfigJSON: `{}`, Enabled: true}
	for _, inbound := range []*model.Inbound{waitingInbound, readyInbound} {
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpsertInboundCertificateBinding(ctx, &model.InboundCertificateBinding{InboundID: waitingInbound.ID, CertificateID: &certificate.ID, Mode: model.CertificateModeAuto, ServerName: "waiting.example.com"}); err != nil {
		t.Fatal(err)
	}
	revision, err := db.ConfigurationRevision(ctx)
	if err != nil || revision == 0 {
		t.Fatalf("configuration revision=%d err=%v", revision, err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, revision, []int64{waitingServer.ID, readyServer.ID}); err != nil {
		t.Fatal(err)
	}

	srv.reconcileConfiguration(ctx)
	waitingState, err := db.ConfigurationSyncState(ctx, waitingServer.ID)
	if err != nil || waitingState.State != "pending" || waitingState.RetryCount != 0 || waitingState.NextRetryAt == nil || waitingState.LastError != "等待证书签发完成" {
		t.Fatalf("certificate server state = %#v err=%v", waitingState, err)
	}
	readyState, err := db.ConfigurationSyncState(ctx, readyServer.ID)
	if err != nil || readyState.State != "queued" || readyState.LastTaskID == 0 {
		t.Fatalf("independent server state = %#v err=%v", readyState, err)
	}
	if tasks, err := db.ListTasksByServer(ctx, waitingServer.ID, 10); err != nil || len(tasks) != 0 {
		t.Fatalf("certificate server queued before certificate was ready: tasks=%#v err=%v", tasks, err)
	}

	expiresAt := time.Now().UTC().Add(60 * 24 * time.Hour)
	certificate.Status = model.CertificateStatusReady
	certificate.Revision = "issued-revision"
	certificate.NotAfter = &expiresAt
	if err := db.UpdateCertificate(ctx, certificate); err != nil {
		t.Fatal(err)
	}
	srv.markCertificateServersForSync(ctx, certificate.ID)
	srv.reconcileConfiguration(ctx)
	waitingState, err = db.ConfigurationSyncState(ctx, waitingServer.ID)
	if err != nil || waitingState.State != "queued" || waitingState.LastTaskID == 0 || waitingState.RetryCount != 0 || waitingState.LastError != "" {
		t.Fatalf("certificate server did not resume after issuance = %#v err=%v", waitingState, err)
	}
	task, err := db.GetTask(ctx, waitingState.LastTaskID)
	if err != nil || task.ServerID != waitingServer.ID || task.Type != model.AgentTaskTypeApplyDeployment || !strings.Contains(task.PayloadJSON, "issued-revision") {
		t.Fatalf("resumed deployment task = %#v err=%v", task, err)
	}
}

func TestInvalidConfigurationWriteDoesNotCreateDesiredState(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	handler := srv.Handler()
	request(t, handler, "POST", "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, 201)
	login := request(t, handler, "POST", "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, 200)
	token := login["token"].(string)
	request(t, handler, "POST", "/api/v1/ui/servers", token, map[string]any{"name": "invalid", "listen_ip": "0.0.0.0", "port_range_start": 20000, "port_range_end": 10000}, 400)
	states, err := db.ListAllConfigurationSyncStates(context.Background())
	if err != nil || len(states) != 0 {
		t.Fatalf("invalid save created desired state = %#v err=%v", states, err)
	}
}

func TestConfigurationSyncRetryOnlyReopensFailures(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	handler := srv.Handler()
	request(t, handler, "POST", "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, 201)
	login := request(t, handler, "POST", "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, 200)
	token := login["token"].(string)
	server := &model.Server{Name: "retry-node", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, 90, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, server.ID, 90); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	if err := db.MarkConfigurationSyncPreparationFailure(ctx, server.ID, 90, "invalid desired state"); err != nil {
		t.Fatal(err)
	}
	response := request(t, handler, "POST", "/api/v1/ui/configuration-sync/retry", token, map[string]any{"server_ids": []int64{server.ID}}, 202)
	if response["retried"] != float64(1) {
		t.Fatalf("retry response = %#v", response)
	}
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "pending" || state.RetryCount != 0 {
		t.Fatalf("retry state = %#v err=%v", state, err)
	}
	request(t, handler, "POST", "/api/v1/ui/configuration-sync/retry", token, map[string]any{"server_ids": []int64{server.ID}}, 409)
}

func TestChangesetConfigurationIntentExcludesCommandOperations(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	ctx := context.Background()
	user := &model.User{Username: "observer-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	principal := userAutomationPrincipal(t, db, user.ID)
	server := &model.Server{Name: "observer-node", AgentID: "observer-agent", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	update, _ := json.Marshal(map[string]any{"server_id": server.ID, "changes": map[string]any{"ip_stack": "ipv4_only"}})
	applyAutomationChangeset(t, srv, principal, "observer-config", automation.OperationRequest{Capability: "servers.update", Input: update})
	if state, err := db.ConfigurationSyncState(ctx, server.ID); err == nil {
		t.Fatalf("observer materialized state outside the reconciler: %#v", state)
	}
	if _, err := db.DrainConfigurationSyncIntents(ctx); err != nil {
		t.Fatal(err)
	}
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "pending" || state.WantedRevision == 0 {
		t.Fatalf("configuration Changeset did not mark pending = %#v err=%v", state, err)
	}
	if _, err := db.RetryFailedConfigurationSync(ctx, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	// A command operation may write tasks/audit state, but it must not advance
	// the desired configuration revision or create a second sync revision.
	before := state.WantedRevision
	diagnose, _ := json.Marshal(map[string]any{"server_id": server.ID})
	applyAutomationChangeset(t, srv, principal, "observer-command", automation.OperationRequest{Capability: "servers.diagnose", Input: diagnose})
	if intents, err := db.DrainConfigurationSyncIntents(ctx); err != nil || len(intents) != 0 {
		t.Fatalf("command created configuration intent: %v %v", intents, err)
	}
	after, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || after.WantedRevision != before {
		t.Fatalf("command Changeset changed desired revision: before=%d after=%#v err=%v", before, after, err)
	}
}

func TestConfigurationSyncRetryCapabilityUsesChangesetBoundary(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	user := &model.User{Username: "sync-operator", PasswordHash: "unused", Role: model.RoleOperator, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	principal := userAutomationPrincipal(t, db, user.ID)
	server := &model.Server{Name: "retry-capability", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, 91, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, server.ID, 91); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	if err := db.MarkConfigurationSyncPreparationFailure(ctx, server.ID, 91, "failed preparation"); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]any{"server_ids": []int64{server.ID}})
	applyAutomationChangeset(t, srv, principal, "configuration-sync-retry", automation.OperationRequest{Capability: "configuration_sync.retry", Input: input})
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "pending" {
		t.Fatalf("retry capability state = %#v err=%v", state, err)
	}
}

func TestConfigurationReconcilerQueuesLatestRevisionOnly(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "desired-node", AgentID: "desired-agent", AgentTokenHash: security.HashSecret("desired-token"), ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}

	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", "POST")
	srv.reconcileConfiguration(ctx)
	first, err := db.ActiveTaskByServerType(ctx, server.ID, model.AgentTaskTypeApplyDeployment)
	if err != nil {
		t.Fatal(err)
	}
	firstState, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || firstState.State != "queued" || firstState.LastTaskID != first.ID {
		t.Fatalf("first sync state = %#v, err=%v", firstState, err)
	}

	inbound.Port = 10444
	if err := db.UpdateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", "PATCH")
	srv.reconcileConfiguration(ctx)
	stale, err := db.GetTask(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stale.Status != "failed" || stale.ResultJSON == "{}" {
		t.Fatalf("stale task was not suppressed: %#v", stale)
	}
	latest, err := db.ActiveTaskByServerType(ctx, server.ID, model.AgentTaskTypeApplyDeployment)
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID == first.ID || latest.Status != "pending" || latest.ConfigVersion <= first.ConfigVersion {
		t.Fatalf("latest task = %#v, first = %#v", latest, first)
	}
	latestState, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || latestState.State != "queued" || latestState.LastTaskID != latest.ID || latestState.WantedRevision <= firstState.WantedRevision {
		t.Fatalf("latest sync state = %#v, first = %#v, err=%v", latestState, firstState, err)
	}
}

func TestAgentHelloCarriesConfigurationSyncHint(t *testing.T) {
	db, srv, server, httpServer := newTaskDispatchServer(t)
	ctx := context.Background()
	if _, err := db.MarkConfigurationSyncPending(ctx, 77, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	socket := connectTestAgent(t, srv, httpServer.URL, server)
	defer socket.close()
	hello := socket.readMessage(2 * time.Second)
	if hello["type"] != "hello" || hello["desired_config_revision"] != float64(77) || hello["configuration_sync_state"] != "pending" {
		t.Fatalf("hello sync hint = %#v", hello)
	}
}

func TestConfigurationSaveDispatchesOnlineAgentWithinSLO(t *testing.T) {
	db, srv, server, httpServer := newTaskDispatchServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.configurationDelay = 25 * time.Millisecond
	go srv.StartConfigurationReconciler(ctx)
	socket := connectTestAgent(t, srv, httpServer.URL, server)
	defer socket.close()
	inbound := &model.Inbound{ServerID: server.ID, Name: "instant-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	started := time.Now()
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", "POST")
	task := socket.expectTaskRequest(2 * time.Second)
	if task["type"] != model.AgentTaskTypeApplyDeployment {
		t.Fatalf("task type = %#v", task["type"])
	}
	if elapsed := time.Since(started); elapsed >= 2*time.Second {
		t.Fatalf("configuration dispatch took %s, want <2s", elapsed)
	}
}

func TestFailedSyncHealthReportDoesNotReopenReconciliation(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "failed-reconnect", AgentID: "failed-agent", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, 101, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, server.ID, 101); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	if err := db.MarkConfigurationSyncPreparationFailure(ctx, server.ID, 101, "offline timeout"); err != nil {
		t.Fatal(err)
	}
	srv.reconcileAgentAppliedState(ctx, server.ID, model.HealthReport{})
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "failed" {
		t.Fatalf("failed health report reopened sync = %#v err=%v", state, err)
	}
}

func TestAgentHealthReportDetectsAppliedVersionDrift(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "drift-node", AgentID: "drift-agent", AgentTokenHash: security.HashSecret("drift-token"), ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, 31, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, server.ID, 31); err != nil || !ok {
		t.Fatalf("claim = %v, err=%v", ok, err)
	}
	if err := db.MarkConfigurationSyncQueued(ctx, server.ID, 31, 301, 11, "expected-digest"); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkConfigurationSyncResult(ctx, server.ID, 301, true, ""); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(model.HealthReport{Status: model.ServerOnline, AppliedConfigVersion: 301, AppliedConfigDigest: "wrong-digest", Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	srv.processAgentSocketMessage(ctx, stored, map[string]json.RawMessage{"health_report": raw}, "192.0.2.10")
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "pending" || state.WantedRevision == 0 {
		t.Fatalf("drift did not create pending reconciliation = %#v, err=%v", state, err)
	}
}

func TestSemanticNoopPreservesHealthReportConvergence(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "noop-node", AgentID: "noop-agent", AgentTokenHash: security.HashSecret("noop-token"), ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "in1", Protocol: "vless", Port: 8443, ConfigJSON: `{}`}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", http.MethodPost)
	revision, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)
	task, err := db.ActiveTaskByServerType(ctx, server.ID, model.AgentTaskTypeApplyDeployment)
	if err != nil || task == nil {
		t.Fatalf("expected apply_deployment task, got err=%v", err)
	}
	if err := db.SetTaskStateForTest(ctx, task.ID, "succeeded", task.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkConfigurationSyncResult(ctx, server.ID, task.ConfigVersion, true, ""); err != nil {
		t.Fatal(err)
	}
	expectedDigest := configurationTaskPayloadDigest(*task)
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "synced" {
		t.Fatalf("state after task success = %#v, err=%v", state, err)
	}

	// Trigger a new configuration revision (e.g. an unrelated server is added or modified)
	if _, err := db.MarkConfigurationSyncPending(ctx, revision+1, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)
	state, err = db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "synced" || state.SyncStrategy != "semantic_noop" {
		t.Fatalf("state after semantic noop = %#v, err=%v", state, err)
	}
	if state.WantedDigest != expectedDigest {
		t.Fatalf("wanted_digest after semantic noop = %q, want %q", state.WantedDigest, expectedDigest)
	}

	// Agent reports regular health with its active version and digest
	stored, err := db.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(model.HealthReport{
		Status:               model.ServerOnline,
		AppliedConfigVersion: task.ConfigVersion,
		AppliedConfigDigest:  expectedDigest,
		Timestamp:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.processAgentSocketMessage(ctx, stored, map[string]json.RawMessage{"health_report": raw}, "192.0.2.10")

	// State must stay synced and not drift back to pending
	state, err = db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "synced" {
		t.Fatalf("health report reopened sync loop = %#v, err=%v", state, err)
	}
}

func TestLegacySemanticNoopDigestConvergesAndRepairs(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "legacy-noop-node", AgentID: "legacy-noop-agent", AgentTokenHash: security.HashSecret("legacy-noop-token"), ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "in1", Protocol: "vless", Port: 8443, ConfigJSON: `{}`}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", http.MethodPost)
	srv.reconcileConfiguration(ctx)
	task, err := db.ActiveTaskByServerType(ctx, server.ID, model.AgentTaskTypeApplyDeployment)
	if err != nil || task == nil {
		t.Fatalf("expected task, got err=%v", err)
	}
	if err := db.SetTaskStateForTest(ctx, task.ID, "succeeded", task.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkConfigurationSyncResult(ctx, server.ID, task.ConfigVersion, true, ""); err != nil {
		t.Fatal(err)
	}
	expectedDigest := configurationTaskPayloadDigest(*task)

	// Simulate legacy state where wanted_digest was written as semantic_noop:10
	if err := db.MarkConfigurationSyncNoop(ctx, server.ID, 10, "semantic_noop:10"); err != nil {
		t.Fatal(err)
	}

	stored, err := db.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(model.HealthReport{
		Status:               model.ServerOnline,
		AppliedConfigVersion: task.ConfigVersion,
		AppliedConfigDigest:  expectedDigest,
		Timestamp:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.processAgentSocketMessage(ctx, stored, map[string]json.RawMessage{"health_report": raw}, "192.0.2.10")

	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "synced" {
		t.Fatalf("legacy semantic noop caused drift = %#v, err=%v", state, err)
	}
	if state.WantedDigest != expectedDigest {
		t.Fatalf("legacy semantic noop was not repaired = %q, want %q", state.WantedDigest, expectedDigest)
	}
}

func failLatestApplyDeployment(t *testing.T, db *store.Store, serverID int64) *model.AgentTask {
	t.Helper()
	ctx := context.Background()
	task, err := db.ActiveTaskByServerType(ctx, serverID, model.AgentTaskTypeApplyDeployment)
	if err != nil || task == nil {
		t.Fatalf("expected apply_deployment task, got err=%v", err)
	}
	if err := db.SetTaskStateForTest(ctx, task.ID, "failed", task.UpdatedAt); err != nil {
		t.Fatal(err)
	}
	if err := db.MarkConfigurationSyncResult(ctx, serverID, task.ConfigVersion, false, "部署失败：1个关键步骤未完成"); err != nil {
		t.Fatal(err)
	}
	failed, err := db.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	return failed
}

func TestFailedDeploymentDoesNotLoopOrCreateNewConfig(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "loop-node", AgentID: "loop-agent", AgentTokenHash: security.HashSecret("loop-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", http.MethodPost)
	srv.reconcileConfiguration(ctx)
	first := failLatestApplyDeployment(t, db, server.ID)
	before := countTasksByType(t, db, model.AgentTaskTypeApplyDeployment)
	stored, err := db.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(model.HealthReport{Status: model.ServerOnline, AppliedConfigVersion: 0, Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		srv.processAgentSocketMessage(ctx, stored, map[string]json.RawMessage{"health_report": raw}, "192.0.2.10")
		srv.reconcileConfiguration(ctx)
	}
	if got := countTasksByType(t, db, model.AgentTaskTypeApplyDeployment); got != before {
		t.Fatalf("failed deployment created extra tasks %d -> %d", before, got)
	}
	if got := maxTaskConfigVersion(t, db); got != first.ConfigVersion {
		t.Fatalf("failed deployment allocated new config_version %d, want %d", got, first.ConfigVersion)
	}
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "failed" {
		t.Fatalf("failed deployment state = %#v err=%v", state, err)
	}
}

func TestUnchangedRevisionAfterFailedDeployDoesNotCreateConfig(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "stale-rev-node", AgentID: "stale-rev-agent", AgentTokenHash: security.HashSecret("stale-rev-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", http.MethodPost)
	srv.reconcileConfiguration(ctx)
	first := failLatestApplyDeployment(t, db, server.ID)
	revision, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, revision+1, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	before := countTasksByType(t, db, model.AgentTaskTypeApplyDeployment)
	srv.reconcileConfiguration(ctx)
	if got := countTasksByType(t, db, model.AgentTaskTypeApplyDeployment); got != before {
		t.Fatalf("unchanged revision created apply_deployment %d -> %d", before, got)
	}
	if got := maxTaskConfigVersion(t, db); got != first.ConfigVersion {
		t.Fatalf("unchanged revision allocated config_version %d, want %d", got, first.ConfigVersion)
	}
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "failed" {
		t.Fatalf("unchanged revision state = %#v err=%v", state, err)
	}
}

func TestOperatorRetryRequeuesWithAdvancingConfigVersion(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "retry-node", AgentID: "retry-agent", AgentTokenHash: security.HashSecret("retry-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	server.ListenMode = "ipv4_only"
	intent := &store.ServerConfigurationIntent{ActorPrincipal: "test:operator", Source: "web", Fields: []string{"listen_mode"}}
	if err := db.UpdateServerSettings(ctx, server, store.ServerUpdateOptions{ConfigurationIntent: intent}); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", http.MethodPost)
	srv.reconcileConfiguration(ctx)
	first := failLatestApplyDeployment(t, db, server.ID)
	if _, err := db.RetryFailedConfigurationSync(ctx, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)
	latest, err := db.LatestTaskByServerType(ctx, server.ID, model.AgentTaskTypeApplyDeployment)
	if err != nil || latest == nil {
		t.Fatalf("operator retry missing task err=%v", err)
	}
	// The payload is unchanged, but the delivery is new and must carry a version
	// the Agent's monotonic guard will accept. Reusing the failed task's version
	// made every retry unrunnable once anything else had advanced that guard.
	if latest.ID == first.ID || latest.ConfigVersion <= first.ConfigVersion || latest.Status != "pending" {
		t.Fatalf("operator retry task id=%d version=%d status=%q, first id=%d version=%d", latest.ID, latest.ConfigVersion, latest.Status, first.ID, first.ConfigVersion)
	}
	if latest.PayloadJSON != first.PayloadJSON {
		t.Fatalf("operator retry changed the payload of an unchanged projection")
	}
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || state.State != "queued" || state.LastTaskID != latest.ID || state.LastConfigVersion != latest.ConfigVersion {
		t.Fatalf("operator retry sync state = %#v err=%v", state, err)
	}
	if err := db.MarkConfigurationSyncResult(ctx, server.ID, latest.ConfigVersion, true, ""); err != nil {
		t.Fatal(err)
	}
	ops, err := db.ListTaskOperationRecords(ctx, []int64{server.ID}, false, intent.OperationID, "", "", 25)
	if err != nil || len(ops) != 1 || len(ops[0].Attempts) != 2 || ops[0].Targets[0].State != "succeeded" {
		t.Fatalf("retry lost operation evidence: %+v err=%v", ops, err)
	}
	if ops[0].Attempts[0].State != "failed" || ops[0].Attempts[1].ExecutionKind != "original_retry" || ops[0].Attempts[1].TaskID == nil || *ops[0].Attempts[1].TaskID != latest.ID {
		t.Fatalf("retry overwrote history or bound wrong task: %+v", ops[0].Attempts)
	}

}

// TestOperatorRetryClearsWatermarkRaisedByCoreRefresh reproduces the deadlock
// this guard used to create: a fleet core-config refresh raises the Agent's
// shared applied-version watermark while a deployment sits failed, and the
// retry must then out-version that refresh instead of replaying beneath it.
func TestOperatorRetryClearsWatermarkRaisedByCoreRefresh(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "watermark-node", AgentID: "watermark-agent", AgentTokenHash: security.HashSecret("watermark-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	srv.markConfigurationChanged(ctx, "/api/v1/inbounds", http.MethodPost)
	srv.reconcileConfiguration(ctx)
	first := failLatestApplyDeployment(t, db, server.ID)

	refreshVersion, err := db.NextConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.queueAgentTask(ctx, server.ID, model.AgentTaskTypeApplyCoreConfig, model.ApplyCoreConfigTaskPayload{Config: "{}", Reason: "test_refresh"}, refreshVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RetryFailedConfigurationSync(ctx, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)
	latest, err := db.LatestTaskByServerType(ctx, server.ID, model.AgentTaskTypeApplyDeployment)
	if err != nil || latest == nil {
		t.Fatalf("retry missing task err=%v", err)
	}
	if latest.ID == first.ID || latest.ConfigVersion <= refreshVersion {
		t.Fatalf("retry version %d must exceed the core refresh version %d", latest.ConfigVersion, refreshVersion)
	}
}

// TestCreateAgentTaskRejectsNonAdvancingConfigVersion keeps any future caller
// from reintroducing a reused version: the Agent would skip such a task and the
// sync state would pin itself to a version it can never reach.
func TestCreateAgentTaskRejectsNonAdvancingConfigVersion(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "guard-node", AgentID: "guard-agent", AgentTokenHash: security.HashSecret("guard-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	version, err := db.NextConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.createAgentTask(ctx, server.ID, model.AgentTaskTypeApplyDeployment, "{}", version); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.createAgentTask(ctx, server.ID, model.AgentTaskTypeApplyCoreConfig, "{}", version); err == nil {
		t.Fatal("queueing a guarded task at an already used config version must fail")
	}
	if _, err := srv.createAgentTask(ctx, server.ID, model.AgentTaskTypeApplyDeployment, "{}", version-1); err == nil {
		t.Fatal("queueing a guarded task below the last version must fail")
	}
}

func TestConfigurationReconcileProcessesIndependentRevisionsTogether(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	ctx := t.Context()
	ids := []int64{}
	for i := 0; i < 2; i++ {
		node := &model.Server{Name: fmt.Sprintf("revision-%d", i), AgentID: fmt.Sprintf("agent-%d", i), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, node.ID)
		if _, err := db.MarkConfigurationSyncPending(ctx, uint64(51+i), []int64{node.ID}); err != nil {
			t.Fatal(err)
		}
	}
	srv.reconcileConfiguration(ctx)
	for _, id := range ids {
		state, err := db.ConfigurationSyncState(ctx, id)
		if err != nil || state.State != "queued" {
			t.Fatalf("server %d not dispatched in first pass: %#v, %v", id, state, err)
		}
	}
}

type sqliteBusyTestError int

func (e sqliteBusyTestError) Error() string { return "database is locked (5) (SQLITE_BUSY)" }
func (e sqliteBusyTestError) Code() int     { return int(e) }

func TestConfigurationSyncTransientBusyRecognizesWrappedWriterConflicts(t *testing.T) {
	if configurationSyncTransientBusy(nil) {
		t.Fatal("nil error was treated as busy")
	}
	if !configurationSyncTransientBusy(deploymentFail(500, sqliteBusyTestError(5))) {
		t.Fatal("wrapped SQLITE_BUSY was not recognized")
	}
	if !store.IsSQLiteBusy(deploymentFail(500, sqliteBusyTestError(5))) {
		t.Fatal("deploymentHTTPError did not unwrap SQLITE_BUSY")
	}
	if !configurationSyncTransientBusy(fmt.Errorf("prepare: database is locked (5) (SQLITE_BUSY)")) {
		t.Fatal("string SQLITE_BUSY was not recognized")
	}
	if configurationSyncTransientBusy(fmt.Errorf("invalid desired state")) {
		t.Fatal("configuration error was treated as busy")
	}
}

func TestRecordConfigurationPrepareErrorWaitsOnSQLiteBusy(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	server := &model.Server{Name: "busy-node", Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 20000}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, 80, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, server.ID, 80); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	srv.recordConfigurationPrepareError(ctx, store.ConfigurationSyncState{ServerID: server.ID, WantedRevision: 80}, deploymentFail(500, sqliteBusyTestError(5)))
	state, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.State != "pending" || state.RetryCount != 0 || state.LastError != configurationSyncBusyWaitReason || state.NextRetryAt == nil || len(state.Problems) != 1 || state.Problems[0].Code != "database_busy" {
		t.Fatalf("busy prepare was recorded as a failure = %#v", state)
	}
	if !state.NextRetryAt.After(time.Now().UTC()) {
		t.Fatalf("busy wait was immediately due = %#v", state)
	}

	if _, err := db.MarkConfigurationSyncPending(ctx, 81, []int64{server.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, server.ID, 81); err != nil || !ok {
		t.Fatalf("second claim=%v err=%v", ok, err)
	}
	srv.recordConfigurationPrepareError(ctx, store.ConfigurationSyncState{ServerID: server.ID, WantedRevision: 81}, fmt.Errorf("invalid desired state"))
	failed, err := db.ConfigurationSyncState(ctx, server.ID)
	if err != nil || failed.State != "failed" || failed.RetryCount != 1 || len(failed.Problems) != 1 || failed.Problems[0].Code != "preparation_failed" || failed.LastError != failed.Problems[0].Message || strings.Contains(failed.LastError, "invalid desired state") {
		t.Fatalf("real prepare error = %#v err=%v", failed, err)
	}
}

func (s *Server) markConfigurationChanged(ctx context.Context, path, method string) {
	if s.store == nil || !configurationMutationPath(path, method) {
		return
	}
	revision, err := s.store.ConfigurationRevision(ctx)
	if err != nil || revision == 0 {
		if err != nil {
			logConfigurationError("read revision", err)
		}
		return
	}
	s.markConfigurationRevision(ctx, revision, s.configurationMutationServerIDs(ctx, path, method))
}

func (s *Server) markConfigurationRevision(ctx context.Context, revision uint64, serverIDs []int64) {
	defer s.signalConfigurationReconcile()

	ids, err := s.store.MarkConfigurationSyncPending(context.WithoutCancel(ctx), revision, serverIDs)
	if err != nil {
		logConfigurationError("mark pending", err)
		return
	}
	if len(ids) == 0 {
		return
	}
	s.publishRealtime("configuration", "deployments", "tasks")
}

// TestConfigurationReconcilerIsolatesServerWithInvalidDesiredState reproduces
// the incident where one server's path ending at an HTTP exit could not be
// prepared and the whole automatic batch failed with it.
func TestConfigurationReconcilerIsolatesServerWithInvalidDesiredState(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	servers := []*model.Server{
		{Name: "old-kernel", AgentID: "old-agent", AgentTokenHash: security.HashSecret("old-token"), AgentBuild: "20261001000000", KernelCapabilities: []string{"runtime_users_v1"}, Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 19999},
		{Name: "healthy-a", AgentID: "healthy-a-agent", AgentTokenHash: security.HashSecret("healthy-a-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 20000, PortRangeEnd: 29999},
		{Name: "healthy-b", AgentID: "healthy-b-agent", AgentTokenHash: security.HashSecret("healthy-b-token"), Status: model.ServerOnline, ListenIP: "0.0.0.0", PortRangeStart: 30000, PortRangeEnd: 39999},
	}
	for _, server := range servers {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	entries := make([]*model.Inbound, 0, len(servers))
	for index, server := range servers {
		inbound := &model.Inbound{ServerID: server.ID, Name: server.Name + "-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443 + index, ConfigJSON: "{}", Enabled: true}
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, inbound)
	}
	external := &model.ExternalOutbound{Name: "ntt-http", Protocol: model.ProtocolHTTP, Scope: model.ExternalOutboundScopeGlobal, TargetAddress: "180.53.81.127", TargetPort: 8080, ConfigJSON: `{"tls":{"enabled":true}}`, RegionMode: "auto", Enabled: true}
	if err := db.CreateExternalOutbound(ctx, external); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{InboundID: entries[0].ID, Name: "via-http", Secret: "via-http-secret", Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	externalID := external.ID
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepImported, ExternalOutboundID: &externalID, TransportMode: "singbox", ConfigJSON: "{}"}); err != nil {
		t.Fatal(err)
	}
	revision, err := db.ConfigurationRevision(ctx)
	if err != nil || revision == 0 {
		t.Fatalf("configuration revision=%d err=%v", revision, err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, revision, []int64{servers[0].ID, servers[1].ID, servers[2].ID}); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)
	broken, err := db.ConfigurationSyncState(ctx, servers[0].ID)
	// An old kernel is fixed by an Agent upgrade, not a configuration edit, so
	// the problem keeps the automatic retry policy.
	if err != nil || broken.State != "failed" || broken.LastTaskID != 0 || len(broken.Problems) != 1 || broken.Problems[0].RetryPolicy != "automatic" {
		t.Fatalf("broken server state=%#v err=%v", broken, err)
	}
	for _, server := range servers[1:] {
		state, stateErr := db.ConfigurationSyncState(ctx, server.ID)
		if stateErr != nil || state.State != "queued" || state.LastTaskID == 0 {
			t.Fatalf("healthy server %s state=%#v err=%v", server.Name, state, stateErr)
		}
	}
}

func TestConfigurationReconcilerHoldsUpstreamOnDownstreamFailureAndHealsDirtyPort(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")

	now := time.Now().UTC()
	cdt := &model.Server{Name: "CDT", AgentID: "cdt-agent", AgentTokenHash: security.HashSecret("cdt-tok"), PublicIPv4: "203.0.113.10", Status: model.ServerOnline, LastSeenAt: &now, ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 30100}
	softbank := &model.Server{Name: "SoftBank", AgentID: "sb-agent", AgentTokenHash: security.HashSecret("sb-tok"), PublicIPv4: "219.62.10.238", Status: model.ServerOnline, LastSeenAt: &now, ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 51370, PortRangeEnd: 51375}
	unrelated := &model.Server{Name: "Unrelated", AgentID: "un-agent", AgentTokenHash: security.HashSecret("un-tok"), PublicIPv4: "198.51.100.5", Status: model.ServerOnline, LastSeenAt: &now, ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 40000, PortRangeEnd: 40100}
	for _, s := range []*model.Server{cdt, softbank, unrelated} {
		if err := db.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
		srv.registerAgentLive(s.ID, make(chan any, 8))
	}

	cdtEntry := &model.Inbound{ServerID: cdt.ID, Name: "cdt-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: `{}`, Enabled: true}
	sbEntry1 := &model.Inbound{ServerID: softbank.ID, Name: "sb-anytls", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 51370, ConfigJSON: `{}`, Enabled: true}
	// Duplicate port 51370 forces SoftBank into a real listen_resource_conflict.
	sbConflict := &model.Inbound{ServerID: softbank.ID, Name: "sb-conflict", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 51370, ConfigJSON: `{}`, Enabled: true}
	unEntry := &model.Inbound{ServerID: unrelated.ID, Name: "un-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 20443, ConfigJSON: `{}`, Enabled: true}
	for _, in := range []*model.Inbound{cdtEntry, sbEntry1, sbConflict, unEntry} {
		if err := db.CreateInbound(ctx, in); err != nil {
			t.Fatal(err)
		}
	}

	sbID := softbank.ID
	ssPath := &model.ProxyPath{InboundID: cdtEntry.ID, Name: "cdt-sb-ss", Secret: "ss-sec", Enabled: true}
	opPath := &model.ProxyPath{InboundID: cdtEntry.ID, Name: "cdt-sb-oproto", Secret: "op-sec", Enabled: true}
	for _, p := range []*model.ProxyPath{ssPath, opPath} {
		if err := db.CreateProxyPath(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: ssPath.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &sbID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: opPath.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &sbID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`}); err != nil {
		t.Fatal(err)
	}

	// Pre-populate persisted SS allocation on 51371.
	if err := db.SaveProxyPathPortAllocations(ctx, []model.ProxyPathPortAllocation{
		{Kind: model.ProxyPathPortKindChainService, ScopeKey: core.DefaultProxyPathChainMethod, ServerID: softbank.ID, Pool: model.PortPoolPublic, ListenIP: "0.0.0.0", Network: "tcp_udp", Generation: 1, Ordinal: 0, Port: 51371, State: model.PortAllocationStateActive, PolicyRevision: 1},
	}, nil); err != nil {
		t.Fatal(err)
	}

	rev, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, rev, []int64{cdt.ID, softbank.ID, unrelated.ID}); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)

	sbState, err := db.ConfigurationSyncState(ctx, softbank.ID)
	if err != nil || sbState.State != "failed" || len(sbState.Problems) == 0 || sbState.Problems[0].Code != "listen_resource_conflict" {
		t.Fatalf("softbank state = %#v err=%v, want listen_resource_conflict", sbState, err)
	}
	cdtState, err := db.ConfigurationSyncState(ctx, cdt.ID)
	if err != nil || cdtState.State != "failed" || cdtState.LastTaskID != 0 || len(cdtState.Problems) == 0 || cdtState.Problems[0].Code != "downstream_configuration_invalid" {
		t.Fatalf("CDT must be held back when downstream SoftBank fails: %#v err=%v", cdtState, err)
	}
	unState, err := db.ConfigurationSyncState(ctx, unrelated.ID)
	if err != nil || unState.State != "queued" || unState.LastTaskID == 0 {
		t.Fatalf("unrelated server should still deploy: %#v err=%v", unState, err)
	}
	allocs, err := db.ListProxyPathPortAllocations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range allocs {
		if a.ServerID == softbank.ID && a.ScopeKey == "oproto:v1" {
			t.Fatalf("failed SoftBank must not have oproto:v1 persisted during isolated deploy: %#v", a)
		}
	}

	// Simulate the dirty production DB state (both SS and OProto stored on 51371),
	// remove the manual conflict on SoftBank, and verify SoftBank heals OProto to a
	// fresh port, queues BEFORE CDT, and preserves SS on 51371.
	if err := db.SaveProxyPathPortAllocations(ctx, []model.ProxyPathPortAllocation{
		{Kind: model.ProxyPathPortKindChainService, ScopeKey: "oproto:v1", ServerID: softbank.ID, Pool: model.PortPoolPublic, ListenIP: "0.0.0.0", Network: "tcp_udp", Generation: 1, Ordinal: 0, Port: 51371, State: model.PortAllocationStateActive, PolicyRevision: 1},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteInbound(ctx, sbConflict.ID); err != nil {
		t.Fatal(err)
	}
	rev, err = db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, rev, []int64{cdt.ID, softbank.ID}); err != nil {
		t.Fatal(err)
	}
	srv.reconcileConfiguration(ctx)

	sbState, err = db.ConfigurationSyncState(ctx, softbank.ID)
	if err != nil || sbState.State != "queued" || sbState.LastTaskID == 0 {
		t.Fatalf("healed softbank state = %#v err=%v", sbState, err)
	}
	cdtState, err = db.ConfigurationSyncState(ctx, cdt.ID)
	if err != nil || cdtState.State != "queued" || cdtState.LastTaskID == 0 {
		t.Fatalf("healed CDT state = %#v err=%v", cdtState, err)
	}
	if sbState.LastTaskID >= cdtState.LastTaskID {
		t.Fatalf("downstream SoftBank task (%d) must be queued before upstream CDT task (%d)", sbState.LastTaskID, cdtState.LastTaskID)
	}
	allocs, err = db.ListProxyPathPortAllocations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	portsByScope := map[string]int{}
	for _, a := range allocs {
		if a.ServerID == softbank.ID {
			portsByScope[a.ScopeKey] = a.Port
		}
	}
	if portsByScope[core.DefaultProxyPathChainMethod] != 51371 {
		t.Fatalf("SS port moved: %#v", portsByScope)
	}
	if opPort := portsByScope["oproto:v1"]; opPort == 0 || opPort == 51370 || opPort == 51371 {
		t.Fatalf("OProto port was not healed away from 51371: %#v", portsByScope)
	}
}

// TestSoftBankHealedPortAutoResyncsUpstreamCDT reproduces the exact production
// recovery path: CDT is already "synced" dialing 51371, SoftBank's last applied
// task only had Shadowsocks on 51371, and SQLite contains dirty duplicate
// active rows (SS=51371 and OProto=51371). Retrying SoftBank heals OProto to a
// fresh port, queues SoftBank first, and automatically marks CDT pending so CDT
// cuts over to the healed OProto port on the next reconcile pass.
func TestSoftBankHealedPortAutoResyncsUpstreamCDT(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")

	now := time.Now().UTC()
	cdt := &model.Server{Name: "CDT", AgentID: "cdt-agent", AgentTokenHash: security.HashSecret("cdt-tok"), PublicIPv4: "203.0.113.10", Status: model.ServerOnline, LastSeenAt: &now, ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 30100}
	softbank := &model.Server{Name: "SoftBank", AgentID: "sb-agent", AgentTokenHash: security.HashSecret("sb-tok"), PublicIPv4: "219.62.10.238", Status: model.ServerOnline, LastSeenAt: &now, ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 51370, PortRangeEnd: 51375}
	for _, s := range []*model.Server{cdt, softbank} {
		if err := db.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
		srv.registerAgentLive(s.ID, make(chan any, 8))
	}

	cdtEntry := &model.Inbound{ServerID: cdt.ID, Name: "cdt-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: `{}`, Enabled: true}
	sbEntry := &model.Inbound{ServerID: softbank.ID, Name: "sb-anytls", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 51370, ConfigJSON: `{}`, Enabled: true}
	for _, in := range []*model.Inbound{cdtEntry, sbEntry} {
		if err := db.CreateInbound(ctx, in); err != nil {
			t.Fatal(err)
		}
	}

	sbID := softbank.ID
	ssPath := &model.ProxyPath{InboundID: cdtEntry.ID, Name: "cdt-sb-ss", Secret: "ss-sec", Enabled: true}
	opPath := &model.ProxyPath{InboundID: cdtEntry.ID, Name: "cdt-sb-oproto", Secret: "op-sec", Enabled: true}
	for _, p := range []*model.ProxyPath{ssPath, opPath} {
		if err := db.CreateProxyPath(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: ssPath.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &sbID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: opPath.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &sbID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`}); err != nil {
		t.Fatal(err)
	}

	// Seed the dirty DB state: both SS (older) and OProto (newer) on 51371.
	if err := db.SaveProxyPathPortAllocations(ctx, []model.ProxyPathPortAllocation{
		{Kind: model.ProxyPathPortKindChainService, ScopeKey: core.DefaultProxyPathChainMethod, ServerID: softbank.ID, Pool: model.PortPoolPublic, ListenIP: "0.0.0.0", Network: "tcp_udp", Generation: 1, Ordinal: 0, Port: 51371, State: model.PortAllocationStateActive, PolicyRevision: 1},
		{Kind: model.ProxyPathPortKindChainService, ScopeKey: "oproto:v1", ServerID: softbank.ID, Pool: model.PortPoolPublic, ListenIP: "0.0.0.0", Network: "tcp_udp", Generation: 1, Ordinal: 0, Port: 51371, State: model.PortAllocationStateActive, PolicyRevision: 1},
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Drain any intents from fixture setup, then mark CDT synced at current rev
	// (simulating CDT already deployed to 51371) and SoftBank pending for retry.
	_, _ = db.DrainConfigurationSyncIntents(ctx)
	rev, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, rev, []int64{cdt.ID, softbank.ID}); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.ClaimConfigurationSync(ctx, cdt.ID, rev); err != nil || !ok {
		t.Fatalf("claim CDT: ok=%v err=%v", ok, err)
	}
	if err := db.MarkConfigurationSyncNoop(ctx, cdt.ID, rev, "old-cdt-51371"); err != nil {
		t.Fatal(err)
	}

	// Pass 1: SoftBank alone reconciles, heals oproto:v1 away from 51371, and
	// automatically re-marks CDT pending.
	srv.reconcileConfiguration(ctx)

	sbState, err := db.ConfigurationSyncState(ctx, softbank.ID)
	if err != nil || sbState.State != "queued" || sbState.LastTaskID == 0 {
		t.Fatalf("softbank state = %#v err=%v", sbState, err)
	}
	allocs, err := db.ListProxyPathPortAllocations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ssPort, opPort int
	for _, a := range allocs {
		if a.ServerID == softbank.ID {
			if a.ScopeKey == core.DefaultProxyPathChainMethod {
				ssPort = a.Port
			}
			if a.ScopeKey == "oproto:v1" {
				opPort = a.Port
			}
		}
	}
	if ssPort != 51371 || opPort == 0 || opPort == 51370 || opPort == 51371 {
		t.Fatalf("expected SS=51371 and OProto healed to free port, got ss=%d oproto=%d", ssPort, opPort)
	}
	cdtState, err := db.ConfigurationSyncState(ctx, cdt.ID)
	if err != nil || cdtState.State != "pending" {
		t.Fatalf("CDT should be automatically marked pending after SoftBank healed OProto port: %#v err=%v", cdtState, err)
	}

	// Pass 2: CDT reconciles and queues a deployment dialing SoftBank's healed OProto port.
	srv.reconcileConfiguration(ctx)
	cdtState, err = db.ConfigurationSyncState(ctx, cdt.ID)
	if err != nil || cdtState.State != "queued" || cdtState.LastTaskID == 0 {
		t.Fatalf("CDT state after auto resync = %#v err=%v", cdtState, err)
	}
	cdtTask, err := db.GetTask(ctx, cdtState.LastTaskID)
	if err != nil {
		t.Fatal(err)
	}
	var payload model.DeploymentTaskPayload
	if err := json.Unmarshal([]byte(cdtTask.PayloadJSON), &payload); err != nil {
		t.Fatal(err)
	}
	var cfg core.SingBoxConfig
	if err := json.Unmarshal([]byte(payload.Config.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	var gotSSPort, gotOProtoPort int
	for _, out := range cfg.Outbounds {
		switch out["type"] {
		case "shadowsocks":
			if port, ok := out["server_port"].(float64); ok {
				gotSSPort = int(port)
			}
		case "oproto":
			if port, ok := out["server_port"].(float64); ok {
				gotOProtoPort = int(port)
			}
		}
	}
	if gotSSPort != 51371 || gotOProtoPort != opPort {
		t.Fatalf("CDT resynced outbound ports = (ss=%d, oproto=%d), want (ss=51371, oproto=%d)", gotSSPort, gotOProtoPort, opPort)
	}
}
