package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
)

type mockCloudflareMeshAPI struct {
	mu                     sync.Mutex
	offrampEnabled         bool
	icmpProxyEnabled       bool
	gatewayProxyEnabled    bool
	gatewayUDPProxyEnabled bool
	conflictProfile        bool
	failDeleteNode         bool
	failFetchToken         bool
	timeoutCreateNode      bool
	timeoutCreateCommits   bool
	createdNodes           map[string]cfWarpConnector
	createCalls            int
	deleteCalls            int
	devicePolicies         []cfDevicePolicy
	gatewayRules           []cfGatewayRule
	connectorTokenSeq      int
}

func newMockCloudflareMeshAPI(t *testing.T) (*mockCloudflareMeshAPI, *httptest.Server) {
	t.Helper()
	m := &mockCloudflareMeshAPI{
		createdNodes: map[string]cfWarpConnector{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		ok := func(res any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": res})
		}
		fail := func(status int, msg string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": status, "message": msg}}})
		}
		path := r.URL.Path
		switch {
		case path == "/user/tokens/verify" && r.Method == http.MethodGet:
			ok(map[string]any{"id": "tok-mesh-1", "status": "active"})
		case strings.HasSuffix(path, "/tokens/verify") && r.Method == http.MethodGet:
			ok(map[string]any{"id": "tok-mesh-acc-1", "status": "active"})
		case strings.HasSuffix(path, "/zerotrust/connectivity_settings") && r.Method == http.MethodGet:
			ok(map[string]any{"offramp_warp_enabled": m.offrampEnabled, "icmp_proxy_enabled": m.icmpProxyEnabled})
		case strings.HasSuffix(path, "/zerotrust/connectivity_settings") && r.Method == http.MethodPatch:
			var req map[string]bool
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["offramp_warp_enabled"] {
				m.offrampEnabled = true
			}
			if req["icmp_proxy_enabled"] {
				m.icmpProxyEnabled = true
			}
			ok(map[string]any{"offramp_warp_enabled": m.offrampEnabled, "icmp_proxy_enabled": m.icmpProxyEnabled})
		case strings.HasSuffix(path, "/devices/settings") && r.Method == http.MethodGet:
			ok(map[string]any{"gateway_proxy_enabled": m.gatewayProxyEnabled, "gateway_udp_proxy_enabled": m.gatewayUDPProxyEnabled})
		case strings.HasSuffix(path, "/devices/settings") && r.Method == http.MethodPatch:
			var req map[string]bool
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["gateway_proxy_enabled"] {
				m.gatewayProxyEnabled = true
			}
			if req["gateway_udp_proxy_enabled"] {
				m.gatewayUDPProxyEnabled = true
			}
			ok(map[string]any{"gateway_proxy_enabled": m.gatewayProxyEnabled, "gateway_udp_proxy_enabled": m.gatewayUDPProxyEnabled})
		case strings.HasSuffix(path, "/devices/policy") && r.Method == http.MethodGet:
			// Cloudflare's singular /devices/policy returns a single default policy object, not an array.
			ok(cfDevicePolicy{PolicyID: "default", Name: "Default", Default: true, Enabled: true})
		case strings.HasSuffix(path, "/devices/policies") && r.Method == http.MethodGet:
			policies := append([]cfDevicePolicy(nil), m.devicePolicies...)
			if m.conflictProfile {
				policies = append(policies, cfDevicePolicy{
					PolicyID:       "ext-pol-1",
					Name:           "Corporate Existing Profile",
					Enabled:        true,
					Match:          `identity.email == "warp_connector@obrdx.cloudflareaccess.com"`,
					TunnelProtocol: "wireguard",
				})
			}
			ok(policies)
		case strings.HasSuffix(path, "/devices/policy") && r.Method == http.MethodPost:
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			pol := cfDevicePolicy{
				PolicyID:       "ob-pol-1",
				Name:           fmt.Sprint(req["name"]),
				Enabled:        true,
				Match:          fmt.Sprint(req["match"]),
				TunnelProtocol: fmt.Sprint(req["tunnel_protocol"]),
				ServiceModeV2:  &cfServiceModeV2{Mode: "warp"},
				Include:        []cfSplitTunnelEntry{{Address: "100.96.0.0/12"}},
			}
			m.devicePolicies = append(m.devicePolicies, pol)
			ok(pol)
		case strings.Contains(path, "/devices/policy/") && strings.HasSuffix(path, "/include") && r.Method == http.MethodPut:
			ok([]any{})
		case strings.HasSuffix(path, "/gateway/configuration") && r.Method == http.MethodGet:
			ok(map[string]any{"settings": map[string]any{}})
		case strings.HasSuffix(path, "/gateway/rules") && r.Method == http.MethodGet:
			ok(m.gatewayRules)
		case strings.HasSuffix(path, "/gateway/rules") && r.Method == http.MethodPost:
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			rule := cfGatewayRule{
				ID:       "ob-gw-1",
				Name:     fmt.Sprint(req["name"]),
				Enabled:  true,
				Action:   "allow",
				Filters:  []string{"l4"},
				Traffic:  fmt.Sprint(req["traffic"]),
				Identity: fmt.Sprint(req["identity"]),
			}
			m.gatewayRules = append(m.gatewayRules, rule)
			ok(rule)
		case strings.HasSuffix(path, "/warp_connector") && r.Method == http.MethodGet:
			list := make([]cfWarpConnector, 0, len(m.createdNodes))
			for _, n := range m.createdNodes {
				list = append(list, n)
			}
			ok(list)
		case strings.HasSuffix(path, "/warp_connector") && r.Method == http.MethodPost:
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			m.createCalls++
			id := fmt.Sprintf("cf-node-%d", m.createCalls)
			node := cfWarpConnector{ID: id, Name: req["name"], Status: "inactive"}
			if m.timeoutCreateNode {
				if m.timeoutCreateCommits {
					m.createdNodes[id] = node
				}
				fail(504, "gateway timeout while creating warp connector")
				return
			}
			m.createdNodes[id] = node
			ok(node)
		case strings.Contains(path, "/warp_connector/") && strings.HasSuffix(path, "/token") && r.Method == http.MethodGet:
			if m.failFetchToken {
				fail(500, "temporary cloudflare token fetch error")
				return
			}
			m.connectorTokenSeq++
			ok(fmt.Sprintf("secret-connector-token-%d", m.connectorTokenSeq))
		case strings.Contains(path, "/warp_connector/") && r.Method == http.MethodGet:
			id := path[strings.LastIndex(path, "/")+1:]
			if node, exists := m.createdNodes[id]; exists {
				ok(node)
			} else {
				fail(404, "not found")
			}
		case strings.Contains(path, "/warp_connector/") && r.Method == http.MethodDelete:
			m.deleteCalls++
			if m.failDeleteNode {
				fail(500, "temporary cloudflare delete failure")
				return
			}
			id := path[strings.LastIndex(path, "/")+1:]
			delete(m.createdNodes, id)
			ok(map[string]any{"id": id})
		default:
			fail(404, "unexpected path "+path)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func TestCFMeshEndToEndActivationRedactionPreflightAndLifecycle(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "mesh-master-secret", "")
	mockCF, cfSrv := newMockCloudflareMeshAPI(t)
	app.cfMeshAPIBase = cfSrv.URL

	admin := &model.User{Username: "mesh-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "55555555-5555-4555-8555-555555555555", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)

	// 1. Create interconnect network via Changeset (same path as Web/REST/MCP)
	applyAutomationChangeset(t, app, p, "mesh-net-create", automation.OperationRequest{
		Capability: "interconnect.networks.create",
		Input: json.RawMessage(`{
			"name":"主网络",
			"account_id":"acc-001",
			"organization":"obrdx",
			"api_token":"cf-super-secret-api-token",
			"mesh_cidr":"100.96.0.0/12",
			"managed_scope":{
				"manage_device_profile":true,
				"manage_connectivity":true,
				"manage_gateway_proxy":true,
				"manage_gateway_policy":true,
				"tos_accepted":true
			}
		}`),
	})
	overview, err := app.interconnectNetworksOverview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	overviewJSON, _ := json.Marshal(overview)
	if strings.Contains(string(overviewJSON), "cf-super-secret-api-token") {
		t.Fatalf("API token leaked in overview response: %s", string(overviewJSON))
	}
	nets, err := db.ListInterconnectNetworks(ctx)
	if err != nil || len(nets) != 1 || !nets[0].TokenConfigured {
		t.Fatalf("expected 1 configured network, got %+v err=%v", nets, err)
	}
	netID := nets[0].ID

	// 2. Account check blocks when conflicting external policy exists (never overwrites!)
	mockCF.conflictProfile = true
	checkRes, netAfterConflict, _ := app.CheckInterconnectNetwork(ctx, netID, true)
	if len(checkRes.Conflicts) == 0 || netAfterConflict.Status != model.InterconnectNetworkStatusConflict {
		t.Fatalf("expected conflict status when external profile overlaps, got res=%+v net=%+v", checkRes, netAfterConflict)
	}
	mockCF.conflictProfile = false

	// 3. Account check with apply=true initializes OBoard-managed resources cleanly
	checkRes, netReady, err := app.CheckInterconnectNetwork(ctx, netID, true)
	if err != nil || !checkRes.Ready || netReady.Status != model.InterconnectNetworkStatusReady || !mockCF.offrampEnabled {
		t.Fatalf("expected network ready after managed apply, got res=%+v net=%+v err=%v", checkRes, netReady, err)
	}

	// 4. Create 3 servers: A (capable), B (capable), C (no CF Mesh capability -> old Agent)
	srvA := &model.Server{Name: "srv-A", AgentID: "agent-a", AgentTokenHash: "hash-a", EntryAddress: "198.51.100.1", PublicIPv4: "198.51.100.1", Status: model.ServerOnline, KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller, model.KernelCapabilityMeshOutboundProbe}}
	srvB := &model.Server{Name: "srv-B", AgentID: "agent-b", AgentTokenHash: "hash-b", EntryAddress: "198.51.100.2", PublicIPv4: "198.51.100.2", Status: model.ServerOnline, KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller, model.KernelCapabilityMeshOutboundProbe}}
	srvC := &model.Server{Name: "srv-C", AgentID: "agent-c", AgentTokenHash: "hash-c", EntryAddress: "198.51.100.3", PublicIPv4: "198.51.100.3", Status: model.ServerOnline, KernelCapabilities: []string{}}
	for _, sv := range []*model.Server{srvA, srvB, srvC} {
		if err := db.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}

	// Verify newly added servers are NOT automatically activated!
	if m, _ := db.GetServerMeshMember(ctx, srvA.ID); m != nil {
		t.Fatalf("new server must not auto-activate CF Mesh: %+v", m)
	}

	// 5. Build topology: root on A -> step1 (A->B singbox) -> step2 (B->C singbox), plus a port_forward path
	rootIn := &model.Inbound{ServerID: srvA.ID, Name: "root-vless", Protocol: model.ProtocolVLESS, Port: 443, Enabled: true, ConfigJSON: `{}`}
	if err := db.CreateInbound(ctx, rootIn); err != nil {
		t.Fatal(err)
	}
	path1 := &model.ProxyPath{InboundID: rootIn.ID, Kind: model.ProxyPathKindChain, Secret: "path-sec-1", Enabled: true}
	if err := db.CreateProxyPath(ctx, path1); err != nil {
		t.Fatal(err)
	}
	stepAB := &model.ProxyPathStep{PathID: path1.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &srvB.ID, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}
	stepBC := &model.ProxyPathStep{PathID: path1.ID, Position: 2, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &srvC.ID, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}
	if err := db.CreateProxyPathStep(ctx, stepAB); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, stepBC); err != nil {
		t.Fatal(err)
	}

	// Preflight check before any activation: both inactive
	pf, err := app.EvaluateCFMeshStepEligibility(ctx, &p, stepAB.ID, 0)
	if err != nil || pf.Eligible || pf.Reason != "请先激活两端服务器的 CF Mesh" {
		t.Fatalf("expected both_inactive preflight, got %+v err=%v", pf, err)
	}
	// Preflight check on B->C where C has outdated Agent:
	pfBC, err := app.EvaluateCFMeshStepEligibility(ctx, &p, stepBC.ID, 0)
	if err != nil || pfBC.Eligible || pfBC.Reason != "请先更新对应服务器的 Agent" {
		t.Fatalf("expected agent_outdated on B->C, got %+v err=%v", pfBC, err)
	}

	// 6. Drive full activation workflow on Server A (verifying task secret redaction!)
	opA, err := app.StartServerMeshActivation(ctx, srvA.ID, netID, "mesh-admin")
	if err != nil || opA.Stage != model.MeshStageEnvCheck || opA.AgentTaskID == 0 {
		t.Fatalf("start activation A failed: op=%+v err=%v", opA, err)
	}
	completeTask := func(taskID int64, res model.CFMeshManageTaskResult) {
		t.Helper()
		task, err := db.GetTask(ctx, taskID)
		if err != nil || task == nil {
			t.Fatalf("get task %d: %v", taskID, err)
		}
		raw, _ := json.Marshal(res)
		_ = db.CompleteTask(ctx, taskID, "succeeded", string(raw))
		app.handleCFMeshTaskResult(ctx, *task, "succeeded", string(raw))
	}

	// Stage 1: env_check passes -> dispatches local install BEFORE creating any CF node!
	completeTask(opA.AgentTaskID, model.CFMeshManageTaskResult{OperationID: opA.ID, Action: model.CFMeshActionEnvCheck, OK: true, DistroSupported: true})
	opA2, _ := db.GetMeshOperation(ctx, opA.ID)
	if opA2.Stage != model.MeshStageInstall || opA2.CFNodeID != "" || mockCF.createCalls != 0 {
		t.Fatalf("expected install stage with 0 CF nodes before local install, got op=%+v calls=%d", opA2, mockCF.createCalls)
	}
	// Stage 2: install passes -> creates CF node (1 call), fetches token, & dispatches register
	completeTask(opA2.AgentTaskID, model.CFMeshManageTaskResult{OperationID: opA.ID, Action: model.CFMeshActionInstall, OK: true, DistroSupported: true, Installed: true, ClientVersion: "2026.5.1"})
	opA3, _ := db.GetMeshOperation(ctx, opA.ID)
	if opA3.Stage != model.MeshStageRegister || opA3.CFNodeID == "" || mockCF.createCalls != 1 || opA3.AgentTaskID == 0 {
		t.Fatalf("expected register stage with 1 CF node, got op=%+v calls=%d", opA3, mockCF.createCalls)
	}
	// Verify connector_token is REDACTED even for RoleAdmin in sanitizeTaskForRole!
	regTask, _ := db.GetTask(ctx, opA3.AgentTaskID)
	sanitized := sanitizeTaskForRole(*regTask, model.RoleAdmin)
	if strings.Contains(sanitized.PayloadJSON, "secret-connector-token") {
		t.Fatalf("connector_token leaked in admin task view: %s", sanitized.PayloadJSON)
	}
	// Stage 3: register passes -> dispatches connect AND scrubs stored task payload!
	completeTask(opA3.AgentTaskID, model.CFMeshManageTaskResult{OperationID: opA.ID, Action: model.CFMeshActionRegister, OK: true, DistroSupported: true, Installed: true, Registered: true, Organization: "obrdx", DeviceID: "dev-a"})
	regTaskAfter, _ := db.GetTask(ctx, opA3.AgentTaskID)
	if strings.Contains(regTaskAfter.PayloadJSON, "secret-connector-token") {
		t.Fatalf("connector_token was not scrubbed from agent_tasks after completion: %s", regTaskAfter.PayloadJSON)
	}
	// Stage 4: connect passes -> server A is active & online!
	opA4, _ := db.GetMeshOperation(ctx, opA.ID)
	completeTask(opA4.AgentTaskID, model.CFMeshManageTaskResult{OperationID: opA.ID, Action: model.CFMeshActionConnect, OK: true, DistroSupported: true, Installed: true, Registered: true, Connected: true, Organization: "obrdx", DeviceID: "dev-a", MeshIP: "100.96.0.10", InterfaceName: "CloudflareWARP", ClientVersion: "2026.5.1", RouteVerified: true, DNSVerified: true, DefaultRouteIntact: true, FailClosedRouteActive: true})

	memberA, _ := db.GetServerMeshMember(ctx, srvA.ID)
	if memberA == nil || memberA.ActivationState != model.MeshActivationActive || !memberA.Online || memberA.MeshIP != "100.96.0.10" {
		t.Fatalf("expected server A active & online, got %+v", memberA)
	}

	// Retry/re-activate on Server A must REUSE existing CF node without creating a duplicate!
	opARetry, err := app.RetryServerMeshActivation(ctx, srvA.ID, "mesh-admin")
	if err != nil {
		t.Fatalf("retry activation A: %v", err)
	}
	completeTask(opARetry.AgentTaskID, model.CFMeshManageTaskResult{OperationID: opARetry.ID, Action: model.CFMeshActionEnvCheck, OK: true, DistroSupported: true})
	opARetryInstall, _ := db.GetMeshOperation(ctx, opARetry.ID)
	completeTask(opARetryInstall.AgentTaskID, model.CFMeshManageTaskResult{OperationID: opARetry.ID, Action: model.CFMeshActionInstall, OK: true, DistroSupported: true, Installed: true, ClientVersion: "2026.5.1"})
	if mockCF.createCalls != 1 {
		t.Fatalf("expected retry to reuse existing CF node (1 total create), got %d", mockCF.createCalls)
	}
	// Restore member A active state after retry env_check fixture
	nowTime := time.Now().UTC()
	memberA.ActivationState = model.MeshActivationActive
	memberA.LastReportedAt = &nowTime
	_, _ = db.UpsertServerMeshMember(ctx, *memberA)

	// Preflight with A active, B still inactive:
	pfOnlyA, _ := app.EvaluateCFMeshStepEligibility(ctx, &p, stepAB.ID, 0)
	if pfOnlyA.Eligible || pfOnlyA.Reason != "请先激活后一台服务器的 CF Mesh" {
		t.Fatalf("expected target_inactive reason, got %+v", pfOnlyA)
	}

	// Activate Server B directly into active/online state in DB for preflight + topology test
	_, err = db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
		ServerID: srvB.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationActive,
		CFNodeID: "cf-node-b", MeshIP: "100.96.0.20", MeshInterface: "CloudflareWARP", ConnectionState: model.MeshConnectionConnected,
		RouteVerified: true, DNSVerified: true, DistroSupported: true, LastReportedAt: &nowTime,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 7. Preflight now passes! Enable CF Mesh on step A->B via Changeset
	pfReady, _ := app.EvaluateCFMeshStepEligibility(ctx, &p, stepAB.ID, 0)
	if !pfReady.Eligible || pfReady.NetworkID != netID || pfReady.SourceMeshIP != "100.96.0.10" || pfReady.TargetMeshIP != "100.96.0.20" {
		t.Fatalf("expected step A->B eligible, got %+v", pfReady)
	}
	applyAutomationChangeset(t, app, p, "step-ab-mesh-on", automation.OperationRequest{
		Capability: "proxy_paths.steps.interconnect.update",
		Input:      json.RawMessage(fmt.Sprintf(`{"step_id":%d,"enabled":true,"network_id":%d,"verify_before_switch":false}`, stepAB.ID, netID)),
	})

	// 8. Deactivating Server B while step A->B references it MUST be blocked (no silent revert to public direct!)
	_, refs, err := app.DeactivateServerMesh(ctx, srvB.ID, false, "mesh-admin")
	if err == nil || len(refs) != 1 {
		t.Fatalf("expected deactivate blocked with 1 reference, got refs=%+v err=%v", refs, err)
	}

	// 9. Server deletion captures CF node & enqueues cloud cleanup when cloud delete fails!
	mockCF.failDeleteNode = true
	if status, delErr := app.deleteServerRecord(ctx, srvA.ID, &admin.ID, "test", "127.0.0.1"); delErr != nil || status != 0 {
		t.Fatalf("delete server A failed: status=%d err=%v", status, delErr)
	}
	// Run cloud cleanup once synchronously to verify failed delete stays tracked in mesh_cloud_cleanups
	_ = app.revokeCloudNodeOrEnqueue(ctx, netID, 0, memberA.CFNodeID, "server_deleted_test")
	cleanups, _ := db.ListMeshCloudCleanups(ctx, false)
	if len(cleanups) == 0 {
		t.Fatalf("expected failed cloud node deletion to be tracked in mesh_cloud_cleanups")
	}
	// Once Cloudflare recovers, retrying cleanup marks it done!
	mockCF.failDeleteNode = false
	for _, cl := range cleanups {
		if err := app.executeMeshCloudCleanup(ctx, cl); err != nil {
			t.Fatalf("retry cleanup failed: %v", err)
		}
	}
	remaining, _ := db.ListMeshCloudCleanups(ctx, false)
	if len(remaining) != 0 {
		t.Fatalf("expected 0 pending cleanups after retry, got %+v", remaining)
	}
}

func TestCFMeshDebian13MissingDependencyAndSplitTokenRetry(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "mesh-master-secret", "")
	mockCF, cfSrv := newMockCloudflareMeshAPI(t)
	app.cfMeshAPIBase = cfSrv.URL

	admin := &model.User{Username: "mesh-admin-2", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "66666666-6666-4666-8666-666666666666", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	applyAutomationChangeset(t, app, p, "mesh-net-create-d13", automation.OperationRequest{
		Capability: "interconnect.networks.create",
		Input: json.RawMessage(`{
			"name":"主网络",
			"account_id":"acc-d13",
			"organization":"obrdx",
			"api_token":"cf-secret-token",
			"mesh_cidr":"100.96.0.0/12",
			"managed_scope":{"manage_device_profile":true,"manage_connectivity":true,"manage_gateway_proxy":true,"manage_gateway_policy":true,"tos_accepted":true}
		}`),
	})
	nets, _ := db.ListInterconnectNetworks(ctx)
	netID := nets[0].ID

	srvKT := &model.Server{Name: "KT-15", AgentID: "agent-kt15", AgentTokenHash: "hash-kt15", EntryAddress: "198.51.100.15", PublicIPv4: "198.51.100.15", Status: model.ServerOnline, KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller, model.KernelCapabilityMeshOutboundProbe}}
	if err := db.CreateServer(ctx, srvKT); err != nil {
		t.Fatal(err)
	}

	finishTask := func(taskID int64, status string, res model.CFMeshManageTaskResult) {
		t.Helper()
		task, err := db.GetTask(ctx, taskID)
		if err != nil || task == nil {
			t.Fatalf("get task %d: %v", taskID, err)
		}
		raw, _ := json.Marshal(res)
		_ = db.CompleteTask(ctx, taskID, status, string(raw))
		app.handleCFMeshTaskResult(ctx, *task, status, string(raw))
	}

	// Path 1: Debian 13 missing gpg fails at install_client -> 0 cloud nodes created!
	op1, err := app.StartServerMeshActivation(ctx, srvKT.ID, netID, "mesh-admin-2")
	if err != nil {
		t.Fatal(err)
	}
	finishTask(op1.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op1.ID, Action: model.CFMeshActionEnvCheck, OK: true, DistroSupported: true})
	op1AfterEnv, _ := db.GetMeshOperation(ctx, op1.ID)
	if op1AfterEnv.Stage != model.MeshStageInstall || mockCF.createCalls != 0 {
		t.Fatalf("expected install stage with 0 cloud creates, got op=%+v creates=%d", op1AfterEnv, mockCF.createCalls)
	}
	finishTask(op1AfterEnv.AgentTaskID, "failed", model.CFMeshManageTaskResult{
		OperationID:         op1.ID,
		Action:              model.CFMeshActionInstall,
		OK:                  false,
		Stage:               "install_client",
		FailureCode:         model.CFMeshFailureMissingDependency,
		Retryable:           true,
		MissingDependencies: []string{"gnupg"},
		DistroSupported:     true,
		Error:               "缺少必要系统依赖（gnupg）: unable to locate package",
	})
	op1Failed, _ := db.GetMeshOperation(ctx, op1.ID)
	member1, _ := db.GetServerMeshMember(ctx, srvKT.ID)
	if mockCF.createCalls != 0 {
		t.Fatalf("expected 0 cloud node creates when local dependency fails, got %d", mockCF.createCalls)
	}
	if op1Failed.FailureCode != model.CFMeshFailureMissingDependency || op1Failed.FailedStage != model.MeshStageInstall || !op1Failed.Retryable {
		t.Fatalf("unexpected failed operation metadata: %+v", op1Failed)
	}
	if member1 == nil || member1.CFNodeID != "" || member1.FailureCode != model.CFMeshFailureMissingDependency || member1.FailedStage != model.MeshStageInstall || !member1.Retryable {
		t.Fatalf("unexpected member metadata after missing dep failure: %+v", member1)
	}

	// Path 2: After gpg is installed, retry installs client -> creates 1 cloud node & persists ID ->
	// fails at separate fetch_token stage -> CFNodeID stays persisted!
	mockCF.failFetchToken = true
	op2, err := app.RetryServerMeshActivation(ctx, srvKT.ID, "mesh-admin-2")
	if err != nil {
		t.Fatal(err)
	}
	finishTask(op2.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op2.ID, Action: model.CFMeshActionEnvCheck, OK: true, DistroSupported: true})
	op2Install, _ := db.GetMeshOperation(ctx, op2.ID)
	finishTask(op2Install.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op2.ID, Action: model.CFMeshActionInstall, OK: true, DistroSupported: true, Installed: true, ClientVersion: "2026.5.10"})

	op2Failed, _ := db.GetMeshOperation(ctx, op2.ID)
	member2, _ := db.GetServerMeshMember(ctx, srvKT.ID)
	if mockCF.createCalls != 1 {
		t.Fatalf("expected exactly 1 cloud node create, got %d", mockCF.createCalls)
	}
	if op2Failed.Status != model.MeshOperationStatusFailed || op2Failed.FailureCode != model.CFMeshFailureFetchTokenFailed || op2Failed.FailedStage != model.MeshStageFetchToken || !op2Failed.Retryable {
		t.Fatalf("expected fetch_token_failed at fetch_token stage, got %+v", op2Failed)
	}
	if member2 == nil || member2.CFNodeID != "cf-node-1" {
		t.Fatalf("expected persisted CFNodeID=cf-node-1 after fetch_token failure, got %+v", member2)
	}

	// Path 3: Token endpoint recovers -> retry ONLY re-fetches token for persisted cf-node-1
	// (skips env_check/install_client/create_node, createCalls stays 1!) and completes!
	mockCF.failFetchToken = false
	op3, err := app.RetryServerMeshActivation(ctx, srvKT.ID, "mesh-admin-2")
	if err != nil {
		t.Fatal(err)
	}
	if op3.Stage != model.MeshStageRegister || op3.CFNodeID != "cf-node-1" || mockCF.createCalls != 1 || op3.AgentTaskID == 0 {
		t.Fatalf("expected fetch_token retry to jump straight to register reusing cf-node-1 with createCalls=1, got op=%+v creates=%d", op3, mockCF.createCalls)
	}
	finishTask(op3.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op3.ID, Action: model.CFMeshActionRegister, OK: true, DistroSupported: true, Installed: true, Registered: true, Organization: "obrdx", DeviceID: "dev-kt15"})
	op3Conn, _ := db.GetMeshOperation(ctx, op3.ID)
	finishTask(op3Conn.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op3.ID, Action: model.CFMeshActionConnect, OK: true, DistroSupported: true, Installed: true, Registered: true, Connected: true, Organization: "obrdx", DeviceID: "dev-kt15", MeshIP: "100.96.0.15", InterfaceName: "CloudflareWARP", ClientVersion: "2026.5.10", RouteVerified: true, DNSVerified: true, DefaultRouteIntact: true, ControllerRouteIntact: true, PublicIPv4RouteIntact: true, PublicIPv6RouteIntact: true, ControllerDialOK: true, FailClosedRouteActive: true})

	member3, _ := db.GetServerMeshMember(ctx, srvKT.ID)
	if member3 == nil || member3.ActivationState != model.MeshActivationActive || !member3.Online || member3.MeshIP != "100.96.0.15" || member3.FailureCode != "" || member3.CFNodeID != "cf-node-1" {
		t.Fatalf("expected KT-15 active with cleared failure state and single cf-node-1, got %+v", member3)
	}
	if mockCF.createCalls != 1 {
		t.Fatalf("expected total cloud node creates == 1 across full flow, got %d", mockCF.createCalls)
	}
	// Verify management route healthy vs peer_verification_state=unverified separation!
	detail3, err := app.interconnectServerDetail(ctx, srvKT.ID)
	if err != nil {
		t.Fatal(err)
	}
	detailMember3, _ := detail3["member"].(*model.ServerMeshMember)
	if detailMember3 == nil || detailMember3.PeerVerificationState != "unverified" {
		t.Fatalf("expected peer_verification_state=unverified before peer probe, got %+v", detailMember3)
	}
}

func TestCFMeshBlocksActivationUntilInstallerCapabilityReported(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "mesh-master-secret", "")
	mockCF, cfSrv := newMockCloudflareMeshAPI(t)
	app.cfMeshAPIBase = cfSrv.URL

	admin := &model.User{Username: "mesh-admin-pr2", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "77777777-7777-4777-8777-777777777777", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	applyAutomationChangeset(t, app, p, "mesh-net-pr2", automation.OperationRequest{
		Capability: "interconnect.networks.create",
		Input: json.RawMessage(`{
			"name":"主网络",
			"account_id":"acc-pr2",
			"organization":"obrdx",
			"api_token":"cf-secret-token",
			"mesh_cidr":"100.96.0.0/12",
			"managed_scope":{"manage_device_profile":true,"manage_connectivity":true,"manage_gateway_proxy":true,"manage_gateway_policy":true,"tos_accepted":true}
		}`),
	})
	nets, _ := db.ListInterconnectNetworks(ctx)
	netID := nets[0].ID

	// Legacy Debian host upgraded by old binary-only updater: has cf_mesh_v1 but NOT cf_mesh_installer_v1.
	srvLegacy := &model.Server{
		Name:               "legacy-debian",
		AgentID:            "agent-legacy",
		AgentTokenHash:     "hash-legacy",
		EntryAddress:       "198.51.100.50",
		PublicIPv4:         "198.51.100.50",
		Status:             model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityCFMesh},
	}
	if err := db.CreateServer(ctx, srvLegacy); err != nil {
		t.Fatal(err)
	}

	detail, err := app.interconnectServerDetail(ctx, srvLegacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail["installer_ready"] != false || detail["agent_cf_mesh_ready"] != true {
		t.Fatalf("expected installer_ready=false and agent_cf_mesh_ready=true, got %+v", detail)
	}

	_, err = app.StartServerMeshActivation(ctx, srvLegacy.ID, netID, "mesh-admin-pr2")
	if err == nil || !strings.Contains(err.Error(), "安装组件待升级") {
		t.Fatalf("expected activation blocked with 安装组件待升级, got err=%v", err)
	}
	if mockCF.createCalls != 0 {
		t.Fatalf("expected 0 cloud node creates when installer capability missing, got %d", mockCF.createCalls)
	}
	ops, _ := db.ListMeshOperations(ctx, srvLegacy.ID, 10)
	if len(ops) != 0 {
		t.Fatalf("expected 0 mesh operations dispatched when installer capability missing, got %+v", ops)
	}
	stealth := &model.Server{
		Name:               "stealth-debian",
		AgentID:            "agent-stealth",
		AgentTokenHash:     "hash-stealth",
		EntryAddress:       "198.51.100.51",
		Status:             model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityStealthActive},
	}
	if err := db.CreateServer(ctx, stealth); err != nil {
		t.Fatal(err)
	}
	detail, err = app.interconnectServerDetail(ctx, stealth.ID)
	if err != nil || detail["installer_skipped_stealth"] != true {
		t.Fatalf("expected an explicit installer reason for the security-process layout: detail=%+v err=%v", detail, err)
	}
	_, err = app.StartServerMeshActivation(ctx, stealth.ID, netID, "mesh-admin-pr2")
	if err == nil || err.Error() != cfMeshInstallerStealthReason || mockCF.createCalls != 0 {
		t.Fatalf("expected no Cloudflare write when the security-process layout skipped the installer: err=%v creates=%d", err, mockCF.createCalls)
	}
}

func TestCFMeshPR3ConcurrencyTimeoutReconcileAndBatchRetryFailedOnly(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "mesh-master-secret", "")
	mockCF, cfSrv := newMockCloudflareMeshAPI(t)
	app.cfMeshAPIBase = cfSrv.URL

	admin := &model.User{Username: "mesh-admin-pr3", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "88888888-8888-4888-8888-888888888888", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	applyAutomationChangeset(t, app, p, "mesh-net-pr3", automation.OperationRequest{
		Capability: "interconnect.networks.create",
		Input: json.RawMessage(`{
			"name":"主网络",
			"account_id":"acc-pr3",
			"organization":"obrdx",
			"api_token":"cf-secret-token",
			"mesh_cidr":"100.96.0.0/12",
			"managed_scope":{"manage_device_profile":true,"manage_connectivity":true,"manage_gateway_proxy":true,"manage_gateway_policy":true,"tos_accepted":true}
		}`),
	})
	nets, _ := db.ListInterconnectNetworks(ctx)
	netID := nets[0].ID

	caps := []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller, model.KernelCapabilityMeshOutboundProbe}
	srv1 := &model.Server{Name: "srv-1", AgentID: "agent-1", AgentTokenHash: "h1", EntryAddress: "198.51.100.1", PublicIPv4: "198.51.100.1", Status: model.ServerOnline, KernelCapabilities: caps}
	srv2 := &model.Server{Name: "srv-2", AgentID: "agent-2", AgentTokenHash: "h2", EntryAddress: "198.51.100.2", PublicIPv4: "198.51.100.2", Status: model.ServerOnline, KernelCapabilities: caps}
	srv3 := &model.Server{Name: "srv-3", AgentID: "agent-3", AgentTokenHash: "h3", EntryAddress: "198.51.100.3", PublicIPv4: "198.51.100.3", Status: model.ServerOnline, KernelCapabilities: caps}
	for _, sv := range []*model.Server{srv1, srv2, srv3} {
		if err := db.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}

	finishTask := func(taskID int64, status string, res model.CFMeshManageTaskResult) {
		t.Helper()
		task, err := db.GetTask(ctx, taskID)
		if err != nil || task == nil {
			t.Fatalf("get task %d: %v", taskID, err)
		}
		raw, _ := json.Marshal(res)
		_ = db.CompleteTask(ctx, taskID, status, string(raw))
		app.handleCFMeshTaskResult(ctx, *task, status, string(raw))
	}

	// 1. Single active activation per (network_id, server_id)
	op1, err := app.StartServerMeshActivation(ctx, srv1.ID, netID, "mesh-admin-pr3")
	if err != nil {
		t.Fatal(err)
	}
	if _, dupErr := app.StartServerMeshActivation(ctx, srv1.ID, netID, "mesh-admin-pr3"); dupErr == nil || !strings.Contains(dupErr.Error(), "进行中") {
		t.Fatalf("expected concurrent activation rejected, got err=%v", dupErr)
	}

	// 2. Create timeout without committed node -> create_node_reconcile_required;
	// retry reconciles only, finds 0 matches -> stops with create_node_ambiguous and NEVER creates a second time!
	mockCF.timeoutCreateNode = true
	mockCF.timeoutCreateCommits = false
	finishTask(op1.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op1.ID, Action: model.CFMeshActionEnvCheck, OK: true, DistroSupported: true})
	op1Install, _ := db.GetMeshOperation(ctx, op1.ID)
	finishTask(op1Install.AgentTaskID, "succeeded", model.CFMeshManageTaskResult{OperationID: op1.ID, Action: model.CFMeshActionInstall, OK: true, DistroSupported: true, Installed: true, ClientVersion: "2026.5.10"})

	op1Failed, _ := db.GetMeshOperation(ctx, op1.ID)
	if op1Failed.FailureCode != model.CFMeshFailureCreateNodeUncertain || !op1Failed.Retryable || mockCF.createCalls != 1 {
		t.Fatalf("expected create_node_reconcile_required with 1 create call, got op=%+v creates=%d", op1Failed, mockCF.createCalls)
	}
	op1Reconcile, err := app.RetryServerMeshActivation(ctx, srv1.ID, "mesh-admin-pr3")
	if err != nil {
		t.Fatal(err)
	}
	if op1Reconcile.Status != model.MeshOperationStatusFailed || op1Reconcile.FailureCode != model.CFMeshFailureCreateNodeAmbiguous || op1Reconcile.Retryable {
		t.Fatalf("expected reconcile-only with 0 matches to stop as create_node_ambiguous non-retryable, got %+v", op1Reconcile)
	}
	if mockCF.createCalls != 1 {
		t.Fatalf("reconcile-only MUST NOT call POST /warp_connector again, got createCalls=%d", mockCF.createCalls)
	}

	// 3. Batch retry_failed_only: srv1 active (skipped), srv2 retryable apt_busy (retried), srv3 non-retryable apt_signature_failed (blocked)
	nowTime := time.Now().UTC()
	_, _ = db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
		ServerID: srv1.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationActive,
		CFNodeID: "cf-node-ready", MeshIP: "100.96.0.1", ConnectionState: model.MeshConnectionConnected, RouteVerified: true, LastReportedAt: &nowTime,
	})
	_, _ = db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
		ServerID: srv2.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationError,
		FailureCode: model.CFMeshFailureAptBusy, FailedStage: model.MeshStageInstall, Retryable: true, LastError: "apt lock busy",
	})
	_, _ = db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
		ServerID: srv3.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationError,
		FailureCode: model.CFMeshFailureAptSignatureFailed, FailedStage: model.MeshStageInstall, Retryable: false, LastError: "signature verification failed",
	})

	batchInput := json.RawMessage(fmt.Sprintf(`{"network_id":%d,"server_ids":[%d,%d,%d],"retry_failed_only":true}`, netID, srv1.ID, srv2.ID, srv3.ID))
	cs, err := app.automation.Create(ctx, p, automation.CreateRequest{
		IdempotencyKey: "batch-retry-failed-only",
		Operations:     []automation.OperationRequest{{Capability: "servers.mesh.batch_activate", Input: batchInput}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.automation.Validate(ctx, p, cs.ID); err != nil {
		t.Fatal(err)
	}
	approved, err := app.automation.Approve(ctx, p, cs.ID, "ok")
	if err != nil {
		t.Fatal(err)
	}
	applied := approved
	if applied.Status != model.ChangesetSucceeded {
		applied, err = app.automation.Apply(ctx, p, cs.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(applied.Operations) != 1 {
		t.Fatalf("expected 1 applied operation, got %+v", applied.Operations)
	}
	rawRes := []byte(applied.Operations[0].Result)
	var parsed struct {
		Succeeded int `json:"succeeded"`
		Failed    int `json:"failed"`
		Skipped   int `json:"skipped"`
		Results   []struct {
			ServerID    int64  `json:"server_id"`
			OK          bool   `json:"ok"`
			Skipped     bool   `json:"skipped"`
			FailureCode string `json:"failure_code"`
			Retryable   bool   `json:"retryable"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rawRes, &parsed); err != nil {
		t.Fatalf("unmarshal batch result %q: %v", string(rawRes), err)
	}
	if parsed.Skipped != 1 || parsed.Succeeded != 1 || parsed.Failed != 1 {
		t.Fatalf("expected skipped=1 succeeded=1 failed=1, got %+v (raw=%s)", parsed, string(rawRes))
	}
	if !parsed.Results[0].Skipped || !parsed.Results[1].OK || parsed.Results[2].OK || parsed.Results[2].FailureCode != model.CFMeshFailureAptSignatureFailed || parsed.Results[2].Retryable {
		t.Fatalf("unexpected per-server batch retry results: %+v", parsed.Results)
	}
}

func TestCFMeshPeerLatencyBidirectional(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "mesh-master-secret", "")
	_, cfSrv := newMockCloudflareMeshAPI(t)
	app.cfMeshAPIBase = cfSrv.URL

	admin := &model.User{Username: "mesh-admin-latency", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "99999999-9999-4999-8999-999999999999", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	applyAutomationChangeset(t, app, p, "mesh-net-latency", automation.OperationRequest{
		Capability: "interconnect.networks.create",
		Input: json.RawMessage(`{
			"name":"主网络",
			"account_id":"acc-latency",
			"organization":"obrdx",
			"api_token":"cf-secret-token",
			"mesh_cidr":"100.96.0.0/12",
			"managed_scope":{"manage_device_profile":true,"manage_connectivity":true,"manage_gateway_proxy":true,"manage_gateway_policy":true,"tos_accepted":true}
		}`),
	})
	nets, err := db.ListInterconnectNetworks(ctx)
	if err != nil || len(nets) != 1 {
		t.Fatalf("list networks: %v %+v", err, nets)
	}
	netID := nets[0].ID

	caps := []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller, model.AgentCapabilityCFMeshLatency}
	srvA := &model.Server{Name: "Tokyo-A", AgentID: "agent-a", AgentTokenHash: "ha", EntryAddress: "198.51.100.10", PublicIPv4: "198.51.100.10", Status: model.ServerOnline, KernelCapabilities: caps}
	srvB := &model.Server{Name: "Singapore-B", AgentID: "agent-b", AgentTokenHash: "hb", EntryAddress: "198.51.100.20", PublicIPv4: "198.51.100.20", Status: model.ServerOnline, KernelCapabilities: caps}
	srvOld := &model.Server{Name: "Legacy-YT", AgentID: "agent-old", AgentTokenHash: "ho", EntryAddress: "198.51.100.30", PublicIPv4: "198.51.100.30", Status: model.ServerOnline, KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller}}
	for _, sv := range []*model.Server{srvA, srvB, srvOld} {
		if err := db.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}

	nowTime := time.Now().UTC()
	for _, m := range []model.ServerMeshMember{
		{
			ServerID: srvA.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationActive,
			CFNodeID: "cf-node-a", MeshIP: "100.96.0.10", ConnectionState: model.MeshConnectionConnected, RouteVerified: true,
			PeerVerificationState: "unverified", LastReportedAt: &nowTime,
		},
		{
			ServerID: srvB.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationActive,
			CFNodeID: "cf-node-b", MeshIP: "100.96.0.20", ConnectionState: model.MeshConnectionConnected, RouteVerified: true,
			PeerVerificationState: "unverified", LastReportedAt: &nowTime,
		},
		{
			ServerID: srvOld.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationActive,
			CFNodeID: "cf-node-old", MeshIP: "100.96.0.30", ConnectionState: model.MeshConnectionConnected, RouteVerified: true,
			PeerVerificationState: "unverified", LastReportedAt: &nowTime,
		},
	} {
		if _, err := db.UpsertServerMeshMember(ctx, m); err != nil {
			t.Fatal(err)
		}
	}

	// Older Agent lacking cf_mesh_latency_v1 must be rejected upfront with an upgrade hint.
	if _, oldErr := app.TestCFMeshPeerLatency(ctx, &p, srvOld.ID, srvB.ID, 4, true); oldErr == nil || !strings.Contains(oldErr.Error(), "升级 Agent") {
		t.Fatalf("expected upgrade hint for legacy agent without cf_mesh_latency_v1, got %v", oldErr)
	}

	// Simulate Agent completing queued latency probe tasks asynchronously.
	doneCompleter := make(chan struct{})
	go func() {
		defer close(doneCompleter)
		completed := map[int64]bool{}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && len(completed) < 2 {
			for _, serverID := range []int64{srvA.ID, srvB.ID} {
				tasks, err := db.ListTasksByServer(ctx, serverID, 10)
				if err != nil {
					continue
				}
				for _, task := range tasks {
					if task.Type != model.AgentTaskTypeProbeMeshLink || task.Status != "pending" || completed[task.ID] {
						continue
					}
					var payload model.ProbeMeshLinkTaskPayload
					_ = json.Unmarshal([]byte(task.PayloadJSON), &payload)
					if payload.Mode != "latency" {
						continue
					}
					var res model.ProbeMeshLinkTaskResult
					if task.ServerID == srvA.ID {
						res = model.ProbeMeshLinkTaskResult{
							Mode: "icmp", OK: true,
							LatencyMS: 24, MinLatencyMS: 22, AvgLatencyMS: 24, MaxLatencyMS: 27, JitterMS: 2,
							SampleCount: 4, SuccessCount: 4, LossRate: 0, SamplesMS: []int64{22, 24, 23, 27},
						}
					} else {
						res = model.ProbeMeshLinkTaskResult{
							Mode: "icmp", OK: true,
							LatencyMS: 25, MinLatencyMS: 23, AvgLatencyMS: 25, MaxLatencyMS: 28, JitterMS: 1,
							SampleCount: 4, SuccessCount: 4, LossRate: 0, SamplesMS: []int64{23, 25, 24, 28},
						}
					}
					raw, _ := json.Marshal(res)
					_ = db.CompleteTask(ctx, task.ID, "succeeded", string(raw))
					app.handleProbeMeshLinkResult(ctx, task, "succeeded", string(raw))
					completed[task.ID] = true
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
	}()

	res, err := app.TestCFMeshPeerLatency(ctx, &p, srvA.ID, srvB.ID, 4, true)
	<-doneCompleter
	if err != nil {
		t.Fatalf("TestCFMeshPeerLatency failed: %v", err)
	}
	if !res.Forward.OK || res.Forward.Mode != "icmp" || res.Forward.AvgLatencyMS != 24 || res.Forward.MinLatencyMS != 22 || res.Forward.MaxLatencyMS != 27 || res.Forward.LossRate != 0 {
		t.Fatalf("unexpected forward latency leg: %+v", res.Forward)
	}
	if res.Reverse == nil || !res.Reverse.OK || res.Reverse.AvgLatencyMS != 25 || res.Reverse.JitterMS != 1 {
		t.Fatalf("unexpected reverse latency leg: %+v", res.Reverse)
	}

	// ICMP latency test must NOT record a protocol probe or mark peer verification state as verified.
	detailA, err := app.interconnectServerDetail(ctx, srvA.ID)
	if err != nil {
		t.Fatalf("interconnectServerDetail A: %v", err)
	}
	memberA, ok := detailA["member"].(*model.ServerMeshMember)
	if !ok || memberA == nil {
		t.Fatalf("expected member in detailA, got %#v", detailA["member"])
	}
	if memberA.PeerVerificationState != "unverified" {
		t.Fatalf("expected peer_verification_state to remain unverified after ICMP latency test, got %q", memberA.PeerVerificationState)
	}
}

func TestCFMeshClientUpgradeAndMemoryGuard(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "mesh-master-secret", "")
	_, cfSrv := newMockCloudflareMeshAPI(t)
	app.cfMeshAPIBase = cfSrv.URL

	admin := &model.User{Username: "mesh-admin-upgrade", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "88888888-8888-4888-8888-888888888888", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)

	applyAutomationChangeset(t, app, p, "mesh-net-upgrade", automation.OperationRequest{
		Capability: "interconnect.networks.create",
		Input: json.RawMessage(`{
			"name":"prod-mesh",
			"account_id":"acc-upg",
			"organization":"obrdx",
			"api_token":"cf-token-upg",
			"mesh_cidr":"100.96.0.0/12",
			"managed_scope":{"manage_device_profile":true,"manage_connectivity":true,"manage_gateway_proxy":true,"manage_gateway_policy":true,"tos_accepted":true,"client_channel":"beta","warp_memory_limit_mb":384}
		}`),
	})
	nets, err := db.ListInterconnectNetworks(ctx)
	if err != nil || len(nets) != 1 {
		t.Fatalf("list networks: %v %+v", err, nets)
	}
	if nets[0].ManagedScope.ClientChannel != model.CFMeshChannelBeta || nets[0].ManagedScope.WarpMemoryLimitMB != 384 {
		t.Fatalf("expected network scope client_channel=beta & warp_memory_limit_mb=384, got %+v", nets[0].ManagedScope)
	}
	netID := nets[0].ID

	srvReady := &model.Server{
		Name: "Softbank", AgentID: "agent-sb", AgentTokenHash: "hsb",
		EntryAddress: "198.51.100.40", PublicIPv4: "198.51.100.40", Status: model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller, model.AgentCapabilityCFMeshClientManage},
	}
	srvStealth := &model.Server{
		Name: "Stealth-Node", AgentID: "agent-st", AgentTokenHash: "hst",
		EntryAddress: "198.51.100.41", PublicIPv4: "198.51.100.41", Status: model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshClientManage, model.AgentCapabilityStealthActive},
	}
	srvOld := &model.Server{
		Name: "Legacy-Agent", AgentID: "agent-old2", AgentTokenHash: "ho2",
		EntryAddress: "198.51.100.42", PublicIPv4: "198.51.100.42", Status: model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityCFMesh, model.AgentCapabilityCFMeshInstaller},
	}
	for _, sv := range []*model.Server{srvReady, srvStealth, srvOld} {
		if err := db.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
		nowTime := time.Now().UTC()
		if _, err := db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
			ServerID: sv.ID, NetworkID: netID, DesiredState: model.MeshDesiredActive, ActivationState: model.MeshActivationActive,
			CFNodeID: "cf-node-" + sv.AgentID, MeshIP: "100.96.0.40", ClientVersion: "2026.9.3927.0",
			ConnectionState: model.MeshConnectionConnected, RouteVerified: true, LastReportedAt: &nowTime,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Legacy Agent without cf_mesh_client_manage_v1 is rejected upfront.
	if _, err := app.UpgradeServerMeshClient(ctx, srvOld.ID, model.CFMeshChannelBeta, nil, false, "admin"); err == nil || !strings.Contains(err.Error(), "升级 Agent") {
		t.Fatalf("expected upgrade hint for legacy agent, got %v", err)
	}
	// Stealth host without installer is rejected for package upgrade, but allowed for memory guard!
	if _, err := app.UpgradeServerMeshClient(ctx, srvStealth.ID, model.CFMeshChannelBeta, nil, false, "admin"); err == nil || !strings.Contains(err.Error(), "安全进程") {
		t.Fatalf("expected stealth installer error on upgrade_client, got %v", err)
	}
	guardOp, err := app.ConfigureServerMeshMemoryGuard(ctx, srvStealth.ID, 384, true, "admin")
	if err != nil || guardOp.Kind != model.MeshOperationKindConfigureMemoryGuard {
		t.Fatalf("expected stealth host memory guard succeeded queuing, got op=%+v err=%v", guardOp, err)
	}
	stealthTasks, _ := db.ListTasksByServer(ctx, srvStealth.ID, 5)
	if len(stealthTasks) != 1 {
		t.Fatalf("expected 1 memory guard task queued for stealth host, got %d", len(stealthTasks))
	}
	guardResRaw, _ := json.Marshal(model.CFMeshManageTaskResult{
		OperationID: guardOp.ID, Action: model.CFMeshActionConfigureMemoryGuard, OK: true,
		Connected: true, RouteVerified: true, MeshIP: "100.96.0.40",
		WarpMemoryBytes: 68 * 1024 * 1024, WarpRSSBytes: 82 * 1024 * 1024, WarpSwapBytes: 0, WarpMemoryLimitMB: 384,
	})
	_ = db.CompleteTask(ctx, stealthTasks[0].ID, "succeeded", string(guardResRaw))
	app.handleCFMeshTaskResult(ctx, stealthTasks[0], "succeeded", string(guardResRaw))
	stealthMember, _ := db.GetServerMeshMember(ctx, srvStealth.ID)
	if stealthMember == nil || stealthMember.WarpMemoryLimitMB != 384 || stealthMember.WarpMemoryBytes != 68*1024*1024 {
		t.Fatalf("expected stealth member memory guard persisted, got %+v", stealthMember)
	}

	// Execute servers.mesh.upgrade_client via automation/MCP Changeset.
	applyAutomationChangeset(t, app, p, "mesh-upg-1", automation.OperationRequest{
		Capability: "servers.mesh.upgrade_client",
		Input: json.RawMessage(fmt.Sprintf(`{"server_id":%d,"channel":"beta","warp_memory_limit_mb":384}`, srvReady.ID)),
	})
	tasks, _ := db.ListTasksByServer(ctx, srvReady.ID, 5)
	if len(tasks) != 1 {
		t.Fatalf("expected 1 upgrade task queued, got %d", len(tasks))
	}
	var payload model.CFMeshManageTaskPayload
	if err := json.Unmarshal([]byte(tasks[0].PayloadJSON), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Action != model.CFMeshActionUpgradeClient || payload.ClientChannel != model.CFMeshChannelBeta || !payload.ApplyMemoryGuard || payload.WarpMemoryLimitMB != 384 {
		t.Fatalf("unexpected upgrade task payload: %+v", payload)
	}
	upgResRaw, _ := json.Marshal(model.CFMeshManageTaskResult{
		OperationID: payload.OperationID, Action: model.CFMeshActionUpgradeClient, OK: true,
		PackageName: "cloudflare-mesh", ClientVersion: "2026.10.2792.1", ClientChannel: model.CFMeshChannelBeta,
		Connected: true, RouteVerified: true, DNSVerified: true, MeshIP: "100.96.0.40",
		WarpMemoryBytes: 70 * 1024 * 1024, WarpRSSBytes: 84 * 1024 * 1024, WarpSwapBytes: 2 * 1024 * 1024, WarpMemoryLimitMB: 384,
	})
	_ = db.CompleteTask(ctx, tasks[0].ID, "succeeded", string(upgResRaw))
	app.handleCFMeshTaskResult(ctx, tasks[0], "succeeded", string(upgResRaw))

	readyMember, _ := db.GetServerMeshMember(ctx, srvReady.ID)
	if readyMember == nil || readyMember.ClientVersion != "2026.10.2792.1" || readyMember.ClientChannel != model.CFMeshChannelBeta || readyMember.WarpMemoryLimitMB != 384 || readyMember.WarpMemoryBytes != 70*1024*1024 {
		t.Fatalf("expected upgraded member persisted, got %+v", readyMember)
	}

	// Verify recordCFMeshHealth updates telemetry cleanly.
	app.recordCFMeshHealth(ctx, srvReady, &model.CFMeshHealthReport{
		Managed: true, Installed: true, Registered: true, Connected: true,
		ClientVersion: "2026.10.2792.1", ClientChannel: model.CFMeshChannelBeta,
		WarpMemoryBytes: 95 * 1024 * 1024, WarpRSSBytes: 105 * 1024 * 1024, WarpSwapBytes: 4 * 1024 * 1024,
		WarpMemoryLimitMB: 384, MeshIP: "100.96.0.40", RouteVerified: true, DNSVerified: true, DistroSupported: true,
	})
	afterHealth, _ := db.GetServerMeshMember(ctx, srvReady.ID)
	if afterHealth == nil || afterHealth.WarpMemoryBytes != 95*1024*1024 || afterHealth.WarpSwapBytes != 4*1024*1024 {
		t.Fatalf("expected health report telemetry persisted, got %+v", afterHealth)
	}
}
