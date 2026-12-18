package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func TestWireGuardDeploymentPlanPropagatesMTUVerifyTargetsAndConfigComparison(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "wg-deploy.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")

	source := &model.Server{
		Name: "沪日", AgentID: "agent-sh", Status: model.ServerOnline, OS: "linux",
		EntryAddress: "198.51.100.10", PublicIPv4: "198.51.100.10", ListenIP: "0.0.0.0",
		IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 30100,
	}
	target := &model.Server{
		Name: "NB TYO", AgentID: "agent-tyo", Status: model.ServerOnline, OS: "linux",
		EntryAddress: "203.0.113.20", PublicIPv4: "203.0.113.20", ListenIP: "0.0.0.0",
		IPStack: model.IPStackIPv4Only, PortRangeStart: 31000, PortRangeEnd: 31100,
	}
	if err := db.CreateServer(ctx, source); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, target); err != nil {
		t.Fatal(err)
	}
	root := &model.Inbound{
		ServerID: source.ID, Name: "entry", Protocol: model.ProtocolVLESS,
		ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true,
	}
	if err := db.CreateInbound(ctx, root); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{Name: "沪日-NB", InboundID: root.ID, Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	targetID := target.ID
	step := &model.ProxyPathStep{
		PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound,
		ServerID: &targetID, TransportMode: model.ProxyPathTransportTunnel,
		ConfigJSON: `{"type":"wireguard","managed_pair":true,"chain_protocol":"oproto","persistent_keepalive":25,"mtu":1420}`,
	}
	if err := db.CreateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}

	tasks, _, err := s.deployConfiguration(ctx, 0, false)
	if err != nil {
		t.Fatalf("deployConfiguration: %v", err)
	}
	if len(tasks) != 2 {
		t.Fatalf("queued tasks = %d, want 2", len(tasks))
	}
	// Downstream receiver (NB TYO) must be queued ahead of upstream sender (沪日).
	if tasks[0].ServerID != target.ID || tasks[1].ServerID != source.ID {
		t.Fatalf("task order = [%d, %d], want [%d, %d]", tasks[0].ServerID, tasks[1].ServerID, target.ID, source.ID)
	}

	var targetPayload, sourcePayload model.DeploymentTaskPayload
	if err := json.Unmarshal([]byte(tasks[0].PayloadJSON), &targetPayload); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(tasks[1].PayloadJSON), &sourcePayload); err != nil {
		t.Fatal(err)
	}
	if len(targetPayload.Tunnels.Tunnels) != 1 || !strings.Contains(targetPayload.Tunnels.Tunnels[0].ConfigJSON, `"mtu":1420`) {
		t.Fatalf("target tunnel plan missing mtu=1420: %+v", targetPayload.Tunnels)
	}
	if len(sourcePayload.Tunnels.Tunnels) != 1 || !strings.Contains(sourcePayload.Tunnels.Tunnels[0].ConfigJSON, `"mtu":1420`) {
		t.Fatalf("source tunnel plan missing mtu=1420: %+v", sourcePayload.Tunnels)
	}
	if len(sourcePayload.Tunnels.VerifyTargets) != 1 || sourcePayload.Tunnels.VerifyTargets[0].Network != "tcp" || sourcePayload.Tunnels.VerifyTargets[0].Port <= 0 {
		t.Fatalf("source verify_targets missing OProto target: %+v", sourcePayload.Tunnels.VerifyTargets)
	}
	if len(targetPayload.Tunnels.VerifyTargets) != 0 {
		t.Fatalf("passive receiver should have empty verify_targets: %+v", targetPayload.Tunnels.VerifyTargets)
	}

	// Config comparison must detect an MTU change on BOTH source and target servers.
	step.ConfigJSON = `{"type":"wireguard","managed_pair":true,"chain_protocol":"oproto","persistent_keepalive":25,"mtu":1380}`
	if err := db.UpdateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}
	data, err := db.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ledger := core.NewProxyPathPortLedger(data.ProxyPathPortAllocations)
	derivedTunnels, err := core.DerivedTunnelsFromProxyPathsWithLedger(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, ledger, data.ServerMeshMembers)
	if err != nil {
		t.Fatal(err)
	}
	for label, pair := range map[string]struct {
		server  model.Server
		payload model.DeploymentTaskPayload
	}{
		"source": {server: *source, payload: sourcePayload},
		"target": {server: *target, payload: targetPayload},
	} {
		current, err := s.currentDeploymentProjection(ctx, pair.server, data, nil, derivedTunnels, ledger)
		if err != nil {
			t.Fatalf("%s currentDeploymentProjection: %v", label, err)
		}
		last := lastDeploymentProjection(pair.payload, pair.payload.Config.Config, pair.server)
		if current.topologyEqual(last) {
			t.Fatalf("%s config comparison missed WireGuard MTU change 1420 -> 1380", label)
		}
	}
}

func TestWireGuardDeploymentRejectsNonLinuxServerInPreflight(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "wg-nonlinux.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")

	source := &model.Server{
		Name: "win-src", AgentID: "agent-win", Status: model.ServerOnline, OS: "windows",
		EntryAddress: "198.51.100.10", PublicIPv4: "198.51.100.10", ListenIP: "0.0.0.0",
		IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 30100,
	}
	target := &model.Server{
		Name: "linux-dst", AgentID: "agent-lin", Status: model.ServerOnline, OS: "linux",
		EntryAddress: "203.0.113.20", PublicIPv4: "203.0.113.20", ListenIP: "0.0.0.0",
		IPStack: model.IPStackIPv4Only, PortRangeStart: 31000, PortRangeEnd: 31100,
	}
	if err := db.CreateServer(ctx, source); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, target); err != nil {
		t.Fatal(err)
	}
	root := &model.Inbound{ServerID: source.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, root); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{Name: "win-wg", InboundID: root.ID, Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	targetID := target.ID
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{
		PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound,
		ServerID: &targetID, TransportMode: model.ProxyPathTransportTunnel,
		ConfigJSON: `{"type":"wireguard","managed_pair":true,"chain_protocol":"oproto","persistent_keepalive":25,"mtu":1420}`,
	}); err != nil {
		t.Fatal(err)
	}

	_, _, err = s.deployConfiguration(ctx, 0, false)
	if err == nil || !strings.Contains(err.Error(), "仅支持 Linux") {
		t.Fatalf("deployConfiguration on Windows WG server err = %v, want Linux-only rejection", err)
	}
}

func TestWireGuardProxyPathStepRESTValidatesAndRejectsConflictingSharedMTU(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "wg-step-rest.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := newTestServer(db, "test-secret", "")
	h := s.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	token := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)

	srcResp := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "沪日", "entry_ip_mode": "custom", "entry_address": "198.51.100.10", "public_ipv4": "198.51.100.10", "ip_stack": "ipv4_only"}, http.StatusCreated)
	dstResp := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{"name": "NB TYO", "entry_ip_mode": "custom", "entry_address": "203.0.113.20", "public_ipv4": "203.0.113.20", "ip_stack": "ipv4_only"}, http.StatusCreated)
	srcID := int64(srcResp["server"].(map[string]any)["id"].(float64))
	dstID := int64(dstResp["server"].(map[string]any)["id"].(float64))

	inResp := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{"server_id": srcID, "name": "entry", "protocol": "vless", "port": 1443, "config_json": `{}`}, http.StatusCreated)
	inID := int64(inResp["inbound"].(map[string]any)["id"].(float64))

	p1Resp := request(t, h, http.MethodPost, "/api/v1/ui/proxy-paths", token, map[string]any{"name": "path-1", "inbound_id": inID, "enabled": true}, http.StatusCreated)
	p1ID := int64(p1Resp["proxy_path"].(map[string]any)["id"].(float64))
	p2Resp := request(t, h, http.MethodPost, "/api/v1/ui/proxy-paths", token, map[string]any{"name": "path-2", "inbound_id": inID, "enabled": true}, http.StatusCreated)
	p2ID := int64(p2Resp["proxy_path"].(map[string]any)["id"].(float64))

	// Invalid MTU is rejected.
	request(t, h, http.MethodPost, "/api/v1/ui/proxy-path-steps", token, map[string]any{
		"path_id": p1ID, "position": 1, "node_type": "server_inbound", "server_id": dstID, "transport_mode": "tunnel",
		"config_json": `{"type":"wireguard","chain_protocol":"oproto","persistent_keepalive":25,"mtu":900}`,
	}, http.StatusBadRequest)

	// Valid MTU=1420 succeeds and is preserved in normalized config_json.
	created := request(t, h, http.MethodPost, "/api/v1/ui/proxy-path-steps", token, map[string]any{
		"path_id": p1ID, "position": 1, "node_type": "server_inbound", "server_id": dstID, "transport_mode": "tunnel",
		"config_json": `{"type":"wireguard","chain_protocol":"oproto","persistent_keepalive":25,"mtu":1420}`,
	}, http.StatusCreated)
	createdCfg := created["proxy_path_step"].(map[string]any)["config_json"].(string)
	if !strings.Contains(createdCfg, `"mtu":1420`) {
		t.Fatalf("normalized config_json missing mtu=1420: %s", createdCfg)
	}

	// Second enabled path sharing the same WG tunnel with conflicting MTU=1380 is rejected.
	request(t, h, http.MethodPost, "/api/v1/ui/proxy-path-steps", token, map[string]any{
		"path_id": p2ID, "position": 1, "node_type": "server_inbound", "server_id": dstID, "transport_mode": "tunnel",
		"config_json": `{"type":"wireguard","chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm","persistent_keepalive":25,"mtu":1380}`,
	}, http.StatusBadRequest)

	// Matching MTU=1420 on second path succeeds.
	request(t, h, http.MethodPost, "/api/v1/ui/proxy-path-steps", token, map[string]any{
		"path_id": p2ID, "position": 1, "node_type": "server_inbound", "server_id": dstID, "transport_mode": "tunnel",
		"config_json": `{"type":"wireguard","chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm","persistent_keepalive":25,"mtu":1420}`,
	}, http.StatusCreated)
}

func TestWireGuardMCPAutomationSupportsPersistentMTU(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "wg-mcp.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")
	admin := &model.User{Username: "admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	principal := application.HumanPrincipal(*admin, model.RoleAdmin, netip.MustParseAddr("127.0.0.1"))

	source := &model.Server{Name: "A", EntryAddress: "198.51.100.1", PublicIPv4: "198.51.100.1", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 30100, Status: model.ServerOnline}
	target := &model.Server{Name: "B", EntryAddress: "203.0.113.2", PublicIPv4: "203.0.113.2", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 31000, PortRangeEnd: 31100, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, source); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, target); err != nil {
		t.Fatal(err)
	}
	root := &model.Inbound{ServerID: source.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, root); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{Name: "wg-mcp-path", InboundID: root.ID, Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}

	stepInput, _ := json.Marshal(map[string]any{
		"step": map[string]any{
			"path_id":              path.ID,
			"position":             1,
			"node_type":            "server_inbound",
			"server_id":            target.ID,
			"transport_mode":       "tunnel",
			"tunnel_type":          "wireguard",
			"chain_protocol":       "oproto",
			"persistent_keepalive": 25,
			"mtu":                  1380,
		},
	})
	applyAutomationChangeset(t, s, principal, "wg-step-mtu", automation.OperationRequest{Capability: "proxy_path_steps.create", Input: stepInput})
	steps, err := db.ListProxyPathStepsForPath(ctx, path.ID)
	if err != nil || len(steps) != 1 || !strings.Contains(steps[0].ConfigJSON, `"mtu":1380`) {
		t.Fatalf("MCP created step missing mtu=1380: %#v err=%v", steps, err)
	}

	autoTunnel := json.RawMessage(`{"tunnel":{"name":"managed-mtu","source_server_id":1,"target_server_id":2,"type":"wireguard","local_address":"10.30.0.1/30","peer_address":"10.30.0.2/30","target_port":12002,"generate_keys":true,"config_json":"{\"persistent_keepalive\":25,\"mtu\":1380}"}}`)
	applyAutomationChangeset(t, s, principal, "wg-tunnel-mtu", automation.OperationRequest{Capability: "tunnels.create", Input: autoTunnel})
	tunnels, err := db.ListTunnels(ctx)
	if err != nil || len(tunnels) != 1 || !strings.Contains(tunnels[0].ConfigJSON, `"mtu":1380`) {
		t.Fatalf("MCP created managed tunnel missing mtu=1380: %#v err=%v", tunnels, err)
	}
}
