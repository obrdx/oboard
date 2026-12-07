package core

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestValidateGeneratedSingBoxConfigAllowsEndpointTargetsInDialReferences(t *testing.T) {
	cfg := SingBoxConfig{
		DNS: map[string]any{
			"servers": []map[string]any{{"tag": "local", "type": "local"}},
			"final":   "local",
		},
		Outbounds: []map[string]any{
			{"type": "direct", "tag": "direct"},
			{"type": "direct", "tag": "via-warp", "detour": "warp-1"},
			{"type": "family-selector", "tag": "fs-1", "ipv4_outbound": "warp-1", "ipv6_outbound": "direct", "strategy": "prefer_ipv4", "fallback": true},
			{"type": "user-selector", "tag": "userselector-in-1", "users": map[string]string{"alice": "warp-1"}},
		},
		Endpoints: []map[string]any{
			{"type": "wireguard", "tag": "warp-1", "detour": "direct"},
		},
		Route: map[string]any{"final": "direct"},
	}
	if err := ValidateGeneratedSingBoxConfig(cfg); err != nil {
		t.Fatalf("expected valid endpoint references, got: %v", err)
	}
}

func TestApplyTCPOnlyOutboundDoesNotInjectNetworkOnAnyTLS(t *testing.T) {
	item := map[string]any{"type": "anytls", "tag": "hop-1"}
	applyTCPOnlyOutbound(item)
	if _, exists := item["network"]; exists {
		t.Fatalf("anytls outbound must not receive network=tcp: %#v", item)
	}
	vless := map[string]any{"type": "vless", "tag": "hop-2"}
	applyTCPOnlyOutbound(vless)
	if vless["network"] != "tcp" {
		t.Fatalf("vless outbound must receive network=tcp: %#v", vless)
	}
}

func TestGlobalWireGuardExternalOutboundNotLeakedToUnreferencedServer(t *testing.T) {
	serverA := model.Server{ID: 1, Name: "A", PublicIPv4: "203.0.113.1", IPStack: model.IPStackPreferIPv4}
	serverB := model.Server{ID: 2, Name: "B", PublicIPv4: "203.0.113.2", IPStack: model.IPStackPreferIPv4}
	extID := int64(55)
	wgExternal := model.ExternalOutbound{
		ID: extID, Name: "global-wg", Protocol: model.ProtocolWireGuard, Scope: model.ExternalOutboundScopeGlobal,
		TargetAddress: "wg.example.com", TargetPort: 51820,
		ConfigJSON: `{"address":["172.16.0.2/32"],"private_key":"` + wireGuardTestKey + `","peer_public_key":"` + wireGuardTestKey + `"}`,
		Enabled:    true,
	}
	ruleOnA := model.RoutingRule{
		ID: 1, ServerID: serverA.ID, Name: "route-wg", Priority: 10,
		MatchJSON: `{"domain_suffix":["example.org"]}`, Action: model.RouteActionExternal,
		ExternalOutboundID: &extID, Enabled: true,
	}
	cfgA, err := generateFixtureConfig(serverA, nil, nil, nil, nil, ConfigOptions{ExternalOutbounds: []model.ExternalOutbound{wgExternal}, RoutingRules: []model.RoutingRule{ruleOnA}})
	if err != nil {
		t.Fatalf("server A config: %v", err)
	}
	if !strings.Contains(cfgA, "ext-55") {
		t.Fatalf("server A must emit referenced ext-55: %s", cfgA)
	}
	cfgB, err := generateFixtureConfig(serverB, nil, nil, nil, nil, ConfigOptions{ExternalOutbounds: []model.ExternalOutbound{wgExternal}, RoutingRules: []model.RoutingRule{ruleOnA}})
	if err != nil {
		t.Fatalf("server B config: %v", err)
	}
	if strings.Contains(cfgB, "ext-55") || strings.Contains(cfgB, wireGuardTestKey) {
		t.Fatalf("server B must not receive unreferenced WireGuard key/endpoint: %s", cfgB)
	}
}

func TestFamilySplitWARPAndSourcePrefixAndExitServerBinding(t *testing.T) {
	serverA := model.Server{
		ID: 1, Name: "A", ChainSecret: "secret-a", PublicIPv4: "203.0.113.1", PublicIPv6: "2001:db8::1",
		IPStack: model.IPStackDualStack, AgentID: "agent-a", KernelCapabilities: []string{"family_selector_v1"},
		Status: model.ServerOnline, PortRangeStart: 30000, PortRangeEnd: 30100,
	}
	serverB := model.Server{
		ID: 2, Name: "B", ChainSecret: "secret-b", PublicIPv4: "203.0.113.2", PublicIPv6: "2001:db8::2",
		IPStack: model.IPStackDualStack, AgentID: "agent-b", KernelCapabilities: []string{"family_selector_v1"},
		Status: model.ServerOnline, PortRangeStart: 31000, PortRangeEnd: 31100,
	}
	root := model.Inbound{ID: 10, ServerID: serverA.ID, Name: "entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	sourcePath := model.ProxyPath{ID: 20, Kind: model.ProxyPathKindDirect, Name: "direct-a", InboundID: root.ID, Secret: "src-secret", Enabled: true}
	templateID := int64(99)
	v4Path := model.ProxyPath{ID: 21, Kind: model.ProxyPathKindFamilyBranch, Name: "v4-warp", TemplateID: &templateID, Family: model.FamilySplitFamilyIPv4, Secret: "v4-secret", Enabled: true}
	v6Path := model.ProxyPath{ID: 22, Kind: model.ProxyPathKindFamilyBranch, Name: "v6-remote", TemplateID: &templateID, Family: model.FamilySplitFamilyIPv6, Secret: "v6-secret", Enabled: true}
	bID := serverB.ID
	steps := []model.ProxyPathStep{
		// Direct WARP branch with source_prefix on graft server A
		{ID: 101, PathID: v4Path.ID, Position: 1, NodeType: model.ProxyPathStepWARP, ConfigJSON: `{"source_prefix":"198.51.100.0/24"}`},
		// Remote exit on server B with interface_name=eth1 (must apply on B, NOT on A!)
		{ID: 102, PathID: v6Path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &bID, TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"shadowsocks","interface_name":"eth1"}`},
	}
	srcPathID := sourcePath.ID
	rule := model.RoutingRule{
		ID: 30, ServerID: serverA.ID, Scope: model.RoutingRuleScopePathStage, ProxyPathID: &srcPathID,
		Name: "fs-rule", Priority: 10, MatchJSON: `{"domain_suffix":["example.com"]}`,
		Action: model.RouteActionFamilySplit, FamilySplitTemplateID: &templateID, Enabled: true,
	}
	warpA := model.WARPProfile{
		ID: 7, ServerID: serverA.ID, Name: "warp-a", Status: model.WARPStatusReady, Enabled: true,
		ConfigJSON: `{"type":"wireguard","address":["172.16.0.2/32","2606:4700:110:abcd::2/128"],"private_key":"` + wireGuardTestKey + `","peers":[{"address":"engage.cloudflareclient.com","port":2408,"public_key":"` + wireGuardTestKey + `","reserved":[1,2,3],"allowed_ips":["0.0.0.0/0","::/0"]}]}`,
	}
	opts := ConfigOptions{
		Servers:        []model.Server{serverA, serverB},
		Inbounds:       []model.Inbound{root},
		ProxyPaths:     []model.ProxyPath{sourcePath, v4Path, v6Path},
		ProxyPathSteps: steps,
		RoutingRules:   []model.RoutingRule{rule},
		WARPProfiles:   []model.WARPProfile{warpA},
		InboundUsers:   []model.InboundUser{{InboundID: root.ID, UserID: 1, Enabled: true}},
	}
	users := []model.User{{ID: 1, Username: "alice", Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "pass"}}

	rawA, err := generateFixtureConfig(serverA, []model.Inbound{root}, nil, nil, users, opts)
	if err != nil {
		t.Fatalf("server A family split config failed: %v", err)
	}
	var parsedA SingBoxConfig
	if err := json.Unmarshal([]byte(rawA), &parsedA); err != nil {
		t.Fatal(err)
	}
	if err := ValidateGeneratedSingBoxConfig(parsedA); err != nil {
		t.Fatalf("server A config validation failed: %v\n%s", err, rawA)
	}
	// Verify source-prefix outbound was emitted on server A and WARP clone detours to it.
	spTag := sourcePrefixOutboundTag("198.51.100.0/24")
	if findOutbound(rawA, spTag) == nil {
		t.Fatalf("missing source-prefix outbound %s on server A: %s", spTag, rawA)
	}
	foundWARPClone := false
	for _, ep := range parsedA.Endpoints {
		if ep["type"] == "wireguard" && ep["detour"] == spTag {
			foundWARPClone = true
		}
	}
	if !foundWARPClone {
		t.Fatalf("expected cloned WARP endpoint detouring to %s, endpoints=%#v", spTag, parsedA.Endpoints)
	}
	// Verify server A's outbound to server B does NOT have bind_interface=eth1.
	for _, out := range parsedA.Outbounds {
		if out["bind_interface"] == "eth1" {
			t.Fatalf("server A must not bind exit server B's interface_name=eth1: %#v", out)
		}
	}

	// Verify server B applies interface_name=eth1 on exit.
	rawB, err := generateFixtureConfig(serverB, nil, nil, nil, users, opts)
	if err != nil {
		t.Fatalf("server B config failed: %v", err)
	}
	var parsedB SingBoxConfig
	if err := json.Unmarshal([]byte(rawB), &parsedB); err != nil {
		t.Fatal(err)
	}
	if err := ValidateGeneratedSingBoxConfig(parsedB); err != nil {
		t.Fatalf("server B config validation failed: %v\n%s", err, rawB)
	}
	boundB := findOutbound(rawB, "family-branch-22-bound")
	if boundB == nil || boundB["bind_interface"] != "eth1" {
		t.Fatalf("server B must bind family-branch-22-bound to eth1, got %#v\n%s", boundB, rawB)
	}
}

func TestRewriteRuntimeUserStructurePreservesRulePrecedenceAndSSMultiUser(t *testing.T) {
	ss2022 := model.Inbound{Protocol: model.ProtocolSS, ConfigJSON: `{"method":"2022-blake3-aes-128-gcm"}`}
	if !ProtocolSupportsRuntimeUsers(model.ProtocolSS, ss2022) {
		t.Fatal("SS-2022 inbound must support runtime users")
	}
	ssLegacy := model.Inbound{Protocol: model.ProtocolSS, ConfigJSON: `{"method":"aes-128-gcm"}`}
	if ProtocolSupportsRuntimeUsers(model.ProtocolSS, ssLegacy) {
		t.Fatal("legacy single-user SS must not report runtime users support")
	}

	cfg := SingBoxConfig{
		Outbounds: []map[string]any{{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}},
		Route: map[string]any{
			"rules": []map[string]any{
				{"inbound": []string{"in-1"}, "auth_user": []string{"alice"}, "action": "route", "outbound": "path-1"},
				{"domain_suffix": []string{"example.com"}, "action": "route", "outbound": "block"},
			},
		},
	}
	managed := map[string]struct{}{"in-1": {}}
	rewriteRuntimeUserStructure(&cfg, managed, nil)
	rules := cfg.Route["rules"].([]map[string]any)
	if len(rules) != 2 {
		t.Fatalf("rules len = %d, want 2: %#v", len(rules), rules)
	}
	if rules[0]["outbound"] != "userselector-in-1" {
		t.Fatalf("userselector rule must remain before server-wide rule, got %#v", rules)
	}
	if rules[1]["outbound"] != "block" {
		t.Fatalf("server-wide rule must remain second, got %#v", rules)
	}
}

func TestExternalOutboundRejectsMismatchedRawTypeAndVLESSInboundRejectsNetwork(t *testing.T) {
	server := model.Server{ID: 1, Name: "edge", IPStack: model.IPStackPreferIPv4}
	bad := model.ExternalOutbound{
		ID: 5, Name: "spoof", Protocol: model.ProtocolVLESS,
		TargetAddress: "example.com", TargetPort: 443,
		ConfigJSON: `{"type":"direct"}`, Enabled: true,
	}
	if _, err := externalOutboundToSingBoxWithTag(bad, server, nil, "ext-5"); err == nil {
		t.Fatal("expected mismatched type=direct on VLESS external outbound to be rejected")
	}

	in := model.Inbound{ID: 1, ServerID: 1, Name: "vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{"network":"tcp"}`, Enabled: true}
	if err := ValidateStoredInbound(in); err == nil {
		t.Fatal("VLESS inbound must reject unsupported network field")
	}
	rep, err := NormalizeInboundConfig(in)
	if err != nil || !rep.Resolved || len(rep.RemovedPaths) != 1 || rep.RemovedPaths[0] != "network" {
		t.Fatalf("NormalizeInboundConfig should strip unsupported VLESS network field: %+v err=%v", rep, err)
	}

	// Valid key with invalid value must NOT be stripped by NormalizeInboundConfig.
	badVal := model.Inbound{
		ID: 2, ServerID: 1, Name: "reality", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443,
		ConfigJSON: `{"tls":{"enabled":true,"server_name":"example.com","reality":{"enabled":true,"private_key":"ELFRvjNeWsAKKnhXqPCXL7Zm9U0ES_gT-4SqCU1cwlY","public_key":"ELFRvjNeWsAKKnhXqPCXL7Zm9U0ES_gT-4SqCU1cwlY","short_id":"zzzz","handshake":{"server":"example.com","server_port":443}}}}`,
		Enabled:    true,
	}
	repBad, err := NormalizeInboundConfig(badVal)
	if err != nil || repBad.Resolved || len(repBad.RemovedPaths) != 0 {
		t.Fatalf("NormalizeInboundConfig must not strip valid key with bad short_id value: %+v err=%v", repBad, err)
	}
}

func TestTransparentProcessingServerEnforcesUDPMode(t *testing.T) {
	entry := model.Server{ID: 1, Name: "entry", PublicIPv4: "203.0.113.1", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100}
	proc := model.Server{ID: 2, Name: "proc", PublicIPv4: "203.0.113.2", IPStack: model.IPStackIPv4Only, UDPInboundMode: model.UDPInboundBlock, PortRangeStart: 21000, PortRangeEnd: 21100}
	root := model.Inbound{ID: 10, ServerID: entry.ID, Name: "hy2", Protocol: model.ProtocolHY2, ListenIP: "0.0.0.0", Port: 8443, ConfigJSON: `{"tls":{"enabled":true}}`, Enabled: true}
	path := model.ProxyPath{ID: 11, Name: "tp", InboundID: root.ID, Secret: "s", Enabled: true}
	procID := proc.ID
	step := model.ProxyPathStep{ID: 12, PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: &procID, TransportMode: model.ProxyPathTransportPortForward, ProcessingRole: true}
	opts := ConfigOptions{
		Servers:        []model.Server{entry, proc},
		Inbounds:       []model.Inbound{root},
		ProxyPaths:     []model.ProxyPath{path},
		ProxyPathSteps: []model.ProxyPathStep{step},
		InboundUsers:   []model.InboundUser{{InboundID: root.ID, UserID: 1, Enabled: true}},
	}
	users := []model.User{{ID: 1, Username: "alice", Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "pass"}}
	if _, err := generateFixtureConfig(proc, nil, nil, nil, users, opts); err == nil {
		t.Fatal("expected HY2 transparent-processing server with udp_inbound_mode=block to fail")
	}
}

func TestResolveAssignableNodeTopologiesWARPWithNilStepServerID(t *testing.T) {
	servers := []model.Server{{ID: 1, Name: "hk", Status: model.ServerOnline}}
	inbounds := []model.Inbound{{ID: 10, ServerID: 1, Name: "vless", Protocol: model.ProtocolVLESS, Port: 443, Enabled: true}}
	paths := []model.ProxyPath{{ID: 20, Kind: model.ProxyPathKindChain, Name: "hk-warp", InboundID: 10, Enabled: true}}
	steps := []model.ProxyPathStep{{ID: 1, PathID: 20, Position: 1, NodeType: model.ProxyPathStepWARP, ServerID: nil}}
	got, _, _, err := ResolveAssignableNodeTopologies(AssignableNodeCatalogInput{
		Servers:        servers,
		Inbounds:       inbounds,
		ProxyPaths:     paths,
		ProxyPathSteps: steps,
	})
	if err != nil {
		t.Fatal(err)
	}
	node := got["proxy_path:20"]
	if node.ExitKind != "warp" || node.ExitServerID != 1 || node.ExitServerName != "hk" {
		t.Fatalf("WARP assignable node topology = %+v", node)
	}
}

func TestEnrolledServerWithEmptyCapabilitiesRejectedForHTTPAndLocalDNSSocks(t *testing.T) {
	legacyEnrolled := model.Server{ID: 1, Name: "old", AgentID: "agent-old", KernelCapabilities: nil, IPStack: model.IPStackPreferIPv4}
	httpExt := model.ExternalOutbound{ID: 1, Name: "h", Protocol: model.ProtocolHTTP, TargetAddress: "proxy.example.com", TargetPort: 8080, ConfigJSON: `{}`, Enabled: true}
	if _, err := httpExternalOutboundToSingBox(httpExt, legacyEnrolled, "ext-1"); err == nil {
		t.Fatal("enrolled server with empty capabilities must be rejected for HTTP external outbound")
	}
	socksExt := model.ExternalOutbound{ID: 2, Name: "s", Protocol: model.ProtocolSocks, TargetAddress: "socks.example.com", TargetPort: 1080, ConfigJSON: `{"version":"5","remote_dns":false}`, Enabled: true}
	if _, err := socksExternalOutboundToSingBox(socksExt, legacyEnrolled, "ext-2"); err == nil {
		t.Fatal("enrolled server with empty capabilities must be rejected for local-DNS SOCKS5 external outbound")
	}
}

func TestCFMeshDualStackAndProbeOutboundAndTunnelAndVPNGateFixes(t *testing.T) {
	dualServer := model.Server{ID: 2, Name: "dual", IPStack: model.IPStackDualStack, PublicIPv4: "203.0.113.2", PublicIPv6: "2001:db8::2", ListenIP: ""}
	in := model.Inbound{ID: 10, ServerID: 2, Name: "vless", Protocol: model.ProtocolVLESS, ListenIP: "", Port: 443, Enabled: true}
	if !InboundAcceptsMeshIP(in, dualServer, "fd00::1") {
		t.Fatal("dual-stack server with empty ListenIP (EffectiveListenIP=::) must accept IPv6 Mesh IP")
	}
	srcMember := model.ServerMeshMember{ServerID: 1, NetworkID: 1, MeshIP: "fd00::10", MeshInterface: "warp0"}
	dstMember := model.ServerMeshMember{ServerID: 2, NetworkID: 1, MeshIP: "fd00::20"}
	oprotoIn := model.Inbound{ID: 11, ServerID: 2, Name: "op", Protocol: model.ProtocolOProto, Port: 4443, ConfigJSON: `{"chain_seed":"0123456789abcdef0123456789abcdef"}`, Enabled: true}
	step := model.ProxyPathStep{ID: 1, PathID: 1, Position: 1, NodeType: model.ProxyPathStepServerInbound, ConfigJSON: `{"chain_protocol":"oproto","oproto_udp":"uot","oproto_quic_mode":"reject","oproto_max_links":4}`}
	probeOut, err := BuildMeshProbeOutbound(model.ProxyPath{ID: 1, Secret: "s"}, step, dualServer, dualServer, srcMember, dstMember, oprotoIn)
	if err != nil {
		t.Fatalf("BuildMeshProbeOutbound: %v", err)
	}
	if probeOut["inet6_bind_address"] != "fd00::10" {
		t.Fatalf("expected inet6_bind_address=fd00::10, got %#v", probeOut)
	}
	if _, hasResolver := probeOut["domain_resolver"]; hasResolver {
		t.Fatalf("mesh probe outbound to literal IP must not retain domain_resolver: %#v", probeOut)
	}
	if probeOut["udp"] != "uot" || probeOut["quic_mode"] != "reject" || probeOut["max_links"] != 4 {
		t.Fatalf("mesh probe outbound missing oproto step options: %#v", probeOut)
	}

	// SSH forward spec validation
	if err := validateSSHForward("foo:bar:baz"); err == nil {
		t.Fatal("invalid non-numeric SSH forward must be rejected")
	}
	if err := validateSSHForward("[::1]:8080:[::1]:9090"); err != nil {
		t.Fatalf("valid bracketed IPv6 SSH forward rejected: %v", err)
	}

	// VPNGate CGNAT rejection and pool.Network enforcement
	if vpngatePublicAddr(netip.MustParseAddr("100.64.0.1")) {
		t.Fatal("CGNAT 100.64.0.1 must not be treated as public VPNGate IP")
	}
	if vpngatePublicAddr(netip.MustParseAddr("100.96.1.2")) {
		t.Fatal("CF Mesh 100.96.1.2 must not be treated as public VPNGate IP")
	}
	reason := VPNGateEligibility(
		model.VPNGatePool{Network: "udp"},
		model.VPNGateCandidate{Status: "succeeded", EgressIP: "1.1.1.1", Network: "tcp"},
		nil,
	)
	if reason == "" {
		t.Fatal("VPNGateEligibility must reject tcp candidate for udp pool")
	}
}
