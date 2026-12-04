package core

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestParseSocksExternalConfigNetworkValidation(t *testing.T) {
	cfg, err := ParseSocksExternalConfig(`{"version":"5","network":"tcp"}`)
	if err != nil || cfg.Version != "5" || cfg.Network != "tcp" {
		t.Fatalf("tcp-only socks5 config = %#v, err = %v", cfg, err)
	}
	cfg, err = ParseSocksExternalConfig(`{"version":"5","network":"UDP"}`)
	if err != nil || cfg.Network != "udp" {
		t.Fatalf("udp socks5 config = %#v, err = %v", cfg, err)
	}
	for _, raw := range []string{
		`{"version":"5","network":"quic"}`,
		`{"version":"5","network":123}`,
		`{"version":"4","network":"udp"}`,
		`{"version":"4a","network":"udp"}`,
	} {
		if _, err := ParseSocksExternalConfig(raw); err == nil {
			t.Fatalf("expected error for socks config %s", raw)
		}
	}
}

func TestProxyPathTCPOnlyDownstreamDowngradesUpstreamOProtoAndSS(t *testing.T) {
	yt := model.Server{
		ID: 1, Name: "YT", AgentID: "agent-yt", PublicIPv4: "198.51.100.1", ListenIP: "0.0.0.0",
		IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 31000,
		KernelCapabilities:     []string{model.AgentCapabilityRuntimeUsers, model.KernelCapabilityRuntimeUsers, "authorization_lease_v1", "runtime_users_snell_psk_v1", "runtime_users_snell_psk_control_v1", "snell_multi_psk_v4_v1", "snell_multi_psk_v6_v1"},
		UsersConfirmed:         true,
		AuthorizationConfirmed: true,
	}
	apol := model.Server{
		ID: 2, Name: "APOL", PublicIPv4: "203.0.113.2", ListenIP: "0.0.0.0",
		IPStack: model.IPStackIPv4Only, PortRangeStart: 30000, PortRangeEnd: 31000,
	}
	root := model.Inbound{
		ID: 108, ServerID: yt.ID, Name: "GZ-IX-Snell", Protocol: model.ProtocolSnell,
		ListenIP: "0.0.0.0", Port: 25000, ConfigJSON: `{"version":4,"psk":"0123456789abcdef","listener_mode":"shared_port"}`, Enabled: true,
	}
	fxxkTCP := model.ExternalOutbound{
		ID: 201, Name: "FxxkClient-TCP", Protocol: model.ProtocolSocks,
		Scope: model.ExternalOutboundScopeServer, ServerID: int64Ptr(apol.ID),
		TargetAddress: "127.0.0.1", TargetPort: 11080,
		ConfigJSON: `{"version":"5","remote_dns":true,"network":"tcp","udp_over_tcp":true}`, Enabled: true,
	}
	fxxkUDP := model.ExternalOutbound{
		ID: 202, Name: "Socks-Full", Protocol: model.ProtocolSocks,
		Scope: model.ExternalOutboundScopeServer, ServerID: int64Ptr(apol.ID),
		TargetAddress: "127.0.0.1", TargetPort: 11081,
		ConfigJSON: `{"version":"5","remote_dns":true}`, Enabled: true,
	}
	httpExit := model.ExternalOutbound{
		ID: 203, Name: "HTTP-Exit", Protocol: model.ProtocolHTTP,
		Scope: model.ExternalOutboundScopeServer, ServerID: int64Ptr(apol.ID),
		TargetAddress: "127.0.0.1", TargetPort: 18080, ConfigJSON: `{}`, Enabled: true,
	}
	user := model.User{ID: 7, Username: "alice", Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "secret-password"}

	pathTCP := model.ProxyPath{ID: 197, Name: "YT-APOL-Fxxk", InboundID: root.ID, Secret: "sec-197", Enabled: true}
	pathUDP := model.ProxyPath{ID: 198, Name: "YT-APOL-Full", InboundID: root.ID, Secret: "sec-198", Enabled: true}
	pathHTTPSS := model.ProxyPath{ID: 199, Name: "YT-APOL-HTTP-SS", InboundID: root.ID, Secret: "sec-199", Enabled: true}

	steps := []model.ProxyPathStep{
		// Path 197: YT -> OProto(auto) -> APOL -> FxxkClient SOCKS5 (network=tcp)
		{ID: 1, PathID: pathTCP.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto","oproto_udp":"auto"}`},
		{ID: 2, PathID: pathTCP.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(fxxkTCP.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
		// Path 198: YT -> OProto(auto) -> APOL -> UDP-capable SOCKS5
		{ID: 3, PathID: pathUDP.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto","oproto_udp":"auto"}`},
		{ID: 4, PathID: pathUDP.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(fxxkUDP.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
		// Path 199: YT -> SS2022 -> APOL -> HTTP exit
		{ID: 5, PathID: pathHTTPSS.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`},
		{ID: 6, PathID: pathHTTPSS.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(httpExit.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
	}

	opts := ConfigOptions{
		Servers:           []model.Server{yt, apol},
		Inbounds:          []model.Inbound{root},
		ExternalOutbounds: []model.ExternalOutbound{fxxkTCP, fxxkUDP, httpExit},
		ProxyPaths:        []model.ProxyPath{pathTCP, pathUDP, pathHTTPSS},
		ProxyPathSteps:    steps,
	}

	ytRaw, err := GenerateServerConfigWithOptions(yt, []model.Inbound{root}, nil, nil, []model.User{user}, opts)
	if err != nil {
		t.Fatalf("GenerateServerConfigWithOptions(YT): %v", err)
	}
	var ytParsed SingBoxConfig
	if err := json.Unmarshal([]byte(ytRaw), &ytParsed); err != nil {
		t.Fatalf("unmarshal YT config: %v", err)
	}
	if err := ValidateGeneratedSingBoxConfig(ytParsed); err != nil {
		t.Fatalf("ValidateGeneratedSingBoxConfig(YT): %v", err)
	}
	apolRaw, err := GenerateServerConfigWithOptions(apol, nil, nil, nil, []model.User{user}, opts)
	if err != nil {
		t.Fatalf("GenerateServerConfigWithOptions(APOL): %v", err)
	}
	var apolParsed SingBoxConfig
	if err := json.Unmarshal([]byte(apolRaw), &apolParsed); err != nil {
		t.Fatalf("unmarshal APOL config: %v", err)
	}
	if err := ValidateGeneratedSingBoxConfig(apolParsed); err != nil {
		t.Fatalf("ValidateGeneratedSingBoxConfig(APOL): %v", err)
	}

	findOutbound := func(raw, tag string) map[string]any {
		t.Helper()
		var parsed SingBoxConfig
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("unmarshal config: %v", err)
		}
		for _, item := range parsed.Outbounds {
			if stringFromAny(item["tag"]) == tag {
				return item
			}
		}
		t.Fatalf("outbound %q not found in config", tag)
		return nil
	}

	// Path 197 YT hop-1 OProto must be downgraded to udp=off + quic_mode=reject.
	ytOProtoTCP := findOutbound(ytRaw, "path-197-step-1")
	if ytOProtoTCP["type"] != "oproto" || ytOProtoTCP["udp"] != "off" || ytOProtoTCP["quic_mode"] != "reject" {
		t.Fatalf("path-197-step-1 = %#v, want oproto udp=off quic_mode=reject", ytOProtoTCP)
	}
	// Path 197 APOL hop-2 SOCKS5 must carry network=tcp and strip udp_over_tcp.
	apolSocksTCP := findOutbound(apolRaw, "path-197-step-2")
	if apolSocksTCP["type"] != "socks" || apolSocksTCP["network"] != "tcp" {
		t.Fatalf("path-197-step-2 = %#v, want socks network=tcp", apolSocksTCP)
	}
	if _, hasUoT := apolSocksTCP["udp_over_tcp"]; hasUoT {
		t.Fatalf("path-197-step-2 must omit udp_over_tcp on TCP-only socks: %#v", apolSocksTCP)
	}

	// Path 198 (UDP-capable SOCKS5) must keep OProto udp=auto.
	ytOProtoUDP := findOutbound(ytRaw, "path-198-step-1")
	if ytOProtoUDP["type"] != "oproto" || ytOProtoUDP["udp"] != "auto" {
		t.Fatalf("path-198-step-1 = %#v, want oproto udp=auto", ytOProtoUDP)
	}

	// Path 199 (SS -> HTTP exit) must downgrade YT's SS hop to network=tcp.
	ytSSHTTP := findOutbound(ytRaw, "path-199-step-1")
	if ytSSHTTP["type"] != "shadowsocks" || ytSSHTTP["network"] != "tcp" {
		t.Fatalf("path-199-step-1 = %#v, want shadowsocks network=tcp", ytSSHTTP)
	}
	if _, hasUoT := ytSSHTTP["udp_over_tcp"]; hasUoT {
		t.Fatalf("path-199-step-1 must omit udp_over_tcp: %#v", ytSSHTTP)
	}

	inboundByID := map[int64]model.Inbound{root.ID: root}
	externalByID := map[int64]model.ExternalOutbound{
		fxxkTCP.ID:  fxxkTCP,
		fxxkUDP.ID:  fxxkUDP,
		httpExit.ID: httpExit,
	}
	if w := ProxyPathUDPWarning(steps[0:2], inboundByID, externalByID); !strings.Contains(w, "FxxkClient-TCP") || !strings.Contains(w, "仅 TCP") {
		t.Fatalf("unexpected TCP-only path warning: %q", w)
	}
	if w := ProxyPathUDPWarning(steps[2:4], inboundByID, externalByID); w != "" {
		t.Fatalf("UDP-capable path must not warn, got %q", w)
	}
}

func TestSubscriptionsAdvertiseUDPDisabledForTCPOnlyPaths(t *testing.T) {
	yt := model.Server{
		ID: 1, Name: "YT", PublicIPv4: "198.51.100.1", EntryAddress: "198.51.100.1",
		RegionMode: "manual", RegionCode: "CN",
	}
	apol := model.Server{
		ID: 2, Name: "APOL", PublicIPv4: "203.0.113.2", EntryAddress: "203.0.113.2",
		RegionMode: "manual", RegionCode: "HK",
	}
	snellIn := model.Inbound{
		ID: 108, ServerID: yt.ID, Name: "YT-Snell", Protocol: model.ProtocolSnell,
		ListenIP: "0.0.0.0", Port: 25000, ConfigJSON: `{"version":4,"psk":"0123456789abcdef"}`, Enabled: true,
	}
	ssIn := model.Inbound{
		ID: 109, ServerID: yt.ID, Name: "YT-SS", Protocol: model.ProtocolSS,
		ListenIP: "0.0.0.0", Port: 25001, ConfigJSON: `{"method":"aes-128-gcm"}`, Enabled: true,
	}
	fxxkTCP := model.ExternalOutbound{
		ID: 201, Name: "FxxkClient", Protocol: model.ProtocolSocks,
		Scope: model.ExternalOutboundScopeServer, ServerID: int64Ptr(apol.ID),
		TargetAddress: "127.0.0.1", TargetPort: 11080,
		ConfigJSON: `{"version":"5","network":"tcp"}`, Enabled: true,
	}
	fxxkUDP := model.ExternalOutbound{
		ID: 202, Name: "SocksFull", Protocol: model.ProtocolSocks,
		Scope: model.ExternalOutboundScopeServer, ServerID: int64Ptr(apol.ID),
		TargetAddress: "127.0.0.1", TargetPort: 11081,
		ConfigJSON: `{"version":"5"}`, Enabled: true,
	}
	user := model.User{
		ID: 7, Username: "alice", Status: "active",
		ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "secret-password",
	}

	pathSnellTCP := model.ProxyPath{ID: 197, Name: "Snell-TCP", InboundID: snellIn.ID, Secret: "s1", Enabled: true}
	pathSnellUDP := model.ProxyPath{ID: 198, Name: "Snell-UDP", InboundID: snellIn.ID, Secret: "s2", Enabled: true}
	pathSSTCP := model.ProxyPath{ID: 199, Name: "SS-TCP", InboundID: ssIn.ID, Secret: "s3", Enabled: true}
	pathSSUDP := model.ProxyPath{ID: 200, Name: "SS-UDP", InboundID: ssIn.ID, Secret: "s4", Enabled: true}

	steps := []model.ProxyPathStep{
		{ID: 1, PathID: pathSnellTCP.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`},
		{ID: 2, PathID: pathSnellTCP.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(fxxkTCP.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
		{ID: 3, PathID: pathSnellUDP.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`},
		{ID: 4, PathID: pathSnellUDP.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(fxxkUDP.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
		{ID: 5, PathID: pathSSTCP.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`},
		{ID: 6, PathID: pathSSTCP.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(fxxkTCP.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
		{ID: 7, PathID: pathSSUDP.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, ServerID: int64Ptr(apol.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{"chain_protocol":"oproto"}`},
		{ID: 8, PathID: pathSSUDP.ID, Position: 2, NodeType: model.ProxyPathStepImported, ExternalOutboundID: int64Ptr(fxxkUDP.ID), TransportMode: model.ProxyPathTransportSingBox, ConfigJSON: `{}`},
	}

	makeOpts := func(format model.SubscriptionFormat, pathID int64) SubscriptionOptions {
		return SubscriptionOptions{
			Format:            format,
			ProxyPaths:        []model.ProxyPath{pathSnellTCP, pathSnellUDP, pathSSTCP, pathSSUDP},
			ProxyPathSteps:    steps,
			ExternalOutbounds: []model.ExternalOutbound{fxxkTCP, fxxkUDP},
			EffectiveNodes:    map[string]bool{NodeKeyOf(model.AssignableNodeProxyPath, pathID): true},
		}
	}
	servers := []model.Server{yt, apol}
	inbounds := []model.Inbound{snellIn, ssIn}

	// Surge (Snell): udp-relay=false for TCP-only, udp-relay=true for UDP-capable.
	surgeTCP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatSurge, pathSnellTCP.ID))
	if err != nil {
		t.Fatalf("surge TCP-only: %v", err)
	}
	if !strings.Contains(surgeTCP, "udp-relay=false") {
		t.Fatalf("surge TCP-only missing udp-relay=false:\n%s", surgeTCP)
	}
	surgeUDP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatSurge, pathSnellUDP.ID))
	if err != nil {
		t.Fatalf("surge UDP: %v", err)
	}
	if !strings.Contains(surgeUDP, "udp-relay=true") {
		t.Fatalf("surge UDP missing udp-relay=true:\n%s", surgeUDP)
	}

	// Mihomo (SS): udp: false for TCP-only, udp: true for UDP-capable.
	mihomoTCP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatMihomo, pathSSTCP.ID))
	if err != nil {
		t.Fatalf("mihomo TCP-only: %v", err)
	}
	if !strings.Contains(mihomoTCP, "udp: false") {
		t.Fatalf("mihomo TCP-only missing udp: false:\n%s", mihomoTCP)
	}
	mihomoUDP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatMihomo, pathSSUDP.ID))
	if err != nil {
		t.Fatalf("mihomo UDP: %v", err)
	}
	if !strings.Contains(mihomoUDP, "udp: true") {
		t.Fatalf("mihomo UDP missing udp: true:\n%s", mihomoUDP)
	}

	// sing-box (SS): network: "tcp" for TCP-only, omitted for UDP-capable.
	sbTCP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatSingBox, pathSSTCP.ID))
	if err != nil {
		t.Fatalf("sing-box TCP-only: %v", err)
	}
	if !strings.Contains(sbTCP, `"network": "tcp"`) {
		t.Fatalf("sing-box TCP-only missing network=tcp:\n%s", sbTCP)
	}
	sbUDP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatSingBox, pathSSUDP.ID))
	if err != nil {
		t.Fatalf("sing-box UDP: %v", err)
	}
	if strings.Contains(sbUDP, `"network": "tcp"`) {
		t.Fatalf("sing-box UDP must not set network=tcp:\n%s", sbUDP)
	}

	// Egern (Snell): udp_relay: false for TCP-only, udp_relay: true for UDP-capable.
	egernTCP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatEgern, pathSnellTCP.ID))
	if err != nil {
		t.Fatalf("egern TCP-only: %v", err)
	}
	if !strings.Contains(egernTCP, "udp_relay: false") {
		t.Fatalf("egern TCP-only missing udp_relay: false:\n%s", egernTCP)
	}
	egernUDP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatEgern, pathSnellUDP.ID))
	if err != nil {
		t.Fatalf("egern UDP: %v", err)
	}
	if !strings.Contains(egernUDP, "udp_relay: true") {
		t.Fatalf("egern UDP missing udp_relay: true:\n%s", egernUDP)
	}

	// Loon (SS): udp=false for TCP-only, udp=true for UDP-capable.
	loonTCP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatLoon, pathSSTCP.ID))
	if err != nil {
		t.Fatalf("loon TCP-only: %v", err)
	}
	if !strings.Contains(loonTCP, "udp=false") {
		t.Fatalf("loon TCP-only missing udp=false:\n%s", loonTCP)
	}
	loonUDP, err := generateFixtureSubscription(user, servers, inbounds, makeOpts(model.SubscriptionFormatLoon, pathSSUDP.ID))
	if err != nil {
		t.Fatalf("loon UDP: %v", err)
	}
	if !strings.Contains(loonUDP, "udp=true") {
		t.Fatalf("loon UDP missing udp=true:\n%s", loonUDP)
	}
}
