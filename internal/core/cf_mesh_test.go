package core

import (
	"encoding/json"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestCFMeshChainServiceIsolationAndSegmentScoping(t *testing.T) {
	srvA := model.Server{ID: 1, Name: "A", PublicIPv4: "198.51.100.1", ChainSecret: "seed-a", PortRangeStart: 20000, PortRangeEnd: 20100, InternalPortRangeStart: 30000, InternalPortRangeEnd: 30100}
	srvB := model.Server{ID: 2, Name: "B", PublicIPv4: "198.51.100.2", ChainSecret: "seed-b", PortRangeStart: 20000, PortRangeEnd: 20100, InternalPortRangeStart: 30000, InternalPortRangeEnd: 30100}
	srvC := model.Server{ID: 3, Name: "C", PublicIPv4: "198.51.100.3", ChainSecret: "seed-c", PortRangeStart: 20000, PortRangeEnd: 20100, InternalPortRangeStart: 30000, InternalPortRangeEnd: 30100}
	root := model.Inbound{ID: 10, ServerID: srvA.ID, Name: "entry", Protocol: model.ProtocolVLESS, Port: 443, Enabled: true, ConfigJSON: `{}`}
	user := model.User{ID: 1, Username: "alice", Status: "active", ProxyUUID: "11111111-1111-1111-1111-111111111111"}

	// Path 1: A -> B (CF Mesh net 1) -> C (direct public)
	pathMesh := model.ProxyPath{ID: 100, InboundID: root.ID, Kind: model.ProxyPathKindChain, Name: "A-B-C", Secret: "sec-mesh", Enabled: true}
	stepABMesh := model.ProxyPathStep{
		ID: 1001, PathID: pathMesh.ID, Position: 1,
		NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox,
		ServerID: &srvB.ID,
		ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm","interconnect":{"type":"cloudflare_mesh","network_id":1}}`,
	}
	stepBCDirect := model.ProxyPathStep{
		ID: 1002, PathID: pathMesh.ID, Position: 2,
		NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox,
		ServerID: &srvC.ID,
		ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`,
	}
	// Path 2: A -> B (public direct, same protocol!) to prove shared services do NOT collide!
	pathPublic := model.ProxyPath{ID: 101, InboundID: root.ID, Kind: model.ProxyPathKindChain, Name: "A-B-pub", Secret: "sec-pub", Enabled: true}
	stepABPublic := model.ProxyPathStep{
		ID: 1003, PathID: pathPublic.ID, Position: 1,
		NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox,
		ServerID: &srvB.ID,
		ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`,
	}

	members := []model.ServerMeshMember{
		{ServerID: srvA.ID, NetworkID: 1, ActivationState: model.MeshActivationActive, MeshIP: "100.96.0.10", MeshInterface: "CloudflareWARP"},
		{ServerID: srvB.ID, NetworkID: 1, ActivationState: model.MeshActivationActive, MeshIP: "100.96.0.20", MeshInterface: "CloudflareWARP"},
	}

	opts := ConfigOptions{
		Servers:           []model.Server{srvA, srvB, srvC},
		Inbounds:          []model.Inbound{root},
		ProxyPaths:        []model.ProxyPath{pathMesh, pathPublic},
		ProxyPathSteps:    []model.ProxyPathStep{stepABMesh, stepBCDirect, stepABPublic},
		ServerMeshMembers: members,
		ProxyPathUsers: []model.ProxyPathUser{
			{ProxyPathID: pathMesh.ID, InboundID: root.ID, UserID: user.ID, Enabled: true},
			{ProxyPathID: pathPublic.ID, InboundID: root.ID, UserID: user.ID, Enabled: true},
		},
	}

	// Verify Server B has TWO distinct shared SS chain listeners: public (0.0.0.0) and CF Mesh (100.96.0.20).
	rawB, err := GenerateServerConfigWithOptions(srvB, nil, nil, nil, []model.User{user}, opts)
	if err != nil {
		t.Fatalf("generate B: %v", err)
	}
	var cfgB map[string]any
	if err := json.Unmarshal([]byte(rawB), &cfgB); err != nil {
		t.Fatalf("unmarshal B: %v", err)
	}
	inboundsB := cfgB["inbounds"].([]any)
	var sawPublic, sawMesh bool
	var meshPort, pubPort float64
	for _, raw := range inboundsB {
		m := raw.(map[string]any)
		listen, _ := m["listen"].(string)
		port, _ := m["listen_port"].(float64)
		tag, _ := m["tag"].(string)
		if listen == "100.96.0.20" && port >= 30000 && port <= 30100 {
			sawMesh = true
			meshPort = port
			if tag == "oboard-chain-ss-128-in" {
				t.Fatalf("mesh chain inbound reused public tag %q", tag)
			}
		}
		if (listen == "0.0.0.0" || listen == "::") && port >= 20000 && port <= 20100 {
			sawPublic = true
			pubPort = port
		}
	}
	if !sawPublic || !sawMesh || meshPort == pubPort {
		t.Fatalf("expected distinct public and mesh chain inbounds on B: sawPublic=%v pubPort=%v sawMesh=%v meshPort=%v", sawPublic, pubPort, sawMesh, meshPort)
	}

	// Verify Server B -> Server C outbound still uses C's public IP (segment scoping!).
	outboundsB := cfgB["outbounds"].([]any)
	foundBC := false
	for _, raw := range outboundsB {
		m := raw.(map[string]any)
		if m["tag"] == "path-100-step-2" {
			foundBC = true
			if m["server"] != "198.51.100.3" {
				t.Fatalf("expected B->C to remain public IP, got %v", m["server"])
			}
			if _, hasBind := m["inet4_bind_address"]; hasBind {
				t.Fatalf("expected B->C not to bind Mesh IP")
			}
		}
	}
	if !foundBC {
		t.Fatalf("missing B->C outbound on server B")
	}

	// Verify Server A -> Server B (path 100) dials B's Mesh IP with fail-closed source binding,
	// while path 101 dials B's public IP!
	rawA, err := GenerateServerConfigWithOptions(srvA, []model.Inbound{root}, nil, nil, []model.User{user}, opts)
	if err != nil {
		t.Fatalf("generate A: %v", err)
	}
	var cfgA map[string]any
	if err := json.Unmarshal([]byte(rawA), &cfgA); err != nil {
		t.Fatalf("unmarshal A: %v", err)
	}
	for _, raw := range cfgA["outbounds"].([]any) {
		m := raw.(map[string]any)
		switch m["tag"] {
		case "path-100-step-1":
			if m["server"] != "100.96.0.20" || m["server_port"] != meshPort {
				t.Fatalf("expected A->B mesh dial 100.96.0.20:%v, got %v:%v", meshPort, m["server"], m["server_port"])
			}
			if m["inet4_bind_address"] != "100.96.0.10" || m["bind_interface"] != "CloudflareWARP" {
				t.Fatalf("expected fail-closed source binding on A->B mesh outbound, got %+v", m)
			}
		case "path-101-step-1":
			if m["server"] != "198.51.100.2" || m["server_port"] != pubPort {
				t.Fatalf("expected A->B public dial 198.51.100.2:%v, got %v:%v", pubPort, m["server"], m["server_port"])
			}
		}
	}
}

func TestInboundAcceptsMeshIPAndInterconnectValidation(t *testing.T) {
	srv := model.Server{ID: 2, ListenIP: "0.0.0.0"}
	if !InboundAcceptsMeshIP(model.Inbound{ListenIP: "0.0.0.0"}, srv, "100.96.0.20") {
		t.Fatalf("expected wildcard 0.0.0.0 to accept IPv4 Mesh IP")
	}
	if !InboundAcceptsMeshIP(model.Inbound{ListenIP: "100.96.0.20"}, srv, "100.96.0.20") {
		t.Fatalf("expected exact Mesh IP listen to accept")
	}
	if InboundAcceptsMeshIP(model.Inbound{ListenIP: "198.51.100.2"}, srv, "100.96.0.20") {
		t.Fatalf("expected explicit public IP listen NOT to accept Mesh IP")
	}
	if _, err := ValidateStepInterconnectConfig(map[string]any{"interconnect": map[string]any{"type": "cloudflare_mesh", "network_id": 1, "mesh_ip": "100.96.0.20"}}); err == nil {
		t.Fatalf("expected arbitrary mesh_ip field to be rejected")
	}
}
