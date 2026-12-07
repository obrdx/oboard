package application

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func openApplicationTestStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "application.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestListExternalOutboundsAndTopologyResolveExitRegionsAndNames(t *testing.T) {
	ctx := context.Background()
	db := openApplicationTestStore(t)
	svc := NewService(db)
	principal := Principal{ID: "admin", Role: model.RoleAdmin, Scopes: []string{"*"}}

	entry := &model.Server{Name: "Tokyo", RegionMode: "manual", RegionCode: "JP", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	exit := &model.Server{Name: "LosAngeles", RegionMode: "manual", RegionCode: "US", PublicIPv4: "198.51.100.20", ListenIP: "0.0.0.0", PortRangeStart: 12000, PortRangeEnd: 13000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, entry); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, exit); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: entry.ID, Name: "entry-vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{Kind: model.ProxyPathKindChain, NameMode: model.ProxyPathNameAuto, InboundID: inbound.ID, ExitRegionMode: "auto", Secret: "path-secret", Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{
		PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound,
		TransportMode: model.ProxyPathTransportSingBox, ServerID: &exit.ID, ConfigJSON: `{}`,
	}); err != nil {
		t.Fatal(err)
	}
	ext := &model.ExternalOutbound{
		Name: "SG-SOCKS", Protocol: model.ProtocolSocks, Scope: "global",
		TargetAddress: "198.51.100.55", TargetPort: 1080,
		RegionMode: "manual", RegionCode: "SG", ConfigJSON: `{}`, Enabled: true,
	}
	if err := db.CreateExternalOutbound(ctx, ext); err != nil {
		t.Fatal(err)
	}

	externals, err := svc.ListExternalOutbounds(ctx, principal)
	if err != nil {
		t.Fatal(err)
	}
	if len(externals) != 1 {
		t.Fatalf("externals len=%d", len(externals))
	}
	if externals[0]["effective_region_code"] != "SG" || externals[0]["region_status"] != core.RegionStatusResolved {
		t.Fatalf("external exit region unresolved: %#v", externals[0])
	}

	topology, err := svc.Topology(ctx, principal)
	if err != nil {
		t.Fatal(err)
	}
	if len(topology.Paths) != 1 {
		t.Fatalf("topology paths len=%d", len(topology.Paths))
	}
	gotPath := topology.Paths[0]
	if gotPath.Name == "" {
		t.Fatalf("topology path name unresolved: %+v", gotPath)
	}
	if gotPath.EffectiveExitRegionCode != "US" || gotPath.ExitRegionStatus == "" {
		t.Fatalf("topology path exit region unresolved: %+v", gotPath)
	}
}

func TestListDNSListsExcludesServerPrivateLists(t *testing.T) {
	ctx := context.Background()
	db := openApplicationTestStore(t)
	svc := NewService(db)
	principal := Principal{ID: "admin", Role: model.RoleAdmin, Scopes: []string{"*"}}

	srv := &model.Server{Name: "S1", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	shared := &model.DNSList{Name: "Shared DoH", Kind: model.DNSListEncrypted, Candidates: []model.DNSCandidate{{Tag: "cf", Transport: model.DNSTransportDoH, Server: "1.1.1.1", Port: 443, Path: "/dns-query"}}, Enabled: true}
	if err := db.CreateDNSList(ctx, shared); err != nil {
		t.Fatal(err)
	}
	private := &model.DNSList{Name: "@server/1/bootstrap", Kind: model.DNSListBootstrap, OwnerServerID: srv.ID, Candidates: []model.DNSCandidate{{Tag: "g", Transport: model.DNSTransportUDP, Server: "8.8.8.8", Port: 53}}, Enabled: true}
	if err := db.CreateDNSList(ctx, private); err != nil {
		t.Fatal(err)
	}

	listed, err := svc.ListDNSLists(ctx, principal)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range listed {
		if item.OwnerServerID != 0 || item.Name == private.Name {
			t.Fatalf("private server DNS list leaked into shared ListDNSLists: %+v", item)
		}
	}
	foundShared := false
	for _, item := range listed {
		if item.Name == shared.Name {
			foundShared = true
		}
	}
	if !foundShared {
		t.Fatalf("shared DNS list missing from ListDNSLists: %+v", listed)
	}
}

func TestPlanProxyPathMultiHopPreferredRelaysIPStackOnlineAndSSH(t *testing.T) {
	ctx := context.Background()
	db := openApplicationTestStore(t)
	svc := NewService(db)
	principal := Principal{ID: "admin", Role: model.RoleAdmin, Scopes: []string{"*"}}

	entry := &model.Server{Name: "Entry-CN", RegionMode: "manual", RegionCode: "CN", IPStack: model.IPStackIPv4Only, PublicIPv4: "203.0.113.1", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	relayHK := &model.Server{Name: "Relay-HK", RegionMode: "manual", RegionCode: "HK", IPStack: model.IPStackDualStack, PublicIPv4: "203.0.113.2", PublicIPv6: "2001:db8::2", ListenIP: "::", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	exitUSV4 := &model.Server{Name: "Exit-US-V4", RegionMode: "manual", RegionCode: "US", IPStack: model.IPStackIPv4Only, PublicIPv4: "198.51.100.3", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	exitDEV6 := &model.Server{Name: "Exit-DE-V6", RegionMode: "manual", RegionCode: "DE", IPStack: model.IPStackIPv6Only, PublicIPv6: "2001:db8::4", ListenIP: "::", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOnline}
	offlineEntry := &model.Server{Name: "Offline", RegionMode: "manual", RegionCode: "JP", PublicIPv4: "203.0.113.5", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 11000, Status: model.ServerOffline}

	for _, srv := range []*model.Server{entry, relayHK, exitUSV4, exitDEV6, offlineEntry} {
		if err := db.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
	}
	// SSH entry inbound must be eligible for proxy path planning.
	sshInbound := &model.Inbound{ServerID: entry.ID, Name: "entry-ssh", Protocol: model.ProtocolSSH, ListenIP: "0.0.0.0", Port: 2222, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, sshInbound); err != nil {
		t.Fatal(err)
	}
	offlineInbound := &model.Inbound{ServerID: offlineEntry.ID, Name: "offline-vless", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, offlineInbound); err != nil {
		t.Fatal(err)
	}

	// 1. Offline entry server must not produce valid candidates.
	offlinePlan, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(offlineEntry.ID)+`,"exit_region":"US"}`))
	if err != nil {
		t.Fatal(err)
	}
	if offlinePlan.Valid || len(offlinePlan.Candidates) != 0 {
		t.Fatalf("offline entry server should be invalid: %+v", offlinePlan)
	}

	// 2. Preferred relay regions + max_hops=2 produces a 2-hop relay path first.
	relayPlan, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(entry.ID)+`,"exit_region":"US","preferred_relay_regions":["HK"],"max_hops":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if !relayPlan.Valid || len(relayPlan.Candidates) == 0 {
		t.Fatalf("expected valid relay plan: %+v", relayPlan)
	}
	top := relayPlan.Candidates[0]
	if top["hops"] != 2 || top["entry_inbound_id"] != sshInbound.ID || top["exit_server_id"] != exitUSV4.ID {
		t.Fatalf("expected 2-hop HK->US candidate via SSH inbound, got: %#v", top)
	}
	suggestedOp := top["suggested_changeset"].(map[string]any)["operation"].(map[string]any)["input"].(map[string]any)
	steps := suggestedOp["steps"].([]map[string]any)
	if len(steps) != 2 || steps[0]["server_id"] != relayHK.ID || steps[1]["server_id"] != exitUSV4.ID {
		t.Fatalf("expected steps [relayHK, exitUSV4], got: %#v", steps)
	}
	baseRevs := top["suggested_changeset"].(map[string]any)["base_revisions"].(map[string]string)
	if baseRevs["server:"+formatInt64(relayHK.ID)] == "" || baseRevs["server:"+formatInt64(exitUSV4.ID)] == "" {
		t.Fatalf("base_revisions must include all hops: %#v", baseRevs)
	}

	// 3. max_hops=1 only produces 1-hop direct chains (ignores multi-hop relays).
	directOnly, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(entry.ID)+`,"exit_region":"US","preferred_relay_regions":["HK"],"max_hops":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if !directOnly.Valid || len(directOnly.Candidates) == 0 {
		t.Fatalf("expected valid 1-hop plan: %+v", directOnly)
	}
	for _, c := range directOnly.Candidates {
		if c["hops"] != 1 {
			t.Fatalf("max_hops=1 produced multi-hop candidate: %#v", c)
		}
	}

	// 4. objective=min_hops prefers 1-hop direct over 2-hop relay even with preferred_relay_regions.
	minHopsPlan, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(entry.ID)+`,"exit_region":"US","preferred_relay_regions":["HK"],"max_hops":2,"objective":"min_hops"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !minHopsPlan.Valid || minHopsPlan.Candidates[0]["hops"] != 1 {
		t.Fatalf("objective=min_hops should pick 1-hop direct first: %+v", minHopsPlan)
	}

	// 5. IPv4-only entry -> IPv6-only DE exit: impossible in 1 hop, bridged via dual-stack HK in 2 hops.
	v6Direct, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(entry.ID)+`,"exit_region":"DE","max_hops":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if v6Direct.Valid || len(v6Direct.Candidates) != 0 {
		t.Fatalf("IPv4-only -> IPv6-only must not be reachable in 1 hop: %+v", v6Direct)
	}
	v6Bridged, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(entry.ID)+`,"exit_region":"DE","max_hops":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if !v6Bridged.Valid || len(v6Bridged.Candidates) == 0 || v6Bridged.Candidates[0]["hops"] != 2 {
		t.Fatalf("expected 2-hop IPv4->dual->IPv6 bridge candidate: %+v", v6Bridged)
	}

	// 6. avoid_server_ids excludes the dual-stack relay, leaving DE unreachable.
	v6Avoided, err := svc.PlanProxyPath(ctx, principal, json.RawMessage(`{"entry_server_id":`+formatInt64(entry.ID)+`,"exit_region":"DE","max_hops":2,"avoid_server_ids":[`+formatInt64(relayHK.ID)+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	if v6Avoided.Valid || len(v6Avoided.Candidates) != 0 {
		t.Fatalf("avoided relay must not be used: %+v", v6Avoided)
	}
}
