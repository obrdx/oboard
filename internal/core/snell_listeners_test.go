package core

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
	"go.yaml.in/yaml/v3"
)

func snellTestServer() model.Server {
	return model.Server{ID: 1, AgentID: "snell-agent", Name: "edge", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", PortRangeStart: 40000, PortRangeEnd: 40100, KernelCapabilities: []string{model.AgentCapabilityRuntimeUsers, model.KernelCapabilityRuntimeUsers, "authorization_lease_v1", "runtime_users_snell_psk_v1", "runtime_users_snell_psk_control_v1", "snell_multi_psk_v4_v1", "snell_multi_psk_v6_v1"}}
}

func snellTestInbound() model.Inbound {
	return model.Inbound{ID: 2, ServerID: 1, Name: "snell", Protocol: model.ProtocolSnell, ListenIP: "0.0.0.0", Port: 6160, ConfigJSON: `{"version":4,"psk":"inbound-seed-psk-1234"}`, Enabled: true}
}

func snellTestUsers(n int) []model.User {
	out := make([]model.User, 0, n)
	for i := 1; i <= n; i++ {
		letter := string(rune('a' + i - 1))
		out = append(out, model.User{
			ID:            int64(i),
			Username:      letter + "-user",
			Status:        "active",
			ProxyUUID:     fmt.Sprintf("1111111%d-1111-4111-8111-111111111111", i),
			ProxyPassword: letter + "-proxy-password",
		})
	}
	return out
}

// snellListenersFromConfig collects the generated Snell listeners keyed by tag.
func snellListenersFromConfig(t *testing.T, config string) map[string]map[string]any {
	t.Helper()
	var parsed SingBoxConfig
	if err := json.Unmarshal([]byte(config), &parsed); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, inbound := range parsed.Inbounds {
		if inbound["type"] == "snell" {
			out[stringFromAny(inbound["tag"])] = inbound
		}
	}
	return out
}

// Rendering must never allocate: a subscription pull is read-only, and a port
// invented there would never be persisted or listened on.
func TestSnellSubscriptionRenderingNeverAllocates(t *testing.T) {
	server := snellTestServer()
	inbound := snellTestInbound()
	ledger := NewProxyPathPortLedger(nil)
	if _, err := buildFixtureSubscriptionNodes(snellTestUsers(1)[0], []model.Server{server}, []model.Inbound{inbound}, SubscriptionOptions{
		Format:         model.SubscriptionFormatSingBox,
		EffectiveNodes: map[string]bool{NodeKeyOf(model.AssignableNodeInbound, inbound.ID): true},
		PortLedger:     ledger,
	}); err != nil {
		t.Fatal(err)
	}
	if pending := ledger.Pending(); len(pending) != 0 {
		t.Fatalf("subscription rendering allocated %d ports: %#v", len(pending), pending)
	}
}

// Snell nodes must reach every client that supports the protocol version.
// Mihomo in particular used to lose all of them to the multi-user userkey gate.
func TestSnellNodesRenderWithoutUserKeyAcrossClients(t *testing.T) {
	server := snellTestServer()
	inbound := snellTestInbound()
	user := snellTestUsers(1)[0]
	ledger := NewProxyPathPortLedger(nil)
	if _, err := generateFixtureConfig(server, []model.Inbound{inbound}, nil, testDNSState(server.ID), []model.User{user}, ConfigOptions{Servers: []model.Server{server}, Inbounds: []model.Inbound{inbound}, PortLedger: ledger}); err != nil {
		t.Fatal(err)
	}

	nodes, err := buildFixtureSubscriptionNodes(user, []model.Server{server}, []model.Inbound{inbound}, SubscriptionOptions{
		Format:         model.SubscriptionFormatSingBox,
		EffectiveNodes: map[string]bool{NodeKeyOf(model.AssignableNodeInbound, inbound.ID): true},
		PortLedger:     NewProxyPathPortLedger(ledger.Pending()),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatSingBox, model.SubscriptionFormatSurge, model.SubscriptionFormatSurgeMac,
		model.SubscriptionFormatMihomo, model.SubscriptionFormatShadowrocket, model.SubscriptionFormatEgern,
		model.SubscriptionFormatSurfboard,
	} {
		preview, err := PreviewSubscriptionNodes(nodes, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(preview.Nodes) != 1 {
			t.Fatalf("%s dropped the snell v4 node: filtered=%#v", format, preview.FilteredNodes)
		}
		rendered, err := RenderSubscriptionNodes(preview.Nodes, format)
		if err != nil {
			t.Fatalf("%s render: %v", format, err)
		}
		if containsSubstring(rendered, "userkey") {
			t.Fatalf("%s output still carries a userkey:\n%s", format, rendered)
		}
	}
}

func TestSnellV6NodesRenderAcrossSupportedClients(t *testing.T) {
	server := snellTestServer()
	inbound := model.Inbound{
		ID: 3, ServerID: 1, Name: "snell-v6", Protocol: model.ProtocolSnell,
		ListenIP: "0.0.0.0", Port: 7177, Enabled: true,
		ConfigJSON: `{"version":6,"psk":"inbound-seed-v6-psk-1234","mode":"unshaped","reuse":true,"tcp_fast_open":true}`,
	}
	user := snellTestUsers(1)[0]
	ledger := NewProxyPathPortLedger(nil)
	if _, err := generateFixtureConfig(server, []model.Inbound{inbound}, nil, testDNSState(server.ID), []model.User{user}, ConfigOptions{Servers: []model.Server{server}, Inbounds: []model.Inbound{inbound}, PortLedger: ledger}); err != nil {
		t.Fatal(err)
	}

	nodes, err := buildFixtureSubscriptionNodes(user, []model.Server{server}, []model.Inbound{inbound}, SubscriptionOptions{
		Format:         model.SubscriptionFormatSingBox,
		EffectiveNodes: map[string]bool{NodeKeyOf(model.AssignableNodeInbound, inbound.ID): true},
		PortLedger:     NewProxyPathPortLedger(ledger.Pending()),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatSingBox, model.SubscriptionFormatSurge, model.SubscriptionFormatSurgeMac,
		model.SubscriptionFormatMihomo, model.SubscriptionFormatEgern, model.SubscriptionFormatShadowrocket,
	} {
		preview, err := PreviewSubscriptionNodes(nodes, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(preview.Nodes) != 1 {
			t.Fatalf("%s dropped the snell v6 node: filtered=%#v", format, preview.FilteredNodes)
		}
		rendered, err := RenderSubscriptionNodes(preview.Nodes, format)
		if err != nil {
			t.Fatalf("%s render: %v", format, err)
		}
		if containsSubstring(rendered, "userkey") {
			t.Fatalf("%s output still carries a userkey:\n%s", format, rendered)
		}
		if format == model.SubscriptionFormatMihomo {
			var doc struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
				t.Fatalf("mihomo yaml unmarshal: %v\n%s", err, rendered)
			}
			if len(doc.Proxies) != 1 {
				t.Fatalf("mihomo proxies = %#v", doc.Proxies)
			}
			p := doc.Proxies[0]
			if p["type"] != "snell" || p["version"] != 6 || p["mode"] != "unshaped" || p["reuse"] != true || p["udp"] != true || p["tfo"] != true {
				t.Fatalf("unexpected mihomo snell v6 proxy: %#v", p)
			}
			if _, hasObfs := p["obfs-opts"]; hasObfs {
				t.Fatalf("mihomo snell v6 emitted obfs-opts: %#v", p)
			}
		}
		if format == model.SubscriptionFormatEgern {
			var doc struct {
				Proxies []map[string]map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
				t.Fatalf("egern yaml unmarshal: %v\n%s", err, rendered)
			}
			if len(doc.Proxies) != 1 {
				t.Fatalf("egern proxies = %#v", doc.Proxies)
			}
			p, ok := doc.Proxies[0]["snell"]
			if !ok {
				t.Fatalf("egern snell wrapper missing: %#v", doc.Proxies[0])
			}
			if p["version"] != 6 || p["mode"] != "unshaped" || p["reuse"] != true || p["udp_relay"] != true || p["tfo"] != true {
				t.Fatalf("unexpected egern snell v6 proxy: %#v", p)
			}
			if _, hasObfs := p["obfs"]; hasObfs {
				t.Fatalf("egern snell v6 emitted obfs: %#v", p)
			}
			if _, hasObfsHost := p["obfs_host"]; hasObfsHost {
				t.Fatalf("egern snell v6 emitted obfs_host: %#v", p)
			}
		}
	}
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatSurfboard, model.SubscriptionFormatStash,
		model.SubscriptionFormatLoon, model.SubscriptionFormatQX, model.SubscriptionFormatV2Ray, model.SubscriptionFormatV2RayURI,
	} {
		preview, err := PreviewSubscriptionNodes(nodes, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if len(preview.Nodes) != 0 {
			t.Fatalf("%s unexpectedly kept snell v6 node", format)
		}
	}
}

func containsSubstring(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
