package core

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
	"go.yaml.in/yaml/v3"
)

func subscriptionFormatFixtureNodes() []SubscriptionNode {
	return []SubscriptionNode{
		{
			Name: "VLESS IPv6", Group: "自动选择", Raw: map[string]any{
				"type": "vless", "tag": "VLESS IPv6", "server": "2001:db8::10", "server_port": 443,
				"uuid": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
				"tls": map[string]any{
					"enabled": true, "server_name": "edge.example.com", "insecure": true,
					"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
					"reality": map[string]any{"enabled": true, "public_key": "reality-public", "short_id": "abcd"},
				},
				"transport":    map[string]any{"type": "tcp"},
				"oboard_group": "must-not-leak",
			},
		},
		{
			Name: "HY2", Group: "自动选择", Raw: map[string]any{
				"type": "hysteria2", "tag": "HY2", "server": "hy2.example.com", "server_port": 8443, "password": "hy2-pass",
				"server_ports": []string{"8444-8446"}, "hop_interval": "20s", "up_mbps": 100, "down_mbps": 200,
				"obfs": map[string]any{"type": "salamander", "password": "obfs-pass"},
				"tls":  map[string]any{"enabled": true, "server_name": "hy2.example.com", "alpn": []any{"h3"}},
			},
		},
		{
			Name: "AnyTLS", Group: "自动选择", Raw: map[string]any{
				"type": "anytls", "tag": "AnyTLS", "server": "anytls.example.com", "server_port": 443, "password": "anytls-pass",
				"tls": map[string]any{"enabled": true, "server_name": "anytls.example.com"}, "padding_scheme": []any{"stop=8", "0=16-32"},
			},
		},
		{
			Name: "SS UoT", Group: "备用", Raw: map[string]any{
				"type": "shadowsocks", "tag": "SS UoT", "server": "ss.example.com", "server_port": 8388,
				"method": "chacha20-ietf-poly1305", "password": "ss-pass", "udp_over_tcp": map[string]any{"enabled": true, "version": 1},
			},
		},
		{
			Name: "SOCKS", Group: "备用", Raw: map[string]any{
				"type": "socks", "tag": "SOCKS", "server": "socks.example.com", "server_port": 1080,
				"username": "alice", "password": "socks-pass",
			},
		},
		{
			Name: "Mieru", Group: "Mieru", Raw: map[string]any{
				"type": "mieru", "tag": "Mieru", "server": "2001:db8::20", "server_port": 25250,
				"server_ports": []string{"25251-25252"}, "transport": "TCP", "username": "oboard-u7", "password": "mieru-pass",
				"multiplexing": "MULTIPLEXING_HIGH", "traffic_pattern": "AA==",
			},
		},
		{
			Name: "Snell v4", Group: "备用", Raw: map[string]any{
				"type": "snell", "tag": "Snell v4", "server": "snell.example.com", "server_port": 6160,
				"version": 4, "psk": "snell-v4-psk", "userkey": "snell-v4-userkey", "obfs_mode": "http", "obfs_host": "bing.com",
			},
		},
		{
			Name: "Snell v6", Group: "备用", Raw: map[string]any{
				"type": "snell", "tag": "Snell v6", "server": "snell6.example.com", "server_port": 7177,
				"version": 6, "psk": "snell-v6-psk", "userkey": "snell-v6-userkey", "mode": "unshaped",
			},
		},
	}
}

const (
	sshSubscriptionPassword = "test-password"
	sshSubscriptionHostKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestAgentHostKey"
)

func sshSubscriptionFixtureNode() SubscriptionNode {
	return SubscriptionNode{Name: "SSH Managed", Group: "SSH", Raw: map[string]any{
		"type": "ssh", "server": "ssh.example.com", "server_port": 2222,
		"username": "oboard-7", "password": sshSubscriptionPassword,
		"host_key": []string{sshSubscriptionHostKey},
	}}
}

// TestTCPFastOpenSubscriptionMapping pins the per-client mapping of the listen
// side tcp_fast_open option: formats that have a documented client field emit
// it, formats without an equivalent drop it, and QUIC-only proxies never carry
// it at all.
func TestTCPFastOpenSubscriptionMapping(t *testing.T) {
	nodes := []SubscriptionNode{
		{Name: "VLESS TFO", Group: "自动选择", Raw: map[string]any{
			"type": "vless", "tag": "VLESS TFO", "server": "edge.example.com", "server_port": 443,
			"uuid": "11111111-1111-4111-8111-111111111111", "tcp_fast_open": true,
			"tls": map[string]any{"enabled": true, "server_name": "edge.example.com"},
		}},
		{Name: "SS TFO", Group: "备用", Raw: map[string]any{
			"type": "shadowsocks", "tag": "SS TFO", "server": "ss.example.com", "server_port": 8388,
			"method": "chacha20-ietf-poly1305", "password": "ss-pass", "tcp_fast_open": true,
		}},
	}
	for _, test := range []struct {
		format model.SubscriptionFormat
		want   string
	}{
		{format: model.SubscriptionFormatSingBox, want: `"tcp_fast_open": true`},
		{format: model.SubscriptionFormatMihomo, want: "tfo: true"},
		{format: model.SubscriptionFormatStash, want: "tfo: true"},
		{format: model.SubscriptionFormatEgern, want: "tfo: true"},
		{format: model.SubscriptionFormatSurge, want: "tfo=true"},
		{format: model.SubscriptionFormatLoon, want: "fast-open=true"},
		{format: model.SubscriptionFormatQX, want: "fast-open=true"},
		{format: model.SubscriptionFormatShadowrocket, want: "tfo=1"},
		{format: model.SubscriptionFormatSurfboard},
	} {
		t.Run(string(test.format), func(t *testing.T) {
			output, err := renderSubscriptionTarget(nodes, test.format)
			if err != nil {
				t.Fatal(err)
			}
			if test.want == "" {
				if strings.Contains(output, "tfo") || strings.Contains(output, "fast-open") || strings.Contains(output, "tcp_fast_open") {
					t.Fatalf("output contains tfo:\n%s", output)
				}
				return
			}
			if !strings.Contains(output, test.want) {
				t.Fatalf("output missing %q:\n%s", test.want, output)
			}
		})
	}
	socks := []SubscriptionNode{{Name: "SOCKS TFO", Group: "备用", Raw: map[string]any{
		"type": "socks", "tag": "SOCKS TFO", "server": "socks.example.com", "server_port": 1080,
		"username": "alice", "password": "socks-pass", "tcp_fast_open": true,
	}}}
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatSingBox, model.SubscriptionFormatMihomo, model.SubscriptionFormatStash,
		model.SubscriptionFormatEgern, model.SubscriptionFormatSurge, model.SubscriptionFormatSurgeMac,
		model.SubscriptionFormatLoon, model.SubscriptionFormatQX, model.SubscriptionFormatShadowrocket,
		model.SubscriptionFormatV2RayURI,
	} {
		t.Run("SOCKS5/"+string(format), func(t *testing.T) {
			output, err := renderSubscriptionTarget(socks, format)
			if err != nil {
				t.Fatal(err)
			}
			if subscriptionOutputHasTFO(output) {
				t.Fatalf("%s advertised TFO for a SOCKS5 proxy:\n%s", format, output)
			}
		})
	}
	hy2 := []SubscriptionNode{{Name: "HY2", Group: "自动选择", Raw: map[string]any{
		"type": "hysteria2", "tag": "HY2", "server": "hy2.example.com", "server_port": 8443, "password": "hy2-pass",
		"tcp_fast_open": true, "tls": map[string]any{"enabled": true, "server_name": "hy2.example.com"},
	}}}
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatSingBox, model.SubscriptionFormatMihomo, model.SubscriptionFormatSurge,
		model.SubscriptionFormatStash, model.SubscriptionFormatEgern, model.SubscriptionFormatLoon,
		model.SubscriptionFormatShadowrocket,
	} {
		output, err := renderSubscriptionTarget(hy2, format)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(output, "tfo") || strings.Contains(output, "tcp_fast_open") || strings.Contains(output, "fast-open") || strings.Contains(output, "fastopen") {
			t.Fatalf("%s advertised TCP Fast Open for a QUIC proxy:\n%s", format, output)
		}
	}
}

func TestTCPFastOpenAnyTLSSingBoxOmitsDialOption(t *testing.T) {
	nodes := []SubscriptionNode{{Name: "AnyTLS TFO", Group: "自动选择", Raw: map[string]any{
		"type": "anytls", "tag": "AnyTLS TFO", "server": "anytls.example.com", "server_port": 443, "password": "anytls-pass",
		"tcp_fast_open": true, "tls": map[string]any{"enabled": true, "server_name": "anytls.example.com"},
	}}}
	singbox, err := renderSubscriptionTarget(nodes, model.SubscriptionFormatSingBox)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(singbox, `"tcp_fast_open"`) {
		t.Fatalf("sing-box advertised tcp_fast_open for anytls:\n%s", singbox)
	}
	mihomo, err := renderSubscriptionTarget(nodes, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mihomo, "tfo: true") {
		t.Fatalf("mihomo lost AnyTLS tfo:\n%s", mihomo)
	}
}

func TestSubscriptionNodesFollowInboundTCPFastOpenSwitch(t *testing.T) {
	user := model.User{ID: 4, Username: "tfo-user", Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "secret"}
	server := model.Server{ID: 1, Name: "edge", PublicIPv4: "203.0.113.21"}
	onInbound := model.Inbound{
		ID: 31, ServerID: server.ID, Name: "ss-tfo-on", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 8388, Enabled: true,
		ConfigJSON: `{"method":"aes-128-gcm","tcp_fast_open":true}`,
	}
	offInbound := model.Inbound{
		ID: 32, ServerID: server.ID, Name: "ss-tfo-off", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 8389, Enabled: true,
		ConfigJSON: `{"method":"aes-128-gcm"}`,
	}
	opts := SubscriptionOptions{EffectiveNodes: map[string]bool{
		NodeKeyOf(model.AssignableNodeInbound, onInbound.ID):  true,
		NodeKeyOf(model.AssignableNodeInbound, offInbound.ID): true,
	}}
	nodes, err := buildFixtureSubscriptionNodes(user, []model.Server{server}, []model.Inbound{onInbound, offInbound}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("nodes = %d, want 2", len(nodes))
	}
	onNode, offNode := nodes[0], nodes[1]
	if onNode.Raw["tcp_fast_open"] != true {
		onNode, offNode = nodes[1], nodes[0]
	}
	if onNode.Raw["tcp_fast_open"] != true {
		t.Fatalf("enabled inbound node missing tcp_fast_open: %#v", onNode.Raw)
	}
	if _, exists := offNode.Raw["tcp_fast_open"]; exists {
		t.Fatalf("disabled inbound node still carries tcp_fast_open: %#v", offNode.Raw)
	}
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatSingBox, model.SubscriptionFormatMihomo, model.SubscriptionFormatStash,
		model.SubscriptionFormatEgern, model.SubscriptionFormatSurge, model.SubscriptionFormatLoon,
		model.SubscriptionFormatQX, model.SubscriptionFormatShadowrocket,
	} {
		onOutput, err := renderSubscriptionTarget([]SubscriptionNode{onNode}, format)
		if err != nil {
			t.Fatal(err)
		}
		offOutput, err := renderSubscriptionTarget([]SubscriptionNode{offNode}, format)
		if err != nil {
			t.Fatal(err)
		}
		if !subscriptionOutputHasTFO(onOutput) {
			t.Fatalf("%s did not advertise TFO for an enabled inbound:\n%s", format, onOutput)
		}
		if subscriptionOutputHasTFO(offOutput) {
			t.Fatalf("%s advertised TFO for a disabled inbound:\n%s", format, offOutput)
		}
	}
}

func subscriptionOutputHasTFO(output string) bool {
	return strings.Contains(output, "tfo") || strings.Contains(output, "tcp_fast_open") || strings.Contains(output, "fast-open")
}

func TestSubscriptionTargetCapabilityMatrix(t *testing.T) {
	nodes := subscriptionFormatFixtureNodes()
	tests := []struct {
		format     model.SubscriptionFormat
		proxyCount int
		contains   []string
		excludes   []string
	}{
		{format: model.SubscriptionFormatSingBox, proxyCount: 7, contains: []string{`"type": "selector"`, `"final": "自动选择"`, `"udp_over_tcp": {`, `"version": 2`, `"type": "snell"`, `"version": 4`, `"obfs_mode": "http"`, `"userkey": "snell-v4-userkey"`}, excludes: []string{`"type": "mieru"`, `"version": 1`, `"padding_scheme"`, "oboard_group", "must-not-leak"}},
		{format: model.SubscriptionFormatMihomo, proxyCount: 6, contains: []string{"reality-opts:", "udp-over-tcp: true", "udp-over-tcp-version: 2", "type: mieru", "port-range: 25250-25252", "traffic-pattern: AA=="}, excludes: []string{"udp-over-tcp-version: 1", "snell-v4-psk", "snell-v6-psk", "type: snell"}},
		{format: model.SubscriptionFormatStash, proxyCount: 5, contains: []string{"auth: hy2-pass", "up-speed: 100", "down-speed: 200"}, excludes: []string{"type: mieru", "type: snell"}},
		{format: model.SubscriptionFormatShadowrocket, proxyCount: 8, contains: []string{"vless://", "hysteria2://", "mierus://", "snell://", "version=4", "version=6"}, excludes: []string{"proxies:", "proxy-groups:", "rules:"}},
		{format: model.SubscriptionFormatEgern, proxyCount: 7, contains: []string{"shadowsocks:", "method: chacha20-poly1305", "bandwidth: 100", "user_id:", "snell:", "psk: snell-v4-psk", "psk: snell-v6-psk", "version: 6", "mode: unshaped"}, excludes: []string{"mieru:"}},
		{format: model.SubscriptionFormatLoon, proxyCount: 5, contains: []string{"=vless,", "=Hysteria2,", "udp-over-tcp=true", `tls-name="edge.example.com"`}, excludes: []string{"mieru", "snell"}},
		{format: model.SubscriptionFormatQX, proxyCount: 4, contains: []string{"[general]", "[server_local]", "[policy]", "[filter_local]", "static=自动选择,", "final, 自动选择", "vless=", "anytls=", "udp-over-tcp=sp.v2"}, excludes: []string{"[Proxy]", "[Proxy Group]", "[Rule]", "udp-over-tcp=sp.v1", "hysteria2=", "mieru", "snell"}},
		{format: model.SubscriptionFormatSurge, proxyCount: 7, contains: []string{"=vless,", "=hysteria2,", "=anytls,", "download-bandwidth=200", "udp-relay=true", "=snell,", "psk=\"snell-v4-psk\"", "version=4", "obfs=http", "obfs-host=\"bing.com\"", "version=6", "mode=unshaped"}, excludes: []string{"mieru"}},
		{format: model.SubscriptionFormatSurgeMac, proxyCount: 9, contains: []string{"=hysteria2,", "=snell,", "snell-v6", "=socks5,127.0.0.1,", "=external,", `exec="/usr/local/bin/mihomo"`, "=vless,"}, excludes: []string{"VLESS IPv6=socks5,"}},
		{format: model.SubscriptionFormatSurfboard, proxyCount: 5, contains: []string{"=hysteria2,", "download-bandwidth=200", `SOCKS=socks5,socks.example.com,1080,"alice","socks-pass"`, "=snell,", "snell-v4"}, excludes: []string{"=vless,", "mieru", "snell-v6", "mode=unshaped"}},
		{format: model.SubscriptionFormatV2RayURI, proxyCount: 5, contains: []string{"vless://", "hysteria2://", "anytls://", "ss://", "socks://"}, excludes: []string{"mierus://", "snell"}},
	}
	for _, test := range tests {
		t.Run(string(test.format), func(t *testing.T) {
			output, err := renderSubscriptionTarget(nodes, test.format)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range test.contains {
				if !strings.Contains(output, want) {
					t.Fatalf("output missing %q:\n%s", want, output)
				}
			}
			for _, unwanted := range test.excludes {
				if strings.Contains(output, unwanted) {
					t.Fatalf("output contains %q:\n%s", unwanted, output)
				}
			}
			if got := countRenderedSubscriptionProxies(t, test.format, output); got != test.proxyCount {
				t.Fatalf("proxy count = %d, want %d:\n%s", got, test.proxyCount, output)
			}
		})
	}
}

func TestSSHSubscriptionTargetMappings(t *testing.T) {
	node := sshSubscriptionFixtureNode()

	singBox, err := renderSubscriptionTarget([]SubscriptionNode{node}, model.SubscriptionFormatSingBox)
	if err != nil {
		t.Fatal(err)
	}
	var singBoxConfig SingBoxConfig
	if err := json.Unmarshal([]byte(singBox), &singBoxConfig); err != nil {
		t.Fatal(err)
	}
	if len(singBoxConfig.Outbounds) != 3 {
		t.Fatalf("sing-box outbounds = %#v", singBoxConfig.Outbounds)
	}
	if singBoxConfig.Outbounds[0]["type"] != "selector" || singBoxConfig.Outbounds[0]["tag"] != "SSH" || singBoxConfig.Route["final"] != "SSH" {
		t.Fatalf("sing-box selector/route = %#v / %#v", singBoxConfig.Outbounds[0], singBoxConfig.Route)
	}
	sshOutbound := singBoxConfig.Outbounds[1]
	if sshOutbound["type"] != "ssh" || sshOutbound["user"] != "oboard-7" || sshOutbound["password"] != sshSubscriptionPassword || !stringSetContains(stringListFromAny(sshOutbound["host_key"]), sshSubscriptionHostKey) {
		t.Fatalf("sing-box SSH mapping = %#v", sshOutbound)
	}

	yamlFormats := []model.SubscriptionFormat{
		model.SubscriptionFormatMihomo,
		model.SubscriptionFormatStash,
		model.SubscriptionFormatEgern,
	}
	for _, format := range yamlFormats {
		t.Run(string(format), func(t *testing.T) {
			output, err := renderSubscriptionTarget([]SubscriptionNode{node}, format)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(output), &document); err != nil {
				t.Fatal(err)
			}
			if len(document.Proxies) != 1 {
				t.Fatalf("%s SSH proxies = %#v", format, document.Proxies)
			}
			proxy := document.Proxies[0]
			usernameKey, hostKeyKey := "username", "host-key"
			if format == model.SubscriptionFormatStash {
				usernameKey = "user"
			}
			if format == model.SubscriptionFormatEgern {
				var ok bool
				if len(proxy) != 1 {
					t.Fatalf("Egern SSH wrapper = %#v", proxy)
				}
				proxy, ok = proxy["ssh"].(map[string]any)
				if !ok {
					t.Fatalf("Egern SSH wrapper = %#v", document.Proxies[0])
				}
				if _, exists := proxy["type"]; exists {
					t.Fatalf("Egern SSH payload contains Clash type field: %#v", proxy)
				}
				hostKeyKey = "host_keys"
			}
			if (format != model.SubscriptionFormatEgern && proxy["type"] != "ssh") || proxy["server"] != "ssh.example.com" || intFromAny(proxy["port"]) != 2222 || proxy[usernameKey] != "oboard-7" || proxy["password"] != sshSubscriptionPassword || !stringSetContains(stringListFromAny(proxy[hostKeyKey]), sshSubscriptionHostKey) {
				t.Fatalf("%s SSH mapping = %#v", format, proxy)
			}
		})
	}

	for _, format := range []model.SubscriptionFormat{model.SubscriptionFormatSurge, model.SubscriptionFormatSurgeMac} {
		t.Run(string(format), func(t *testing.T) {
			output, err := renderSubscriptionTarget([]SubscriptionNode{node}, format)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"SSH Managed=ssh,ssh.example.com,2222",
				`username="oboard-7"`,
				`password="` + sshSubscriptionPassword + `"`,
				`server-fingerprint="` + sshSubscriptionHostKey + `"`,
			} {
				if !strings.Contains(output, want) {
					t.Fatalf("%s output missing %q:\n%s", format, want, output)
				}
			}
		})
	}

	for _, format := range []model.SubscriptionFormat{model.SubscriptionFormatShadowrocket} {
		output, err := renderSubscriptionTarget([]SubscriptionNode{node}, format)
		if err != nil {
			t.Fatal(err)
		}
		if output != "ssh://oboard-7:test-password@ssh.example.com:2222#SSH%20Managed\n" {
			t.Fatalf("%s SSH URI = %q", format, output)
		}
		for _, forbidden := range []string{"host-key", "host_key", "public-key", sshSubscriptionHostKey} {
			if strings.Contains(output, forbidden) {
				t.Fatalf("%s SSH URI contains key-auth field %q: %s", format, forbidden, output)
			}
		}
	}
}

func TestSSHSubscriptionIsOmittedFromUnsupportedTargets(t *testing.T) {
	node := sshSubscriptionFixtureNode()
	formats := []model.SubscriptionFormat{
		model.SubscriptionFormatLoon,
		model.SubscriptionFormatQX,
		model.SubscriptionFormatSurfboard,
		model.SubscriptionFormatV2Ray,
		model.SubscriptionFormatV2RayURI,
	}
	for _, format := range formats {
		t.Run(string(format), func(t *testing.T) {
			output, err := renderSubscriptionTarget([]SubscriptionNode{node}, format)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"SSH Managed", sshSubscriptionPassword, sshSubscriptionHostKey} {
				if strings.Contains(output, secret) {
					t.Fatalf("%s leaked unsupported SSH node data:\n%s", format, output)
				}
			}
		})
	}
}

func TestSubscriptionTargetFiltersUnsupportedVariants(t *testing.T) {
	tests := []struct {
		name    string
		raw     map[string]any
		allowed []model.SubscriptionFormat
		denied  []model.SubscriptionFormat
	}{
		{
			name: "AnyTLS Reality",
			raw: map[string]any{
				"type": "anytls", "server": "example.com", "server_port": 443, "password": "secret",
				"tls": map[string]any{"enabled": true, "reality": map[string]any{"public_key": "public-key"}},
			},
			allowed: []model.SubscriptionFormat{model.SubscriptionFormatEgern, model.SubscriptionFormatLoon, model.SubscriptionFormatQX},
			denied:  []model.SubscriptionFormat{model.SubscriptionFormatStash, model.SubscriptionFormatSurge, model.SubscriptionFormatSurfboard},
		},
		{
			name: "VLESS gRPC",
			raw: map[string]any{
				"type": "vless", "server": "example.com", "server_port": 443, "uuid": "11111111-1111-4111-8111-111111111111",
				"transport": map[string]any{"type": "grpc", "service_name": "edge"},
			},
			allowed: []model.SubscriptionFormat{model.SubscriptionFormatEgern, model.SubscriptionFormatMihomo},
			denied:  []model.SubscriptionFormat{model.SubscriptionFormatLoon, model.SubscriptionFormatQX, model.SubscriptionFormatSurge},
		},
		{
			name: "HY2 gecko",
			raw: map[string]any{
				"type": "hysteria2", "server": "example.com", "server_port": 443, "password": "secret",
				"obfs": map[string]any{"type": "gecko", "password": "obfs-secret"},
			},
			allowed: []model.SubscriptionFormat{model.SubscriptionFormatMihomo, model.SubscriptionFormatSurge},
			denied:  []model.SubscriptionFormat{model.SubscriptionFormatLoon, model.SubscriptionFormatSurfboard},
		},
		{
			name: "SS 2022 chacha",
			raw: map[string]any{
				"type": "shadowsocks", "server": "example.com", "server_port": 8388,
				"method": "2022-blake3-chacha20-poly1305", "password": "secret",
			},
			allowed: []model.SubscriptionFormat{model.SubscriptionFormatMihomo, model.SubscriptionFormatShadowrocket},
			denied:  []model.SubscriptionFormat{model.SubscriptionFormatStash, model.SubscriptionFormatEgern, model.SubscriptionFormatLoon, model.SubscriptionFormatQX, model.SubscriptionFormatSurge, model.SubscriptionFormatSurfboard},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proxy, err := normalizeSubscriptionNode(SubscriptionNode{Name: test.name, Raw: test.raw})
			if err != nil {
				t.Fatal(err)
			}
			for _, format := range test.allowed {
				if !subscriptionTargetSupports(format, proxy) {
					t.Errorf("%s unexpectedly rejected", format)
				}
			}
			for _, format := range test.denied {
				if subscriptionTargetSupports(format, proxy) {
					t.Errorf("%s unexpectedly accepted", format)
				}
			}
		})
	}
}

func TestMieruYAMLPortMapping(t *testing.T) {
	tests := []struct {
		name        string
		serverPorts []string
		wantPort    int
		wantRange   string
		expectEmpty bool
	}{
		{name: "continuous", serverPorts: []string{"25251-25252"}, wantRange: "25250-25252"},
		{name: "disjoint", serverPorts: []string{"25252-25253"}, expectEmpty: true},
	}
	formats := []model.SubscriptionFormat{
		model.SubscriptionFormatMihomo,
	}
	for _, test := range tests {
		for _, format := range formats {
			t.Run(test.name+"/"+string(format), func(t *testing.T) {
				node := SubscriptionNode{Name: "Mieru", Raw: map[string]any{
					"type": "mieru", "server": "2001:db8::20", "server_port": 25250,
					"server_ports": test.serverPorts, "transport": "TCP",
					"username": "oboard-u7", "password": "mieru-pass",
					"multiplexing": "MULTIPLEXING_HIGH", "traffic_pattern": "AA==",
				}}
				output, err := renderSubscriptionTarget([]SubscriptionNode{node}, format)
				if err != nil {
					t.Fatal(err)
				}
				var document struct {
					Proxies []map[string]any `yaml:"proxies"`
				}
				if err := yaml.Unmarshal([]byte(output), &document); err != nil {
					t.Fatal(err)
				}
				if test.expectEmpty {
					if len(document.Proxies) != 0 {
						t.Fatalf("discrete Mieru should be filtered for %s, got %d proxies:\n%s", format, len(document.Proxies), output)
					}
					return
				}
				if len(document.Proxies) != 1 {
					t.Fatalf("proxy count = %d, want 1:\n%s", len(document.Proxies), output)
				}
				proxy := document.Proxies[0]
				if proxy["type"] != "mieru" || proxy["transport"] != "TCP" || proxy["udp"] != true || proxy["username"] != "oboard-u7" || proxy["password"] != "mieru-pass" || proxy["multiplexing"] != "MULTIPLEXING_HIGH" || proxy["traffic-pattern"] != "AA==" {
					t.Fatalf("unexpected Mieru mapping: %#v", proxy)
				}
				if _, hasUserHint := proxy["user-hint-is-mandatory"]; hasUserHint {
					t.Fatalf("%s unexpectedly received Shadowrocket user hint: %#v", format, proxy)
				}
				if got := intFromAny(proxy["port"]); got != test.wantPort {
					t.Fatalf("port = %d, want %d: %#v", got, test.wantPort, proxy)
				}
				if got := stringFromAny(proxy["port-range"]); got != test.wantRange {
					t.Fatalf("port-range = %q, want %q: %#v", got, test.wantRange, proxy)
				}
			})
		}
	}
}

func TestMieruYAMLDefaultMultiplexingIsOmitted(t *testing.T) {
	formats := []model.SubscriptionFormat{
		model.SubscriptionFormatMihomo,
	}
	for _, format := range formats {
		t.Run(string(format), func(t *testing.T) {
			node := SubscriptionNode{Name: "Mieru", Raw: map[string]any{
				"type": "mieru", "server": "mieru.example.com", "server_port": 25250,
				"transport": "TCP", "username": "oboard-u7", "password": "mieru-pass",
				"multiplexing": "MULTIPLEXING_DEFAULT",
			}}
			output, err := renderSubscriptionTarget([]SubscriptionNode{node}, format)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(output), &document); err != nil {
				t.Fatal(err)
			}
			if len(document.Proxies) != 1 {
				t.Fatalf("proxy count = %d, want 1:\n%s", len(document.Proxies), output)
			}
			if _, exists := document.Proxies[0]["multiplexing"]; exists {
				t.Fatalf("%s emitted unsupported default multiplexing value: %#v", format, document.Proxies[0])
			}
		})
	}
}

func TestEgernHTTPTransportAndURIFragmentArePreserved(t *testing.T) {
	node := SubscriptionNode{Name: "Edge+A B", Raw: map[string]any{
		"type": "vless", "server": "example.com", "server_port": 443,
		"uuid":      "11111111-1111-4111-8111-111111111111",
		"transport": map[string]any{"type": "http", "path": "/edge", "headers": map[string]any{"Host": "cdn.example.com"}},
		"tls":       map[string]any{"enabled": true, "server_name": "edge.example.com", "insecure": true},
	}}
	output, err := renderSubscriptionTarget([]SubscriptionNode{node}, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Proxies []struct {
			VLESS struct {
				Transport map[string]map[string]any `yaml:"transport"`
			} `yaml:"vless"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(output), &parsed); err != nil {
		t.Fatal(err)
	}
	httpTransport := parsed.Proxies[0].VLESS.Transport["http"]
	if httpTransport["path"] != "/edge" || httpTransport["sni"] != "edge.example.com" {
		t.Fatalf("Egern HTTP transport = %#v", httpTransport)
	}
	uri, err := renderSubscriptionTarget([]SubscriptionNode{node}, model.SubscriptionFormatV2RayURI)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uri, "allowInsecure=1") || !strings.HasSuffix(strings.TrimSpace(uri), "#Edge%2BA%20B") {
		t.Fatalf("VLESS URI escaping/TLS options = %s", uri)
	}
}

func TestMieruURIProfileUsesPercentEncodedSpaces(t *testing.T) {
	node := SubscriptionNode{Name: "🇯🇵 沪日 | Mieru+", Raw: map[string]any{
		"type": "mieru", "server": "mieru.example.com", "server_port": 25250,
		"transport": "TCP", "username": "oboard-u7", "password": "mieru-pass",
	}}

	output, err := renderSubscriptionTarget([]SubscriptionNode{node}, model.SubscriptionFormatShadowrocket)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "profile=%F0%9F%87%AF%F0%9F%87%B5+") {
		t.Fatalf("Mieru profile contains a form-encoded space: %s", output)
	}
	if !strings.Contains(output, "profile=%F0%9F%87%AF%F0%9F%87%B5%20%E6%B2%AA%E6%97%A5%20%7C%20Mieru%2B") {
		t.Fatalf("Mieru profile is not URI encoded: %s", output)
	}
}

func TestShadowrocketMieruURIEnablesUserHint(t *testing.T) {
	node := SubscriptionNode{Name: "Mieru", Raw: map[string]any{
		"type": "mieru", "server": "mieru.example.com", "server_port": 25250,
		"transport": "TCP", "username": "oboard-u7", "password": "mieru-pass",
	}}

	output, err := renderSubscriptionTarget([]SubscriptionNode{node}, model.SubscriptionFormatShadowrocket)
	if err != nil {
		t.Fatal(err)
	}
	shareURL, err := url.Parse(strings.TrimSpace(output))
	if err != nil {
		t.Fatal(err)
	}
	if got := shareURL.Query().Get("user-hint-is-mandatory"); got != "true" {
		t.Fatalf("Shadowrocket Mieru user hint = %q, want true: %s", got, output)
	}

	if shareURL, err := url.Parse(strings.TrimSpace(output)); err != nil {
		t.Fatal(err)
	} else if got := shareURL.Query().Get("user-hint-is-mandatory"); got != "true" {
		t.Fatalf("Shadowrocket Mieru user hint = %q, want true: %s", got, output)
	}
}

func TestShadowrocketSnellURI(t *testing.T) {
	tests := []struct {
		name       string
		raw        map[string]any
		wantBody   string
		wantQuery  map[string]string
		wantAbsent []string
	}{
		{
			name: "Snell v4",
			raw: map[string]any{
				"type": "snell", "server": "snell.example.com", "server_port": 8443,
				"version": 4, "psk": "v4-test-psk", "userkey": "v4-user-key", "reuse": true,
				"obfs_mode": "http", "obfs_host": "bing.com", "tcp_fast_open": true,
			},
			wantBody:  "chacha20-ietf-poly1305:v4-test-psk@snell.example.com:8443",
			wantQuery: map[string]string{"version": "4", "reuse": "1", "udp": "1", "obfs": "http", "obfsParam": "bing.com", "tfo": "1"},
		},
		{
			name: "Snell v6",
			raw: map[string]any{
				"type": "snell", "server": "2001:db8::6", "server_port": 7177,
				"version": 6, "psk": "v6-test-secret", "userkey": "v6-user-key", "mode": "unshaped",
			},
			wantBody:   "chacha20-ietf-poly1305:v6-test-secret@[2001:db8::6]:7177",
			wantQuery:  map[string]string{"version": "6", "udp": "1", "mode": "unshaped"},
			wantAbsent: []string{"reuse", "obfs", "obfsParam", "tfo"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output, err := renderSubscriptionTarget([]SubscriptionNode{{Name: test.name, Raw: test.raw}}, model.SubscriptionFormatShadowrocket)
			if err != nil {
				t.Fatal(err)
			}
			line := strings.TrimSpace(output)
			parsed, err := url.Parse(line)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Scheme != "snell" || parsed.Fragment != test.name {
				t.Fatalf("unexpected Snell URI envelope: %s", line)
			}
			encoded := strings.SplitN(strings.TrimPrefix(line, "snell://"), "?", 2)[0]
			decoded, err := base64.RawStdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			if string(decoded) != test.wantBody {
				t.Fatalf("decoded Snell URI body = %q, want %q", decoded, test.wantBody)
			}
			for key, want := range test.wantQuery {
				if got := parsed.Query().Get(key); got != want {
					t.Fatalf("Snell URI query %s = %q, want %q: %s", key, got, want, line)
				}
			}
			for _, key := range test.wantAbsent {
				if _, exists := parsed.Query()[key]; exists {
					t.Fatalf("Snell URI unexpectedly contains %s: %s", key, line)
				}
			}
		})
	}
}

func TestV2RaySubscriptionEncodesURIListWithoutMieru(t *testing.T) {
	output, err := renderSubscriptionTarget(subscriptionFormatFixtureNodes(), model.SubscriptionFormatV2Ray)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(output)
	if err != nil {
		t.Fatal(err)
	}
	text := string(decoded)
	if strings.Contains(text, "mieru") || !strings.Contains(text, "vless://") || strings.HasSuffix(text, "\n") {
		t.Fatalf("unexpected V2Ray payload: %q", text)
	}
}

func TestSubscriptionTargetEmptyOutputsAreValid(t *testing.T) {
	mieruOnly := subscriptionFormatFixtureNodes()[5:6]
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatStash,
		model.SubscriptionFormatEgern,
		model.SubscriptionFormatSurge,
		model.SubscriptionFormatV2Ray,
		model.SubscriptionFormatV2RayURI,
	} {
		output, err := renderSubscriptionTarget(mieruOnly, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		switch format {
		case model.SubscriptionFormatStash, model.SubscriptionFormatEgern:
			var parsed map[string]any
			if err := yaml.Unmarshal([]byte(output), &parsed); err != nil {
				t.Fatalf("%s invalid YAML: %v\n%s", format, err, output)
			}
		case model.SubscriptionFormatSurge:
			if err := validateRenderedSubscription(format, output); err != nil {
				t.Fatalf("%s invalid document: %v\n%s", format, err, output)
			}
			if strings.Contains(output, "mieru") {
				t.Fatalf("Surge leaked Mieru:\n%s", output)
			}
		default:
			if output != "" {
				t.Fatalf("%s empty output = %q", format, output)
			}
		}
	}
}

func TestSubscriptionContentTypesMatchNativeTargets(t *testing.T) {
	for _, format := range []model.SubscriptionFormat{
		model.SubscriptionFormatMihomo,
		model.SubscriptionFormatStash,
		model.SubscriptionFormatEgern,
	} {
		if got := SubscriptionContentType(format); got != "text/yaml; charset=utf-8" {
			t.Fatalf("%s content type = %q", format, got)
		}
	}
	if got := SubscriptionContentType(model.SubscriptionFormatShadowrocket); got != "text/plain; charset=utf-8" {
		t.Fatalf("shadowrocket content type = %q", got)
	}
}

func TestMihomoSnellV6SubscriptionEncoding(t *testing.T) {
	nodes := []SubscriptionNode{
		{
			Name: "Snell v6 Default", Group: "Snell", Raw: map[string]any{
				"type": "snell", "server": "snell6-default.example.com", "server_port": 7177,
				"version": 6, "psk": "snell-v6-default-psk", "mode": "default", "reuse": true, "tcp_fast_open": true,
			},
		},
		{
			Name: "Snell v6 Unshaped TCP", Group: "Snell", UDPDisabled: true, Raw: map[string]any{
				"type": "snell", "server": "snell6-unshaped.example.com", "server_port": 7178,
				"version": 6, "psk": "snell-v6-unshaped-psk", "mode": "unshaped",
			},
		},
	}
	output, err := renderSubscriptionTarget(nodes, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("invalid Mihomo YAML: %v\n%s", err, output)
	}
	if len(doc.Proxies) != 2 {
		t.Fatalf("expected 2 Snell v6 proxies in Mihomo output, got %d:\n%s", len(doc.Proxies), output)
	}
	first := doc.Proxies[0]
	if first["name"] != "Snell v6 Default" || first["type"] != "snell" || first["version"] != 6 || first["psk"] != "snell-v6-default-psk" || first["udp"] != true || first["reuse"] != true || first["tfo"] != true {
		t.Fatalf("unexpected default Snell v6 proxy: %#v", first)
	}
	if _, hasMode := first["mode"]; hasMode {
		t.Fatalf("default mode should be omitted: %#v", first)
	}
	if _, hasObfs := first["obfs-opts"]; hasObfs {
		t.Fatalf("v6 must not emit obfs-opts: %#v", first)
	}
	if _, hasUserKey := first["userkey"]; hasUserKey {
		t.Fatalf("standard node must not emit userkey: %#v", first)
	}
	second := doc.Proxies[1]
	if second["name"] != "Snell v6 Unshaped TCP" || second["type"] != "snell" || second["version"] != 6 || second["psk"] != "snell-v6-unshaped-psk" || second["mode"] != "unshaped" || second["udp"] != false {
		t.Fatalf("unexpected unshaped Snell v6 proxy: %#v", second)
	}
	if _, hasReuse := second["reuse"]; hasReuse {
		t.Fatalf("reuse=false should be omitted: %#v", second)
	}
	if _, hasTFO := second["tfo"]; hasTFO {
		t.Fatalf("tfo=false should be omitted: %#v", second)
	}
}

func TestEgernSnellV6SubscriptionEncoding(t *testing.T) {
	nodes := []SubscriptionNode{
		{
			Name: "Snell v6 Default", Group: "Snell", Raw: map[string]any{
				"type": "snell", "server": "snell6-default.example.com", "server_port": 7177,
				"version": 6, "psk": "snell-v6-default-psk", "mode": "default", "reuse": true, "tcp_fast_open": true,
			},
		},
		{
			Name: "Snell v6 Unshaped TCP", Group: "Snell", UDPDisabled: true, Raw: map[string]any{
				"type": "snell", "server": "snell6-unshaped.example.com", "server_port": 7178,
				"version": 6, "psk": "snell-v6-unshaped-psk", "mode": "unshaped",
			},
		},
	}
	output, err := renderSubscriptionTarget(nodes, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies []map[string]map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(output), &doc); err != nil {
		t.Fatalf("invalid Egern YAML: %v\n%s", err, output)
	}
	if len(doc.Proxies) != 2 {
		t.Fatalf("expected 2 Snell v6 proxies in Egern output, got %d:\n%s", len(doc.Proxies), output)
	}
	first := doc.Proxies[0]["snell"]
	if first["name"] != "Snell v6 Default" || first["version"] != 6 || first["psk"] != "snell-v6-default-psk" || first["udp_relay"] != true || first["reuse"] != true || first["tfo"] != true {
		t.Fatalf("unexpected default Snell v6 proxy: %#v", first)
	}
	if _, hasMode := first["mode"]; hasMode {
		t.Fatalf("default mode should be omitted: %#v", first)
	}
	if _, hasObfs := first["obfs"]; hasObfs {
		t.Fatalf("v6 must not emit obfs: %#v", first)
	}
	if _, hasObfsHost := first["obfs_host"]; hasObfsHost {
		t.Fatalf("v6 must not emit obfs_host: %#v", first)
	}
	if _, hasUserKey := first["userkey"]; hasUserKey {
		t.Fatalf("standard node must not emit userkey: %#v", first)
	}
	second := doc.Proxies[1]["snell"]
	if second["name"] != "Snell v6 Unshaped TCP" || second["version"] != 6 || second["psk"] != "snell-v6-unshaped-psk" || second["mode"] != "unshaped" || second["udp_relay"] != false {
		t.Fatalf("unexpected unshaped Snell v6 proxy: %#v", second)
	}
	if _, hasReuse := second["reuse"]; hasReuse {
		t.Fatalf("reuse=false should be omitted: %#v", second)
	}
	if _, hasTFO := second["tfo"]; hasTFO {
		t.Fatalf("tfo=false should be omitted: %#v", second)
	}
}

func countRenderedSubscriptionProxies(t *testing.T, format model.SubscriptionFormat, output string) int {
	t.Helper()
	switch format {
	case model.SubscriptionFormatSingBox:
		var parsed SingBoxConfig
		if err := json.Unmarshal([]byte(output), &parsed); err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, outbound := range parsed.Outbounds {
			if outbound["type"] == "direct" || outbound["type"] == "selector" {
				continue
			}
			count++
		}
		return count
	case model.SubscriptionFormatShadowrocket, model.SubscriptionFormatV2RayURI:
		if strings.TrimSpace(output) == "" {
			return 0
		}
		return len(strings.Split(strings.TrimSpace(output), "\n"))
	case model.SubscriptionFormatQX:
		return countINISectionLines(output, "[server_local]")
	case model.SubscriptionFormatSurge, model.SubscriptionFormatSurgeMac, model.SubscriptionFormatSurfboard, model.SubscriptionFormatLoon:
		return countINISectionLines(output, "[Proxy]")
	case model.SubscriptionFormatMihomo, model.SubscriptionFormatStash, model.SubscriptionFormatEgern:
		var parsed struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal([]byte(output), &parsed); err != nil {
			t.Fatal(err)
		}
		return len(parsed.Proxies)
	default:
		t.Fatalf("unhandled format %s", format)
		return 0
	}
}

func countINISectionLines(output, section string) int {
	inSection := false
	count := 0
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inSection = strings.EqualFold(trimmed, section)
			continue
		}
		if inSection && trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			count++
		}
	}
	return count
}

func TestYAMLTLSServerNameKeyFollowsProtocol(t *testing.T) {
	tlsBlock := func() map[string]any {
		return map[string]any{"enabled": true, "server_name": "edge.example.com"}
	}
	nodes := []SubscriptionNode{
		{Name: "HY2", Raw: map[string]any{"type": "hysteria2", "server": "203.0.113.10", "server_port": 443, "password": "hy2-pass", "tls": tlsBlock()}},
		{Name: "AnyTLS", Raw: map[string]any{"type": "anytls", "server": "203.0.113.11", "server_port": 443, "password": "anytls-pass", "tls": tlsBlock()}},
		{Name: "Trojan", Raw: map[string]any{"type": "trojan", "server": "203.0.113.12", "server_port": 443, "password": "trojan-pass", "tls": tlsBlock()}},
		{Name: "VLESS", Raw: map[string]any{"type": "vless", "server": "203.0.113.13", "server_port": 443, "uuid": "8d4c7d64-2a59-4d3e-9b1d-3f0f2a6f7c11", "tls": tlsBlock()}},
	}
	want := map[string]string{"hysteria2": "sni", "anytls": "sni", "trojan": "sni", "vless": "servername"}
	for _, format := range []model.SubscriptionFormat{model.SubscriptionFormatMihomo, model.SubscriptionFormatStash} {
		t.Run(string(format), func(t *testing.T) {
			output, err := renderSubscriptionTarget(nodes, format)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(output), &document); err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, proxy := range document.Proxies {
				typeName := stringFromAny(proxy["type"])
				key, ok := want[typeName]
				if !ok {
					continue
				}
				seen[typeName] = true
				other := "sni"
				if key == "sni" {
					other = "servername"
				}
				if proxy[key] != "edge.example.com" {
					t.Fatalf("%s %s = %#v, want edge.example.com: %#v", typeName, key, proxy[key], proxy)
				}
				if _, wrong := proxy[other]; wrong {
					t.Fatalf("%s unexpectedly carries %s: %#v", typeName, other, proxy)
				}
			}
			for typeName := range want {
				if !seen[typeName] {
					t.Fatalf("%s missing from %s output:\n%s", typeName, format, output)
				}
			}
		})
	}
}

func TestSubscriptionAuditFixesQXSingBoxLoonSurgeMihomoURIEgernAndSSUDPBlock(t *testing.T) {
	// 1. Quantumult X: valid syntax, empty output routes to lowercase direct, rejects Surge sections.
	qxEmpty, err := renderSubscriptionTarget(nil, model.SubscriptionFormatQX)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(qxEmpty, "[server_local]") || !strings.Contains(qxEmpty, "[policy]") || !strings.Contains(qxEmpty, "final, direct") {
		t.Fatalf("empty QX output invalid:\n%s", qxEmpty)
	}
	if err := validateRenderedSubscription(model.SubscriptionFormatQX, qxEmpty); err != nil {
		t.Fatalf("empty QX failed validation: %v", err)
	}
	if err := validateRenderedSubscription(model.SubscriptionFormatQX, "[General]\n[Proxy]\n[Proxy Group]\n[Rule]\n"); err == nil {
		t.Fatal("QX validator must reject Surge section headers")
	}

	// 2. sing-box: selector tag collision with node name is disambiguated; custom template without OBOARD_PRIMARY_GROUP still works.
	collisionNode := SubscriptionNode{Name: "HK", Group: "HK", Raw: map[string]any{
		"type": "vless", "server": "hk.example.com", "server_port": 443,
		"uuid": "11111111-1111-4111-8111-111111111111", "tls": map[string]any{"enabled": true, "server_name": "hk.example.com"},
	}}
	sbOut, err := renderSubscriptionTarget([]SubscriptionNode{collisionNode}, model.SubscriptionFormatSingBox)
	if err != nil {
		t.Fatal(err)
	}
	var sbCfg SingBoxConfig
	if err := json.Unmarshal([]byte(sbOut), &sbCfg); err != nil {
		t.Fatal(err)
	}
	if sbCfg.Outbounds[0]["type"] != "selector" || sbCfg.Outbounds[0]["tag"] == "HK" || sbCfg.Route["final"] != sbCfg.Outbounds[0]["tag"] {
		t.Fatalf("expected collision-safe selector tag and matching route.final: %#v / %#v", sbCfg.Outbounds, sbCfg.Route)
	}
	legacySingBoxTemplate := "{\n  \"outbounds\": {{ OBOARD_OUTBOUNDS_JSON }},\n  \"route\": {\"rules\": {{ OBOARD_ROUTE_RULES_JSON }}, \"final\": \"direct\"}\n}"
	if err := ValidateSubscriptionTemplateWithPreview(model.SubscriptionFormatSingBox, legacySingBoxTemplate); err != nil {
		t.Fatalf("custom sing-box template without OBOARD_PRIMARY_GROUP should remain valid: %v", err)
	}

	// 3. Loon VLESS Reality emits tls-name alongside public-key/short-id.
	realityNode := SubscriptionNode{Name: "Reality", Group: "g", Raw: map[string]any{
		"type": "vless", "server": "203.0.113.5", "server_port": 443,
		"uuid": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision",
		"tls": map[string]any{
			"enabled": true, "server_name": "cdn.example.com",
			"reality": map[string]any{"public_key": "pub-key", "short_id": "1234"},
		},
	}}
	loonOut, err := renderSubscriptionTarget([]SubscriptionNode{realityNode}, model.SubscriptionFormatLoon)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(loonOut, `public-key="pub-key"`) || !strings.Contains(loonOut, `tls-name="cdn.example.com"`) {
		t.Fatalf("Loon VLESS Reality missing tls-name:\n%s", loonOut)
	}

	// 4. Surge / Surfboard Snell emits reuse=true when enabled.
	snellReuse := SubscriptionNode{Name: "Snell Reuse", Group: "g", Raw: map[string]any{
		"type": "snell", "server": "snell.example.com", "server_port": 6160,
		"version": 4, "psk": "snell-psk-123456", "reuse": true,
	}}
	for _, format := range []model.SubscriptionFormat{model.SubscriptionFormatSurge, model.SubscriptionFormatSurfboard} {
		out, err := renderSubscriptionTarget([]SubscriptionNode{snellReuse}, format)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "reuse=true") {
			t.Fatalf("%s Snell missing reuse=true:\n%s", format, out)
		}
	}

	// 5. Mihomo httpupgrade & xhttp + HY2 Mbps strings + VLESS URI encryption & transports.
	httpUpgradeNode := SubscriptionNode{Name: "VLESS HU", Group: "g", Raw: map[string]any{
		"type": "vless", "server": "hu.example.com", "server_port": 443,
		"uuid": "11111111-1111-4111-8111-111111111111", "encryption": "mlkem768x25519plus.native.0rtt.key",
		"transport": map[string]any{"type": "httpupgrade", "path": "/up", "host": "cdn.example.com"},
		"tls":       map[string]any{"enabled": true, "server_name": "hu.example.com", "alpn": []string{"h2", "http/1.1"}},
	}}
	xhttpNode := SubscriptionNode{Name: "VLESS XHTTP", Group: "g", Raw: map[string]any{
		"type": "vless", "server": "xh.example.com", "server_port": 443,
		"uuid": "11111111-1111-4111-8111-111111111111",
		"transport": map[string]any{"type": "xhttp", "path": "/xh", "host": "xh-cdn.example.com", "mode": "packet-up"},
		"tls":       map[string]any{"enabled": true, "server_name": "xh.example.com"},
	}}
	hy2Node := subscriptionFormatFixtureNodes()[1]
	mihomoOut, err := renderSubscriptionTarget([]SubscriptionNode{httpUpgradeNode, xhttpNode, hy2Node}, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mihomoOut, "v2ray-http-upgrade: true") || !strings.Contains(mihomoOut, "xhttp-opts:") || !strings.Contains(mihomoOut, "mode: packet-up") || !strings.Contains(mihomoOut, "up: 100 Mbps") || !strings.Contains(mihomoOut, "down: 200 Mbps") {
		t.Fatalf("Mihomo transport/HY2 output unexpected:\n%s", mihomoOut)
	}
	uriOut, err := renderSubscriptionTarget([]SubscriptionNode{httpUpgradeNode, xhttpNode}, model.SubscriptionFormatV2RayURI)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uriOut, "encryption=mlkem768x25519plus.native.0rtt.key") || !strings.Contains(uriOut, "path=%2Fup") || !strings.Contains(uriOut, "host=cdn.example.com") || !strings.Contains(uriOut, "mode=packet-up") {
		t.Fatalf("VLESS URI missing encryption or httpupgrade/xhttp params:\n%s", uriOut)
	}

	// 6. Egern preserves ALPN on VLESS/HY2/AnyTLS.
	anytlsALPN := SubscriptionNode{Name: "AnyTLS ALPN", Group: "g", Raw: map[string]any{
		"type": "anytls", "server": "anytls.example.com", "server_port": 443, "password": "pw",
		"tls": map[string]any{"enabled": true, "server_name": "anytls.example.com", "alpn": []string{"h2"}},
	}}
	egernOut, err := renderSubscriptionTarget([]SubscriptionNode{hy2Node, anytlsALPN}, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(egernOut, "alpn:") || !strings.Contains(egernOut, "- h3") || !strings.Contains(egernOut, "- h2") {
		t.Fatalf("Egern output dropped ALPN:\n%s", egernOut)
	}

	// 7. Standalone SS inbound on udp_inbound_mode=block advertises UDP disabled.
	user := model.User{ID: 5, Username: "ss-user", Status: "active", ProxyPassword: "user-pass"}
	server := model.Server{ID: 1, Name: "edge", PublicIPv4: "203.0.113.50", UDPInboundMode: model.UDPInboundBlock}
	inbound := model.Inbound{ID: 41, ServerID: server.ID, Name: "ss-block", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 8388, ConfigJSON: `{"method":"aes-128-gcm"}`, Enabled: true}
	ssSub, err := generateFixtureSubscription(user, []model.Server{server}, []model.Inbound{inbound}, SubscriptionOptions{
		Format:         model.SubscriptionFormatMihomo,
		EffectiveNodes: map[string]bool{NodeKeyOf(model.AssignableNodeInbound, inbound.ID): true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ssSub, "udp: false") {
		t.Fatalf("standalone SS under udp_inbound_mode=block must advertise udp: false:\n%s", ssSub)
	}
}
