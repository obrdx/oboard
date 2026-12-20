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

func specialProtocolContractNodes() []SubscriptionNode {
	return []SubscriptionNode{
		sshSubscriptionFixtureNode(),
		{
			Name: "Snell v4", Group: "备用", Raw: map[string]any{
				"type": "snell", "server": "snell.example.com", "server_port": 6160,
				"version": 4, "psk": "snell-v4-psk", "obfs_mode": "http", "obfs_host": "bing.com",
				"reuse": true, "tcp_fast_open": true,
			},
		},
		{
			Name: "Snell v6", Group: "备用", Raw: map[string]any{
				"type": "snell", "server": "snell6.example.com", "server_port": 7177,
				"version": 6, "psk": "snell-v6-psk", "mode": "unshaped", "reuse": true,
				"tcp_fast_open": true,
			},
		},
		{
			Name: "Mieru Multiport", Group: "Mieru", Raw: map[string]any{
				"type": "mieru", "server": "mieru.example.com", "server_port": 25250,
				"server_ports": []string{"25251-25252"}, "transport": "TCP",
				"username": "oboard-u7", "password": "mieru-pass",
				"multiplexing": "MULTIPLEXING_HIGH", "traffic_pattern": "AA==",
				"tcp_fast_open": true,
			},
		},
	}
}

func TestProtocolFragmentGoldenSSHSnellMieru(t *testing.T) {
	ssh, err := normalizeSubscriptionNode(sshSubscriptionFixtureNode())
	if err != nil {
		t.Fatal(err)
	}
	snellV4, err := normalizeSubscriptionNode(specialProtocolContractNodes()[1])
	if err != nil {
		t.Fatal(err)
	}
	snellV6, err := normalizeSubscriptionNode(specialProtocolContractNodes()[2])
	if err != nil {
		t.Fatal(err)
	}
	mieru, err := normalizeSubscriptionNode(specialProtocolContractNodes()[3])
	if err != nil {
		t.Fatal(err)
	}

	mihomoSSH, err := encodeProtocolFragment(ssh, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	var sshMap map[string]any
	if err := yaml.Unmarshal([]byte(mihomoSSH), &sshMap); err != nil {
		t.Fatal(err)
	}
	if sshMap["type"] != "ssh" || sshMap["username"] != "oboard-7" || sshMap["password"] != sshSubscriptionPassword {
		t.Fatalf("mihomo SSH fragment = %#v", sshMap)
	}
	if _, ok := sshMap["host-key"]; !ok {
		t.Fatalf("mihomo SSH lost host-key: %#v", sshMap)
	}

	stashSSH, err := encodeProtocolFragment(ssh, model.SubscriptionFormatStash)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stashSSH, "user:") || !strings.Contains(stashSSH, "host-key:") {
		t.Fatalf("stash SSH fragment = %s", stashSSH)
	}

	egernSSH, err := encodeProtocolFragment(ssh, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(egernSSH, "username:") || !strings.Contains(egernSSH, "host_keys:") {
		t.Fatalf("egern SSH fragment = %s", egernSSH)
	}

	surgeSSH, err := encodeProtocolFragment(ssh, model.SubscriptionFormatSurge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(surgeSSH, "username=") || !strings.Contains(surgeSSH, "server-fingerprint=") {
		t.Fatalf("surge SSH fragment = %s", surgeSSH)
	}

	singboxSSH, err := encodeProtocolFragment(ssh, model.SubscriptionFormatSingBox)
	if err != nil {
		t.Fatal(err)
	}
	var native map[string]any
	if err := json.Unmarshal([]byte(singboxSSH), &native); err != nil {
		t.Fatal(err)
	}
	if native["type"] != "ssh" || native["user"] != "oboard-7" || native["password"] != sshSubscriptionPassword {
		t.Fatalf("sing-box SSH fragment = %#v", native)
	}

	uriSSH, err := encodeProtocolFragment(ssh, model.SubscriptionFormatShadowrocket)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uriSSH, "ssh://oboard-7:") || !strings.Contains(uriSSH, "@ssh.example.com:2222") {
		t.Fatalf("shadowrocket SSH fragment = %s", uriSSH)
	}

	mihomoSnell, err := encodeProtocolFragment(snellV4, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mihomoSnell, "type: snell") || !strings.Contains(mihomoSnell, "version: 4") || !strings.Contains(mihomoSnell, "psk: snell-v4-psk") || !strings.Contains(mihomoSnell, "obfs-opts:") || strings.Contains(mihomoSnell, "mode: unshaped") || strings.Contains(mihomoSnell, "userkey:") {
		t.Fatalf("mihomo Snell v4 fragment = %s", mihomoSnell)
	}

	mihomoSnellV6, err := encodeProtocolFragment(snellV6, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	var mihomoV6Map map[string]any
	if err := yaml.Unmarshal([]byte(mihomoSnellV6), &mihomoV6Map); err != nil {
		t.Fatal(err)
	}
	if mihomoV6Map["type"] != "snell" || mihomoV6Map["version"] != 6 || mihomoV6Map["psk"] != "snell-v6-psk" || mihomoV6Map["mode"] != "unshaped" || mihomoV6Map["reuse"] != true || mihomoV6Map["udp"] != true || mihomoV6Map["tfo"] != true {
		t.Fatalf("mihomo Snell v6 fragment = %#v\n%s", mihomoV6Map, mihomoSnellV6)
	}
	if _, hasObfs := mihomoV6Map["obfs-opts"]; hasObfs {
		t.Fatalf("mihomo Snell v6 unexpectedly emitted obfs-opts: %#v", mihomoV6Map)
	}
	if _, hasUserKey := mihomoV6Map["userkey"]; hasUserKey {
		t.Fatalf("mihomo Snell v6 unexpectedly emitted userkey: %#v", mihomoV6Map)
	}

	snellV6Default, err := normalizeSubscriptionNode(SubscriptionNode{
		Name: "Snell v6 default", Group: "备用", Raw: map[string]any{
			"type": "snell", "server": "snell6.example.com", "server_port": 7177,
			"version": 6, "psk": "snell-v6-psk", "mode": "default",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mihomoSnellV6Default, err := encodeProtocolFragment(snellV6Default, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mihomoSnellV6Default, "mode:") {
		t.Fatalf("mihomo Snell v6 default mode should omit mode:\n%s", mihomoSnellV6Default)
	}

	egernSnellV4, err := encodeProtocolFragment(snellV4, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(egernSnellV4, "snell:") || !strings.Contains(egernSnellV4, "version: 4") || !strings.Contains(egernSnellV4, "psk: snell-v4-psk") || !strings.Contains(egernSnellV4, "obfs: http") || !strings.Contains(egernSnellV4, "obfs_host: bing.com") || strings.Contains(egernSnellV4, "mode:") || strings.Contains(egernSnellV4, "userkey:") {
		t.Fatalf("egern Snell v4 fragment = %s", egernSnellV4)
	}

	egernSnellV6, err := encodeProtocolFragment(snellV6, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	var egernV6Wrapper map[string]map[string]any
	if err := yaml.Unmarshal([]byte(egernSnellV6), &egernV6Wrapper); err != nil {
		t.Fatal(err)
	}
	egernV6Map := egernV6Wrapper["snell"]
	if egernV6Map["version"] != 6 || egernV6Map["psk"] != "snell-v6-psk" || egernV6Map["mode"] != "unshaped" || egernV6Map["reuse"] != true || egernV6Map["udp_relay"] != true || egernV6Map["tfo"] != true {
		t.Fatalf("egern Snell v6 fragment = %#v\n%s", egernV6Map, egernSnellV6)
	}
	if _, hasObfs := egernV6Map["obfs"]; hasObfs {
		t.Fatalf("egern Snell v6 unexpectedly emitted obfs: %#v", egernV6Map)
	}
	if _, hasObfsHost := egernV6Map["obfs_host"]; hasObfsHost {
		t.Fatalf("egern Snell v6 unexpectedly emitted obfs_host: %#v", egernV6Map)
	}
	if _, hasUserKey := egernV6Map["userkey"]; hasUserKey {
		t.Fatalf("egern Snell v6 unexpectedly emitted userkey: %#v", egernV6Map)
	}

	egernSnellV6Default, err := encodeProtocolFragment(snellV6Default, model.SubscriptionFormatEgern)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(egernSnellV6Default, "mode:") {
		t.Fatalf("egern Snell v6 default mode should omit mode:\n%s", egernSnellV6Default)
	}

	surgeV4, err := encodeProtocolFragment(snellV4, model.SubscriptionFormatSurge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(surgeV4, "=snell,") || !strings.Contains(surgeV4, "version=4") || !strings.Contains(surgeV4, "obfs=http") || !strings.Contains(surgeV4, `obfs-host="bing.com"`) {
		t.Fatalf("surge Snell v4 fragment = %s", surgeV4)
	}

	surgeV6, err := encodeProtocolFragment(snellV6, model.SubscriptionFormatSurge)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(surgeV6, "version=6") || !strings.Contains(surgeV6, "mode=unshaped") || strings.Contains(surgeV6, "obfs=") {
		t.Fatalf("surge Snell v6 fragment = %s", surgeV6)
	}

	rocket, err := encodeProtocolFragment(snellV4, model.SubscriptionFormatShadowrocket)
	if err != nil {
		t.Fatal(err)
	}
	encoded := strings.SplitN(strings.TrimPrefix(rocket, "snell://"), "?", 2)[0]
	decoded, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.StdEncoding.DecodeString(encoded)
	}
	if err != nil {
		t.Fatalf("shadowrocket Snell payload: %v %s", err, rocket)
	}
	if string(decoded) != "chacha20-ietf-poly1305:snell-v4-psk@snell.example.com:6160" {
		t.Fatalf("shadowrocket Snell payload = %q from %s", decoded, rocket)
	}
	parsed, err := url.Parse(rocket)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("version") != "4" || query.Get("obfs") == "" || query.Get("obfsParam") == "" {
		t.Fatalf("shadowrocket Snell query = %v", query)
	}

	mihomoMieru, err := encodeProtocolFragment(mieru, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mihomoMieru, "type: mieru") || !strings.Contains(mihomoMieru, "port-range:") || !strings.Contains(mihomoMieru, "multiplexing:") {
		t.Fatalf("mihomo Mieru fragment = %s", mihomoMieru)
	}

	rocketMieru, err := encodeProtocolFragment(mieru, model.SubscriptionFormatShadowrocket)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rocketMieru, "mierus://") || !strings.Contains(rocketMieru, "user-hint-is-mandatory=true") {
		t.Fatalf("shadowrocket Mieru fragment = %s", rocketMieru)
	}
}

func TestSpecialProtocolCapabilityMatrixIsFrozen(t *testing.T) {
	nodes := specialProtocolContractNodes()
	tests := []struct {
		format model.SubscriptionFormat
		want   []string
		deny   []string
	}{
		{format: model.SubscriptionFormatMihomo, want: []string{"SSH Managed", "Snell v4", "Snell v6", "Mieru Multiport"}},
		{format: model.SubscriptionFormatSurge, want: []string{"SSH Managed", "Snell v4", "Snell v6"}, deny: []string{"Mieru Multiport"}},
		{format: model.SubscriptionFormatEgern, want: []string{"SSH Managed", "Snell v4", "Snell v6"}, deny: []string{"Mieru Multiport"}},
		{format: model.SubscriptionFormatShadowrocket, want: []string{"SSH Managed", "Snell v4", "Snell v6", "Mieru Multiport"}},
		{format: model.SubscriptionFormatSingBox, want: []string{"SSH Managed", "Snell v4", "Snell v6"}, deny: []string{"Mieru Multiport"}},
	}
	for _, test := range tests {
		t.Run(string(test.format), func(t *testing.T) {
			preview, err := PreviewSubscriptionNodes(nodes, test.format)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, node := range preview.Nodes {
				got[node.Name] = true
			}
			for _, name := range test.want {
				if !got[name] {
					t.Fatalf("missing %s in %s: %#v", name, test.format, got)
				}
			}
			for _, name := range test.deny {
				if got[name] {
					t.Fatalf("unexpected %s in %s", name, test.format)
				}
			}
		})
	}
}

func TestSurgeMacAutoKeepsNativeAndMihomoBridge(t *testing.T) {
	preview, err := PreviewSubscriptionNodesWithOptions(specialProtocolContractNodes(), model.SubscriptionFormatSurgeMac, SubscriptionRenderOptions{
		SurgeMac: SurgeMacOptions{Mode: SurgeMacMihomoAuto, Merge: true, LocalPort: 53000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Nodes) != 4 {
		t.Fatalf("surge-mac auto nodes=%d filtered=%d", len(preview.Nodes), preview.FilteredCount)
	}
	if !strings.Contains(preview.Content, "SSH Managed=") || !strings.Contains(preview.Content, "Snell v4=snell,") || !strings.Contains(preview.Content, "Snell v6=snell,") {
		t.Fatalf("native surge-mac lines missing:\n%s", preview.Content)
	}
	if !strings.Contains(preview.Content, "Mieru Multiport=socks5,127.0.0.1,") {
		t.Fatalf("mieru should ride Mihomo bridge:\n%s", preview.Content)
	}
}

func TestMihomoFiltersImportedSnellUserKeyNodes(t *testing.T) {
	imported := []SubscriptionNode{
		{Name: "Imported Snell v4", Group: "Imported", Raw: map[string]any{
			"type": "snell", "server": "snell4.example.com", "server_port": 6160,
			"version": 4, "psk": "imported-v4-psk", "userkey": "imported-v4-userkey",
		}},
		{Name: "Imported Snell v6", Group: "Imported", Raw: map[string]any{
			"type": "snell", "server": "snell6.example.com", "server_port": 7177,
			"version": 6, "psk": "imported-v6-psk", "userkey": "imported-v6-userkey", "mode": "unshaped",
		}},
	}
	mihomoPreview, err := PreviewSubscriptionNodes(imported, model.SubscriptionFormatMihomo)
	if err != nil {
		t.Fatal(err)
	}
	if len(mihomoPreview.Nodes) != 0 || mihomoPreview.FilteredCount != 2 {
		t.Fatalf("expected Mihomo to filter imported userkey nodes: nodes=%d filtered=%#v", len(mihomoPreview.Nodes), mihomoPreview.FilteredNodes)
	}
	for _, f := range mihomoPreview.FilteredNodes {
		if f.Reason != "unsupported_feature" || f.Feature != string(FeatureSnellMultiUserUserKey) {
			t.Fatalf("unexpected filter diagnostic: %#v", f)
		}
	}
	singBoxPreview, err := PreviewSubscriptionNodes(imported, model.SubscriptionFormatSingBox)
	if err != nil {
		t.Fatal(err)
	}
	if len(singBoxPreview.Nodes) != 2 {
		t.Fatalf("expected sing-box to keep imported userkey nodes, got %d", len(singBoxPreview.Nodes))
	}
}

func TestBuiltinTemplatesAreCompleteDocuments(t *testing.T) {
	for _, format := range ConcreteSubscriptionFormats() {
		t.Run(string(format), func(t *testing.T) {
			template, err := BuiltinSubscriptionTemplate(format)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateSubscriptionTemplate(format, template); err != nil {
				t.Fatal(err)
			}
			if err := ValidateSubscriptionTemplateWithPreview(format, template); err != nil {
				t.Fatal(err)
			}
		})
	}
}
