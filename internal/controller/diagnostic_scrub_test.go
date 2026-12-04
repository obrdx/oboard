package controller

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScrubSensitiveValueRedactsOProtoCredentialAndPreservesAllowPrivate(t *testing.T) {
	payload := map[string]any{
		"sing_box_config": map[string]any{
			"inbounds": []any{
				map[string]any{
					"type": "oproto",
					"tcp_peers": []any{
						map[string]any{
							"credential":    "AXaUoprotoInboundSecret1234567890",
							"allow_private": true,
							"private_key":   "super-private-key",
						},
					},
				},
			},
			"outbounds": []any{
				map[string]any{
					"type":              "oproto",
					"credential":        "BYbVoprotoOutboundSecret987654321",
					"share_uri":         "oproto://oproto-psk-v1:CZcWuriSecret@1.2.3.4:443/",
					"credential_epoch":  3,
					"credential_status": "active",
				},
			},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	got := scrubSensitiveJSON(string(raw))
	for _, secret := range []string{
		"AXaUoprotoInboundSecret1234567890",
		"BYbVoprotoOutboundSecret987654321",
		"CZcWuriSecret",
		"super-private-key",
	} {
		if strings.Contains(got, secret) {
			t.Fatalf("scrubSensitiveJSON leaked secret %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, `"allow_private":true`) {
		t.Fatalf("scrubSensitiveJSON over-redacted allow_private: %s", got)
	}
	if !strings.Contains(got, `"credential_epoch":3`) || !strings.Contains(got, `"credential_status":"active"`) {
		t.Fatalf("scrubSensitiveJSON over-redacted non-secret credential metadata: %s", got)
	}
}
