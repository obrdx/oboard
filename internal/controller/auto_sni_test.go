package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
)

func TestAutoSNISettingsPreviewAndInboundLifecycle(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	ctx := context.Background()
	verified := time.Now()
	credential := &model.DNSCredential{
		Name:            "cf-primary",
		Provider:        model.DNSProviderCloudflare,
		ZoneName:        "aaa.com",
		ConfigEncrypted: "enc",
		Enabled:         true,
		VerifiedAt:      &verified,
		Zones:           []model.DNSCredentialZone{{ZoneName: "aaa.com", ProviderZoneID: "z1"}},
	}
	if err := db.CreateDNSCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}

	future := time.Now().Add(30 * 24 * time.Hour)
	rootWildcard := &model.Certificate{
		Name:          "root-wild",
		PrimaryDomain: "*.aaa.com",
		Domains:       []string{"*.aaa.com"},
		Wildcard:      true,
		ChallengeType: model.CertificateChallengeDNS,
		Status:        model.CertificateStatusReady,
		Revision:      "rev-root",
		NotAfter:      &future,
	}
	if err := db.CreateCertificate(ctx, rootWildcard); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	token := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)

	// Enabling auto-SNI without a base domain must fail validation.
	request(t, h, http.MethodPost, "/api/v1/ui/settings", token, map[string]any{"auto_sni_enabled": true}, http.StatusBadRequest)
	// Template containing dots must fail validation so single-label wildcards always cover generated hosts.
	request(t, h, http.MethodPost, "/api/v1/ui/settings", token, map[string]any{
		"auto_sni_enabled":     true,
		"auto_sni_base_domain": "aaa.com",
		"auto_sni_template":    "{region}.{server}",
	}, http.StatusBadRequest)

	// Save valid auto-SNI settings with subdomain prefix.
	savedSettings := request(t, h, http.MethodPost, "/api/v1/ui/settings", token, map[string]any{
		"certificate_default_preference": "wildcard",
		"auto_sni_enabled":               true,
		"auto_sni_base_domain":           "AAA.COM.",
		"auto_sni_subdomain_prefix":      ".SpeedTest.",
		"auto_sni_template":              "{region}-{server}",
		"auto_sni_unique_per_inbound":    false,
	}, http.StatusOK)["settings"].(map[string]any)
	if savedSettings["auto_sni_enabled"] != true || savedSettings["auto_sni_base_domain"] != "aaa.com" || savedSettings["auto_sni_subdomain_prefix"] != "speedtest" || savedSettings["auto_sni_template"] != "{region}-{server}" {
		t.Fatalf("unexpected settings: %#v", savedSettings)
	}

	// Create a Chinese-named server in HK.
	server1Res := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name": "香港主力", "region_mode": "manual", "region_code": "HK",
		"public_ipv4": "203.0.113.10", "public_ipv6": "2001:db8::10",
		"listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 10010, "renewal_cycle": "monthly",
	}, http.StatusCreated)["server"].(map[string]any)
	server1ID := int64(server1Res["id"].(float64))

	// Preview detects root wildcard (*.aaa.com) does NOT cover *.speedtest.aaa.com.
	preview := request(t, h, http.MethodPost, "/api/v1/ui/inbounds/auto-sni/preview", token, map[string]any{"server_id": server1ID, "port": 443}, http.StatusOK)
	wantSNI := fmt.Sprintf("hk-s%d.speedtest.aaa.com", server1ID)
	if preview["domain"] != wantSNI {
		t.Fatalf("preview domain = %#v, want %q", preview["domain"], wantSNI)
	}
	if preview["dns_sync_created"] != false {
		t.Fatalf("dns_sync_created = %#v, want false", preview["dns_sync_created"])
	}
	if preview["root_wildcard_not_covering"] != true {
		t.Fatalf("root_wildcard_not_covering = %#v, want true", preview["root_wildcard_not_covering"])
	}
	if preview["issuance_domain"] != "*.speedtest.aaa.com" {
		t.Fatalf("issuance_domain = %#v, want *.speedtest.aaa.com", preview["issuance_domain"])
	}
	if preview["dns_credential"] == nil {
		t.Fatalf("expected matching dns_credential in preview: %#v", preview)
	}

	// Now create a ready *.speedtest.aaa.com wildcard certificate and verify immediate matching.
	subWildcard := &model.Certificate{
		Name:          "speedtest-wild",
		PrimaryDomain: "*.speedtest.aaa.com",
		Domains:       []string{"*.speedtest.aaa.com"},
		Wildcard:      true,
		ChallengeType: model.CertificateChallengeDNS,
		Status:        model.CertificateStatusReady,
		Revision:      "rev-sub",
		NotAfter:      &future,
	}
	if err := db.CreateCertificate(ctx, subWildcard); err != nil {
		t.Fatal(err)
	}
	previewCovered := request(t, h, http.MethodPost, "/api/v1/ui/inbounds/auto-sni/preview", token, map[string]any{"server_id": server1ID, "port": 443}, http.StatusOK)
	if previewCovered["covered_by_certificate"] == nil || previewCovered["root_wildcard_not_covering"] != false {
		t.Fatalf("expected covered_by_certificate, got %#v", previewCovered)
	}

	// Single-stack AnyTLS create with empty certificate_domain auto-fills SNI, never creates DNS sync, binds credential + wildcard cert.
	anytls := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "AnyTLS-1", "kind": "anytls-basic", "port": 8443, "enabled": true,
	}, http.StatusCreated)["inbound"].(map[string]any)
	if anytls["certificate_domain"] != wantSNI {
		t.Fatalf("anytls certificate_domain = %#v, want %q", anytls["certificate_domain"], wantSNI)
	}
	if anytls["dns_sync_enabled"] != false {
		t.Fatalf("anytls dns_sync_enabled = %#v, want false", anytls["dns_sync_enabled"])
	}
	if anytls["dns_credential_id"] == nil || int64(anytls["dns_credential_id"].(float64)) != credential.ID {
		t.Fatalf("anytls dns_credential_id = %#v, want %d", anytls["dns_credential_id"], credential.ID)
	}
	if anytls["certificate_id"] == nil || int64(anytls["certificate_id"].(float64)) != subWildcard.ID {
		t.Fatalf("anytls certificate_id = %#v, want %d", anytls["certificate_id"], subWildcard.ID)
	}

	// Second TLS inbound on the same server shares the same SNI by default.
	hy2 := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "HY2-1", "kind": "hy2-tls", "port": 8444, "enabled": true,
	}, http.StatusCreated)["inbound"].(map[string]any)
	if hy2["certificate_domain"] != wantSNI {
		t.Fatalf("same-server hy2 certificate_domain = %#v, want shared %q", hy2["certificate_domain"], wantSNI)
	}

	// Dual-stack inbound with dns_domain STILL uses decoupled auto-SNI by default (prioritized over dns_domain).
	dual := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "Dual-AnyTLS", "kind": "anytls-basic", "port": 8445,
		"entry_ip_mode": "auto", "dns_sync_enabled": true, "dns_credential_id": credential.ID,
		"dns_domain": "dual.aaa.com", "dns_record_types": "both", "enabled": true,
	}, http.StatusCreated)["inbound"].(map[string]any)
	if dual["dns_domain"] != "dual.aaa.com" {
		t.Fatalf("dual dns_domain = %#v", dual["dns_domain"])
	}
	if dual["certificate_domain"] != wantSNI {
		t.Fatalf("dual certificate_domain = %#v, want decoupled auto-SNI %q", dual["certificate_domain"], wantSNI)
	}

	// DDNS inbound STILL uses decoupled auto-SNI by default (prioritized over DDNS domain).
	storedServer1, err := db.GetServer(ctx, server1ID)
	if err != nil {
		t.Fatal(err)
	}
	ddns := model.ProbeDDNSRecord{
		ServerID: server1ID, Name: "ddns1", DNSCredentialID: &credential.ID, Domain: "ddns1.aaa.com",
		RecordTypes: "a", IntervalSeconds: 300, Enabled: true,
	}
	if err := db.SaveProbeDDNS(ctx, *storedServer1, &ddns); err != nil {
		t.Fatal(err)
	}
	ddnsInbound := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "DDNS-AnyTLS", "kind": "anytls-basic", "port": 8446,
		"ddns_record_id": ddns.ID, "enabled": true,
	}, http.StatusCreated)["inbound"].(map[string]any)
	if ddnsInbound["certificate_domain"] != wantSNI {
		t.Fatalf("ddns inbound certificate_domain = %#v, want decoupled auto-SNI %q", ddnsInbound["certificate_domain"], wantSNI)
	}

	// Explicit certificate_domain overrides auto-SNI.
	explicit := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "Custom-SNI", "kind": "anytls-basic", "port": 8447,
		"certificate_domain": "custom.speedtest.aaa.com", "enabled": true,
	}, http.StatusCreated)["inbound"].(map[string]any)
	if explicit["certificate_domain"] != "custom.speedtest.aaa.com" {
		t.Fatalf("explicit certificate_domain = %#v", explicit["certificate_domain"])
	}

	// Passing both auto_sni=true and certificate_domain is rejected.
	request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "Conflict", "kind": "anytls-basic", "port": 8448,
		"auto_sni": true, "certificate_domain": "custom.speedtest.aaa.com", "enabled": true,
	}, http.StatusBadRequest)

	// VLESS Reality ignores auto-SNI and rejects explicit auto_sni=true.
	reality := request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "Reality-1", "kind": "vless-reality", "port": 443,
		"reality": map[string]any{"handshake_server": "gateway.icloud.com", "handshake_port": 443}, "enabled": true,
	}, http.StatusCreated)["inbound"].(map[string]any)
	if reality["certificate_domain"] != nil && reality["certificate_domain"] != "" {
		t.Fatalf("reality certificate_domain = %#v, want empty", reality["certificate_domain"])
	}
	request(t, h, http.MethodPost, "/api/v1/ui/inbounds", token, map[string]any{
		"server_id": server1ID, "name": "Reality-Bad", "kind": "vless-reality", "port": 444, "auto_sni": true, "enabled": true,
	}, http.StatusBadRequest)

	// PATCH with auto_sni=true regenerates an existing custom-SNI inbound back to auto-SNI.
	explicitID := int64(explicit["id"].(float64))
	patched := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/inbounds/%d", explicitID), token, map[string]any{
		"auto_sni": true,
	}, http.StatusOK)["inbound"].(map[string]any)
	if patched["certificate_domain"] != wantSNI {
		t.Fatalf("patched auto_sni certificate_domain = %#v, want %q", patched["certificate_domain"], wantSNI)
	}
}

func TestAutoSNIMCPSettingsPreviewAndFastPathCreate(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	ctx := context.Background()
	verified := time.Now()
	credential := &model.DNSCredential{
		Name:            "cf-mcp",
		Provider:        model.DNSProviderCloudflare,
		ZoneName:        "aaa.com",
		ConfigEncrypted: "enc",
		Enabled:         true,
		VerifiedAt:      &verified,
		Zones:           []model.DNSCredentialZone{{ZoneName: "aaa.com", ProviderZoneID: "z1"}},
	}
	if err := db.CreateDNSCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(db, "test-secret", "")
	admin := &model.User{Username: "admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111115", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := db.SetBootstrapAdmin(ctx, admin.ID); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{
		Name: "HK-DMIT-01", RegionMode: "manual", RegionCode: "HK",
		PublicIPv4: "203.0.113.20", ListenIP: "0.0.0.0",
		PortRangeStart: 10000, PortRangeEnd: 10010, Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	principal := userAutomationPrincipal(t, db, admin.ID)

	// Update settings via MCP automation changeset.
	settingsInput, _ := json.Marshal(map[string]any{
		"changes": map[string]any{
			"auto_sni_enabled":          true,
			"auto_sni_base_domain":      "aaa.com",
			"auto_sni_subdomain_prefix": "speedtest",
			"auto_sni_template":         "{region}-{server}",
		},
	})
	applyAutomationChangeset(t, srv, principal, "auto-sni-settings", automation.OperationRequest{Capability: "settings.update", Input: settingsInput})

	// Preview via MCP read-only query capability.
	previewInput, _ := json.Marshal(map[string]any{"server_id": server.ID, "port": 8443})
	rawPreview, err := srv.queryManagementCapability(ctx, principal, "inbounds.auto_sni.preview", previewInput)
	if err != nil {
		t.Fatalf("mcp inbounds.auto_sni.preview: %v", err)
	}
	preview := rawPreview.(autoSNIPreviewResponse)
	if preview.Domain != "hk-dmit-01.speedtest.aaa.com" || preview.DNSSyncCreated {
		t.Fatalf("mcp preview = %+v", preview)
	}

	// MCP Fast Path inbound.create succeeds without certificate_domain and fills the generated SNI.
	prepared, err := srv.prepareInboundCreateRecipe(ctx, principal, mcpTaskInput{
		Goal:   "create anytls inbound",
		Params: map[string]any{"target_server": fmt.Sprintf("server:%d", server.ID), "kind": "anytls-basic", "port": 8443},
	})
	if err != nil {
		t.Fatalf("prepareInboundCreateRecipe: %v", err)
	}
	if prepared.Status != "ready" || len(prepared.Operations) != 1 {
		t.Fatalf("prepared = %+v", prepared)
	}
	opInbound := prepared.Operations[0].Input["inbound"].(map[string]any)
	if opInbound["certificate_domain"] != "hk-dmit-01.speedtest.aaa.com" {
		t.Fatalf("prepared certificate_domain = %#v", opInbound["certificate_domain"])
	}
	if opInbound["dns_sync_enabled"] != false {
		t.Fatalf("prepared dns_sync_enabled = %#v, want false", opInbound["dns_sync_enabled"])
	}

	// Execute direct MCP inbounds.create without certificate_domain through Changeset.
	createInput, _ := json.Marshal(map[string]any{
		"inbound": map[string]any{
			"server_id": server.ID, "name": "MCP-AnyTLS", "kind": "anytls-basic", "port": 8443, "enabled": true,
		},
	})
	applyAutomationChangeset(t, srv, principal, "auto-sni-create-inbound", automation.OperationRequest{Capability: "inbounds.create", Input: createInput})

	inbounds, err := db.ListInbounds(ctx)
	if err != nil || len(inbounds) != 1 {
		t.Fatalf("inbounds = %#v err=%v", inbounds, err)
	}
	if inbounds[0].CertificateDomain != "hk-dmit-01.speedtest.aaa.com" || inbounds[0].DNSSyncEnabled {
		t.Fatalf("stored inbound = %+v", inbounds[0])
	}
}
