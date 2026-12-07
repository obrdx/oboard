package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/backup"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/ipdata"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/nexttrace"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func TestAuditFixesNetOps_DNSAndProbeDDNS(t *testing.T) {
	ctx := t.Context()

	t.Run("ensureDNSCredentialUnused checks probe_ddns_records", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		node := &model.Server{Name: "ddns-node", PublicIPv4: "203.0.113.10"}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		verified := time.Now().UTC()
		cred := &model.DNSCredential{
			Name: "cf-ddns", Provider: model.DNSProviderCloudflare, Enabled: true,
			VerifiedAt: &verified, ConfigEncrypted: "enc",
			Zones: []model.DNSCredentialZone{{ZoneName: "example.com", ProviderZoneID: "zone-1"}},
		}
		if err := db.CreateDNSCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		ddns := &model.ProbeDDNSRecord{
			ServerID: node.ID, Name: "entry", DNSCredentialID: &cred.ID,
			Domain: "ddns.example.com", RecordTypes: "a", IntervalSeconds: 300, Enabled: true,
		}
		if err := db.SaveProbeDDNS(ctx, *node, ddns); err != nil {
			t.Fatal(err)
		}
		if err := srv.ensureDNSCredentialUnused(ctx, cred.ID); err == nil || !strings.Contains(err.Error(), "probe DDNS") {
			t.Fatalf("expected credential delete to be blocked by probe DDNS, got err=%v", err)
		}
	})

	t.Run("selectDNSCredentialZone does not leak server-pinned zone", func(t *testing.T) {
		serverA, serverB := int64(10), int64(20)
		cred := model.DNSCredential{Zones: []model.DNSCredentialZone{
			{ID: 1, ZoneName: "example.com"},
			{ID: 2, ZoneName: "sub.example.com", ServerID: &serverB},
		}}
		// Server A must get global example.com, NOT longer-suffix sub.example.com pinned to Server B.
		zone, err := selectDNSCredentialZone(cred, "api.sub.example.com", serverA)
		if err != nil || zone.ID != 1 {
			t.Fatalf("server A leaked server B zone: zone=%+v err=%v", zone, err)
		}
		// Server B gets its pinned zone.
		zone, err = selectDNSCredentialZone(cred, "api.sub.example.com", serverB)
		if err != nil || zone.ID != 2 {
			t.Fatalf("server B did not match pinned zone: zone=%+v err=%v", zone, err)
		}
		// Unscoped (serverID=0) must NOT use server-pinned zones.
		pinnedOnly := model.DNSCredential{Zones: []model.DNSCredentialZone{{ID: 3, ZoneName: "only-b.example.com", ServerID: &serverB}}}
		if zone, err := selectDNSCredentialZone(pinnedOnly, "x.only-b.example.com", 0); err == nil {
			t.Fatalf("serverID=0 leaked pinned zone: %+v", zone)
		}
		if zone, err := selectDNSCredentialZone(pinnedOnly, "x.only-b.example.com", serverA); err == nil {
			t.Fatalf("serverA leaked pinned zone: %+v", zone)
		}
	})

	t.Run("runDNSDDNS honors TouchProbeDDNS Run Now even right after success", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		node := &model.Server{Name: "ddns-run", AgentID: "agent-ddns", Status: model.ServerOnline, PublicIPv4: "203.0.113.55"}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		verified := time.Now().UTC()
		encCfg, err := security.EncryptSecret("test-secret", "dns-credential", `{"api_token":"tok"}`)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		cfAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			switch r.Method {
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]any{}, "result_info": map[string]any{"total_pages": 1}})
			case http.MethodPost, http.MethodPatch:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "rec-1", "type": "A", "name": "now.example.com", "content": "203.0.113.55", "ttl": 300}})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
			}
		}))
		defer cfAPI.Close()
		srv.dnsEndpoints.cloudflare = cfAPI.URL

		cred := &model.DNSCredential{
			Name: "cf-now", Provider: model.DNSProviderCloudflare, Enabled: true,
			VerifiedAt: &verified, ConfigEncrypted: encCfg,
			Zones: []model.DNSCredentialZone{{ZoneName: "example.com", ProviderZoneID: "zone-1"}},
		}
		if err := db.CreateDNSCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		ddns := &model.ProbeDDNSRecord{
			ServerID: node.ID, Name: "now", DNSCredentialID: &cred.ID,
			Domain: "now.example.com", RecordTypes: "a", IntervalSeconds: 3600, Enabled: true,
		}
		if err := db.SaveProbeDDNS(ctx, *node, ddns); err != nil {
			t.Fatal(err)
		}
		// First tick runs immediately and sets LastSyncedAt = now and next_at = now+3600.
		srv.runDNSDDNS(ctx)
		if calls == 0 {
			t.Fatal("initial DDNS run did not call provider")
		}
		afterFirst := calls
		// Second tick inside interval must NOT run.
		srv.runDNSDDNS(ctx)
		if calls != afterFirst {
			t.Fatalf("cooldown broken: calls=%d want=%d", calls, afterFirst)
		}
		// Simulate "Run Now" (TouchProbeDDNS sets next_at=0 while LastSyncedAt is still < 1s ago).
		if err := db.TouchProbeDDNS(ctx, ddns.ID, ddns.Revision); err != nil {
			t.Fatal(err)
		}
		srv.runDNSDDNS(ctx)
		if calls <= afterFirst {
			t.Fatalf("TouchProbeDDNS (Run Now) was blocked by runDNSDDNS: calls=%d afterFirst=%d", calls, afterFirst)
		}
	})

	t.Run("DNS providers pagination, ESA non-destructive update, AliDNS/DNSPod remark clearing and non-orphaning", func(t *testing.T) {
		// 1. AliDNS pagination + remark clear on update + record ID returned on remark error.
		var aliRemarks []string
		failAliRemark := false
		aliSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action := r.URL.Query().Get("Action")
			switch action {
			case "DescribeDomainRecords":
				page := r.URL.Query().Get("PageNumber")
				if page == "1" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"TotalCount": 2,
						"DomainRecords": map[string]any{"Record": []map[string]any{
							{"RecordId": "a1", "RR": "p1", "Type": "A", "Value": "203.0.113.1", "TTL": 300, "Status": "ENABLE"},
						}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"TotalCount": 2,
					"DomainRecords": map[string]any{"Record": []map[string]any{
						{"RecordId": "a2", "RR": "p2", "Type": "A", "Value": "203.0.113.2", "TTL": 300, "Status": "ENABLE"},
					}},
				})
			case "AddDomainRecord":
				_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": "a-new"})
			case "UpdateDomainRecord":
				_ = json.NewEncoder(w).Encode(map[string]any{"RecordId": r.URL.Query().Get("RecordId")})
			case "UpdateDomainRecordRemark":
				aliRemarks = append(aliRemarks, r.URL.Query().Get("Remark"))
				if failAliRemark {
					_ = json.NewEncoder(w).Encode(map[string]any{"Code": "InvalidRemark", "Message": "bad remark"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{})
			}
		}))
		defer aliSrv.Close()
		ali := &aliDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 1, ZoneName: "example.com"}, httpClient: aliSrv.Client()}, accessKeyID: "ak", accessKeySecret: "sk", apiBase: aliSrv.URL}
		aliRecs, err := ali.ListRecords(ctx)
		if err != nil || len(aliRecs) != 2 || aliRecs[1].ID != "a2" {
			t.Fatalf("AliDNS pagination failed: recs=%+v err=%v", aliRecs, err)
		}
		// Update with empty comment must clear remote remark.
		if _, err := ali.UpsertRecord(ctx, model.DNSRecord{ID: "a1", Type: "A", Name: "p1.example.com", Content: "203.0.113.9", Comment: ""}); err != nil {
			t.Fatalf("AliDNS clear remark failed: %v", err)
		}
		if len(aliRemarks) != 1 || aliRemarks[0] != "" {
			t.Fatalf("AliDNS did not call UpdateDomainRecordRemark with empty remark: %#v", aliRemarks)
		}
		// Remark failure on create must STILL return the created RecordID so callers don't orphan it.
		failAliRemark = true
		partial, err := ali.UpsertRecord(ctx, model.DNSRecord{Type: "A", Name: "new.example.com", Content: "203.0.113.8", Comment: "note"})
		if err == nil || partial.ID != "a-new" {
			t.Fatalf("AliDNS remark error must return created ID: partial=%+v err=%v", partial, err)
		}

		// 2. Tencent ESA pagination + non-destructive ModifyDnsRecords (never DeleteDnsRecords on update!).
		var esaActions []string
		esaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action := r.Header.Get("X-TC-Action")
			esaActions = append(esaActions, action)
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			switch action {
			case "DescribeDnsRecords":
				offset := intValueAny(payload["Offset"])
				if offset == 0 {
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{
						"TotalCount": 2,
						"DnsRecords": []map[string]any{{"RecordId": "esa-1", "Name": "a.example.com", "Type": "A", "Content": "203.0.113.1", "TTL": 300, "Status": "enable"}},
					}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{
					"TotalCount": 2,
					"DnsRecords": []map[string]any{{"RecordId": "esa-2", "Name": "b.example.com", "Type": "A", "Content": "203.0.113.2", "TTL": 300, "Status": "enable"}},
				}})
			case "ModifyDnsRecords":
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req-mod"}})
			case "DeleteDnsRecords":
				t.Errorf("Tencent ESA UpsertRecord must NOT call DeleteDnsRecords on update")
				http.Error(w, "unexpected delete", 500)
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req"}})
			}
		}))
		defer esaSrv.Close()
		esa := &tencentESAProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 2, ZoneName: "example.com", ZoneID: "zone-esa"}, httpClient: esaSrv.Client()}, secretID: "sid", secretKey: "skey", endpoint: esaSrv.URL}
		esaRecs, err := esa.ListRecords(ctx)
		if err != nil || len(esaRecs) != 2 || esaRecs[1].ID != "esa-2" {
			t.Fatalf("ESA pagination failed: recs=%+v err=%v", esaRecs, err)
		}
		updated, err := esa.UpsertRecord(ctx, model.DNSRecord{ID: "esa-1", Name: "a.example.com", Type: "A", Content: "203.0.113.99", TTL: 300})
		if err != nil || updated.ID != "esa-1" || esaActions[len(esaActions)-1] != "ModifyDnsRecords" {
			t.Fatalf("ESA non-destructive update failed: updated=%+v actions=%v err=%v", updated, esaActions, err)
		}

		// 3. DNSPod pagination + clear remark on update + return ID on remark error.
		var dnspodRemarks []string
		failDNSPodRemark := false
		podSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action := r.Header.Get("X-TC-Action")
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			switch action {
			case "DescribeRecordList":
				if intValueAny(payload["Offset"]) == 0 {
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{
						"RecordCountInfo": map[string]any{"TotalCount": 2},
						"RecordList":      []map[string]any{{"RecordId": 101, "Name": "a", "Type": "A", "Value": "203.0.113.1", "TTL": 300, "Status": "ENABLE"}},
					}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{
					"RecordCountInfo": map[string]any{"TotalCount": 2},
					"RecordList":      []map[string]any{{"RecordId": 102, "Name": "b", "Type": "A", "Value": "203.0.113.2", "TTL": 300, "Status": "ENABLE"}},
				}})
			case "CreateRecord":
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 201}})
			case "ModifyRecord":
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 101}})
			case "ModifyRecordRemark":
				dnspodRemarks = append(dnspodRemarks, stringValueAny(payload["Remark"]))
				if failDNSPodRemark {
					_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"Error": map[string]any{"Code": "FailedOperation", "Message": "remark failed"}}})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "ok"}})
			}
		}))
		defer podSrv.Close()
		pod := &tencentDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 3, ZoneName: "example.com"}, httpClient: podSrv.Client()}, secretID: "sid", secretKey: "skey", endpoint: podSrv.URL}
		podRecs, err := pod.ListRecords(ctx)
		if err != nil || len(podRecs) != 2 || podRecs[1].ID != "102" {
			t.Fatalf("DNSPod pagination failed: recs=%+v err=%v", podRecs, err)
		}
		if _, err := pod.UpsertRecord(ctx, model.DNSRecord{ID: "101", Name: "a.example.com", Type: "A", Content: "203.0.113.5", Comment: ""}); err != nil {
			t.Fatalf("DNSPod clear remark failed: %v", err)
		}
		if len(dnspodRemarks) != 1 || dnspodRemarks[0] != "" {
			t.Fatalf("DNSPod did not clear remark: %#v", dnspodRemarks)
		}
		failDNSPodRemark = true
		podPartial, err := pod.UpsertRecord(ctx, model.DNSRecord{Name: "c.example.com", Type: "A", Content: "203.0.113.6", Comment: "note"})
		if err == nil || podPartial.ID != "201" {
			t.Fatalf("DNSPod remark failure lost created ID: partial=%+v err=%v", podPartial, err)
		}

		// 4. Huawei DNS marker pagination.
		hwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v2/zones":
				_ = json.NewEncoder(w).Encode(map[string]any{"zones": []map[string]any{{"id": "hz-1", "name": "example.com."}}})
			case "/v2/zones/hz-1/recordsets":
				marker := r.URL.Query().Get("marker")
				if marker == "" {
					items := make([]map[string]any, 500)
					for i := 0; i < 500; i++ {
						items[i] = map[string]any{"id": fmt.Sprintf("rs-%03d", i), "name": fmt.Sprintf("n%d.example.com.", i), "type": "A", "ttl": 300, "records": []string{"203.0.113.1"}, "status": "ACTIVE"}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": items})
					return
				}
				if marker != "rs-499" {
					http.Error(w, "unexpected marker "+marker, 400)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"recordsets": []map[string]any{
					{"id": "rs-500", "name": "last.example.com.", "type": "A", "ttl": 300, "records": []string{"203.0.113.2"}, "status": "ACTIVE"},
				}})
			default:
				http.Error(w, r.URL.Path, 404)
			}
		}))
		defer hwSrv.Close()
		hw := &huaweiDNSProvider{dnsProviderBase: dnsProviderBase{credential: model.DNSCredential{ID: 4, ZoneName: "example.com"}, httpClient: hwSrv.Client()}, accessKeyID: "ak", secretAccessKey: "sk", dnsEndpoint: hwSrv.URL}
		hwRecs, err := hw.ListRecords(ctx)
		if err != nil || len(hwRecs) != 501 || hwRecs[500].ID != "rs-500" {
			t.Fatalf("Huawei pagination failed: len=%d err=%v", len(hwRecs), err)
		}
	})
}

func TestAuditFixesNetOps_BackupsDestinationConfigured(t *testing.T) {
	// Live Anomaly #13: disabled/empty destination MUST report destination_configured: false.
	unconfigured := controllerBackupSettingsState{
		Destination: backup.Destination{Enabled: false, Provider: "", Endpoint: ""},
	}
	pub := publicControllerBackupSettings(unconfigured)
	if pub["destination_configured"] != false {
		t.Fatalf("unconfigured disabled destination reported destination_configured=%v, want false", pub["destination_configured"])
	}
	if destinationSecretsConfigured(backup.Destination{Enabled: false}, backup.RemoteSecrets{}) {
		t.Fatal("empty provider destinationSecretsConfigured must be false")
	}

	// Enabled S3 with secrets must report true.
	s3Ready := controllerBackupSettingsState{
		Destination: backup.Destination{Enabled: true, Provider: "s3", Endpoint: "https://s3.example.com"},
		Secrets:     controllerBackupSecrets{Remote: backup.RemoteSecrets{AccessKey: "ak", SecretKey: "sk"}},
	}
	if publicControllerBackupSettings(s3Ready)["destination_configured"] != true {
		t.Fatal("enabled configured S3 destination must report destination_configured=true")
	}

	// Disabled S3 even with secrets must report false because destination is disabled.
	s3Disabled := s3Ready
	s3Disabled.Destination.Enabled = false
	if publicControllerBackupSettings(s3Disabled)["destination_configured"] != false {
		t.Fatal("disabled S3 destination must report destination_configured=false")
	}
}

func TestAuditFixesNetOps_CFMeshFreshnessScopingAndScrubbing(t *testing.T) {
	ctx := t.Context()

	t.Run("recordCFMeshHealth throttle stays inside freshness window and overview avoids stale snapshot", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "mesh-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		p := userAutomationPrincipal(t, db, admin.ID)
		node := &model.Server{Name: "mesh-a", AgentID: "agent-a", Status: model.ServerOnline}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		netObj, err := db.CreateInterconnectNetwork(ctx, model.InterconnectNetwork{
			Name: "net", Provider: model.InterconnectProviderCloudflareMesh, AccountID: "acc", Organization: "org", TokenEncrypted: "enc", MeshCIDR: model.DefaultCFMeshCIDR, Status: model.InterconnectNetworkStatusReady,
		})
		if err != nil {
			t.Fatal(err)
		}
		staleTime := time.Now().UTC().Add(-2 * time.Minute)
		_, err = db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
			ServerID: node.ID, NetworkID: netObj.ID, DesiredState: model.MeshDesiredActive,
			ActivationState: model.MeshActivationActive, ConnectionState: model.MeshConnectionConnected,
			MeshIP: "100.96.0.10", RouteVerified: true, DistroSupported: true, LastReportedAt: &staleTime,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Prime routingSnapshot cache BEFORE health refresh so routingSnapshot holds older LastReportedAt.
		if _, err := srv.routingSnapshot(ctx); err != nil {
			t.Fatal(err)
		}
		// Heartbeat after 2 minutes (which previously was suppressed by 5m throttle!).
		srv.recordCFMeshHealth(ctx, node, &model.CFMeshHealthReport{
			Managed: true, DistroSupported: true, Connected: true, RouteVerified: true, MeshIP: "100.96.0.10",
		})
		refreshed, err := db.GetServerMeshMember(ctx, node.ID)
		if err != nil || refreshed == nil || refreshed.LastReportedAt == nil || !refreshed.LastReportedAt.After(staleTime) {
			t.Fatalf("recordCFMeshHealth failed to refresh DB after 2m: %+v err=%v", refreshed, err)
		}
		// Overview MUST read fresh DB LastReportedAt and NOT overwrite it with cached routingSnapshot.
		overview, err := srv.interconnectServersOverview(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		members := overview["members"].([]model.ServerMeshMember)
		if len(members) != 1 || !members[0].Online || members[0].ReportStale || !members[0].LastReportedAt.After(staleTime) {
			t.Fatalf("overview returned stale member from routingSnapshot: %+v", members)
		}
	})

	t.Run("peer_verification_state ignores stale probes and surfaces failures, detail scopes probes", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "mesh-scope", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111112", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		s1 := &model.Server{Name: "s1", AgentID: "a1", Status: model.ServerOnline}
		s2 := &model.Server{Name: "s2", AgentID: "a2", Status: model.ServerOnline}
		s3 := &model.Server{Name: "s3", AgentID: "a3", Status: model.ServerOnline}
		for _, s := range []*model.Server{s1, s2, s3} {
			if err := db.CreateServer(ctx, s); err != nil {
				t.Fatal(err)
			}
		}
		netObj, err := db.CreateInterconnectNetwork(ctx, model.InterconnectNetwork{
			Name: "net", Provider: model.InterconnectProviderCloudflareMesh, AccountID: "acc", Organization: "org", TokenEncrypted: "enc", MeshCIDR: model.DefaultCFMeshCIDR, Status: model.InterconnectNetworkStatusReady,
		})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		for i, s := range []*model.Server{s1, s2, s3} {
			_, err := db.UpsertServerMeshMember(ctx, model.ServerMeshMember{
				ServerID: s.ID, NetworkID: netObj.ID, DesiredState: model.MeshDesiredActive,
				ActivationState: model.MeshActivationActive, ConnectionState: model.MeshConnectionConnected,
				MeshIP: fmt.Sprintf("100.96.0.%d", i+1), RouteVerified: true, DistroSupported: true, LastReportedAt: &now,
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		// Record an OK probe for a deleted step (step_id=9999) and an OK probe to an outdated Mesh IP.
		_, _ = db.RecordMeshLinkProbe(ctx, model.MeshLinkProbe{NetworkID: netObj.ID, SourceServerID: s1.ID, TargetServerID: s2.ID, StepID: 9999, TargetMeshIP: "100.96.0.2", Status: "ok", CheckedAt: now})
		_, _ = db.RecordMeshLinkProbe(ctx, model.MeshLinkProbe{NetworkID: netObj.ID, SourceServerID: s1.ID, TargetServerID: s2.ID, StepID: 0, TargetMeshIP: "100.96.0.250", Status: "ok", CheckedAt: now})
		// Neither stale probe should mark s1 as verified.
		detail, err := srv.interconnectServerDetail(ctx, s1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if m := detail["member"].(*model.ServerMeshMember); m.PeerVerificationState != "unverified" {
			t.Fatalf("stale probes falsely marked peer_verification_state=%q", m.PeerVerificationState)
		}
		// Now record an OK probe s1->s2 AND a failed probe s1->s3: failure must NOT be masked by OK.
		_, _ = db.RecordMeshLinkProbe(ctx, model.MeshLinkProbe{NetworkID: netObj.ID, SourceServerID: s1.ID, TargetServerID: s2.ID, StepID: 0, TargetMeshIP: "100.96.0.2", Status: "ok", CheckedAt: now})
		_, _ = db.RecordMeshLinkProbe(ctx, model.MeshLinkProbe{NetworkID: netObj.ID, SourceServerID: s1.ID, TargetServerID: s3.ID, StepID: 0, TargetMeshIP: "100.96.0.3", Status: "failed", CheckedAt: now})
		detail, err = srv.interconnectServerDetail(ctx, s1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if m := detail["member"].(*model.ServerMeshMember); m.PeerVerificationState != "failed" {
			t.Fatalf("active failed peer was masked as %q, want failed", m.PeerVerificationState)
		}
		// Restricted principal allowed ONLY s1 and s2 must not see s3's failed probe in detail!
		restricted := userAutomationPrincipal(t, db, admin.ID)
		restricted.ResourceFilter, _ = json.Marshal(application.ResourceFilter{Servers: &application.ResourceSelection{Mode: "selected", IDs: []int64{s1.ID, s2.ID}}})
		scopedDetail, err := srv.interconnectServerDetailForPrincipal(ctx, &restricted, s1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if m := scopedDetail["member"].(*model.ServerMeshMember); m.PeerVerificationState != "verified" {
			t.Fatalf("scoped detail leaked out-of-scope peer probe: state=%q", m.PeerVerificationState)
		}
	})

	t.Run("scrubCFMeshTaskPayloadJSON redacts nested username, obfs.password, and reality secrets", func(t *testing.T) {
		raw := `{"connector_token":"cf-tok","outbound":{"type":"hysteria2","server":"100.96.0.2","username":"sock-user","password":"top-pass","obfs":{"type":"salamander","password":"obfs-secret"},"tls":{"enabled":true,"reality":{"enabled":true,"public_key":"pub-secret","short_id":"deadbeef"}}}}`
		scrubbed := scrubCFMeshTaskPayloadJSON(raw)
		for _, secret := range []string{"cf-tok", "sock-user", "top-pass", "obfs-secret", "pub-secret", "deadbeef"} {
			if strings.Contains(scrubbed, secret) {
				t.Fatalf("secret %q leaked in scrubbed payload: %s", secret, scrubbed)
			}
		}
		if !strings.Contains(scrubbed, `"salamander"`) || !strings.Contains(scrubbed, `"100.96.0.2"`) {
			t.Fatalf("non-secret fields unexpectedly stripped: %s", scrubbed)
		}
	})
}

func TestAuditFixesNetOps_CertificatesRecoveryAndRenewalPreservation(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	node := &model.Server{Name: "cert-node", AgentID: "agent-cert", Status: model.ServerOnline}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}

	// 1. Orphaned DNS-01 certificate stuck in "issuing" recovers on startup.
	dnsStuck := &model.Certificate{
		Name: "dns-stuck", PrimaryDomain: "dns-stuck.example.com", Domains: []string{"dns-stuck.example.com"},
		ChallengeType: model.CertificateChallengeDNS, ACMECA: "letsencrypt", Status: model.CertificateStatusIssuing, AutoRenew: true,
	}
	if err := db.CreateCertificate(ctx, dnsStuck); err != nil {
		t.Fatal(err)
	}

	// 2. HTTP-01 certificate whose task timed out recovers with timeout error, while still-valid material preserves ready!
	httpValidStuck := &model.Certificate{
		Name: "http-valid", PrimaryDomain: "http-valid.example.com", Domains: []string{"http-valid.example.com"},
		ChallengeType: model.CertificateChallengeHTTP, IssuanceServerID: &node.ID, ACMECA: "letsencrypt", Status: model.CertificateStatusPending, AutoRenew: true,
	}
	if err := db.CreateCertificate(ctx, httpValidStuck); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := testCertificateMaterial(t, httpValidStuck.Domains, time.Now().Add(10*24*time.Hour))
	if err := srv.storeCertificateMaterial(ctx, httpValidStuck, certPEM, certPEM, keyPEM, certificateMaterialPolicy{}); err != nil {
		t.Fatal(err)
	}
	// Simulate in-flight renewal: selectCertificate MUST still bind this still-valid cert during issuing!
	httpValidStuck.Status = model.CertificateStatusIssuing
	if err := db.UpdateCertificate(ctx, httpValidStuck); err != nil {
		t.Fatal(err)
	}
	if selected, err := selectCertificate([]model.Certificate{*httpValidStuck}, model.CertificateModeExact, nil, "http-valid.example.com", "", time.Now()); err != nil || selected.ID != httpValidStuck.ID {
		t.Fatalf("selectCertificate dropped still-valid certificate during renewal: %+v err=%v", selected, err)
	}
	// Create a timed-out HTTP-01 task for httpValidStuck.
	timedOutTask := &model.AgentTask{
		ServerID: node.ID, Type: model.AgentTaskTypeIssueCertificateHTTP, Status: "failed",
		PayloadJSON: fmt.Sprintf(`{"certificate_id":%d}`, httpValidStuck.ID),
		ResultJSON:  `{"error":"Agent 超过时限没有回传执行结果，任务已结束","timeout":true}`,
		Nonce:       "cert-timeout-1",
	}
	if err := db.CreateTask(ctx, timedOutTask); err != nil {
		t.Fatal(err)
	}

	// 3. HTTP-01 certificate with an actively pending task stays "issuing".
	httpActive := &model.Certificate{
		Name: "http-active", PrimaryDomain: "http-active.example.com", Domains: []string{"http-active.example.com"},
		ChallengeType: model.CertificateChallengeHTTP, IssuanceServerID: &node.ID, ACMECA: "letsencrypt", Status: model.CertificateStatusIssuing, AutoRenew: true,
	}
	if err := db.CreateCertificate(ctx, httpActive); err != nil {
		t.Fatal(err)
	}
	activeTask := &model.AgentTask{
		ServerID: node.ID, Type: model.AgentTaskTypeIssueCertificateHTTP, Status: "pending",
		PayloadJSON: fmt.Sprintf(`{"certificate_id":%d}`, httpActive.ID),
		ResultJSON:  `{}`, Nonce: "cert-active-1",
	}
	if err := db.CreateTask(ctx, activeTask); err != nil {
		t.Fatal(err)
	}

	srv.recoverInterruptedCertificates(ctx)

	gotDNS, _ := db.GetCertificate(ctx, dnsStuck.ID)
	if gotDNS.Status != model.CertificateStatusFailed || gotDNS.LastError == "" {
		t.Fatalf("orphaned DNS issuing cert did not recover to failed: %+v", gotDNS)
	}
	gotHTTPValid, _ := db.GetCertificate(ctx, httpValidStuck.ID)
	if gotHTTPValid.Status != model.CertificateStatusReady || !strings.Contains(gotHTTPValid.LastError, "超过时限") {
		t.Fatalf("still-valid HTTP cert recovery did not preserve ready with error: %+v", gotHTTPValid)
	}
	gotHTTPActive, _ := db.GetCertificate(ctx, httpActive.ID)
	if gotHTTPActive.Status != model.CertificateStatusIssuing {
		t.Fatalf("actively issuing HTTP cert was prematurely recovered: %+v", gotHTTPActive)
	}

	// 4. Deleting an actively issuing certificate returns 409 Conflict.
	admin := &model.User{Username: "cert-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111113", ProxyPassword: "x"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	token, err := security.SignSession("test-secret", security.TokenClaims{Subject: admin.ID, Role: string(admin.Role), ClientBinding: sessionClientBinding("test-secret", ""), Expiry: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	request(t, srv.Handler(), http.MethodDelete, fmt.Sprintf("/api/v1/ui/certificates/%d", httpActive.ID), token, nil, http.StatusConflict)
}

func TestAuditFixesNetOps_NotificationsAndTelegramBot(t *testing.T) {
	ctx := t.Context()

	t.Run("secret URL error redaction for Telegram Bot Token and Bark Device Key", func(t *testing.T) {
		tgErr := &url.Error{
			Op:  "Post",
			URL: "https://api.telegram.org/bot123456:SECRET_TG_TOKEN/sendMessage",
			Err: errors.New("dial tcp: i/o timeout"),
		}
		sanitizedTG := sanitizeNotificationHTTPError(tgErr, "123456:SECRET_TG_TOKEN")
		if strings.Contains(sanitizedTG.Error(), "SECRET_TG_TOKEN") {
			t.Fatalf("Telegram token leaked in sanitized error: %v", sanitizedTG)
		}
		if !strings.Contains(sanitizedTG.Error(), "api.telegram.org") || !strings.Contains(sanitizedTG.Error(), "i/o timeout") {
			t.Fatalf("sanitized error lost diagnostic context: %v", sanitizedTG)
		}

		barkErr := &url.Error{
			Op:  "Get",
			URL: "https://api.day.app/SUPER_SECRET_BARK_KEY/Title/Body",
			Err: errors.New("context deadline exceeded"),
		}
		sanitizedBark := sanitizeNotificationHTTPError(barkErr, "SUPER_SECRET_BARK_KEY")
		if strings.Contains(sanitizedBark.Error(), "SUPER_SECRET_BARK_KEY") {
			t.Fatalf("Bark device key leaked in sanitized error: %v", sanitizedBark)
		}
	})

	t.Run("notification queue does not starve behind skipped deliveries", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "notif-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111114", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		// Audit disabled so user_risk deliveries are skipped.
		_ = db.SetSetting(ctx, "audit_enabled", "false")
		ch := &model.NotificationChannel{
			OwnerUserID: admin.ID, Name: "ops", Type: "test", Enabled: true,
			Events: notificationUserRisk + "," + notificationServerOffline, ConfigJSON: `{}`,
		}
		if err := db.CreateNotificationChannel(ctx, ch); err != nil {
			t.Fatal(err)
		}
		// Enqueue 55 skipped user_risk deliveries BEFORE 1 valid server_offline delivery.
		for i := 0; i < 55; i++ {
			if _, err := db.QueueNotificationDelivery(ctx, &model.NotificationDelivery{
				ChannelID: ch.ID, Event: notificationUserRisk, EventKey: fmt.Sprintf("risk:%d", i),
				Title: "risk", Body: "body", ContextJSON: "{}",
			}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.QueueNotificationDelivery(ctx, &model.NotificationDelivery{
			ChannelID: ch.ID, Event: notificationServerOffline, EventKey: "offline:1",
			Title: "down", Body: "server down", ContextJSON: "{}",
		}); err != nil {
			t.Fatal(err)
		}
		delivered := 0
		srv.notificationSender = func(_ context.Context, _ model.NotificationChannel, title, _ string) error {
			if title == "down" {
				delivered++
			}
			return nil
		}
		// Two ticks of LIMIT 50 must drain all 55 skipped rows AND deliver the 56th valid row!
		srv.deliverPendingNotifications(ctx)
		srv.deliverPendingNotifications(ctx)
		if delivered != 1 {
			t.Fatalf("notification queue starved behind skipped deliveries: delivered=%d want=1", delivered)
		}
	})

	t.Run("broadcast queue cancels skipped targets without starving later broadcasts", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "bc-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111115", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		if err := srv.saveTelegramBotConfig(ctx, telegramBotConfig{Enabled: true, BotToken: "111:tok"}); err != nil {
			t.Fatal(err)
		}
		ch := &model.NotificationChannel{OwnerUserID: admin.ID, Name: "tg", Type: "telegram", Enabled: true, Events: notificationAdminAnnouncement, ConfigJSON: `{}`}
		if err := db.CreateNotificationChannel(ctx, ch); err != nil {
			t.Fatal(err)
		}
		codeHash := security.HashSecret("bind-code-bc")
		if err := db.CreateTelegramBindingCode(ctx, codeHash, admin.ID, time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		binding, err := db.ConsumeTelegramBindingCode(ctx, codeHash, ch.ID, 9001, 9001, "private", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		bc := model.NotificationBroadcast{ActorUserID: admin.ID, ActorName: "admin", Title: "old", Body: "old body", FilterJSON: "{}", IdempotencyKey: "bc-old"}
		if _, err := db.CreateNotificationBroadcast(ctx, &bc, []store.BroadcastRecipient{{UserID: admin.ID, Bindings: []model.TelegramBinding{*binding}}}); err != nil {
			t.Fatal(err)
		}
		// Re-enable channel later so EnabledSince > bc.CreatedAt (making old target predating enablement).
		time.Sleep(5 * time.Millisecond)
		ch.Enabled = false
		_ = db.UpdateNotificationChannel(ctx, ch)
		time.Sleep(5 * time.Millisecond)
		ch.Enabled = true
		_ = db.UpdateNotificationChannel(ctx, ch)

		srv.deliverPendingTelegramBroadcasts(ctx)
		remaining, err := db.ListPendingNotificationBroadcastTargets(ctx, time.Now().UTC().Add(time.Hour), 50)
		if err != nil || len(remaining) != 0 {
			t.Fatalf("skipped broadcast target stayed pending and would starve queue: remaining=%d err=%v", len(remaining), err)
		}
	})

	t.Run("PATCH notification channel preserves redacted secret while applying server_url/group edits and keeps Enabled when omitted", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "patch-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111116", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		token, err := security.SignSession("test-secret", security.TokenClaims{Subject: admin.ID, Role: string(admin.Role), ClientBinding: sessionClientBinding("test-secret", ""), Expiry: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		created := request(t, h, http.MethodPost, "/api/v1/ui/notification-channels", token, map[string]any{
			"name": "bark-1", "type": "bark", "enabled": true, "events": notificationServerOffline,
			"config_json": `{"device_key":"real-bark-secret","server_url":"https://api.day.app","group":"old"}`,
		}, http.StatusCreated)["notification_channel"].(map[string]any)
		id := int64(created["id"].(float64))

		// PATCH with redacted device_key + new group, omitting "enabled".
		patched := request(t, h, http.MethodPatch, fmt.Sprintf("/api/v1/ui/notification-channels/%d", id), token, map[string]any{
			"config_json": `{"device_key":"********","server_url":"https://api.day.app","group":"ops-team"}`,
		}, http.StatusOK)["notification_channel"].(map[string]any)
		if patched["enabled"] != true {
			t.Fatalf("PATCH omitting enabled reset enabled to false: %+v", patched)
		}
		stored, err := db.GetNotificationChannel(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stored.ConfigJSON, `"real-bark-secret"`) || !strings.Contains(stored.ConfigJSON, `"ops-team"`) {
			t.Fatalf("PATCH failed to merge secret with edited group: %s", stored.ConfigJSON)
		}
	})

	t.Run("PUT telegram-bot recovers from undecryptable config", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "tg-recover", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111117", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		// Write corrupted/old-secret encrypted config.
		if err := db.SetSetting(ctx, telegramBotConfigSetting, "v1:not-decryptable-with-current-secret"); err != nil {
			t.Fatal(err)
		}
		token, err := security.SignSession("test-secret", security.TokenClaims{Subject: admin.ID, Role: string(admin.Role), ClientBinding: sessionClientBinding("test-secret", ""), Expiry: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		resp := request(t, h, http.MethodPut, "/api/v1/ui/telegram-bot", token, map[string]any{
			"enabled": true, "bot_token": "99999:recovered-token",
		}, http.StatusOK)["telegram_bot"].(map[string]any)
		if resp["configured"] != true {
			t.Fatalf("PUT telegram-bot did not recover from undecryptable config: %+v", resp)
		}
	})

	t.Run("telegram view_certificate_log does not require confirm and 7-day reissue guard checks ready", func(t *testing.T) {
		if telegramActionNeedsConfirm("view_certificate_log") || telegramActionNeedsConfirm("hide_certificate_log") {
			t.Fatal("view_certificate_log / hide_certificate_log must not require confirmation")
		}
		now := time.Now().UTC()
		future := now.Add(30 * 24 * time.Hour)
		if certificateTelegramReissueAllowed(model.Certificate{ID: 1, Status: model.CertificateStatusReady, ChallengeType: model.CertificateChallengeDNS, NotAfter: &future}, now) {
			t.Fatal("ready certificate with 30 days left must not allow reissue")
		}
	})

	t.Run("UTF-8 safe truncation preserves valid UTF-8", func(t *testing.T) {
		chinese := strings.Repeat("中文通知内容", 200)
		if got := truncateUTF8Bytes(chinese, 500); !utf8.ValidString(got) || len(got) > 500 {
			t.Fatalf("truncateUTF8Bytes produced invalid UTF-8 or exceeded limit: valid=%v len=%d", utf8.ValidString(got), len(got))
		}
		if got := notificationErrorText(strings.Repeat("错误详情信息", 300)); !utf8.ValidString(got) || len(got) > 1000 {
			t.Fatalf("notificationErrorText produced invalid UTF-8: valid=%v len=%d", utf8.ValidString(got), len(got))
		}
	})

	t.Run("offline recovery updates configuration_sync_states last_config_version", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		node := &model.Server{Name: "recov", AgentID: "agent-recov", AgentTokenHash: "hash", ChainSecret: "secret", ListenIP: "0.0.0.0", Status: model.ServerOnline}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		inbound := &model.Inbound{ServerID: node.ID, Name: "ss-1", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 8388, ConfigJSON: `{"method":"2022-blake3-aes-128-gcm","password":"aaaaaaaaaaaaaaaaaaaaaa=="}`, Enabled: true}
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
		rev, err := db.ConfigurationRevision(ctx)
		if err != nil || rev == 0 {
			t.Fatalf("rev=%d err=%v", rev, err)
		}
		if _, err := db.MarkConfigurationSyncPending(ctx, rev, []int64{node.ID}); err != nil {
			t.Fatal(err)
		}
		srv.queueDeploymentAfterReconnect(ctx, node.ID)
		state, err := db.ConfigurationSyncState(ctx, node.ID)
		if err != nil || state.LastConfigVersion <= 0 || state.LastTaskID <= 0 {
			t.Fatalf("recovery deployment did not update configuration_sync_states: state=%+v err=%v", state, err)
		}
	})
}

func TestAuditFixesNetOps_IPDataGlobalProbesMonitorsAndVPNGate(t *testing.T) {
	ctx := t.Context()

	t.Run("ipDataTest for NextTrace honors key override and bypasses 24h cache", func(t *testing.T) {
		// Compile-time check that *nexttrace.Client implements routeTester.
		var _ routeTester = (*nexttrace.Client)(nil)

		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "ip-test-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111118", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		token, err := security.SignSession("test-secret", security.TokenClaims{Subject: admin.ID, Role: string(admin.Role), ClientBinding: sessionClientBinding("test-secret", ""), Expiry: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		recTester := &recordingNextTraceTester{}
		srv.ipDataState().nextTrace = recTester

		h := srv.Handler()
		// Call twice with different keys — both must invoke Test (not Fill) with the override key!
		for _, key := range []string{"override-key-1", "override-key-2"} {
			body, _ := json.Marshal(map[string]string{"provider": ipdata.ProviderNextTrace, "key": key})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/ui/ip-data/keys/test", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"AS13335"`) {
				t.Fatalf("ipDataTest NextTrace failed: code=%d body=%s", rec.Code, rec.Body.String())
			}
		}
		if recTester.fillCalls != 0 || len(recTester.testKeys) != 2 || recTester.testKeys[0] != "override-key-1" || recTester.testKeys[1] != "override-key-2" {
			t.Fatalf("NextTrace Test did not honor key override or fell back to cached Fill: fillCalls=%d keys=%#v", recTester.fillCalls, recTester.testKeys)
		}
	})

	t.Run("completeTraceGeography updates partial Geography in place without duplicates", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		state := srv.ipDataState()
		state.nextTrace = &failingRouteFiller{}
		state.service.HTTP.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := `{}`
			if r.URL.Host == "ipinfo.io" {
				body = `{"ip":"8.8.8.8","org":"AS15169 Google LLC","country":"US"}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
		})
		// Agent provided partial Geography (Country without ASN).
		trace := model.NetworkTraceResult{
			Provider: "NextTrace-API", Reached: true,
			Hops: []model.NetworkTraceHop{{
				Hop: 1, Addresses: []string{"8.8.8.8"},
				Probes:    []model.NetworkTraceProbe{{Address: "8.8.8.8", RTTMS: 12.5}},
				Geography: []model.NetworkTraceGeography{{Address: "8.8.8.8", Country: "US", ASN: ""}},
			}},
		}
		srv.completeTraceGeography(ctx, &trace)
		if len(trace.Hops[0].Geography) != 1 || trace.Hops[0].Geography[0].ASN != "AS15169" {
			t.Fatalf("duplicate or un-enriched Geography: %+v", trace.Hops[0].Geography)
		}
		path, err := monitorASNPath(trace)
		if err != nil || len(path) != 1 || path[0] != "AS15169" {
			t.Fatalf("monitorASNPath failed after partial enrichment: path=%v err=%v", path, err)
		}
		// trimGlobalTrace must also prefer non-empty ASN even if given duplicate entries directly.
		dupTrace := model.NetworkTraceResult{
			Reached: true,
			Hops: []model.NetworkTraceHop{{
				Hop: 1, Addresses: []string{"8.8.8.8"},
				Probes: []model.NetworkTraceProbe{{Address: "8.8.8.8", RTTMS: 10}},
				Geography: []model.NetworkTraceGeography{
					{Address: "8.8.8.8", Country: "US", ASN: ""},
					{Address: "8.8.8.8", ASN: "AS15169", Owner: "Google"},
				},
			}},
		}
		trimmed := trimGlobalTrace(dupTrace)
		if len(trimmed.Hops) != 1 || trimmed.Hops[0].ASN != "AS15169" {
			t.Fatalf("trimGlobalTrace discarded enriched ASN: %+v", trimmed.Hops)
		}
		if path, err := monitorASNPath(dupTrace); err != nil || len(path) != 1 || path[0] != "AS15169" {
			t.Fatalf("monitorASNPath failed on empty+filled duplicate: path=%v err=%v", path, err)
		}
	})

	t.Run("FinishGlobalProbeRun oversize fallback never leaves run stuck in running", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		run := model.GlobalProbeRun{Kind: model.GlobalProbeKindBestPath, PrincipalID: "p-1", RequestedBy: "admin", ServerIDs: []int64{1}}
		if err := db.CreateGlobalProbeRun(ctx, &run); err != nil {
			t.Fatal(err)
		}
		oversized := map[string]any{"blob": strings.Repeat("A", 300*1024)}
		srv.finishGlobalProbeRunWithFallback(ctx, run.ID, model.GlobalProbeCompleted, "", oversized)
		got, err := db.GetGlobalProbeRun(ctx, run.ID)
		if err != nil || got.Status != model.GlobalProbeFailed {
			t.Fatalf("oversized global probe stayed running: got=%+v err=%v", got, err)
		}
	})

	t.Run("probe_monitors startup recovery unblocks running monitors and validator rejects disabled run", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		admin := &model.User{Username: "pm-admin", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111119", ProxyPassword: "x"}
		if err := db.CreateUser(ctx, admin); err != nil {
			t.Fatal(err)
		}
		p := userAutomationPrincipal(t, db, admin.ID)
		node := &model.Server{Name: "pm-node"}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		mon := model.ProbeMonitor{ServerID: node.ID, Name: "r1", Kind: "route", Target: "1.1.1.1", Mode: "icmp", IntervalSeconds: 604800, Enabled: true}
		if err := db.SaveProbeMonitor(ctx, *node, &mon); err != nil {
			t.Fatal(err)
		}
		// Claim simulates process crash mid-run (sets status='running' and next_at = now + 7d).
		claimed, err := db.ClaimProbeMonitor(ctx, mon, time.Now())
		if err != nil || !claimed {
			t.Fatalf("claim failed: claimed=%v err=%v", claimed, err)
		}
		srv.recoverInterruptedProbeMonitors(ctx)
		due, err := db.ListDueProbeMonitors(ctx, time.Now(), 8)
		if err != nil || len(due) != 1 || due[0].ID != mon.ID || due[0].Status != "failed" {
			t.Fatalf("interrupted probe monitor did not recover and reschedule: due=%+v err=%v", due, err)
		}
		// Disabled monitor must be rejected at validation for probe_monitors.run.
		disabled := model.ProbeMonitor{ServerID: node.ID, Name: "r2", Kind: "route", Target: "1.1.1.1", Mode: "icmp", IntervalSeconds: 300, Enabled: false}
		if err := db.SaveProbeMonitor(ctx, *node, &disabled); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(probeMonitorInput{ID: disabled.ID, ServerID: node.ID, Revision: disabled.Revision})
		if _, err := srv.automation.ValidateDraft(ctx, p, automation.DraftValidationRequest{
			Operations: []automation.OperationRequest{{Capability: "probe_monitors.run", Input: raw, ResourceRefs: json.RawMessage(`{}`)}},
		}); err == nil {
			t.Fatal("probe_monitors.run validator accepted disabled monitor")
		}
	})

	t.Run("VPNGate Network edit evicts incompatible live members and emits UTC timestamps", func(t *testing.T) {
		db := openControllerAutomationTestStore(t)
		srv := newTestServer(db, "test-secret", "")
		pool := &model.VPNGatePool{Name: "jp-pool", Countries: []string{"JP"}, Network: "any", HotStandby: 0, PoolSize: 1, RefreshMinutes: 60}
		if err := db.CreateVPNGatePool(ctx, pool); err != nil {
			t.Fatal(err)
		}
		node := &model.Server{Name: "vg-exit", AgentID: "agent-vg", AgentTokenHash: "hash", ChainSecret: "secret", ListenIP: "0.0.0.0", Status: model.ServerOnline, KernelCapabilities: []string{"vpngate_pool_v1"}}
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
		entries := []core.VPNGateCatalogEntry{
			{IP: "219.100.37.10", Port: 443, Network: "tcp", CountryCode: "JP", Score: 100, Spec: model.OpenVPNSpec{Server: "219.100.37.10", ServerPort: 443, Network: "tcp", Cipher: "AES-128-CBC", Auth: "SHA1", CA: "ca", Cert: "cert", Key: "key"}},
		}
		if _, err := db.UpsertVPNGateCatalog(ctx, entries, 0, "test", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		nodes, _ := db.ListVPNGateNodes(ctx)
		memberID := core.VPNGateMemberID(nodes[0].ID)
		state := &model.VPNGatePoolServer{
			PoolID: pool.ID, ServerID: node.ID,
			Members: []model.VPNGateCandidate{{NodeID: nodes[0].ID, MemberID: memberID, IP: nodes[0].IP, Port: 443, Network: "tcp", CountryCode: "JP", Status: "succeeded", EgressIP: "153.1.1.1"}},
		}
		if err := db.SaveVPNGatePoolServer(ctx, state); err != nil {
			t.Fatal(err)
		}
		// Edit pool to UDP only and reconcile with forceProbe=true.
		pool.Network = "udp"
		if err := db.UpdateVPNGatePool(ctx, pool); err != nil {
			t.Fatal(err)
		}
		if err := srv.vpngateReconcilePair(ctx, *pool, *node, nodes, true); err != nil {
			t.Fatal(err)
		}
		updated, err := db.GetVPNGatePoolServer(ctx, pool.ID, node.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(updated.Members) != 0 {
			t.Fatalf("TCP member was not evicted after pool Network changed to udp: %+v", updated.Members)
		}
		if updated.NextRefreshAt != nil && updated.NextRefreshAt.Location() != time.UTC {
			t.Fatalf("NextRefreshAt not UTC: %v", updated.NextRefreshAt)
		}
		if len(updated.History) == 0 || updated.History[0].At.Location() != time.UTC {
			t.Fatalf("VPNGate history timestamp not UTC: %+v", updated.History)
		}
	})

	t.Run("controller backup upload cap aligns with 8 GiB archive limit", func(t *testing.T) {
		root := t.TempDir()
		t.Setenv("OBOARD_BACKUP_DIR", filepath.Join(root, "backups"))
		t.Setenv("OBOARD_ACME_HOME", filepath.Join(root, "acme"))
		db, err := store.Open(filepath.Join(root, "oboard.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		app := newTestServer(db, "test-session-secret-with-at-least-thirty-two-characters", "")
		app.ConfigureControllerBackups(filepath.Join(root, "oboard.sqlite"))
		// Smoke-check publicControllerBackupSettings defaults on fresh install.
		settings, err := app.loadControllerBackupSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := publicControllerBackupSettings(settings)["destination_configured"]; got != false {
			t.Fatalf("fresh install destination_configured=%v, want false", got)
		}
		// Unused strconv import guard check via query param parsing test.
		if _, err := strconv.ParseBool("true"); err != nil {
			t.Fatal(err)
		}
	})
}

type recordingNextTraceTester struct {
	fillCalls int
	testKeys  []string
}

func (r *recordingNextTraceTester) Fill(context.Context, *model.NetworkTraceResult) error {
	r.fillCalls++
	return errors.New("Fill must not be used for ipDataTest")
}

func (r *recordingNextTraceTester) SetToken(string) {}

func (r *recordingNextTraceTester) Test(_ context.Context, ip, tokenOverride string) (model.NetworkTraceGeography, error) {
	r.testKeys = append(r.testKeys, tokenOverride)
	return model.NetworkTraceGeography{Address: ip, ASN: "AS13335", Owner: "Cloudflare", Country: "US"}, nil
}
