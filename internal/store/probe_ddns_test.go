package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestProbeDDNSMigratesPreviousInbound(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ddns.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "edge", PublicIPv4: "203.0.113.10", PublicIPv6: "2001:db8::10"}
	if err = db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	verified := time.Now().UTC()
	credential := &model.DNSCredential{Name: "cf", Provider: model.DNSProviderCloudflare, Enabled: true, VerifiedAt: &verified, ConfigEncrypted: "enc", Zones: []model.DNSCredentialZone{{ZoneName: "example.com", ProviderZoneID: "zone"}}}
	if err = db.CreateDNSCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	otherCredential := &model.DNSCredential{Name: "other", Provider: model.DNSProviderCloudflare, Enabled: true, VerifiedAt: &verified, ConfigEncrypted: "enc", Zones: []model.DNSCredentialZone{{ZoneName: "example.net", ProviderZoneID: "zone2"}}}
	if err = db.CreateDNSCredential(ctx, otherCredential); err != nil {
		t.Fatal(err)
	}
	sharedA := &model.Inbound{ServerID: server.ID, Name: "入口 A", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true, DNSSyncEnabled: true, DNSCredentialID: &credential.ID, DNSDomain: "Edge.Example.com", DNSRecordTypes: "a", EntryIPMode: model.EntryIPModeAuto}
	sharedB := &model.Inbound{ServerID: server.ID, Name: "入口 B", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 444, ConfigJSON: "{}", Enabled: false, DNSSyncEnabled: true, DNSCredentialID: &credential.ID, DNSDomain: "edge.example.com.", DNSRecordTypes: "aaaa", DNSProxyEnabled: true, EntryIPMode: model.EntryIPModeIPv6}
	plain := &model.Inbound{ServerID: server.ID, Name: "静态", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 445, ConfigJSON: "{}", Enabled: true}
	broken := &model.Inbound{ServerID: server.ID, Name: "缺域名", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 446, ConfigJSON: "{}", Enabled: true, DNSCredentialID: &otherCredential.ID}
	for _, inbound := range []*model.Inbound{sharedA, sharedB, plain, broken} {
		if err = db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.db.Exec(`update inbounds set ddns_enabled=1, ddns_interval_seconds=900 where id in (?,?)`, sharedA.ID, sharedB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec(`update inbounds set ddns_enabled=1, ddns_interval_seconds=300, dns_domain='' where id=?`, broken.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec(`drop trigger if exists config_rev_inbounds_update`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec(`drop trigger if exists routing_rev_inbounds_update`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec(`alter table inbounds drop column ddns_record_id`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec(`drop table probe_ddns_records`); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := db.ListProbeDDNS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("records=%d", len(records))
	}
	record := records[0]
	if record.ServerID != server.ID || record.Domain != "edge.example.com" || record.RecordTypes != "both" || !record.ProxyEnabled || record.IntervalSeconds != 900 || !record.Enabled {
		t.Fatalf("record=%+v", record)
	}
	if record.DNSCredentialID == nil || *record.DNSCredentialID != credential.ID || record.InterfaceAddress != "" {
		t.Fatalf("binding=%+v", record)
	}
	inbounds, err := db.ListInbounds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]model.Inbound{}
	for _, inbound := range inbounds {
		byID[inbound.ID] = inbound
	}
	for _, id := range []int64{sharedA.ID, sharedB.ID} {
		got := byID[id]
		if got.DDNSRecordID == nil || *got.DDNSRecordID != record.ID || got.DDNSDomain != record.Domain {
			t.Fatalf("inbound %d not linked: %+v", id, got)
		}
	}
	if byID[plain.ID].DDNSRecordID != nil || byID[broken.ID].DDNSRecordID != nil {
		t.Fatalf("unrelated inbounds linked: %+v %+v", byID[plain.ID], byID[broken.ID])
	}
	var stillOn int
	if err = db.db.QueryRow(`select count(*) from inbounds where ddns_enabled=1`).Scan(&stillOn); err != nil {
		t.Fatal(err)
	}
	if stillOn != 0 {
		t.Fatalf("old DDNS flag still set: %d", stillOn)
	}
	if current, err := db.GetServer(ctx, server.ID); err != nil || current.Name != server.Name {
		t.Fatalf("server changed: %+v %v", current, err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	again, err := db.ListProbeDDNS(ctx)
	if err != nil || len(again) != 1 || again[0].ID != record.ID || again[0].Revision != record.Revision {
		t.Fatalf("reopen=%+v %v", again, err)
	}
}

func TestProbeDDNSPrefixOwnershipPreviousSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "previous.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	node := &model.Server{Name: "edge"}
	if err = db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	cred := &model.DNSCredential{Name: "cf", Provider: model.DNSProviderCloudflare, Enabled: true, ConfigEncrypted: "enc", Zones: []model.DNSCredentialZone{{ZoneName: "example.com", ProviderZoneID: "zone"}}}
	if err = db.CreateDNSCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	record := model.ProbeDDNSRecord{ServerID: node.ID, Name: "carrier", DNSCredentialID: &cred.ID, Domain: "a.example.com", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeDDNS(ctx, *node, &record); err != nil {
		t.Fatal(err)
	}
	if err = db.UpsertDNSRecordMetadata(ctx, cred.Zones[0].ID, model.DNSRecord{ID: "remote", ServerID: &node.ID, Comment: "OBoard: DDNS carrier / 服务器 edge"}); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"alter table probe_ddns_records drop column interface_prefix",
		"alter table dns_record_metadata drop column probe_ddns_id",
		"create unique index idx_probe_ddns_server_domain on probe_ddns_records(server_id,domain)",
	} {
		if _, err = db.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := db.ListDNSRecordMetadata(ctx, cred.Zones[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if owner := metadata["remote"].ProbeDDNSID; owner == nil || *owner != record.ID {
		t.Fatalf("ownership not migrated: %+v", metadata)
	}
	got, err := db.GetProbeDDNS(ctx, record.ID)
	if err != nil || got.InterfacePrefix != "" {
		t.Fatalf("old record=%+v err=%v", got, err)
	}
	other := record
	other.ID = 0
	other.Name = "other"
	other.InterfaceName = "eth0"
	other.InterfacePrefix = "203.0.113.9/24"
	if err = db.SaveProbeDDNS(ctx, *node, &other); err != nil {
		t.Fatal(err)
	}
	if other.InterfacePrefix != "203.0.113.0/24" {
		t.Fatal(other.InterfacePrefix)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err = db.GetProbeDDNS(ctx, other.ID)
	if err != nil || got.InterfacePrefix != other.InterfacePrefix {
		t.Fatalf("prefix lost: %+v %v", got, err)
	}
	metadata, err = db.ListDNSRecordMetadata(ctx, cred.Zones[0].ID)
	if err != nil || metadata["remote"].ProbeDDNSID == nil || *metadata["remote"].ProbeDDNSID != record.ID {
		t.Fatalf("ownership changed: %+v %v", metadata, err)
	}
}

func TestProbeDDNSLineColumnPreviousSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "previous-line.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	node := &model.Server{Name: "edge"}
	if err = db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	cred := &model.DNSCredential{Name: "hw", Provider: model.DNSProviderHuaweiCloud, Enabled: true, ConfigEncrypted: "enc", Zones: []model.DNSCredentialZone{{ZoneName: "example.com", ProviderZoneID: "zone"}}}
	if err = db.CreateDNSCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	existing := model.ProbeDDNSRecord{ServerID: node.ID, Name: "default", DNSCredentialID: &cred.ID, Domain: "a.example.com", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeDDNS(ctx, *node, &existing); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.Exec("alter table probe_ddns_records drop column line"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.GetProbeDDNS(ctx, existing.ID)
	if err != nil || got.Line != "" {
		t.Fatalf("migrated existing=%+v err=%v", got, err)
	}
	telecom := model.ProbeDDNSRecord{ServerID: node.ID, Name: "telecom", DNSCredentialID: &cred.ID, Domain: "a.example.com", Line: "Dianxin", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeDDNS(ctx, *node, &telecom); err != nil {
		t.Fatal(err)
	}
	defaultAlias := model.ProbeDDNSRecord{ServerID: node.ID, Name: "default-explicit", DNSCredentialID: &cred.ID, Domain: "a.example.com", Line: model.HuaweiDNSDefaultLine, RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeDDNS(ctx, *node, &defaultAlias); err != nil {
		t.Fatal(err)
	}
	if defaultAlias.Line != "" {
		t.Fatalf("default_view did not normalize to empty: %q", defaultAlias.Line)
	}
	for _, alias := range []string{model.AliDNSDefaultLine, model.TencentDNSDefaultLine} {
		rec := model.ProbeDDNSRecord{ServerID: node.ID, Name: "alias-" + alias, DNSCredentialID: &cred.ID, Domain: "a.example.com", Line: alias, RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
		if err = db.SaveProbeDDNS(ctx, *node, &rec); err != nil {
			t.Fatalf("alias %q failed: %v", alias, err)
		}
		if rec.Line != "" {
			t.Fatalf("alias %q did not normalize to empty: %q", alias, rec.Line)
		}
	}
	dnspodLine := model.ProbeDDNSRecord{ServerID: node.ID, Name: "dnspod-dx", DNSCredentialID: &cred.ID, Domain: "a.example.com", Line: "电信", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeDDNS(ctx, *node, &dnspodLine); err != nil {
		t.Fatalf("dnspod line failed: %v", err)
	}
	dnspodLineID := model.ProbeDDNSRecord{ServerID: node.ID, Name: "dnspod-sub", DNSCredentialID: &cred.ID, Domain: "a.example.com", Line: "10=0-1", RecordTypes: "a", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeDDNS(ctx, *node, &dnspodLineID); err != nil {
		t.Fatalf("dnspod line id failed: %v", err)
	}
	invalid := telecom
	invalid.ID = 0
	invalid.Line = "Dianxin bad/line"
	if err = db.SaveProbeDDNS(ctx, *node, &invalid); err == nil {
		t.Fatal("invalid line accepted")
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	gotTelecom, err := db.GetProbeDDNS(ctx, telecom.ID)
	if err != nil || gotTelecom.Line != "Dianxin" {
		t.Fatalf("reopened telecom=%+v err=%v", gotTelecom, err)
	}
	gotPod, err := db.GetProbeDDNS(ctx, dnspodLine.ID)
	if err != nil || gotPod.Line != "电信" {
		t.Fatalf("reopened dnspod=%+v err=%v", gotPod, err)
	}
	gotPodID, err := db.GetProbeDDNS(ctx, dnspodLineID.ID)
	if err != nil || gotPodID.Line != "10=0-1" {
		t.Fatalf("reopened dnspod id=%+v err=%v", gotPodID, err)
	}
}
