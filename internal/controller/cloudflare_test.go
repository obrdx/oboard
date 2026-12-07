package controller

import (
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestDNSInboundTargets(t *testing.T) {
	server := model.Server{PublicIPv4: "203.0.113.10", PublicIPv6: "2001:db8::10"}
	tests := []struct {
		name      string
		inbound   model.Inbound
		want      []dnsRecordTarget
		wantError string
	}{
		{name: "server dual stack", inbound: model.Inbound{DNSDomain: "entry.example.com", DNSRecordTypes: "both"}, want: []dnsRecordTarget{{Type: "A", Content: "203.0.113.10"}, {Type: "AAAA", Content: "2001:db8::10"}}},
		{name: "custom ipv4", inbound: model.Inbound{DNSDomain: "entry.example.com", ExternalIP: "198.51.100.8", DNSRecordTypes: "a"}, want: []dnsRecordTarget{{Type: "A", Content: "198.51.100.8"}}},
		{name: "custom domain is rejected because record families cannot be verified", inbound: model.Inbound{DNSDomain: "entry.example.com", ExternalIP: "origin.example.net", DNSRecordTypes: "both"}, wantError: "无法验证监听家族"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := dnsInboundTargets(server, tt.inbound)
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("error=%v, want substring %q", err, tt.wantError)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("targets = %#v, want %#v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("target %d = %#v, want %#v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestDNSInboundTargetsPublishOnlyListenedFamilies(t *testing.T) {
	server := model.Server{ID: 1, PublicIPv4: "203.0.113.10", PublicIPv6: "2001:db8::10", InterfaceIPv6: "2001:db8::11", ListenMode: model.ListenModeIPv4Only}
	inbound := model.Inbound{ListenIP: "0.0.0.0", DNSDomain: "entry.example.com", DNSRecordTypes: "both"}
	got, err := dnsInboundTargets(server, inbound)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (dnsRecordTarget{Type: "A", Content: server.PublicIPv4}) {
		t.Fatalf("IPv4-only listener targets = %#v", got)
	}
	inbound.ExternalIP = "origin.example.net"
	if targets, domainErr := dnsInboundTargets(server, inbound); domainErr == nil || len(targets) != 0 || !strings.Contains(domainErr.Error(), "无法验证监听家族") {
		t.Fatalf("IPv4-only custom-domain target leaked through CNAME: targets=%#v err=%v", targets, domainErr)
	}
	inbound.ExternalIP = ""
	server.PublicIPv6 = ""
	server.ListenMode = model.ListenModeDual
	got, err = dnsInboundTargets(server, inbound)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1] != (dnsRecordTarget{Type: "AAAA", Content: server.InterfaceIPv6}) {
		t.Fatalf("dual listener with interface IPv6 targets = %#v", got)
	}
}

func TestSelectDNSCredentialZonePrefersBoundServer(t *testing.T) {
	serverID := int64(7)
	credential := model.DNSCredential{Zones: []model.DNSCredentialZone{
		{ID: 1, ZoneName: "example.com"},
		{ID: 2, ZoneName: "oboard.proxy"},
		{ID: 3, ZoneName: "oboard.proxy", ServerID: &serverID},
	}}
	zone, err := selectDNSCredentialZone(credential, "entry.oboard.proxy", serverID)
	if err != nil || zone.ID != 3 {
		t.Fatalf("bound zone=%#v err=%v", zone, err)
	}
	zone, err = selectDNSCredentialZone(credential, "www.example.com", 99)
	if err != nil || zone.ID != 1 {
		t.Fatalf("fallback zone=%#v err=%v", zone, err)
	}
}
