package model

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// network_diagnostics_contract.json is byte-identical in the Controller and
// Agent repositories; a model change on either side must update both.
func networkDiagnosticContractSamples() map[string]any {
	issued := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	envelope := NetworkDiagnosticEnvelope{ProtocolVersion: NetworkDiagnosticProtocolVersion, OperationID: "op-1", Origin: NetworkDiagnosticOriginPlugin, RunID: "run-1", PluginID: "acme.monitor", InstanceID: 7, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}
	return map[string]any{
		"result.monitor_trace":        NetworkTraceResult{OperationID: "monitor-1", Target: "1.1.1.1", ResolvedIP: "1.1.1.1", IPFamily: NetworkFamilyIPv4, Mode: TraceModeICMP, StartedAt: issued, Reached: true, Provider: "NextTrace-API", Hops: []NetworkTraceHop{{Hop: 1, Addresses: []string{"1.1.1.1"}, Probes: []NetworkTraceProbe{{Address: "1.1.1.1", RTTMS: 3}}, Geography: []NetworkTraceGeography{{Address: "1.1.1.1", ASN: "AS13335", Owner: "Cloudflare", Country: "United States", Province: "California", City: "Los Angeles", ISP: "Cloudflare", Prefix: "1.1.1.0/24", Router: map[string][]string{"backbone": {"calibrated"}}}}}}},
		"monitor.trace":               NetworkTraceTaskPayload{NetworkDiagnosticEnvelope: NetworkDiagnosticEnvelope{ProtocolVersion: NetworkDiagnosticProtocolVersion, OperationID: "monitor-1", Origin: NetworkDiagnosticOriginMonitor, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, Target: "example.com", IPFamily: NetworkFamilyAuto, Mode: TraceModeICMP, MaxHops: 30, QueriesPerHop: 1, PerHopTimeoutMS: 1000},
		"monitor.tcp":                 NetworkTCPProbeTaskPayload{NetworkDiagnosticEnvelope: NetworkDiagnosticEnvelope{ProtocolVersion: NetworkDiagnosticProtocolVersion, OperationID: "monitor-3", Origin: NetworkDiagnosticOriginMonitor, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, Host: "proxy.example.com", Port: 8443, IPFamily: NetworkFamilyAuto, TimeoutMS: 5000},
		AgentTaskTypeGoogleRegion:     GoogleRegionTaskPayload{NetworkDiagnosticEnvelope: NetworkDiagnosticEnvelope{ProtocolVersion: NetworkDiagnosticProtocolVersion, OperationID: "monitor-2", Origin: NetworkDiagnosticOriginMonitor, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, IPFamily: NetworkFamilyIPv4},
		"result.google_region":        GoogleRegionResult{OperationID: "monitor-2", CountryCode: "CN", SentToChina: true, ResolvedIP: "142.250.4.93", StatusCode: 200},
		AgentTaskTypeNetworkPing:      NetworkPingTaskPayload{NetworkDiagnosticEnvelope: envelope, Target: "example.com", IPFamily: NetworkFamilyAuto, Count: 4, IntervalMS: 1000, TimeoutMS: 1000, PacketSize: 56},
		AgentTaskTypeNetworkTrace:     NetworkTraceTaskPayload{NetworkDiagnosticEnvelope: envelope, Target: "example.com", IPFamily: NetworkFamilyIPv4, Mode: TraceModeTCP, Port: 443, MaxHops: 20, QueriesPerHop: 3, PerHopTimeoutMS: 1000},
		AgentTaskTypeNetworkTCP:       NetworkTCPProbeTaskPayload{NetworkDiagnosticEnvelope: envelope, Host: "example.com", Port: 443, IPFamily: NetworkFamilyAuto, TimeoutMS: 3000},
		AgentTaskTypeNetworkDNS:       NetworkDNSLookupTaskPayload{NetworkDiagnosticEnvelope: envelope, Name: "example.com", RecordTypes: []string{"A", "AAAA"}, TimeoutMS: 3000},
		AgentTaskTypeNetworkHTTP:      NetworkHTTPProbeTaskPayload{NetworkDiagnosticEnvelope: envelope, URL: "https://example.com/health", Method: "GET", IPFamily: NetworkFamilyAuto, TimeoutMS: 5000, FollowRedirects: true},
		AgentTaskTypeLANRequest:       LANRequestTaskPayload{NetworkDiagnosticEnvelope: envelope, TargetID: "router_change", Scheme: LANRequestSchemeHTTP, Address: "10.10.18.1", Port: 5000, PathPrefix: "/change", SideEffect: true, Method: "POST", Path: "/change?to=b", Headers: map[string]string{"Content-Type": "application/json"}, BodyBase64: "eyJ0byI6ImIifQ==", TimeoutMS: 5000, MaxResponseBytes: LANRequestDefaultResponseBytes},
		"result.lan":                  LANRequestResult{OperationID: "op-1", TargetID: "router_change", StatusCode: 200, Headers: map[string]string{"content-type": "application/json"}, BodyBase64: "eyJzdGF0dXMiOiJvayJ9", BodyBytes: 15, DurationMS: 12.5},
		"result.ping":                 NetworkPingResult{OperationID: "op-1", Target: "example.com", ResolvedIP: "93.184.215.14", IPFamily: NetworkFamilyIPv4, Sent: 2, Received: 1, LossPercent: 50, MinRTTMS: 11.5, AvgRTTMS: 11.5, MaxRTTMS: 11.5, Samples: []NetworkPingSample{{Seq: 1, RTTMS: 11.5}, {Seq: 2, Timeout: true}}},
		"result.trace":                NetworkTraceResult{OperationID: "op-1", Target: "example.com", ResolvedIP: "93.184.215.14", IPFamily: NetworkFamilyIPv4, Mode: TraceModeTCP, Port: 443, StartedAt: issued, DurationMS: 812, Reached: true, Hops: []NetworkTraceHop{{Hop: 1, Addresses: []string{"203.0.113.1"}, Probes: []NetworkTraceProbe{{Address: "203.0.113.1", RTTMS: 1.2}, {Timeout: true}}}}},
		"result.tcp":                  NetworkTCPProbeResult{OperationID: "op-1", Host: "example.com", Port: 443, ResolvedIP: "93.184.215.14", IPFamily: NetworkFamilyIPv4, Connected: true, ConnectMS: 12.25},
		"result.dns":                  NetworkDNSLookupResult{OperationID: "op-1", Name: "example.com", Records: []NetworkDNSRecord{{Type: "A", Address: "93.184.215.14"}}, DurationMS: 4.5},
		AgentTaskTypeNetworkPingBatch: NetworkPingBatchTaskPayload{NetworkDiagnosticEnvelope: NetworkDiagnosticEnvelope{ProtocolVersion: NetworkDiagnosticProtocolVersion, OperationID: "monitor-4", Origin: NetworkDiagnosticOriginMonitor, IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)}, Mode: PingBatchModeTCP, IPFamily: NetworkFamilyIPv4, Count: 3, IntervalMS: 200, TimeoutMS: 1000, Targets: []NetworkPingBatchTarget{{ID: "target", Target: "example.com", Port: 443}, {ID: "s12", Target: "198.51.100.7", Port: 8443}}, DetectInterception: true, CanaryPort: 51234},
		"result.ping_batch":           NetworkPingBatchResult{OperationID: "monitor-4", Mode: PingBatchModeTCP, Items: []NetworkPingBatchItem{{ID: "target", Target: "example.com", ResolvedIP: "93.184.215.14", IPFamily: NetworkFamilyIPv4, Sent: 3, Received: 3, MinRTTMS: 10.5, AvgRTTMS: 11, MaxRTTMS: 12, Intercepted: true}, {ID: "s12", Target: "198.51.100.7", Code: NetworkDiagnosticCodeExpired, Error: "the batch ran out of time"}}},
		"result.http":                 NetworkHTTPProbeResult{OperationID: "op-1", URL: "https://example.com/health", FinalURL: "https://example.com/health", ResolvedIP: "93.184.215.14", StatusCode: 200, BodyBytes: 2, Timings: NetworkHTTPTimings{DNSMS: 1, ConnectMS: 10, TLSMS: 20, TTFBMS: 40, TotalMS: 41}, TLS: &NetworkHTTPTLS{Version: "TLS 1.3", ServerName: "example.com", CertExpires: issued.AddDate(0, 3, 0)}},
	}
}

func TestNetworkDiagnosticWireContract(t *testing.T) {
	encoded, err := json.MarshalIndent(networkDiagnosticContractSamples(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if os.Getenv("OBOARD_UPDATE_CONTRACT") == "1" {
		if err := os.WriteFile("testdata/network_diagnostics_contract.json", encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile("testdata/network_diagnostics_contract.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, fixture) {
		t.Fatalf("network diagnostic wire contract drifted:\n%s", encoded)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(fixture, &decoded); err != nil {
		t.Fatal(err)
	}
	for key, sample := range networkDiagnosticContractSamples() {
		target := newContractValue(sample)
		dec := json.NewDecoder(bytes.NewReader(decoded[key]))
		dec.DisallowUnknownFields()
		if err := dec.Decode(target); err != nil {
			t.Fatalf("%s: strict decode: %v", key, err)
		}
	}
}

func newContractValue(sample any) any {
	switch sample.(type) {
	case NetworkPingTaskPayload:
		return &NetworkPingTaskPayload{}
	case NetworkTraceTaskPayload:
		return &NetworkTraceTaskPayload{}
	case NetworkPingBatchTaskPayload:
		return &NetworkPingBatchTaskPayload{}
	case NetworkPingBatchResult:
		return &NetworkPingBatchResult{}
	case NetworkTCPProbeTaskPayload:
		return &NetworkTCPProbeTaskPayload{}
	case NetworkDNSLookupTaskPayload:
		return &NetworkDNSLookupTaskPayload{}
	case NetworkHTTPProbeTaskPayload:
		return &NetworkHTTPProbeTaskPayload{}
	case GoogleRegionTaskPayload:
		return &GoogleRegionTaskPayload{}
	case LANRequestTaskPayload:
		return &LANRequestTaskPayload{}
	case LANRequestResult:
		return &LANRequestResult{}
	case GoogleRegionResult:
		return &GoogleRegionResult{}
	case NetworkPingResult:
		return &NetworkPingResult{}
	case NetworkTraceResult:
		return &NetworkTraceResult{}
	case NetworkTCPProbeResult:
		return &NetworkTCPProbeResult{}
	case NetworkDNSLookupResult:
		return &NetworkDNSLookupResult{}
	default:
		return &NetworkHTTPProbeResult{}
	}
}
