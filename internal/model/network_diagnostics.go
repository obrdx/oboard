package model

import "time"

// Plugin network diagnostics are structured, signed Agent tasks. Each task
// type is one fixed operation; none of them carries a command, binary path,
// flag list or environment. The Agent executes them with native Go sockets.
const (
	AgentTaskTypeNetworkPing  = "probe_network_ping"
	AgentTaskTypeNetworkTrace = "probe_network_trace"
	AgentTaskTypeNetworkTCP   = "probe_network_tcp"
	AgentTaskTypeNetworkDNS   = "probe_network_dns"
	AgentTaskTypeNetworkHTTP  = "probe_network_http"
	// AgentTaskTypeGoogleRegion is a native IP-quality monitor operation, never
	// a plugin diagnostic: the Agent fetches one fixed Google page from this
	// server's own address and reports only the country Google assigns to it.
	AgentTaskTypeGoogleRegion = "probe_google_region"

	// AgentCapabilityNetworkDiagnostics is advertised by Agents that accept the
	// probe_network_* tasks. Per-operation capabilities say which ones this
	// platform actually implements.
	AgentCapabilityNetworkDiagnostics = "network_diagnostics_v1"
	AgentCapabilityNetworkPing        = "network_ping_v1"
	AgentCapabilityNetworkTraceICMP   = "network_trace_icmp_v1"
	AgentCapabilityNetworkTraceUDP    = "network_trace_udp_v1"
	AgentCapabilityNetworkTraceTCP    = "network_trace_tcp_v1"
	AgentCapabilityNetworkTCPProbe    = "network_tcp_probe_v1"
	AgentCapabilityNetworkDNSLookup   = "network_dns_lookup_v1"
	AgentCapabilityNetworkHTTPProbe   = "network_http_probe_v1"

	NetworkDiagnosticProtocolVersion = 1
	NetworkDiagnosticOriginPlugin    = "plugin"
	NetworkDiagnosticOriginMonitor   = "monitor"
	AgentCapabilityRouteMonitor      = "route_monitor_v1"
	AgentCapabilityGoogleRegionProbe = "google_region_probe_v1"
	// AgentCapabilityNetworkTCPMonitor is advertised by Agents that accept a
	// monitor-origin probe_network_tcp, used by Controller availability checks
	// of third-party nodes without the plugin gate.
	AgentCapabilityNetworkTCPMonitor = "network_tcp_monitor_v1"
	// AgentCapabilityLatencyProbeFamily is advertised by Agents that honor a
	// latency probe target's family when resolving and dialing.
	AgentCapabilityLatencyProbeFamily = "latency_probe_family_v1"

	NetworkFamilyAuto = "auto"
	NetworkFamilyIPv4 = "ipv4"
	NetworkFamilyIPv6 = "ipv6"

	TraceModeICMP = "icmp"
	TraceModeUDP  = "udp"
	TraceModeTCP  = "tcp"
)

// Bounds shared by Controller validation and Agent validation.
const (
	PingMaxCount          = 10
	PingMinIntervalMS     = 200
	PingMaxIntervalMS     = 2000
	PingMinTimeoutMS      = 100
	PingMaxTimeoutMS      = 5000
	PingMaxPacketSize     = 1400
	TraceMaxHops          = 30
	TraceMaxQueriesPerHop = 3
	TraceMinHopTimeoutMS  = 100
	TraceMaxHopTimeoutMS  = 3000
	TraceMaxDurationMS    = 30000
	TCPProbeMaxTimeoutMS  = 10000
	DNSLookupMaxTimeoutMS = 10000
	HTTPProbeMaxTimeoutMS = 15000
	HTTPProbeMaxRedirects = 3
	NetworkTargetMaxBytes = 253
	NetworkURLMaxBytes    = 2048
	// NetworkDiagnosticMaxDurationMS bounds how long any one diagnostic task
	// can occupy an Agent.
	NetworkDiagnosticMaxDurationMS = 35000
)

// NetworkDiagnosticEnvelope is embedded in every probe_network_* payload.
type NetworkDiagnosticEnvelope struct {
	ProtocolVersion int       `json:"protocol_version"`
	OperationID     string    `json:"operation_id"`
	Origin          string    `json:"origin"`
	RunID           string    `json:"run_id"`
	PluginID        string    `json:"plugin_id"`
	InstanceID      int64     `json:"instance_id"`
	IssuedAt        time.Time `json:"issued_at"`
	// ExpiresAt is the latest time the Agent may start the operation. An
	// operation that could not start in time is refused, never queued.
	ExpiresAt time.Time `json:"expires_at"`
}

type NetworkPingTaskPayload struct {
	NetworkDiagnosticEnvelope
	Target     string `json:"target"`
	IPFamily   string `json:"ip_family"`
	Count      int    `json:"count"`
	IntervalMS int    `json:"interval_ms"`
	TimeoutMS  int    `json:"timeout_ms"`
	PacketSize int    `json:"packet_size"`
}

type NetworkTraceTaskPayload struct {
	NetworkDiagnosticEnvelope
	Target          string `json:"target"`
	IPFamily        string `json:"ip_family"`
	Mode            string `json:"mode"`
	Port            int    `json:"port,omitempty"`
	MaxHops         int    `json:"max_hops"`
	QueriesPerHop   int    `json:"queries_per_hop"`
	PerHopTimeoutMS int    `json:"per_hop_timeout_ms"`
}

type NetworkTCPProbeTaskPayload struct {
	NetworkDiagnosticEnvelope
	Host      string `json:"host"`
	Port      int    `json:"port"`
	IPFamily  string `json:"ip_family"`
	TimeoutMS int    `json:"timeout_ms"`
}

type NetworkDNSLookupTaskPayload struct {
	NetworkDiagnosticEnvelope
	Name        string   `json:"name"`
	RecordTypes []string `json:"record_types"`
	TimeoutMS   int      `json:"timeout_ms"`
}

type NetworkHTTPProbeTaskPayload struct {
	NetworkDiagnosticEnvelope
	URL             string `json:"url"`
	Method          string `json:"method"`
	IPFamily        string `json:"ip_family"`
	TimeoutMS       int    `json:"timeout_ms"`
	FollowRedirects bool   `json:"follow_redirects"`
}

// Results. Every result carries operation_id so the Controller can bind it to
// the task it issued. Failure results use {"code","error"}.
type NetworkPingSample struct {
	Seq     int     `json:"seq"`
	RTTMS   float64 `json:"rtt_ms,omitempty"`
	Timeout bool    `json:"timeout"`
}

type NetworkPingResult struct {
	OperationID string              `json:"operation_id"`
	Target      string              `json:"target"`
	ResolvedIP  string              `json:"resolved_ip"`
	IPFamily    string              `json:"ip_family"`
	Sent        int                 `json:"sent"`
	Received    int                 `json:"received"`
	LossPercent float64             `json:"loss_percent"`
	MinRTTMS    float64             `json:"min_rtt_ms"`
	AvgRTTMS    float64             `json:"avg_rtt_ms"`
	MaxRTTMS    float64             `json:"max_rtt_ms"`
	Samples     []NetworkPingSample `json:"samples"`
}

type NetworkTraceProbe struct {
	Address string  `json:"address,omitempty"`
	RTTMS   float64 `json:"rtt_ms,omitempty"`
	Timeout bool    `json:"timeout"`
}

type NetworkTraceHop struct {
	Geography []NetworkTraceGeography `json:"geography,omitempty"`
	Hop       int                     `json:"hop"`
	Addresses []string                `json:"addresses"`
	Probes    []NetworkTraceProbe     `json:"probes"`
}

type NetworkTraceResult struct {
	Provider       string            `json:"provider,omitempty"`
	GeographyError string            `json:"geography_error,omitempty"`
	OperationID    string            `json:"operation_id"`
	Target         string            `json:"target"`
	ResolvedIP     string            `json:"resolved_ip"`
	IPFamily       string            `json:"ip_family"`
	Mode           string            `json:"mode"`
	Port           int               `json:"port,omitempty"`
	StartedAt      time.Time         `json:"started_at"`
	DurationMS     int64             `json:"duration_ms"`
	Reached        bool              `json:"reached"`
	Truncated      bool              `json:"truncated"`
	Hops           []NetworkTraceHop `json:"hops"`
}

type NetworkTraceGeography struct {
	Address  string              `json:"address"`
	ASN      string              `json:"asn,omitempty"`
	Owner    string              `json:"owner,omitempty"`
	ISP      string              `json:"isp,omitempty"`
	Country  string              `json:"country,omitempty"`
	Province string              `json:"province,omitempty"`
	City     string              `json:"city,omitempty"`
	Prefix   string              `json:"prefix,omitempty"`
	Router   map[string][]string `json:"router,omitempty"`
	// Source is a Controller-side annotation added after the Agent report
	// arrives: empty for Agent NextTrace data, "nexttrace_controller" or an
	// ipdata provider name for hops the Controller filled. Agents never send it.
	Source string `json:"source,omitempty"`
}

type NetworkTCPProbeResult struct {
	OperationID string  `json:"operation_id"`
	Host        string  `json:"host"`
	Port        int     `json:"port"`
	ResolvedIP  string  `json:"resolved_ip,omitempty"`
	IPFamily    string  `json:"ip_family,omitempty"`
	Connected   bool    `json:"connected"`
	ConnectMS   float64 `json:"connect_ms,omitempty"`
	ErrorClass  string  `json:"error_class,omitempty"`
}

type NetworkDNSRecord struct {
	Type    string `json:"type"`
	Address string `json:"address"`
}

type NetworkDNSLookupResult struct {
	OperationID string             `json:"operation_id"`
	Name        string             `json:"name"`
	Records     []NetworkDNSRecord `json:"records"`
	DurationMS  float64            `json:"duration_ms"`
	ErrorClass  string             `json:"error_class,omitempty"`
}

type NetworkHTTPTimings struct {
	DNSMS     float64 `json:"dns_ms"`
	ConnectMS float64 `json:"connect_ms"`
	TLSMS     float64 `json:"tls_ms"`
	TTFBMS    float64 `json:"ttfb_ms"`
	TotalMS   float64 `json:"total_ms"`
}

type NetworkHTTPTLS struct {
	Version     string    `json:"version"`
	ServerName  string    `json:"server_name"`
	CertExpires time.Time `json:"cert_not_after"`
}

type NetworkHTTPProbeResult struct {
	OperationID string             `json:"operation_id"`
	URL         string             `json:"url"`
	FinalURL    string             `json:"final_url,omitempty"`
	ResolvedIP  string             `json:"resolved_ip,omitempty"`
	StatusCode  int                `json:"status_code,omitempty"`
	Redirects   int                `json:"redirects"`
	BodyBytes   int64              `json:"body_bytes"`
	Timings     NetworkHTTPTimings `json:"timings"`
	TLS         *NetworkHTTPTLS    `json:"tls,omitempty"`
	ErrorClass  string             `json:"error_class,omitempty"`
}

// GoogleRegionTaskPayload carries no URL, host or header: the probed page is
// fixed in the Agent. Only the monitor origin may issue it.
type GoogleRegionTaskPayload struct {
	NetworkDiagnosticEnvelope
	IPFamily string `json:"ip_family"`
}

// GoogleRegionResult reports the two-letter country Google serves this
// address as. SentToChina is true when that country is CN, the condition
// operators call "送中".
type GoogleRegionResult struct {
	OperationID string `json:"operation_id"`
	CountryCode string `json:"country_code,omitempty"`
	SentToChina bool   `json:"sent_to_china"`
	ResolvedIP  string `json:"resolved_ip,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	ErrorClass  string `json:"error_class,omitempty"`
}

// Diagnostic failure codes reported by the Agent in {"code": ...}.
const (
	NetworkDiagnosticCodeInvalidInput     = "invalid_input"
	NetworkDiagnosticCodeExpired          = "expired"
	NetworkDiagnosticCodeLocalGateDenied  = "agent_local_gate_denied"
	NetworkDiagnosticCodeUnsupported      = "unsupported"
	NetworkDiagnosticCodeTargetNotAllowed = "target_not_allowed"
	NetworkDiagnosticCodeResolveFailed    = "resolve_failed"
	NetworkDiagnosticCodeFailed           = "failed"
)

// Batch ping is a native, monitor-origin-only operation used by one-shot
// global probes: one task measures up to PingBatchMaxTargets targets with
// bounded concurrency and returns per-target summaries without samples.
const (
	AgentTaskTypeNetworkPingBatch   = "probe_network_ping_batch"
	AgentCapabilityNetworkPingBatch = "network_ping_batch_v1"
	// AgentCapabilityNetworkPingIntercept is advertised by Agents that accept
	// detect_interception and canary_port on a batch ping and report a target
	// answered by a local or transparent proxy instead of the real host.
	AgentCapabilityNetworkPingIntercept = "network_ping_intercept_v1"

	PingBatchModeICMP = "icmp"
	PingBatchModeTCP  = "tcp"

	PingBatchMaxTargets     = 64
	PingBatchConcurrency    = 8
	PingBatchMaxCount       = 5
	PingBatchMaxTargetIDLen = 64
	// PingBatchMaxDurationMS bounds the worst case of the whole batch:
	// ceil(len(targets)/PingBatchConcurrency) waves of count*(interval+timeout).
	PingBatchMaxDurationMS = 45000
)

type NetworkPingBatchTarget struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	Port   int    `json:"port,omitempty"`
}

type NetworkPingBatchTaskPayload struct {
	NetworkDiagnosticEnvelope
	Mode       string                   `json:"mode"`
	IPFamily   string                   `json:"ip_family"`
	Count      int                      `json:"count"`
	IntervalMS int                      `json:"interval_ms"`
	TimeoutMS  int                      `json:"timeout_ms"`
	Targets    []NetworkPingBatchTarget `json:"targets"`
	// DetectInterception adds one check per answering target: an ICMP echo
	// with TTL 1 (a remote host can never answer it), or for TCP a connect to
	// CanaryPort (a closed port a transparent proxy still accepts).
	DetectInterception bool `json:"detect_interception,omitempty"`
	CanaryPort         int  `json:"canary_port,omitempty"`
}

// NetworkPingBatchItem is one target's summary. Code/Error are set when the
// target could not be measured at all (invalid, not allowed, unresolved,
// out of time); a measured target with full loss has no code.
type NetworkPingBatchItem struct {
	ID          string  `json:"id"`
	Target      string  `json:"target"`
	ResolvedIP  string  `json:"resolved_ip,omitempty"`
	IPFamily    string  `json:"ip_family,omitempty"`
	Sent        int     `json:"sent"`
	Received    int     `json:"received"`
	LossPercent float64 `json:"loss_percent"`
	MinRTTMS    float64 `json:"min_rtt_ms"`
	AvgRTTMS    float64 `json:"avg_rtt_ms"`
	MaxRTTMS    float64 `json:"max_rtt_ms"`
	// Intercepted is true when the interception check showed the answers did
	// not come from the real target; the RTT figures are then meaningless.
	Intercepted bool   `json:"intercepted,omitempty"`
	Code        string `json:"code,omitempty"`
	Error       string `json:"error,omitempty"`
}

type NetworkPingBatchResult struct {
	OperationID string                 `json:"operation_id"`
	Mode        string                 `json:"mode"`
	Items       []NetworkPingBatchItem `json:"items"`
}
