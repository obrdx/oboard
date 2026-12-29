package model

import "time"

const (
	AgentTaskTypeCFMeshManage         = "cf_mesh_manage"
	AgentTaskTypeProbeMeshLink        = "probe_mesh_link"
	AgentCapabilityCFMesh             = "cf_mesh_v1"
	AgentCapabilityCFMeshInstaller    = "cf_mesh_installer_v1"
	AgentCapabilityCFMeshClientManage = "cf_mesh_client_manage_v1"
	AgentCapabilityCFMeshLatency      = "cf_mesh_latency_v1"
	KernelCapabilityMeshOutboundProbe = "mesh_outbound_probe_v1"

	InterconnectProviderCloudflareMesh = "cloudflare_mesh"
	DefaultCFMeshCIDR                  = "100.96.0.0/12"
	CFMeshChannelStable                = "stable"
	CFMeshChannelBeta                  = "beta"
	CFMeshMemoryLimitMinMB             = 128
	CFMeshMemoryLimitMaxMB             = 8192
	CFMeshMemoryLimitRecommendedMB     = 384
)

const (
	CFMeshActionEnvCheck             = "env_check"
	CFMeshActionInstall              = "install"
	CFMeshActionUpgradeClient        = "upgrade_client"
	CFMeshActionConfigureMemoryGuard = "configure_memory_guard"
	CFMeshActionRegister             = "register"
	CFMeshActionConnect              = "connect"
	CFMeshActionStatus               = "status"
	CFMeshActionDisconnect           = "disconnect"
	CFMeshActionRemove               = "remove"
	CFMeshActionReconcile            = "reconcile"
)

const (
	CFMeshFailureMissingDependency    = "missing_dependency"
	CFMeshFailureInstallFailed        = "install_failed"
	CFMeshFailureInstallerUnavailable = "installer_unavailable"
	CFMeshFailureAptBusy              = "apt_busy"
	CFMeshFailureAptSignatureFailed   = "apt_signature_failed"
	CFMeshFailureCreateNodeFailed     = "create_node_failed"
	CFMeshFailureCreateNodeUncertain  = "create_node_reconcile_required"
	CFMeshFailureCreateNodeAmbiguous  = "create_node_ambiguous"
	CFMeshFailureFetchTokenFailed     = "fetch_token_failed"
	CFMeshFailureRegisterFailed       = "register_failed"
	CFMeshFailureRouteVerification    = "route_verification_failed"
	CFMeshFailureConflict             = "conflict"
	CFMeshFailureUnsupportedSystem    = "unsupported_system"
	CFMeshFailurePermissionDenied     = "permission_denied"
)

const (
	InterconnectNetworkStatusPending  = "pending"
	InterconnectNetworkStatusReady    = "ready"
	InterconnectNetworkStatusConflict = "conflict"
	InterconnectNetworkStatusError    = "error"
)

const (
	MeshDesiredInactive = "inactive"
	MeshDesiredActive   = "active"
	MeshDesiredDisabled = "disabled"
	MeshDesiredRemoving = "removing"
)

const (
	MeshActivationInactive       = "inactive"
	MeshActivationActivating     = "activating"
	MeshActivationActive         = "active"
	MeshActivationDisabled       = "disabled"
	MeshActivationDisablePending = "disable_pending"
	MeshActivationRemoving       = "removing"
	MeshActivationError          = "error"
)

const (
	MeshConnectionUnknown      = "unknown"
	MeshConnectionConnected    = "connected"
	MeshConnectionDisconnected = "disconnected"
	MeshConnectionError        = "error"
)

const (
	MeshOperationKindActivate             = "activate"
	MeshOperationKindDeactivate           = "deactivate"
	MeshOperationKindRemove               = "remove"
	MeshOperationKindProbeLink            = "probe_link"
	MeshOperationKindReconcile            = "reconcile"
	MeshOperationKindUpgradeClient        = "upgrade_client"
	MeshOperationKindConfigureMemoryGuard = "configure_memory_guard"
)

const (
	MeshOperationStatusPending   = "pending"
	MeshOperationStatusRunning   = "running"
	MeshOperationStatusWaiting   = "waiting"
	MeshOperationStatusSucceeded = "succeeded"
	MeshOperationStatusFailed    = "failed"
	MeshOperationStatusCancelled = "cancelled"
)

const (
	MeshStageEnvCheck             = "env_check"
	MeshStageCreateNode           = "create_node"
	MeshStageFetchToken           = "fetch_token"
	MeshStageInstall              = "install_client"
	MeshStageUpgradeClient        = "upgrade_client"
	MeshStageConfigureMemoryGuard = "configure_memory_guard"
	MeshStageRegister             = "register_node"
	MeshStageConnect              = "connect"
	MeshStageVerifyState          = "verify_state"
	MeshStageCompleted            = "completed"
	MeshStageWaitingAgent         = "waiting_agent"
	MeshStageCleaningUp           = "cleaning_up"
	MeshStageFailed               = "failed"
)

type StepInterconnectConfig struct {
	Type      string `json:"type"`
	NetworkID int64  `json:"network_id"`
}

type InterconnectManagedScope struct {
	ManageDeviceProfile  bool   `json:"manage_device_profile"`
	ManageConnectivity   bool   `json:"manage_connectivity"`
	ManageGatewayProxy   bool   `json:"manage_gateway_proxy"`
	ManageGatewayPolicy  bool   `json:"manage_gateway_policy"`
	TOSAccepted          bool   `json:"tos_accepted"`
	ClientChannel        string `json:"client_channel,omitempty"`
	WarpMemoryLimitMB    int    `json:"warp_memory_limit_mb,omitempty"`
	DeviceProfileID      string `json:"device_profile_id,omitempty"`
	DeviceProfileName    string `json:"device_profile_name,omitempty"`
	GatewayRuleID        string `json:"gateway_rule_id,omitempty"`
	GatewayRuleName      string `json:"gateway_rule_name,omitempty"`
	AdoptedConnectivity  bool   `json:"adopted_connectivity,omitempty"`
	AdoptedGatewayProxy  bool   `json:"adopted_gateway_proxy,omitempty"`
}

type InterconnectNetwork struct {
	ID              int64                    `json:"id"`
	Name            string                   `json:"name"`
	Provider        string                   `json:"provider"`
	AccountID       string                   `json:"account_id"`
	Organization    string                   `json:"organization"`
	TokenEncrypted  string                   `json:"-"`
	TokenConfigured bool                     `json:"token_configured"`
	MeshCIDR        string                   `json:"mesh_cidr"`
	ManagedScope    InterconnectManagedScope `json:"managed_scope"`
	Status          string                   `json:"status"`
	LastCheckedAt   *time.Time               `json:"last_checked_at,omitempty"`
	LastError       string                   `json:"last_error,omitempty"`
	MemberCount     int                      `json:"member_count,omitempty"`
	ActiveCount     int                      `json:"active_count,omitempty"`
	CreatedAt       time.Time                `json:"created_at"`
	UpdatedAt       time.Time                `json:"updated_at"`
}

type ServerMeshMember struct {
	ServerID            int64      `json:"server_id"`
	ServerName          string     `json:"server_name,omitempty"`
	NetworkID           int64      `json:"network_id"`
	NetworkName         string     `json:"network_name,omitempty"`
	Organization        string     `json:"organization,omitempty"`
	DesiredState        string     `json:"desired_state"`
	ActivationState     string     `json:"activation_state"`
	CFNodeID            string     `json:"cf_node_id,omitempty"`
	CFNodeName          string     `json:"cf_node_name,omitempty"`
	ActualIdentity      string     `json:"actual_identity,omitempty"`
	MeshIP                string     `json:"mesh_ip,omitempty"`
	MeshIPv6              string     `json:"mesh_ipv6,omitempty"`
	MeshInterface         string     `json:"mesh_interface,omitempty"`
	ClientVersion         string     `json:"client_version,omitempty"`
	ClientChannel         string     `json:"client_channel,omitempty"`
	WarpMemoryBytes       int64      `json:"warp_memory_bytes,omitempty"`
	WarpRSSBytes          int64      `json:"warp_rss_bytes,omitempty"`
	WarpSwapBytes         int64      `json:"warp_swap_bytes,omitempty"`
	WarpMemoryLimitMB     int        `json:"warp_memory_limit_mb,omitempty"`
	ConfigGeneration      int64      `json:"config_generation"`
	ConnectionState     string     `json:"connection_state"`
	Online              bool       `json:"online"`
	ReportStale         bool       `json:"report_stale"`
	RouteVerified       bool       `json:"route_verified"`
	DNSVerified         bool       `json:"dns_verified"`
	DistroSupported     bool       `json:"distro_supported"`
	UnsupportedReason   string     `json:"unsupported_reason,omitempty"`
	ConflictReason      string     `json:"conflict_reason,omitempty"`
	ReferenceCount      int        `json:"reference_count"`
	PendingCloudCleanup bool       `json:"pending_cloud_cleanup,omitempty"`
	LastReportedAt       *time.Time `json:"last_reported_at,omitempty"`
	LastCheckedAt        *time.Time `json:"last_checked_at,omitempty"`
	LastError            string     `json:"last_error,omitempty"`
	FailureCode           string     `json:"failure_code,omitempty"`
	FailedStage           string     `json:"failed_stage,omitempty"`
	Retryable             bool       `json:"retryable"`
	InstallerReady        bool       `json:"installer_ready"`
	PeerVerificationState string     `json:"peer_verification_state,omitempty"`
	ActiveOperationID     string     `json:"active_operation_id,omitempty"`
	ActiveOperationStage string     `json:"active_operation_stage,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	UpdatedAt            time.Time  `json:"updated_at"`
}

type MeshOperationStep struct {
	Stage       string `json:"stage"`
	Status      string `json:"status"`
	Message     string `json:"message,omitempty"`
	Error       string `json:"error,omitempty"`
	StartedAt   string `json:"started_at,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
}

type MeshOperation struct {
	ID             string              `json:"id"`
	Kind           string              `json:"kind"`
	NetworkID      int64               `json:"network_id"`
	ServerID       int64               `json:"server_id"`
	TargetServerID int64               `json:"target_server_id,omitempty"`
	Stage          string              `json:"stage"`
	Status         string              `json:"status"`
	CFNodeID       string              `json:"cf_node_id,omitempty"`
	AgentTaskID    int64               `json:"agent_task_id,omitempty"`
	Steps          []MeshOperationStep `json:"steps"`
	AttemptCount   int                 `json:"attempt_count"`
	LastError      string              `json:"last_error,omitempty"`
	FailureCode    string              `json:"failure_code,omitempty"`
	FailedStage    string              `json:"failed_stage,omitempty"`
	Retryable      bool                `json:"retryable"`
	CleanupState   string              `json:"cleanup_state,omitempty"`
	CreatedBy      string              `json:"created_by,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
	UpdatedAt      time.Time           `json:"updated_at"`
	CompletedAt    *time.Time          `json:"completed_at,omitempty"`
}

type MeshCloudCleanup struct {
	ID        int64     `json:"id"`
	NetworkID int64     `json:"network_id"`
	ServerID  *int64    `json:"server_id,omitempty"`
	CFNodeID  string    `json:"cf_node_id"`
	Reason    string    `json:"reason"`
	Status    string    `json:"status"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"last_error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type MeshLinkProbe struct {
	ID             int64     `json:"id"`
	NetworkID      int64     `json:"network_id"`
	SourceServerID int64     `json:"source_server_id"`
	TargetServerID int64     `json:"target_server_id"`
	StepID         int64     `json:"step_id,omitempty"`
	TargetMeshIP   string    `json:"target_mesh_ip,omitempty"`
	TargetPort     int       `json:"target_port,omitempty"`
	Protocol       string    `json:"protocol,omitempty"`
	Status         string    `json:"status"`
	LatencyMS      int64     `json:"latency_ms,omitempty"`
	ExitIP         string    `json:"exit_ip,omitempty"`
	Error          string    `json:"error,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

type MeshStepReference struct {
	PathID         int64  `json:"path_id"`
	PathName       string `json:"path_name"`
	PathEnabled    bool   `json:"path_enabled"`
	StepID         int64  `json:"step_id"`
	Position       int    `json:"position"`
	SourceServerID int64  `json:"source_server_id"`
	TargetServerID int64  `json:"target_server_id"`
	NetworkID      int64  `json:"network_id"`
	PendingDeploy  bool   `json:"pending_deploy,omitempty"`
}

type CFMeshStepPreflight struct {
	Eligible         bool           `json:"eligible"`
	Enabled          bool           `json:"enabled"`
	ReasonCode       string         `json:"reason_code,omitempty"`
	Reason           string         `json:"reason,omitempty"`
	ActionServerIDs  []int64        `json:"action_server_ids,omitempty"`
	SourceServerID   int64          `json:"source_server_id,omitempty"`
	TargetServerID   int64          `json:"target_server_id,omitempty"`
	NetworkID        int64          `json:"network_id,omitempty"`
	NetworkName      string         `json:"network_name,omitempty"`
	SourceMeshIP     string         `json:"source_mesh_ip,omitempty"`
	TargetMeshIP     string         `json:"target_mesh_ip,omitempty"`
	SourceOnline     bool           `json:"source_online"`
	TargetOnline     bool           `json:"target_online"`
	LastProbe        *MeshLinkProbe `json:"last_probe,omitempty"`
}

type CFMeshHealthReport struct {
	Managed           bool   `json:"managed"`
	Installed         bool   `json:"installed"`
	Registered        bool   `json:"registered"`
	Connected         bool   `json:"connected"`
	Organization      string `json:"organization,omitempty"`
	DeviceID          string `json:"device_id,omitempty"`
	CFNodeID          string `json:"cf_node_id,omitempty"`
	NetworkID         int64  `json:"network_id,omitempty"`
	MeshIP            string `json:"mesh_ip,omitempty"`
	MeshIPv6          string `json:"mesh_ipv6,omitempty"`
	InterfaceName     string `json:"interface_name,omitempty"`
	ClientVersion     string `json:"client_version,omitempty"`
	ClientChannel     string `json:"client_channel,omitempty"`
	WarpMemoryBytes   int64  `json:"warp_memory_bytes,omitempty"`
	WarpRSSBytes      int64  `json:"warp_rss_bytes,omitempty"`
	WarpSwapBytes     int64  `json:"warp_swap_bytes,omitempty"`
	WarpMemoryLimitMB int    `json:"warp_memory_limit_mb,omitempty"`
	RouteVerified     bool   `json:"route_verified"`
	DNSVerified       bool   `json:"dns_verified"`
	ConflictReason    string `json:"conflict_reason,omitempty"`
	DistroSupported   bool   `json:"distro_supported"`
	UnsupportedReason string `json:"unsupported_reason,omitempty"`
	CheckedAt         string `json:"checked_at,omitempty"`
	Error             string `json:"error,omitempty"`
}

type CFMeshManageTaskPayload struct {
	OperationID       string `json:"operation_id,omitempty"`
	Action            string `json:"action"`
	NetworkID         int64  `json:"network_id,omitempty"`
	Organization      string `json:"organization,omitempty"`
	CFNodeID          string `json:"cf_node_id,omitempty"`
	MeshCIDR          string `json:"mesh_cidr,omitempty"`
	ConnectorToken    string `json:"connector_token,omitempty"`
	AcceptTOS         bool   `json:"accept_tos,omitempty"`
	ConfigGeneration  int64  `json:"config_generation,omitempty"`
	ClientChannel     string `json:"client_channel,omitempty"`
	ApplyMemoryGuard  bool   `json:"apply_memory_guard,omitempty"`
	WarpMemoryLimitMB int    `json:"warp_memory_limit_mb,omitempty"`
	RestartService    bool   `json:"restart_service,omitempty"`
}

type CFMeshManageTaskResult struct {
	OperationID           string   `json:"operation_id,omitempty"`
	Action                string   `json:"action"`
	OK                    bool     `json:"ok"`
	Stage                 string   `json:"stage,omitempty"`
	FailureCode           string   `json:"failure_code,omitempty"`
	Retryable             bool     `json:"retryable"`
	MissingDependencies   []string `json:"missing_dependencies,omitempty"`
	PackageName           string   `json:"package_name,omitempty"`
	InstallerReady        bool     `json:"installer_ready,omitempty"`
	DistroSupported       bool     `json:"distro_supported"`
	UnsupportedReason     string   `json:"unsupported_reason,omitempty"`
	ConflictReason        string   `json:"conflict_reason,omitempty"`
	Installed             bool     `json:"installed"`
	Registered            bool     `json:"registered"`
	Connected             bool     `json:"connected"`
	Organization          string   `json:"organization,omitempty"`
	DeviceID              string   `json:"device_id,omitempty"`
	MeshIP                string   `json:"mesh_ip,omitempty"`
	MeshIPv6              string   `json:"mesh_ipv6,omitempty"`
	InterfaceName         string   `json:"interface_name,omitempty"`
	ClientVersion         string   `json:"client_version,omitempty"`
	ClientChannel         string   `json:"client_channel,omitempty"`
	WarpMemoryBytes       int64    `json:"warp_memory_bytes,omitempty"`
	WarpRSSBytes          int64    `json:"warp_rss_bytes,omitempty"`
	WarpSwapBytes         int64    `json:"warp_swap_bytes,omitempty"`
	WarpMemoryLimitMB     int      `json:"warp_memory_limit_mb,omitempty"`
	RouteVerified         bool     `json:"route_verified"`
	DNSVerified           bool     `json:"dns_verified"`
	DefaultRouteIntact    bool     `json:"default_route_intact"`
	ControllerRouteIntact bool     `json:"controller_route_intact"`
	PublicIPv4RouteIntact bool     `json:"public_ipv4_route_intact"`
	PublicIPv6RouteIntact bool     `json:"public_ipv6_route_intact"`
	ControllerDialOK      bool     `json:"controller_dial_ok"`
	FailClosedRouteActive bool     `json:"fail_closed_route_active"`
	ExistingVPNs          []string `json:"existing_vpns,omitempty"`
	CheckedAt             string   `json:"checked_at,omitempty"`
	Error                 string   `json:"error,omitempty"`
}

type ProbeMeshLinkTaskPayload struct {
	OperationID    string         `json:"operation_id,omitempty"`
	Mode           string         `json:"mode,omitempty"`
	SampleCount    int            `json:"sample_count,omitempty"`
	NetworkID      int64          `json:"network_id,omitempty"`
	SourceServerID int64          `json:"source_server_id,omitempty"`
	TargetServerID int64          `json:"target_server_id,omitempty"`
	StepID         int64          `json:"step_id,omitempty"`
	MeshCIDR       string         `json:"mesh_cidr,omitempty"`
	TargetMeshIP   string         `json:"target_mesh_ip"`
	TargetPort     int            `json:"target_port"`
	Protocol       string         `json:"protocol,omitempty"`
	Outbound       map[string]any `json:"outbound,omitempty"`
}

type ProbeMeshLinkTaskResult struct {
	OperationID      string  `json:"operation_id,omitempty"`
	Mode             string  `json:"mode,omitempty"`
	OK               bool    `json:"ok"`
	TCPReachable     bool    `json:"tcp_reachable"`
	ProtocolVerified bool    `json:"protocol_verified"`
	LatencyMS        int64   `json:"latency_ms,omitempty"`
	MinLatencyMS     int64   `json:"min_latency_ms,omitempty"`
	AvgLatencyMS     int64   `json:"avg_latency_ms,omitempty"`
	MaxLatencyMS     int64   `json:"max_latency_ms,omitempty"`
	JitterMS         int64   `json:"jitter_ms,omitempty"`
	SampleCount      int     `json:"sample_count,omitempty"`
	SuccessCount     int     `json:"success_count,omitempty"`
	LossRate         float64 `json:"loss_rate,omitempty"`
	SamplesMS        []int64 `json:"samples_ms,omitempty"`
	ExitIP           string  `json:"exit_ip,omitempty"`
	TargetMeshIP     string  `json:"target_mesh_ip,omitempty"`
	TargetPort       int     `json:"target_port,omitempty"`
	Protocol         string  `json:"protocol,omitempty"`
	CheckedAt        string  `json:"checked_at,omitempty"`
	Error            string  `json:"error,omitempty"`
}

type CFMeshPeerLatencyLeg struct {
	SourceServerID   int64   `json:"source_server_id"`
	SourceServerName string  `json:"source_server_name"`
	SourceMeshIP     string  `json:"source_mesh_ip"`
	TargetServerID   int64   `json:"target_server_id"`
	TargetServerName string  `json:"target_server_name"`
	TargetMeshIP     string  `json:"target_mesh_ip"`
	Mode             string  `json:"mode,omitempty"`
	OK               bool    `json:"ok"`
	SampleCount      int     `json:"sample_count"`
	SuccessCount     int     `json:"success_count"`
	LossRate         float64 `json:"loss_rate"`
	MinLatencyMS     int64   `json:"min_latency_ms,omitempty"`
	AvgLatencyMS     int64   `json:"avg_latency_ms,omitempty"`
	MaxLatencyMS     int64   `json:"max_latency_ms,omitempty"`
	JitterMS         int64   `json:"jitter_ms,omitempty"`
	SamplesMS        []int64 `json:"samples_ms,omitempty"`
	CheckedAt        string  `json:"checked_at,omitempty"`
	Error            string  `json:"error,omitempty"`
}

type CFMeshPeerLatencyResult struct {
	NetworkID   int64                 `json:"network_id"`
	NetworkName string                `json:"network_name,omitempty"`
	Forward     CFMeshPeerLatencyLeg  `json:"forward"`
	Reverse     *CFMeshPeerLatencyLeg `json:"reverse,omitempty"`
}
