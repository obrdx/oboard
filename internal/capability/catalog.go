package capability

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/authorization"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
)

type DataClassification string

const (
	DataPublic    DataClassification = "public"
	DataInternal  DataClassification = "internal"
	DataSensitive DataClassification = "sensitive"
)

type Descriptor struct {
	Name               string             `json:"name"`
	Version            string             `json:"version"`
	Description        string             `json:"description"`
	InputSchema        json.RawMessage    `json:"input_schema"`
	OutputSchema       json.RawMessage    `json:"output_schema"`
	RequiredScopes     []string           `json:"required_scopes"`
	ResourceTypes      []string           `json:"resource_types"`
	ResourceEvaluator  string             `json:"resource_filter_evaluator"`
	RiskClass          int                `json:"risk_class"`
	ApprovalPolicy     string             `json:"approval_policy"`
	Idempotent         bool               `json:"idempotent"`
	ReadOnly           bool               `json:"read_only"`
	DataClassification DataClassification `json:"data_classification"`
	SensitiveFields    []string           `json:"sensitive_fields"`
	SensitiveInput     []string           `json:"sensitive_input_fields"`
	SensitiveOutput    []string           `json:"sensitive_output_fields"`
	// SealedInput names top-level string input fields that are encrypted
	// before a changeset is stored and only decrypted for the handler.
	SealedInput     []string `json:"sealed_input_fields,omitempty"`
	Destructive     bool     `json:"destructive"`
	OpenWorld       bool     `json:"open_world"`
	Documentation   string   `json:"documentation"`
	DeprecatedSince string   `json:"deprecated_since,omitempty"`
	Replacement     string   `json:"replacement,omitempty"`
	MCPEnabled      bool     `json:"mcp_enabled"`
	Executable      bool     `json:"executable"`
	// MinimumAccess is the coarse MCP access level required. It replaces
	// RequiredScopes for MCP authorization.
	MinimumAccess mcpauth.AccessLevel `json:"minimum_access"`
	// RBACPermission is the shared role-based permission string checked by the
	// RBAC service. MCP no longer maintains its own role scope table.
	RBACPermission string `json:"rbac_permission,omitempty"`
	// ResolveResourceRefs extracts resource references from operation input for
	// the unified MCP evaluator's resource-boundary check.
	ResolveResourceRefs func(ctx context.Context, input any) ([]mcpauth.ResourceRef, error) `json:"-"`
	// PrivilegeClass is empty for ordinary capabilities. Privileged host
	// operations (remote_operations / remote_exec / remote_shell) are never
	// included in default OAuth consent and require a dedicated Privileged Grant.
	PrivilegeClass string `json:"privilege_class,omitempty"`
	// AdminOnly is an explicit administrator-only gate. It is independent of
	// the permission name and does not change existing descriptors.
	AdminOnly bool `json:"admin_only,omitempty"`
}

type Catalog struct {
	items map[string]Descriptor
	rbac  *authorization.RBAC
}

func NewCatalog() *Catalog {
	c := &Catalog{items: map[string]Descriptor{}, rbac: authorization.NewRBAC()}
	specs := map[string]authorization.PermissionSpec{}
	for _, item := range defaultDescriptors() {
		if item.RBACPermission == "" || (item.AdminOnly && item.RBACPermission == "admin.settings") {
			item.RBACPermission = item.Name
		}
		c.items[item.Name] = item
		next := authorization.PermissionSpec{
			ReadOnly:       item.ReadOnly,
			ManagementOnly: item.ManagementOnly(),
			AdminOnly:      item.AdminOnly,
		}
		if prev, exists := specs[item.RBACPermission]; exists {
			next.ReadOnly = prev.ReadOnly && next.ReadOnly
			next.ManagementOnly = prev.ManagementOnly || next.ManagementOnly
			next.AdminOnly = prev.AdminOnly || next.AdminOnly
		}
		specs[item.RBACPermission] = next
		c.rbac.Register(item.RBACPermission, next)
	}
	c.rbac.Register(PermissionServersRemoteAccess, authorization.PermissionSpec{ManagementOnly: true})
	return c
}

// ManagementOnly reports whether the capability is hidden from viewers.
func (d Descriptor) ManagementOnly() bool {
	return d.AdminOnly || d.RBACPermission == "admin.settings" || d.RBACPermission == PermissionServersRemoteAccess
}

// RBAC returns the shared role-based permission service. The Controller wires
// the same instance into the unified MCP evaluator.
func (c *Catalog) RBAC() *authorization.RBAC { return c.rbac }

func (c *Catalog) Get(name string) (Descriptor, bool) {
	item, ok := c.items[strings.TrimSpace(name)]
	return item, ok
}

func (c *Catalog) List(principal application.Principal) []Descriptor {
	out := make([]Descriptor, 0, len(c.items))
	for _, item := range c.items {
		if scopesAllow(principal, item.RequiredScopes) {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c *Catalog) ListMCP(principal application.Principal) []Descriptor {
	out := make([]Descriptor, 0, len(c.items))
	for _, item := range c.items {
		if item.MCPEnabled && c.authorizePrincipal(principal, item) && principalAllowsPrivilege(principal, item) {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c *Catalog) AllMCPDescriptors() []Descriptor {
	out := make([]Descriptor, 0, len(c.items))
	for _, item := range c.items {
		if item.MCPEnabled {
			out = append(out, item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c *Catalog) Authorize(principal application.Principal, name string) (Descriptor, bool) {
	item, ok := c.Get(name)
	return item, ok && c.authorizePrincipal(principal, item)
}

// authorizePrincipal gates a capability for a principal. OAuth MCP grants use
// the coarse access level plus the shared RBAC service; every other principal
// (Service Account, Session, internal AI) keeps the legacy scope mapping.
func (c *Catalog) authorizePrincipal(principal application.Principal, item Descriptor) bool {
	if item.AdminOnly && principal.Role != model.RoleAdmin {
		return false
	}
	if principal.AccessLevel != "" {
		if !item.MCPEnabled {
			return false
		}
		if !principal.AccessLevel.Allows(item.MinimumAccess) {
			return false
		}
		return c.rbac.Allows(principal.Role, item.RBACPermission)
	}
	return scopesAllow(principal, item.RequiredScopes)
}

func principalAllowsPrivilege(principal application.Principal, item Descriptor) bool {
	if item.PrivilegeClass == "" {
		return true
	}
	for _, class := range principal.PrivilegedClasses {
		if class == item.PrivilegeClass {
			return true
		}
	}
	return false
}

// ScopesForGrant derives the legacy fine-grained scope set implied by a coarse
// MCP grant. It is the union of every MCP-enabled capability that the grant's
// access level and the human role allow. This keeps application handlers that
// still call principal.HasScope consistent with the grant while MCP
// authorization itself uses the unified evaluator.
func (c *Catalog) ScopesForGrant(principal application.Principal) []string {
	seen := map[string]bool{}
	for _, item := range c.items {
		if !item.MCPEnabled || !c.authorizePrincipal(principal, item) || item.PrivilegeClass != "" {
			continue
		}
		for _, scope := range item.RequiredScopes {
			seen[scope] = true
		}
	}
	out := make([]string, 0, len(seen))
	for scope := range seen {
		out = append(out, scope)
	}
	sort.Strings(out)
	return out
}

func (c *Catalog) OpenAPI(basePath string) map[string]any {
	capabilities := make([]Descriptor, 0, len(c.items))
	for _, item := range c.items {
		capabilities = append(capabilities, item)
	}
	sort.Slice(capabilities, func(i, j int) bool { return capabilities[i].Name < capabilities[j].Name })
	security := []map[string][]string{{"bearerAuth": {}}}
	return map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "OBoard Capability API", "version": "v1"},
		"servers": []map[string]string{{"url": basePath}},
		"paths": map[string]any{
			"/api/v1/capabilities":             map[string]any{"get": map[string]any{"operationId": "listCapabilities", "security": security, "responses": okResponse("Authorized capability descriptors")}},
			"/api/v1/query":                    map[string]any{"post": map[string]any{"operationId": "queryCapability", "security": security, "requestBody": jsonBody(map[string]any{"type": "object", "required": []string{"capability", "arguments"}, "properties": map[string]any{"capability": map[string]string{"type": "string"}, "arguments": map[string]string{"type": "object"}}}), "responses": okResponse("Capability result")}},
			"/api/v1/changesets":               map[string]any{"get": map[string]any{"operationId": "listChangesets", "security": security, "responses": okResponse("Changesets")}, "post": map[string]any{"operationId": "createChangeset", "security": security, "responses": okResponse("Created Changeset")}},
			"/api/v1/changesets/{id}/{action}": map[string]any{"post": map[string]any{"operationId": "actOnChangeset", "security": security, "parameters": []map[string]any{{"name": "id", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}, {"name": "action", "in": "path", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"validate", "approve", "apply"}}}}, "responses": okResponse("Changeset state")}},
		},
		"components":            map[string]any{"securitySchemes": map[string]any{"bearerAuth": map[string]string{"type": "http", "scheme": "bearer"}}},
		"x-oboard-capabilities": capabilities,
	}
}

func jsonBody(schema map[string]any) map[string]any {
	return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
}

func okResponse(description string) map[string]any {
	return map[string]any{"200": map[string]any{"description": description}, "400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Authentication required"}, "403": map[string]any{"description": "Scope or resource denied"}}
}

func scopesAllow(principal application.Principal, scopes []string) bool {
	for _, scope := range scopes {
		if !principal.HasScope(scope) {
			return false
		}
	}
	return true
}

func defaultDescriptors() []Descriptor {
	emptyInput := schemaObject(nil)
	positiveID := map[string]any{"type": "integer", "minimum": 1}
	stringValue := map[string]any{"type": "string"}
	boolValue := map[string]any{"type": "boolean"}
	publicPortStart := map[string]any{"type": "integer", "description": "公网自动托管端口池起点（默认 10000）"}
	publicPortEnd := map[string]any{"type": "integer", "description": "公网自动托管端口池终点（默认 20000）"}
	internalPortStart := map[string]any{"type": "integer", "description": "回环内部端口池起点（默认 30000）"}
	internalPortEnd := map[string]any{"type": "integer", "description": "回环内部端口池终点（默认 59999）"}
	displayTags := serverDisplayTagsSchema()
	server := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "name": stringValue, "status": stringValue,
		"entry_address": stringValue, "entry_ip_mode": stringValue, "entry_ddns_record_id": map[string]any{"type": []string{"integer", "null"}}, "entry_ddns_domain": stringValue, "region_mode": stringValue,
		"region_code": stringValue, "detected_region_code": stringValue, "public_ipv4": stringValue,
		"public_ipv6": stringValue, "interface_ipv6": stringValue, "ip_stack": stringValue,
		"listen_ip": stringValue, "listen_mode": stringValue, "udp_inbound_mode": stringValue,
		"mtu_mode": stringValue, "mtu_value": map[string]any{"type": "integer"},
		"mtu_probe_host": stringValue, "mtu_probe_port": map[string]any{"type": "integer"},
		"mtu_overhead_bytes": map[string]any{"type": "integer"},
		"port_range_start":   publicPortStart, "port_range_end": publicPortEnd,
		"internal_port_range_start": internalPortStart, "internal_port_range_end": internalPortEnd,
		"port_policy_revision": map[string]any{"type": "integer"},
		"agent_connected":      boolValue, "agent_version": stringValue, "agent_build": stringValue,
		"kernel_version": stringValue, "kernel_capabilities": map[string]any{"type": "array", "maxItems": 64, "items": stringValue}, "connection_audit_enabled": boolValue,
		"tcp_fastopen_state":       map[string]any{"type": "string", "description": "Agent 上报的 net.ipv4.tcp_fastopen 状态（unavailable/disabled/client/server/client_server，未上报时为空字符串）；只有 server/client_server 才能让入站 tcp_fast_open 生效"},
		"tcp_fastopen_value":       map[string]any{"type": "integer", "description": "net.ipv4.tcp_fastopen 原始位掩码"},
		"resource_history_enabled": boolValue, "monitoring_mode": stringValue,
		"traffic_reset_mode": stringValue, "traffic_reset_day": map[string]any{"type": "integer"}, "traffic_limit_bytes": map[string]any{"type": "integer"},
		"offline_notify_enabled": boolValue, "offline_after_seconds": map[string]any{"type": "integer"},
		"service_start_at": nullableString(), "expires_at": nullableString(), "expiry_long_term": boolValue, "renewal_cycle": map[string]any{"type": "string", "enum": []string{"monthly", "quarterly", "semiannual", "annual", "one_time"}},
		"auto_renew_enabled": boolValue, "expiry_notify_enabled": boolValue, "last_auto_renewed_at": nullableString(),
		"billing_price": map[string]any{"type": []string{"number", "null"}, "minimum": 0, "maximum": 10000000, "description": "每个续费周期的实例价格，null 表示未设置，0 表示免费"},
		"billing_currency": map[string]any{"type": "string", "pattern": "^[A-Z]{3}$", "description": "实例价格的 3 位 ISO-4217 货币代码（默认 CNY）"},
		"latency_probe_enabled": boolValue, "latency_probe_mode": stringValue, "latency_probe_public_target": stringValue,
		"latency_probe_interval_seconds": map[string]any{"type": "integer"}, "latency_probe_sample_count": map[string]any{"type": "integer"},
		"latency_probe_max_targets":      map[string]any{"type": "integer"},
		"monitoring_target_task_id":      map[string]any{"type": "integer", "minimum": 0},
		"monitoring_display":             serverMonitoringDisplaySchema(),
		"latency_probe_resource_version": stringValue,
		"display_tags":                   displayTags,
		"time_correction_mode":           stringValue,
		"time_check_status":              map[string]any{"type": "string", "description": "unknown/pending: not measured; ok/skewed/corrected: measured; unavailable: check failed; config_error: Agent mode could not be saved, no measurement attempted"},
		"time_check_error":               stringValue,
		"host_booted_at":                 map[string]any{"type": []string{"string", "null"}, "description": "主机最近一次开机时间（Controller 时钟，由 Agent 上报的系统运行时长推算）；服务器重启后重置"},
		"last_seen_at":                   nullableString(), "created_at": stringValue, "updated_at": stringValue,
		"authorization_revision": map[string]any{"type": "integer"}, "authorization_confirmed": boolValue,
		"authorization_pending_reason": stringValue, "users_revision": map[string]any{"type": "integer"},
		"users_confirmed": boolValue, "users_pending_reason": stringValue, "users_fallback": stringValue,
		"authorization_fast_lane": boolValue, "runtime_users_enabled": boolValue,
		"stealth_enabled": boolValue,
		"bbr_qdisc":       stringValue, "bbr_cake_bandwidth_mbit": map[string]any{"type": "integer"},
		"tcp_tuning": stringValue,
	})
	user := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "username": stringValue, "nickname": stringValue,
		"role": stringValue, "status": stringValue, "speed_limit_mbps": map[string]any{"type": "integer"},
		"traffic_limit_bytes": stringValue, "traffic_used_bytes": stringValue,
		"subscription_configured": boolValue, "subscription_age_enabled": boolValue,
		"subscription_suspended": boolValue, "subscription_suspended_at": nullableString(),
		"subscription_suspend_reason": stringValue, "created_at": stringValue, "updated_at": stringValue,
	})
	inbound := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "server_id": positiveID, "name": stringValue, "protocol": stringValue, "listen_ip": stringValue, "port": map[string]any{"type": "integer"}, "dns_domain": stringValue, "dns_sync_enabled": boolValue, "tls": boolValue, "enabled": boolValue, "advanced_configured": boolValue})
	planNode := closedObject(map[string]any{"node_type": stringValue, "node_id": positiveID, "display_group": stringValue, "source_type": stringValue, "source_rule_id": map[string]any{"type": "integer"}, "sort_position": nullableInteger()})
	plan := closedObject(map[string]any{
		"id": positiveID, "name": stringValue, "description": stringValue, "enabled": boolValue,
		"lock_version": positiveID, "current_revision_id": positiveID, "latest_revision_id": positiveID,
		"pending_revision_id": map[string]any{"type": "integer", "minimum": 0},
		"speed_limit_mbps":    map[string]any{"type": "integer", "minimum": 0}, "traffic_limit_bytes": stringValue,
		"traffic_reset_mode": stringValue, "traffic_reset_day": map[string]any{"type": "integer"},
		"nodes": arrayOf(planNode), "current_nodes": arrayOf(planNode),
	})
	namePart := proxyPathNamePartSchema()
	path := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "kind": stringValue, "name": stringValue, "name_mode": stringValue, "name_template": map[string]any{"type": "array", "items": namePart}, "inbound_id": positiveID, "effective_exit_region_code": stringValue, "exit_region_status": stringValue, "enabled": boolValue})
	step := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "path_id": positiveID, "position": map[string]any{"type": "integer", "minimum": 1}, "node_type": stringValue, "transport_mode": stringValue, "processing_role": boolValue, "server_id": nullableInteger(), "inbound_id": nullableInteger(), "external_outbound_id": nullableInteger(), "advanced_configured": boolValue})
	userGroup := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "name": stringValue, "description": stringValue,
		"role": stringValue, "system_key": stringValue, "enabled": boolValue,
		"subscription_custom_path_policy": stringValue, "created_at": stringValue, "updated_at": stringValue,
	})
	userDevice := closedObject(map[string]any{
		"id": stringValue, "device_id_hash": stringValue, "user_id": positiveID, "name": stringValue,
		"token_prefix": stringValue, "credential_epoch": map[string]any{"type": "integer"},
		"status": stringValue, "subscription_suspended": boolValue, "proxy_access_state": stringValue,
		"created_at": stringValue, "updated_at": stringValue, "last_subscription_at": nullableString(),
		"last_proxy_activity_at": nullableString(), "revoked_at": nullableString(),
	})
	userGroupMember := closedObject(map[string]any{
		"id": positiveID, "group_id": positiveID, "user_id": positiveID, "enabled": boolValue,
		"created_at": stringValue, "updated_at": stringValue,
	})
	incident := closedObject(map[string]any{"id": stringValue, "user_id": positiveID, "status": stringValue, "classification": stringValue, "severity": stringValue, "rule_score": map[string]any{"type": "integer"}, "anomaly_score": nullableInteger(), "fingerprint": stringValue, "latest_snapshot_id": stringValue, "opened_at": stringValue, "updated_at": stringValue, "resolved_at": nullableString()})
	planOutput := schemaObject(map[string]any{
		"kind":     stringValue,
		"valid":    boolValue,
		"warnings": stringArray(0, 100),
		"candidates": map[string]any{"type": "array", "maxItems": 100, "items": closedObject(map[string]any{
			"server": closedObject(map[string]any{
				"name": stringValue, "region_code": stringValue, "ip_stack": stringValue, "listen_ip": stringValue,
				"port_range_start": publicPortStart, "port_range_end": publicPortEnd,
				"internal_port_range_start": internalPortStart, "internal_port_range_end": internalPortEnd,
				"latency_probe_enabled": boolValue, "latency_probe_mode": stringValue, "latency_probe_public_target": stringValue,
				"latency_probe_interval_seconds": map[string]any{"type": "integer"}, "latency_probe_sample_count": map[string]any{"type": "integer"},
				"latency_probe_max_targets": map[string]any{"type": "integer"},
				"expires_at":                stringValue,
			}),
			"action": stringValue, "name": stringValue, "label": stringValue, "agent_connected": boolValue,
			"requires_external_install": boolValue, "entry_server_id": positiveID, "entry_inbound_id": positiveID,
			"exit_server_id": positiveID, "exit_region": stringValue, "hops": map[string]any{"type": "integer"},
			"objective": stringValue, "requires_topology_changeset": boolValue, "server_id": positiveID,
			"revision": stringValue, "ready": boolValue, "requires_core_reload": boolValue,
			"incident_id": stringValue, "user_id": positiveID, "recommended_actions": stringArray(0, 16),
			"evidence_refs": stringArray(0, 128), "automatic_enforcement": boolValue,
			"suggested_changeset": suggestedChangesetSchema(),
		})},
		"suggested_changeset": suggestedChangesetSchema(),
	}, "kind", "valid", "warnings", "candidates")
	probeTarget := map[string]any{"type": "string", "enum": []string{"auto", "cloudflare", "12306", "google"}}
	serverOnboardingInput := schemaObject(map[string]any{
		"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "description": "必填。同名已存在时规划结果改为重签发 enrollment，不会建议再创建一条服务器"}, "region_code": map[string]any{"type": "string", "pattern": "^[A-Za-z]{2}$"},
		"ip_stack":         map[string]any{"type": "string", "enum": []string{"auto", "ipv4_only", "ipv6_only", "dual_stack", "prefer_ipv4", "prefer_ipv6"}},
		"entry_address":    map[string]any{"type": "string", "maxLength": 253, "description": "自定义入口地址，仅当 entry_ip_mode=custom 时生效"},
		"entry_ip_mode":    map[string]any{"type": "string", "enum": []string{"auto", "ipv4", "ipv6", "custom"}, "description": "入口地址策略，默认 auto；填了 entry_address 必须为 custom，否则自动模式会忽略该地址"},
		"port_range_start": publicPortStart, "port_range_end": publicPortEnd,
		"internal_port_range_start": internalPortStart, "internal_port_range_end": internalPortEnd,
		"expires_at":               nullableString(),
		"billing_price":            map[string]any{"type": []string{"number", "null"}, "minimum": 0, "maximum": 10000000},
		"billing_currency":         map[string]any{"type": "string", "pattern": "^[A-Za-z]{3}$"},
		"resource_history_enabled": boolValue, "latency_probe_enabled": boolValue, "latency_probe_mode": map[string]any{"type": "string", "enum": []string{"tcp", "icmp"}}, "latency_probe_public_target": probeTarget,
		"latency_probe_interval_seconds": map[string]any{"type": "integer", "minimum": 30, "maximum": 86400}, "latency_probe_sample_count": map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
		"latency_probe_max_targets": map[string]any{"type": "integer", "minimum": 1, "maximum": 256},
	})
	proxyPlanInput := schemaObject(map[string]any{"entry_server_id": positiveID, "exit_region": map[string]any{"type": "string", "maxLength": 2}, "preferred_relay_regions": stringArray(0, 32), "max_hops": map[string]any{"type": "integer", "minimum": 1, "maximum": 5}, "avoid_server_ids": idArray(0, 100), "objective": map[string]any{"type": "string", "maxLength": 500}}, "entry_server_id")
	deploymentInput := schemaObject(map[string]any{"server_ids": idArray(1, 100), "reason": map[string]any{"type": "string", "maxLength": 500}}, "server_ids")
	incidentPlanInput := schemaObject(map[string]any{"incident_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "user_id": positiveID, "rule_score": map[string]any{"type": "number", "minimum": 0, "maximum": 100}, "anomaly_score": map[string]any{"type": "number", "minimum": 0, "maximum": 100}, "evidence_refs": stringArray(0, 128)}, "incident_id", "user_id")
	latencyProbeTask := closedObject(map[string]any{"method": map[string]any{"type": "string", "enum": []string{"tcp", "icmp", "http"}}, "family": map[string]any{"type": "string", "enum": []string{"ipv4", "ipv6", "auto"}, "description": "测量的地址族；auto 不限定"}, "address": stringValue, "port": map[string]any{"type": "integer"}, "id": positiveID, "name": stringValue, "preset_id": map[string]any{"type": "string", "description": "绑定的运营商预设 ID；地址随预设更新，空表示使用 address"}, "province": stringValue, "carrier": stringValue, "interval_seconds": map[string]any{"type": "integer"}, "enabled": boolValue, "server_ids": map[string]any{"type": "array", "items": positiveID}, "created_at": stringValue, "updated_at": stringValue}, "id", "name", "method", "family", "address", "port", "preset_id", "province", "carrier", "interval_seconds", "enabled", "server_ids")
	descriptors := []Descriptor{

		{Name: "inventory.read", Description: "读取受授权范围内的库存摘要", InputSchema: emptyInput, OutputSchema: schemaObject(map[string]any{"servers": arrayOf(server), "users": arrayOf(user), "server_count": map[string]any{"type": "integer"}, "online_count": map[string]any{"type": "integer"}, "user_count": map[string]any{"type": "integer"}}, "servers", "users", "server_count", "online_count", "user_count"), RequiredScopes: []string{"inventory:read"}, ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "servers.list", Description: "列出受授权服务器。port_range_* 是公网托管池，internal_port_range_* 是回环内部池，与 servers.get 字段相同", InputSchema: emptyInput, OutputSchema: rawSchema(arrayOf(server)), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "servers.get", Description: "读取服务器状态与能力。port_range_* 是公网托管池，internal_port_range_* 是回环内部池，与 servers.list 字段相同", InputSchema: schemaObject(map[string]any{"id": positiveID}, "id"), OutputSchema: rawSchema(server), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromID},
		{Name: "billing.summary", Description: "汇总受授权服务器的实例价格、周期消费（日/月/季/半年/年）、按实例/地区/周期/币种的消费占比、未来 12 个月续费现金流预测及近 30 天待续费明细", InputSchema: schemaObject(map[string]any{"currency": map[string]any{"type": "string", "pattern": "^[A-Za-z]{3}$", "description": "可选：按指定 3 位货币代码临时折算预览，留空则使用系统默认结算币种"}}), OutputSchema: rawSchema(map[string]any{"type": "object"}), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "servers.connectivity.sla", Description: "按原状态机读取在线率、未知时长和故障摘要；不读取延迟曲线", InputSchema: connectivityDetailsInputSchema(false), OutputSchema: connectivityDetailsOutputSchema(false), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromServerID},
		{Name: "servers.connectivity.events", Description: "按固定窗口和游标分页读取诊断事件；每页最多 200 条，不生成图表或 SLA", InputSchema: connectivityDetailsInputSchema(true), OutputSchema: connectivityDetailsOutputSchema(true), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromServerID},
		{Name: "servers.connectivity.read", Description: "读取服务器历史延迟图表、目标统计与覆盖信息；不执行完整 SLA 或新探测。繁忙时返回可重试错误", InputSchema: schemaObject(map[string]any{"server_id": positiveID, "target_ids": map[string]any{"type": "array", "items": positiveID, "maxItems": 64, "uniqueItems": true}, "window": map[string]any{"type": "string", "enum": []string{"1h", "6h", "12h", "24h", "7d", "30d"}}, "max_points": map[string]any{"type": "integer", "minimum": 1, "maximum": 360}}, "server_id"), OutputSchema: latencyChartOutputSchema(), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromServerID},
		{Name: "servers.metrics.read", Description: "读取服务器当前资源、连接数、系统负载与最近窗口内的流量指标。network_*_bps 与 traffic_*_bytes 是主机网卡总量（含测速、主控同步等非代理流量）；proxy_*_bps 与 proxy_traffic_*_bytes 只统计已入账的用户代理流量，代理速率按流量上报间隔（约 30 秒）更新", InputSchema: schemaObject(map[string]any{"server_id": positiveID, "window_hours": map[string]any{"type": "integer", "minimum": 1, "maximum": 72}}, "server_id"), OutputSchema: rawSchema(map[string]any{"type": "object"}), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromServerID},
		{Name: "servers.latency_probes.read", Description: "读取服务器已采集的延迟探测结果，不触发新的探测任务", InputSchema: schemaObject(map[string]any{"server_id": positiveID, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 512}}, "server_id"), OutputSchema: rawSchema(map[string]any{"type": "object"}), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefFromServerID},
		{Name: "latency_probe_tasks.targets", Description: "读取运营商探测预设：每个预设有稳定 ID、省份、运营商和当前发布的目标（目标也有稳定 ID 与地址族）。创建任务时传 preset_id 绑定预设，地址随资源更新；手动填写地址不依赖此资源", InputSchema: emptyInput, OutputSchema: schemaObject(map[string]any{"resource_version": stringValue, "resource_updated_at": stringValue, "presets": arrayOf(closedObject(map[string]any{"id": stringValue, "province": stringValue, "carrier": stringValue, "targets": arrayOf(closedObject(map[string]any{"id": stringValue, "family": map[string]any{"type": "string", "enum": []string{"ipv4", "ipv6"}}, "host": stringValue}, "id", "family", "host"))}, "id", "province", "carrier", "targets"))}, "resource_version", "resource_updated_at", "presets"), RequiredScopes: []string{"servers:read"}, ReadOnly: true, Idempotent: true, DataClassification: DataPublic, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "latency_probe_tasks.list", Description: "列出授权范围内的网络探测任务及其执行服务器。目标支持指定地址或省份和运营商", InputSchema: emptyInput, OutputSchema: schemaObject(map[string]any{"latency_probe_tasks": arrayOf(latencyProbeTask)}, "latency_probe_tasks"), RequiredScopes: []string{"servers:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "latency_probe_tasks.create", Description: "创建网络探测任务：指定地址或绑定运营商预设 ID，独立 TCP/Ping/HTTP 方式、地址族、间隔和执行服务器。地址支持 IPv4、IPv6 和内部主机名，允许内网及回环目标；HTTP 必须填写完整 URL；TCP 默认端口 80", InputSchema: schemaObject(map[string]any{"method": map[string]any{"type": "string", "enum": []string{"tcp", "icmp", "http"}}, "family": map[string]any{"type": "string", "enum": []string{"ipv4", "ipv6", "auto"}, "description": "只测量该地址族：ipv4 / ipv6 只用 A / AAAA 记录和对应协议拨号，预设任务只保留该族目标；auto 不限定。预设任务默认 ipv4，指定地址默认 auto；需要对比 IPv4 和 IPv6 时建两个任务；服务器没有该族出口时任务不适用、不执行"}, "address": map[string]any{"type": "string", "maxLength": 2048, "description": "IPv4、IPv6 或主机名，允许内网及回环地址；HTTP 方式填写完整 URL"}, "port": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}, "name": map[string]any{"type": "string", "maxLength": 60}, "preset_id": map[string]any{"type": "string", "maxLength": 64, "description": "运营商预设 ID（来自 latency_probe_tasks.targets）；与 address 二选一，绑定后地址随预设更新"}, "interval_seconds": map[string]any{"type": "integer", "minimum": 30, "maximum": 86400}, "enabled": boolValue, "server_ids": idArray(0, 512)}), OutputSchema: schemaObject(map[string]any{"latency_probe_task": latencyProbeTask}, "latency_probe_task"), RequiredScopes: []string{"servers:write"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", RiskClass: 2, ApprovalPolicy: "required", Idempotent: false, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: latencyProbeTaskRefs},
		{Name: "latency_probe_tasks.update", Description: "修改网络探测任务的名称、方式、地址族、目标、端口、间隔、启用状态或执行服务器；目标支持内网、回环 IPv4、IPv6 和内部主机名", InputSchema: schemaObject(map[string]any{"method": map[string]any{"type": "string", "enum": []string{"tcp", "icmp", "http"}}, "family": map[string]any{"type": "string", "enum": []string{"ipv4", "ipv6", "auto"}, "description": "只测量该地址族：ipv4 / ipv6 只用 A / AAAA 记录和对应协议拨号，预设任务只保留该族目标；auto 不限定。预设任务默认 ipv4，指定地址默认 auto；需要对比 IPv4 和 IPv6 时建两个任务；服务器没有该族出口时任务不适用、不执行"}, "address": map[string]any{"type": "string", "maxLength": 2048, "description": "IPv4、IPv6 或主机名，允许内网及回环地址；HTTP 方式填写完整 URL"}, "port": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}, "id": positiveID, "name": map[string]any{"type": "string", "maxLength": 60}, "preset_id": map[string]any{"type": "string", "maxLength": 64, "description": "运营商预设 ID（来自 latency_probe_tasks.targets）；与 address 二选一，绑定后地址随预设更新"}, "interval_seconds": map[string]any{"type": "integer", "minimum": 30, "maximum": 86400}, "enabled": boolValue, "server_ids": idArray(0, 512)}, "id"), OutputSchema: schemaObject(map[string]any{"latency_probe_task": latencyProbeTask}, "latency_probe_task"), RequiredScopes: []string{"servers:write"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", RiskClass: 2, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: latencyProbeTaskRefs},
		{Name: "latency_probe_tasks.delete", Description: "删除一个网络探测任务、服务器分配及对应的历史探测结果", InputSchema: schemaObject(map[string]any{"id": positiveID}, "id"), OutputSchema: schemaObject(map[string]any{"deleted": boolValue}, "deleted"), RequiredScopes: []string{"servers:write"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", RiskClass: 2, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: latencyProbeTaskRefs},
		{Name: "users.list", Description: "列出不包含凭据的用户摘要", InputSchema: emptyInput, OutputSchema: rawSchema(arrayOf(user)), RequiredScopes: []string{"users:read"}, ResourceTypes: []string{"user"}, ResourceEvaluator: "user_ids", ReadOnly: true, Idempotent: true, DataClassification: DataSensitive, SensitiveFields: []string{"user_identity"}, SensitiveOutput: []string{"username", "nickname"}, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "subscription_plans.list", Description: "列出订阅套餐及其当前版本状态", InputSchema: emptyInput, OutputSchema: rawSchema(arrayOf(plan)), RequiredScopes: []string{"subscription_plans:read"}, ResourceTypes: []string{"subscription_plan"}, ResourceEvaluator: "subscription_plan_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, RBACPermission: "admin.settings", ResolveResourceRefs: noRefs},
		{Name: "subscription_plans.get", Description: "读取订阅套餐的最新与当前节点快照", InputSchema: schemaObject(map[string]any{"id": positiveID}, "id"), OutputSchema: rawSchema(plan), RequiredScopes: []string{"subscription_plans:read"}, ResourceTypes: []string{"subscription_plan"}, ResourceEvaluator: "subscription_plan_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, RBACPermission: "admin.settings", ResolveResourceRefs: subscriptionPlanRefFromID},
		{Name: "topology.read", Description: "读取脱敏后的当前代理拓扑", InputSchema: emptyInput, OutputSchema: schemaObject(map[string]any{"servers": arrayOf(server), "inbounds": arrayOf(inbound), "proxy_paths": arrayOf(path), "proxy_path_steps": arrayOf(step)}, "servers", "inbounds", "proxy_paths", "proxy_path_steps"), RequiredScopes: []string{"topology:read"}, ResourceTypes: []string{"server", "inbound", "proxy_path"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "proxy_paths.naming.get", Description: "读取单条代理链路的当前命名模式、命名模板、生效名称、自动名称、默认分隔符及可引用的动态节点列表", InputSchema: schemaObject(map[string]any{"path_id": positiveID}, "path_id"), OutputSchema: schemaObject(map[string]any{"path_id": positiveID, "revision": stringValue, "kind": stringValue, "name": stringValue, "auto_name": stringValue, "name_mode": map[string]any{"type": "string", "enum": []string{"auto", "custom"}}, "name_template": map[string]any{"type": "array", "maxItems": 32, "items": namePart}, "default_separator": stringValue, "available_references": arrayOf(proxyPathNameReferenceSchema())}, "path_id", "name", "auto_name", "name_mode", "name_template", "default_separator", "available_references"), RequiredScopes: []string{"topology:read"}, ResourceTypes: []string{"proxy_path", "server"}, ResourceEvaluator: "proxy_path_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: proxyPathRefFromPathID},
		{Name: "inbounds.auto_sni.preview", Description: "按全局自动 SNI 设置或草稿参数预览生成的 TLS SNI 域名、证书覆盖状态与 DNS 凭据匹配情况；不保存配置，也不创建 DNS 解析记录", InputSchema: schemaObject(map[string]any{
			"server_id":          map[string]any{"type": "integer", "minimum": 0, "description": "可选；传 0 或省略时使用示例服务器预览"},
			"port":               map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
			"exclude_inbound_id": map[string]any{"type": "integer", "minimum": 0},
			"avoid_domain":       map[string]any{"type": "string", "maxLength": 253},
			"base_domain":        map[string]any{"type": "string", "maxLength": 253},
			"subdomain_prefix":   map[string]any{"type": "string", "maxLength": 190},
			"template":           map[string]any{"type": "string", "maxLength": 64},
			"unique_per_inbound": boolValue,
		}), OutputSchema: rawSchema(map[string]any{"type": "object"}), RequiredScopes: []string{"topology:read"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: optionalServerRefFromServerID},
		{Name: "audit.incidents.list", Description: "列出结构化审计事件，不返回秘密或连接载荷", InputSchema: emptyInput, OutputSchema: rawSchema(arrayOf(incident)), RequiredScopes: []string{"audit:read"}, ResourceTypes: []string{"audit_incident", "user"}, ResourceEvaluator: "user_ids", ReadOnly: true, Idempotent: true, DataClassification: DataSensitive, SensitiveFields: []string{"user_identity"}, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "audit.incidents.get", Description: "读取一个结构化审计事件", InputSchema: schemaObject(map[string]any{"id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}}, "id"), OutputSchema: rawSchema(incident), RequiredScopes: []string{"audit:read"}, ResourceTypes: []string{"audit_incident", "user"}, ResourceEvaluator: "user_ids", ReadOnly: true, Idempotent: true, DataClassification: DataSensitive, SensitiveFields: []string{"user_identity"}, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: auditIncidentRefFromID},
		{Name: "servers.onboarding.plan", Description: "根据当前库存规划节点接入。必须提供 name；同名已存在时 candidates 为 reissue_enrollment 而不是新建", InputSchema: withSchemaDescription(serverOnboardingInput, "name is required, for example {\"name\":\"SJC\"}. Existing names return reissue_enrollment candidates instead of a new server."), OutputSchema: planOutput, RequiredScopes: []string{"servers:plan"}, ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "proxy_paths.plan", Description: "根据在线节点、地域和约束规划代理拓扑候选", InputSchema: proxyPlanInput, OutputSchema: planOutput, RequiredScopes: []string{"proxy_paths:plan"}, ResourceTypes: []string{"server", "proxy_path"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: proxyPathPlanRefs},
		{Name: "deployments.plan", Description: "计算部署影响范围和前置检查", InputSchema: deploymentInput, OutputSchema: planOutput, RequiredScopes: []string{"deployments:validate"}, ResourceTypes: []string{"server", "deployment"}, ResourceEvaluator: "server_ids", ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: serverRefsFromIDs},
		{Name: "audit.incident_response.plan", Description: "根据结构化风险证据生成可逆处置建议", InputSchema: incidentPlanInput, OutputSchema: planOutput, RequiredScopes: []string{"audit:analyze"}, ResourceTypes: []string{"user", "audit_incident"}, ResourceEvaluator: "user_ids", ReadOnly: true, Idempotent: true, DataClassification: DataSensitive, SensitiveFields: []string{"source_ip", "user_identity"}, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: incidentResponseRefs},
	}
	writeDomains := []struct {
		name, scope    string
		risk           int
		executable     bool
		classification DataClassification
		sensitive      []string
	}{
		{"servers.onboard", "servers:onboard", 2, true, DataInternal, nil},
		{"servers.update", "servers:write", 2, true, DataInternal, nil},
		{"servers.extend_expiry", "servers:write", 1, true, DataInternal, nil},
		{"servers.reset_traffic", "servers:write", 1, true, DataInternal, nil},
		{"subscriptions.resume", "subscriptions:resume", 2, true, DataInternal, nil},
		{"subscriptions.rotate", "subscriptions:manage", 2, true, DataInternal, nil},
		{"subscriptions.custom_paths.set_alias", "subscriptions:manage", 2, true, DataSensitive, []string{"alias"}},
		{"subscriptions.custom_paths.set_policy", "subscriptions:manage", 2, true, DataInternal, nil},
		{"inbounds.create", "topology:write", 3, true, DataSensitive, []string{"inbound.config_json"}},
		{"inbounds.update", "topology:write", 3, true, DataSensitive, []string{"changes.config_json"}},
		{"inbounds.padding.update", "topology:write", 3, true, DataInternal, nil},
		{"topology.write", "topology:write", 3, true, DataInternal, nil},
		{"proxy_paths.create_direct", "topology:write", 3, true, DataInternal, nil},
		{"proxy_paths.update", "topology:write", 3, true, DataInternal, nil},
		{"proxy_paths.naming.update", "topology:write", 2, true, DataInternal, nil},
		{"proxy_path_steps.create", "topology:write", 3, true, DataInternal, nil},
		{"proxy_path_steps.update", "topology:write", 3, true, DataInternal, nil},
		{"topology.reuse_inbound", "topology:write", 3, true, DataInternal, nil},
		{"deployments.apply", "deployments:apply", 3, true, DataInternal, nil},
	}
	for _, domain := range writeDomains {
		input, output, evaluator := executableSchemas(domain.name)
		description := "创建受验证和审批保护的管理变更"
		if domain.name == "servers.onboard" {
			description = "创建服务器记录并可选签发一次性接入令牌；自动分配最小空闲 Server ID，删除清理完成后可复用；名称必须唯一，同名已存在时返回 conflict，应改用 servers.enrollment.issue。省略的字段使用与面板添加服务器相同的默认值；未提到的开关不要传 false。提交前可用 oboard_validate_form 核对 applied_defaults"
		} else if domain.name == "inbounds.create" {
			description = "创建入口。AnyTLS / HY2 / VLESS WebSocket 必须提交证书覆盖的 SNI（certificate_domain，或由 dns_domain 继承），certificate_mode 默认 auto。dns_sync_enabled 默认 false：SNI 不必解析到本机，关闭时订阅 Host 用服务器公网 IP。只有显式同步解析（dns_sync_enabled=true 或提交 dns_domain）时 dns_credential_id 才必填（唯一凭据或 bootstrap default 可自动填充，否则 missing_dns_credential 带 available_credentials）。不要只为凑托管证书去开启解析同步。certificate_mode=auto 时主控在部署阶段匹配或申请证书，创建不等待证书就绪，不要改用 external 占位或让操作员先去面板申请。修改 dns_domain 会删除旧解析、写入新解析；已有覆盖证书则立刻绑定，否则下次部署申请"
		} else if domain.name == "servers.reset_traffic" {
			description = "将指定服务器当前周期已用流量清零；不影响限额、重置日、用户流量账本，也不触发部署。后续 Agent 上报会重新累计"
		} else if domain.name == "inbounds.padding.update" {
			description = "显式更换、重新生成或自定义 AnyTLS PaddingScheme；会改变流量形态并需要重新部署"
		} else if domain.name == "subscriptions.rotate" {
			description = "更换用户订阅地址：签发新的持久订阅令牌，旧链接立即失效。不返回明文令牌，也不把订阅吊销到空。客户端需重新复制链接。"
		} else if domain.name == "proxy_paths.naming.update" {
			description = "配置单条代理链路的订阅命名方式：切换为 auto 自动命名，或 custom 自定义模板（支持动态服务器/导入节点引用、固定文字以及 separator 分隔符，也可传 separator 自动在相邻非分隔符片段间插入分隔符）；纯订阅展示变更，不触发 Agent 部署"
		}
		descriptors = append(descriptors, Descriptor{Name: domain.name, Description: description, InputSchema: input, OutputSchema: output, RequiredScopes: []string{domain.scope}, ResourceEvaluator: evaluator, RiskClass: domain.risk, ApprovalPolicy: "required", Idempotent: true, DataClassification: domain.classification, SensitiveFields: domain.sensitive, SensitiveInput: domain.sensitive, MCPEnabled: true, Executable: domain.executable, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: writeResolver(domain.name)})
		if domain.name == "servers.onboard" {
			descriptors[len(descriptors)-1].SensitiveOutput = []string{"enrollment_token"}
		} else if domain.name == "inbounds.padding.update" {
			descriptors[len(descriptors)-1].RBACPermission = "admin.settings"
		}
	}
	descriptors = append(descriptors, Descriptor{Name: "device_retirement.read", Description: "读取设备凭证退出批次及无秘密预检", InputSchema: schemaObject(map[string]any{"batch_id": positiveID, "offset": map[string]any{"type": "integer", "minimum": 0}}), OutputSchema: schemaObject(map[string]any{"batch": map[string]any{"type": "object"}, "preflight": map[string]any{"type": "object"}, "accounts": map[string]any{"type": "array"}, "nodes": map[string]any{"type": "array"}}), RequiredScopes: []string{"subscriptions:manage"}, ReadOnly: true, AdminOnly: true, RBACPermission: "admin.settings", MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs})
	for _, action := range []string{"start", "review", "advance", "finalize", "contract"} {
		properties := map[string]any{"confirm": map[string]any{"type": "boolean", "const": true}, "batch_id": positiveID}
		required := []string{"confirm", "batch_id"}
		if action == "start" {
			delete(properties, "batch_id")
			properties["deadline"] = stringValue
			properties["reason"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 500}
			required = []string{"confirm", "deadline", "reason"}
		}
		if action == "advance" {
			properties["phase"] = map[string]any{"type": "string", "enum": []string{"transition", "revoke"}}
			required = append(required, "phase")
		}
		if action == "review" {
			properties["user_id"] = positiveID
			properties["decision"] = map[string]any{"type": "string", "enum": []string{"account_authorized", "retain_restriction"}}
			properties["reason"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 500}
			required = append(required, "user_id", "decision", "reason")
		}
		descriptors = append(descriptors, Descriptor{Name: "device_retirement." + action, Description: "管理员受控退出设备凭证；订阅下载已停用，节点确认前不宣称撤销完成", InputSchema: schemaObject(properties, required...), OutputSchema: schemaObject(map[string]any{"batch": map[string]any{"type": "object"}}, "batch"), RequiredScopes: []string{"subscriptions:manage"}, RiskClass: 3, ApprovalPolicy: "required", AdminOnly: true, RBACPermission: "admin.settings", Executable: true, MCPEnabled: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: noRefs})
	}
	enrollmentInput, enrollmentOutput, _ := executableSchemas("servers.enrollment.issue")
	descriptors = append(descriptors, Descriptor{
		Name: "servers.enrollment.issue", Description: "为已存在服务器重新签发一次性 Agent 接入令牌；安全进程同时提供主控记录布局的脚本更新和卸载命令，不创建新服务器记录",
		InputSchema: enrollmentInput, OutputSchema: enrollmentOutput, RequiredScopes: []string{"servers:onboard"},
		ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", RiskClass: 2, ApprovalPolicy: "required",
		Idempotent: true, DataClassification: DataSensitive, SensitiveOutput: []string{"enrollment_token", "update_command", "uninstall_command"},
		MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: serverRefFromServerID,
	})
	deleteInput, deleteOutput, _ := executableSchemas("servers.delete")
	descriptors = append(descriptors, Descriptor{
		Name: "servers.delete", Description: "删除服务器注册及其全部入口、以它为入口的链路、端口转发、隧道、路由规则与遥测；经过它的其他入口服务器链路会一并删除并从订阅套餐移除。confirm_name 必须等于服务器名称（无名称时为 #ID）。校验结果的 impact 列出将删除的链路及离开的套餐。只想从某个拓扑移除服务器请用 topology.detach。清理完成后 Server ID 可被新服务器复用，旧服务器的指定授权不会继承",
		InputSchema: deleteInput, OutputSchema: deleteOutput, RequiredScopes: []string{"servers:write"},
		ResourceTypes: []string{"server"}, ResourceEvaluator: "server_ids", RiskClass: 3, ApprovalPolicy: "required",
		Idempotent: true, DataClassification: DataInternal, Destructive: true, MCPEnabled: true, Executable: true,
		MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: serverRefFromServerID,
	})
	detachInput, detachOutput, _ := executableSchemas("topology.detach")
	descriptors = append(descriptors, Descriptor{
		Name: "topology.detach", Description: "从一个入口服务器的拓扑中移除服务器、入口或导入节点，不删除资源本身：只截断 root_server_id 入口上经过它的链路（与 proxy_path_steps.truncate 规则相同），target_type=inbound 且是该拓扑的入口时删除以它为根的链路。端口转发、隧道和其他拓扑保持不变。校验结果的 impact 列出将删除或截断的链路、分支及离开的套餐",
		InputSchema: detachInput, OutputSchema: detachOutput, RequiredScopes: []string{"topology:write"},
		ResourceTypes: []string{"server", "inbound", "external_outbound"}, ResourceEvaluator: "server_ids", RiskClass: 3, ApprovalPolicy: "required",
		Idempotent: true, DataClassification: DataInternal, Destructive: true, MCPEnabled: true, Executable: true,
		MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: topologyDetachRefs,
	})
	input, output, evaluator := executableSchemas("subscription_plans.nodes.update")
	descriptors = append(descriptors, Descriptor{
		Name: "subscription_plans.nodes.update", Description: "保存订阅套餐节点修改，后台合并最新版本并通过访问变更流程应用",
		InputSchema: input, OutputSchema: output, RequiredScopes: []string{"subscription_plans:write"},
		ResourceTypes: []string{"subscription_plan", "inbound", "proxy_path", "external_outbound"}, ResourceEvaluator: evaluator,
		RiskClass: 3, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal,
		MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, RBACPermission: "admin.settings",
		ResolveResourceRefs: subscriptionPlanNodesUpdateRefs,
	})
	deletePlanInput, deletePlanOutput, _ := executableSchemas("subscription_plans.delete")
	descriptors = append(descriptors, Descriptor{
		Name: "subscription_plans.delete", Description: "删除订阅套餐；绑定用户只移除套餐、账号保留，授权经访问变更流程收回",
		InputSchema: deletePlanInput, OutputSchema: deletePlanOutput, RequiredScopes: []string{"subscription_plans:write"},
		ResourceTypes: []string{"subscription_plan"}, ResourceEvaluator: "subscription_plan_ids", RiskClass: 3,
		ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, Destructive: true,
		MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, RBACPermission: "admin.settings",
		ResolveResourceRefs: subscriptionPlanDeleteRefs,
	})
	for _, name := range []string{"inbounds.delete", "proxy_paths.delete", "proxy_path_steps.truncate"} {
		input, output, evaluator := executableSchemas(name)
		description := "删除代理拓扑资源，并自动从所有订阅套餐移除已删除节点"
		if name == "proxy_path_steps.truncate" {
			description = "删除所选步骤及后续步骤；删除同入口、同前缀分支的末端时移除整条选中链路及套餐关联，保留其他分支。有入口分流规则的路径保留。"
		}
		descriptors = append(descriptors, Descriptor{
			Name: name, Description: description, InputSchema: input, OutputSchema: output,
			RequiredScopes: []string{"topology:write"}, ResourceEvaluator: evaluator, RiskClass: 3,
			ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal,
			Destructive: true, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate,
			ResolveResourceRefs: writeResolver(name),
		})
	}
	descriptors = append(descriptors, subscriptionPlanOrderingDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, usersAccessDescriptors(user, userGroup, userDevice, userGroupMember, positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, userNodeAuthorizationDescriptors(positiveID, stringValue, boolValue, nullableString)...)
	descriptors = append(descriptors, billingRateDescriptors()...)
	descriptors = append(descriptors, trafficLedgerDescriptors(positiveID, stringValue)...)
	descriptors = append(descriptors, trafficDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, externalOutboundDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, networkDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, qgaDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, runtimeSecurityDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, probeMonitorDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, globalProbeDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, probeDDNSDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, ipDataDescriptors(stringValue, boolValue)...)
	descriptors = append(descriptors, vpngateDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, interconnectDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, proxyDSCPDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, agentPolicyDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, configHealthDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, forwardsDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, opsDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, auditDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, auditCollectionDescriptors()...)
	descriptors = append(descriptors, accountAuditStatusDescriptors()...)
	descriptors = append(descriptors, accountAuditPolicyDescriptors()...)
	descriptors = append(descriptors, systemDescriptors(positiveID, stringValue, boolValue, nullableString, nullableInteger)...)
	descriptors = append(descriptors, nodeOperationsDescriptors(positiveID, stringValue, boolValue, nullableString)...)
	descriptors = append(descriptors, nodeWorkspaceDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, remoteAccessDescriptors(positiveID, stringValue, boolValue)...)
	descriptors = append(descriptors, pluginDescriptors()...)
	for index := range descriptors {
		descriptors[index].Version = "1"
		descriptors[index].Documentation = "oboard://schemas/" + descriptors[index].Name
	}
	return descriptors
}

// usersAccessDescriptors builds the users and access-control capability set.
// User, group, member, device, and session capabilities are available to both
// management roles and follow the same administrator-account boundary as the
// panel's 用户与分组 tab.
func usersAccessDescriptors(user, userGroup, userDevice, userGroupMember, positiveID map[string]any, stringValue, boolValue map[string]any, nullableString, nullableInteger func() map[string]any) []Descriptor {
	adminWrite := func(name, description string, input, output json.RawMessage, risk int, destructive bool) Descriptor {
		return Descriptor{
			Name: name, Description: description, InputSchema: input, OutputSchema: output,
			RequiredScopes: []string{name + ":write"}, ResourceEvaluator: "user_ids",
			RiskClass: risk, ApprovalPolicy: "required", Idempotent: true,
			DataClassification: DataSensitive, SensitiveFields: []string{"user_identity"}, SensitiveInput: []string{"user_identity", "password"},
			Destructive: destructive, MCPEnabled: true, Executable: true,
			MinimumAccess: mcpauth.AccessOperate, RBACPermission: "admin.settings",
			ResolveResourceRefs: usersWriteResolver(name),
		}
	}
	adminRead := func(name, description string, output json.RawMessage, input json.RawMessage) Descriptor {
		return Descriptor{
			Name: name, Description: description, InputSchema: input, OutputSchema: output,
			RequiredScopes: []string{name + ":read"}, ReadOnly: true, Idempotent: true,
			DataClassification: DataSensitive, SensitiveFields: []string{"user_identity"},
			MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, RBACPermission: "admin.settings",
			ResolveResourceRefs: noRefs,
		}
	}
	userFull := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "username": stringValue, "nickname": stringValue,
		"role": stringValue, "status": stringValue, "speed_limit_mbps": map[string]any{"type": "integer"},
		"traffic_limit_bytes": stringValue, "traffic_used_bytes": stringValue,
		"subscription_configured": boolValue, "subscription_age_enabled": boolValue,
		"subscription_suspended": boolValue, "subscription_suspended_at": nullableString(),
		"subscription_suspend_reason": stringValue, "device_limit": map[string]any{"type": "integer"},
		"legacy_proxy_enabled": boolValue, "protected": boolValue,
		"created_at": stringValue, "updated_at": stringValue,
	})
	userUpdateChanges := closedObject(map[string]any{
		"nickname":                     map[string]any{"type": "string", "maxLength": 40},
		"role":                         map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer", "none"}},
		"status":                       map[string]any{"type": "string", "enum": []string{"active", "disabled"}},
		"password":                     map[string]any{"type": "string", "minLength": 8, "maxLength": 128, "writeOnly": true},
		"speed_limit_mbps":             map[string]any{"type": "integer", "minimum": -1},
		"traffic_limit_bytes":          map[string]any{"type": "integer", "minimum": -1},
		"traffic_reset_mode":           map[string]any{"type": "string", "enum": []string{"monthly", "month_day", "anniversary_month", "never"}},
		"traffic_reset_day":            map[string]any{"type": "integer", "minimum": 0, "maximum": 31},
		"subscription_burn_after_read": boolValue,
		"subscription_age_enabled":     boolValue,
		"subscription_age_public_key":  map[string]any{"type": "string", "maxLength": 4096},
	})
	userCreate := closedObject(map[string]any{
		"username":                     map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		"nickname":                     map[string]any{"type": "string", "maxLength": 40},
		"password":                     map[string]any{"type": "string", "minLength": 8, "maxLength": 128, "writeOnly": true},
		"role":                         map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer", "none"}},
		"status":                       map[string]any{"type": "string", "enum": []string{"active", "disabled"}},
		"speed_limit_mbps":             map[string]any{"type": "integer", "minimum": -1},
		"traffic_limit_bytes":          map[string]any{"type": "integer", "minimum": -1},
		"traffic_reset_mode":           map[string]any{"type": "string", "enum": []string{"monthly", "month_day", "anniversary_month", "never"}},
		"traffic_reset_day":            map[string]any{"type": "integer", "minimum": 0, "maximum": 31},
		"subscription_burn_after_read": boolValue,
	}, "username")
	groupChanges := closedObject(map[string]any{
		"name":                            map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		"description":                     map[string]any{"type": "string", "maxLength": 200},
		"role":                            map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer", "none"}},
		"enabled":                         boolValue,
		"subscription_custom_path_policy": map[string]any{"type": "string", "enum": []string{"inherit", "allow", "deny"}},
	})
	return []Descriptor{
		func() Descriptor {
			d := adminRead("users.get", "读取单个用户的管理摘要，不含任何凭据", rawSchema(userFull), schemaObject(map[string]any{"id": positiveID}, "id"))
			d.ResourceTypes = []string{"user"}
			d.ResourceEvaluator = "user_ids"
			d.ResolveResourceRefs = userRefFromIDField
			return d
		}(),
		adminRead("user_groups.list", "列出全部用户分组", rawSchema(arrayOf(userGroup)), schemaObject(nil)),
		adminRead("user_group_members.list", "列出全部用户分组与用户的成员关系", rawSchema(arrayOf(userGroupMember)), schemaObject(nil)),
		func() Descriptor {
			d := adminRead("user_devices.list", "列出指定用户的已登记设备", schemaObject(map[string]any{"devices": arrayOf(userDevice)}, "devices"), schemaObject(map[string]any{"user_id": positiveID}, "user_id"))
			d.ResourceTypes = []string{"user"}
			d.ResourceEvaluator = "user_ids"
			d.ResolveResourceRefs = userRefFromID
			return d
		}(),
		adminRead("user_devices.list_all", "列出全部用户的已登记设备", schemaObject(map[string]any{"devices": arrayOf(userDevice), "count": map[string]any{"type": "integer"}}, "devices"), schemaObject(nil)),
		adminWrite("users.create", "创建面板用户并分配角色与额度", schemaObject(map[string]any{"user": userCreate}, "user"), schemaObject(map[string]any{"user": userFull, "generated_password": stringValue, "change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue}, "user"), 2, false),
		adminWrite("users.update", "修改用户角色、状态、额度与订阅设置", schemaObject(map[string]any{"user_id": positiveID, "changes": userUpdateChanges}, "user_id", "changes"), schemaObject(map[string]any{"user": userFull, "changed_fields": stringArray(1, 32), "change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue}, "user"), 2, false),
		adminWrite("users.delete", "删除用户及其所有关联数据", schemaObject(map[string]any{"user_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "user_id", "confirm"), schemaObject(map[string]any{"deleted": boolValue, "user_id": positiveID, "change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue}, "deleted"), 3, true),
		adminWrite("users.session_revoke", "吊销用户全部登录会话与访问令牌", schemaObject(map[string]any{"user_id": positiveID}, "user_id"), schemaObject(map[string]any{"session_revoked": boolValue, "user_id": positiveID, "change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue}, "session_revoked"), 2, false),
		adminWrite("users.credentials.rotate", "更换用户节点密码与 UUID：旧代理凭据立即失效，客户端需重新拉取订阅。不返回明文密码。", schemaObject(map[string]any{"user_id": positiveID}, "user_id"), schemaObject(map[string]any{"rotated": boolValue, "user_id": positiveID, "change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue}, "rotated"), 2, false),
		adminWrite("user_groups.create", "创建用户分组并设置角色与策略", schemaObject(map[string]any{"user_group": closedObject(map[string]any{
			"name":                            map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
			"description":                     map[string]any{"type": "string", "maxLength": 200},
			"role":                            map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer", "none"}},
			"enabled":                         boolValue,
			"subscription_custom_path_policy": map[string]any{"type": "string", "enum": []string{"inherit", "allow", "deny"}},
		}, "name")}, "user_group"), schemaObject(map[string]any{"user_group": userGroup}, "user_group"), 2, false),
		adminWrite("user_groups.update", "修改用户分组的角色、启用状态与订阅策略", schemaObject(map[string]any{"group_id": positiveID, "changes": groupChanges}, "group_id", "changes"), schemaObject(map[string]any{"user_group": userGroup, "changed_fields": stringArray(1, 32)}, "user_group"), 2, false),
		adminWrite("user_groups.delete", "删除用户分组及其全部成员关系", schemaObject(map[string]any{"group_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "group_id", "confirm"), schemaObject(map[string]any{"deleted": boolValue, "group_id": positiveID}, "deleted"), 3, true),
		adminWrite("user_group_members.set", "新增或更新用户与分组的成员关系", schemaObject(map[string]any{"group_id": positiveID, "user_id": positiveID, "enabled": boolValue}, "group_id", "user_id"), schemaObject(map[string]any{"user_group_member": userGroupMember}, "user_group_member"), 2, false),
	}
}

func usersWriteResolver(name string) func(context.Context, any) ([]mcpauth.ResourceRef, error) {
	return func(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
		object, err := canonicalMap(input)
		if err != nil {
			return nil, err
		}
		if name == "users.create" || name == "user_groups.create" || name == "user_groups.update" || name == "user_groups.delete" {
			return nil, nil
		}
		id, ok := int64Value(object["user_id"])
		if !ok || id <= 0 {
			return nil, errors.New("user_id must be a positive integer ID")
		}
		return []mcpauth.ResourceRef{{Type: "user", ID: strconv.FormatInt(id, 10)}}, nil
	}
}

func writeResolver(name string) func(context.Context, any) ([]mcpauth.ResourceRef, error) {
	switch name {
	case "subscriptions.resume", "subscriptions.rotate", "subscriptions.custom_paths.set_alias":
		return userRefFromID
	case "subscriptions.custom_paths.set_policy":
		return subscriptionCustomPathPolicyRefs
	case "topology.write":
		return topologyWriteRefs
	case "inbounds.create":
		return inboundCreateRefs
	case "inbounds.update", "inbounds.padding.update":
		return inboundUpdateRefs
	case "proxy_paths.update":
		return proxyPathUpdateRefs
	case "proxy_paths.naming.update":
		return proxyPathRefFromPathID
	case "proxy_paths.create_direct":
		return proxyPathDirectRefs
	case "proxy_path_steps.create", "proxy_path_steps.update":
		return proxyPathStepWriteRefs
	case "inbounds.delete":
		return inboundDeleteRefs
	case "proxy_paths.delete":
		return proxyPathDeleteRefs
	case "proxy_path_steps.truncate":
		return proxyPathStepTruncateRefs
	case "topology.detach":
		return topologyDetachRefs
	case "topology.reuse_inbound":
		return topologyReuseInboundRefs
	case "deployments.apply":
		return serverRefsFromIDs
	case "servers.onboard":
		return serverOnboardRefs
	case "servers.update", "servers.extend_expiry", "servers.reset_traffic", "servers.enrollment.issue", "servers.delete":
		return serverUpdateRefs
	case "subscription_plans.nodes.update":
		return subscriptionPlanNodesUpdateRefs
	case "subscription_plans.delete":
		return subscriptionPlanDeleteRefs
	case "user_node_authorizations.set":
		return userNodeAuthorizationSetRefs
	case "user_node_authorizations.revoke":
		return userNodeAuthorizationRevokeRefs
	default:
		return noRefs
	}
}

func executableSchemas(name string) (json.RawMessage, json.RawMessage, string) {
	positiveID := map[string]any{"type": "integer", "minimum": 1}
	stringValue := map[string]any{"type": "string"}
	boolValue := map[string]any{"type": "boolean"}
	simpleOutput := func(properties map[string]any) json.RawMessage { return schemaObject(properties) }
	switch name {
	case "subscriptions.resume":
		return schemaObject(map[string]any{"user_id": positiveID}, "user_id"), simpleOutput(map[string]any{"id": positiveID, "user_id": positiveID, "resumed": boolValue}), "user_ids"
	case "subscriptions.rotate":
		return schemaObject(map[string]any{"user_id": positiveID}, "user_id"), simpleOutput(map[string]any{"user_id": positiveID, "rotated": boolValue}), "user_ids"
	case "subscriptions.custom_paths.set_alias":
		return schemaObject(map[string]any{"user_id": positiveID, "alias": map[string]any{"type": "string", "maxLength": 64}, "delete": boolValue}, "user_id"), simpleOutput(map[string]any{"user_id": positiveID, "deleted": boolValue, "subscription_custom_path": closedObject(map[string]any{"user_id": positiveID, "alias": stringValue})}), "user_ids"
	case "subscriptions.custom_paths.set_policy":
		return schemaObject(map[string]any{"target_type": map[string]any{"type": "string", "enum": []string{"global", "user", "group"}}, "target_id": map[string]any{"type": "integer", "minimum": 0}, "mode": stringValue}, "target_type", "mode"), simpleOutput(map[string]any{"target_type": stringValue, "target_id": map[string]any{"type": "integer"}, "mode": stringValue}), "user_ids"
	case "subscription_plans.nodes.update":
		node := closedObject(map[string]any{
			"node_type": map[string]any{"type": "string", "enum": []string{"inbound", "proxy_path", "external_outbound"}},
			"node_id":   positiveID, "display_group": map[string]any{"type": "string", "maxLength": 100},
		}, "node_type", "node_id")
		return schemaObject(map[string]any{
				"plan_id": positiveID, "op": map[string]any{"type": "string", "enum": []string{"add", "remove", "replace"}},
				"nodes":                 map[string]any{"type": "array", "maxItems": 256, "items": node},
				"display_group":         map[string]any{"type": "string", "maxLength": 100},
				"expected_lock_version": positiveID, "base_revision_id": positiveID,
				"change_summary": map[string]any{"type": "string", "maxLength": 500},
			}, "plan_id", "op", "nodes"), simpleOutput(map[string]any{
				"plan_id": positiveID, "no_change": boolValue, "lock_version": positiveID,
				"latest_revision_id": positiveID, "pending_revision_id": map[string]any{"type": "integer", "minimum": 0},
				"access_change_id": map[string]any{"type": "integer", "minimum": 0}, "access_change_status": stringValue,
				"queued_tasks": map[string]any{"type": "integer", "minimum": 0}, "reconcile_queued": boolValue,
				"change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue,
			}), "subscription_plan_ids"
	case "subscription_plans.delete":
		return schemaObject(map[string]any{"plan_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "plan_id", "confirm"), simpleOutput(map[string]any{
			"deleted": boolValue, "plan_id": positiveID, "unbound_user_count": map[string]any{"type": "integer", "minimum": 0},
			"access_change_id": map[string]any{"type": "integer", "minimum": 0}, "access_change_status": stringValue,
			"change_id": map[string]any{"type": "integer", "minimum": 0}, "pending_servers": map[string]any{"type": "array", "items": positiveID}, "completion": stringValue,
		}), "subscription_plan_ids"
	case "servers.onboard":
		probeTarget := map[string]any{"type": "string", "enum": []string{"auto", "cloudflare", "12306", "google"}}
		serverInput := closedObject(map[string]any{
			"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}, "region_code": stringValue, "region_mode": stringValue, "ip_stack": stringValue,
			"listen_ip": stringValue, "listen_mode": stringValue, "entry_address": stringValue, "entry_ip_mode": stringValue,
			"port_range_start": map[string]any{"type": "integer", "description": "公网自动托管端口池起点（默认 10000）"}, "port_range_end": map[string]any{"type": "integer", "description": "公网自动托管端口池终点（默认 20000）"},
			"internal_port_range_start": map[string]any{"type": "integer", "description": "回环内部端口池起点（默认 30000）"}, "internal_port_range_end": map[string]any{"type": "integer", "description": "回环内部端口池终点（默认 59999）"},
			"udp_inbound_mode": stringValue, "mtu_mode": stringValue, "mtu_value": map[string]any{"type": "integer"},
			"mtu_probe_host": stringValue, "mtu_probe_port": map[string]any{"type": "integer"}, "mtu_overhead_bytes": map[string]any{"type": "integer"},
			"connection_audit_enabled": map[string]any{"type": "boolean", "description": "省略时跟随全局连接审计默认。不要因为未提到该开关就传 false"}, "time_correction_mode": stringValue,
			"offline_notify_enabled": map[string]any{"type": "boolean", "description": "省略时默认 true"}, "offline_after_seconds": map[string]any{"type": "integer"},
			"resource_history_enabled": map[string]any{"type": "boolean", "description": "省略时默认 true"}, "latency_probe_enabled": map[string]any{"type": "boolean", "description": "省略时默认 true。未赋值时不要传 false"}, "latency_probe_mode": map[string]any{"type": "string", "enum": []string{"tcp", "icmp"}}, "latency_probe_public_target": probeTarget,
			"latency_probe_interval_seconds": map[string]any{"type": "integer", "minimum": 30, "maximum": 86400}, "latency_probe_sample_count": map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
			"latency_probe_max_targets": map[string]any{"type": "integer", "minimum": 1, "maximum": 256},
			"monitoring_mode":           map[string]any{"type": "string", "enum": []string{"lightweight", "standard"}, "description": "省略时默认 lightweight"},
			"service_start_at":          stringValue, "expires_at": stringValue, "expiry_long_term": map[string]any{"type": "boolean", "description": "是否设为长期有效（适用于弹性实例或按量计费服务器；开启时自动清空到期日期并关闭自动续期）"}, "auto_renew_enabled": boolValue, "renewal_cycle": map[string]any{"type": "string", "enum": []string{"monthly", "quarterly", "semiannual", "annual", "one_time"}, "description": "monthly/quarterly/semiannual/annual 为周期续费，one_time 为一次性付费（不支持自动续期；同时配置 service_start_at 与 expires_at 时按起止区间天数摊销月度支出）"}, "expiry_notify_enabled": boolValue,
			"billing_price":             map[string]any{"type": []string{"number", "null"}, "minimum": 0, "maximum": 10000000, "description": "每个续费周期的实例价格，留空表示未设置，0 表示免费"},
			"billing_currency":          map[string]any{"type": "string", "pattern": "^[A-Za-z]{3}$", "description": "实例价格货币代码（3 位 ISO-4217，默认 CNY）"},
			"traffic_reset_mode": map[string]any{"type": "string", "enum": []string{"monthly", "month_day"}, "description": "为空时自动按 service_start_at(优先)或 expires_at 的日推导(仅日精度),例如 2025-07-05 起租即每月5日重置"}, "traffic_reset_day": map[string]any{"type": "integer", "minimum": 1, "maximum": 31, "description": "为空时同上自动推导"}, "traffic_limit_bytes": map[string]any{"type": "integer", "minimum": 0}, "traffic_used_bytes": map[string]any{"type": "integer", "minimum": 0},
			"display_tags": serverDisplayTagsSchema(),
			"bbr_qdisc":    map[string]any{"type": "string", "enum": []string{"off", "fq", "cake", "fq_pie"}, "description": "单台服务器的 BBR 安装覆盖；省略则跟随系统设置 server_default_bbr_qdisc，签发接入令牌时把当时的系统设置固定到此服务器，之后修改系统设置不再影响它；只影响此服务器之后签发的安装命令，已安装服务器需重新运行安装命令"}, "bbr_cake_bandwidth_mbit": map[string]any{"type": "integer", "minimum": 0, "maximum": 100000, "description": "仅 bbr_qdisc=cake 时使用的出站整形带宽 Mbit/s，0 为不限速"},
			"tcp_tuning": map[string]any{"type": "string", "enum": []string{"on", "off"}, "description": "单台服务器的 TCP 调优安装覆盖：省略则跟随系统设置 server_default_tcp_tuning_enabled，on 强制开启，off 关闭（不需要调优的服务器）；只影响此服务器之后签发的安装命令，已安装服务器需重新运行安装命令"},
		}, "name", "auto_renew_enabled")
		serverInput["if"] = map[string]any{"properties": map[string]any{"auto_renew_enabled": map[string]any{"const": true}}}
		serverInput["then"] = map[string]any{"required": []string{"renewal_cycle"}}
		serverOutputProperties := map[string]any{}
		for key, value := range serverInput["properties"].(map[string]any) {
			serverOutputProperties[key] = value
		}
		serverOutputProperties["bbr_qdisc"] = stringValue
		serverOutputProperties["tcp_tuning"] = stringValue
		serverOutputProperties["id"] = map[string]any{"type": "integer", "minimum": 1, "description": "自动分配最小空闲 Server ID；删除清理完成后可复用，不是永久身份标识"}
		serverOutput := map[string]any{"type": "object", "properties": serverOutputProperties, "required": []string{"id", "name"}}
		return schemaObject(map[string]any{"server": serverInput, "issue_enrollment_token": boolValue}, "server"), simpleOutput(map[string]any{"server": serverOutput, "enrollment_expires_at": stringValue, "enrollment_token": stringValue}), "servers.allow_create"
	case "servers.update":
		probeTarget := map[string]any{"type": "string", "enum": []string{"auto", "cloudflare", "12306", "google"}}
		changes := closedObject(map[string]any{
			"name": stringValue, "entry_address": stringValue,
			"entry_ip_mode":        map[string]any{"type": "string", "enum": []string{"auto", "ipv4", "ipv6", "custom", "ddns"}, "description": "服务器默认入口：auto 优先 IPv4、ipv4、ipv6、custom 使用 entry_address；ddns 使用该服务器一条已启用的 DDNS 记录的域名（需同时传 entry_ddns_record_id，记录在 probe_ddns.save 中创建，record_types=both 即双栈）。所有 entry_ip_mode=auto（跟随服务器）且未单独引用 DDNS 的入口，订阅 Host 改用该域名；单独选了 IPv4/IPv6/自定义/DDNS 或已开启自身解析的入口不受影响。服务器之间的链路仍直连 IP。改回其他模式会释放该记录"},
			"entry_ddns_record_id": map[string]any{"type": "integer", "minimum": 1, "description": "entry_ip_mode=ddns 时必填：同一服务器上已启用的 DDNS 记录 ID。被设为默认入口的 DDNS 记录不能删除或停用"},
			"region_mode":          stringValue, "region_code": stringValue, "listen_ip": stringValue,
			"listen_mode": stringValue, "ip_stack": stringValue, "udp_inbound_mode": stringValue,
			"mtu_mode": stringValue, "mtu_value": map[string]any{"type": "integer"},
			"mtu_probe_host": stringValue, "mtu_probe_port": map[string]any{"type": "integer"},
			"mtu_overhead_bytes": map[string]any{"type": "integer"},
			"port_range_start":   map[string]any{"type": "integer", "description": "公网自动托管端口池起点；缩小范围时落在范围外的托管监听会自动迁移到新范围"}, "port_range_end": map[string]any{"type": "integer", "description": "公网自动托管端口池终点"},
			"internal_port_range_start": map[string]any{"type": "integer", "description": "回环内部端口池起点"}, "internal_port_range_end": map[string]any{"type": "integer", "description": "回环内部端口池终点"},
			"connection_audit_enabled": boolValue, "resource_history_enabled": boolValue, "time_correction_mode": stringValue,
			"latency_probe_enabled": boolValue, "latency_probe_mode": map[string]any{"type": "string", "enum": []string{"tcp", "icmp"}},
			"latency_probe_public_target": probeTarget, "latency_probe_interval_seconds": map[string]any{"type": "integer", "minimum": 30, "maximum": 86400},
			"latency_probe_sample_count": map[string]any{"type": "integer", "minimum": 1, "maximum": 10},
			"monitoring_target_task_id":  map[string]any{"type": "integer", "minimum": 0, "description": "卡片延迟与丢包显示目标：0 为公网探测，正整数为分配到此服务器的已启用探测任务 ID；仅修改显示，不修改探测计划"},
			"latency_probe_max_targets":  map[string]any{"type": "integer", "minimum": 1, "maximum": 256},
			"offline_notify_enabled":     boolValue, "offline_after_seconds": map[string]any{"type": "integer"},
			"service_start_at": stringValue, "clear_service_start_at": boolValue, "expires_at": stringValue, "clear_expires_at": boolValue, "expiry_long_term": map[string]any{"type": "boolean", "description": "是否设为长期有效（适用于弹性实例或按量计费服务器；开启时自动清空到期日期并关闭自动续期）"}, "auto_renew_enabled": boolValue, "renewal_cycle": map[string]any{"type": "string", "enum": []string{"monthly", "quarterly", "semiannual", "annual", "one_time"}, "description": "monthly/quarterly/semiannual/annual 为周期续费，one_time 为一次性付费（不支持自动续期；同时配置 service_start_at 与 expires_at 时按起止区间天数摊销月度支出）"}, "expiry_notify_enabled": boolValue,
			"billing_price":       map[string]any{"type": []string{"number", "null"}, "minimum": 0, "maximum": 10000000, "description": "每个续费周期的实例价格，0 表示免费；清空价格请传 clear_billing_price=true"},
			"clear_billing_price": map[string]any{"type": "boolean", "description": "为 true 时清空实例价格（回到未设置状态）"},
			"billing_currency": map[string]any{"type": "string", "pattern": "^[A-Za-z]{3}$", "description": "实例价格货币代码（3 位 ISO-4217，如 CNY、USD、EUR）"},
			"traffic_reset_mode": map[string]any{"type": "string", "enum": []string{"monthly", "month_day"}, "description": "为空且账期日期变更时自动按当前 service_start_at(优先)或 expires_at 的日推导；仅设置 traffic_reset_day 时自动使用 month_day"}, "traffic_reset_day": map[string]any{"type": "integer", "minimum": 1, "maximum": 31, "description": "单独设置时自动将 traffic_reset_mode 切换为 month_day；为空时可按账期日期推导"}, "traffic_limit_bytes": map[string]any{"type": "integer", "minimum": 0}, "traffic_used_bytes": map[string]any{"type": "integer", "minimum": 0},
			"reset_traffic_on_cycle_change": map[string]any{"type": "boolean", "description": "仅在本次修改导致生效流量重置周期变化且未显式传 traffic_used_bytes 时生效：true 清零重置当前周期流量从 0 重新统计；false 不清零，按新周期从历史监控与代理流量记录重新计算（默认 false）。与 traffic_used_bytes 互斥；通过 MCP 修改前应先询问用户是否重置当前周期流量"},
			"display_tags":                  serverDisplayTagsSchema(),
			"authorization_fast_lane":       boolValue, "runtime_users_enabled": boolValue,
			"bbr_qdisc": map[string]any{"type": "string", "enum": []string{"off", "fq", "cake", "fq_pie"}, "description": "单台服务器的 BBR 安装覆盖；省略不修改，改回跟随系统设置 server_default_bbr_qdisc 请传 clear_bbr_qdisc=true。签发接入令牌时若仍跟随系统设置会把当时的系统设置固定到此服务器，之后修改系统设置不再影响它；只影响此服务器之后签发的安装命令，已安装服务器需重新运行安装命令"}, "clear_bbr_qdisc": map[string]any{"type": "boolean", "description": "为 true 时清除单台服务器的 BBR 安装覆盖（并清零 CAKE 带宽），改回跟随系统设置 server_default_bbr_qdisc"}, "bbr_cake_bandwidth_mbit": map[string]any{"type": "integer", "minimum": 0, "maximum": 100000, "description": "仅 bbr_qdisc=cake 时使用的出站整形带宽 Mbit/s，0 为不限速"},
			"tcp_tuning": map[string]any{"type": "string", "enum": []string{"on", "off"}, "description": "单台服务器的 TCP 调优安装覆盖：on 强制开启，off 关闭（不需要调优的服务器）；省略不修改，改回跟随系统设置 server_default_tcp_tuning_enabled 请传 clear_tcp_tuning=true；只影响此服务器之后签发的安装命令，已安装服务器需重新运行安装命令"}, "clear_tcp_tuning": map[string]any{"type": "boolean", "description": "为 true 时清除单台服务器的 TCP 调优安装覆盖，改回跟随系统设置 server_default_tcp_tuning_enabled"},
			"stealth_enabled": map[string]any{"type": "boolean", "description": "安全进程开关：开启后必须通过 servers.enrollment.issue 获取安装命令并在服务器重新安装 Agent；安装命令自动启动随机目录、进程名和服务名的新 Agent，成功后清理旧安装。关闭时已注册且在线的服务器会收到 apply_stealth 任务"},
		})
		portItem := closedObject(map[string]any{"kind": stringValue, "scope_key": stringValue, "server_id": positiveID, "pool": stringValue, "listen_ip": stringValue, "network": stringValue, "port": map[string]any{"type": "integer"}})
		portMigration := closedObject(map[string]any{
			"moves":    map[string]any{"type": "array", "items": closedObject(map[string]any{"kind": stringValue, "scope_key": stringValue, "server_id": positiveID, "pool": stringValue, "from_port": map[string]any{"type": "integer"}, "to_port": map[string]any{"type": "integer"}})},
			"released": map[string]any{"type": "array", "items": portItem},
		})
		portMigration["description"] = "端口范围变更时自动迁移的托管监听：moves 为移到新范围内的端口，released 为已无路径使用而释放的记录；需下发部署后生效。新范围空闲端口不足时整次更新被拒绝，需扩大范围或手动迁移"
		return schemaObject(map[string]any{"server_id": positiveID, "changes": changes}, "server_id", "changes"), simpleOutput(map[string]any{
			"operation_id":                 stringValue,
			"server_id":                    positiveID,
			"revision":                     stringValue,
			"changed_fields":               stringArray(1, 32),
			"port_migration":               portMigration,
			"traffic_cycle_action":         map[string]any{"type": "string", "enum": []string{"reset", "recalculate"}},
			"traffic_upload_bytes":         map[string]any{"type": "integer", "minimum": 0},
			"traffic_download_bytes":       map[string]any{"type": "integer", "minimum": 0},
			"proxy_traffic_upload_bytes":   map[string]any{"type": "integer", "minimum": 0},
			"proxy_traffic_download_bytes": map[string]any{"type": "integer", "minimum": 0},
			"traffic_period_start":         stringValue,
			"traffic_period_end":           stringValue,
		}), "server_ids"
	case "servers.enrollment.issue":
		return schemaObject(map[string]any{"server_id": positiveID}, "server_id"), simpleOutput(map[string]any{
			"server":                closedObject(map[string]any{"id": positiveID, "name": stringValue, "stealth_enabled": boolValue, "agent_connected": boolValue, "status": stringValue}),
			"enrollment_expires_at": stringValue, "enrollment_token": stringValue, "update_command": stringValue, "uninstall_command": stringValue,
		}), "server_ids"
	case "servers.delete":
		return schemaObject(map[string]any{"server_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}, "confirm_name": map[string]any{"type": "string", "minLength": 1, "maxLength": 200, "description": "服务器名称（无名称时为 #ID），用于确认删除对象"}}, "server_id", "confirm", "confirm_name"), simpleOutput(map[string]any{"deleted": boolValue, "server_id": positiveID}), "server_ids"
	case "topology.detach":
		return schemaObject(map[string]any{
			"root_server_id": positiveID,
			"target_type":    map[string]any{"type": "string", "enum": []string{"server", "inbound", "external_outbound"}},
			"target_id":      positiveID,
			"confirm":        map[string]any{"type": "boolean", "const": true},
		}, "root_server_id", "target_type", "target_id", "confirm"), simpleOutput(map[string]any{"detached": boolValue, "impact": map[string]any{"type": "object"}, "requires_deployment": boolValue}), "server_ids"
	case "servers.extend_expiry":
		return schemaObject(map[string]any{
			"server_id": positiveID,
			"months":    map[string]any{"type": "integer", "minimum": 1, "maximum": 120, "description": "按自然月顺延到同一日期（月底取当月最后一天）；1 年传 12。与 days 二选一"},
			"days":      map[string]any{"type": "integer", "minimum": 1, "maximum": 3650, "description": "按自然日顺延。与 months 二选一"},
		}, "server_id"), simpleOutput(map[string]any{"server_id": positiveID, "expires_at": stringValue, "months": map[string]any{"type": "integer"}, "days": map[string]any{"type": "integer"}}), "server_ids"
	case "servers.reset_traffic":
		return schemaObject(map[string]any{"server_id": positiveID}, "server_id"), simpleOutput(map[string]any{
			"server_id":              positiveID,
			"traffic_used_bytes":     map[string]any{"type": "integer", "minimum": 0},
			"traffic_upload_bytes":   map[string]any{"type": "integer", "minimum": 0},
			"traffic_download_bytes": map[string]any{"type": "integer", "minimum": 0},
			"traffic_period_start":   stringValue,
			"traffic_period_end":     stringValue,
		}), "server_ids"
	case "deployments.apply":
		return schemaObject(map[string]any{"server_ids": idArray(1, 100), "reason": map[string]any{"type": "string", "maxLength": 500}}, "server_ids"), simpleOutput(map[string]any{"deployment": closedObject(map[string]any{"config_version": map[string]any{"type": "integer"}, "server_ids": idArray(0, 100), "status": stringValue})}), "server_ids"
	case "inbounds.create", "inbounds.update":
		inboundKinds := []string{"vless-reality", "vless-ws", "vless-tcp", "hy2-tls", "hy2-salamander", "anytls-basic", "anytls-large-padding", "ss-aes-128-gcm", "ss-aes-256-gcm", "ss-2022-128", "ss-2022-256", "mieru-basic", "snell-v4", "snell-v6", "socks5-auth", "ssh-restricted"}
		realityInput := closedObject(map[string]any{
			"handshake_server": map[string]any{"type": "string", "minLength": 1, "maxLength": 253},
			"handshake_port":   map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
			"short_id":         map[string]any{"type": "string", "pattern": "^(?:[0-9a-fA-F]{2}){1,8}$"},
		})
		inboundProperties := map[string]any{
			"server_id":          positiveID,
			"name":               map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
			"kind":               map[string]any{"type": "string", "enum": inboundKinds},
			"protocol":           map[string]any{"type": "string", "enum": []string{"vless", "hy2", "anytls", "shadowsocks", "mieru", "snell", "socks", "ssh"}},
			"listen_ip":          map[string]any{"type": "string", "maxLength": 255},
			"port":               map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
			"advertise_port":     map[string]any{"type": "integer", "minimum": 0, "maximum": 65535, "description": "对外端口，0 表示与监听端口一致；启用 NAT 映射时需与监听端口不同。Snell 共享端口可对应一个 NAT 对外端口，每个授权身份使用独立 PSK"},
			"entry_ip_mode":      map[string]any{"type": "string", "enum": []string{"auto", "ipv4", "ipv6", "custom"}},
			"external_ip":        map[string]any{"type": "string", "maxLength": 255},
			"dns_sync_enabled":   map[string]any{"type": "boolean", "description": "默认 false，是否让主控写入并维护入口解析记录。只有双栈入口（entry_ip_mode=auto 且 dns_record_types=both，订阅 Host 用解析域名）可以开启；单栈入口直接用 IP 连接，不创建解析，除非全局设置 dns_always_resolve=true，否则开启会返回 validation_failed。TLS 入口不需要它：证书域名作为 SNI 即可完成握手，订阅 Host 可以直接是服务器 IP。true 时必须有 dns_domain 与 dns_credential_id。租户仅一条凭据或 bootstrap default_dns_credential_id 可由服务端自动填充；否则 validation_failed 返回 missing_dns_credential 与 available_credentials"},
			"dns_credential_id":  map[string]any{"type": []string{"integer", "null"}, "description": "DNS 凭据。dns_sync_enabled=true 时必填。托管证书入口即使不同步解析也用它走 DNS-01 自动签发；已有覆盖该 SNI 的证书时可以留空。唯一启用凭据或 bootstrap default_dns_credential_id 可省略并由服务端填充；dns_sync_enabled=true 时无法填充的错误带 available_credentials: [{id, name, provider}]"},
			"dns_domain":         map[string]any{"type": "string", "maxLength": 253, "description": "入口解析域名，只在需要主控维护解析记录时填写；dns_sync_enabled=true 时必填。托管证书若未填 certificate_domain，主控用此域名作为 SNI；修改后会删除旧解析、写入新解析，跟随证书域名，已有覆盖证书则立刻绑定"},
			"dns_proxy_enabled":  boolValue,
			"dns_record_types":   map[string]any{"type": "string", "enum": []string{"auto", "a", "aaaa", "both"}, "description": "both 配合 entry_ip_mode=auto 表示双栈入口（A + AAAA），是默认唯一允许 DNS 同步的形态；a/aaaa/auto 为单栈，仅在 dns_always_resolve=true 时可同步"},
			"ddns_record_id":     map[string]any{"type": []string{"integer", "null"}, "description": "可选。引用同一台服务器上的拨测 DDNS 记录，订阅 Host 使用该记录的域名。不开启 dns_sync_enabled，也不改变证书 SNI。记录在 probe_ddns.save 中创建"},
			"tls":                boolValue,
			"certificate_mode":   map[string]any{"type": "string", "enum": []string{"external", "auto", "exact", "wildcard", "explicit"}, "description": "TLS 入口默认 auto。auto/exact/wildcard 由主控在部署时匹配或申请证书，创建不要求证书已就绪；explicit 才需要 certificate_id；Reality 必须 external"},
			"certificate_id":     map[string]any{"type": []string{"integer", "null"}, "description": "仅 certificate_mode=explicit 时需要；auto 不要填，也不要为了绕过签发去改 external"},
			"certificate_domain": map[string]any{"type": "string", "maxLength": 253, "description": "SNI 域名。若全局开启自动 SNI（auto_sni_enabled=true），创建托管证书入口时留空会自动按规则生成并优先于 dns_domain / DDNS，且不创建 DNS 解析；未开启自动 SNI 时省略则跟随 dns_domain。托管模式必须最终是有效域名，但不需要证书已经签发完成，也不需要解析到本机——客户端连接服务器 IP 时仍用它完成 TLS"},
			"auto_sni":           map[string]any{"type": "boolean", "description": "可选。为 true 时显式按自动 SNI 规则生成（创建或更新时重新生成）certificate_domain，不能与非空 certificate_domain 同时传入，不创建 DNS 解析记录"},
			"config_json":        map[string]any{"type": "string", "maxLength": 65536},
			"reality":            realityInput,
			"rotate_reality_key": boolValue,
			"enabled":            boolValue,
		}
		inboundProperties["anytls_padding"] = closedObject(map[string]any{
			"preset_id": map[string]any{"type": "string", "enum": []string{"balanced_v1", "light_v1"}},
			"auto_tune": boolValue,
		}, "preset_id")
		// Guidance for the most common protocol shapes so clients do not need
		// to reverse-engineer the stored config_json contracts:
		//   vless Reality: kind plus the non-secret reality object is the public
		//     input. Controller owns TLS/flow normalization and the keypair.
		//   hysteria2: kind hy2-tls is standard TLS; hy2-salamander adds
		//     per-inbound Salamander obfs. Bandwidth is per-inbound
		//     (default 1000/500) and is not stored in node presets.
		//   hysteria2/anytls: pass dns_domain; certificate_mode=auto lets
		//     Controller issue or match the certificate during deployment.
		//     Create does not wait for a ready certificate.
		//   shadowsocks 2022: method + password (generated when omitted).
		//   mieru: transport/multiplexing defaults are filled automatically.
		//   socks: authenticated SOCKS5 using each authorized user's credentials.
		//   snell: one shared v4/v6 listener with a standard PSK per identity;
		//     v6 config_json.shaping selects those PSKs by their derived profile.
		inboundGuidance := "select an explicit kind; kind=vless-reality accepts only the non-secret reality.handshake_server, reality.handshake_port, and optional reality.short_id fields, while the Controller generates and retains the Reality keypair; set rotate_reality_key=true only when an update must rotate it; config_json.tls.reality.dest and caller-supplied Reality private/public keys are rejected with their exact JSON path before save; TLS kinds anytls-*, hy2-tls, hy2-salamander, and vless-ws require a certificate-covering SNI (certificate_domain, auto-generated when global auto_sni_enabled=true or auto_sni=true, or inherited from dns_domain) and default to certificate_mode=auto with dns_sync_enabled=false: SNI need not resolve to this host and subscription Host may be the server public IP; when auto_sni_enabled=true, omitting certificate_domain generates a decoupled single-label SNI under the configured subdomain prefix and base domain without creating A/AAAA DNS records, taking precedence over dns_domain and DDNS; set dns_sync_enabled=true only for a dual-stack entry (entry_ip_mode=auto with dns_record_types=both, subscription Host becomes dns_domain); single-stack entries are reached by IP and keep no DNS record unless the panel setting dns_always_resolve is on; dns_credential_id is required only when dns_sync_enabled=true (a single tenant DNS credential or bootstrap default_dns_credential_id is filled automatically; otherwise create/update fail before ready with code missing_dns_credential and available_credentials [{id,name,provider}]); omit certificate_domain to auto-generate (when auto_sni_enabled) or follow dns_domain; changing dns_domain deletes the previous DNS records, writes the new ones, follows SNI unless a custom SNI was already set, immediately binds a ready covering certificate when one exists, and otherwise issues it on the next deploy; Controller matches or issues the managed certificate during deployment, so create must not wait for a ready certificate, must not switch to external as a placeholder, and must not send the operator to the panel to pre-issue the certificate; kind=hy2-salamander generates a per-inbound Salamander obfs password; HY2 bandwidth is per-inbound (default up 1000 / down 500) and is not stored in node presets; config_json remains available only for protocol-specific advanced options; Snell supports shared_port only (config_json.listener_mode may be omitted); shared_port uses independent standard PSKs with at most 64 credentials and requires reported v4/v6 PSK and runtime users capabilities, rejects unsafe-raw, and keeps native reuse without QUIC Proxy. A v6 mode=default inbound may set config_json.shaping {padding_style, max_padding, first_record_density{mode inside|outside,min,max}}: the traffic profile is derived from the PSK, so Controller selects every identity PSK on the inbound to meet the policy and rotates only identities whose PSK no longer meets it (their clients must refresh the subscription); infeasible policies fail with snell_shaping_infeasible. inbounds.update saves shared listener parameters and queues controlled deployment; independent per-identity ports and listener-mode preview/apply capabilities are removed. A public shared Snell inbound cannot be a managed chain target; use a generated internal chain service. Parameter profiles never own listener_mode or user PSKs; saved configuration is not proof of runtime confirmation"
		inboundOutput := closedObject(map[string]any{
			"id": positiveID, "revision": stringValue, "server_id": positiveID, "name": stringValue,
			"protocol": stringValue, "listen_ip": stringValue, "port": map[string]any{"type": "integer"}, "advertise_port": map[string]any{"type": "integer"},
			"entry_ip_mode": stringValue, "external_ip": stringValue, "dns_sync_enabled": boolValue,
			"ddns_record_id": map[string]any{"type": []string{"integer", "null"}}, "ddns_domain": stringValue,
			"dns_credential_id": map[string]any{"type": []string{"integer", "null"}}, "dns_domain": stringValue, "dns_record_types": stringValue,
			"tls": boolValue, "certificate_mode": stringValue, "certificate_domain": stringValue, "kind": stringValue, "enabled": boolValue, "advanced_configured": boolValue, "listener_mode": stringValue, "credential_limit": map[string]any{"type": "integer"}, "active_mode": stringValue, "active_port": map[string]any{"type": "integer"},
		})
		if name == "inbounds.create" {
			inboundFields := closedObject(inboundProperties, "server_id", "name", "kind", "port")
			input := schemaObject(map[string]any{"inbound": inboundFields}, "inbound")
			input = withSchemaDescription(input, inboundGuidance)
			input = withSchemaExamples(input, []any{
				map[string]any{"inbound": map[string]any{
					"server_id": 1, "name": "VLESS Reality", "kind": "vless-reality", "port": 443,
					"reality": map[string]any{"handshake_server": "gateway.icloud.com", "handshake_port": 443}, "enabled": true,
				}},
				map[string]any{"inbound": map[string]any{
					"server_id": 1, "name": "OC AnyTLS SNI", "kind": "anytls-basic", "port": 443,
					"certificate_domain": "oc.example.com", "certificate_mode": "auto", "enabled": true,
				}},
				map[string]any{"inbound": map[string]any{
					"server_id": 1, "name": "OC AnyTLS Dual Stack", "kind": "anytls-basic", "port": 443,
					"entry_ip_mode": "auto", "dns_record_types": "both",
					"dns_sync_enabled": true, "dns_credential_id": 1, "dns_domain": "oc.example.com",
					"certificate_mode": "auto", "enabled": true,
				}},
			})
			return input, simpleOutput(map[string]any{"inbound": inboundOutput, "requires_deployment": boolValue}), "server_ids"
		}
		delete(inboundProperties, "anytls_padding")
		inboundFields := closedObject(inboundProperties)
		input := schemaObject(map[string]any{"inbound_id": positiveID, "changes": inboundFields}, "inbound_id", "changes")
		return withSchemaDescription(input, inboundGuidance), simpleOutput(map[string]any{"inbound": inboundOutput, "requires_deployment": boolValue}), "server_ids"
	case "inbounds.padding.update":
		return schemaObject(map[string]any{
			"inbound_id":     positiveID,
			"operation":      map[string]any{"type": "string", "enum": []string{"replace_preset", "regenerate", "set_custom"}},
			"preset_id":      map[string]any{"type": "string", "enum": []string{"balanced_v1", "light_v1"}},
			"auto_tune":      boolValue,
			"padding_scheme": map[string]any{"type": "array", "minItems": 2, "maxItems": 65, "items": stringValue},
		}, "inbound_id", "operation"), simpleOutput(map[string]any{"inbound": map[string]any{"type": "object"}, "requires_deployment": boolValue}), "server_ids"
	case "topology.reuse_inbound":
		source := closedObject(map[string]any{"inbound_id": positiveID, "step_id": positiveID})
		return schemaObject(map[string]any{"sources": map[string]any{"type": "array", "minItems": 1, "maxItems": 64, "items": source}, "target_server_id": positiveID, "target_kind": stringValue, "target_inbound_id": positiveID, "chain_protocol": map[string]any{"type": "string", "enum": []string{"oproto", "shadowsocks", "vless", "mieru", "socks"}, "default": "oproto"}, "chain_method": stringValue, "reality_handshake_server": stringValue, "reality_handshake_port": map[string]any{"type": "integer"}, "oproto_udp": map[string]any{"type": "string", "enum": []string{"auto", "native", "uot", "off"}}, "oproto_quic_mode": map[string]any{"type": "string", "enum": []string{"allow", "reject_on_uot", "reject"}}, "oproto_max_links": map[string]any{"type": "integer", "minimum": 0, "maximum": 32}, "oproto_padding_mode": map[string]any{"type": "string", "enum": []string{"off", "random", "bucket"}}, "transport_mode": stringValue, "tunnel_type": stringValue, "ssh_port": map[string]any{"type": "integer"}, "persistent_keepalive": map[string]any{"type": "integer"}, "mtu": map[string]any{"type": "integer", "minimum": 0, "maximum": 9000, "description": "WireGuard 隧道 MTU（0 或省略为默认 1420，显式范围为 1280-9000）；同一共享隧道的不同链路必须一致"}, "address_family": proxyPathAddressFamilySchema(), "copy_mode": stringValue, "branch_path_id": positiveID}, "sources", "target_server_id", "target_kind"), simpleOutput(map[string]any{"result_path_count": map[string]any{"type": "integer"}, "affected_server_ids": idArray(0, 100), "requires_deployment": boolValue}), "server_ids"
	case "topology.write":
		namePart := proxyPathNamePartSchema()
		path := closedObject(map[string]any{"kind": stringValue, "name": stringValue, "name_mode": stringValue, "name_template": map[string]any{"type": "array", "maxItems": 32, "items": namePart}, "inbound_id": positiveID, "exit_region_mode": stringValue, "exit_region_code": stringValue, "enabled": boolValue})
		step := closedObject(map[string]any{"node_type": stringValue, "transport_mode": stringValue, "processing_role": boolValue, "server_id": positiveID, "inbound_id": positiveID, "external_outbound_id": positiveID, "tunnel_type": stringValue, "ssh_port": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535}, "persistent_keepalive": map[string]any{"type": "integer", "minimum": 0, "maximum": 65535}, "mtu": map[string]any{"type": "integer", "minimum": 0, "maximum": 9000, "description": "WireGuard 隧道 MTU（0 或省略为默认 1420，显式范围为 1280-9000）；同一共享隧道的不同链路必须一致"}, "vpngate_pool_id": positiveID, "address_family": proxyPathAddressFamilySchema(), "chain_protocol": map[string]any{"type": "string", "enum": []string{"oproto", "shadowsocks", "vless", "mieru", "socks"}, "default": "oproto"}, "chain_method": map[string]any{"type": "string", "maxLength": 64}, "reality_handshake_server": map[string]any{"type": "string", "maxLength": 253}, "reality_handshake_port": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535}, "oproto_udp": map[string]any{"type": "string", "enum": []string{"auto", "native", "uot", "off"}}, "oproto_quic_mode": map[string]any{"type": "string", "enum": []string{"allow", "reject_on_uot", "reject"}}, "oproto_max_links": map[string]any{"type": "integer", "minimum": 0, "maximum": 32}, "oproto_padding_mode": map[string]any{"type": "string", "enum": []string{"off", "random", "bucket"}}})
		routingRule := closedObject(map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "priority": map[string]any{"type": "integer"}, "sort_position": map[string]any{"type": "integer", "minimum": 0}, "match_source": map[string]any{"type": "string", "enum": []string{"inline", "rule_set"}}, "rule_set_id": positiveID, "match_json": map[string]any{"type": "string", "maxLength": 8192}, "action": map[string]any{"type": "string", "enum": []string{"direct", "block", "outbound", "external", "interface", "source_prefix"}}, "outbound_id": positiveID, "external_outbound_id": positiveID, "interface_name": stringValue, "source_prefix": stringValue, "sync_source_rule_id": positiveID, "sync_enabled": boolValue, "enabled": boolValue}, "name", "action")
		pathOutput := closedObject(map[string]any{"id": positiveID, "kind": stringValue, "name": stringValue, "name_mode": stringValue, "name_template": map[string]any{"type": "array", "items": namePart}, "inbound_id": positiveID, "exit_region_mode": stringValue, "exit_region_code": stringValue, "exit_region_status": stringValue, "exit_region_source": stringValue, "enabled": boolValue, "created_at": stringValue, "updated_at": stringValue})
		stepOutput := closedObject(map[string]any{"id": positiveID, "path_id": positiveID, "position": positiveID, "node_type": stringValue, "transport_mode": stringValue, "processing_role": boolValue, "server_id": nullableInteger(), "inbound_id": nullableInteger(), "external_outbound_id": nullableInteger(), "config_json": stringValue, "created_at": stringValue, "updated_at": stringValue})
		routingRuleOutput := closedObject(map[string]any{"id": positiveID, "server_id": positiveID, "scope": stringValue, "proxy_path_id": nullableInteger(), "stage_step_id": nullableInteger(), "sort_position": map[string]any{"type": "integer"}, "match_source": stringValue, "rule_set_id": nullableInteger(), "name": stringValue, "priority": map[string]any{"type": "integer"}, "match_json": stringValue, "action": stringValue, "outbound_id": nullableInteger(), "external_outbound_id": nullableInteger(), "target_proxy_path_id": nullableInteger(), "target_server_id": nullableInteger(), "outbound_tag": stringValue, "sync_group_id": stringValue, "enabled": boolValue, "created_at": stringValue, "updated_at": stringValue})
		return schemaObject(map[string]any{"path": path, "steps": map[string]any{"type": "array", "minItems": 0, "maxItems": 5, "items": step}, "routing_rule": routingRule}, "path", "steps"), simpleOutput(map[string]any{"proxy_path": pathOutput, "proxy_path_steps": map[string]any{"type": "array", "items": stepOutput}, "routing_rule": routingRuleOutput, "requires_deployment": boolValue}), "server_ids"
	case "proxy_paths.update":
		namePart := proxyPathNamePartSchema()
		changes := closedObject(map[string]any{
			"name_mode":     map[string]any{"type": "string", "enum": []string{"auto", "custom"}},
			"name_template": map[string]any{"type": "array", "maxItems": 32, "items": namePart},
			"inbound_id":    positiveID, "exit_region_mode": map[string]any{"type": "string", "enum": []string{"auto", "manual"}},
			"exit_region_code": map[string]any{"type": "string", "maxLength": 2}, "enabled": boolValue,
		})
		pathOutput := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "kind": stringValue, "name": stringValue, "name_mode": stringValue, "name_template": map[string]any{"type": "array", "items": namePart}, "inbound_id": positiveID, "exit_region_mode": stringValue, "exit_region_code": stringValue, "enabled": boolValue})
		return schemaObject(map[string]any{"path_id": positiveID, "changes": changes}, "path_id", "changes"), simpleOutput(map[string]any{"proxy_path": pathOutput, "requires_deployment": boolValue}), "proxy_path_ids"
	case "proxy_paths.naming.update":
		namePart := proxyPathNamePartSchema()
		pathOutput := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "kind": stringValue, "name": stringValue, "name_mode": stringValue, "name_template": map[string]any{"type": "array", "items": namePart}, "inbound_id": positiveID, "exit_region_mode": stringValue, "exit_region_code": stringValue, "enabled": boolValue})
		return schemaObject(map[string]any{
			"path_id":       positiveID,
			"name_mode":     map[string]any{"type": "string", "enum": []string{"auto", "custom"}, "description": "auto 自动命名；custom 使用 name_template"},
			"name_template": map[string]any{"type": "array", "maxItems": 32, "items": namePart, "description": "name_mode=custom 时必填；支持 literal、separator、server、external_outbound"},
			"separator":     map[string]any{"type": "string", "maxLength": 16, "description": "可选快捷分隔符（如 ｜、-、·）；填写后会自动插入到相邻非分隔符片段之间，并补全未填 value 的 separator 片段"},
		}, "path_id", "name_mode"), simpleOutput(map[string]any{"proxy_path": pathOutput, "resolved_name": stringValue, "requires_deployment": boolValue}), "proxy_path_ids"
	case "proxy_paths.create_direct":
		pathOutput := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "kind": stringValue, "name": stringValue, "name_mode": stringValue, "inbound_id": positiveID, "enabled": boolValue})
		stepOutput := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "path_id": positiveID, "position": map[string]any{"type": "integer"}, "node_type": stringValue, "transport_mode": stringValue, "server_id": nullableInteger(), "inbound_id": nullableInteger(), "external_outbound_id": nullableInteger()})
		return schemaObject(map[string]any{"inbound_id": positiveID, "source_path_id": positiveID, "source_step_id": positiveID}), simpleOutput(map[string]any{"proxy_path": pathOutput, "proxy_path_steps": map[string]any{"type": "array", "items": stepOutput}, "requires_deployment": boolValue}), "proxy_path_ids"
	case "proxy_path_steps.create", "proxy_path_steps.update":
		stepProperties := map[string]any{
			"path_id": positiveID, "position": map[string]any{"type": "integer", "minimum": 1, "maximum": 5},
			"node_type":      map[string]any{"type": "string", "enum": []string{"server_inbound", "imported", "warp", "vpngate"}},
			"transport_mode": map[string]any{"type": "string", "enum": []string{"singbox", "port_forward", "tunnel"}},
			"server_id":      positiveID, "inbound_id": positiveID, "external_outbound_id": positiveID, "vpngate_pool_id": positiveID,
			"chain_protocol": map[string]any{"type": "string", "enum": []string{"oproto", "shadowsocks", "vless", "mieru", "socks"}},
			"chain_method":   stringValue, "reality_handshake_server": stringValue,
			"reality_handshake_port": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
			"oproto_udp":             map[string]any{"type": "string", "enum": []string{"auto", "native", "uot", "off"}},
			"oproto_quic_mode":       map[string]any{"type": "string", "enum": []string{"allow", "reject_on_uot", "reject"}},
			"oproto_max_links":       map[string]any{"type": "integer", "minimum": 0, "maximum": 32},
			"oproto_padding_mode":    map[string]any{"type": "string", "enum": []string{"off", "random", "bucket"}},
			"tunnel_type":            map[string]any{"type": "string", "enum": []string{"ssh", "wireguard"}},
			"ssh_port":               map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
			"persistent_keepalive":   map[string]any{"type": "integer", "minimum": 0, "maximum": 65535},
			"mtu":                    map[string]any{"type": "integer", "minimum": 0, "maximum": 9000, "description": "WireGuard 隧道 MTU（0 或省略为默认 1420，显式范围为 1280-9000）；同一共享隧道的不同链路必须一致"},
			"listen_ip":              map[string]any{"type": "string", "maxLength": 255},
			"address_family":         proxyPathAddressFamilySchema(),
		}
		stepOutput := closedObject(map[string]any{"id": positiveID, "revision": stringValue, "path_id": positiveID, "position": map[string]any{"type": "integer"}, "node_type": stringValue, "transport_mode": stringValue, "server_id": nullableInteger(), "inbound_id": nullableInteger(), "external_outbound_id": nullableInteger()})
		if name == "proxy_path_steps.create" {
			stepProperties["chain_protocol"] = map[string]any{"type": "string", "enum": []string{"oproto", "shadowsocks", "vless", "mieru", "socks"}, "default": "oproto"}
			stepInput := closedObject(stepProperties, "path_id", "node_type")
			return schemaObject(map[string]any{"step": stepInput}, "step"), simpleOutput(map[string]any{"proxy_path_step": stepOutput, "requires_deployment": boolValue}), "proxy_path_ids"
		}
		stepInput := closedObject(stepProperties, "path_id")
		return schemaObject(map[string]any{"step_id": positiveID, "changes": stepInput}, "step_id", "changes"), simpleOutput(map[string]any{"proxy_path_step": stepOutput, "requires_deployment": boolValue}), "proxy_path_ids"
	case "inbounds.delete":
		return schemaObject(map[string]any{"inbound_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "inbound_id", "confirm"), simpleOutput(map[string]any{"deleted": boolValue, "inbound_id": positiveID, "deleted_proxy_path_count": map[string]any{"type": "integer"}, "requires_deployment": boolValue}), "server_ids"
	case "proxy_paths.delete":
		return schemaObject(map[string]any{"path_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "path_id", "confirm"), simpleOutput(map[string]any{"deleted": boolValue, "path_id": positiveID, "requires_deployment": boolValue}), "proxy_path_ids"
	case "proxy_path_steps.truncate":
		return schemaObject(map[string]any{"path_id": positiveID, "step_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "path_id", "step_id", "confirm"), simpleOutput(map[string]any{"deleted": boolValue, "path_id": positiveID, "deleted_steps": map[string]any{"type": "integer"}, "path_deleted": boolValue, "requires_deployment": boolValue}), "proxy_path_ids"
	default:
		return schemaObject(nil), schemaObject(nil), ""
	}
}

func schemaObject(properties map[string]any, required ...string) json.RawMessage {
	return rawSchema(closedObject(properties, required...))
}

func serverDisplayTagsSchema() map[string]any {
	return map[string]any{
		"type": "array", "maxItems": 8,
		"description": "卡片底部由用户设置的标签。创建时省略为空；更新时省略保持现状，传 [] 清空",
		"items": closedObject(map[string]any{
			"text": map[string]any{"type": "string", "minLength": 1, "maxLength": 24},
			"tone": map[string]any{"type": "string", "enum": []string{"blue", "orange", "purple", "green", "gray"}},
		}, "text"),
	}
}

func closedObject(properties map[string]any, required ...string) map[string]any {
	if properties == nil {
		properties = map[string]any{}
	}
	value := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		value["required"] = required
	}
	return value
}

func rawSchema(value any) json.RawMessage {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return encoded
}

func arrayOf(item any) map[string]any { return map[string]any{"type": "array", "items": item} }

func stringArray(min, max int) map[string]any {
	return map[string]any{"type": "array", "minItems": min, "maxItems": max, "items": map[string]any{"type": "string"}}
}

func idArray(min, max int) map[string]any {
	return map[string]any{"type": "array", "minItems": min, "maxItems": max, "uniqueItems": true, "items": map[string]any{"type": "integer", "minimum": 1}}
}

func nullableString() map[string]any  { return map[string]any{"type": []string{"string", "null"}} }
func nullableInteger() map[string]any { return map[string]any{"type": []string{"integer", "null"}} }

// withSchemaDescription attaches a JSON Schema description without turning it
// into an input property.
func withSchemaDescription(schema json.RawMessage, description string) json.RawMessage {
	var root map[string]any
	if err := json.Unmarshal(schema, &root); err != nil {
		return schema
	}
	root["description"] = description
	encoded, err := json.Marshal(root)
	if err != nil {
		return schema
	}
	return encoded
}

func withSchemaExamples(schema json.RawMessage, examples []any) json.RawMessage {
	var root map[string]any
	if err := json.Unmarshal(schema, &root); err != nil {
		return schema
	}
	root["examples"] = examples
	encoded, err := json.Marshal(root)
	if err != nil {
		return schema
	}
	return encoded
}

func suggestedChangesetSchema() map[string]any {
	return closedObject(map[string]any{
		"base_revisions": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		"operation": closedObject(map[string]any{
			"capability": map[string]any{"type": "string"},
			"input":      map[string]any{"type": "object", "additionalProperties": map[string]any{"type": []string{"string", "number", "integer", "boolean", "array", "object", "null"}}},
		}, "capability", "input"),
	}, "base_revisions", "operation")
}

// proxyPathAddressFamilySchema is the per-segment dial address family. auto
// follows the server entry policy; the others pick one family for this hop.
func proxyPathAddressFamilySchema() map[string]any {
	return map[string]any{"type": "string", "enum": []string{"auto", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"}, "description": "How the previous hop dials this node: auto (default), prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only."}
}

func proxyPathNamePartSchema() map[string]any {
	return closedObject(map[string]any{
		"kind": map[string]any{
			"type":        "string",
			"enum":        []string{"literal", "separator", "server", "external_outbound"},
			"description": "片段类型：literal 固定文字、separator 分隔符（省略 value 默认 ｜）、server 动态引用链路中的服务器名称、external_outbound 动态引用链路中的导入节点名称",
		},
		"value":                map[string]any{"type": "string", "maxLength": 128, "description": "用于 literal 或 separator；separator 省略时默认 ｜"},
		"server_id":            map[string]any{"type": "integer", "minimum": 1, "description": "仅用于 kind=server，必须是该链路经过的服务器 ID"},
		"external_outbound_id": map[string]any{"type": "integer", "minimum": 1, "description": "仅用于 kind=external_outbound，必须是该链路使用的导入节点 ID"},
	}, "kind")
}

func proxyPathNameReferenceSchema() map[string]any {
	return closedObject(map[string]any{
		"kind":                 map[string]any{"type": "string", "enum": []string{"server", "external_outbound"}},
		"role":                 map[string]any{"type": "string"},
		"label":                map[string]any{"type": "string"},
		"server_id":            map[string]any{"type": "integer", "minimum": 1},
		"external_outbound_id": map[string]any{"type": "integer", "minimum": 1},
	}, "kind", "role", "label")
}
