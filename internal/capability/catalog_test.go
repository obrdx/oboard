package capability

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
)

func TestListMCPFiltersCapabilitiesNotExposedToMCP(t *testing.T) {
	catalog := &Catalog{items: map[string]Descriptor{
		"rest.only":  {Name: "rest.only", Description: "REST only", InputSchema: json.RawMessage(`{}`), OutputSchema: json.RawMessage(`{}`), RequiredScopes: []string{"rest:write"}, ReadOnly: false, MCPEnabled: false},
		"shared.get": {Name: "shared.get", Description: "shared read", InputSchema: json.RawMessage(`{}`), OutputSchema: json.RawMessage(`{}`), RequiredScopes: []string{"shared:read"}, ReadOnly: true, MCPEnabled: true},
		"no.scope":   {Name: "no.scope", Description: "not authorized", InputSchema: json.RawMessage(`{}`), OutputSchema: json.RawMessage(`{}`), RequiredScopes: []string{"missing:read"}, ReadOnly: true, MCPEnabled: true},
	}}
	principal := application.Principal{ID: "prn_test", Scopes: []string{"rest:write", "shared:read"}}

	all := catalog.List(principal)
	if len(all) != 2 {
		t.Fatalf("List returned %d capabilities, want 2: %#v", len(all), all)
	}
	mcp := catalog.ListMCP(principal)
	if len(mcp) != 1 || mcp[0].Name != "shared.get" {
		t.Fatalf("ListMCP returned %#v, want only shared.get", mcp)
	}
}

func TestSnellListenerModeSwitchCapabilitiesAreRemoved(t *testing.T) {
	catalog := NewCatalog()
	for _, name := range []string{"inbounds.listener_mode.preview", "inbounds.listener_mode.apply"} {
		if _, exists := catalog.Get(name); exists {
			t.Fatalf("retired capability %s remains available", name)
		}
	}
	descriptor, exists := catalog.Get("inbounds.update")
	if !exists || !descriptor.Executable || !descriptor.MCPEnabled || !strings.Contains(string(descriptor.InputSchema), "shared_port only") {
		t.Fatal("shared Snell edits must use the validated inbound update capability")
	}
}

func TestSubscriptionPlanCapabilitiesAreManagementOnlyAndExecutable(t *testing.T) {
	catalog := NewCatalog()
	for _, name := range []string{"subscription_plans.list", "subscription_plans.get", "subscription_plans.nodes.update", "subscription_plans.delete"} {
		descriptor, ok := catalog.Get(name)
		if !ok || !descriptor.MCPEnabled {
			t.Fatalf("%s is not exposed through MCP: %#v", name, descriptor)
		}
		if descriptor.RBACPermission != "admin.settings" {
			t.Fatalf("%s is not management-only: %#v", name, descriptor)
		}
	}
	write, _ := catalog.Get("subscription_plans.nodes.update")
	if !write.Executable || write.ReadOnly || write.ApprovalPolicy != "required" || write.MinimumAccess != mcpauth.AccessOperate {
		t.Fatalf("unsafe subscription plan node capability metadata: %#v", write)
	}
	del, _ := catalog.Get("subscription_plans.delete")
	if !del.Executable || !del.Destructive || del.ReadOnly || del.ApprovalPolicy != "required" || del.MinimumAccess != mcpauth.AccessOperate {
		t.Fatalf("unsafe subscription plan delete capability metadata: %#v", del)
	}
	operator := application.Principal{AccessLevel: mcpauth.AccessOperate, Role: model.RoleOperator, Scopes: []string{"*"}}
	if _, allowed := catalog.Authorize(operator, write.Name); !allowed {
		t.Fatal("operator did not receive the subscription plan node capability")
	}
	if _, allowed := catalog.Authorize(operator, del.Name); !allowed {
		t.Fatal("operator did not receive the subscription plan delete capability")
	}
	admin := application.Principal{AccessLevel: mcpauth.AccessOperate, Role: model.RoleAdmin, Scopes: []string{"*"}}
	if _, allowed := catalog.Authorize(admin, write.Name); !allowed {
		t.Fatal("admin did not receive the subscription plan node capability")
	}
	if _, allowed := catalog.Authorize(admin, del.Name); !allowed {
		t.Fatal("admin did not receive the subscription plan delete capability")
	}
}

func TestUserNodeAuthorizationCapabilitiesAreMCPExecutableAndManagementOnly(t *testing.T) {
	catalog := NewCatalog()
	for _, name := range []string{"user_node_authorizations.list", "user_node_authorizations.set", "user_node_authorizations.revoke"} {
		descriptor, ok := catalog.Get(name)
		if !ok || !descriptor.MCPEnabled || descriptor.RBACPermission != "admin.settings" {
			t.Fatalf("invalid user node authorization capability %s: %#v", name, descriptor)
		}
	}
	list, _ := catalog.Get("user_node_authorizations.list")
	if !list.ReadOnly || list.Executable || list.MinimumAccess != mcpauth.AccessRead {
		t.Fatalf("unsafe authorization list metadata: %#v", list)
	}
	for _, name := range []string{"user_node_authorizations.set", "user_node_authorizations.revoke"} {
		descriptor, _ := catalog.Get(name)
		if descriptor.ReadOnly || !descriptor.Executable || descriptor.ApprovalPolicy != "required" || descriptor.MinimumAccess != mcpauth.AccessOperate {
			t.Fatalf("unsafe authorization write metadata %s: %#v", name, descriptor)
		}
	}
	if revoke, _ := catalog.Get("user_node_authorizations.revoke"); revoke.Destructive {
		t.Fatalf("authorization revoke must remain reversible through a later set, not globally destructive: %#v", revoke)
	}
}

func TestDefaultMCPCatalogSchemasAreClosedAndTyped(t *testing.T) {
	catalog := NewCatalog()
	principal := application.Principal{Scopes: []string{"*"}}
	items := catalog.ListMCP(principal)
	if len(items) == 0 {
		t.Fatal("default MCP catalog is empty")
	}
	for _, item := range items {
		if item.Version == "" || item.Documentation == "" {
			t.Errorf("%s is missing version or documentation metadata", item.Name)
		}
		for label, raw := range map[string]json.RawMessage{"input": item.InputSchema, "output": item.OutputSchema} {
			var schema any
			if len(raw) == 0 || json.Unmarshal(raw, &schema) != nil {
				t.Errorf("%s %s schema is not valid JSON: %s", item.Name, label, raw)
				continue
			}
			root, ok := schema.(map[string]any)
			if !ok || root["type"] == nil {
				t.Errorf("%s %s schema has no root type: %s", item.Name, label, raw)
			}
			if strings.TrimSpace(string(raw)) == "{}" || strings.Contains(string(raw), `"additionalProperties":true`) {
				t.Errorf("%s %s schema is open-ended: %s", item.Name, label, raw)
			}
		}
		if item.RiskClass >= 4 && item.ApprovalPolicy == "automatic" {
			t.Errorf("%s allows automatic risk 4 approval", item.Name)
		}
	}
}

func TestDefaultCatalogDoesNotExposeEscapeCapabilities(t *testing.T) {
	for _, forbidden := range []string{"raw_api", "raw_sql", "raw_agent_task", "shell.execute", "ssh.connect", "admins.delete", "secrets.export"} {
		if _, ok := NewCatalog().Get(forbidden); ok {
			t.Errorf("forbidden capability %q is present", forbidden)
		}
	}
}

func TestAccessChangesRetryIsExecutable(t *testing.T) {
	catalog := NewCatalog()
	retry, ok := catalog.Get("access_changes.retry")
	if !ok || !retry.Executable || retry.ReadOnly || retry.ApprovalPolicy != "required" {
		t.Fatalf("access_changes.retry metadata: %#v ok=%v", retry, ok)
	}
	if retry.RBACPermission != "admin.settings" || retry.MinimumAccess != mcpauth.AccessOperate {
		t.Fatalf("access_changes.retry authorization: %#v", retry)
	}
	if !strings.Contains(string(retry.OutputSchema), "completion") || !strings.Contains(string(retry.OutputSchema), "pending_servers") {
		t.Fatalf("access_changes.retry output lacks delivery fields: %s", retry.OutputSchema)
	}
}

func TestDefaultCatalogExposesExecutableInboundManagement(t *testing.T) {
	catalog := NewCatalog()
	for _, name := range []string{
		"inbounds.create", "inbounds.update", "inbounds.padding.update", "inbounds.delete",
		"proxy_paths.create_direct", "proxy_paths.update", "proxy_paths.delete",
		"proxy_path_steps.create", "proxy_path_steps.update", "proxy_path_steps.truncate",
	} {
		descriptor, ok := catalog.Get(name)
		if !ok {
			t.Fatalf("%s is missing from the capability catalog", name)
		}
		if !descriptor.MCPEnabled || !descriptor.Executable || descriptor.ReadOnly {
			t.Fatalf("%s is not an executable MCP write: %#v", name, descriptor)
		}
		if descriptor.MinimumAccess != "operate" || descriptor.ApprovalPolicy != "required" {
			t.Fatalf("%s has unsafe authorization metadata: %#v", name, descriptor)
		}
		if strings.HasSuffix(name, ".delete") || strings.HasSuffix(name, ".truncate") {
			if !descriptor.Destructive {
				t.Fatalf("%s is missing destructive metadata", name)
			}
		}
	}
	padding, _ := catalog.Get("inbounds.padding.update")
	if padding.RBACPermission != "admin.settings" || !strings.Contains(string(padding.InputSchema), "replace_preset") || !strings.Contains(string(padding.InputSchema), "set_custom") {
		t.Fatalf("inbounds.padding.update contract = %#v", padding)
	}
	create, _ := catalog.Get("inbounds.create")
	if strings.Contains(create.Description, "并默认开启 dns_sync_enabled") || strings.Contains(string(create.InputSchema), "default to dns_sync_enabled=true") {
		t.Fatalf("inbounds.create still claims DNS sync defaults on: %s", create.Description)
	}
	if !strings.Contains(create.Description, "dns_sync_enabled 默认 false") {
		t.Fatalf("inbounds.create should document dns_sync_enabled default false: %s", create.Description)
	}
}

func TestDefaultCatalogExposesServerLifecycle(t *testing.T) {
	catalog := NewCatalog()
	onboard, ok := catalog.Get("servers.onboard")
	if !ok || !onboard.Executable || !strings.Contains(onboard.Description, "servers.enrollment.issue") {
		t.Fatalf("servers.onboard=%#v ok=%v", onboard, ok)
	}
	if !strings.Contains(onboard.Description, "最小空闲 Server ID") || !strings.Contains(string(onboard.OutputSchema), "不是永久身份标识") {
		t.Fatal("server ID recycling contract is missing from MCP")
	}
	issue, ok := catalog.Get("servers.enrollment.issue")
	if !ok || !issue.Executable || issue.ReadOnly || issue.Destructive || !slices.Contains(issue.SensitiveOutput, "enrollment_token") {
		t.Fatalf("servers.enrollment.issue=%#v ok=%v", issue, ok)
	}
	if issue.MinimumAccess != "operate" || issue.ApprovalPolicy != "required" {
		t.Fatalf("servers.enrollment.issue authorization=%#v", issue)
	}
	deleteCap, ok := catalog.Get("servers.delete")
	if !ok || !deleteCap.Executable || !deleteCap.Destructive || deleteCap.ReadOnly {
		t.Fatalf("servers.delete=%#v ok=%v", deleteCap, ok)
	}
	if deleteCap.MinimumAccess != "operate" || deleteCap.ApprovalPolicy != "required" {
		t.Fatalf("servers.delete authorization=%#v", deleteCap)
	}
	resetTraffic, ok := catalog.Get("servers.reset_traffic")
	if !ok || !resetTraffic.Executable || resetTraffic.ReadOnly || resetTraffic.Destructive || resetTraffic.RiskClass != 1 {
		t.Fatalf("servers.reset_traffic=%#v ok=%v", resetTraffic, ok)
	}
	if resetTraffic.MinimumAccess != "operate" || resetTraffic.ApprovalPolicy != "required" || !strings.Contains(resetTraffic.Description, "已用流量清零") {
		t.Fatalf("servers.reset_traffic contract=%#v", resetTraffic)
	}
	refresh, ok := catalog.Get("servers.runtime.refresh")
	if !ok || !refresh.Executable || !refresh.Destructive || refresh.AdminOnly || refresh.ReadOnly {
		t.Fatalf("servers.runtime.refresh=%#v ok=%v", refresh, ok)
	}
	if refresh.RBACPermission != "admin.settings" || refresh.MinimumAccess != mcpauth.AccessOperate || refresh.ApprovalPolicy != "required" || refresh.RiskClass != 3 {
		t.Fatalf("servers.runtime.refresh authorization=%#v", refresh)
	}
	if !strings.Contains(string(refresh.InputSchema), `"const":true`) || !strings.Contains(refresh.Description, "confirm=true") {
		t.Fatalf("servers.runtime.refresh confirm contract=%#v schema=%s", refresh, refresh.InputSchema)
	}
	viewer := application.Principal{AccessLevel: mcpauth.AccessRead, Role: model.RoleViewer, Scopes: []string{"*"}}
	if _, allowed := catalog.Authorize(viewer, refresh.Name); allowed {
		t.Fatal("viewer must not receive servers.runtime.refresh")
	}
	operator := application.Principal{AccessLevel: mcpauth.AccessOperate, Role: model.RoleOperator, Scopes: []string{"*"}}
	if _, allowed := catalog.Authorize(operator, refresh.Name); !allowed {
		t.Fatal("operator did not receive servers.runtime.refresh")
	}
	admin := application.Principal{AccessLevel: mcpauth.AccessOperate, Role: model.RoleAdmin, Scopes: []string{"*"}}
	if _, allowed := catalog.Authorize(admin, refresh.Name); !allowed {
		t.Fatal("admin did not receive servers.runtime.refresh")
	}
}

// TestInboundSchemaCarriesProtocolGuidance verifies that callers can select a
// controlled inbound kind without constructing a Reality config document.
func TestInboundSchemaCarriesProtocolGuidance(t *testing.T) {
	catalog := NewCatalog()
	descriptor, ok := catalog.Get("inbounds.create")
	if !ok {
		t.Fatal("inbounds.create missing")
	}
	var schema map[string]any
	if err := json.Unmarshal(descriptor.InputSchema, &schema); err != nil {
		t.Fatal(err)
	}
	description, _ := schema["description"].(string)
	if !strings.Contains(description, "kind=vless-reality") || !strings.Contains(description, "reality.handshake_server") || !strings.Contains(description, "Controller generates") || !strings.Contains(description, "caller-supplied Reality private/public keys are rejected") {
		t.Fatalf("inbounds.create schema lacks protocol guidance: %q", description)
	}
	if !strings.Contains(description, "certificate_mode=auto") || !strings.Contains(description, "must not wait for a ready certificate") || !strings.Contains(description, "must not send the operator to the panel") {
		t.Fatalf("inbounds.create schema lacks managed-certificate guidance: %q", description)
	}
	if !strings.Contains(string(descriptor.InputSchema), "Snell 共享端口可对应一个 NAT 对外端口，每个授权身份使用独立 PSK") {
		t.Fatalf("inbounds.create schema lacks Snell advertise_port boundary: %s", descriptor.InputSchema)
	}
	if !strings.Contains(descriptor.Description, "创建不等待证书就绪") {
		t.Fatalf("inbounds.create description lacks async certificate guidance: %q", descriptor.Description)
	}
	raw := string(descriptor.InputSchema)
	for _, fragment := range []string{`"kind"`, `"vless-reality"`, `"hy2-salamander"`, `"reality"`, `"handshake_server"`, `"rotate_reality_key"`, `"anytls_padding"`, `"balanced_v1"`, `"light_v1"`, `"examples"`, `"gateway.icloud.com"`, `"anytls-basic"`, `"oc.example.com"`, `"dns_domain"`, `"certificate_mode"`, `missing_dns_credential`, `available_credentials`} {
		if !strings.Contains(raw, fragment) {
			t.Fatalf("inbounds.create schema lacks %s: %s", fragment, raw)
		}
	}
	if strings.Contains(raw, "_guidance") {
		t.Fatalf("inbounds.create schema leaked an internal guidance property: %s", raw)
	}
	if strings.Contains(raw, "vless-tls-vision") {
		t.Fatalf("inbounds.create still exposes removed kind vless-tls-vision: %s", raw)
	}
}

func TestProbeDDNSPrefixMCPSchemas(t *testing.T) {
	catalog := NewCatalog()
	for _, name := range []string{"probe_ddns.save", "probe_ddns.list"} {
		d, ok := catalog.Get(name)
		if !ok {
			t.Fatal(name)
		}
		raw := d.InputSchema
		if name == "probe_ddns.list" {
			raw = d.OutputSchema
		}
		if !strings.Contains(string(raw), "interface_prefix") {
			t.Fatalf("%s lacks prefix schema", name)
		}
		if !strings.Contains(string(raw), `"line"`) {
			t.Fatalf("%s lacks line schema", name)
		}
	}
	linesCap, ok := catalog.Get("dns_lines.list")
	if !ok || !linesCap.ReadOnly || !linesCap.MCPEnabled {
		t.Fatalf("dns_lines.list missing or misconfigured: %+v %v", linesCap, ok)
	}
	for _, name := range []string{"dns_records.list", "dns_records.create", "dns_records.update"} {
		d, ok := catalog.Get(name)
		if !ok {
			t.Fatal(name)
		}
		if !strings.Contains(string(d.OutputSchema), `"line"`) {
			t.Fatalf("%s output lacks line schema", name)
		}
		if name != "dns_records.list" && !strings.Contains(string(d.InputSchema), `"line"`) {
			t.Fatalf("%s input lacks line schema", name)
		}
	}
}

func TestDefaultCatalogSchemasHaveNoEmptyEnumValues(t *testing.T) {
	catalog := NewCatalog()
	for name, item := range catalog.items {
		for label, raw := range map[string]json.RawMessage{"input": item.InputSchema, "output": item.OutputSchema} {
			var doc any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("%s %s schema invalid JSON: %v", name, label, err)
			}
			assertSchemaEnumsValid(t, name+"."+label, doc)
		}
	}
	save, ok := catalog.Get("probe_monitors.save")
	if !ok {
		t.Fatal("probe_monitors.save missing")
	}
	var saveSchema struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(save.InputSchema, &saveSchema); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(saveSchema.Required, "mode") {
		t.Fatalf("probe_monitors.save must not require mode when ip_quality omits it: %#v", saveSchema.Required)
	}
}

func assertSchemaEnumsValid(t *testing.T, path string, node any) {
	t.Helper()
	switch typed := node.(type) {
	case map[string]any:
		if rawEnum, ok := typed["enum"]; ok {
			values, isList := rawEnum.([]any)
			if !isList || len(values) == 0 {
				t.Errorf("%s has empty or non-array enum: %#v", path, rawEnum)
			} else {
				for i, entry := range values {
					if str, ok := entry.(string); ok && str == "" {
						t.Errorf("%s.enum[%d] is an empty string; Gemini API rejects empty enum entries: %#v", path, i, values)
					}
				}
				if def, hasDefault := typed["default"]; hasDefault {
					matched := false
					for _, entry := range values {
						if entry == def {
							matched = true
							break
						}
					}
					if !matched {
						t.Errorf("%s.default (%#v) is not listed in enum %#v", path, def, values)
					}
				}
			}
		}
		for key, child := range typed {
			assertSchemaEnumsValid(t, path+"."+key, child)
		}
	case []any:
		for i, child := range typed {
			assertSchemaEnumsValid(t, path+"["+strconv.Itoa(i)+"]", child)
		}
	}
}

func TestAdminOnlyCapabilitiesCannotBeClobberedOrGrantedToOperators(t *testing.T) {
	catalog := NewCatalog()
	operator := application.Principal{AccessLevel: mcpauth.AccessOperate, Role: model.RoleOperator, Scopes: []string{"*"}}
	admin := application.Principal{AccessLevel: mcpauth.AccessOperate, Role: model.RoleAdmin, Scopes: []string{"*"}}
	viewer := application.Principal{AccessLevel: mcpauth.AccessRead, Role: model.RoleViewer, Scopes: []string{"*"}}

	adminOnlyCaps := []string{
		"settings.get", "settings.update",
		"api_principals.list", "api_principals.create", "api_tokens.issue",
		"approval_policies.list", "approval_policies.set",
		"backups.list", "backups.create",
		"telegram_bot.get", "telegram_bot.update",
		"controller_update.status", "controller_update.install",
		"agent_updates.status", "agent_updates.pause",
		"agents.update_all", "config_health.cleanup",
		"audit.logs.list", "audit.ai_reviews.list", "audit.ai_reviews.create",
		"audit.evidence.read", "audit.policy.get", "audit.collection.get",
		"servers.agent_policy.read", "servers.agent_policy.set",
		"device_retirement.read", "notification_broadcasts.create",
		"dns_credentials.list", "dns_lists.list", "dns_lists.create",
	}
	for _, name := range adminOnlyCaps {
		desc, ok := catalog.Get(name)
		if !ok {
			t.Fatalf("missing capability %s", name)
		}
		if !desc.AdminOnly {
			t.Errorf("%s must have AdminOnly=true", name)
		}
		if !desc.ManagementOnly() {
			t.Errorf("%s must be ManagementOnly", name)
		}
		if catalog.RBAC().Allows(model.RoleOperator, desc.RBACPermission) {
			t.Errorf("RBAC must deny operator for %s (permission=%q)", name, desc.RBACPermission)
		}
		if !catalog.RBAC().Allows(model.RoleAdmin, desc.RBACPermission) {
			t.Errorf("RBAC must allow admin for %s (permission=%q)", name, desc.RBACPermission)
		}
		if _, allowed := catalog.Authorize(operator, name); allowed {
			t.Errorf("operator must be denied %s", name)
		}
		if _, allowed := catalog.Authorize(viewer, name); allowed {
			t.Errorf("viewer must be denied %s", name)
		}
		if _, allowed := catalog.Authorize(admin, name); !allowed {
			t.Errorf("admin must be allowed %s", name)
		}
	}
}

func TestCatalogResolverAndMetadataAuditFixes(t *testing.T) {
	catalog := NewCatalog()
	ctx := context.Background()

	// 1. servers.dns_policy.get uses server_id.
	dnsPolicy, ok := catalog.Get("servers.dns_policy.get")
	if !ok {
		t.Fatal("servers.dns_policy.get missing")
	}
	refs, err := dnsPolicy.ResolveResourceRefs(ctx, map[string]any{"server_id": 57})
	if err != nil || len(refs) != 1 || refs[0].Type != "server" || refs[0].ID != "57" {
		t.Fatalf("servers.dns_policy.get refs = %#v err=%v", refs, err)
	}

	// 2. subscriptions.custom_paths.set_policy resolves target_type/target_id.
	setPolicy, ok := catalog.Get("subscriptions.custom_paths.set_policy")
	if !ok {
		t.Fatal("subscriptions.custom_paths.set_policy missing")
	}
	if refs, err := setPolicy.ResolveResourceRefs(ctx, map[string]any{"target_type": "global", "mode": "selective"}); err != nil || len(refs) != 0 {
		t.Fatalf("global policy refs = %#v err=%v", refs, err)
	}
	if refs, err := setPolicy.ResolveResourceRefs(ctx, map[string]any{"target_type": "user", "target_id": 9, "mode": "allow"}); err != nil || len(refs) != 1 || refs[0].Type != "user" || refs[0].ID != "9" {
		t.Fatalf("user policy refs = %#v err=%v", refs, err)
	}
	if _, err := setPolicy.ResolveResourceRefs(ctx, map[string]any{"target_type": "user", "target_id": 0, "mode": "allow"}); err == nil {
		t.Fatal("user policy with target_id=0 must fail")
	}

	// 3. proxy_paths.steps.interconnect.* declares proxy_path_step resource type.
	for _, name := range []string{"proxy_paths.steps.interconnect.preflight", "proxy_paths.steps.interconnect.update"} {
		desc, ok := catalog.Get(name)
		if !ok || !slices.Contains(desc.ResourceTypes, "proxy_path_step") {
			t.Fatalf("%s missing proxy_path_step resource type: %#v", name, desc.ResourceTypes)
		}
	}

	// 4. Retired legacy audit capabilities are removed from the catalog.
	for _, retired := range []string{"audit.risk_overview", "audit.connection.overview", "audit.connection.user", "audit.subscription.overview", "audit.subscription.user"} {
		if _, exists := catalog.Get(retired); exists {
			t.Errorf("retired capability %s must not be exposed", retired)
		}
	}

	// 5. telegram_bot.update seals bot_token.
	tgUpdate, ok := catalog.Get("telegram_bot.update")
	if !ok || !slices.Contains(tgUpdate.SealedInput, "bot_token") {
		t.Fatalf("telegram_bot.update must seal bot_token: %#v", tgUpdate.SealedInput)
	}

	// 6. plugin_runs.{get,logs,cancel} accept both numeric and prun_... IDs.
	for _, name := range []string{"plugin_runs.get", "plugin_runs.logs", "plugin_runs.cancel"} {
		desc, ok := catalog.Get(name)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		if refs, err := desc.ResolveResourceRefs(ctx, map[string]any{"run_id": "42"}); err != nil || len(refs) != 1 || refs[0].ID != "42" {
			t.Fatalf("%s numeric run_id refs=%#v err=%v", name, refs, err)
		}
		if refs, err := desc.ResolveResourceRefs(ctx, map[string]any{"run_id": "prun_0123456789abcdef01234567"}); err != nil || len(refs) != 1 || refs[0].ID != "prun_0123456789abcdef01234567" {
			t.Fatalf("%s prun_ run_id refs=%#v err=%v", name, refs, err)
		}
		if _, err := desc.ResolveResourceRefs(ctx, map[string]any{"run_id": "prun_bad/id"}); err == nil {
			t.Fatalf("%s must reject invalid prun_ run_id", name)
		}
	}

	// 7. servers.uninstall_agent is marked destructive.
	if uninstall, ok := catalog.Get("servers.uninstall_agent"); !ok || !uninstall.Destructive {
		t.Fatalf("servers.uninstall_agent must be Destructive: %#v", uninstall)
	}

	// 8. Auto-SNI preview, settings, and inbound create/update contracts are registered.
	autoPreview, ok := catalog.Get("inbounds.auto_sni.preview")
	if !ok || !autoPreview.ReadOnly || !autoPreview.MCPEnabled {
		t.Fatalf("inbounds.auto_sni.preview contract = %#v ok=%v", autoPreview, ok)
	}
	if refs, err := autoPreview.ResolveResourceRefs(ctx, map[string]any{}); err != nil || len(refs) != 0 {
		t.Fatalf("inbounds.auto_sni.preview empty refs=%#v err=%v", refs, err)
	}
	if refs, err := autoPreview.ResolveResourceRefs(ctx, map[string]any{"server_id": 7}); err != nil || len(refs) != 1 || refs[0].Type != "server" || refs[0].ID != "7" {
		t.Fatalf("inbounds.auto_sni.preview server refs=%#v err=%v", refs, err)
	}
	settingsUpdate, ok := catalog.Get("settings.update")
	if !ok {
		t.Fatal("settings.update missing")
	}
	for _, field := range []string{"auto_sni_enabled", "auto_sni_base_domain", "auto_sni_subdomain_prefix", "auto_sni_template", "auto_sni_unique_per_inbound"} {
		if !strings.Contains(string(settingsUpdate.InputSchema), `"`+field+`"`) {
			t.Fatalf("settings.update missing %s", field)
		}
	}
	for _, name := range []string{"inbounds.create", "inbounds.update"} {
		desc, ok := catalog.Get(name)
		if !ok || !strings.Contains(string(desc.InputSchema), `"auto_sni"`) {
			t.Fatalf("%s missing auto_sni field", name)
		}
	}

	// 9. Proxy path naming capabilities and separator/dynamic-reference template schema.
	for _, name := range []string{"proxy_paths.naming.get", "proxy_paths.naming.update"} {
		desc, ok := catalog.Get(name)
		if !ok || !desc.MCPEnabled {
			t.Fatalf("%s missing or disabled: %#v", name, desc)
		}
		refs, err := desc.ResolveResourceRefs(ctx, map[string]any{"path_id": 12})
		if err != nil || len(refs) != 1 || refs[0].Type != "proxy_path" || refs[0].ID != "12" {
			t.Fatalf("%s refs = %#v err=%v", name, refs, err)
		}
	}
	for _, name := range []string{"proxy_paths.naming.update", "proxy_paths.update", "topology.write"} {
		desc, ok := catalog.Get(name)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		raw := string(desc.InputSchema)
		for _, fragment := range []string{`"separator"`, `"server_id"`, `"external_outbound_id"`} {
			if !strings.Contains(raw, fragment) {
				t.Fatalf("%s input schema lacks %s: %s", name, fragment, raw)
			}
		}
	}

	// 10. Subscription plan ordering capabilities.
	for _, name := range []string{
		"subscription_plans.ordering.get",
		"subscription_plans.ordering.preview",
		"subscription_plans.ordering.update",
		"subscription_plans.ordering.copy",
	} {
		desc, ok := catalog.Get(name)
		if !ok || !desc.MCPEnabled || desc.RBACPermission != "admin.settings" {
			t.Fatalf("%s invalid metadata: %#v ok=%v", name, desc, ok)
		}
		if name == "subscription_plans.ordering.copy" {
			refs, err := desc.ResolveResourceRefs(ctx, map[string]any{"plan_id": 2, "source_plan_id": 5})
			if err != nil || len(refs) != 2 || refs[0].ID != "2" || refs[1].ID != "5" {
				t.Fatalf("%s refs = %#v err=%v", name, refs, err)
			}
		} else {
			refs, err := desc.ResolveResourceRefs(ctx, map[string]any{"plan_id": 2})
			if err != nil || len(refs) != 1 || refs[0].Type != "subscription_plan" || refs[0].ID != "2" {
				t.Fatalf("%s refs = %#v err=%v", name, refs, err)
			}
		}
	}
}
