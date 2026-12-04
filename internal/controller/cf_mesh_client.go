package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

type cloudflareMeshClient struct {
	*cloudflareClient
}

func newCloudflareMeshClient(token, baseURL string) *cloudflareMeshClient {
	return &cloudflareMeshClient{cloudflareClient: newCloudflareClient(token, baseURL)}
}

type cfWarpConnector struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at,omitempty"`
	DeletedAt   string `json:"deleted_at,omitempty"`
	Connections []struct {
		ID                 string `json:"id"`
		ClientVersion      string `json:"client_version"`
		OriginIP           string `json:"origin_ip"`
		OpenedAt           string `json:"opened_at"`
		IsPendingReconnect bool   `json:"is_pending_reconnect"`
	} `json:"connections,omitempty"`
}

type cfConnectivitySettings struct {
	OfframpWarpEnabled bool `json:"offramp_warp_enabled"`
	ICMPProxyEnabled   bool `json:"icmp_proxy_enabled"`
}

type cfDeviceSettings struct {
	GatewayProxyEnabled    bool `json:"gateway_proxy_enabled"`
	GatewayUDPProxyEnabled bool `json:"gateway_udp_proxy_enabled"`
}

type cfSplitTunnelEntry struct {
	Address     string `json:"address,omitempty"`
	Host        string `json:"host,omitempty"`
	Description string `json:"description,omitempty"`
}

type cfDevicePolicy struct {
	PolicyID       string               `json:"policy_id,omitempty"`
	ID             string               `json:"id,omitempty"`
	Name           string               `json:"name"`
	Description    string               `json:"description,omitempty"`
	Precedence     int                  `json:"precedence,omitempty"`
	Match          string               `json:"match,omitempty"`
	Enabled        bool                 `json:"enabled"`
	TunnelProtocol string               `json:"tunnel_protocol,omitempty"`
	Default        bool                 `json:"default,omitempty"`
	Include        []cfSplitTunnelEntry `json:"include,omitempty"`
	Exclude        []cfSplitTunnelEntry `json:"exclude,omitempty"`
	ServiceModeV2  *cfServiceModeV2     `json:"service_mode_v2,omitempty"`
	SwitchLocked   bool                 `json:"switch_locked,omitempty"`
}

type cfServiceModeV2 struct {
	Mode string `json:"mode"`
}

type cfGatewayRule struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Enabled     bool     `json:"enabled"`
	Action      string   `json:"action"`
	Filters     []string `json:"filters"`
	Traffic     string   `json:"traffic,omitempty"`
	Identity    string   `json:"identity,omitempty"`
	Precedence  int      `json:"precedence,omitempty"`
}

type CFMeshAccountChange struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Detail   string `json:"detail"`
	Applied  bool   `json:"applied"`
}

type CFMeshAccountCheckResult struct {
	OK           bool                           `json:"ok"`
	Applied      bool                           `json:"applied"`
	Ready        bool                           `json:"ready"`
	TokenID      string                         `json:"token_id,omitempty"`
	Changes      []CFMeshAccountChange          `json:"changes"`
	Conflicts    []string                       `json:"conflicts"`
	ManagedScope model.InterconnectManagedScope `json:"managed_scope"`
	Error        string                         `json:"error,omitempty"`
}

func cfMeshProfileName(networkID int64) string {
	return fmt.Sprintf("OBoard Mesh Network %d", networkID)
}

func cfMeshGatewayRuleName(networkID int64) string {
	return fmt.Sprintf("OBoard Mesh Network %d Allow", networkID)
}

func cfMeshConnectorIdentityMatch(org string) string {
	return fmt.Sprintf(`identity.email == "warp_connector@%s.cloudflareaccess.com"`, strings.TrimSpace(org))
}

func (c *cloudflareMeshClient) getConnectivitySettings(ctx context.Context, accountID string) (cfConnectivitySettings, error) {
	var out cfConnectivitySettings
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/zerotrust/connectivity_settings", nil, nil, &out)
	return out, err
}

func (c *cloudflareMeshClient) enableConnectivitySettings(ctx context.Context, accountID string, enableOfframp, enableICMP bool) error {
	payload := map[string]any{}
	if enableOfframp {
		payload["offramp_warp_enabled"] = true
	}
	if enableICMP {
		payload["icmp_proxy_enabled"] = true
	}
	if len(payload) == 0 {
		return nil
	}
	return c.do(ctx, http.MethodPatch, "/accounts/"+url.PathEscape(accountID)+"/zerotrust/connectivity_settings", nil, payload, nil)
}

func (c *cloudflareMeshClient) getDeviceSettings(ctx context.Context, accountID string) (cfDeviceSettings, error) {
	var out cfDeviceSettings
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/devices/settings", nil, nil, &out)
	return out, err
}

func (c *cloudflareMeshClient) enableGatewayProxySettings(ctx context.Context, accountID string) error {
	return c.do(ctx, http.MethodPatch, "/accounts/"+url.PathEscape(accountID)+"/devices/settings", nil, map[string]any{
		"gateway_proxy_enabled":     true,
		"gateway_udp_proxy_enabled": true,
	}, nil)
}

func (c *cloudflareMeshClient) verifyMeshToken(ctx context.Context, accountID string) (cloudflareTokenStatus, error) {
	if status, err := c.verifyToken(ctx); err == nil {
		return status, nil
	} else if strings.TrimSpace(accountID) != "" {
		// Support Account API Tokens (cfat_...) which verify at the account-scoped endpoint.
		var accStatus cloudflareTokenStatus
		if accErr := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/tokens/verify", nil, nil, &accStatus); accErr == nil {
			if strings.EqualFold(strings.TrimSpace(accStatus.Status), "active") {
				return accStatus, nil
			}
			return cloudflareTokenStatus{}, fmt.Errorf("cloudflare account token status is %s", accStatus.Status)
		} else {
			return cloudflareTokenStatus{}, accErr
		}
	} else {
		return cloudflareTokenStatus{}, err
	}
}

func (c *cloudflareMeshClient) listDevicePolicies(ctx context.Context, accountID string) ([]cfDevicePolicy, error) {
	const perPage = 100
	var all []cfDevicePolicy
	for page := 1; page <= 20; page++ {
		var batch []cfDevicePolicy
		q := url.Values{
			"page":     {strconv.Itoa(page)},
			"per_page": {strconv.Itoa(perPage)},
		}
		if err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/devices/policies", q, nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < perPage {
			break
		}
	}
	return all, nil
}

func (c *cloudflareMeshClient) upsertDevicePolicy(ctx context.Context, accountID, policyID string, req map[string]any) (cfDevicePolicy, error) {
	var out cfDevicePolicy
	method := http.MethodPost
	path := "/accounts/" + url.PathEscape(accountID) + "/devices/policy"
	if strings.TrimSpace(policyID) != "" {
		method = http.MethodPatch
		path += "/" + url.PathEscape(policyID)
	}
	err := c.do(ctx, method, path, nil, req, &out)
	return out, err
}

func (c *cloudflareMeshClient) setDevicePolicyInclude(ctx context.Context, accountID, policyID string, entries []cfSplitTunnelEntry) error {
	path := "/accounts/" + url.PathEscape(accountID) + "/devices/policy/" + url.PathEscape(policyID) + "/include"
	return c.do(ctx, http.MethodPut, path, nil, entries, nil)
}

func (c *cloudflareMeshClient) listGatewayRules(ctx context.Context, accountID string) ([]cfGatewayRule, error) {
	const perPage = 100
	var all []cfGatewayRule
	for page := 1; page <= 20; page++ {
		var batch []cfGatewayRule
		q := url.Values{
			"page":     {strconv.Itoa(page)},
			"per_page": {strconv.Itoa(perPage)},
		}
		if err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/gateway/rules", q, nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < perPage {
			break
		}
	}
	return all, nil
}

func (c *cloudflareMeshClient) upsertGatewayRule(ctx context.Context, accountID, ruleID string, req map[string]any) (cfGatewayRule, error) {
	var out cfGatewayRule
	method := http.MethodPost
	path := "/accounts/" + url.PathEscape(accountID) + "/gateway/rules"
	if strings.TrimSpace(ruleID) != "" {
		method = http.MethodPut
		path += "/" + url.PathEscape(ruleID)
	}
	err := c.do(ctx, method, path, nil, req, &out)
	return out, err
}

func (c *cloudflareMeshClient) listWarpConnectors(ctx context.Context, accountID string) ([]cfWarpConnector, error) {
	const perPage = 100
	var all []cfWarpConnector
	for page := 1; page <= 20; page++ {
		var batch []cfWarpConnector
		query := url.Values{
			"is_deleted": {"false"},
			"page":       {strconv.Itoa(page)},
			"per_page":   {strconv.Itoa(perPage)},
		}
		if err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/warp_connector", query, nil, &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < perPage {
			break
		}
	}
	return all, nil
}

func (c *cloudflareMeshClient) getWarpConnector(ctx context.Context, accountID, nodeID string) (*cfWarpConnector, error) {
	var out cfWarpConnector
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/warp_connector/"+url.PathEscape(nodeID), nil, nil, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *cloudflareMeshClient) createWarpConnector(ctx context.Context, accountID, name string) (cfWarpConnector, error) {
	var out cfWarpConnector
	err := c.do(ctx, http.MethodPost, "/accounts/"+url.PathEscape(accountID)+"/warp_connector", nil, map[string]any{"name": name}, &out)
	return out, err
}

func (c *cloudflareMeshClient) getWarpConnectorToken(ctx context.Context, accountID, nodeID string) (string, error) {
	var token string
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/warp_connector/"+url.PathEscape(nodeID)+"/token", nil, nil, &token)
	if err != nil {
		return "", err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("cloudflare API returned an empty connector token")
	}
	return token, nil
}

func (c *cloudflareMeshClient) deleteWarpConnector(ctx context.Context, accountID, nodeID string) error {
	return c.do(ctx, http.MethodDelete, "/accounts/"+url.PathEscape(accountID)+"/warp_connector/"+url.PathEscape(nodeID), nil, nil, nil)
}

// inspectAndApplyAccountSetup checks token permissions, detects conflicting
// non-OBoard account policies before touching anything, and when apply=true
// configures only OBoard-managed Mesh profile/connectivity/gateway settings.
func (c *cloudflareMeshClient) inspectAndApplyAccountSetup(ctx context.Context, net model.InterconnectNetwork, apply bool) (CFMeshAccountCheckResult, error) {
	result := CFMeshAccountCheckResult{
		Changes:      []CFMeshAccountChange{},
		Conflicts:    []string{},
		ManagedScope: net.ManagedScope,
	}
	tokStatus, err := c.verifyMeshToken(ctx, net.AccountID)
	if err != nil {
		result.Error = "Cloudflare API Token 校验失败: " + err.Error()
		return result, errors.New(result.Error)
	}
	result.TokenID = tokStatus.ID

	// Verify connector API permission explicitly (do not assume DNS token permissions!).
	if _, err := c.listWarpConnectors(ctx, net.AccountID); err != nil {
		result.Error = "API Token 缺少 Cloudflare One Connector / Mesh 权限或 Account ID 无效: " + err.Error()
		return result, errors.New(result.Error)
	}

	// 1. Check Zero Trust connectivity settings (offramp_warp_enabled + icmp_proxy_enabled).
	connSettings, err := c.getConnectivitySettings(ctx, net.AccountID)
	if err != nil {
		result.Error = "读取 Zero Trust 设备可达设置失败: " + err.Error()
		return result, errors.New(result.Error)
	}
	needOfframp := !connSettings.OfframpWarpEnabled
	needICMP := !connSettings.ICMPProxyEnabled
	if needOfframp || needICMP {
		var parts []string
		if needOfframp {
			parts = append(parts, "设备互通（offramp_warp_enabled=true）")
		}
		if needICMP {
			parts = append(parts, "ICMP 代理（icmp_proxy_enabled=true，用于节点间延迟探测）")
		}
		change := CFMeshAccountChange{
			Resource: "zerotrust/connectivity_settings",
			Action:   "enable_device_reachability",
			Detail:   "开启 Zero Trust " + strings.Join(parts, " 与 "),
		}
		if apply && net.ManagedScope.ManageConnectivity {
			if err := c.enableConnectivitySettings(ctx, net.AccountID, needOfframp, needICMP); err != nil {
				result.Error = "开启 Zero Trust 连接设置失败: " + err.Error()
				return result, errors.New(result.Error)
			}
			change.Applied = true
			result.ManagedScope.AdoptedConnectivity = true
		} else if !net.ManagedScope.ManageConnectivity {
			result.Conflicts = append(result.Conflicts, "账户尚未开启 "+strings.Join(parts, " 与 ")+"，但当前未授权 OBoard 管理该账户级开关")
		}
		result.Changes = append(result.Changes, change)
	}

	// 2. Check Gateway L4 TCP/UDP Proxy settings (/devices/settings).
	devSettings, devSettingsErr := c.getDeviceSettings(ctx, net.AccountID)
	if devSettingsErr != nil {
		result.Changes = append(result.Changes, CFMeshAccountChange{
			Resource: "devices/settings",
			Action:   "verify_gateway_proxy",
			Detail:   "未能自动读取 Gateway TCP/UDP 代理设置（请在 Cloudflare Zero Trust → Settings → Network → Proxy 确认已开启 TCP 与 UDP 代理）",
		})
	} else if !devSettings.GatewayProxyEnabled || !devSettings.GatewayUDPProxyEnabled {
		var missing []string
		if !devSettings.GatewayProxyEnabled {
			missing = append(missing, "TCP（gateway_proxy_enabled=true）")
		}
		if !devSettings.GatewayUDPProxyEnabled {
			missing = append(missing, "UDP（gateway_udp_proxy_enabled=true）")
		}
		change := CFMeshAccountChange{
			Resource: "devices/settings",
			Action:   "enable_gateway_proxy",
			Detail:   "开启 Zero Trust Gateway 代理：" + strings.Join(missing, "、") + "，确保 Mesh 节点间 TCP/UDP 链式流量可转发",
		}
		if apply && net.ManagedScope.ManageGatewayProxy {
			if err := c.enableGatewayProxySettings(ctx, net.AccountID); err != nil {
				result.Error = "开启 Zero Trust Gateway TCP/UDP 代理失败: " + err.Error()
				return result, errors.New(result.Error)
			}
			change.Applied = true
			result.ManagedScope.AdoptedGatewayProxy = true
		} else if !net.ManagedScope.ManageGatewayProxy {
			result.Conflicts = append(result.Conflicts, "账户尚未开启 Gateway 代理（"+strings.Join(missing, "、")+"），但当前未授权 OBoard 管理 Gateway 代理开关")
		}
		result.Changes = append(result.Changes, change)
	}

	// 3. Check device profiles for conflicts and OBoard-owned MASQUE + Include Split Tunnel profile.
	policies, err := c.listDevicePolicies(ctx, net.AccountID)
	if err != nil {
		result.Error = "读取 Zero Trust 设备配置失败: " + err.Error()
		return result, errors.New(result.Error)
	}
	desiredProfileName := cfMeshProfileName(net.ID)
	desiredMatch := cfMeshConnectorIdentityMatch(net.Organization)
	var ownedPolicy *cfDevicePolicy
	for i := range policies {
		p := &policies[i]
		pid := firstNonEmptyString(p.PolicyID, p.ID)
		if (net.ManagedScope.DeviceProfileID != "" && pid == net.ManagedScope.DeviceProfileID) || strings.EqualFold(strings.TrimSpace(p.Name), desiredProfileName) {
			ownedPolicy = p
			continue
		}
		if p.Enabled && !p.Default && strings.EqualFold(strings.TrimSpace(p.Match), desiredMatch) {
			result.Conflicts = append(result.Conflicts, fmt.Sprintf("检测到外部管理的设备配置「%s」已匹配同一 Mesh Connector 身份，为避免覆盖现有业务已阻止初始化", p.Name))
		}
	}
	if len(result.Conflicts) > 0 {
		result.Error = strings.Join(result.Conflicts, "；")
		return result, errors.New(result.Error)
	}

	needsProfile := ownedPolicy == nil ||
		!ownedPolicy.Enabled ||
		!strings.EqualFold(ownedPolicy.TunnelProtocol, "masque") ||
		ownedPolicy.ServiceModeV2 == nil ||
		!strings.EqualFold(ownedPolicy.ServiceModeV2.Mode, "warp") ||
		!strings.EqualFold(strings.TrimSpace(ownedPolicy.Match), desiredMatch) ||
		len(ownedPolicy.Exclude) > 0 ||
		!splitTunnelExactCIDR(ownedPolicy.Include, net.MeshCIDR)
	if needsProfile {
		action := "create_device_profile"
		if ownedPolicy != nil {
			action = "update_device_profile"
		}
		change := CFMeshAccountChange{
			Resource: "devices/policy",
			Action:   action,
			Detail:   fmt.Sprintf("准备 OBoard 专用设备配置「%s」：MASQUE 传输、Include 模式 Split Tunnel 仅包含 %s", desiredProfileName, net.MeshCIDR),
		}
		if apply && net.ManagedScope.ManageDeviceProfile {
			existingID := ""
			if ownedPolicy != nil {
				existingID = firstNonEmptyString(ownedPolicy.PolicyID, ownedPolicy.ID)
			}
			precedence := selectUnusedDevicePolicyPrecedence(policies, ownedPolicy)
			saved, err := c.upsertDevicePolicy(ctx, net.AccountID, existingID, map[string]any{
				"name":            desiredProfileName,
				"description":     "Managed by OBoard for optional CF Mesh server interconnection",
				"enabled":         true,
				"precedence":      precedence,
				"match":           desiredMatch,
				"tunnel_protocol": "masque",
				"service_mode_v2": map[string]any{"mode": "warp"},
			})
			if err != nil {
				result.Error = "配置 OBoard Mesh 设备配置失败: " + err.Error()
				return result, errors.New(result.Error)
			}
			savedID := firstNonEmptyString(saved.PolicyID, saved.ID, existingID)
			if savedID != "" {
				if err := c.setDevicePolicyInclude(ctx, net.AccountID, savedID, []cfSplitTunnelEntry{
					{Address: net.MeshCIDR, Description: "OBoard CF Mesh CIDR"},
				}); err != nil {
					result.Error = "设置设备配置 Include Split Tunnel 失败: " + err.Error()
					return result, errors.New(result.Error)
				}
				result.ManagedScope.DeviceProfileID = savedID
				result.ManagedScope.DeviceProfileName = desiredProfileName
			}
			change.Applied = true
		} else if !net.ManagedScope.ManageDeviceProfile {
			result.Conflicts = append(result.Conflicts, "缺少 OBoard 专用 MASQUE + Include Split Tunnel 设备配置，且未开启管理范围")
		}
		result.Changes = append(result.Changes, change)
	} else if ownedPolicy != nil {
		result.ManagedScope.DeviceProfileID = firstNonEmptyString(ownedPolicy.PolicyID, ownedPolicy.ID)
		result.ManagedScope.DeviceProfileName = ownedPolicy.Name
	}

	// 4. Check Gateway L4 network access rule.
	rules, rulesErr := c.listGatewayRules(ctx, net.AccountID)
	if rulesErr != nil {
		if net.ManagedScope.ManageGatewayPolicy {
			result.Error = "读取 Zero Trust Gateway 访问策略失败（请确认 API Token 具有 Zero Trust:Edit 权限）: " + rulesErr.Error()
			return result, errors.New(result.Error)
		}
		result.Changes = append(result.Changes, CFMeshAccountChange{
			Resource: "gateway/rules",
			Action:   "verify_gateway_proxy",
			Detail:   "未能自动读取 Gateway L4 放行策略（请确认已放行 " + net.MeshCIDR + " 网段内的 Mesh 互通流量）",
		})
	} else {
		desiredRuleName := cfMeshGatewayRuleName(net.ID)
		desiredTraffic := fmt.Sprintf(`net.dst.ip in {%s} and net.src.ip in {%s}`, net.MeshCIDR, net.MeshCIDR)
		var ownedRule *cfGatewayRule
		for i := range rules {
			r := &rules[i]
			if (net.ManagedScope.GatewayRuleID != "" && r.ID == net.ManagedScope.GatewayRuleID) || strings.EqualFold(strings.TrimSpace(r.Name), desiredRuleName) {
				ownedRule = r
				break
			}
		}
		needsRule := ownedRule == nil ||
			!ownedRule.Enabled ||
			!strings.EqualFold(strings.TrimSpace(ownedRule.Action), "allow") ||
			!gatewayFiltersContain(ownedRule.Filters, "l4") ||
			!strings.EqualFold(strings.TrimSpace(ownedRule.Traffic), desiredTraffic) ||
			!strings.EqualFold(strings.TrimSpace(ownedRule.Identity), desiredMatch)
		if needsRule {
			change := CFMeshAccountChange{
				Resource: "gateway/rules",
				Action:   "upsert_gateway_allow_rule",
				Detail:   fmt.Sprintf("创建/更新 OBoard 专用 Gateway L4 放行策略「%s」（限定 %s 网段与 Mesh 成员）", desiredRuleName, net.MeshCIDR),
			}
			if apply && net.ManagedScope.ManageGatewayPolicy {
				ruleID := ""
				if ownedRule != nil {
					ruleID = ownedRule.ID
				}
				precedence := selectUnusedGatewayRulePrecedence(rules, ownedRule)
				savedRule, err := c.upsertGatewayRule(ctx, net.AccountID, ruleID, map[string]any{
					"name":        desiredRuleName,
					"description": "Managed by OBoard: allow inter-server chain traffic inside CF Mesh CIDR",
					"enabled":     true,
					"precedence":  precedence,
					"action":      "allow",
					"filters":     []string{"l4"},
					"traffic":     desiredTraffic,
					"identity":    desiredMatch,
				})
				if err != nil {
					result.Error = "配置 Gateway Mesh 访问策略失败: " + err.Error()
					return result, errors.New(result.Error)
				}
				result.ManagedScope.GatewayRuleID = firstNonEmptyString(savedRule.ID, ruleID)
				result.ManagedScope.GatewayRuleName = desiredRuleName
				change.Applied = true
			} else if !net.ManagedScope.ManageGatewayPolicy {
				result.Conflicts = append(result.Conflicts, "缺少 OBoard 专用 Gateway L4 放行策略，且当前未授权 OBoard 管理 Gateway 策略")
			}
			result.Changes = append(result.Changes, change)
		} else {
			result.ManagedScope.GatewayRuleID = ownedRule.ID
			result.ManagedScope.GatewayRuleName = ownedRule.Name
		}
	}

	if len(result.Conflicts) > 0 {
		result.Error = strings.Join(result.Conflicts, "；")
		return result, errors.New(result.Error)
	}

	result.OK = true
	result.Applied = apply
	allSatisfied := true
	for _, ch := range result.Changes {
		if ch.Action != "verify_gateway_proxy" && !ch.Applied {
			allSatisfied = false
			break
		}
	}
	result.Ready = allSatisfied
	return result, nil
}

func splitTunnelExactCIDR(entries []cfSplitTunnelEntry, cidr string) bool {
	if len(entries) != 1 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(entries[0].Address), strings.TrimSpace(cidr)) && strings.TrimSpace(entries[0].Host) == ""
}

func gatewayFiltersContain(filters []string, want string) bool {
	for _, f := range filters {
		if strings.EqualFold(strings.TrimSpace(f), want) {
			return true
		}
	}
	return false
}

func selectUnusedDevicePolicyPrecedence(policies []cfDevicePolicy, owned *cfDevicePolicy) int {
	used := map[int]bool{}
	ownedID := ""
	if owned != nil {
		ownedID = firstNonEmptyString(owned.PolicyID, owned.ID)
	}
	for _, p := range policies {
		if p.Default || p.Precedence <= 0 {
			continue
		}
		if ownedID != "" && firstNonEmptyString(p.PolicyID, p.ID) == ownedID {
			continue
		}
		used[p.Precedence] = true
	}
	if owned != nil && owned.Precedence > 0 && !used[owned.Precedence] {
		return owned.Precedence
	}
	for candidate := 10; candidate < 10000; candidate++ {
		if !used[candidate] {
			return candidate
		}
	}
	return 100
}

func selectUnusedGatewayRulePrecedence(rules []cfGatewayRule, owned *cfGatewayRule) int {
	used := map[int]bool{}
	ownedID := ""
	if owned != nil {
		ownedID = owned.ID
	}
	for _, r := range rules {
		if r.Precedence <= 0 || (ownedID != "" && r.ID == ownedID) {
			continue
		}
		used[r.Precedence] = true
	}
	if owned != nil && owned.Precedence > 0 && !used[owned.Precedence] {
		return owned.Precedence
	}
	for candidate := 10; candidate < 10000; candidate++ {
		if !used[candidate] {
			return candidate
		}
	}
	return 100
}
