package controller

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
}

type cfSplitTunnelEntry struct {
	Address     string `json:"address,omitempty"`
	Host        string `json:"host,omitempty"`
	Description string `json:"description,omitempty"`
}

type cfDevicePolicy struct {
	PolicyID          string               `json:"policy_id,omitempty"`
	ID                string               `json:"id,omitempty"`
	Name              string               `json:"name"`
	Description       string               `json:"description,omitempty"`
	Precedence        int                  `json:"precedence,omitempty"`
	Match             string               `json:"match,omitempty"`
	Enabled           bool                 `json:"enabled"`
	TunnelProtocol    string               `json:"tunnel_protocol,omitempty"`
	Default           bool                 `json:"default,omitempty"`
	Include           []cfSplitTunnelEntry `json:"include,omitempty"`
	Exclude           []cfSplitTunnelEntry `json:"exclude,omitempty"`
	ServiceModeV2     *cfServiceModeV2     `json:"service_mode_v2,omitempty"`
	SwitchLocked      bool                 `json:"switch_locked,omitempty"`
}

type cfServiceModeV2 struct {
	Mode string `json:"mode"`
}

type cfGatewayConfiguration struct {
	Settings struct {
		ProtocolDetection *struct {
			Enabled bool `json:"enabled"`
		} `json:"protocol_detection,omitempty"`
		ActivityLog *struct {
			Enabled bool `json:"enabled"`
		} `json:"activity_log,omitempty"`
		TLS *struct {
			Enabled bool `json:"enabled"`
		} `json:"tls_decrypt,omitempty"`
	} `json:"settings"`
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

type cfDeviceRegistration struct {
	ID       string `json:"id"`
	Key      string `json:"key,omitempty"`
	Status   string `json:"status,omitempty"`
	Device   *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"device,omitempty"`
	User *struct {
		Email string `json:"email"`
	} `json:"user,omitempty"`
	TunnelIPv4 string `json:"ip,omitempty"`
}

type CFMeshAccountChange struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
	Detail   string `json:"detail"`
	Applied  bool   `json:"applied"`
}

type CFMeshAccountCheckResult struct {
	OK           bool                         `json:"ok"`
	Applied      bool                         `json:"applied"`
	Ready        bool                         `json:"ready"`
	TokenID      string                       `json:"token_id,omitempty"`
	Changes      []CFMeshAccountChange        `json:"changes"`
	Conflicts    []string                     `json:"conflicts"`
	ManagedScope model.InterconnectManagedScope `json:"managed_scope"`
	Error        string                       `json:"error,omitempty"`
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

func (c *cloudflareMeshClient) enableOfframpWarp(ctx context.Context, accountID string) error {
	return c.do(ctx, http.MethodPatch, "/accounts/"+url.PathEscape(accountID)+"/zerotrust/connectivity_settings", nil, map[string]any{
		"offramp_warp_enabled": true,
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
		}
		return cloudflareTokenStatus{}, err
	} else {
		return cloudflareTokenStatus{}, err
	}
}

func (c *cloudflareMeshClient) listDevicePolicies(ctx context.Context, accountID string) ([]cfDevicePolicy, error) {
	var out []cfDevicePolicy
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/devices/policies", nil, nil, &out)
	return out, err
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

func (c *cloudflareMeshClient) getGatewayConfiguration(ctx context.Context, accountID string) (cfGatewayConfiguration, error) {
	var out cfGatewayConfiguration
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/gateway/configuration", nil, nil, &out)
	return out, err
}

func (c *cloudflareMeshClient) listGatewayRules(ctx context.Context, accountID string) ([]cfGatewayRule, error) {
	var out []cfGatewayRule
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/gateway/rules", nil, nil, &out)
	return out, err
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
	var out []cfWarpConnector
	query := url.Values{"is_deleted": {"false"}}
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/warp_connector", query, nil, &out)
	return out, err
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

func (c *cloudflareMeshClient) listDeviceRegistrations(ctx context.Context, accountID string) ([]cfDeviceRegistration, error) {
	var out []cfDeviceRegistration
	err := c.do(ctx, http.MethodGet, "/accounts/"+url.PathEscape(accountID)+"/devices/registrations", nil, nil, &out)
	return out, err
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

	// 1. Check Zero Trust connectivity settings (offramp_warp_enabled / device reachability).
	connSettings, err := c.getConnectivitySettings(ctx, net.AccountID)
	if err != nil {
		result.Error = "读取 Zero Trust 设备可达设置失败: " + err.Error()
		return result, errors.New(result.Error)
	}
	if !connSettings.OfframpWarpEnabled {
		change := CFMeshAccountChange{
			Resource: "zerotrust/connectivity_settings",
			Action:   "enable_device_reachability",
			Detail:   "开启 Zero Trust 设备互通（offramp_warp_enabled=true），允许 Mesh 节点经 CF 私有地址互通",
		}
		if apply && net.ManagedScope.ManageConnectivity {
			if err := c.enableOfframpWarp(ctx, net.AccountID); err != nil {
				result.Error = "开启 Zero Trust 设备可达设置失败: " + err.Error()
				return result, errors.New(result.Error)
			}
			change.Applied = true
			result.ManagedScope.AdoptedConnectivity = true
		} else if !net.ManagedScope.ManageConnectivity {
			result.Conflicts = append(result.Conflicts, "账户尚未开启设备可达（offramp_warp_enabled），但当前未授权 OBoard 管理该账户级开关")
		}
		result.Changes = append(result.Changes, change)
	}

	// 2. Check device profiles for conflicts and OBoard-owned MASQUE + Include Split Tunnel profile.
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

	needsProfile := ownedPolicy == nil || !ownedPolicy.Enabled || !strings.EqualFold(ownedPolicy.TunnelProtocol, "masque") || !splitTunnelMatchesCIDR(ownedPolicy.Include, net.MeshCIDR)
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
			saved, err := c.upsertDevicePolicy(ctx, net.AccountID, existingID, map[string]any{
				"name":            desiredProfileName,
				"description":     "Managed by OBoard for optional CF Mesh server interconnection",
				"enabled":         true,
				"precedence":      100,
				"match":           desiredMatch,
				"tunnel_protocol": "masque",
				"service_mode_v2": map[string]any{"mode": "warp"},
				"include": []cfSplitTunnelEntry{
					{Address: net.MeshCIDR, Description: "OBoard CF Mesh CIDR"},
				},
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

	// 3. Check Gateway configuration & OBoard-owned network access rule.
	if _, err := c.getGatewayConfiguration(ctx, net.AccountID); err != nil {
		result.Changes = append(result.Changes, CFMeshAccountChange{
			Resource: "gateway/configuration",
			Action:   "verify_gateway_proxy",
			Detail:   "未能自动读取 Gateway TCP/UDP 设置（请在 Cloudflare Zero Trust 确认已启用 Gateway TCP/UDP 代理）",
		})
	}
	if rules, err := c.listGatewayRules(ctx, net.AccountID); err == nil {
		desiredRuleName := cfMeshGatewayRuleName(net.ID)
		var ownedRule *cfGatewayRule
		for i := range rules {
			r := &rules[i]
			if (net.ManagedScope.GatewayRuleID != "" && r.ID == net.ManagedScope.GatewayRuleID) || strings.EqualFold(strings.TrimSpace(r.Name), desiredRuleName) {
				ownedRule = r
				break
			}
		}
		if ownedRule == nil || !ownedRule.Enabled {
			change := CFMeshAccountChange{
				Resource: "gateway/rules",
				Action:   "upsert_gateway_allow_rule",
				Detail:   fmt.Sprintf("创建/启用 OBoard 专用 Gateway 网络放行策略「%s」（限定 %s 网段与 Mesh 成员）", desiredRuleName, net.MeshCIDR),
			}
			if apply && net.ManagedScope.ManageGatewayPolicy {
				ruleID := ""
				if ownedRule != nil {
					ruleID = ownedRule.ID
				}
				savedRule, err := c.upsertGatewayRule(ctx, net.AccountID, ruleID, map[string]any{
					"name":        desiredRuleName,
					"description": "Managed by OBoard: allow inter-server chain traffic inside CF Mesh CIDR",
					"enabled":     true,
					"action":      "allow",
					"filters":     []string{"l4"},
					"traffic":     fmt.Sprintf(`net.dst.ip in {%s} and net.src.ip in {%s}`, net.MeshCIDR, net.MeshCIDR),
					"identity":    desiredMatch,
				})
				if err != nil {
					result.Error = "配置 Gateway Mesh 访问策略失败: " + err.Error()
					return result, errors.New(result.Error)
				}
				result.ManagedScope.GatewayRuleID = firstNonEmptyString(savedRule.ID, ruleID)
				result.ManagedScope.GatewayRuleName = desiredRuleName
				change.Applied = true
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

func splitTunnelMatchesCIDR(entries []cfSplitTunnelEntry, cidr string) bool {
	if len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		if strings.EqualFold(strings.TrimSpace(entry.Address), strings.TrimSpace(cidr)) {
			return true
		}
	}
	return false
}
