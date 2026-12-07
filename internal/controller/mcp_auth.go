package controller

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

type mcpGrantPrincipalContextKey struct{}

type mcpTokenInfoContextKey struct{}

type mcpLiveResolvedTokenContextKey struct{}

// mcpAuth is the ONLY authentication path for /api/v1/mcp. It accepts OAuth 2.1
// Authorization Code + PKCE S256 Bearer access tokens bound to the exact
// canonical MCP resource. Browser session cookies, API keys (obk_),
// Basic/Client Secret auth, URL query tokens, and custom signed tokens are
// permanently rejected.
func (s *Server) mcpAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			s.writeMCPAuthenticationRequired(w, r, false)
			return
		}
		if strings.HasPrefix(token, "obk_") || strings.HasPrefix(token, "obr_") || strings.Contains(token, " ") {
			s.writeMCPInvalidBearer(w, r)
			return
		}
		canonical, err := s.publicBaseURL(r.Context())
		if err != nil {
			s.writeMCPInvalidBearer(w, r)
			return
		}
		resource := strings.TrimRight(canonical, "/") + "/api/v1/mcp"
		storedToken, _, userStatus, _, err := s.store.AuthenticateMCPAccessToken(r.Context(), security.HashAPISecret(s.sessionSecret, token), resource, time.Now().UTC())
		if err != nil || errors.Is(err, sql.ErrNoRows) {
			s.writeMCPInvalidBearer(w, r)
			return
		}
		if userStatus != "active" {
			s.writeMCPInvalidBearer(w, r)
			return
		}
		grant, effectiveRole, active, err := s.store.ResolveActiveGrant(r.Context(), storedToken.GrantID, time.Now().UTC())
		if err != nil || !active || effectiveRole == model.RoleNone {
			s.writeMCPInvalidBearer(w, r)
			return
		}
		client, err := s.store.GetOAuthClient(r.Context(), storedToken.ClientID)
		if err != nil || !client.Enabled {
			s.writeMCPInvalidBearer(w, r)
			return
		}
		if client.IdentityType == "cimd" {
			if err := s.refreshClientMetadataIfStale(r.Context(), client); err != nil {
				s.writeMCPInvalidBearer(w, r)
				return
			}
		}
		accessLevel := mcpGrantAccessLevel(grant.AccessLevel, effectiveRole)
		boundary := s.oauthRoleBoundary(effectiveRole)
		grantPolicy := mcpauth.GrantPolicy{
			GrantID: grant.ID, ClientID: grant.ClientID, UserID: strconv.FormatInt(grant.UserID, 10),
			PrincipalID: grant.PrincipalID, AccessLevel: accessLevel,
			ResourceBoundary: boundary, ApprovalProfile: grant.ApprovalProfileID,
			ApprovalMaxRisk: grantApprovalMaxRisk(grant), OfflineAccess: grant.OfflineAccess,
			PolicyVersion: grant.PolicyVersion, RoleVersion: grant.RoleVersion,
			ConsentVersion: grant.ConsentVersion, IssuedAt: grant.CreatedAt,
			ExpiresAt: grant.ExpiresAt, RevokedAt: grant.RevokedAt,
		}
		principal := application.Principal{
			ID: grant.PrincipalID, GrantID: grant.ID, UserID: &grant.UserID,
			Name: client.Name + " / " + string(effectiveRole), Type: model.APIPrincipalOAuth,
			Role: effectiveRole, AccessLevel: grantPolicy.AccessLevel, GrantPolicy: &grantPolicy,
			ClientName: client.Name, Interactive: false,
		}
		principal.Scopes = s.capabilities.ScopesForGrant(principal)
		principal.ResourceFilter = application.ResourceFilterFromBoundary(boundary)
		if source, parseErr := netip.ParseAddr(clientIP(r)); parseErr == nil {
			principal.SourceIP = source
		}
		if principal.SourceIP == (netip.Addr{}) {
			principal.SourceIP = netip.MustParseAddr("0.0.0.0")
		}
		grantPrincipal := mcpauth.GrantPrincipal{Grant: grantPolicy, Role: effectiveRole, UserID: grant.UserID, ClientID: grant.ClientID}
		if item, err := s.store.GetMCPPrivilegedGrantByOAuthGrant(r.Context(), grant.ID); err == nil {
			if policy := loadPrivilegedGrantPolicy(item); policy != nil {
				grantPrincipal.PrivilegedGrant = policy
				principal.PrivilegedClasses = append([]string(nil), policy.Capabilities...)
				principal.Scopes = s.capabilities.ScopesForGrant(principal)
			}
		}
		if accessLevel == mcpauth.AccessRead && mcpAccessLevelForRole(effectiveRole) == mcpauth.AccessOperate {
			if tool, ok := s.mcpOperateOnlyToolCall(r, principal); ok {
				s.writeMCPInsufficientScope(w, r, tool)
				return
			}
		}
		ctx := context.WithValue(r.Context(), apiPrincipalContextKey{}, principal)
		ctx = context.WithValue(ctx, mcpGrantPrincipalContextKey{}, grantPrincipal)
		ctx = context.WithValue(ctx, mcpLiveResolvedTokenContextKey{}, token)
		ctx = context.WithValue(ctx, mcpTokenInfoContextKey{}, &auth.TokenInfo{
			Scopes: principal.Scopes, Expiration: storedToken.ExpiresAt,
			UserID: "user:" + strconv.FormatInt(grant.UserID, 10) + "/grant:" + grant.ID,
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// mcpOperateOnlyToolCall reports a tools/call in the request body that the
// read-scoped grant cannot use but the same user could after re-authorizing
// with oboard:operate. The body is restored for the transport.
func (s *Server) mcpOperateOnlyToolCall(r *http.Request, principal application.Principal) (string, bool) {
	if r.Method != http.MethodPost || r.Body == nil {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, mcpMaxRequestBodyBytes+1))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || len(body) > mcpMaxRequestBodyBytes {
		return "", false
	}
	type call struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	var calls []call
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if json.Unmarshal(trimmed, &calls) != nil {
			return "", false
		}
	} else {
		var single call
		if json.Unmarshal(trimmed, &single) != nil {
			return "", false
		}
		calls = []call{single}
	}
	var allowed, operate map[string]bool
	for _, item := range calls {
		if item.Method != "tools/call" || item.Params.Name == "" {
			continue
		}
		if allowed == nil {
			allowed = s.mcpAllowedToolNames(principal)
			elevated := principal
			elevated.AccessLevel = mcpauth.AccessOperate
			if principal.GrantPolicy != nil {
				policy := *principal.GrantPolicy
				policy.AccessLevel = mcpauth.AccessOperate
				elevated.GrantPolicy = &policy
			}
			elevated.Scopes = s.capabilities.ScopesForGrant(elevated)
			operate = s.mcpAllowedToolNames(elevated)
		}
		if !allowed[item.Params.Name] && operate[item.Params.Name] {
			return item.Params.Name, true
		}
	}
	return "", false
}

// writeMCPInsufficientScope asks the client to step up to oboard:operate
// (MCP authorization, scope challenge handling).
func (s *Server) writeMCPInsufficientScope(w http.ResponseWriter, r *http.Request, tool string) {
	base, err := s.publicBaseURL(r.Context())
	if err != nil {
		v2Error(w, r, http.StatusServiceUnavailable, "oauth_metadata_unavailable", err.Error())
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope=`+strconv.Quote(mcpChallengeScope)+`, resource_metadata=`+strconv.Quote(oauthProtectedResourceMetadataURL(base))+`, error_description=`+strconv.Quote("Tool "+tool+" requires oboard:operate"))
	v2Error(w, r, http.StatusForbidden, "insufficient_scope", "当前授权为只读，调用 "+tool+" 需要重新授权 oboard:operate")
}

func grantApprovalMaxRisk(_ *model.OAuthGrant) int {
	return 4
}

func bearerToken(authorization string) (string, bool) {
	authorization = strings.TrimSpace(authorization)
	if !strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return "", false
	}
	token := strings.TrimSpace(authorization[len("bearer "):])
	return token, token != ""
}

func (s *Server) writeMCPInvalidBearer(w http.ResponseWriter, r *http.Request) {
	base, err := s.publicBaseURL(r.Context())
	if err != nil {
		v2Error(w, r, http.StatusServiceUnavailable, "oauth_metadata_unavailable", err.Error())
		return
	}
	challenge := `Bearer resource_metadata=` + strconv.Quote(oauthProtectedResourceMetadataURL(base)) + `, scope=` + strconv.Quote(mcpChallengeScope) + `, error="invalid_token", error_description="The token is not valid for this MCP resource."`
	w.Header().Set("WWW-Authenticate", challenge)
	v2Error(w, r, http.StatusUnauthorized, "invalid_token", "访问 Token 无效或已过期")
}

// mcpGrantPrincipal returns the grant principal for the unified evaluator.
func mcpGrantPrincipal(ctx context.Context) (mcpauth.GrantPrincipal, error) {
	principal, ok := ctx.Value(mcpGrantPrincipalContextKey{}).(mcpauth.GrantPrincipal)
	if !ok || principal.Grant.GrantID == "" {
		return mcpauth.GrantPrincipal{}, errors.New("authenticated OAuth grant is required")
	}
	return principal, nil
}
