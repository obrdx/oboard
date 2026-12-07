package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/capability"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/version"
)

func (s *Server) mcpLocalhostProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if !ok || localAddr == nil || !mcpIsLoopbackAddress(localAddr.String()) || mcpIsLoopbackAddress(r.Host) {
			next.ServeHTTP(w, r)
			return
		}

		base, err := s.publicBaseURL(r.Context())
		if err == nil {
			if parsed, parseErr := url.Parse(base); parseErr == nil && mcpAuthoritiesEqual(parsed.Scheme, parsed.Host, r.Host) {
				next.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, fmt.Sprintf("Forbidden: invalid Host header %q", r.Host), http.StatusForbidden)
	})
}

func (s *Server) mcpOriginProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.mcpOriginAllowed(r) {
			http.Error(w, "Forbidden: invalid Origin", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) mcpOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if s.allowedOrigins[origin] {
		return true
	}
	originAuthority, ok := canonicalMCPAuthority(parsed.Scheme, parsed.Host)
	if !ok {
		return false
	}
	base, err := s.publicBaseURL(r.Context())
	if err == nil {
		if public, parseErr := url.Parse(base); parseErr == nil {
			if baseAuthority, baseOK := canonicalMCPAuthority(public.Scheme, public.Host); baseOK && originAuthority == baseAuthority {
				return true
			}
		}
	}
	return false
}

func mcpIsLoopbackAddress(authority string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(authority))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(authority), "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func mcpAuthoritiesEqual(scheme, configured, requested string) bool {
	configuredAuthority, ok := canonicalMCPAuthority(scheme, configured)
	if !ok {
		return false
	}
	requestedAuthority, ok := canonicalMCPAuthority(scheme, requested)
	return ok && configuredAuthority == requestedAuthority
}

func canonicalMCPAuthority(scheme, authority string) (string, bool) {
	parsed, err := url.Parse(strings.ToLower(scheme) + "://" + strings.TrimSpace(authority))
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return "", false
	}
	port := parsed.Port()
	if port == "" {
		switch strings.ToLower(scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", false
		}
	}
	return net.JoinHostPort(host, port), true
}

func mcpPrincipal(ctx context.Context) (application.Principal, error) {
	principal, ok := ctx.Value(apiPrincipalContextKey{}).(application.Principal)
	if !ok || principal.ID == "" {
		return application.Principal{}, errors.New("authenticated OBoard principal is required")
	}
	return principal, nil
}

func (s *Server) resolveMCPBearerIdentity(ctx context.Context, token string) (application.Principal, mcpauth.GrantPrincipal, error) {
	if token == "" || strings.HasPrefix(token, "obk_") || strings.HasPrefix(token, "obr_") || strings.Contains(token, " ") {
		return application.Principal{}, mcpauth.GrantPrincipal{}, errors.New("authenticated OAuth grant is required")
	}
	canonical, err := s.publicBaseURL(ctx)
	if err != nil {
		return application.Principal{}, mcpauth.GrantPrincipal{}, errors.New("authenticated OAuth grant is required")
	}
	resource := strings.TrimRight(canonical, "/") + "/api/v1/mcp"
	now := time.Now().UTC()
	storedToken, _, userStatus, _, err := s.store.AuthenticateMCPAccessToken(ctx, security.HashAPISecret(s.sessionSecret, token), resource, now)
	if err != nil || userStatus != "active" {
		return application.Principal{}, mcpauth.GrantPrincipal{}, errors.New("authenticated OAuth grant is no longer active")
	}
	grant, effectiveRole, active, err := s.store.ResolveActiveGrant(ctx, storedToken.GrantID, now)
	if err != nil || !active || grant == nil || effectiveRole == model.RoleNone {
		return application.Principal{}, mcpauth.GrantPrincipal{}, errors.New("authenticated OAuth grant is no longer active")
	}
	client, err := s.store.GetOAuthClient(ctx, storedToken.ClientID)
	if err != nil || client == nil || !client.Enabled {
		return application.Principal{}, mcpauth.GrantPrincipal{}, errors.New("OAuth client is disabled or unavailable")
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
		Role: effectiveRole, AccessLevel: accessLevel, GrantPolicy: &grantPolicy,
		ClientName: client.Name, Interactive: false,
	}
	if ctxPrincipal, ctxErr := mcpPrincipal(ctx); ctxErr == nil && ctxPrincipal.SourceIP.IsValid() {
		principal.SourceIP = ctxPrincipal.SourceIP
	} else if info := auth.TokenInfoFromContext(ctx); info != nil {
		if p, ok := info.Extra["principal"].(application.Principal); ok && p.SourceIP.IsValid() {
			principal.SourceIP = p.SourceIP
		}
	}
	grantPrincipal := mcpauth.GrantPrincipal{
		Grant: grantPolicy, Role: effectiveRole, UserID: grant.UserID, ClientID: grant.ClientID,
	}
	if item, err := s.store.GetMCPPrivilegedGrantByOAuthGrant(ctx, grant.ID); err == nil {
		if policy := loadPrivilegedGrantPolicy(item); policy != nil {
			grantPrincipal.PrivilegedGrant = policy
			principal.PrivilegedClasses = append([]string(nil), policy.Capabilities...)
		}
	}
	principal.Scopes = s.capabilities.ScopesForGrant(principal)
	principal.ResourceFilter = application.ResourceFilterFromBoundary(boundary)
	return principal, grantPrincipal, nil
}

func (s *Server) resolveMCPIdentityFromRequest(ctx context.Context, req mcp.Request) (application.Principal, mcpauth.GrantPrincipal, bool, error) {
	if req != nil && req.GetExtra() != nil && req.GetExtra().Header != nil {
		if token, ok := bearerToken(req.GetExtra().Header.Get("Authorization")); ok {
			// Reuse the live resolution already performed by mcpAuth for this exact
			// HTTP request to avoid redundant DB queries per request.
			if resolvedToken, matched := ctx.Value(mcpLiveResolvedTokenContextKey{}).(string); matched && resolvedToken == token {
				p, pErr := mcpPrincipal(ctx)
				gp, gpErr := mcpGrantPrincipal(ctx)
				if pErr == nil && gpErr == nil {
					return p, gp, true, nil
				}
			}
			p, gp, err := s.resolveMCPBearerIdentity(ctx, token)
			return p, gp, true, err
		}
	}
	p, pErr := mcpPrincipal(ctx)
	if pErr != nil {
		if info := auth.TokenInfoFromContext(ctx); info != nil {
			if ep, ok := info.Extra["principal"].(application.Principal); ok && ep.ID != "" {
				p, pErr = ep, nil
			}
		}
	}
	gp, gpErr := mcpGrantPrincipal(ctx)
	if pErr != nil && gpErr != nil {
		return application.Principal{}, mcpauth.GrantPrincipal{}, false, errors.New("authenticated OBoard principal is required")
	}
	return p, gp, false, nil
}

func (s *Server) mcpPrincipalFromRequest(ctx context.Context, req mcp.Request) (application.Principal, error) {
	p, _, hasBearer, err := s.resolveMCPIdentityFromRequest(ctx, req)
	if hasBearer {
		if err != nil {
			return application.Principal{}, err
		}
		return p, nil
	}
	if p.ID != "" {
		return p, nil
	}
	return application.Principal{}, errors.New("authenticated OBoard principal is required")
}

func (s *Server) mcpGrantStillActive(ctx context.Context, grantID string, privilegedGrantID int64) bool {
	return s.mcpGrantStillActiveForServer(ctx, grantID, privilegedGrantID, 0)
}

func (s *Server) mcpGrantStillActiveForServer(ctx context.Context, grantID string, privilegedGrantID int64, serverID int64) bool {
	if strings.TrimSpace(grantID) == "" || privilegedGrantID == 0 {
		return false
	}
	now := time.Now().UTC()
	grant, effectiveRole, active, err := s.store.ResolveActiveGrant(ctx, grantID, now)
	if err != nil || !active || grant == nil {
		return false
	}
	if !model.HasManagementAccess(effectiveRole) || mcpGrantAccessLevel(grant.AccessLevel, effectiveRole) != mcpauth.AccessOperate {
		return false
	}
	if user, err := s.store.GetUser(ctx, grant.UserID); err != nil || user == nil || user.Status != "active" {
		return false
	}
	if client, err := s.store.GetOAuthClient(ctx, grant.ClientID); err != nil || client == nil || !client.Enabled {
		return false
	}
	item, err := s.store.GetMCPPrivilegedGrantByOAuthGrant(ctx, grant.ID)
	if err != nil {
		return false
	}
	policy := loadPrivilegedGrantPolicy(item)
	if policy == nil || policy.ID != privilegedGrantID || !policy.HasCapability(model.PrivilegeRemoteInteractive) {
		return false
	}
	if serverID > 0 {
		ref := mcpauth.ResourceRef{Type: "server", ID: strconv.FormatInt(serverID, 10)}
		if !s.oauthRoleBoundary(effectiveRole).AllowsResource(ref) {
			return false
		}
		if !policy.ResourceBoundary.AllowsResource(ref) {
			return false
		}
	}
	return true
}

func (s *Server) mcpGrantPrincipalFromRequest(ctx context.Context, req mcp.Request) (mcpauth.GrantPrincipal, error) {
	_, gp, hasBearer, err := s.resolveMCPIdentityFromRequest(ctx, req)
	if hasBearer {
		if err != nil {
			return mcpauth.GrantPrincipal{}, err
		}
		return gp, nil
	}
	if gp.Grant.GrantID != "" {
		return gp, nil
	}
	return mcpauth.GrantPrincipal{}, errors.New("authenticated OAuth grant is required")
}

func (s *Server) recordToolCall(ctx context.Context, principal application.Principal, name string, arguments any, result string, classification capability.DataClassification) {
	encoded, _ := json.Marshal(arguments)
	sum := sha256.Sum256(encoded)
	id, err := security.RandomToken(18)
	if err != nil {
		return
	}
	sourceIP := ""
	if principal.SourceIP.IsValid() {
		sourceIP = principal.SourceIP.String()
	}
	_ = s.store.CreateToolCallAudit(ctx, &model.ToolCallAudit{ID: "tca_" + id, PrincipalID: principal.ID, ClientName: principal.ClientName, Capability: name, DataClassification: string(classification), AffectedResources: json.RawMessage(`{}`), RequestID: "mcp_" + id, ArgumentsHash: hex.EncodeToString(sum[:]), Result: result, SourceIP: sourceIP})
}

func (s *Server) mcpBootstrapContext(ctx context.Context) (map[string]any, error) {
	principal, err := mcpPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	servers := 0
	online := 0
	items, listErr := s.store.ListServers(ctx)
	if listErr == nil {
		for _, item := range items {
			if !principal.AllowsInt64("server_ids", item.ID) {
				continue
			}
			servers++
			if item.Status == model.ServerOnline {
				online++
			}
		}
	}
	return map[string]any{
		"controller":               map[string]any{"name": "OBoard", "version": version.Version, "base_path": s.basePathState().Current},
		"principal":                map[string]any{"name": principal.Name, "client": principal.ClientName, "grant_id": principal.GrantID, "access_level": principal.AccessLevel, "scopes": principal.Scopes},
		"inventory":                map[string]any{"servers_total": servers, "servers_online": online},
		"fast_path":                map[string]any{"primary_tool": "oboard_task", "commit_tool": "oboard_commit_task", "advanced_tools_only_after": "fallback_required"},
		"workflow_rules":           map[string]any{"write_via_changeset": true, "execution_via_workflow": true, "ssh_supported": false, "shell_supported": false, "admin_deletion_supported": false, "risk4_auto_approval": true},
		"dns":                      s.dnsBootstrapContext(ctx),
		"recommended_next_actions": []string{"For a normal request, call oboard_task directly with the user's goal"},
	}, nil
}
