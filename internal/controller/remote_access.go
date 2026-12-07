package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
)

const (
	settingRemoteTerminalEnabled                     = "remote_terminal_enabled"
	settingRemoteTerminalPasswordConfirmationEnabled = "remote_terminal_password_confirmation_enabled"
	settingMCPEnabled                                = "mcp_enabled"
)

type remoteAccessView struct {
	Global    RemoteAccessGlobalPolicy       `json:"global"`
	Server    model.ServerRemoteAccessPolicy `json:"server"`
	Effective struct {
		RemoteTerminal bool `json:"remote_terminal"`
		MCPEnabled     bool `json:"mcp_enabled"`
	} `json:"effective"`
	Agent           model.ServerRemoteAccessStatus `json:"agent"`
	Reasons         []string                       `json:"unavailable_reasons,omitempty"`
	ActiveTerminals int                            `json:"active_terminals"`
}

type RemoteAccessGlobalPolicy struct {
	RemoteTerminalEnabled bool `json:"remote_terminal_enabled"`
	MCPEnabled            bool `json:"mcp_enabled"`
}

type RemoteAccessPolicyPatch struct {
	RemoteTerminalEnabled *bool `json:"remote_terminal_enabled"`
	MCPEnabled            *bool `json:"mcp_enabled"`
}

func (s *Server) globalRemoteAccessPolicy(r *http.Request) RemoteAccessGlobalPolicy {
	settings := s.runtimeSettings(r.Context())
	return globalRemoteAccessPolicyFromSettings(settings)
}

func globalRemoteAccessPolicyFromSettings(settings map[string]string) RemoteAccessGlobalPolicy {
	return RemoteAccessGlobalPolicy{
		RemoteTerminalEnabled: settingBool(settings, settingRemoteTerminalEnabled, true),
		MCPEnabled:            settingBool(settings, settingMCPEnabled, false),
	}
}

func remoteTerminalEnabled(global RemoteAccessGlobalPolicy, server model.ServerRemoteAccessPolicy) bool {
	return global.RemoteTerminalEnabled || server.RemoteTerminalEnabled
}

func mcpRemoteEnabled(global RemoteAccessGlobalPolicy, server model.ServerRemoteAccessPolicy) bool {
	return global.MCPEnabled || server.MCPEnabled
}

func (s *Server) globalRemoteAccessPolicyFromContext(ctx context.Context) (RemoteAccessGlobalPolicy, error) {
	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		return RemoteAccessGlobalPolicy{}, err
	}
	return globalRemoteAccessPolicyFromSettings(settings), nil
}

func (s *Server) serverRemoteAccess(w http.ResponseWriter, r *http.Request, serverID int64) {
	server, err := s.store.GetServer(r.Context(), serverID)
	if err != nil {
		fail(w, err, http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		view, err := s.remoteAccessView(r, server)
		if err != nil {
			fail(w, err, http.StatusInternalServerError)
			return
		}
		write(w, http.StatusOK, map[string]any{"remote_access": view})
	case http.MethodPatch, http.MethodPost:
		if !roleAllows(currentRole(r), model.RoleAdmin) {
			fail(w, codedError("forbidden", "admin role required"), http.StatusForbidden)
			return
		}
		var req RemoteAccessPolicyPatch
		if !decode(w, r, &req) {
			return
		}
		// Use unified domain service so web and changeset share audit/revocation semantics
		result, err := s.updateServerRemoteAccessPolicy(r.Context(), server, req, "user", clientIP(r), "")
		if err != nil {
			fail(w, err, http.StatusInternalServerError)
			return
		}
		write(w, http.StatusOK, map[string]any{"remote_access": result})
	default:
		method(w)
	}
}

func (s *Server) remoteAccessView(r *http.Request, server *model.Server) (remoteAccessView, error) {
	policy, err := s.store.GetServerRemoteAccessPolicy(r.Context(), server.ID)
	if err != nil {
		return remoteAccessView{}, err
	}
	status, err := s.store.GetServerRemoteAccessStatus(r.Context(), server.ID)
	if err != nil {
		return remoteAccessView{}, err
	}
	global := s.globalRemoteAccessPolicy(r)
	view := remoteAccessView{Global: global, Server: policy, Agent: status, ActiveTerminals: s.terminalHub.countForServer(server.ID)}
	view.Effective.RemoteTerminal = remoteTerminalEnabled(global, policy)
	view.Effective.MCPEnabled = mcpRemoteEnabled(global, policy)
	view.Reasons = s.remoteAccessUnavailableReasons(server, view, "remote_terminal")
	return view, nil
}

// serverAgentReachable answers whether a remote request can reach this Agent.
// The persisted status lags the socket in both directions: the offline sweeper
// only runs periodically, and an Agent that just reconnected is reachable before
// its first health report lands. A live control channel is therefore accepted on
// its own, and a stale online row that has no channel left is still allowed
// through here so the caller fails with the precise agent_control_unavailable.
func (s *Server) serverAgentReachable(server *model.Server) bool {
	if server == nil {
		return false
	}
	return server.Status == model.ServerOnline || s.agentControlOnline(server.ID)
}

func (s *Server) remoteAccessUnavailableReasons(server *model.Server, view remoteAccessView, feature string) []string {
	reasons := []string{}
	switch feature {
	case "remote_terminal":
		if !view.Effective.RemoteTerminal {
			reasons = append(reasons, "remote_access_server_disabled")
		}
		if !s.serverAgentReachable(server) {
			reasons = append(reasons, "agent_offline")
		}
		if !slices.Contains(view.Agent.Capabilities, model.RemoteAccessCapabilityTerminal) {
			reasons = append(reasons, "agent_upgrade_required")
		}
		if view.Agent.LocalMode == model.RemoteAccessModeHardened && !view.Agent.LocalAllow.RemoteTerminal {
			reasons = append(reasons, "agent_local_gate_denied")
		}
	case "mcp_remote_operations", "remote_operations", "mcp_structured_exec", "remote_exec", "structured_exec", "mcp_raw_shell", "remote_shell", "raw_shell", "mcp_interactive_terminal", "remote_interactive", "interactive_terminal":
		if !view.Effective.MCPEnabled {
			reasons = append(reasons, "remote_access_server_disabled")
		}
		if !s.serverAgentReachable(server) {
			reasons = append(reasons, "agent_offline")
		}
		requiredCap := model.RemoteAccessCapabilityExec
		if feature == "mcp_interactive_terminal" || feature == "remote_interactive" || feature == "interactive_terminal" {
			requiredCap = model.RemoteAccessCapabilityInteractiveMCP
		}
		if !slices.Contains(view.Agent.Capabilities, requiredCap) {
			reasons = append(reasons, "agent_upgrade_required")
		}
		if view.Agent.LocalMode == model.RemoteAccessModeHardened && !view.Agent.LocalAllow.MCPEnabled {
			reasons = append(reasons, "agent_local_gate_denied")
		}
	default:
		if !s.serverAgentReachable(server) {
			reasons = append(reasons, "agent_offline")
		}
	}
	return reasons
}

func (s *Server) remoteAccessAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	items, err := s.store.ListRemoteAccessAudit(r.Context(), intQuery(r, "limit", 100))
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	write(w, http.StatusOK, map[string]any{"events": items})
}

// assertRemotePrivilegeAllowed is the single entry for all remote privilege checks.
// It validates global + server + agent online + capability + local gate for the requested privilege.
// Privileges: remote_terminal, remote_operations, remote_exec, remote_shell, remote_interactive
func (s *Server) assertRemotePrivilegeAllowed(ctx context.Context, server *model.Server, privilege string) error {
	global, err := s.globalRemoteAccessPolicyFromContext(ctx)
	if err != nil {
		return err
	}
	policy, err := s.store.GetServerRemoteAccessPolicy(ctx, server.ID)
	if err != nil {
		return err
	}
	status, err := s.store.GetServerRemoteAccessStatus(ctx, server.ID)
	if err != nil {
		return err
	}
	switch privilege {
	case "remote_terminal", model.PrivilegeRemoteOperations, model.PrivilegeRemoteExec, model.PrivilegeRemoteShell, model.PrivilegeRemoteInteractive:
	default:
		// allow legacy alias
		switch strings.TrimSpace(privilege) {
		case "mcp_remote_operations", "mcp_structured_exec", "mcp_raw_shell", "mcp_interactive_terminal":
		default:
			return codedError("privileged_grant_required", "unknown remote privilege")
		}
	}
	switch privilege {
	case "remote_terminal":
		if !remoteTerminalEnabled(global, policy) {
			return codedError("remote_access_server_disabled", "remote terminal is disabled on this server")
		}
		if !s.serverAgentReachable(server) {
			return codedError("agent_offline", "agent is offline")
		}
		if !slices.Contains(status.Capabilities, model.RemoteAccessCapabilityTerminal) {
			return codedError("agent_upgrade_required", "agent does not advertise remote_terminal_v1")
		}
		if status.LocalMode == model.RemoteAccessModeHardened && !status.LocalAllow.RemoteTerminal {
			return codedError("agent_local_gate_denied", "agent local security policy denied this operation")
		}
		return nil
	case model.PrivilegeRemoteOperations, model.PrivilegeRemoteExec, model.PrivilegeRemoteShell, model.PrivilegeRemoteInteractive, "mcp_remote_operations", "mcp_structured_exec", "mcp_raw_shell", "mcp_interactive_terminal":
		if !mcpRemoteEnabled(global, policy) {
			return codedError("remote_access_server_disabled", "该服务器的 MCP 远程控制已关闭")
		}
	}
	// Common checks for MCP privileges
	if privilege != "remote_terminal" {
		if !s.serverAgentReachable(server) {
			return codedError("agent_offline", "agent is offline")
		}
		switch privilege {
		case model.PrivilegeRemoteOperations, model.PrivilegeRemoteExec, model.PrivilegeRemoteShell, "mcp_remote_operations", "mcp_structured_exec", "mcp_raw_shell":
			if !slices.Contains(status.Capabilities, model.RemoteAccessCapabilityExec) {
				return codedError("agent_upgrade_required", "agent does not advertise remote_exec_v1")
			}
		case model.PrivilegeRemoteInteractive, "mcp_interactive_terminal":
			if !slices.Contains(status.Capabilities, model.RemoteAccessCapabilityInteractiveMCP) {
				return codedError("agent_upgrade_required", "agent does not advertise remote_interactive_mcp_v1")
			}
		}
		if status.LocalMode == model.RemoteAccessModeHardened && !status.LocalAllow.MCPEnabled {
			return codedError("agent_local_gate_denied", "agent local security policy denied this operation")
		}
	}
	return nil
}

func (s *Server) assertRemoteExecAllowedHTTP(ctx context.Context, server *model.Server, privilege string) error {
	return s.assertRemotePrivilegeAllowed(ctx, server, privilege)
}

func normalizeRemoteAccessSwitches(remote, operations, exec, shell *bool) (*bool, *bool, error) {
	// Deprecated bundling logic removed. Keep for backward compat but make independent.
	// Return independent values without enforcing same-value constraint.
	return remote, operations, nil
}

// normalizeRemoteAccessPatch validates a patch with 5 independent switches.
// Each field is independent; no cross-field coupling.
func normalizeRemoteAccessPatch(patch RemoteAccessPolicyPatch) error {
	// No validation needed: all switches independent
	return nil
}

func (s *Server) recordRemoteAccessAudit(r *http.Request, event model.RemoteAccessAuditEvent) {
	if event.StartedAt.IsZero() {
		event.StartedAt = time.Now().UTC()
	}
	if event.SourceIP == "" {
		event.SourceIP = clientIP(r)
	}
	if event.MetadataJSON == nil {
		event.MetadataJSON = json.RawMessage(`{}`)
	}
	_ = s.store.InsertRemoteAccessAudit(r.Context(), event)
}

// recordRemoteAccessAuditWithContext allows MCP tools to audit without http.Request
func (s *Server) recordRemoteAccessAuditWithContext(ctx context.Context, sourceIP string, event model.RemoteAccessAuditEvent) {
	if event.StartedAt.IsZero() {
		event.StartedAt = time.Now().UTC()
	}
	if event.SourceIP == "" {
		event.SourceIP = sourceIP
	}
	if event.MetadataJSON == nil {
		event.MetadataJSON = json.RawMessage(`{}`)
	}
	_ = s.store.InsertRemoteAccessAudit(ctx, event)
}

func serverIDString(id int64) string {
	return strconv.FormatInt(id, 10)
}

// closeMatchingMCPTerminalSessions closes MCP interactive sessions matching revocation criteria.
// Called when privileged grant revoked, boundary changed, global/server switches disabled.
func (s *Server) closeMatchingMCPTerminalSessions(predicate func(*terminalSession) bool, reason string) {
	if s.terminalHub == nil {
		return
	}
	s.terminalHub.mu.Lock()
	matching := []*terminalSession{}
	for _, sess := range s.terminalHub.sessions {
		if sess.OwnerType != InteractiveOwnerMCP {
			continue
		}
		if predicate(sess) {
			matching = append(matching, sess)
		}
	}
	for _, sess := range matching {
		delete(s.terminalHub.sessions, sess.ID)
	}
	s.terminalHub.mu.Unlock()
	for _, sess := range matching {
		sess.close(reason)
		_ = s.sendAgentControl(sess.ServerID, map[string]any{"type": "interactive_close", "session_id": sess.ID})
		if sess.ServerID != 0 {
			s.recordRemoteAccessAuditWithContext(context.Background(), "", model.RemoteAccessAuditEvent{
				EventType: model.RemoteAccessAuditMCPInteractiveClose, ServerID: &sess.ServerID, SessionID: sess.ID, OAuthGrantID: sess.OAuthGrantID, OAuthClientID: sess.OAuthClientID, Capability: model.PrivilegeRemoteInteractive, Result: reason,
			})
		}
	}
}

func (s *Server) closeMCPTerminalsForGrant(grantID string) {
	s.closeMatchingMCPTerminalSessions(func(sess *terminalSession) bool {
		return sess.OAuthGrantID == grantID
	}, "privileged_grant_revoked")
}

func (s *Server) closeMCPTerminalsForServer(serverID int64) {
	s.closeMatchingMCPTerminalSessions(func(sess *terminalSession) bool {
		return sess.ServerID == serverID
	}, "remote_access_disabled")
}

func (s *Server) closeHumanTerminalsForServer(serverID int64) {
	s.closeMatchingHumanTerminals(func(sess *terminalSession) bool {
		return sess.ServerID == serverID
	}, "remote_access_disabled")
}

func (s *Server) closeAllHumanTerminals(reason string) {
	s.closeMatchingHumanTerminals(func(*terminalSession) bool { return true }, reason)
}

func (s *Server) closeMatchingHumanTerminals(match func(*terminalSession) bool, reason string) {
	if s.terminalHub == nil {
		return
	}
	s.terminalHub.mu.Lock()
	matching := []*terminalSession{}
	for _, sess := range s.terminalHub.sessions {
		if sess.OwnerType != InteractiveOwnerHuman || !match(sess) {
			continue
		}
		matching = append(matching, sess)
	}
	for _, sess := range matching {
		delete(s.terminalHub.sessions, sess.ID)
	}
	s.terminalHub.mu.Unlock()
	for _, sess := range matching {
		sess.close(reason)
		_ = s.sendAgentControl(sess.ServerID, map[string]any{"type": "interactive_close", "session_id": sess.ID})
	}
}

func (s *Server) enforceMCPTerminalsForGrant(grantID string, grant *model.MCPPrivilegedGrant) {
	if s.terminalHub == nil {
		return
	}
	policy := loadPrivilegedGrantPolicy(grant)
	// If grant is nil or inactive, all sessions for grant should be closed (already handled by revoke path).
	// Otherwise, close sessions where capability or resource boundary no longer allows server.
	if policy == nil {
		s.closeMCPTerminalsForGrant(grantID)
		return
	}
	hasInteractive := false
	for _, cap := range policy.Capabilities {
		if cap == model.PrivilegeRemoteInteractive {
			hasInteractive = true
			break
		}
	}
	s.closeMatchingMCPTerminalSessions(func(sess *terminalSession) bool {
		if sess.OAuthGrantID != grantID {
			return false
		}
		if !hasInteractive {
			return true
		}
		if sess.ServerID == 0 {
			return true
		}
		// Check resource boundary: if boundary denies server, close.
		if denied := policy.ResourceBoundary.Denied([]mcpauth.ResourceRef{{Type: "server", ID: strconv.FormatInt(sess.ServerID, 10)}}); len(denied) > 0 {
			return true
		}
		// Also check OAuth grant's own boundary? The outer evaluator already combined, but privileged boundary alone is authoritative for this check.
		// If server no longer in boundary, close.
		return false
	}, "privileged_grant_changed")
}

// ensure mcpauth import for enforce
var _ = mcpauth.ResourceBoundary{}

// RemoteAccessMachineView is the machine-readable status for GET /api/v1/servers/:id/remote-access
type RemoteAccessMachineView struct {
	ServerID     int64                          `json:"server_id"`
	ServerName   string                         `json:"server_name"`
	Configured   RemoteAccessConfiguredView     `json:"configured"`
	Global       RemoteAccessGlobalPolicy       `json:"global"`
	Effective    RemoteAccessEffectiveView      `json:"effective"`
	Agent        model.ServerRemoteAccessStatus `json:"agent"`
	MCPExecution RemoteAccessMCPExecution       `json:"mcp_execution"`
}

type RemoteAccessConfiguredView struct {
	RemoteTerminalEnabled bool `json:"remote_terminal_enabled"`
	MCPEnabled            bool `json:"mcp_enabled"`
}

type RemoteAccessEffectiveView struct {
	RemoteTerminal bool `json:"remote_terminal_enabled"`
	MCPEnabled     bool `json:"mcp_enabled"`
}

type RemoteAccessMCPExecution struct {
	Available bool                  `json:"available"`
	Blockers  []RemoteAccessBlocker `json:"blockers,omitempty"`
}

type RemoteAccessBlocker struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Scope   string `json:"scope,omitempty"`
}

// RemoteAccessDiagnosticView is the MCP tool view for server_remote_access_get
type RemoteAccessDiagnosticView struct {
	Server                   map[string]any `json:"server"`
	GlobalMCPEnabled         bool           `json:"global_mcp_enabled"`
	ServerMCPEnabled         bool           `json:"server_mcp_enabled"`
	EffectiveMCPEnabled      bool           `json:"effective_mcp_enabled"`
	GlobalTerminalEnabled    bool           `json:"global_remote_terminal_enabled"`
	ServerTerminalEnabled    bool           `json:"server_remote_terminal_enabled"`
	EffectiveTerminalEnabled bool           `json:"effective_remote_terminal_enabled"`
	PrivilegedGrant          map[string]any `json:"privileged_grant,omitempty"`
	Agent                    map[string]any `json:"agent"`
	Blockers                 []string       `json:"blockers"`
	Remediation              map[string]any `json:"remediation,omitempty"`
}

// updateServerRemoteAccessPolicy is the single domain service for policy mutation.
// It is used by both the Web PATCH and the Changeset operation so that audit, revocation and effective computation stay consistent.
func (s *Server) updateServerRemoteAccessPolicy(ctx context.Context, server *model.Server, patch RemoteAccessPolicyPatch, actorType, sourceIP, changesetID string) (remoteAccessView, error) {
	before, err := s.store.GetServerRemoteAccessPolicy(ctx, server.ID)
	if err != nil {
		return remoteAccessView{}, err
	}
	next := before
	next.ServerID = server.ID
	if patch.RemoteTerminalEnabled != nil {
		next.RemoteTerminalEnabled = *patch.RemoteTerminalEnabled
	}
	if patch.MCPEnabled != nil {
		next.MCPEnabled = *patch.MCPEnabled
	}
	if next.RemoteTerminalEnabled == before.RemoteTerminalEnabled && next.MCPEnabled == before.MCPEnabled {
		view, err := s.remoteAccessViewFromContext(ctx, server)
		if err != nil {
			return remoteAccessView{}, err
		}
		return view, nil
	}
	saved, err := s.store.UpsertServerRemoteAccessPolicy(ctx, next)
	if err != nil {
		return remoteAccessView{}, err
	}
	_ = saved
	// Audit
	changes := map[string]any{}
	if before.RemoteTerminalEnabled != next.RemoteTerminalEnabled {
		changes["remote_terminal_enabled"] = map[string]any{"old": before.RemoteTerminalEnabled, "new": next.RemoteTerminalEnabled}
	}
	if before.MCPEnabled != next.MCPEnabled {
		changes["mcp_enabled"] = map[string]any{"old": before.MCPEnabled, "new": next.MCPEnabled}
	}
	metadata, _ := json.Marshal(map[string]any{"server_id": server.ID, "server_name": server.Name, "changes": changes, "changeset_id": changesetID})
	// Actor type u for web is user; for changeset we will pass via principal. Use generic.
	var actorUserID *int64
	// Try to extract user from context if available (not required for machine)
	if actorType == "user" {
		// Leave nil, store will keep null; the audit event's ActorType distinguishes
	}
	event := model.RemoteAccessAuditEvent{
		EventType:    model.RemoteAccessAuditServerPolicyUpdated,
		ActorType:    actorType,
		ActorUserID:  actorUserID,
		ServerID:     &server.ID,
		Capability:   "server_remote_access",
		Result:       "updated",
		SourceIP:     sourceIP,
		MetadataJSON: metadata,
	}
	_ = s.store.InsertRemoteAccessAudit(ctx, event)
	// Revocation: if MCP was true -> false, close MCP sessions for that server. Web terminal revocation is isolated.
	global, err := s.globalRemoteAccessPolicyFromContext(ctx)
	if err != nil {
		return remoteAccessView{}, err
	}
	if mcpRemoteEnabled(global, before) && !mcpRemoteEnabled(global, next) {
		s.closeMCPTerminalsForServer(server.ID)
	}
	if remoteTerminalEnabled(global, before) && !remoteTerminalEnabled(global, next) {
		s.closeHumanTerminalsForServer(server.ID)
	}
	view, err := s.remoteAccessViewFromContext(ctx, server)
	if err != nil {
		return remoteAccessView{}, err
	}
	return view, nil
}

func (s *Server) remoteAccessViewFromContext(ctx context.Context, server *model.Server) (remoteAccessView, error) {
	policy, err := s.store.GetServerRemoteAccessPolicy(ctx, server.ID)
	if err != nil {
		return remoteAccessView{}, err
	}
	status, err := s.store.GetServerRemoteAccessStatus(ctx, server.ID)
	if err != nil {
		return remoteAccessView{}, err
	}
	global, err := s.globalRemoteAccessPolicyFromContext(ctx)
	if err != nil {
		return remoteAccessView{}, err
	}
	view := remoteAccessView{Global: global, Server: policy, Agent: status, ActiveTerminals: s.terminalHub.countForServer(server.ID)}
	view.Effective.RemoteTerminal = remoteTerminalEnabled(global, policy)
	view.Effective.MCPEnabled = mcpRemoteEnabled(global, policy)
	view.Reasons = s.remoteAccessUnavailableReasons(server, view, "remote_terminal")
	return view, nil
}

func (s *Server) remoteAccessMachineView(ctx context.Context, server *model.Server) (RemoteAccessMachineView, error) {
	policy, err := s.store.GetServerRemoteAccessPolicy(ctx, server.ID)
	if err != nil {
		return RemoteAccessMachineView{}, err
	}
	status, err := s.store.GetServerRemoteAccessStatus(ctx, server.ID)
	if err != nil {
		return RemoteAccessMachineView{}, err
	}
	global, err := s.globalRemoteAccessPolicyFromContext(ctx)
	if err != nil {
		return RemoteAccessMachineView{}, err
	}
	effectiveRemote := remoteTerminalEnabled(global, policy)
	effectiveMCP := mcpRemoteEnabled(global, policy)
	view := RemoteAccessMachineView{
		ServerID:   server.ID,
		ServerName: server.Name,
		Configured: RemoteAccessConfiguredView{RemoteTerminalEnabled: policy.RemoteTerminalEnabled, MCPEnabled: policy.MCPEnabled},
		Global:     global,
		Effective:  RemoteAccessEffectiveView{RemoteTerminal: effectiveRemote, MCPEnabled: effectiveMCP},
		Agent:      status,
	}
	blockers := []RemoteAccessBlocker{}
	if !effectiveMCP {
		blockers = append(blockers, RemoteAccessBlocker{Code: "remote_access_server_disabled", Message: "MCP remote control is disabled for this server", Scope: "server"})
	}
	reachable := s.serverAgentReachable(server)
	if !reachable {
		blockers = append(blockers, RemoteAccessBlocker{Code: "agent_offline", Message: "Agent is offline", Scope: "agent"})
	}
	// capability / local gate blockers are reported separately via agent, but we include them for completeness
	// For now we keep MCPExecution blockers as global/server only; agent blockers will be surfaced via mcp_execution evaluation when needed
	view.MCPExecution = RemoteAccessMCPExecution{Available: len(blockers) == 0 && reachable, Blockers: blockers}
	if len(blockers) == 0 {
		view.MCPExecution.Blockers = nil
	}
	return view, nil
}

// remoteAccessDiagnosticView builds the MCP tool response for server_remote_access_get.
// It includes global/server/effective, privileged grant capability matrix, agent liveness and blockers with remediation.
func (s *Server) remoteAccessDiagnosticView(ctx context.Context, server *model.Server, grantPrincipal *mcpauth.GrantPrincipal) (RemoteAccessDiagnosticView, error) {
	policy, err := s.store.GetServerRemoteAccessPolicy(ctx, server.ID)
	if err != nil {
		return RemoteAccessDiagnosticView{}, err
	}
	status, err := s.store.GetServerRemoteAccessStatus(ctx, server.ID)
	if err != nil {
		return RemoteAccessDiagnosticView{}, err
	}
	global, err := s.globalRemoteAccessPolicyFromContext(ctx)
	if err != nil {
		return RemoteAccessDiagnosticView{}, err
	}
	effectiveMCP := mcpRemoteEnabled(global, policy)
	effectiveTerminal := remoteTerminalEnabled(global, policy)
	blockers := []string{}
	if !effectiveMCP {
		blockers = append(blockers, "remote_access_server_disabled")
	}
	reachable := s.serverAgentReachable(server)
	if !reachable {
		blockers = append(blockers, "agent_offline")
	}
	// Check privileged grant matrix if provided
	privInfo := map[string]any{}
	resourceAllowed := true
	if grantPrincipal != nil && grantPrincipal.PrivilegedGrant != nil {
		pg := grantPrincipal.PrivilegedGrant
		privInfo["remote_operations"] = pg.HasCapability(model.PrivilegeRemoteOperations)
		privInfo["remote_exec"] = pg.HasCapability(model.PrivilegeRemoteExec)
		privInfo["remote_shell"] = pg.HasCapability(model.PrivilegeRemoteShell)
		privInfo["remote_interactive"] = pg.HasCapability(model.PrivilegeRemoteInteractive)
		privInfo["server_remote_access_manage"] = pg.HasCapability(model.PrivilegeServerRemoteAccessManage)
		// Resource boundary check for this server
		ref := mcpauth.ResourceRef{Type: "server", ID: strconv.FormatInt(server.ID, 10)}
		if denied := pg.ResourceBoundary.Denied([]mcpauth.ResourceRef{ref}); len(denied) > 0 {
			resourceAllowed = false
			blockers = append(blockers, "privileged_resource_denied")
		}
		// Also check OAuth grant boundary
		if denied := grantPrincipal.Grant.ResourceBoundary.Denied([]mcpauth.ResourceRef{ref}); len(denied) > 0 {
			resourceAllowed = false
			if !slices.Contains(blockers, "privileged_resource_denied") {
				blockers = append(blockers, "privileged_resource_denied")
			}
		}
		if !pg.HasCapability(model.PrivilegeRemoteInteractive) && !pg.HasCapability(model.PrivilegeRemoteExec) && !pg.HasCapability(model.PrivilegeRemoteShell) && !pg.HasCapability(model.PrivilegeRemoteOperations) {
			// If grant lacks any remote cap, surface as privileged_grant_required unless already blocked by global/server
			// Keep blockers as is; MCP execution will also check capability
		}
		privInfo["resource_allowed"] = resourceAllowed
	} else {
		privInfo["remote_operations"] = false
		privInfo["remote_exec"] = false
		privInfo["remote_shell"] = false
		privInfo["remote_interactive"] = false
		privInfo["server_remote_access_manage"] = false
		privInfo["resource_allowed"] = false
		blockers = append(blockers, "privileged_grant_required")
	}
	agentInfo := map[string]any{
		// online is reachability (the live control channel counts); status stays
		// the persisted row so a diagnostic can show both.
		"online":       reachable,
		"status":       string(server.Status),
		"capabilities": status.Capabilities,
		"local_mode":   status.LocalMode,
	}
	if !reachable {
		agentInfo["remote_terminal_supported"] = false
	} else {
		agentInfo["remote_terminal_supported"] = slices.Contains(status.Capabilities, model.RemoteAccessCapabilityTerminal)
		agentInfo["remote_exec_supported"] = slices.Contains(status.Capabilities, model.RemoteAccessCapabilityExec)
		agentInfo["interactive_supported"] = slices.Contains(status.Capabilities, model.RemoteAccessCapabilityInteractiveMCP)
	}
	remediation := map[string]any(nil)
	if slices.Contains(blockers, "remote_access_server_disabled") {
		remediation = map[string]any{"type": "enable_server_remote_access", "requires_capability": model.PrivilegeServerRemoteAccessManage, "server_id": server.ID}
	}
	out := RemoteAccessDiagnosticView{
		Server:                   map[string]any{"id": server.ID, "name": server.Name},
		GlobalMCPEnabled:         global.MCPEnabled,
		ServerMCPEnabled:         policy.MCPEnabled,
		EffectiveMCPEnabled:      effectiveMCP,
		GlobalTerminalEnabled:    global.RemoteTerminalEnabled,
		ServerTerminalEnabled:    policy.RemoteTerminalEnabled,
		EffectiveTerminalEnabled: effectiveTerminal,
		PrivilegedGrant:          privInfo,
		Agent:                    agentInfo,
		Blockers:                 blockers,
		Remediation:              remediation,
	}
	return out, nil
}

func (s *Server) closeAllMCPTerminals(reason string) {
	if s.terminalHub == nil {
		return
	}
	s.terminalHub.mu.Lock()
	matching := []*terminalSession{}
	for _, sess := range s.terminalHub.sessions {
		if sess.OwnerType != InteractiveOwnerMCP {
			continue
		}
		matching = append(matching, sess)
	}
	for _, sess := range matching {
		delete(s.terminalHub.sessions, sess.ID)
	}
	s.terminalHub.mu.Unlock()
	for _, sess := range matching {
		sess.close(reason)
		_ = s.sendAgentControl(sess.ServerID, map[string]any{"type": "interactive_close", "session_id": sess.ID})
		if sess.ServerID != 0 {
			s.recordRemoteAccessAuditWithContext(context.Background(), "", model.RemoteAccessAuditEvent{
				EventType: model.RemoteAccessAuditMCPInteractiveClose, ServerID: &sess.ServerID, SessionID: sess.ID, OAuthGrantID: sess.OAuthGrantID, OAuthClientID: sess.OAuthClientID, Capability: model.PrivilegeRemoteInteractive, Result: reason,
			})
		}
	}
}

func (s *Server) handleGlobalRemoteAccessChange(ctx context.Context, changedKeys []string, settings map[string]string) {
	for _, key := range changedKeys {
		switch key {
		case settingMCPEnabled:
			enabled := settingBool(settings, settingMCPEnabled, false)
			if !enabled {
				s.closeTerminalsWithoutServerGrant(ctx, true)
			}
			audit := model.RemoteAccessAuditEvent{
				EventType:    "remote_access.global_policy.updated",
				ActorType:    "system",
				Result:       stringBool(enabled),
				Capability:   "mcp",
				MetadataJSON: json.RawMessage(`{"setting":"mcp_enabled","enabled":` + stringBoolJSON(enabled) + `}`),
			}
			_ = s.store.InsertRemoteAccessAudit(ctx, audit)
		case settingRemoteTerminalEnabled:
			enabled := settingBool(settings, settingRemoteTerminalEnabled, true)
			if !enabled {
				s.closeTerminalsWithoutServerGrant(ctx, false)
			}
			audit := model.RemoteAccessAuditEvent{
				EventType:    "remote_access.global_policy.updated",
				ActorType:    "system",
				Result:       stringBool(enabled),
				Capability:   "remote_terminal",
				MetadataJSON: json.RawMessage(`{"setting":"remote_terminal_enabled","enabled":` + stringBoolJSON(enabled) + `}`),
			}
			_ = s.store.InsertRemoteAccessAudit(ctx, audit)
		}
	}
}

func (s *Server) closeTerminalsWithoutServerGrant(ctx context.Context, mcp bool) {
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		if mcp {
			s.closeAllMCPTerminals("remote_access_server_disabled")
		} else {
			s.closeAllHumanTerminals("remote_access_server_disabled")
		}
		return
	}
	for _, server := range servers {
		policy, policyErr := s.store.GetServerRemoteAccessPolicy(ctx, server.ID)
		if mcp && (policyErr != nil || !policy.MCPEnabled) {
			s.closeMCPTerminalsForServer(server.ID)
		}
		if !mcp && (policyErr != nil || !policy.RemoteTerminalEnabled) {
			s.closeHumanTerminalsForServer(server.ID)
		}
	}
}

func stringBool(v bool) string {
	if v {
		return "enabled"
	}
	return "disabled"
}
func stringBoolJSON(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
