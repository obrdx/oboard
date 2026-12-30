package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/controllerupdate"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/version"
)

type controllerUpdateAutomationInput struct {
	Channel      string `json:"channel,omitempty"`
	Confirm      bool   `json:"confirm,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
	SkipBackup   *bool  `json:"skip_backup,omitempty"`
}

func (s *Server) queryManagementCapability(ctx context.Context, principal application.Principal, capabilityName string, input json.RawMessage) (any, error) {
	if isBillingRead(capabilityName) {
		return s.queryRates(ctx, principal, capabilityName, input)
	}
	switch capabilityName {
	case "billing.summary":
		var request struct {
			Currency string `json:"currency"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.buildBillingSummaryForPrincipal(ctx, principal, request.Currency)
	case "probe_monitors.list", "probe_monitors.history":
		return s.queryProbeMonitors(ctx, principal, capabilityName, input)
	case "global_probes.list", "global_probes.get", "global_probes.path_preview":
		return s.queryGlobalProbes(ctx, principal, capabilityName, input)
	case "probe_ddns.list":
		return s.queryProbeDDNS(ctx, principal, input)
	case "dns_lines.list":
		var request struct {
			ZoneID       int64  `json:"dns_zone_id"`
			CredentialID int64  `json:"dns_credential_id"`
			Domain       string `json:"domain"`
			Refresh      bool   `json:"refresh"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.listDNSLines(ctx, &principal, request.ZoneID, request.CredentialID, request.Domain, request.Refresh)
	case "ip_data.providers.list", "ip_data.lookup":
		return s.queryIPData(ctx, principal, capabilityName, input)
	case "vpngate.overview", "vpngate.catalog.list":
		return s.queryVPNGate(ctx, principal, capabilityName, input)
	case "interconnect.networks.list", "servers.mesh.list", "servers.mesh.get", "interconnect.operations.list", "proxy_paths.steps.interconnect.preflight":
		return s.queryInterconnect(ctx, principal, capabilityName, input)
	case "proxy_paths.naming.get":
		return s.queryProxyPathNaming(ctx, principal, input)
	case "subscription_plans.ordering.get", "subscription_plans.ordering.preview":
		return s.querySubscriptionPlanOrdering(ctx, principal, capabilityName, input)
	case "device_retirement.read":
		return s.queryDeviceRetirement(ctx, principal, input)
	case "audit.policy.get":
		if err := strictAutomationInput(input, &struct{}{}); err != nil {
			return nil, err
		}
		return s.queryAccountAuditPolicy(ctx, principal)
	case "audit.status.read":
		return s.queryAccountAuditStatus(ctx, principal, input)
	case "audit.collection.get":
		return s.queryAuditCollection(ctx, principal)
	case "audit.evidence.read":
		return s.queryAccountAuditEvidence(ctx, principal, input)
	case "audit.accounts.list", "audit.events.list", "audit.executions.list":
		return s.queryAccountAudit(ctx, principal, capabilityName, input)
	case "servers.proxy_dscp.read":
		var req proxyDSCPOperation
		if err := strictAutomationInput(input, &req); err != nil {
			return nil, err
		}
		return s.readProxyDSCP(ctx, principal, req.ServerID)
	case "servers.agent_policy.read":
		if principal.Role != model.RoleAdmin {
			return nil, errMCPForbidden
		}
		var req struct {
			ServerID int64 `json:"server_id"`
		}
		if err := strictAutomationInput(input, &req); err != nil {
			return nil, err
		}
		if !principal.AllowsInt64("server_ids", req.ServerID) {
			return nil, errors.New("authorized server_id is required")
		}
		server, err := s.store.GetServer(ctx, req.ServerID)
		if err != nil {
			return nil, err
		}
		return s.agentPolicyView(ctx, server)
	case "servers.qga.read":
		return s.readQGA(ctx, principal, input)
	case "servers.runtime_security.read":
		var inputValue runtimeSecurityOperation
		if err := strictAutomationInput(input, &inputValue); err != nil {
			return nil, err
		}
		return s.readRuntimeSecurity(ctx, principal, inputValue.ServerID)
	case "config_health.report":
		return s.readConfigHealthCapability(ctx, input)

	case "traffic.get_user_ledger", "traffic.get_server_sync_state", "traffic.list_reconciliation_issues":
		return s.queryTrafficLedgerCapability(ctx, principal, capabilityName, input)
	case "servers.connectivity.sla", "servers.connectivity.events":
		var request connectivityViewInput
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		view := strings.TrimPrefix(capabilityName, "servers.connectivity.")
		return s.readConnectivityDetails(ctx, principal, view, request)
	case "servers.connectivity.read":
		var inputValue latencyChartInput
		if err := strictAutomationInput(input, &inputValue); err != nil {
			return nil, err
		}
		return s.readLatencyChart(ctx, principal, inputValue)
	case "servers.metrics.read":
		var request struct {
			ServerID    int64 `json:"server_id"`
			WindowHours int64 `json:"window_hours"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.serverMetricsRead(ctx, principal, request.ServerID, request.WindowHours)
	case "servers.latency_probes.read":
		var request struct {
			ServerID int64 `json:"server_id"`
			Limit    int64 `json:"limit"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.serverLatencyProbesRead(ctx, principal, request.ServerID, request.Limit)
	case "latency_probe_tasks.targets":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		resource, err := loadLatencyProbeResource(ctx, false)
		if err != nil {
			return nil, err
		}
		return map[string]any{"resource_version": resource.Version, "resource_updated_at": resource.UpdatedAt, "presets": latencyProbePresetOptions(resource)}, nil
	case "latency_probe_tasks.list":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.latencyProbeTasksRead(ctx, principal)
	case "audit.logs.list":
		var request struct {
			Limit  int    `json:"limit"`
			Offset int    `json:"offset"`
			Action string `json:"action"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.mcpAuditLogs(ctx, principal, request.Limit, request.Offset, strings.TrimSpace(request.Action))
	case "audit.ai_reviews.list":
		var request struct {
			Limit int `json:"limit"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		limit := request.Limit
		if limit <= 0 {
			limit = 50
		} else if limit > 100 {
			limit = 100
		}
		return s.mcpAuditAIReviews(ctx, principal, limit)
	case "agent_tasks.list":
		var request struct {
			ServerID *int64 `json:"server_id"`
			Limit    int64  `json:"limit"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		var serverID int64
		if request.ServerID != nil {
			if *request.ServerID <= 0 {
				return nil, errors.New("server_id must be a positive integer")
			}
			serverID = *request.ServerID
		}
		if request.Limit < 0 || request.Limit > 500 {
			return nil, errors.New("limit must be between 1 and 500")
		}
		return s.listAgentTasksFilteredMCP(ctx, principal, 0, serverID, request.Limit)
	case "tool_audits.list":
		var request struct {
			Limit int `json:"limit"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		if request.Limit < 0 || request.Limit > 500 {
			return nil, errors.New("limit must be between 1 and 500")
		}
		return s.listToolAuditsMCP(ctx, request.Limit)
	case "user_devices.list_all":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		items, err := s.store.ListAllUserDevices(ctx)
		if err != nil {
			return nil, err
		}
		filtered := make([]model.UserDevice, 0, len(items))
		for _, item := range items {
			if principal.AllowsInt64("user_ids", item.UserID) {
				filtered = append(filtered, item)
			}
		}
		return map[string]any{"devices": filtered, "count": len(filtered)}, nil
	case "node_library.list", "node_groups.list", "node_sources.list", "subscription_outputs.list", "subscription_outputs.preview":
		return s.queryNodeWorkspaceCapability(ctx, principal, capabilityName, input)
	case "user_node_authorizations.list":
		return s.queryUserNodeAuthorizations(ctx, principal, input)
	case "node_incidents.list":
		var request struct {
			Status string `json:"status"`
			Limit  int    `json:"limit"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		items, err := s.store.ListNodeIncidents(ctx, strings.TrimSpace(request.Status), request.Limit, 0)
		if err != nil {
			return nil, err
		}
		filtered := items[:0]
		for _, item := range items {
			if principal.AllowsInt64("server_ids", item.ServerID) {
				filtered = append(filtered, item)
			}
		}
		return map[string]any{"events": filtered}, nil
	case "node_incidents.get":
		var request struct {
			ID int64 `json:"id"`
		}
		if err := strictAutomationInput(input, &request); err != nil || request.ID <= 0 {
			return nil, errors.New("valid node incident id is required")
		}
		item, err := s.store.GetNodeIncident(ctx, request.ID)
		if err != nil || !principal.AllowsInt64("server_ids", item.ServerID) {
			return nil, errors.New("authorized node incident not found")
		}
		isolations, err := s.store.ListNodePublicationIsolations(ctx, item.ID)
		if err != nil {
			return nil, err
		}
		actions, err := s.store.ListNodeIncidentActions(ctx, item.ID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"event": item, "isolations": isolations, "actions": actions}, nil
	case "notification_broadcasts.preview":
		var request struct {
			Filter notificationBroadcastFilter `json:"filter"`
		}
		if err := strictAutomationInput(input, &request); err != nil || principal.UserID == nil || !model.HasManagementAccess(principal.Role) {
			return nil, errors.New("administrator broadcast filter is required")
		}
		preview, err := s.resolveNotificationBroadcastRecipients(ctx, *principal.UserID, request.Filter)
		if err != nil {
			return nil, err
		}
		return map[string]any{"recipient_count": preview.RecipientCount, "bound_target_count": preview.BoundTargetCount, "unbound_count": preview.UnboundCount}, nil
	case "telegram_bot.get":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return map[string]any{"telegram_bot": s.telegramBotPublicStatus(ctx)}, nil
	case "api_principals.list":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		items, err := s.store.ListAPIPrincipals(ctx)
		if err != nil {
			return nil, err
		}
		views := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if item.Type == model.APIPrincipalServiceAccount {
				views = append(views, automationAPIPrincipalView(item))
			}
		}
		return views, nil
	case "api_tokens.list":
		var request struct {
			PrincipalID string `json:"principal_id"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		request.PrincipalID = strings.TrimSpace(request.PrincipalID)
		item, err := s.store.GetAPIPrincipal(ctx, request.PrincipalID)
		if err != nil || item.Type != model.APIPrincipalServiceAccount {
			return nil, errors.New("service account not found")
		}
		tokens, err := s.store.ListAPITokens(ctx, item.ID)
		if err != nil {
			return nil, err
		}
		views := make([]map[string]any, 0, len(tokens))
		for _, token := range tokens {
			views = append(views, automationAPITokenView(token))
		}
		return views, nil
	case "controller_update.status":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		status, err := s.controllerUpdater.Status(ctx)
		if err != nil {
			status = s.fallbackControllerUpdateStatus()
		}
		return s.controllerUpdateAutomationView(ctx, status), nil
	case "controller_update.diagnostics":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.buildControllerUpdateDiagnostics(ctx, false), nil
	case "agent_updates.status":
		var request struct{}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		return s.agentFleetStatus(ctx)
	case "inbounds.auto_sni.preview":
		var request autoSNIPreviewRequest
		if len(bytes.TrimSpace(input)) > 0 && string(bytes.TrimSpace(input)) != "null" {
			if err := strictAutomationInput(input, &request); err != nil {
				return nil, err
			}
		}
		return s.previewAutoSNI(ctx, principal, request)
	default:
		if strings.HasPrefix(capabilityName, "plugins.") || strings.HasPrefix(capabilityName, "plugin_") {
			return s.queryPluginCapability(ctx, principal, capabilityName, input)
		}
		result, err := s.application.Query(ctx, principal, capabilityName, input)
		if err == nil {
			return result, nil
		}
		if strings.Contains(err.Error(), "unsupported query capability") {
			fallback, fallbackErr := s.queryMCPCapabilityFallback(ctx, principal, capabilityName, input)
			if fallbackErr == nil {
				return fallback, nil
			}
			return nil, fallbackErr
		}
		return nil, err
	}
}

func (s *Server) registerControllerUpdateOperations() {
	s.registerAccountAuditReviewOperation()
	s.registerAccountAuditAssistanceOperation()
	for _, capabilityName := range []string{"controller_update.check", "controller_update.set_channel", "controller_update.install", "controller_update.cancel", "controller_update.force_finish"} {
		name := capabilityName
		s.automation.RegisterValidator(name, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
			request, status, err := s.controllerUpdateAutomationCandidate(ctx, name, input)
			if err != nil {
				return nil, err
			}
			return map[string]any{"controller_update": s.controllerUpdateAutomationView(ctx, status), "channel": request.Channel}, nil
		})
		s.automation.RegisterRevisionResolver(name, func(ctx context.Context, principal application.Principal, input json.RawMessage) (map[string]string, error) {
			_, status, err := s.controllerUpdateAutomationCandidate(ctx, name, input)
			if err != nil {
				return nil, err
			}
			return map[string]string{"controller_update:singleton": controllerUpdateAutomationRevision(status)}, nil
		})
		s.automation.Register(name, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
			request, _, err := s.controllerUpdateAutomationCandidate(ctx, name, input)
			if err != nil {
				return nil, err
			}
			var status controllerupdate.Status
			accepted := true
			switch name {
			case "controller_update.check":
				status, err = s.controllerUpdater.Check(ctx)
				if err != nil {
					err = controllerUpdateOperationError("检查主控更新失败", status, err)
				}
			case "controller_update.set_channel":
				if !s.controllerUpdateRunMu.TryLock() {
					err = errControllerUpdateBusy
				} else {
					func() {
						defer s.controllerUpdateRunMu.Unlock()
						status, err = s.controllerUpdater.SetChannel(ctx, request.Channel)
						if err != nil {
							err = controllerUpdateOperationError("切换更新通道失败", status, err)
						}
					}()
				}
			case "controller_update.install":
				status, accepted, err = s.beginManualControllerUpdate(ctx, controllerUpdateSkipBackup(request.SkipBackup))
			case "controller_update.cancel":
				run, _ := s.store.GetActiveControllerUpdateRun(ctx)
				if run != nil && controllerUpdatePhaseCancellable(run.Phase) {
					s.cancelControllerUpdateContext()
					s.cancelPreparedControllerUpdate()
					s.cancelControllerUpdateRun(ctx, run)
					_ = s.store.SetSetting(ctx, controllerUpdateErrorSetting, "")
					status, err = s.controllerUpdater.Status(ctx)
					if err != nil {
						status = s.fallbackControllerUpdateStatus()
						err = nil
					}
					status.State = store.ControllerUpdatePhaseCancelled
				} else {
					status, err = s.controllerUpdater.Cancel(ctx)
					if err != nil {
						if strings.TrimSpace(status.LastError) != "" {
							err = errors.New(status.LastError)
						} else {
							err = errors.New("当前没有可以中断的更新")
						}
					} else if run != nil {
						s.cancelControllerUpdateRun(ctx, run)
					}
				}
			case "controller_update.force_finish":
				status, accepted, err = s.forceFinishControllerUpdate(ctx)
			}
			if err != nil {
				return nil, err
			}
			return map[string]any{"controller_update": s.controllerUpdateAutomationView(ctx, status), "accepted": accepted}, nil
		})
	}
}

func (s *Server) controllerUpdateAutomationCandidate(ctx context.Context, capabilityName string, input json.RawMessage) (controllerUpdateAutomationInput, controllerupdate.Status, error) {
	var request controllerUpdateAutomationInput
	if err := strictAutomationInput(input, &request); err != nil {
		return request, controllerupdate.Status{}, err
	}
	request.Channel = strings.ToLower(strings.TrimSpace(request.Channel))
	switch capabilityName {
	case "controller_update.check":
		if request.Channel != "" || request.Confirm || request.Confirmation != "" || request.SkipBackup != nil {
			return request, controllerupdate.Status{}, errors.New("controller update check does not accept parameters")
		}
	case "controller_update.set_channel":
		if request.Channel != "stable" && request.Channel != "dev" {
			return request, controllerupdate.Status{}, errors.New("channel must be stable or dev")
		}
		if request.Confirm || request.Confirmation != "" || request.SkipBackup != nil {
			return request, controllerupdate.Status{}, errors.New("channel switch does not accept skip_backup")
		}
	case "controller_update.install":
		if !request.Confirm || request.Channel != "" || request.Confirmation != "" {
			return request, controllerupdate.Status{}, errors.New("confirm=true is required")
		}
	case "controller_update.cancel":
		if !request.Confirm || request.Channel != "" || request.Confirmation != "" || request.SkipBackup != nil {
			return request, controllerupdate.Status{}, errors.New("confirm=true is required")
		}
	case "controller_update.force_finish":
		if request.Confirmation != controllerUpdateForceFinishPhrase || request.Channel != "" || request.Confirm || request.SkipBackup != nil {
			return request, controllerupdate.Status{}, errors.New("confirmation must equal 强制结束更新任务")
		}
	default:
		return request, controllerupdate.Status{}, errors.New("unsupported controller update operation")
	}
	status, err := s.controllerUpdater.Status(ctx)
	if err != nil {
		if capabilityName == "controller_update.force_finish" {
			return request, s.fallbackControllerUpdateStatus(), nil
		}
		return request, status, controllerUpdateOperationError("读取主控更新状态失败", status, err)
	}
	if capabilityName == "controller_update.install" {
		if status.Channel == "pinned" {
			return request, status, errors.New("固定版本不能在线更新，请先切换更新通道")
		}
		if isActiveControllerUpdateStatus(status.State) {
			return request, status, errors.New("主控更新已经在进行中")
		}
	}
	if capabilityName == "controller_update.cancel" {
		run, _ := s.store.GetActiveControllerUpdateRun(ctx)
		if (run == nil || !controllerUpdatePhaseCancellable(run.Phase)) && !status.CanCancel {
			return request, status, errors.New("当前没有可以中断的更新")
		}
	}
	return request, status, nil
}

func (s *Server) controllerUpdateAutomationView(ctx context.Context, status controllerupdate.Status) map[string]any {
	status.Current = controllerupdate.BuildInfo{Version: version.Version, Build: version.Build, Commit: version.Commit, Date: version.Date}
	backupConfigured := strings.TrimSpace(status.BackupPath) != ""
	if settings, err := s.store.ListSettings(ctx); err == nil {
		status.AutoUpdateEnabled = settingBool(settings, controllerAutoUpdateSetting, false)
		status.AutoUpdateIntervalHours = controllerUpdateIntervalHours(settings)
		status.AutoUpdateBackupEnabled = settingBool(settings, controllerAutoUpdateBackupSetting, false)
		backupConfigured = backupConfigured || strings.TrimSpace(settings[controllerBackupSetting]) != ""
		if status.LastError == "" {
			status.LastError = settings[controllerUpdateErrorSetting]
		}
	}
	s.attachControllerUpdateOperation(ctx, &status)
	buildView := func(item controllerupdate.BuildInfo) map[string]any {
		return map[string]any{"version": item.Version, "build": item.Build, "commit": item.Commit, "date": item.Date}
	}
	view := map[string]any{
		"channel": status.Channel, "current": buildView(status.Current), "available": buildView(status.Available),
		"update_available": status.UpdateAvailable, "auto_update_enabled": status.AutoUpdateEnabled,
		"auto_update_interval_hours": status.AutoUpdateIntervalHours, "auto_update_backup_enabled": status.AutoUpdateBackupEnabled, "can_cancel": status.CanCancel,
		"status": status.State, "last_checked_at": status.LastCheckedAt, "last_error": status.LastError,
		"backup_configured": backupConfigured,
	}
	view["install_duration_ms"] = status.InstallDurationMS
	view["restart_duration_ms"] = status.RestartDurationMS
	if status.Download != nil {
		view["download"] = status.Download
	}
	if status.Operation != nil {
		view["operation"] = status.Operation
	}
	return view
}

func controllerUpdateAutomationRevision(status controllerupdate.Status) string {
	return fmt.Sprintf("%s:%s:%s:%t:%t", status.Channel, status.State, status.Available.Build, status.UpdateAvailable, status.CanCancel)
}
