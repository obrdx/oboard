package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

type serverUpdateChanges struct {
	Name                     *string                   `json:"name,omitempty"`
	EntryAddress             *string                   `json:"entry_address,omitempty"`
	EntryIPMode              *model.EntryIPMode        `json:"entry_ip_mode,omitempty"`
	EntryDDNSRecordID        *int64                    `json:"entry_ddns_record_id,omitempty"`
	RegionMode               *string                   `json:"region_mode,omitempty"`
	RegionCode               *string                   `json:"region_code,omitempty"`
	ListenIP                 *string                   `json:"listen_ip,omitempty"`
	ListenMode               *model.ListenMode         `json:"listen_mode,omitempty"`
	IPStack                  *model.IPStack            `json:"ip_stack,omitempty"`
	UDPInboundMode           *model.UDPInboundMode     `json:"udp_inbound_mode,omitempty"`
	MTUMode                  *model.MTUMode            `json:"mtu_mode,omitempty"`
	MTUValue                 *int                      `json:"mtu_value,omitempty"`
	MTUProbeHost             *string                   `json:"mtu_probe_host,omitempty"`
	MTUProbePort             *int                      `json:"mtu_probe_port,omitempty"`
	MTUOverheadBytes         *int                      `json:"mtu_overhead_bytes,omitempty"`
	PortRangeStart           *int                      `json:"port_range_start,omitempty"`
	PortRangeEnd             *int                      `json:"port_range_end,omitempty"`
	InternalPortRangeStart   *int                      `json:"internal_port_range_start,omitempty"`
	InternalPortRangeEnd     *int                      `json:"internal_port_range_end,omitempty"`
	ConnectionAuditEnabled   *bool                     `json:"connection_audit_enabled,omitempty"`
	ResourceHistoryEnabled   *bool                     `json:"resource_history_enabled,omitempty"`
	MonitoringTargetTaskID   *int64                    `json:"monitoring_target_task_id,omitempty"`
	LatencyProbeEnabled      *bool                     `json:"latency_probe_enabled,omitempty"`
	LatencyProbeMode         *model.LatencyProbeMode   `json:"latency_probe_mode,omitempty"`
	LatencyProbePublicTarget *model.ConnectivityTarget `json:"latency_probe_public_target,omitempty"`
	LatencyProbeInterval     *int                      `json:"latency_probe_interval_seconds,omitempty"`
	LatencyProbeSamples      *int                      `json:"latency_probe_sample_count,omitempty"`
	LatencyProbeMaxTargets   *int                      `json:"latency_probe_max_targets,omitempty"`
	TimeCorrectionMode       *model.TimeCorrectionMode `json:"time_correction_mode,omitempty"`
	OfflineNotifyEnabled     *bool                     `json:"offline_notify_enabled,omitempty"`
	OfflineAfterSeconds      *int                      `json:"offline_after_seconds,omitempty"`
	ServiceStartAt           *time.Time                `json:"service_start_at,omitempty"`
	ClearServiceStartAt      *bool                     `json:"clear_service_start_at,omitempty"`
	ExpiresAt                *time.Time                `json:"expires_at,omitempty"`
	ClearExpiresAt           *bool                     `json:"clear_expires_at,omitempty"`
	ExpiryLongTerm           *bool                     `json:"expiry_long_term,omitempty"`
	RenewalCycle             *model.ServerRenewalCycle `json:"renewal_cycle,omitempty"`
	AutoRenewEnabled         *bool                     `json:"auto_renew_enabled,omitempty"`
	ExpiryNotifyEnabled      *bool                     `json:"expiry_notify_enabled,omitempty"`
	BillingPrice             *float64                  `json:"billing_price,omitempty"`
	ClearBillingPrice        *bool                     `json:"clear_billing_price,omitempty"`
	BillingCurrency          *string                   `json:"billing_currency,omitempty"`
	TrafficResetMode          *string                   `json:"traffic_reset_mode,omitempty"`
	TrafficResetDay           *int                      `json:"traffic_reset_day,omitempty"`
	TrafficLimitBytes         *int64                    `json:"traffic_limit_bytes,omitempty"`
	TrafficUsedBytes          *int64                    `json:"traffic_used_bytes,omitempty"`
	ResetTrafficOnCycleChange *bool                     `json:"reset_traffic_on_cycle_change,omitempty"`
	DisplayTags               *[]model.ServerDisplayTag `json:"display_tags,omitempty"`
	AuthorizationFastLane    *bool                     `json:"authorization_fast_lane,omitempty"`
	RuntimeUsersEnabled      *bool                     `json:"runtime_users_enabled,omitempty"`
	StealthEnabled           *bool                     `json:"stealth_enabled,omitempty"`
	BBRQdisc                 *string                   `json:"bbr_qdisc,omitempty"`
	ClearBBRQdisc            *bool                     `json:"clear_bbr_qdisc,omitempty"`
	BBRCakeBandwidthMbit     *int                      `json:"bbr_cake_bandwidth_mbit,omitempty"`
	TCPTuning                *string                   `json:"tcp_tuning,omitempty"`
	ClearTCPTuning           *bool                     `json:"clear_tcp_tuning,omitempty"`
}

type serverUpdateOperation struct {
	ServerID int64               `json:"server_id"`
	Changes  serverUpdateChanges `json:"changes"`
}

type serverPortMigrationRequiredError struct {
	Preview core.ServerPortPolicyChangePreview
	Reason  string
}

func (e *serverPortMigrationRequiredError) Error() string {
	return serverPortPolicyConflictMessage(e.Preview, e.Reason)
}

func decodeServerUpdateOperation(input json.RawMessage) (serverUpdateOperation, error) {
	var request serverUpdateOperation
	if err := strictAutomationInput(input, &request); err != nil {
		return request, err
	}
	if request.ServerID <= 0 {
		return request, errors.New("positive server_id is required")
	}
	encoded, _ := json.Marshal(request.Changes)
	if string(encoded) == "{}" {
		return request, errors.New("at least one server setting change is required")
	}
	return request, nil
}

func effectiveServerTrafficResetDay(mode string, day int) int {
	if normalizeControllerTrafficResetMode(mode) == model.TrafficResetMonthly {
		return 1
	}
	return normalizeControllerTrafficResetDay(day)
}

func serverTrafficCycleChanged(current, next model.Server) bool {
	return effectiveServerTrafficResetDay(current.TrafficResetMode, current.TrafficResetDay) !=
		effectiveServerTrafficResetDay(next.TrafficResetMode, next.TrafficResetDay)
}

func serverTrafficCycleLabel(mode string, day int) string {
	normalizedMode := normalizeControllerTrafficResetMode(mode)
	if normalizedMode == model.TrafficResetMonthly {
		return "自然月（每月 1 日）"
	}
	return fmt.Sprintf("每月 %d 日", normalizeControllerTrafficResetDay(day))
}

func resolveServerTrafficCycleAction(current, next model.Server, trafficUsed *int64, resetOnCycleChange *bool) (store.ServerTrafficCycleAction, error) {
	if trafficUsed != nil && resetOnCycleChange != nil {
		return store.ServerTrafficCycleActionNone, errors.New("traffic_used_bytes and reset_traffic_on_cycle_change are mutually exclusive")
	}
	if !serverTrafficCycleChanged(current, next) {
		return store.ServerTrafficCycleActionNone, nil
	}
	if trafficUsed != nil {
		if *trafficUsed > 0 {
			return store.ServerTrafficCycleActionRecalculate, nil
		}
		return store.ServerTrafficCycleActionNone, nil
	}
	if resetOnCycleChange != nil && *resetOnCycleChange {
		return store.ServerTrafficCycleActionReset, nil
	}
	return store.ServerTrafficCycleActionRecalculate, nil
}

func applyServerBillingResetDerivation(next *model.Server, changes serverUpdateChanges, loc *time.Location) []string {
	extra := []string{}
	if changes.TrafficResetMode == nil && changes.TrafficResetDay != nil && next.TrafficResetMode != model.TrafficResetMonthDay {
		next.TrafficResetMode = model.TrafficResetMonthDay
		extra = append(extra, "traffic_reset_mode")
	}
	// Auto-derive server traffic reset when the caller leaves traffic_reset_mode/day
	// unspecified but updates billing dates. Priority: service_start_at > expires_at.
	if changes.TrafficResetMode == nil && changes.TrafficResetDay == nil {
		billingChanged := changes.ServiceStartAt != nil || (changes.ClearServiceStartAt != nil && *changes.ClearServiceStartAt) || changes.ExpiresAt != nil || (changes.ClearExpiresAt != nil && *changes.ClearExpiresAt)
		if billingChanged {
			if derivedMode, derivedDay, ok := deriveServerTrafficReset(nil, nil, next.ServiceStartAt, next.ExpiresAt, loc); ok {
				if derivedMode != next.TrafficResetMode || derivedDay != next.TrafficResetDay {
					next.TrafficResetMode = derivedMode
					next.TrafficResetDay = derivedDay
					extra = append(extra, "traffic_reset_mode", "traffic_reset_day")
				}
			}
		}
	}
	return extra
}

func (s *Server) validateServerUpdateOperation(ctx context.Context, principal application.Principal, request serverUpdateOperation) (*model.Server, []string, error) {
	next, changed, _, err := s.validateServerUpdateOperationWithTrafficCycle(ctx, principal, request)
	return next, changed, err
}

func (s *Server) validateServerUpdateOperationWithTrafficCycle(ctx context.Context, principal application.Principal, request serverUpdateOperation) (*model.Server, []string, store.ServerTrafficCycleAction, error) {
	if !principal.AllowsInt64("server_ids", request.ServerID) {
		return nil, nil, store.ServerTrafficCycleActionNone, errors.New("authorized server_id is required")
	}
	if target := request.Changes.MonitoringTargetTaskID; target != nil && *target > 0 {
		task, err := s.latencyProbeTaskBoundary(ctx, principal, *target)
		if err != nil {
			return nil, nil, store.ServerTrafficCycleActionNone, err
		}
		if !task.Enabled {
			return nil, nil, store.ServerTrafficCycleActionNone, errors.New("探测任务已停用")
		}
		assigned := false
		for _, serverID := range task.ServerIDs {
			if serverID == request.ServerID {
				assigned = true
			}
		}
		if !assigned {
			return nil, nil, store.ServerTrafficCycleActionNone, errors.New("探测任务未分配给该服务器")
		}
	}
	if request.Changes.TrafficUsedBytes != nil && *request.Changes.TrafficUsedBytes < 0 {
		return nil, nil, store.ServerTrafficCycleActionNone, errors.New("traffic_used_bytes must be >= 0")
	}
	current, err := s.store.GetServer(ctx, request.ServerID)
	if err != nil {
		return nil, nil, store.ServerTrafficCycleActionNone, err
	}
	next := *current
	changed := applyServerUpdateChanges(&next, request.Changes)
	if len(changed) == 0 {
		return nil, nil, store.ServerTrafficCycleActionNone, errors.New("at least one server setting change is required")
	}
	settings, _ := s.store.ListSettings(ctx)
	changed = append(changed, applyServerBillingResetDerivation(&next, request.Changes, trafficLocation(settings))...)
	cycleAction, err := resolveServerTrafficCycleAction(*current, next, request.Changes.TrafficUsedBytes, request.Changes.ResetTrafficOnCycleChange)
	if err != nil {
		return nil, nil, store.ServerTrafficCycleActionNone, err
	}
	if err := s.validateServerUpdateCandidate(ctx, *current, &next); err != nil {
		return nil, nil, store.ServerTrafficCycleActionNone, err
	}
	sort.Strings(changed)
	return &next, changed, cycleAction, nil
}

func (s *Server) validateServerUpdateCandidate(ctx context.Context, current model.Server, next *model.Server) error {
	if next.MonitoringTargetTaskID < 0 {
		return errors.New("监控目标任务编号无效")
	}
	if next.MonitoringTargetTaskID != current.MonitoringTargetTaskID && next.MonitoringTargetTaskID != 0 {
		tasks, err := s.store.ListLatencyProbeTasksForServer(ctx, next.ID)
		if err != nil {
			return err
		}
		found := false
		for _, task := range tasks {
			if task.ID == next.MonitoringTargetTaskID {
				found = true
			}
		}
		if !found {
			return errors.New("请选择已启用且分配给该服务器的探测任务")
		}
	}
	if err := validateServer(next); err != nil {
		return err
	}
	if err := s.resolveServerEntryDDNS(ctx, next); err != nil {
		return err
	}
	if !sameServerName(current.Name, next.Name) {
		if err := s.rejectDuplicateServerName(ctx, next.Name, current.ID); err != nil {
			return err
		}
	}
	if _, err := s.planServerPortPolicyMigration(ctx, current, *next); err != nil {
		return err
	}
	return nil
}

// planServerPortPolicyMigration moves every managed listener a range change
// would exclude into the new range. It returns nil when nothing has to move and
// a serverPortMigrationRequiredError when the new range cannot hold them, in
// which case the operator has to widen the range or move the services by hand.
func (s *Server) planServerPortPolicyMigration(ctx context.Context, current, next model.Server) (*core.ServerPortPolicyMigration, error) {
	if !portPolicyChanged(current, next) {
		return nil, nil
	}
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, err
	}
	preview := core.PreviewServerPortPolicyChange(current, next, data.ProxyPathPortAllocations, data.Inbounds)
	if !preview.RequiresMigration() {
		return nil, nil
	}
	forwards, err := s.store.ListPortForwards(ctx)
	if err != nil {
		return nil, err
	}
	tunnels, err := s.store.ListTunnels(ctx)
	if err != nil {
		return nil, err
	}
	servers := make([]model.Server, len(data.Servers))
	for i, server := range data.Servers {
		if server.ID == next.ID {
			server = next
		}
		servers[i] = server
	}
	plan, err := core.PlanServerPortPolicyMigration(preview, core.PortPolicyMigrationInput{
		Server:            next,
		Servers:           servers,
		Inbounds:          data.Inbounds,
		Paths:             data.ProxyPaths,
		Steps:             data.ProxyPathSteps,
		Forwards:          forwards,
		Tunnels:           tunnels,
		ServerMeshMembers: data.ServerMeshMembers,
		Allocations:       data.ProxyPathPortAllocations,
	})
	if err != nil {
		return nil, &serverPortMigrationRequiredError{Preview: preview, Reason: err.Error()}
	}
	return &plan, nil
}

func applyServerUpdateChanges(next *model.Server, changes serverUpdateChanges) []string {
	changed := []string{}
	set := func(name string, present bool, apply func()) {
		if present {
			apply()
			changed = append(changed, name)
		}
	}
	set("name", changes.Name != nil, func() { next.Name = *changes.Name })
	set("entry_address", changes.EntryAddress != nil, func() { next.EntryAddress = *changes.EntryAddress })
	set("entry_ip_mode", changes.EntryIPMode != nil, func() { next.EntryIPMode = *changes.EntryIPMode })
	set("entry_ddns_record_id", changes.EntryDDNSRecordID != nil, func() {
		id := *changes.EntryDDNSRecordID
		next.EntryDDNSRecordID = &id
	})
	set("region_mode", changes.RegionMode != nil, func() { next.RegionMode = *changes.RegionMode })
	set("region_code", changes.RegionCode != nil, func() { next.RegionCode = *changes.RegionCode })
	set("listen_ip", changes.ListenIP != nil, func() { next.ListenIP = *changes.ListenIP })
	set("listen_mode", changes.ListenMode != nil, func() { next.ListenMode = *changes.ListenMode })
	set("ip_stack", changes.IPStack != nil, func() { next.IPStack = *changes.IPStack })
	set("udp_inbound_mode", changes.UDPInboundMode != nil, func() { next.UDPInboundMode = *changes.UDPInboundMode })
	set("mtu_mode", changes.MTUMode != nil, func() { next.MTUMode = *changes.MTUMode })
	set("mtu_value", changes.MTUValue != nil, func() { next.MTUValue = *changes.MTUValue })
	set("mtu_probe_host", changes.MTUProbeHost != nil, func() { next.MTUProbeHost = *changes.MTUProbeHost })
	set("mtu_probe_port", changes.MTUProbePort != nil, func() { next.MTUProbePort = *changes.MTUProbePort })
	set("mtu_overhead_bytes", changes.MTUOverheadBytes != nil, func() { next.MTUOverheadBytes = *changes.MTUOverheadBytes })
	set("port_range_start", changes.PortRangeStart != nil, func() { next.PortRangeStart = *changes.PortRangeStart })
	set("port_range_end", changes.PortRangeEnd != nil, func() { next.PortRangeEnd = *changes.PortRangeEnd })
	set("internal_port_range_start", changes.InternalPortRangeStart != nil, func() { next.InternalPortRangeStart = *changes.InternalPortRangeStart })
	set("internal_port_range_end", changes.InternalPortRangeEnd != nil, func() { next.InternalPortRangeEnd = *changes.InternalPortRangeEnd })
	set("connection_audit_enabled", changes.ConnectionAuditEnabled != nil, func() { next.ConnectionAuditEnabled = *changes.ConnectionAuditEnabled })
	set("resource_history_enabled", changes.ResourceHistoryEnabled != nil, func() { next.ResourceHistoryEnabled = *changes.ResourceHistoryEnabled })
	set("monitoring_target_task_id", changes.MonitoringTargetTaskID != nil, func() { next.MonitoringTargetTaskID = *changes.MonitoringTargetTaskID })
	set("latency_probe_enabled", changes.LatencyProbeEnabled != nil, func() { next.LatencyProbeEnabled = *changes.LatencyProbeEnabled })
	set("latency_probe_mode", changes.LatencyProbeMode != nil, func() { next.LatencyProbeMode = *changes.LatencyProbeMode })
	set("latency_probe_public_target", changes.LatencyProbePublicTarget != nil, func() { next.LatencyProbePublicTarget = *changes.LatencyProbePublicTarget })
	set("latency_probe_interval_seconds", changes.LatencyProbeInterval != nil, func() { next.LatencyProbeIntervalSeconds = *changes.LatencyProbeInterval })
	set("latency_probe_sample_count", changes.LatencyProbeSamples != nil, func() { next.LatencyProbeSampleCount = *changes.LatencyProbeSamples })
	set("latency_probe_max_targets", changes.LatencyProbeMaxTargets != nil, func() { next.LatencyProbeMaxTargets = *changes.LatencyProbeMaxTargets })
	set("time_correction_mode", changes.TimeCorrectionMode != nil, func() { next.TimeCorrectionMode = *changes.TimeCorrectionMode })
	set("offline_notify_enabled", changes.OfflineNotifyEnabled != nil, func() { next.OfflineNotifyEnabled = *changes.OfflineNotifyEnabled })
	set("offline_after_seconds", changes.OfflineAfterSeconds != nil, func() { next.OfflineAfterSeconds = *changes.OfflineAfterSeconds })
	set("service_start_at", changes.ServiceStartAt != nil, func() { next.ServiceStartAt = changes.ServiceStartAt })
	set("clear_service_start_at", changes.ClearServiceStartAt != nil && *changes.ClearServiceStartAt, func() { next.ServiceStartAt = nil })
	set("expires_at", changes.ExpiresAt != nil, func() {
		next.ExpiresAt = changes.ExpiresAt
		if changes.ExpiryLongTerm == nil && next.ExpiryLongTerm {
			next.ExpiryLongTerm = false
			changed = append(changed, "expiry_long_term")
		}
	})
	set("clear_expires_at", changes.ClearExpiresAt != nil && *changes.ClearExpiresAt, func() { next.ExpiresAt = nil })
	set("expiry_long_term", changes.ExpiryLongTerm != nil, func() {
		next.ExpiryLongTerm = *changes.ExpiryLongTerm
		if next.ExpiryLongTerm {
			if changes.ExpiresAt == nil && next.ExpiresAt != nil {
				next.ExpiresAt = nil
				changed = append(changed, "expires_at")
			}
			if changes.AutoRenewEnabled == nil && next.AutoRenewEnabled {
				next.AutoRenewEnabled = false
				changed = append(changed, "auto_renew_enabled")
			}
		}
	})
	set("renewal_cycle", changes.RenewalCycle != nil, func() {
		next.RenewalCycle = normalizeServerRenewalCycle(*changes.RenewalCycle)
		if next.RenewalCycle == model.ServerRenewalCycleOneTime && changes.AutoRenewEnabled == nil && next.AutoRenewEnabled {
			next.AutoRenewEnabled = false
			changed = append(changed, "auto_renew_enabled")
		}
	})
	set("auto_renew_enabled", changes.AutoRenewEnabled != nil, func() { next.AutoRenewEnabled = *changes.AutoRenewEnabled })
	set("expiry_notify_enabled", changes.ExpiryNotifyEnabled != nil, func() { next.ExpiryNotifyEnabled = *changes.ExpiryNotifyEnabled })
	set("billing_price", changes.BillingPrice != nil, func() {
		price := *changes.BillingPrice
		next.BillingPrice = &price
	})
	set("clear_billing_price", changes.ClearBillingPrice != nil && *changes.ClearBillingPrice, func() { next.BillingPrice = nil })
	set("billing_currency", changes.BillingCurrency != nil, func() { next.BillingCurrency = *changes.BillingCurrency })
	set("traffic_reset_mode", changes.TrafficResetMode != nil, func() { next.TrafficResetMode = normalizeControllerTrafficResetMode(*changes.TrafficResetMode) })
	set("traffic_reset_day", changes.TrafficResetDay != nil, func() { next.TrafficResetDay = normalizeControllerTrafficResetDay(*changes.TrafficResetDay) })
	set("traffic_limit_bytes", changes.TrafficLimitBytes != nil, func() { next.TrafficLimitBytes = *changes.TrafficLimitBytes })
	set("traffic_used_bytes", changes.TrafficUsedBytes != nil, func() {
		next.TrafficUploadBytes = uint64(*changes.TrafficUsedBytes)
		next.TrafficDownloadBytes = 0
	})
	set("display_tags", changes.DisplayTags != nil, func() { next.DisplayTags = *changes.DisplayTags })
	set("authorization_fast_lane", changes.AuthorizationFastLane != nil, func() {})
	set("runtime_users_enabled", changes.RuntimeUsersEnabled != nil, func() {})
	set("stealth_enabled", changes.StealthEnabled != nil, func() { next.StealthEnabled = *changes.StealthEnabled })
	set("bbr_qdisc", changes.BBRQdisc != nil, func() { next.BBRQdisc = *changes.BBRQdisc })
	set("clear_bbr_qdisc", changes.ClearBBRQdisc != nil && *changes.ClearBBRQdisc, func() {
		next.BBRQdisc = ""
		next.BBRCakeBandwidthMbit = 0
	})
	set("bbr_cake_bandwidth_mbit", changes.BBRCakeBandwidthMbit != nil, func() { next.BBRCakeBandwidthMbit = *changes.BBRCakeBandwidthMbit })
	set("tcp_tuning", changes.TCPTuning != nil, func() { next.TCPTuning = *changes.TCPTuning })
	set("clear_tcp_tuning", changes.ClearTCPTuning != nil && *changes.ClearTCPTuning, func() { next.TCPTuning = "" })
	return changed
}

func (s *Server) registerServerUpdateOperation() {
	s.automation.RegisterValidator("servers.update", func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		request, err := decodeServerUpdateOperation(input)
		if err != nil {
			return nil, err
		}
		next, changed, cycleAction, err := s.validateServerUpdateOperationWithTrafficCycle(ctx, principal, request)
		if err != nil {
			return nil, err
		}
		preview := map[string]any{"server_id": next.ID, "changed_fields": changed}
		if cycleAction != store.ServerTrafficCycleActionNone {
			preview["traffic_cycle_action"] = string(cycleAction)
		}
		return preview, nil
	})
	s.automation.RegisterRevisionResolver("servers.update", func(ctx context.Context, principal application.Principal, input json.RawMessage) (map[string]string, error) {
		request, err := decodeServerUpdateOperation(input)
		if err != nil || !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server_id is required")
		}
		server, err := s.store.GetServer(ctx, request.ServerID)
		if err != nil {
			return nil, err
		}
		revisions := map[string]string{"server:" + strconv.FormatInt(server.ID, 10): server.UpdatedAt.UTC().Format(time.RFC3339Nano)}
		if target := request.Changes.MonitoringTargetTaskID; target != nil && *target > 0 {
			task, err := s.latencyProbeTaskBoundary(ctx, principal, *target)
			if err != nil {
				return nil, err
			}
			revisions["latency_probe_task:"+strconv.FormatInt(task.ID, 10)] = task.UpdatedAt.UTC().Format(time.RFC3339Nano)
		}
		return revisions, nil
	})
	s.automation.Register("servers.update", func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		request, err := decodeServerUpdateOperation(input)
		if err != nil {
			return nil, err
		}
		current, err := s.store.GetServer(ctx, request.ServerID)
		if err != nil {
			return nil, err
		}
		next, changed, cycleAction, err := s.validateServerUpdateOperationWithTrafficCycle(ctx, principal, request)
		if err != nil {
			return nil, err
		}
		intent := &store.ServerConfigurationIntent{ActorPrincipal: principal.ID, ActorUserID: principal.UserID, Source: "automation", Fields: serverIntentFields(request.Changes)}
		migration, err := s.saveServerUpdateWithTrafficCycle(ctx, next, request.Changes.TrafficUsedBytes, cycleAction, request.Changes.AuthorizationFastLane, request.Changes.RuntimeUsersEnabled, intent)
		if err != nil {
			return nil, err
		}
		if current.TimeCorrectionMode != next.TimeCorrectionMode {
			if next.AgentID != "" && next.Status != model.ServerOffline {
				_, _ = s.queueTimeCheck(ctx, *next, true)
			}
		}
		stealthQueued := false
		stealthErrMsg := ""
		if _, queued, stealthErr := s.maybeQueueStealthSwitch(ctx, *current, *next); stealthErr != nil {
			stealthErrMsg = stealthErr.Error()
		} else if queued {
			stealthQueued = true
		}
		result := map[string]any{"operation_id": intent.OperationID, "server_id": next.ID, "revision": next.UpdatedAt.UTC().Format(time.RFC3339Nano), "changed_fields": changed}
		if cycleAction != store.ServerTrafficCycleActionNone {
			result["traffic_cycle_action"] = string(cycleAction)
			result["traffic_upload_bytes"] = next.TrafficUploadBytes
			result["traffic_download_bytes"] = next.TrafficDownloadBytes
			result["proxy_traffic_upload_bytes"] = next.ProxyTrafficUploadBytes
			result["proxy_traffic_download_bytes"] = next.ProxyTrafficDownloadBytes
			result["traffic_period_start"] = next.TrafficPeriodStart
			result["traffic_period_end"] = next.TrafficPeriodEnd
		}
		if stealthQueued {
			result["stealth_task_queued"] = true
		}
		if stealthErrMsg != "" {
			result["stealth_task_error"] = stealthErrMsg
		}
		if migration != nil && !migration.Empty() {
			result["port_migration"] = migration
		}
		return result, nil
	})
}

func serverIntentFields(changes any) []string {
	data, _ := json.Marshal(changes)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	out := make([]string, 0, len(fields))
	for field, value := range fields {
		if string(value) != "null" {
			out = append(out, field)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) saveServerUpdate(ctx context.Context, server *model.Server, trafficUsed *int64, auth, users *bool, intents ...*store.ServerConfigurationIntent) (*core.ServerPortPolicyMigration, error) {
	return s.saveServerUpdateWithTrafficCycle(ctx, server, trafficUsed, store.ServerTrafficCycleActionNone, auth, users, intents...)
}

func (s *Server) saveServerUpdateWithTrafficCycle(ctx context.Context, server *model.Server, trafficUsed *int64, cycleAction store.ServerTrafficCycleAction, auth, users *bool, intents ...*store.ServerConfigurationIntent) (*core.ServerPortPolicyMigration, error) {
	expected := server.UpdatedAt
	if revision, ok := automation.ApprovedResourceRevision(ctx, "server:"+strconv.FormatInt(server.ID, 10)); ok {
		parsed, err := time.Parse(time.RFC3339Nano, revision)
		if err != nil {
			return nil, store.ErrServerRevisionConflict
		}
		expected = parsed
	}
	options := store.ServerUpdateOptions{
		ExpectedUpdatedAt:     &expected,
		TrafficUsedBytes:      trafficUsed,
		TrafficCycleAction:    cycleAction,
		AuthorizationFastLane: auth,
		RuntimeUsersEnabled:   users,
		RejectWhenDeleting:    true,
	}
	if len(intents) > 0 {
		options.ConfigurationIntent = intents[0]
	}
	if trafficUsed != nil || cycleAction != store.ServerTrafficCycleActionNone {
		settings, err := s.store.ListSettings(ctx)
		if err != nil {
			return nil, err
		}
		key, start, end := trafficWindow(time.Now(), server.TrafficResetMode, server.TrafficResetDay, time.Time{}, trafficLocation(settings))
		options.TrafficWindow = model.ServerTrafficWindow{Key: key, Start: start, End: end}
	}
	current, err := s.store.GetServer(ctx, server.ID)
	if err != nil {
		return nil, err
	}
	migration, err := s.planServerPortPolicyMigration(ctx, *current, *server)
	if err != nil {
		return nil, err
	}
	if migration != nil && !migration.Empty() {
		options.PortAllocationRewrite = &store.PortAllocationRewrite{Removed: migration.Removed, Added: migration.Added}
	}
	if err := s.store.UpdateServerSettings(ctx, server, options); err != nil {
		return nil, err
	}
	if s.realtime != nil && (trafficUsed != nil || cycleAction != store.ServerTrafficCycleActionNone) {
		s.realtime.publishServerPatch(realtimeServerPatch{
			ServerID: server.ID,
			Fields: map[string]any{
				"traffic_reset_mode":           server.TrafficResetMode,
				"traffic_reset_day":            server.TrafficResetDay,
				"traffic_upload_bytes":         server.TrafficUploadBytes,
				"traffic_download_bytes":       server.TrafficDownloadBytes,
				"proxy_traffic_upload_bytes":   server.ProxyTrafficUploadBytes,
				"proxy_traffic_download_bytes": server.ProxyTrafficDownloadBytes,
				"traffic_period_start":         server.TrafficPeriodStart,
				"traffic_period_end":           server.TrafficPeriodEnd,
			},
		})
	}
	if auth != nil || users != nil {
		s.wakeAuthorizationSync()
		s.wakeRuntimeUsersSync()
		s.signalConfigurationReconcile()
	}
	return migration, nil
}
