package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

func parsePortForwardIDArg(raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != trimmed {
		return 0, Fail(CodeInvalidArgument, "port_forward_id must be a stable positive ID string")
	}
	return id, nil
}

func portForwardAllowedForCall(call callContext, capability string, item PortForwardInfo) error {
	serverIDs := item.ReferencedServerIDs
	if len(serverIDs) == 0 && item.SourceServerID > 0 {
		serverIDs = []int64{item.SourceServerID}
		if item.TargetServerID > 0 && item.TargetServerID != item.SourceServerID {
			serverIDs = append(serverIDs, item.TargetServerID)
		}
	}
	for _, serverID := range serverIDs {
		if !call.grant.AllowsServer(capability, serverID) {
			return Fail(CodeResourceDenied, "server "+strconv.FormatInt(serverID, 10)+" referenced by port forward "+strconv.FormatInt(item.ID, 10)+" is not in the administrator grant for "+capability)
		}
		if !call.callerAllows("server_ids", serverID) {
			return Fail(CodeResourceDenied, "server "+strconv.FormatInt(serverID, 10)+" referenced by port forward "+strconv.FormatInt(item.ID, 10)+" is outside the resource scope of the caller who started this run")
		}
	}
	return nil
}

func portForwardPluginView(item PortForwardInfo) map[string]any {
	view := map[string]any{
		"port_forward_id":  strconv.FormatInt(item.ID, 10),
		"name":             item.Name,
		"source_server_id": strconv.FormatInt(item.SourceServerID, 10),
		"listen_ip":        item.ListenIP,
		"listen_port":      item.ListenPort,
		"target_address":   item.TargetAddress,
		"target_port":      item.TargetPort,
		"protocol":         item.Protocol,
		"enabled":          item.Enabled,
		"cluster_mode":     item.ClusterMode,
		"upload_bytes":     item.UploadBytes,
		"download_bytes":   item.DownloadBytes,
		"total_bytes":      item.TotalBytes,
	}
	if item.TargetServerID > 0 {
		view["target_server_id"] = strconv.FormatInt(item.TargetServerID, 10)
	}
	if item.TrafficUpdatedAt != nil {
		view["traffic_updated_at"] = item.TrafficUpdatedAt.UTC().Format(time.RFC3339)
	}
	if item.ClusterStatus != nil {
		targets := make([]map[string]any, 0, len(item.ClusterStatus.Targets))
		for _, target := range item.ClusterStatus.Targets {
			entry := map[string]any{
				"id":                  target.ID,
				"name":                target.Name,
				"target_address":      target.TargetAddress,
				"target_port":         target.TargetPort,
				"weight":              target.Weight,
				"priority":            target.Priority,
				"enabled":             target.Enabled,
				"active":              target.Active,
				"status":              target.Status,
				"manual_degraded":     target.ManualDegraded,
				"quota_exhausted":     target.QuotaExhausted,
				"traffic_used_bytes":  target.TrafficUsedBytes,
				"traffic_limit_bytes": target.TrafficLimitBytes,
				"traffic_percent":     target.TrafficPercent,
			}
			if target.TargetServerID > 0 {
				entry["target_server_id"] = strconv.FormatInt(target.TargetServerID, 10)
				entry["target_server_name"] = target.TargetServerName
			}
			targets = append(targets, entry)
		}
		cluster := map[string]any{
			"mode":                    item.ClusterStatus.Mode,
			"auto_recover":            item.ClusterStatus.AutoRecover,
			"exhausted_policy":        item.ClusterStatus.ExhaustedPolicy,
			"quota_threshold_percent": item.ClusterStatus.QuotaThresholdPercent,
			"active_target_ids":       item.ClusterStatus.ActiveTargetIDs,
			"all_exhausted":           item.ClusterStatus.AllExhausted,
			"paused":                  item.ClusterStatus.Paused,
			"targets":                 targets,
		}
		if item.ClusterStatus.BalanceStrategy != "" {
			cluster["balance_strategy"] = item.ClusterStatus.BalanceStrategy
		}
		if item.ClusterStatus.OverrideTargetID != "" {
			cluster["override_target_id"] = item.ClusterStatus.OverrideTargetID
		}
		if len(item.ClusterStatus.ManualDegradedTargetIDs) > 0 {
			cluster["manual_degraded_target_ids"] = item.ClusterStatus.ManualDegradedTargetIDs
		}
		if item.ClusterStatus.LastSwitchReason != "" {
			cluster["last_switch_reason"] = item.ClusterStatus.LastSwitchReason
		}
		if item.ClusterStatus.LastSwitchSource != "" {
			cluster["last_switch_source"] = item.ClusterStatus.LastSwitchSource
		}
		if item.ClusterStatus.LastSwitchedAt != nil {
			cluster["last_switched_at"] = item.ClusterStatus.LastSwitchedAt.UTC().Format(time.RFC3339)
		}
		view["cluster"] = cluster
	}
	return view
}

func (s *Service) handlePortForwardsRead(ctx context.Context, call callContext, raw json.RawMessage) (any, string, map[string]any, error) {
	if call.method == "portForwards.list" {
		if err := decodeArgs(raw, &struct{}{}); err != nil {
			return nil, "", nil, err
		}
		items, err := s.host.ListPortForwards(ctx)
		if err != nil {
			return nil, "", nil, Fail(CodeOperationFailed, "failed to load port forwards")
		}
		out := make([]map[string]any, 0, len(items))
		for _, item := range items {
			if portForwardAllowedForCall(call, CapPortForwardsRead, item) != nil {
				continue
			}
			out = append(out, portForwardPluginView(item))
		}
		return map[string]any{"port_forwards": out}, "", map[string]any{"count": len(out)}, nil
	}

	var args struct {
		PortForwardID string `json:"port_forward_id"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return nil, "", nil, err
	}
	id, err := parsePortForwardIDArg(args.PortForwardID)
	if err != nil {
		return nil, "", nil, err
	}
	item, ok, err := s.host.PortForward(ctx, id)
	if err != nil {
		return nil, "port_forward:" + strconv.FormatInt(id, 10), nil, Fail(CodeOperationFailed, "failed to load port forward")
	}
	if !ok {
		return nil, "port_forward:" + strconv.FormatInt(id, 10), nil, Fail(CodeNotFound, "port forward "+strconv.FormatInt(id, 10)+" does not exist")
	}
	if err := portForwardAllowedForCall(call, CapPortForwardsRead, item); err != nil {
		return nil, "port_forward:" + strconv.FormatInt(id, 10), nil, err
	}
	return portForwardPluginView(item), "port_forward:" + strconv.FormatInt(id, 10), nil, nil
}

func (s *Service) handlePortForwardsControl(ctx context.Context, call callContext, raw json.RawMessage) (any, string, map[string]any, error) {
	source := "plugin:" + call.run.PluginKey
	switch call.method {
	case "portForwards.switchTarget":
		var args struct {
			PortForwardID string `json:"port_forward_id"`
			TargetID      string `json:"target_id"`
			Reason        string `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, "", nil, err
		}
		id, err := parsePortForwardIDArg(args.PortForwardID)
		if err != nil {
			return nil, "", nil, err
		}
		targetID := strings.TrimSpace(args.TargetID)
		if targetID == "" || len(targetID) > 64 || hasControl(targetID, false) {
			return nil, "", nil, Fail(CodeInvalidArgument, "target_id is required (1-64 chars)")
		}
		reason := strings.TrimSpace(args.Reason)
		if len(reason) > 200 || hasControl(reason, false) {
			return nil, "", nil, Fail(CodeInvalidArgument, "reason must be at most 200 bytes without control characters")
		}
		resource := "port_forward:" + strconv.FormatInt(id, 10)
		detail := map[string]any{"method": call.method, "target_id": targetID}
		current, ok, err := s.host.PortForward(ctx, id)
		if err != nil {
			return nil, resource, detail, Fail(CodeOperationFailed, "failed to load port forward")
		}
		if !ok {
			return nil, resource, detail, Fail(CodeNotFound, "port forward "+strconv.FormatInt(id, 10)+" does not exist")
		}
		if err := portForwardAllowedForCall(call, CapPortForwardsControl, current); err != nil {
			return nil, resource, detail, err
		}
		updated, err := s.host.SwitchPortForwardClusterTarget(ctx, id, targetID, reason, source)
		if err != nil {
			return nil, resource, detail, mapPortForwardControlError(err)
		}
		return portForwardPluginView(updated), resource, detail, nil

	case "portForwards.setTargetState":
		var args struct {
			PortForwardID string `json:"port_forward_id"`
			TargetID      string `json:"target_id"`
			State         string `json:"state"`
			Reason        string `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, "", nil, err
		}
		id, err := parsePortForwardIDArg(args.PortForwardID)
		if err != nil {
			return nil, "", nil, err
		}
		targetID := strings.TrimSpace(args.TargetID)
		if targetID == "" || len(targetID) > 64 || hasControl(targetID, false) {
			return nil, "", nil, Fail(CodeInvalidArgument, "target_id is required (1-64 chars)")
		}
		state := strings.ToLower(strings.TrimSpace(args.State))
		if state != "active" && state != "degraded" {
			return nil, "", nil, Fail(CodeInvalidArgument, "state must be active or degraded")
		}
		reason := strings.TrimSpace(args.Reason)
		if len(reason) > 200 || hasControl(reason, false) {
			return nil, "", nil, Fail(CodeInvalidArgument, "reason must be at most 200 bytes without control characters")
		}
		resource := "port_forward:" + strconv.FormatInt(id, 10)
		detail := map[string]any{"method": call.method, "target_id": targetID, "state": state}
		current, ok, err := s.host.PortForward(ctx, id)
		if err != nil {
			return nil, resource, detail, Fail(CodeOperationFailed, "failed to load port forward")
		}
		if !ok {
			return nil, resource, detail, Fail(CodeNotFound, "port forward "+strconv.FormatInt(id, 10)+" does not exist")
		}
		if err := portForwardAllowedForCall(call, CapPortForwardsControl, current); err != nil {
			return nil, resource, detail, err
		}
		updated, err := s.host.SetPortForwardClusterTargetState(ctx, id, targetID, state == "degraded", reason, source)
		if err != nil {
			return nil, resource, detail, mapPortForwardControlError(err)
		}
		return portForwardPluginView(updated), resource, detail, nil

	case "portForwards.clearOverride":
		var args struct {
			PortForwardID string `json:"port_forward_id"`
			Reason        string `json:"reason"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, "", nil, err
		}
		id, err := parsePortForwardIDArg(args.PortForwardID)
		if err != nil {
			return nil, "", nil, err
		}
		reason := strings.TrimSpace(args.Reason)
		if len(reason) > 200 || hasControl(reason, false) {
			return nil, "", nil, Fail(CodeInvalidArgument, "reason must be at most 200 bytes without control characters")
		}
		resource := "port_forward:" + strconv.FormatInt(id, 10)
		detail := map[string]any{"method": call.method}
		current, ok, err := s.host.PortForward(ctx, id)
		if err != nil {
			return nil, resource, detail, Fail(CodeOperationFailed, "failed to load port forward")
		}
		if !ok {
			return nil, resource, detail, Fail(CodeNotFound, "port forward "+strconv.FormatInt(id, 10)+" does not exist")
		}
		if err := portForwardAllowedForCall(call, CapPortForwardsControl, current); err != nil {
			return nil, resource, detail, err
		}
		updated, err := s.host.ClearPortForwardClusterOverride(ctx, id, reason, source)
		if err != nil {
			return nil, resource, detail, mapPortForwardControlError(err)
		}
		return portForwardPluginView(updated), resource, detail, nil

	default:
		return nil, "", nil, Fail(CodeUnsupportedCapability, "unsupported port forward control method")
	}
}

func mapPortForwardControlError(err error) error {
	var coded *Error
	if errors.As(err, &coded) {
		return coded
	}
	return Fail(CodeInvalidArgument, boundText(err.Error(), 240))
}
