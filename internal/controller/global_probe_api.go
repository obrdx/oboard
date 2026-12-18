package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/plugin"
)

// ---- planning --------------------------------------------------------------

// buildGlobalProbePlan validates and normalizes a request against the
// principal's resource boundary and the current server inventory.
func (s *Server) buildGlobalProbePlan(ctx context.Context, p application.Principal, request model.GlobalProbeRequest) (*globalProbePlan, error) {
	request.Kind = strings.TrimSpace(request.Kind)
	request.IPFamily = strings.ToLower(strings.TrimSpace(request.IPFamily))
	request.Mode = strings.ToLower(strings.TrimSpace(request.Mode))
	if request.IPFamily == "" {
		request.IPFamily = model.NetworkFamilyAuto
	}
	if request.IPFamily != model.NetworkFamilyAuto && request.IPFamily != model.NetworkFamilyIPv4 && request.IPFamily != model.NetworkFamilyIPv6 {
		return nil, errors.New("ip_family 必须是 auto、ipv4 或 ipv6")
	}
	if request.Mode == "" && request.Kind != model.GlobalProbeKindBestPath {
		request.Mode = model.PingBatchModeICMP
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[int64]model.Server{}
	for _, server := range servers {
		if p.AllowsInt64("server_ids", server.ID) {
			byID[server.ID] = server
		}
	}
	plan := &globalProbePlan{}
	selected := []model.Server{}
	if request.AllServers {
		request.ServerIDs = nil
		for _, server := range servers {
			if _, ok := byID[server.ID]; ok {
				selected = append(selected, server)
			}
		}
	} else {
		seen := map[int64]bool{}
		ids := []int64{}
		for _, id := range request.ServerIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			server, ok := byID[id]
			if !ok {
				return nil, fmt.Errorf("服务器 #%d 不存在或超出授权范围", id)
			}
			selected = append(selected, server)
			ids = append(ids, id)
		}
		request.ServerIDs = ids
	}
	if len(selected) > model.GlobalProbeMaxServers {
		return nil, fmt.Errorf("一次最多选择 %d 台服务器", model.GlobalProbeMaxServers)
	}
	switch request.Kind {
	case model.GlobalProbeKindPing, model.GlobalProbeKindTrace:
		if request.SourceServerID != 0 || request.MaxRelays != 0 || request.RelayPenaltyMS != nil || request.RelayPort != 0 {
			return nil, errors.New("Ping 与路由追踪不接受最优路径参数")
		}
		if request.Destination != nil {
			if strings.TrimSpace(request.Target) != "" {
				return nil, errors.New("target 与 destination 不能同时填写")
			}
			destination := *request.Destination
			destination.Kind = strings.TrimSpace(destination.Kind)
			switch destination.Kind {
			case model.GlobalProbeDestinationServer:
				if strings.TrimSpace(destination.Target) != "" {
					return nil, errors.New("目标为服务器时不填写 target")
				}
				dest, ok := byID[destination.ServerID]
				if !ok {
					return nil, errors.New("目标服务器不存在或超出授权范围")
				}
				v4 := strings.TrimSpace(globalServerAddress(dest, model.NetworkFamilyIPv4))
				v6 := strings.TrimSpace(globalServerAddress(dest, model.NetworkFamilyIPv6))
				switch request.IPFamily {
				case model.NetworkFamilyIPv4:
					if v4 == "" {
						return nil, errors.New("目标服务器没有 IPv4 公网地址")
					}
				case model.NetworkFamilyIPv6:
					if v6 == "" {
						return nil, errors.New("目标服务器没有 IPv6 公网地址")
					}
				default:
					if v4 == "" && v6 == "" {
						return nil, errors.New("目标服务器没有可用的公网地址")
					}
				}
				plan.destServer = &dest
				plan.destName = globalProbeServerName(dest)
				plan.destIPv4, plan.destIPv6 = v4, v6
				request.Target = ""
			case model.GlobalProbeDestinationTarget:
				if destination.ServerID != 0 {
					return nil, errors.New("目标为 IP 或域名时不填写 server_id")
				}
				target, err := plugin.ValidateNetworkTarget(destination.Target)
				if err != nil {
					return nil, errors.New("目标必须是公网 IP 或域名")
				}
				destination.Target = target
				plan.destTarget, plan.destName = target, target
				request.Target = ""
			default:
				return nil, errors.New("目标类型必须是 server 或 target")
			}
			request.Destination = &destination
		} else {
			target, err := plugin.ValidateNetworkTarget(request.Target)
			if err != nil {
				return nil, errors.New("目标必须是公网 IP 或域名")
			}
			request.Target = target
			plan.destTarget, plan.destName = target, target
		}
		if plan.destServer != nil {
			filtered := make([]model.Server, 0, len(selected))
			filteredIDs := make([]int64, 0, len(selected))
			for _, server := range selected {
				if server.ID == plan.destServer.ID {
					continue
				}
				filtered = append(filtered, server)
				filteredIDs = append(filteredIDs, server.ID)
			}
			selected = filtered
			if !request.AllServers {
				request.ServerIDs = filteredIDs
			}
		}
		if len(selected) == 0 {
			if plan.destServer != nil {
				return nil, errors.New("请至少选择一台除目标服务器以外的服务器")
			}
			return nil, errors.New("请至少选择一台服务器")
		}
		if request.Mode != model.PingBatchModeICMP && request.Mode != model.PingBatchModeTCP {
			return nil, errors.New("mode 必须是 icmp 或 tcp")
		}
		if request.Mode == model.PingBatchModeTCP {
			if request.Port < 1 || request.Port > 65535 {
				return nil, errors.New("TCP 模式需要 1-65535 的端口")
			}
		} else if request.Port != 0 {
			return nil, errors.New("ICMP 模式不需要端口")
		}
		if request.Kind == model.GlobalProbeKindPing {
			if request.Count == 0 {
				request.Count = 4
			}
			if request.Count < 1 || request.Count > model.PingBatchMaxCount {
				return nil, fmt.Errorf("count 必须在 1-%d 之间", model.PingBatchMaxCount)
			}
		} else if request.Count != 0 {
			return nil, errors.New("路由追踪不接受 count")
		}
		plan.servers = selected
	case model.GlobalProbeKindBestPath:
		if request.Target != "" {
			return nil, errors.New("最优路径的终点请填写在 destination")
		}
		if request.Mode != "" && request.Mode != model.GlobalProbeModeAuto {
			return nil, errors.New("最优路径自动选择 ICMP 或 TCP，mode 只能是 auto")
		}
		request.Mode = model.GlobalProbeModeAuto
		if request.Port < 0 || request.Port > 65535 || request.RelayPort < 0 || request.RelayPort > 65535 {
			return nil, errors.New("端口必须在 1-65535 之间")
		}
		inbounds, err := s.store.ListInbounds(ctx)
		if err != nil {
			return nil, err
		}
		plan.ports = globalTCPInboundPorts(inbounds)
		if request.RelayPort > 0 {
			for id := range byID {
				plan.ports[id] = request.RelayPort
			}
		}
		if request.Count == 0 {
			request.Count = globalProbeMeshCount
		}
		if request.Count < 1 || request.Count > 3 {
			return nil, errors.New("最优路径的 count 必须在 1-3 之间")
		}
		if request.MaxRelays == 0 {
			request.MaxRelays = model.GlobalProbeDefaultRelays
		}
		if request.MaxRelays < 1 || request.MaxRelays > model.GlobalProbeMaxRelays {
			return nil, fmt.Errorf("最多中转数必须在 1-%d 之间", model.GlobalProbeMaxRelays)
		}
		plan.penaltyMS = model.GlobalProbeDefaultRelayPenaltyMS
		if request.RelayPenaltyMS != nil {
			plan.penaltyMS = *request.RelayPenaltyMS
		}
		if plan.penaltyMS < 0 || plan.penaltyMS > model.GlobalProbeMaxRelayPenaltyMS {
			return nil, fmt.Errorf("中转惩罚必须在 0-%d ms 之间", model.GlobalProbeMaxRelayPenaltyMS)
		}
		penalty := plan.penaltyMS
		request.RelayPenaltyMS = &penalty
		source, ok := byID[request.SourceServerID]
		if !ok {
			return nil, errors.New("请选择授权范围内的出发服务器")
		}
		if status, message := globalProbeServerReady(source, model.AgentCapabilityNetworkPingBatch); status != "" {
			return nil, errors.New("出发服务器不可用：" + message)
		}
		plan.source = &source
		if request.Destination == nil {
			return nil, errors.New("请选择终点")
		}
		destination := *request.Destination
		destination.Kind = strings.TrimSpace(destination.Kind)
		switch destination.Kind {
		case model.GlobalProbeDestinationServer:
			if destination.Target != "" {
				return nil, errors.New("终点为服务器时不填写 target")
			}
			dest, ok := byID[destination.ServerID]
			if !ok {
				return nil, errors.New("终点服务器不存在或超出授权范围")
			}
			if dest.ID == source.ID {
				return nil, errors.New("终点不能是出发服务器")
			}
			plan.destServer = &dest
			plan.destName = globalProbeServerName(dest)
			switch request.IPFamily {
			case model.NetworkFamilyAuto:
				if source.PublicIPv4 != "" && dest.PublicIPv4 != "" {
					plan.family = model.NetworkFamilyIPv4
				} else if globalServerAddress(source, model.NetworkFamilyIPv6) != "" && globalServerAddress(dest, model.NetworkFamilyIPv6) != "" {
					plan.family = model.NetworkFamilyIPv6
				} else {
					return nil, errors.New("出发服务器与终点服务器没有共同的 IP 协议")
				}
			default:
				plan.family = request.IPFamily
			}
			plan.destTarget = globalServerAddress(dest, plan.family)
			if plan.destTarget == "" || globalServerAddress(source, plan.family) == "" {
				return nil, fmt.Errorf("出发或终点服务器没有 %s 公网地址", globalFamilyLabel(plan.family))
			}
			plan.destPort = request.Port
			if plan.destPort == 0 {
				plan.destPort = plan.ports[dest.ID]
			}
		case model.GlobalProbeDestinationTarget:
			if destination.ServerID != 0 {
				return nil, errors.New("终点为 IP 或域名时不填写 server_id")
			}
			target, err := plugin.ValidateNetworkTarget(destination.Target)
			if err != nil {
				return nil, errors.New("终点必须是公网 IP 或域名")
			}
			destination.Target = target
			plan.destTarget, plan.destName = target, target
			plan.destPort = request.Port
			literal := globalTargetFamily(target)
			switch {
			case request.IPFamily != model.NetworkFamilyAuto:
				if literal != "" && literal != request.IPFamily {
					return nil, errors.New("终点地址与 ip_family 不一致")
				}
				plan.family = request.IPFamily
			case literal != "":
				plan.family = literal
			case source.PublicIPv4 != "":
				plan.family = model.NetworkFamilyIPv4
			default:
				plan.family = model.NetworkFamilyIPv6
			}
			if globalServerAddress(source, plan.family) == "" {
				return nil, fmt.Errorf("出发服务器没有 %s 公网地址", globalFamilyLabel(plan.family))
			}
		default:
			return nil, errors.New("终点类型必须是 server 或 target")
		}
		request.Destination = &destination
		if !request.AllServers && len(request.ServerIDs) == 0 {
			return nil, errors.New("请选择候选中转服务器，或选择全部服务器")
		}
		for _, server := range selected {
			if server.ID == source.ID || (plan.destServer != nil && server.ID == plan.destServer.ID) {
				continue
			}
			reason := ""
			if status, message := globalProbeServerReady(server, model.AgentCapabilityNetworkPingBatch); status != "" {
				reason = message
			} else if globalServerAddress(server, plan.family) == "" {
				reason = "没有 " + globalFamilyLabel(plan.family) + " 公网地址"
			}
			if reason != "" {
				plan.excluded = append(plan.excluded, globalProbeExcluded{ServerID: server.ID, Name: globalProbeServerName(server), Reason: reason})
				continue
			}
			plan.servers = append(plan.servers, server)
		}
		if len(plan.servers) > model.GlobalProbeMaxBestPathCandidates {
			return nil, fmt.Errorf("可用候选中转最多 %d 台，请缩小范围", model.GlobalProbeMaxBestPathCandidates)
		}
		if plan.excluded == nil {
			plan.excluded = []globalProbeExcluded{}
		}
	default:
		return nil, errors.New("kind 必须是 ping、trace 或 best_path")
	}
	plan.request = request
	return plan, nil
}

func globalProbeRunServerIDs(plan *globalProbePlan) []int64 {
	seen := map[int64]bool{}
	ids := []int64{}
	add := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	if plan.source != nil {
		add(plan.source.ID)
	}
	if plan.destServer != nil {
		add(plan.destServer.ID)
	}
	for _, server := range plan.servers {
		add(server.ID)
	}
	slices.Sort(ids)
	return ids
}

// globalProbeVisible checks that every server touched by a run is inside the
// principal's live resource boundary (even if the principal created the run
// before its server_ids scope was narrowed).
func globalProbeVisible(p application.Principal, run model.GlobalProbeRun) bool {
	for _, id := range run.ServerIDs {
		if !p.AllowsInt64("server_ids", id) {
			return false
		}
	}
	return true
}

func (s *Server) startGlobalProbe(ctx context.Context, p application.Principal, request model.GlobalProbeRequest) (*model.GlobalProbeRun, error) {
	plan, err := s.buildGlobalProbePlan(ctx, p, request)
	if err != nil {
		return nil, err
	}
	run := model.GlobalProbeRun{Kind: plan.request.Kind, Request: plan.request, ServerIDs: globalProbeRunServerIDs(plan), PrincipalID: p.ID, RequestedBy: p.Name}
	if err := s.store.CreateGlobalProbeRun(ctx, &run); err != nil {
		return nil, err
	}
	s.launchGlobalProbe(run, plan)
	return &run, nil
}

// ---- capability operations ---------------------------------------------------

type globalProbeIDInput struct {
	ID int64 `json:"id"`
}

func (s *Server) visibleGlobalProbeRun(ctx context.Context, p application.Principal, id int64) (*model.GlobalProbeRun, error) {
	if id <= 0 {
		return nil, errors.New("拨测 ID 无效")
	}
	run, err := s.store.GetGlobalProbeRun(ctx, id)
	if err != nil || !globalProbeVisible(p, *run) {
		return nil, errors.New("拨测记录不存在")
	}
	visible := run.ServerResults[:0]
	for _, item := range run.ServerResults {
		if p.AllowsInt64("server_ids", item.ServerID) {
			visible = append(visible, item)
		}
	}
	run.ServerResults = visible
	return run, nil
}

func (s *Server) queryGlobalProbes(ctx context.Context, p application.Principal, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "global_probes.list":
		if err := strictAutomationInput(raw, &struct{}{}); err != nil {
			return nil, err
		}
		runs, err := s.store.ListGlobalProbeRuns(ctx, 100)
		if err != nil {
			return nil, err
		}
		visible := []model.GlobalProbeRun{}
		for _, run := range runs {
			if globalProbeVisible(p, run) {
				visible = append(visible, run)
			}
		}
		return map[string]any{"runs": visible}, nil
	case "global_probes.get":
		var input globalProbeIDInput
		if err := strictAutomationInput(raw, &input); err != nil {
			return nil, err
		}
		run, err := s.visibleGlobalProbeRun(ctx, p, input.ID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"run": run}, nil
	case "global_probes.path_preview":
		var input globalProbePathSelection
		if err := strictAutomationInput(raw, &input); err != nil {
			return nil, err
		}
		return s.previewGlobalProbePath(ctx, p, input)
	}
	return nil, errors.New("unsupported global probe query")
}

func (s *Server) registerGlobalProbeOperations() {
	s.automation.RegisterValidator("global_probes.run", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var request model.GlobalProbeRequest
		if err := strictAutomationInput(raw, &request); err != nil {
			return nil, err
		}
		plan, err := s.buildGlobalProbePlan(ctx, p, request)
		if err != nil {
			return nil, err
		}
		return map[string]any{"kind": plan.request.Kind, "server_ids": globalProbeRunServerIDs(plan)}, nil
	})
	s.automation.Register("global_probes.run", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var request model.GlobalProbeRequest
		if err := strictAutomationInput(raw, &request); err != nil {
			return nil, err
		}
		run, err := s.startGlobalProbe(ctx, p, request)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": run.ID, "status": run.Status}, nil
	})
	s.automation.RegisterValidator("global_probes.cancel", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var input globalProbeIDInput
		if err := strictAutomationInput(raw, &input); err != nil {
			return nil, err
		}
		run, err := s.visibleGlobalProbeRun(ctx, p, input.ID)
		if err != nil {
			return nil, err
		}
		if run.Status != model.GlobalProbeRunning {
			return nil, errors.New("拨测已结束")
		}
		return map[string]any{"id": run.ID}, nil
	})
	s.automation.Register("global_probes.cancel", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var input globalProbeIDInput
		if err := strictAutomationInput(raw, &input); err != nil {
			return nil, err
		}
		if _, err := s.visibleGlobalProbeRun(ctx, p, input.ID); err != nil {
			return nil, err
		}
		return map[string]any{"id": input.ID, "cancelled": s.cancelGlobalProbe(input.ID)}, nil
	})
	s.automation.RegisterValidator("global_probes.delete", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var input globalProbeIDInput
		if err := strictAutomationInput(raw, &input); err != nil {
			return nil, err
		}
		run, err := s.visibleGlobalProbeRun(ctx, p, input.ID)
		if err != nil {
			return nil, err
		}
		if run.Status == model.GlobalProbeRunning {
			return nil, errors.New("进行中的拨测不能删除，请先取消")
		}
		return map[string]any{"id": run.ID}, nil
	})
	s.automation.Register("global_probes.delete", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var input globalProbeIDInput
		if err := strictAutomationInput(raw, &input); err != nil {
			return nil, err
		}
		run, err := s.visibleGlobalProbeRun(ctx, p, input.ID)
		if err != nil {
			return nil, err
		}
		if run.Status == model.GlobalProbeRunning {
			return nil, errors.New("进行中的拨测不能删除，请先取消")
		}
		deleted, err := s.store.DeleteGlobalProbeRun(ctx, run.ID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": run.ID, "deleted": deleted}, nil
	})
	s.automation.RegisterValidator("global_probes.clear", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		if err := strictAutomationInput(raw, &struct{}{}); err != nil {
			return nil, err
		}
		ids, err := s.deletableGlobalProbeRunIDs(ctx, p)
		if err != nil {
			return nil, err
		}
		return map[string]any{"deletable": len(ids)}, nil
	})
	s.automation.Register("global_probes.clear", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		if err := strictAutomationInput(raw, &struct{}{}); err != nil {
			return nil, err
		}
		ids, err := s.deletableGlobalProbeRunIDs(ctx, p)
		if err != nil {
			return nil, err
		}
		deleted, err := s.store.DeleteGlobalProbeRuns(ctx, ids)
		if err != nil {
			return nil, err
		}
		return map[string]any{"deleted": deleted}, nil
	})
}

func (s *Server) deletableGlobalProbeRunIDs(ctx context.Context, p application.Principal) ([]int64, error) {
	runs, err := s.store.ListFinishedGlobalProbeRuns(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(runs))
	for _, run := range runs {
		if globalProbeVisible(p, run) {
			ids = append(ids, run.ID)
		}
	}
	return ids, nil
}

// ---- REST adapter --------------------------------------------------------------

func (s *Server) apiGlobalProbes(w http.ResponseWriter, r *http.Request) {
	p, _ := apiPrincipal(r)
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/global-probes"), "/")
	parts := []string{}
	if rest != "" {
		parts = strings.Split(rest, "/")
	}
	query := func(name string, input any) {
		if _, ok := s.capabilities.Authorize(p, name); !ok {
			v2Error(w, r, 403, "capability_denied", "没有读取权限")
			return
		}
		raw, _ := json.Marshal(input)
		value, err := s.queryGlobalProbes(r.Context(), p, name, raw)
		if err != nil {
			v2HandleError(w, r, err)
			return
		}
		v2Write(w, r, 200, value, nil)
	}
	switch {
	case len(parts) == 0 && r.Method == http.MethodGet:
		query("global_probes.list", struct{}{})
		return
	case len(parts) == 1 && r.Method == http.MethodGet:
		id, _ := strconv.ParseInt(parts[0], 10, 64)
		query("global_probes.get", globalProbeIDInput{ID: id})
		return
	case len(parts) == 0 && r.Method == http.MethodPost:
		s.apiGlobalProbeAction(w, r, p)
		return
	case len(parts) == 4 && parts[1] == "paths" && r.Method == http.MethodPost && (parts[3] == "preview" || parts[3] == "create"):
		id, _ := strconv.ParseInt(parts[0], 10, 64)
		rank, _ := strconv.Atoi(parts[2])
		var selection globalProbePathSelection
		if !decodeV2(w, r, &selection) {
			return
		}
		selection.RunID, selection.Rank = id, rank
		if parts[3] == "preview" {
			query("global_probes.path_preview", selection)
			return
		}
		s.apiGlobalProbePathCreate(w, r, p, selection)
		return
	}
	v2Error(w, r, 404, "not_found", "接口不存在")
}

func (s *Server) apiGlobalProbeAction(w http.ResponseWriter, r *http.Request, p application.Principal) {
	if !p.Interactive {
		v2Error(w, r, 403, "changeset_required", "请通过能力与 Changeset 发起拨测")
		return
	}
	var req struct {
		Action    string          `json:"action"`
		RequestID string          `json:"request_id"`
		Input     json.RawMessage `json:"input"`
	}
	if !decodeV2(w, r, &req) {
		return
	}
	if (req.Action != "run" && req.Action != "cancel" && req.Action != "delete" && req.Action != "clear") || len(req.RequestID) < 8 || len(req.RequestID) > 80 {
		v2Error(w, r, 400, "invalid_input", "操作或请求标识无效")
		return
	}
	name := "global_probes." + req.Action
	if _, ok := s.capabilities.Authorize(p, name); !ok {
		v2Error(w, r, 403, "capability_denied", "没有拨测权限")
		return
	}
	input := req.Input
	if strings.TrimSpace(string(input)) == "" {
		input = json.RawMessage(`{}`)
	}
	result, err := s.applyConfirmedChangeset(r.Context(), p, []automation.OperationRequest{{Capability: name, Input: input, ResourceRefs: json.RawMessage(`{}`)}}, "global-probe:"+req.RequestID, "全球拨测")
	if err != nil {
		v2HandleError(w, r, err)
		return
	}
	if result == nil || result.Status != model.ChangesetSucceeded || len(result.Operations) == 0 {
		v2Error(w, r, 409, "changeset_not_applied", "操作未应用，请查看审批记录")
		return
	}
	v2Write(w, r, 200, json.RawMessage(result.Operations[0].Result), nil)
}

// ---- proxy path from a best-path result ---------------------------------------

type globalProbeHopSettings struct {
	ServerID               int64  `json:"server_id,omitempty"`
	TargetKind             string `json:"target_kind,omitempty"`
	TargetInboundID        int64  `json:"target_inbound_id,omitempty"`
	ChainProtocol          string `json:"chain_protocol,omitempty"`
	ChainMethod            string `json:"chain_method,omitempty"`
	RealityHandshakeServer string `json:"reality_handshake_server,omitempty"`
	RealityHandshakePort   int    `json:"reality_handshake_port,omitempty"`
	OProtoUDP              string `json:"oproto_udp,omitempty"`
	OProtoQuicMode         string `json:"oproto_quic_mode,omitempty"`
	OProtoMaxLinks         int    `json:"oproto_max_links,omitempty"`
	OProtoPaddingMode      string `json:"oproto_padding_mode,omitempty"`
	TransportMode          string `json:"transport_mode,omitempty"`
	TunnelType             string `json:"tunnel_type,omitempty"`
	SSHPort                int    `json:"ssh_port,omitempty"`
	PersistentKeepalive    *int   `json:"persistent_keepalive,omitempty"`
	MTU                    *int   `json:"mtu,omitempty"`
	AddressFamily          string `json:"address_family,omitempty"`
}

type globalProbePathSelection struct {
	RunID          int64                    `json:"run_id"`
	Rank           int                      `json:"rank"`
	RequestID      string                   `json:"request_id,omitempty"`
	EntryInboundID int64                    `json:"entry_inbound_id,omitempty"`
	Defaults       globalProbeHopSettings   `json:"defaults"`
	Hops           []globalProbeHopSettings `json:"hops,omitempty"`
	Name           string                   `json:"name,omitempty"`
	ExitRegionMode string                   `json:"exit_region_mode,omitempty"`
	ExitRegionCode string                   `json:"exit_region_code,omitempty"`
}

type globalProbeInboundOption struct {
	ID       int64          `json:"id"`
	Name     string         `json:"name"`
	Protocol model.Protocol `json:"protocol"`
	Port     int            `json:"port"`
	Enabled  bool           `json:"enabled"`
}

type globalProbePathHop struct {
	ServerID   int64                      `json:"server_id"`
	Name       string                     `json:"name"`
	Exit       bool                       `json:"exit"`
	Settings   globalProbeHopSettings     `json:"settings"`
	Inbounds   []globalProbeInboundOption `json:"inbounds"`
	AvgRTTMS   float64                    `json:"avg_rtt_ms"`
	LossPerc   float64                    `json:"loss_percent"`
	ServerGone bool                       `json:"server_gone,omitempty"`
}

const globalProbeMaxPathSteps = 5

func mergeGlobalHopSettings(defaults, override globalProbeHopSettings, serverID int64) globalProbeHopSettings {
	out := defaults
	out.ServerID, out.TargetInboundID = serverID, 0
	if override.TargetKind != "" {
		out.TargetKind = override.TargetKind
	}
	if override.TargetInboundID != 0 {
		out.TargetInboundID = override.TargetInboundID
	}
	for _, pair := range []struct{ dst, src *string }{{&out.ChainProtocol, &override.ChainProtocol}, {&out.ChainMethod, &override.ChainMethod}, {&out.RealityHandshakeServer, &override.RealityHandshakeServer}, {&out.OProtoUDP, &override.OProtoUDP}, {&out.OProtoQuicMode, &override.OProtoQuicMode}, {&out.OProtoPaddingMode, &override.OProtoPaddingMode}, {&out.TransportMode, &override.TransportMode}, {&out.TunnelType, &override.TunnelType}, {&out.AddressFamily, &override.AddressFamily}} {
		if *pair.src != "" {
			*pair.dst = *pair.src
		}
	}
	if override.OProtoMaxLinks != 0 {
		out.OProtoMaxLinks = override.OProtoMaxLinks
	}
	if override.RealityHandshakePort != 0 {
		out.RealityHandshakePort = override.RealityHandshakePort
	}
	if override.SSHPort != 0 {
		out.SSHPort = override.SSHPort
	}
	if override.PersistentKeepalive != nil {
		out.PersistentKeepalive = override.PersistentKeepalive
	}
	if override.MTU != nil {
		out.MTU = override.MTU
	}
	if out.TargetKind == "" {
		out.TargetKind = "generated"
	}
	if out.TransportMode == "" {
		out.TransportMode = string(model.ProxyPathTransportSingBox)
	}
	return out
}

// globalProbePathDraft converts one ranked route plus the operator's choices
// into a topology.write input. It never persists anything.
func (s *Server) globalProbePathDraft(ctx context.Context, p application.Principal, selection globalProbePathSelection) (map[string]any, *globalBestPathResult, globalPathRoute, []globalProbePathHop, map[string]any, error) {
	var route globalPathRoute
	run, err := s.visibleGlobalProbeRun(ctx, p, selection.RunID)
	if err != nil {
		return nil, nil, route, nil, nil, err
	}
	if run.Kind != model.GlobalProbeKindBestPath || len(run.Result) == 0 {
		return nil, nil, route, nil, nil, errors.New("只有最优路径结果可以创建代理路径")
	}
	var result globalBestPathResult
	if err := json.Unmarshal(run.Result, &result); err != nil {
		return nil, nil, route, nil, nil, errors.New("拨测结果无效")
	}
	found := false
	for _, item := range result.Routes {
		if item.Rank == selection.Rank {
			route, found = item, true
		}
	}
	if !found {
		return nil, &result, route, nil, nil, errors.New("路径不存在")
	}
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, &result, route, nil, nil, err
	}
	servers := serverByIDFromSlice(data.Servers)
	inboundsByServer := map[int64][]globalProbeInboundOption{}
	for _, inbound := range data.Inbounds {
		inboundsByServer[inbound.ServerID] = append(inboundsByServer[inbound.ServerID], globalProbeInboundOption{ID: inbound.ID, Name: inbound.Name, Protocol: inbound.Protocol, Port: inbound.Port, Enabled: inbound.Enabled})
	}
	stepNodes := []int{}
	for index := 1; index < len(route.Nodes)-1; index++ {
		stepNodes = append(stepNodes, index)
	}
	if result.Destination.Kind == "server" {
		stepNodes = append(stepNodes, len(route.Nodes)-1)
	}
	overrides := map[int64]globalProbeHopSettings{}
	for _, hop := range selection.Hops {
		overrides[hop.ServerID] = hop
	}
	hops := []globalProbePathHop{}
	steps := []map[string]any{}
	var problem error
	for position, nodeIndex := range stepNodes {
		node := route.Nodes[nodeIndex]
		leg := route.Legs[nodeIndex-1]
		settings := mergeGlobalHopSettings(selection.Defaults, overrides[node.ServerID], node.ServerID)
		hop := globalProbePathHop{ServerID: node.ServerID, Name: node.Name, Exit: position == len(stepNodes)-1, Settings: settings, Inbounds: inboundsByServer[node.ServerID], AvgRTTMS: leg.AvgRTTMS, LossPerc: leg.LossPercent}
		if hop.Inbounds == nil {
			hop.Inbounds = []globalProbeInboundOption{}
		}
		if _, ok := servers[node.ServerID]; !ok {
			hop.ServerGone = true
			problem = fmt.Errorf("服务器 %s 已删除", node.Name)
		} else if !p.AllowsInt64("server_ids", node.ServerID) {
			problem = fmt.Errorf("服务器 %s 超出授权范围", node.Name)
		}
		hops = append(hops, hop)
		step := map[string]any{"node_type": string(model.ProxyPathStepServerInbound), "transport_mode": settings.TransportMode, "server_id": node.ServerID}
		switch settings.TargetKind {
		case "existing":
			if settings.TargetInboundID <= 0 {
				problem = fmt.Errorf("请为 %s 选择已有入站", node.Name)
			}
			step["inbound_id"] = settings.TargetInboundID
		case "generated":
			protocol := settings.ChainProtocol
			if protocol == "" {
				protocol = string(core.DefaultProxyPathChainProtocol)
			}
			step["chain_protocol"] = protocol
			if settings.ChainMethod != "" {
				step["chain_method"] = settings.ChainMethod
			}
			if settings.RealityHandshakeServer != "" {
				step["reality_handshake_server"] = settings.RealityHandshakeServer
			}
			if settings.RealityHandshakePort != 0 {
				step["reality_handshake_port"] = settings.RealityHandshakePort
			}
			if settings.OProtoUDP != "" {
				step["oproto_udp"] = settings.OProtoUDP
			}
			if settings.OProtoQuicMode != "" {
				step["oproto_quic_mode"] = settings.OProtoQuicMode
			}
			if settings.OProtoMaxLinks != 0 {
				step["oproto_max_links"] = settings.OProtoMaxLinks
			}
			if settings.OProtoPaddingMode != "" {
				step["oproto_padding_mode"] = settings.OProtoPaddingMode
			}
		default:
			problem = errors.New("目标类型必须是 generated 或 existing")
		}
		if settings.TransportMode == string(model.ProxyPathTransportTunnel) {
			if settings.TunnelType != "" {
				step["tunnel_type"] = settings.TunnelType
			}
			if settings.SSHPort != 0 {
				step["ssh_port"] = settings.SSHPort
			}
			if settings.PersistentKeepalive != nil {
				step["persistent_keepalive"] = *settings.PersistentKeepalive
			}
			if settings.MTU != nil {
				step["mtu"] = *settings.MTU
			}
		}
		if settings.AddressFamily != "" {
			step["address_family"] = settings.AddressFamily
		}
		steps = append(steps, step)
	}
	if len(steps) > globalProbeMaxPathSteps {
		problem = fmt.Errorf("代理路径最多 %d 跳，这条路径需要 %d 跳", globalProbeMaxPathSteps, len(steps))
	}
	if _, ok := servers[result.Source.ServerID]; !ok {
		problem = errors.New("出发服务器已删除")
	}
	kind := model.ProxyPathKindChain
	if len(steps) == 0 {
		kind = model.ProxyPathKindDirect
	}
	nameMode := model.ProxyPathNameAuto
	if strings.TrimSpace(selection.Name) != "" {
		nameMode = model.ProxyPathNameCustom
	}
	exitMode := selection.ExitRegionMode
	if exitMode == "" {
		exitMode = "auto"
	}
	path := map[string]any{"kind": string(kind), "name_mode": string(nameMode), "inbound_id": selection.EntryInboundID, "exit_region_mode": exitMode, "enabled": true}
	if nameMode == model.ProxyPathNameCustom {
		path["name"] = strings.TrimSpace(selection.Name)
	}
	if exitMode == "manual" {
		path["exit_region_code"] = selection.ExitRegionCode
	}
	if selection.EntryInboundID <= 0 {
		problem = errors.New("请选择入口")
	} else {
		entry, err := s.store.GetInbound(ctx, selection.EntryInboundID)
		if err != nil || entry.ServerID != result.Source.ServerID {
			problem = errors.New("入口必须是出发服务器上的入站")
		}
	}
	input := map[string]any{"path": path, "steps": steps}
	options := map[string]any{"entry_inbounds": inboundsByServer[result.Source.ServerID]}
	if options["entry_inbounds"] == nil {
		options["entry_inbounds"] = []globalProbeInboundOption{}
	}
	return input, &result, route, hops, options, problem
}

func (s *Server) previewGlobalProbePath(ctx context.Context, p application.Principal, selection globalProbePathSelection) (any, error) {
	input, result, route, hops, options, problem := s.globalProbePathDraft(ctx, p, selection)
	if input == nil {
		return nil, problem
	}
	preview := map[string]any{"route": route, "hops": hops, "options": options, "topology_write_input": input, "measured_at": result.MeasuredAt, "stale": time.Since(result.MeasuredAt) > time.Hour, "exit_note": ""}
	if result.Destination.Kind == "target" {
		exit := route.Nodes[len(route.Nodes)-2]
		preview["exit_note"] = "此路径的出口为 " + exit.Name + "，由它访问 " + result.Destination.Address
	}
	validation := map[string]any{"ok": false}
	if problem == nil {
		raw, _ := json.Marshal(input)
		impact, err := s.validateTopologyWriteForPrincipal(ctx, p, raw)
		if err != nil {
			problem = err
		} else {
			validation["ok"] = true
			validation["impact"] = impact
		}
	}
	if problem != nil {
		validation["error"] = problem.Error()
	}
	preview["validation"] = validation
	return preview, nil
}

// validateTopologyWriteForPrincipal is the topology.write validator: the same
// authorization and dry-run checks the Changeset will run.
func (s *Server) validateTopologyWriteForPrincipal(ctx context.Context, p application.Principal, raw json.RawMessage) (map[string]any, error) {
	request, err := decodeTopologyWriteOperation(raw)
	if err != nil {
		return nil, err
	}
	inbound, err := s.store.GetInbound(ctx, request.Path.InboundID)
	if err != nil || !p.AllowsInt64("server_ids", inbound.ServerID) {
		return nil, errors.New("authorized path inbound is required")
	}
	for _, step := range request.Steps {
		if step.ServerID != nil && !p.AllowsInt64("server_ids", *step.ServerID) {
			return nil, errors.New("proxy path step references an unauthorized server")
		}
	}
	return s.validateTopologyWriteCandidate(ctx, request)
}

func (s *Server) apiGlobalProbePathCreate(w http.ResponseWriter, r *http.Request, p application.Principal, selection globalProbePathSelection) {
	if !p.Interactive {
		v2Error(w, r, 403, "changeset_required", "请使用 global_probes.path_preview 返回的 topology.write 输入提交 Changeset")
		return
	}
	if len(selection.RequestID) < 8 || len(selection.RequestID) > 80 {
		v2Error(w, r, 400, "invalid_input", "请求标识无效")
		return
	}
	if _, ok := s.capabilities.Authorize(p, "topology.write"); !ok {
		v2Error(w, r, 403, "capability_denied", "没有代理路径写权限")
		return
	}
	input, _, _, _, _, problem := s.globalProbePathDraft(r.Context(), p, selection)
	if problem != nil {
		v2Error(w, r, 400, "invalid_input", problem.Error())
		return
	}
	raw, _ := json.Marshal(input)
	result, err := s.applyConfirmedChangeset(r.Context(), p, []automation.OperationRequest{{Capability: "topology.write", Input: raw, ResourceRefs: json.RawMessage(`{}`)}}, "global-probe-path:"+selection.RequestID, "从全球拨测创建代理路径")
	if err != nil {
		v2HandleError(w, r, err)
		return
	}
	if result == nil || result.Status != model.ChangesetSucceeded || len(result.Operations) == 0 {
		v2Error(w, r, 409, "changeset_not_applied", "代理路径未创建，请查看审批记录")
		return
	}
	v2Write(w, r, 200, json.RawMessage(result.Operations[0].Result), nil)
}

// globalTCPProtocols are proxy inbounds that accept plain TCP connections on
// their listen port, so a TCP connect measures the path a proxy chain uses.
var globalTCPProtocols = map[model.Protocol]bool{model.ProtocolVLESS: true, model.ProtocolAnyTLS: true, model.ProtocolSS: true, model.ProtocolSocks: true, model.ProtocolSnell: true}

// globalTCPInboundPorts picks, per server, the lowest-ID enabled public TCP
// proxy inbound port. Loopback-only inbounds (trusted forward receivers)
// are not reachable from other servers and are skipped.
func globalTCPInboundPorts(inbounds []model.Inbound) map[int64]int {
	ports := map[int64]int{}
	chosen := map[int64]int64{}
	for _, inbound := range inbounds {
		if !inbound.Enabled || inbound.Port <= 0 || !globalTCPProtocols[inbound.Protocol] {
			continue
		}
		if ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(inbound.ListenIP), "[]")); err == nil && ip.IsLoopback() {
			continue
		}
		if current, ok := chosen[inbound.ServerID]; ok && current < inbound.ID {
			continue
		}
		chosen[inbound.ServerID] = inbound.ID
		ports[inbound.ServerID] = inbound.Port
	}
	return ports
}
