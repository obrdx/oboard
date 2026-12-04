package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

// EvaluateCFMeshStepEligibility is the single authoritative backend preflight
// check shared by Web UI, REST, MCP, and step save validation. It enforces all
// 7 product rules and returns concrete Chinese hints + offending server IDs so
// operators can jump directly to Server Settings without hiding activation.
func (s *Server) EvaluateCFMeshStepEligibility(ctx context.Context, principal *application.Principal, stepID, requestedNetworkID int64) (model.CFMeshStepPreflight, error) {
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return model.CFMeshStepPreflight{}, err
	}
	var targetStep *model.ProxyPathStep
	for i := range data.ProxyPathSteps {
		if data.ProxyPathSteps[i].ID == stepID {
			targetStep = &data.ProxyPathSteps[i]
			break
		}
	}
	if targetStep == nil {
		return model.CFMeshStepPreflight{}, errors.New("代理路径步骤不存在")
	}
	var parentPath *model.ProxyPath
	for i := range data.ProxyPaths {
		if data.ProxyPaths[i].ID == targetStep.PathID {
			parentPath = &data.ProxyPaths[i]
			break
		}
	}
	if parentPath == nil {
		return model.CFMeshStepPreflight{}, errors.New("代理路径不存在")
	}

	inbounds := map[int64]model.Inbound{}
	for _, in := range data.Inbounds {
		inbounds[in.ID] = in
	}
	servers := map[int64]model.Server{}
	for _, sv := range data.Servers {
		servers[sv.ID] = sv
	}
	networks := map[int64]model.InterconnectNetwork{}
	for _, n := range data.InterconnectNetworks {
		networks[n.ID] = n
	}
	members := map[int64]model.ServerMeshMember{}
	for _, m := range data.ServerMeshMembers {
		members[m.ServerID] = m
	}

	ic, currentlyEnabled := core.ParseStepInterconnect(targetStep.ConfigJSON)
	currentlyEnabled = currentlyEnabled && ic.Type == model.InterconnectProviderCloudflareMesh

	out := model.CFMeshStepPreflight{
		Enabled: currentlyEnabled,
	}

	// Rule 1 & 6: Both endpoints must be OBoard-managed servers on an ordinary
	// sing-box chain segment (no port_forward, no SSH/WireGuard tunnel, no imported/WARP/VPNGate).
	mode := targetStep.TransportMode
	if mode == "" {
		mode = model.ProxyPathTransportSingBox
	}
	if targetStep.NodeType != model.ProxyPathStepServerInbound || mode != model.ProxyPathTransportSingBox {
		out.ReasonCode = "unsupported_transport"
		out.Reason = "当前连接方式暂不支持 CF Mesh"
		return out, nil
	}

	// Resolve source server A and target server B for this segment.
	pathSteps := []model.ProxyPathStep{}
	for _, st := range data.ProxyPathSteps {
		if st.PathID == parentPath.ID {
			pathSteps = append(pathSteps, st)
		}
	}
	core.SortProxyPathSteps(pathSteps)

	var sourceServerID int64
	if parentPath.InboundID > 0 {
		if root, ok := inbounds[parentPath.InboundID]; ok {
			sourceServerID = root.ServerID
		}
	}
	for _, st := range pathSteps {
		if st.ID == targetStep.ID {
			break
		}
		if st.ServerID != nil && *st.ServerID > 0 {
			sourceServerID = *st.ServerID
		} else if st.InboundID != nil && *st.InboundID > 0 {
			if in, ok := inbounds[*st.InboundID]; ok {
				sourceServerID = in.ServerID
			}
		}
	}

	var targetServerID int64
	if targetStep.ServerID != nil && *targetStep.ServerID > 0 {
		targetServerID = *targetStep.ServerID
	} else if targetStep.InboundID != nil && *targetStep.InboundID > 0 {
		if in, ok := inbounds[*targetStep.InboundID]; ok {
			targetServerID = in.ServerID
		}
	}

	out.SourceServerID = sourceServerID
	out.TargetServerID = targetServerID
	srcServer, srcOK := servers[sourceServerID]
	dstServer, dstOK := servers[targetServerID]
	if !srcOK || !dstOK || sourceServerID == targetServerID {
		out.ReasonCode = "unsupported_endpoints"
		out.Reason = "当前连接方式暂不支持 CF Mesh"
		return out, nil
	}

	// Attach last recorded link probe for UI hover tooltips regardless of eligibility.
	if probe, _ := s.store.LatestMeshLinkProbe(ctx, sourceServerID, targetServerID, stepID); probe != nil {
		out.LastProbe = probe
	}

	// Rule 7: Caller must have permission on both endpoint servers and path.
	if principal != nil {
		if !principal.AllowsInt64("server_ids", sourceServerID) || !principal.AllowsInt64("server_ids", targetServerID) || !principal.AllowsInt64("proxy_path_ids", parentPath.ID) {
			out.ReasonCode = "forbidden"
			out.Reason = "当前账号缺少两端服务器或链路修改权限"
			return out, nil
		}
	}

	// Rule 4: Both Agents must advertise cf_mesh_v1.
	var oldAgents []int64
	if !serverSupportsCapability(srcServer, model.AgentCapabilityCFMesh) {
		oldAgents = append(oldAgents, sourceServerID)
	}
	if !serverSupportsCapability(dstServer, model.AgentCapabilityCFMesh) {
		oldAgents = append(oldAgents, targetServerID)
	}
	if len(oldAgents) > 0 {
		out.ReasonCode = "agent_outdated"
		out.Reason = "请先更新对应服务器的 Agent"
		out.ActionServerIDs = oldAgents
		return out, nil
	}

	// Rule 2: Both endpoints must be activated in CF Mesh.
	srcMember, srcHas := members[sourceServerID]
	dstMember, dstHas := members[targetServerID]
	srcActive := srcHas && srcMember.ActivationState == model.MeshActivationActive
	dstActive := dstHas && dstMember.ActivationState == model.MeshActivationActive
	if srcHas {
		out.SourceMeshIP = srcMember.MeshIP
		out.SourceOnline = srcMember.Online
	}
	if dstHas {
		out.TargetMeshIP = dstMember.MeshIP
		out.TargetOnline = dstMember.Online
	}

	switch {
	case !srcActive && !dstActive:
		out.ReasonCode = "both_inactive"
		out.Reason = "请先激活两端服务器的 CF Mesh"
		out.ActionServerIDs = []int64{sourceServerID, targetServerID}
		return out, nil
	case !srcActive:
		out.ReasonCode = "source_inactive"
		out.Reason = "请先激活前一台服务器的 CF Mesh"
		out.ActionServerIDs = []int64{sourceServerID}
		return out, nil
	case !dstActive:
		out.ReasonCode = "target_inactive"
		out.Reason = "请先激活后一台服务器的 CF Mesh"
		out.ActionServerIDs = []int64{targetServerID}
		return out, nil
	}

	// Rule 3: Both must belong to the same OBoard interconnect network & CF Mesh organization.
	if srcMember.NetworkID != dstMember.NetworkID || srcMember.NetworkID == 0 {
		out.ReasonCode = "network_mismatch"
		out.Reason = "两端服务器不属于同一个 CF Mesh 网络"
		out.ActionServerIDs = []int64{sourceServerID, targetServerID}
		return out, nil
	}
	if requestedNetworkID > 0 && requestedNetworkID != srcMember.NetworkID {
		out.ReasonCode = "network_mismatch"
		out.Reason = "两端服务器不属于同一个 CF Mesh 网络"
		out.ActionServerIDs = []int64{sourceServerID, targetServerID}
		return out, nil
	}
	netObj, netOK := networks[srcMember.NetworkID]
	if !netOK {
		out.ReasonCode = "network_missing"
		out.Reason = "两端服务器不属于同一个 CF Mesh 网络"
		return out, nil
	}
	if srcMember.Organization != "" && dstMember.Organization != "" && !strings.EqualFold(srcMember.Organization, dstMember.Organization) {
		out.ReasonCode = "organization_mismatch"
		out.Reason = "两端服务器所属 Zero Trust 组织不一致，请重新核验节点身份"
		out.ActionServerIDs = []int64{sourceServerID, targetServerID}
		return out, nil
	}
	out.NetworkID = netObj.ID
	out.NetworkName = netObj.Name

	// Rule 5: Valid Mesh IP and fresh online status on both ends.
	var offlineIDs []int64
	if !srcMember.Online || srcMember.ReportStale || strings.TrimSpace(srcMember.MeshIP) == "" {
		offlineIDs = append(offlineIDs, sourceServerID)
	}
	if !dstMember.Online || dstMember.ReportStale || strings.TrimSpace(dstMember.MeshIP) == "" {
		offlineIDs = append(offlineIDs, targetServerID)
	}
	if len(offlineIDs) > 0 {
		out.ReasonCode = "mesh_offline_or_stale"
		out.Reason = "CF Mesh 当前未连接，请检查服务器"
		out.ActionServerIDs = offlineIDs
		return out, nil
	}

	// Rule 6b: If reusing an existing inbound, verify it accepts the target Mesh IP
	// without silently widening its public listen scope.
	if targetStep.InboundID != nil && *targetStep.InboundID != 0 {
		if existingIn, ok := inbounds[*targetStep.InboundID]; ok {
			if existingIn.Protocol == model.ProtocolSnell || !core.InboundAcceptsMeshIP(existingIn, dstServer, dstMember.MeshIP) {
				out.ReasonCode = "inbound_listen_incompatible"
				out.Reason = fmt.Sprintf("目标复用入口「%s」未监听 Mesh 地址 %s，不支持直接经 CF Mesh 连接（不会自动扩大公网监听范围）", existingIn.Name, dstMember.MeshIP)
				out.ActionServerIDs = []int64{targetServerID}
				return out, nil
			}
		}
	}

	out.Eligible = true
	return out, nil
}

// ProbeCFMeshLink verifies real chain protocol connectivity from sourceServerID
// to targetServerID over CF Mesh using Controller-rendered credentials.
func (s *Server) ProbeCFMeshLink(ctx context.Context, principal *application.Principal, sourceServerID, targetServerID, stepID int64, actor string) (model.MeshOperation, error) {
	if sourceServerID <= 0 || targetServerID <= 0 || sourceServerID == targetServerID {
		return model.MeshOperation{}, errors.New("请指定不同的源服务器和目标服务器")
	}
	if principal != nil {
		if !principal.AllowsInt64("server_ids", sourceServerID) || !principal.AllowsInt64("server_ids", targetServerID) {
			return model.MeshOperation{}, errors.New("当前账号缺少两端服务器的探测权限")
		}
	}

	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return model.MeshOperation{}, err
	}
	servers := map[int64]model.Server{}
	for _, sv := range data.Servers {
		servers[sv.ID] = sv
	}
	srcServer, ok1 := servers[sourceServerID]
	dstServer, ok2 := servers[targetServerID]
	if !ok1 || !ok2 {
		return model.MeshOperation{}, errors.New("源服务器或目标服务器不存在")
	}
	if srcServer.Status != model.ServerOnline {
		return model.MeshOperation{}, errors.New("源服务器当前离线，无法执行链路探测")
	}
	if !serverSupportsCapability(srcServer, model.AgentCapabilityCFMesh) {
		return model.MeshOperation{}, errors.New("请先更新对应服务器的 Agent")
	}

	members := map[int64]model.ServerMeshMember{}
	for _, m := range data.ServerMeshMembers {
		members[m.ServerID] = m
	}
	srcMember, ok1 := members[sourceServerID]
	dstMember, ok2 := members[targetServerID]
	if !ok1 || srcMember.ActivationState != model.MeshActivationActive || !ok2 || dstMember.ActivationState != model.MeshActivationActive {
		return model.MeshOperation{}, errors.New("请先激活两端服务器的 CF Mesh")
	}
	if srcMember.NetworkID != dstMember.NetworkID || srcMember.NetworkID == 0 {
		return model.MeshOperation{}, errors.New("两端服务器不属于同一个 CF Mesh 网络")
	}
	if !srcMember.Online || !dstMember.Online || dstMember.MeshIP == "" {
		return model.MeshOperation{}, errors.New("CF Mesh 当前未连接，请检查服务器")
	}

	meshCIDR := model.DefaultCFMeshCIDR
	for _, n := range data.InterconnectNetworks {
		if n.ID == srcMember.NetworkID && n.MeshCIDR != "" {
			meshCIDR = n.MeshCIDR
			break
		}
	}

	// Resolve a matching CF Mesh step (explicit stepID or first matching segment)
	// so we probe the real chain protocol listener & credentials on targetServer.
	var matchedStep *model.ProxyPathStep
	var matchedPath *model.ProxyPath
	pathsByID := map[int64]model.ProxyPath{}
	for _, p := range data.ProxyPaths {
		pathsByID[p.ID] = p
	}
	if stepID > 0 {
		for i := range data.ProxyPathSteps {
			if data.ProxyPathSteps[i].ID == stepID {
				matchedStep = &data.ProxyPathSteps[i]
				if p, ok := pathsByID[matchedStep.PathID]; ok {
					cp := p
					matchedPath = &cp
				}
				break
			}
		}
	} else {
		refs := collectServerMeshReferences(data, targetServerID)
		for _, ref := range refs {
			if ref.SourceServerID == sourceServerID && ref.TargetServerID == targetServerID && ref.PathEnabled {
				for i := range data.ProxyPathSteps {
					if data.ProxyPathSteps[i].ID == ref.StepID {
						matchedStep = &data.ProxyPathSteps[i]
						if p, ok := pathsByID[matchedStep.PathID]; ok {
							cp := p
							matchedPath = &cp
						}
						break
					}
				}
				break
			}
		}
	}

	var targetPort int
	var protocol string
	var outbound map[string]any
	if matchedStep != nil && matchedPath != nil {
		ledger := core.NewProxyPathPortLedger(data.ProxyPathPortAllocations)
		targetInbound, resolveErr := core.ResolveMeshStepInbound(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, ledger, data.ServerMeshMembers, *matchedStep)
		if resolveErr == nil && targetInbound.Port > 0 {
			targetPort = targetInbound.Port
			protocol = string(targetInbound.Protocol)
			if serverSupportsCapability(srcServer, model.KernelCapabilityMeshOutboundProbe) {
				if rendered, buildErr := core.BuildMeshProbeOutbound(*matchedPath, *matchedStep, srcServer, dstServer, srcMember, dstMember, targetInbound); buildErr == nil {
					outbound = rendered
				}
			}
		}
	}
	if targetPort == 0 {
		return model.MeshOperation{}, errors.New("两台服务器之间尚未配置或部署经 CF Mesh 监听的链式服务端口，请先在拓扑中配置目标链式服务后再验证真实协议连接")
	}

	op := model.MeshOperation{
		ID:             newMeshOperationID(),
		Kind:           model.MeshOperationKindProbeLink,
		NetworkID:      srcMember.NetworkID,
		ServerID:       sourceServerID,
		TargetServerID: targetServerID,
		Stage:          "probe_link",
		Status:         model.MeshOperationStatusRunning,
		AttemptCount:   1,
		CreatedBy:      actor,
	}
	appendOpStep(&op, "probe_link", "running", fmt.Sprintf("正在从 %s 验证到 %s（%s:%d）的真实链式协议连接", srcServer.Name, dstServer.Name, dstMember.MeshIP, targetPort), "")
	saved, err := s.store.UpsertMeshOperation(ctx, op)
	if err != nil {
		return model.MeshOperation{}, err
	}
	task, err := s.queueAgentTask(ctx, sourceServerID, model.AgentTaskTypeProbeMeshLink, model.ProbeMeshLinkTaskPayload{
		OperationID:    saved.ID,
		NetworkID:      srcMember.NetworkID,
		SourceServerID: sourceServerID,
		TargetServerID: targetServerID,
		StepID:         stepID,
		MeshCIDR:       meshCIDR,
		TargetMeshIP:   dstMember.MeshIP,
		TargetPort:     targetPort,
		Protocol:       protocol,
		Outbound:       outbound,
	}, 0)
	if err != nil {
		nowTime := time.Now().UTC()
		saved.Status = model.MeshOperationStatusFailed
		saved.Stage = model.MeshStageFailed
		saved.LastError = err.Error()
		saved.CompletedAt = &nowTime
		_, _ = s.store.UpsertMeshOperation(ctx, saved)
		return saved, err
	}
	saved.AgentTaskID = task.ID
	saved, _ = s.store.UpsertMeshOperation(ctx, saved)
	s.publishRealtime("servers", "topology")
	return saved, nil
}

// TestCFMeshPeerLatency measures live RTT latency (min/avg/max/jitter/loss)
// between two active CF Mesh servers in the same interconnect network. When
// bidirectional is true, both A->B and B->A are probed concurrently.
func (s *Server) TestCFMeshPeerLatency(
	ctx context.Context,
	principal *application.Principal,
	sourceServerID, targetServerID int64,
	sampleCount int,
	bidirectional bool,
) (model.CFMeshPeerLatencyResult, error) {
	if sourceServerID <= 0 || targetServerID <= 0 || sourceServerID == targetServerID {
		return model.CFMeshPeerLatencyResult{}, errors.New("请选择两台不同的服务器")
	}
	if principal != nil {
		if !principal.AllowsInt64("server_ids", sourceServerID) || !principal.AllowsInt64("server_ids", targetServerID) {
			return model.CFMeshPeerLatencyResult{}, errors.New("当前账号缺少两端服务器的探测权限")
		}
	}
	if sampleCount < 1 || sampleCount > 10 {
		sampleCount = 4
	}

	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return model.CFMeshPeerLatencyResult{}, err
	}
	servers := map[int64]model.Server{}
	for _, sv := range data.Servers {
		servers[sv.ID] = sv
	}
	srcServer, ok1 := servers[sourceServerID]
	dstServer, ok2 := servers[targetServerID]
	if !ok1 || !ok2 {
		return model.CFMeshPeerLatencyResult{}, errors.New("源服务器或目标服务器不存在")
	}
	if srcServer.Status != model.ServerOnline {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("源服务器 %s 当前离线，无法执行延迟测试", srcServer.Name)
	}
	if bidirectional && dstServer.Status != model.ServerOnline {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("目标服务器 %s 当前离线，无法执行双向延迟测试", dstServer.Name)
	}
	if !serverSupportsCapability(srcServer, model.AgentCapabilityCFMesh) {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("请先更新服务器 %s 的 Agent", srcServer.Name)
	}
	if !serverSupportsCapability(srcServer, model.AgentCapabilityCFMeshLatency) {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("服务器 %s 的 Agent 版本过旧，暂不支持 CF Mesh 节点延迟测试，请先升级 Agent", srcServer.Name)
	}
	if bidirectional && !serverSupportsCapability(dstServer, model.AgentCapabilityCFMesh) {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("请先更新服务器 %s 的 Agent", dstServer.Name)
	}
	if bidirectional && !serverSupportsCapability(dstServer, model.AgentCapabilityCFMeshLatency) {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("服务器 %s 的 Agent 版本过旧，暂不支持双向 CF Mesh 延迟测试，请先升级 Agent 或关闭双向测试", dstServer.Name)
	}

	members := map[int64]model.ServerMeshMember{}
	for _, m := range data.ServerMeshMembers {
		members[m.ServerID] = m
	}
	srcMember, ok1 := members[sourceServerID]
	dstMember, ok2 := members[targetServerID]
	if !ok1 || srcMember.ActivationState != model.MeshActivationActive || !ok2 || dstMember.ActivationState != model.MeshActivationActive {
		return model.CFMeshPeerLatencyResult{}, errors.New("请先激活两端服务器的 CF Mesh")
	}
	if srcMember.NetworkID != dstMember.NetworkID || srcMember.NetworkID == 0 {
		return model.CFMeshPeerLatencyResult{}, errors.New("两端服务器不属于同一个 CF Mesh 网络")
	}
	if !srcMember.Online || !dstMember.Online || srcMember.MeshIP == "" || dstMember.MeshIP == "" {
		return model.CFMeshPeerLatencyResult{}, errors.New("CF Mesh 当前未连接或尚未获得 Mesh 地址，请检查服务器")
	}

	meshCIDR := model.DefaultCFMeshCIDR
	networkName := ""
	for _, n := range data.InterconnectNetworks {
		if n.ID == srcMember.NetworkID {
			if n.MeshCIDR != "" {
				meshCIDR = n.MeshCIDR
			}
			networkName = n.Name
			break
		}
	}

	queueLeg := func(fromSrv, toSrv model.Server, fromMem, toMem model.ServerMeshMember) (int64, model.CFMeshPeerLatencyLeg, error) {
		leg := model.CFMeshPeerLatencyLeg{
			SourceServerID:   fromSrv.ID,
			SourceServerName: fromSrv.Name,
			SourceMeshIP:     fromMem.MeshIP,
			TargetServerID:   toSrv.ID,
			TargetServerName: toSrv.Name,
			TargetMeshIP:     toMem.MeshIP,
			SampleCount:      sampleCount,
		}
		task, qErr := s.queueAgentTask(ctx, fromSrv.ID, model.AgentTaskTypeProbeMeshLink, model.ProbeMeshLinkTaskPayload{
			Mode:           "latency",
			SampleCount:    sampleCount,
			NetworkID:      srcMember.NetworkID,
			SourceServerID: fromSrv.ID,
			TargetServerID: toSrv.ID,
			MeshCIDR:       meshCIDR,
			TargetMeshIP:   toMem.MeshIP,
		}, 0)
		if qErr != nil {
			return 0, leg, qErr
		}
		return task.ID, leg, nil
	}

	fwdTaskID, fwdLeg, err := queueLeg(srcServer, dstServer, srcMember, dstMember)
	if err != nil {
		return model.CFMeshPeerLatencyResult{}, fmt.Errorf("下发延迟测试任务失败: %w", err)
	}
	var revTaskID int64
	var revLeg model.CFMeshPeerLatencyLeg
	if bidirectional {
		revTaskID, revLeg, err = queueLeg(dstServer, srcServer, dstMember, srcMember)
		if err != nil {
			return model.CFMeshPeerLatencyResult{}, fmt.Errorf("下发反向延迟测试任务失败: %w", err)
		}
	}

	waitLeg := func(taskID int64, serverID int64, leg model.CFMeshPeerLatencyLeg) model.CFMeshPeerLatencyLeg {
		waitCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		defer cancel()
		doneCh, unsub := s.tasks.subscribeTaskDone(taskID)
		defer unsub()
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		pokeTimer := time.NewTimer(2 * time.Second)
		defer pokeTimer.Stop()

		checkOnce := func() (model.CFMeshPeerLatencyLeg, bool) {
			task, getErr := s.store.GetTask(waitCtx, taskID)
			if getErr == nil && task != nil && (task.Status == "succeeded" || task.Status == "failed" || task.Status == "rollback_failed") {
				var res model.ProbeMeshLinkTaskResult
				_ = json.Unmarshal([]byte(task.ResultJSON), &res)
				leg.OK = task.Status == "succeeded" && res.OK
				if res.Mode != "" {
					leg.Mode = res.Mode
				} else if leg.OK {
					leg.Mode = "icmp"
				}
				if res.SampleCount > 0 {
					leg.SampleCount = res.SampleCount
				}
				leg.SuccessCount = res.SuccessCount
				leg.LossRate = res.LossRate
				leg.MinLatencyMS = res.MinLatencyMS
				leg.AvgLatencyMS = res.AvgLatencyMS
				if leg.AvgLatencyMS == 0 && res.LatencyMS > 0 {
					leg.AvgLatencyMS = res.LatencyMS
				}
				leg.MaxLatencyMS = res.MaxLatencyMS
				leg.JitterMS = res.JitterMS
				leg.SamplesMS = res.SamplesMS
				leg.CheckedAt = firstNonEmptyString(res.CheckedAt, time.Now().UTC().Format(time.RFC3339))
				leg.Error = res.Error
				if strings.Contains(leg.Error, "无效的目标链式端口") {
					leg.Error = fmt.Sprintf("服务器 %s 的 Agent 版本过旧，暂不支持 CF Mesh 延迟探测，请先升级 Agent", leg.SourceServerName)
				}
				if !leg.OK && leg.Error == "" {
					leg.Error = "延迟测试失败或目标未响应"
				}
				return leg, true
			}
			return leg, false
		}

		if resolved, done := checkOnce(); done {
			return resolved
		}
		for {
			select {
			case <-doneCh:
				if resolved, done := checkOnce(); done {
					return resolved
				}
			case <-pokeTimer.C:
				s.tasks.wake(serverID)
			case <-ticker.C:
				if resolved, done := checkOnce(); done {
					return resolved
				}
			case <-waitCtx.Done():
				// Cancel still-pending task so it does not clog the server's single-task lane.
				if task, err := s.store.GetTask(context.Background(), taskID); err == nil && task != nil && task.Status == "pending" {
					_ = s.store.CompleteTask(context.Background(), taskID, "failed", `{"ok":false,"error":"延迟测试等待超时已取消"}`)
				}
				leg.OK = false
				leg.LossRate = 100
				leg.CheckedAt = time.Now().UTC().Format(time.RFC3339)
				leg.Error = "等待 Agent 返回延迟测试结果超时（可能该节点正忙于其他任务、ICMP 全部丢包或 Agent 版本过旧）"
				return leg
			}
		}
	}

	out := model.CFMeshPeerLatencyResult{
		NetworkID:   srcMember.NetworkID,
		NetworkName: networkName,
	}
	if !bidirectional {
		out.Forward = waitLeg(fwdTaskID, srcServer.ID, fwdLeg)
		return out, nil
	}
	doneFwd := make(chan model.CFMeshPeerLatencyLeg, 1)
	doneRev := make(chan model.CFMeshPeerLatencyLeg, 1)
	go func() { doneFwd <- waitLeg(fwdTaskID, srcServer.ID, fwdLeg) }()
	go func() { doneRev <- waitLeg(revTaskID, dstServer.ID, revLeg) }()
	out.Forward = <-doneFwd
	rev := <-doneRev
	out.Reverse = &rev
	return out, nil
}

// UpdateStepCFMeshInterconnect toggles CF Mesh on one proxy_path_step following
// the controlled workflow: preflight validation -> persist intent -> prepare
// target listener -> trigger real protocol verification & controlled sync.
func (s *Server) UpdateStepCFMeshInterconnect(ctx context.Context, principal *application.Principal, stepID int64, enabled bool, networkID int64, verifyBeforeSwitch bool, actor string) (map[string]any, error) {
	preflight, err := s.EvaluateCFMeshStepEligibility(ctx, principal, stepID, networkID)
	if err != nil {
		return nil, err
	}
	if enabled && !preflight.Eligible {
		return map[string]any{"preflight": preflight}, errors.New(firstNonEmptyString(preflight.Reason, "当前连接段不满足 CF Mesh 启用条件"))
	}

	step, err := s.store.GetProxyPathStep(ctx, stepID)
	if err != nil {
		return nil, err
	}
	cfg := map[string]any{}
	if strings.TrimSpace(step.ConfigJSON) != "" {
		_ = json.Unmarshal([]byte(step.ConfigJSON), &cfg)
	}
	if enabled {
		resolvedNetID := networkID
		if resolvedNetID <= 0 {
			resolvedNetID = preflight.NetworkID
		}
		cfg["interconnect"] = map[string]any{
			"type":       model.InterconnectProviderCloudflareMesh,
			"network_id": resolvedNetID,
		}
	} else {
		delete(cfg, "interconnect")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	step.ConfigJSON = string(encoded)
	if err := s.validateProxyPathStep(ctx, step, step.ID); err != nil {
		return nil, err
	}
	if err := s.store.UpdateProxyPathStep(ctx, step); err != nil {
		return nil, err
	}

	// Mark both endpoints dirty for controlled deployment (target listener + source outbound).
	affected := []int64{}
	if preflight.TargetServerID > 0 {
		affected = append(affected, preflight.TargetServerID)
	}
	if preflight.SourceServerID > 0 {
		affected = append(affected, preflight.SourceServerID)
	}
	if len(affected) > 0 {
		s.markMeshConfigDirty(ctx, affected...)
	}
	s.publishRealtime("topology", "servers")

	result := map[string]any{
		"proxy_path_step": step,
		"preflight":       preflight,
	}
	if enabled && verifyBeforeSwitch && preflight.SourceServerID > 0 && preflight.TargetServerID > 0 {
		// Prepare target server's Mesh-bound listener first, wait briefly for
		// its deployment task to land, then trigger a real protocol verification
		// probe from source -> target Mesh IP.
		deployTasks, _, deployErr := s.deployConfigurationScoped(ctx, preflight.TargetServerID, false, nil, nil, false)
		if deployErr != nil {
			result["probe_error"] = "目标端下发 Mesh 监听配置失败: " + deployErr.Error()
		} else {
			if len(deployTasks) > 0 && deployTasks[0].ID > 0 {
				waitCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				doneCh, unsub := s.tasks.subscribeTaskDone(deployTasks[0].ID)
				tick := time.NewTicker(300 * time.Millisecond)
				for {
					tRow, tErr := s.store.GetTask(waitCtx, deployTasks[0].ID)
					if tErr == nil && tRow != nil && (tRow.Status == "succeeded" || tRow.Status == "failed" || tRow.Status == "rollback_failed") {
						break
					}
					select {
					case <-doneCh:
					case <-tick.C:
					case <-waitCtx.Done():
						goto doneWaitTargetDeploy
					}
				}
			doneWaitTargetDeploy:
				tick.Stop()
				unsub()
				cancel()
			}
			if probeOp, probeErr := s.ProbeCFMeshLink(ctx, principal, preflight.SourceServerID, preflight.TargetServerID, step.ID, actor); probeErr == nil {
				result["probe_operation"] = probeOp
			} else {
				result["probe_error"] = probeErr.Error()
			}
		}
	}
	return result, nil
}
