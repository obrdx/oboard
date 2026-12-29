package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

const cfMeshInstallerStealthReason = "安全进程模式未自动部署 CF Mesh 安装服务；重复升级不会补装该服务"

type interconnectNetworkInput struct {
	ID           int64                           `json:"id,omitempty"`
	Name         string                          `json:"name,omitempty"`
	AccountID    string                          `json:"account_id,omitempty"`
	Organization string                          `json:"organization,omitempty"`
	APIToken     string                          `json:"api_token,omitempty"`
	MeshCIDR     string                          `json:"mesh_cidr,omitempty"`
	ManagedScope *model.InterconnectManagedScope `json:"managed_scope,omitempty"`
}

type interconnectIDInput struct {
	ID    int64 `json:"id"`
	Apply bool  `json:"apply,omitempty"`
}

type serverMeshActivateInput struct {
	ServerID  int64 `json:"server_id"`
	NetworkID int64 `json:"network_id"`
}

type serverMeshBatchActivateInput struct {
	NetworkID       int64   `json:"network_id"`
	ServerIDs       []int64 `json:"server_ids"`
	RetryFailedOnly bool    `json:"retry_failed_only,omitempty"`
}

type serverMeshActionInput struct {
	ServerID          int64 `json:"server_id"`
	ForceDisablePaths bool  `json:"force_disable_paths,omitempty"`
}

type serverMeshUpgradeClientInput struct {
	ServerID          int64  `json:"server_id"`
	Channel           string `json:"channel,omitempty"`
	WarpMemoryLimitMB *int   `json:"warp_memory_limit_mb,omitempty"`
	RestartService    bool   `json:"restart_service,omitempty"`
}

type serverMeshBatchUpgradeClientInput struct {
	ServerIDs         []int64 `json:"server_ids"`
	Channel           string  `json:"channel,omitempty"`
	WarpMemoryLimitMB *int    `json:"warp_memory_limit_mb,omitempty"`
	RestartService    bool    `json:"restart_service,omitempty"`
}

type serverMeshMemoryGuardInput struct {
	ServerID          int64 `json:"server_id"`
	WarpMemoryLimitMB int   `json:"warp_memory_limit_mb"`
	RestartService    bool  `json:"restart_service,omitempty"`
}

type meshOperationsListInput struct {
	ServerID int64 `json:"server_id,omitempty"`
	Limit    int   `json:"limit,omitempty"`
}

type meshLinkProbeInput struct {
	SourceServerID int64 `json:"source_server_id"`
	TargetServerID int64 `json:"target_server_id"`
	StepID         int64 `json:"step_id,omitempty"`
}

type meshLinkLatencyInput struct {
	SourceServerID int64 `json:"source_server_id"`
	TargetServerID int64 `json:"target_server_id"`
	SampleCount    int   `json:"sample_count,omitempty"`
	Bidirectional  bool  `json:"bidirectional,omitempty"`
}

type stepInterconnectPreflightInput struct {
	StepID    int64 `json:"step_id"`
	NetworkID int64 `json:"network_id,omitempty"`
}

type stepInterconnectUpdateInput struct {
	StepID             int64 `json:"step_id"`
	Enabled            bool  `json:"enabled"`
	NetworkID          int64 `json:"network_id,omitempty"`
	VerifyBeforeSwitch bool  `json:"verify_before_switch,omitempty"`
}

func (s *Server) queryInterconnect(ctx context.Context, p application.Principal, name string, raw json.RawMessage) (any, error) {
	switch name {
	case "interconnect.networks.list":
		if err := strictAutomationInput(raw, &struct{}{}); err != nil {
			return nil, err
		}
		return s.interconnectNetworksOverview(ctx)
	case "servers.mesh.list":
		if err := strictAutomationInput(raw, &struct{}{}); err != nil {
			return nil, err
		}
		return s.interconnectServersOverview(ctx, p)
	case "servers.mesh.get":
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权访问该服务器的 CF Mesh 状态")
		}
		return s.interconnectServerDetailForPrincipal(ctx, &p, in.ServerID)
	case "interconnect.operations.list":
		var in meshOperationsListInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID > 0 && !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权查看该服务器的操作记录")
		}
		ops, err := s.store.ListMeshOperations(ctx, in.ServerID, in.Limit)
		if err != nil {
			return nil, err
		}
		filtered := make([]model.MeshOperation, 0, len(ops))
		for _, op := range ops {
			if op.ServerID > 0 && !p.AllowsInt64("server_ids", op.ServerID) {
				continue
			}
			filtered = append(filtered, op)
		}
		return map[string]any{"operations": filtered}, nil
	case "proxy_paths.steps.interconnect.preflight":
		var in stepInterconnectPreflightInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		return s.EvaluateCFMeshStepEligibility(ctx, &p, in.StepID, in.NetworkID)
	default:
		return nil, fmt.Errorf("unknown interconnect capability %s", name)
	}
}

func (s *Server) interconnectNetworksOverview(ctx context.Context) (map[string]any, error) {
	networks, err := s.store.ListInterconnectNetworks(ctx)
	if err != nil {
		return nil, err
	}
	members, err := s.store.ListServerMeshMembers(ctx)
	if err != nil {
		return nil, err
	}
	cleanups, err := s.store.ListMeshCloudCleanups(ctx, false)
	if err != nil {
		return nil, err
	}
	memberCount := map[int64]int{}
	activeCount := map[int64]int{}
	for _, m := range members {
		if m.ActivationState == model.MeshActivationInactive {
			continue
		}
		memberCount[m.NetworkID]++
		if m.ActivationState == model.MeshActivationActive {
			activeCount[m.NetworkID]++
		}
	}
	for i := range networks {
		networks[i].TokenEncrypted = ""
		networks[i].MemberCount = memberCount[networks[i].ID]
		networks[i].ActiveCount = activeCount[networks[i].ID]
	}
	return map[string]any{
		"networks": networks,
		"cleanups": cleanups,
	}, nil
}

func computeServerPeerVerificationState(serverID int64, activationState string, probes []model.MeshLinkProbe) string {
	if activationState != model.MeshActivationActive {
		return ""
	}
	hasVerified := false
	for _, p := range probes {
		if p.SourceServerID != serverID && p.TargetServerID != serverID {
			continue
		}
		if p.Status == "failed" {
			return "failed"
		}
		if p.Status == "ok" {
			hasVerified = true
		}
	}
	if hasVerified {
		return "verified"
	}
	return "unverified"
}

func relevantMeshProbesForServer(member model.ServerMeshMember, probes []model.MeshLinkProbe, membersByServer map[int64]model.ServerMeshMember, activeStepIDs map[int64]bool) []model.MeshLinkProbe {
	if member.ActivationState != model.MeshActivationActive {
		return nil
	}
	out := make([]model.MeshLinkProbe, 0, len(probes))
	for _, pr := range probes {
		if pr.SourceServerID != member.ServerID && pr.TargetServerID != member.ServerID {
			continue
		}
		if pr.NetworkID > 0 && member.NetworkID > 0 && pr.NetworkID != member.NetworkID {
			continue
		}
		if pr.StepID > 0 && !activeStepIDs[pr.StepID] {
			continue
		}
		if len(membersByServer) > 0 {
			src, srcOK := membersByServer[pr.SourceServerID]
			dst, dstOK := membersByServer[pr.TargetServerID]
			if !srcOK || !dstOK || src.ActivationState != model.MeshActivationActive || dst.ActivationState != model.MeshActivationActive {
				continue
			}
			if pr.TargetMeshIP != "" && dst.MeshIP != "" && pr.TargetMeshIP != dst.MeshIP {
				continue
			}
		}
		out = append(out, pr)
	}
	return out
}

func (s *Server) interconnectServersOverview(ctx context.Context, p application.Principal) (map[string]any, error) {
	return s.interconnectServersOverviewWithServers(ctx, p, nil, false)
}

func (s *Server) interconnectServersOverviewWithServers(ctx context.Context, p application.Principal, preloadedServers []model.Server, hasPreloaded bool) (map[string]any, error) {
	rawNetworks, err := s.store.ListInterconnectNetworks(ctx)
	if err != nil {
		return nil, err
	}
	rawMembers, err := s.store.ListServerMeshMembers(ctx)
	if err != nil {
		return nil, err
	}
	var (
		servers          []model.Server
		refCounts        = map[int64]int{}
		activeStepIDs    = map[int64]bool{}
		activeOpByServer = map[int64]model.MeshOperation{}
		probes           []model.MeshLinkProbe
	)
	if len(rawMembers) == 0 {
		if hasPreloaded {
			servers = preloadedServers
		} else {
			servers, err = s.store.ListServers(ctx)
			if err != nil {
				return nil, err
			}
		}
	} else {
		snap, snapErr := s.routingSnapshot(ctx)
		if snapErr != nil {
			return nil, snapErr
		}
		servers = snap.data.Servers
		ops, _ := s.store.ListActiveMeshOperations(ctx)
		for _, op := range ops {
			if _, exists := activeOpByServer[op.ServerID]; !exists {
				activeOpByServer[op.ServerID] = op
			}
		}
		probes, _ = s.store.ListLatestMeshLinkProbes(ctx)
		allRefs := collectServerMeshReferences(snap.data, 0)
		for _, ref := range allRefs {
			if ref.StepID > 0 {
				activeStepIDs[ref.StepID] = true
			}
			if ref.SourceServerID > 0 {
				refCounts[ref.SourceServerID]++
			}
			if ref.TargetServerID > 0 && ref.TargetServerID != ref.SourceServerID {
				refCounts[ref.TargetServerID]++
			}
		}
	}
	installerReadyByServer := map[int64]bool{}
	installerStealthByServer := map[int64]bool{}
	cfMeshReadyByServer := map[int64]bool{}
	cfMeshClientManageReadyByServer := map[int64]bool{}
	cfMeshLatencyReadyByServer := map[int64]bool{}
	for _, srv := range servers {
		if !p.AllowsInt64("server_ids", srv.ID) {
			continue
		}
		installerReadyByServer[srv.ID] = serverSupportsCapability(srv, model.AgentCapabilityCFMeshInstaller)
		cfMeshReadyByServer[srv.ID] = serverSupportsCapability(srv, model.AgentCapabilityCFMesh)
		cfMeshClientManageReadyByServer[srv.ID] = serverSupportsCapability(srv, model.AgentCapabilityCFMeshClientManage)
		cfMeshLatencyReadyByServer[srv.ID] = serverSupportsCapability(srv, model.AgentCapabilityCFMeshLatency)
		installerStealthByServer[srv.ID] = !installerReadyByServer[srv.ID] && serverSupportsCapability(srv, model.AgentCapabilityStealthActive)
	}
	filteredProbes := make([]model.MeshLinkProbe, 0, len(probes))
	for _, pr := range probes {
		if p.AllowsInt64("server_ids", pr.SourceServerID) && p.AllowsInt64("server_ids", pr.TargetServerID) {
			filteredProbes = append(filteredProbes, pr)
		}
	}
	nowTime := time.Now().UTC()
	membersByServer := make(map[int64]model.ServerMeshMember, len(rawMembers))
	for i := range rawMembers {
		store.EvaluateServerMeshOnline(&rawMembers[i], nowTime)
		membersByServer[rawMembers[i].ServerID] = rawMembers[i]
	}
	members := make([]model.ServerMeshMember, 0, len(rawMembers))
	for _, m := range rawMembers {
		if !p.AllowsInt64("server_ids", m.ServerID) {
			continue
		}
		m.ReferenceCount = refCounts[m.ServerID]
		m.InstallerReady = installerReadyByServer[m.ServerID]
		relevantProbes := relevantMeshProbesForServer(m, filteredProbes, membersByServer, activeStepIDs)
		m.PeerVerificationState = computeServerPeerVerificationState(m.ServerID, m.ActivationState, relevantProbes)
		if op, ok := activeOpByServer[m.ServerID]; ok {
			m.ActiveOperationID = op.ID
			m.ActiveOperationStage = op.Stage
		}
		members = append(members, m)
	}
	networks := make([]model.InterconnectNetwork, len(rawNetworks))
	for i, n := range rawNetworks {
		n.TokenEncrypted = ""
		networks[i] = n
	}
	return map[string]any{
		"networks":                         networks,
		"members":                          members,
		"probes":                           filteredProbes,
		"server_installer_ready":           installerReadyByServer,
		"server_installer_skipped_stealth": installerStealthByServer,
		"server_cf_mesh_ready":             cfMeshReadyByServer,
		"server_cf_mesh_client_manage_ready": cfMeshClientManageReadyByServer,
		"server_cf_mesh_latency_ready":     cfMeshLatencyReadyByServer,
	}, nil
}

func (s *Server) interconnectServerDetail(ctx context.Context, serverID int64) (map[string]any, error) {
	return s.interconnectServerDetailForPrincipal(ctx, nil, serverID)
}

func (s *Server) interconnectServerDetailForPrincipal(ctx context.Context, p *application.Principal, serverID int64) (map[string]any, error) {
	srv, _ := s.store.GetServer(ctx, serverID)
	cfMeshReady := srv != nil && serverSupportsCapability(*srv, model.AgentCapabilityCFMesh)
	cfMeshClientManageReady := srv != nil && serverSupportsCapability(*srv, model.AgentCapabilityCFMeshClientManage)
	installerReady := srv != nil && serverSupportsCapability(*srv, model.AgentCapabilityCFMeshInstaller)
	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return nil, err
	}
	refs, err := s.FindServerMeshReferences(ctx, serverID)
	if err != nil {
		return nil, err
	}
	ops, err := s.store.ListMeshOperations(ctx, serverID, 20)
	if err != nil {
		return nil, err
	}
	if p != nil {
		filteredOps := make([]model.MeshOperation, 0, len(ops))
		for _, op := range ops {
			if (op.ServerID > 0 && !p.AllowsInt64("server_ids", op.ServerID)) || (op.TargetServerID > 0 && !p.AllowsInt64("server_ids", op.TargetServerID)) {
				continue
			}
			filteredOps = append(filteredOps, op)
		}
		ops = filteredOps
	}
	probes, _ := s.store.ListLatestMeshLinkProbes(ctx)
	if p != nil {
		filteredProbes := make([]model.MeshLinkProbe, 0, len(probes))
		for _, pr := range probes {
			if p.AllowsInt64("server_ids", pr.SourceServerID) && p.AllowsInt64("server_ids", pr.TargetServerID) {
				filteredProbes = append(filteredProbes, pr)
			}
		}
		probes = filteredProbes
	}
	if member != nil {
		store.EvaluateServerMeshOnline(member, time.Now().UTC())
		allMembers, _ := s.store.ListServerMeshMembers(ctx)
		membersByServer := make(map[int64]model.ServerMeshMember, len(allMembers))
		for _, m := range allMembers {
			membersByServer[m.ServerID] = m
		}
		activeStepIDs := make(map[int64]bool, len(refs))
		for _, ref := range refs {
			if ref.StepID > 0 {
				activeStepIDs[ref.StepID] = true
			}
		}
		member.ReferenceCount = len(refs)
		member.InstallerReady = installerReady
		relevantProbes := relevantMeshProbesForServer(*member, probes, membersByServer, activeStepIDs)
		member.PeerVerificationState = computeServerPeerVerificationState(serverID, member.ActivationState, relevantProbes)
		for _, op := range ops {
			if op.Status == model.MeshOperationStatusRunning || op.Status == model.MeshOperationStatusWaiting || op.Status == model.MeshOperationStatusPending {
				member.ActiveOperationID = op.ID
				member.ActiveOperationStage = op.Stage
				break
			}
		}
	}
	return map[string]any{
		"member":                           member,
		"references":                       refs,
		"operations":                       ops,
		"installer_ready":                  installerReady,
		"installer_skipped_stealth":        srv != nil && !installerReady && serverSupportsCapability(*srv, model.AgentCapabilityStealthActive),
		"agent_cf_mesh_ready":              cfMeshReady,
		"agent_cf_mesh_client_manage_ready": cfMeshClientManageReady,
	}, nil
}

func (s *Server) registerInterconnectOperations() {
	// 1. interconnect.networks.create
	s.automation.RegisterValidator("interconnect.networks.create", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectNetworkInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Name) == "" {
			return nil, errors.New("互联网络名称不能为空")
		}
		if strings.TrimSpace(in.AccountID) == "" {
			return nil, errors.New("Cloudflare Account ID 不能为空")
		}
		if strings.TrimSpace(in.Organization) == "" {
			return nil, errors.New("Zero Trust 组织名不能为空")
		}
		if strings.TrimSpace(in.APIToken) == "" {
			return nil, errors.New("请提供专用的 Cloudflare Mesh API Token")
		}
		if _, err := validateMeshCIDR(in.MeshCIDR); err != nil {
			return nil, err
		}
		if in.ManagedScope != nil {
			if _, err := normalizeCFMeshChannel(in.ManagedScope.ClientChannel); err != nil {
				return nil, err
			}
			if err := validateCFMeshMemoryLimitMB(in.ManagedScope.WarpMemoryLimitMB); err != nil {
				return nil, err
			}
		}
		return map[string]any{"name": strings.TrimSpace(in.Name)}, nil
	})
	s.automation.Register("interconnect.networks.create", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectNetworkInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		cidr, err := validateMeshCIDR(in.MeshCIDR)
		if err != nil {
			return nil, err
		}
		enc, err := s.encryptInterconnectToken(in.APIToken)
		if err != nil {
			return nil, err
		}
		scope := model.InterconnectManagedScope{
			ManageDeviceProfile: true,
			ManageConnectivity:  true,
			ManageGatewayProxy:  true,
			ManageGatewayPolicy: true,
			ClientChannel:       model.CFMeshChannelStable,
		}
		if in.ManagedScope != nil {
			scope = *in.ManagedScope
			ch, chErr := normalizeCFMeshChannel(scope.ClientChannel)
			if chErr != nil {
				return nil, chErr
			}
			if memErr := validateCFMeshMemoryLimitMB(scope.WarpMemoryLimitMB); memErr != nil {
				return nil, memErr
			}
			scope.ClientChannel = ch
		}
		created, err := s.store.CreateInterconnectNetwork(ctx, model.InterconnectNetwork{
			Name:           strings.TrimSpace(in.Name),
			Provider:       model.InterconnectProviderCloudflareMesh,
			AccountID:      strings.TrimSpace(in.AccountID),
			Organization:   strings.TrimSpace(in.Organization),
			TokenEncrypted: enc,
			MeshCIDR:       cidr,
			ManagedScope:   scope,
			Status:         model.InterconnectNetworkStatusPending,
		})
		if err != nil {
			return nil, err
		}
		created.TokenEncrypted = ""
		s.publishRealtime("settings", "servers")
		return map[string]any{"network": created}, nil
	})

	// 2. interconnect.networks.update
	s.automation.RegisterValidator("interconnect.networks.update", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectNetworkInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ID <= 0 {
			return nil, errors.New("缺少互联网络 ID")
		}
		existing, err := s.store.GetInterconnectNetwork(ctx, in.ID)
		if err != nil || existing == nil {
			return nil, errors.New("互联网络不存在")
		}
		if in.MeshCIDR != "" {
			if _, err := validateMeshCIDR(in.MeshCIDR); err != nil {
				return nil, err
			}
		}
		if in.ManagedScope != nil {
			if _, err := normalizeCFMeshChannel(in.ManagedScope.ClientChannel); err != nil {
				return nil, err
			}
			if err := validateCFMeshMemoryLimitMB(in.ManagedScope.WarpMemoryLimitMB); err != nil {
				return nil, err
			}
		}
		return map[string]any{"id": in.ID}, nil
	})
	s.automation.Register("interconnect.networks.update", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectNetworkInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		existing, err := s.store.GetInterconnectNetwork(ctx, in.ID)
		if err != nil || existing == nil {
			return nil, errors.New("互联网络不存在")
		}
		prevAccountID := existing.AccountID
		prevOrg := existing.Organization
		prevCIDR := existing.MeshCIDR
		if strings.TrimSpace(in.Name) != "" {
			existing.Name = strings.TrimSpace(in.Name)
		}
		if strings.TrimSpace(in.AccountID) != "" {
			existing.AccountID = strings.TrimSpace(in.AccountID)
		}
		if strings.TrimSpace(in.Organization) != "" {
			existing.Organization = strings.TrimSpace(in.Organization)
		}
		if strings.TrimSpace(in.MeshCIDR) != "" {
			cidr, err := validateMeshCIDR(in.MeshCIDR)
			if err != nil {
				return nil, err
			}
			existing.MeshCIDR = cidr
		}
		accountChanged := existing.AccountID != prevAccountID
		if in.ManagedScope != nil {
			prev := existing.ManagedScope
			next := *in.ManagedScope
			ch, chErr := normalizeCFMeshChannel(next.ClientChannel)
			if chErr != nil {
				return nil, chErr
			}
			if memErr := validateCFMeshMemoryLimitMB(next.WarpMemoryLimitMB); memErr != nil {
				return nil, memErr
			}
			next.ClientChannel = ch
			if !accountChanged {
				if next.DeviceProfileID == "" {
					next.DeviceProfileID = prev.DeviceProfileID
					next.DeviceProfileName = prev.DeviceProfileName
				}
				if next.GatewayRuleID == "" {
					next.GatewayRuleID = prev.GatewayRuleID
					next.GatewayRuleName = prev.GatewayRuleName
				}
				next.AdoptedConnectivity = prev.AdoptedConnectivity
				next.AdoptedGatewayProxy = prev.AdoptedGatewayProxy
			}
			existing.ManagedScope = next
		} else if accountChanged {
			existing.ManagedScope.DeviceProfileID = ""
			existing.ManagedScope.DeviceProfileName = ""
			existing.ManagedScope.GatewayRuleID = ""
			existing.ManagedScope.GatewayRuleName = ""
			existing.ManagedScope.AdoptedConnectivity = false
			existing.ManagedScope.AdoptedGatewayProxy = false
		}
		if accountChanged || existing.Organization != prevOrg || existing.MeshCIDR != prevCIDR {
			existing.Status = model.InterconnectNetworkStatusPending
		}
		if strings.TrimSpace(in.APIToken) != "" && strings.TrimSpace(in.APIToken) != "<redacted>" {
			enc, err := s.encryptInterconnectToken(in.APIToken)
			if err != nil {
				return nil, err
			}
			existing.TokenEncrypted = enc
		} else {
			existing.TokenEncrypted = ""
		}
		updated, err := s.store.UpdateInterconnectNetwork(ctx, *existing)
		if err != nil {
			return nil, err
		}
		updated.TokenEncrypted = ""
		s.publishRealtime("settings", "servers")
		return map[string]any{"network": updated}, nil
	})

	// 3. interconnect.networks.check
	s.automation.RegisterValidator("interconnect.networks.check", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectIDInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		net, err := s.store.GetInterconnectNetwork(ctx, in.ID)
		if err != nil || net == nil {
			return nil, errors.New("互联网络不存在")
		}
		return map[string]any{"id": in.ID, "apply": in.Apply}, nil
	})
	s.automation.Register("interconnect.networks.check", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectIDInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		res, net, checkErr := s.CheckInterconnectNetwork(ctx, in.ID, in.Apply)
		if net != nil {
			net.TokenEncrypted = ""
		}
		if checkErr != nil && len(res.Conflicts) == 0 && !res.OK {
			return map[string]any{"check": res, "network": net}, checkErr
		}
		return map[string]any{"check": res, "network": net}, nil
	})

	// 4. interconnect.networks.delete
	s.automation.RegisterValidator("interconnect.networks.delete", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectIDInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		net, err := s.store.GetInterconnectNetwork(ctx, in.ID)
		if err != nil || net == nil {
			return nil, errors.New("互联网络不存在")
		}
		members, err := s.store.ListServerMeshMembers(ctx)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			if m.NetworkID == in.ID && m.ActivationState != model.MeshActivationInactive {
				return nil, errors.New("仍有服务器属于该互联网络，请先移除服务器 CF Mesh 注册后再删除网络")
			}
		}
		if data, dataErr := s.store.FullRoutingConfigData(ctx); dataErr == nil {
			for _, step := range data.ProxyPathSteps {
				if ic, ok := core.ParseStepInterconnect(step.ConfigJSON); ok && ic.NetworkID == in.ID {
					return nil, errors.New("仍有代理路径连接段引用该互联网络，请先在拓扑中解除引用后再删除")
				}
			}
		}
		if cleanups, cleanErr := s.store.ListMeshCloudCleanups(ctx, false); cleanErr == nil {
			for _, c := range cleanups {
				if c.NetworkID == in.ID && c.Status != "done" {
					return nil, errors.New("该互联网络仍有待清理的云端 CF Mesh 节点，请先完成清理后再删除网络")
				}
			}
		}
		return map[string]any{"id": in.ID}, nil
	})
	s.automation.Register("interconnect.networks.delete", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectIDInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if members, err := s.store.ListServerMeshMembers(ctx); err == nil {
			for _, m := range members {
				if m.NetworkID == in.ID && m.ActivationState == model.MeshActivationInactive {
					_ = s.store.DeleteServerMeshMember(ctx, m.ServerID)
				}
			}
		}
		if err := s.store.DeleteInterconnectNetwork(ctx, in.ID); err != nil {
			return nil, err
		}
		s.publishRealtime("settings", "servers")
		return map[string]any{"id": in.ID}, nil
	})

	// 5. servers.mesh.activate
	s.automation.RegisterValidator("servers.mesh.activate", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActivateInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		if _, err := s.store.GetServer(ctx, in.ServerID); err != nil {
			return nil, errors.New("服务器不存在")
		}
		net, err := s.store.GetInterconnectNetwork(ctx, in.NetworkID)
		if err != nil || net == nil {
			return nil, errors.New("互联网络不存在")
		}
		return map[string]any{"server_id": in.ServerID, "network_id": in.NetworkID}, nil
	})
	s.automation.Register("servers.mesh.activate", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActivateInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, err := s.StartServerMeshActivation(ctx, in.ServerID, in.NetworkID, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"operation": op}, nil
	})

	// 6. servers.mesh.batch_activate
	s.automation.RegisterValidator("servers.mesh.batch_activate", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshBatchActivateInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if len(in.ServerIDs) == 0 {
			return nil, errors.New("请选择至少一台服务器")
		}
		for _, sid := range in.ServerIDs {
			if sid <= 0 || !p.AllowsInt64("server_ids", sid) {
				return nil, fmt.Errorf("无权操作服务器 #%d", sid)
			}
		}
		net, err := s.store.GetInterconnectNetwork(ctx, in.NetworkID)
		if err != nil || net == nil {
			return nil, errors.New("互联网络不存在")
		}
		return map[string]any{"network_id": in.NetworkID, "server_ids": in.ServerIDs}, nil
	})
	s.automation.Register("servers.mesh.batch_activate", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshBatchActivateInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		type itemResult struct {
			ServerID    int64                `json:"server_id"`
			OK          bool                 `json:"ok"`
			Skipped     bool                 `json:"skipped,omitempty"`
			OperationID string               `json:"operation_id,omitempty"`
			Operation   *model.MeshOperation `json:"operation,omitempty"`
			FailureCode string               `json:"failure_code,omitempty"`
			Retryable   bool                 `json:"retryable"`
			Error       string               `json:"error,omitempty"`
		}
		results := make([]itemResult, 0, len(in.ServerIDs))
		succeeded := 0
		failed := 0
		skipped := 0
		seen := map[int64]bool{}
		for _, sid := range in.ServerIDs {
			if seen[sid] {
				continue
			}
			seen[sid] = true
			if in.RetryFailedOnly {
				existing, _ := s.store.GetServerMeshMember(ctx, sid)
				if existing != nil && (existing.ActivationState == model.MeshActivationActive || existing.ActivationState == model.MeshActivationActivating) {
					skipped++
					results = append(results, itemResult{
						ServerID: sid,
						OK:       true,
						Skipped:  true,
					})
					continue
				}
				if existing != nil && existing.ActivationState == model.MeshActivationError && existing.FailureCode != "" && !existing.Retryable {
					failed++
					results = append(results, itemResult{
						ServerID:    sid,
						OK:          false,
						FailureCode: existing.FailureCode,
						Retryable:   false,
						Error:       firstNonEmptyString(existing.LastError, "该失败项不支持自动批量重试，请先人工处理"),
					})
					continue
				}
			}
			var (
				op  model.MeshOperation
				err error
			)
			if in.RetryFailedOnly {
				if existing, _ := s.store.GetServerMeshMember(ctx, sid); existing != nil && existing.NetworkID == in.NetworkID {
					op, err = s.RetryServerMeshActivation(ctx, sid, p.Name)
				} else {
					op, err = s.StartServerMeshActivation(ctx, sid, in.NetworkID, p.Name)
				}
			} else {
				op, err = s.StartServerMeshActivation(ctx, sid, in.NetworkID, p.Name)
			}
			if err != nil {
				failed++
				failCode := ""
				retryable := true
				if strings.Contains(err.Error(), "安装组件待升级") || err.Error() == cfMeshInstallerStealthReason {
					failCode = model.CFMeshFailureInstallerUnavailable
					retryable = false
				} else if strings.Contains(err.Error(), "唯一匹配") {
					failCode = model.CFMeshFailureCreateNodeAmbiguous
					retryable = false
				}
				results = append(results, itemResult{
					ServerID:    sid,
					OK:          false,
					FailureCode: failCode,
					Retryable:   retryable,
					Error:       err.Error(),
				})
			} else {
				succeeded++
				opCopy := op
				results = append(results, itemResult{
					ServerID:    sid,
					OK:          true,
					OperationID: op.ID,
					Operation:   &opCopy,
				})
			}
		}
		return map[string]any{"results": results, "succeeded": succeeded, "failed": failed, "skipped": skipped}, nil
	})

	// 7. servers.mesh.retry
	s.automation.RegisterValidator("servers.mesh.retry", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		return map[string]any{"server_id": in.ServerID}, nil
	})
	s.automation.Register("servers.mesh.retry", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, err := s.RetryServerMeshActivation(ctx, in.ServerID, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"operation": op}, nil
	})

	// 8. servers.mesh.check
	s.automation.RegisterValidator("servers.mesh.check", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		return map[string]any{"server_id": in.ServerID}, nil
	})
	s.automation.Register("servers.mesh.check", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		task, err := s.CheckServerMeshStatus(ctx, in.ServerID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"task_id": task.ID, "task_status": task.Status}, nil
	})

	// 9. servers.mesh.deactivate
	s.automation.RegisterValidator("servers.mesh.deactivate", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		if !in.ForceDisablePaths {
			refs, err := s.FindServerMeshReferences(ctx, in.ServerID)
			if err != nil {
				return nil, err
			}
			if len(refs) > 0 {
				return nil, fmt.Errorf("存在 %d 条引用该服务器 CF Mesh 的代理链路，停用前请先解除引用或显式停用受影响链路（不会自动改回公网直连）", len(refs))
			}
		}
		return map[string]any{"server_id": in.ServerID}, nil
	})
	s.automation.Register("servers.mesh.deactivate", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, refs, err := s.DeactivateServerMesh(ctx, in.ServerID, in.ForceDisablePaths, p.Name)
		if err != nil {
			return map[string]any{"references": refs}, err
		}
		return map[string]any{"operation": op, "references": refs}, nil
	})

	// 10. servers.mesh.remove
	s.automation.RegisterValidator("servers.mesh.remove", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		if !in.ForceDisablePaths {
			refs, err := s.FindServerMeshReferences(ctx, in.ServerID)
			if err != nil {
				return nil, err
			}
			if len(refs) > 0 {
				return nil, fmt.Errorf("存在 %d 条引用该服务器 CF Mesh 的代理链路，移除注册前请先解除引用或停用相关链路", len(refs))
			}
		}
		return map[string]any{"server_id": in.ServerID}, nil
	})
	s.automation.Register("servers.mesh.remove", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshActionInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, refs, err := s.RemoveServerMesh(ctx, in.ServerID, in.ForceDisablePaths, p.Name)
		if err != nil {
			return map[string]any{"references": refs}, err
		}
		return map[string]any{"operation": op, "references": refs}, nil
	})

	// 10b. servers.mesh.upgrade_client
	s.automation.RegisterValidator("servers.mesh.upgrade_client", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshUpgradeClientInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		if in.Channel != "" {
			if _, err := normalizeCFMeshChannel(in.Channel); err != nil {
				return nil, err
			}
		}
		if in.WarpMemoryLimitMB != nil {
			if err := validateCFMeshMemoryLimitMB(*in.WarpMemoryLimitMB); err != nil {
				return nil, err
			}
		}
		return map[string]any{"server_id": in.ServerID, "channel": in.Channel}, nil
	})
	s.automation.Register("servers.mesh.upgrade_client", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshUpgradeClientInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, err := s.UpgradeServerMeshClient(ctx, in.ServerID, in.Channel, in.WarpMemoryLimitMB, in.RestartService, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"operation": op}, nil
	})

	// 10c. servers.mesh.batch_upgrade_client
	s.automation.RegisterValidator("servers.mesh.batch_upgrade_client", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshBatchUpgradeClientInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if len(in.ServerIDs) == 0 {
			return nil, errors.New("请选择至少一台服务器")
		}
		for _, sid := range in.ServerIDs {
			if sid <= 0 || !p.AllowsInt64("server_ids", sid) {
				return nil, fmt.Errorf("无权操作服务器 #%d", sid)
			}
		}
		if in.Channel != "" {
			if _, err := normalizeCFMeshChannel(in.Channel); err != nil {
				return nil, err
			}
		}
		if in.WarpMemoryLimitMB != nil {
			if err := validateCFMeshMemoryLimitMB(*in.WarpMemoryLimitMB); err != nil {
				return nil, err
			}
		}
		return map[string]any{"server_ids": in.ServerIDs, "channel": in.Channel}, nil
	})
	s.automation.Register("servers.mesh.batch_upgrade_client", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshBatchUpgradeClientInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		type itemResult struct {
			ServerID    int64                `json:"server_id"`
			OK          bool                 `json:"ok"`
			OperationID string               `json:"operation_id,omitempty"`
			Operation   *model.MeshOperation `json:"operation,omitempty"`
			Error       string               `json:"error,omitempty"`
		}
		results := make([]itemResult, 0, len(in.ServerIDs))
		succeeded := 0
		failed := 0
		seen := map[int64]bool{}
		for _, sid := range in.ServerIDs {
			if seen[sid] {
				continue
			}
			seen[sid] = true
			op, err := s.UpgradeServerMeshClient(ctx, sid, in.Channel, in.WarpMemoryLimitMB, in.RestartService, p.Name)
			if err != nil {
				failed++
				results = append(results, itemResult{
					ServerID: sid,
					OK:       false,
					Error:    err.Error(),
				})
				continue
			}
			succeeded++
			opCopy := op
			results = append(results, itemResult{
				ServerID:    sid,
				OK:          true,
				OperationID: op.ID,
				Operation:   &opCopy,
			})
		}
		return map[string]any{"results": results, "succeeded": succeeded, "failed": failed}, nil
	})

	// 10d. servers.mesh.configure_memory_guard
	s.automation.RegisterValidator("servers.mesh.configure_memory_guard", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshMemoryGuardInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ServerID <= 0 || !p.AllowsInt64("server_ids", in.ServerID) {
			return nil, errors.New("无权操作该服务器")
		}
		if err := validateCFMeshMemoryLimitMB(in.WarpMemoryLimitMB); err != nil {
			return nil, err
		}
		return map[string]any{"server_id": in.ServerID, "warp_memory_limit_mb": in.WarpMemoryLimitMB}, nil
	})
	s.automation.Register("servers.mesh.configure_memory_guard", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in serverMeshMemoryGuardInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, err := s.ConfigureServerMeshMemoryGuard(ctx, in.ServerID, in.WarpMemoryLimitMB, in.RestartService, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"operation": op}, nil
	})

	// 11. interconnect.cleanups.retry
	s.automation.RegisterValidator("interconnect.cleanups.retry", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectIDInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.ID <= 0 {
			return nil, errors.New("缺少待清理记录 ID")
		}
		return map[string]any{"id": in.ID}, nil
	})
	s.automation.Register("interconnect.cleanups.retry", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in interconnectIDInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		cleanups, err := s.store.ListMeshCloudCleanups(ctx, false)
		if err != nil {
			return nil, err
		}
		for _, item := range cleanups {
			if item.ID == in.ID {
				if err := s.executeMeshCloudCleanup(ctx, item); err != nil {
					return nil, err
				}
				return map[string]any{"id": item.ID, "status": "done"}, nil
			}
		}
		return nil, errors.New("未找到对应的待清理云端节点记录")
	})

	// 12. interconnect.links.probe
	s.automation.RegisterValidator("interconnect.links.probe", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in meshLinkProbeInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.SourceServerID <= 0 || in.TargetServerID <= 0 || in.SourceServerID == in.TargetServerID {
			return nil, errors.New("请提供不同的源服务器和目标服务器")
		}
		if !p.AllowsInt64("server_ids", in.SourceServerID) || !p.AllowsInt64("server_ids", in.TargetServerID) {
			return nil, errors.New("缺少两端服务器权限")
		}
		return map[string]any{"source_server_id": in.SourceServerID, "target_server_id": in.TargetServerID}, nil
	})
	s.automation.Register("interconnect.links.probe", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in meshLinkProbeInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		op, err := s.ProbeCFMeshLink(ctx, &p, in.SourceServerID, in.TargetServerID, in.StepID, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"operation": op}, nil
	})

	// 12b. interconnect.links.latency_test
	s.automation.RegisterValidator("interconnect.links.latency_test", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in meshLinkLatencyInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		if in.SourceServerID <= 0 || in.TargetServerID <= 0 || in.SourceServerID == in.TargetServerID {
			return nil, errors.New("请选择两台不同的服务器")
		}
		if !p.AllowsInt64("server_ids", in.SourceServerID) || !p.AllowsInt64("server_ids", in.TargetServerID) {
			return nil, errors.New("缺少两端服务器权限")
		}
		return map[string]any{"source_server_id": in.SourceServerID, "target_server_id": in.TargetServerID}, nil
	})
	s.automation.Register("interconnect.links.latency_test", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in meshLinkLatencyInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		return s.TestCFMeshPeerLatency(ctx, &p, in.SourceServerID, in.TargetServerID, in.SampleCount, in.Bidirectional)
	})

	// 13. proxy_paths.steps.interconnect.update
	s.automation.RegisterValidator("proxy_paths.steps.interconnect.update", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in stepInterconnectUpdateInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		preflight, err := s.EvaluateCFMeshStepEligibility(ctx, &p, in.StepID, in.NetworkID)
		if err != nil {
			return nil, err
		}
		if in.Enabled && !preflight.Eligible {
			return nil, errors.New(firstNonEmptyString(preflight.Reason, "当前连接段不满足 CF Mesh 启用条件"))
		}
		return map[string]any{"step_id": in.StepID, "enabled": in.Enabled, "preflight": preflight}, nil
	})
	s.automation.Register("proxy_paths.steps.interconnect.update", func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		var in stepInterconnectUpdateInput
		if err := strictAutomationInput(raw, &in); err != nil {
			return nil, err
		}
		return s.UpdateStepCFMeshInterconnect(ctx, &p, in.StepID, in.Enabled, in.NetworkID, in.VerifyBeforeSwitch, p.Name)
	})
}

func (s *Server) apiInterconnect(w http.ResponseWriter, r *http.Request) {
	p, _ := apiPrincipal(r)
	parts := pathParts(r.URL.Path, "/api/v1/interconnect/")
	if len(parts) == 0 {
		v2Error(w, r, 404, "not_found", "未知的互联网络路径")
		return
	}

	execWrite := func(capName string, input any, summary string) {
		if _, ok := s.capabilities.Authorize(p, capName); !ok {
			v2Error(w, r, 403, "capability_denied", "没有管理权限")
			return
		}
		raw, err := json.Marshal(input)
		if err != nil {
			v2Error(w, r, 400, "invalid_input", err.Error())
			return
		}
		reqID := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if reqID == "" {
			reqID = newMeshOperationID()
		}
		result, err := s.applyConfirmedChangeset(r.Context(), p, []automation.OperationRequest{{Capability: capName, Input: raw, ResourceRefs: json.RawMessage(`{}`)}}, fmt.Sprintf("interconnect:%s:%s", capName, reqID), summary)
		if err != nil {
			v2HandleError(w, r, err)
			return
		}
		if result == nil || result.Status != model.ChangesetSucceeded {
			v2Error(w, r, 409, "changeset_not_applied", "操作未应用，请检查参数或审批状态")
			return
		}
		v2Write(w, r, 200, result.Result, nil)
	}

	switch parts[0] {
	case "networks":
		if len(parts) == 1 {
			if r.Method == http.MethodGet {
				if _, ok := s.capabilities.Authorize(p, "interconnect.networks.list"); !ok {
					v2Error(w, r, 403, "capability_denied", "没有读取权限")
					return
				}
				val, err := s.interconnectNetworksOverview(r.Context())
				if err != nil {
					v2HandleError(w, r, err)
					return
				}
				v2Write(w, r, 200, val, nil)
				return
			}
			if r.Method == http.MethodPost {
				var in interconnectNetworkInput
				if !decodeV2(w, r, &in) {
					return
				}
				execWrite("interconnect.networks.create", in, "创建互联网络")
				return
			}
		} else if len(parts) == 2 {
			id, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || id <= 0 {
				v2Error(w, r, 400, "invalid_id", "无效的网络 ID")
				return
			}
			switch r.Method {
			case http.MethodPatch:
				var in interconnectNetworkInput
				if !decodeV2(w, r, &in) {
					return
				}
				in.ID = id
				execWrite("interconnect.networks.update", in, "更新互联网络")
				return
			case http.MethodDelete:
				execWrite("interconnect.networks.delete", interconnectIDInput{ID: id}, "删除互联网络")
				return
			}
		} else if len(parts) == 3 && parts[2] == "check" && r.Method == http.MethodPost {
			id, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || id <= 0 {
				v2Error(w, r, 400, "invalid_id", "无效的网络 ID")
				return
			}
			var body struct {
				Apply bool `json:"apply"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			execWrite("interconnect.networks.check", interconnectIDInput{ID: id, Apply: body.Apply}, "检查互联网络配置")
			return
		}

	case "servers":
		if len(parts) == 1 && r.Method == http.MethodGet {
			if _, ok := s.capabilities.Authorize(p, "servers.mesh.list"); !ok {
				v2Error(w, r, 403, "capability_denied", "没有读取权限")
				return
			}
			val, err := s.interconnectServersOverview(r.Context(), p)
			if err != nil {
				v2HandleError(w, r, err)
				return
			}
			v2Write(w, r, 200, val, nil)
			return
		}
		if len(parts) == 2 && parts[1] == "batch-activate" && r.Method == http.MethodPost {
			var in serverMeshBatchActivateInput
			if !decodeV2(w, r, &in) {
				return
			}
			execWrite("servers.mesh.batch_activate", in, "批量激活 CF Mesh")
			return
		}
		if len(parts) == 2 && parts[1] == "batch-upgrade-client" && r.Method == http.MethodPost {
			var in serverMeshBatchUpgradeClientInput
			if !decodeV2(w, r, &in) {
				return
			}
			execWrite("servers.mesh.batch_upgrade_client", in, "批量升级 CF Mesh 客户端")
			return
		}
		if len(parts) >= 2 {
			serverID, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || serverID <= 0 {
				v2Error(w, r, 400, "invalid_id", "无效的服务器 ID")
				return
			}
			if len(parts) == 2 && r.Method == http.MethodGet {
				if _, ok := s.capabilities.Authorize(p, "servers.mesh.get"); !ok {
					v2Error(w, r, 403, "capability_denied", "没有读取权限")
					return
				}
				if !p.AllowsInt64("server_ids", serverID) {
					v2Error(w, r, 403, "forbidden", "无权查看该服务器")
					return
				}
				val, err := s.interconnectServerDetailForPrincipal(r.Context(), &p, serverID)
				if err != nil {
					v2HandleError(w, r, err)
					return
				}
				v2Write(w, r, 200, val, nil)
				return
			}
			if len(parts) == 3 && r.Method == http.MethodPost {
				switch parts[2] {
				case "activate":
					var body struct {
						NetworkID int64 `json:"network_id"`
					}
					if !decodeV2(w, r, &body) {
						return
					}
					execWrite("servers.mesh.activate", serverMeshActivateInput{ServerID: serverID, NetworkID: body.NetworkID}, "激活服务器 CF Mesh")
					return
				case "retry":
					execWrite("servers.mesh.retry", serverMeshActionInput{ServerID: serverID}, "重试激活服务器 CF Mesh")
					return
				case "check":
					execWrite("servers.mesh.check", serverMeshActionInput{ServerID: serverID}, "检测服务器 CF Mesh 状态")
					return
				case "deactivate":
					var body struct {
						ForceDisablePaths bool `json:"force_disable_paths"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					execWrite("servers.mesh.deactivate", serverMeshActionInput{ServerID: serverID, ForceDisablePaths: body.ForceDisablePaths}, "停用服务器 CF Mesh")
					return
				case "remove":
					var body struct {
						ForceDisablePaths bool `json:"force_disable_paths"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					execWrite("servers.mesh.remove", serverMeshActionInput{ServerID: serverID, ForceDisablePaths: body.ForceDisablePaths}, "移除服务器 CF Mesh 注册")
					return
				case "upgrade-client":
					var body struct {
						Channel           string `json:"channel,omitempty"`
						WarpMemoryLimitMB *int   `json:"warp_memory_limit_mb,omitempty"`
						RestartService    bool   `json:"restart_service,omitempty"`
					}
					if !decodeV2(w, r, &body) {
						return
					}
					execWrite("servers.mesh.upgrade_client", serverMeshUpgradeClientInput{
						ServerID:          serverID,
						Channel:           body.Channel,
						WarpMemoryLimitMB: body.WarpMemoryLimitMB,
						RestartService:    body.RestartService,
					}, "切换通道并升级 CF Mesh 客户端")
					return
				case "memory-guard":
					var body struct {
						WarpMemoryLimitMB int  `json:"warp_memory_limit_mb"`
						RestartService    bool `json:"restart_service,omitempty"`
					}
					if !decodeV2(w, r, &body) {
						return
					}
					execWrite("servers.mesh.configure_memory_guard", serverMeshMemoryGuardInput{
						ServerID:          serverID,
						WarpMemoryLimitMB: body.WarpMemoryLimitMB,
						RestartService:    body.RestartService,
					}, "配置 warp-svc 内存上限保护")
					return
				}
			}
		}

	case "operations":
		if len(parts) == 1 && r.Method == http.MethodGet {
			if _, ok := s.capabilities.Authorize(p, "interconnect.operations.list"); !ok {
				v2Error(w, r, 403, "capability_denied", "没有读取权限")
				return
			}
			serverID, _ := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			raw, _ := json.Marshal(meshOperationsListInput{ServerID: serverID, Limit: limit})
			val, err := s.queryInterconnect(r.Context(), p, "interconnect.operations.list", raw)
			if err != nil {
				v2HandleError(w, r, err)
				return
			}
			v2Write(w, r, 200, val, nil)
			return
		}
		if len(parts) == 2 && r.Method == http.MethodGet {
			if _, ok := s.capabilities.Authorize(p, "interconnect.operations.list"); !ok {
				v2Error(w, r, 403, "capability_denied", "没有读取权限")
				return
			}
			op, err := s.store.GetMeshOperation(r.Context(), parts[1])
			if err != nil {
				v2HandleError(w, r, err)
				return
			}
			if op == nil {
				v2Error(w, r, 404, "not_found", "操作记录不存在")
				return
			}
			if op.ServerID > 0 && !p.AllowsInt64("server_ids", op.ServerID) {
				v2Error(w, r, 403, "forbidden", "无权查看该操作记录")
				return
			}
			v2Write(w, r, 200, map[string]any{"operation": op}, nil)
			return
		}

	case "cleanups":
		if len(parts) == 1 && r.Method == http.MethodGet {
			if _, ok := s.capabilities.Authorize(p, "interconnect.networks.list"); !ok {
				v2Error(w, r, 403, "capability_denied", "没有读取权限")
				return
			}
			items, err := s.store.ListMeshCloudCleanups(r.Context(), false)
			if err != nil {
				v2HandleError(w, r, err)
				return
			}
			filtered := make([]model.MeshCloudCleanup, 0, len(items))
			for _, item := range items {
				if item.ServerID != nil && *item.ServerID > 0 && !p.AllowsInt64("server_ids", *item.ServerID) {
					continue
				}
				filtered = append(filtered, item)
			}
			v2Write(w, r, 200, map[string]any{"cleanups": filtered}, nil)
			return
		}
		if len(parts) == 3 && parts[2] == "retry" && r.Method == http.MethodPost {
			id, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || id <= 0 {
				v2Error(w, r, 400, "invalid_id", "无效的待清理记录 ID")
				return
			}
			execWrite("interconnect.cleanups.retry", interconnectIDInput{ID: id}, "重试云端节点清理")
			return
		}

	case "links":
		if len(parts) == 2 && parts[1] == "probe" && r.Method == http.MethodPost {
			var in meshLinkProbeInput
			if !decodeV2(w, r, &in) {
				return
			}
			execWrite("interconnect.links.probe", in, "验证 CF Mesh 真实协议连接")
			return
		}
		if len(parts) == 2 && parts[1] == "latency" && r.Method == http.MethodPost {
			var in meshLinkLatencyInput
			if !decodeV2(w, r, &in) {
				return
			}
			execWrite("interconnect.links.latency_test", in, "测试 CF Mesh 节点间连接延迟")
			return
		}

	case "steps":
		if len(parts) >= 2 {
			stepID, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || stepID <= 0 {
				v2Error(w, r, 400, "invalid_id", "无效的连接段 ID")
				return
			}
			if len(parts) == 3 && parts[2] == "preflight" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
				if _, ok := s.capabilities.Authorize(p, "proxy_paths.steps.interconnect.preflight"); !ok {
					v2Error(w, r, 403, "capability_denied", "没有读取权限")
					return
				}
				netID, _ := strconv.ParseInt(r.URL.Query().Get("network_id"), 10, 64)
				if r.Method == http.MethodPost {
					var body struct {
						NetworkID int64 `json:"network_id"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					if body.NetworkID > 0 {
						netID = body.NetworkID
					}
				}
				val, err := s.EvaluateCFMeshStepEligibility(r.Context(), &p, stepID, netID)
				if err != nil {
					v2HandleError(w, r, err)
					return
				}
				v2Write(w, r, 200, val, nil)
				return
			}
			if len(parts) == 2 && r.Method == http.MethodPatch {
				var body struct {
					Enabled            bool  `json:"enabled"`
					NetworkID          int64 `json:"network_id"`
					VerifyBeforeSwitch bool  `json:"verify_before_switch"`
				}
				if !decodeV2(w, r, &body) {
					return
				}
				execWrite("proxy_paths.steps.interconnect.update", stepInterconnectUpdateInput{
					StepID:             stepID,
					Enabled:            body.Enabled,
					NetworkID:          body.NetworkID,
					VerifyBeforeSwitch: body.VerifyBeforeSwitch,
				}, "更新代理连接段 CF Mesh 配置")
				return
			}
		}
	}

	v2Error(w, r, 405, "method_not_allowed", "不支持的请求方法或路径")
}
