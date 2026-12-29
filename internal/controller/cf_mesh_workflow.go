package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

const (
	interconnectTokenPurpose = "interconnect-network-token"
	cfMeshCleanupInterval    = 2 * time.Minute
)

func (s *Server) cfMeshClientForNetwork(net model.InterconnectNetwork) (*cloudflareMeshClient, error) {
	if strings.TrimSpace(net.TokenEncrypted) == "" {
		return nil, errors.New("互联网络尚未配置专用 Cloudflare API Token")
	}
	token, err := security.DecryptSecret(s.sessionSecret, interconnectTokenPurpose, net.TokenEncrypted)
	if err != nil {
		return nil, fmt.Errorf("解密互联网络 API Token 失败: %w", err)
	}
	baseURL := strings.TrimSpace(s.cfMeshAPIBase)
	if baseURL == "" {
		baseURL = strings.TrimSpace(s.dnsEndpoints.cloudflare)
	}
	return newCloudflareMeshClient(token, baseURL), nil
}

func (s *Server) encryptInterconnectToken(plain string) (string, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return "", nil
	}
	return security.EncryptSecret(s.sessionSecret, interconnectTokenPurpose, plain)
}

func (s *Server) CheckInterconnectNetwork(ctx context.Context, networkID int64, apply bool) (CFMeshAccountCheckResult, *model.InterconnectNetwork, error) {
	net, err := s.store.GetInterconnectNetwork(ctx, networkID)
	if err != nil {
		return CFMeshAccountCheckResult{}, nil, err
	}
	if net == nil {
		return CFMeshAccountCheckResult{}, nil, errors.New("互联网络不存在")
	}
	client, err := s.cfMeshClientForNetwork(*net)
	if err != nil {
		return CFMeshAccountCheckResult{Error: err.Error()}, net, err
	}
	checkRes, checkErr := client.inspectAndApplyAccountSetup(ctx, *net, apply)
	nowTime := time.Now().UTC()
	net.LastCheckedAt = &nowTime
	net.ManagedScope = checkRes.ManagedScope
	switch {
	case len(checkRes.Conflicts) > 0:
		net.Status = model.InterconnectNetworkStatusConflict
		net.LastError = checkRes.Error
	case checkErr != nil:
		net.Status = model.InterconnectNetworkStatusError
		net.LastError = checkRes.Error
	case checkRes.Ready:
		net.Status = model.InterconnectNetworkStatusReady
		net.LastError = ""
	default:
		net.Status = model.InterconnectNetworkStatusPending
		net.LastError = ""
	}
	updated, updateErr := s.store.UpdateInterconnectNetwork(ctx, *net)
	if updateErr != nil {
		return checkRes, net, updateErr
	}
	s.publishRealtime("settings", "servers")
	return checkRes, &updated, checkErr
}

// StartCFMeshWorker reconciles interrupted Mesh operations after Controller
// restarts and retries failed cloud node cleanups so orphaned CF nodes are
// never forgotten.
func (s *Server) StartCFMeshWorker(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(cfMeshCleanupInterval)
		defer ticker.Stop()
		s.reconcileCFMeshOnWake(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.reconcileCFMeshOnWake(ctx)
			case <-s.cfMeshWake:
				s.reconcileCFMeshOnWake(ctx)
			}
		}
	}()
}

func (s *Server) wakeCFMeshWorker() {
	if s.cfMeshWake == nil {
		return
	}
	select {
	case s.cfMeshWake <- struct{}{}:
	default:
	}
}

func (s *Server) reconcileCFMeshOnWake(ctx context.Context) {
	// 1. Retry pending/failed cloud cleanups.
	cleanups, err := s.store.ListMeshCloudCleanups(ctx, false)
	if err == nil {
		for _, item := range cleanups {
			_ = s.executeMeshCloudCleanup(ctx, item)
		}
	}
	// 2. Resume active/waiting operations when their Agent is online or task finished.
	ops, err := s.store.ListActiveMeshOperations(ctx)
	if err != nil {
		return
	}
	for _, op := range ops {
		s.resumeMeshOperationIfReady(ctx, op)
	}
}

func (s *Server) executeMeshCloudCleanup(ctx context.Context, item model.MeshCloudCleanup) error {
	if item.Status == "done" {
		return nil
	}
	net, err := s.store.GetInterconnectNetwork(ctx, item.NetworkID)
	if err != nil || net == nil {
		return s.store.UpdateMeshCloudCleanup(ctx, item.ID, "failed", item.Attempts+1, "互联网络配置已不存在，无法自动撤销云端节点")
	}
	client, err := s.cfMeshClientForNetwork(*net)
	if err != nil {
		return s.store.UpdateMeshCloudCleanup(ctx, item.ID, "failed", item.Attempts+1, err.Error())
	}
	if err := client.deleteWarpConnector(ctx, net.AccountID, item.CFNodeID); err != nil {
		// Treat already-deleted (404) as cleaned up.
		if !strings.Contains(strings.ToLower(err.Error()), "404") && !strings.Contains(strings.ToLower(err.Error()), "not found") {
			return s.store.UpdateMeshCloudCleanup(ctx, item.ID, "failed", item.Attempts+1, err.Error())
		}
	}
	if err := s.store.UpdateMeshCloudCleanup(ctx, item.ID, "done", item.Attempts+1, ""); err != nil {
		return err
	}
	if item.ServerID != nil && *item.ServerID > 0 {
		if m, _ := s.store.GetServerMeshMember(ctx, *item.ServerID); m != nil && m.PendingCloudCleanup && m.CFNodeID == item.CFNodeID {
			m.PendingCloudCleanup = false
			m.CFNodeID = ""
			_, _ = s.store.UpsertServerMeshMember(ctx, *m)
		}
	}
	return nil
}

func (s *Server) resumeMeshOperationIfReady(ctx context.Context, op model.MeshOperation) {
	if op.ServerID <= 0 {
		return
	}
	// If waiting on a dispatched Agent task, check if that task already reached terminal state.
	if op.AgentTaskID > 0 {
		task, err := s.store.GetTask(ctx, op.AgentTaskID)
		if err == nil && task != nil {
			if task.Status == "succeeded" || task.Status == "failed" || task.Status == "rollback_failed" {
				s.handleCFMeshTaskResult(ctx, *task, task.Status, task.ResultJSON)
				return
			}
			// Still running or queued.
			return
		}
		if errors.Is(err, sql.ErrNoRows) {
			s.failMeshOperation(ctx, op, "关联的 Agent 任务已丢失或被清理，请重试", "", op.Stage, true)
			return
		}
		return
	}
	// If waiting for Agent to come online, check online status and advance.
	if op.Status == model.MeshOperationStatusWaiting || op.Status == model.MeshOperationStatusPending {
		srv, err := s.store.GetServer(ctx, op.ServerID)
		if err != nil || srv == nil || srv.Status != model.ServerOnline {
			return
		}
		switch op.Kind {
		case model.MeshOperationKindActivate:
			s.advanceActivateOperation(ctx, op)
		case model.MeshOperationKindDeactivate:
			s.dispatchDeactivateTask(ctx, op)
		case model.MeshOperationKindRemove:
			s.dispatchRemoveTask(ctx, op)
		}
	}
}

func cfMeshServerNodeName(serverID, networkID int64) string {
	return fmt.Sprintf("oboard-srv-%d-net-%d", serverID, networkID)
}

func newMeshOperationID() string {
	tok, err := security.RandomToken(12)
	if err != nil || tok == "" {
		return fmt.Sprintf("mop_%d", time.Now().UnixNano())
	}
	return "mop_" + tok
}

func (s *Server) markMeshConfigDirty(ctx context.Context, serverIDs ...int64) {
	if len(serverIDs) == 0 {
		return
	}
	rev, err := s.store.RoutingCacheRevision(ctx)
	if err != nil {
		return
	}
	if _, err := s.store.MarkConfigurationSyncPending(ctx, rev, serverIDs); err == nil {
		s.signalConfigurationReconcile()
	}
}

func appendOpStep(op *model.MeshOperation, stage, status, message, errMsg string) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for i := range op.Steps {
		if op.Steps[i].Stage == stage {
			op.Steps[i].Status = status
			if message != "" {
				op.Steps[i].Message = message
			}
			op.Steps[i].Error = errMsg
			if status == "succeeded" || status == "failed" || status == "skipped" {
				op.Steps[i].CompletedAt = nowStr
			}
			return
		}
	}
	step := model.MeshOperationStep{
		Stage:     stage,
		Status:    status,
		Message:   message,
		Error:     errMsg,
		StartedAt: nowStr,
	}
	if status == "succeeded" || status == "failed" || status == "skipped" {
		step.CompletedAt = nowStr
	}
	op.Steps = append(op.Steps, step)
}

var (
	errCFMeshCreateNodeUncertain = errors.New("创建云端节点超时或状态未知，待对账")
	errCFMeshCreateNodeAmbiguous = errors.New("云端节点对账未找到唯一匹配，已停止自动创建")
)

func opStepHasStatus(op model.MeshOperation, stage, status string) bool {
	for _, st := range op.Steps {
		if st.Stage == stage && st.Status == status {
			return true
		}
	}
	return false
}

func isUncertainCloudCreateError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, hint := range []string{"timeout", "deadline exceeded", "eof", "connection reset", "http 502", "http 503", "http 504", "http 524"} {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

func (s *Server) StartServerMeshActivation(ctx context.Context, serverID, networkID int64, actor string) (model.MeshOperation, error) {
	return s.startServerMeshActivation(ctx, serverID, networkID, actor, false)
}

func (s *Server) RetryServerMeshActivation(ctx context.Context, serverID int64, actor string) (model.MeshOperation, error) {
	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if member == nil || member.NetworkID == 0 {
		return model.MeshOperation{}, errors.New("该服务器尚未选择互联网络，请先执行激活")
	}
	return s.startServerMeshActivation(ctx, serverID, member.NetworkID, actor, true)
}

func (s *Server) startServerMeshActivation(ctx context.Context, serverID, networkID int64, actor string, retryMode bool) (model.MeshOperation, error) {
	s.cfMeshMu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			s.cfMeshMu.Unlock()
		}
	}
	defer unlock()

	if deleting, err := s.store.HasServerDeletion(ctx, serverID); err != nil {
		return model.MeshOperation{}, err
	} else if deleting {
		return model.MeshOperation{}, store.ErrServerDeleting
	}
	srv, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	netCfg, err := s.store.GetInterconnectNetwork(ctx, networkID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if netCfg == nil {
		return model.MeshOperation{}, errors.New("互联网络不存在")
	}
	if !netCfg.TokenConfigured {
		return model.MeshOperation{}, errors.New("互联网络尚未配置专用 Cloudflare API Token")
	}
	if !netCfg.ManagedScope.TOSAccepted {
		return model.MeshOperation{}, errors.New("请先在互联网络配置中确认 Cloudflare 官方客户端条款")
	}
	if !serverSupportsCapability(*srv, model.AgentCapabilityCFMesh) {
		return model.MeshOperation{}, errors.New("请先更新对应服务器的 Agent")
	}
	if !serverSupportsCapability(*srv, model.AgentCapabilityCFMeshInstaller) {
		if serverSupportsCapability(*srv, model.AgentCapabilityStealthActive) {
			return model.MeshOperation{}, errors.New(cfMeshInstallerStealthReason)
		}
		return model.MeshOperation{}, errors.New("安装组件待升级：请先升级该服务器的 Agent 以部署 oboard-cf-mesh-installer 安装服务")
	}

	// Enforce single in-progress activation per (network_id, server_id).
	if activeOp, err := s.store.GetActiveMeshActivation(ctx, networkID, serverID); err != nil {
		return model.MeshOperation{}, err
	} else if activeOp != nil {
		return model.MeshOperation{}, fmt.Errorf("该服务器在此互联网络中已有进行中的激活任务（%s，阶段：%s），请等待完成后再操作", activeOp.ID, activeOp.Stage)
	}

	existing, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	// First version: one server belongs to at most one interconnect network.
	if existing != nil && existing.NetworkID != 0 && existing.NetworkID != networkID && existing.ActivationState != model.MeshActivationInactive {
		return model.MeshOperation{}, fmt.Errorf("服务器已加入其他互联网络（ID=%d），第一版不支持同机多组织注册，请先移除原注册", existing.NetworkID)
	}
	if retryMode && existing != nil && existing.FailureCode == model.CFMeshFailureCreateNodeAmbiguous {
		return model.MeshOperation{}, errors.New("上次创建节点超时后对账未找到唯一匹配节点，已停止自动重试；请在 Cloudflare 核对节点状态后再重新激活")
	}

	gen := int64(1)
	cfNodeID := ""
	cfNodeName := cfMeshServerNodeName(serverID, networkID)
	initialStage := model.MeshStageEnvCheck
	cleanupState := ""
	initialSteps := []model.MeshOperationStep{}
	if existing != nil {
		gen = existing.ConfigGeneration + 1
		if existing.NetworkID == networkID && existing.CFNodeID != "" {
			cfNodeID = existing.CFNodeID
		}
		if existing.CFNodeName != "" {
			cfNodeName = existing.CFNodeName
		}
		if retryMode && existing.NetworkID == networkID {
			switch {
			case existing.FailureCode == model.CFMeshFailureFetchTokenFailed && cfNodeID != "":
				// Token fetch failed after cloud node was persisted: ONLY re-fetch token!
				initialStage = model.MeshStageFetchToken
				nowStr := time.Now().UTC().Format(time.RFC3339)
				initialSteps = []model.MeshOperationStep{
					{Stage: model.MeshStageEnvCheck, Status: "skipped", Message: "已通过环境检查，直接重试获取节点凭据", StartedAt: nowStr, CompletedAt: nowStr},
					{Stage: model.MeshStageInstall, Status: "skipped", Message: "客户端已就绪，跳过重复安装", StartedAt: nowStr, CompletedAt: nowStr},
					{Stage: model.MeshStageCreateNode, Status: "skipped", Message: "复用已持久化节点 " + cfNodeID, StartedAt: nowStr, CompletedAt: nowStr},
				}
			case existing.FailureCode == model.CFMeshFailureCreateNodeUncertain:
				// Create timed out with uncertain outcome: reconcile ONLY, never create blindly!
				initialStage = model.MeshStageCreateNode
				cleanupState = "reconcile_only"
				nowStr := time.Now().UTC().Format(time.RFC3339)
				initialSteps = []model.MeshOperationStep{
					{Stage: model.MeshStageEnvCheck, Status: "skipped", Message: "已通过环境检查，执行云端节点对账", StartedAt: nowStr, CompletedAt: nowStr},
					{Stage: model.MeshStageInstall, Status: "skipped", Message: "客户端已就绪，跳过重复安装", StartedAt: nowStr, CompletedAt: nowStr},
				}
			}
		}
	}

	member := model.ServerMeshMember{
		ServerID:         serverID,
		NetworkID:        networkID,
		DesiredState:     model.MeshDesiredActive,
		ActivationState:  model.MeshActivationActivating,
		CFNodeID:         cfNodeID,
		CFNodeName:       cfNodeName,
		ConfigGeneration: gen,
		ConnectionState:  model.MeshConnectionUnknown,
		DistroSupported:  true,
		LastError:        "",
		FailureCode:      "",
		FailedStage:      "",
		Retryable:        false,
	}
	if existing != nil {
		member.ActualIdentity = existing.ActualIdentity
		member.MeshIP = existing.MeshIP
		member.MeshIPv6 = existing.MeshIPv6
		member.MeshInterface = existing.MeshInterface
		member.ClientVersion = existing.ClientVersion
		member.ConnectionState = existing.ConnectionState
		member.RouteVerified = existing.RouteVerified
		member.DNSVerified = existing.DNSVerified
		member.LastReportedAt = existing.LastReportedAt
	}
	if _, err := s.store.UpsertServerMeshMember(ctx, member); err != nil {
		return model.MeshOperation{}, err
	}

	op := model.MeshOperation{
		ID:           newMeshOperationID(),
		Kind:         model.MeshOperationKindActivate,
		NetworkID:    networkID,
		ServerID:     serverID,
		Stage:        initialStage,
		Status:       model.MeshOperationStatusRunning,
		CFNodeID:     cfNodeID,
		CleanupState: cleanupState,
		AttemptCount: 1,
		CreatedBy:    actor,
		Steps:        initialSteps,
	}
	if srv.Status != model.ServerOnline {
		op.Stage = model.MeshStageWaitingAgent
		op.Status = model.MeshOperationStatusWaiting
		op.LastError = "Agent 当前离线，已进入等待状态，上线后自动继续激活"
		appendOpStep(&op, model.MeshStageWaitingAgent, "waiting", op.LastError, "")
		saved, saveErr := s.store.UpsertMeshOperation(ctx, op)
		s.publishRealtime("servers")
		return saved, saveErr
	}

	saved, err := s.store.UpsertMeshOperation(ctx, op)
	if err != nil {
		return model.MeshOperation{}, err
	}
	// Release cfMeshMu before advanceActivateOperation so slow Cloudflare HTTP
	// calls never stall unrelated servers' CF Mesh operations.
	unlock()
	s.advanceActivateOperation(ctx, saved)
	latest, _ := s.store.GetMeshOperation(ctx, saved.ID)
	if latest != nil {
		return *latest, nil
	}
	return saved, nil
}

func (s *Server) advanceActivateOperation(ctx context.Context, op model.MeshOperation) {
	srv, err := s.store.GetServer(ctx, op.ServerID)
	if err != nil || srv == nil {
		s.failMeshOperation(ctx, op, "服务器不存在", "", op.Stage, false)
		return
	}
	net, err := s.store.GetInterconnectNetwork(ctx, op.NetworkID)
	if err != nil || net == nil {
		s.failMeshOperation(ctx, op, "互联网络不存在", "", op.Stage, false)
		return
	}
	if srv.Status != model.ServerOnline {
		op.Stage = model.MeshStageWaitingAgent
		op.Status = model.MeshOperationStatusWaiting
		op.LastError = "Agent 当前离线，等待恢复上线后继续"
		appendOpStep(&op, model.MeshStageWaitingAgent, "waiting", op.LastError, "")
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		s.publishRealtime("servers")
		return
	}

	switch op.Stage {
	case model.MeshStageWaitingAgent, "", model.MeshStageEnvCheck:
		op.Stage = model.MeshStageEnvCheck
		op.Status = model.MeshOperationStatusRunning
		appendOpStep(&op, model.MeshStageEnvCheck, "running", "正在检查系统、架构、权限与已有 WARP 冲突", "")
		payload := model.CFMeshManageTaskPayload{
			OperationID:  op.ID,
			Action:       model.CFMeshActionEnvCheck,
			NetworkID:    net.ID,
			Organization: net.Organization,
			MeshCIDR:     net.MeshCIDR,
		}
		task, err := s.queueAgentTask(ctx, srv.ID, model.AgentTaskTypeCFMeshManage, payload, 0)
		if err != nil {
			s.failMeshOperation(ctx, op, "下发环境检查任务失败: "+err.Error(), "", model.MeshStageEnvCheck, true)
			return
		}
		op.AgentTaskID = task.ID
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		s.publishRealtime("servers")

	case model.MeshStageInstall:
		channel, _ := normalizeCFMeshChannel(net.ManagedScope.ClientChannel)
		installMsg := "正在检查依赖并安装官方 Cloudflare 客户端"
		if channel == model.CFMeshChannelBeta {
			installMsg += "（Beta 通道）"
		}
		appendOpStep(&op, model.MeshStageInstall, "running", installMsg, "")
		payload := model.CFMeshManageTaskPayload{
			OperationID:       op.ID,
			Action:            model.CFMeshActionInstall,
			NetworkID:         net.ID,
			Organization:      net.Organization,
			CFNodeID:          op.CFNodeID,
			MeshCIDR:          net.MeshCIDR,
			ClientChannel:     channel,
			ApplyMemoryGuard:  net.ManagedScope.WarpMemoryLimitMB > 0,
			WarpMemoryLimitMB: net.ManagedScope.WarpMemoryLimitMB,
		}
		task, err := s.queueAgentTask(ctx, srv.ID, model.AgentTaskTypeCFMeshManage, payload, 0)
		if err != nil {
			s.failMeshOperation(ctx, op, "下发客户端安装任务失败: "+err.Error(), model.CFMeshFailureInstallFailed, model.MeshStageInstall, true)
			return
		}
		op.AgentTaskID = task.ID
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		s.publishRealtime("servers")

	case model.MeshStageCreateNode:
		reconcileOnly := op.CleanupState == "reconcile_only"
		if !reconcileOnly && !opStepHasStatus(op, model.MeshStageInstall, "succeeded") {
			errMsg := "客户端尚未完成安装与校验，拒绝提前创建云端节点"
			appendOpStep(&op, model.MeshStageCreateNode, "failed", "", errMsg)
			s.failMeshOperation(ctx, op, errMsg, model.CFMeshFailureInstallFailed, model.MeshStageInstall, true)
			return
		}
		stepMsg := "正在核对或创建 Cloudflare Mesh 独立节点"
		if reconcileOnly {
			stepMsg = "上次创建超时，正在仅对账 Cloudflare 云端节点（不重复创建）"
		}
		appendOpStep(&op, model.MeshStageCreateNode, "running", stepMsg, "")
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		client, err := s.cfMeshClientForNetwork(*net)
		if err != nil {
			appendOpStep(&op, model.MeshStageCreateNode, "failed", "", err.Error())
			s.failMeshOperation(ctx, op, err.Error(), model.CFMeshFailureCreateNodeFailed, model.MeshStageCreateNode, true)
			return
		}
		nodeID, _, err := s.ensureCFMeshCloudNode(ctx, client, *net, op.ServerID, op.CFNodeID, reconcileOnly)
		if err != nil {
			appendOpStep(&op, model.MeshStageCreateNode, "failed", "", err.Error())
			code := model.CFMeshFailureCreateNodeFailed
			retryable := true
			switch {
			case errors.Is(err, errCFMeshCreateNodeAmbiguous):
				code = model.CFMeshFailureCreateNodeAmbiguous
				retryable = false
			case errors.Is(err, errCFMeshCreateNodeUncertain):
				code = model.CFMeshFailureCreateNodeUncertain
				retryable = true
			}
			s.failMeshOperation(ctx, op, err.Error(), code, model.MeshStageCreateNode, retryable)
			return
		}
		// Persist node ID immediately BEFORE entering the separate fetch_token
		// stage so any token fetch failure retries against the exact same node.
		op.CFNodeID = nodeID
		op.CleanupState = ""
		if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
			member.CFNodeID = nodeID
			member.CFNodeName = cfMeshServerNodeName(op.ServerID, net.ID)
			_, _ = s.store.UpsertServerMeshMember(ctx, *member)
		}
		appendOpStep(&op, model.MeshStageCreateNode, "succeeded", "已就绪独立节点 "+nodeID, "")
		op.Stage = model.MeshStageFetchToken
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		s.advanceActivateOperation(ctx, op)

	case model.MeshStageFetchToken, model.MeshStageRegister:
		if strings.TrimSpace(op.CFNodeID) == "" {
			op.Stage = model.MeshStageCreateNode
			_, _ = s.store.UpsertMeshOperation(ctx, op)
			s.advanceActivateOperation(ctx, op)
			return
		}
		op.Stage = model.MeshStageFetchToken
		appendOpStep(&op, model.MeshStageFetchToken, "running", "正在获取该节点独立的 Connector Token", "")
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		client, err := s.cfMeshClientForNetwork(*net)
		if err != nil {
			appendOpStep(&op, model.MeshStageFetchToken, "failed", "", err.Error())
			s.failMeshOperation(ctx, op, err.Error(), model.CFMeshFailureFetchTokenFailed, model.MeshStageFetchToken, true)
			return
		}
		connectorToken, err := client.getWarpConnectorToken(ctx, net.AccountID, op.CFNodeID)
		if err != nil {
			appendOpStep(&op, model.MeshStageFetchToken, "failed", "", err.Error())
			s.failMeshOperation(ctx, op, "获取节点注册凭据失败: "+err.Error(), model.CFMeshFailureFetchTokenFailed, model.MeshStageFetchToken, true)
			return
		}
		appendOpStep(&op, model.MeshStageFetchToken, "succeeded", "已获取节点独立注册凭据（已脱敏保护）", "")
		op.Stage = model.MeshStageRegister
		appendOpStep(&op, model.MeshStageRegister, "running", "正在执行无交互节点注册", "")
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		s.dispatchRegisterTask(ctx, op, *srv, *net, connectorToken)

	case model.MeshStageConnect:
		appendOpStep(&op, model.MeshStageConnect, "running", "正在建立连接并核验实际路由与主控连通性", "")
		gen := int64(1)
		if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
			gen = member.ConfigGeneration
		}
		payload := model.CFMeshManageTaskPayload{
			OperationID:       op.ID,
			Action:            model.CFMeshActionConnect,
			NetworkID:         net.ID,
			Organization:      net.Organization,
			CFNodeID:          op.CFNodeID,
			MeshCIDR:          net.MeshCIDR,
			ConfigGeneration:  gen,
			ApplyMemoryGuard:  net.ManagedScope.WarpMemoryLimitMB > 0,
			WarpMemoryLimitMB: net.ManagedScope.WarpMemoryLimitMB,
		}
		task, err := s.queueAgentTask(ctx, srv.ID, model.AgentTaskTypeCFMeshManage, payload, 0)
		if err != nil {
			s.failMeshOperation(ctx, op, "下发建连核验任务失败: "+err.Error(), model.CFMeshFailureRouteVerification, model.MeshStageConnect, true)
			return
		}
		op.AgentTaskID = task.ID
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		s.publishRealtime("servers")
	}
}

func (s *Server) dispatchRegisterTask(ctx context.Context, op model.MeshOperation, srv model.Server, net model.InterconnectNetwork, connectorToken string) {
	gen := int64(1)
	if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
		gen = member.ConfigGeneration
	}
	payload := model.CFMeshManageTaskPayload{
		OperationID:      op.ID,
		Action:           model.CFMeshActionRegister,
		NetworkID:        net.ID,
		Organization:     net.Organization,
		CFNodeID:         op.CFNodeID,
		MeshCIDR:         net.MeshCIDR,
		ConnectorToken:   connectorToken,
		AcceptTOS:        net.ManagedScope.TOSAccepted,
		ConfigGeneration: gen,
	}
	task, err := s.queueAgentTask(ctx, srv.ID, model.AgentTaskTypeCFMeshManage, payload, 0)
	if err != nil {
		appendOpStep(&op, model.MeshStageRegister, "failed", "", err.Error())
		s.failMeshOperation(ctx, op, "下发节点注册任务失败: "+err.Error(), model.CFMeshFailureRegisterFailed, model.MeshStageRegister, true)
		return
	}
	op.AgentTaskID = task.ID
	_, _ = s.store.UpsertMeshOperation(ctx, op)
	s.publishRealtime("servers")
}

func (s *Server) ensureCFMeshCloudNode(ctx context.Context, client *cloudflareMeshClient, netCfg model.InterconnectNetwork, serverID int64, existingNodeID string, reconcileOnly bool) (string, bool, error) {
	if strings.TrimSpace(existingNodeID) != "" {
		if node, err := client.getWarpConnector(ctx, netCfg.AccountID, existingNodeID); err == nil && node != nil && node.ID != "" && node.DeletedAt == "" {
			return node.ID, false, nil
		}
	}
	// Reconcile by deterministic node name before creating a new one so API
	// timeouts or Controller restarts never produce duplicate CF nodes.
	nodeName := cfMeshServerNodeName(serverID, netCfg.ID)
	findUnique := func() (string, int, error) {
		list, err := client.listWarpConnectors(ctx, netCfg.AccountID)
		if err != nil {
			return "", 0, err
		}
		var matches []string
		for _, item := range list {
			if strings.EqualFold(strings.TrimSpace(item.Name), nodeName) && item.ID != "" && item.DeletedAt == "" {
				matches = append(matches, item.ID)
			}
		}
		if len(matches) == 1 {
			return matches[0], 1, nil
		}
		return "", len(matches), nil
	}

	matchID, matchCount, listErr := findUnique()
	if listErr != nil {
		return "", false, fmt.Errorf("%w: 核对 Cloudflare 现有节点列表失败: %v", errCFMeshCreateNodeUncertain, listErr)
	}
	if matchCount == 1 {
		return matchID, false, nil
	}
	if matchCount > 1 {
		return "", false, fmt.Errorf("%w: Cloudflare 存在 %d 个同名节点（%s），请先清理重复节点", errCFMeshCreateNodeAmbiguous, matchCount, nodeName)
	}
	if reconcileOnly {
		return "", false, fmt.Errorf("%w: 上次创建超时后对账未找到唯一匹配节点（%s），已停止自动创建", errCFMeshCreateNodeAmbiguous, nodeName)
	}

	created, err := client.createWarpConnector(ctx, netCfg.AccountID, nodeName)
	if err != nil {
		// Reconcile immediately after a failed create in case Cloudflare
		// committed the node before the response was lost.
		if recID, recCount, recErr := findUnique(); recErr == nil {
			if recCount == 1 {
				return recID, false, nil
			}
			if recCount > 1 {
				return "", false, fmt.Errorf("%w: 创建异常后对账发现 %d 个同名节点（%s）", errCFMeshCreateNodeAmbiguous, recCount, nodeName)
			}
		}
		if isUncertainCloudCreateError(err) {
			return "", false, fmt.Errorf("%w: 创建 CF Mesh 节点超时或响应未知（%v），重试将仅执行云端对账而不重复创建", errCFMeshCreateNodeUncertain, err)
		}
		return "", false, fmt.Errorf("创建 CF Mesh 节点失败: %w", err)
	}
	if strings.TrimSpace(created.ID) == "" {
		return "", false, fmt.Errorf("%w: cloudflare API 返回空节点 ID", errCFMeshCreateNodeUncertain)
	}
	return created.ID, true, nil
}

func (s *Server) handleCFMeshTaskResult(ctx context.Context, task model.AgentTask, status, resultJSON string) {
	defer s.tasks.notifyTaskDone(task.ID)
	// Always scrub connector_token from stored agent_tasks.payload_json once
	// the task finishes so sensitive registration material never sits in DB history.
	if task.Type == model.AgentTaskTypeCFMeshManage && strings.Contains(task.PayloadJSON, "connector_token") {
		_ = s.scrubTaskPayloadInStore(ctx, task.ID, task.PayloadJSON)
	}

	if task.Type == model.AgentTaskTypeProbeMeshLink {
		s.handleProbeMeshLinkResult(ctx, task, status, resultJSON)
		return
	}
	if task.Type != model.AgentTaskTypeCFMeshManage {
		return
	}

	var res model.CFMeshManageTaskResult
	_ = json.Unmarshal([]byte(resultJSON), &res)

	// Update member snapshot from any returned telemetry.
	s.applyCFMeshResultToMember(ctx, task.ServerID, res)

	if strings.TrimSpace(res.OperationID) == "" {
		var reqPayload model.CFMeshManageTaskPayload
		if json.Unmarshal([]byte(task.PayloadJSON), &reqPayload) == nil {
			res.OperationID = reqPayload.OperationID
		}
	}
	if strings.TrimSpace(res.OperationID) == "" {
		s.publishRealtime("servers")
		return
	}

	// Atomically claim this task result for the operation under cfMeshMu so a
	// concurrent reconcileCFMeshOnWake tick cannot double-advance the same task.
	s.cfMeshMu.Lock()
	op, err := s.store.GetMeshOperation(ctx, res.OperationID)
	if err != nil || op == nil ||
		op.Status == model.MeshOperationStatusSucceeded ||
		op.Status == model.MeshOperationStatusFailed ||
		op.Status == model.MeshOperationStatusCancelled ||
		(op.AgentTaskID > 0 && op.AgentTaskID != task.ID) {
		s.cfMeshMu.Unlock()
		return
	}
	op.AgentTaskID = 0
	if saved, saveErr := s.store.UpsertMeshOperation(ctx, *op); saveErr == nil {
		op = &saved
	}
	s.cfMeshMu.Unlock()
	if err != nil || op == nil {
		return
	}
	op.AgentTaskID = 0

	switch op.Kind {
	case model.MeshOperationKindActivate:
		if status != "succeeded" || !res.OK {
			errMsg := firstNonEmptyString(res.Error, res.ConflictReason, res.UnsupportedReason, "CF Mesh 激活阶段失败")
			failureCode, retryable := classifyCFMeshTaskFailure(op.Stage, res)
			appendOpStep(op, op.Stage, "failed", "", errMsg)
			s.failMeshOperation(ctx, *op, errMsg, failureCode, op.Stage, retryable)
			return
		}
		switch op.Stage {
		case model.MeshStageEnvCheck:
			appendOpStep(op, model.MeshStageEnvCheck, "succeeded", "环境与冲突检查通过", "")
			op.Stage = model.MeshStageInstall
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			s.advanceActivateOperation(ctx, *op)
		case model.MeshStageInstall:
			msg := strings.TrimSpace("官方客户端已就绪 " + firstNonEmptyString(res.PackageName, "") + " " + res.ClientVersion)
			appendOpStep(op, model.MeshStageInstall, "succeeded", msg, "")
			op.Stage = model.MeshStageCreateNode
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			s.advanceActivateOperation(ctx, *op)
		case model.MeshStageRegister:
			appendOpStep(op, model.MeshStageRegister, "succeeded", "无交互节点注册已完成", "")
			op.CleanupState = ""
			op.Stage = model.MeshStageConnect
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			s.advanceActivateOperation(ctx, *op)
		case model.MeshStageConnect:
			appendOpStep(op, model.MeshStageConnect, "succeeded", "连接已建立，Mesh 地址 "+res.MeshIP, "")
			appendOpStep(op, model.MeshStageVerifyState, "succeeded", "本机身份、实际策略路由与主控连通核验通过", "")
			nowTime := time.Now().UTC()
			op.Stage = model.MeshStageCompleted
			op.Status = model.MeshOperationStatusSucceeded
			op.LastError = ""
			op.FailureCode = ""
			op.FailedStage = ""
			op.Retryable = false
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				member.ActivationState = model.MeshActivationActive
				member.DesiredState = model.MeshDesiredActive
				member.ConnectionState = model.MeshConnectionConnected
				member.MeshIP = res.MeshIP
				member.MeshIPv6 = res.MeshIPv6
				member.MeshInterface = res.InterfaceName
				member.ClientVersion = res.ClientVersion
				member.ActualIdentity = formatMeshIdentity(res.Organization, res.DeviceID)
				member.RouteVerified = res.RouteVerified
				member.DNSVerified = res.DNSVerified
				member.LastReportedAt = &nowTime
				member.LastCheckedAt = &nowTime
				member.LastError = ""
				member.FailureCode = ""
				member.FailedStage = ""
				member.Retryable = false
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
			s.publishRealtime("servers", "topology")
		}

	case model.MeshOperationKindDeactivate:
		nowTime := time.Now().UTC()
		if status != "succeeded" || !res.OK {
			errMsg := firstNonEmptyString(res.Error, "停用 CF Mesh 失败")
			appendOpStep(op, "disconnect", "failed", "", errMsg)
			op.Status = model.MeshOperationStatusFailed
			op.LastError = errMsg
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				member.LastError = errMsg
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
		} else {
			appendOpStep(op, "disconnect", "succeeded", "已断开本机 CF Mesh 客户端（保留节点身份）", "")
			op.Stage = model.MeshStageCompleted
			op.Status = model.MeshOperationStatusSucceeded
			op.LastError = ""
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				member.ActivationState = model.MeshActivationDisabled
				member.DesiredState = model.MeshDesiredDisabled
				member.ConnectionState = model.MeshConnectionDisconnected
				member.RouteVerified = false
				member.LastCheckedAt = &nowTime
				member.LastError = ""
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
		}
		s.publishRealtime("servers", "topology")

	case model.MeshOperationKindRemove:
		nowTime := time.Now().UTC()
		if status != "succeeded" || !res.OK {
			errMsg := firstNonEmptyString(res.Error, "移除本机 CF Mesh 注册失败")
			appendOpStep(op, "remove", "failed", "", errMsg)
			op.Status = model.MeshOperationStatusFailed
			op.LastError = errMsg
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			s.publishRealtime("servers")
			return
		}
		appendOpStep(op, "remove", "succeeded", "本机注册已删除", "")
		// Revoke cloud node if still present.
		if op.CFNodeID != "" {
			if err := s.revokeCloudNodeOrEnqueue(ctx, op.NetworkID, op.ServerID, op.CFNodeID, "remove_registration"); err != nil {
				op.CleanupState = "failed"
				op.LastError = "本机已移除，但云端节点清理失败，已加入待清理列表: " + err.Error()
			} else {
				op.CleanupState = "done"
			}
		}
		op.Stage = model.MeshStageCompleted
		op.Status = model.MeshOperationStatusSucceeded
		op.CompletedAt = &nowTime
		_, _ = s.store.UpsertMeshOperation(ctx, *op)
		_ = s.store.DeleteServerMeshMember(ctx, op.ServerID)
		s.publishRealtime("servers", "topology")

	case model.MeshOperationKindUpgradeClient:
		nowTime := time.Now().UTC()
		if status != "succeeded" || !res.OK {
			errMsg := firstNonEmptyString(res.Error, res.ConflictReason, res.UnsupportedReason, "升级 CF Mesh 客户端失败")
			failureCode, retryable := classifyCFMeshTaskFailure(model.MeshStageUpgradeClient, res)
			appendOpStep(op, model.MeshStageUpgradeClient, "failed", "", errMsg)
			op.Stage = model.MeshStageFailed
			op.Status = model.MeshOperationStatusFailed
			op.LastError = errMsg
			op.FailureCode = failureCode
			op.FailedStage = model.MeshStageUpgradeClient
			op.Retryable = retryable
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				member.LastError = errMsg
				member.LastCheckedAt = &nowTime
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
		} else {
			msg := strings.TrimSpace(fmt.Sprintf("客户端已更新至 %s（通道：%s）", firstNonEmptyString(res.ClientVersion, "-"), firstNonEmptyString(res.ClientChannel, model.CFMeshChannelStable)))
			if res.WarpMemoryLimitMB > 0 {
				msg += fmt.Sprintf("，内存上限 %d MiB", res.WarpMemoryLimitMB)
			}
			appendOpStep(op, model.MeshStageUpgradeClient, "succeeded", msg, "")
			op.Stage = model.MeshStageCompleted
			op.Status = model.MeshOperationStatusSucceeded
			op.LastError = ""
			op.FailureCode = ""
			op.FailedStage = ""
			op.Retryable = false
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				if res.ClientVersion != "" {
					member.ClientVersion = res.ClientVersion
				}
				if res.ClientChannel != "" {
					member.ClientChannel = res.ClientChannel
				}
				member.WarpMemoryBytes = res.WarpMemoryBytes
				member.WarpRSSBytes = res.WarpRSSBytes
				member.WarpSwapBytes = res.WarpSwapBytes
				member.WarpMemoryLimitMB = res.WarpMemoryLimitMB
				if res.Connected {
					member.ConnectionState = model.MeshConnectionConnected
				}
				if res.MeshIP != "" {
					member.MeshIP = res.MeshIP
				}
				member.RouteVerified = res.RouteVerified
				member.DNSVerified = res.DNSVerified
				member.LastReportedAt = &nowTime
				member.LastCheckedAt = &nowTime
				member.LastError = ""
				member.FailureCode = ""
				member.FailedStage = ""
				member.Retryable = false
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
		}
		s.publishRealtime("servers")

	case model.MeshOperationKindConfigureMemoryGuard:
		nowTime := time.Now().UTC()
		if status != "succeeded" || !res.OK {
			errMsg := firstNonEmptyString(res.Error, res.ConflictReason, "配置 warp-svc 内存保护失败")
			failureCode, retryable := classifyCFMeshTaskFailure(model.MeshStageConfigureMemoryGuard, res)
			appendOpStep(op, model.MeshStageConfigureMemoryGuard, "failed", "", errMsg)
			op.Stage = model.MeshStageFailed
			op.Status = model.MeshOperationStatusFailed
			op.LastError = errMsg
			op.FailureCode = failureCode
			op.FailedStage = model.MeshStageConfigureMemoryGuard
			op.Retryable = retryable
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				member.LastError = errMsg
				member.LastCheckedAt = &nowTime
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
		} else {
			msg := "已关闭 warp-svc 内存上限保护"
			if res.WarpMemoryLimitMB > 0 {
				msg = fmt.Sprintf("已启用 warp-svc 内存上限保护（%d MiB）", res.WarpMemoryLimitMB)
			}
			appendOpStep(op, model.MeshStageConfigureMemoryGuard, "succeeded", msg, "")
			op.Stage = model.MeshStageCompleted
			op.Status = model.MeshOperationStatusSucceeded
			op.LastError = ""
			op.FailureCode = ""
			op.FailedStage = ""
			op.Retryable = false
			op.CompletedAt = &nowTime
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
			if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
				member.WarpMemoryBytes = res.WarpMemoryBytes
				member.WarpRSSBytes = res.WarpRSSBytes
				member.WarpSwapBytes = res.WarpSwapBytes
				member.WarpMemoryLimitMB = res.WarpMemoryLimitMB
				if res.Connected {
					member.ConnectionState = model.MeshConnectionConnected
				}
				member.RouteVerified = res.RouteVerified
				member.DNSVerified = res.DNSVerified
				member.LastReportedAt = &nowTime
				member.LastCheckedAt = &nowTime
				member.LastError = ""
				_, _ = s.store.UpsertServerMeshMember(ctx, *member)
			}
		}
		s.publishRealtime("servers")
	}
}

func classifyCFMeshTaskFailure(stage string, res model.CFMeshManageTaskResult) (string, bool) {
	if code := strings.TrimSpace(res.FailureCode); code != "" {
		return code, res.Retryable
	}
	if res.ConflictReason != "" {
		return model.CFMeshFailureConflict, false
	}
	if res.UnsupportedReason != "" {
		return model.CFMeshFailureUnsupportedSystem, false
	}
	if strings.Contains(res.Error, "缺少 root 权限") {
		return model.CFMeshFailurePermissionDenied, false
	}
	switch stage {
	case model.MeshStageInstall:
		if len(res.MissingDependencies) > 0 || strings.Contains(res.Error, "缺少必要系统依赖") || strings.Contains(strings.ToLower(res.Error), "gpg") {
			return model.CFMeshFailureMissingDependency, true
		}
		return model.CFMeshFailureInstallFailed, true
	case model.MeshStageRegister:
		return model.CFMeshFailureRegisterFailed, true
	case model.MeshStageConnect, model.MeshStageVerifyState:
		return model.CFMeshFailureRouteVerification, true
	default:
		return "", false
	}
}

func (s *Server) failMeshOperation(ctx context.Context, op model.MeshOperation, errMsg, failureCode, failedStage string, retryable bool) {
	nowTime := time.Now().UTC()
	if failedStage == "" {
		failedStage = op.Stage
	}
	op.Status = model.MeshOperationStatusFailed
	op.Stage = model.MeshStageFailed
	op.LastError = errMsg
	op.FailureCode = strings.TrimSpace(failureCode)
	op.FailedStage = strings.TrimSpace(failedStage)
	op.Retryable = retryable
	op.CompletedAt = &nowTime

	// Preserve any already-persisted CFNodeID so retrying after fetch_token,
	// register_node, or connect failure reuses the same cloud node without churn.
	_, _ = s.store.UpsertMeshOperation(ctx, op)
	if member, _ := s.store.GetServerMeshMember(ctx, op.ServerID); member != nil {
		if member.ActivationState == model.MeshActivationActivating {
			member.ActivationState = model.MeshActivationError
		}
		member.LastError = errMsg
		member.FailureCode = op.FailureCode
		member.FailedStage = op.FailedStage
		member.Retryable = op.Retryable
		member.LastCheckedAt = &nowTime
		_, _ = s.store.UpsertServerMeshMember(ctx, *member)
	}
	s.publishRealtime("servers")
}

func (s *Server) revokeCloudNodeOrEnqueue(ctx context.Context, networkID, serverID int64, cfNodeID, reason string) error {
	net, err := s.store.GetInterconnectNetwork(ctx, networkID)
	if err != nil || net == nil {
		var srvPtr *int64
		if serverID > 0 {
			srvPtr = &serverID
		}
		_, _ = s.store.EnqueueMeshCloudCleanup(ctx, model.MeshCloudCleanup{
			NetworkID: networkID,
			ServerID:  srvPtr,
			CFNodeID:  cfNodeID,
			Reason:    reason,
			Status:    "failed",
			Attempts:  1,
			LastError: "互联网络不存在",
		})
		return errors.New("互联网络不存在")
	}
	client, err := s.cfMeshClientForNetwork(*net)
	if err == nil {
		err = client.deleteWarpConnector(ctx, net.AccountID, cfNodeID)
		if err != nil && (strings.Contains(strings.ToLower(err.Error()), "404") || strings.Contains(strings.ToLower(err.Error()), "not found")) {
			err = nil
		}
	}
	if err != nil {
		var srvPtr *int64
		if serverID > 0 {
			srvPtr = &serverID
		}
		_, _ = s.store.EnqueueMeshCloudCleanup(ctx, model.MeshCloudCleanup{
			NetworkID: networkID,
			ServerID:  srvPtr,
			CFNodeID:  cfNodeID,
			Reason:    reason,
			Status:    "pending",
			Attempts:  1,
			LastError: err.Error(),
		})
		if serverID > 0 {
			if m, _ := s.store.GetServerMeshMember(ctx, serverID); m != nil {
				m.PendingCloudCleanup = true
				_, _ = s.store.UpsertServerMeshMember(ctx, *m)
			}
		}
		s.wakeCFMeshWorker()
		return err
	}
	return nil
}

func (s *Server) applyCFMeshResultToMember(ctx context.Context, serverID int64, res model.CFMeshManageTaskResult) {
	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil || member == nil {
		return
	}
	nowTime := time.Now().UTC()
	if res.DistroSupported || res.UnsupportedReason != "" ||
		res.Action == model.CFMeshActionEnvCheck ||
		res.Action == model.CFMeshActionInstall ||
		res.Action == model.CFMeshActionStatus ||
		res.Action == model.CFMeshActionReconcile {
		member.DistroSupported = res.DistroSupported
		member.UnsupportedReason = res.UnsupportedReason
	}
	member.ConflictReason = res.ConflictReason
	if res.ClientVersion != "" {
		member.ClientVersion = res.ClientVersion
	}
	if res.ClientChannel != "" {
		member.ClientChannel = res.ClientChannel
	}
	if res.WarpMemoryBytes > 0 || res.Action == model.CFMeshActionStatus || res.Action == model.CFMeshActionReconcile || res.Action == model.CFMeshActionUpgradeClient || res.Action == model.CFMeshActionConfigureMemoryGuard {
		member.WarpMemoryBytes = res.WarpMemoryBytes
		member.WarpRSSBytes = res.WarpRSSBytes
		member.WarpSwapBytes = res.WarpSwapBytes
	}
	if res.WarpMemoryLimitMB > 0 || res.Action == model.CFMeshActionStatus || res.Action == model.CFMeshActionReconcile || res.Action == model.CFMeshActionUpgradeClient || res.Action == model.CFMeshActionConfigureMemoryGuard || res.Action == model.CFMeshActionConnect {
		member.WarpMemoryLimitMB = res.WarpMemoryLimitMB
	}
	if res.MeshIP != "" {
		member.MeshIP = res.MeshIP
	}
	if res.MeshIPv6 != "" {
		member.MeshIPv6 = res.MeshIPv6
	}
	if res.InterfaceName != "" {
		member.MeshInterface = res.InterfaceName
	}
	if res.Organization != "" || res.DeviceID != "" {
		member.ActualIdentity = formatMeshIdentity(res.Organization, res.DeviceID)
	}
	if res.Action == model.CFMeshActionStatus || res.Action == model.CFMeshActionReconcile || res.Action == model.CFMeshActionConnect || res.Action == model.CFMeshActionUpgradeClient || res.Action == model.CFMeshActionConfigureMemoryGuard {
		if res.Connected {
			member.ConnectionState = model.MeshConnectionConnected
		} else {
			member.ConnectionState = model.MeshConnectionDisconnected
		}
		member.RouteVerified = res.RouteVerified
		member.DNSVerified = res.DNSVerified
		member.LastReportedAt = &nowTime
	}
	member.LastCheckedAt = &nowTime
	if res.Error != "" {
		member.LastError = res.Error
	}
	_, _ = s.store.UpsertServerMeshMember(ctx, *member)
}

func (s *Server) recordCFMeshHealth(ctx context.Context, server *model.Server, report *model.CFMeshHealthReport) {
	if server == nil || report == nil || !report.Managed {
		return
	}
	member, err := s.store.GetServerMeshMember(ctx, server.ID)
	if err != nil || member == nil {
		return
	}
	nowTime := time.Now().UTC()
	prev := *member
	oldIP := member.MeshIP
	member.DistroSupported = report.DistroSupported
	member.UnsupportedReason = report.UnsupportedReason
	member.ConflictReason = report.ConflictReason
	if report.ClientVersion != "" {
		member.ClientVersion = report.ClientVersion
	}
	if report.ClientChannel != "" {
		member.ClientChannel = report.ClientChannel
	}
	member.WarpMemoryBytes = report.WarpMemoryBytes
	member.WarpRSSBytes = report.WarpRSSBytes
	member.WarpSwapBytes = report.WarpSwapBytes
	member.WarpMemoryLimitMB = report.WarpMemoryLimitMB
	if report.MeshIP != "" {
		member.MeshIP = report.MeshIP
	}
	if report.MeshIPv6 != "" {
		member.MeshIPv6 = report.MeshIPv6
	}
	if report.InterfaceName != "" {
		member.MeshInterface = report.InterfaceName
	}
	if report.Organization != "" || report.DeviceID != "" {
		member.ActualIdentity = formatMeshIdentity(report.Organization, report.DeviceID)
	}
	if report.Connected {
		member.ConnectionState = model.MeshConnectionConnected
	} else {
		member.ConnectionState = model.MeshConnectionDisconnected
	}
	member.RouteVerified = report.RouteVerified
	member.DNSVerified = report.DNSVerified
	if report.Error != "" {
		member.LastError = report.Error
	} else if report.Connected && report.RouteVerified {
		member.LastError = ""
		member.FailureCode = ""
		member.FailedStage = ""
		member.Retryable = false
	}
	memDelta := member.WarpMemoryBytes - prev.WarpMemoryBytes
	if memDelta < 0 {
		memDelta = -memDelta
	}
	memChangedSignificantly := (prev.WarpMemoryBytes == 0 && member.WarpMemoryBytes > 0) || memDelta >= 8*1024*1024
	stateChanged := member.DistroSupported != prev.DistroSupported ||
		member.UnsupportedReason != prev.UnsupportedReason ||
		member.ConflictReason != prev.ConflictReason ||
		member.ClientVersion != prev.ClientVersion ||
		member.ClientChannel != prev.ClientChannel ||
		member.WarpMemoryLimitMB != prev.WarpMemoryLimitMB ||
		memChangedSignificantly ||
		member.MeshIP != prev.MeshIP ||
		member.MeshIPv6 != prev.MeshIPv6 ||
		member.MeshInterface != prev.MeshInterface ||
		member.ActualIdentity != prev.ActualIdentity ||
		member.ConnectionState != prev.ConnectionState ||
		member.RouteVerified != prev.RouteVerified ||
		member.DNSVerified != prev.DNSVerified ||
		member.LastError != prev.LastError ||
		member.FailureCode != prev.FailureCode ||
		member.FailedStage != prev.FailedStage ||
		member.Retryable != prev.Retryable
	if !stateChanged && prev.LastReportedAt != nil && nowTime.Sub(*prev.LastReportedAt) < time.Minute {
		return
	}
	member.LastReportedAt = &nowTime
	// Notice: brief disconnect NEVER downgrades activation_state from active to inactive!
	_, _ = s.store.UpsertServerMeshMember(ctx, *member)

	// If a verified Mesh IP changed while active paths reference this server over
	// CF Mesh, mark affected servers dirty for controlled configuration sync.
	if oldIP != "" && member.MeshIP != "" && oldIP != member.MeshIP {
		refs, _ := s.FindServerMeshReferences(ctx, server.ID)
		if len(refs) > 0 {
			affected := map[int64]bool{server.ID: true}
			for _, ref := range refs {
				if ref.PathEnabled {
					affected[ref.SourceServerID] = true
					affected[ref.TargetServerID] = true
				}
			}
			ids := make([]int64, 0, len(affected))
			for id := range affected {
				ids = append(ids, id)
			}
			s.markMeshConfigDirty(ctx, ids...)
		}
	}
}

func (s *Server) DeactivateServerMesh(ctx context.Context, serverID int64, forceDisablePaths bool, actor string) (model.MeshOperation, []model.MeshStepReference, error) {
	s.cfMeshMu.Lock()
	defer s.cfMeshMu.Unlock()

	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, nil, err
	}
	if member == nil || member.ActivationState == model.MeshActivationInactive {
		return model.MeshOperation{}, nil, errors.New("该服务器尚未激活 CF Mesh")
	}
	refs, err := s.FindServerMeshReferences(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, nil, err
	}
	if len(refs) > 0 {
		if !forceDisablePaths {
			return model.MeshOperation{}, refs, fmt.Errorf("存在 %d 条引用该服务器 CF Mesh 的代理链路，请先解除引用或显式停用受影响链路（不会自动改回公网直连）", len(refs))
		}
		if err := s.disableReferencedMeshPaths(ctx, refs); err != nil {
			return model.MeshOperation{}, refs, err
		}
	}

	srv, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, nil, err
	}
	op := model.MeshOperation{
		ID:           newMeshOperationID(),
		Kind:         model.MeshOperationKindDeactivate,
		NetworkID:    member.NetworkID,
		ServerID:     serverID,
		Stage:        "disconnect",
		Status:       model.MeshOperationStatusRunning,
		CFNodeID:     member.CFNodeID,
		AttemptCount: 1,
		CreatedBy:    actor,
	}

	if srv.Status != model.ServerOnline {
		member.DesiredState = model.MeshDesiredDisabled
		member.ActivationState = model.MeshActivationDisablePending
		member.LastError = "服务器当前离线，停用待确认"
		_, _ = s.store.UpsertServerMeshMember(ctx, *member)
		op.Stage = model.MeshStageWaitingAgent
		op.Status = model.MeshOperationStatusWaiting
		op.LastError = "服务器离线，无法确认本机客户端已停止，上线后将自动完成停用确认"
		appendOpStep(&op, model.MeshStageWaitingAgent, "waiting", op.LastError, "")
		saved, saveErr := s.store.UpsertMeshOperation(ctx, op)
		s.publishRealtime("servers", "topology")
		return saved, refs, saveErr
	}

	member.DesiredState = model.MeshDesiredDisabled
	_, _ = s.store.UpsertServerMeshMember(ctx, *member)
	saved, err := s.store.UpsertMeshOperation(ctx, op)
	if err != nil {
		return model.MeshOperation{}, refs, err
	}
	s.dispatchDeactivateTask(ctx, saved)
	latest, _ := s.store.GetMeshOperation(ctx, saved.ID)
	if latest != nil {
		return *latest, refs, nil
	}
	return saved, refs, nil
}

func (s *Server) dispatchDeactivateTask(ctx context.Context, op model.MeshOperation) {
	net, _ := s.store.GetInterconnectNetwork(ctx, op.NetworkID)
	cidr := model.DefaultCFMeshCIDR
	org := ""
	if net != nil {
		cidr = net.MeshCIDR
		org = net.Organization
	}
	appendOpStep(&op, "disconnect", "running", "正在断开本机 CF Mesh 客户端", "")
	task, err := s.queueAgentTask(ctx, op.ServerID, model.AgentTaskTypeCFMeshManage, model.CFMeshManageTaskPayload{
		OperationID:  op.ID,
		Action:       model.CFMeshActionDisconnect,
		NetworkID:    op.NetworkID,
		Organization: org,
		CFNodeID:     op.CFNodeID,
		MeshCIDR:     cidr,
	}, 0)
	if err != nil {
		op.Status = model.MeshOperationStatusWaiting
		op.Stage = model.MeshStageWaitingAgent
		op.LastError = "下发停用任务失败，等待重试: " + err.Error()
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		return
	}
	op.AgentTaskID = task.ID
	op.Stage = "disconnect"
	op.Status = model.MeshOperationStatusRunning
	_, _ = s.store.UpsertMeshOperation(ctx, op)
	s.publishRealtime("servers")
}

func (s *Server) RemoveServerMesh(ctx context.Context, serverID int64, forceDisablePaths bool, actor string) (model.MeshOperation, []model.MeshStepReference, error) {
	s.cfMeshMu.Lock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			s.cfMeshMu.Unlock()
		}
	}
	defer unlock()

	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, nil, err
	}
	if member == nil {
		return model.MeshOperation{}, nil, errors.New("该服务器没有 CF Mesh 注册记录")
	}
	refs, err := s.FindServerMeshReferences(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, nil, err
	}
	if len(refs) > 0 {
		if !forceDisablePaths {
			return model.MeshOperation{}, refs, fmt.Errorf("存在 %d 条引用该服务器 CF Mesh 的代理链路，移除注册前请先解除引用或停用相关链路", len(refs))
		}
		if err := s.disableReferencedMeshPaths(ctx, refs); err != nil {
			return model.MeshOperation{}, refs, err
		}
	}

	srv, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, nil, err
	}
	op := model.MeshOperation{
		ID:           newMeshOperationID(),
		Kind:         model.MeshOperationKindRemove,
		NetworkID:    member.NetworkID,
		ServerID:     serverID,
		Stage:        "remove",
		Status:       model.MeshOperationStatusRunning,
		CFNodeID:     member.CFNodeID,
		AttemptCount: 1,
		CreatedBy:    actor,
	}

	if srv.Status != model.ServerOnline {
		// Offline server: persist removing state under lock, then release
		// cfMeshMu before performing Cloudflare HTTP revocation so other
		// servers are never blocked.
		cfNodeToRevoke := member.CFNodeID
		netID := member.NetworkID
		member.DesiredState = model.MeshDesiredRemoving
		member.ActivationState = model.MeshActivationRemoving
		member.LastError = "正在撤销云端节点身份，服务器离线，等待上线后完成本机清理"
		_, _ = s.store.UpsertServerMeshMember(ctx, *member)
		op.Stage = model.MeshStageWaitingAgent
		op.Status = model.MeshOperationStatusWaiting
		op.CFNodeID = ""
		op.LastError = member.LastError
		appendOpStep(&op, model.MeshStageWaitingAgent, "waiting", op.LastError, "")
		saved, saveErr := s.store.UpsertMeshOperation(ctx, op)
		unlock()
		if saveErr != nil {
			return saved, refs, saveErr
		}
		if cfNodeToRevoke != "" {
			if revokeErr := s.revokeCloudNodeOrEnqueue(ctx, netID, serverID, cfNodeToRevoke, "offline_remove_registration"); revokeErr != nil {
				saved.CleanupState = "failed"
			} else {
				saved.CleanupState = "done"
				if freshMem, _ := s.store.GetServerMeshMember(ctx, serverID); freshMem != nil {
					freshMem.CFNodeID = ""
					freshMem.LastError = "云端身份已撤销，服务器离线，等待上线后完成本机清理"
					_, _ = s.store.UpsertServerMeshMember(ctx, *freshMem)
				}
			}
			saved.LastError = "云端身份已触发撤销，服务器离线，等待上线后完成本机清理"
			saved, _ = s.store.UpsertMeshOperation(ctx, saved)
		}
		s.publishRealtime("servers", "topology")
		return saved, refs, nil
	}

	member.DesiredState = model.MeshDesiredRemoving
	member.ActivationState = model.MeshActivationRemoving
	_, _ = s.store.UpsertServerMeshMember(ctx, *member)
	saved, err := s.store.UpsertMeshOperation(ctx, op)
	unlock()
	if err != nil {
		return model.MeshOperation{}, refs, err
	}
	s.dispatchRemoveTask(ctx, saved)
	latest, _ := s.store.GetMeshOperation(ctx, saved.ID)
	if latest != nil {
		return *latest, refs, nil
	}
	return saved, refs, nil
}

func (s *Server) dispatchRemoveTask(ctx context.Context, op model.MeshOperation) {
	net, _ := s.store.GetInterconnectNetwork(ctx, op.NetworkID)
	cidr := model.DefaultCFMeshCIDR
	org := ""
	if net != nil {
		cidr = net.MeshCIDR
		org = net.Organization
	}
	appendOpStep(&op, "remove", "running", "正在移除本机 CF Mesh 注册与路由", "")
	task, err := s.queueAgentTask(ctx, op.ServerID, model.AgentTaskTypeCFMeshManage, model.CFMeshManageTaskPayload{
		OperationID:  op.ID,
		Action:       model.CFMeshActionRemove,
		NetworkID:    op.NetworkID,
		Organization: org,
		CFNodeID:     op.CFNodeID,
		MeshCIDR:     cidr,
	}, 0)
	if err != nil {
		op.Status = model.MeshOperationStatusWaiting
		op.Stage = model.MeshStageWaitingAgent
		op.LastError = "下发移除任务失败，等待重试: " + err.Error()
		_, _ = s.store.UpsertMeshOperation(ctx, op)
		return
	}
	op.AgentTaskID = task.ID
	op.Stage = "remove"
	op.Status = model.MeshOperationStatusRunning
	_, _ = s.store.UpsertMeshOperation(ctx, op)
	s.publishRealtime("servers")
}

func (s *Server) CheckServerMeshStatus(ctx context.Context, serverID int64) (model.AgentTask, error) {
	srv, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return model.AgentTask{}, err
	}
	if !serverSupportsCapability(*srv, model.AgentCapabilityCFMesh) {
		return model.AgentTask{}, errors.New("请先更新对应服务器的 Agent")
	}
	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.AgentTask{}, err
	}
	cidr := model.DefaultCFMeshCIDR
	org := ""
	var netID int64
	nodeID := ""
	if member != nil {
		netID = member.NetworkID
		nodeID = member.CFNodeID
		if net, _ := s.store.GetInterconnectNetwork(ctx, member.NetworkID); net != nil {
			cidr = net.MeshCIDR
			org = net.Organization
		}
	}
	return s.queueAgentTask(ctx, serverID, model.AgentTaskTypeCFMeshManage, model.CFMeshManageTaskPayload{
		Action:       model.CFMeshActionStatus,
		NetworkID:    netID,
		Organization: org,
		CFNodeID:     nodeID,
		MeshCIDR:     cidr,
	}, 0)
}

func normalizeCFMeshChannel(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", model.CFMeshChannelStable:
		return model.CFMeshChannelStable, nil
	case model.CFMeshChannelBeta:
		return model.CFMeshChannelBeta, nil
	default:
		return "", fmt.Errorf("不支持的 CF Mesh 客户端通道 %q（仅支持 stable 或 beta）", strings.TrimSpace(raw))
	}
}

func validateCFMeshMemoryLimitMB(limitMB int) error {
	if limitMB == 0 {
		return nil
	}
	if limitMB < model.CFMeshMemoryLimitMinMB || limitMB > model.CFMeshMemoryLimitMaxMB {
		return fmt.Errorf("warp-svc 内存上限须为 0（关闭）或 %d-%d MiB", model.CFMeshMemoryLimitMinMB, model.CFMeshMemoryLimitMaxMB)
	}
	return nil
}

func (s *Server) UpgradeServerMeshClient(ctx context.Context, serverID int64, channel string, memoryLimitMB *int, restartService bool, actor string) (model.MeshOperation, error) {
	srv, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if srv.Status != model.ServerOnline {
		return model.MeshOperation{}, errors.New("服务器当前离线，请待 Agent 上线后再升级 Cloudflare 客户端")
	}
	if !serverSupportsCapability(*srv, model.AgentCapabilityCFMesh) || !serverSupportsCapability(*srv, model.AgentCapabilityCFMeshClientManage) {
		return model.MeshOperation{}, errors.New("该服务器的 Agent 版本不支持 CF Mesh 客户端通道切换与升级，请先升级 Agent")
	}
	if !serverSupportsCapability(*srv, model.AgentCapabilityCFMeshInstaller) {
		if serverSupportsCapability(*srv, model.AgentCapabilityStealthActive) {
			return model.MeshOperation{}, errors.New(cfMeshInstallerStealthReason)
		}
		return model.MeshOperation{}, errors.New("安装组件待升级：请先升级该服务器的 Agent 以部署 oboard-cf-mesh-installer 服务")
	}
	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if member == nil || member.ActivationState == model.MeshActivationInactive {
		return model.MeshOperation{}, errors.New("该服务器尚未激活 CF Mesh")
	}
	net, _ := s.store.GetInterconnectNetwork(ctx, member.NetworkID)
	cidr := model.DefaultCFMeshCIDR
	org := member.Organization
	effectiveChannel := strings.TrimSpace(channel)
	if net != nil {
		cidr = net.MeshCIDR
		org = net.Organization
		if effectiveChannel == "" {
			effectiveChannel = net.ManagedScope.ClientChannel
		}
	}
	normalizedChannel, err := normalizeCFMeshChannel(effectiveChannel)
	if err != nil {
		return model.MeshOperation{}, err
	}
	applyGuard := false
	guardLimit := 0
	if memoryLimitMB != nil {
		if err := validateCFMeshMemoryLimitMB(*memoryLimitMB); err != nil {
			return model.MeshOperation{}, err
		}
		applyGuard = true
		guardLimit = *memoryLimitMB
	}

	op := model.MeshOperation{
		ID:           newMeshOperationID(),
		Kind:         model.MeshOperationKindUpgradeClient,
		NetworkID:    member.NetworkID,
		ServerID:     serverID,
		Stage:        model.MeshStageUpgradeClient,
		Status:       model.MeshOperationStatusRunning,
		CFNodeID:     member.CFNodeID,
		AttemptCount: 1,
		CreatedBy:    actor,
	}
	msg := fmt.Sprintf("正在切换至 %s 通道并更新 Cloudflare 客户端", normalizedChannel)
	if applyGuard {
		if guardLimit > 0 {
			msg += fmt.Sprintf("，同步配置内存上限 %d MiB", guardLimit)
		} else {
			msg += "，同步关闭内存上限保护"
		}
	}
	appendOpStep(&op, model.MeshStageUpgradeClient, "running", msg, "")
	saved, err := s.store.UpsertMeshOperation(ctx, op)
	if err != nil {
		return model.MeshOperation{}, err
	}
	task, err := s.queueAgentTask(ctx, serverID, model.AgentTaskTypeCFMeshManage, model.CFMeshManageTaskPayload{
		OperationID:       saved.ID,
		Action:            model.CFMeshActionUpgradeClient,
		NetworkID:         member.NetworkID,
		Organization:      org,
		CFNodeID:          member.CFNodeID,
		MeshCIDR:          cidr,
		ClientChannel:     normalizedChannel,
		ApplyMemoryGuard:  applyGuard,
		WarpMemoryLimitMB: guardLimit,
		RestartService:    restartService,
	}, 0)
	if err != nil {
		s.failMeshOperation(ctx, saved, "下发客户端升级任务失败: "+err.Error(), model.CFMeshFailureInstallFailed, model.MeshStageUpgradeClient, true)
		return model.MeshOperation{}, err
	}
	saved.AgentTaskID = task.ID
	saved, _ = s.store.UpsertMeshOperation(ctx, saved)
	s.publishRealtime("servers")
	return saved, nil
}

func (s *Server) ConfigureServerMeshMemoryGuard(ctx context.Context, serverID int64, limitMB int, restartService bool, actor string) (model.MeshOperation, error) {
	if err := validateCFMeshMemoryLimitMB(limitMB); err != nil {
		return model.MeshOperation{}, err
	}
	srv, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if srv.Status != model.ServerOnline {
		return model.MeshOperation{}, errors.New("服务器当前离线，请待 Agent 上线后再配置 warp-svc 内存保护")
	}
	if !serverSupportsCapability(*srv, model.AgentCapabilityCFMesh) || !serverSupportsCapability(*srv, model.AgentCapabilityCFMeshClientManage) {
		return model.MeshOperation{}, errors.New("该服务器的 Agent 版本不支持配置 warp-svc 内存保护，请先升级 Agent")
	}
	member, err := s.store.GetServerMeshMember(ctx, serverID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if member == nil || member.ActivationState == model.MeshActivationInactive {
		return model.MeshOperation{}, errors.New("该服务器尚未激活 CF Mesh")
	}
	net, _ := s.store.GetInterconnectNetwork(ctx, member.NetworkID)
	cidr := model.DefaultCFMeshCIDR
	org := member.Organization
	if net != nil {
		cidr = net.MeshCIDR
		org = net.Organization
	}

	op := model.MeshOperation{
		ID:           newMeshOperationID(),
		Kind:         model.MeshOperationKindConfigureMemoryGuard,
		NetworkID:    member.NetworkID,
		ServerID:     serverID,
		Stage:        model.MeshStageConfigureMemoryGuard,
		Status:       model.MeshOperationStatusRunning,
		CFNodeID:     member.CFNodeID,
		AttemptCount: 1,
		CreatedBy:    actor,
	}
	msg := "正在移除 warp-svc 内存上限保护"
	if limitMB > 0 {
		msg = fmt.Sprintf("正在配置 warp-svc 内存上限保护（%d MiB）", limitMB)
	}
	appendOpStep(&op, model.MeshStageConfigureMemoryGuard, "running", msg, "")
	saved, err := s.store.UpsertMeshOperation(ctx, op)
	if err != nil {
		return model.MeshOperation{}, err
	}
	task, err := s.queueAgentTask(ctx, serverID, model.AgentTaskTypeCFMeshManage, model.CFMeshManageTaskPayload{
		OperationID:       saved.ID,
		Action:            model.CFMeshActionConfigureMemoryGuard,
		NetworkID:         member.NetworkID,
		Organization:      org,
		CFNodeID:          member.CFNodeID,
		MeshCIDR:          cidr,
		ApplyMemoryGuard:  true,
		WarpMemoryLimitMB: limitMB,
		RestartService:    restartService,
	}, 0)
	if err != nil {
		s.failMeshOperation(ctx, saved, "下发内存保护任务失败: "+err.Error(), model.CFMeshFailureInstallFailed, model.MeshStageConfigureMemoryGuard, true)
		return model.MeshOperation{}, err
	}
	saved.AgentTaskID = task.ID
	saved, _ = s.store.UpsertMeshOperation(ctx, saved)
	s.publishRealtime("servers")
	return saved, nil
}

func (s *Server) disableReferencedMeshPaths(ctx context.Context, refs []model.MeshStepReference) error {
	seen := map[int64]bool{}
	affectedServers := map[int64]bool{}
	for _, ref := range refs {
		if !ref.PathEnabled || seen[ref.PathID] {
			continue
		}
		seen[ref.PathID] = true
		path, err := s.store.GetProxyPath(ctx, ref.PathID)
		if err != nil {
			continue
		}
		path.Enabled = false
		if err := s.store.UpdateProxyPath(ctx, path); err != nil {
			return err
		}
		affectedServers[ref.SourceServerID] = true
		affectedServers[ref.TargetServerID] = true
	}
	if len(affectedServers) > 0 {
		ids := make([]int64, 0, len(affectedServers))
		for id := range affectedServers {
			ids = append(ids, id)
		}
		s.markMeshConfigDirty(ctx, ids...)
	}
	return nil
}

// FindServerMeshReferences inspects ALL proxy paths (enabled, disabled, and
// pending deployments) to find every segment using CF Mesh involving serverID.
func (s *Server) FindServerMeshReferences(ctx context.Context, serverID int64) ([]model.MeshStepReference, error) {
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, err
	}
	return collectServerMeshReferences(data, serverID), nil
}

func collectServerMeshReferences(data store.FullRoutingConfig, serverID int64) []model.MeshStepReference {
	inbounds := map[int64]model.Inbound{}
	for _, in := range data.Inbounds {
		inbounds[in.ID] = in
	}
	paths := map[int64]model.ProxyPath{}
	for _, p := range data.ProxyPaths {
		paths[p.ID] = p
	}
	resolvedPaths := core.ResolveProxyPathNames(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, data.ExternalOutbounds)
	resolvedNames := map[int64]string{}
	for _, rp := range resolvedPaths {
		resolvedNames[rp.ID] = rp.Name
	}
	stepsByPath := map[int64][]model.ProxyPathStep{}
	for _, st := range data.ProxyPathSteps {
		stepsByPath[st.PathID] = append(stepsByPath[st.PathID], st)
	}
	refs := []model.MeshStepReference{}
	for pathID, steps := range stepsByPath {
		p, ok := paths[pathID]
		if !ok {
			continue
		}
		core.SortProxyPathSteps(steps)
		var prevServerID int64
		if p.InboundID > 0 {
			if root, ok := inbounds[p.InboundID]; ok {
				prevServerID = root.ServerID
			}
		}
		for _, step := range steps {
			var targetServerID int64
			if step.ServerID != nil {
				targetServerID = *step.ServerID
			} else if step.InboundID != nil {
				if in, ok := inbounds[*step.InboundID]; ok {
					targetServerID = in.ServerID
				}
			}
			ic, hasIC := core.ParseStepInterconnect(step.ConfigJSON)
			if hasIC && ic.Type == model.InterconnectProviderCloudflareMesh {
				if serverID == 0 || prevServerID == serverID || targetServerID == serverID {
					refs = append(refs, model.MeshStepReference{
						PathID:         p.ID,
						PathName:       firstNonEmptyString(resolvedNames[p.ID], p.Name, fmt.Sprintf("路径 #%d", p.ID)),
						PathEnabled:    p.Enabled,
						StepID:         step.ID,
						Position:       step.Position,
						SourceServerID: prevServerID,
						TargetServerID: targetServerID,
						NetworkID:      ic.NetworkID,
					})
				}
			}
			if targetServerID > 0 {
				prevServerID = targetServerID
			}
		}
	}
	return refs
}

func (s *Server) handleProbeMeshLinkResult(ctx context.Context, task model.AgentTask, status, resultJSON string) {
	var payload model.ProbeMeshLinkTaskPayload
	_ = json.Unmarshal([]byte(task.PayloadJSON), &payload)
	// Pure network latency measurements must not alter protocol verification state.
	if strings.EqualFold(strings.TrimSpace(payload.Mode), "latency") {
		return
	}
	var res model.ProbeMeshLinkTaskResult
	_ = json.Unmarshal([]byte(resultJSON), &res)

	probeStatus := "failed"
	if status == "succeeded" && res.OK && res.ProtocolVerified {
		probeStatus = "ok"
	}
	errMsg := res.Error
	if probeStatus != "ok" && errMsg == "" {
		errMsg = "CF Mesh 真实协议连接验证失败"
	}
	_, _ = s.store.RecordMeshLinkProbe(ctx, model.MeshLinkProbe{
		NetworkID:      payload.NetworkID,
		SourceServerID: payload.SourceServerID,
		TargetServerID: payload.TargetServerID,
		StepID:         payload.StepID,
		TargetMeshIP:   firstNonEmptyString(res.TargetMeshIP, payload.TargetMeshIP),
		TargetPort:     payload.TargetPort,
		Protocol:       firstNonEmptyString(res.Protocol, payload.Protocol),
		Status:         probeStatus,
		LatencyMS:      res.LatencyMS,
		ExitIP:         res.ExitIP,
		Error:          errMsg,
		CheckedAt:      time.Now().UTC(),
	})

	if payload.OperationID != "" {
		if op, _ := s.store.GetMeshOperation(ctx, payload.OperationID); op != nil {
			nowTime := time.Now().UTC()
			op.AgentTaskID = 0
			op.CompletedAt = &nowTime
			if probeStatus == "ok" {
				op.Status = model.MeshOperationStatusSucceeded
				op.Stage = model.MeshStageCompleted
				op.LastError = ""
				appendOpStep(op, "probe_link", "succeeded", fmt.Sprintf("真实链式协议验证通过（%dms）", res.LatencyMS), "")
			} else {
				op.Status = model.MeshOperationStatusFailed
				op.Stage = model.MeshStageFailed
				op.LastError = errMsg
				appendOpStep(op, "probe_link", "failed", "", errMsg)
			}
			_, _ = s.store.UpsertMeshOperation(ctx, *op)
		}
	}

	// Scrub sensitive outbound credentials from stored probe_mesh_link task payload.
	if len(payload.Outbound) > 0 {
		_ = s.scrubTaskPayloadInStore(ctx, task.ID, task.PayloadJSON)
	}
	s.publishRealtime("servers", "topology")
}

func (s *Server) scrubTaskPayloadInStore(ctx context.Context, taskID int64, rawPayload string) error {
	redacted := scrubCFMeshTaskPayloadJSON(rawPayload)
	if redacted == rawPayload {
		return nil
	}
	return s.store.UpdateAgentTaskPayload(ctx, taskID, redacted)
}

var cfMeshSensitiveKeys = map[string]bool{
	"password":    true,
	"uuid":        true,
	"private_key": true,
	"public_key":  true,
	"short_id":    true,
	"short_ids":   true,
	"psk":         true,
	"user":        true,
	"username":    true,
	"auth":        true,
	"auth_str":    true,
	"token":       true,
	"secret":      true,
}

func scrubCFMeshValue(v any) bool {
	switch typed := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range typed {
			lower := strings.ToLower(k)
			if cfMeshSensitiveKeys[lower] {
				if val != "<redacted>" {
					typed[k] = "<redacted>"
					changed = true
				}
				continue
			}
			if lower == "users" {
				if users, ok := val.([]any); ok && len(users) > 0 {
					typed[k] = "<redacted>"
					changed = true
					continue
				}
			}
			if scrubCFMeshValue(val) {
				changed = true
			}
		}
		return changed
	case []any:
		changed := false
		for _, elem := range typed {
			if scrubCFMeshValue(elem) {
				changed = true
			}
		}
		return changed
	default:
		return false
	}
}

func scrubCFMeshTaskPayloadJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed[0] != '{' {
		return raw
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return raw
	}
	changed := false
	if _, ok := m["connector_token"]; ok {
		m["connector_token"] = "<redacted>"
		changed = true
	}
	if ob, ok := m["outbound"].(map[string]any); ok {
		if scrubCFMeshValue(ob) {
			changed = true
		}
	}
	if !changed {
		return raw
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return string(b)
}

func formatMeshIdentity(org, deviceID string) string {
	org = strings.TrimSpace(org)
	deviceID = strings.TrimSpace(deviceID)
	if org != "" && deviceID != "" {
		return org + "/" + deviceID
	}
	return firstNonEmptyString(org, deviceID)
}

func validateMeshCIDR(cidr string) (string, error) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return model.DefaultCFMeshCIDR, nil
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.IsValid() || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 28 {
		return "", errors.New("Mesh 网段必须是有效的 IPv4 CIDR（如 100.96.0.0/12）")
	}
	addr := p.Addr().Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return "", errors.New("Mesh 网段不能使用回环、链路本地或组播地址")
	}
	return p.Masked().String(), nil
}
