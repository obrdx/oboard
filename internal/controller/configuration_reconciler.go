package controller

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/core/agentpresence"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

const defaultConfigurationReconcileDelay = 150 * time.Millisecond

// configurationSweepPeriod is how often the fleet-wide backstop runs. Per-change
// intents are scoped to the servers the changed row maps to, so a mapping that
// is too narrow would leave a server stale indefinitely: nothing else re-marks
// it, because the convergence hint an Agent receives is its own wanted
// revision, not the global one. A server whose projection is unchanged settles
// as a semantic no-op, so the sweep costs a projection per server, not a
// deployment.
const configurationSweepPeriod = 10 * time.Minute
const certificateConfigurationRetryDelay = time.Second
const configurationSyncBusyRetryDelay = 2 * time.Second
const configurationSyncBusyWaitReason = "主控数据库正忙，稍后自动重试"

type automaticConfigurationSyncContextKey struct{}

func withAutomaticConfigurationSync(ctx context.Context) context.Context {
	return context.WithValue(ctx, automaticConfigurationSyncContextKey{}, true)
}

func automaticConfigurationSync(ctx context.Context) bool {
	value, _ := ctx.Value(automaticConfigurationSyncContextKey{}).(bool)
	return value
}

// StartConfigurationReconciler runs the durable desired-state coordinator. The
// wake channel is only a latency hint; pending rows are always reread from
// SQLite so a lost wake or Controller restart cannot lose a configuration.
func (s *Server) StartConfigurationReconciler(ctx context.Context) {
	if err := s.store.RecoverConfigurationSyncStates(ctx); err != nil {
		logConfigurationError("recover", err)
	}
	s.cleanupTrafficStormPendingDeployments(ctx)
	timer := time.NewTimer(s.configurationReconcileDelay())
	recovery := time.NewTicker(15 * time.Second)
	sweep := time.NewTicker(configurationSweepPeriod)
	defer timer.Stop()
	defer recovery.Stop()
	defer sweep.Stop()
	pending := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.configurationWake:
			pending = true
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.configurationReconcileDelay())
		case <-timer.C:
			if pending {
				s.reconcileConfiguration(ctx)
				pending = false
			}
		case <-recovery.C:
			s.reconcileConfiguration(ctx)
		case <-sweep.C:
			if err := s.store.QueueConfigurationSyncSweep(ctx); err != nil {
				logConfigurationError("queue periodic sweep", err)
				continue
			}
			s.reconcileConfiguration(ctx)
		}
	}
}

func (s *Server) configurationReconcileDelay() time.Duration {
	if s.configurationDelay > 0 {
		return s.configurationDelay
	}
	return defaultConfigurationReconcileDelay
}

func (s *Server) signalConfigurationReconcile() {
	if s.configurationWake == nil {
		return
	}
	select {
	case s.configurationWake <- struct{}{}:
	default:
	}
}

func (s *Server) configurationChangesetApplied(ctx context.Context, item *model.AutomationChangeset, beforeRevision, afterRevision uint64) {
	if item == nil || afterRevision <= beforeRevision {
		return
	}
	// Changeset apply must not wait for the credential worker; the background
	// reconciler prepares subscription credentials and the pull path re-checks
	// staleness on every read.
	s.signalConfigurationReconcile()
}

func configurationMutationPath(path, method string) bool {
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch && method != http.MethodDelete {
		return false
	}
	path = normalizeConfigurationPath(path)
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		return false
	}
	switch parts[0] {
	case "deployments", "agent-tasks", "task-results", "dns-benchmarks", "mtu-detections", "port-forward-probes", "port-forward-traffic", "inbound-probes", "certificates", "dns-records", "dns-credentials", "google-eab-credentials", "notification-channels", "notification-announcements", "backups", "controller-update", "agent-updates", "auth", "me", "access-changes", "assignable-nodes", "assignable-node-scopes":
		return false
	case "changesets":
		return false // automation.Apply invokes the canonical observer after commit.
	case "servers":
		if len(parts) <= 2 {
			return true
		}
		return len(parts) == 3 && parts[2] == "dns-policy"
	case "inbounds":
		return len(parts) <= 2 || len(parts) == 3 && parts[2] == "padding"
	case "proxy-paths":
		return len(parts) <= 2 && parts[len(parts)-1] != "reuse-preview" || len(parts) == 2 && (parts[1] == "reuse" || parts[1] == "direct-branches")
	case "port-forwards":
		return len(parts) <= 2
	case "routing-rule-sets":
		return len(parts) <= 2 // /refresh is a command that updates fetched content explicitly.
	case "subscription-plans":
		return len(parts) <= 2
	case "user-node-exceptions":
		return false
	case "routing-rules":
		return len(parts) <= 2 || len(parts) == 2 && (parts[1] == "place" || parts[1] == "reorder")
	case "external-outbounds":
		return len(parts) <= 2 || len(parts) == 2 && parts[1] == "import"
	case "dns-lists":
		return len(parts) <= 2 || len(parts) == 3 && parts[2] == "set-default"
	case "outbounds", "proxy-path-steps", "warp-profiles", "tunnels", "user-groups", "user-group-members":
		return len(parts) <= 2
	default:
		return false
	}
}

func normalizeConfigurationPath(path string) string {
	for _, prefix := range []string{"/api/v1/ui/", "/api/v1/", "/api/v1/"} {
		if strings.HasPrefix(path, prefix) {
			return strings.TrimPrefix(path, prefix)
		}
	}
	return strings.TrimPrefix(path, "/")
}

func (s *Server) configurationMutationServerIDs(ctx context.Context, path, method string) []int64 {
	path = normalizeConfigurationPath(path)
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return nil
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return nil
	}
	switch parts[0] {
	case "servers":
		if method == http.MethodDelete {
			return nil
		}
		return []int64{id}
	case "inbounds":
		return s.configurationTopologyServerIDs(ctx, []int64{id}, nil)
	case "proxy-paths":
		return s.configurationTopologyServerIDs(ctx, nil, []int64{id})
	case "proxy-path-steps":
		if item, err := s.store.GetProxyPathStep(ctx, id); err == nil {
			return s.configurationTopologyServerIDs(ctx, nil, []int64{item.PathID})
		}
	case "outbounds":
		if item, err := s.store.GetOutbound(ctx, id); err == nil {
			return uniquePositiveIDs([]int64{item.ServerID, valueOrZero(item.NextServerID)})
		}
	case "port-forwards":
		if item, err := s.store.GetPortForward(ctx, id); err == nil {
			return uniquePositiveIDs([]int64{item.SourceServerID, item.TargetServerID})
		}
	case "tunnels":
		if item, err := s.store.GetTunnel(ctx, id); err == nil {
			return uniquePositiveIDs([]int64{item.SourceServerID, item.TargetServerID})
		}
	}
	// Cross-server topology, global DNS, and credential changes are
	// conservatively scoped to all servers. Trusted-forward expansion remains
	// inside deployConfiguration.
	return nil
}

func (s *Server) configurationTopologyServerIDs(ctx context.Context, inboundIDs, pathIDs []int64) []int64 {
	return s.configurationTopologyServerIDsWithBefore(ctx, inboundIDs, pathIDs, nil, nil)
}

// configurationTopologyServerIDsWithBefore unions authentication servers from
// the live topology with optional before-state inbound/path owners so inbound
// moves, transparent processing changes, and path deletes keep both sides.
func (s *Server) configurationTopologyServerIDsWithBefore(ctx context.Context, inboundIDs, pathIDs []int64, beforeInbounds []model.Inbound, beforeSteps []model.ProxyPathStep) []int64 {
	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		return nil
	}
	paths, err := s.store.ListProxyPaths(ctx)
	if err != nil {
		return nil
	}
	steps, err := s.store.ListProxyPathSteps(ctx)
	if err != nil {
		return nil
	}
	inboundSet := make(map[int64]bool, len(inboundIDs))
	for _, inboundID := range inboundIDs {
		if inboundID > 0 {
			inboundSet[inboundID] = true
		}
	}
	pathSet := make(map[int64]bool, len(pathIDs))
	for _, pathID := range pathIDs {
		if pathID > 0 {
			pathSet[pathID] = true
		}
	}
	for _, path := range paths {
		if inboundSet[path.InboundID] {
			pathSet[path.ID] = true
		}
	}
	keys := map[string]bool{}
	for inboundID := range inboundSet {
		keys[core.NodeKeyOf(model.AssignableNodeInbound, inboundID)] = true
	}
	for pathID := range pathSet {
		keys[core.NodeKeyOf(model.AssignableNodeProxyPath, pathID)] = true
	}
	afterServers := s.configurationTopologyServerIDsFromMaps(ctx, inboundSet, pathSet, inbounds, paths, steps)
	if len(beforeInbounds) == 0 && len(beforeSteps) == 0 {
		return afterServers
	}
	beforePaths := paths
	union := core.AffectedServersFromTopologyUnion(keys, beforePaths, paths, beforeSteps, steps, beforeInbounds, inbounds, nil)
	return core.UnionInt64IDs(afterServers, union)
}

func (s *Server) configurationTopologyServerIDsFromMaps(ctx context.Context, inboundSet, pathSet map[int64]bool, inbounds []model.Inbound, paths []model.ProxyPath, steps []model.ProxyPathStep) []int64 {
	inboundByID := make(map[int64]model.Inbound, len(inbounds))
	for _, inbound := range inbounds {
		inboundByID[inbound.ID] = inbound
	}
	serverIDs := make([]int64, 0)
	for inboundID := range inboundSet {
		if inbound, ok := inboundByID[inboundID]; ok {
			serverIDs = append(serverIDs, inbound.ServerID)
		}
	}
	for _, path := range paths {
		if !pathSet[path.ID] {
			continue
		}
		if path.InboundID > 0 {
			if inbound, ok := inboundByID[path.InboundID]; ok {
				serverIDs = append(serverIDs, inbound.ServerID)
			}
		}
		if path.Kind == model.ProxyPathKindFamilyBranch && path.TemplateID != nil {
			grafts, err := s.store.ListFamilySplitTemplateGraftServerIDs(ctx, *path.TemplateID)
			if err == nil {
				serverIDs = append(serverIDs, grafts...)
			}
		}
	}
	for _, step := range steps {
		if !pathSet[step.PathID] {
			continue
		}
		if step.ServerID != nil {
			serverIDs = append(serverIDs, *step.ServerID)
		}
		if step.InboundID != nil {
			if inbound, ok := inboundByID[*step.InboundID]; ok {
				serverIDs = append(serverIDs, inbound.ServerID)
			}
		}
	}
	return uniquePositiveIDs(serverIDs)
}

func (s *Server) configurationMutationResponseServerIDs(ctx context.Context, path string, body []byte) ([]int64, bool) {
	segment := strings.Split(strings.Trim(normalizeConfigurationPath(path), "/"), "/")[0]
	if segment != "inbounds" && segment != "proxy-paths" && segment != "proxy-path-steps" {
		return nil, false
	}
	var response map[string]any
	if len(body) == 0 || json.Unmarshal(body, &response) != nil {
		return nil, false
	}
	inboundIDs := make([]int64, 0)
	pathIDs := make([]int64, 0)
	appendEntity := func(value any, kind string) {
		item, ok := value.(map[string]any)
		if !ok {
			return
		}
		if kind == "inbound" {
			if id := int64FromAny(item["id"]); id > 0 {
				inboundIDs = append(inboundIDs, id)
			}
			return
		}
		if kind == "path" {
			if id := int64FromAny(item["id"]); id > 0 {
				pathIDs = append(pathIDs, id)
			}
			return
		}
		if id := int64FromAny(item["path_id"]); id > 0 {
			pathIDs = append(pathIDs, id)
		}
	}
	appendEntity(response["inbound"], "inbound")
	appendEntity(response["proxy_path"], "path")
	appendEntity(response["proxy_path_step"], "step")
	for key, kind := range map[string]string{"inbounds": "inbound", "proxy_paths": "path", "proxy_path_steps": "step"} {
		if items, ok := response[key].([]any); ok {
			for _, item := range items {
				appendEntity(item, kind)
			}
		}
	}
	if len(inboundIDs) == 0 && len(pathIDs) == 0 {
		return nil, false
	}
	return s.configurationTopologyServerIDs(ctx, inboundIDs, pathIDs), true
}

func int64FromAny(value any) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case int64:
		return typed
	case int:
		return int64(typed)
	case json.Number:
		result, _ := typed.Int64()
		return result
	case string:
		result, _ := strconv.ParseInt(typed, 10, 64)
		return result
	default:
		return 0
	}
}

func valueOrZero(value *int64) int64 {
	if value == nil {
		return 0
	}
	return *value
}

func (s *Server) reconcileConfiguration(ctx context.Context) {
	doneTick := s.trackWorkerTick("configuration_reconciler")
	defer doneTick()
	intents, intentErr := s.store.DrainConfigurationSyncIntents(ctx)
	if intentErr != nil {
		logConfigurationError("drain committed intent", intentErr)
		return
	}
	for _, intent := range intents {
		// The periodic sweep is fleet-wide by design; only a change that could
		// not be mapped to its servers is a fallback worth reporting.
		if intent.Scope == "unresolved" && intent.Source != store.ConfigurationSyncSweepSource {
			log.Printf("configuration sync scope fallback source=%s revision=%d targets=%d", intent.Source, intent.Revision, intent.TargetCount)
		}
	}
	if revision, err := s.store.RoutingCacheRevision(ctx); err != nil {
		logConfigurationError("read credential revision", err)
		return
	} else if revision != s.proxyCredentialRevision.Load() {
		if err := s.reconcileProxyPathNameTemplates(ctx); err != nil {
			logConfigurationError("reconcile path names", err)
			return
		}
		if err := s.reconcileProxyCredentials(ctx); err != nil {
			logConfigurationError("reconcile proxy credentials", err)
			return
		}
	}
	s.configurationReconcileTotal.Add(1)
	states, err := s.store.ListConfigurationSyncStates(ctx, time.Now().UTC())
	if err != nil || len(states) == 0 {
		if err != nil {
			logConfigurationError("list pending", err)
		}
		return
	}
	if len(states) == store.ConfigurationSyncStateBatchSize {
		// A full batch means more servers are waiting. Ask for another pass
		// rather than holding them until the next tick.
		defer s.signalConfigurationReconcile()
	}
	claimed := []store.ConfigurationSyncState{}
	for _, state := range states {
		ok, claimErr := s.store.ClaimConfigurationSync(ctx, state.ServerID, state.WantedRevision)
		if claimErr != nil {
			logConfigurationError("claim pending", claimErr)
			continue
		}
		if ok {
			claimed = append(claimed, state)
		}
	}
	if len(claimed) == 0 {
		return
	}
	plan := s.automaticProjectionChanges(ctx, claimed)
	for _, state := range plan.noop {
		digest := s.serverExpectedPayloadDigest(ctx, state.ServerID, state.LastConfigVersion)
		if err := s.store.MarkConfigurationSyncNoop(ctx, state.ServerID, state.WantedRevision, digest); err != nil {
			logConfigurationError("mark semantic noop", err)
			continue
		}
		s.configurationSemanticNoopTotal.Add(1)
	}
	for _, state := range plan.keepFailed {
		message := s.lastApplyDeploymentError(ctx, state.ServerID)
		if err := s.store.MarkConfigurationSyncUnchangedFailure(ctx, state.ServerID, state.WantedRevision, message); err != nil {
			logConfigurationError("keep unchanged failure", err)
		}
	}
	for _, state := range plan.inFlight {
		if err := s.markConfigurationSyncInFlight(ctx, state); err != nil {
			logConfigurationError("attach in-flight task", err)
		}
	}
	for _, state := range plan.retrySame {
		if err := s.requeueUnchangedDeployment(ctx, state); err != nil {
			logConfigurationError("requeue unchanged deployment", err)
			s.recordConfigurationPrepareError(ctx, state, err)
		}
	}
	claimedByServer := make(map[int64]store.ConfigurationSyncState, len(claimed))
	for _, state := range claimed {
		claimedByServer[state.ServerID] = state
	}
	deferred := make(map[int64]bool)
	for serverID := range plan.changed {
		state, ok := claimedByServer[serverID]
		if ok {
			if s.deferOfflineConfiguration(ctx, state) {
				delete(plan.changed, serverID)
				deferred[serverID] = true
			}
			continue
		}
		if !s.configurationServerDispatchReady(ctx, serverID) {
			delete(plan.changed, serverID)
			deferred[serverID] = true
		}
	}
	if len(plan.changed) > 0 {
		grouped := plan.transparentGrouped
		if grouped == nil {
			grouped = s.transparentForwardGroupedServers(ctx)
		}
		touchesGroup := false
		for serverID := range grouped {
			if plan.changed[serverID] {
				touchesGroup = true
				break
			}
		}
		if touchesGroup {
			groupOffline := false
			for memberID := range grouped {
				if deferred[memberID] || !s.configurationServerDispatchReady(ctx, memberID) {
					groupOffline = true
					break
				}
			}
			if groupOffline {
				for memberID := range grouped {
					if !plan.changed[memberID] {
						continue
					}
					delete(plan.changed, memberID)
					if state, ok := claimedByServer[memberID]; ok {
						delay := agentpresence.OfflineBackoff(state.RetryCount)
						if err := s.store.DeferConfigurationSync(ctx, state.ServerID, state.WantedRevision, time.Now().UTC().Add(delay), agentpresence.DispatchBlockedOffline, "关联的透明转发成员当前不可下发，待成员恢复后成组同步"); err != nil {
							logConfigurationError("defer transparent group member", err)
						}
					}
				}
			}
		}
	}
	if len(plan.changed) == 0 {
		s.publishRealtime("configuration", "deployments", "tasks")
		return
	}
	for serverID := range plan.changed {
		if err := s.store.SupersedePendingTasksByServerType(ctx, serverID, model.AgentTaskTypeApplyDeployment, "新的期望配置已保存，旧任务已抑制"); err != nil {
			logConfigurationError("supersede stale task", err)
		}
	}
	preparedTasks, version, deployErr := s.deployConfigurationScoped(withAutomaticConfigurationSync(ctx), 0, true, cloneInt64BoolMap(plan.changed), nil, false)
	if deployErr != nil {
		changedClaimed := make([]store.ConfigurationSyncState, 0, len(plan.changed))
		for _, state := range claimed {
			if plan.changed[state.ServerID] {
				changedClaimed = append(changedClaimed, state)
			}
		}
		if s.reconcileConfigurationAroundDuplicateDirectPaths(ctx, changedClaimed) {
			s.publishRealtime("configuration", "deployments", "tasks")
			return
		}
		preparedTasks, version, deployErr = s.deployConfigurationIsolatingServers(ctx, claimedByServer, plan.changed, nil, deployErr)
	}
	if deployErr != nil {
		for _, state := range claimed {
			if !plan.changed[state.ServerID] {
				continue
			}
			s.recordConfigurationPrepareError(ctx, state, deployErr)
		}
		s.publishRealtime("configuration", "deployments", "tasks")
		return
	}
	tasksByServer := make(map[int64]model.AgentTask, len(preparedTasks))
	for _, task := range preparedTasks {
		tasksByServer[task.ServerID] = task
	}
	markedServers := make(map[int64]bool, len(claimed))
	for _, state := range claimed {
		if !plan.changed[state.ServerID] {
			continue
		}
		markedServers[state.ServerID] = true
		task, ok := tasksByServer[state.ServerID]
		if !ok {
			_ = s.store.MarkConfigurationSyncWaiting(ctx, state.ServerID, state.WantedRevision, time.Now().UTC().Add(certificateConfigurationRetryDelay), "等待证书签发完成", configurationLocalProblem(state.ServerID, "certificate_pending", "waiting", "automatic", "等待证书签发完成"))
			continue
		}
		if err := s.store.MarkConfigurationSyncDeploymentQueued(ctx, state.ServerID, state.WantedRevision, version, task.ID, configurationTaskPayloadDigest(task)); err != nil {
			logConfigurationError("mark queued", err)
		}
	}
	var extraTasks []model.AgentTask
	for _, task := range preparedTasks {
		if !markedServers[task.ServerID] {
			extraTasks = append(extraTasks, task)
		}
	}
	if len(extraTasks) > 0 {
		s.recordDirectDeploymentQueued(ctx, extraTasks, version)
	}
	s.publishRealtime("configuration", "deployments", "tasks")
}

func cloneInt64BoolMap(src map[int64]bool) map[int64]bool {
	if src == nil {
		return nil
	}
	dst := make(map[int64]bool, len(src))
	for k, v := range src {
		if v {
			dst[k] = true
		}
	}
	return dst
}

func (s *Server) configurationServerDispatchReady(ctx context.Context, serverID int64) bool {
	server, err := s.store.GetServer(ctx, serverID)
	if err != nil || server == nil {
		return true
	}
	var syncPtr *store.ConfigurationSyncState
	if st, err := s.store.ConfigurationSyncState(ctx, serverID); err == nil {
		syncPtr = &st
	}
	health := s.agentHealthView(ctx, server, syncPtr)
	return health.Dispatch == agentpresence.DispatchReady
}

func (s *Server) transparentForwardGroupedServers(ctx context.Context) map[int64]bool {
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil
	}
	return core.TransparentForwardServerIDs(data.ProxyPaths, data.ProxyPathSteps, data.Inbounds)
}

func (s *Server) recordDirectDeploymentQueued(ctx context.Context, tasks []model.AgentTask, configVersion int64) {
	if s.store == nil || len(tasks) == 0 || configVersion <= 0 {
		return
	}
	revision, err := s.store.ConfigurationRevision(ctx)
	if err != nil {
		return
	}
	for _, task := range tasks {
		if task.Type != model.AgentTaskTypeApplyDeployment || task.ServerID <= 0 {
			continue
		}
		state, stateErr := s.store.ConfigurationSyncState(ctx, task.ServerID)
		wanted := revision
		if stateErr == nil {
			if state.WantedRevision > wanted {
				wanted = state.WantedRevision
			}
			if state.LastConfigVersion > configVersion {
				continue
			}
			if wanted > state.WantedRevision {
				_, _ = s.store.MarkConfigurationSyncPending(ctx, wanted, []int64{task.ServerID})
			}
		} else if errors.Is(stateErr, sql.ErrNoRows) {
			if wanted == 0 {
				continue
			}
			_, _ = s.store.MarkConfigurationSyncPending(ctx, wanted, []int64{task.ServerID})
		} else {
			continue
		}
		if err := s.store.MarkConfigurationSyncQueued(ctx, task.ServerID, wanted, configVersion, task.ID, configurationTaskPayloadDigest(task)); err != nil {
			logConfigurationError("record direct deployment queued", err)
		}
	}
}

type configurationProjectionPlan struct {
	changed            map[int64]bool
	transparentGrouped map[int64]bool
	noop               []store.ConfigurationSyncState
	keepFailed         []store.ConfigurationSyncState
	retrySame          []store.ConfigurationSyncState
	inFlight           []store.ConfigurationSyncState
}

func (p *configurationProjectionPlan) excludeChanged() {
	if p == nil || len(p.changed) == 0 {
		return
	}
	p.noop = filterSyncStatesNotIn(p.noop, p.changed)
	p.keepFailed = filterSyncStatesNotIn(p.keepFailed, p.changed)
	p.retrySame = filterSyncStatesNotIn(p.retrySame, p.changed)
	p.inFlight = filterSyncStatesNotIn(p.inFlight, p.changed)
}

func filterSyncStatesNotIn(states []store.ConfigurationSyncState, changed map[int64]bool) []store.ConfigurationSyncState {
	filtered := states[:0]
	for _, state := range states {
		if changed[state.ServerID] {
			continue
		}
		filtered = append(filtered, state)
	}
	return filtered
}

func allChangedProjectionPlan(claimed []store.ConfigurationSyncState) configurationProjectionPlan {
	changed := make(map[int64]bool, len(claimed))
	for _, state := range claimed {
		changed[state.ServerID] = true
	}
	return configurationProjectionPlan{changed: changed}
}

func (s *Server) automaticProjectionChanges(ctx context.Context, claimed []store.ConfigurationSyncState) configurationProjectionPlan {
	plan := configurationProjectionPlan{changed: make(map[int64]bool)}
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return allChangedProjectionPlan(claimed)
	}
	forwards, err := s.store.ListPortForwards(ctx)
	if err != nil {
		return allChangedProjectionPlan(claimed)
	}
	tunnels, err := s.store.ListTunnels(ctx)
	if err != nil {
		return allChangedProjectionPlan(claimed)
	}
	flags, err := s.store.ListServerDeliveryFlags(ctx)
	if err != nil {
		return allChangedProjectionPlan(claimed)
	}
	ledger := core.NewProxyPathPortLedger(data.ProxyPathPortAllocations)
	if derived, err := core.DerivedPortForwardsFromProxyPathsWithLedger(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, ledger, data.ServerMeshMembers); err == nil {
		forwards = append(forwards, derived...)
	}
	if derived, err := core.DerivedTunnelsFromProxyPathsWithLedger(data.ProxyPaths, data.ProxyPathSteps, data.Servers, data.Inbounds, ledger, data.ServerMeshMembers); err == nil {
		tunnels = append(tunnels, derived...)
	}
	grouped := core.TransparentForwardServerIDs(data.ProxyPaths, data.ProxyPathSteps, data.Inbounds)
	plan.transparentGrouped = grouped
	for _, state := range claimed {
		server, ok := serverByID(data.Servers, state.ServerID)
		if !ok {
			plan.changed[state.ServerID] = true
			continue
		}
		current, err := s.currentDeploymentProjection(ctx, server, data, forwards, tunnels, ledger)
		if err != nil {
			plan.changed[state.ServerID] = true
			continue
		}
		latest, err := s.store.LatestTaskByServerType(ctx, state.ServerID, model.AgentTaskTypeApplyDeployment)
		if err != nil {
			plan.changed[state.ServerID] = true
			continue
		}
		var payload model.DeploymentTaskPayload
		if json.Unmarshal([]byte(latest.PayloadJSON), &payload) != nil {
			plan.changed[state.ServerID] = true
			continue
		}
		configJSON := payload.Config.Config
		if latest.Status == "succeeded" {
			if lastConfig, cfgErr := s.lastControllerDesiredConfig(ctx, state.ServerID); cfgErr == nil && lastConfig != "" {
				configJSON = lastConfig
			}
		}
		last := lastDeploymentProjection(payload, configJSON, server)
		equal := current.topologyEqual(last)
		if strings.TrimSpace(state.TriggerReason) == store.ConfigurationSyncTriggerAgentDrift {
			plan.changed[state.ServerID] = true
			continue
		}
		policy := flags[state.ServerID]
		policyPending := policy.Revision > policy.AppliedRevision
		if policyPending && (policy.ProcessingRevision != policy.Revision || policy.ProcessingConfigVersion != latest.ConfigVersion || latest.Status == "succeeded" || strings.TrimSpace(state.TriggerReason) == store.ConfigurationSyncTriggerOperatorRetry || strings.TrimSpace(state.TriggerReason) == store.ConfigurationSyncTriggerSuperseded) {
			plan.changed[state.ServerID] = true
			continue
		}
		if !equal {
			plan.changed[state.ServerID] = true
			continue
		}
		switch latest.Status {
		case "pending", "running":
			plan.inFlight = append(plan.inFlight, state)
		case "succeeded":
			plan.noop = append(plan.noop, state)
		case "failed", "rollback_failed":
			switch {
			case strings.TrimSpace(state.TriggerReason) == store.ConfigurationSyncTriggerOperatorRetry:
				plan.retrySame = append(plan.retrySame, state)
			case isVersionConflictError(state.LastError):
				// The projection is fine; only the version was stale. Sending it
				// again at a fresh version converges, whereas keeping the failure
				// would need an operator retry to leave this state at all.
				plan.changed[state.ServerID] = true
			default:
				plan.keepFailed = append(plan.keepFailed, state)
			}
		default:
			plan.changed[state.ServerID] = true
		}
	}
	if len(plan.changed) > 0 {
		for serverID := range grouped {
			if plan.changed[serverID] {
				for memberID := range grouped {
					plan.changed[memberID] = true
				}
				break
			}
		}
		plan.excludeChanged()
	}
	return plan
}

func (s *Server) markConfigurationSyncInFlight(ctx context.Context, state store.ConfigurationSyncState) error {
	last, err := s.store.LatestTaskByServerType(ctx, state.ServerID, model.AgentTaskTypeApplyDeployment)
	if err != nil {
		return err
	}
	return s.store.MarkConfigurationSyncQueued(ctx, state.ServerID, state.WantedRevision, last.ConfigVersion, last.ID, configurationTaskPayloadDigest(*last))
}

func (s *Server) requeueUnchangedDeployment(ctx context.Context, state store.ConfigurationSyncState) error {
	ctx = withAutomaticConfigurationSync(ctx)
	last, err := s.store.LatestTaskByServerType(ctx, state.ServerID, model.AgentTaskTypeApplyDeployment)
	if err != nil {
		return err
	}
	if last.Status == "pending" || last.Status == "running" {
		return s.store.MarkConfigurationSyncQueued(ctx, state.ServerID, state.WantedRevision, last.ConfigVersion, last.ID, configurationTaskPayloadDigest(*last))
	}
	// The payload is unchanged but this is a fresh delivery, so it needs a fresh
	// version. Reusing the old one made the retry unrunnable whenever anything
	// had advanced the Agent's watermark in the meantime — most often a fleet
	// core-config refresh, which shares that watermark with deployments.
	version, err := s.store.NextConfigVersion(ctx)
	if err != nil {
		return err
	}
	task, err := s.createAgentTask(ctx, state.ServerID, model.AgentTaskTypeApplyDeployment, last.PayloadJSON, version)
	if err != nil {
		return err
	}
	return s.store.MarkConfigurationSyncRetryQueued(ctx, state.ServerID, state.WantedRevision, version, task.ID, last.ID, configurationTaskPayloadDigest(task))
}

func (s *Server) lastApplyDeploymentError(ctx context.Context, serverID int64) string {
	last, err := s.store.LatestTaskByServerType(ctx, serverID, model.AgentTaskTypeApplyDeployment)
	if err != nil {
		return "配置未变化，沿用上次失败结果"
	}
	if message := configurationTaskResultMessage(last.ResultJSON); message != "" {
		return message
	}
	if last.Status == "failed" || last.Status == "rollback_failed" {
		return "Agent 配置任务失败"
	}
	return "配置未变化，沿用上次失败结果"
}

// supersededTaskResult reports whether an Agent skipped a configuration task
// because it already runs a newer version, and which version that is. Skipping
// is a correct outcome, not a deployment failure: treating it as one pins the
// sync state to a version the Agent has already moved past.
func supersededTaskResult(resultJSON string) (int64, bool) {
	var result struct {
		Superseded     bool  `json:"superseded"`
		AppliedVersion int64 `json:"applied_version"`
	}
	if json.Unmarshal([]byte(resultJSON), &result) != nil || !result.Superseded {
		return 0, false
	}
	return result.AppliedVersion, true
}

func configurationTaskResultMessage(resultJSON string) string {
	var result map[string]any
	if json.Unmarshal([]byte(resultJSON), &result) != nil {
		return ""
	}
	for _, key := range []string{"error", "message"} {
		if value, ok := result[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// deployConfigurationIsolatingServers prepares serverIDs as one automatic batch.
// When a server's own desired state cannot be prepared, that server — and every
// trusted transparent-forward member, which must change together — is set aside
// with its own problem and the others are prepared again, so one invalid server
// never stalls the fleet. serverIDs is narrowed in place to the servers that
// remain. failure, when set, is the error the caller's batch already returned.
// An error that names no server still fails the whole batch.
func (s *Server) deployConfigurationIsolatingServers(ctx context.Context, claimedByServer map[int64]store.ConfigurationSyncState, serverIDs, ignoredPathIDs map[int64]bool, failure error) ([]model.AgentTask, int64, error) {
	var grouped map[int64]bool
	var upstreamByTarget map[int64]map[int64]bool
	for attempt := 0; ; attempt++ {
		if failure == nil {
			tasks, version, err := s.deployConfigurationScoped(withAutomaticConfigurationSync(ctx), 0, true, cloneInt64BoolMap(serverIDs), ignoredPathIDs, false)
			if err == nil {
				return tasks, version, nil
			}
			failure = err
		}
		err := failure
		failure = nil
		var serverErr *serverDesiredStateError
		if !errors.As(err, &serverErr) || attempt > len(claimedByServer) {
			return nil, 0, err
		}
		if grouped == nil {
			data, loadErr := s.store.FullRoutingConfigData(ctx)
			if loadErr != nil {
				return nil, 0, err
			}
			filtered := routingConfigWithoutProxyPaths(data, ignoredPathIDs)
			grouped = core.TransparentForwardServerIDs(filtered.ProxyPaths, filtered.ProxyPathSteps, filtered.Inbounds)
			upstreamByTarget = core.ProxyPathUpstreamServersByTarget(filtered.ProxyPaths, filtered.ProxyPathSteps, filtered.Inbounds)
		}
		isolated := map[int64]bool{serverErr.serverID: true}
		transparentGrouped := map[int64]bool{}
		downstreamBlocked := map[int64]bool{}
		if grouped[serverErr.serverID] {
			for serverID := range grouped {
				if serverID != serverErr.serverID {
					transparentGrouped[serverID] = true
				}
				isolated[serverID] = true
			}
		}
		// Hold back upstream proxy-path senders in this batch that dial a failed
		// downstream receiver so senders never switch over to an unvalidated or
		// undeployed listener.
		queue := make([]int64, 0, len(isolated))
		for id := range isolated {
			queue = append(queue, id)
		}
		for len(queue) > 0 {
			targetID := queue[0]
			queue = queue[1:]
			for upstreamID := range upstreamByTarget[targetID] {
				if !serverIDs[upstreamID] || isolated[upstreamID] {
					continue
				}
				isolated[upstreamID] = true
				downstreamBlocked[upstreamID] = true
				queue = append(queue, upstreamID)
			}
		}
		progressed := false
		for serverID := range isolated {
			if !serverIDs[serverID] {
				continue
			}
			delete(serverIDs, serverID)
			progressed = true
			state, ok := claimedByServer[serverID]
			if !ok {
				continue
			}
			if serverID == serverErr.serverID {
				s.recordConfigurationPrepareError(ctx, state, err)
				continue
			}
			if transparentGrouped[serverID] {
				_ = s.store.MarkConfigurationSyncPreparationFailure(ctx, state.ServerID, state.WantedRevision, "", configurationLocalProblem(state.ServerID, "related_configuration_invalid", "configuration", "after_change", "关联的透明转发成员存在配置问题；修复该成员后会成组重试"))
				continue
			}
			if downstreamBlocked[serverID] {
				_ = s.store.MarkConfigurationSyncPreparationFailure(ctx, state.ServerID, state.WantedRevision, "", configurationLocalProblem(state.ServerID, "downstream_configuration_invalid", "configuration", "after_change", "下游节点存在配置问题；待下游节点校验通过后会一起重试"))
				continue
			}
		}
		if !progressed {
			return nil, 0, err
		}
		if len(serverIDs) == 0 {
			return nil, 0, nil
		}
	}
}

func (s *Server) reconcileConfigurationAroundDuplicateDirectPaths(ctx context.Context, claimed []store.ConfigurationSyncState) bool {
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return false
	}
	resolveRoutingProxyPathNames(&data)
	conflicts := core.DuplicateDirectProxyPathConflicts(data.ProxyPaths, data.ProxyPathSteps)
	if len(conflicts) == 0 {
		return false
	}
	ignoredPathIDs := make(map[int64]bool)
	affectedServerIDs := make(map[int64]bool)
	problemsByServer := make(map[int64][]model.ConfigurationSyncProblem)
	for _, conflict := range conflicts {
		for _, pathID := range conflict.PathIDs {
			ignoredPathIDs[pathID] = true
		}
		problem := model.ConfigurationSyncProblem{Code: "duplicate_direct_paths", Category: "configuration", RetryPolicy: "after_change", Message: "同一入口存在重复的直接出口分支，请检查代理拓扑", Resources: []model.ConfigurationSyncResource{{Type: "inbound", ID: strconv.FormatInt(conflict.InboundID, 10)}}}
		for _, pathID := range conflict.PathIDs {
			if len(problem.Resources) < 16 {
				problem.Resources = append(problem.Resources, model.ConfigurationSyncResource{Type: "proxy_path", ID: strconv.FormatInt(pathID, 10)})
			}
		}
		for _, serverID := range s.configurationTopologyServerIDs(ctx, nil, conflict.PathIDs) {
			affectedServerIDs[serverID] = true
			if len(problemsByServer[serverID]) < 16 {
				problemsByServer[serverID] = append(problemsByServer[serverID], problem)
			}
		}
	}
	for _, rule := range data.RoutingRules {
		if routingRuleTouchesIgnoredPaths(rule, ignoredPathIDs, data.ProxyPaths) {
			affectedServerIDs[rule.ServerID] = true
		}
	}
	validServerIDs := make(map[int64]bool)
	claimedByServer := make(map[int64]store.ConfigurationSyncState, len(claimed))
	for _, state := range claimed {
		claimedByServer[state.ServerID] = state
		if affectedServerIDs[state.ServerID] {
			problems := problemsByServer[state.ServerID]
			if len(problems) == 0 {
				problems = []model.ConfigurationSyncProblem{configurationLocalProblem(state.ServerID, "related_configuration_invalid", "configuration", "after_change", "关联的代理拓扑存在配置问题")}
			}
			_ = s.store.MarkConfigurationSyncPreparationFailure(ctx, state.ServerID, state.WantedRevision, "", problems...)
			continue
		}
		validServerIDs[state.ServerID] = true
	}
	filteredData := routingConfigWithoutProxyPaths(data, ignoredPathIDs)
	groupedServers := core.TransparentForwardServerIDs(filteredData.ProxyPaths, filteredData.ProxyPathSteps, filteredData.Inbounds)
	groupBlocked := false
	for serverID := range groupedServers {
		if affectedServerIDs[serverID] {
			groupBlocked = true
			break
		}
	}
	if groupBlocked {
		for serverID := range groupedServers {
			delete(validServerIDs, serverID)
			if state, ok := claimedByServer[serverID]; ok && !affectedServerIDs[serverID] {
				_ = s.store.MarkConfigurationSyncPreparationFailure(ctx, state.ServerID, state.WantedRevision, "", configurationLocalProblem(state.ServerID, "related_configuration_invalid", "configuration", "after_change", "关联的透明转发成员存在配置问题；修复该成员后会成组重试"))
			}
		}
	}
	if len(validServerIDs) == 0 {
		return true
	}
	preparedTasks, version, deployErr := s.deployConfigurationIsolatingServers(ctx, claimedByServer, validServerIDs, ignoredPathIDs, nil)
	if deployErr != nil {
		for serverID := range validServerIDs {
			if state, ok := claimedByServer[serverID]; ok {
				s.recordConfigurationPrepareError(ctx, state, deployErr)
			}
		}
		return true
	}
	tasksByServer := make(map[int64]model.AgentTask, len(preparedTasks))
	for _, task := range preparedTasks {
		tasksByServer[task.ServerID] = task
	}
	markedServers := make(map[int64]bool, len(validServerIDs))
	for serverID := range validServerIDs {
		state, ok := claimedByServer[serverID]
		if !ok {
			continue
		}
		markedServers[serverID] = true
		task, ok := tasksByServer[serverID]
		if !ok {
			_ = s.store.MarkConfigurationSyncWaiting(ctx, state.ServerID, state.WantedRevision, time.Now().UTC().Add(certificateConfigurationRetryDelay), "等待证书签发完成", configurationLocalProblem(state.ServerID, "certificate_pending", "waiting", "automatic", "等待证书签发完成"))
			continue
		}
		if err := s.store.MarkConfigurationSyncDeploymentQueued(ctx, state.ServerID, state.WantedRevision, version, task.ID, configurationTaskPayloadDigest(task)); err != nil {
			logConfigurationError("mark queued after duplicate direct isolation", err)
		}
	}
	var extraTasks []model.AgentTask
	for _, task := range preparedTasks {
		if !markedServers[task.ServerID] {
			extraTasks = append(extraTasks, task)
		}
	}
	if len(extraTasks) > 0 {
		s.recordDirectDeploymentQueued(ctx, extraTasks, version)
	}
	return true
}

func configurationTaskPayloadDigest(task model.AgentTask) string {
	payload := append(append([]byte(task.Type), 0), []byte(task.PayloadJSON)...)
	return fmt.Sprintf("%x", sha256.Sum256(payload))
}

func (s *Server) serverExpectedPayloadDigest(ctx context.Context, serverID, lastConfigVersion int64) string {
	if s.store == nil || serverID <= 0 || lastConfigVersion <= 0 {
		return ""
	}
	lastTask, err := s.store.LastSuccessfulTaskByServerType(ctx, serverID, model.AgentTaskTypeApplyDeployment)
	if err != nil || lastTask == nil {
		return ""
	}
	return configurationTaskPayloadDigest(*lastTask)
}

// supersededTaskApplied reports the version an Agent said it already holds when
// it skipped a configuration task as obsolete.
func supersededTaskApplied(resultJSON string) (int64, bool) {
	var result struct {
		Superseded     bool  `json:"superseded"`
		AppliedVersion int64 `json:"applied_version"`
	}
	if json.Unmarshal([]byte(resultJSON), &result) != nil || !result.Superseded {
		return 0, false
	}
	return result.AppliedVersion, true
}

// isVersionConflictError matches the rejection an Agent that predates the
// superseded verdict still reports. Such a task is obsolete rather than broken,
// so it must not pin the sync state to a version it can never reach.
func isVersionConflictError(message string) bool {
	return strings.Contains(message, "is older than last applied version")
}

func (s *Server) recordConfigurationTaskResult(ctx context.Context, task model.AgentTask, status, resultJSON string) {
	if task.Type != model.AgentTaskTypeApplyDeployment && task.Type != model.AgentTaskTypeApplyCoreConfig {
		return
	}
	applied, superseded := supersededTaskApplied(resultJSON)
	if !superseded && status != "succeeded" && isVersionConflictError(configurationTaskResultMessage(resultJSON)) {
		// An Agent old enough to still fail on a stale version. Treat it the
		// same way, so a mixed-build fleet converges without operator retries.
		superseded = true
	}
	if superseded {
		if err := s.store.MarkConfigurationSyncSuperseded(ctx, task.ServerID, task.ConfigVersion); err != nil {
			logConfigurationError("record superseded task", err)
		}
		log.Printf("configuration task superseded server=%d task=%d version=%d agent_applied=%d", task.ServerID, task.ID, task.ConfigVersion, applied)
		s.signalConfigurationReconcile()
		s.publishRealtime("configuration", "deployments", "tasks")
		return
	}
	succeeded := status == "succeeded"
	if succeeded {
		s.recordSnellRuntime(ctx, task, resultJSON)
	}
	message := ""
	if !succeeded {
		message = configurationTaskResultMessage(resultJSON)
		if message == "" {
			message = "Agent 配置任务失败"
		}
	}
	if err := s.store.MarkConfigurationSyncResult(ctx, task.ServerID, task.ConfigVersion, succeeded, message); err != nil {
		logConfigurationError("record task result", err)
	}
	if succeeded {
		// A users package held for this deployment's outbounds can go now.
		s.wakeRuntimeUsersSyncFor("deployment_applied", task.ServerID)
	}
	s.publishRealtime("configuration", "deployments", "tasks")
}

func (s *Server) configurationMutationResponse(ctx context.Context, body []byte, revision uint64, serverIDs []int64) []byte {
	if len(body) == 0 || revision == 0 {
		return body
	}
	var response map[string]any
	if json.Unmarshal(body, &response) != nil || response == nil {
		return body
	}
	states, err := s.store.ListAllConfigurationSyncStates(ctx)
	if err != nil {
		return body
	}
	allowed := make(map[int64]bool, len(serverIDs))
	for _, id := range serverIDs {
		allowed[id] = true
	}
	filtered := make([]store.ConfigurationSyncState, 0, len(states))
	for _, state := range states {
		if state.WantedRevision != revision || len(allowed) > 0 && !allowed[state.ServerID] {
			continue
		}
		filtered = append(filtered, state)
	}
	response["desired_revision"] = revision
	response["state_committed_at"] = time.Now().UTC()
	response["configuration_sync"] = s.configurationSyncViews(ctx, filtered)
	encoded, err := json.Marshal(response)
	if err != nil {
		return body
	}
	return encoded
}

func (s *Server) configurationSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	states, err := s.store.ListAllConfigurationSyncStates(r.Context())
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	write(w, http.StatusOK, map[string]any{"configuration_sync": s.configurationSyncViews(r.Context(), states)})
}

func (s *Server) configurationSyncRetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var request struct {
		ServerIDs []int64 `json:"server_ids"`
	}
	if r.Body != nil && r.ContentLength != 0 && !decode(w, r, &request) {
		return
	}
	count, err := s.store.RetryFailedConfigurationSync(r.Context(), request.ServerIDs)
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	if count == 0 {
		fail(w, errors.New("没有可重试的配置同步失败"), http.StatusConflict)
		return
	}
	auditReq(s, r, "retry", "configuration-sync", fmt.Sprintf("servers=%d", count))
	s.signalConfigurationReconcile()
	s.publishRealtime("configuration", "deployments", "tasks")
	states, _ := s.store.ListAllConfigurationSyncStates(r.Context())
	write(w, http.StatusAccepted, map[string]any{"retried": count, "configuration_sync": s.configurationSyncViews(r.Context(), states)})
}

func (s *Server) configurationSyncViews(ctx context.Context, states []store.ConfigurationSyncState) []map[string]any {
	servers, err := s.store.ListServerAgentReachability(ctx)
	if err != nil {
		logConfigurationError("list servers for sync views", err)
		return configurationSyncViews(states, nil)
	}
	views := configurationSyncViews(states, servers)
	s.attachLaneFieldsToSyncViews(ctx, views, states)
	for i := range views {
		views[i]["sessions_closed"] = 0
		views[i]["change_id"] = 0
	}
	return views
}

func configurationAgentReachable(server model.Server) bool {
	if strings.TrimSpace(server.AgentID) == "" {
		return false
	}
	return server.Status != model.ServerOffline
}

func configurationSyncViews(states []store.ConfigurationSyncState, servers []model.Server) []map[string]any {
	byID := make(map[int64]model.Server, len(servers))
	for _, server := range servers {
		byID[server.ID] = server
	}
	out := make([]map[string]any, 0, len(states))
	for _, state := range states {
		item := map[string]any{
			"server_id": state.ServerID, "desired_revision": state.WantedRevision,
			"state": state.State, "config_version": state.LastConfigVersion,
			"task_id": state.LastTaskID, "retry_count": state.RetryCount,
			"changed_at": state.ChangedAt, "updated_at": state.UpdatedAt,
		}
		if server, ok := byID[state.ServerID]; ok {
			item["agent_reachable"] = configurationAgentReachable(server)
		}
		if state.NextRetryAt != nil {
			item["next_retry_at"] = state.NextRetryAt
		}
		if state.LastError != "" {
			item["error"] = state.LastError
		}
		if len(state.Problems) > 0 {
			item["problems"] = state.Problems
		}
		out = append(out, item)
	}
	return out
}

func logConfigurationError(operation string, err error) {
	if err != nil {
		log.Printf("configuration reconciler %s: %v", operation, err)
	}
}

func configurationSyncTransientBusy(err error) bool {
	if err == nil {
		return false
	}
	if store.IsSQLiteBusy(err) {
		return true
	}
	message := err.Error()
	return strings.Contains(message, "SQLITE_BUSY") || strings.Contains(message, "database is locked")
}

func configurationLocalProblem(serverID int64, code, category, retry, message string) model.ConfigurationSyncProblem {
	return model.ConfigurationSyncProblem{Code: code, Category: category, RetryPolicy: retry, Message: message, Resources: []model.ConfigurationSyncResource{{Type: "server", ID: strconv.FormatInt(serverID, 10)}}}
}

var configurationDiagnosticKey = []byte(rand.Text())

// Fingerprints correlate unknown causes within this process only; they cannot
// recover the original error text and are not a substitute for full diagnostics.
func configurationPrepareDiagnostic(err error) string {
	reason := "unknown"
	var missing missingDNSCredentialError
	var coded interface{ Code() int }
	switch {
	case errors.As(err, &missing):
		reason = missingDNSCredentialCode
	case errors.Is(err, core.ErrListenResourceConflict):
		reason = "listen_resource_conflict"
	case errors.Is(err, core.ErrInvalidDesiredState):
		reason = "invalid_desired_state"
	case errors.Is(err, context.Canceled):
		reason = "context_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "deadline_exceeded"
	case errors.Is(err, os.ErrPermission):
		reason = "filesystem_permission"
	case errors.Is(err, os.ErrNotExist):
		reason = "filesystem_not_found"
	case errors.Is(err, sql.ErrNoRows):
		reason = "sql_no_rows"
	case errors.As(err, &coded):
		reason = fmt.Sprintf("coded_error_%d", coded.Code())
	}
	digest := hmac.New(sha256.New, configurationDiagnosticKey)
	if err != nil {
		_, _ = digest.Write([]byte(err.Error()))
	}
	cause := err
	for i := 0; i < 16 && errors.Unwrap(cause) != nil; i++ {
		cause = errors.Unwrap(cause)
	}
	return fmt.Sprintf("reason_code %s cause_type %T fingerprint %x", reason, cause, digest.Sum(nil)[:12])
}

func configurationPrepareProblem(serverID int64, err error) model.ConfigurationSyncProblem {
	var coded interface{ Code() string }
	if errors.As(err, &coded) && coded.Code() == missingDNSCredentialCode {
		return configurationLocalProblem(serverID, missingDNSCredentialCode, "configuration", "after_change", "启用 DNS 自动解析时需要选择 DNS 凭据")
	}
	if errors.Is(err, core.ErrListenResourceConflict) {
		return configurationLocalProblem(serverID, "listen_resource_conflict", "configuration", "after_change", "服务器存在监听端口冲突（多个入站或共享链式监听占用了同一端口），请检查端口分配与入站端口后重试")
	}
	if errors.Is(err, core.ErrInvalidDesiredState) {
		return configurationLocalProblem(serverID, "invalid_desired_state", "configuration", "after_change", "配置校验未通过，请检查服务器配置后重试")
	}
	return configurationLocalProblem(serverID, "preparation_failed", "preparation", "automatic", "配置准备失败，请查看主控日志或稍后重试")
}

func (s *Server) recordConfigurationPrepareError(ctx context.Context, state store.ConfigurationSyncState, err error) {
	if err == nil {
		return
	}
	if configurationSyncTransientBusy(err) {
		log.Printf("configuration reconciler waiting for SQLite writer on server %d revision %d", state.ServerID, state.WantedRevision)
		if waitErr := s.store.MarkConfigurationSyncWaiting(ctx, state.ServerID, state.WantedRevision, time.Now().UTC().Add(configurationSyncBusyRetryDelay), configurationSyncBusyWaitReason, configurationLocalProblem(state.ServerID, "database_busy", "waiting", "automatic", configurationSyncBusyWaitReason)); waitErr != nil {
			logConfigurationError("mark busy wait", waitErr)
		}
		return
	}
	problem := configurationPrepareProblem(state.ServerID, err)
	log.Printf("configuration reconciler preparation server %d revision %d code %s %s", state.ServerID, state.WantedRevision, problem.Code, configurationPrepareDiagnostic(err))
	if markErr := s.store.MarkConfigurationSyncPreparationFailure(ctx, state.ServerID, state.WantedRevision, problem.Message, problem); markErr != nil {
		logConfigurationError("mark preparation failure", markErr)
	}
}
