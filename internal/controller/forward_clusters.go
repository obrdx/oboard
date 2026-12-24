package controller

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

const forwardClusterEvaluateInterval = 15 * time.Second

// StartForwardClusterEvaluator periodically evaluates server traffic quotas
// for cluster-enabled port forwards and persists state transitions only when
// active targets or pause state actually change. Health/traffic reports remain
// pure accounting writes and never bump configuration_revision directly.
func (s *Server) StartForwardClusterEvaluator(ctx context.Context) {
	ticker := time.NewTicker(forwardClusterEvaluateInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.evaluateForwardClusters(ctx); err != nil {
				log.Printf("forward cluster evaluator: %v", err)
			}
		}
	}
}

func (s *Server) evaluateForwardClusters(ctx context.Context) (int, error) {
	return s.evaluateForwardClustersAt(ctx, time.Now().UTC())
}

func (s *Server) evaluateForwardClustersAt(ctx context.Context, now time.Time) (int, error) {
	forwards, err := s.store.ListPortForwards(ctx)
	if err != nil {
		return 0, err
	}
	hasCluster := false
	for i := range forwards {
		if forwards[i].Enabled && core.IsPortForwardCluster(forwards[i]) {
			hasCluster = true
			break
		}
	}
	if !hasCluster {
		return 0, nil
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return 0, err
	}
	serversByID := serverMapByID(servers)
	changed := 0
	for i := range forwards {
		pf := forwards[i]
		if !pf.Enabled || !core.IsPortForwardCluster(pf) {
			continue
		}
		core.NormalizePortForwardCluster(&pf)
		if pf.ClusterConfig == nil {
			continue
		}
		eval := core.EvaluateForwardCluster(pf, serversByID, now)
		if !eval.StateChanged {
			continue
		}
		updated, err := s.store.UpdatePortForwardClusterState(ctx, pf.ID, eval.NextState)
		if err != nil {
			return changed, err
		}
		if updated {
			changed++
			if eval.DeploymentChanged {
				_ = s.store.AddAudit(ctx, model.AuditLog{
					Action: "auto_" + eval.NextState.LastSwitchReason,
					Target: "port_forward:" + fmt.Sprint(pf.ID),
					Detail: fmt.Sprintf("active=%s paused=%t", strings.Join(eval.NextState.ActiveTargetIDs, ","), eval.NextState.Paused),
				})
			}
		}
	}
	if changed > 0 && s.realtime != nil {
		s.realtime.publish("port_forwards")
	}
	return changed, nil
}

func serverMapByID(servers []model.Server) map[int64]model.Server {
	byID := make(map[int64]model.Server, len(servers))
	for _, srv := range servers {
		byID[srv.ID] = srv
	}
	return byID
}

func enrichPortForwardsClusterStatus(forwards []model.PortForward, servers []model.Server) {
	hasCluster := false
	for i := range forwards {
		if core.IsPortForwardCluster(forwards[i]) {
			hasCluster = true
			break
		}
	}
	if !hasCluster {
		return
	}
	byID := serverMapByID(servers)
	now := time.Now().UTC()
	for i := range forwards {
		if core.IsPortForwardCluster(forwards[i]) {
			forwards[i].ClusterStatus = core.BuildPortForwardClusterStatus(forwards[i], byID, now)
		}
	}
}

func (s *Server) initializePortForwardClusterState(ctx context.Context, forward *model.PortForward) error {
	if !core.IsPortForwardCluster(*forward) || forward.ClusterConfig == nil {
		return nil
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return err
	}
	eval := core.EvaluateForwardCluster(*forward, serverMapByID(servers), time.Now().UTC())
	state := eval.NextState
	forward.ClusterState = &state
	return nil
}

func normalizeClusterSwitchReason(reason, fallback string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fallback
	}
	if len(reason) > 200 {
		reason = reason[:200]
	}
	return reason
}

func findClusterTarget(cfg model.ForwardClusterConfig, targetID string) (model.ForwardClusterTarget, bool) {
	targetID = strings.TrimSpace(targetID)
	for _, item := range cfg.Targets {
		if item.ID == targetID {
			return item, true
		}
	}
	return model.ForwardClusterTarget{}, false
}

func (s *Server) switchPortForwardClusterTarget(ctx context.Context, forwardID int64, targetID, reason, source string) (*model.PortForward, error) {
	forward, err := s.store.GetPortForward(ctx, forwardID)
	if err != nil {
		return nil, err
	}
	if !core.IsPortForwardCluster(*forward) || forward.ClusterConfig == nil {
		return nil, errors.New("port forward is not configured as a forward cluster")
	}
	core.NormalizePortForwardCluster(forward)
	target, ok := findClusterTarget(*forward.ClusterConfig, targetID)
	if !ok {
		return nil, fmt.Errorf("cluster target %q does not exist", targetID)
	}
	if !target.Enabled {
		return nil, fmt.Errorf("cluster target %q is disabled", target.ID)
	}
	var state model.ForwardClusterState
	if forward.ClusterState != nil {
		state = core.SanitizeForwardClusterState(*forward.ClusterConfig, *forward.ClusterState)
	}
	state.OverrideTargetID = target.ID
	state.ManualDegradedTargetIDs = removeStringID(state.ManualDegradedTargetIDs, target.ID)
	state.LatchedDegradedIDs = removeStringID(state.LatchedDegradedIDs, target.ID)
	forward.ClusterState = &state

	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	byID := serverMapByID(servers)
	eval := core.EvaluateForwardCluster(*forward, byID, now)
	nextState := eval.NextState
	nextState.LastSwitchReason = normalizeClusterSwitchReason(reason, "manual_switch")
	nextState.LastSwitchSource = source
	nextState.LastSwitchedAt = &now

	if _, err := s.store.UpdatePortForwardClusterState(ctx, forward.ID, nextState); err != nil {
		return nil, err
	}
	if s.realtime != nil {
		s.realtime.publish("port_forwards")
	}
	updated, err := s.store.GetPortForward(ctx, forward.ID)
	if err != nil {
		return nil, err
	}
	updated.ClusterStatus = core.BuildPortForwardClusterStatus(*updated, byID, now)
	return updated, nil
}

func (s *Server) setPortForwardClusterTargetState(ctx context.Context, forwardID int64, targetID string, degraded bool, reason, source string) (*model.PortForward, error) {
	forward, err := s.store.GetPortForward(ctx, forwardID)
	if err != nil {
		return nil, err
	}
	if !core.IsPortForwardCluster(*forward) || forward.ClusterConfig == nil {
		return nil, errors.New("port forward is not configured as a forward cluster")
	}
	core.NormalizePortForwardCluster(forward)
	target, ok := findClusterTarget(*forward.ClusterConfig, targetID)
	if !ok {
		return nil, fmt.Errorf("cluster target %q does not exist", targetID)
	}
	var state model.ForwardClusterState
	if forward.ClusterState != nil {
		state = core.SanitizeForwardClusterState(*forward.ClusterConfig, *forward.ClusterState)
	}
	defaultReason := "manual_recover"
	if degraded {
		defaultReason = "manual_degrade"
		if !slices.Contains(state.ManualDegradedTargetIDs, target.ID) {
			state.ManualDegradedTargetIDs = append(state.ManualDegradedTargetIDs, target.ID)
		}
		if state.OverrideTargetID == target.ID {
			state.OverrideTargetID = ""
		}
	} else {
		state.ManualDegradedTargetIDs = removeStringID(state.ManualDegradedTargetIDs, target.ID)
		state.LatchedDegradedIDs = removeStringID(state.LatchedDegradedIDs, target.ID)
	}
	forward.ClusterState = &state

	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	byID := serverMapByID(servers)
	eval := core.EvaluateForwardCluster(*forward, byID, now)
	nextState := eval.NextState
	nextState.LastSwitchReason = normalizeClusterSwitchReason(reason, defaultReason)
	nextState.LastSwitchSource = source
	nextState.LastSwitchedAt = &now

	if _, err := s.store.UpdatePortForwardClusterState(ctx, forward.ID, nextState); err != nil {
		return nil, err
	}
	if s.realtime != nil {
		s.realtime.publish("port_forwards")
	}
	updated, err := s.store.GetPortForward(ctx, forward.ID)
	if err != nil {
		return nil, err
	}
	updated.ClusterStatus = core.BuildPortForwardClusterStatus(*updated, byID, now)
	return updated, nil
}

func (s *Server) clearPortForwardClusterOverride(ctx context.Context, forwardID int64, reason, source string) (*model.PortForward, error) {
	forward, err := s.store.GetPortForward(ctx, forwardID)
	if err != nil {
		return nil, err
	}
	if !core.IsPortForwardCluster(*forward) || forward.ClusterConfig == nil {
		return nil, errors.New("port forward is not configured as a forward cluster")
	}
	core.NormalizePortForwardCluster(forward)
	var state model.ForwardClusterState
	if forward.ClusterState != nil {
		state = core.SanitizeForwardClusterState(*forward.ClusterConfig, *forward.ClusterState)
	}
	state.OverrideTargetID = ""
	state.ManualDegradedTargetIDs = nil
	state.LatchedDegradedIDs = nil
	forward.ClusterState = &state

	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	byID := serverMapByID(servers)
	eval := core.EvaluateForwardCluster(*forward, byID, now)
	nextState := eval.NextState
	nextState.LastSwitchReason = normalizeClusterSwitchReason(reason, "clear_override")
	nextState.LastSwitchSource = source
	nextState.LastSwitchedAt = &now

	if _, err := s.store.UpdatePortForwardClusterState(ctx, forward.ID, nextState); err != nil {
		return nil, err
	}
	if s.realtime != nil {
		s.realtime.publish("port_forwards")
	}
	updated, err := s.store.GetPortForward(ctx, forward.ID)
	if err != nil {
		return nil, err
	}
	updated.ClusterStatus = core.BuildPortForwardClusterStatus(*updated, byID, now)
	return updated, nil
}

func removeStringID(items []string, target string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item != target {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) portForwardSwitchTarget(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req struct {
		TargetID string `json:"target_id"`
		Reason   string `json:"reason"`
	}
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.TargetID) == "" {
		fail(w, errors.New("target_id is required"), 400)
		return
	}
	updated, err := s.switchPortForwardClusterTarget(r.Context(), id, req.TargetID, req.Reason, "operator")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, err, 404)
			return
		}
		fail(w, err, 400)
		return
	}
	auditReq(s, r, "cluster_switch_target", "port_forward", fmt.Sprint(id))
	write(w, 200, map[string]any{"port_forward": updated})
}

func (s *Server) portForwardTargetState(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req struct {
		TargetID string `json:"target_id"`
		State    string `json:"state"`
		Reason   string `json:"reason"`
	}
	if !decode(w, r, &req) {
		return
	}
	stateValue := strings.ToLower(strings.TrimSpace(req.State))
	if strings.TrimSpace(req.TargetID) == "" || (stateValue != "active" && stateValue != "degraded") {
		fail(w, errors.New("target_id and state (active or degraded) are required"), 400)
		return
	}
	updated, err := s.setPortForwardClusterTargetState(r.Context(), id, req.TargetID, stateValue == "degraded", req.Reason, "operator")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, err, 404)
			return
		}
		fail(w, err, 400)
		return
	}
	auditReq(s, r, "cluster_target_state", "port_forward", fmt.Sprint(id))
	write(w, 200, map[string]any{"port_forward": updated})
}

func (s *Server) portForwardClearOverride(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 && !decode(w, r, &req) {
		return
	}
	updated, err := s.clearPortForwardClusterOverride(r.Context(), id, req.Reason, "operator")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, err, 404)
			return
		}
		fail(w, err, 400)
		return
	}
	auditReq(s, r, "cluster_clear_override", "port_forward", fmt.Sprint(id))
	write(w, 200, map[string]any{"port_forward": updated})
}
