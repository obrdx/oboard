package controller

import (
	"context"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func (s *Server) attachAccessChangeDelivery(ctx context.Context, result map[string]any, change *model.AccessChange) map[string]any {
	if result == nil {
		result = map[string]any{}
	}
	view := s.accessChangeDeliveryView(ctx, change)
	for key, value := range view {
		result[key] = value
	}
	return result
}

func (s *Server) attachDeliveryCompletion(ctx context.Context, result map[string]any, userID, changeID int64) map[string]any {
	return s.attachDeliveryCompletionOn(ctx, result, userID, changeID, nil)
}

func (s *Server) attachDeliveryCompletionOn(ctx context.Context, result map[string]any, userID, changeID int64, serverIDs []int64) map[string]any {
	if result == nil {
		result = map[string]any{}
	}
	result["change_id"] = changeID
	status := s.deliveryCompletionForUser(ctx, userID)
	if serverIDs != nil {
		status = s.deliveryCompletionForServers(ctx, serverIDs)
	}
	result["pending_servers"] = status.pendingServers
	result["completion"] = status.completion
	return result
}

type deliveryCompletion struct {
	pendingServers []int64
	completion     string
}

func (s *Server) deliveryCompletionForUser(ctx context.Context, userID int64) deliveryCompletion {
	if userID <= 0 {
		return deliveryCompletion{pendingServers: []int64{}, completion: "confirmed"}
	}
	serverIDs, err := s.userAccountingServerIDs(ctx, userID)
	if err != nil {
		return deliveryCompletion{pendingServers: []int64{}, completion: "pending"}
	}
	return s.deliveryCompletionForServers(ctx, serverIDs)
}

func (s *Server) deliveryCompletionForServers(ctx context.Context, serverIDs []int64) deliveryCompletion {
	pending := make([]int64, 0)
	completion := "confirmed"
	for _, serverID := range serverIDs {
		if serverID <= 0 {
			continue
		}
		auth, _ := s.store.AuthorizationState(ctx, serverID)
		users, _ := s.store.RuntimeUserState(ctx, serverID)
		if lanePending(auth, users) {
			pending = append(pending, serverID)
			next := laneCompletion(auth, users)
			if completionRank(next) > completionRank(completion) {
				completion = next
			}
		}
	}
	if len(pending) == 0 {
		return deliveryCompletion{pendingServers: []int64{}, completion: "confirmed"}
	}
	return deliveryCompletion{pendingServers: pending, completion: completion}
}

func lanePending(auth store.AuthorizationState, users store.RuntimeUserState) bool {
	authPending := auth.DesiredRevision > 0 && !auth.Confirmed()
	usersPending := users.DesiredRevision > 0 && !users.Confirmed() &&
		users.PendingReason != store.RuntimeUsersPendingAgentUpgrade &&
		users.PendingReason != store.RuntimeUsersPendingCoreConfigFallback
	return authPending || usersPending
}

func laneCompletion(auth store.AuthorizationState, users store.RuntimeUserState) string {
	if auth.PendingReason == store.AuthorizationPendingAgentUpgrade || users.PendingReason == store.RuntimeUsersPendingAgentUpgrade {
		return "upgrade_required"
	}
	if auth.LastError != "" && !auth.Retryable || users.LastError != "" && !users.Retryable {
		return "failed"
	}
	if auth.PendingReason == store.AuthorizationPendingAgentOffline || users.PendingReason == store.RuntimeUsersPendingAgentOffline {
		return "waiting_offline"
	}
	if !auth.Retryable && auth.LastError != "" || !users.Retryable && users.LastError != "" {
		return "failed"
	}
	return "pending"
}

func completionRank(value string) int {
	switch value {
	case "failed":
		return 4
	case "upgrade_required":
		return 3
	case "waiting_offline":
		return 2
	case "pending":
		return 1
	default:
		return 0
	}
}

func (s *Server) attachLaneFields(ctx context.Context, item map[string]any, serverID int64) {
	if item == nil || serverID <= 0 {
		return
	}
	auth, _ := s.store.AuthorizationState(ctx, serverID)
	users, _ := s.store.RuntimeUserState(ctx, serverID)
	attachLaneFieldsFromStates(item, auth, users)
}

func (s *Server) attachLaneFieldsToSyncViews(ctx context.Context, views []map[string]any, states []store.ConfigurationSyncState) {
	s.attachLaneFieldsFromLaneStates(ctx, views, states, s.loadServerDeliveryLaneStates(ctx))
}

func (s *Server) attachLaneFieldsFromLaneStates(ctx context.Context, views []map[string]any, states []store.ConfigurationSyncState, lanes serverDeliveryLaneStates) {
	if len(views) == 0 {
		return
	}
	if !lanes.ok {
		for i := range views {
			if i < len(states) {
				s.attachLaneFields(ctx, views[i], states[i].ServerID)
			}
		}
		return
	}
	for i := range views {
		if i >= len(states) {
			break
		}
		auth := lanes.auth[states[i].ServerID]
		if auth.ServerID == 0 {
			auth = store.AuthorizationState{ServerID: states[i].ServerID, Retryable: true}
		}
		userState := lanes.users[states[i].ServerID]
		if userState.ServerID == 0 {
			userState = store.RuntimeUserState{ServerID: states[i].ServerID, Retryable: true}
		}
		attachLaneFieldsFromStates(views[i], auth, userState)
	}
}

func attachLaneFieldsFromStates(item map[string]any, auth store.AuthorizationState, users store.RuntimeUserState) {
	if item == nil {
		return
	}
	item["desired_state"] = laneDesiredState(auth, users)
	item["effective_state"] = laneEffectiveState(auth, users)
	item["pending_reason"] = firstNonEmpty(auth.PendingReason, users.PendingReason)
	item["applied_authorization_revision"] = auth.ConfirmedRevision
	item["applied_users_revision"] = users.ConfirmedRevision
	item["last_error"] = firstNonEmpty(auth.LastError, users.LastError)
	item["retryable"] = auth.Retryable || users.Retryable
	if auth.LastIssuedExpiresAt != nil {
		item["lease_valid_until"] = auth.LastIssuedExpiresAt.UTC().Format(time.RFC3339Nano)
	}
}

func laneDesiredState(auth store.AuthorizationState, users store.RuntimeUserState) string {
	if auth.DesiredRevision == 0 && users.DesiredRevision == 0 {
		return "none"
	}
	if lanePending(auth, users) {
		return "pending"
	}
	return "applied"
}

func laneEffectiveState(auth store.AuthorizationState, users store.RuntimeUserState) string {
	if auth.Confirmed() && (users.DesiredRevision == 0 || users.Confirmed() || users.PendingReason == store.RuntimeUsersPendingAgentUpgrade || users.PendingReason == store.RuntimeUsersPendingCoreConfigFallback) {
		return "confirmed"
	}
	if auth.ConfirmedRevision > 0 || users.ConfirmedRevision > 0 {
		return "partial"
	}
	return "unconfirmed"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (s *Server) attachAggregatedLaneFields(ctx context.Context, item map[string]any, serverIDs []int64) {
	if item == nil || len(serverIDs) == 0 {
		return
	}
	var (
		anyDesired        bool
		anyPending        bool
		allConfirmed      = true
		anyConfirmed      bool
		pendingReason     string
		lastError         string
		minAuthRev        int64
		minUsersRev       int64
		hasRev            bool
		earliestLeaseEnds *time.Time
		retryable         bool
	)
	for _, serverID := range serverIDs {
		if serverID <= 0 {
			continue
		}
		auth, _ := s.store.AuthorizationState(ctx, serverID)
		users, _ := s.store.RuntimeUserState(ctx, serverID)
		if auth.DesiredRevision > 0 || users.DesiredRevision > 0 {
			anyDesired = true
		}
		if lanePending(auth, users) {
			anyPending = true
		}
		eff := laneEffectiveState(auth, users)
		if eff != "confirmed" {
			allConfirmed = false
		}
		if eff == "confirmed" || eff == "partial" {
			anyConfirmed = true
		}
		if pendingReason == "" {
			pendingReason = firstNonEmpty(auth.PendingReason, users.PendingReason)
		}
		if lastError == "" {
			lastError = firstNonEmpty(auth.LastError, users.LastError)
		}
		if !hasRev {
			minAuthRev = auth.ConfirmedRevision
			minUsersRev = users.ConfirmedRevision
			hasRev = true
		} else {
			if auth.ConfirmedRevision < minAuthRev {
				minAuthRev = auth.ConfirmedRevision
			}
			if users.ConfirmedRevision < minUsersRev {
				minUsersRev = users.ConfirmedRevision
			}
		}
		if auth.Retryable || users.Retryable {
			retryable = true
		}
		if auth.LastIssuedExpiresAt != nil {
			if earliestLeaseEnds == nil || auth.LastIssuedExpiresAt.Before(*earliestLeaseEnds) {
				ts := *auth.LastIssuedExpiresAt
				earliestLeaseEnds = &ts
			}
		}
	}
	if !hasRev {
		return
	}
	desiredState := "applied"
	if !anyDesired {
		desiredState = "none"
	} else if anyPending {
		desiredState = "pending"
	}
	effectiveState := "unconfirmed"
	if allConfirmed {
		effectiveState = "confirmed"
	} else if anyConfirmed {
		effectiveState = "partial"
	}
	item["desired_state"] = desiredState
	item["effective_state"] = effectiveState
	item["pending_reason"] = pendingReason
	item["applied_authorization_revision"] = minAuthRev
	item["applied_users_revision"] = minUsersRev
	item["last_error"] = lastError
	item["retryable"] = retryable
	if earliestLeaseEnds != nil {
		item["lease_valid_until"] = earliestLeaseEnds.UTC().Format(time.RFC3339Nano)
	}
}

func (s *Server) accessChangeDeliveryView(ctx context.Context, change *model.AccessChange) map[string]any {
	if change == nil {
		return map[string]any{"change_id": 0, "retryable": false, "pending_servers": []int64{}, "completion": "confirmed"}
	}
	switch change.Status {
	case model.AccessChangeFinalized:
		return map[string]any{
			"change_id":       change.ID,
			"desired_state":   "applied",
			"effective_state": "confirmed",
			"pending_reason":  "",
			"last_error":      "",
			"retryable":       false,
			"pending_servers": []int64{},
			"completion":      "confirmed",
		}
	case model.AccessChangeCancelled:
		return map[string]any{
			"change_id":       change.ID,
			"desired_state":   "cancelled",
			"effective_state": "cancelled",
			"pending_reason":  "",
			"last_error":      change.Error,
			"retryable":       false,
			"pending_servers": []int64{},
			"completion":      "cancelled",
		}
	case model.AccessChangeFailed:
		return map[string]any{
			"change_id":       change.ID,
			"desired_state":   "failed",
			"effective_state": "failed",
			"pending_reason":  "",
			"last_error":      change.Error,
			"retryable":       s.accessChangeRetryable(ctx, change),
			"pending_servers": []int64{},
			"completion":      "failed",
		}
	}
	out := map[string]any{
		"change_id":       change.ID,
		"retryable":       false,
		"pending_servers": []int64{},
		"completion":      "pending",
	}
	targets, err := s.store.ListAccessChangeTargets(ctx, change.ID)
	if err != nil || len(targets) == 0 {
		out["desired_state"] = "pending"
		out["effective_state"] = "unconfirmed"
		out["pending_reason"] = ""
		out["last_error"] = change.Error
		return out
	}
	serverIDs := make([]int64, 0, len(targets))
	for _, target := range targets {
		serverIDs = append(serverIDs, target.ServerID)
	}
	status := s.deliveryCompletionForServers(ctx, serverIDs)
	out["pending_servers"] = status.pendingServers
	out["completion"] = status.completion
	s.attachAggregatedLaneFields(ctx, out, serverIDs)
	// An in-flight access change is not retryable regardless of server lane defaults.
	out["retryable"] = false
	if change.Error != "" && out["last_error"] == "" {
		out["last_error"] = change.Error
	}
	return out
}
