package controller

import (
	"context"
	"encoding/json"
	"time"

	"github.com/OboardProject/oboard/internal/auditrisk"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

const (
	userDashboardStatusNormal    = "normal"
	userDashboardStatusAttention = "attention"

	userDashboardReasonAccountInactive       = "account_inactive"
	userDashboardReasonNoActivePlan          = "no_active_plan"
	userDashboardReasonSubscriptionSuspended = "subscription_suspended"
	userDashboardReasonQuotaExceeded         = "quota_exceeded"
	userDashboardReasonAuditRisk             = "audit_risk"
)

type userDashboardTraffic struct {
	ActualBytes int64  `json:"actual_bytes"`
	UsedBytes   int64  `json:"used_bytes"`
	LimitBytes  int64  `json:"limit_bytes"`
	QuotaState  string `json:"quota_state"`
	PeriodEnd   string `json:"period_end,omitempty"`
}

type userDashboardAudit struct {
	Enabled bool `json:"enabled"`
	Risk    bool `json:"risk"`
}

type userDashboardOverview struct {
	AssignedNodeCount int                  `json:"assigned_node_count"`
	AccountStatus     string               `json:"account_status"`
	StatusReasons     []string             `json:"status_reasons"`
	HasActivePlan     bool                 `json:"has_active_plan"`
	Traffic           userDashboardTraffic `json:"traffic"`
	Audit             userDashboardAudit   `json:"audit"`
}

type userDashboardAnnouncement struct {
	ID        int64     `json:"id"`
	ActorName string    `json:"actor_name"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

func userDashboardAnnouncements(items []model.NotificationAnnouncement) []userDashboardAnnouncement {
	out := make([]userDashboardAnnouncement, 0, len(items))
	for _, item := range items {
		out = append(out, userDashboardAnnouncement{ID: item.ID, ActorName: item.ActorName, Title: item.Title, Body: item.Body, CreatedAt: item.CreatedAt})
	}
	return out
}

func (s *Server) userDashboardOverview(ctx context.Context, user model.User) (userDashboardOverview, error) {
	overview := userDashboardOverview{AccountStatus: userDashboardStatusNormal, StatusReasons: []string{}}
	routing, err := s.routingSnapshot(ctx)
	if err != nil {
		return overview, err
	}
	data := routing.data
	now := time.Now()
	snapshot, err := s.buildAccessSnapshot(ctx, data)
	if err != nil {
		return overview, err
	}
	overview.AssignedNodeCount = len(snapshot.EffectiveNodeKeys(user.ID))
	overview.HasActivePlan = hasEffectiveDashboardPlanAt(data.PlanBindings, data.SubscriptionPlans, user.ID, now)

	limit, ok := snapshot.UserLimitPolicyMap()[user.ID]
	if !ok {
		limit = defaultUserLimitPolicy(user)
	}
	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		return overview, err
	}
	periodKey, start, end, err := s.resolvedTrafficWindow(ctx, user.ID, time.Now(), limit, trafficLocation(settings))
	if err != nil {
		return overview, err
	}
	period, err := s.store.EnsureTrafficPeriod(ctx, user.ID, periodKey, start, end, limit.TrafficLimitBytes)
	if err != nil {
		return overview, err
	}
	actual, err := s.store.ActualPeriodBytes(ctx, user.ID, periodKey)
	if err != nil {
		return overview, err
	}
	overview.Traffic = userDashboardTraffic{ActualBytes: actual,
		UsedBytes:  max(int64(0), period.Upload+period.Download),
		LimitBytes: max(int64(0), limit.TrafficLimitBytes),
		QuotaState: period.State,
		PeriodEnd:  period.EndsAt.UTC().Format(time.RFC3339Nano),
	}

	overview.Audit, err = s.userDashboardAudit(ctx, user.ID)
	if err != nil {
		return overview, err
	}
	overview.StatusReasons = userDashboardStatusReasons(user, overview)
	if len(overview.StatusReasons) > 0 {
		overview.AccountStatus = userDashboardStatusAttention
	}
	return overview, nil
}

func hasEffectiveDashboardPlan(bindings []model.UserPlanBinding, plans []model.SubscriptionPlan, userID int64) bool {
	return hasEffectiveDashboardPlanAt(bindings, plans, userID, time.Now())
}

func hasEffectiveDashboardPlanAt(bindings []model.UserPlanBinding, plans []model.SubscriptionPlan, userID int64, now time.Time) bool {
	planByID := make(map[int64]model.SubscriptionPlan, len(plans))
	for _, plan := range plans {
		planByID[plan.ID] = plan
	}
	for _, binding := range bindings {
		if binding.UserID != userID || !binding.Enabled {
			continue
		}
		if binding.StartsAt != nil && binding.StartsAt.After(now) {
			continue
		}
		if binding.ExpiresAt != nil && !binding.ExpiresAt.After(now) {
			continue
		}
		plan, ok := planByID[binding.PlanID]
		if ok && plan.Enabled && plan.CurrentRevisionID > 0 {
			return true
		}
	}
	return false
}

func (s *Server) userDashboardAudit(ctx context.Context, userID int64) (userDashboardAudit, error) {
	state := s.auditSettingsState(ctx)
	connectionEnabled := state.Enabled && state.Connection
	subscriptionEnabled := state.Enabled && state.Subscription
	audit := userDashboardAudit{Enabled: connectionEnabled || subscriptionEnabled}
	if !audit.Enabled {
		return audit, nil
	}
	// Read the persisted account audit snapshot directly instead of running
	// retired live connection/subscription scans on every dashboard page load.
	page, err := s.store.ListAccountAuditSnapshots(ctx, store.AccountAuditQuery{UserID: userID, Limit: 1})
	if err != nil {
		return audit, err
	}
	rows, ok := page.Items.([]store.AccountAuditRow)
	if !ok || len(rows) == 0 || len(rows[0].Snapshot) == 0 {
		return audit, nil
	}
	var snapshot auditrisk.Snapshot
	if err := json.Unmarshal(rows[0].Snapshot, &snapshot); err != nil {
		return audit, nil
	}
	activityScore, exposureScore := 0, 0
	if connectionEnabled && snapshot.Activity != nil {
		activityScore = snapshot.Activity.Lower
	}
	if subscriptionEnabled && snapshot.Exposure != nil {
		exposureScore = snapshot.Exposure.Lower
	}
	audit.Risk = userDashboardAuditRisk(activityScore, exposureScore)
	return audit, nil
}

func userDashboardAuditRisk(connectionScore, subscriptionScore int) bool {
	higher, lower := max(connectionScore, subscriptionScore), min(connectionScore, subscriptionScore)
	return min(100, higher+int(0.20*float64(lower))) >= 55
}

func userDashboardStatusReasons(user model.User, overview userDashboardOverview) []string {
	reasons := make([]string, 0, 5)
	if user.Status != "active" {
		reasons = append(reasons, userDashboardReasonAccountInactive)
	}
	if !overview.HasActivePlan {
		reasons = append(reasons, userDashboardReasonNoActivePlan)
	}
	if user.SubscriptionSuspended {
		reasons = append(reasons, userDashboardReasonSubscriptionSuspended)
	}
	if overview.Traffic.QuotaState == "quota_exceeded" {
		reasons = append(reasons, userDashboardReasonQuotaExceeded)
	}
	if overview.Audit.Risk {
		reasons = append(reasons, userDashboardReasonAuditRisk)
	}
	return reasons
}
