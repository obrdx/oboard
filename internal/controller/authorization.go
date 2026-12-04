package controller

import (
	"context"
	"strconv"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

// buildAccessSnapshot resolves the effective plan authorization from one
// routing snapshot. The snapshot is always time-effective: bindings are
// filtered by their start/expiry window and exceptions by expiry.
func (s *Server) buildAccessSnapshot(ctx context.Context, data store.FullRoutingConfig) (*core.EffectiveAccessSnapshot, error) {
	return core.BuildEffectiveAccessSnapshot(core.EffectiveAccessInput{
		Users:             data.Users,
		Bindings:          data.PlanBindings,
		Plans:             data.SubscriptionPlans,
		PlanNodes:         data.ActivePlanNodes,
		Exceptions:        data.UserNodeExceptions,
		Paths:             data.ProxyPaths,
		Steps:             data.ProxyPathSteps,
		Inbounds:          data.Inbounds,
		ExternalOutbounds: data.ExternalOutbounds,
		Now:               time.Now(),
	}), nil
}

// inboundUserCounts reports, per inbound ID, how many active users the saved
// assignments authorize: the union of users granted through a plan and users
// allowed directly, on the inbound itself or on any proxy path rooted at it,
// minus denied users. It is a count only, so the topology page never needs
// user rows or credentials to show it.
func (s *Server) inboundUserCounts(ctx context.Context) (map[string]int, error) {
	routing, err := s.routingSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	snap := routing.subscriptionAccessSnapshot()
	counts := make(map[string]int, len(snap.InboundUsers))
	for inboundID, users := range snap.InboundUsers {
		counts[strconv.FormatInt(inboundID, 10)] = len(users)
	}
	return counts, nil
}

// Subscription publication follows saved assignments; runtime authorization
// continues to use the activated snapshot and its prepare/activate gates.
func (s *Server) buildSubscriptionAccessSnapshot(ctx context.Context, data store.FullRoutingConfig) (*core.EffectiveAccessSnapshot, error) {
	data.ActivePlanNodes = data.SubscriptionPlanNodes
	data.PlanBindings = data.SubscriptionPlanBindings
	return s.buildAccessSnapshot(ctx, data)
}

func (s *Server) createPlanVersion(ctx context.Context, planID int64, mutation store.PlanVersionMutation) (*store.CreatePlanVersionResult, error) {
	result, err := s.store.CreatePlanVersion(ctx, planID, mutation)
	if err != nil {
		return nil, err
	}
	if err := s.reconcileProxyCredentials(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// authorizationMode reports the runtime authorization source. The legacy
// authorization tables are removed, so runtime is always plan-based.
func (s *Server) authorizationMode(ctx context.Context) string {
	return "plan"
}

// runtimeAccessBindings resolves the effective plan snapshot as the only
// authorization source for runtime gates (config generation, SSH plans,
// presence, audit, traffic).
func (s *Server) runtimeAccessBindings(ctx context.Context, data store.FullRoutingConfig) ([]model.InboundUser, []model.ProxyPathUser, map[int64]core.UserLimitPolicy, error) {
	snap, err := s.buildAccessSnapshot(ctx, data)
	if err != nil {
		return nil, nil, nil, err
	}
	return snap.InboundUserBindings(), snap.ProxyPathUserBindings(), snap.UserLimitPolicyMap(), nil
}

// defaultUserLimitPolicy derives a policy from the user's own fields when no
// plan binding is effective. Group inheritance is removed.
func defaultUserLimitPolicy(u model.User) core.UserLimitPolicy {
	speed := u.SpeedLimitMbps
	traffic := u.TrafficLimitBytes
	if speed < 0 {
		speed = 0
	}
	if traffic < 0 {
		traffic = 0
	}
	return core.UserLimitPolicy{
		SpeedLimitMbps:    speed,
		TrafficLimitBytes: traffic,
		TrafficResetMode:  normalizeControllerTrafficResetMode(u.TrafficResetMode),
		TrafficResetDay:   normalizeControllerTrafficResetDay(u.TrafficResetDay),
	}
}

// userPlanPolicies resolves the plan-based speed/traffic policy per user.
// Listing pages only need plan limits, not the full routing snapshot.
func (s *Server) userPlanPolicies(ctx context.Context, users []model.User) (map[int64]core.UserLimitPolicy, error) {
	plans, err := s.store.ListSubscriptionPlans(ctx)
	if err != nil {
		return nil, err
	}
	bindings, err := s.store.ListEffectiveUserPlanBindings(ctx, time.Now())
	if err != nil {
		return nil, err
	}
	snap := core.BuildEffectiveAccessSnapshot(core.EffectiveAccessInput{
		Users:    users,
		Bindings: bindings,
		Plans:    plans,
		Now:      time.Now(),
	})
	return snap.UserLimitPolicyMap(), nil
}
