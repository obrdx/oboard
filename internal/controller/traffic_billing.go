package controller

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

type priceTarget struct {
	Key       string                   `json:"key"`
	Kind      model.AssignableNodeType `json:"node_type"`
	ID        int64                    `json:"node_id"`
	Inbound   int64                    `json:"inbound_id"`
	Path      int64                    `json:"path_id"`
	Server    int64                    `json:"server_id"`
	Source    string                   `json:"source"`
	Supported bool                     `json:"supported"`
}

func billingTargets(data store.FullRoutingConfig) map[string]priceTarget {
	out := map[string]priceTarget{}
	caps := map[int64][]string{}
	for _, s := range data.Servers {
		caps[s.ID] = s.KernelCapabilities
	}
	for _, in := range data.Inbounds {
		src := "core"
		if in.Protocol == model.ProtocolSSH {
			src = "ssh"
		}
		key := core.NodeKeyOf(model.AssignableNodeInbound, in.ID)
		out[key] = priceTarget{key, model.AssignableNodeInbound, in.ID, in.ID, 0, in.ServerID, src, false}
	}
	steps := map[int64][]model.ProxyPathStep{}
	for _, v := range data.ProxyPathSteps {
		steps[v.PathID] = append(steps[v.PathID], v)
	}
	for _, p := range data.ProxyPaths {
		sid, ok := core.ProxyPathAccountingServerID(p, steps[p.ID], data.Inbounds)
		if !ok {
			continue
		}
		key := core.NodeKeyOf(model.AssignableNodeProxyPath, p.ID)
		src := out[core.NodeKeyOf(model.AssignableNodeInbound, p.InboundID)].Source
		out[key] = priceTarget{key, model.AssignableNodeProxyPath, p.ID, p.InboundID, p.ID, sid, src, false}
	}
	for key, t := range out {
		c := caps[t.Server]
		t.Supported = slices.Contains(c, "billing_rates_control_v1") && slices.Contains(c, model.AgentCapabilityTrafficPolicy) && (t.Source == "ssh" || slices.Contains(c, "billing_rates_v1"))
		out[key] = t
	}
	return out
}

func billingPlans(d store.FullRoutingConfig, at time.Time) map[int64]map[string]int64 {
	byPlan := map[int64]map[string]int64{}
	for _, p := range d.SubscriptionPlans {
		if p.Enabled {
			byPlan[p.ID] = map[string]int64{}
		}
	}
	for _, n := range d.ActivePlanNodes {
		if m := byPlan[n.PlanID]; m != nil && n.Enabled {
			m[core.NodeKeyOf(n.NodeType, n.NodeID)] = n.RevisionID
		}
	}
	out := map[int64]map[string]int64{}
	for _, b := range d.PlanBindings {
		if b.Enabled && (b.StartsAt == nil || !b.StartsAt.After(at)) && (b.ExpiresAt == nil || b.ExpiresAt.After(at)) {
			out[b.UserID] = byPlan[b.PlanID]
		}
	}
	return out
}

type billingProjection struct {
	state   model.BillingState
	targets map[string]priceTarget
	plans   map[int64]map[string]int64
	servers map[int64]map[int64]*model.BillingPolicy
}

// All pollers for this immutable routing snapshot share rule indexes and
// issued schedules. Only a different billing revision invalidates this cache.
func (s *Server) attachBilling(ctx context.Context, sid int64, policies map[int64]model.TrafficRuntimePolicy) error {
	ver, err := s.store.BillingVersion(ctx)
	if err != nil || ver == 0 {
		return err
	}
	snap, err := s.routingSnapshot(ctx)
	if err != nil {
		return err
	}
	snap.billingMu.Lock()
	defer snap.billingMu.Unlock()
	if snap.billing == nil || snap.billing.state.Version != ver {
		b, err := s.store.BillingState(ctx)
		if err != nil {
			return err
		}
		snap.billing = &billingProjection{state: b, targets: billingTargets(snap.data), plans: billingPlans(snap.data, snap.builtAt), servers: map[int64]map[int64]*model.BillingPolicy{}}
	}
	projection := snap.billing
	b, targets, plans := projection.state, projection.targets, projection.plans
	attach := func(byUser map[int64]*model.BillingPolicy) {
		for uid, policy := range policies {
			policy.Billing = byUser[uid]
			policies[uid] = policy
		}
	}
	if cached, ok := projection.servers[sid]; ok {
		attach(cached)
		return nil
	}
	var items []store.BillingIssue
	for uid := range snap.snapshot.UserNodes {
		for key := range snap.snapshot.UserNodes[uid] {
			t, ok := targets[key]
			if !ok || t.Server != sid {
				continue
			}
			rev := plans[uid][key]
			for from := int64(0); ; {
				d := core.ResolveBillingRate(b, uid, rev, t.Kind, t.ID, from)
				if !t.Supported {
					if core.ResolveBillingRate(b, uid, rev, t.Kind, t.ID, time.Now().Unix()).Rate != 100 {
						return errors.New("执行节点不支持流量倍率，请升级后重试")
					}
					break
				}
				items = append(items, store.BillingIssue{User: uid, Inbound: t.Inbound, Path: t.Path, Source: t.Source, Plan: rev, Rate: d.Rate, Rule: d.Source, Target: d.Target, From: from})
				if d.Expires == 0 {
					break
				}
				from = d.Expires
			}
		}
	}
	if len(items) == 0 {
		projection.servers[sid] = nil
		return nil
	}
	sort.Slice(items, func(i, j int) bool {
		a, c := items[i], items[j]
		if a.User != c.User {
			return a.User < c.User
		}
		if a.Inbound != c.Inbound {
			return a.Inbound < c.Inbound
		}
		if a.Path != c.Path {
			return a.Path < c.Path
		}
		return a.From < c.From
	})
	ids, err := s.store.IssueRates(ctx, sid, b.Version, items)
	if err != nil {
		return err
	}
	byUser := map[int64]*model.BillingPolicy{}
	for _, k := range items {
		if byUser[k.User] == nil {
			byUser[k.User] = &model.BillingPolicy{Revision: b.Version}
		}
		p := byUser[k.User]
		p.Rates = append(p.Rates, model.BillingRate{InboundID: k.Inbound, PathID: k.Path, Revision: ids[k], Rate: k.Rate, From: k.From})
	}
	projection.servers[sid] = byUser
	attach(byUser)
	return nil
}
