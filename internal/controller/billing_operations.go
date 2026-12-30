package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/capability"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func isBillingRead(op string) bool { return slices.Contains(capability.BillingReads, op) }

var errBillingDenied = errors.New("当前授权范围不允许此计费操作")

func billingAllowed(p application.Principal, kind string, id int64) bool {
	if p.GrantPolicy != nil && !p.GrantPolicy.ResourceBoundary.AllowsResource(mcpauth.ResourceRef{Type: kind, ID: strconv.FormatInt(id, 10)}) {
		return false
	}
	if kind == "inbound" {
		return true
	}
	return p.AllowsInt64(kind+"_ids", id)
}

func billingScope(p application.Principal, d store.FullRoutingConfig) error {
	for _, s := range d.Servers {
		if !billingAllowed(p, "server", s.ID) {
			return errBillingDenied
		}
	}
	for _, n := range d.Inbounds {
		if !billingAllowed(p, "inbound", n.ID) {
			return errBillingDenied
		}
	}
	for _, n := range d.ProxyPaths {
		if !billingAllowed(p, "proxy_path", n.ID) {
			return errBillingDenied
		}
	}
	for _, u := range d.Users {
		if !billingAllowed(p, "user", u.ID) {
			return errBillingDenied
		}
	}
	for _, a := range d.SubscriptionPlans {
		if !billingAllowed(p, "subscription_plan", a.ID) {
			return errBillingDenied
		}
	}
	return nil
}

func (s *Server) queryRates(ctx context.Context, p application.Principal, op string, raw json.RawMessage) (any, error) {
	var i model.BillingInput
	if err := strictAutomationInput(raw, &i); err != nil {
		return nil, err
	}
	if op == "billing.preview" {
		return s.runBilling(ctx, p, i.Operation, i, false)
	}
	snap, err := s.routingSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if err = billingScope(p, snap.data); err != nil {
		return nil, err
	}
	switch op {
	case "billing.usage", "billing.effective", "users.billing.get":
		if i.UserID <= 0 || !billingAllowed(p, "user", i.UserID) {
			return nil, errBillingDenied
		}
	case "subscription_plans.billing.get":
		if i.PlanID <= 0 || !billingAllowed(p, "subscription_plan", i.PlanID) {
			return nil, errBillingDenied
		}
	case "billing.changes.get":
		if i.ChangeID <= 0 {
			return nil, errors.New("缺少变更编号")
		}
	}
	b, err := s.store.BillingState(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"version": b.Version}
	switch op {
	case "billing.usage":
		if i.UserID <= 0 || !billingAllowed(p, "user", i.UserID) {
			return nil, errBillingDenied
		}
		out["items"], err = s.store.BillingUsage(ctx, i.UserID)
	case "billing.changes.get", "billing.changes.list":
		out["items"], err = s.store.BillingHistory(ctx, i.ChangeID)
	case "billing_groups.list":
		out["groups"] = b.Groups
	case "billing_groups.get":
		out["group"] = b.Groups[i.Group.ID]
	case "billing_nodes.list":
		out["nodes"] = b.Nodes
		out["groups"] = b.Groups
	case "users.billing.get":
		out["rules"] = b.Users[i.UserID]
	case "subscription_plans.billing.get":
		for _, a := range snap.data.SubscriptionPlans {
			if a.ID == i.PlanID {
				out["plan"] = a
				out["rules"] = b.Plans[a.LatestRevisionID]
				out["active_rules"] = b.Plans[a.CurrentRevisionID]
			}
		}
	case "billing.effective":
		plans := billingPlans(snap.data, time.Now())
		targets := billingTargets(snap.data)
		rows := map[string]any{}
		for key := range snap.snapshot.UserNodes[i.UserID] {
			t, ok := targets[key]
			if !ok {
				rows[key] = map[string]any{"source": "unmetered"}
				continue
			}
			rows[key] = core.ResolveBillingRate(b, i.UserID, plans[i.UserID][key], t.Kind, t.ID, time.Now().Unix())
		}
		out["rules"] = b.Users[i.UserID]
		out["effective"] = rows
		out["applied"], err = s.store.AppliedRates(ctx, i.UserID, time.Now().Unix())
	case "billing.matrix":
		d := snap.data
		meta, e := s.store.ListNodeMetadata(ctx)
		if e != nil {
			return nil, e
		}
		catalog, e := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{Servers: d.Servers, Inbounds: d.Inbounds, ProxyPaths: d.ProxyPaths, ProxyPathSteps: d.ProxyPathSteps, ExternalOutbounds: d.ExternalOutbounds, NodeMetadata: meta})
		if e != nil {
			return nil, e
		}
		targets := billingTargets(d)
		rows := []map[string]any{}
		for _, n := range catalog {
			t, ok := targets[n.Key]
			if !ok {
				continue
			}
			rows = append(rows, map[string]any{"key": n.Key, "name": n.Name, "node_type": n.Type, "node_id": n.ID, "supported": t.Supported, "default": core.ResolveBillingRate(b, 0, 0, n.Type, n.ID, 0)})
		}
		matrix := map[int64]map[string]core.BillingDecision{}
		for _, n := range d.SubscriptionPlanNodes {
			key := core.NodeKeyOf(n.NodeType, n.NodeID)
			if _, ok := targets[key]; !ok {
				continue
			}
			if matrix[n.PlanID] == nil {
				matrix[n.PlanID] = map[string]core.BillingDecision{}
			}
			matrix[n.PlanID][key] = core.ResolveBillingRate(b, 0, n.RevisionID, n.NodeType, n.NodeID, 0)
		}
		b.Users = nil
		out["config"] = b
		out["items"] = rows
		out["matrix"] = matrix
		out["plans"] = d.SubscriptionPlans
	default:
		return nil, errors.New("unknown billing query")
	}
	return out, err
}

func (s *Server) runBilling(ctx context.Context, p application.Principal, op string, i model.BillingInput, apply bool) (map[string]any, error) {
	if len(i.UserIDs) > 0 {
		return nil, errors.New("批量成员由服务端解析")
	}
	if !slices.Contains(capability.BillingWrites, op) {
		return nil, errors.New("无效的计费操作")
	}
	snap, err := s.routingSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if err = billingScope(p, snap.data); err != nil {
		return nil, err
	}
	b, err := s.store.BillingState(ctx)
	if err != nil {
		return nil, err
	}
	if i.Version != b.Version {
		return nil, store.ErrBillingConflict
	}
	i.Reason = strings.TrimSpace(i.Reason)
	if i.Reason == "" || len([]rune(i.Reason)) > 500 {
		return nil, errors.New("请填写变更原因，最多 500 字")
	}
	g := i.Group
	g.Name = strings.TrimSpace(g.Name)
	i.Group = g
	after := model.BillingState{Groups: maps.Clone(b.Groups), Nodes: maps.Clone(b.Nodes), Plans: maps.Clone(b.Plans), Users: maps.Clone(b.Users)}
	targets := billingTargets(snap.data)
	c := &store.BillingChange{Operation: op, Actor: p.ID}
	at := time.Now().Unix()
	if len(i.Rules) > 200 {
		return nil, errors.New("一次最多保存 200 条规则")
	}
	seen := map[string]bool{}
	for _, r := range i.Rules {
		key := fmt.Sprintf("%s:%d", r.Kind, r.ID)
		if seen[key] || r.Rate < 1 || r.Rate > 10000 || r.Expires < 0 || r.Expires > 0 && (r.Expires <= at && !(op == "users.billing.update" && slices.Contains(b.Users[i.UserID], r)) || r.Expires > 253402300799) {
			return nil, errors.New("规则重复、倍率越界或有效期无效")
		}
		seen[key] = true
		switch r.Kind {
		case "all":
			if r.ID != 0 {
				return nil, errors.New("统一倍率的目标 ID 必须为 0")
			}
		case "group":
			if _, ok := b.Groups[r.ID]; !ok {
				return nil, errors.New("计费组不存在")
			}
		case "inbound", "proxy_path":
			if _, ok := targets[key]; !ok {
				return nil, errors.New("该节点不可计量")
			}
		default:
			return nil, errors.New("未知计费目标")
		}
	}
	validGroup := func(id int64) bool { _, ok := b.Groups[id]; return ok }
	var retry []int64
	noChange := false
	switch op {
	case "billing_groups.create", "billing_groups.update", "billing_groups.archive":
		if op != "billing_groups.create" && !validGroup(g.ID) {
			return nil, errors.New("计费组不存在")
		}
		c.Before = b.Groups[g.ID]
		if op == "billing_groups.archive" {
			if !i.Confirm {
				return nil, errors.New("请确认归档")
			}
			for _, n := range b.Nodes {
				if n.Group == g.ID {
					return nil, errors.New("请先移出组内节点")
				}
			}
			for _, sets := range []map[int64][]model.BillingRule{b.Users, b.Plans} {
				for _, rs := range sets {
					for _, r := range rs {
						if r.Kind == "group" && r.ID == g.ID {
							return nil, errors.New("请先移除套餐或用户引用")
						}
					}
				}
			}
			delete(after.Groups, g.ID)
		} else {
			if g.Name == "" || len([]rune(g.Name)) > 80 || g.Rate < 1 || g.Rate > 10000 || op == "billing_groups.create" && g.ID != 0 {
				return nil, errors.New("计费组名称或倍率无效")
			}
			for id, a := range b.Groups {
				if id != g.ID && strings.EqualFold(a.Name, g.Name) {
					return nil, errors.New("计费组名称重复")
				}
			}
			if g.ID > 0 {
				prior := b.Groups[g.ID]
				noChange = prior.Name == g.Name && prior.Description == g.Description && prior.Rate == g.Rate
				after.Groups[g.ID] = g
			}
		}
	case "billing_nodes.update":
		if len(i.Nodes) == 0 || len(i.Nodes) > 200 {
			return nil, errors.New("请选择 1 至 200 个节点")
		}
		prev := map[string]model.BillingNode{}
		noChange = true
		for _, n := range i.Nodes {
			key := fmt.Sprintf("%s:%d", n.Kind, n.ID)
			t, ok := targets[key]
			if _, dup := prev[key]; dup || !ok || n.Rate < 0 || n.Rate > 10000 || n.Group != 0 && !validGroup(n.Group) {
				return nil, errors.New("节点重复、不可计量或配置错误")
			}
			prev[key] = b.Nodes[key]
			noChange = noChange && prev[key].Group == n.Group && prev[key].Rate == n.Rate
			after.Nodes[key] = n
			if !t.Supported && core.ResolveBillingRate(after, 0, 0, t.Kind, t.ID, at).Rate != 100 {
				return nil, errors.New("节点尚不支持倍率，请升级执行端")
			}
		}
		c.Before = prev
	case "subscription_plans.billing.update":
		if i.Rules == nil || i.BaseID <= 0 || i.Lock <= 0 {
			return nil, errors.New("缺少套餐版本或完整倍率规则")
		}
		var found bool
		for _, a := range snap.data.SubscriptionPlans {
			if a.ID == i.PlanID {
				found = a.LockVersion == i.Lock && a.LatestRevisionID == i.BaseID
				if a.CurrentRevisionID != a.LatestRevisionID {
					return nil, errors.New("套餐正在发布，请在生效后修改倍率")
				}
			}
		}
		if !found {
			return nil, store.ErrBillingConflict
		}
		for _, r := range i.Rules {
			if r.Expires != 0 {
				return nil, errors.New("仅个人规则支持有效期")
			}
			if r.Kind == "all" || r.Kind == "group" {
				continue
			}
			if !slices.ContainsFunc(snap.data.ActivePlanNodes, func(n model.SubscriptionPlanNode) bool {
				return n.PlanID == i.PlanID && string(n.NodeType) == r.Kind && n.NodeID == r.ID
			}) {
				return nil, errors.New("指定节点不在套餐中")
			}
		}
		noChange = sameBillingRules(b.Plans[i.BaseID], i.Rules)
		c.Before = b.Plans[i.BaseID]
		after.Plans[i.BaseID] = i.Rules
	case "users.billing.update", "users.billing.batch":
		if i.Rules == nil {
			return nil, errors.New("缺少规则列表")
		}
		i.UserIDs = nil
		if op == "users.billing.update" {
			if i.Action != "" || i.UserGroupID != 0 || !slices.ContainsFunc(snap.data.Users, func(u model.User) bool { return u.ID == i.UserID }) {
				return nil, errors.New("用户或操作无效")
			}
			i.UserIDs = []int64{i.UserID}
		} else {
			if i.UserGroupID <= 0 || len(i.Rules) != 1 || !slices.Contains([]string{"set", "replace", "remove"}, i.Action) {
				return nil, errors.New("批量操作必须指定用户组、动作和一条规则")
			}
			for _, m := range snap.data.UserGroupMembers {
				if m.GroupID == i.UserGroupID && m.Enabled {
					i.UserIDs = append(i.UserIDs, m.UserID)
				}
			}
			slices.Sort(i.UserIDs)
			if len(i.UserIDs) == 0 || len(i.UserIDs) > 200 {
				return nil, errors.New("批量操作须包含 1 至 200 位成员")
			}
		}
		prev := map[int64][]model.BillingRule{}
		for _, uid := range i.UserIDs {
			if p.Role == model.RoleOperator && slices.ContainsFunc(snap.data.Users, func(u model.User) bool { return u.ID == uid && u.Role == model.RoleAdmin }) {
				return nil, errBillingDenied
			}
			prev[uid] = b.Users[uid]
			for _, r := range i.Rules {
				if r.Kind == "inbound" || r.Kind == "proxy_path" {
					if _, ok := snap.snapshot.UserNodes[uid][fmt.Sprintf("%s:%d", r.Kind, r.ID)]; !ok && i.Action != "remove" && !slices.Contains(prev[uid], r) {
						return nil, errors.New("用户没有该节点的授权")
					}
				}
			}
			if op == "users.billing.update" {
				after.Users[uid] = i.Rules
				continue
			}
			rule := i.Rules[0]
			list := []model.BillingRule{}
			for _, r := range prev[uid] {
				if r.Kind == rule.Kind && r.ID == rule.ID {
					if i.Action == "set" {
						return nil, errors.New("存在同目标个人规则，请明确选择替换")
					}
					continue
				}
				list = append(list, r)
			}
			if i.Action != "remove" {
				list = append(list, rule)
			}
			after.Users[uid] = list
		}
		c.Before = prev
		noChange = true
		for uid, old := range prev {
			noChange = noChange && sameBillingRules(old, after.Users[uid])
		}
	case "billing.changes.retry":
		if i.ChangeID <= 0 {
			return nil, errors.New("缺少变更编号")
		}
		rows, e := s.store.BillingHistory(ctx, i.ChangeID)
		if e != nil {
			return nil, e
		}
		if len(rows) == 0 || rows[0]["status"] != "queued" || rows[0]["waiting"] == "" {
			return nil, errors.New("没有待重试的服务器")
		}
		for _, v := range strings.Split(rows[0]["waiting"].(string), ",") {
			id, e := strconv.ParseInt(v, 10, 64)
			if e != nil {
				return nil, e
			}
			retry = append(retry, id)
		}
	}
	// Check even unassigned plan nodes before a first assignment can activate them.
	for _, n := range snap.data.ActivePlanNodes {
		t, exists := targets[core.NodeKeyOf(n.NodeType, n.NodeID)]
		if !exists || t.Supported {
			continue
		}
		old := core.ResolveBillingRate(b, 0, n.RevisionID, t.Kind, t.ID, at)
		next := core.ResolveBillingRate(after, 0, n.RevisionID, t.Kind, t.ID, at)
		if old.Rate != next.Rate && next.Rate != 100 {
			return nil, fmt.Errorf("服务器 #%d 需要升级后才能启用倍率", t.Server)
		}
	}
	plans := billingPlans(snap.data, time.Unix(at, 0))
	changed := map[string][2]core.BillingDecision{}
	users := map[int64]bool{}
	servers := map[int64]bool{}
	for uid, nodes := range snap.snapshot.UserNodes {
		for key := range nodes {
			t, ok := targets[key]
			if !ok {
				continue
			}
			rev := plans[uid][key]
			from := core.ResolveBillingRate(b, uid, rev, t.Kind, t.ID, at)
			to := core.ResolveBillingRate(after, uid, rev, t.Kind, t.ID, at)
			if from == to && sameBillingSchedule(b, after, uid, rev, t, at) {
				continue
			}
			if !t.Supported && to.Rate != 100 {
				return nil, fmt.Errorf("服务器 #%d 不支持流量倍率，请先升级", t.Server)
			}
			if t.Supported {
				servers[t.Server] = true
			}
			users[uid] = true
			changed[fmt.Sprintf("%d/%s", uid, key)] = [2]core.BillingDecision{from, to}
		}
	}
	c.Servers = slices.Sorted(maps.Keys(servers))
	if retry != nil {
		c.Servers = retry
	}
	expected := i.Fingerprint
	i.Fingerprint = ""
	i.Operation = ""
	identities := map[int64]string{}
	for _, srv := range snap.data.Servers {
		if slices.Contains(c.Servers, srv.ID) {
			identities[srv.ID] = srv.AgentID + "|" + srv.CreatedAt.UTC().Format(time.RFC3339Nano)
		}
	}
	payload, _ := json.Marshal([]any{op, i, changed, c.Servers, c.Before, identities})
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(payload))
	out := map[string]any{"version": b.Version, "fingerprint": fingerprint, "affected_users": len(users), "affected_servers": len(c.Servers), "changed_bindings": len(changed), "server_ids": c.Servers}
	sample := map[string]any{}
	for _, k := range slices.Sorted(maps.Keys(changed)) {
		if len(sample) >= 30 {
			break
		}
		sample[k] = changed[k]
	}
	out["sample"] = sample
	if expected != "" && expected != fingerprint || apply && expected == "" {
		return nil, store.ErrBillingConflict
	}
	out["no_change"] = noChange
	if noChange {
		out["billing_confirmed"] = true
		return out, nil
	}
	if !apply {
		return out, nil
	}
	c.Input = i
	if retry != nil {
		c.ID = i.ChangeID
	} else if op == "subscription_plans.billing.update" {
		result, e := s.store.CreatePlanVersion(ctx, i.PlanID, store.PlanVersionMutation{BaseRevisionID: i.BaseID, ExpectedLockVersion: i.Lock, ChangeKind: "billing", ChangeSummary: i.Reason, CreatedBy: p.UserID, Billing: c})
		if e != nil {
			return nil, e
		}
		out["revision_id"] = result.LatestRevisionID
		out["lock_version"] = result.LockVersion
		out["reconcile_queued"] = result.RequiresDeployment
		if result.RequiresDeployment {
			s.signalPlanReconcile(i.PlanID)
			c.Servers = nil
		}
	} else if err = s.store.SaveBilling(ctx, c); err != nil {
		return nil, err
	}
	s.invalidateRoutingSnapshot()
	out["change_id"] = c.ID
	out["group_id"] = c.Input.Group.ID
	out["billing_confirmed"] = len(servers) == 0 && retry == nil
	if len(c.Servers) > 0 {
		if e := s.queueApplyTrafficPolicy(ctx, c.Servers, "billing_rates", nil); e != nil {
			out["delivery_error"] = "下发未完成，请查看变更记录并重试"
		}
	}
	return out, nil
}

func (s *Server) registerBillingOperations() {
	for _, op := range capability.BillingWrites {
		validate := func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
			var i model.BillingInput
			if err := strictAutomationInput(raw, &i); err != nil {
				return nil, err
			}
			if i.Fingerprint == "" {
				return nil, store.ErrBillingConflict
			}
			return s.runBilling(ctx, p, op, i, false)
		}
		s.automation.RegisterValidator(op, validate)
		s.automation.RegisterRevisionResolver(op, func(ctx context.Context, p application.Principal, raw json.RawMessage) (map[string]string, error) {
			result, err := validate(ctx, p, raw)
			if err != nil {
				return nil, err
			}
			return map[string]string{"billing:rules": result.(map[string]any)["fingerprint"].(string)}, nil
		})
		s.automation.Register(op, func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
			var i model.BillingInput
			if err := strictAutomationInput(raw, &i); err != nil {
				return nil, err
			}
			return s.runBilling(ctx, p, op, i, true)
		})
	}
}

func (s *Server) registerBillingWeb(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/me/billing-usage", s.auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			method(w)
			return
		}
		rows, err := s.store.BillingUsage(r.Context(), currentUser(r).ID)
		if err != nil {
			fail(w, err, 500)
			return
		}
		for _, row := range rows {
			delete(row, "inbound_id")
			delete(row, "path_id")
		}
		write(w, 200, map[string]any{"items": rows})
	}, model.RoleNone))
	routes := map[string]string{
		"GET /api/v1/billing-groups":                       "billing_groups.list",
		"GET /api/v1/billing-groups/{group_id}":            "billing_groups.get",
		"POST /api/v1/billing-groups":                      "billing_groups.create",
		"PATCH /api/v1/billing-groups/{group_id}":          "billing_groups.update",
		"DELETE /api/v1/billing-groups/{group_id}":         "billing_groups.archive",
		"GET /api/v1/billing-nodes":                        "billing_nodes.list",
		"PATCH /api/v1/billing-nodes":                      "billing_nodes.update",
		"GET /api/v1/subscription-plans/{plan_id}/billing": "subscription_plans.billing.get",
		"PUT /api/v1/subscription-plans/{plan_id}/billing": "subscription_plans.billing.update",

		"POST /api/v1/user-billing/batch":                "users.billing.batch",
		"GET /api/v1/billing/effective":                  "billing.effective",
		"GET /api/v1/billing/matrix":                     "billing.matrix",
		"POST /api/v1/billing/preview":                   "billing.preview",
		"GET /api/v1/billing/changes":                    "billing.changes.list",
		"GET /api/v1/billing/changes/{change_id}":        "billing.changes.get",
		"POST /api/v1/billing/changes/{change_id}/retry": "billing.changes.retry",
		"GET /api/v1/billing/usage":                      "billing.usage",
	}
	for pattern, op := range routes {
		mux.HandleFunc(pattern, s.auth(func(w http.ResponseWriter, r *http.Request) { s.billingWeb(w, r, op) }, model.RoleAdmin))
	}
}
func (s *Server) billingWeb(w http.ResponseWriter, r *http.Request, op string) {
	actor := currentUser(r)
	p := application.Principal{ID: fmt.Sprintf("user:%d", actor.ID), Role: actor.Role, UserID: &actor.ID, Interactive: true}
	var i model.BillingInput
	if !isBillingRead(op) || op == "billing.preview" {
		var raw json.RawMessage
		if !decode(w, r, &raw) {
			return
		}
		if err := strictAutomationInput(raw, &i); err != nil {
			fail(w, err, 400)
			return
		}
	}
	for key, dest := range map[string]*int64{"user_id": &i.UserID, "plan_id": &i.PlanID, "group_id": &i.Group.ID, "change_id": &i.ChangeID} {
		v := r.PathValue(key)
		if v == "" && key == "user_id" && (op == "billing.effective" || op == "billing.usage") {
			v = r.URL.Query().Get(key)
			if v == "" {
				fail(w, errors.New("请指定用户"), 400)
				return
			}
		}
		if v != "" {
			id, e := strconv.ParseInt(v, 10, 64)
			if e != nil || id <= 0 || (*dest != 0 && *dest != id) {
				fail(w, errors.New("资源编号无效"), 400)
				return
			}
			*dest = id
		}
	}
	var result any
	var err error
	switch {
	case op == "billing.preview":
		result, err = s.runBilling(r.Context(), p, i.Operation, i, false)
	case isBillingRead(op):
		raw, _ := json.Marshal(i)
		result, err = s.queryRates(r.Context(), p, op, raw)
	default:
		result, err = s.runBilling(r.Context(), p, op, i, true)
	}
	if err != nil {
		code := 422
		if errors.Is(err, store.ErrBillingConflict) || errors.Is(err, store.ErrPlanRevisionConflict) {
			code = 409
		}
		if errors.Is(err, errBillingDenied) {
			code = 403
		}
		fail(w, err, code)
		return
	}
	write(w, 200, result)
}

func sameBillingRules(a, b []model.BillingRule) bool {
	if len(a) != len(b) {
		return false
	}
	for _, r := range a {
		if !slices.Contains(b, r) {
			return false
		}
	}
	return true
}

func sameBillingSchedule(a, b model.BillingState, uid, plan int64, t priceTarget, at int64) bool {
	for {
		before := core.ResolveBillingRate(a, uid, plan, t.Kind, t.ID, at)
		after := core.ResolveBillingRate(b, uid, plan, t.Kind, t.ID, at)
		if before != after {
			return false
		}
		if before.Expires == 0 {
			return true
		}
		at = before.Expires
	}
}
