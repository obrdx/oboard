package controller

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/core/planphase"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

// planAssignmentData is the read-only snapshot the node catalog and plan APIs
// are computed from. The effective access snapshot is the single resolution
// entry for user-node relations; the legacy authorization tables stay inputs to
// shadow comparison and to legacy runtime mode only.
type planAssignmentData struct {
	users            []model.User
	bindings         []model.UserPlanBinding
	plans            []model.SubscriptionPlan
	planNodes        []model.SubscriptionPlanNode
	desiredPlanNodes []model.SubscriptionPlanNode
	exceptions       []model.UserNodeException
	config           store.FullRoutingConfig
	serverOnline     map[int64]bool
	nodeMetadata     map[string]model.AssignableNodeMetadata
	snapshot         *core.EffectiveAccessSnapshot
}

func (s *Server) loadPlanAssignmentData(ctx context.Context) (*planAssignmentData, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	bindings, err := s.store.ListEffectiveUserPlanBindings(ctx, time.Now())
	if err != nil {
		return nil, err
	}
	plans, err := s.store.ListSubscriptionPlans(ctx)
	if err != nil {
		return nil, err
	}
	planNodes, err := s.store.ListAllPlanNodes(ctx)
	if err != nil {
		return nil, err
	}
	exceptions, err := s.store.ListUserNodeExceptions(ctx)
	if err != nil {
		return nil, err
	}
	config, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, err
	}
	nodeMetadata, err := s.store.ListNodeMetadata(ctx)
	if err != nil {
		return nil, err
	}
	serverOnline := make(map[int64]bool, len(config.Servers))
	for _, server := range config.Servers {
		serverOnline[server.ID] = server.Status == model.ServerOnline
	}
	data := &planAssignmentData{
		users:            users,
		bindings:         bindings,
		plans:            plans,
		planNodes:        planNodes,
		desiredPlanNodes: config.SubscriptionPlanNodes,
		exceptions:       exceptions,
		config:           config,
		serverOnline:     serverOnline,
		nodeMetadata:     nodeMetadata,
	}
	data.snapshot = core.BuildEffectiveAccessSnapshot(core.EffectiveAccessInput{
		Users:             users,
		Bindings:          bindings,
		Plans:             plans,
		PlanNodes:         planNodes,
		Exceptions:        exceptions,
		Paths:             config.ProxyPaths,
		Steps:             config.ProxyPathSteps,
		Inbounds:          config.Inbounds,
		ExternalOutbounds: config.ExternalOutbounds,
		Now:               time.Now(),
	})
	return data, nil
}

func (d *planAssignmentData) now() time.Time { return time.Now() }

func (d *planAssignmentData) planByID(id int64) *model.SubscriptionPlan {
	for i := range d.plans {
		if d.plans[i].ID == id {
			return &d.plans[i]
		}
	}
	return nil
}

// planMembership maps a node key to the saved desired plans that directly
// contain it. Management views should acknowledge a successful save
// immediately; effective users continue to resolve from the active snapshot.
func (d *planAssignmentData) planMembership() map[string][]model.SubscriptionPlanNode {
	out := map[string][]model.SubscriptionPlanNode{}
	for _, pn := range d.desiredPlanNodes {
		key := core.NodeKeyOf(pn.NodeType, pn.NodeID)
		out[key] = append(out[key], pn)
	}
	return out
}

// effectiveUsersByNode returns, per node key, the active users that can
// actually use the node from the effective access snapshot, plus raw
// allow/deny exception counts.
func (d *planAssignmentData) effectiveUsersByNode() (map[string][]int64, map[string]int, map[string]int) {
	allowCount := map[string]int{}
	denyCount := map[string]int{}
	for _, ex := range d.exceptions {
		if ex.Status != "" && ex.Status != model.UserNodeExceptionActive && ex.Status != model.UserNodeExceptionPending {
			continue
		}
		if ex.StartsAt != nil && ex.StartsAt.After(d.now()) || ex.ExpiresAt != nil && !ex.ExpiresAt.After(d.now()) {
			continue
		}
		key := core.NodeKeyOf(ex.NodeType, ex.NodeID)
		if ex.Effect == model.UserNodeExceptionAllow {
			allowCount[key]++
		} else {
			denyCount[key]++
		}
	}
	return d.snapshot.NodeUsers, allowCount, denyCount
}

// ---------------------------------------------------------------------------
// Assignable node catalog
// ---------------------------------------------------------------------------

type assignableNodeView struct {
	Rate         int64  `json:"rate_x100,omitempty"`
	BillingGroup string `json:"billing_group,omitempty"`
	core.AssignableNode
	Group           string                   `json:"group,omitempty"`
	Plans           []assignableNodePlanView `json:"plans"`
	EffectiveUsers  int                      `json:"effective_users"`
	AllowExceptions int                      `json:"allow_exceptions"`
	DenyExceptions  int                      `json:"deny_exceptions"`
}

type assignableNodePlanView struct {
	PlanID                 int64   `json:"plan_id"`
	Name                   string  `json:"name"`
	DisplayGroup           string  `json:"display_group,omitempty"`
	DisplayName            string  `json:"display_name"`
	DisplayNameOverride    *string `json:"display_name_override"`
	HasDisplayNameOverride bool    `json:"has_display_name_override"`
}

func (s *Server) assignableNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	data, err := s.loadPlanAssignmentData(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	nodes, err := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{
		Servers:           data.config.Servers,
		Inbounds:          data.config.Inbounds,
		ProxyPaths:        data.config.ProxyPaths,
		ProxyPathSteps:    data.config.ProxyPathSteps,
		EgressResults:     data.config.ProxyPathEgressResults,
		ExternalOutbounds: data.config.ExternalOutbounds,
		ServerOnline:      data.serverOnline,
		NodeMetadata:      data.nodeMetadata,
	})
	if err != nil {
		fail(w, err, 500)
		return
	}
	billing, err := s.store.BillingState(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	byNode, allowCount, denyCount := data.effectiveUsersByNode()
	membership := data.planMembership()
	planByID := map[int64]*model.SubscriptionPlan{}
	for i := range data.plans {
		p := data.plans[i]
		planByID[p.ID] = &p
	}
	serverRegion := map[int64]string{}
	serverNameByID := map[int64]string{}
	for _, server := range data.config.Servers {
		region, _ := core.EffectiveServerRegion(server)
		serverRegion[server.ID] = region
		serverNameByID[server.ID] = server.Name
	}

	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	entryServerID := int64Query(r, "entry_server_id", 0)
	entryRegion := core.NormalizeRegionCode(r.URL.Query().Get("entry_region"))
	exitRegion := core.NormalizeRegionCode(r.URL.Query().Get("exit_region"))
	protocol := strings.TrimSpace(r.URL.Query().Get("protocol"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	planFilter := int64Query(r, "plan_id", 0)
	unassignedOnly := r.URL.Query().Get("unassigned") == "1" || strings.EqualFold(r.URL.Query().Get("unassigned"), "true")

	filtered := make([]assignableNodeView, 0, len(nodes))
	for _, node := range nodes {
		plans := membership[node.Key]
		if planFilter != 0 {
			found := false
			for _, pn := range plans {
				if pn.PlanID == planFilter {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if unassignedOnly && len(plans) > 0 {
			continue
		}
		if entryServerID != 0 && node.EntryServerID != entryServerID {
			continue
		}
		if entryRegion != "" && serverRegion[node.EntryServerID] != entryRegion {
			continue
		}
		if exitRegion != "" && node.ExitRegion != exitRegion {
			continue
		}
		if protocol != "" && string(node.EntryProtocol) != protocol {
			continue
		}
		if status != "" && string(node.Status) != status {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(strings.Join([]string{
				node.Name,
				node.SourceName,
				node.EntryServerName,
				string(node.EntryProtocol),
				strings.Join(node.PathSummary, " "),
				node.ExitRegion,
				serverNameByID[node.EntryServerID],
			}, " "))
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		view := assignableNodeView{
			AssignableNode:  node,
			Plans:           make([]assignableNodePlanView, 0, len(plans)),
			EffectiveUsers:  len(byNode[node.Key]),
			AllowExceptions: allowCount[node.Key],
			DenyExceptions:  denyCount[node.Key],
		}
		if node.Type != model.AssignableNodeExternalOutbound {
			view.Rate = core.ResolveBillingRate(billing, 0, 0, node.Type, node.ID, 0).Rate
			view.BillingGroup = billing.Groups[billing.Nodes[node.Key].Group].Name
		}
		for _, pn := range plans {
			view.Plans = append(view.Plans, planViewForNode(planByID[pn.PlanID], pn, node.EffectiveGlobalName))
		}
		sort.Slice(view.Plans, func(i, j int) bool { return view.Plans[i].PlanID < view.Plans[j].PlanID })
		filtered = append(filtered, view)
	}

	groupBy := strings.TrimSpace(r.URL.Query().Get("group_by"))
	sortBy := strings.TrimSpace(r.URL.Query().Get("sort"))
	sort.SliceStable(filtered, func(i, j int) bool {
		switch sortBy {
		case "entry_server":
			a, b := filtered[i].EntryServerName, filtered[j].EntryServerName
			if a == b {
				return filtered[i].Name < filtered[j].Name
			}
			return a < b
		case "exit_region":
			a, b := filtered[i].ExitRegion, filtered[j].ExitRegion
			if a == b {
				return filtered[i].Name < filtered[j].Name
			}
			return a < b
		case "users":
			if filtered[i].EffectiveUsers == filtered[j].EffectiveUsers {
				return filtered[i].Name < filtered[j].Name
			}
			return filtered[i].EffectiveUsers > filtered[j].EffectiveUsers
		case "status":
			a, b := string(filtered[i].Status), string(filtered[j].Status)
			if a == b {
				return filtered[i].Name < filtered[j].Name
			}
			return a < b
		default:
			return filtered[i].Name < filtered[j].Name
		}
	})
	for i := range filtered {
		switch groupBy {
		case "entry_server":
			filtered[i].Group = filtered[i].EntryServerName
		case "exit_region":
			filtered[i].Group = filtered[i].ExitRegion
		default:
			filtered[i].Group = ""
		}
	}

	page := intQuery(r, "page", 1)
	if page < 1 {
		page = 1
	}
	pageSize := intQuery(r, "page_size", 50)
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}
	total := len(filtered)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	write(w, 200, map[string]any{"nodes": filtered[start:end], "total": total, "page": page, "page_size": pageSize, "runtime_authorization_mode": s.authorizationMode(r.Context())})
}

type assignableNodeUserView struct {
	UserID    int64      `json:"user_id"`
	Username  string     `json:"username"`
	Nickname  string     `json:"nickname,omitempty"`
	Effective bool       `json:"effective"`
	Source    string     `json:"source,omitempty"` // plan | exception_allow | exception_deny | excluded
	PlanID    int64      `json:"plan_id,omitempty"`
	PlanName  string     `json:"plan_name,omitempty"`
	Effect    string     `json:"effect,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

type assignableNodeAuthorizationView struct {
	ID           int64                         `json:"id"`
	UserID       int64                         `json:"user_id"`
	Username     string                        `json:"username"`
	Nickname     string                        `json:"nickname,omitempty"`
	Effect       model.UserNodeExceptionEffect `json:"effect"`
	Status       model.UserNodeExceptionStatus `json:"status"`
	Reason       string                        `json:"reason,omitempty"`
	StartsAt     *time.Time                    `json:"starts_at,omitempty"`
	ExpiresAt    *time.Time                    `json:"expires_at,omitempty"`
	Effective    bool                          `json:"effective"`
	PlanIncludes bool                          `json:"plan_includes"`
	PlanID       int64                         `json:"plan_id,omitempty"`
	PlanName     string                        `json:"plan_name,omitempty"`
}

func (d *planAssignmentData) nodeAuthorizationViews(nodeType model.AssignableNodeType, nodeID int64) []assignableNodeAuthorizationView {
	key := core.NodeKeyOf(nodeType, nodeID)
	userByID := map[int64]model.User{}
	for _, user := range d.users {
		userByID[user.ID] = user
	}
	bindingByUser := map[int64]model.UserPlanBinding{}
	for _, binding := range d.bindings {
		bindingByUser[binding.UserID] = binding
	}
	planByID := map[int64]model.SubscriptionPlan{}
	for _, plan := range d.plans {
		planByID[plan.ID] = plan
	}
	planHasNode := map[int64]bool{}
	for _, item := range d.planNodes {
		if item.Enabled && item.NodeType == nodeType && item.NodeID == nodeID {
			planHasNode[item.PlanID] = true
		}
	}
	now := d.now()
	views := []assignableNodeAuthorizationView{}
	for _, ex := range d.exceptions {
		if ex.NodeType != nodeType || ex.NodeID != nodeID {
			continue
		}
		if ex.Status != model.UserNodeExceptionActive && ex.Status != model.UserNodeExceptionPending {
			continue
		}
		if ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
			continue
		}
		user, ok := userByID[ex.UserID]
		if !ok || user.Status != "active" {
			continue
		}
		view := assignableNodeAuthorizationView{
			ID: ex.ID, UserID: ex.UserID, Username: user.Username, Nickname: user.Nickname,
			Effect: ex.Effect, Status: ex.Status, Reason: ex.Reason, StartsAt: ex.StartsAt, ExpiresAt: ex.ExpiresAt,
		}
		if _, ok := d.snapshot.UserNodes[ex.UserID][key]; ok {
			view.Effective = true
		}
		if binding, ok := bindingByUser[ex.UserID]; ok && planHasNode[binding.PlanID] {
			view.PlanIncludes = true
			view.PlanID = binding.PlanID
			if plan, found := planByID[binding.PlanID]; found {
				view.PlanName = plan.Name
			}
		}
		views = append(views, view)
	}
	sort.SliceStable(views, func(i, j int) bool {
		if views[i].UserID == views[j].UserID {
			return views[i].ID < views[j].ID
		}
		return views[i].UserID < views[j].UserID
	})
	return views
}

func (s *Server) assignableNodeDetail(w http.ResponseWriter, r *http.Request) {
	parts := pathParts(r.URL.Path, "/api/v1/assignable-nodes/")
	if len(parts) == 3 && parts[2] == "metadata" {
		s.assignableNodeMetadataUpdate(w, r, parts[0], parts[1])
		return
	}
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	if len(parts) < 2 {
		fail(w, errors.New("expected /api/v1/assignable-nodes/:node_type/:node_id"), 404)
		return
	}
	nodeType := model.AssignableNodeType(parts[0])
	nodeID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || nodeID <= 0 {
		fail(w, errors.New("invalid node id"), 400)
		return
	}
	data, err := s.loadPlanAssignmentData(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	nodes, err := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{
		Servers:           data.config.Servers,
		Inbounds:          data.config.Inbounds,
		ProxyPaths:        data.config.ProxyPaths,
		ProxyPathSteps:    data.config.ProxyPathSteps,
		EgressResults:     data.config.ProxyPathEgressResults,
		ExternalOutbounds: data.config.ExternalOutbounds,
		ServerOnline:      data.serverOnline,
		NodeMetadata:      data.nodeMetadata,
	})
	if err != nil {
		fail(w, err, 500)
		return
	}
	key := core.NodeKeyOf(nodeType, nodeID)
	var node *core.AssignableNode
	for i := range nodes {
		if nodes[i].Key == key {
			node = &nodes[i]
			break
		}
	}
	if node == nil {
		fail(w, sql.ErrNoRows, 404)
		return
	}
	now := data.now()
	planByID := map[int64]*model.SubscriptionPlan{}
	for i := range data.plans {
		p := data.plans[i]
		planByID[p.ID] = &p
	}
	planViews := []assignableNodePlanView{}
	for _, pn := range data.planMembership()[key] {
		planViews = append(planViews, planViewForNode(planByID[pn.PlanID], pn, node.EffectiveGlobalName))
	}
	sort.Slice(planViews, func(i, j int) bool { return planViews[i].PlanID < planViews[j].PlanID })

	userIDs := data.snapshot.NodeUsers[key]
	userByID := map[int64]model.User{}
	for _, user := range data.users {
		userByID[user.ID] = user
	}
	users := make([]assignableNodeUserView, 0, len(userIDs)+len(data.exceptions))
	seen := map[int64]bool{}
	for _, userID := range userIDs {
		user, ok := userByID[userID]
		if !ok {
			continue
		}
		seen[userID] = true
		view := assignableNodeUserView{UserID: userID, Username: user.Username, Nickname: user.Nickname, Effective: true, Source: "plan"}
		if grant, ok := data.snapshot.UserNodes[userID][key]; ok {
			if grant.Source == "exception_allow" {
				view.Source = "exception_allow"
				view.Effect = string(model.UserNodeExceptionAllow)
				view.Reason = grant.Exception.Reason
				view.ExpiresAt = grant.Exception.ExpiresAt
			} else {
				view.PlanID = grant.PlanID
				view.PlanName = grant.PlanName
			}
		}
		users = append(users, view)
	}
	for _, ex := range data.exceptions {
		if ex.Status != "" && ex.Status != model.UserNodeExceptionActive {
			continue
		}
		if ex.Effect != model.UserNodeExceptionDeny || ex.NodeType != nodeType || ex.NodeID != nodeID {
			continue
		}
		if ex.StartsAt != nil && ex.StartsAt.After(now) || ex.ExpiresAt != nil && !ex.ExpiresAt.After(now) {
			continue
		}
		user, ok := userByID[ex.UserID]
		if !ok || user.Status != "active" {
			continue
		}
		if seen[ex.UserID] {
			continue
		}
		view := assignableNodeUserView{UserID: ex.UserID, Username: user.Username, Nickname: user.Nickname, Effective: false, Source: "exception_deny", Effect: string(ex.Effect), Reason: ex.Reason}
		view.ExpiresAt = ex.ExpiresAt
		users = append(users, view)
	}
	sort.SliceStable(users, func(i, j int) bool { return users[i].UserID < users[j].UserID })

	activeExceptions := []model.UserNodeException{}
	for _, ex := range data.exceptions {
		if ex.Status != "" && ex.Status != model.UserNodeExceptionActive && ex.Status != model.UserNodeExceptionPending {
			continue
		}
		if ex.NodeType == nodeType && ex.NodeID == nodeID && (ex.ExpiresAt == nil || ex.ExpiresAt.After(now)) {
			activeExceptions = append(activeExceptions, ex)
		}
	}
	sort.Slice(activeExceptions, func(i, j int) bool { return activeExceptions[i].ID < activeExceptions[j].ID })
	write(w, 200, map[string]any{
		"node": node, "plans": planViews, "users": users, "exceptions": activeExceptions,
		"authorizations":             data.nodeAuthorizationViews(nodeType, nodeID),
		"runtime_authorization_mode": s.authorizationMode(r.Context()),
	})
}

func planViewForNode(plan *model.SubscriptionPlan, node model.SubscriptionPlanNode, globalName string) assignableNodePlanView {
	view := assignableNodePlanView{PlanID: node.PlanID, DisplayGroup: node.DisplayGroup, DisplayName: core.ResolveEffectiveNodeName(globalName, nil, node.DisplayNameOverride)}
	if plan != nil {
		view.Name = plan.Name
	}
	if node.DisplayNameOverride != nil {
		value := *node.DisplayNameOverride
		view.DisplayNameOverride = &value
		view.HasDisplayNameOverride = true
	}
	return view
}

// ---------------------------------------------------------------------------
// Subscription plans
// ---------------------------------------------------------------------------

func (s *Server) subscriptionPlans(w http.ResponseWriter, r *http.Request) {
	id := idFromPath(r.URL.Path, "/api/v1/subscription-plans/")
	parts := pathParts(r.URL.Path, "/api/v1/subscription-plans/")
	if id != 0 && len(parts) > 1 {
		s.subscriptionPlanSubroutes(w, r, id, parts[1:])
		return
	}
	switch r.Method {
	case http.MethodGet:
		if id != 0 {
			s.subscriptionPlanDetail(w, r, id)
			return
		}
		s.subscriptionPlanList(w, r)
	case http.MethodPost:
		s.subscriptionPlanCreate(w, r)
	case http.MethodPatch:
		if id == 0 {
			fail(w, errors.New("missing id"), 400)
			return
		}
		s.subscriptionPlanPatch(w, r, id)
	case http.MethodDelete:
		if id == 0 {
			fail(w, errors.New("missing id"), 400)
			return
		}
		s.subscriptionPlanDelete(w, r, id)
	default:
		method(w)
	}
}

func (s *Server) subscriptionPlanList(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListSubscriptionPlans(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	createdAtByRevision, err := s.store.ListPlanRevisionCreatedTimes(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	allNodes, err := s.store.ListSubscriptionPlanNodes(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	allBindings, err := s.store.ListActiveUserPlanBindings(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	nodeCount := map[int64]int{}
	for _, pn := range allNodes {
		nodeCount[pn.PlanID]++
	}
	memberCount := map[int64]int{}
	for _, binding := range allBindings {
		memberCount[binding.PlanID]++
	}
	views := make([]map[string]any, 0, len(plans))
	for _, plan := range plans {
		views = append(views, map[string]any{
			"id":                        plan.ID,
			"name":                      plan.Name,
			"description":               plan.Description,
			"enabled":                   plan.Enabled,
			"speed_limit_mbps":          plan.SpeedLimitMbps,
			"traffic_limit_bytes":       plan.TrafficLimitBytes,
			"traffic_reset_mode":        plan.TrafficResetMode,
			"traffic_reset_day":         plan.TrafficResetDay,
			"revision":                  plan.Revision,
			"active_revision_id":        plan.ActiveRevisionID,
			"draft_revision_id":         plan.DraftRevisionID,
			"has_draft":                 plan.DraftRevisionID != 0,
			"lock_version":              plan.LockVersion,
			"current_revision_id":       plan.CurrentRevisionID,
			"latest_revision_id":        plan.LatestRevisionID,
			"pending_revision_id":       plan.PendingRevisionID,
			"latest_version_created_at": createdAtByRevision[plan.LatestRevisionID],
			"node_count":                nodeCount[plan.ID],
			"member_count":              memberCount[plan.ID],
			"created_at":                plan.CreatedAt,
			"updated_at":                plan.UpdatedAt,
		})
	}
	write(w, 200, map[string]any{"subscription_plans": views, "runtime_authorization_mode": s.authorizationMode(r.Context())})
}

func (s *Server) subscriptionPlanDetail(w http.ResponseWriter, r *http.Request, id int64) {
	plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	activeNodes, err := s.store.ListActivePlanNodes(r.Context(), id)
	if err != nil {
		fail(w, err, 500)
		return
	}
	latestNodes, err := s.store.ListPlanRevisionNodes(r.Context(), plan.LatestRevisionID)
	if err != nil {
		fail(w, err, 500)
		return
	}
	revisions, err := s.store.ListPlanRevisions(r.Context(), id)
	if err != nil {
		fail(w, err, 500)
		return
	}
	members, err := s.store.ListUserPlanBindingsForPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 500)
		return
	}
	// Enrich nodes with catalog info so the UI does not need to fetch the entire assignable catalog
	var enrichedActive, enrichedLatest []map[string]any
	if data, err := s.loadPlanAssignmentData(r.Context()); err == nil {
		catalog, _ := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{
			Servers: data.config.Servers, Inbounds: data.config.Inbounds, ProxyPaths: data.config.ProxyPaths, ProxyPathSteps: data.config.ProxyPathSteps,
			EgressResults: data.config.ProxyPathEgressResults, ExternalOutbounds: data.config.ExternalOutbounds, ServerOnline: data.serverOnline, NodeMetadata: data.nodeMetadata,
		})
		byKey := map[string]core.AssignableNode{}
		for _, n := range catalog {
			byKey[n.Key] = n
		}
		enrich := func(nodes []model.SubscriptionPlanNode) []map[string]any {
			out := make([]map[string]any, 0, len(nodes))
			for _, pn := range nodes {
				key := core.NodeKeyOf(pn.NodeType, pn.NodeID)
				if _, ok := byKey[key]; !ok {
					// Not assignable (deleted); drop from subscription preview but keep in history
					continue
				}
				n := byKey[key]
				m := map[string]any{"node_type": pn.NodeType, "node_id": pn.NodeID, "display_group": pn.DisplayGroup, "source_type": pn.SourceType, "source_rule_id": pn.SourceRuleID, "sort_position": pn.SortPosition, "display_name_override": pn.DisplayNameOverride, "key": key}
				m["name"] = n.Name
				m["effective_global_name"] = n.EffectiveGlobalName
				m["source_name"] = n.SourceName
				m["entry_server_name"] = n.EntryServerName
				m["entry_protocol"] = string(n.EntryProtocol)
				m["exit_region"] = n.ExitRegion
				m["status"] = string(n.Status)
				m["runtime_state"] = "ready"
				if n.Status != "active" {
					m["runtime_state"] = "waiting_resource"
				}
				out = append(out, m)
			}
			return out
		}
		enrichedActive = enrich(activeNodes)
		enrichedLatest = enrich(latestNodes)
	} else {
		enrichedActive = make([]map[string]any, 0, len(activeNodes))
		for _, pn := range activeNodes {
			enrichedActive = append(enrichedActive, map[string]any{"node_type": pn.NodeType, "node_id": pn.NodeID, "display_group": pn.DisplayGroup, "key": core.NodeKeyOf(pn.NodeType, pn.NodeID), "runtime_state": "ready"})
		}
		enrichedLatest = make([]map[string]any, 0, len(latestNodes))
		for _, pn := range latestNodes {
			enrichedLatest = append(enrichedLatest, map[string]any{"node_type": pn.NodeType, "node_id": pn.NodeID, "display_group": pn.DisplayGroup, "key": core.NodeKeyOf(pn.NodeType, pn.NodeID), "runtime_state": "ready"})
		}
	}
	var currentRev, latestRev *model.SubscriptionPlanRevision
	for i := range revisions {
		if revisions[i].ID == plan.CurrentRevisionID {
			v := revisions[i]
			currentRev = &v
		}
		if revisions[i].ID == plan.LatestRevisionID {
			v := revisions[i]
			latestRev = &v
		}
	}
	reconcileState, _ := s.store.GetPlanReconcileState(r.Context(), id)
	phase := s.planPhase(r.Context(), plan, reconcileState)
	write(w, 200, map[string]any{
		"subscription_plan":          plan,
		"plan_phase":                 phase,
		"nodes":                      activeNodes,
		"latest_nodes":               latestNodes,
		"enriched_nodes":             enrichedActive,
		"enriched_latest_nodes":      enrichedLatest,
		"current_revision":           currentRev,
		"latest_revision":            latestRev,
		"reconcile_state":            reconcileState,
		"revisions":                  revisions,
		"member_count":               len(members),
		"runtime_authorization_mode": s.authorizationMode(r.Context()),
	})
}

type planNodeRequest struct {
	NodeType     model.AssignableNodeType `json:"node_type"`
	NodeID       int64                    `json:"node_id"`
	DisplayGroup string                   `json:"display_group"`
}

func (s *Server) subscriptionPlanCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		model.SubscriptionPlan
		Nodes []planNodeRequest `json:"nodes"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := validateSubscriptionPlanFields(&req.SubscriptionPlan); err != nil {
		fail(w, err, 400)
		return
	}
	req.Revision = 0
	req.ActiveRevisionID = 0
	req.DraftRevisionID = 0
	nodes, err := s.validatePlanNodeRequests(r.Context(), req.Nodes, "", false)
	if err != nil {
		fail(w, err, 400)
		return
	}
	if err := s.store.CreateSubscriptionPlan(r.Context(), &req.SubscriptionPlan, nodes); err != nil {
		fail(w, err, 500)
		return
	}
	auditReq(s, r, "create", "subscription-plan", fmt.Sprint(req.ID))
	write(w, 201, map[string]any{"subscription_plan": req.SubscriptionPlan})
}

type planPatchRequest struct {
	ExpectedRevision  int64   `json:"expected_revision"`
	Name              *string `json:"name"`
	Description       *string `json:"description"`
	Enabled           *bool   `json:"enabled"`
	SpeedLimitMbps    *int    `json:"speed_limit_mbps"`
	TrafficLimitBytes *int64  `json:"traffic_limit_bytes"`
	TrafficResetMode  *string `json:"traffic_reset_mode"`
	TrafficResetDay   *int    `json:"traffic_reset_day"`
}

func (s *Server) subscriptionPlanPatch(w http.ResponseWriter, r *http.Request, id int64) {
	var req planPatchRequest
	if !decode(w, r, &req) {
		return
	}
	plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	expected := req.ExpectedRevision
	if expected == 0 {
		expected = plan.LockVersion
	}
	name, description := plan.Name, plan.Description
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		description = strings.TrimSpace(*req.Description)
	}
	metaModel := model.SubscriptionPlan{Name: name, Description: description, Enabled: plan.Enabled}
	if req.Enabled != nil {
		metaModel.Enabled = *req.Enabled
	}
	if err := validateSubscriptionPlanFields(&metaModel); err != nil {
		fail(w, err, 400)
		return
	}
	var meta *store.PlanMetaMutation
	if req.Name != nil || req.Description != nil || req.Enabled != nil {
		meta = &store.PlanMetaMutation{Name: req.Name, Description: req.Description, Enabled: req.Enabled}
	}
	var settings *store.PlanSettingsMutation
	if req.SpeedLimitMbps != nil || req.TrafficLimitBytes != nil || req.TrafficResetMode != nil || req.TrafficResetDay != nil {
		speed, traffic, mode, day := plan.SpeedLimitMbps, plan.TrafficLimitBytes, plan.TrafficResetMode, plan.TrafficResetDay
		if req.SpeedLimitMbps != nil {
			speed = *req.SpeedLimitMbps
		}
		if req.TrafficLimitBytes != nil {
			traffic = *req.TrafficLimitBytes
		}
		if req.TrafficResetMode != nil {
			var modeErr error
			mode, modeErr = normalizePlanTrafficResetMode(*req.TrafficResetMode)
			if modeErr != nil {
				fail(w, modeErr, 400)
				return
			}
		}
		if req.TrafficResetDay != nil {
			day = normalizeControllerTrafficResetDay(*req.TrafficResetDay)
		}
		if speed < 0 || traffic < 0 {
			fail(w, errors.New("limits must be >= 0"), 400)
			return
		}
		settings = &store.PlanSettingsMutation{SpeedLimitMbps: &speed, TrafficLimitBytes: &traffic, TrafficResetMode: &mode, TrafficResetDay: &day}
	}
	changeKind := model.PlanChangeKindSettings
	changeSummary := "更新方案设置"
	if settings == nil {
		changeKind = model.PlanChangeKindSettings
		changeSummary = "更新方案信息"
	}
	result, err := s.createPlanVersion(r.Context(), id, store.PlanVersionMutation{
		BaseRevisionID:      plan.LatestRevisionID,
		ExpectedLockVersion: expected,
		Meta:                meta,
		Settings:            settings,
		ChangeKind:          changeKind,
		ChangeSummary:       changeSummary,
		CreatedBy:           requestActorID(r),
	})
	if err != nil {
		s.planVersionConflict(w, err, id)
		return
	}
	if !result.NoChange && result.RequiresDeployment {
		s.signalPlanReconcile(id)
	}
	updated, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 500)
		return
	}
	auditReq(s, r, "patch", "subscription-plan", fmt.Sprint(id))
	out := map[string]any{"subscription_plan": updated, "no_change": result.NoChange}
	if result.NoChange {
		out["latest_revision_id"] = result.LatestRevisionID
	} else {
		out["version_no"] = result.Revision.VersionNo
		out["revision"] = result.Revision
		out["pending_revision_id"] = result.PendingRevisionID
		out["reconcile_queued"] = result.RequiresDeployment
	}
	write(w, 200, out)
}

var errPlanChangeInFlight = errors.New("subscription plan(s) are still applying a change: retry after it settles")

func (s *Server) subscriptionPlanDelete(w http.ResponseWriter, r *http.Request, id int64) {
	out, err := s.deleteSubscriptionPlan(r.Context(), id, requestActorID(r), r)
	if err != nil {
		fail(w, err, planDeleteStatus(err))
		return
	}
	auditReq(s, r, "delete", "subscription-plan", fmt.Sprint(id))
	out["runtime_authorization_mode"] = s.authorizationMode(r.Context())
	write(w, 200, out)
}

func planDeleteStatus(err error) int {
	if errors.Is(err, sql.ErrNoRows) {
		return http.StatusNotFound
	}
	if errors.Is(err, errPlanChangeInFlight) {
		return http.StatusConflict
	}
	return planWriteStatus(err)
}

// deleteSubscriptionPlan removes a plan. Bound users keep their accounts and
// only lose the plan assignment. When anyone still holds an enabled binding,
// an access change unbinds them and prunes credentials before the plan row
// is deleted.
func (s *Server) deleteSubscriptionPlan(ctx context.Context, id int64, actorID *int64, r *http.Request) (map[string]any, error) {
	plan, err := s.store.GetSubscriptionPlan(ctx, id)
	if err != nil {
		return nil, err
	}
	open, err := s.store.HasOpenAccessChangeForPlan(ctx, id)
	if err != nil {
		return nil, err
	}
	if open {
		return nil, errPlanChangeInFlight
	}
	pending, err := s.store.HasPendingUserPlanBindingsForPlan(ctx, id)
	if err != nil {
		return nil, err
	}
	if pending {
		return nil, errPlanChangeInFlight
	}
	members, err := s.store.ListEnabledUserPlanBindingsForPlan(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(members) == 0 {
		if err := s.store.DeleteSubscriptionPlan(ctx, id); err != nil {
			return nil, err
		}
		return s.attachDeliveryCompletion(ctx, map[string]any{"deleted": true, "plan_id": id, "unbound_user_count": 0, "access_change_id": int64(0), "access_change_status": ""}, 0, 0), nil
	}
	change, err := s.createPlanDeleteChange(ctx, r, actorID, plan, len(members))
	if err != nil {
		return nil, err
	}
	return s.attachAccessChangeDelivery(ctx, map[string]any{
		"deleted":              false,
		"plan_id":              id,
		"unbound_user_count":   len(members),
		"access_change_id":     change.ID,
		"access_change_status": change.Status,
	}, change), nil
}

func (s *Server) subscriptionPlanSubroutes(w http.ResponseWriter, r *http.Request, id int64, parts []string) {
	if len(parts) < 1 || len(parts) > 3 {
		fail(w, errors.New("unknown subscription plan subroute"), 404)
		return
	}
	switch parts[0] {
	case "changes":
		if len(parts) != 2 {
			fail(w, errors.New("unknown subscription plan subroute"), 404)
			return
		}
		switch parts[1] {
		case "preview":
			if r.Method != http.MethodPost {
				method(w)
				return
			}
			s.planChangePreviewHandler(w, r, id)
		case "apply":
			if r.Method != http.MethodPost {
				method(w)
				return
			}
			s.planChangeApplyHandler(w, r, id)
		default:
			fail(w, errors.New("unknown subscription plan subroute"), 404)
		}
	case "disable":
		if len(parts) != 1 || r.Method != http.MethodPost {
			method(w)
			return
		}
		s.planDisable(w, r, id)
	case "nodes":
		if len(parts) != 2 {
			fail(w, errors.New("unknown subscription plan subroute"), 404)
			return
		}
		switch parts[1] {
		case "preview":
			s.planNodesPreview(w, r, id)
		case "sync":
			s.planNodesSync(w, r, id)
		case "apply":
			s.planNodesApply(w, r, id)
		default:
			fail(w, errors.New("unknown subscription plan subroute"), 404)
		}
	case "membership-rules":
		if len(parts) == 1 && r.Method == http.MethodGet {
			s.planMembershipRulesGet(w, r, id)
			return
		}
		if len(parts) == 2 && parts[1] == "preview" && r.Method == http.MethodPost {
			s.planMembershipRulesPreview(w, r, id)
			return
		}
		if len(parts) == 2 && parts[1] == "versions" && r.Method == http.MethodPost {
			s.planMembershipRulesVersionCreate(w, r, id)
			return
		}
		method(w)
	case "ordering":
		if len(parts) == 2 && parts[1] == "copy-preview" && r.Method == http.MethodPost {
			s.planOrderingCopyPreview(w, r, id)
			return
		}
		if len(parts) == 2 && parts[1] == "copy-from-plan" && r.Method == http.MethodPost {
			s.planOrderingCopyFromPlan(w, r, id)
			return
		}
		if len(parts) == 2 && parts[1] == "apply-template" {
			if r.Method != http.MethodPost {
				method(w)
				return
			}
			s.planOrderingApplyTemplate(w, r, id)
			return
		}
		if len(parts) == 2 && parts[1] == "versions" {
			if r.Method != http.MethodPost {
				method(w)
				return
			}
			s.planOrderingVersionCreate(w, r, id)
			return
		}
		if len(parts) == 2 && parts[1] == "preview" {
			if r.Method != http.MethodPost {
				method(w)
				return
			}
			s.planOrderingPreview(w, r, id)
			return
		}
		if len(parts) != 1 {
			fail(w, errors.New("unknown subscription plan subroute"), 404)
			return
		}
		s.planOrdering(w, r, id)
	case "node-presentation":
		if len(parts) == 2 && parts[1] == "versions" && r.Method == http.MethodPost {
			s.planNodePresentationVersionCreate(w, r, id)
			return
		}
		method(w)
	case "publish":
		if len(parts) != 1 || r.Method != http.MethodPost {
			method(w)
			return
		}
		s.planPublish(w, r, id)
	case "clone":
		if len(parts) != 1 || r.Method != http.MethodPost {
			method(w)
			return
		}
		s.planClone(w, r, id)
	case "revisions":
		s.planRevisions(w, r, id, parts[1:])
	default:
		fail(w, errors.New("unknown subscription plan subroute"), 404)
	}
}

func planRebase(plan *model.SubscriptionPlan) error {
	if plan == nil {
		return store.ErrPlanRevisionConflict
	}
	return &store.PlanRebaseError{LockVersion: plan.LockVersion, CurrentRevisionID: plan.CurrentRevisionID, LatestRevisionID: plan.LatestRevisionID}
}

func (s *Server) planPhase(ctx context.Context, plan *model.SubscriptionPlan, state *model.PlanReconcileState) planphase.Phase {
	facts := planphase.Facts{CurrentRevisionID: plan.CurrentRevisionID, LatestRevisionID: plan.LatestRevisionID, PendingRevisionID: plan.PendingRevisionID}
	if state != nil {
		facts.ReconcileStatus = state.Status
		facts.BlockedReason = state.BlockedReason
	}
	if open, err := s.store.GetOpenPlanAccessChange(ctx, plan.ID); err == nil && open != nil {
		facts.OpenChangeStatus = string(open.Status)
		if !open.UpdatedAt.IsZero() {
			facts.OpenChangeAge = time.Since(open.UpdatedAt)
		}
	}
	return planphase.Evaluate(facts)
}

func planWriteStatus(err error) int {
	if errors.Is(err, store.ErrPlanRevisionConflict) {
		return http.StatusConflict
	}
	if errors.Is(err, sql.ErrNoRows) {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

func (s *Server) planPublish(w http.ResponseWriter, r *http.Request, id int64) {
	var req struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	_ = decode(w, r, &req)
	plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	expected := req.ExpectedRevision
	if expected == 0 {
		expected = plan.Revision
	}
	if plan.Revision != expected {
		fail(w, planRebase(plan), http.StatusConflict)
		return
	}
	if plan.DraftRevisionID == 0 {
		fail(w, errors.New("subscription plan has no draft revision to publish"), 400)
		return
	}
	change, err := s.createPlanPublishChange(r.Context(), r, plan, plan.DraftRevisionID)
	if err != nil {
		fail(w, err, planWriteStatus(err))
		return
	}
	auditReq(s, r, "publish", "access-change", fmt.Sprintf("plan=%d change=%d", id, change.ID))
	write(w, 200, map[string]any{"published": false, "access_change_id": change.ID, "status": change.Status, "runtime_authorization_mode": s.authorizationMode(r.Context())})
}

func (s *Server) planClone(w http.ResponseWriter, r *http.Request, id int64) {
	plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	newName := strings.TrimSpace(plan.Name) + " 副本"
	clone, err := s.store.CloneSubscriptionPlan(r.Context(), id, newName)
	if err != nil {
		fail(w, err, planWriteStatus(err))
		return
	}
	auditReq(s, r, "clone", "subscription-plan", fmt.Sprintf("%d->%d", id, clone.ID))
	write(w, 201, map[string]any{"subscription_plan": clone})
}

// manualOrderFromNodes returns the manual order list of a revision: node keys
// sorted by their explicit sort_position.
func manualOrderFromNodes(nodes []model.SubscriptionPlanNode) []string {
	placed := make([]model.SubscriptionPlanNode, 0, len(nodes))
	for _, pn := range nodes {
		if pn.SortPosition != nil {
			placed = append(placed, pn)
		}
	}
	sort.Slice(placed, func(i, j int) bool { return *placed[i].SortPosition < *placed[j].SortPosition })
	out := make([]string, 0, len(placed))
	for _, pn := range placed {
		out = append(out, core.NodeKeyOf(pn.NodeType, pn.NodeID))
	}
	return out
}

func (s *Server) planRevisions(w http.ResponseWriter, r *http.Request, id int64, parts []string) {
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			method(w)
			return
		}
		revisions, err := s.store.ListPlanRevisions(r.Context(), id)
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"revisions": revisions})
		return
	}
	revisionID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || revisionID <= 0 {
		fail(w, errors.New("invalid revision id"), 400)
		return
	}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			method(w)
			return
		}
		revision, err := s.store.GetPlanRevision(r.Context(), id, revisionID)
		if err != nil {
			fail(w, err, 404)
			return
		}
		nodes, err := s.store.ListPlanRevisionNodes(r.Context(), revisionID)
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"revision": revision, "nodes": nodes})
		return
	}
	if len(parts) == 2 && parts[1] == "restore" && r.Method == http.MethodPost {
		var req struct {
			ExpectedLockVersion int64  `json:"expected_lock_version"`
			ExpectedRevision    int64  `json:"expected_revision"`
			ChangeSummary       string `json:"change_summary"`
		}
		_ = decode(w, r, &req)
		plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
		if err != nil {
			fail(w, err, 404)
			return
		}
		expected := req.ExpectedLockVersion
		if expected == 0 {
			expected = req.ExpectedRevision
		}
		if expected == 0 {
			expected = plan.LockVersion
		}
		historical, histNodes, err := s.store.GetPlanRevisionOrdering(r.Context(), id, revisionID)
		if err != nil {
			fail(w, err, 404)
			return
		}
		historicalRules, historicalExclusions, err := s.store.ListPlanRevisionMembershipPolicy(r.Context(), revisionID)
		if err != nil {
			fail(w, err, 500)
			return
		}
		speed, traffic := historical.SpeedLimitMbps, historical.TrafficLimitBytes
		mode, day := historical.TrafficResetMode, historical.TrafficResetDay
		result, err := s.createPlanVersion(r.Context(), id, store.PlanVersionMutation{
			ExpectedLockVersion: expected,
			Settings: &store.PlanSettingsMutation{
				SpeedLimitMbps:    &speed,
				TrafficLimitBytes: &traffic,
				TrafficResetMode:  &mode,
				TrafficResetDay:   &day,
			},
			MembershipPolicy: &store.PlanMembershipPolicyMutation{Rules: historicalRules, Exclusions: historicalExclusions, Nodes: histNodes},
			Ordering: &store.PlanOrderingMutation{
				Policy: historical.NodeOrderPolicy, ManualOrder: manualOrderFromNodes(histNodes),
				SetTemplateProvenance: true, OrderTemplateID: historical.OrderTemplateID, OrderTemplateRevision: historical.OrderTemplateRevision,
				SetSourceProvenance: true, OrderSourcePlanID: historical.OrderSourcePlanID, OrderSourceRevisionID: historical.OrderSourceRevisionID, OrderSourceMode: historical.OrderSourceMode,
			},
			RestoreRatesFrom: revisionID, ChangeKind: model.PlanChangeKindRestore,
			ChangeSummary: strings.TrimSpace(req.ChangeSummary),
			CreatedBy:     requestActorID(r),
		})
		if err != nil {
			s.planVersionConflict(w, err, id)
			return
		}
		out := map[string]any{"restored": !result.NoChange, "no_change": result.NoChange, "revision": result.Revision, "version_no": result.Revision.VersionNo, "latest_revision_id": result.LatestRevisionID, "pending_revision_id": result.PendingRevisionID, "runtime_authorization_mode": s.authorizationMode(r.Context())}
		if !result.NoChange && result.RequiresDeployment {
			s.signalPlanReconcile(id)
			out["reconcile_queued"] = true
		}
		auditReq(s, r, "restore", "subscription-plan", fmt.Sprintf("plan=%d revision=%d", id, revisionID))
		write(w, 200, out)
		return
	}
	fail(w, errors.New("unknown subscription plan subroute"), 404)
}

type planNodesSyncRequest struct {
	Op               string            `json:"op"` // add | remove | replace
	Nodes            []planNodeRequest `json:"nodes"`
	DisplayGroup     string            `json:"display_group,omitempty"`
	ExpectedRevision int64             `json:"expected_revision"`
}

func (s *Server) planNodesPreview(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req planNodesSyncRequest
	if !decode(w, r, &req) {
		return
	}
	req.Op = strings.ToLower(strings.TrimSpace(req.Op))
	if req.Op == "" {
		req.Op = "add"
	}
	out, err := s.computePlanNodesChange(r.Context(), id, req)
	if err != nil {
		fail(w, err, planWriteStatus(err))
		return
	}
	write(w, 200, out)
}

func (s *Server) planNodesSync(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req planNodesSyncRequest
	if !decode(w, r, &req) {
		return
	}
	req.Op = strings.ToLower(strings.TrimSpace(req.Op))
	if req.Op == "" {
		req.Op = "add"
	}
	plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	expected := req.ExpectedRevision
	if expected == 0 {
		expected = plan.Revision
	}
	nodes, err := s.validatePlanNodeRequests(r.Context(), req.Nodes, req.DisplayGroup, req.Op == "remove")
	if err != nil {
		fail(w, err, http.StatusBadRequest)
		return
	}
	if err := s.store.SyncPlanDraftNodes(r.Context(), id, expected, nodes, req.Op); err != nil {
		fail(w, err, planWriteStatus(err))
		return
	}
	auditReq(s, r, req.Op, "subscription-plan-nodes", fmt.Sprintf("%d:%d", id, len(nodes)))
	updated, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 500)
		return
	}
	write(w, 200, map[string]any{"subscription_plan": updated, "revision": updated.Revision})
}

// planNodesApply serves POST /subscription-plans/:id/nodes/apply. It creates
// an immutable version with the node change; because node membership affects
// authorization, the version stays pending and an access change drives the
// prepare/activate/finalize deployment.
func (s *Server) planNodesApply(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req struct {
		BaseRevisionID      int64             `json:"base_revision_id"`
		ExpectedLockVersion int64             `json:"expected_lock_version"`
		Op                  string            `json:"op"` // add | remove | replace
		Nodes               []planNodeRequest `json:"nodes"`
		DisplayGroup        string            `json:"display_group,omitempty"`
		ChangeSummary       string            `json:"change_summary"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Op = strings.ToLower(strings.TrimSpace(req.Op))
	if req.Op == "" {
		req.Op = "add"
	}
	plan, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 404)
		return
	}
	expected := req.ExpectedLockVersion
	if expected == 0 {
		expected = plan.LockVersion
	}
	nodes, err := s.validatePlanNodeRequests(r.Context(), req.Nodes, req.DisplayGroup, req.Op == "remove")
	if err != nil {
		fail(w, err, http.StatusBadRequest)
		return
	}
	baseID := req.BaseRevisionID
	if baseID == 0 {
		baseID = plan.LatestRevisionID
	}
	var membershipMutation *store.PlanMembershipPolicyMutation
	rules, exclusions, policyErr := s.store.ListPlanRevisionMembershipPolicy(r.Context(), baseID)
	if policyErr != nil {
		fail(w, policyErr, 500)
		return
	}
	if len(rules) > 0 {
		baseNodes, loadErr := s.store.ListPlanRevisionNodes(r.Context(), baseID)
		if loadErr != nil {
			fail(w, loadErr, 500)
			return
		}
		candidate, previewErr := store.PreviewPlanNodesMutation(baseNodes, store.PlanNodesMutation{Op: req.Op, Nodes: nodes})
		if previewErr != nil {
			fail(w, previewErr, 400)
			return
		}
		baseByKey := map[string]model.SubscriptionPlanNode{}
		candidateKeys := map[string]bool{}
		for _, item := range baseNodes {
			baseByKey[core.NodeKeyOf(item.NodeType, item.NodeID)] = item
		}
		for index := range candidate {
			key := core.NodeKeyOf(candidate[index].NodeType, candidate[index].NodeID)
			candidateKeys[key] = true
			if previous, ok := baseByKey[key]; ok && req.Op == "replace" {
				candidate[index].SourceType, candidate[index].SourceRuleID = previous.SourceType, previous.SourceRuleID
			} else if _, ok := baseByKey[key]; !ok || req.Op == "add" {
				candidate[index].SourceType, candidate[index].SourceRuleID = model.PlanNodeSourceExplicit, 0
			}
		}
		excluded := map[string]model.PlanNodeExclusion{}
		for _, item := range exclusions {
			excluded[core.NodeKeyOf(item.NodeType, item.NodeID)] = item
		}
		for _, item := range nodes {
			key := core.NodeKeyOf(item.NodeType, item.NodeID)
			if req.Op == "add" {
				delete(excluded, key)
			}
		}
		catalog, loadErr := s.assignableNodeCatalog(r.Context())
		if loadErr != nil {
			fail(w, loadErr, 500)
			return
		}
		matched, matchErr := core.ResolvePlanMembershipRules(baseNodes, rules, nil, catalog)
		if matchErr != nil {
			fail(w, matchErr, 400)
			return
		}
		for key, previous := range baseByKey {
			if candidateKeys[key] || len(matched.MatchedBy[key]) == 0 {
				continue
			}
			excluded[key] = model.PlanNodeExclusion{NodeType: previous.NodeType, NodeID: previous.NodeID}
		}
		exclusions = exclusions[:0]
		for _, item := range excluded {
			exclusions = append(exclusions, item)
		}
		resolution, resolveErr := core.ResolvePlanMembershipRules(candidate, rules, exclusions, catalog)
		if resolveErr != nil {
			fail(w, resolveErr, 400)
			return
		}
		nodes = resolution.Nodes
		membershipMutation = &store.PlanMembershipPolicyMutation{Rules: rules, Exclusions: exclusions, Nodes: resolution.Nodes}
	}
	orderingMutation, _, err := s.planNodePlacement(r.Context(), id, baseID, func() string {
		if membershipMutation != nil {
			return "replace"
		}
		return req.Op
	}(), nodes)
	if err != nil {
		fail(w, err, 400)
		return
	}
	result, err := s.createPlanVersion(r.Context(), id, store.PlanVersionMutation{
		BaseRevisionID:      baseID,
		ExpectedLockVersion: expected,
		Nodes: func() *store.PlanNodesMutation {
			if membershipMutation != nil {
				return nil
			}
			return &store.PlanNodesMutation{Op: req.Op, Nodes: nodes}
		}(),
		MembershipPolicy: membershipMutation,
		Ordering:         orderingMutation,
		ChangeKind:       model.PlanChangeKindNodes,
		ChangeSummary:    strings.TrimSpace(req.ChangeSummary),
		CreatedBy:        requestActorID(r),
	})
	if err != nil {
		s.planVersionConflict(w, err, id)
		return
	}
	if result.NoChange {
		write(w, 200, map[string]any{
			"no_change":                  true,
			"lock_version":               result.LockVersion,
			"latest_revision_id":         result.LatestRevisionID,
			"runtime_authorization_mode": s.authorizationMode(r.Context()),
		})
		return
	}
	if result.RequiresDeployment {
		s.signalPlanReconcile(id)
	}
	auditReq(s, r, req.Op, "subscription-plan-nodes", fmt.Sprintf("%d:%d queued", id, len(nodes)))
	updated, err := s.store.GetSubscriptionPlan(r.Context(), id)
	if err != nil {
		fail(w, err, 500)
		return
	}
	out := map[string]any{
		"subscription_plan":          updated,
		"revision":                   result.Revision,
		"version_no":                 result.Revision.VersionNo,
		"latest_revision_id":         result.LatestRevisionID,
		"pending_revision_id":        result.PendingRevisionID,
		"runtime_authorization_mode": s.authorizationMode(r.Context()),
	}
	out["reconcile_queued"] = result.RequiresDeployment
	write(w, 200, out)
}

// computePlanNodesChange previews one node edit against the latest saved
// version: the diff against the current snapshot, the affected authentication
// servers, and the expected lock version for optimistic concurrency.
func (s *Server) computePlanNodesChange(ctx context.Context, id int64, req planNodesSyncRequest) (map[string]any, error) {
	nodes, err := s.validatePlanNodeRequests(ctx, req.Nodes, req.DisplayGroup, req.Op == "remove")
	if err != nil {
		return nil, err
	}
	data, err := s.loadPlanAssignmentData(ctx)
	if err != nil {
		return nil, err
	}
	plan := data.planByID(id)
	if plan == nil {
		return nil, sql.ErrNoRows
	}
	activeNodes, err := s.store.ListActivePlanNodes(ctx, id)
	if err != nil {
		return nil, err
	}
	latestNodes, err := s.store.ListPlanRevisionNodes(ctx, plan.LatestRevisionID)
	if err != nil {
		return nil, err
	}
	currentNodes := latestNodes
	targetNodes := append([]model.SubscriptionPlanNode(nil), currentNodes...)
	switch req.Op {
	case "add":
		existing := map[string]bool{}
		for _, pn := range targetNodes {
			existing[core.NodeKeyOf(pn.NodeType, pn.NodeID)] = true
		}
		for _, pn := range nodes {
			if !existing[core.NodeKeyOf(pn.NodeType, pn.NodeID)] {
				targetNodes = append(targetNodes, pn)
			}
		}
	case "remove":
		remove := map[string]bool{}
		for _, pn := range nodes {
			remove[core.NodeKeyOf(pn.NodeType, pn.NodeID)] = true
		}
		kept := targetNodes[:0]
		for _, pn := range targetNodes {
			if !remove[core.NodeKeyOf(pn.NodeType, pn.NodeID)] {
				kept = append(kept, pn)
			}
		}
		targetNodes = kept
	case "replace":
		targetNodes = nodes
	default:
		return nil, errors.New("op must be add, remove, or replace")
	}
	preview := core.PreviewPlanNodeChange(data.users, data.bindings, data.plans, data.planNodes, data.exceptions, id, targetNodes, data.config.ProxyPaths, data.config.ProxyPathSteps, data.config.Inbounds, data.serverOnline, data.now())
	_, orderingPreview, err := s.planNodePlacement(ctx, id, plan.LatestRevisionID, req.Op, nodes)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"preview":               preview,
		"expected_revision":     plan.LockVersion,
		"expected_lock_version": plan.LockVersion,
		"base_revision_id":      plan.LatestRevisionID,
		"node_count":            len(targetNodes),
		"ordering_preview":      orderingPreview,
	}
	if plan.LatestRevisionID != plan.CurrentRevisionID {
		added, removed, unchanged := nodeSetDiff(activeNodes, latestNodes)
		out["current_vs_latest"] = map[string]any{"nodes_added": added, "nodes_removed": removed, "nodes_unchanged": unchanged}
	}
	return out, nil
}

type planNodeOrderingPreview struct {
	Nodes           []orderingNodeView         `json:"nodes"`
	AddedCount      int                        `json:"added_count"`
	PendingCount    int                        `json:"pending_count"`
	Warnings        []core.OrderingWarning     `json:"warnings"`
	InsertionDetail []core.AutoPlacementDetail `json:"insertion_details"`
}

func (s *Server) planNodePlacement(ctx context.Context, planID, baseRevisionID int64, op string, requested []model.SubscriptionPlanNode) (*store.PlanOrderingMutation, *planNodeOrderingPreview, error) {
	revision, baseNodes, err := s.store.GetPlanRevisionOrdering(ctx, planID, baseRevisionID)
	if err != nil {
		return nil, nil, err
	}
	candidateNodes, err := store.PreviewPlanNodesMutation(baseNodes, store.PlanNodesMutation{Op: op, Nodes: requested})
	if err != nil {
		return nil, nil, err
	}
	config, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, nil, err
	}
	nameOptions, err := s.orderingNameOptions(ctx)
	if err != nil {
		return nil, nil, err
	}
	baseOrdered, err := core.BuildOrderingNodes(baseNodes, config.Servers, config.Inbounds, config.ProxyPaths, config.ProxyPathSteps, config.ProxyPathEgressResults, config.ExternalOutbounds, revision.NodeOrderPolicy, nameOptions)
	if err != nil {
		return nil, nil, err
	}
	candidateOrdered, err := core.BuildOrderingNodes(candidateNodes, config.Servers, config.Inbounds, config.ProxyPaths, config.ProxyPathSteps, config.ProxyPathEgressResults, config.ExternalOutbounds, revision.NodeOrderPolicy, nameOptions)
	if err != nil {
		return nil, nil, err
	}
	baseKeys := map[string]bool{}
	candidateKeys := map[string]bool{}
	byCandidateKey := map[string]core.SubscriptionNode{}
	for _, node := range baseOrdered {
		baseKeys[node.Key] = true
	}
	for _, node := range candidateOrdered {
		candidateKeys[node.Key] = true
		byCandidateKey[node.Key] = node
	}
	added := []core.SubscriptionNode{}
	existing := []core.SubscriptionNode{}
	existingPending := []core.SubscriptionNode{}
	positioned := map[string]bool{}
	for _, node := range baseNodes {
		if node.SortPosition != nil {
			positioned[core.NodeKeyOf(node.NodeType, node.NodeID)] = true
		}
	}
	for _, node := range baseOrdered {
		if candidateKeys[node.Key] {
			if positioned[node.Key] {
				existing = append(existing, byCandidateKey[node.Key])
			} else {
				existingPending = append(existingPending, byCandidateKey[node.Key])
			}
		}
	}
	for _, node := range candidateOrdered {
		if !baseKeys[node.Key] {
			added = append(added, node)
		}
	}
	preview := &planNodeOrderingPreview{AddedCount: len(added)}
	var orderingMutation *store.PlanOrderingMutation
	finalOrder := candidateOrdered
	if revision.NodeOrderPolicy.Mode == model.SubscriptionNodeOrderManual {
		placement := core.AutoPlaceNewManualNodes(existing, added, revision.NodeOrderPolicy)
		for _, node := range existingPending {
			placement.PendingNodeKeys = append(placement.PendingNodeKeys, node.Key)
			placement.Details = append(placement.Details, core.AutoPlacementDetail{
				NodeKey: node.Key,
				Reason:  "existing_pending",
			})
		}
		preview.PendingCount = len(placement.PendingNodeKeys)
		preview.Warnings = placement.Warnings
		preview.InsertionDetail = placement.Details
		positions := map[string]int{}
		for index, key := range placement.OrderedNodeKeys {
			positions[key] = index
		}
		for i := range candidateNodes {
			key := core.NodeKeyOf(candidateNodes[i].NodeType, candidateNodes[i].NodeID)
			if position, ok := positions[key]; ok {
				value := position
				candidateNodes[i].SortPosition = &value
			} else {
				candidateNodes[i].SortPosition = nil
			}
		}
		finalOrder, err = core.BuildOrderingNodes(candidateNodes, config.Servers, config.Inbounds, config.ProxyPaths, config.ProxyPathSteps, config.ProxyPathEgressResults, config.ExternalOutbounds, revision.NodeOrderPolicy, nameOptions)
		if err != nil {
			return nil, nil, err
		}
		orderingMutation = &store.PlanOrderingMutation{Policy: revision.NodeOrderPolicy, ManualOrder: placement.OrderedNodeKeys}
	}
	views, _, viewWarnings := s.orderingNodeViews(ctx, config, finalOrder, revision.NodeOrderPolicy.Mode == model.SubscriptionNodeOrderManual)
	preview.Nodes = views
	for _, warning := range viewWarnings {
		preview.Warnings = append(preview.Warnings, core.OrderingWarning{Code: "node_warning", Message: warning, Count: 1})
	}
	return orderingMutation, preview, nil
}

func nodeSetDiff(from, to []model.SubscriptionPlanNode) ([]string, []string, int) {
	fromKeys := map[string]bool{}
	toKeys := map[string]bool{}
	for _, pn := range from {
		fromKeys[core.NodeKeyOf(pn.NodeType, pn.NodeID)] = true
	}
	for _, pn := range to {
		toKeys[core.NodeKeyOf(pn.NodeType, pn.NodeID)] = true
	}
	added := []string{}
	removed := []string{}
	unchanged := 0
	for key := range toKeys {
		if fromKeys[key] {
			unchanged++
		} else {
			added = append(added, key)
		}
	}
	for key := range fromKeys {
		if !toKeys[key] {
			removed = append(removed, key)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed, unchanged
}

func (s *Server) validatePlanNodeRequests(ctx context.Context, requests []planNodeRequest, defaultGroup string, forRemove bool) ([]model.SubscriptionPlanNode, error) {
	if len(requests) == 0 {
		return nil, nil
	}
	if forRemove {
		out := make([]model.SubscriptionPlanNode, 0, len(requests))
		for _, req := range requests {
			if req.NodeType != model.AssignableNodeProxyPath && req.NodeType != model.AssignableNodeExternalOutbound && req.NodeType != model.AssignableNodeInbound {
				return nil, errors.New("invalid node_type")
			}
			if req.NodeID <= 0 {
				return nil, errors.New("invalid node_id")
			}
			out = append(out, model.SubscriptionPlanNode{NodeType: req.NodeType, NodeID: req.NodeID, SourceType: model.PlanNodeSourceExplicit, Enabled: true})
		}
		return out, nil
	}
	data, err := s.loadPlanAssignmentData(ctx)
	if err != nil {
		return nil, err
	}
	valid := map[string]bool{}
	nodes, err := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{
		Servers:           data.config.Servers,
		Inbounds:          data.config.Inbounds,
		ProxyPaths:        data.config.ProxyPaths,
		ProxyPathSteps:    data.config.ProxyPathSteps,
		EgressResults:     data.config.ProxyPathEgressResults,
		ExternalOutbounds: data.config.ExternalOutbounds,
		ServerOnline:      data.serverOnline,
	})
	if err != nil {
		return nil, err
	}
	for _, node := range nodes {
		valid[node.Key] = true
	}
	out := make([]model.SubscriptionPlanNode, 0, len(requests))
	for _, req := range requests {
		key := core.NodeKeyOf(req.NodeType, req.NodeID)
		if !valid[key] {
			return nil, fmt.Errorf("node %s is not assignable", key)
		}
		group := strings.TrimSpace(req.DisplayGroup)
		if group == "" {
			group = strings.TrimSpace(defaultGroup)
		}
		out = append(out, model.SubscriptionPlanNode{NodeType: req.NodeType, NodeID: req.NodeID, DisplayGroup: group, SourceType: model.PlanNodeSourceExplicit, Enabled: true})
	}
	return out, nil
}

func validateSubscriptionPlanFields(v *model.SubscriptionPlan) error {
	if strings.TrimSpace(v.Name) == "" {
		return errors.New("name required")
	}
	if len(v.Name) > 100 {
		return errors.New("name too long")
	}
	if len(v.Description) > 500 {
		return errors.New("description too long")
	}
	if v.SpeedLimitMbps < 0 {
		return errors.New("speed_limit_mbps must be >= 0")
	}
	if v.TrafficLimitBytes < 0 {
		return errors.New("traffic_limit_bytes must be >= 0")
	}
	v.Name = strings.TrimSpace(v.Name)
	mode, err := normalizePlanTrafficResetMode(v.TrafficResetMode)
	if err != nil {
		return err
	}
	v.TrafficResetMode = mode
	v.TrafficResetDay = normalizeControllerTrafficResetDay(v.TrafficResetDay)
	return nil
}

func normalizePlanTrafficResetMode(mode string) (string, error) {
	switch strings.TrimSpace(strings.ToLower(mode)) {
	case "", model.TrafficResetMonthly:
		return model.TrafficResetMonthly, nil
	case "month_day", "day", "custom_day":
		return model.TrafficResetMonthDay, nil
	case model.TrafficResetAnniversaryMonth:
		return model.TrafficResetAnniversaryMonth, nil
	case model.TrafficResetNever:
		return model.TrafficResetNever, nil
	default:
		return "", fmt.Errorf("traffic_reset_mode must be monthly, month_day, anniversary_month, or never")
	}
}

// ---------------------------------------------------------------------------
// User plan assignment (batch)
// ---------------------------------------------------------------------------

type userPlanAssignmentRequest struct {
	UserIDs   []int64 `json:"user_ids"`
	PlanID    int64   `json:"plan_id"`
	Deploy    bool    `json:"deploy"`
	StartsAt  *string `json:"starts_at"`
	ExpiresAt *string `json:"expires_at"`
	// ExpectedPlanIDs is the plan the caller saw each user on, keyed by user
	// ID, where 0 means "no plan". When present the assignment only lands if
	// that is still true, so two administrators working from the same list
	// cannot silently overwrite each other. Callers that omit it keep the
	// previous last-write-wins behaviour.
	ExpectedPlanIDs map[string]int64 `json:"expected_plan_ids"`
}

func (s *Server) userPlanAssignment(w http.ResponseWriter, r *http.Request) {
	parts := pathParts(r.URL.Path, "/api/v1/users/plan-assignment/")
	action := ""
	if len(parts) == 1 && parts[0] != "" {
		action = parts[0]
	}
	switch action {
	case "preview":
		if r.Method != http.MethodPost {
			method(w)
			return
		}
		s.planAssignmentPreview(w, r)
	case "apply":
		if r.Method != http.MethodPost {
			method(w)
			return
		}
		s.planAssignmentApply(w, r)
	default:
		fail(w, errors.New("expected /api/v1/users/plan-assignment/preview or /apply"), 404)
	}
}

func (s *Server) parseAssignmentTime(raw *string) (*time.Time, error) {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(*raw))
	if err != nil {
		return nil, errors.New("starts_at/expires_at must use RFC3339")
	}
	return &t, nil
}

func (s *Server) parseAssignmentExpiry(raw *string) (*time.Time, error) {
	value, err := s.parseAssignmentTime(raw)
	if err != nil || value == nil {
		return value, err
	}
	rounded := nextLocalHour(*value, value.Location())
	return &rounded, nil
}

func (s *Server) planAssignmentPreview(w http.ResponseWriter, r *http.Request) {
	var req userPlanAssignmentRequest
	if !decode(w, r, &req) {
		return
	}
	req.UserIDs = uniquePositiveIDs(req.UserIDs)
	if len(req.UserIDs) == 0 {
		fail(w, errors.New("user_ids required"), 400)
		return
	}
	data, err := s.loadPlanAssignmentData(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	targetPlan, targetNodes, err := s.resolveAssignmentTarget(r.Context(), data, req.PlanID)
	if err != nil {
		fail(w, err, 400)
		return
	}
	selected := make([]model.User, 0, len(req.UserIDs))
	byID := map[int64]model.User{}
	for _, user := range data.users {
		byID[user.ID] = user
	}
	for _, userID := range req.UserIDs {
		user, ok := byID[userID]
		if !ok {
			fail(w, fmt.Errorf("user %d not found", userID), 400)
			return
		}
		selected = append(selected, user)
	}
	preview := core.PreviewPlanAssignment(selected, data.bindings, data.plans, data.planNodes, data.exceptions, targetPlan, targetNodes, data.config.ProxyPaths, data.config.ProxyPathSteps, data.config.Inbounds, data.serverOnline, data.now())
	// The plan each selected user is on right now. Sending it back with the
	// apply request makes the assignment conditional on nothing having changed
	// in between, instead of overwriting whatever another administrator did.
	current := map[string]int64{}
	for _, user := range selected {
		current[strconv.FormatInt(user.ID, 10)] = 0
	}
	for _, binding := range data.bindings {
		if _, ok := current[strconv.FormatInt(binding.UserID, 10)]; ok && binding.Enabled {
			current[strconv.FormatInt(binding.UserID, 10)] = binding.PlanID
		}
	}
	write(w, 200, map[string]any{"preview": preview, "current_plan_ids": current, "runtime_authorization_mode": s.authorizationMode(r.Context())})
}

func (s *Server) planAssignmentApply(w http.ResponseWriter, r *http.Request) {
	var req userPlanAssignmentRequest
	if !decode(w, r, &req) {
		return
	}
	req.UserIDs = uniquePositiveIDs(req.UserIDs)
	if len(req.UserIDs) == 0 {
		fail(w, errors.New("user_ids required"), 400)
		return
	}
	if err := s.requireUserMutationsAccess(r.Context(), currentRole(r), req.UserIDs); err != nil {
		fail(w, err, http.StatusForbidden)
		return
	}
	startsAt, err := s.parseAssignmentTime(req.StartsAt)
	if err != nil {
		fail(w, err, 400)
		return
	}
	rawExpiresAt, err := s.parseAssignmentTime(req.ExpiresAt)
	if err != nil {
		fail(w, err, 400)
		return
	}
	if rawExpiresAt != nil && startsAt != nil && !rawExpiresAt.After(*startsAt) {
		fail(w, errors.New("expires_at must be after starts_at"), 400)
		return
	}
	var expiresAt *time.Time
	if rawExpiresAt != nil {
		rounded := nextLocalHour(*rawExpiresAt, rawExpiresAt.Location())
		expiresAt = &rounded
	}
	data, err := s.loadPlanAssignmentData(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	targetPlan, targetNodes, err := s.resolveAssignmentTarget(r.Context(), data, req.PlanID)
	if err != nil {
		fail(w, err, 400)
		return
	}
	byID := map[int64]model.User{}
	for _, user := range data.users {
		byID[user.ID] = user
	}
	selected := make([]model.User, 0, len(req.UserIDs))
	for _, userID := range req.UserIDs {
		user, ok := byID[userID]
		if !ok {
			fail(w, fmt.Errorf("user %d not found", userID), 400)
			return
		}
		selected = append(selected, user)
	}
	preview := core.PreviewPlanAssignment(selected, data.bindings, data.plans, data.planNodes, data.exceptions, targetPlan, targetNodes, data.config.ProxyPaths, data.config.ProxyPathSteps, data.config.Inbounds, data.serverOnline, data.now())
	if len(preview.CapacityIssues) > 0 {
		fail(w, errors.New(strings.Join(preview.CapacityIssues, "; ")), 400)
		return
	}
	var assignedBy *int64
	if user := currentUser(r); user != nil {
		assignedBy = &user.ID
	}
	requestedIDs := append([]int64(nil), req.UserIDs...)
	// The bindings in force right now, read before anything is staged: prepare
	// has to keep exactly these alive until the change activates.
	previous, err := s.store.ListEnabledUserPlanBindings(r.Context(), requestedIDs)
	if err != nil {
		fail(w, err, 500)
		return
	}
	expectedPlans, err := parseExpectedPlanIDs(req.ExpectedPlanIDs, requestedIDs)
	if err != nil {
		fail(w, err, 400)
		return
	}
	// A batch is graded per user. One member whose plan changed under the
	// operator must not discard the other 49 assignments, and it must not be
	// applied on top of somebody else's change either: it is reported by name
	// and left as it is.
	userIDs, conflicts := splitAssignmentConflicts(requestedIDs, previous, expectedPlans)
	if len(userIDs) == 0 {
		write(w, http.StatusConflict, map[string]any{
			"error":             (&store.UserPlanBindingConflictError{UserIDs: conflictUserIDs(conflicts)}).Error(),
			"conflict":          "user_plan_assignment_changed",
			"conflict_user_ids": conflictUserIDs(conflicts),
			"conflicts":         conflicts,
			"applied":           false,
		})
		return
	}
	bindings := make([]model.UserPlanBinding, 0, len(userIDs))
	for _, userID := range userIDs {
		// Enabled marks this as the binding that will be in force. The row is
		// stored enabled either way; the projection math needs it too, and
		// without it the change prepares nothing for the plan being assigned.
		bindings = append(bindings, model.UserPlanBinding{UserID: userID, PlanID: req.PlanID, Enabled: true, AssignedBy: assignedBy, StartsAt: startsAt, ExpiresAt: expiresAt})
	}
	previous = filterBindingsForUsers(previous, userIDs)
	expectedPlans = filterExpectedPlans(expectedPlans, userIDs)
	// Two-phase assignment: the new bindings are stored pending, in the same
	// transaction as the change that activates them, so the plan snapshot keeps
	// ignoring them until activation while prepare deploys old-union-new
	// credentials first.
	change, err := s.createUserBindingChange(r.Context(), r, data.config, userIDs, previous, bindings, startsAt, expiresAt, expectedPlans)
	if err != nil {
		var conflict *store.UserPlanBindingConflictError
		if errors.As(err, &conflict) {
			// Somebody else assigned these users between this request reading
			// their plan and writing it. Nothing was applied; naming the users
			// lets the operator re-check them instead of discovering later
			// that one of the two assignments vanished.
			write(w, http.StatusConflict, map[string]any{
				"error":             err.Error(),
				"conflict":          "user_plan_assignment_changed",
				"conflict_user_ids": conflict.UserIDs,
				"applied":           false,
			})
			return
		}
		fail(w, err, 500)
		return
	}
	auditReq(s, r, "assign", "user-plan", fmt.Sprintf("users=%d plan=%d", len(req.UserIDs), req.PlanID))
	out := map[string]any{"applied": true, "affected_users": len(userIDs), "access_change_id": change.ID, "status": change.Status, "queued_tasks": len(change.Targets), "runtime_authorization_mode": s.authorizationMode(r.Context())}
	if len(conflicts) > 0 {
		// Partially applied: the response names what was skipped so the panel
		// can show it instead of reporting a clean success.
		out["conflicts"] = conflicts
		out["conflict_user_ids"] = conflictUserIDs(conflicts)
		out["skipped_users"] = len(conflicts)
	}
	if startsAt != nil && startsAt.After(time.Now()) {
		out["status"] = "scheduled"
		out["activate_at"] = startsAt
	}
	write(w, 200, out)
}

// assignmentConflict is one user a batch could not touch, with what the caller
// believed and what is actually in force.
type assignmentConflict struct {
	UserID       int64 `json:"user_id"`
	ExpectedPlan int64 `json:"expected_plan_id"`
	CurrentPlan  int64 `json:"current_plan_id"`
}

// splitAssignmentConflicts separates the users this request may still change
// from the ones somebody else moved in the meantime. With no expectation to
// check against, every requested user is applicable.
func splitAssignmentConflicts(userIDs []int64, previous []model.UserPlanBinding, expected map[int64]int64) ([]int64, []assignmentConflict) {
	if expected == nil {
		return userIDs, nil
	}
	current := map[int64]int64{}
	for _, binding := range previous {
		if binding.Enabled {
			current[binding.UserID] = binding.PlanID
		}
	}
	applicable := make([]int64, 0, len(userIDs))
	var conflicts []assignmentConflict
	for _, userID := range userIDs {
		want, ok := expected[userID]
		if !ok || want == current[userID] {
			applicable = append(applicable, userID)
			continue
		}
		conflicts = append(conflicts, assignmentConflict{UserID: userID, ExpectedPlan: want, CurrentPlan: current[userID]})
	}
	return applicable, conflicts
}

func conflictUserIDs(conflicts []assignmentConflict) []int64 {
	out := make([]int64, 0, len(conflicts))
	for _, conflict := range conflicts {
		out = append(out, conflict.UserID)
	}
	return out
}

func filterBindingsForUsers(bindings []model.UserPlanBinding, userIDs []int64) []model.UserPlanBinding {
	wanted := make(map[int64]bool, len(userIDs))
	for _, id := range userIDs {
		wanted[id] = true
	}
	out := make([]model.UserPlanBinding, 0, len(bindings))
	for _, binding := range bindings {
		if wanted[binding.UserID] {
			out = append(out, binding)
		}
	}
	return out
}

func filterExpectedPlans(expected map[int64]int64, userIDs []int64) map[int64]int64 {
	if expected == nil {
		return nil
	}
	out := make(map[int64]int64, len(userIDs))
	for _, id := range userIDs {
		out[id] = expected[id]
	}
	return out
}

// parseExpectedPlanIDs turns the request's string-keyed map into the plan each
// assigned user must still be on. Every assigned user must be covered, so a
// partially filled map cannot silently skip the check for the rest.
func parseExpectedPlanIDs(raw map[string]int64, userIDs []int64) (map[int64]int64, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	expected := make(map[int64]int64, len(raw))
	for key, planID := range raw {
		userID, err := strconv.ParseInt(strings.TrimSpace(key), 10, 64)
		if err != nil || userID <= 0 {
			return nil, fmt.Errorf("expected_plan_ids has an invalid user id %q", key)
		}
		expected[userID] = planID
	}
	for _, userID := range userIDs {
		if _, ok := expected[userID]; !ok {
			return nil, fmt.Errorf("expected_plan_ids is missing user %d", userID)
		}
	}
	return expected, nil
}

func (s *Server) resolveAssignmentTarget(ctx context.Context, data *planAssignmentData, planID int64) (*model.SubscriptionPlan, []model.SubscriptionPlanNode, error) {
	if planID == 0 {
		return nil, nil, nil
	}
	plan := data.planByID(planID)
	if plan == nil {
		return nil, nil, errors.New("subscription plan not found")
	}
	if !plan.Enabled {
		return nil, nil, errors.New("subscription plan is disabled")
	}
	nodes, err := s.store.ListActivePlanNodes(ctx, planID)
	if err != nil {
		return nil, nil, err
	}
	return plan, nodes, nil
}

// ---------------------------------------------------------------------------
// User node exceptions
// ---------------------------------------------------------------------------

func (s *Server) userNodeExceptions(w http.ResponseWriter, r *http.Request) {
	id := idFromPath(r.URL.Path, "/api/v1/user-node-exceptions/")
	switch r.Method {
	case http.MethodGet:
		if id != 0 {
			items, err := s.store.ListUserNodeExceptions(r.Context())
			if err != nil {
				fail(w, err, 500)
				return
			}
			var item *model.UserNodeException
			for i := range items {
				if items[i].ID == id {
					item = &items[i]
					break
				}
			}
			if item == nil {
				fail(w, sql.ErrNoRows, 404)
				return
			}
			write(w, 200, map[string]any{"user_node_exception": item, "runtime_authorization_mode": s.authorizationMode(r.Context())})
			return
		}
		userID := int64Query(r, "user_id", 0)
		nodeType := strings.TrimSpace(r.URL.Query().Get("node_type"))
		nodeID := int64Query(r, "node_id", 0)
		var (
			items []model.UserNodeException
			err   error
		)
		switch {
		case userID != 0:
			items, err = s.store.ListUserNodeExceptionsForUser(r.Context(), userID)
		case nodeType != "" && nodeID != 0:
			items, err = s.store.ListUserNodeExceptionsForNode(r.Context(), nodeType, nodeID)
		default:
			items, err = s.store.ListUserNodeExceptions(r.Context())
		}
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"user_node_exceptions": items, "runtime_authorization_mode": s.authorizationMode(r.Context())})
	case http.MethodPost:
		var v model.UserNodeException
		if !decode(w, r, &v) {
			return
		}
		if err := s.requireUserMutationAccess(r.Context(), currentRole(r), v.UserID); err != nil {
			fail(w, err, http.StatusForbidden)
			return
		}
		if err := s.validateUserNodeException(r.Context(), &v, 0); err != nil {
			fail(w, err, 400)
			return
		}
		if user := currentUser(r); user != nil {
			v.CreatedBy = &user.ID
		}
		if v.Effect == model.UserNodeExceptionAllow {
			v.Status = model.UserNodeExceptionPending
		}
		if v.Effect == model.UserNodeExceptionDeny {
			v.Status = model.UserNodeExceptionActive
		}
		before, err := s.store.ListUserNodeExceptions(r.Context())
		if err != nil {
			fail(w, err, 500)
			return
		}
		if err := s.store.CreateUserNodeException(r.Context(), &v); err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "create", "user-node-exception", fmt.Sprintf("%d:%s:%d", v.UserID, v.NodeType, v.NodeID))
		out := map[string]any{"user_node_exception": v, "runtime_authorization_mode": s.authorizationMode(r.Context())}
		change, err := s.exceptionChangeAfterWrite(r.Context(), r, before, v)
		if err != nil {
			fail(w, err, 500)
			return
		}
		out["access_change_id"] = change.ID
		out["access_change_status"] = change.Status
		write(w, 201, out)
	case http.MethodPatch:
		if id == 0 {
			fail(w, errors.New("missing id"), 400)
			return
		}
		current := &model.UserNodeException{}
		items, err := s.store.ListUserNodeExceptions(r.Context())
		if err != nil {
			fail(w, err, 500)
			return
		}
		found := false
		for i := range items {
			if items[i].ID == id {
				*current = items[i]
				found = true
				break
			}
		}
		if !found {
			fail(w, sql.ErrNoRows, 404)
			return
		}
		if err := s.requireUserMutationAccess(r.Context(), currentRole(r), current.UserID); err != nil {
			fail(w, err, http.StatusForbidden)
			return
		}
		v := *current
		if !decode(w, r, &v) {
			return
		}
		v.ID = id
		if err := s.requireUserMutationAccess(r.Context(), currentRole(r), v.UserID); err != nil {
			fail(w, err, http.StatusForbidden)
			return
		}
		if err := s.validateUserNodeException(r.Context(), &v, id); err != nil {
			fail(w, err, 400)
			return
		}
		if v.Effect == model.UserNodeExceptionAllow {
			v.Status = model.UserNodeExceptionPending
		}
		if v.Effect == model.UserNodeExceptionDeny {
			v.Status = model.UserNodeExceptionActive
		}
		if err := s.store.UpdateUserNodeException(r.Context(), &v); err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "patch", "user-node-exception", fmt.Sprint(id))
		out := map[string]any{"user_node_exception": v, "runtime_authorization_mode": s.authorizationMode(r.Context())}
		change, err := s.exceptionChangeAfterWrite(r.Context(), r, items, v)
		if err != nil {
			fail(w, err, 500)
			return
		}
		out["access_change_id"] = change.ID
		out["access_change_status"] = change.Status
		write(w, 200, out)
	case http.MethodDelete:
		if id == 0 {
			fail(w, errors.New("missing id"), 400)
			return
		}
		// Two-phase revocation: the row is kept and flipped to revoked at
		// activation so the audit trail survives; finalize prunes the
		// credentials.
		items, err := s.store.ListUserNodeExceptions(r.Context())
		if err != nil {
			fail(w, err, 500)
			return
		}
		var current *model.UserNodeException
		for i := range items {
			if items[i].ID == id {
				current = &items[i]
				break
			}
		}
		if current == nil {
			fail(w, sql.ErrNoRows, 404)
			return
		}
		if err := s.requireUserMutationAccess(r.Context(), currentRole(r), current.UserID); err != nil {
			fail(w, err, http.StatusForbidden)
			return
		}
		data, err := s.store.FullRoutingConfigData(r.Context())
		if err != nil {
			fail(w, err, 500)
			return
		}
		change, err := s.createExceptionChange(r.Context(), r, data, items, exceptionsWithout(items, id), *current, model.UserNodeExceptionRevoked)
		if err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "delete", "user-node-exception", fmt.Sprint(id))
		write(w, 200, map[string]any{"deleted": false, "revoking": true, "access_change_id": change.ID, "access_change_status": change.Status, "runtime_authorization_mode": s.authorizationMode(r.Context())})
	default:
		method(w)
	}
}

func (s *Server) validateUserNodeException(ctx context.Context, v *model.UserNodeException, id int64) error {
	if _, err := s.store.GetUser(ctx, v.UserID); err != nil {
		return fmt.Errorf("user_id: %w", err)
	}
	if v.NodeType != model.AssignableNodeProxyPath && v.NodeType != model.AssignableNodeExternalOutbound && v.NodeType != model.AssignableNodeInbound {
		return errors.New("invalid node_type")
	}
	if v.NodeID <= 0 {
		return errors.New("invalid node_id")
	}
	if v.Effect != model.UserNodeExceptionAllow && v.Effect != model.UserNodeExceptionDeny {
		return errors.New("effect must be allow or deny")
	}
	v.Reason = strings.TrimSpace(v.Reason)
	if v.Reason == "" {
		return errors.New("reason required")
	}
	if len(v.Reason) > 300 {
		return errors.New("reason too long")
	}
	if v.ExpiresAt != nil && !v.ExpiresAt.After(time.Now()) {
		return errors.New("expires_at must be in the future")
	}
	if v.StartsAt != nil && v.ExpiresAt != nil && !v.StartsAt.Before(*v.ExpiresAt) {
		return errors.New("starts_at must be before expires_at")
	}
	// Validate the node exists in the catalog.
	data, err := s.loadPlanAssignmentData(ctx)
	if err != nil {
		return err
	}
	nodes, err := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{
		Servers:           data.config.Servers,
		Inbounds:          data.config.Inbounds,
		ProxyPaths:        data.config.ProxyPaths,
		ProxyPathSteps:    data.config.ProxyPathSteps,
		EgressResults:     data.config.ProxyPathEgressResults,
		ExternalOutbounds: data.config.ExternalOutbounds,
		ServerOnline:      data.serverOnline,
	})
	if err != nil {
		return err
	}
	key := core.NodeKeyOf(v.NodeType, v.NodeID)
	for _, node := range nodes {
		if node.Key == key {
			return nil
		}
	}
	return fmt.Errorf("node %s is not assignable", key)
}

// ---------------------------------------------------------------------------
// User effective nodes
// ---------------------------------------------------------------------------

type userEffectiveNodeView struct {
	Key       string                        `json:"key"`
	NodeType  model.AssignableNodeType      `json:"node_type"`
	NodeID    int64                         `json:"node_id"`
	Name      string                        `json:"name"`
	Source    string                        `json:"source"`
	PlanID    int64                         `json:"plan_id,omitempty"`
	PlanName  string                        `json:"plan_name,omitempty"`
	Effect    model.UserNodeExceptionEffect `json:"effect,omitempty"`
	Reason    string                        `json:"reason,omitempty"`
	ExpiresAt *time.Time                    `json:"expires_at,omitempty"`
}

func (s *Server) userEffectiveNodes(w http.ResponseWriter, r *http.Request, userID int64) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	if _, err := s.store.GetUser(r.Context(), userID); err != nil {
		fail(w, err, 404)
		return
	}
	data, err := s.loadPlanAssignmentData(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	nodes, err := core.BuildAssignableNodeCatalog(core.AssignableNodeCatalogInput{
		Servers:           data.config.Servers,
		Inbounds:          data.config.Inbounds,
		ProxyPaths:        data.config.ProxyPaths,
		ProxyPathSteps:    data.config.ProxyPathSteps,
		EgressResults:     data.config.ProxyPathEgressResults,
		ExternalOutbounds: data.config.ExternalOutbounds,
		ServerOnline:      data.serverOnline,
		NodeMetadata:      data.nodeMetadata,
	})
	if err != nil {
		fail(w, err, 500)
		return
	}
	nodeByKey := map[string]core.AssignableNode{}
	for _, node := range nodes {
		nodeByKey[node.Key] = node
	}
	views := []userEffectiveNodeView{}
	grants := data.snapshot.UserNodes[userID]
	keys := make([]string, 0, len(grants))
	for key := range grants {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		node, ok := nodeByKey[key]
		if !ok || !node.Renderable {
			continue
		}
		grant := grants[key]
		view := userEffectiveNodeView{Key: key, NodeType: grant.NodeType, NodeID: grant.NodeID, Name: node.Name, Source: grant.Source}
		if grant.Source == "plan" {
			view.PlanID = grant.PlanID
			view.PlanName = grant.PlanName
		} else if grant.Exception != nil {
			view.Effect = grant.Exception.Effect
			view.Reason = grant.Exception.Reason
			view.ExpiresAt = grant.Exception.ExpiresAt
		}
		views = append(views, view)
	}
	write(w, 200, map[string]any{"user_id": userID, "nodes": views, "runtime_authorization_mode": s.authorizationMode(r.Context())})
}
