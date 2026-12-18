package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

type subscriptionPlanOrderingGetInput struct {
	PlanID     int64 `json:"plan_id"`
	RevisionID int64 `json:"revision_id,omitempty"`
}

type subscriptionPlanOrderingPreviewInput struct {
	PlanID          int64                             `json:"plan_id"`
	BaseRevisionID  int64                             `json:"base_revision_id,omitempty"`
	Policy          model.SubscriptionNodeOrderPolicy `json:"policy"`
	ManualNodeOrder []string                          `json:"manual_node_order,omitempty"`
}

type subscriptionPlanOrderingUpdateOperation struct {
	PlanID              int64                             `json:"plan_id"`
	Policy              model.SubscriptionNodeOrderPolicy `json:"policy"`
	ManualNodeOrder     []string                          `json:"manual_node_order,omitempty"`
	BaseRevisionID      int64                             `json:"base_revision_id,omitempty"`
	ExpectedLockVersion int64                             `json:"expected_lock_version,omitempty"`
	ChangeSummary       string                            `json:"change_summary,omitempty"`
}

type subscriptionPlanOrderingCopyOperation struct {
	PlanID              int64  `json:"plan_id"`
	SourcePlanID        int64  `json:"source_plan_id"`
	Mode                string `json:"mode"`
	SourceRevisionID    int64  `json:"source_revision_id,omitempty"`
	BaseRevisionID      int64  `json:"base_revision_id,omitempty"`
	ExpectedLockVersion int64  `json:"expected_lock_version,omitempty"`
	ChangeSummary       string `json:"change_summary,omitempty"`
}

type preparedSubscriptionPlanOrderingUpdate struct {
	request       subscriptionPlanOrderingUpdateOperation
	plan          *model.SubscriptionPlan
	policy        model.SubscriptionNodeOrderPolicy
	manualOrder   []string
	nodeCount     int
	unplacedCount int
}

type preparedSubscriptionPlanOrderingCopy struct {
	request    subscriptionPlanOrderingCopyOperation
	targetPlan *model.SubscriptionPlan
	sourcePlan *model.SubscriptionPlan
	computed   *planOrderingCopyResult
}

func (s *Server) querySubscriptionPlanOrdering(ctx context.Context, principal application.Principal, capabilityName string, input json.RawMessage) (any, error) {
	switch capabilityName {
	case "subscription_plans.ordering.get":
		var req subscriptionPlanOrderingGetInput
		if err := strictAutomationInput(input, &req); err != nil {
			return nil, err
		}
		if req.PlanID <= 0 {
			return nil, errors.New("plan_id must be a positive integer")
		}
		if !principal.AllowsInt64("subscription_plan_ids", req.PlanID) {
			return nil, errors.New("subscription plan is outside the authorized resource boundary")
		}
		plan, err := s.store.GetSubscriptionPlan(ctx, req.PlanID)
		if err != nil {
			return nil, err
		}
		revisionID := req.RevisionID
		if revisionID == 0 {
			revisionID = plan.LatestRevisionID
		} else if _, err := s.store.GetPlanRevision(ctx, plan.ID, revisionID); err != nil {
			return nil, errors.New("revision not found")
		}
		if revisionID == 0 {
			return nil, errors.New("plan has no saved version")
		}
		revision, nodes, err := s.store.GetPlanRevisionOrdering(ctx, plan.ID, revisionID)
		if err != nil {
			return nil, err
		}
		config, err := s.store.FullRoutingConfigData(ctx)
		if err != nil {
			return nil, err
		}
		nameOptions, err := s.orderingNameOptions(ctx)
		if err != nil {
			return nil, err
		}
		ordered, err := core.BuildOrderingNodes(nodes, config.Servers, config.Inbounds, config.ProxyPaths, config.ProxyPathSteps, config.ProxyPathEgressResults, config.ExternalOutbounds, revision.NodeOrderPolicy, nameOptions)
		if err != nil {
			return nil, err
		}
		views, unplaced, warnings := s.orderingNodeViews(ctx, config, ordered, revision.NodeOrderPolicy.Mode == model.SubscriptionNodeOrderManual)
		return map[string]any{
			"plan_id":                  plan.ID,
			"lock_version":             plan.LockVersion,
			"base_revision_id":         plan.LatestRevisionID,
			"revision_id":              revision.ID,
			"version_no":               revision.VersionNo,
			"version_created_at":       revision.CreatedAt,
			"read_only":                revisionID != plan.LatestRevisionID,
			"is_current":               revisionID == plan.CurrentRevisionID,
			"is_latest":                revisionID == plan.LatestRevisionID,
			"pending_revision_id":      plan.PendingRevisionID,
			"policy":                   revision.NodeOrderPolicy,
			"nodes":                    views,
			"unplaced_count":           unplaced,
			"warnings":                 warnings,
			"order_source_plan_id":     revision.OrderSourcePlanID,
			"order_source_revision_id": revision.OrderSourceRevisionID,
			"order_source_mode":        revision.OrderSourceMode,
		}, nil

	case "subscription_plans.ordering.preview":
		var req subscriptionPlanOrderingPreviewInput
		if err := strictAutomationInput(input, &req); err != nil {
			return nil, err
		}
		if req.PlanID <= 0 {
			return nil, errors.New("plan_id must be a positive integer")
		}
		if !principal.AllowsInt64("subscription_plan_ids", req.PlanID) {
			return nil, errors.New("subscription plan is outside the authorized resource boundary")
		}
		policy, err := core.ValidateSubscriptionNodeOrderPolicy(req.Policy)
		if err != nil {
			return nil, err
		}
		plan, err := s.store.GetSubscriptionPlan(ctx, req.PlanID)
		if err != nil {
			return nil, err
		}
		revisionID := req.BaseRevisionID
		if revisionID == 0 {
			revisionID = plan.LatestRevisionID
		}
		if revisionID == 0 {
			return nil, errors.New("plan has no revision to preview")
		}
		revision, nodes, err := s.store.GetPlanRevisionOrdering(ctx, plan.ID, revisionID)
		if err != nil {
			return nil, err
		}
		if policy.Mode == model.SubscriptionNodeOrderManual {
			positionByKey, posErr := manualPositionsForKeys(nodes, normalizeManualOrder(req.ManualNodeOrder))
			if posErr != nil {
				return nil, posErr
			}
			for index := range nodes {
				key := core.NodeKeyOf(nodes[index].NodeType, nodes[index].NodeID)
				if position, ok := positionByKey[key]; ok {
					value := position
					nodes[index].SortPosition = &value
				} else {
					nodes[index].SortPosition = nil
				}
			}
		}
		config, err := s.store.FullRoutingConfigData(ctx)
		if err != nil {
			return nil, err
		}
		nameOptions, err := s.orderingNameOptions(ctx)
		if err != nil {
			return nil, err
		}
		ordered, err := core.BuildOrderingNodes(nodes, config.Servers, config.Inbounds, config.ProxyPaths, config.ProxyPathSteps, config.ProxyPathEgressResults, config.ExternalOutbounds, policy, nameOptions)
		if err != nil {
			return nil, err
		}
		views, unplaced, warnings := s.orderingNodeViews(ctx, config, ordered, policy.Mode == model.SubscriptionNodeOrderManual)
		return map[string]any{
			"plan_id":            plan.ID,
			"base_revision_id":   revision.ID,
			"version_no":         revision.VersionNo,
			"version_created_at": revision.CreatedAt,
			"policy":             policy,
			"nodes":              views,
			"unplaced_count":     unplaced,
			"warnings":           warnings,
		}, nil
	default:
		return nil, errors.New("unsupported subscription plan ordering query capability")
	}
}

func (s *Server) registerSubscriptionPlanOrderingAutomationOperations() {
	const updateCap = "subscription_plans.ordering.update"
	s.automation.RegisterValidator(updateCap, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		prepared, err := s.prepareSubscriptionPlanOrderingUpdate(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"plan_id":               prepared.plan.ID,
			"plan_name":             prepared.plan.Name,
			"mode":                  prepared.policy.Mode,
			"node_count":            prepared.nodeCount,
			"unplaced_count":        prepared.unplacedCount,
			"current_lock_version":  prepared.plan.LockVersion,
			"base_revision_id":      prepared.request.BaseRevisionID,
			"effective_immediately": true,
		}, nil
	})
	s.automation.RegisterRevisionResolver(updateCap, func(ctx context.Context, principal application.Principal, input json.RawMessage) (map[string]string, error) {
		prepared, err := s.prepareSubscriptionPlanOrderingUpdate(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		return map[string]string{
			"subscription_plan:" + strconv.FormatInt(prepared.plan.ID, 10): strconv.FormatInt(prepared.plan.LockVersion, 10),
		}, nil
	})
	s.automation.Register(updateCap, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		prepared, err := s.prepareSubscriptionPlanOrderingUpdate(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		result, err := s.createPlanVersion(ctx, prepared.plan.ID, store.PlanVersionMutation{
			BaseRevisionID:      prepared.request.BaseRevisionID,
			ExpectedLockVersion: prepared.request.ExpectedLockVersion,
			Ordering:            &store.PlanOrderingMutation{Policy: prepared.policy, ManualOrder: prepared.manualOrder},
			ChangeKind:          model.PlanChangeKindOrdering,
			ChangeSummary:       prepared.request.ChangeSummary,
			CreatedBy:           principal.UserID,
		})
		if err != nil {
			return nil, err
		}
		revisionID := result.LatestRevisionID
		versionNo := int64(0)
		if result.Revision.ID > 0 {
			revisionID = result.Revision.ID
			versionNo = result.Revision.VersionNo
		}
		return map[string]any{
			"plan_id":               prepared.plan.ID,
			"no_change":             result.NoChange,
			"revision_id":           revisionID,
			"version_no":            versionNo,
			"effective_immediately": true,
			"current_revision_id":   result.CurrentRevisionID,
			"latest_revision_id":    result.LatestRevisionID,
			"lock_version":          result.LockVersion,
			"policy":                prepared.policy,
			"node_count":            prepared.nodeCount,
			"unplaced_count":        prepared.unplacedCount,
		}, nil
	})

	const copyCap = "subscription_plans.ordering.copy"
	s.automation.RegisterValidator(copyCap, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		prepared, err := s.prepareSubscriptionPlanOrderingCopy(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"plan_id":               prepared.targetPlan.ID,
			"plan_name":             prepared.targetPlan.Name,
			"source_plan_id":        prepared.sourcePlan.ID,
			"source_plan_name":      prepared.sourcePlan.Name,
			"source_revision_id":    prepared.computed.SourceRevision.ID,
			"mode":                  prepared.request.Mode,
			"node_count":            len(prepared.computed.Views),
			"warnings":              prepared.computed.Warnings,
			"effective_immediately": true,
		}, nil
	})
	s.automation.RegisterRevisionResolver(copyCap, func(ctx context.Context, principal application.Principal, input json.RawMessage) (map[string]string, error) {
		prepared, err := s.prepareSubscriptionPlanOrderingCopy(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		return map[string]string{
			"subscription_plan:" + strconv.FormatInt(prepared.targetPlan.ID, 10): strconv.FormatInt(prepared.targetPlan.LockVersion, 10),
			"subscription_plan:" + strconv.FormatInt(prepared.sourcePlan.ID, 10): strconv.FormatInt(prepared.sourcePlan.LockVersion, 10),
		}, nil
	})
	s.automation.Register(copyCap, func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		prepared, err := s.prepareSubscriptionPlanOrderingCopy(ctx, principal, input)
		if err != nil {
			return nil, err
		}
		summary := prepared.request.ChangeSummary
		if summary == "" {
			summary = fmt.Sprintf("从方案「%s」复制排序", prepared.sourcePlan.Name)
		}
		sourcePlanID := prepared.sourcePlan.ID
		sourceRevisionID := prepared.computed.SourceRevision.ID
		result, err := s.createPlanVersion(ctx, prepared.targetPlan.ID, store.PlanVersionMutation{
			BaseRevisionID:      prepared.request.BaseRevisionID,
			ExpectedLockVersion: prepared.request.ExpectedLockVersion,
			Ordering: &store.PlanOrderingMutation{
				Policy:                prepared.computed.Policy,
				ManualOrder:           prepared.computed.ManualOrder,
				ClearManualPositions:  prepared.request.Mode == orderCopyRulesRebuild,
				SetSourceProvenance:   true,
				OrderSourcePlanID:     &sourcePlanID,
				OrderSourceRevisionID: &sourceRevisionID,
				OrderSourceMode:       prepared.request.Mode,
				SetTemplateProvenance: true,
				OrderTemplateID:       nil,
				OrderTemplateRevision: 0,
			},
			ChangeKind:    model.PlanChangeKindOrdering,
			ChangeSummary: summary,
			CreatedBy:     principal.UserID,
		})
		if err != nil {
			return nil, err
		}
		revisionID := result.LatestRevisionID
		versionNo := int64(0)
		if result.Revision.ID > 0 {
			revisionID = result.Revision.ID
			versionNo = result.Revision.VersionNo
		}
		return map[string]any{
			"plan_id":               prepared.targetPlan.ID,
			"source_plan_id":        sourcePlanID,
			"source_revision_id":    sourceRevisionID,
			"mode":                  prepared.request.Mode,
			"no_change":             result.NoChange,
			"revision_id":           revisionID,
			"version_no":            versionNo,
			"effective_immediately": true,
			"latest_revision_id":    result.LatestRevisionID,
			"lock_version":          result.LockVersion,
			"warnings":              prepared.computed.Warnings,
		}, nil
	})
}

func (s *Server) prepareSubscriptionPlanOrderingUpdate(ctx context.Context, principal application.Principal, input json.RawMessage) (*preparedSubscriptionPlanOrderingUpdate, error) {
	var request subscriptionPlanOrderingUpdateOperation
	if err := strictAutomationInput(input, &request); err != nil {
		return nil, err
	}
	request.ChangeSummary = strings.TrimSpace(request.ChangeSummary)
	if request.PlanID <= 0 {
		return nil, errors.New("plan_id must be a positive integer")
	}
	if len(request.ChangeSummary) > 500 {
		return nil, errors.New("change_summary is too long")
	}
	if !principal.AllowsInt64("subscription_plan_ids", request.PlanID) {
		return nil, errors.New("subscription plan is outside the authorized resource boundary")
	}
	plan, err := s.store.GetSubscriptionPlan(ctx, request.PlanID)
	if err != nil {
		return nil, err
	}
	if request.ExpectedLockVersion == 0 {
		request.ExpectedLockVersion = plan.LockVersion
	}
	if request.ExpectedLockVersion != plan.LockVersion {
		return nil, store.ErrPlanRevisionConflict
	}
	if request.BaseRevisionID == 0 {
		request.BaseRevisionID = plan.LatestRevisionID
	}
	if request.BaseRevisionID != plan.LatestRevisionID {
		return nil, store.ErrPlanRevisionConflict
	}
	policy, err := core.ValidateSubscriptionNodeOrderPolicy(request.Policy)
	if err != nil {
		return nil, err
	}
	_, nodes, err := s.store.GetPlanRevisionOrdering(ctx, plan.ID, request.BaseRevisionID)
	if err != nil {
		return nil, err
	}
	manualOrder := []string{}
	unplacedCount := 0
	if policy.Mode == model.SubscriptionNodeOrderManual {
		manualOrder = normalizeManualOrder(request.ManualNodeOrder)
		positionByKey, posErr := manualPositionsForKeys(nodes, manualOrder)
		if posErr != nil {
			return nil, posErr
		}
		unplacedCount = len(nodes) - len(positionByKey)
	}
	return &preparedSubscriptionPlanOrderingUpdate{
		request:       request,
		plan:          plan,
		policy:        policy,
		manualOrder:   manualOrder,
		nodeCount:     len(nodes),
		unplacedCount: unplacedCount,
	}, nil
}

func (s *Server) prepareSubscriptionPlanOrderingCopy(ctx context.Context, principal application.Principal, input json.RawMessage) (*preparedSubscriptionPlanOrderingCopy, error) {
	var request subscriptionPlanOrderingCopyOperation
	if err := strictAutomationInput(input, &request); err != nil {
		return nil, err
	}
	request.ChangeSummary = strings.TrimSpace(request.ChangeSummary)
	if request.PlanID <= 0 || request.SourcePlanID <= 0 {
		return nil, errors.New("plan_id and source_plan_id must be positive integers")
	}
	if request.PlanID == request.SourcePlanID {
		return nil, errors.New("source_plan_id must identify another plan")
	}
	if len(request.ChangeSummary) > 500 {
		return nil, errors.New("change_summary is too long")
	}
	if !principal.AllowsInt64("subscription_plan_ids", request.PlanID) || !principal.AllowsInt64("subscription_plan_ids", request.SourcePlanID) {
		return nil, errors.New("subscription plan is outside the authorized resource boundary")
	}
	targetPlan, err := s.store.GetSubscriptionPlan(ctx, request.PlanID)
	if err != nil {
		return nil, err
	}
	sourcePlan, err := s.store.GetSubscriptionPlan(ctx, request.SourcePlanID)
	if err != nil {
		return nil, err
	}
	if request.ExpectedLockVersion == 0 {
		request.ExpectedLockVersion = targetPlan.LockVersion
	}
	if request.ExpectedLockVersion != targetPlan.LockVersion {
		return nil, store.ErrPlanRevisionConflict
	}
	if request.BaseRevisionID == 0 {
		request.BaseRevisionID = targetPlan.LatestRevisionID
	}
	if request.BaseRevisionID != targetPlan.LatestRevisionID {
		return nil, store.ErrPlanRevisionConflict
	}
	computed, err := s.computePlanOrderingCopy(ctx, targetPlan.ID, planOrderingCopyRequest{
		SourcePlanID:        request.SourcePlanID,
		SourceRevisionID:    request.SourceRevisionID,
		BaseRevisionID:      request.BaseRevisionID,
		ExpectedLockVersion: request.ExpectedLockVersion,
		Mode:                request.Mode,
		ChangeSummary:       request.ChangeSummary,
	})
	if err != nil {
		return nil, err
	}
	return &preparedSubscriptionPlanOrderingCopy{
		request:    request,
		targetPlan: targetPlan,
		sourcePlan: sourcePlan,
		computed:   computed,
	}, nil
}

func (s *Server) prepareSubscriptionPlanOrderingRecipe(ctx context.Context, principal application.Principal, input mcpTaskInput) (*mcpPreparedRecipe, error) {
	planTarget := firstTaskRef(input, "subscription_plan", "subscription_plan", "target_plan", "plan", "plan_id")
	planResolution, err := s.resolveSubscriptionPlanRef(ctx, principal, planTarget)
	if err != nil && planTarget != "" {
		return nil, err
	}
	if planTarget == "" {
		planResolution, err = s.inferSubscriptionPlanFromGoal(ctx, principal, input.Goal)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if planResolution.Value == nil {
		if len(planResolution.Candidates) > 0 {
			return &mcpPreparedRecipe{Status: "choose_candidate", Intent: "subscription_plan.ordering.manage", Field: "subscription_plan", Candidates: planResolution.Candidates}, nil
		}
		return &mcpPreparedRecipe{Status: "needs_input", Intent: "subscription_plan.ordering.manage", Questions: []map[string]any{{"field": "subscription_plan", "type": "resource_ref", "reason": "需要指定要查看或调整节点排序的订阅套餐"}}}, nil
	}

	action := strings.ToLower(taskStringParam(input.Params, "action", "op"))
	sourcePlanRef := taskStringParam(input.Params, "source_plan", "source_plan_id")
	if sourcePlanRef == "" {
		if sourceID := int64(taskIntParam(input.Params, "source_plan_id")); sourceID > 0 {
			sourcePlanRef = "subscription_plan:" + strconv.FormatInt(sourceID, 10)
		}
	}
	if sourcePlanRef != "" {
		sourceRes, resolveErr := s.resolveSubscriptionPlanRef(ctx, principal, sourcePlanRef)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if sourceRes.Value == nil {
			if len(sourceRes.Candidates) > 0 {
				return &mcpPreparedRecipe{Status: "choose_candidate", Intent: "subscription_plan.ordering.manage", Field: "source_plan", Candidates: sourceRes.Candidates}, nil
			}
			return &mcpPreparedRecipe{Status: "needs_input", Intent: "subscription_plan.ordering.manage", Questions: []map[string]any{{"field": "source_plan", "type": "resource_ref", "reason": "需要指定复制排序规则的来源订阅套餐"}}}, nil
		}
		copyMode := strings.TrimSpace(taskStringParam(input.Params, "copy_mode", "mode"))
		if copyMode == "" {
			copyMode = orderCopyRulesPreserveManual
		}
		opInput := map[string]any{
			"plan_id":        planResolution.Value.ID,
			"source_plan_id": sourceRes.Value.ID,
			"mode":           copyMode,
			"change_summary": firstNonEmptyString(taskStringParam(input.Params, "change_summary"), strings.TrimSpace(input.Goal)),
		}
		if value := taskIntParam(input.Params, "expected_lock_version"); value > 0 {
			opInput["expected_lock_version"] = value
		}
		if value := taskIntParam(input.Params, "base_revision_id"); value > 0 {
			opInput["base_revision_id"] = value
		}
		if value := taskIntParam(input.Params, "source_revision_id"); value > 0 {
			opInput["source_revision_id"] = value
		}
		return &mcpPreparedRecipe{
			Status:     "ready",
			Intent:     "subscription_plan.ordering.manage",
			Operations: []mcpOperationRef{{Capability: "subscription_plans.ordering.copy", Input: opInput}},
			Summary: map[string]any{
				"action":            "copy_subscription_plan_ordering",
				"subscription_plan": planResolution.Value.Label,
				"source_plan":       sourceRes.Value.Label,
				"mode":              copyMode,
				"will_deploy":       false,
			},
			Verification: map[string]any{"after_commit": []string{"workflow_terminal"}},
		}, nil
	}

	hasWriteParams := hasSubscriptionPlanOrderingWriteParams(input.Params)
	if action == "get" || action == "read" || action == "view" || (!hasWriteParams && isReadGoal(input.Goal) && !containsAnyFold(input.Goal, "修改", "调整", "设置", "改为", "置顶", "重排", "排序为", "update", "set", "reorder", "change")) {
		payload, queryErr := s.querySubscriptionPlanOrdering(ctx, principal, "subscription_plans.ordering.get", json.RawMessage(fmt.Sprintf(`{"plan_id":%d}`, planResolution.Value.ID)))
		if queryErr != nil {
			return nil, queryErr
		}
		return &mcpPreparedRecipe{Status: "query_ready", Intent: "subscription_plan.ordering.manage", DirectResult: payload}, nil
	}

	if !hasWriteParams {
		currentState, _ := s.querySubscriptionPlanOrdering(ctx, principal, "subscription_plans.ordering.get", json.RawMessage(fmt.Sprintf(`{"plan_id":%d}`, planResolution.Value.ID)))
		question := map[string]any{
			"field":  "policy",
			"type":   "object",
			"reason": "请指定排序策略（mode: exit_region | entry | manual，以及可选 exit_region_order、entry_region_order、entry_order、group_by_landing、manual_node_order）",
		}
		if currentState != nil {
			question["current"] = currentState
		}
		return &mcpPreparedRecipe{Status: "needs_input", Intent: "subscription_plan.ordering.manage", Questions: []map[string]any{question}}, nil
	}

	plan, err := s.store.GetSubscriptionPlan(ctx, planResolution.Value.ID)
	if err != nil {
		return nil, err
	}
	baseRevisionID := int64(taskIntParam(input.Params, "base_revision_id"))
	if baseRevisionID <= 0 {
		baseRevisionID = plan.LatestRevisionID
	}
	revision, revisionNodes, err := s.store.GetPlanRevisionOrdering(ctx, plan.ID, baseRevisionID)
	if err != nil {
		return nil, err
	}
	policy := revision.NodeOrderPolicy
	if rawPolicy, ok := input.Params["policy"]; ok && rawPolicy != nil {
		encoded, marshalErr := json.Marshal(rawPolicy)
		if marshalErr != nil {
			return nil, marshalErr
		}
		var explicit model.SubscriptionNodeOrderPolicy
		if unmarshalErr := json.Unmarshal(encoded, &explicit); unmarshalErr != nil {
			return nil, fmt.Errorf("policy must be a valid ordering policy object: %w", unmarshalErr)
		}
		policy = explicit
	}
	manualOrder, hasManualOrder, err := stringSliceParam(input.Params, "manual_node_order")
	if err != nil {
		return nil, err
	}
	if mode := strings.TrimSpace(taskStringParam(input.Params, "mode")); mode != "" {
		policy.Mode = model.SubscriptionNodeOrderMode(mode)
	} else if hasManualOrder {
		policy.Mode = model.SubscriptionNodeOrderManual
	}
	if policy.Mode == model.SubscriptionNodeOrderManual && !hasManualOrder {
		placed := make([]model.SubscriptionPlanNode, 0, len(revisionNodes))
		for _, item := range revisionNodes {
			if item.SortPosition != nil {
				placed = append(placed, item)
			}
		}
		sort.SliceStable(placed, func(i, j int) bool {
			return *placed[i].SortPosition < *placed[j].SortPosition
		})
		manualOrder = make([]string, 0, len(placed))
		for _, item := range placed {
			manualOrder = append(manualOrder, core.NodeKeyOf(item.NodeType, item.NodeID))
		}
	}
	if seed := strings.TrimSpace(taskStringParam(input.Params, "manual_seed")); seed != "" {
		policy.ManualSeed = model.SubscriptionNodeOrderMode(seed)
	}
	if exitOrder, ok, sliceErr := stringSliceParam(input.Params, "exit_region_order"); sliceErr != nil {
		return nil, sliceErr
	} else if ok {
		policy.ExitRegionOrder = exitOrder
		if policy.Mode == model.SubscriptionNodeOrderLegacyGroupName {
			policy.Mode = model.SubscriptionNodeOrderExitRegion
		}
	}
	if entryMode := strings.TrimSpace(taskStringParam(input.Params, "entry_region_order_mode")); entryMode != "" {
		policy.EntryRegionOrderMode = entryMode
	}
	if entryRegions, ok, sliceErr := stringSliceParam(input.Params, "entry_region_order"); sliceErr != nil {
		return nil, sliceErr
	} else if ok {
		policy.EntryRegionOrder = entryRegions
		if policy.EntryRegionOrderMode == "" || policy.EntryRegionOrderMode == model.SubscriptionNodeEntryRegionOrderInheritExit {
			policy.EntryRegionOrderMode = model.SubscriptionNodeEntryRegionOrderCustom
		}
		if policy.Mode == model.SubscriptionNodeOrderLegacyGroupName {
			policy.Mode = model.SubscriptionNodeOrderEntry
		}
	}
	if entryOrder, ok, sliceErr := stringSliceParam(input.Params, "entry_order"); sliceErr != nil {
		return nil, sliceErr
	} else if ok {
		policy.EntryOrder = entryOrder
		if policy.Mode == model.SubscriptionNodeOrderLegacyGroupName {
			policy.Mode = model.SubscriptionNodeOrderEntry
		}
	}
	if placement := strings.TrimSpace(taskStringParam(input.Params, "new_node_placement")); placement != "" {
		policy.NewNodePlacement = model.SubscriptionNodePlacement(placement)
	}
	if unmatched := strings.TrimSpace(taskStringParam(input.Params, "unmatched_placement")); unmatched != "" {
		policy.UnmatchedPlacement = model.SubscriptionNodePlacement(unmatched)
	}
	if groupByLanding, ok := input.Params["group_by_landing"].(bool); ok {
		policy.GroupByLanding = groupByLanding
	}

	policy, err = core.ValidateSubscriptionNodeOrderPolicy(policy)
	if err != nil {
		return nil, err
	}

	opInput := map[string]any{
		"plan_id":        planResolution.Value.ID,
		"policy":         policy,
		"change_summary": firstNonEmptyString(taskStringParam(input.Params, "change_summary"), strings.TrimSpace(input.Goal)),
	}
	if policy.Mode == model.SubscriptionNodeOrderManual {
		opInput["manual_node_order"] = manualOrder
	}
	if value := taskIntParam(input.Params, "expected_lock_version"); value > 0 {
		opInput["expected_lock_version"] = value
	}
	if value := taskIntParam(input.Params, "base_revision_id"); value > 0 {
		opInput["base_revision_id"] = value
	}
	encodedInput, err := json.Marshal(opInput)
	if err != nil {
		return nil, err
	}
	canonicalInput := map[string]any{}
	if err := json.Unmarshal(encodedInput, &canonicalInput); err != nil {
		return nil, err
	}
	return &mcpPreparedRecipe{
		Status:     "ready",
		Intent:     "subscription_plan.ordering.manage",
		Operations: []mcpOperationRef{{Capability: "subscription_plans.ordering.update", Input: canonicalInput}},
		Summary: map[string]any{
			"action":            "update_subscription_plan_ordering",
			"subscription_plan": planResolution.Value.Label,
			"mode":              policy.Mode,
			"manual_node_count": len(manualOrder),
			"will_deploy":       false,
		},
		Verification: map[string]any{"after_commit": []string{"workflow_terminal"}},
	}, nil
}

func hasSubscriptionPlanOrderingParams(params map[string]any) bool {
	for _, key := range []string{"policy", "manual_node_order", "exit_region_order", "entry_region_order", "entry_region_order_mode", "entry_order", "manual_seed", "new_node_placement", "unmatched_placement", "group_by_landing", "source_plan", "source_plan_id", "copy_mode"} {
		if _, ok := params[key]; ok {
			return true
		}
	}
	return false
}

func hasSubscriptionPlanOrderingWriteParams(params map[string]any) bool {
	if hasSubscriptionPlanOrderingParams(params) {
		return true
	}
	_, hasMode := params["mode"]
	return hasMode
}

func isReadGoal(goal string) bool {
	return containsAnyFold(goal, "查看", "查询", "读取", "看下", "看看", "列出", "view", "get", "read", "show", "list", "inspect")
}

func stringSliceParam(params map[string]any, key string) ([]string, bool, error) {
	raw, ok := params[key]
	if !ok || raw == nil {
		return nil, false, nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, true, err
	}
	var out []string
	if err := json.Unmarshal(encoded, &out); err != nil {
		return nil, true, fmt.Errorf("%s must be a string array: %w", key, err)
	}
	return out, true, nil
}
