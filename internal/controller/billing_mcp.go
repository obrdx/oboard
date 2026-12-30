package controller

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/capability"
	"github.com/OboardProject/oboard/internal/model"
)

func (s *Server) prepareBillingRecipe(ctx context.Context, p application.Principal, input mcpTaskInput) (*mcpPreparedRecipe, error) {
	args := maps.Clone(input.Params)
	if args == nil {
		args = map[string]any{}
	}
	op := taskStringParam(args, "operation")
	delete(args, "operation")
	if op == "" {
		if input.Intent == "billing.group.manage" {
			return &mcpPreparedRecipe{Status: "needs_input", Intent: input.Intent, Questions: []map[string]any{{"field": "operation", "type": "string", "reason": "请选择 billing_groups.create、billing_groups.update 或 billing_groups.archive"}}}, nil
		}
		switch input.Intent {
		case "subscription_plan.billing.manage":
			op = "subscription_plans.billing.update"
		case "user.billing.manage":
			op = "users.billing.update"
		case "billing.delivery.retry":
			op = "billing.changes.retry"
		case "billing.node.manage":
			op = "billing_nodes.update"
		default:
			op = "billing.matrix"
		}
	}
	if !isBillingRead(op) && !slices.Contains(capability.BillingWrites, op) {
		return nil, errors.New("未知倍率操作")
	}
	desc, ok := s.capabilities.Get(op)
	if !ok {
		return nil, errors.New("计费能力不可用")
	}
	if decision := s.authorizeCapability(ctx, desc, args); !decision.Allowed {
		return nil, errors.New(decision.Reason)
	}
	if isBillingRead(op) {
		raw, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		data, err := s.queryRates(ctx, p, op, raw)
		return &mcpPreparedRecipe{Status: "query_ready", Intent: input.Intent, DirectResult: data}, err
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
	args["version"] = b.Version
	if taskStringParam(args, "reason") == "" {
		args["reason"] = input.Goal
	}
	if op == "subscription_plans.billing.update" || op == "users.billing.update" {
		var current []model.BillingRule
		var ref mcpResourceResolution
		field := "user"
		if op == "subscription_plans.billing.update" {
			field = "subscription_plan"
			ref, err = s.resolveSubscriptionPlanRef(ctx, p, firstTaskRef(input, field, field, "plan", "plan_id"))
		} else {
			ref, err = s.resolveUserRef(ctx, p, firstTaskRef(input, field, field, "user_id"))
		}
		if err != nil {
			return nil, err
		}
		if ref.Value == nil {
			if len(ref.Candidates) > 0 {
				return &mcpPreparedRecipe{Status: "choose_candidate", Intent: input.Intent, Field: field, Candidates: ref.Candidates}, nil
			}
			return &mcpPreparedRecipe{Status: "needs_input", Intent: input.Intent, Questions: []map[string]any{{"field": field, "type": "resource_ref", "reason": "请选择计费对象"}}}, nil
		}
		delete(args, field)
		delete(args, "plan")
		if field == "subscription_plan" {
			plan, e := s.store.GetSubscriptionPlan(ctx, ref.Value.ID)
			if e != nil {
				return nil, e
			}
			args["plan_id"] = plan.ID
			args["expected_lock_version"] = plan.LockVersion
			args["base_revision_id"] = plan.LatestRevisionID
			current = b.Plans[plan.LatestRevisionID]
		} else {
			args["user_id"] = ref.Value.ID
			current = b.Users[ref.Value.ID]
		}
		if _, ok := args["rules"]; !ok {
			action := taskStringParam(args, "action")
			if action != "set" && action != "remove" {
				return &mcpPreparedRecipe{Status: "needs_input", Intent: input.Intent, Questions: []map[string]any{{"field": "action", "type": "string", "reason": "请指定 set 或 remove、target_type、target_id 和 rate_x100"}}}, nil
			}
			rule := model.BillingRule{Kind: taskStringParam(args, "target_type"), ID: int64(taskIntParam(args, "target_id")), Rate: int64(taskIntParam(args, "rate_x100")), Expires: int64(taskIntParam(args, "expires_at"))}
			next := []model.BillingRule{}
			for _, r := range current {
				if r.Kind != rule.Kind || r.ID != rule.ID {
					next = append(next, r)
				}
			}
			if action == "set" {
				next = append(next, rule)
			} else if len(next) == len(current) {
				return nil, errors.New("未找到需要移除的倍率规则")
			}
			args["rules"] = next
			for _, k := range []string{"action", "target_type", "target_id", "rate_x100", "expires_at"} {
				delete(args, k)
			}
		}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	var i model.BillingInput
	if err = strictAutomationInput(raw, &i); err != nil {
		return nil, err
	}
	summary, err := s.runBilling(ctx, p, op, i, false)
	if err != nil {
		return nil, err
	}
	// Prepared operations are later decoded as generic JSON. Canonicalize typed
	// rule slices before the prepared-plan hash is computed.
	var canonical map[string]any
	if err = json.Unmarshal(raw, &canonical); err != nil {
		return nil, err
	}
	args = canonical
	args["fingerprint"] = summary["fingerprint"]
	summary["action"] = op
	summary["reason"] = i.Reason
	return &mcpPreparedRecipe{Status: "ready", Intent: input.Intent, Operations: []mcpOperationRef{{Capability: op, Input: args}}, Summary: summary, Verification: map[string]any{"after_commit": []string{"workflow_terminal"}}}, nil
}

func billingResourceID(name, uri string) (map[string]any, error) {
	var key, value string
	var err error
	switch name {
	case "subscription_plans.billing.get":
		key = "plan_id"
		value, err = mcpTemplateID(uri, "oboard://subscription-plans/", "/billing")
	case "billing.effective":
		key = "user_id"
		value, err = mcpTemplateID(uri, "oboard://users/", "/billing")
	case "billing.changes.get":
		key = "change_id"
		value, err = mcpTemplateID(uri, "oboard://billing-changes/")
	default:
		return nil, errMCPResourceNotFound
	}
	if err != nil {
		return nil, err
	}
	id := taskIntParam(map[string]any{key: value}, key)
	if id <= 0 {
		return nil, errMCPResourceNotFound
	}
	return map[string]any{key: id}, nil
}
