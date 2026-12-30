package capability

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
)

var BillingReads = []string{"billing_groups.list", "billing_groups.get", "billing_nodes.list", "subscription_plans.billing.get", "users.billing.get", "billing.effective", "billing.matrix", "billing.preview", "billing.changes.list", "billing.changes.get", "billing.usage"}
var BillingWrites = []string{"billing_groups.create", "billing_groups.update", "billing_groups.archive", "billing_nodes.update", "subscription_plans.billing.update", "users.billing.update", "users.billing.batch", "billing.changes.retry"}

func billingRefs(_ context.Context, raw any) ([]mcpauth.ResourceRef, error) {
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var i model.BillingInput
	if err = json.Unmarshal(data, &i); err != nil {
		return nil, err
	}
	refs := []mcpauth.ResourceRef{}
	add := func(kind string, id int64) {
		if id > 0 {
			refs = append(refs, mcpauth.ResourceRef{Type: kind, ID: strconv.FormatInt(id, 10)})
		}
	}
	add("user", i.UserID)
	add("subscription_plan", i.PlanID)
	for _, n := range i.Nodes {
		add(n.Kind, n.ID)
	}
	for _, r := range i.Rules {
		if r.Kind == "proxy_path" || r.Kind == "inbound" {
			add(r.Kind, r.ID)
		}
	}
	return refs, nil
}

func billingRateDescriptors() []Descriptor {
	integer := map[string]any{"type": "integer", "minimum": 0}
	text := map[string]any{"type": "string"}
	rate := map[string]any{"type": "integer", "minimum": 1, "maximum": 10000}
	rule := closedObject(map[string]any{"target_type": map[string]any{"type": "string", "enum": []string{"all", "group", "inbound", "proxy_path"}}, "target_id": integer, "rate_x100": rate, "expires_at": integer}, "target_type", "target_id", "rate_x100")
	node := closedObject(map[string]any{"node_type": text, "node_id": integer, "group_id": integer, "rate_x100": map[string]any{"type": "integer", "minimum": 0, "maximum": 10000, "description": "0 恢复继承，不表示免流"}}, "node_type", "node_id", "group_id", "rate_x100")
	group := closedObject(map[string]any{"group_id": integer, "name": text, "description": text, "rate_x100": rate, "lock_version": integer})
	props := map[string]any{"version": integer, "group": group, "rules": arrayOf(rule), "nodes": arrayOf(node), "user_id": integer, "plan_id": integer, "user_group_id": integer, "expected_lock_version": integer, "base_revision_id": integer, "reason": text, "operation": text, "action": text, "fingerprint": text, "change_id": integer, "confirm": map[string]any{"type": "boolean"}}
	out := []Descriptor{}
	for _, name := range append(append([]string{}, BillingReads...), BillingWrites...) {
		d := Descriptor{Name: name, Description: "节点流量计费 " + name + "。100 为一倍，个人到期时间用 Unix 秒。写入前使用 billing.preview 获取 fingerprint 和 version。", ResourceTypes: []string{"user", "server", "subscription_plan", "inbound", "proxy_path"}, RBACPermission: "admin.settings", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, ResolveResourceRefs: billingRefs}
		required := []string{}
		for _, n := range BillingReads {
			if n == name {
				d.ReadOnly = true
			}
		}
		if d.ReadOnly {
			d.MinimumAccess = mcpauth.AccessRead
			d.RequiredScopes = []string{"billing:read"}
			d.ApprovalPolicy = "none"
		} else {
			d.MinimumAccess = mcpauth.AccessOperate
			d.RequiredScopes = []string{"billing:write"}
			d.ApprovalPolicy = "required"
			d.RiskClass = 3
			required = []string{"version", "reason", "fingerprint"}
		}
		switch name {
		case "users.billing.get", "billing.effective", "billing.usage":
			required = []string{"user_id"}
		case "subscription_plans.billing.get":
			required = []string{"plan_id"}
		case "billing.changes.get":
			required = []string{"change_id"}
		case "billing_groups.get":
			required = []string{"group"}
		case "billing.preview":
			required = []string{"operation", "version", "reason"}
		case "billing_groups.archive":
			d.Destructive = true
			required = append(required, "group", "confirm")
		case "billing_groups.create", "billing_groups.update":
			required = append(required, "group")
		case "billing_nodes.update":
			required = append(required, "nodes")
		case "users.billing.batch":
			required = append(required, "user_group_id", "action", "rules")
		case "users.billing.update":
			required = append(required, "user_id", "rules")
		case "subscription_plans.billing.update":
			required = append(required, "plan_id", "base_revision_id", "expected_lock_version", "rules")
			d.RequiredScopes = append(d.RequiredScopes, "subscription_plans:write")
		case "billing.changes.retry":
			required = append(required, "change_id")
		}
		d.InputSchema = schemaObject(props, required...)
		d.OutputSchema = rawSchema(map[string]any{"type": "object", "properties": map[string]any{"version": integer, "change_id": integer, "status": text, "fingerprint": text, "affected_users": integer, "changed_bindings": integer, "affected_servers": integer, "billing_confirmed": map[string]any{"type": "boolean"}, "items": arrayOf(map[string]any{"type": "object"}), "rules": arrayOf(rule)}})
		out = append(out, d)
	}
	return out
}
