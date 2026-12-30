package core

import "github.com/OboardProject/oboard/internal/model"

type BillingDecision struct {
	Rate    int64  `json:"rate_x100"`
	Source  string `json:"source"`
	Target  int64  `json:"target_id"`
	Expires int64  `json:"expires_at,omitempty"`
}

// ResolveBillingRate only prices an already authorized, metered identity.
func ResolveBillingRate(state model.BillingState, user, revision int64, kind model.AssignableNodeType, id, at int64) BillingDecision {
	node := state.Nodes[NodeKeyOf(kind, id)]
	for i, rules := range [][]model.BillingRule{state.Users[user], state.Plans[revision]} {
		for _, target := range []model.BillingRule{{Kind: string(kind), ID: id}, {Kind: "group", ID: node.Group}, {Kind: "all"}} {
			for _, r := range rules {
				if r.Kind == target.Kind && r.ID == target.ID && (r.Expires == 0 || r.Expires > at) {
					return BillingDecision{r.Rate, []string{"user.", "plan."}[i] + r.Kind, r.ID, r.Expires}
				}
			}
		}
	}
	if node.Rate > 0 {
		return BillingDecision{node.Rate, "node", id, 0}
	}
	if g, ok := state.Groups[node.Group]; ok {
		return BillingDecision{g.Rate, "group", node.Group, 0}
	}
	return BillingDecision{100, "default", 0, 0}
}
