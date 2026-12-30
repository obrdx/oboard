package model

type BillingPolicy struct {
	Revision int64         `json:"revision"`
	Rates    []BillingRate `json:"rates"`
}

type BillingRate struct {
	InboundID int64 `json:"inbound_id"`
	PathID    int64 `json:"path_id"`
	Revision  int64 `json:"billing_revision"`
	Rate      int64 `json:"rate_x100"`
	From      int64 `json:"from,omitempty"`
}

type BillingMark struct {
	Revision int64 `json:"billing_revision"`
	Upload   int64 `json:"start_up"`
	Download int64 `json:"start_down"`
	Rate     int64 `json:"rate_x100"`
}

type BillingRule struct {
	Kind    string `json:"target_type"`
	ID      int64  `json:"target_id"`
	Rate    int64  `json:"rate_x100"`
	Expires int64  `json:"expires_at,omitempty"`
}

type BillingGroup struct {
	ID          int64  `json:"group_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Rate        int64  `json:"rate_x100"`
	Version     int64  `json:"lock_version"`
}

type BillingNode struct {
	Kind  string `json:"node_type"`
	ID    int64  `json:"node_id"`
	Group int64  `json:"group_id"`
	Rate  int64  `json:"rate_x100"`
}

type BillingState struct {
	Version int64                   `json:"version"`
	Groups  map[int64]BillingGroup  `json:"groups"`
	Nodes   map[string]BillingNode  `json:"nodes"`
	Users   map[int64][]BillingRule `json:"users"`
	Plans   map[int64][]BillingRule `json:"revisions"`
}

type BillingInput struct {
	Version     int64         `json:"version"`
	Group       BillingGroup  `json:"group,omitempty"`
	Nodes       []BillingNode `json:"nodes,omitempty"`
	UserID      int64         `json:"user_id,omitempty"`
	UserGroupID int64         `json:"user_group_id,omitempty"`
	UserIDs     []int64       `json:"user_ids,omitempty"`
	PlanID      int64         `json:"plan_id,omitempty"`
	BaseID      int64         `json:"base_revision_id,omitempty"`
	Lock        int64         `json:"expected_lock_version,omitempty"`
	Rules       []BillingRule `json:"rules,omitempty"`
	Reason      string        `json:"reason,omitempty"`
	Action      string        `json:"action,omitempty"`
	Operation   string        `json:"operation,omitempty"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	ChangeID    int64         `json:"change_id,omitempty"`
	Confirm     bool          `json:"confirm,omitempty"`
}
