package core

import (
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestBillingPrecedence(t *testing.T) {
	s := model.BillingState{Groups: map[int64]model.BillingGroup{3: {Rate: 300}}, Nodes: map[string]model.BillingNode{"proxy_path:41": {Rate: 250, Group: 3}}, Users: map[int64][]model.BillingRule{7: {{Kind: "all", Rate: 110}, {Kind: "group", ID: 3, Rate: 100}, {Kind: "proxy_path", ID: 41, Rate: 150, Expires: 10}}}, Plans: map[int64][]model.BillingRule{88: {{Kind: "group", ID: 3, Rate: 200}}}}
	check := func(u, p, at, w int64) {
		t.Helper()
		if d := ResolveBillingRate(s, u, p, "proxy_path", 41, at); d.Rate != w {
			t.Fatal(d, w)
		}
	}
	check(7, 88, 9, 150)
	check(7, 88, 10, 100)
	check(8, 88, 10, 200)
	check(8, 0, 10, 250)
	s.Nodes["proxy_path:41"] = model.BillingNode{Group: 3}
	check(8, 0, 10, 300)
	s.Nodes = nil
	check(8, 0, 10, 100)
}
