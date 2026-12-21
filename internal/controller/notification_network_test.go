package controller

import (
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestNotificationIPPairAndRoutePath(t *testing.T) {
	if got := notificationIPPair("203.0.113.10", "2001:db8::10"); got != "203.0.113.10 / 2001:db8::10" {
		t.Fatalf("ip pair = %q", got)
	}
	trace := model.NetworkTraceResult{Hops: []model.NetworkTraceHop{
		{Hop: 1, Addresses: []string{"10.0.0.1"}},
		{Hop: 2, Addresses: []string{"", "203.0.113.2"}},
	}}
	if got := routeNotificationPath(trace); got != "10.0.0.1 → 203.0.113.2" {
		t.Fatalf("route path = %q", got)
	}
}

func TestRouteNotificationSummaryUsesLineAndNetworks(t *testing.T) {
	if got := routeNotificationSummary(&model.RouteAnalysis{Line: "CN2 GIA", Summary: "Akari → CN2 GIA"}); got != "CN2 GIA · Akari → CN2 GIA" {
		t.Fatalf("route summary = %q", got)
	}
	if got := routeNotificationSummary(&model.RouteAnalysis{Networks: []string{"Akari", "CTG"}}); got != "Akari → CTG" {
		t.Fatalf("network summary = %q", got)
	}
}
