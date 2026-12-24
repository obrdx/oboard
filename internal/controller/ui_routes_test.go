package controller

import "testing"

func TestIsKnownUIPagePath(t *testing.T) {
	for _, path := range []string{"/", "/dashboard", "/dashboard/", "/servers", "/billing", "/billing/", "/return-latency", "/return-latency/", "/proxy-paths", "/traffic-forwarding", "/subscriptions", "/node-order-templates"} {
		if !isKnownUIPagePath(path) {
			t.Errorf("isKnownUIPagePath(%q) = false; want true", path)
		}
	}
	for _, path := range []string{"/not-a-real-page", "/port-forwards", "/tunnels", "/login", "/admin", "/dashboard/extra", "/servers/1", "/api/v1/ui/version"} {
		if isKnownUIPagePath(path) {
			t.Errorf("isKnownUIPagePath(%q) = true; want false", path)
		}
	}
}
