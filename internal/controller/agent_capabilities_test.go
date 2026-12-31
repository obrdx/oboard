package controller

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

// agentCapabilityReport mimics a current Agent health report: more than 64
// capabilities, merged and sorted, so the billing and traffic-policy
// capabilities sit past the 64th entry.
func agentCapabilityReport(filler int) []string {
	caps := []string{"billing_rates_control_v1", "billing_rates_v1", model.AgentCapabilityTrafficPolicy}
	for i := range filler {
		caps = append(caps, fmt.Sprintf("a_capability_%03d_v1", i))
	}
	slices.Sort(caps)
	return caps
}

func TestNormalizeKernelCapabilitiesKeepsCapabilitiesBeyondSixtyFour(t *testing.T) {
	report := agentCapabilityReport(80)
	if idx := slices.Index(report, model.AgentCapabilityTrafficPolicy); idx < 64 {
		t.Fatalf("fixture must place %s beyond the 64th entry, got index %d", model.AgentCapabilityTrafficPolicy, idx)
	}
	got := normalizeKernelCapabilities(report)
	if len(got) != len(report) {
		t.Fatalf("normalized %d capabilities, want %d", len(got), len(report))
	}
	for _, want := range []string{"billing_rates_control_v1", "billing_rates_v1", model.AgentCapabilityTrafficPolicy} {
		if !slices.Contains(got, want) {
			t.Fatalf("normalized capabilities dropped %s", want)
		}
	}

	server := model.Server{ID: 1, AgentID: "agent-1", KernelCapabilities: got}
	if !serverSupportsTrafficPolicy(server) {
		t.Fatal("server with a long capability list must keep incremental traffic policy delivery")
	}
	targets := billingTargets(store.FullRoutingConfig{
		Servers:  []model.Server{server},
		Inbounds: []model.Inbound{{ID: 7, ServerID: 1, Protocol: model.ProtocolVLESS}},
	})
	if len(targets) != 1 {
		t.Fatalf("billing targets = %d, want 1", len(targets))
	}
	for key, target := range targets {
		if !target.Supported {
			t.Fatalf("billing target %s must support rates when all capabilities are reported", key)
		}
	}
}

func TestNormalizeKernelCapabilitiesStillBoundsAndDeduplicates(t *testing.T) {
	values := []string{"", "  ", " traffic_policy_v1 ", "traffic_policy_v1", strings.Repeat("x", maxReportedCapabilityLength+1)}
	for i := range maxReportedCapabilities + 50 {
		values = append(values, fmt.Sprintf("cap_%04d", i))
	}
	got := normalizeKernelCapabilities(values)
	if len(got) != maxReportedCapabilities {
		t.Fatalf("normalized %d capabilities, want bound %d", len(got), maxReportedCapabilities)
	}
	if !slices.IsSorted(got) {
		t.Fatal("normalized capabilities must be sorted")
	}
	if !slices.Contains(got, "traffic_policy_v1") {
		t.Fatal("trimmed capability must be kept")
	}
	seen := map[string]bool{}
	for _, value := range got {
		if value == "" || len(value) > maxReportedCapabilityLength || seen[value] {
			t.Fatalf("invalid or duplicate capability %q survived normalization", value)
		}
		seen[value] = true
	}
}
