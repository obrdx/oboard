package plugin

import (
	"encoding/json"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestPluginPortForwardsReadControlAndScopeEnforcement(t *testing.T) {
	manifest := `{
  "id": "acme.forward-switcher",
  "name": "Forward Switcher",
  "version": "1.0.0",
  "description": "Manages forward cluster failover",
  "runtime": "oboard-js",
  "entry": "main.js",
  "capabilities": ["port_forwards.read", "port_forwards.control"],
  "triggers": { "schedule": false },
  "limits": {}
}`
	h := newHarness(t)
	h.host.servers[1] = ServerInfo{ID: 1, Name: "Entry-A", Online: true, Enrolled: true}
	h.host.servers[3] = ServerInfo{ID: 3, Name: "IX-2", Online: true, Enrolled: true}
	h.host.servers[4] = ServerInfo{ID: 4, Name: "Ungranted-IX3", Online: true, Enrolled: true}
	h.host.forwards = map[int64]PortForwardInfo{
		10: {
			ID: 10, Name: "A-IX1/2-B", SourceServerID: 1, ReferencedServerIDs: []int64{1, 2, 3},
			ListenIP: "0.0.0.0", ListenPort: 10000, TargetAddress: "203.0.113.10", TargetPort: 20001,
			Protocol: "tcp_udp", Enabled: true, ClusterMode: "failover",
			UploadBytes: 100, DownloadBytes: 200, TotalBytes: 300,
			ClusterStatus: &model.ForwardClusterStatus{
				Mode:                  model.ForwardClusterModeFailover,
				AutoRecover:           true,
				ExhaustedPolicy:       model.ForwardClusterExhaustedFallback,
				QuotaThresholdPercent: 100,
				ActiveTargetIDs:       []string{"ix1"},
				Targets: []model.ForwardClusterTargetStatus{
					{ID: "ix1", Name: "IX-1", TargetServerID: 2, TargetPort: 20001, Weight: 1, Priority: 10, Enabled: true, Active: true, Status: "active"},
					{ID: "ix2", Name: "IX-2", TargetServerID: 3, TargetPort: 20002, Weight: 1, Priority: 20, Enabled: true, Active: false, Status: "standby"},
				},
			},
		},
		11: {
			ID: 11, Name: "OutOfScope", SourceServerID: 1, ReferencedServerIDs: []int64{1, 4},
			ListenIP: "0.0.0.0", ListenPort: 10001, TargetAddress: "203.0.113.40", TargetPort: 20004,
			Protocol: "tcp", Enabled: true, ClusterMode: "failover",
			ClusterStatus: &model.ForwardClusterStatus{Mode: model.ForwardClusterModeFailover, ActiveTargetIDs: []string{"ix3"}},
		},
	}

	candidate := h.candidate(manifest, model.PluginPublisherLocal)
	installed, err := h.service.InstallPackage(h.ctx, adminPrincipal(), candidate, candidate.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	grant := Grant{Capabilities: map[string]CapabilityGrant{
		CapPortForwardsRead:    {Servers: []int64{1, 2, 3}},
		CapPortForwardsControl: {Servers: []int64{1, 2, 3}},
	}}
	if _, err := h.service.SetGrant(h.ctx, adminPrincipal(), installed.InstanceID, 0, grant); err != nil {
		t.Fatal(err)
	}
	if err := h.service.SetInstallationEnabled(h.ctx, adminPrincipal(), installed.InstallationID, true); err != nil {
		t.Fatal(err)
	}
	enabled := true
	if _, err := h.service.UpdateInstance(h.ctx, adminPrincipal(), installed.InstanceID, InstanceUpdate{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}

	lease := h.startRun(installed.InstanceID)

	// portForwards.list returns only forwards whose source AND target servers are granted.
	listResp := h.call(lease, "portForwards.list", map[string]any{})
	if !listResp.OK {
		t.Fatalf("portForwards.list failed: %+v", listResp)
	}
	var listPayload struct {
		PortForwards []map[string]any `json:"port_forwards"`
	}
	if err := json.Unmarshal(listResp.Result, &listPayload); err != nil {
		t.Fatal(err)
	}
	if len(listPayload.PortForwards) != 1 || listPayload.PortForwards[0]["port_forward_id"] != "10" {
		t.Fatalf("expected only forward 10 in scope, got %#v", listPayload.PortForwards)
	}

	// Reading or controlling forward 11 (which references ungranted server 4) must be denied.
	expectCode(t, h.call(lease, "portForwards.get", map[string]any{"port_forward_id": "11"}), CodeResourceDenied)
	expectCode(t, h.call(lease, "portForwards.switchTarget", map[string]any{"port_forward_id": "11", "target_id": "ix3"}), CodeResourceDenied)

	// Controlling forward 10 succeeds and updates cluster status.
	switchResp := h.call(lease, "portForwards.switchTarget", map[string]any{"port_forward_id": "10", "target_id": "ix2", "reason": "ix1 quota"})
	if !switchResp.OK {
		t.Fatalf("switchTarget failed: %+v", switchResp)
	}
	var view map[string]any
	if err := json.Unmarshal(switchResp.Result, &view); err != nil {
		t.Fatal(err)
	}
	cluster := view["cluster"].(map[string]any)
	if cluster["override_target_id"] != "ix2" || cluster["last_switch_source"] != "plugin:acme.forward-switcher" {
		t.Fatalf("unexpected switchTarget view: %#v", cluster)
	}

	degradeResp := h.call(lease, "portForwards.setTargetState", map[string]any{"port_forward_id": "10", "target_id": "ix1", "state": "degraded", "reason": "provider quota"})
	if !degradeResp.OK {
		t.Fatalf("setTargetState failed: %+v", degradeResp)
	}

	clearResp := h.call(lease, "portForwards.clearOverride", map[string]any{"port_forward_id": "10", "reason": "reset"})
	if !clearResp.OK {
		t.Fatalf("clearOverride failed: %+v", clearResp)
	}

	// Invalid arguments must fail cleanly.
	expectCode(t, h.call(lease, "portForwards.setTargetState", map[string]any{"port_forward_id": "10", "target_id": "ix1", "state": "paused"}), CodeInvalidArgument)
	expectCode(t, h.call(lease, "portForwards.get", map[string]any{"port_forward_id": "0"}), CodeInvalidArgument)

	// Draft trial runs must block port_forwards.control while allowing port_forwards.read.
	if !draftBlockedCapability(CapPortForwardsControl) {
		t.Fatal("port_forwards.control must be blocked in draft trial runs")
	}
	if draftBlockedCapability(CapPortForwardsRead) {
		t.Fatal("port_forwards.read must remain allowed in draft trial runs")
	}
}
