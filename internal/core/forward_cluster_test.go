package core

import (
	"slices"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestEvaluateForwardClusterFailoverAutoDegradeAndRecover(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	servers := map[int64]model.Server{
		1: {ID: 1, Name: "Entry-A", PublicIPv4: "203.0.113.1"},
		2: {ID: 2, Name: "IX-1", PublicIPv4: "203.0.113.10", TrafficLimitBytes: 1000, TrafficUploadBytes: 400, TrafficDownloadBytes: 500},
		3: {ID: 3, Name: "IX-2", PublicIPv4: "203.0.113.20", TrafficLimitBytes: 2000, TrafficUploadBytes: 100, TrafficDownloadBytes: 100},
	}
	pf := model.PortForward{
		ID: 1, Name: "A-IX1/2-B", SourceServerID: 1, ListenPort: 10000, Protocol: model.ForwardProtocolTCP,
		Backend: model.ForwardBackendRealm, Enabled: true, ClusterMode: model.ForwardClusterModeFailover,
		ClusterConfig: &model.ForwardClusterConfig{
			Mode:                  model.ForwardClusterModeFailover,
			AutoRecover:           true,
			ExhaustedPolicy:       model.ForwardClusterExhaustedFallback,
			QuotaThresholdPercent: 100,
			Targets: []model.ForwardClusterTarget{
				{ID: "ix1", TargetServerID: 2, TargetPort: 20001, Weight: 1, Priority: 10, Enabled: true},
				{ID: "ix2", TargetServerID: 3, TargetPort: 20002, Weight: 1, Priority: 20, Enabled: true},
			},
		},
	}

	// Initially IX-1 has 900/1000 bytes -> IX-1 is active.
	eval := EvaluateForwardCluster(pf, servers, now)
	if !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix1"}) || eval.BalanceStrategy != "" || eval.Paused {
		t.Fatalf("initial eval = %+v", eval)
	}
	pf.ClusterState = &eval.NextState

	// IX-1 hits 1000/1000 bytes -> automatically degrades to IX-2.
	s2 := servers[2]
	s2.TrafficDownloadBytes = 600
	servers[2] = s2
	eval = EvaluateForwardCluster(pf, servers, now)
	if !eval.DeploymentChanged || !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix2"}) || eval.NextState.LastSwitchReason != "target_traffic_exhausted" {
		t.Fatalf("degrade eval = %+v", eval)
	}
	pf.ClusterState = &eval.NextState

	// Next evaluation with unchanged usage must not flap or report a change.
	eval = EvaluateForwardCluster(pf, servers, now)
	if eval.DeploymentChanged || eval.StateChanged {
		t.Fatalf("steady eval should be no-op: %+v", eval)
	}

	// IX-1 traffic resets to 0 -> auto_recover=true switches back to IX-1.
	s2.TrafficUploadBytes, s2.TrafficDownloadBytes = 0, 0
	servers[2] = s2
	eval = EvaluateForwardCluster(pf, servers, now)
	if !eval.DeploymentChanged || !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix1"}) || eval.NextState.LastSwitchReason != "target_traffic_recovered" {
		t.Fatalf("recover eval = %+v", eval)
	}
}

func TestEvaluateForwardClusterFailoverNoAutoRecoverAndFallbackOrPause(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	servers := map[int64]model.Server{
		2: {ID: 2, Name: "IX-1", PublicIPv4: "203.0.113.10", TrafficLimitBytes: 1000, TrafficUploadBytes: 1000},
		3: {ID: 3, Name: "IX-2", PublicIPv4: "203.0.113.20", TrafficLimitBytes: 1000, TrafficUploadBytes: 100},
	}
	pf := model.PortForward{
		ID: 1, Name: "sticky-failover", SourceServerID: 1, ListenPort: 10000, Protocol: model.ForwardProtocolTCP,
		Enabled: true, ClusterMode: model.ForwardClusterModeFailover,
		ClusterConfig: &model.ForwardClusterConfig{
			Mode:                  model.ForwardClusterModeFailover,
			AutoRecover:           false,
			ExhaustedPolicy:       model.ForwardClusterExhaustedFallback,
			QuotaThresholdPercent: 100,
			Targets: []model.ForwardClusterTarget{
				{ID: "ix1", TargetServerID: 2, TargetPort: 20001, Priority: 10, Enabled: true},
				{ID: "ix2", TargetServerID: 3, TargetPort: 20002, Priority: 20, Enabled: true},
			},
		},
	}

	// IX-1 exhausted -> picks IX-2 and latches IX-1.
	eval := EvaluateForwardCluster(pf, servers, now)
	if !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix2"}) || !slices.Equal(eval.NextState.LatchedDegradedIDs, []string{"ix1"}) {
		t.Fatalf("initial failover eval = %+v", eval)
	}
	pf.ClusterState = &eval.NextState

	// IX-1 resets -> auto_recover=false stays on IX-2.
	s2 := servers[2]
	s2.TrafficUploadBytes = 0
	servers[2] = s2
	eval = EvaluateForwardCluster(pf, servers, now)
	if eval.DeploymentChanged || !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix2"}) {
		t.Fatalf("auto_recover=false should stay on ix2: %+v", eval)
	}

	// Now IX-2 exhausts while IX-1 has quota -> un-latches IX-1 and switches to IX-1.
	s3 := servers[3]
	s3.TrafficUploadBytes = 1000
	servers[3] = s3
	eval = EvaluateForwardCluster(pf, servers, now)
	if !eval.DeploymentChanged || !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix1"}) {
		t.Fatalf("expected un-latch to ix1 when ix2 exhausts: %+v", eval)
	}
	pf.ClusterState = &eval.NextState

	// Both exhausted -> fallback keeps last-priority IX-2.
	s2.TrafficUploadBytes = 1000
	servers[2] = s2
	eval = EvaluateForwardCluster(pf, servers, now)
	if !eval.AllExhausted || eval.Paused || !slices.Equal(eval.NextState.ActiveTargetIDs, []string{"ix2"}) {
		t.Fatalf("fallback policy eval = %+v", eval)
	}

	// Switch to pause policy -> pauses forwarding when all exhausted.
	pf.ClusterConfig.ExhaustedPolicy = model.ForwardClusterExhaustedPause
	eval = EvaluateForwardCluster(pf, servers, now)
	if !eval.AllExhausted || !eval.Paused || len(eval.ActiveTargets) != 0 {
		t.Fatalf("pause policy eval = %+v", eval)
	}
}

func TestBuildPortForwardPlanClusterRoundRobinIPHashAndQuotaExclusion(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	entry := model.Server{ID: 1, Name: "A", PublicIPv4: "203.0.113.1", IPStack: model.IPStackIPv4Only}
	ix1 := model.Server{ID: 2, Name: "IX-1", PublicIPv4: "203.0.113.10", TrafficLimitBytes: 1000, TrafficUploadBytes: 500}
	ix2 := model.Server{ID: 3, Name: "IX-2", PublicIPv4: "203.0.113.20", TrafficLimitBytes: 1000, TrafficUploadBytes: 500}
	pf := model.PortForward{
		ID: 5, Name: "A-IX1/2-B", SourceServerID: 1, ListenPort: 10000, Protocol: model.ForwardProtocolTCPUDP,
		Backend: model.ForwardBackendRealm, Enabled: true, ClusterMode: model.ForwardClusterModeRoundRobin,
		ClusterConfig: &model.ForwardClusterConfig{
			Mode:                  model.ForwardClusterModeRoundRobin,
			AutoRecover:           true,
			ExhaustedPolicy:       model.ForwardClusterExhaustedPause,
			QuotaThresholdPercent: 90,
			Targets: []model.ForwardClusterTarget{
				{ID: "ix1", TargetServerID: 2, TargetPort: 20001, Weight: 2, Priority: 10, Enabled: true},
				{ID: "ix2", TargetServerID: 3, TargetPort: 20002, Weight: 1, Priority: 20, Enabled: true},
			},
		},
	}

	// Both below 90% threshold -> both active in Realm roundrobin.
	plan, err := BuildPortForwardPlanAt(1, entry, []model.Server{entry, ix1, ix2}, []model.PortForward{pf}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Rules) != 1 || plan.Rules[0].BalanceStrategy != "roundrobin" || len(plan.Rules[0].Targets) != 2 {
		t.Fatalf("unexpected rr plan: %+v", plan.Rules)
	}
	if plan.Rules[0].Targets[0].TargetAddress != "203.0.113.10" || plan.Rules[0].Targets[0].Weight != 2 || plan.Rules[0].Targets[1].TargetAddress != "203.0.113.20" {
		t.Fatalf("unexpected rr targets: %+v", plan.Rules[0].Targets)
	}

	// IX-1 hits 900/1000 (90% threshold) -> excluded from active pool, only IX-2 stays (single remote).
	ix1.TrafficUploadBytes = 900
	plan, err = BuildPortForwardPlanAt(2, entry, []model.Server{entry, ix1, ix2}, []model.PortForward{pf}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Rules) != 1 || plan.Rules[0].BalanceStrategy != "" || len(plan.Rules[0].Targets) != 1 || plan.Rules[0].TargetAddress != "203.0.113.20" {
		t.Fatalf("expected only ix2 after ix1 threshold hit: %+v", plan.Rules)
	}

	// Both exceed threshold with pause policy -> omitted from plan.
	ix2.TrafficUploadBytes = 950
	plan, err = BuildPortForwardPlanAt(3, entry, []model.Server{entry, ix1, ix2}, []model.PortForward{pf}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Rules) != 0 {
		t.Fatalf("expected paused cluster omitted from plan, got %+v", plan.Rules)
	}
}

func TestValidateTopologyDAGRejectsClusterCycle(t *testing.T) {
	servers := []model.Server{{ID: 1, Name: "A"}, {ID: 2, Name: "IX1"}, {ID: 3, Name: "IX2"}}
	forwards := []model.PortForward{
		{
			ID: 1, Name: "A-cluster", SourceServerID: 1, ListenPort: 10000, Protocol: model.ForwardProtocolTCP,
			Enabled: true, ClusterMode: model.ForwardClusterModeRoundRobin,
			ClusterConfig: &model.ForwardClusterConfig{
				Mode: model.ForwardClusterModeRoundRobin,
				Targets: []model.ForwardClusterTarget{
					{ID: "ix1", TargetServerID: 2, TargetPort: 20001, Weight: 1, Priority: 10, Enabled: true},
					{ID: "ix2", TargetServerID: 3, TargetPort: 20002, Weight: 1, Priority: 20, Enabled: true},
				},
			},
		},
		{ID: 2, Name: "loop-back", SourceServerID: 3, TargetServerID: 1, ListenPort: 20002, TargetPort: 10000, Protocol: model.ForwardProtocolTCP, Enabled: true},
	}
	if err := ValidateTopologyDAG(servers, forwards, nil); err == nil {
		t.Fatal("expected DAG cycle detection across cluster target")
	}
}
