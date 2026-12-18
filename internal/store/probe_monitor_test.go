package store

import (
	"context"
	"github.com/OboardProject/oboard/internal/model"
	"path/filepath"
	"testing"
	"time"
)

func TestProbeMonitorHistoryAndPreviousSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "probe.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	server := model.Server{Name: "monitor-node"}
	if err = db.CreateServer(ctx, &server); err != nil {
		t.Fatal(err)
	}
	// Previous releases had neither table; existing servers and probe tasks remain.
	for _, table := range []string{"probe_route_versions", "probe_monitors"} {
		if _, err = db.db.Exec("drop table " + table); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	task := model.ProbeMonitor{ServerID: server.ID, Name: "route", Kind: "route", Target: "1.1.1.1", Mode: "icmp", IntervalSeconds: 300, Enabled: true}
	if err = db.SaveProbeMonitor(ctx, server, &task); err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimProbeMonitor(ctx, task, time.Now())
	if err != nil || !claimed {
		t.Fatalf("claim=%v %v", claimed, err)
	}
	if again, _ := db.ClaimProbeMonitor(ctx, task, time.Now()); again {
		t.Fatal("duplicate claim")
	}
	first := &model.ProbeRouteVersion{ASNPath: []string{"AS1", "AS2"}, Trace: model.NetworkTraceResult{Reached: true}}
	for i := 0; i < 2; i++ {
		if err = db.FinishProbeMonitor(ctx, task, "ok", "", first, first); err != nil {
			t.Fatal(err)
		}
	}
	versions, err := db.ProbeRouteHistory(ctx, task.ID, 0)
	if err != nil || len(versions) != 1 {
		t.Fatalf("duplicates: %v %v", versions, err)
	}
	second := *first
	second.ASNPath = []string{"AS1", "AS3", "AS2"}
	if err = db.FinishProbeMonitor(ctx, task, "ok", "", second, &second); err != nil {
		t.Fatal(err)
	}
	if err = db.FinishProbeMonitor(ctx, task, "unknown", "timeout", nil, nil); err != nil {
		t.Fatal(err)
	}
	versions, _ = db.ProbeRouteHistory(ctx, task.ID, 0)
	if len(versions) != 2 {
		t.Fatalf("wanted old and new path, got %d", len(versions))
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	versions, err = db.ProbeRouteHistory(ctx, task.ID, 0)
	if err != nil || len(versions) != 2 {
		t.Fatalf("reopen lost history: %v %v", versions, err)
	}
	if current, err := db.GetServer(ctx, server.ID); err != nil || current.Name != server.Name {
		t.Fatalf("migration changed existing server: %v %v", current, err)
	}
	old := task
	task.Name = "renamed"
	if err = db.SaveProbeMonitor(ctx, server, &task); err != nil {
		t.Fatal(err)
	}
	if err = db.FinishProbeMonitor(ctx, old, "ok", "", first, first); err != nil {
		t.Fatal(err)
	}
	versions, _ = db.ProbeRouteHistory(ctx, task.ID, 0)
	if len(versions) != 2 {
		t.Fatal("stale result retained")
	}
	if err = db.MutateProbeMonitor(ctx, task.ID, old.Revision, "delete"); err == nil {
		t.Fatal("stale deletion accepted")
	}
	if err = db.MutateProbeMonitor(ctx, task.ID, task.Revision, "delete"); err != nil {
		t.Fatal(err)
	}
	versions, _ = db.ProbeRouteHistory(ctx, task.ID, 0)
	if len(versions) != 0 {
		t.Fatal("orphan history")
	}
	replacement := server
	replacement.AgentID = "replacement"
	task.ID = 0
	if err = db.SaveProbeMonitor(ctx, replacement, &task); err == nil {
		t.Fatal("stale server identity accepted")
	}
}

func TestValidateProbeMonitorDefaultName(t *testing.T) {
	quality := model.ProbeMonitor{ServerID: 1, Kind: "ip_quality", IntervalSeconds: 86400}
	if err := ValidateProbeMonitor(&quality); err != nil {
		t.Fatal(err)
	}
	if quality.Name != "IP 质量拨测" {
		t.Fatalf("default name = %q", quality.Name)
	}
	named := model.ProbeMonitor{ServerID: 1, Name: "入口", Kind: "ip_quality", IntervalSeconds: 86400}
	if err := ValidateProbeMonitor(&named); err != nil || named.Name != "入口" {
		t.Fatalf("name=%q err=%v", named.Name, err)
	}
	route := model.ProbeMonitor{ServerID: 1, Kind: "route", Target: "1.1.1.1", Mode: "icmp", IntervalSeconds: 300}
	if err := ValidateProbeMonitor(&route); err == nil {
		t.Fatal("route monitor accepted an empty name")
	}
}

func TestProbeMonitorHistoryDetectsNetworkLineChangeWithinSameASNPath(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "probe-route-line.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	server := model.Server{Name: "route-line-node"}
	if err = db.CreateServer(ctx, &server); err != nil {
		t.Fatal(err)
	}
	task := model.ProbeMonitor{ServerID: server.ID, Name: "上海电信", Kind: "route", Target: "sh-ct-v4.ip.zstaticcdn.com", Mode: "icmp", IntervalSeconds: 900, Enabled: true}
	if err = db.SaveProbeMonitor(ctx, server, &task); err != nil {
		t.Fatal(err)
	}
	hop := func(n int, ip, asn string) model.NetworkTraceHop {
		return model.NetworkTraceHop{
			Hop:       n,
			Addresses: []string{ip},
			Probes:    []model.NetworkTraceProbe{{Address: ip, RTTMS: 10}},
			Geography: []model.NetworkTraceGeography{{Address: ip, ASN: asn}},
		}
	}
	asnPath := []string{"AS983", "AS4809", "AS4134"}
	gia1 := &model.ProbeRouteVersion{
		ASNPath: asnPath,
		Trace: model.NetworkTraceResult{
			Reached: true,
			Hops:    []model.NetworkTraceHop{hop(1, "103.1.2.3", "AS983"), hop(2, "59.43.130.1", "AS4809"), hop(3, "219.141.136.10", "AS4134")},
		},
	}
	gia2 := &model.ProbeRouteVersion{
		ASNPath: asnPath,
		Trace: model.NetworkTraceResult{
			Reached: true,
			Hops:    []model.NetworkTraceHop{hop(1, "103.1.2.4", "AS983"), hop(2, "59.43.130.9", "AS4809"), hop(3, "219.141.136.10", "AS4134")},
		},
	}
	gt := &model.ProbeRouteVersion{
		ASNPath: asnPath,
		Trace: model.NetworkTraceResult{
			Reached: true,
			Hops:    []model.NetworkTraceHop{hop(1, "103.1.2.4", "AS983"), hop(2, "59.43.130.9", "AS4809"), hop(3, "202.97.33.1", "AS4134"), hop(4, "219.141.136.10", "AS4134")},
		},
	}
	if err = db.FinishProbeMonitor(ctx, task, "ok", "", gia1, gia1); err != nil {
		t.Fatal(err)
	}
	if err = db.FinishProbeMonitor(ctx, task, "ok", "", gia2, gia2); err != nil {
		t.Fatal(err)
	}
	versions, err := db.ProbeRouteHistory(ctx, task.ID, 0)
	if err != nil || len(versions) != 1 || versions[0].Route == nil || versions[0].Route.Line != "CN2 GIA" {
		t.Fatalf("expected single CN2 GIA version after hop-IP shift, got %+v err=%v", versions, err)
	}
	if err = db.FinishProbeMonitor(ctx, task, "ok", "", gt, gt); err != nil {
		t.Fatal(err)
	}
	versions, err = db.ProbeRouteHistory(ctx, task.ID, 0)
	if err != nil || len(versions) != 2 {
		t.Fatalf("expected CN2 GIA -> CN2 GT to record a new version, got %d err=%v", len(versions), err)
	}
	if versions[0].Route == nil || versions[0].Route.Line != "CN2 GT" || versions[1].Route == nil || versions[1].Route.Line != "CN2 GIA" {
		t.Fatalf("unexpected route analysis history: latest=%+v prev=%+v", versions[0].Route, versions[1].Route)
	}
}
