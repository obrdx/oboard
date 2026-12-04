package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestRoutingRevisionServerTriggerMigrationFromUnconditional(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "oboard.sqlite")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	server := &model.Server{
		Name:           "edge-1",
		AgentID:        "agent-1",
		AgentTokenHash: "hash-1",
		ChainSecret:    "secret-1",
		PublicIPv4:     "203.0.113.10",
		ListenIP:       "0.0.0.0",
		Status:         model.ServerOnline,
	}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	// Recreate the real pre-migration unconditional triggers on servers and inbounds.
	for _, stmt := range []string{
		`drop trigger if exists routing_rev_servers_update`,
		`create trigger routing_rev_servers_update after update on servers begin update routing_cache_revision set revision=revision+1 where id=1; end`,
		`drop trigger if exists routing_rev_inbounds_update`,
		`create trigger routing_rev_inbounds_update after update on inbounds begin update routing_cache_revision set revision=revision+1 where id=1; end`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	triggerSQL, err := reopened.revisionTriggerSQL(ctx, "routing_rev_servers_update")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(triggerSQL), "when") {
		t.Fatalf("routing_rev_servers_update was not upgraded with WHEN clause: %s", triggerSQL)
	}

	before, err := reopened.RoutingCacheRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Telemetry-only server updates must NOT invalidate routing caches.
	if _, err := reopened.db.ExecContext(ctx, `update servers set cpu_usage_percent=42.5, memory_used_bytes=123456, last_seen_at=?, updated_at=? where id=?`, now(), now(), server.ID); err != nil {
		t.Fatal(err)
	}
	afterTelemetry, err := reopened.RoutingCacheRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterTelemetry != before {
		t.Fatalf("telemetry update advanced routing_cache_revision: %d -> %d", before, afterTelemetry)
	}

	// Routing-relevant column updates MUST still advance routing_cache_revision.
	if _, err := reopened.db.ExecContext(ctx, `update servers set public_ipv4='203.0.113.11', updated_at=? where id=?`, now(), server.ID); err != nil {
		t.Fatal(err)
	}
	afterRouting, err := reopened.RoutingCacheRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterRouting <= before {
		t.Fatalf("routing column update did not advance routing_cache_revision: %d -> %d", before, afterRouting)
	}
}

func TestOptimizationDeferredIndexesMigrateAndServeQueryPlans(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	expectedNew := []string{
		"idx_latency_rollup_buckets_server_res_bucket",
		"idx_connection_audit_hourly_dimensions_hour",
		"idx_connection_audit_hourly_dirty_hour",
		"idx_agent_tasks_server_id_desc",
		"idx_agent_tasks_status_completed",
		"idx_audit_logs_action_id",
		"idx_audit_logs_created_at",
		"idx_account_activity_v1_inbox_pending_order",
		"idx_traffic_leases_valid_until",
	}
	pendingBefore, err := db.PendingDeferredIndexes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pendingSet := make(map[string]bool, len(pendingBefore))
	for _, name := range pendingBefore {
		pendingSet[name] = true
	}
	for _, name := range expectedNew {
		if !pendingSet[name] {
			t.Fatalf("expected %s in pending deferred indexes before migration, got %v", name, pendingBefore)
		}
	}

	if err := db.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	pendingAfter, err := db.PendingDeferredIndexes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(pendingAfter) != 0 {
		t.Fatalf("pending deferred indexes after migration = %v, want empty", pendingAfter)
	}
	// Repeat migration must be idempotent.
	if err := db.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}

	explain := func(target *countingDB, query string, args ...any) string {
		t.Helper()
		rows, err := target.QueryContext(ctx, "EXPLAIN QUERY PLAN "+query, args...)
		if err != nil {
			t.Fatalf("explain %q: %v", query, err)
		}
		defer rows.Close()
		var lines []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, detail)
		}
		return strings.Join(lines, " | ")
	}

	latencyPlan := explain(db.history, `select server_id from latency_rollup_buckets where server_id=? and resolution_seconds=? and bucket_start>=? and bucket_start<? and summary_schema_version=? order by bucket_start limit 10`, 1, 300, 1000, 2000, 1)
	if !strings.Contains(latencyPlan, "idx_latency_rollup_buckets_server_res_bucket") {
		t.Fatalf("latency rollup query plan did not use new index: %s", latencyPlan)
	}
	if strings.Contains(strings.ToUpper(latencyPlan), "USE TEMP B-TREE") {
		t.Fatalf("latency rollup query plan still sorts with temp B-tree: %s", latencyPlan)
	}

	taskPlan := explain(db.db, `select id from agent_tasks where server_id=? order by id desc limit 10`, 1)
	if !strings.Contains(taskPlan, "idx_agent_tasks_server_id_desc") {
		t.Fatalf("agent_tasks server desc query plan did not use new index: %s", taskPlan)
	}

	inboxPlan := explain(db.db, `select payload from account_activity_v1_inbox where payload is not null order by minute, server, stream, seq limit 10`)
	if !strings.Contains(inboxPlan, "idx_account_activity_v1_inbox_pending_order") {
		t.Fatalf("account_activity_v1_inbox pending order plan did not use new index: %s", inboxPlan)
	}
}

func TestBuildMetricHourlyAndDailyCTEPreservesLastTrafficSample(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	samples := []struct {
		at   time.Time
		up   int64
		down int64
	}{
		{base.Add(5 * time.Minute), 100, 200},
		{base.Add(35 * time.Minute), 350, 700},
		{base.Add(65 * time.Minute), 400, 800},
		{base.Add(95 * time.Minute), 999, 1888},
	}
	for _, sample := range samples {
		if _, err := db.history.ExecContext(ctx, `insert into server_metric_samples(server_id,cpu_usage_percent,memory_used_bytes,memory_total_bytes,swap_used_bytes,swap_total_bytes,disk_used_bytes,disk_total_bytes,tcp_connection_count,udp_connection_count,process_count,resource_recorded,network_upload_bps,network_download_bps,traffic_upload_bytes,traffic_download_bytes,connectivity_available,connectivity_latency_ms,sampled_at) values(1,25,1000,4000,0,0,500,2000,10,5,50,1,100,200,?,?,1,20,?)`, sample.up, sample.down, sample.at.Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := db.BuildMetricHourly(ctx, base.Add(3*time.Hour)); err != nil {
		t.Fatalf("BuildMetricHourly: %v", err)
	}
	var h1Up, h1Down, h2Up, h2Down int64
	if err := db.history.QueryRowContext(ctx, `select traffic_upload_last,traffic_download_last from server_metric_hourly where server_id=1 and bucket_start='2026-12-04T10:00:00Z'`).Scan(&h1Up, &h1Down); err != nil {
		t.Fatal(err)
	}
	if h1Up != 350 || h1Down != 700 {
		t.Fatalf("hour 10 last traffic = (%d,%d), want (350,700)", h1Up, h1Down)
	}
	if err := db.history.QueryRowContext(ctx, `select traffic_upload_last,traffic_download_last from server_metric_hourly where server_id=1 and bucket_start='2026-12-04T11:00:00Z'`).Scan(&h2Up, &h2Down); err != nil {
		t.Fatal(err)
	}
	if h2Up != 999 || h2Down != 1888 {
		t.Fatalf("hour 11 last traffic = (%d,%d), want (999,1888)", h2Up, h2Down)
	}

	if _, err := db.BuildMetricDaily(ctx, base.Add(3*time.Hour)); err != nil {
		t.Fatalf("BuildMetricDaily: %v", err)
	}
	var dayUp, dayDown int64
	if err := db.history.QueryRowContext(ctx, `select traffic_upload_last,traffic_download_last from server_metric_daily where server_id=1 and bucket_start='2026-12-04'`).Scan(&dayUp, &dayDown); err != nil {
		t.Fatal(err)
	}
	if dayUp != 999 || dayDown != 1888 {
		t.Fatalf("daily last traffic = (%d,%d), want (999,1888)", dayUp, dayDown)
	}
}

func TestSteadyStateConfirmationsAndSubscriptionPullAvoidWrites(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	server := &model.Server{Name: "s1", AgentID: "a1", AgentTokenHash: "h1", ChainSecret: "c1", Status: model.ServerOnline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "u1", PasswordHash: "x", Role: "user", Status: "active", SubscriptionToken: "persist-token-1"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EvaluateAuthorizationDesired(ctx, server.ID, 1, "digest-1", []string{"k1"}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordAuthorizationConfirmation(ctx, server.ID, 1, 1, "digest-1", "boot-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.EvaluateRuntimeUsersDesired(ctx, server.ID, 1, "udigest-1", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordRuntimeUserConfirmation(ctx, server.ID, 1, "udigest-1", "boot-1"); err != nil {
		t.Fatal(err)
	}

	writeOpsBefore := db.SQLCoreWriteOpCount()
	advanced, err := db.RestateAuthorizationConfirmation(ctx, server.ID, 1, 1, "digest-1", "boot-1")
	if err != nil || advanced {
		t.Fatalf("steady auth restate advanced=%v err=%v", advanced, err)
	}
	advanced, err = db.RestateRuntimeUserConfirmation(ctx, server.ID, 1, "udigest-1", "boot-1")
	if err != nil || advanced {
		t.Fatalf("steady users restate advanced=%v err=%v", advanced, err)
	}
	decision, err := db.AuthorizeSubscriptionPull(ctx, user.ID, "persist-token-1", model.SubscriptionPullAudit{
		RequestedAt: time.Now().UTC(),
		SourceIP:    "198.51.100.1",
	}, DefaultAuditPolicy(), SubscriptionAuditOptions{IngressAccountCharged: true})
	if err != nil || !decision.Allowed {
		t.Fatalf("persistent subscription pull decision=%+v err=%v", decision, err)
	}
	writeOpsAfter := db.SQLCoreWriteOpCount()
	if writeOpsAfter != writeOpsBefore {
		t.Fatalf("steady-state confirmations and persistent subscription pull executed %d core write ops, want 0", writeOpsAfter-writeOpsBefore)
	}
}

func TestCommitTrafficLedgerStructuralRevisionTracksStateTransitions(t *testing.T) {
	s, ctx, user, server := openTrafficLedgerFixture(t)
	defer s.Close()
	period := model.TrafficPeriod{UserID: user.ID, PeriodKey: "2026-08", StartedAt: time.Now().Add(-time.Hour), EndsAt: time.Now().Add(time.Hour), Limit: 1000}
	if _, err := s.EnsureTrafficPeriod(ctx, user.ID, period.PeriodKey, period.StartedAt, period.EndsAt, period.Limit); err != nil {
		t.Fatal(err)
	}

	structBefore := s.TrafficPolicyStructuralRevision()
	policyBefore, err := s.TrafficPolicyRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Mid-period traffic below limit should advance TrafficPolicyRevision
	// without advancing TrafficPolicyStructuralRevision.
	if _, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: server.ID,
		Periods:  TrafficPeriods(period),
		Reports:  []model.TrafficReport{v2Report("tr-mid-1", server.ID, user.ID, 0, 100, 0, 200)},
	}); err != nil {
		t.Fatal(err)
	}
	policyMid, err := s.TrafficPolicyRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if policyMid <= policyBefore {
		t.Fatalf("TrafficPolicyRevision did not advance: %d -> %d", policyBefore, policyMid)
	}
	if got := s.TrafficPolicyStructuralRevision(); got != structBefore {
		t.Fatalf("mid-period traffic advanced structural revision: %d -> %d", structBefore, got)
	}

	// Crossing the quota limit (active -> quota_exceeded) MUST advance structural revision.
	if _, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: server.ID,
		Periods:  TrafficPeriods(period),
		Reports:  []model.TrafficReport{v2Report("tr-exceed-1", server.ID, user.ID, 100, 500, 200, 800)},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.TrafficPolicyStructuralRevision(); got <= structBefore {
		t.Fatalf("quota transition did not advance structural revision: %d -> %d", structBefore, got)
	}
}
