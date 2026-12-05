package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestUpgradeDropsObsoleteAccessChangesRoutingTriggersAndBuildsDeferredIndexes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "upgrade-perf.sqlite")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Recreate the exact previous schema state: legacy access_changes triggers
	// present and the new deferred indexes absent.
	for _, stmt := range []string{
		`create trigger routing_rev_access_changes_insert after insert on access_changes begin update routing_cache_revision set revision=revision+1 where id=1; end`,
		`create trigger routing_rev_access_changes_update after update on access_changes begin update routing_cache_revision set revision=revision+1 where id=1; end`,
		`create trigger routing_rev_access_changes_delete after delete on access_changes begin update routing_cache_revision set revision=revision+1 where id=1; end`,
		`drop index if exists idx_traffic_reports_created`,
		`drop index if exists idx_traffic_stats_created`,
		`drop index if exists idx_traffic_reconciliation_created`,
		`drop index if exists idx_traffic_reconciliation_open_id`,
		`drop index if exists idx_inbound_probe_created`,
		`drop index if exists idx_tool_call_audits_created`,
		`drop index if exists idx_plugin_runs_finished`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("seed previous state %q: %v", stmt, err)
		}
	}
	if _, err := s.history.ExecContext(ctx, `drop index if exists idx_server_latency_probe_results_server_task_checked`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	upgraded, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()

	var legacyTriggers int
	if err := upgraded.db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='trigger' and name like 'routing_rev_access_changes_%'`).Scan(&legacyTriggers); err != nil {
		t.Fatal(err)
	}
	if legacyTriggers != 0 {
		t.Fatalf("expected legacy routing_rev_access_changes_* triggers to be dropped, found %d", legacyTriggers)
	}

	revBefore, err := upgraded.RoutingCacheRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := upgraded.CreateAccessChange(ctx, &model.AccessChange{
		ChangeType: "user_plan",
		Status:     model.AccessChangePreparing,
		Kind:       "plan_assign",
	}, nil); err != nil {
		t.Fatal(err)
	}
	revAfter, err := upgraded.RoutingCacheRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revAfter != revBefore {
		t.Fatalf("access_changes write bumped routing_cache_revision from %d to %d", revBefore, revAfter)
	}

	if err := upgraded.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"idx_traffic_reports_created",
		"idx_traffic_stats_created",
		"idx_traffic_reconciliation_created",
		"idx_traffic_reconciliation_open_id",
		"idx_inbound_probe_created",
		"idx_tool_call_audits_created",
		"idx_plugin_runs_finished",
		"idx_server_latency_probe_results_server_task_checked",
	} {
		exists, err := upgraded.indexExists(ctx, name)
		if err != nil || !exists {
			t.Fatalf("expected deferred index %s to exist (exists=%v err=%v)", name, exists, err)
		}
	}
}

func TestWithReadSnapshotProvidesRepeatableMVCCReadUnderConcurrentWrite(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "mvcc.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.SetSettings(ctx, map[string]string{"mvcc_key": "v1"}); err != nil {
		t.Fatal(err)
	}

	var firstVal, secondVal string
	err = s.WithReadSnapshot(ctx, func(snapCtx context.Context) error {
		if err := s.db.QueryRowContext(snapCtx, `select value from app_settings where key='mvcc_key'`).Scan(&firstVal); err != nil {
			return err
		}
		// Write concurrently on the writer connection while the read snapshot is active.
		if err := s.SetSettings(ctx, map[string]string{"mvcc_key": "v2"}); err != nil {
			return err
		}
		return s.db.QueryRowContext(snapCtx, `select value from app_settings where key='mvcc_key'`).Scan(&secondVal)
	})
	if err != nil {
		t.Fatal(err)
	}
	if firstVal != "v1" || secondVal != "v1" {
		t.Fatalf("expected repeatable snapshot reads (v1, v1), got (%q, %q)", firstVal, secondVal)
	}
	var currentVal string
	if err := s.db.QueryRowContext(ctx, `select value from app_settings where key='mvcc_key'`).Scan(&currentVal); err != nil {
		t.Fatal(err)
	}
	if currentVal != "v2" {
		t.Fatalf("expected committed value v2 outside snapshot, got %q", currentVal)
	}
}

func TestRuntimeAndAuthorizationConfirmationClearsStaleDeliveryFailed(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "delivery-clear.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	srv := &model.Server{Name: "confirm-node", ListenIP: "0.0.0.0", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}

	nowUTC := time.Now().UTC()
	// Runtime user state: desired -> delivery_failed -> confirmed -> stale row self-heal.
	uEval, err := s.EvaluateRuntimeUsersDesired(ctx, srv.ID, 1, "digest-1", nowUTC)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkRuntimeUsersPending(ctx, srv.ID, "delivery_failed", "rpc closed", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordRuntimeUsersConfirmation(ctx, srv.ID, uEval.State.DesiredRevision, "digest-1", "boot-1"); err != nil {
		t.Fatal(err)
	}
	uState, err := s.RuntimeUserState(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if uState.PendingReason != "" || uState.LastError != "" || !uState.Confirmed() {
		t.Fatalf("expected confirmed runtime user state to clear delivery_failed, got %+v", uState)
	}
	// Simulate stale DB row where confirmed revision >= desired still carries pending_reason='delivery_failed'.
	if _, err := s.db.ExecContext(ctx, `update runtime_user_states set pending_reason='delivery_failed', last_error='old error' where server_id=?`, srv.ID); err != nil {
		t.Fatal(err)
	}
	uEval, err = s.EvaluateRuntimeUsersDesired(ctx, srv.ID, 1, "digest-1", nowUTC)
	if err != nil {
		t.Fatal(err)
	}
	if uEval.State.PendingReason != "" || uEval.State.LastError != "" || !uEval.State.Confirmed() {
		t.Fatalf("expected EvaluateRuntimeUsersDesired to self-heal stale pending_reason, got %+v", uEval.State)
	}

	// Authorization state: desired -> delivery_failed -> confirmed -> stale row self-heal.
	aEval, err := s.EvaluateAuthorizationDesired(ctx, srv.ID, 1, "auth-digest-1", []string{"k1"}, nowUTC)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkAuthorizationPending(ctx, srv.ID, "delivery_failed", "rpc closed", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordAuthorizationConfirmation(ctx, srv.ID, aEval.State.DesiredRevision, 1, "auth-digest-1", "boot-1"); err != nil {
		t.Fatal(err)
	}
	aState, err := s.AuthorizationState(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if aState.PendingReason != "" || aState.LastError != "" || !aState.Confirmed() {
		t.Fatalf("expected confirmed authorization state to clear delivery_failed, got %+v", aState)
	}
	if _, err := s.db.ExecContext(ctx, `update authorization_states set pending_reason='delivery_failed', last_error='old error' where server_id=?`, srv.ID); err != nil {
		t.Fatal(err)
	}
	aEval, err = s.EvaluateAuthorizationDesired(ctx, srv.ID, 1, "auth-digest-1", []string{"k1"}, nowUTC)
	if err != nil {
		t.Fatal(err)
	}
	if aEval.State.PendingReason != "" || aEval.State.LastError != "" || !aEval.State.Confirmed() {
		t.Fatalf("expected EvaluateAuthorizationDesired to self-heal stale pending_reason, got %+v", aEval.State)
	}
}

func TestCommitTrafficLedgerEmptyHeartbeatSkipsWriteTransaction(t *testing.T) {
	s, ctx, user, server := openTrafficLedgerFixture(t)
	defer s.Close()

	stream := model.TrafficStreamObservation{
		Source: "core", StreamID: "hb-stream", CounterEpoch: "epoch-1", PeriodKey: "2026-12", UserID: user.ID,
	}
	// First commit registers the stream via a write transaction.
	first, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: server.ID, AgentInstanceID: "agent-1", Streams: []model.TrafficStreamObservation{stream},
	})
	if err != nil || len(first.StreamCheckpoints) != 1 {
		t.Fatalf("initial stream commit failed: result=%+v err=%v", first, err)
	}

	// Hold the single write connection so any write attempt would block/timeout.
	held, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	timed, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	hb, err := s.CommitTrafficLedger(timed, TrafficLedgerCommit{
		ServerID: server.ID, AgentInstanceID: "agent-1", Streams: []model.TrafficStreamObservation{stream},
	})
	if err != nil {
		t.Fatalf("expected empty heartbeat to skip write tx even when writer is held, got err=%v", err)
	}
	if len(hb.StreamCheckpoints) != 1 || hb.StreamCheckpoints[0].StreamID != "hb-stream" {
		t.Fatalf("unexpected checkpoints=%+v", hb.StreamCheckpoints)
	}
}

func TestListAccessChangesBatchesTargets(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "access-batch.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	srv1 := &model.Server{Name: "batch-s1", ListenIP: "0.0.0.0", Status: model.ServerOnline}
	srv2 := &model.Server{Name: "batch-s2", ListenIP: "0.0.0.0", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv1); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateServer(ctx, srv2); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, err := s.CreateAccessChange(ctx, &model.AccessChange{
			ChangeType: "user_plan",
			Status:     model.AccessChangeFinalized,
			Kind:       "plan_assign",
		}, []int64{srv1.ID, srv2.ID}); err != nil {
			t.Fatal(err)
		}
	}
	items, err := s.ListAccessChanges(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 4 {
		t.Fatalf("expected 4 access changes, got %d", len(items))
	}
	for _, item := range items {
		if len(item.Targets) != 2 {
			t.Fatalf("access change %d expected 2 targets, got %d", item.ID, len(item.Targets))
		}
	}
}

func TestMaintenancePrunesTrafficAndCompactsPayloads(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "maint-perf.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	srv := &model.Server{Name: "maint-node", ListenIP: "0.0.0.0", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "maint-user", PasswordHash: "x", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}

	nowUTC := time.Now().UTC()
	old20d := nowUTC.Add(-20 * 24 * time.Hour).Format(time.RFC3339Nano)
	old60d := nowUTC.Add(-60 * 24 * time.Hour).Format(time.RFC3339Nano)
	old100d := nowUTC.Add(-100 * 24 * time.Hour).Format(time.RFC3339Nano)
	recent1d := nowUTC.Add(-24 * time.Hour).Format(time.RFC3339Nano)

	// Seed traffic_reports (14d retention), traffic_stats (45d), reconciliation (30d), tool_call_audits (90d).
	if _, err := s.db.ExecContext(ctx, `insert into traffic_reports(report_id,server_id,user_id,period_key,upload_bytes,download_bytes,started_at,ended_at,created_at,protocol_version,counter_source,stream_id,counter_epoch,from_upload_bytes,to_upload_bytes,from_download_bytes,to_download_bytes,accept_status) values('old-rep',?,?,'2026-01',1,1,?,?,?,1,'core','s','e',0,1,0,1,'accepted'),('new-rep',?,?,'2026-12',1,1,?,?,?,1,'core','s','e',1,2,1,2,'accepted')`, srv.ID, user.ID, old20d, old20d, old20d, srv.ID, user.ID, recent1d, recent1d, recent1d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,?,1,1,?),(?,?,1,1,?)`, srv.ID, user.ID, old60d, srv.ID, user.ID, recent1d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into traffic_reconciliation_events(server_id,user_id,kind,detail,created_at) values(?,?,'checkpoint_overlap','old',?),(?,?,'checkpoint_overlap','new',?)`, srv.ID, user.ID, old60d, srv.ID, user.ID, recent1d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into tool_call_audits(id,principal_id,client_name,model_provider,capability,scope,data_classification,affected_resources_json,approval_id,request_id,arguments_hash,result,source_ip,created_at) values('old-tca','p','c','','servers.list','read','internal','{}','','r1','h','succeeded','1.2.3.4',?),('new-tca','p','c','','servers.list','read','internal','{}','','r2','h','succeeded','1.2.3.4',?)`, old100d, recent1d); err != nil {
		t.Fatal(err)
	}

	// Seed 2 old apply_deployment tasks: older one should be compacted, newest one preserved!
	bigPayload := `{"config":"` + strings.Repeat("x", 1024) + `"}`
	if _, err := s.db.ExecContext(ctx, `insert into agent_tasks(server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at) values(?,'apply_deployment',?,'succeeded','{}',1,'n1',?,?,?),(?,'apply_deployment',?,'succeeded','{}',2,'n2',?,?,?)`, srv.ID, bigPayload, old20d, old20d, old20d, srv.ID, bigPayload, old20d, old20d, old20d); err != nil {
		t.Fatal(err)
	}

	// Seed 2 terminal access_changes: one 20d old (compacted, kept), one 100d old (deleted).
	bigProj := `{"servers":["` + strings.Repeat("y", 512) + `"]}`
	if _, err := s.db.ExecContext(ctx, `insert into access_changes(change_type,status,payload_json,prepare_projection_json,finalize_projection_json,created_at,updated_at) values('user_plan','finalized','{}',?,?,?,?),('user_plan','finalized','{}',?,?,?,?)`, bigProj, bigProj, old20d, old20d, bigProj, bigProj, old100d, old100d); err != nil {
		t.Fatal(err)
	}

	res, err := s.RunMaintenance(ctx, nowUTC)
	if err != nil {
		t.Fatal(err)
	}
	if res.TrafficReportsDeleted != 1 || res.TrafficStatsDeleted != 1 || res.TrafficReconciliationDeleted != 1 || res.ToolCallAuditsDeleted != 1 {
		t.Fatalf("unexpected retention counts: %+v", res)
	}
	if res.AgentTaskPayloadsCompacted != 1 {
		t.Fatalf("expected 1 old agent task payload compacted while preserving latest, got %d", res.AgentTaskPayloadsCompacted)
	}
	if res.AccessChangePayloadsCompacted != 2 || res.AccessChangesDeleted != 1 {
		t.Fatalf("expected access changes compacted=2 deleted=1, got compacted=%d deleted=%d", res.AccessChangePayloadsCompacted, res.AccessChangesDeleted)
	}

	// Verify newest apply_deployment payload is intact while older one is '{}'.
	var oldPayload, newPayload string
	if err := s.db.QueryRowContext(ctx, `select payload_json from agent_tasks where nonce='n1'`).Scan(&oldPayload); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `select payload_json from agent_tasks where nonce='n2'`).Scan(&newPayload); err != nil {
		t.Fatal(err)
	}
	if oldPayload != "{}" || newPayload != bigPayload {
		t.Fatalf("unexpected task payloads: old=%q newLen=%d", oldPayload, len(newPayload))
	}
}

func TestAttachServerMonitoringDisplaysInvalidatesOnlyUpdatedServer(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "mon-iso.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	s1 := &model.Server{Name: "iso-1", ListenIP: "0.0.0.0", Status: model.ServerOnline, LatencyProbeEnabled: true}
	s2 := &model.Server{Name: "iso-2", ListenIP: "0.0.0.0", Status: model.ServerOnline, LatencyProbeEnabled: true}
	if err := s.CreateServer(ctx, s1); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateServer(ctx, s2); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, srv := range []*model.Server{s1, s2} {
		if err := s.SaveLatencyProbeResults(ctx, srv.ID, model.LatencyProbeResultReport{
			ReportID: fmt.Sprintf("rep-init-%d", srv.ID), ResourceVersion: "v1", CheckedAt: now,
			Items: []model.LatencyProbeResult{{
				ProbeID: "public-cloudflare", Kind: "public", Mode: "tcp", Host: "1.1.1.1", IP: "1.1.1.1", Port: 443,
				Available: true, LatencyMS: 10, SampleCount: 3, SuccessCount: 3, CheckedAt: now,
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	// First call warms both servers.
	if err := s.AttachServerMonitoringDisplays(ctx, []model.Server{*s1, *s2}); err != nil {
		t.Fatal(err)
	}
	// Fully warm call must perform zero history queries (only 1 core task lookup).
	beforeWarm := s.SQLStatementCount()
	if err := s.AttachServerMonitoringDisplays(ctx, []model.Server{*s1, *s2}); err != nil {
		t.Fatal(err)
	}
	if delta := s.SQLStatementCount() - beforeWarm; delta != 1 {
		t.Fatalf("warm AttachServerMonitoringDisplays SQL statements = %d, want 1", delta)
	}
	// Writing a new probe for s1 must keep s2 cached!
	if err := s.SaveLatencyProbeResults(ctx, s1.ID, model.LatencyProbeResultReport{
		ReportID: "rep-next-1", ResourceVersion: "v1", CheckedAt: now.Add(time.Minute),
		Items: []model.LatencyProbeResult{{
			ProbeID: "public-cloudflare", Kind: "public", Mode: "tcp", Host: "1.1.1.1", IP: "1.1.1.1", Port: 443,
			Available: true, LatencyMS: 12, SampleCount: 3, SuccessCount: 3, CheckedAt: now.Add(time.Minute),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	beforeS2 := s.SQLStatementCount()
	if err := s.AttachServerMonitoringDisplays(ctx, []model.Server{*s2}); err != nil {
		t.Fatal(err)
	}
	if delta := s.SQLStatementCount() - beforeS2; delta != 1 {
		t.Fatalf("s2 should remain cached after s1 probe write: SQL statements = %d, want 1", delta)
	}
	items := []model.Server{*s1}
	if err := s.AttachServerMonitoringDisplays(ctx, items); err != nil {
		t.Fatal(err)
	}
	if len(items[0].MonitoringDisplay.Series) != 1 || len(items[0].MonitoringDisplay.Series[0].Samples) != 2 {
		t.Fatalf("s1 should see newly inserted sample: %+v", items[0].MonitoringDisplay)
	}
}

func BenchmarkAttachServerMonitoringDisplays(b *testing.B) {
	s, err := Open(filepath.Join(b.TempDir(), "bench-mon.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	if err := s.MigrateDeferredIndexes(ctx); err != nil {
		b.Fatal(err)
	}
	servers := make([]model.Server, 0, 24)
	nowUTC := time.Now().UTC()
	for i := 0; i < 24; i++ {
		srv := &model.Server{Name: fmt.Sprintf("bench-s%d", i+1), ListenIP: "0.0.0.0", Status: model.ServerOnline, LatencyProbeEnabled: true}
		if err := s.CreateServer(ctx, srv); err != nil {
			b.Fatal(err)
		}
		servers = append(servers, *srv)
		for round := 0; round < 30; round++ {
			at := nowUTC.Add(-time.Duration(round) * time.Minute).Format(time.RFC3339Nano)
			for _, carrier := range []string{"ct", "cu", "cm"} {
				if _, err := s.history.ExecContext(ctx, `insert into server_latency_probe_results(server_id,report_id,resource_version,probe_id,kind,mode,province,carrier,host,ip,port,available,latency_ms,min_latency_ms,p95_latency_ms,jitter_ms,sample_count,success_count,error,checked_at,created_at,task_id,task_name,measurement_revision) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
					srv.ID, fmt.Sprintf("r-%d-%d", i, round), "v1", "p-"+carrier, "regional", "icmp", "shanghai", carrier, "", "1.1.1.1", 0, 1, 25+round%10, 20, 35, 3, 5, 5, "", at, at, 0, "", "rev1"); err != nil {
					b.Fatal(err)
				}
			}
		}
	}

	b.Run("uncached", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			s.invalidateMonitoringDisplay()
			items := append([]model.Server(nil), servers...)
			if err := s.AttachServerMonitoringDisplays(ctx, items); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("cached", func(b *testing.B) {
		items := append([]model.Server(nil), servers...)
		if err := s.AttachServerMonitoringDisplays(ctx, items); err != nil {
			b.Fatal(err)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			items := append([]model.Server(nil), servers...)
			if err := s.AttachServerMonitoringDisplays(ctx, items); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkCommitTrafficLedgerEmptyHeartbeat(b *testing.B) {
	s, err := Open(filepath.Join(b.TempDir(), "bench-hb.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	srv := &model.Server{Name: "hb-srv", ListenIP: "0.0.0.0", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		b.Fatal(err)
	}
	user := &model.User{Username: "hb-user", PasswordHash: "x", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		b.Fatal(err)
	}
	streams := make([]model.TrafficStreamObservation, 0, 20)
	for i := 0; i < 20; i++ {
		streams = append(streams, model.TrafficStreamObservation{
			Source: "core", StreamID: fmt.Sprintf("s-%d", i), CounterEpoch: "ep-1", PeriodKey: "2026-12", UserID: user.ID,
		})
	}
	commit := TrafficLedgerCommit{ServerID: srv.ID, AgentInstanceID: "inst-1", Streams: streams}
	if _, err := s.CommitTrafficLedger(ctx, commit); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.CommitTrafficLedger(ctx, commit); err != nil {
			b.Fatal(err)
		}
	}
}
