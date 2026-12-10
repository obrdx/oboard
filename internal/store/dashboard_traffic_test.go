package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func assertTrafficHourlyMatchesRaw(t *testing.T, s *Store, ctx context.Context, since time.Time, label string) []TrafficHourBucket {
	t.Helper()
	var got, want []TrafficHourBucket
	err := s.WithReadSnapshot(ctx, func(snapCtx context.Context) error {
		var err error
		got, err = s.TrafficHourly(snapCtx, since)
		if err != nil {
			return err
		}
		want, err = s.trafficHourlyRaw(snapCtx, since)
		return err
	})
	if err != nil {
		t.Fatalf("%s: compare traffic hourly: %v", label, err)
	}
	if len(got) != len(want) {
		t.Fatalf("%s: bucket count = %d, raw = %d\ngot:  %+v\nwant: %+v", label, len(got), len(want), got, want)
	}
	for i := range want {
		if !got[i].HourStart.Equal(want[i].HourStart) || got[i].Upload != want[i].Upload || got[i].Download != want[i].Download {
			t.Fatalf("%s: hour[%d] = %+v, raw = %+v", label, i, got[i], want[i])
		}
	}
	return got
}

func TestDashboardTrafficQueries(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	ts := "2026-11-20T00:00:00Z"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	server := &model.Server{Name: "n1", ListenIP: "0.0.0.0"}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	for id, name := range map[int64]string{1: "alice", 2: "bob", 3: "idle"} {
		exec(`insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(?,?,'x','user','active',?,'p',?,?)`, id, name, name, ts, ts)
	}
	exec(`insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,updated_at) values(1,'old','2026-10-01T00:00:00Z','2026-11-01T00:00:00Z',900,900,?)`, ts)
	exec(`insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,updated_at) values(1,'cur','2026-11-01T00:00:00Z','2026-12-01T00:00:00Z',10,90,?)`, ts)
	exec(`insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,updated_at) values(2,'cur','2026-11-01T00:00:00Z','2026-12-01T00:00:00Z',20,180,?)`, ts)
	exec(`insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,updated_at) values(3,'cur','2026-11-01T00:00:00Z','2026-12-01T00:00:00Z',0,0,?)`, ts)
	count, err := s.CountActiveUserPeriodTraffic(ctx)
	if err != nil {
		t.Fatal(err)
	}
	users, err := s.ListTopUserPeriodTraffic(ctx, 8)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || len(users) != 2 || users[0].Username != "bob" || users[1].Username != "alice" || users[1].Download != 90 {
		t.Fatalf("ranking = %+v count=%d", users, count)
	}

	exec(`insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,1,1,2,'2026-11-19T08:10:00.5Z')`, server.ID)
	exec(`insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,2,3,4,'2026-11-19T08:59:59Z')`, server.ID)
	exec(`insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,2,5,6,'2026-11-19T09:00:00Z')`, server.ID)
	exec(`insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,2,7,8,'2026-10-01T00:00:00Z')`, server.ID)
	hourly := assertTrafficHourlyMatchesRaw(t, s, ctx, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), "fresh-rollup")
	if len(hourly) != 2 || !hourly[0].HourStart.Equal(time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)) || hourly[0].Upload != 4 || hourly[0].Download != 6 || hourly[1].Upload != 5 {
		t.Fatalf("hourly = %+v", hourly)
	}
	// Sub-second and non-hour-aligned `since` must match raw semantics exactly.
	assertTrafficHourlyMatchesRaw(t, s, ctx, time.Date(2026, 11, 19, 8, 10, 0, 500_000_000, time.UTC), "partial-subsecond-exact")
	assertTrafficHourlyMatchesRaw(t, s, ctx, time.Date(2026, 11, 19, 8, 10, 0, 600_000_000, time.UTC), "partial-subsecond-after")
	assertTrafficHourlyMatchesRaw(t, s, ctx, time.Date(2026, 11, 19, 8, 59, 59, 0, time.UTC), "partial-second-boundary")
	assertTrafficHourlyMatchesRaw(t, s, ctx, time.Date(2026, 11, 19, 9, 0, 0, 0, time.UTC), "exact-hour-boundary")
}

func TestTrafficHourlyUpgradeBackfillAndFallbackFromPreviousState(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "oboard.sqlite")
	seed, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	srv1 := &model.Server{Name: "srv-1", ListenIP: "0.0.0.0"}
	srv2 := &model.Server{Name: "srv-2", ListenIP: "0.0.0.0"}
	for _, srv := range []*model.Server{srv1, srv2} {
		if err := seed.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
	}
	inb := &model.Inbound{ServerID: srv1.ID, Name: "inb-1", Protocol: "shadowsocks", ListenIP: "0.0.0.0", Port: 10080, Enabled: true}
	if err := seed.CreateInbound(ctx, inb); err != nil {
		t.Fatal(err)
	}
	ts := "2026-11-20T00:00:00Z"
	for id, name := range map[int64]string{1: "u1", 2: "u2", 3: "u3"} {
		if _, err := seed.db.ExecContext(ctx, `insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(?,?,'x','user','active',?,'p',?,?)`, id, name, name, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate the real preceding schema before traffic_hourly existed (and without idx_traffic_stats_created).
	for _, stmt := range []string{
		`drop trigger if exists traffic_hourly_on_stats_insert`,
		`drop trigger if exists traffic_hourly_on_stats_delete`,
		`drop table if exists traffic_hourly`,
		`drop table if exists traffic_hourly_state`,
		`drop index if exists idx_traffic_stats_created`,
	} {
		if _, err := seed.db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}

	// Seed historical traffic_stats across multiple weeks, including an empty multi-day gap and sub-second boundaries.
	type seedRow struct {
		serverID  int64
		userID    int64
		inboundID *int64
		up, down  int64
		at        string
	}
	rows := []seedRow{
		{srv1.ID, 1, &inb.ID, 11, 21, "2026-10-15T03:00:00Z"},
		{srv2.ID, 2, nil, 12, 22, "2026-10-15T03:00:00.000000001Z"},
		// 20-day gap to test gap skipping.
		{srv1.ID, 1, &inb.ID, 30, 40, "2026-11-05T10:15:00.5Z"},
		{srv1.ID, 2, nil, 50, 60, "2026-11-05T10:59:59.999999999Z"},
		{srv2.ID, 3, nil, 70, 80, "2026-11-05T11:00:00Z"},
		{srv1.ID, 1, &inb.ID, 100, 200, "2026-11-18T22:10:00Z"},
		{srv2.ID, 2, nil, 150, 250, "2026-11-18T23:00:00.123Z"},
		{srv1.ID, 3, nil, 200, 300, "2026-11-19T08:00:00Z"},
		{srv2.ID, 1, nil, 250, 350, "2026-11-19T08:00:00.000000001Z"},
		{srv1.ID, 2, &inb.ID, 300, 400, "2026-11-19T09:59:59.9Z"},
	}
	for _, r := range rows {
		if _, err := seed.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,inbound_id,upload_bytes,download_bytes,created_at) values(?,?,?,?,?,?)`, r.serverID, r.userID, r.inboundID, r.up, r.down, r.at); err != nil {
			t.Fatal(err)
		}
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen with the new schema: migration must stay O(1) without pre-populating traffic_hourly.
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open on previous schema: %v", err)
	}
	defer s.Close()

	state, err := s.TrafficHourlyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantInitialCovered := time.Date(2026, 11, 19, 10, 0, 0, 0, time.UTC)
	if state.BackfillComplete || !state.CoveredFrom.Equal(wantInitialCovered) {
		t.Fatalf("initial state = %+v, want complete=false covered_from=%s", state, wantInitialCovered)
	}
	var rollupRows int
	if err := s.db.QueryRowContext(ctx, `select count(*) from traffic_hourly`).Scan(&rollupRows); err != nil {
		t.Fatal(err)
	}
	if rollupRows != 0 {
		t.Fatalf("traffic_hourly should be empty before backfill, got %d rows", rollupRows)
	}

	sinceFull := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	sinceRecent := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	sincePartial := time.Date(2026, 11, 19, 8, 0, 0, 1, time.UTC)

	// Pure fallback before any backfill.
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "pre-backfill-full")
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceRecent, "pre-backfill-recent")
	assertTrafficHourlyMatchesRaw(t, s, ctx, sincePartial, "pre-backfill-partial")

	// Live write in covered hour (>= 10:00) AND late write in uncovered hour (< 10:00).
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,1,400,500,'2026-11-19T10:15:00Z')`, srv1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,2,60,70,'2026-11-19T08:30:00Z')`, srv2.ID); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "live-and-uncovered-before-backfill")

	// Batch 1 (2 hours): covers 2026-11-19 08:00..10:00.
	batch1, err := s.BackfillTrafficHourlyBatch(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if batch1.Complete || !batch1.CoveredFrom.Equal(time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("batch1 = %+v", batch1)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "after-batch1-full")
	assertTrafficHourlyMatchesRaw(t, s, ctx, sincePartial, "after-batch1-partial")

	// Mid-backfill late report into already-covered hour (08:45) and uncovered hour (Nov 18 22:30).
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,3,15,25,'2026-11-19T08:45:00Z')`, srv1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,1,19,29,'2026-11-18T22:30:00Z')`, srv1.ID); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "mid-backfill-late-writes")

	// Deleting an inbound sets inbound_id=null on traffic_stats; totals must not change.
	if err := s.Delete(ctx, "inbounds", inb.ID); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "mid-backfill-inbound-delete")

	// Deleting user 1 mid-backfill affects BOTH covered (Nov 19 08/10) and uncovered (Oct 15, Nov 5, Nov 18) hours.
	if err := s.Delete(ctx, "users", 1); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "mid-backfill-user-delete")

	// Batch 2 (2 hours): jumps to Nov 18 22:00..24:00.
	batch2, err := s.BackfillTrafficHourlyBatch(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if batch2.Complete {
		t.Fatalf("batch2 should not finish yet: %+v", batch2)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "after-batch2")

	// Deleting server 2 mid-backfill affects BOTH covered (Nov 18 23, Nov 19 08) and uncovered (Oct 15, Nov 5) hours.
	if err := s.DeleteServer(ctx, srv2.ID); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, "mid-backfill-server-delete")

	// Build deferred index mid-backfill and finish remaining batches with idx_traffic_stats_created present.
	if err := s.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		res, err := s.BackfillTrafficHourlyBatch(ctx, 2)
		if err != nil {
			t.Fatal(err)
		}
		assertTrafficHourlyMatchesRaw(t, s, ctx, sinceFull, fmt.Sprintf("backfill-step-%d", i))
		if res.Complete {
			break
		}
	}
	finalState, err := s.TrafficHourlyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !finalState.BackfillComplete {
		t.Fatalf("expected backfill complete, got %+v", finalState)
	}

	// Verify steady-state read does not touch traffic_stats when `since` is hour-aligned.
	var planDetails []string
	planRows, err := s.db.QueryContext(ctx, `explain query plan select utc_hour, upload_bytes, download_bytes from traffic_hourly where utc_hour >= ? and (upload_bytes <> 0 or download_bytes <> 0) order by utc_hour`, formatTrafficHourKey(sinceRecent))
	if err != nil {
		t.Fatal(err)
	}
	for planRows.Next() {
		var id, parent, notused int
		var detail string
		if err := planRows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		planDetails = append(planDetails, detail)
	}
	_ = planRows.Close()
	joinedPlan := strings.Join(planDetails, " | ")
	if !strings.Contains(strings.ToUpper(joinedPlan), "TRAFFIC_HOURLY") || strings.Contains(strings.ToUpper(joinedPlan), "TRAFFIC_STATS") {
		t.Fatalf("unexpected rollup query plan: %s", joinedPlan)
	}

	// Reopening after completion must stay idempotent and keep exact parity.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dbPath)
	if err != nil {
		t.Fatalf("reopen after backfill: %v", err)
	}
	defer reopened.Close()
	reopenedState, err := reopened.TrafficHourlyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reopenedState.BackfillComplete {
		t.Fatalf("reopen reset backfill_complete: %+v", reopenedState)
	}
	assertTrafficHourlyMatchesRaw(t, reopened, ctx, sinceFull, "post-reopen-full")
	assertTrafficHourlyMatchesRaw(t, reopened, ctx, sinceRecent, "post-reopen-recent")
	assertTrafficHourlyMatchesRaw(t, reopened, ctx, sincePartial, "post-reopen-partial")
}

func TestTrafficHourlyLedgerDuplicatesLateReportsDeletesAndRetention(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	if err := s.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	srv1 := &model.Server{Name: "edge-1", ListenIP: "0.0.0.0"}
	srv2 := &model.Server{Name: "edge-2", ListenIP: "0.0.0.0"}
	for _, srv := range []*model.Server{srv1, srv2} {
		if err := s.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
	}
	inb := &model.Inbound{ServerID: srv1.ID, Name: "edge-inb", Protocol: "shadowsocks", ListenIP: "0.0.0.0", Port: 10443, Enabled: true}
	if err := s.CreateInbound(ctx, inb); err != nil {
		t.Fatal(err)
	}
	nowUTC := time.Now().UTC()
	ts := nowUTC.Format(time.RFC3339Nano)
	for id, name := range map[int64]string{1: "alice", 2: "bob"} {
		if _, err := s.db.ExecContext(ctx, `insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(?,?,'x','user','active',?,'p',?,?)`, id, name, name, ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	since := nowUTC.Truncate(time.Hour).Add(-60 * 24 * time.Hour)
	periodStart := nowUTC.Truncate(24 * time.Hour)
	periodEnd := periodStart.Add(30 * 24 * time.Hour)
	p1 := model.TrafficPeriod{UserID: 1, PeriodKey: "2026-12", StartedAt: periodStart, EndsAt: periodEnd}
	p2 := model.TrafficPeriod{UserID: 2, PeriodKey: "2026-12", StartedAt: periodStart, EndsAt: periodEnd}

	// 1. Accepted ledger reports across two servers & two users, including delayed/buffered window (StartedAt 3h ago).
	r1 := model.TrafficReport{
		ReportID: "rep-1", ServerID: srv1.ID, UserID: 1, InboundID: &inb.ID, PeriodKey: "2026-12",
		CounterSource: "core", StreamID: "s1", CounterEpoch: "e1",
		FromUploadBytes: 0, ToUploadBytes: 1000, FromDownloadBytes: 0, ToDownloadBytes: 2000,
		StartedAt: nowUTC.Add(-3 * time.Hour), EndedAt: nowUTC.Add(-2 * time.Hour),
	}
	r2 := model.TrafficReport{
		ReportID: "rep-2", ServerID: srv2.ID, UserID: 2, PeriodKey: "2026-12",
		CounterSource: "core", StreamID: "s2", CounterEpoch: "e1",
		FromUploadBytes: 0, ToUploadBytes: 300, FromDownloadBytes: 0, ToDownloadBytes: 700,
		StartedAt: nowUTC.Add(-time.Minute), EndedAt: nowUTC,
	}
	if _, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: srv1.ID, Periods: TrafficPeriods(p1), Reports: []model.TrafficReport{r1},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: srv2.ID, Periods: TrafficPeriods(p2), Reports: []model.TrafficReport{r2},
	}); err != nil {
		t.Fatal(err)
	}
	got := assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-initial-commits")
	if len(got) != 1 || got[0].Upload != 1300 || got[0].Download != 2700 {
		t.Fatalf("unexpected totals after initial commits: %+v", got)
	}

	// 2. Duplicate report_id, covered range, and checkpoint gap must NOT double count.
	r1Dup := r1
	r1Covered := r1
	r1Covered.ReportID = "rep-1-covered"
	r1Gap := r1
	r1Gap.ReportID = "rep-1-gap"
	r1Gap.FromUploadBytes, r1Gap.ToUploadBytes = 5000, 6000
	r1Gap.FromDownloadBytes, r1Gap.ToDownloadBytes = 5000, 6000
	dupRes, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: srv1.ID, Periods: TrafficPeriods(p1), Reports: []model.TrafficReport{r1Dup, r1Covered, r1Gap},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dupRes.AcceptedReports) != 3 || dupRes.AcceptedReports[0].Status != trafficAcceptDuplicate || dupRes.AcceptedReports[1].Status != trafficAcceptCovered || dupRes.AcceptedReports[2].Status != trafficAcceptGap {
		t.Fatalf("unexpected duplicate/covered/gap statuses: %+v", dupRes.AcceptedReports)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-duplicate-covered-gap")

	// 3. Legacy AddTrafficReports + duplicate retry must count once.
	legacyReport := model.TrafficReport{
		ReportID: "legacy-1", ServerID: srv1.ID, UserID: 1, PeriodKey: "2026-12",
		Upload: 111, Download: 222, StartedAt: nowUTC.Add(-time.Minute), EndedAt: nowUTC,
	}
	if _, err := s.AddTrafficReports(ctx, []model.TrafficReport{legacyReport}, p1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddTrafficReports(ctx, []model.TrafficReport{legacyReport}, p1); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-legacy-and-duplicate")

	// 4. Rolled-back ledger batch must not mutate traffic_hourly.
	if _, err := s.db.ExecContext(ctx, `create trigger fail_hourly_rollback before insert on traffic_reports when new.report_id='rep-rollback-2' begin select raise(abort,'injected rollback'); end`); err != nil {
		t.Fatal(err)
	}
	rRoll1 := model.TrafficReport{
		ReportID: "rep-rollback-1", ServerID: srv1.ID, UserID: 1, PeriodKey: "2026-12",
		CounterSource: "core", StreamID: "s1", CounterEpoch: "e1",
		FromUploadBytes: 1000, ToUploadBytes: 1500, FromDownloadBytes: 2000, ToDownloadBytes: 2500,
		StartedAt: nowUTC, EndedAt: nowUTC,
	}
	rRoll2 := rRoll1
	rRoll2.ReportID = "rep-rollback-2"
	rRoll2.FromUploadBytes, rRoll2.ToUploadBytes = 1500, 1600
	rRoll2.FromDownloadBytes, rRoll2.ToDownloadBytes = 2500, 2600
	if _, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
		ServerID: srv1.ID, Periods: TrafficPeriods(p1), Reports: []model.TrafficReport{rRoll1, rRoll2},
	}); err == nil {
		t.Fatal("expected injected rollback error")
	}
	if _, err := s.db.ExecContext(ctx, `drop trigger fail_hourly_rollback`); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-rolled-back-ledger")

	// 5. Retention pruning of >45d traffic_stats rows keeps traffic_hourly exact and removes zeroed hours.
	oldAt := nowUTC.Add(-50 * 24 * time.Hour).UTC().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,1,999,888,?)`, srv1.ID, oldAt); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "before-retention")
	if _, err := s.RunMaintenance(ctx, nowUTC); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-retention")
	var zeroRows int
	if err := s.db.QueryRowContext(ctx, `select count(*) from traffic_hourly where upload_bytes = 0 and download_bytes = 0`).Scan(&zeroRows); err != nil {
		t.Fatal(err)
	}
	if zeroRows != 0 {
		t.Fatalf("expected maintenance to prune zero traffic_hourly rows, found %d", zeroRows)
	}

	// 6. Failed DeleteServer rollback preserves traffic_hourly; real DeleteServer removes srv2 cleanly; server ID reuse works.
	if _, err := s.db.ExecContext(ctx, `create trigger fail_srv2_delete after delete on servers when old.id=`+fmt.Sprintf("%d", srv2.ID)+` begin select raise(abort,'abort srv2 delete'); end`); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServer(ctx, srv2.ID); err == nil {
		t.Fatal("expected DeleteServer rollback")
	}
	if _, err := s.db.ExecContext(ctx, `drop trigger fail_srv2_delete`); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-failed-server-delete")

	if err := s.DeleteServer(ctx, srv2.ID); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-server-delete")

	// Reuse deleted server ID and add new traffic.
	srvReused := &model.Server{Name: "edge-reused", ListenIP: "0.0.0.0"}
	if err := s.CreateServer(ctx, srvReused); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,2,42,84,?)`, srvReused.ID, nowUTC.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-server-id-reuse")

	// 7. Delete user 1 -> removes user 1's traffic while keeping user 2's; delete user 2 -> empties hour cleanly.
	if err := s.Delete(ctx, "users", 1); err != nil {
		t.Fatal(err)
	}
	got = assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-user1-delete")
	if len(got) != 1 || got[0].Upload != 42 || got[0].Download != 84 {
		t.Fatalf("expected only user 2 traffic remaining, got %+v", got)
	}
	if err := s.Delete(ctx, "users", 2); err != nil {
		t.Fatal(err)
	}
	got = assertTrafficHourlyMatchesRaw(t, s, ctx, since, "after-user2-delete")
	if len(got) != 0 {
		t.Fatalf("expected empty hourly traffic after all users deleted, got %+v", got)
	}
}

func TestTrafficHourlyConcurrentWritesBackfillAndReads(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "oboard.sqlite")
	seed, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := &model.Server{Name: "conc-1", ListenIP: "0.0.0.0"}
	if err := seed.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Hour)
	ts := base.Format(time.RFC3339Nano)
	if _, err := seed.db.ExecContext(ctx, `insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(1,'u1','x','user','active','u1','p',?,?)`, ts, ts); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`drop trigger if exists traffic_hourly_on_stats_insert`,
		`drop trigger if exists traffic_hourly_on_stats_delete`,
		`drop table if exists traffic_hourly`,
		`drop table if exists traffic_hourly_state`,
	} {
		if _, err := seed.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	for h := 1; h <= 48; h++ {
		at := base.Add(-time.Duration(h) * time.Hour).Add(15 * time.Minute).Format(time.RFC3339Nano)
		if _, err := seed.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,1,?,?,?)`, srv.ID, h*10, h*20, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}

	since := base.Add(-72 * time.Hour)
	period := model.TrafficPeriod{UserID: 1, PeriodKey: "2026-12", StartedAt: base.Add(-24 * time.Hour), EndsAt: base.Add(29 * 24 * time.Hour)}
	var wg sync.WaitGroup
	errCh := make(chan error, 8)

	// Writer goroutine committing ledger reports.
	wg.Add(1)
	go func() {
		defer wg.Done()
		var up, down int64
		for i := 0; i < 20; i++ {
			nextUp, nextDown := up+100, down+250
			_, err := s.CommitTrafficLedger(ctx, TrafficLedgerCommit{
				ServerID: srv.ID,
				Periods:  TrafficPeriods(period),
				Reports: []model.TrafficReport{{
					ReportID: fmt.Sprintf("conc-%d", i), ServerID: srv.ID, UserID: 1, PeriodKey: "2026-12",
					CounterSource: "core", StreamID: "conc-s", CounterEpoch: "e1",
					FromUploadBytes: up, ToUploadBytes: nextUp, FromDownloadBytes: down, ToDownloadBytes: nextDown,
					StartedAt: base, EndedAt: base,
				}},
			})
			if err != nil {
				errCh <- fmt.Errorf("commit %d: %w", i, err)
				return
			}
			up, down = nextUp, nextDown
		}
	}()

	// Backfill goroutine advancing in small batches.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			res, err := s.BackfillTrafficHourlyBatch(ctx, 2)
			if err != nil {
				errCh <- fmt.Errorf("backfill %d: %w", i, err)
				return
			}
			if res.Complete {
				return
			}
		}
		errCh <- fmt.Errorf("backfill did not complete within 64 batches")
	}()

	// Reader goroutine asserting snapshot parity throughout concurrent writes + backfill.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 25; i++ {
			var got, want []TrafficHourBucket
			err := s.WithReadSnapshot(ctx, func(snapCtx context.Context) error {
				var err error
				got, err = s.TrafficHourly(snapCtx, since)
				if err != nil {
					return err
				}
				want, err = s.trafficHourlyRaw(snapCtx, since)
				return err
			})
			if err != nil {
				errCh <- fmt.Errorf("read %d: %w", i, err)
				return
			}
			if len(got) != len(want) {
				errCh <- fmt.Errorf("read %d count mismatch: got=%d want=%d", i, len(got), len(want))
				return
			}
			for j := range want {
				if !got[j].HourStart.Equal(want[j].HourStart) || got[j].Upload != want[j].Upload || got[j].Download != want[j].Download {
					errCh <- fmt.Errorf("read %d bucket %d mismatch: got=%+v want=%+v", i, j, got[j], want[j])
					return
				}
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "concurrent-final")
}
