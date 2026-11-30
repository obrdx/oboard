package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestConnectionAuditHourlyMatchesRawRobustZ(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	enableHistoricalAuditDetails(t, s)
	user := &model.User{Username: "hourly-user", PasswordHash: "h", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "hourly-node", PublicIPv4: "203.0.113.50", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	reports := []model.ConnectionAuditReport{}
	for week := 0; week < 4; week++ {
		started := base.Add(-time.Duration(week*7*24) * time.Hour)
		reports = append(reports, model.ConnectionAuditReport{
			ReportID: "r-" + started.Format("2006010215"), ServerID: server.ID, UserID: user.ID,
			SourceIP: "203.0.113.10", Network: "tcp", ConnectionCount: int64(10 + week),
			BucketCapacity: 1, CollectionStartedAt: started, CollectionEndedAt: started.Add(time.Minute),
			StartedAt: started, EndedAt: started.Add(time.Minute), CreatedAt: started,
		})
	}
	if _, err := s.AddConnectionAuditReportsResult(ctx, reports); err != nil {
		t.Fatal(err)
	}
	dirty, err := s.ListConnectionAuditHourlyDirty(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirty) == 0 {
		t.Fatal("expected dirty hours after insert")
	}
	for _, item := range dirty {
		if err := s.RecomputeConnectionAuditHour(ctx, item.UserID, item.UTCHour, item.DirtyAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetAuditRollupState(ctx, AuditRollupState{BackfillComplete: true, ReadPath: "hourly", AlgorithmVersion: connectionAuditHourlyAlgorithm}); err != nil {
		t.Fatal(err)
	}
	raw, err := s.batchConnectionAuditRobustZBucketsRaw(ctx, []int64{user.ID}, base)
	if err != nil {
		t.Fatal(err)
	}
	hourly, err := s.batchConnectionAuditRobustZBuckets(ctx, []int64{user.ID}, base)
	if err != nil {
		t.Fatal(err)
	}
	want := computeConnectionAuditRobustZ(raw[user.ID], base)
	got := computeConnectionAuditRobustZ(hourly[user.ID], base)
	if got != want {
		t.Fatalf("robustZ hourly=%v raw=%v", got, want)
	}
}

func TestConnectionAuditHourlyDirtySurvivesConcurrentRefresh(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly-dirty.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	enableHistoricalAuditDetails(t, s)
	user := &model.User{Username: "dirty-user", PasswordHash: "h", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "dirty-node", PublicIPv4: "203.0.113.51", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	report := model.ConnectionAuditReport{
		ReportID: "dirty-1", ServerID: server.ID, UserID: user.ID, SourceIP: "203.0.113.11", Network: "tcp",
		ConnectionCount: 5, BucketCapacity: 1, CollectionStartedAt: started, CollectionEndedAt: started.Add(time.Minute),
		StartedAt: started, EndedAt: started.Add(time.Minute), CreatedAt: started,
	}
	if _, err := s.AddConnectionAuditReportsResult(ctx, []model.ConnectionAuditReport{report}); err != nil {
		t.Fatal(err)
	}
	items, err := s.ListConnectionAuditHourlyDirty(ctx, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("dirty=%v err=%v", items, err)
	}
	oldDirty := items[0]
	time.Sleep(2 * time.Millisecond)
	if err := s.MarkConnectionAuditHoursDirty(ctx, map[int64][]time.Time{user.ID: {started}}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecomputeConnectionAuditHour(ctx, oldDirty.UserID, oldDirty.UTCHour, oldDirty.DirtyAt); err != nil {
		t.Fatal(err)
	}
	remaining, err := s.ListConnectionAuditHourlyDirty(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 {
		t.Fatalf("newer dirty mark was cleared: %#v", remaining)
	}
}

func TestConnectionAuditHourlyBackfillPages(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly-backfill.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	user := &model.User{Username: "backfill-user", PasswordHash: "h", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "backfill-node", PublicIPv4: "203.0.113.52", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Hour).Add(-2 * time.Hour)
	for i := 0; i < 5; i++ {
		started := base.Add(time.Duration(i) * time.Hour)
		_, err := s.AddConnectionAuditReportsResult(ctx, []model.ConnectionAuditReport{{
			ReportID: "bf-" + started.Format("2006010215"), ServerID: server.ID, UserID: user.ID,
			SourceIP: "203.0.113.12", Network: "tcp", ConnectionCount: 3, BucketCapacity: 1,
			CollectionStartedAt: started, CollectionEndedAt: started.Add(time.Minute),
			StartedAt: started, EndedAt: started.Add(time.Minute), CreatedAt: started,
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	for {
		n, done, err := s.BackfillConnectionAuditHourlyPages(ctx, 2)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
		if n == 0 {
			t.Fatal("backfill stalled")
		}
	}
	state, err := s.GetAuditRollupState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !state.BackfillComplete || state.ReadPath != "hourly" {
		t.Fatalf("state=%+v", state)
	}
}

// The hourly bucket is keyed by started_at, but only ended_at is indexed. The
// recompute narrows the scan with ended_at >= hour start, which is sound only
// because a report always satisfies started_at <= ended_at. A connection that
// starts inside the hour and ends well after it is the case that predicate must
// not drop, and the case a naive ended_at window would have lost.
func TestHourlyRecomputeKeepsAConnectionThatOutlivesItsHour(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	enableHistoricalAuditDetails(t, s)
	user := &model.User{Username: "long-connection", PasswordHash: "h", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "hourly-node", PublicIPv4: "203.0.113.50", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	hour := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	report := func(id string, started, ended time.Time, count int64) model.ConnectionAuditReport {
		return model.ConnectionAuditReport{
			ReportID: id, ServerID: server.ID, UserID: user.ID, SourceIP: "203.0.113.10", Network: "tcp",
			ConnectionCount: count, BucketCapacity: 1,
			CollectionStartedAt: started, CollectionEndedAt: ended,
			StartedAt: started, EndedAt: ended, CreatedAt: started,
		}
	}
	if _, err := s.AddConnectionAuditReportsResult(ctx, []model.ConnectionAuditReport{
		// Starts in the hour, still running six hours later.
		report("long", hour.Add(10*time.Minute), hour.Add(6*time.Hour), 7),
		// Starts and ends inside the hour.
		report("short", hour.Add(20*time.Minute), hour.Add(21*time.Minute), 3),
		// Started in the previous hour and ended in this one: not this bucket's.
		report("earlier", hour.Add(-30*time.Minute), hour.Add(5*time.Minute), 100),
	}); err != nil {
		t.Fatal(err)
	}
	key := ConnectionAuditHourKey(hour)
	if err := s.RecomputeConnectionAuditHour(ctx, user.ID, key, time.Time{}); err != nil {
		t.Fatal(err)
	}
	var total int64
	if err := s.db.QueryRowContext(ctx, `select connection_count from connection_audit_hourly where user_id=? and utc_hour=?`, user.ID, key).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 10 {
		t.Fatalf("hourly total = %d, want 10 (the long and the short connection, not the earlier one)", total)
	}
}

// Without a time bound the plan was SEARCH (user_id=?) over every report the
// user ever filed: 14.7s per bucket on a production Controller where one user
// held 937k of 1.06M rows.
func TestHourlyRecomputeScanIsBoundedByTime(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	rows, err := s.db.QueryContext(ctx, `explain query plan select coalesce(sum(connection_count),0)
		from connection_audit_reports
		where user_id=? and ended_at>=? and started_at>=? and started_at<? and internal_probe=0
			and probe_state not in ('confirmed','candidate') and dropped_bucket_count=0`,
		int64(1), "2026-09-08T12:00:00Z", "2026-09-08T12:00:00Z", "2026-09-08T13:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	plan := ""
	for rows.Next() {
		var id, parent, notUsed int64
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatal(err)
		}
		plan += detail + "\n"
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan, "ended_at>") {
		t.Fatalf("hourly recompute scans without a time bound:\n%s", plan)
	}
}

// An active user always has a dirty current hour. Falling back to raw for the
// whole 28-day window whenever any hour was dirty meant the rollup was never
// used for them: on a production Controller that re-aggregated 937k rows every
// 15 seconds. The repaired path must reach the same buckets as the raw one.
func TestDirtyHourIsRepairedWithoutRereadingTheWindow(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	enableHistoricalAuditDetails(t, s)
	user := &model.User{Username: "active-user", PasswordHash: "h", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "hourly-node", PublicIPv4: "203.0.113.50", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Hour).Add(30 * time.Minute)
	reports := []model.ConnectionAuditReport{}
	for hoursAgo := 0; hoursAgo < 12; hoursAgo++ {
		started := at.Add(-time.Duration(hoursAgo) * time.Hour)
		reports = append(reports, model.ConnectionAuditReport{
			ReportID: "r-" + started.Format("20060102150405"), ServerID: server.ID, UserID: user.ID,
			SourceIP: "203.0.113.10", Network: "tcp", ConnectionCount: int64(5 + hoursAgo), BucketCapacity: 1,
			CollectionStartedAt: started, CollectionEndedAt: started.Add(time.Minute),
			StartedAt: started, EndedAt: started.Add(time.Minute), CreatedAt: started,
		})
	}
	if _, err := s.AddConnectionAuditReportsResult(ctx, reports); err != nil {
		t.Fatal(err)
	}
	// Roll every hour up, then make the current one dirty again with a report
	// the rollup has not seen - exactly the steady state of an active user.
	dirty, err := s.ListConnectionAuditHourlyDirty(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range dirty {
		if err := s.RecomputeConnectionAuditHour(ctx, item.UserID, item.UTCHour, item.DirtyAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetAuditRollupState(ctx, AuditRollupState{BackfillComplete: true, ReadPath: "hourly", AlgorithmVersion: connectionAuditHourlyAlgorithm}); err != nil {
		t.Fatal(err)
	}
	late := at.Add(15 * time.Minute)
	if _, err := s.AddConnectionAuditReportsResult(ctx, []model.ConnectionAuditReport{{
		ReportID: "r-late", ServerID: server.ID, UserID: user.ID, SourceIP: "203.0.113.11", Network: "tcp",
		ConnectionCount: 41, BucketCapacity: 1,
		CollectionStartedAt: late, CollectionEndedAt: late.Add(time.Minute),
		StartedAt: late, EndedAt: late.Add(time.Minute), CreatedAt: late,
	}}); err != nil {
		t.Fatal(err)
	}
	pending, err := s.connectionAuditHourlyDirtyHours(ctx, []int64{user.ID}, at.Add(-28*24*time.Hour), at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(pending[user.ID]) != 1 {
		t.Fatalf("dirty hours = %v, want only the current one", pending[user.ID])
	}

	raw, err := s.batchConnectionAuditRobustZBucketsRaw(ctx, []int64{user.ID}, at)
	if err != nil {
		t.Fatal(err)
	}
	repaired, err := s.batchConnectionAuditRobustZBuckets(ctx, []int64{user.ID}, at)
	if err != nil {
		t.Fatal(err)
	}
	want := computeConnectionAuditRobustZ(raw[user.ID], at)
	got := computeConnectionAuditRobustZ(repaired[user.ID], at)
	if got != want {
		t.Fatalf("robustZ repaired=%v raw=%v", got, want)
	}
	if len(repaired[user.ID]) != len(raw[user.ID]) {
		t.Fatalf("bucket count repaired=%d raw=%d", len(repaired[user.ID]), len(raw[user.ID]))
	}
	// The late report must be reflected, not the stale rollup value.
	currentKey := ConnectionAuditHourKey(at)
	for _, bucket := range repaired[user.ID] {
		if ConnectionAuditHourKey(bucket.at) != currentKey {
			continue
		}
		if bucket.value != 46 {
			t.Fatalf("current hour = %v, want 46 (5 plus the late 41)", bucket.value)
		}
	}
}

func TestPurgeConnectionAuditHourlyPrunesDimensions(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "hourly-purge.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	enableHistoricalAuditDetails(t, s)
	user := &model.User{Username: "dimpurge", PasswordHash: "x", Role: model.RoleViewer, Status: "active"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "s1", PublicIPv4: "1.2.3.4", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)
	newTime := time.Date(2026, 2, 1, 2, 0, 0, 0, time.UTC)
	for _, ts := range []time.Time{oldTime, newTime} {
		if _, err := s.AddConnectionAuditReportsResult(ctx, []model.ConnectionAuditReport{{
			ReportID: "r-" + ts.Format("20060102150405"), ServerID: server.ID, UserID: user.ID,
			SourceIP: "203.0.113.55", Network: "tcp", ConnectionCount: 3, BucketCapacity: 1,
			CollectionStartedAt: ts, CollectionEndedAt: ts.Add(time.Minute),
			StartedAt: ts, EndedAt: ts.Add(time.Minute), CreatedAt: ts,
		}}); err != nil {
			t.Fatal(err)
		}
	}
	dirty, err := s.ListConnectionAuditHourlyDirty(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range dirty {
		if err := s.RecomputeConnectionAuditHour(ctx, item.UserID, item.UTCHour, item.DirtyAt); err != nil {
			t.Fatal(err)
		}
	}
	var before int
	if err := s.history.QueryRowContext(ctx, `select count(*) from connection_audit_hourly_dimensions`).Scan(&before); err != nil || before < 2 {
		t.Fatalf("expected dimension rows before purge, got %d %v", before, err)
	}
	if _, err := s.PurgeConnectionAuditHourlyBefore(ctx, newTime); err != nil {
		t.Fatal(err)
	}
	var oldRemaining, newRemaining int
	oldKey := ConnectionAuditHourKey(oldTime)
	if err := s.history.QueryRowContext(ctx, `select count(*) from connection_audit_hourly_dimensions where utc_hour=?`, oldKey).Scan(&oldRemaining); err != nil || oldRemaining != 0 {
		t.Fatalf("expired dimension rows leaked: %d %v", oldRemaining, err)
	}
	newKey := ConnectionAuditHourKey(newTime)
	if err := s.history.QueryRowContext(ctx, `select count(*) from connection_audit_hourly_dimensions where utc_hour=?`, newKey).Scan(&newRemaining); err != nil || newRemaining == 0 {
		t.Fatalf("active dimension rows purged unexpectedly: %d %v", newRemaining, err)
	}
}
