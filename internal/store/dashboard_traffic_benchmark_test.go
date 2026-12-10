package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func percentileDur(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// TestTrafficHourlyScaleAcceptance verifies hour-by-hour parity, backfill
// pacing, cold-cache p95, and CommitTrafficLedger write overhead at the
// production scale (~31 days, 800,000 traffic_stats rows).
//
// Run explicitly with:
//
//	OBOARD_TEST_TRAFFIC_HOURLY_SCALE=1 go test -v -count=1 ./internal/store -run TestTrafficHourlyScaleAcceptance
func TestTrafficHourlyScaleAcceptance(t *testing.T) {
	if os.Getenv("OBOARD_TEST_TRAFFIC_HOURLY_SCALE") != "1" {
		t.Skip("set OBOARD_TEST_TRAFFIC_HOURLY_SCALE=1 to run 800k-row acceptance verification")
	}
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "scale.sqlite")

	const (
		totalRows   = 800_000
		totalHours  = 31 * 24 // 744 UTC hours
		serverCount = 10
		userCount   = 50
	)
	baseHour := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	since := baseHour.Add(-31 * 24 * time.Hour)

	seed, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.MigrateDeferredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	serverIDs := make([]int64, serverCount)
	for i := 0; i < serverCount; i++ {
		srv := &model.Server{Name: fmt.Sprintf("node-%02d", i+1), ListenIP: "0.0.0.0"}
		if err := seed.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
		serverIDs[i] = srv.ID
	}
	seedTS := baseHour.Format(time.RFC3339Nano)
	for u := int64(1); u <= userCount; u++ {
		if _, err := seed.db.ExecContext(ctx, `insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(?,?,'x','user','active',?,'p',?,?)`, u, fmt.Sprintf("user-%02d", u), fmt.Sprintf("uuid-%02d", u), seedTS, seedTS); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate pre-migration DB (no traffic_hourly tables/triggers).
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

	// Bulk-insert 800,000 rows evenly across 31 days (744 UTC hours).
	seedStart := time.Now()
	const chunkSize = 10_000
	for base := 0; base < totalRows; base += chunkSize {
		tx, err := seed.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		stmt, err := tx.PrepareContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,?,?,?,?)`)
		if err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
		for i := base; i < base+chunkSize && i < totalRows; i++ {
			hourIdx := i % totalHours
			secOffset := (i / totalHours) % 3600
			rowTime := since.Add(time.Duration(hourIdx)*time.Hour + time.Duration(secOffset)*time.Second)
			srvID := serverIDs[i%serverCount]
			userID := int64(i%userCount) + 1
			up := int64(1024 + (i%97)*13)
			down := int64(4096 + (i%131)*29)
			if _, err := stmt.ExecContext(ctx, srvID, userID, up, down, rowTime.Format(time.RFC3339Nano)); err != nil {
				_ = stmt.Close()
				_ = tx.Rollback()
				t.Fatal(err)
			}
		}
		_ = stmt.Close()
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("seeded %d rows across %d hours in %s", totalRows, totalHours, time.Since(seedStart).Round(time.Millisecond))

	// 1. Measure upgrade Open() latency on an 800k-row pre-migration DB.
	openStart := time.Now()
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	openDur := time.Since(openStart)
	t.Logf("upgrade Open() on 800k rows: %s", openDur.Round(time.Microsecond))

	// 2. Run batched historical backfill (6 hours per batch) and record batch timings.
	var batchDurs []time.Duration
	backfillStart := time.Now()
	for {
		res, err := s.BackfillTrafficHourlyBatch(ctx, TrafficHourlyBackfillBatchHours)
		if err != nil {
			t.Fatal(err)
		}
		batchDurs = append(batchDurs, res.Duration)
		if res.Complete {
			break
		}
	}
	t.Logf("backfill %d batches (%d h/batch) total=%s p50=%s p95=%s max=%s",
		len(batchDurs), TrafficHourlyBackfillBatchHours,
		time.Since(backfillStart).Round(time.Millisecond),
		percentileDur(batchDurs, 0.50).Round(time.Microsecond),
		percentileDur(batchDurs, 0.95).Round(time.Microsecond),
		percentileDur(batchDurs, 1.00).Round(time.Microsecond),
	)

	// 3. Same-window hour-by-hour exact parity across all 744 UTC hours.
	got := assertTrafficHourlyMatchesRaw(t, s, ctx, since, "scale-800k-all-744h")
	if len(got) != totalHours {
		t.Fatalf("hourly buckets = %d, want %d", len(got), totalHours)
	}
	t.Logf("hour-by-hour parity verified: %d/%d UTC hours match raw scan with 0 diffs", len(got), totalHours)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// 4. Cold-cache p95 comparison: reopen fresh store on each sample so SQLite page cache starts cold.
	const coldSamples = 15
	rawCold := make([]time.Duration, 0, coldSamples)
	rollupCold := make([]time.Duration, 0, coldSamples)
	for i := 0; i < coldSamples; i++ {
		rawStore, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		rawBuckets, err := rawStore.trafficHourlyRaw(ctx, since)
		rawCold = append(rawCold, time.Since(start))
		_ = rawStore.Close()
		if err != nil || len(rawBuckets) != totalHours {
			t.Fatalf("raw sample %d: len=%d err=%v", i, len(rawBuckets), err)
		}

		rollupStore, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		start = time.Now()
		rollupBuckets, err := rollupStore.TrafficHourly(ctx, since)
		rollupCold = append(rollupCold, time.Since(start))
		_ = rollupStore.Close()
		if err != nil || len(rollupBuckets) != totalHours {
			t.Fatalf("rollup sample %d: len=%d err=%v", i, len(rollupBuckets), err)
		}
	}
	t.Logf("cold-cache OLD raw scan (%d samples, 800k rows): p50=%s p95=%s max=%s",
		coldSamples,
		percentileDur(rawCold, 0.50).Round(time.Microsecond),
		percentileDur(rawCold, 0.95).Round(time.Microsecond),
		percentileDur(rawCold, 1.00).Round(time.Microsecond),
	)
	t.Logf("cold-cache NEW hourly rollup (%d samples, 744 rows): p50=%s p95=%s max=%s",
		coldSamples,
		percentileDur(rollupCold, 0.50).Round(time.Microsecond),
		percentileDur(rollupCold, 0.95).Round(time.Microsecond),
		percentileDur(rollupCold, 1.00).Round(time.Microsecond),
	)

	// 5. Post-mutation parity on the 800k-row DB: delete one user and one server, commit fresh + duplicate reports.
	s, err = Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	delUserStart := time.Now()
	if err := s.Delete(ctx, "users", 1); err != nil {
		t.Fatal(err)
	}
	t.Logf("delete user on 800k-row DB: %s", time.Since(delUserStart).Round(time.Millisecond))
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "scale-800k-after-user-delete")

	delSrvStart := time.Now()
	if err := s.DeleteServer(ctx, serverIDs[0]); err != nil {
		t.Fatal(err)
	}
	t.Logf("delete server on 800k-row DB: %s", time.Since(delSrvStart).Round(time.Millisecond))
	assertTrafficHourlyMatchesRaw(t, s, ctx, since, "scale-800k-after-server-delete")

	// 6. Write overhead comparison: CommitTrafficLedger with vs without traffic_hourly trigger.
	measureWrites := func(withTrigger bool, batchReports, commits int) (p50, p95 time.Duration) {
		t.Helper()
		wPath := filepath.Join(t.TempDir(), fmt.Sprintf("write-%v-%d.sqlite", withTrigger, batchReports))
		ws, err := Open(wPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ws.Close()
		if err := ws.MigrateDeferredIndexes(ctx); err != nil {
			t.Fatal(err)
		}
		srv := &model.Server{Name: "w-srv", ListenIP: "0.0.0.0"}
		if err := ws.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
		nowTS := time.Now().UTC()
		for u := int64(1); u <= int64(batchReports); u++ {
			if _, err := ws.db.ExecContext(ctx, `insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(?,?,'x','user','active',?,'p',?,?)`, u, fmt.Sprintf("wu-%d", u), fmt.Sprintf("wuuid-%d", u), nowTS.Format(time.RFC3339Nano), nowTS.Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
		}
		if !withTrigger {
			if _, err := ws.db.ExecContext(ctx, `drop trigger if exists traffic_hourly_on_stats_insert`); err != nil {
				t.Fatal(err)
			}
		}
		periods := make([]model.TrafficPeriod, 0, batchReports)
		for u := int64(1); u <= int64(batchReports); u++ {
			periods = append(periods, model.TrafficPeriod{UserID: u, PeriodKey: "2026-12", StartedAt: nowTS.Add(-time.Hour), EndsAt: nowTS.Add(30 * 24 * time.Hour)})
		}
		periodMap := TrafficPeriods(periods...)
		durs := make([]time.Duration, 0, commits)
		for c := 0; c < commits; c++ {
			reports := make([]model.TrafficReport, 0, batchReports)
			for u := int64(1); u <= int64(batchReports); u++ {
				from := int64(c) * 1024
				to := from + 1024
				reports = append(reports, model.TrafficReport{
					ReportID: fmt.Sprintf("r-%d-%d", c, u), ServerID: srv.ID, UserID: u, PeriodKey: "2026-12",
					CounterSource: "core", StreamID: fmt.Sprintf("s-%d", u), CounterEpoch: "e1",
					FromUploadBytes: from, ToUploadBytes: to, FromDownloadBytes: from * 2, ToDownloadBytes: to * 2,
					StartedAt: nowTS, EndedAt: nowTS,
				})
			}
			t0 := time.Now()
			if _, err := ws.CommitTrafficLedger(ctx, TrafficLedgerCommit{ServerID: srv.ID, Periods: periodMap, Reports: reports}); err != nil {
				t.Fatal(err)
			}
			durs = append(durs, time.Since(t0))
		}
		return percentileDur(durs, 0.50), percentileDur(durs, 0.95)
	}

	for _, cfg := range []struct {
		reports int
		commits int
	}{{1, 120}, {20, 60}} {
		baseP50, baseP95 := measureWrites(false, cfg.reports, cfg.commits)
		trigP50, trigP95 := measureWrites(true, cfg.reports, cfg.commits)
		t.Logf("CommitTrafficLedger (%d reports/batch, %d commits): baseline p50=%s p95=%s | with_hourly_rollup p50=%s p95=%s",
			cfg.reports, cfg.commits,
			baseP50.Round(time.Microsecond), baseP95.Round(time.Microsecond),
			trigP50.Round(time.Microsecond), trigP95.Round(time.Microsecond),
		)
	}
}

func BenchmarkTrafficHourlyRead(b *testing.B) {
	ctx := context.Background()
	dbPath := filepath.Join(b.TempDir(), "bench.sqlite")
	s, err := Open(dbPath)
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err := s.MigrateDeferredIndexes(ctx); err != nil {
		b.Fatal(err)
	}
	srv := &model.Server{Name: "bench-srv", ListenIP: "0.0.0.0"}
	if err := s.CreateServer(ctx, srv); err != nil {
		b.Fatal(err)
	}
	baseHour := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	since := baseHour.Add(-31 * 24 * time.Hour)
	if _, err := s.db.ExecContext(ctx, `insert into users(id,username,password_hash,role,status,proxy_uuid,proxy_password,created_at,updated_at) values(1,'u1','x','user','active','u1','p',?,?)`, baseHour.Format(time.RFC3339Nano), baseHour.Format(time.RFC3339Nano)); err != nil {
		b.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	stmt, err := tx.PrepareContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,1,1024,4096,?)`)
	if err != nil {
		_ = tx.Rollback()
		b.Fatal(err)
	}
	const rows = 50_000
	for i := 0; i < rows; i++ {
		at := since.Add(time.Duration(i%(31*24))*time.Hour + time.Duration((i/744)%3600)*time.Second)
		if _, err := stmt.ExecContext(ctx, srv.ID, at.Format(time.RFC3339Nano)); err != nil {
			_ = stmt.Close()
			_ = tx.Rollback()
			b.Fatal(err)
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}

	b.Run("raw_50k", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := s.trafficHourlyRaw(ctx, since); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("rollup_744h", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := s.TrafficHourly(ctx, since); err != nil {
				b.Fatal(err)
			}
		}
	})
}
