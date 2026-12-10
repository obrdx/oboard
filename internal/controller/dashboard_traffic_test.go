package controller

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func TestBucketDashboardTrafficDaysUsesTrafficTimezone(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	now := time.Date(2026, 11, 20, 3, 0, 0, 0, time.UTC) // 11:00 on 11-20 in UTC+8
	hourly := []store.TrafficHourBucket{
		{HourStart: time.Date(2026, 11, 19, 15, 0, 0, 0, time.UTC), Upload: 1, Download: 10}, // 23:00 on 11-19 local
		{HourStart: time.Date(2026, 11, 19, 16, 0, 0, 0, time.UTC), Upload: 2, Download: 20}, // 00:00 on 11-20 local
		{HourStart: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), Upload: 99, Download: 99},  // outside the window
	}
	days := bucketDashboardTrafficDays(hourly, now, loc, 30)
	if len(days) != 30 || days[0].Date != "2026-10-22" || days[29].Date != "2026-11-20" {
		t.Fatalf("window = %s .. %s (%d days)", days[0].Date, days[len(days)-1].Date, len(days))
	}
	if days[28].Upload != 1 || days[28].Download != 10 || days[29].Upload != 2 || days[29].Download != 20 {
		t.Fatalf("local day buckets = %+v %+v", days[28], days[29])
	}
	var total int64
	for _, day := range days {
		total += day.Upload + day.Download
	}
	if total != 33 {
		t.Fatalf("total = %d, want 33 (out-of-window hour must be dropped)", total)
	}
}

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func stageDurationMap(timer *pageStageTimer) map[string]time.Duration {
	out := make(map[string]time.Duration, len(timer.stages))
	for _, stage := range timer.stages {
		out[stage.name] = stage.dur
	}
	return out
}

func TestDashboardTrafficCacheInterleavedRequestsScanOnce(t *testing.T) {
	t.Run("reverse_lock_order", func(t *testing.T) {
		db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		srv := newTestServer(db, "test-secret", "")

		var clockMu sync.Mutex
		now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		setNow := func(next time.Time) {
			clockMu.Lock()
			now = next
			clockMu.Unlock()
		}

		firstPaused := make(chan struct{})
		releaseFirst := make(chan struct{})
		var arrivals atomic.Int32
		var scans atomic.Int32
		sample := []store.TrafficHourBucket{
			{HourStart: time.Date(2026, 11, 19, 16, 0, 0, 0, time.UTC), Upload: 12, Download: 34},
		}

		srv.dashboardTrafficCache.now = getNow
		srv.dashboardTrafficCache.beforeLock = func() {
			if arrivals.Add(1) == 1 {
				close(firstPaused)
				<-releaseFirst
			}
		}
		srv.dashboardTrafficCache.load = func(_ context.Context, _ time.Time) ([]store.TrafficHourBucket, error) {
			scans.Add(1)
			setNow(getNow().Add(2 * time.Second))
			return sample, nil
		}

		ctx := context.Background()
		firstTiming := newPageStageTimer("dashboard-traffic")
		firstDone := make(chan error, 1)
		var firstResult dashboardTraffic
		go func() {
			var callErr error
			firstResult, callErr = srv.dashboardTraffic(ctx, firstTiming)
			firstDone <- callErr
		}()

		<-firstPaused
		setNow(time.Date(2026, 11, 20, 0, 0, 1, 0, time.UTC))

		secondTiming := newPageStageTimer("dashboard-traffic")
		secondResult, err := srv.dashboardTraffic(ctx, secondTiming)
		if err != nil {
			t.Fatalf("second request failed: %v", err)
		}
		// Keep clock equal to loadedAt when the earlier request acquires the lock.
		close(releaseFirst)
		if err := <-firstDone; err != nil {
			t.Fatalf("first request failed: %v", err)
		}

		if got := scans.Load(); got != 1 {
			t.Fatalf("hourly scans = %d, want 1", got)
		}
		wantLoadedAt := time.Date(2026, 11, 20, 0, 0, 3, 0, time.UTC)
		if !srv.dashboardTrafficCache.loadedAt.Equal(wantLoadedAt) {
			t.Fatalf("loadedAt = %s, want %s", srv.dashboardTrafficCache.loadedAt, wantLoadedAt)
		}
		if len(firstResult.Days) != dashboardTrafficDays || len(secondResult.Days) != dashboardTrafficDays {
			t.Fatalf("days lengths = %d, %d", len(firstResult.Days), len(secondResult.Days))
		}
		if firstResult.Days[29].Upload != 12 || secondResult.Days[29].Download != 34 {
			t.Fatalf("unexpected traffic totals: first=%+v second=%+v", firstResult.Days[29], secondResult.Days[29])
		}
		firstStages := stageDurationMap(firstTiming)
		for _, name := range []string{"traffic_lock", "traffic_hourly", "traffic_rank_count", "traffic_rank_list"} {
			if _, ok := firstStages[name]; !ok {
				t.Fatalf("first request missing stage %q: %+v", name, firstStages)
			}
		}
		if firstStages["traffic_hourly"] != 0 {
			t.Fatalf("earlier request hit cache after later refresh, got traffic_hourly=%s want 0", firstStages["traffic_hourly"])
		}
	})

	t.Run("concurrent_waiter_during_scan", func(t *testing.T) {
		db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		srv := newTestServer(db, "test-secret", "")

		var clockMu sync.Mutex
		now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
		getNow := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		setNow := func(next time.Time) {
			clockMu.Lock()
			now = next
			clockMu.Unlock()
		}

		scanStarted := make(chan struct{})
		releaseScan := make(chan struct{})
		waiterAtLock := make(chan struct{})
		var arrivals atomic.Int32
		var scans atomic.Int32

		srv.dashboardTrafficCache.now = getNow
		srv.dashboardTrafficCache.beforeLock = func() {
			if arrivals.Add(1) == 2 {
				close(waiterAtLock)
			}
		}
		srv.dashboardTrafficCache.load = func(_ context.Context, _ time.Time) ([]store.TrafficHourBucket, error) {
			scans.Add(1)
			close(scanStarted)
			<-releaseScan
			setNow(time.Date(2026, 11, 20, 0, 0, 3, 0, time.UTC))
			return []store.TrafficHourBucket{
				{HourStart: time.Date(2026, 11, 19, 16, 0, 0, 0, time.UTC), Upload: 5, Download: 9},
			}, nil
		}

		ctx := context.Background()
		leaderTiming := newPageStageTimer("dashboard-traffic")
		leaderDone := make(chan error, 1)
		go func() {
			_, callErr := srv.dashboardTraffic(ctx, leaderTiming)
			leaderDone <- callErr
		}()

		<-scanStarted
		setNow(time.Date(2026, 11, 20, 0, 0, 1, 0, time.UTC))

		waiterTiming := newPageStageTimer("dashboard-traffic")
		waiterDone := make(chan error, 1)
		go func() {
			_, callErr := srv.dashboardTraffic(ctx, waiterTiming)
			waiterDone <- callErr
		}()

		<-waiterAtLock
		time.Sleep(30 * time.Millisecond)
		close(releaseScan)

		if err := <-leaderDone; err != nil {
			t.Fatalf("leader failed: %v", err)
		}
		if err := <-waiterDone; err != nil {
			t.Fatalf("waiter failed: %v", err)
		}
		if got := scans.Load(); got != 1 {
			t.Fatalf("hourly scans = %d, want 1", got)
		}
		leaderStages := stageDurationMap(leaderTiming)
		waiterStages := stageDurationMap(waiterTiming)
		if leaderStages["traffic_hourly"] < 20*time.Millisecond {
			t.Fatalf("leader traffic_hourly = %s, want >= 20ms", leaderStages["traffic_hourly"])
		}
		if waiterStages["traffic_lock"] < 15*time.Millisecond {
			t.Fatalf("waiter traffic_lock = %s, want >= 15ms", waiterStages["traffic_lock"])
		}
		if waiterStages["traffic_hourly"] != 0 {
			t.Fatalf("waiter traffic_hourly = %s, want 0", waiterStages["traffic_hourly"])
		}
	})
}

func TestDashboardTrafficCacheStampsAfterRefreshAndRetriesOnError(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")

	now := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	srv.dashboardTrafficCache.now = func() time.Time { return now }

	var calls int
	srv.dashboardTrafficCache.load = func(_ context.Context, _ time.Time) ([]store.TrafficHourBucket, error) {
		calls++
		if calls == 1 {
			now = now.Add(2 * time.Second)
			return nil, errors.New("db busy")
		}
		now = now.Add(3 * time.Second)
		return []store.TrafficHourBucket{
			{HourStart: time.Date(2026, 11, 19, 16, 0, 0, 0, time.UTC), Upload: int64(calls), Download: 10},
		}, nil
	}

	ctx := context.Background()
	if _, err := srv.dashboardTraffic(ctx, nil); err == nil {
		t.Fatal("expected first refresh to fail")
	}
	if !srv.dashboardTrafficCache.loadedAt.IsZero() {
		t.Fatalf("failed refresh stamped loadedAt=%s", srv.dashboardTrafficCache.loadedAt)
	}

	if _, err := srv.dashboardTraffic(ctx, nil); err != nil {
		t.Fatalf("second refresh failed: %v", err)
	}
	wantLoadedAt := time.Date(2026, 11, 20, 0, 0, 5, 0, time.UTC)
	if !srv.dashboardTrafficCache.loadedAt.Equal(wantLoadedAt) {
		t.Fatalf("loadedAt = %s, want %s (stamped after refresh)", srv.dashboardTrafficCache.loadedAt, wantLoadedAt)
	}

	// 4m59s after refresh completion (5m02s after refresh start) must still hit.
	now = wantLoadedAt.Add(dashboardTrafficTTL - time.Second)
	if _, err := srv.dashboardTraffic(ctx, nil); err != nil {
		t.Fatalf("warm hit failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (TTL starts after refresh completes)", calls)
	}

	// At exact TTL boundary the cache expires and refreshes again.
	now = wantLoadedAt.Add(dashboardTrafficTTL)
	if _, err := srv.dashboardTraffic(ctx, nil); err != nil {
		t.Fatalf("expired refresh failed: %v", err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3 after TTL expiry", calls)
	}
}

func TestDashboardTrafficPageDataLogsSegmentedTimings(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	var scans atomic.Int32
	scanStarted := make(chan struct{})
	srv.dashboardTrafficCache.load = func(ctx context.Context, since time.Time) ([]store.TrafficHourBucket, error) {
		if scans.Add(1) == 1 {
			close(scanStarted)
		}
		time.Sleep(270 * time.Millisecond)
		return db.TrafficHourly(ctx, since)
	}

	var logBuf lockedLogBuffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	doReq := func(page string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/ui/page-data?page="+page, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	leaderRR := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		leaderRR <- doReq("dashboard-traffic")
	}()
	<-scanStarted
	waiterRR := doReq("dashboard-traffic")
	firstRR := <-leaderRR

	for label, rr := range map[string]*httptest.ResponseRecorder{"leader": firstRR, "waiter": waiterRR} {
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status = %d body=%s", label, rr.Code, rr.Body.String())
		}
		header := rr.Header().Get("Server-Timing")
		for _, stage := range []string{"traffic_lock;dur=", "traffic_hourly;dur=", "traffic_rank_count;dur=", "traffic_rank_list;dur=", "traffic;dur=", "total;dur="} {
			if !strings.Contains(header, stage) {
				t.Fatalf("%s Server-Timing missing %q: %q", label, stage, header)
			}
		}
	}
	if got := scans.Load(); got != 1 {
		t.Fatalf("concurrent dashboard-traffic scans = %d, want 1", got)
	}

	dashRR := doReq("dashboard")
	if dashRR.Code != http.StatusOK {
		t.Fatalf("dashboard status = %d", dashRR.Code)
	}
	for _, stage := range []string{"traffic_lock;dur=", "traffic_hourly;dur=", "traffic_rank_count;dur=", "traffic_rank_list;dur=", "traffic;dur="} {
		if !strings.Contains(dashRR.Header().Get("Server-Timing"), stage) {
			t.Fatalf("dashboard Server-Timing missing %q: %q", stage, dashRR.Header().Get("Server-Timing"))
		}
	}
	if got := scans.Load(); got != 1 {
		t.Fatalf("cached dashboard rescan count = %d, want 1", got)
	}

	re := regexp.MustCompile(`page-data slow page=dashboard-traffic total=\d+ms stages=\[traffic_lock=(\d+)ms traffic_hourly=(\d+)ms traffic_rank_count=(\d+)ms traffic_rank_list=(\d+)ms traffic=(\d+)ms\]`)
	matches := re.FindAllStringSubmatch(logBuf.String(), -1)
	if len(matches) != 2 {
		t.Fatalf("expected 2 slow dashboard-traffic logs, got %d:\n%s", len(matches), logBuf.String())
	}
	var sawLeader, sawWaiter bool
	for _, match := range matches {
		lockMs, _ := strconv.Atoi(match[1])
		hourlyMs, _ := strconv.Atoi(match[2])
		if hourlyMs >= 200 {
			sawLeader = true
		}
		if lockMs >= 150 && hourlyMs == 0 {
			sawWaiter = true
		}
	}
	if !sawLeader || !sawWaiter {
		t.Fatalf("expected both leader (hourly>=200ms) and waiter (lock>=150ms, hourly=0ms) logs:\n%s", logBuf.String())
	}
}

func TestTrafficHourlyBackfillScheduleBoundsAndStops(t *testing.T) {
	sched := newTrafficHourlyBackfillSchedule()
	if sched.hours != store.TrafficHourlyBackfillBatchHours {
		t.Fatalf("initial hours = %d", sched.hours)
	}
	// Timeout halves hours and backs off delay.
	delay, done := sched.next(store.TrafficHourlyBackfillResult{}, 250*time.Millisecond, context.DeadlineExceeded)
	if done || sched.hours != store.TrafficHourlyBackfillBatchHours/2 || delay < 5*time.Second {
		t.Fatalf("after timeout: hours=%d delay=%s done=%v", sched.hours, delay, done)
	}
	// Four consecutive fast batches grow hours back up, bounded by max.
	for i := 0; i < 4; i++ {
		delay, done = sched.next(store.TrafficHourlyBackfillResult{HoursProcessed: sched.hours, BucketsWritten: 2}, 10*time.Millisecond, nil)
		if done || delay < trafficHourlyBackfillMinDelay {
			t.Fatalf("fast batch %d: delay=%s done=%v", i, delay, done)
		}
	}
	if sched.hours <= store.TrafficHourlyBackfillBatchHours/2 {
		t.Fatalf("expected hours to recover after fast batches, got %d", sched.hours)
	}
	// Slow batch shrinks hours and applies 10x pacing.
	before := sched.hours
	delay, done = sched.next(store.TrafficHourlyBackfillResult{HoursProcessed: before, BucketsWritten: 2}, 120*time.Millisecond, nil)
	if done || sched.hours != max(1, before/2) || delay < 1200*time.Millisecond {
		t.Fatalf("slow batch: hours=%d delay=%s done=%v", sched.hours, delay, done)
	}
	// Completion signals stop.
	delay, done = sched.next(store.TrafficHourlyBackfillResult{Complete: true}, 5*time.Millisecond, nil)
	if !done || delay != 0 {
		t.Fatalf("completion: delay=%s done=%v", delay, done)
	}

	// End-to-end runTrafficHourlyBackfill completes immediately on a clean store
	// without spuriously yielding on the initial baseline sample.
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	runSched := newTrafficHourlyBackfillSchedule()
	if nextDelay, finished := srv.runTrafficHourlyBackfill(context.Background(), runSched); !finished || nextDelay != 0 {
		t.Fatalf("initial runTrafficHourlyBackfill = (%s, %v), want (0, true)", nextDelay, finished)
	}
}

func TestDashboardTrafficInvalidatesCacheOnUserAndServerDelete(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	ctx := context.Background()
	s1 := &model.Server{Name: "dash-s1", ListenIP: "0.0.0.0"}
	s2 := &model.Server{Name: "dash-s2", ListenIP: "0.0.0.0"}
	for _, node := range []*model.Server{s1, s2} {
		if err := db.CreateServer(ctx, node); err != nil {
			t.Fatal(err)
		}
	}
	createdUser := request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "alice", "password": "very-secure-password"}, http.StatusCreated)
	userObj := createdUser["user"].(map[string]any)
	aliceID := int64(userObj["id"].(float64))
	createdUser2 := request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "bob", "password": "very-secure-password"}, http.StatusCreated)
	bobID := int64(createdUser2["user"].(map[string]any)["id"].(float64))

	nowUTC := time.Now().UTC()
	pAlice := model.TrafficPeriod{UserID: aliceID, PeriodKey: "2026-12", StartedAt: nowUTC.Add(-time.Hour), EndsAt: nowUTC.Add(24 * time.Hour)}
	pBob := model.TrafficPeriod{UserID: bobID, PeriodKey: "2026-12", StartedAt: nowUTC.Add(-time.Hour), EndsAt: nowUTC.Add(24 * time.Hour)}
	if _, err := db.CommitTrafficLedger(ctx, store.TrafficLedgerCommit{
		ServerID: s1.ID, Periods: store.TrafficPeriods(pAlice),
		Reports: []model.TrafficReport{{
			ReportID: "dash-a1", ServerID: s1.ID, UserID: aliceID, PeriodKey: "2026-12",
			CounterSource: "core", StreamID: "sa", CounterEpoch: "e1",
			FromUploadBytes: 0, ToUploadBytes: 100, FromDownloadBytes: 0, ToDownloadBytes: 200,
			StartedAt: nowUTC, EndedAt: nowUTC,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CommitTrafficLedger(ctx, store.TrafficLedgerCommit{
		ServerID: s2.ID, Periods: store.TrafficPeriods(pBob),
		Reports: []model.TrafficReport{{
			ReportID: "dash-b1", ServerID: s2.ID, UserID: bobID, PeriodKey: "2026-12",
			CounterSource: "core", StreamID: "sb", CounterEpoch: "e1",
			FromUploadBytes: 0, ToUploadBytes: 300, FromDownloadBytes: 0, ToDownloadBytes: 400,
			StartedAt: nowUTC, EndedAt: nowUTC,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	totalTraffic := func() (int64, int64) {
		t.Helper()
		res, err := srv.dashboardTraffic(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		var up, down int64
		for _, day := range res.Days {
			up += day.Upload
			down += day.Download
		}
		return up, down
	}

	// Warm the 5-minute cache.
	if up, down := totalTraffic(); up != 400 || down != 600 {
		t.Fatalf("warm totals = (%d, %d), want (400, 600)", up, down)
	}

	// Deleting alice via HTTP API must immediately invalidate the warm cache.
	request(t, h, http.MethodDelete, "/api/v1/ui/users/"+strconv.FormatInt(aliceID, 10), token, nil, http.StatusOK)
	if up, down := totalTraffic(); up != 300 || down != 400 {
		t.Fatalf("after user delete totals = (%d, %d), want (300, 400)", up, down)
	}

	// Deleting server s2 must immediately invalidate the warm cache too.
	deletion, _, err := db.BeginServerDeletion(ctx, s2.ID, s2.Name, "{}")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.removeDeletedServerRecord(ctx, deletion); err != nil {
		t.Fatal(err)
	}
	if up, down := totalTraffic(); up != 0 || down != 0 {
		t.Fatalf("after server delete totals = (%d, %d), want (0, 0)", up, down)
	}
}
