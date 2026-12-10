package controller

import (
	"context"
	"errors"
	"log"
	"runtime/metrics"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/store"
)

const (
	dashboardTrafficDays     = 30
	dashboardTrafficTTL      = 5 * time.Minute
	dashboardTrafficTopUsers = 8

	trafficHourlyBackfillMaxHours = 12
	trafficHourlyBackfillTimeout  = 250 * time.Millisecond
	trafficHourlyBackfillMinDelay = time.Second
	trafficHourlyBackfillMaxDelay = 5 * time.Minute
)

type dashboardTrafficDay struct {
	Date     string `json:"date"`
	Upload   int64  `json:"upload_bytes"`
	Download int64  `json:"download_bytes"`
}

type dashboardTraffic struct {
	Timezone  string                    `json:"timezone"`
	Days      []dashboardTrafficDay     `json:"days"`
	Users     []store.UserPeriodTraffic `json:"users"`
	UserCount int64                     `json:"user_count"`
}

// dashboardTrafficCache keeps the 30-day hourly scan off every dashboard poll.
// The user ranking is cheap and always read fresh.
type dashboardTrafficCache struct {
	mu         sync.Mutex
	hourly     []store.TrafficHourBucket
	loadedAt   time.Time
	now        func() time.Time
	beforeLock func()
	load       func(context.Context, time.Time) ([]store.TrafficHourBucket, error)
}

func (c *dashboardTrafficCache) clockNow() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func isDashboardTrafficCacheFresh(loadedAt, now time.Time) bool {
	if loadedAt.IsZero() {
		return false
	}
	age := now.Sub(loadedAt)
	return age >= 0 && age < dashboardTrafficTTL
}

func (s *Server) dashboardTraffic(ctx context.Context, timing *pageStageTimer) (dashboardTraffic, error) {
	settings := s.runtimeSettings(ctx)
	loc := trafficLocation(settings)
	hourly, asOf, err := s.dashboardTrafficHourly(ctx, timing)
	if err != nil {
		return dashboardTraffic{}, err
	}
	var count int64
	if err := timing.run("traffic_rank_count", func() error {
		var countErr error
		count, countErr = s.store.CountActiveUserPeriodTraffic(ctx)
		return countErr
	}); err != nil {
		return dashboardTraffic{}, err
	}
	var users []store.UserPeriodTraffic
	if err := timing.run("traffic_rank_list", func() error {
		var listErr error
		users, listErr = s.store.ListTopUserPeriodTraffic(ctx, dashboardTrafficTopUsers)
		return listErr
	}); err != nil {
		return dashboardTraffic{}, err
	}
	return dashboardTraffic{
		Timezone:  loc.String(),
		Days:      bucketDashboardTrafficDays(hourly, asOf, loc, dashboardTrafficDays),
		Users:     users,
		UserCount: count,
	}, nil
}

func (s *Server) dashboardTrafficHourly(ctx context.Context, timing *pageStageTimer) ([]store.TrafficHourBucket, time.Time, error) {
	cache := &s.dashboardTrafficCache
	if cache.beforeLock != nil {
		cache.beforeLock()
	}
	lockStart := time.Now()
	cache.mu.Lock()
	lockWait := time.Since(lockStart)
	defer cache.mu.Unlock()
	timing.record("traffic_lock", lockWait)

	checkedAt := cache.clockNow()
	if isDashboardTrafficCacheFresh(cache.loadedAt, checkedAt) {
		timing.record("traffic_hourly", 0)
		return cache.hourly, checkedAt, nil
	}
	// One extra day covers any timezone offset at the window's first day.
	since := checkedAt.UTC().Truncate(time.Hour).Add(-time.Duration(dashboardTrafficDays+1) * 24 * time.Hour)
	load := cache.load
	if load == nil {
		load = s.store.TrafficHourly
	}
	var hourly []store.TrafficHourBucket
	if err := timing.run("traffic_hourly", func() error {
		var loadErr error
		hourly, loadErr = load(ctx, since)
		return loadErr
	}); err != nil {
		return nil, time.Time{}, err
	}
	loadedAt := cache.clockNow()
	cache.hourly, cache.loadedAt = hourly, loadedAt
	return hourly, loadedAt, nil
}

// bucketDashboardTrafficDays folds UTC hours into the last `days` calendar
// days of loc, oldest first, with empty days kept as zero.
func bucketDashboardTrafficDays(hourly []store.TrafficHourBucket, now time.Time, loc *time.Location, days int) []dashboardTrafficDay {
	local := now.In(loc)
	today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	out := make([]dashboardTrafficDay, days)
	index := make(map[string]int, days)
	for i := 0; i < days; i++ {
		date := today.AddDate(0, 0, i-days+1).Format("2006-01-02")
		out[i].Date = date
		index[date] = i
	}
	for _, bucket := range hourly {
		if i, ok := index[bucket.HourStart.In(loc).Format("2006-01-02")]; ok {
			out[i].Upload += bucket.Upload
			out[i].Download += bucket.Download
		}
	}
	return out
}

func (s *Server) invalidateDashboardTrafficCache() {
	s.dashboardTrafficCache.mu.Lock()
	s.dashboardTrafficCache.hourly = nil
	s.dashboardTrafficCache.loadedAt = time.Time{}
	s.dashboardTrafficCache.mu.Unlock()
}

type trafficHourlyBackfillSchedule struct {
	hours             int
	successfulBatches int
	batches           int
	totalBuckets      int
	delay             time.Duration
	wait              time.Duration
	cpu               float64
	sampledAt         time.Time
	lastLog           time.Time
}

func newTrafficHourlyBackfillSchedule() *trafficHourlyBackfillSchedule {
	return &trafficHourlyBackfillSchedule{
		hours: store.TrafficHourlyBackfillBatchHours,
		delay: 2 * time.Second,
	}
}

func (state *trafficHourlyBackfillSchedule) next(result store.TrafficHourlyBackfillResult, duration time.Duration, err error) (time.Duration, bool) {
	if err != nil {
		state.successfulBatches = 0
		if errors.Is(err, context.DeadlineExceeded) {
			state.hours = max(1, state.hours/2)
		}
		state.delay = min(trafficHourlyBackfillMaxDelay, max(5*time.Second, state.delay*2))
		return state.delay, false
	}
	if result.Complete {
		return 0, true
	}
	state.batches++
	state.totalBuckets += result.BucketsWritten
	if duration > 80*time.Millisecond {
		state.hours = max(1, state.hours/2)
		state.successfulBatches = 0
	} else {
		state.successfulBatches++
		if state.successfulBatches >= 4 && duration < 40*time.Millisecond {
			state.hours = min(trafficHourlyBackfillMaxHours, state.hours+2)
			state.successfulBatches = 0
		}
	}
	state.delay = max(trafficHourlyBackfillMinDelay, duration*10)
	return state.delay, false
}

func (s *Server) runTrafficHourlyBackfill(ctx context.Context, state *trafficHourlyBackfillSchedule) (time.Duration, bool) {
	at := time.Now()
	stats := s.store.DBStats()
	hasBaseline := !state.sampledAt.IsZero()
	waited := hasBaseline && stats.WaitDuration > state.wait
	state.wait = stats.WaitDuration
	samples := []metrics.Sample{{Name: "/cpu/classes/user:cpu-seconds"}, {Name: "/cpu/classes/gc/total:cpu-seconds"}}
	metrics.Read(samples)
	cpu := 0.0
	for _, sample := range samples {
		if sample.Value.Kind() == metrics.KindFloat64 {
			cpu += sample.Value.Float64()
		}
	}
	elapsed := at.Sub(state.sampledAt).Seconds()
	cpuBusy := hasBaseline && elapsed > 0 && cpu >= state.cpu && (cpu-state.cpu)/elapsed > 0.8
	state.cpu, state.sampledAt = cpu, at
	if waited || cpuBusy {
		state.delay = max(state.delay, 5*time.Second)
		return state.delay, false
	}
	batchCtx, cancel := context.WithTimeout(ctx, trafficHourlyBackfillTimeout)
	defer cancel()
	result, err := s.store.BackfillTrafficHourlyBatch(batchCtx, state.hours)
	duration := time.Since(at)
	nextDelay, done := state.next(result, duration, err)
	if ctx.Err() == nil {
		if done {
			if state.batches > 0 || result.BucketsWritten > 0 {
				log.Printf("traffic hourly backfill completed: batches=%d buckets=%d duration=%s", state.batches+1, state.totalBuckets+result.BucketsWritten, duration.Round(time.Millisecond))
			}
		} else if (err != nil || result.BucketsWritten > 0) && at.Sub(state.lastLog) >= time.Minute {
			log.Printf("traffic hourly backfill: hours=%d buckets=%d covered_from=%s duration=%s error=%v", result.HoursProcessed, result.BucketsWritten, result.CoveredFrom.Format(time.RFC3339), duration.Round(time.Millisecond), err)
			state.lastLog = at
		}
	}
	return nextDelay, done
}
