package controller

import (
	"context"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/store"
)

const (
	dashboardTrafficDays     = 30
	dashboardTrafficTTL      = 5 * time.Minute
	dashboardTrafficTopUsers = 8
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
