package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

// ServerTrafficCycleAction controls how current-period server traffic counters
// are updated when a server's effective traffic reset cycle changes.
type ServerTrafficCycleAction string

const (
	ServerTrafficCycleActionNone        ServerTrafficCycleAction = ""
	ServerTrafficCycleActionRecalculate ServerTrafficCycleAction = "recalculate"
	ServerTrafficCycleActionReset       ServerTrafficCycleAction = "reset"
)

type serverTrafficSamplePoint struct {
	at   time.Time
	up   uint64
	down uint64
}

type serverMetricTrafficHistory struct {
	hasBaseline  bool
	baselineUp   uint64
	baselineDown uint64
	points       []serverTrafficSamplePoint
}

func formatTrafficWindowBoundUTC(at time.Time) string {
	return at.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func serverTrafficCounterDelta(prevUp, prevDown, currUp, currDown uint64) (uint64, uint64) {
	switch {
	case currUp >= prevUp && currDown >= prevDown:
		return currUp - prevUp, currDown - prevDown
	case currUp < prevUp && currDown < prevDown:
		return currUp, currDown
	case currUp >= prevUp && currDown < prevDown:
		if currUp+currDown < prevUp+prevDown {
			return currUp, currDown
		}
		if currUp-prevUp >= prevDown {
			return (currUp - prevUp) - prevDown, currDown
		}
		return currUp - prevUp, 0
	default:
		if currUp+currDown < prevUp+prevDown {
			return currUp, currDown
		}
		return 0, currDown - prevDown
	}
}

func recalculateServerHostTraffic(history serverMetricTrafficHistory, currentUp, currentDown uint64, lastReportedAt, updatedAt *time.Time, window model.ServerTrafficWindow) (uint64, uint64) {
	points := history.points
	if lastReportedAt != nil && !lastReportedAt.IsZero() && !lastReportedAt.Before(window.Start) && lastReportedAt.Before(window.End) {
		if len(points) == 0 || lastReportedAt.After(points[len(points)-1].at) {
			if currentUp > 0 || currentDown > 0 {
				points = append(append([]serverTrafficSamplePoint(nil), points...), serverTrafficSamplePoint{
					at:   lastReportedAt.UTC(),
					up:   currentUp,
					down: currentDown,
				})
			}
		}
	}
	if len(points) == 0 {
		if !history.hasBaseline && lastReportedAt == nil && (currentUp > 0 || currentDown > 0) && (updatedAt == nil || !updatedAt.Before(window.Start)) {
			return currentUp, currentDown
		}
		return 0, 0
	}
	var totalUp, totalDown uint64
	prevUp, prevDown := uint64(0), uint64(0)
	if history.hasBaseline {
		prevUp, prevDown = history.baselineUp, history.baselineDown
	}
	for _, point := range points {
		deltaUp, deltaDown := serverTrafficCounterDelta(prevUp, prevDown, point.up, point.down)
		totalUp += deltaUp
		totalDown += deltaDown
		prevUp, prevDown = point.up, point.down
	}
	return totalUp, totalDown
}

func parseMetricHistoryTimestamp(lastSampledAt, bucketStart string, daily bool) time.Time {
	if lastSampledAt != "" {
		if parsed := parseTime(lastSampledAt); !parsed.IsZero() {
			return parsed.UTC()
		}
	}
	if bucketStart == "" {
		return time.Time{}
	}
	if daily {
		if parsed, err := time.Parse("2006-01-02", bucketStart); err == nil {
			return parsed.UTC()
		}
	}
	return parseTime(bucketStart).UTC()
}

func (s *Store) readServerMetricTrafficHistory(ctx context.Context, serverID int64, start, end time.Time) serverMetricTrafficHistory {
	if serverID <= 0 || start.IsZero() || end.IsZero() || !end.After(start) {
		return serverMetricTrafficHistory{}
	}
	historyDB, err := s.historyDB()
	if err != nil {
		return serverMetricTrafficHistory{}
	}
	startUTC := start.UTC()
	endUTC := end.UTC()
	startBound := formatTrafficWindowBoundUTC(startUTC)
	endBound := formatTrafficWindowBoundUTC(endUTC)

	out := serverMetricTrafficHistory{}
	var rawFloor time.Time
	var rawFloorText sql.NullString
	if err := historyDB.QueryRowContext(ctx, `select min(sampled_at) from server_metric_samples where server_id=? and (traffic_upload_bytes>0 or traffic_download_bytes>0)`, serverID).Scan(&rawFloorText); err != nil {
		s.recordHistoryError(err)
		return out
	}
	if rawFloorText.Valid && rawFloorText.String != "" {
		rawFloor = parseTime(rawFloorText.String).UTC()
	}

	rawRows, err := historyDB.QueryContext(ctx, `select sampled_at, traffic_upload_bytes, traffic_download_bytes
		from server_metric_samples
		where server_id=? and sampled_at>=? and sampled_at<? and (traffic_upload_bytes>0 or traffic_download_bytes>0)
		order by sampled_at asc, id asc`, serverID, startBound, endBound)
	if err != nil {
		s.recordHistoryError(err)
		return out
	}
	for rawRows.Next() {
		var sampledAt string
		var up, down uint64
		if scanErr := rawRows.Scan(&sampledAt, &up, &down); scanErr != nil {
			_ = rawRows.Close()
			s.recordHistoryError(scanErr)
			return out
		}
		at := parseTime(sampledAt).UTC()
		if at.IsZero() || at.Before(startUTC) || !at.Before(endUTC) {
			continue
		}
		out.points = append(out.points, serverTrafficSamplePoint{at: at, up: up, down: down})
	}
	if err := rawRows.Close(); err != nil {
		s.recordHistoryError(err)
	}

	var baseSampledAt string
	var baseUp, baseDown uint64
	err = historyDB.QueryRowContext(ctx, `select sampled_at, traffic_upload_bytes, traffic_download_bytes
		from server_metric_samples
		where server_id=? and sampled_at<? and (traffic_upload_bytes>0 or traffic_download_bytes>0)
		order by sampled_at desc, id desc limit 1`, serverID, startBound).Scan(&baseSampledAt, &baseUp, &baseDown)
	if err == nil {
		if at := parseTime(baseSampledAt).UTC(); !at.IsZero() && at.Before(startUTC) {
			out.hasBaseline = true
			out.baselineUp = baseUp
			out.baselineDown = baseDown
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		s.recordHistoryError(err)
	}

	var hourlyFloor time.Time
	needHourlyPoints := rawFloor.IsZero() || rawFloor.After(startUTC)
	if !out.hasBaseline || needHourlyPoints {
		var hourlyFloorText sql.NullString
		if err := historyDB.QueryRowContext(ctx, `select min(bucket_start) from server_metric_hourly where server_id=? and (traffic_upload_last>0 or traffic_download_last>0)`, serverID).Scan(&hourlyFloorText); err != nil {
			s.recordHistoryError(err)
		} else if hourlyFloorText.Valid && hourlyFloorText.String != "" {
			hourlyFloor = parseTime(hourlyFloorText.String).UTC()
		}

		if needHourlyPoints {
			hourlyUpper := endUTC
			if !rawFloor.IsZero() && rawFloor.Before(hourlyUpper) {
				hourlyUpper = rawFloor
			}
			minBucket := startUTC.Truncate(time.Hour).Format("2006-01-02T15:04:05Z")
			maxBucket := hourlyUpper.Truncate(time.Hour).Format("2006-01-02T15:04:05Z")
			rows, err := historyDB.QueryContext(ctx, `select bucket_start, last_sampled_at, traffic_upload_last, traffic_download_last
				from server_metric_hourly
				where server_id=? and bucket_start>=? and bucket_start<=? and (traffic_upload_last>0 or traffic_download_last>0)
				order by bucket_start asc`, serverID, minBucket, maxBucket)
			if err != nil {
				s.recordHistoryError(err)
			} else {
				for rows.Next() {
					var bucketStart, lastSampled string
					var up, down uint64
					if scanErr := rows.Scan(&bucketStart, &lastSampled, &up, &down); scanErr != nil {
						s.recordHistoryError(scanErr)
						break
					}
					at := parseMetricHistoryTimestamp(lastSampled, bucketStart, false)
					if at.IsZero() || at.Before(startUTC) || !at.Before(hourlyUpper) {
						continue
					}
					out.points = append(out.points, serverTrafficSamplePoint{at: at, up: up, down: down})
				}
				_ = rows.Close()
			}
		}

		if !out.hasBaseline {
			startHour := startUTC.Truncate(time.Hour).Format("2006-01-02T15:04:05Z")
			rows, err := historyDB.QueryContext(ctx, `select bucket_start, last_sampled_at, traffic_upload_last, traffic_download_last
				from server_metric_hourly
				where server_id=? and bucket_start<=? and (traffic_upload_last>0 or traffic_download_last>0)
				order by bucket_start desc limit 2`, serverID, startHour)
			if err != nil {
				s.recordHistoryError(err)
			} else {
				for rows.Next() {
					var bucketStart, lastSampled string
					var up, down uint64
					if scanErr := rows.Scan(&bucketStart, &lastSampled, &up, &down); scanErr != nil {
						s.recordHistoryError(scanErr)
						break
					}
					at := parseMetricHistoryTimestamp(lastSampled, bucketStart, false)
					if !at.IsZero() && at.Before(startUTC) {
						out.hasBaseline = true
						out.baselineUp = up
						out.baselineDown = down
						break
					}
				}
				_ = rows.Close()
			}
		}
	}

	dailyUpper := endUTC
	if !rawFloor.IsZero() && rawFloor.Before(dailyUpper) {
		dailyUpper = rawFloor
	}
	if !hourlyFloor.IsZero() && hourlyFloor.Before(dailyUpper) {
		dailyUpper = hourlyFloor
	}
	needDailyPoints := (rawFloor.IsZero() && hourlyFloor.IsZero()) || dailyUpper.After(startUTC)
	if !out.hasBaseline || needDailyPoints {
		if needDailyPoints {
			minDay := startUTC.Format("2006-01-02")
			maxDay := dailyUpper.Format("2006-01-02")
			rows, err := historyDB.QueryContext(ctx, `select bucket_start, last_sampled_at, traffic_upload_last, traffic_download_last
				from server_metric_daily
				where server_id=? and bucket_start>=? and bucket_start<=? and (traffic_upload_last>0 or traffic_download_last>0)
				order by bucket_start asc`, serverID, minDay, maxDay)
			if err != nil {
				s.recordHistoryError(err)
			} else {
				for rows.Next() {
					var bucketStart, lastSampled string
					var up, down uint64
					if scanErr := rows.Scan(&bucketStart, &lastSampled, &up, &down); scanErr != nil {
						s.recordHistoryError(scanErr)
						break
					}
					at := parseMetricHistoryTimestamp(lastSampled, bucketStart, true)
					if at.IsZero() || at.Before(startUTC) || !at.Before(dailyUpper) {
						continue
					}
					out.points = append(out.points, serverTrafficSamplePoint{at: at, up: up, down: down})
				}
				_ = rows.Close()
			}
		}

		if !out.hasBaseline {
			startDay := startUTC.Format("2006-01-02")
			rows, err := historyDB.QueryContext(ctx, `select bucket_start, last_sampled_at, traffic_upload_last, traffic_download_last
				from server_metric_daily
				where server_id=? and bucket_start<=? and (traffic_upload_last>0 or traffic_download_last>0)
				order by bucket_start desc limit 2`, serverID, startDay)
			if err != nil {
				s.recordHistoryError(err)
			} else {
				for rows.Next() {
					var bucketStart, lastSampled string
					var up, down uint64
					if scanErr := rows.Scan(&bucketStart, &lastSampled, &up, &down); scanErr != nil {
						s.recordHistoryError(scanErr)
						break
					}
					at := parseMetricHistoryTimestamp(lastSampled, bucketStart, true)
					if !at.IsZero() && at.Before(startUTC) {
						out.hasBaseline = true
						out.baselineUp = up
						out.baselineDown = down
						break
					}
				}
				_ = rows.Close()
			}
		}
	}

	if len(out.points) > 1 {
		sort.SliceStable(out.points, func(i, j int) bool {
			return out.points[i].at.Before(out.points[j].at)
		})
	}
	return out
}

func sumServerProxyTrafficTx(ctx context.Context, db serverLifecycleDB, serverID int64, start, end time.Time) (uint64, uint64, error) {
	var up, down int64
	if err := db.QueryRowContext(ctx, `select coalesce(sum(upload_bytes),0), coalesce(sum(download_bytes),0)
		from traffic_stats
		where server_id=? and created_at>=? and created_at<?`,
		serverID, formatTrafficWindowBoundUTC(start), formatTrafficWindowBoundUTC(end)).Scan(&up, &down); err != nil {
		return 0, 0, err
	}
	if up < 0 {
		up = 0
	}
	if down < 0 {
		down = 0
	}
	return uint64(up), uint64(down), nil
}

func recalculateServerTrafficTx(ctx context.Context, db serverLifecycleDB, serverID int64, window model.ServerTrafficWindow, history serverMetricTrafficHistory, previousUpdatedAt *time.Time) (uint64, uint64, uint64, uint64, error) {
	if serverID <= 0 {
		return 0, 0, 0, 0, errors.New("server id required")
	}
	if window.Key == "" || window.Start.IsZero() || window.End.IsZero() {
		return 0, 0, 0, 0, errors.New("traffic window required")
	}
	var currentUp, currentDown uint64
	var lastReported, updatedAt sql.NullString
	err := db.QueryRowContext(ctx, `select traffic_upload_bytes, traffic_download_bytes, last_reported_at, updated_at from server_telemetry where server_id=?`, serverID).Scan(&currentUp, &currentDown, &lastReported, &updatedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, 0, 0, err
	}
	effectiveUpdatedAt := previousUpdatedAt
	if effectiveUpdatedAt == nil {
		effectiveUpdatedAt = parseNullTime(updatedAt)
	}
	hostUp, hostDown := recalculateServerHostTraffic(history, currentUp, currentDown, parseNullTime(lastReported), effectiveUpdatedAt, window)
	proxyUp, proxyDown, err := sumServerProxyTrafficTx(ctx, db, serverID, window.Start, window.End)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.ExecContext(ctx, `update server_telemetry
		set period_key=?, period_start=?, period_end=?,
			traffic_upload_bytes=?, traffic_download_bytes=?,
			proxy_period_key=?, proxy_upload_bytes=?, proxy_download_bytes=?,
			updated_at=?
		where server_id=?`,
		window.Key, window.Start.UTC().Format(time.RFC3339Nano), window.End.UTC().Format(time.RFC3339Nano),
		hostUp, hostDown,
		window.Key, proxyUp, proxyDown,
		ts, serverID); err != nil {
		return 0, 0, 0, 0, err
	}
	return hostUp, hostDown, proxyUp, proxyDown, nil
}
