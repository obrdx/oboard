package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const (
	trafficHourKeyLayout            = "2006-01-02T15:00:00Z"
	trafficHourPrefixLayout         = "2006-01-02T15"
	TrafficHourlyBackfillBatchHours = 6
)

// TrafficHourBucket is accepted user traffic summed over one UTC hour.
type TrafficHourBucket struct {
	HourStart time.Time
	Upload    int64
	Download  int64
}

// TrafficHourlyState describes incremental rollup coverage over traffic_stats.
// When BackfillComplete is true, traffic_hourly covers all UTC hours.
// Otherwise traffic_hourly is authoritative for every UTC hour >= CoveredFrom
// (when non-zero), and older ranges fall back to traffic_stats.
type TrafficHourlyState struct {
	CoveredFrom      time.Time
	BackfillComplete bool
	UpdatedAt        time.Time
}

// TrafficHourlyBackfillResult reports one bounded historical backfill step.
type TrafficHourlyBackfillResult struct {
	HoursProcessed int
	BucketsWritten int
	CoveredFrom    time.Time
	Complete       bool
	Duration       time.Duration
}

// UserPeriodTraffic is one user's usage in their current traffic period.
type UserPeriodTraffic struct {
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	Nickname   string `json:"nickname,omitempty"`
	Upload     int64  `json:"upload_bytes"`
	Download   int64  `json:"download_bytes"`
	LimitBytes int64  `json:"traffic_limit_bytes"`
}

func formatTrafficHourKey(at time.Time) string {
	return at.UTC().Truncate(time.Hour).Format(trafficHourKeyLayout)
}

func formatTrafficHourPrefix(at time.Time) string {
	return at.UTC().Truncate(time.Hour).Format(trafficHourPrefixLayout)
}

func parseTrafficHourPrefix(raw string) (time.Time, bool) {
	if len(raw) < len(trafficHourPrefixLayout) {
		return time.Time{}, false
	}
	t, err := time.Parse(trafficHourPrefixLayout, raw[:len(trafficHourPrefixLayout)])
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func (s *Store) migrateTrafficHourly(ctx context.Context) error {
	for _, stmt := range []string{
		`create table if not exists traffic_hourly (
			utc_hour text primary key,
			upload_bytes integer not null default 0,
			download_bytes integer not null default 0,
			updated_at text not null
		)`,
		`create table if not exists traffic_hourly_state (
			id integer primary key check(id=1),
			covered_from_hour text not null default '',
			backfill_complete integer not null default 0,
			updated_at text not null
		)`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	hasCreatedIndex, err := s.indexExistsIn(ctx, s.db, "idx_traffic_stats_created")
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var existing int
	if err := tx.QueryRowContext(ctx, `select count(*) from traffic_hourly_state where id=1`).Scan(&existing); err != nil {
		return err
	}
	if existing == 0 {
		latest, err := latestTrafficStatsCreatedAtTx(ctx, tx, hasCreatedIndex, "")
		if err != nil {
			return err
		}
		ts := now()
		if latest == "" {
			if _, err := tx.ExecContext(ctx, `insert into traffic_hourly_state(id,covered_from_hour,backfill_complete,updated_at) values(1,'',1,?)`, ts); err != nil {
				return err
			}
		} else {
			coveredFrom := ""
			if latestHour, ok := parseTrafficHourPrefix(latest); ok {
				coveredFrom = formatTrafficHourKey(latestHour.Add(time.Hour))
			}
			if _, err := tx.ExecContext(ctx, `insert into traffic_hourly_state(id,covered_from_hour,backfill_complete,updated_at) values(1,?,0,?)`, coveredFrom, ts); err != nil {
				return err
			}
		}
	}

	for _, name := range []string{
		"traffic_hourly_on_stats_insert",
		"traffic_hourly_on_stats_delete",
	} {
		if _, err := tx.ExecContext(ctx, `drop trigger if exists `+name); err != nil {
			return err
		}
	}
	triggers := []string{
		`create trigger traffic_hourly_on_stats_insert after insert on traffic_stats
when (new.upload_bytes <> 0 or new.download_bytes <> 0)
	and length(new.created_at) >= 13
	and exists (
		select 1 from traffic_hourly_state
		where id = 1
			and (backfill_complete = 1
				or (covered_from_hour <> '' and new.created_at >= substr(covered_from_hour, 1, 13)))
	)
begin
	insert into traffic_hourly(utc_hour, upload_bytes, download_bytes, updated_at)
	values(substr(new.created_at, 1, 13) || ':00:00Z', new.upload_bytes, new.download_bytes, new.created_at)
	on conflict(utc_hour) do update set
		upload_bytes = traffic_hourly.upload_bytes + excluded.upload_bytes,
		download_bytes = traffic_hourly.download_bytes + excluded.download_bytes,
		updated_at = excluded.updated_at;
end`,
		`create trigger traffic_hourly_on_stats_delete after delete on traffic_stats
when (old.upload_bytes <> 0 or old.download_bytes <> 0)
	and length(old.created_at) >= 13
	and exists (
		select 1 from traffic_hourly_state
		where id = 1
			and (backfill_complete = 1
				or (covered_from_hour <> '' and old.created_at >= substr(covered_from_hour, 1, 13)))
	)
begin
	update traffic_hourly
	set upload_bytes = upload_bytes - old.upload_bytes,
		download_bytes = download_bytes - old.download_bytes,
		updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
	where utc_hour = substr(old.created_at, 1, 13) || ':00:00Z';
	delete from traffic_hourly
	where utc_hour = substr(old.created_at, 1, 13) || ':00:00Z'
		and upload_bytes = 0 and download_bytes = 0;
end`,
	}
	for _, stmt := range triggers {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const trafficISOTimestampGlob = "[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]*"

func latestTrafficStatsCreatedAtTx(ctx context.Context, tx *sql.Tx, hasCreatedIndex bool, beforePrefix string) (string, error) {
	upper := "9999-12-32"
	if beforePrefix != "" {
		upper = beforePrefix
	}
	if hasCreatedIndex {
		var createdAt string
		err := tx.QueryRowContext(ctx, `select created_at from traffic_stats
			where created_at >= '0000' and created_at < ?
				and length(created_at) >= 13
				and created_at glob ?
				and exists (select 1 from servers srv where srv.id = traffic_stats.server_id)
			order by created_at desc
			limit 1`, upper, trafficISOTimestampGlob).Scan(&createdAt)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return createdAt, err
	}
	serverIDs, err := queryInt64sTx(ctx, tx, `select id from servers`)
	if err != nil {
		return "", err
	}
	best := ""
	for _, serverID := range serverIDs {
		var createdAt string
		err := tx.QueryRowContext(ctx, `select created_at from traffic_stats
			where server_id = ? and created_at >= '0000' and created_at < ? and length(created_at) >= 13 and created_at glob ?
			order by created_at desc
			limit 1`, serverID, upper, trafficISOTimestampGlob).Scan(&createdAt)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return "", err
		}
		if createdAt > best {
			best = createdAt
		}
	}
	return best, nil
}

func hasEarlierTrafficStatsTx(ctx context.Context, tx *sql.Tx, hasCreatedIndex bool, beforePrefix string) (bool, error) {
	createdAt, err := latestTrafficStatsCreatedAtTx(ctx, tx, hasCreatedIndex, beforePrefix)
	return createdAt != "", err
}

// TrafficHourlyState reads the current hourly rollup backfill watermark.
func (s *Store) TrafficHourlyState(ctx context.Context) (TrafficHourlyState, error) {
	var state TrafficHourlyState
	var coveredRaw, updatedRaw string
	var complete int
	err := s.db.QueryRowContext(ctx, `select covered_from_hour, backfill_complete, updated_at from traffic_hourly_state where id=1`).Scan(&coveredRaw, &complete, &updatedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	state.BackfillComplete = complete != 0
	if coveredRaw != "" {
		if parsed, err := time.Parse(trafficHourKeyLayout, coveredRaw); err == nil {
			state.CoveredFrom = parsed.UTC()
		}
	}
	state.UpdatedAt = parseTime(updatedRaw)
	return state, nil
}

// BackfillTrafficHourlyBatch aggregates up to maxHours of uncovered historical
// traffic_stats rows into traffic_hourly, working newest-first so the 30-day
// dashboard window converges first.
func (s *Store) BackfillTrafficHourlyBatch(ctx context.Context, maxHours int) (result TrafficHourlyBackfillResult, err error) {
	started := time.Now()
	defer func() { result.Duration = time.Since(started) }()
	if maxHours <= 0 {
		maxHours = TrafficHourlyBackfillBatchHours
	}
	hasCreatedIndex, err := s.indexExistsIn(ctx, s.db, "idx_traffic_stats_created")
	if err != nil {
		return result, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()

	var coveredRaw string
	var completeInt int
	err = tx.QueryRowContext(ctx, `select covered_from_hour, backfill_complete from traffic_hourly_state where id=1`).Scan(&coveredRaw, &completeInt)
	if errors.Is(err, sql.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if completeInt != 0 {
		result.Complete = true
		return result, nil
	}
	beforePrefix := ""
	if coveredRaw != "" {
		coveredFrom, parseErr := time.Parse(trafficHourKeyLayout, coveredRaw)
		if parseErr != nil {
			return result, parseErr
		}
		beforePrefix = formatTrafficHourPrefix(coveredFrom)
	}
	latestRaw, err := latestTrafficStatsCreatedAtTx(ctx, tx, hasCreatedIndex, beforePrefix)
	if err != nil {
		return result, err
	}
	ts := now()
	if latestRaw == "" {
		if _, err := tx.ExecContext(ctx, `update traffic_hourly_state set covered_from_hour='', backfill_complete=1, updated_at=? where id=1`, ts); err != nil {
			return result, err
		}
		if err := tx.Commit(); err != nil {
			return result, err
		}
		result.Complete = true
		return result, nil
	}
	latestHour, ok := parseTrafficHourPrefix(latestRaw)
	if !ok {
		return result, errors.New("invalid traffic_stats timestamp during hourly backfill")
	}
	batchEndHour := latestHour.Add(time.Hour)
	batchStartHour := latestHour.Add(-time.Duration(maxHours-1) * time.Hour)
	minHour := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
	if batchStartHour.Before(minHour) {
		batchStartHour = minHour
	}
	batchStartKey := formatTrafficHourKey(batchStartHour)
	if coveredRaw != "" {
		if _, err := tx.ExecContext(ctx, `delete from traffic_hourly where utc_hour >= ? and utc_hour < ?`, batchStartKey, coveredRaw); err != nil {
			return result, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `delete from traffic_hourly where utc_hour >= ?`, batchStartKey); err != nil {
			return result, err
		}
	}
	startPrefix := formatTrafficHourPrefix(batchStartHour)
	endPrefix := formatTrafficHourPrefix(batchEndHour)
	res, err := tx.ExecContext(ctx, `insert into traffic_hourly(utc_hour, upload_bytes, download_bytes, updated_at)
		select substr(created_at, 1, 13) || ':00:00Z', coalesce(sum(upload_bytes), 0), coalesce(sum(download_bytes), 0), ?
		from traffic_stats
		where server_id in (select id from servers)
			and created_at >= ? and created_at < ?
			and length(created_at) >= 13
		group by substr(created_at, 1, 13)
		having coalesce(sum(upload_bytes), 0) <> 0 or coalesce(sum(download_bytes), 0) <> 0`, ts, startPrefix, endPrefix)
	if err != nil {
		return result, err
	}
	written, _ := res.RowsAffected()

	hasMore, err := hasEarlierTrafficStatsTx(ctx, tx, hasCreatedIndex, startPrefix)
	if err != nil {
		return result, err
	}
	if !hasMore {
		if _, err := tx.ExecContext(ctx, `update traffic_hourly_state set covered_from_hour='', backfill_complete=1, updated_at=? where id=1`, ts); err != nil {
			return result, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `update traffic_hourly_state set covered_from_hour=?, backfill_complete=0, updated_at=? where id=1`, batchStartKey, ts); err != nil {
			return result, err
		}
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	result.HoursProcessed = maxHours
	result.BucketsWritten = int(written)
	result.CoveredFrom = batchStartHour
	result.Complete = !hasMore
	return result, nil
}

// pruneEmptyTrafficHourly removes zero-total rollup rows left behind after
// retention pruning drains expired traffic_stats buckets.
func (s *Store) pruneEmptyTrafficHourly(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `delete from traffic_hourly where upload_bytes = 0 and download_bytes = 0`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// TrafficHourly sums accepted traffic per UTC hour since the given time.
// Covered whole hours come directly from traffic_hourly; uncovered historical
// ranges (while backfill is catching up) and any partial leading hour fall back
// to traffic_stats inside the same read-only snapshot.
func (s *Store) TrafficHourly(ctx context.Context, since time.Time) ([]TrafficHourBucket, error) {
	sinceUTC := since.UTC()
	firstWholeHour := sinceUTC.Truncate(time.Hour)
	partialFirstHour := !sinceUTC.Equal(firstWholeHour)
	rollupSince := firstWholeHour
	if partialFirstHour {
		rollupSince = firstWholeHour.Add(time.Hour)
	}
	var out []TrafficHourBucket
	err := s.WithReadSnapshot(ctx, func(snapCtx context.Context) error {
		state, stateErr := s.TrafficHourlyState(snapCtx)
		if stateErr != nil {
			return stateErr
		}
		if !state.BackfillComplete && state.CoveredFrom.IsZero() {
			raw, rawErr := s.trafficHourlyRawRange(snapCtx, sinceUTC, time.Time{})
			if rawErr != nil {
				return rawErr
			}
			out = raw
			return nil
		}
		if state.BackfillComplete || !state.CoveredFrom.After(rollupSince) {
			if partialFirstHour {
				head, headErr := s.trafficHourlyRawRange(snapCtx, sinceUTC, rollupSince)
				if headErr != nil {
					return headErr
				}
				out = append(out, head...)
			}
			tail, tailErr := s.trafficHourlyRollup(snapCtx, rollupSince)
			if tailErr != nil {
				return tailErr
			}
			out = append(out, tail...)
			return nil
		}
		head, headErr := s.trafficHourlyRawRange(snapCtx, sinceUTC, state.CoveredFrom)
		if headErr != nil {
			return headErr
		}
		tail, tailErr := s.trafficHourlyRollup(snapCtx, state.CoveredFrom)
		if tailErr != nil {
			return tailErr
		}
		out = append(head, tail...)
		return nil
	})
	return out, err
}

func (s *Store) trafficHourlyRollup(ctx context.Context, sinceHour time.Time) ([]TrafficHourBucket, error) {
	rows, err := s.db.QueryContext(ctx, `select utc_hour, upload_bytes, download_bytes
		from traffic_hourly
		where utc_hour >= ? and (upload_bytes <> 0 or download_bytes <> 0)
		order by utc_hour`, formatTrafficHourKey(sinceHour))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficHourBucket
	for rows.Next() {
		var hour string
		var item TrafficHourBucket
		if err := rows.Scan(&hour, &item.Upload, &item.Download); err != nil {
			return nil, err
		}
		start, err := time.Parse(trafficHourKeyLayout, strings.TrimSpace(hour))
		if err != nil {
			continue
		}
		item.HourStart = start.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) trafficHourlyRaw(ctx context.Context, since time.Time) ([]TrafficHourBucket, error) {
	return s.trafficHourlyRawRange(ctx, since.UTC(), time.Time{})
}

func (s *Store) trafficHourlyRawRange(ctx context.Context, sinceUTC, beforeHour time.Time) ([]TrafficHourBucket, error) {
	lowerBound := sinceUTC.Format("2006-01-02T15:04:05.000000000Z")
	query := `select substr(created_at,1,13) as hour, coalesce(sum(upload_bytes),0), coalesce(sum(download_bytes),0)
		from traffic_stats
		where server_id in (select id from servers) and created_at >= ? and julianday(created_at) >= julianday(?)`
	args := []any{lowerBound, sinceUTC.Format(time.RFC3339Nano)}
	if !beforeHour.IsZero() {
		query += ` and created_at < ?`
		args = append(args, formatTrafficHourPrefix(beforeHour))
	}
	query += ` group by hour having coalesce(sum(upload_bytes),0) <> 0 or coalesce(sum(download_bytes),0) <> 0 order by hour`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrafficHourBucket
	for rows.Next() {
		var hour string
		var item TrafficHourBucket
		if err := rows.Scan(&hour, &item.Upload, &item.Download); err != nil {
			return nil, err
		}
		start, err := time.Parse(trafficHourPrefixLayout, hour)
		if err != nil {
			continue
		}
		item.HourStart = start.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

const latestUserPeriodTrafficSQL = `select p.user_id, p.upload_bytes, p.download_bytes, p.traffic_limit_bytes
	from (
		select user_id, upload_bytes, download_bytes, traffic_limit_bytes,
			row_number() over (partition by user_id order by started_at desc) as rn
		from traffic_periods
	) p where p.rn = 1 and p.upload_bytes + p.download_bytes > 0`

// CountActiveUserPeriodTraffic returns how many users have any traffic in their
// current period.
func (s *Store) CountActiveUserPeriodTraffic(ctx context.Context) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, `select count(*) from (`+latestUserPeriodTrafficSQL+`)`).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// ListTopUserPeriodTraffic returns the users with the most traffic in their
// current period, highest first.
func (s *Store) ListTopUserPeriodTraffic(ctx context.Context, limit int) ([]UserPeriodTraffic, error) {
	if limit <= 0 {
		limit = 8
	}
	rows, err := s.db.QueryContext(ctx, `select u.id, u.username, u.nickname, l.upload_bytes, l.download_bytes, l.traffic_limit_bytes
		from (`+latestUserPeriodTrafficSQL+`) l join users u on u.id = l.user_id
		order by l.upload_bytes + l.download_bytes desc, u.id
		limit ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserPeriodTraffic{}
	for rows.Next() {
		var item UserPeriodTraffic
		if err := rows.Scan(&item.UserID, &item.Username, &item.Nickname, &item.Upload, &item.Download, &item.LimitBytes); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
