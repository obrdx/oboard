package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const trafficStreamHeartbeatTouchInterval = 3 * time.Minute

const (
	trafficAcceptAccepted      = "accepted"
	trafficAcceptDuplicate     = "duplicate"
	trafficAcceptCovered       = "covered"
	trafficAcceptGap           = "checkpoint_gap"
	trafficAcceptOverlap       = "checkpoint_overlap"
	trafficAcceptEpochConflict = "epoch_conflict"
	trafficAcceptRejected      = "rejected"

	trafficStreamHealthy         = "healthy"
	trafficStreamStale           = "stale"
	trafficLeaseActive           = "active"
	trafficLeaseExpiredUnsettled = "expired_unsettled"
)

type TrafficLedgerCommit struct {
	ServerID        int64
	AgentInstanceID string
	// Periods is keyed by TrafficLedgerPeriodKey(user_id, resolved_period_key).
	// A single batch may span a period boundary, so user_id alone is not enough.
	Periods map[string]model.TrafficPeriod
	Streams []model.TrafficStreamObservation
	Reports []model.TrafficReport
}

type TrafficLedgerResult struct {
	StreamCheckpoints []model.TrafficStreamCheckpoint
	AcceptedReports   []model.TrafficAcceptedReport
	// ProxyTraffic is the server's proxy counter after this commit; nil when
	// the commit accepted no bytes.
	ProxyTraffic *ServerProxyTraffic
}

// TrafficLedgerPeriodKey identifies one user billing window inside a ledger batch.
func TrafficLedgerPeriodKey(userID int64, periodKey string) string {
	return strconv.FormatInt(userID, 10) + "\x00" + strings.TrimSpace(periodKey)
}

// TrafficPeriods builds the commit Periods map from one or more windows.
func TrafficPeriods(periods ...model.TrafficPeriod) map[string]model.TrafficPeriod {
	out := make(map[string]model.TrafficPeriod, len(periods))
	for _, period := range periods {
		if period.UserID <= 0 || strings.TrimSpace(period.PeriodKey) == "" {
			continue
		}
		out[TrafficLedgerPeriodKey(period.UserID, period.PeriodKey)] = period
	}
	return out
}

func (commit TrafficLedgerCommit) periodFor(userID int64, periodKey string) model.TrafficPeriod {
	if len(commit.Periods) == 0 {
		return model.TrafficPeriod{}
	}
	return commit.Periods[TrafficLedgerPeriodKey(userID, periodKey)]
}

func (s *Store) migrateTrafficLedgerV2(ctx context.Context) error {
	reportColumns := []struct{ name, sql string }{
		{"protocol_version", `alter table traffic_reports add column protocol_version integer not null default 1`},
		{"counter_source", `alter table traffic_reports add column counter_source text not null default ''`},
		{"stream_id", `alter table traffic_reports add column stream_id text not null default ''`},
		{"counter_epoch", `alter table traffic_reports add column counter_epoch text not null default ''`},
		{"from_upload_bytes", `alter table traffic_reports add column from_upload_bytes integer not null default 0`},
		{"to_upload_bytes", `alter table traffic_reports add column to_upload_bytes integer not null default 0`},
		{"from_download_bytes", `alter table traffic_reports add column from_download_bytes integer not null default 0`},
		{"to_download_bytes", `alter table traffic_reports add column to_download_bytes integer not null default 0`},
		{"accept_status", `alter table traffic_reports add column accept_status text not null default ''`},
	}
	for _, column := range reportColumns {
		if err := s.ensureColumn(ctx, "traffic_reports", column.name, column.sql); err != nil {
			return err
		}
	}
	leaseColumns := []struct{ name, sql string }{
		{"lease_revision", `alter table traffic_leases add column lease_revision integer not null default 1`},
		{"state", `alter table traffic_leases add column state text not null default 'active'`},
		{"issued_at", `alter table traffic_leases add column issued_at text not null default ''`},
		{"last_synced_at", `alter table traffic_leases add column last_synced_at text not null default ''`},
		{"valid_until", `alter table traffic_leases add column valid_until text not null default ''`},
		{"released_at", `alter table traffic_leases add column released_at text`},
	}
	for _, column := range leaseColumns {
		if err := s.ensureColumn(ctx, "traffic_leases", column.name, column.sql); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, `create table if not exists traffic_counter_streams (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, counter_source text not null, stream_id text not null, counter_epoch text not null, period_key text not null, inbound_id integer not null default 0, path_id integer not null default 0, accepted_upload_bytes integer not null default 0, accepted_download_bytes integer not null default 0, status text not null default 'healthy', last_error text not null default '', agent_instance_id text not null default '', first_seen_at text not null, last_seen_at text not null, updated_at text not null, unique(server_id,counter_source,stream_id,counter_epoch,period_key))`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create index if not exists idx_traffic_counter_streams_lookup on traffic_counter_streams(server_id,user_id,period_key,last_seen_at)`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create table if not exists traffic_reconciliation_events (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, source text not null default '', stream_id text not null default '', counter_epoch text not null default '', period_key text not null default '', kind text not null, detail text not null default '', created_at text not null, resolved_at text)`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create index if not exists idx_traffic_reconciliation_open on traffic_reconciliation_events(user_id,server_id,created_at desc)`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `drop index if exists idx_traffic_reports_v2_range`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create unique index if not exists idx_traffic_reports_range on traffic_reports(server_id, counter_source, stream_id, counter_epoch, period_key, from_upload_bytes, to_upload_bytes, from_download_bytes, to_download_bytes) where stream_id <> ''`); err != nil {
		return err
	}
	return s.migrateTrafficTail(ctx)
}

func (s *Store) migrateTrafficTail(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `create table if not exists traffic_tail_streams (
		id integer primary key autoincrement,
		server_id integer not null,
		user_id integer not null,
		counter_source text not null,
		stream_id text not null,
		counter_epoch text not null,
		period_key text not null,
		inbound_id integer not null default 0,
		path_id integer not null default 0,
		accepted_upload_bytes integer not null default 0,
		accepted_download_bytes integer not null default 0,
		captured_at text not null,
		unique(server_id, user_id, counter_source, stream_id, counter_epoch, period_key)
	)`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create index if not exists idx_traffic_tail_streams_lookup on traffic_tail_streams(server_id, user_id, stream_id)`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `drop trigger if exists traffic_tail_on_user_delete`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `create trigger traffic_tail_on_user_delete before delete on users
begin
	insert or ignore into traffic_tail_streams(
		server_id, user_id, counter_source, stream_id, counter_epoch, period_key,
		inbound_id, path_id, accepted_upload_bytes, accepted_download_bytes, captured_at
	)
	select server_id, user_id, counter_source, stream_id, counter_epoch, period_key,
		inbound_id, path_id, accepted_upload_bytes, accepted_download_bytes, datetime('now')
	from traffic_counter_streams where user_id = old.id;
end`)
	return err
}

func (s *Store) HasTrafficCounterStream(ctx context.Context, serverID, userID int64, streamID string) (bool, error) {
	streamID = strings.TrimSpace(streamID)
	if serverID <= 0 || userID <= 0 || streamID == "" {
		return false, nil
	}
	var found int
	err := s.db.QueryRowContext(ctx, `select 1 from traffic_counter_streams where server_id=? and user_id=? and stream_id=? limit 1`, serverID, userID, streamID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) HasTrafficTailStream(ctx context.Context, serverID, userID int64, streamID string) (bool, error) {
	streamID = strings.TrimSpace(streamID)
	if serverID <= 0 || userID <= 0 || streamID == "" {
		return false, nil
	}
	var found int
	err := s.db.QueryRowContext(ctx, `select 1 from traffic_tail_streams where server_id=? and user_id=? and stream_id=? limit 1`, serverID, userID, streamID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) GetTrafficLease(ctx context.Context, serverID, userID int64, periodKey string) (model.TrafficLease, error) {
	var item model.TrafficLease
	var issued, synced, validUntil, released, updated sql.NullString
	err := s.db.QueryRowContext(ctx, `select id,server_id,user_id,period_key,lease_bytes,consumed_bytes,coalesce(lease_revision,1),coalesce(nullif(state,''),'active'),issued_at,last_synced_at,valid_until,released_at,updated_at from traffic_leases where server_id=? and user_id=? and period_key=?`, serverID, userID, periodKey).Scan(&item.ID, &item.ServerID, &item.UserID, &item.PeriodKey, &item.LeaseBytes, &item.ConsumedBytes, &item.LeaseRevision, &item.State, &issued, &synced, &validUntil, &released, &updated)
	if err != nil {
		return model.TrafficLease{}, err
	}
	item.IssuedAt = parseTime(issued.String)
	item.LastSyncedAt = parseTime(synced.String)
	if validUntil.Valid && strings.TrimSpace(validUntil.String) != "" {
		t := parseTime(validUntil.String)
		item.ValidUntil = &t
	}
	if released.Valid && strings.TrimSpace(released.String) != "" {
		t := parseTime(released.String)
		item.ReleasedAt = &t
	}
	item.UpdatedAt = parseTime(updated.String)
	return item, nil
}

type trafficTx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) trafficRow
}

func (s *Store) CommitTrafficLedger(ctx context.Context, commit TrafficLedgerCommit) (result TrafficLedgerResult, returnErr error) {
	started := time.Now()
	sample := ledgerSample{at: started, reports: int64(len(commit.Reports)), streams: int64(len(commit.Streams))}
	defer func() {
		sample.durations[ledgerTotal] = time.Since(started)
		sample.failed = returnErr != nil
		sample.timeout = errors.Is(returnErr, context.DeadlineExceeded)
		sample.canceled = errors.Is(returnErr, context.Canceled)
		s.databaseMetrics.observeLedger(sample)
	}()
	if commit.ServerID <= 0 {
		return result, errors.New("server id is required")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	seen := map[string]model.TrafficStreamCheckpoint{}
	streamsToWrite := commit.Streams
	if len(commit.Reports) == 0 {
		if len(commit.Streams) == 0 {
			return result, nil
		}
		for _, obs := range commit.Streams {
			if strings.TrimSpace(obs.StreamID) == "" || strings.TrimSpace(obs.CounterEpoch) == "" || strings.TrimSpace(obs.PeriodKey) == "" || strings.TrimSpace(obs.Source) == "" || obs.UserID <= 0 {
				return result, errors.New("traffic stream identity is invalid")
			}
		}
		existingByKey, readErr := s.loadServerTrafficStreamsReadOnly(ctx, commit.ServerID, commit.Streams)
		if readErr == nil {
			var dirty []model.TrafficStreamObservation
			nowUTC := started.UTC()
			for _, obs := range commit.Streams {
				key := trafficStreamKey(obs.Source, obs.StreamID, obs.CounterEpoch, obs.PeriodKey)
				existing, found := existingByKey[key]
				if found && !trafficStreamObservationNeedsWrite(ctx, s, existing, obs, commit.AgentInstanceID, nowUTC) {
					seen[key] = streamCheckpoint(existing)
					continue
				}
				dirty = append(dirty, obs)
			}
			if len(dirty) == 0 {
				result.StreamCheckpoints = sortedTrafficCheckpoints(seen)
				return result, nil
			}
			streamsToWrite = dirty
		}
	}
	phase := time.Now()
	conn, err := s.db.Conn(ctx)
	sample.durations[ledgerConnection] = time.Since(phase)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	phase = time.Now()
	_, err = conn.ExecContext(ctx, `begin immediate`)
	sample.durations[ledgerBegin] = time.Since(phase)
	s.databaseMetrics.observeOperation("core", "ledger_begin", sample.durations[ledgerBegin], err)
	if err != nil {
		return result, err
	}
	committed := false
	heldAt := time.Now()
	defer func() {
		if !committed {
			rollbackAt := time.Now()
			_, rollbackErr := conn.ExecContext(context.Background(), `rollback`)
			sample.durations[ledgerRollback] = time.Since(rollbackAt)
			s.databaseMetrics.observeOperation("core", "ledger_rollback", sample.durations[ledgerRollback], rollbackErr)
			if rollbackErr != nil {
				returnErr = errors.Join(returnErr, rollbackErr)
			}
		}
		if sample.durations[ledgerHold] == 0 {
			sample.durations[ledgerHold] = time.Since(heldAt)
		}
	}()
	tx := &ledgerTx{conn: conn, sample: &sample, metrics: s.databaseMetrics, streams: map[string]model.TrafficCounterStream{}}
	stage := ledgerStream
	phase = time.Now()
	defer func() {
		if !phase.IsZero() {
			sample.durations[stage] = time.Since(phase)
		}
	}()
	ts := now()
	for _, observation := range streamsToWrite {
		checkpoint, err := upsertTrafficStreamTx(tx, ctx, commit.ServerID, commit.AgentInstanceID, observation, ts)
		if err != nil {
			return result, err
		}
		key := trafficStreamKey(observation.Source, observation.StreamID, observation.CounterEpoch, observation.PeriodKey)
		seen[key] = checkpoint
		if observation.Status == "state_corrupt" || observation.Status == "counter_regression" || observation.Status == trafficAcceptGap || observation.Status == trafficAcceptOverlap || observation.Status == trafficAcceptEpochConflict {
			echoedControllerStatus := checkpoint.Status == observation.Status &&
				(observation.Status == trafficAcceptGap || observation.Status == trafficAcceptOverlap || observation.Status == trafficAcceptEpochConflict)
			if !echoedControllerStatus {
				event := model.TrafficReconciliationEvent{
					ServerID: commit.ServerID, UserID: observation.UserID, Source: observation.Source, StreamID: observation.StreamID,
					CounterEpoch: observation.CounterEpoch, PeriodKey: observation.PeriodKey, Kind: observation.Status, Detail: observation.Status,
				}
				if err := insertTrafficReconciliationEventTx(tx, ctx, event, ts); err != nil {
					return result, err
				}
			}
			checkpoint.Status = observation.Status
			seen[key] = checkpoint
		}
	}
	sample.durations[stage] = time.Since(phase)
	stage = ledgerReport
	phase = time.Now()
	touchedPeriods := map[string]bool{}
	touchedUsers := map[int64]string{}
	structuralChanged := false
	var proxyUpload, proxyDownload int64
	var proxySpan time.Duration
	for _, report := range commit.Reports {
		accepted, checkpoint, changed, err := commitTrafficReportTx(tx, ctx, commit.ServerID, commit.AgentInstanceID, report, commit.periodFor(report.UserID, report.PeriodKey), ts)
		if err != nil {
			return result, err
		}
		if changed {
			structuralChanged = true
		}
		result.AcceptedReports = append(result.AcceptedReports, accepted)
		switch accepted.Status {
		case trafficAcceptAccepted:
			sample.accepted++
		case trafficAcceptDuplicate:
			sample.duplicate++
		case trafficAcceptCovered:
			sample.covered++
		default:
			sample.rejected++
		}
		key := trafficStreamKey(report.CounterSource, report.StreamID, report.CounterEpoch, report.PeriodKey)
		seen[key] = checkpoint
		if accepted.Status == trafficAcceptAccepted {
			proxyUpload += report.ToUploadBytes - report.FromUploadBytes
			proxyDownload += report.ToDownloadBytes - report.FromDownloadBytes
			if !report.StartedAt.IsZero() && report.EndedAt.After(report.StartedAt) {
				proxySpan = max(proxySpan, report.EndedAt.Sub(report.StartedAt))
			}
			touchedUsers[report.UserID] = report.PeriodKey
			touchedPeriods[TrafficLedgerPeriodKey(report.UserID, report.PeriodKey)] = true
			sample.users = int64(len(touchedUsers))
			sample.periods = int64(len(touchedPeriods))
		}
		if accepted.Status == trafficAcceptGap || accepted.Status == trafficAcceptOverlap || accepted.Status == trafficAcceptEpochConflict {
			if err := insertTrafficReconciliationEventTx(tx, ctx, model.TrafficReconciliationEvent{
				ServerID: commit.ServerID, UserID: report.UserID, Source: report.CounterSource, StreamID: report.StreamID,
				CounterEpoch: report.CounterEpoch, PeriodKey: report.PeriodKey, Kind: accepted.Status, Detail: accepted.Status,
			}, ts); err != nil {
				return result, err
			}
		}
	}
	sample.users = int64(len(touchedUsers))
	sample.periods = int64(len(touchedPeriods))
	sample.durations[stage] = time.Since(phase)
	stage = ledgerFinalize
	phase = time.Now()
	for userID := range touchedUsers {
		// traffic_used_bytes is a denormalized panel value, not desired-state.
		// The users UPDATE trigger must ignore this field so configuration_revision
		// and routing_cache_revision stay still.
		if _, err := tx.ExecContext(ctx, `update users set traffic_used_bytes=coalesce((select billed_upload_bytes+billed_download_bytes from traffic_periods where user_id=? order by case when julianday(started_at)<=julianday(?) then 0 else 1 end, julianday(started_at) desc, id desc limit 1),0), updated_at=? where id=?`, userID, ts, ts, userID); err != nil {
			return result, err
		}
	}
	if len(touchedUsers) > 0 {
		if err := bumpTrafficPolicyRevisionTx(tx, ctx); err != nil {
			return result, err
		}
	}
	if result.ProxyTraffic, err = recordServerProxyTrafficTx(tx, ctx, commit.ServerID, proxyUpload, proxyDownload, proxySpan, parseTime(ts)); err != nil {
		return result, err
	}
	sample.durations[stage] = time.Since(phase)
	stage = ledgerCommit
	phase = time.Now()
	_, err = conn.ExecContext(ctx, `commit`)
	s.databaseMetrics.observeOperation("core", "ledger_commit", time.Since(phase), err)
	if err != nil {
		return result, err
	}
	sample.durations[stage] = time.Since(phase)
	phase = time.Time{}
	committed = true
	if structuralChanged {
		s.trafficPolicyStructuralRevision.Add(1)
	}
	sample.durations[ledgerHold] = time.Since(heldAt)
	result.StreamCheckpoints = sortedTrafficCheckpoints(seen)
	return result, nil
}

func (s *Store) loadServerTrafficStreamsReadOnly(ctx context.Context, serverID int64, streams []model.TrafficStreamObservation) (map[string]model.TrafficCounterStream, error) {
	query := `select id,server_id,user_id,counter_source,stream_id,counter_epoch,period_key,inbound_id,path_id,accepted_upload_bytes,accepted_download_bytes,status,last_error,agent_instance_id,first_seen_at,last_seen_at,updated_at,billing_revision,billing_start_up,billing_start_down from traffic_counter_streams where server_id=?`
	args := []any{serverID}
	if len(streams) > 0 {
		epochs := make([]string, 0, 4)
		seenEpoch := make(map[string]struct{}, 4)
		periods := make([]string, 0, 4)
		seenPeriod := make(map[string]struct{}, 4)
		for _, obs := range streams {
			if _, ok := seenEpoch[obs.CounterEpoch]; !ok && obs.CounterEpoch != "" {
				seenEpoch[obs.CounterEpoch] = struct{}{}
				epochs = append(epochs, obs.CounterEpoch)
			}
			if _, ok := seenPeriod[obs.PeriodKey]; !ok && obs.PeriodKey != "" {
				seenPeriod[obs.PeriodKey] = struct{}{}
				periods = append(periods, obs.PeriodKey)
			}
		}
		if len(epochs) > 0 && len(epochs) <= 64 {
			query += ` and counter_epoch in (` + strings.TrimRight(strings.Repeat("?,", len(epochs)), ",") + `)`
			for _, e := range epochs {
				args = append(args, e)
			}
		}
		if len(periods) > 0 && len(periods) <= 64 {
			query += ` and period_key in (` + strings.TrimRight(strings.Repeat("?,", len(periods)), ",") + `)`
			for _, p := range periods {
				args = append(args, p)
			}
		}
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]model.TrafficCounterStream, 32)
	for rows.Next() {
		var item model.TrafficCounterStream
		var first, last, updated string
		if err := rows.Scan(&item.ID, &item.ServerID, &item.UserID, &item.CounterSource, &item.StreamID, &item.CounterEpoch, &item.PeriodKey, &item.InboundID, &item.PathID, &item.AcceptedUploadBytes, &item.AcceptedDownloadBytes, &item.Status, &item.LastError, &item.AgentInstanceID, &first, &last, &updated, &item.Billing.Revision, &item.Billing.Upload, &item.Billing.Download); err != nil {
			return nil, err
		}
		item.FirstSeenAt = parseTime(first)
		item.LastSeenAt = parseTime(last)
		item.UpdatedAt = parseTime(updated)
		out[trafficStreamKey(item.CounterSource, item.StreamID, item.CounterEpoch, item.PeriodKey)] = item
	}
	return out, rows.Err()
}

func (s *Store) hasTrafficPeriodTransitionReadOnly(ctx context.Context, userID int64, targetPeriodKey string) bool {
	var source string
	err := s.db.QueryRowContext(ctx, `select source_period_key from traffic_period_transitions where user_id=? and target_period_key=? limit 1`, userID, targetPeriodKey).Scan(&source)
	return err == nil && strings.TrimSpace(source) != "" && source != targetPeriodKey
}

func trafficStreamObservationNeedsWrite(ctx context.Context, s *Store, existing model.TrafficCounterStream, obs model.TrafficStreamObservation, agentInstanceID string, nowUTC time.Time) bool {
	switch obs.Status {
	case "state_corrupt", "counter_regression", trafficAcceptGap, trafficAcceptOverlap, trafficAcceptEpochConflict:
		return true
	}
	if existing.UserID != obs.UserID {
		return true
	}
	if obs.InboundID > 0 && existing.InboundID != obs.InboundID {
		return true
	}
	if obs.PathID > 0 && existing.PathID != obs.PathID {
		return true
	}
	if agentInstanceID != "" && existing.AgentInstanceID != agentInstanceID {
		return true
	}
	if existing.LastSeenAt.IsZero() || nowUTC.Sub(existing.LastSeenAt) >= trafficStreamHeartbeatTouchInterval {
		return true
	}
	if existing.AcceptedUploadBytes == 0 && existing.AcceptedDownloadBytes == 0 && s.hasTrafficPeriodTransitionReadOnly(ctx, existing.UserID, existing.PeriodKey) {
		return true
	}
	return false
}

func sortedTrafficCheckpoints(seen map[string]model.TrafficStreamCheckpoint) []model.TrafficStreamCheckpoint {
	if len(seen) == 0 {
		return nil
	}
	out := make([]model.TrafficStreamCheckpoint, 0, len(seen))
	for _, checkpoint := range seen {
		out = append(out, checkpoint)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].StreamID != out[j].StreamID {
			return out[i].StreamID < out[j].StreamID
		}
		if out[i].CounterEpoch != out[j].CounterEpoch {
			return out[i].CounterEpoch < out[j].CounterEpoch
		}
		return out[i].PeriodKey < out[j].PeriodKey
	})
	return out
}

func commitTrafficReportTx(tx trafficTx, ctx context.Context, serverID int64, agentInstanceID string, report model.TrafficReport, period model.TrafficPeriod, ts string) (model.TrafficAcceptedReport, model.TrafficStreamCheckpoint, bool, error) {
	out := model.TrafficAcceptedReport{
		ReportID: report.ReportID, StreamID: report.StreamID, CounterEpoch: report.CounterEpoch, PeriodKey: report.PeriodKey,
	}
	if strings.TrimSpace(report.ReportID) == "" || strings.TrimSpace(report.StreamID) == "" || strings.TrimSpace(report.CounterEpoch) == "" || strings.TrimSpace(report.PeriodKey) == "" || strings.TrimSpace(report.CounterSource) == "" || report.UserID <= 0 {
		out.Status = trafficAcceptRejected
		return out, model.TrafficStreamCheckpoint{}, false, nil
	}
	if report.ToUploadBytes < report.FromUploadBytes || report.ToDownloadBytes < report.FromDownloadBytes {
		out.Status = trafficAcceptRejected
		return out, model.TrafficStreamCheckpoint{}, false, nil
	}
	stream, err := loadOrCreateTrafficStreamTx(tx, ctx, serverID, agentInstanceID, report, ts)
	if err != nil {
		return out, model.TrafficStreamCheckpoint{}, false, err
	}
	out.AcceptedUpload = stream.AcceptedUploadBytes
	out.AcceptedDownload = stream.AcceptedDownloadBytes
	checkpoint := streamCheckpoint(stream)
	status := validateTrafficCheckpoint(report.FromUploadBytes, report.ToUploadBytes, report.FromDownloadBytes, report.ToDownloadBytes, stream.AcceptedUploadBytes, stream.AcceptedDownloadBytes)
	out.Status = status
	if status != trafficAcceptAccepted {
		var existingID string
		err := tx.QueryRowContext(ctx, `select report_id from traffic_reports where report_id=?`, report.ReportID).Scan(&existingID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return out, checkpoint, false, err
		}
		if existingID != "" {
			out.Status = trafficAcceptDuplicate
			return out, checkpoint, false, nil
		}
		if status == trafficAcceptCovered {
			var coveredID string
			coverErr := tx.QueryRowContext(ctx, `select report_id from traffic_reports where server_id=? and counter_source=? and stream_id=? and counter_epoch=? and period_key=? and from_upload_bytes=? and to_upload_bytes=? and from_download_bytes=? and to_download_bytes=? and stream_id<>''`, serverID, report.CounterSource, report.StreamID, report.CounterEpoch, report.PeriodKey, report.FromUploadBytes, report.ToUploadBytes, report.FromDownloadBytes, report.ToDownloadBytes).Scan(&coveredID)
			if coverErr != nil && !errors.Is(coverErr, sql.ErrNoRows) {
				return out, checkpoint, false, coverErr
			}
			out.AcceptedUpload = stream.AcceptedUploadBytes
			out.AcceptedDownload = stream.AcceptedDownloadBytes
			out.Status = trafficAcceptCovered
			return out, checkpoint, false, nil
		}
		checkpoint.Status = status
		if _, err := tx.ExecContext(ctx, `update traffic_counter_streams set status=?, last_error=?, last_seen_at=?, updated_at=? where id=?`, status, status, ts, ts, stream.ID); err != nil {
			return out, checkpoint, false, err
		}
		checkpoint.LastError = status
		stream.Status = status
		stream.LastError = status
		cacheTrafficStream(tx, stream)
		return out, checkpoint, false, nil
	}
	if !continuousBilling(stream.Billing, report) {
		out.Status = trafficAcceptRejected
		out.Reason = "billing_mismatch"
		return out, checkpoint, false, nil
	}
	bu, bd, parts, billErr := priceReport(ctx, tx, serverID, report)
	if errors.Is(billErr, errBadBilling) {
		out.Status = trafficAcceptRejected
		out.Reason = "billing_mismatch"
		return out, checkpoint, false, nil
	}
	if billErr != nil {
		return out, checkpoint, false, billErr
	}
	deltaUpload := report.ToUploadBytes - report.FromUploadBytes
	deltaDownload := report.ToDownloadBytes - report.FromDownloadBytes
	report.Upload = deltaUpload
	report.Download = deltaDownload
	if period.PeriodKey == "" {
		period.PeriodKey = report.PeriodKey
		period.UserID = report.UserID
	}
	if period.StartedAt.IsZero() {
		period.StartedAt = report.StartedAt
	}
	if period.EndsAt.IsZero() {
		period.EndsAt = report.EndedAt
	}

	if _, err := tx.ExecContext(ctx, `insert into traffic_reports(report_id,server_id,user_id,inbound_id,path_id,period_key,upload_bytes,download_bytes,started_at,ended_at,created_at,protocol_version,counter_source,stream_id,counter_epoch,from_upload_bytes,to_upload_bytes,from_download_bytes,to_download_bytes,accept_status) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, report.ReportID, serverID, report.UserID, report.InboundID, report.PathID, report.PeriodKey, deltaUpload, deltaDownload, report.StartedAt.Format(time.RFC3339Nano), report.EndedAt.Format(time.RFC3339Nano), ts, 1, report.CounterSource, report.StreamID, report.CounterEpoch, report.FromUploadBytes, report.ToUploadBytes, report.FromDownloadBytes, report.ToDownloadBytes, trafficAcceptAccepted); err != nil {
		if isUniqueConstraint(err) {
			var existingID string
			if dupErr := tx.QueryRowContext(ctx, `select report_id from traffic_reports where report_id=?`, report.ReportID).Scan(&existingID); dupErr == nil && existingID != "" {
				out.Status = trafficAcceptDuplicate
				return out, checkpoint, false, nil
			}
			out.Status = trafficAcceptCovered
			return out, checkpoint, false, nil
		}
		return out, checkpoint, false, err
	}
	rate := int64(100)
	var revision any
	if len(parts) > 0 {
		rate = parts[0].rate
		revision = parts[0].rev
	}
	if _, err := tx.ExecContext(ctx, `update traffic_reports set rate_x100=?,billing_revision=?,billed_upload_bytes=?,billed_download_bytes=? where report_id=?`, rate, revision, bu, bd, report.ReportID); err != nil {
		return out, checkpoint, false, err
	}
	for i, p := range parts {
		if _, err := tx.ExecContext(ctx, `insert into billing_segments values(?,?,?,?,?,?,?,?)`, report.ReportID, len(parts)-1-i, p.rev, p.rate, p.u, p.d, p.bu, p.bd); err != nil {
			return out, checkpoint, false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,inbound_id,upload_bytes,download_bytes,created_at) values(?,?,?,?,?,?)`, serverID, report.UserID, report.InboundID, deltaUpload, deltaDownload, ts); err != nil {
		return out, checkpoint, false, err
	}
	var prevPeriodState string
	prevPeriodErr := tx.QueryRowContext(ctx, `select state from traffic_periods where user_id=? and period_key=?`, period.UserID, period.PeriodKey).Scan(&prevPeriodState)
	if prevPeriodErr != nil && !errors.Is(prevPeriodErr, sql.ErrNoRows) {
		return out, checkpoint, false, prevPeriodErr
	}
	var nextPeriodState string
	if err := tx.QueryRowContext(ctx, `insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,billed_upload_bytes,billed_download_bytes,traffic_limit_bytes,state,updated_at) values(?,?,?,?,?,?,?,?,?,?,?) on conflict(user_id,period_key) do update set started_at=excluded.started_at, ends_at=excluded.ends_at, billed_upload_bytes=billed_upload_bytes+excluded.billed_upload_bytes,billed_download_bytes=billed_download_bytes+excluded.billed_download_bytes,traffic_limit_bytes=excluded.traffic_limit_bytes, upload_bytes=traffic_periods.upload_bytes+excluded.upload_bytes, download_bytes=traffic_periods.download_bytes+excluded.download_bytes, state=case when excluded.traffic_limit_bytes>0 and traffic_periods.billed_upload_bytes+traffic_periods.billed_download_bytes+excluded.billed_upload_bytes+excluded.billed_download_bytes>=excluded.traffic_limit_bytes then 'quota_exceeded' else 'active' end, updated_at=excluded.updated_at returning state`, period.UserID, period.PeriodKey, period.StartedAt.Format(time.RFC3339Nano), period.EndsAt.Format(time.RFC3339Nano), deltaUpload, deltaDownload, bu, bd, period.Limit, periodState(bu+bd, period.Limit), ts).Scan(&nextPeriodState); err != nil {
		return out, checkpoint, false, err
	}
	structuralChanged := errors.Is(prevPeriodErr, sql.ErrNoRows) || prevPeriodState != nextPeriodState

	if _, err := tx.ExecContext(ctx, `insert into traffic_leases(server_id,user_id,period_key,lease_bytes,consumed_bytes,updated_at) values(?,?,?,0,?,?) on conflict(server_id,user_id,period_key) do update set consumed_bytes=consumed_bytes+excluded.consumed_bytes, updated_at=excluded.updated_at`, serverID, report.UserID, report.PeriodKey, bu+bd, ts); err != nil {
		return out, checkpoint, false, err
	}
	if n := len(report.Billing); n > 0 {
		stream.Billing = report.Billing[n-1]
	}
	if _, err := tx.ExecContext(ctx, `update traffic_counter_streams set accepted_upload_bytes=?, accepted_download_bytes=?, billing_revision=?, billing_start_up=?, billing_start_down=?, status=?, last_error='', last_seen_at=?, updated_at=? where id=?`, report.ToUploadBytes, report.ToDownloadBytes, stream.Billing.Revision, stream.Billing.Upload, stream.Billing.Download, trafficStreamHealthy, ts, ts, stream.ID); err != nil {
		return out, checkpoint, false, err
	}
	out.AcceptedUpload = report.ToUploadBytes
	out.AcceptedDownload = report.ToDownloadBytes
	out.Status = trafficAcceptAccepted
	checkpoint.AcceptedUpload = report.ToUploadBytes
	checkpoint.AcceptedDownload = report.ToDownloadBytes
	checkpoint.Status = trafficStreamHealthy
	checkpoint.LastError = ""
	stream.AcceptedUploadBytes = report.ToUploadBytes
	stream.AcceptedDownloadBytes = report.ToDownloadBytes
	stream.Status = trafficStreamHealthy
	stream.LastError = ""
	cacheTrafficStream(tx, stream)
	return out, checkpoint, structuralChanged, nil
}

func validateTrafficCheckpoint(fromUp, toUp, fromDown, toDown, acceptedUp, acceptedDown int64) string {
	if toUp <= acceptedUp && toDown <= acceptedDown {
		return trafficAcceptCovered
	}
	if fromUp == acceptedUp && fromDown == acceptedDown && toUp >= fromUp && toDown >= fromDown {
		return trafficAcceptAccepted
	}
	if (fromUp < acceptedUp && acceptedUp < toUp) || (fromDown < acceptedDown && acceptedDown < toDown) {
		return trafficAcceptOverlap
	}
	if fromUp > acceptedUp || fromDown > acceptedDown {
		return trafficAcceptGap
	}
	if fromUp < acceptedUp || fromDown < acceptedDown {
		return trafficAcceptOverlap
	}
	return trafficAcceptRejected
}

func cacheTrafficStream(tx trafficTx, stream model.TrafficCounterStream) {
	if ledger, ok := tx.(*ledgerTx); ok {
		ledger.streams[trafficStreamKey(stream.CounterSource, stream.StreamID, stream.CounterEpoch, stream.PeriodKey)] = stream
	}
}

func loadOrCreateTrafficStreamTx(tx trafficTx, ctx context.Context, serverID int64, agentInstanceID string, report model.TrafficReport, ts string) (model.TrafficCounterStream, error) {
	if ledger, ok := tx.(*ledgerTx); ok {
		key := trafficStreamKey(report.CounterSource, report.StreamID, report.CounterEpoch, report.PeriodKey)
		if stream, found := ledger.streams[key]; found && stream.UserID == report.UserID && (report.InboundID == nil || *report.InboundID <= 0 || stream.InboundID == *report.InboundID) && (report.PathID == nil || *report.PathID <= 0 || stream.PathID == *report.PathID) {
			return stream, nil
		}
	}
	inboundID, pathID := optionalInt64(report.InboundID), optionalInt64(report.PathID)
	obs := model.TrafficStreamObservation{
		Source: report.CounterSource, StreamID: report.StreamID, CounterEpoch: report.CounterEpoch, PeriodKey: report.PeriodKey,
		UserID: report.UserID, InboundID: inboundID, PathID: pathID,
	}
	return upsertTrafficStreamTxReturn(tx, ctx, serverID, agentInstanceID, obs, ts)
}

func upsertTrafficStreamTx(tx trafficTx, ctx context.Context, serverID int64, agentInstanceID string, observation model.TrafficStreamObservation, ts string) (model.TrafficStreamCheckpoint, error) {
	stream, err := upsertTrafficStreamTxReturn(tx, ctx, serverID, agentInstanceID, observation, ts)
	if err != nil {
		return model.TrafficStreamCheckpoint{}, err
	}
	return streamCheckpoint(stream), nil
}

func upsertTrafficStreamTxReturn(tx trafficTx, ctx context.Context, serverID int64, agentInstanceID string, observation model.TrafficStreamObservation, ts string) (model.TrafficCounterStream, error) {
	var stream model.TrafficCounterStream
	if strings.TrimSpace(observation.StreamID) == "" || strings.TrimSpace(observation.CounterEpoch) == "" || strings.TrimSpace(observation.PeriodKey) == "" || strings.TrimSpace(observation.Source) == "" || observation.UserID <= 0 {
		return stream, errors.New("traffic stream identity is invalid")
	}
	status := strings.TrimSpace(observation.Status)
	if status == "" {
		status = trafficStreamHealthy
	}
	var first, last, updated string
	if err := tx.QueryRowContext(ctx, `insert into traffic_counter_streams(server_id,user_id,counter_source,stream_id,counter_epoch,period_key,inbound_id,path_id,accepted_upload_bytes,accepted_download_bytes,status,last_error,agent_instance_id,first_seen_at,last_seen_at,updated_at) values(?,?,?,?,?,?,?,?,0,0,?,?,?,?,?,?) on conflict(server_id,counter_source,stream_id,counter_epoch,period_key) do update set user_id=excluded.user_id, inbound_id=case when excluded.inbound_id>0 then excluded.inbound_id else traffic_counter_streams.inbound_id end, path_id=case when excluded.path_id>0 then excluded.path_id else traffic_counter_streams.path_id end, agent_instance_id=case when excluded.agent_instance_id='' then traffic_counter_streams.agent_instance_id else excluded.agent_instance_id end, last_seen_at=excluded.last_seen_at, updated_at=excluded.updated_at returning id,server_id,user_id,counter_source,stream_id,counter_epoch,period_key,inbound_id,path_id,accepted_upload_bytes,accepted_download_bytes,status,last_error,agent_instance_id,first_seen_at,last_seen_at,updated_at,billing_revision,billing_start_up,billing_start_down`, serverID, observation.UserID, observation.Source, observation.StreamID, observation.CounterEpoch, observation.PeriodKey, observation.InboundID, observation.PathID, status, "", agentInstanceID, ts, ts, ts).Scan(&stream.ID, &stream.ServerID, &stream.UserID, &stream.CounterSource, &stream.StreamID, &stream.CounterEpoch, &stream.PeriodKey, &stream.InboundID, &stream.PathID, &stream.AcceptedUploadBytes, &stream.AcceptedDownloadBytes, &stream.Status, &stream.LastError, &stream.AgentInstanceID, &first, &last, &updated, &stream.Billing.Revision, &stream.Billing.Upload, &stream.Billing.Download); err != nil {
		return stream, err
	}
	stream.FirstSeenAt = parseTime(first)
	stream.LastSeenAt = parseTime(last)
	stream.UpdatedAt = parseTime(updated)
	stream, err := inheritTrafficStreamCheckpointTx(tx, ctx, stream, ts)
	if err == nil {
		cacheTrafficStream(tx, stream)
	}
	return stream, err
}

func inheritTrafficStreamCheckpointTx(tx trafficTx, ctx context.Context, stream model.TrafficCounterStream, ts string) (model.TrafficCounterStream, error) {
	if stream.AcceptedUploadBytes != 0 || stream.AcceptedDownloadBytes != 0 {
		return stream, nil
	}
	var sourcePeriod string
	err := tx.QueryRowContext(ctx, `select source_period_key from traffic_period_transitions where user_id=? and target_period_key=? order by created_at desc limit 1`, stream.UserID, stream.PeriodKey).Scan(&sourcePeriod)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return stream, nil
		}
		return stream, err
	}
	if strings.TrimSpace(sourcePeriod) == "" || sourcePeriod == stream.PeriodKey {
		return stream, nil
	}
	var upload, download int64
	err = tx.QueryRowContext(ctx, `select accepted_upload_bytes, accepted_download_bytes from traffic_counter_streams where server_id=? and counter_source=? and stream_id=? and counter_epoch=? and period_key=?`, stream.ServerID, stream.CounterSource, stream.StreamID, stream.CounterEpoch, sourcePeriod).Scan(&upload, &download)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return stream, nil
		}
		return stream, err
	}
	if upload == 0 && download == 0 {
		return stream, nil
	}
	if _, err := tx.ExecContext(ctx, `update traffic_counter_streams set accepted_upload_bytes=?, accepted_download_bytes=?, updated_at=? where id=?`, upload, download, ts, stream.ID); err != nil {
		return stream, err
	}
	stream.AcceptedUploadBytes = upload
	stream.AcceptedDownloadBytes = download
	return stream, nil
}

func (s *Store) InsertTrafficReconciliationEvent(ctx context.Context, event model.TrafficReconciliationEvent) error {
	return insertTrafficReconciliationEventTx(s.db, ctx, event, now())
}

func insertTrafficReconciliationEventTx(exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, ctx context.Context, event model.TrafficReconciliationEvent, ts string) error {
	if strings.TrimSpace(event.Kind) == "" {
		return nil
	}
	_, err := exec.ExecContext(ctx, `insert into traffic_reconciliation_events(server_id,user_id,source,stream_id,counter_epoch,period_key,kind,detail,created_at) values(?,?,?,?,?,?,?,?,?)`, event.ServerID, event.UserID, event.Source, event.StreamID, event.CounterEpoch, event.PeriodKey, event.Kind, event.Detail, ts)
	return err
}

func (s *Store) ListTrafficReconciliationEvents(ctx context.Context, userID, serverID int64, periodKey, kind string, limit int) ([]model.TrafficReconciliationEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `select id,server_id,user_id,source,stream_id,counter_epoch,period_key,kind,detail,created_at,resolved_at from traffic_reconciliation_events where resolved_at is null`
	args := []any{}
	if userID > 0 {
		query += ` and user_id=?`
		args = append(args, userID)
	}
	if serverID > 0 {
		query += ` and server_id=?`
		args = append(args, serverID)
	}
	if strings.TrimSpace(periodKey) != "" {
		query += ` and period_key=?`
		args = append(args, periodKey)
	}
	if strings.TrimSpace(kind) != "" {
		query += ` and kind=?`
		args = append(args, kind)
	}
	query += ` order by id desc limit ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.TrafficReconciliationEvent{}
	for rows.Next() {
		var item model.TrafficReconciliationEvent
		var created string
		var resolved sql.NullString
		if err := rows.Scan(&item.ID, &item.ServerID, &item.UserID, &item.Source, &item.StreamID, &item.CounterEpoch, &item.PeriodKey, &item.Kind, &item.Detail, &created, &resolved); err != nil {
			return nil, err
		}
		item.CreatedAt = parseTime(created)
		if resolved.Valid && strings.TrimSpace(resolved.String) != "" {
			t := parseTime(resolved.String)
			item.ResolvedAt = &t
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) MarkTrafficStreamsRecovering(ctx context.Context, userID, serverID int64, periodKey string) error {
	query := `update traffic_counter_streams set status='recovering', last_error='administrator requested reconciliation', updated_at=? where 1=1`
	args := []any{now()}
	if userID > 0 {
		query += ` and user_id=?`
		args = append(args, userID)
	}
	if serverID > 0 {
		query += ` and server_id=?`
		args = append(args, serverID)
	}
	if strings.TrimSpace(periodKey) != "" {
		query += ` and period_key=?`
		args = append(args, periodKey)
	}
	_, err := s.db.ExecContext(ctx, query, args...)
	return err
}

func (s *Store) GetTrafficLedger(ctx context.Context, userID, serverID int64, periodKey string) (model.TrafficLedgerView, error) {
	view := model.TrafficLedgerView{UserID: userID, Servers: []model.TrafficLedgerServer{}}
	if userID <= 0 {
		return view, errors.New("user id is required")
	}
	periodKey = strings.TrimSpace(periodKey)
	if periodKey == "" {
		ts := now()
		_ = s.db.QueryRowContext(ctx, `select period_key from traffic_periods where user_id=? order by case when julianday(started_at)<=julianday(?) and julianday(?)<julianday(ends_at) then 0 when julianday(started_at)<=julianday(?) then 1 else 2 end, julianday(started_at) desc, id desc limit 1`, userID, ts, ts, ts).Scan(&periodKey)
	}
	view.Period.Key = periodKey
	if period, err := s.GetTrafficPeriod(ctx, userID, periodKey); err == nil {
		actual, err := s.ActualPeriodBytes(ctx, userID, periodKey)
		if err != nil {
			return view, err
		}
		view.Period = model.TrafficLedgerPeriod{ActualBytes: actual,
			Key: period.PeriodKey, UploadBytes: period.Upload, DownloadBytes: period.Download,
			UsedBytes: period.Upload + period.Download, LimitBytes: period.Limit, State: period.State,
		}
	}
	whereClause := `where user_id=?`
	args := []any{userID}
	if serverID > 0 {
		whereClause += ` and server_id=?`
		args = append(args, serverID)
	}
	partitionBy := `server_id, counter_source, stream_id`
	if periodKey != "" {
		whereClause += ` and period_key=?`
		args = append(args, periodKey)
		partitionBy = `server_id, counter_source, stream_id, period_key`
	}
	query := `select id,server_id,user_id,counter_source,stream_id,counter_epoch,period_key,inbound_id,path_id,accepted_upload_bytes,accepted_download_bytes,status,last_error,agent_instance_id,first_seen_at,last_seen_at,updated_at from (select id,server_id,user_id,counter_source,stream_id,counter_epoch,period_key,inbound_id,path_id,accepted_upload_bytes,accepted_download_bytes,status,last_error,agent_instance_id,first_seen_at,last_seen_at,updated_at, row_number() over (partition by ` + partitionBy + ` order by last_seen_at desc, id desc) as rn from traffic_counter_streams ` + whereClause + `) where rn=1 order by server_id, counter_source, stream_id`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	streamsByServer := map[int64][]model.TrafficCounterStream{}
	serverIDs := []int64{}
	seenServer := map[int64]bool{}
	for rows.Next() {
		var item model.TrafficCounterStream
		var first, last, updated string
		if err := rows.Scan(&item.ID, &item.ServerID, &item.UserID, &item.CounterSource, &item.StreamID, &item.CounterEpoch, &item.PeriodKey, &item.InboundID, &item.PathID, &item.AcceptedUploadBytes, &item.AcceptedDownloadBytes, &item.Status, &item.LastError, &item.AgentInstanceID, &first, &last, &updated); err != nil {
			return view, err
		}
		item.FirstSeenAt = parseTime(first)
		item.LastSeenAt = parseTime(last)
		item.UpdatedAt = parseTime(updated)
		if time.Since(item.LastSeenAt) > 10*time.Minute && item.Status == trafficStreamHealthy {
			item.Status = trafficStreamStale
		}
		streamsByServer[item.ServerID] = append(streamsByServer[item.ServerID], item)
		if !seenServer[item.ServerID] {
			seenServer[item.ServerID] = true
			serverIDs = append(serverIDs, item.ServerID)
		}
	}
	if err := rows.Err(); err != nil {
		return view, err
	}
	leaseQuery := `select id,server_id,user_id,period_key,lease_bytes,consumed_bytes,coalesce(lease_revision,1),coalesce(nullif(state,''),'active') from traffic_leases where user_id=?`
	leaseArgs := []any{userID}
	if serverID > 0 {
		leaseQuery += ` and server_id=?`
		leaseArgs = append(leaseArgs, serverID)
	}
	if periodKey != "" {
		leaseQuery += ` and period_key=?`
		leaseArgs = append(leaseArgs, periodKey)
	}
	leaseQuery += ` order by updated_at asc, id asc`
	leaseRows, err := s.db.QueryContext(ctx, leaseQuery, leaseArgs...)
	if err != nil {
		return view, err
	}
	defer leaseRows.Close()
	leases := map[int64]model.TrafficLedgerLease{}
	for leaseRows.Next() {
		var lease model.TrafficLedgerLease
		var sid, uid int64
		var key, state string
		if err := leaseRows.Scan(&lease.LeaseID, &sid, &uid, &key, &lease.GrantedBytes, &lease.ConsumedBytes, &lease.Revision, &state); err != nil {
			return view, err
		}
		lease.State = state
		remaining := lease.GrantedBytes - lease.ConsumedBytes
		if remaining < 0 {
			remaining = 0
		}
		lease.RemainingBytes = remaining
		leases[sid] = lease
		if !seenServer[sid] {
			seenServer[sid] = true
			serverIDs = append(serverIDs, sid)
		}
	}
	if err := leaseRows.Err(); err != nil {
		return view, err
	}
	names := map[int64]string{}
	if len(serverIDs) > 0 {
		placeholders := strings.TrimRight(strings.Repeat("?,", len(serverIDs)), ",")
		nameArgs := make([]any, 0, len(serverIDs))
		for _, id := range serverIDs {
			nameArgs = append(nameArgs, id)
		}
		nameRows, err := s.db.QueryContext(ctx, `select id,name from servers where id in (`+placeholders+`)`, nameArgs...)
		if err != nil {
			return view, err
		}
		for nameRows.Next() {
			var id int64
			var name string
			if err := nameRows.Scan(&id, &name); err != nil {
				nameRows.Close()
				return view, err
			}
			names[id] = name
		}
		if err := nameRows.Err(); err != nil {
			nameRows.Close()
			return view, err
		}
		if err := nameRows.Close(); err != nil {
			return view, err
		}
	}
	for _, id := range serverIDs {
		server := model.TrafficLedgerServer{ServerID: id, ServerName: names[id], Lease: leases[id], Streams: streamsByServer[id]}
		if server.Streams == nil {
			server.Streams = []model.TrafficCounterStream{}
		}
		server.Sync.Status = trafficStreamHealthy
		for _, stream := range server.Streams {
			if stream.LastSeenAt.After(server.Sync.LastSeenAt) {
				server.Sync.LastSeenAt = stream.LastSeenAt
			}
			switch stream.Status {
			case "counter_regression", trafficAcceptGap, trafficAcceptOverlap, trafficAcceptEpochConflict, "state_corrupt":
				server.Sync.Status = stream.Status
				server.Sync.LastError = stream.LastError
			case "recovering", trafficStreamStale:
				if server.Sync.Status == trafficStreamHealthy {
					server.Sync.Status = stream.Status
				}
			}
		}
		if server.Lease.State == "" {
			server.Lease.State = trafficLeaseActive
		}
		view.Servers = append(view.Servers, server)
	}
	issues, err := s.ListTrafficReconciliationEvents(ctx, userID, serverID, periodKey, "", 50)
	if err != nil {
		return view, err
	}
	view.Issues = issues
	return view, nil
}

func streamCheckpoint(stream model.TrafficCounterStream) model.TrafficStreamCheckpoint {
	return model.TrafficStreamCheckpoint{
		Source: stream.CounterSource, StreamID: stream.StreamID, CounterEpoch: stream.CounterEpoch, PeriodKey: stream.PeriodKey,
		AcceptedUpload: stream.AcceptedUploadBytes, AcceptedDownload: stream.AcceptedDownloadBytes, Status: stream.Status, LastError: stream.LastError,
	}
}

func trafficStreamKey(source, streamID, epoch, period string) string {
	return source + "\x00" + streamID + "\x00" + epoch + "\x00" + period
}

func optionalInt64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

func isUniqueConstraint(err error) bool {
	var coded interface{ Code() int }
	if errors.As(err, &coded) {
		return coded.Code() == 1555 || coded.Code() == 2067
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "primary key constraint failed")
}
