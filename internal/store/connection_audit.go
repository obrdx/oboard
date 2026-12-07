package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const (
	// connectionAuditHourlyRetention keeps the hourly rollup well past the
	// 28-day window robust-Z reads, independently of how long raw reports are
	// kept.
	connectionAuditHourlyRetention = 30 * 24 * time.Hour
	connectionAuditRiskWindow      = 15 * time.Minute
	// connectionAuditRiskReportLimit bounds how many reports one user's risk
	// evaluation loads. It is a memory bound, not a statement about the window:
	// a busy user produces far more than this in a day, and when it is reached
	// the evidence is the newest prefix of the window rather than all of it.
	connectionAuditRiskReportLimit = 50000

	connectionAuditPresenceTCP = 120 * time.Second
	connectionAuditPresenceUDP = 60 * time.Second
	connectionAuditProbeWindow = 20 * time.Second
	// connectionAuditProbeBatchSize bounds the IN-list of one batched probe_state
	// update. SQLite's default host parameter limit is far higher, but bounded
	// chunks keep one statement's bind array small and predictable.
	connectionAuditProbeBatchSize = 500
)

func seenAny(ids []int64) []any {
	out := make([]any, len(ids))
	for index, id := range ids {
		out[index] = id
	}
	return out
}

var connectionAuditNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

type ConnectionAuditAddResult struct {
	AcceptedReportIDs  []string
	InsertedReportIDs  []string
	InsertedUserIDs    []int64
	DiscardedDetailIDs []string
}

func (s *Store) AddConnectionAuditReports(ctx context.Context, reports []model.ConnectionAuditReport) ([]string, error) {
	result, err := s.AddConnectionAuditReportsResult(ctx, reports)
	if err != nil {
		return result.AcceptedReportIDs, err
	}
	for _, userID := range result.InsertedUserIDs {
		if err := s.refreshConnectionProbeEpisodes(ctx, userID, time.Now().UTC()); err != nil {
			return result.AcceptedReportIDs, err
		}
	}
	return result.AcceptedReportIDs, nil
}

// AddConnectionAuditReportsResult preserves idempotent acknowledgement while
// distinguishing newly inserted reports from retries. It intentionally does
// not rebuild derived probe episodes so the Controller can coalesce that work
// outside the Agent request path.
func (s *Store) AddConnectionAuditReportsResult(ctx context.Context, reports []model.ConnectionAuditReport) (ConnectionAuditAddResult, error) {
	result := ConnectionAuditAddResult{AcceptedReportIDs: make([]string, 0, len(reports)), InsertedReportIDs: make([]string, 0, len(reports))}
	if len(reports) == 0 {
		return result, nil
	}
	var collectionRaw string
	if err := s.db.QueryRowContext(ctx, `select value from app_settings where key=?`, auditCollectionSetting).Scan(&collectionRaw); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	history, err := s.historyDB()
	if err != nil {
		return result, err
	}
	tx, err := history.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	ts := now()
	budgetAt := time.Now()
	var budget *auditDetailBudget
	affectedUsers := map[int64]struct{}{}
	dirtyHours := map[int64][]time.Time{}
	for _, report := range reports {
		if strings.TrimSpace(report.ReportID) == "" || report.ServerID <= 0 || report.UserID <= 0 {
			continue
		}
		var exists int
		err := tx.QueryRowContext(ctx, `select 1 from connection_audit_reports where report_id=?`, report.ReportID).Scan(&exists)
		if err == nil {
			result.AcceptedReportIDs = append(result.AcceptedReportIDs, report.ReportID)
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ConnectionAuditAddResult{}, err
		}
		if budget == nil {
			budget, err = newAuditDetailBudgetFromRaw(collectionRaw, budgetAt)
			if err != nil {
				return ConnectionAuditAddResult{}, err
			}
		}
		allowed, err := budget.allowed(ctx, tx, report.ServerID, report.UserID)
		if err != nil {
			return ConnectionAuditAddResult{}, err
		}
		if !allowed {
			result.AcceptedReportIDs = append(result.AcceptedReportIDs, report.ReportID)
			result.DiscardedDetailIDs = append(result.DiscardedDetailIDs, report.ReportID)
			continue
		}
		var payloadFirstAt, payloadLastAt any
		if !report.PayloadFirstAt.IsZero() {
			payloadFirstAt = report.PayloadFirstAt.UTC().Format(time.RFC3339Nano)
		}
		if !report.PayloadLastAt.IsZero() {
			payloadLastAt = report.PayloadLastAt.UTC().Format(time.RFC3339Nano)
		}
		res, err := tx.ExecContext(ctx, `insert or ignore into connection_audit_reports(
			report_id,server_id,user_id,inbound_id,path_id,device_id_hash,credential_epoch,client_instance_id_hash,
			source_ip,route_id,source_geo_code,source_country_code,source_country,source_province,source_city,source_isp,geo_database_revision,
			network,connection_count,closed_count,duration_total_ms,duration_max_ms,
			upload_bytes,download_bytes,payload_first_at,payload_last_at,duration_le_1s_count,duration_le_5s_count,duration_le_20s_count,duration_gt_20s_count,
			probe_state,internal_probe,presence_sequence,active_peak,active_at_end,collection_generation,bucket_capacity,dropped_bucket_count,
			collection_started_at,collection_ended_at,started_at,ended_at,created_at)
			values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			report.ReportID, report.ServerID, report.UserID, report.InboundID, report.PathID, report.DeviceIDHash, report.CredentialEpoch, report.ClientInstanceIDHash,
			report.SourceIP, report.RouteID, report.SourceGeoCode, report.SourceCountryCode, report.SourceCountry, report.SourceProvince, report.SourceCity, report.SourceISP, report.GeoDatabaseRevision,
			report.Network, report.ConnectionCount, report.ClosedCount, report.DurationTotalMS, report.DurationMaxMS,
			report.UploadBytes, report.DownloadBytes, payloadFirstAt, payloadLastAt, report.DurationLE1SCount, report.DurationLE5SCount, report.DurationLE20SCount, report.DurationGT20SCount,
			report.ProbeState, boolInt(report.InternalProbe), report.PresenceSequence, report.ActivePeak, report.ActiveAtEnd, report.CollectionGeneration, report.BucketCapacity, report.DroppedBucketCount,
			report.CollectionStartedAt.UTC().Format(time.RFC3339Nano), report.CollectionEndedAt.UTC().Format(time.RFC3339Nano), report.StartedAt.UTC().Format(time.RFC3339Nano), report.EndedAt.UTC().Format(time.RFC3339Nano), ts)
		if err != nil {
			return ConnectionAuditAddResult{}, err
		}
		inserted, err := res.RowsAffected()
		if err != nil {
			return ConnectionAuditAddResult{}, err
		}
		result.AcceptedReportIDs = append(result.AcceptedReportIDs, report.ReportID)
		if inserted == 1 {
			budget.inserted(report.UserID)
			result.InsertedReportIDs = append(result.InsertedReportIDs, report.ReportID)
			affectedUsers[report.UserID] = struct{}{}
			if !report.StartedAt.IsZero() {
				dirtyHours[report.UserID] = append(dirtyHours[report.UserID], report.StartedAt)
			}
			if !report.EndedAt.IsZero() && ConnectionAuditHourKey(report.EndedAt) != ConnectionAuditHourKey(report.StartedAt) {
				dirtyHours[report.UserID] = append(dirtyHours[report.UserID], report.EndedAt)
			}
		}
	}
	if err := markConnectionAuditHoursDirtyTx(tx, ctx, dirtyHours); err != nil {
		return ConnectionAuditAddResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return ConnectionAuditAddResult{}, err
	}
	for userID := range affectedUsers {
		result.InsertedUserIDs = append(result.InsertedUserIDs, userID)
	}
	sort.Slice(result.InsertedUserIDs, func(i, j int) bool { return result.InsertedUserIDs[i] < result.InsertedUserIDs[j] })
	return result, nil
}

func (s *Store) ConnectionAuditOverview(ctx context.Context, windowHours int, connectionAuditEnabled bool, policy model.AuditPolicy) (model.ConnectionAuditOverview, error) {
	if windowHours < 1 {
		windowHours = 24
	}
	if windowHours > 30*24 {
		windowHours = 30 * 24
	}
	nowTime := time.Now().UTC()
	// Report-level evidence only exists for as long as raw reports are kept.
	// Everything that needs the reports themselves - clone detection, node
	// fanout, online devices - is evaluated over that shorter window, and the
	// window totals are merged from the rollup instead of scanned, which is
	// both cheaper and exact.
	evidenceHours := windowHours
	if retained := s.connectionAuditRawWindowHours(ctx); retained > 0 && retained < evidenceHours {
		evidenceHours = retained
	}
	since := nowTime.Add(-time.Duration(evidenceHours) * time.Hour).Format(time.RFC3339Nano)
	if ValidateAuditPolicy(policy) != nil {
		policy = DefaultAuditPolicy()
	}
	overview := model.ConnectionAuditOverview{WindowHours: windowHours, EvidenceWindowHours: evidenceHours, TotalsFromRollup: evidenceHours < windowHours, RiskWindowMinutes: int(connectionAuditRiskWindow / time.Minute), GeneratedAt: nowTime, Policy: policy, Users: []model.ConnectionAuditUserSummary{}}
	if err := s.db.QueryRowContext(ctx, `select count(*) from servers where connection_audit_enabled=1`).Scan(&overview.EnabledServerCount); err != nil {
		return overview, err
	}
	if !connectionAuditEnabled {
		overview.EnabledServerCount = 0
	}
	aggregates, err := s.connectionAuditUserAggregates(ctx, nil, since)
	if err != nil {
		return overview, err
	}
	overview.Users, err = s.connectionAuditUserSummaries(ctx, aggregates)
	if err != nil {
		return overview, err
	}
	usersByID := make(map[int64]int, len(overview.Users))
	for index := range overview.Users {
		usersByID[overview.Users[index].UserID] = index
	}
	presenceByUser := map[int64][]model.ConnectionPresenceEvent{}
	presenceRows, err := s.db.QueryContext(ctx, `select p.server_id,p.user_id,p.inbound_id,p.path_id,p.device_id_hash,p.credential_epoch,p.source_ip,p.route_id,p.network,p.active_connections,p.meaningful,p.payload_last_at,p.last_event_at,p.last_sequence,p.updated_at,u.username,u.nickname,coalesce(u.device_limit,0),coalesce(user_device_counts.active_count,0) from connection_presence_states p join users u on u.id=p.user_id left join (select user_id, count(*) as active_count from user_devices where status='active' group by user_id) user_device_counts on user_device_counts.user_id=u.id where p.last_event_at>=? order by p.user_id,p.device_id_hash,p.source_ip,p.network`, nowTime.Add(-connectionAuditPresenceTCP).Format(time.RFC3339Nano))
	if err != nil {
		return overview, err
	}
	for presenceRows.Next() {
		var event model.ConnectionPresenceEvent
		var meaningful int
		var payloadLastAt *string
		var at, updatedAt string
		var username, nickname string
		var deviceLimit, registeredDevices int
		if err := presenceRows.Scan(&event.ServerID, &event.UserID, &event.InboundID, &event.PathID, &event.DeviceIDHash, &event.CredentialEpoch, &event.SourceIP, &event.RouteID, &event.Network, &event.ActiveConnections, &meaningful, &payloadLastAt, &at, &event.Sequence, &updatedAt, &username, &nickname, &deviceLimit, &registeredDevices); err != nil {
			return overview, errors.Join(err, presenceRows.Close())
		}
		event.Event = "current"
		event.Meaningful = meaningful == 1
		if event.ActiveConnections > 0 {
			event.State = "active"
		} else {
			event.State = "inactive"
		}
		if payloadLastAt != nil {
			event.PayloadLastAt = parseTime(*payloadLastAt)
		}
		event.At = parseTime(at)
		event.CreatedAt = parseTime(updatedAt)
		presenceByUser[event.UserID] = append(presenceByUser[event.UserID], event)
		if _, exists := usersByID[event.UserID]; !exists {
			usersByID[event.UserID] = len(overview.Users)
			overview.Users = append(overview.Users, model.ConnectionAuditUserSummary{UserID: event.UserID, Username: username, Nickname: nickname, DeviceLimit: deviceLimit, RegisteredDeviceCount: registeredDevices, LastSeenAt: event.At})
		}
	}
	if err := presenceRows.Close(); err != nil {
		return overview, err
	}
	if err := presenceRows.Err(); err != nil {
		return overview, err
	}

	usersByIP := map[string]map[int64]struct{}{}
	sharedIPsByUser := map[int64]map[string]struct{}{}
	subnetsByUser := map[int64]map[string]struct{}{}
	history, err := s.historyDB()
	if err != nil {
		return overview, err
	}
	ipRows, err := history.QueryContext(ctx, `select distinct user_id,source_ip from connection_audit_reports where ended_at>=?`, since)
	if err != nil {
		return overview, err
	}
	for ipRows.Next() {
		var userID int64
		var sourceIP string
		if err := ipRows.Scan(&userID, &sourceIP); err != nil {
			return overview, errors.Join(err, ipRows.Close())
		}
		if usersByIP[sourceIP] == nil {
			usersByIP[sourceIP] = map[int64]struct{}{}
		}
		usersByIP[sourceIP][userID] = struct{}{}
		subnet := auditSubnet(sourceIP)
		if subnet == "" {
			continue
		}
		if subnetsByUser[userID] == nil {
			subnetsByUser[userID] = map[string]struct{}{}
		}
		subnetsByUser[userID][subnet] = struct{}{}
	}
	if err := ipRows.Close(); err != nil {
		return overview, err
	}
	if err := ipRows.Err(); err != nil {
		return overview, err
	}
	for sourceIP, users := range usersByIP {
		if len(users) < 2 {
			continue
		}
		for userID := range users {
			if sharedIPsByUser[userID] == nil {
				sharedIPsByUser[userID] = map[string]struct{}{}
			}
			sharedIPsByUser[userID][sourceIP] = struct{}{}
		}
	}
	sharedRoutes, err := s.connectionAuditSharedRouteUsers(ctx, nowTime.Add(-connectionAuditRiskWindow))
	if err != nil {
		return overview, err
	}
	userIDs := make([]int64, 0, len(overview.Users))
	for index := range overview.Users {
		userIDs = append(userIDs, overview.Users[index].UserID)
	}
	batch, err := s.loadConnectionAuditOverviewBatch(ctx, userIDs, nowTime.Add(-time.Duration(evidenceHours)*time.Hour), nowTime)
	if err != nil {
		return overview, err
	}
	for index := range overview.Users {
		item := &overview.Users[index]
		presence := presenceByUser[item.UserID]
		for _, event := range presence {
			item.ActiveConnectionCount += event.ActiveConnections
			if event.At.After(item.LastSeenAt) {
				item.LastSeenAt = event.At
			}
		}
		item.SourceSubnetCount = len(subnetsByUser[item.UserID])
		item.SharedSourceIPCount = len(sharedIPsByUser[item.UserID])
		evaluateConnectionAuditUser(item, batch.reportsByUser[item.UserID], batch.episodesByUser[item.UserID], batch.robustZByUser[item.UserID], presence, policy, sharedRoutes, nowTime, batch.truncatedUsers[item.UserID])
		overview.TotalConnections += item.ConnectionCount
		if item.RiskScore >= 55 {
			overview.ElevatedRiskCount++
		}
	}
	if overview.TotalsFromRollup {
		covered, err := s.applyRollupWindowTotals(ctx, overview.Users, nowTime.Add(-time.Duration(windowHours)*time.Hour), nowTime)
		if err != nil {
			return overview, err
		}
		overview.TotalsWindowHours = rollupCoveredHours(covered, nowTime, windowHours)
		overview.TotalConnections = 0
		for index := range overview.Users {
			overview.TotalConnections += overview.Users[index].ConnectionCount
		}
	}
	overview.ReportingUserCount = len(overview.Users)
	overview.UniqueSourceIPs = len(usersByIP)
	sort.SliceStable(overview.Users, func(i, j int) bool {
		if overview.Users[i].RiskScore != overview.Users[j].RiskScore {
			return overview.Users[i].RiskScore > overview.Users[j].RiskScore
		}
		return overview.Users[i].LastSeenAt.After(overview.Users[j].LastSeenAt)
	})
	return overview, nil
}

// ConnectionAuditOverviewForUsers computes the deterministic 24-hour risk
// overview for a bounded set of users only. It keeps the exact per-user
// evaluation and evidence semantics of ConnectionAuditOverview (shared-route
// and shared-IP evidence still consider all users) but skips materializing the
// summaries of every other user, so the auto-action path evaluates only the
// users that just reported.
func (s *Store) ConnectionAuditOverviewForUsers(ctx context.Context, windowHours int, connectionAuditEnabled bool, policy model.AuditPolicy, userIDs []int64) (model.ConnectionAuditOverview, error) {
	if windowHours < 1 {
		windowHours = 24
	}
	if windowHours > 30*24 {
		windowHours = 30 * 24
	}
	nowTime := time.Now().UTC()
	// Same split as the fleet-wide overview: totals cover the requested window,
	// report-level evidence covers only as long as raw reports are kept.
	evidenceHours := windowHours
	if retained := s.connectionAuditRawWindowHours(ctx); retained > 0 && retained < evidenceHours {
		evidenceHours = retained
	}
	since := nowTime.Add(-time.Duration(evidenceHours) * time.Hour).Format(time.RFC3339Nano)
	if ValidateAuditPolicy(policy) != nil {
		policy = DefaultAuditPolicy()
	}
	overview := model.ConnectionAuditOverview{WindowHours: windowHours, EvidenceWindowHours: evidenceHours, TotalsFromRollup: evidenceHours < windowHours, RiskWindowMinutes: int(connectionAuditRiskWindow / time.Minute), GeneratedAt: nowTime, Policy: policy, Users: []model.ConnectionAuditUserSummary{}}
	seen := make([]int64, 0, len(userIDs))
	seenSet := map[int64]bool{}
	for _, userID := range userIDs {
		if userID > 0 && !seenSet[userID] {
			seenSet[userID] = true
			seen = append(seen, userID)
		}
	}
	if len(seen) == 0 {
		return overview, nil
	}
	aggregates, err := s.connectionAuditUserAggregates(ctx, seen, since)
	if err != nil {
		return overview, err
	}
	overview.Users, err = s.connectionAuditUserSummaries(ctx, aggregates)
	if err != nil {
		return overview, err
	}
	usersByID := make(map[int64]int, len(overview.Users))
	for index := range overview.Users {
		usersByID[overview.Users[index].UserID] = index
	}
	presenceByUser := map[int64][]model.ConnectionPresenceEvent{}
	presenceRows, err := s.db.QueryContext(ctx, `select p.server_id,p.user_id,p.inbound_id,p.path_id,p.device_id_hash,p.credential_epoch,p.source_ip,p.route_id,p.network,p.active_connections,p.meaningful,p.payload_last_at,p.last_event_at,p.last_sequence,p.updated_at,u.username,u.nickname,coalesce(u.device_limit,0),coalesce(user_device_counts.active_count,0) from connection_presence_states p join users u on u.id=p.user_id left join (select user_id, count(*) as active_count from user_devices where status='active' group by user_id) user_device_counts on user_device_counts.user_id=u.id where p.user_id in (`+inClause(len(seen))+`) and p.last_event_at>=? order by p.user_id,p.device_id_hash,p.source_ip,p.network`, append(seenAny(seen), nowTime.Add(-connectionAuditPresenceTCP).Format(time.RFC3339Nano))...)
	if err != nil {
		return overview, err
	}
	for presenceRows.Next() {
		var event model.ConnectionPresenceEvent
		var meaningful int
		var payloadLastAt *string
		var at, updatedAt string
		var username, nickname string
		var deviceLimit, registeredDevices int
		if err := presenceRows.Scan(&event.ServerID, &event.UserID, &event.InboundID, &event.PathID, &event.DeviceIDHash, &event.CredentialEpoch, &event.SourceIP, &event.RouteID, &event.Network, &event.ActiveConnections, &meaningful, &payloadLastAt, &at, &event.Sequence, &updatedAt, &username, &nickname, &deviceLimit, &registeredDevices); err != nil {
			return overview, errors.Join(err, presenceRows.Close())
		}
		event.Event = "current"
		event.Meaningful = meaningful == 1
		if event.ActiveConnections > 0 {
			event.State = "active"
		} else {
			event.State = "inactive"
		}
		if payloadLastAt != nil {
			event.PayloadLastAt = parseTime(*payloadLastAt)
		}
		event.At = parseTime(at)
		event.CreatedAt = parseTime(updatedAt)
		presenceByUser[event.UserID] = append(presenceByUser[event.UserID], event)
		if _, exists := usersByID[event.UserID]; !exists {
			usersByID[event.UserID] = len(overview.Users)
			overview.Users = append(overview.Users, model.ConnectionAuditUserSummary{UserID: event.UserID, Username: username, Nickname: nickname, DeviceLimit: deviceLimit, RegisteredDeviceCount: registeredDevices, LastSeenAt: event.At})
		}
	}
	if err := errors.Join(presenceRows.Err(), presenceRows.Close()); err != nil {
		return overview, err
	}
	history, err := s.historyDB()
	if err != nil {
		return overview, err
	}
	// The addresses are deduplicated before the correlated EXISTS, not after.
	//
	// The subquery depends only on (user_id, source_ip), which is exactly what
	// the result counts distinct values of, so running it once per distinct pair
	// instead of once per row is the same answer. It is not the same work: on a
	// production Controller the busiest user had 135,451 rows in the window and
	// 19 distinct addresses in them, so the original shape ran the probe more
	// than seven thousand times per address.
	sharedIPRows, err := history.QueryContext(ctx, `select r.user_id,count(*) from (
			select distinct user_id,source_ip from connection_audit_reports
			where user_id in (`+inClause(len(seen))+`) and ended_at>=?
		) r
		where exists(
			select 1 from connection_audit_reports shared where shared.source_ip=r.source_ip and shared.user_id<>r.user_id and shared.ended_at>=?
		) group by r.user_id`, append(seenAny(seen), since, since)...)
	if err != nil {
		return overview, err
	}
	sharedIPsByUser := map[int64]int{}
	for sharedIPRows.Next() {
		var userID int64
		var count int
		if err := sharedIPRows.Scan(&userID, &count); err != nil {
			return overview, errors.Join(err, sharedIPRows.Close())
		}
		sharedIPsByUser[userID] = count
	}
	if err := sharedIPRows.Close(); err != nil {
		return overview, err
	}
	if err := sharedIPRows.Err(); err != nil {
		return overview, err
	}
	sharedRoutes, err := s.connectionAuditSharedRouteUsers(ctx, nowTime.Add(-connectionAuditRiskWindow))
	if err != nil {
		return overview, err
	}
	batch, err := s.loadConnectionAuditOverviewBatch(ctx, seen, nowTime.Add(-time.Duration(evidenceHours)*time.Hour), nowTime)
	if err != nil {
		return overview, err
	}
	for index := range overview.Users {
		item := &overview.Users[index]
		presence := presenceByUser[item.UserID]
		for _, event := range presence {
			item.ActiveConnectionCount += event.ActiveConnections
			if event.At.After(item.LastSeenAt) {
				item.LastSeenAt = event.At
			}
		}
		item.SharedSourceIPCount = sharedIPsByUser[item.UserID]
		evaluateConnectionAuditUser(item, batch.reportsByUser[item.UserID], batch.episodesByUser[item.UserID], batch.robustZByUser[item.UserID], presence, policy, sharedRoutes, nowTime, batch.truncatedUsers[item.UserID])
		overview.TotalConnections += item.ConnectionCount
		if item.RiskScore >= 55 {
			overview.ElevatedRiskCount++
		}
	}
	if overview.TotalsFromRollup {
		covered, err := s.applyRollupWindowTotals(ctx, overview.Users, nowTime.Add(-time.Duration(windowHours)*time.Hour), nowTime)
		if err != nil {
			return overview, err
		}
		overview.TotalsWindowHours = rollupCoveredHours(covered, nowTime, windowHours)
		overview.TotalConnections = 0
		for index := range overview.Users {
			overview.TotalConnections += overview.Users[index].ConnectionCount
		}
	}
	overview.ReportingUserCount = len(overview.Users)
	sort.SliceStable(overview.Users, func(i, j int) bool {
		if overview.Users[i].RiskScore != overview.Users[j].RiskScore {
			return overview.Users[i].RiskScore > overview.Users[j].RiskScore
		}
		return overview.Users[i].LastSeenAt.After(overview.Users[j].LastSeenAt)
	})
	return overview, nil
}

func scanConnectionAuditOverviewUsers(rows *sql.Rows) ([]model.ConnectionAuditUserSummary, error) {
	defer rows.Close()
	out := []model.ConnectionAuditUserSummary{}
	for rows.Next() {
		var item model.ConnectionAuditUserSummary
		var lastSeen string
		if err := rows.Scan(&item.UserID, &item.Username, &item.Nickname, &item.SourceIPCount, &item.ServerCount, &item.ConnectionCount, &item.ActivePeak, &item.ReportCount, &lastSeen, &item.DeviceLimit, &item.RegisteredDeviceCount); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		item.LastSeenAt = parseTime(lastSeen)
		out = append(out, item)
	}
	return out, rows.Err()
}

type connectionAuditUserAggregate struct {
	sourceIPs          int64
	servers            int64
	connections        int64
	activePeak         int64
	reports            int64
	lastSeen           sql.NullString
	deviceLimit        int
	registeredDevices  int
	username, nickname string
}

func (s *Store) connectionAuditUserAggregates(ctx context.Context, userIDs []int64, since string) (map[int64]*connectionAuditUserAggregate, error) {
	query := `select user_id,count(distinct case when source_ip<>'' then source_ip end),count(distinct server_id),coalesce(sum(connection_count),0),coalesce(max(active_peak),0),count(*),max(ended_at)
		from connection_audit_reports where ended_at>=?`
	args := []any{since}
	if len(userIDs) > 0 {
		query += ` and user_id in (` + inClause(len(userIDs)) + `)`
		args = append(args, seenAny(userIDs)...)
	}
	query += ` group by user_id`
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*connectionAuditUserAggregate{}
	for rows.Next() {
		var userID int64
		item := &connectionAuditUserAggregate{}
		if err := rows.Scan(&userID, &item.sourceIPs, &item.servers, &item.connections, &item.activePeak, &item.reports, &item.lastSeen); err != nil {
			return nil, err
		}
		out[userID] = item
	}
	return out, rows.Err()
}

func (s *Store) connectionAuditUserSummaries(ctx context.Context, aggregates map[int64]*connectionAuditUserAggregate) ([]model.ConnectionAuditUserSummary, error) {
	if len(aggregates) == 0 {
		return []model.ConnectionAuditUserSummary{}, nil
	}
	ids := make([]int64, 0, len(aggregates))
	for id := range aggregates {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	args := make([]any, 0, len(ids))
	placeholders := make([]string, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
		placeholders = append(placeholders, "?")
	}
	rows, err := s.db.QueryContext(ctx, `select u.id,u.username,u.nickname,coalesce(u.device_limit,0),coalesce(user_device_counts.active_count,0)
		from users u left join (select user_id,count(*) as active_count from user_devices where status='active' group by user_id) user_device_counts on user_device_counts.user_id=u.id
		where u.id in (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ConnectionAuditUserSummary{}
	for rows.Next() {
		var userID int64
		var username, nickname string
		var deviceLimit, registered int
		if err := rows.Scan(&userID, &username, &nickname, &deviceLimit, &registered); err != nil {
			return nil, err
		}
		aggregate := aggregates[userID]
		if aggregate == nil {
			continue
		}
		item := model.ConnectionAuditUserSummary{
			UserID: userID, Username: username, Nickname: nickname,
			SourceIPCount: int(aggregate.sourceIPs), ServerCount: int(aggregate.servers),
			ConnectionCount: aggregate.connections, ActivePeak: aggregate.activePeak,
			ReportCount: aggregate.reports, DeviceLimit: deviceLimit, RegisteredDeviceCount: registered,
		}
		if aggregate.lastSeen.Valid {
			item.LastSeenAt = parseTime(aggregate.lastSeen.String)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// evaluateConnectionAuditUser computes every derived risk field for one user
// from its already-loaded inputs. It is the single per-user evaluation shared
// by the batched overview driver and the parity reference implementation, so
// batching queries can never drift from the per-user algorithm.
func evaluateConnectionAuditUser(item *model.ConnectionAuditUserSummary, selectedReports []model.ConnectionAuditReport, episodes []model.ConnectionProbeEpisode, robustZ float64, presence []model.ConnectionPresenceEvent, policy model.AuditPolicy, sharedRoutes map[string]int, at time.Time, truncated bool) {
	item.UploadBytes, item.DownloadBytes = 0, 0
	for _, report := range selectedReports {
		if connectionAuditMeaningfulReport(report) {
			item.UploadBytes += report.UploadBytes
			item.DownloadBytes += report.DownloadBytes
		}
	}
	item.SourceRegionCount = connectionAuditDistinctCountries(selectedReports)
	events := buildConnectionAuditRiskEvents(selectedReports, policy, sharedRoutes)
	var strongest *model.ConnectionAuditRiskEvent
	for eventIndex := range events {
		event := &events[eventIndex]
		if strongest == nil || strongerConnectionAuditRiskEvent(*event, *strongest) {
			strongest = event
		}
	}
	if strongest != nil {
		item.RiskSourceIPCount = strongest.SourceIPCount
		item.RiskRegionCount = strongest.RegionCount
		item.RiskRegions = append([]string(nil), strongest.Regions...)
		startedAt, endedAt := strongest.StartedAt, strongest.EndedAt
		item.RiskWindowStartedAt = &startedAt
		item.RiskWindowEndedAt = &endedAt
	}
	evaluateConnectionAuditRisk(item, selectedReports, robustZ, presence, episodes, policy, strongest, sharedRoutes, at, truncated)
}

func (s *Store) ConnectionAuditUserDetail(ctx context.Context, userID int64, windowHours int, policy model.AuditPolicy) (model.ConnectionAuditUserDetail, error) {
	return s.connectionAuditUserDetailWithEvidence(ctx, userID, windowHours, policy, nil)
}

func (s *Store) ConnectionAuditUserDetailWithEvidence(ctx context.Context, userID int64, windowHours int, policy model.AuditPolicy, evidence *ConnectionAuditSharedEvidence) (model.ConnectionAuditUserDetail, error) {
	return s.connectionAuditUserDetailWithEvidence(ctx, userID, windowHours, policy, evidence)
}

// connectionAuditUserDetailWithEvidence lets the coalesced risk pipeline pass
// the shared-route map and risk-window reports it already loaded, instead of
// re-scanning them per user inside the detail query.
func (s *Store) connectionAuditUserDetailWithEvidence(ctx context.Context, userID int64, windowHours int, policy model.AuditPolicy, evidence *ConnectionAuditSharedEvidence) (model.ConnectionAuditUserDetail, error) {
	nowTime := time.Now().UTC()
	summary, err := s.ConnectionAuditUserRisk(ctx, userID, windowHours, policy, nowTime)
	if err != nil {
		return model.ConnectionAuditUserDetail{}, err
	}
	detail := model.ConnectionAuditUserDetail{
		Sources: []model.ConnectionAuditDimension{},
		Servers: []model.ConnectionAuditDimension{}, Recent: []model.ConnectionAuditReport{}, RiskEvents: []model.ConnectionAuditRiskEvent{}, ProbeEpisodes: []model.ConnectionProbeEpisode{}, Presence: []model.ConnectionPresenceEvent{},
	}
	detail.Summary = *summary
	if windowHours < 1 {
		windowHours = 24
	}
	if windowHours > 30*24 {
		windowHours = 30 * 24
	}
	since := nowTime.Add(-time.Duration(windowHours) * time.Hour).Format(time.RFC3339Nano)
	detail.Sources, err = s.connectionAuditDimensions(ctx, `select source_ip,source_ip,trim(case when coalesce(max(source_province),'')<>'' then max(source_province) else coalesce(max(source_country),'') end||case when coalesce(max(source_city),'')='' then '' else ' / '||max(source_city) end||case when coalesce(max(source_isp),'')='' then '' else ' / '||max(source_isp) end),sum(connection_count),max(active_peak),max(ended_at) from connection_audit_reports where user_id=? and ended_at>=? group by source_ip order by sum(connection_count) desc limit 20`, userID, since)
	if err != nil {
		return detail, err
	}
	detail.Servers, err = s.connectionAuditDimensions(ctx, `select cast(server_id as text),'','',sum(connection_count),max(active_peak),max(ended_at) from connection_audit_reports where user_id=? and ended_at>=? group by server_id order by sum(connection_count) desc limit 20`, userID, since)
	if err != nil {
		return detail, err
	}
	if err := s.fillAuditServerNames(ctx, detail.Servers); err != nil {
		return detail, err
	}
	detail.Recent, err = s.listRecentConnectionAudits(ctx, userID, since, 100)
	if err != nil {
		return detail, err
	}
	reports, err := s.listConnectionAuditReportsForRisk(ctx, userID, parseTime(since), connectionAuditRiskReportLimit)
	if err != nil {
		return detail, err
	}
	var sharedRoutes map[string]int
	if evidence != nil {
		sharedRoutes = evidence.SharedRoutes
	} else {
		sharedRoutes, err = s.connectionAuditSharedRouteUsers(ctx, nowTime.Add(-connectionAuditRiskWindow))
		if err != nil {
			return detail, err
		}
	}
	detail.RiskEvents = buildConnectionAuditRiskEvents(reports, policy, sharedRoutes)
	sort.SliceStable(detail.RiskEvents, func(i, j int) bool { return detail.RiskEvents[i].EndedAt.After(detail.RiskEvents[j].EndedAt) })
	if len(detail.RiskEvents) > 20 {
		detail.RiskEvents = detail.RiskEvents[:20]
	}
	detail.ProbeEpisodes, err = s.listConnectionProbeEpisodes(ctx, userID, parseTime(since), 100)
	if err != nil {
		return detail, err
	}
	detail.Presence, err = s.ListConnectionPresenceForUser(ctx, userID, nowTime.Add(-connectionAuditPresenceTCP))
	return detail, err
}

// ConnectionAuditUserRisk evaluates the deterministic connection risk for a
// single user with the same engine used by ConnectionAuditOverview, without
// materializing the summaries of every other user. It returns sql.ErrNoRows
// when the user has no connection audit reports and no presence state.
func (s *Store) ConnectionAuditUserRisk(ctx context.Context, userID int64, windowHours int, policy model.AuditPolicy, at time.Time) (*model.ConnectionAuditUserSummary, error) {
	if windowHours < 1 {
		windowHours = 24
	}
	if windowHours > 30*24 {
		windowHours = 30 * 24
	}
	if ValidateAuditPolicy(policy) != nil {
		policy = DefaultAuditPolicy()
	}
	if at.IsZero() {
		at = time.Now().UTC()
	} else {
		at = at.UTC()
	}
	since := at.Add(-time.Duration(windowHours) * time.Hour)
	sinceText := since.UTC().Format(time.RFC3339Nano)
	var item model.ConnectionAuditUserSummary
	var lastSeen sql.NullString
	err := s.db.QueryRowContext(ctx, `select u.id,u.username,u.nickname,
			coalesce(u.device_limit,0),
			coalesce(user_device_counts.active_count,0)
			from users u
			left join (select user_id, count(*) as active_count from user_devices where status='active' group by user_id) user_device_counts on user_device_counts.user_id=u.id
			where u.id=?`, userID).Scan(&item.UserID, &item.Username, &item.Nickname, &item.DeviceLimit, &item.RegisteredDeviceCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	err = history.QueryRowContext(ctx, `select
			coalesce(count(distinct case when source_ip<>'' then source_ip end),0),
			coalesce(count(distinct server_id),0),
			coalesce(sum(connection_count),0),
			coalesce(max(active_peak),0),
			coalesce(count(ended_at),0),
			max(ended_at)
			from connection_audit_reports where user_id=? and ended_at>=?`, userID, sinceText).Scan(&item.SourceIPCount, &item.ServerCount, &item.ConnectionCount, &item.ActivePeak, &item.ReportCount, &lastSeen)
	if err != nil {
		return nil, err
	}
	if lastSeen.Valid {
		item.LastSeenAt = parseTime(lastSeen.String)
	}
	presence, err := s.ListConnectionPresenceForUser(ctx, userID, at.Add(-connectionAuditPresenceTCP))
	if err != nil {
		return nil, err
	}
	reports, err := s.listConnectionAuditReportsForRisk(ctx, userID, since, connectionAuditRiskReportLimit)
	if err != nil {
		return nil, err
	}
	if item.ReportCount == 0 && len(presence) == 0 {
		return nil, sql.ErrNoRows
	}
	selected := reports
	subnets := map[string]struct{}{}
	for _, report := range selected {
		if subnet := auditSubnet(report.SourceIP); subnet != "" {
			subnets[subnet] = struct{}{}
		}
	}
	item.SourceSubnetCount = len(subnets)
	if err := history.QueryRowContext(ctx, `select count(*) from (
		select distinct source_ip from connection_audit_reports
		where user_id=? and ended_at>=?
	) r
	where exists(
		select 1 from connection_audit_reports shared where shared.source_ip=r.source_ip and shared.user_id<>? and shared.ended_at>=?
	)`, userID, sinceText, userID, sinceText).Scan(&item.SharedSourceIPCount); err != nil {
		return nil, err
	}
	for _, event := range presence {
		item.ActiveConnectionCount += event.ActiveConnections
		if event.At.After(item.LastSeenAt) {
			item.LastSeenAt = event.At
		}
	}
	episodes, err := s.listConnectionProbeEpisodes(ctx, userID, since, 100)
	if err != nil {
		return nil, err
	}
	sharedRoutes, err := s.connectionAuditSharedRouteUsers(ctx, at.Add(-connectionAuditRiskWindow))
	if err != nil {
		return nil, err
	}
	events := buildConnectionAuditRiskEvents(selected, policy, sharedRoutes)
	var strongest *model.ConnectionAuditRiskEvent
	for index := range events {
		event := &events[index]
		if strongest == nil || strongerConnectionAuditRiskEvent(*event, *strongest) {
			strongest = event
		}
	}
	if strongest != nil {
		item.RiskSourceIPCount = strongest.SourceIPCount
		item.RiskRegionCount = strongest.RegionCount
		item.RiskRegions = append([]string(nil), strongest.Regions...)
		startedAt, endedAt := strongest.StartedAt, strongest.EndedAt
		item.RiskWindowStartedAt = &startedAt
		item.RiskWindowEndedAt = &endedAt
	}
	if item.ReportCount > 0 {
		item.SourceRegionCount = connectionAuditDistinctCountries(selected)
	}
	robustZ, err := s.connectionAuditRobustZ(ctx, userID, at)
	if err != nil {
		return nil, err
	}
	item.UploadBytes, item.DownloadBytes = 0, 0
	for _, report := range selected {
		if connectionAuditMeaningfulReport(report) {
			item.UploadBytes += report.UploadBytes
			item.DownloadBytes += report.DownloadBytes
		}
	}
	// The same 50,000-row ceiling as the batch path, and the same consequence:
	// hitting it means the evidence is a prefix of the window, not the window.
	evaluateConnectionAuditRisk(&item, selected, robustZ, presence, episodes, policy, strongest, sharedRoutes, at, len(reports) >= connectionAuditRiskReportLimit)
	return &item, nil
}

func (s *Store) connectionAuditDimensions(ctx context.Context, query string, args ...any) ([]model.ConnectionAuditDimension, error) {
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ConnectionAuditDimension{}
	for rows.Next() {
		var item model.ConnectionAuditDimension
		var lastSeen string
		if err := rows.Scan(&item.Key, &item.Label, &item.Secondary, &item.ConnectionCount, &item.ActivePeak, &lastSeen); err != nil {
			return nil, err
		}
		item.LastSeenAt = parseTime(lastSeen)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) fillAuditServerNames(ctx context.Context, items []model.ConnectionAuditDimension) error {
	if len(items) == 0 {
		return nil
	}
	args := make([]any, 0, len(items))
	placeholders := make([]string, 0, len(items))
	for _, item := range items {
		args = append(args, item.Key)
		placeholders = append(placeholders, "?")
	}
	rows, err := s.db.QueryContext(ctx, `select id,name from servers where id in (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		names[strconv.FormatInt(id, 10)] = name
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range items {
		if name := names[items[i].Key]; name != "" {
			items[i].Label = name
		}
	}
	return nil
}

// listRecentConnectionAudits returns this user's reports whose ended_at is at or
// after since, newest first. ended_at is the only time column this table is
// indexed on; a started_at window is derived from this one by the caller that
// needs it.
func (s *Store) listRecentConnectionAudits(ctx context.Context, userID int64, since string, limit int) ([]model.ConnectionAuditReport, error) {
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, `select
		report_id,server_id,user_id,inbound_id,path_id,device_id_hash,credential_epoch,client_instance_id_hash,
		source_ip,route_id,source_geo_code,source_country_code,source_country,source_province,source_city,source_isp,geo_database_revision,
		network,connection_count,closed_count,duration_total_ms,duration_max_ms,
		upload_bytes,download_bytes,payload_first_at,payload_last_at,duration_le_1s_count,duration_le_5s_count,duration_le_20s_count,duration_gt_20s_count,
		probe_state,internal_probe,presence_sequence,active_peak,active_at_end,collection_generation,bucket_capacity,dropped_bucket_count,
		collection_started_at,collection_ended_at,started_at,ended_at,created_at
		from connection_audit_reports where user_id=? and ended_at>=? order by ended_at desc limit ?`, userID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ConnectionAuditReport{}
	for rows.Next() {
		item, scanErr := scanConnectionAuditReportRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// scanConnectionAuditReportRow scans one connection_audit_reports row with the
// canonical 47-column projection shared by the per-user and batch loaders.
func scanConnectionAuditReportRow(rows *sql.Rows) (model.ConnectionAuditReport, error) {
	var item model.ConnectionAuditReport
	var inboundID, pathID sql.NullInt64
	var collectionStartedAt, collectionEndedAt, startedAt, endedAt, createdAt string
	var payloadFirstAt, payloadLastAt sql.NullString
	var internalProbe int
	if err := rows.Scan(
		&item.ReportID, &item.ServerID, &item.UserID, &inboundID, &pathID, &item.DeviceIDHash, &item.CredentialEpoch, &item.ClientInstanceIDHash,
		&item.SourceIP, &item.RouteID, &item.SourceGeoCode, &item.SourceCountryCode, &item.SourceCountry, &item.SourceProvince, &item.SourceCity, &item.SourceISP, &item.GeoDatabaseRevision,
		&item.Network, &item.ConnectionCount, &item.ClosedCount, &item.DurationTotalMS, &item.DurationMaxMS,
		&item.UploadBytes, &item.DownloadBytes, &payloadFirstAt, &payloadLastAt, &item.DurationLE1SCount, &item.DurationLE5SCount, &item.DurationLE20SCount, &item.DurationGT20SCount,
		&item.ProbeState, &internalProbe, &item.PresenceSequence, &item.ActivePeak, &item.ActiveAtEnd, &item.CollectionGeneration, &item.BucketCapacity, &item.DroppedBucketCount,
		&collectionStartedAt, &collectionEndedAt, &startedAt, &endedAt, &createdAt,
	); err != nil {
		return model.ConnectionAuditReport{}, err
	}
	if inboundID.Valid {
		item.InboundID = &inboundID.Int64
	}
	if pathID.Valid {
		item.PathID = &pathID.Int64
	}
	item.StartedAt = parseTime(startedAt)
	item.EndedAt = parseTime(endedAt)
	item.CollectionStartedAt = parseTime(collectionStartedAt)
	item.CollectionEndedAt = parseTime(collectionEndedAt)
	if parsed := parseNullTime(payloadFirstAt); parsed != nil {
		item.PayloadFirstAt = *parsed
	}
	if parsed := parseNullTime(payloadLastAt); parsed != nil {
		item.PayloadLastAt = *parsed
	}
	item.InternalProbe = internalProbe != 0
	item.CreatedAt = parseTime(createdAt)
	return item, nil
}

func (s *Store) ConnectionAuditSourceIPsForGeoRevision(ctx context.Context, revision string) ([]string, error) {
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, `select distinct source_ip from connection_audit_reports where geo_database_revision<>? order by source_ip`, revision)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var sourceIP string
		if err := rows.Scan(&sourceIP); err != nil {
			return nil, err
		}
		out = append(out, sourceIP)
	}
	return out, rows.Err()
}

func (s *Store) UpdateConnectionAuditSourceGeography(ctx context.Context, sourceIP string, geo model.IPGeography) error {
	history, err := s.historyDB()
	if err != nil {
		return err
	}
	_, err = history.ExecContext(ctx, `update connection_audit_reports set source_country_code=?,source_country=?,source_province=?,source_city=?,source_isp=?,geo_database_revision=? where source_ip=?`, geo.CountryCode, geo.Country, geo.Province, geo.City, geo.ISP, geo.Revision, sourceIP)
	return err
}

type connectionAuditIdentity struct {
	UserID       int64
	DeviceIDHash string
	LegacyKey    string
}

func (identity connectionAuditIdentity) key() string {
	return fmt.Sprintf("%d\x00%s\x00%s", identity.UserID, identity.DeviceIDHash, identity.LegacyKey)
}

func connectionAuditReportIdentity(report model.ConnectionAuditReport) connectionAuditIdentity {
	identity := connectionAuditIdentity{UserID: report.UserID, DeviceIDHash: strings.TrimSpace(report.DeviceIDHash)}
	if identity.DeviceIDHash != "" {
		return identity
	}
	identity.LegacyKey = auditSubnet(report.SourceIP)
	if identity.LegacyKey == "" {
		identity.LegacyKey = strings.TrimSpace(report.SourceIP)
	}
	return identity
}

func connectionAuditPublicSourceIP(raw string) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range connectionAuditNonPublicPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// ConnectionAuditSharedEvidence is the evidence the per-user risk pipeline
// loads once per evaluation instead of once per query: the shared-route map
// for the 15-minute risk window and the per-user reports of that same window.
type ConnectionAuditSharedEvidence struct {
	SharedRoutes  map[string]int
	ReportsByUser map[int64][]model.ConnectionAuditReport
}

// LoadConnectionAuditSharedEvidence loads the shared-route map and the risk
// window reports for the given users in one batch. Callers that evaluate the
// same user several times (device action + notification + incident snapshot)
// used to repeat these full-table scans per call.
func (s *Store) LoadConnectionAuditSharedEvidence(ctx context.Context, userIDs []int64, at time.Time) (ConnectionAuditSharedEvidence, error) {
	ev := ConnectionAuditSharedEvidence{ReportsByUser: map[int64][]model.ConnectionAuditReport{}}
	sharedRoutes, err := s.connectionAuditSharedRouteUsers(ctx, at.Add(-connectionAuditRiskWindow))
	if err != nil {
		return ev, err
	}
	ev.SharedRoutes = sharedRoutes
	for offset := 0; offset < len(userIDs); offset += connectionAuditUserBatchSize {
		end := offset + connectionAuditUserBatchSize
		if end > len(userIDs) {
			end = len(userIDs)
		}
		batch := userIDs[offset:end]
		reports, err := s.batchConnectionAuditReportsForRisk(ctx, batch, at.Add(-connectionAuditRiskWindow).UTC().Format(time.RFC3339Nano), 10000)
		if err != nil {
			return ev, err
		}
		for userID, items := range reports {
			ev.ReportsByUser[userID] = items
		}
	}
	return ev, nil
}

// CurrentRiskEventFromReports is the pure part of ConnectionAuditCurrentRisk:
// strongest in-window risk event for one user from preloaded evidence.
func CurrentRiskEventFromReports(reports []model.ConnectionAuditReport, policy model.AuditPolicy, sharedRoutes map[string]int, at time.Time) *model.ConnectionAuditRiskEvent {
	events := buildConnectionAuditRiskEvents(reports, policy, sharedRoutes)
	var strongest *model.ConnectionAuditRiskEvent
	for index := range events {
		event := &events[index]
		if event.EndedAt.Before(at.Add(-connectionAuditRiskWindow)) || event.EndedAt.After(at.Add(5*time.Minute)) {
			continue
		}
		if strongest == nil || strongerConnectionAuditRiskEvent(*event, *strongest) {
			copy := *event
			strongest = &copy
		}
	}
	return strongest
}

func (s *Store) ConnectionAuditCurrentRisk(ctx context.Context, userID int64, at time.Time, policy model.AuditPolicy) (*model.ConnectionAuditRiskEvent, error) {
	if userID <= 0 {
		return nil, nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	reports, err := s.listConnectionAuditReportsForRisk(ctx, userID, at.UTC().Add(-connectionAuditRiskWindow), 10000)
	if err != nil {
		return nil, err
	}
	sharedRoutes, err := s.connectionAuditSharedRouteUsers(ctx, at.UTC().Add(-connectionAuditRiskWindow))
	if err != nil {
		return nil, err
	}
	return CurrentRiskEventFromReports(reports, policy, sharedRoutes, at), nil
}

// ConnectionAuditCurrentRiskForUsers evaluates the current risk event for a
// bounded user set from one shared-route scan and one batched report load.
// It returns the strongest event per user, mirroring the single-user path.
func (s *Store) ConnectionAuditCurrentRiskForUsers(ctx context.Context, userIDs []int64, at time.Time, policy model.AuditPolicy) (map[int64]*model.ConnectionAuditRiskEvent, error) {
	out := map[int64]*model.ConnectionAuditRiskEvent{}
	seen := make([]int64, 0, len(userIDs))
	seenSet := map[int64]bool{}
	for _, userID := range userIDs {
		if userID > 0 && !seenSet[userID] {
			seenSet[userID] = true
			seen = append(seen, userID)
		}
	}
	if len(seen) == 0 {
		return out, nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ev, err := s.LoadConnectionAuditSharedEvidence(ctx, seen, at)
	if err != nil {
		return nil, err
	}
	for _, userID := range seen {
		out[userID] = CurrentRiskEventFromReports(ev.ReportsByUser[userID], policy, ev.SharedRoutes, at)
	}
	return out, nil
}

func connectionAuditRegion(countryCode, country, province string) (string, string) {
	countryCode = strings.ToUpper(strings.TrimSpace(countryCode))
	country = strings.TrimSpace(country)
	province = strings.TrimSpace(province)
	if countryCode == "CN" {
		if province == "" {
			return "", ""
		}
		return "CN/" + province, province
	}
	if countryCode == "" {
		return "", ""
	}
	if country == "" {
		country = countryCode
	}
	return "COUNTRY/" + countryCode, country
}

func connectionAuditCountryRegion(countryCode, country string) (string, string) {
	countryCode = strings.ToUpper(strings.TrimSpace(countryCode))
	if countryCode == "" {
		return "", ""
	}
	country = strings.TrimSpace(country)
	if country == "" {
		country = countryCode
	}
	return "COUNTRY/" + countryCode, country
}

type connectionAuditPayloadInterval struct {
	report     model.ConnectionAuditReport
	networkKey string
	start      time.Time
	end        time.Time
}

func buildConnectionAuditRiskEvents(reports []model.ConnectionAuditReport, policy model.AuditPolicy, sharedRoutes map[string]int) []model.ConnectionAuditRiskEvent {
	byDevice := map[string][]connectionAuditPayloadInterval{}
	for _, report := range reports {
		if report.DeviceIDHash == "" || !connectionAuditMeaningfulReport(report) {
			continue
		}
		networkKey := connectionAuditIndependentNetwork(report)
		if networkKey == "" {
			continue
		}
		byDevice[report.DeviceIDHash] = append(byDevice[report.DeviceIDHash], connectionAuditPayloadInterval{report: report, networkKey: networkKey, start: report.PayloadFirstAt, end: report.PayloadLastAt})
	}
	events := []model.ConnectionAuditRiskEvent{}
	for deviceID, intervals := range byDevice {
		sort.SliceStable(intervals, func(i, j int) bool { return intervals[i].start.Before(intervals[j].start) })
		for _, marker := range intervals {
			networkEnds := map[string]time.Time{}
			routes := map[string]struct{}{}
			ips := map[string]struct{}{}
			regions := map[string]string{}
			sharedCount := 0
			for _, candidate := range intervals {
				if candidate.start.After(marker.start) || candidate.end.Before(marker.start) {
					continue
				}
				if candidate.end.After(networkEnds[candidate.networkKey]) {
					networkEnds[candidate.networkKey] = candidate.end
				}
				if candidate.report.RouteID != "" {
					routes[candidate.report.RouteID] = struct{}{}
					if sharedRoutes[candidate.report.RouteID] > 1 {
						sharedCount++
					}
				}
				ips[candidate.report.SourceIP] = struct{}{}
				key, label := connectionAuditCountryRegion(candidate.report.SourceCountryCode, candidate.report.SourceCountry)
				if key != "" {
					regions[key] = label
				}
			}
			if len(networkEnds) < 2 {
				continue
			}
			commonEnd := time.Time{}
			for _, end := range networkEnds {
				if commonEnd.IsZero() || end.Before(commonEnd) {
					commonEnd = end
				}
			}
			overlap := commonEnd.Sub(marker.start)
			required := time.Duration(policy.CloneOverlapSeconds) * time.Second
			if len(networkEnds) >= 3 && required > 30*time.Second {
				required = 30 * time.Second
			}
			if overlap < required {
				continue
			}
			cloneConfidence := 0.80
			if len(networkEnds) >= 3 {
				cloneConfidence = 1
			}
			regionLabels := make([]string, 0, len(regions))
			for _, label := range regions {
				regionLabels = append(regionLabels, label)
			}
			sort.Strings(regionLabels)
			geoNorm := normalizedAuditValue(float64(len(networkEnds)), policy.ConcurrentRoutes90Secs)
			if sharedCount > 0 {
				geoNorm *= math.Max(0.20, 1/math.Sqrt(float64(sharedCount+1)))
			}
			score := min(100, int(math.Round(45*cloneConfidence+15*geoNorm)))
			events = append(events, model.ConnectionAuditRiskEvent{
				Kind: "device_clone", Level: auditRiskLevel(score), Score: score, DeviceIDHash: deviceID,
				SourceIPCount: len(ips), RegionCount: len(regions), Regions: regionLabels, RouteCount: max(len(routes), len(networkEnds)),
				OverlapSecs: int(overlap / time.Second), CloneConfidence: cloneConfidence, StartedAt: marker.start, EndedAt: commonEnd,
			})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].DeviceIDHash != events[j].DeviceIDHash {
			return events[i].DeviceIDHash < events[j].DeviceIDHash
		}
		if !events[i].StartedAt.Equal(events[j].StartedAt) {
			return events[i].StartedAt.Before(events[j].StartedAt)
		}
		return events[i].EndedAt.Before(events[j].EndedAt)
	})
	compacted := compactConnectionAuditRiskEvents(events)
	sort.SliceStable(compacted, func(i, j int) bool { return compacted[i].EndedAt.After(compacted[j].EndedAt) })
	return compacted
}

func compactConnectionAuditRiskEvents(events []model.ConnectionAuditRiskEvent) []model.ConnectionAuditRiskEvent {
	out := make([]model.ConnectionAuditRiskEvent, 0, len(events))
	for _, event := range events {
		merged := false
		for index := range out {
			current := &out[index]
			if current.DeviceIDHash != event.DeviceIDHash || event.StartedAt.After(current.EndedAt) || current.StartedAt.After(event.EndedAt) {
				continue
			}
			startedAt, endedAt := current.StartedAt, current.EndedAt
			if event.StartedAt.Before(startedAt) {
				startedAt = event.StartedAt
			}
			if event.EndedAt.After(endedAt) {
				endedAt = event.EndedAt
			}
			if strongerConnectionAuditRiskEvent(event, *current) {
				*current = event
			}
			current.StartedAt, current.EndedAt = startedAt, endedAt
			merged = true
			break
		}
		if !merged {
			out = append(out, event)
		}
	}
	return out
}

func strongerConnectionAuditRiskEvent(left, right model.ConnectionAuditRiskEvent) bool {
	if left.Score != right.Score {
		return left.Score > right.Score
	}
	if left.RegionCount != right.RegionCount {
		return left.RegionCount > right.RegionCount
	}
	if left.SourceIPCount != right.SourceIPCount {
		return left.SourceIPCount > right.SourceIPCount
	}
	return left.EndedAt.After(right.EndedAt)
}

func auditSubnet(raw string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

func evaluateConnectionAuditRisk(item *model.ConnectionAuditUserSummary, selectedReports []model.ConnectionAuditReport, robustZ float64, presence []model.ConnectionPresenceEvent, episodes []model.ConnectionProbeEpisode, policy model.AuditPolicy, strongest *model.ConnectionAuditRiskEvent, sharedRoutes map[string]int, at time.Time, truncated bool) {
	if item == nil {
		return
	}
	item.RiskSignals = []string{}
	item.EvidenceCategories = []string{}
	item.CounterEvidence = []string{}
	identityQuality := connectionAuditOnlineDevices(item, selectedReports, presence, at)
	item.CoverageQuality, item.CoverageComplete = connectionAuditCoverage(selectedReports, truncated)
	item.ProbeEpisodeCount = 0
	probeRecent := 0
	for _, episode := range episodes {
		if episode.State != "confirmed" {
			continue
		}
		item.ProbeEpisodeCount++
		if !episode.EndedAt.Before(at.Add(-10 * time.Minute)) {
			probeRecent++
		}
	}
	cloneNorm := 0.0
	geoNorm := 0.0
	if strongest != nil {
		item.CloneConfidence = strongest.CloneConfidence
		item.RiskDeviceIDHash = strongest.DeviceIDHash
		item.ConcurrentRouteCount = strongest.RouteCount
		cloneNorm = strongest.CloneConfidence
		geoNorm = normalizedAuditValue(float64(strongest.RouteCount), policy.ConcurrentRoutes90Secs)
		item.RiskSignals = append(item.RiskSignals, fmt.Sprintf("同一设备凭证在 %d 条独立网络上重叠传输 %d 秒", strongest.RouteCount, strongest.OverlapSecs))
		item.EvidenceCategories = append(item.EvidenceCategories, "device_clone")
	}
	devNorm := 0.0
	if item.DeviceLimit > 0 {
		if item.IdentityMode == "device_bound" || item.IdentityMode == "mixed" {
			devNorm = normalizedAuditValue(float64(item.RegisteredDeviceCount-item.DeviceLimit), model.AuditThreshold{Soft: 0, Hard: 1})
		} else {
			devNorm = normalizedAuditValue(item.OnlineDeviceEstimate-float64(item.DeviceLimit), policy.LegacyDeviceExcess)
		}
		if devNorm > 0 {
			item.RiskSignals = append(item.RiskSignals, fmt.Sprintf("在线设备估计 %.1f，套餐上限 %d", item.OnlineDeviceEstimate, item.DeviceLimit))
			item.EvidenceCategories = append(item.EvidenceCategories, "device_limit")
		}
	}
	item.NodeFanout = connectionAuditNodeFanout(selectedReports)
	fanoutNorm := normalizedAuditValue(float64(item.NodeFanout), policy.NodeFanout10Seconds)
	if fanoutNorm > 0 {
		item.RiskSignals = append(item.RiskSignals, fmt.Sprintf("排除测速后 10 秒节点扇出达到 %d", item.NodeFanout))
		item.EvidenceCategories = append(item.EvidenceCategories, "node_fanout")
	}
	item.RobustZ = robustZ
	anomalyNorm := clampFloat((item.RobustZ-6)/6, 0, 1)
	if anomalyNorm > 0 {
		item.RiskSignals = append(item.RiskSignals, fmt.Sprintf("连接行为相对 28 天同时段基线异常（Robust Z %.1f）", item.RobustZ))
		item.EvidenceCategories = append(item.EvidenceCategories, "historical_anomaly")
	}
	activePeak := connectionAuditNonProbeActivePeak(selectedReports)
	resourceNorm := normalizedAuditValue(float64(activePeak), policy.ActiveConnections)
	resourceNorm = math.Max(resourceNorm, normalizedAuditValue(float64(probeRecent), policy.ProbeEpisodes10Minutes))
	item.ResourcePressure = roundAuditFloat(resourceNorm)
	if resourceNorm > 0 {
		item.RiskSignals = append(item.RiskSignals, fmt.Sprintf("单设备资源并发压力达到 %d 个活跃连接", activePeak))
		item.EvidenceCategories = append(item.EvidenceCategories, "resource_pressure")
	}
	item.RiskScore = min(100, int(math.Round(45*cloneNorm+30*devNorm+15*geoNorm+10*fanoutNorm+15*anomalyNorm+10*resourceNorm)))
	item.RiskLevel = auditRiskLevel(item.RiskScore)
	if item.ProbeEpisodeCount > 0 {
		item.CounterEvidence = append(item.CounterEvidence, fmt.Sprintf("已确认并排除 %d 次全节点测速", item.ProbeEpisodeCount))
	}
	if item.SharedSourceIPCount > 0 || connectionAuditHasSharedRoute(selectedReports, sharedRoutes) {
		item.CounterEvidence = append(item.CounterEvidence, "部分来源属于多人共用出口，路由证据已折扣")
	}
	if item.IdentityMode != "device_bound" {
		item.CounterEvidence = append(item.CounterEvidence, "存在旧凭证流量，设备数仅提供区间估计且不会单独触发限制")
	}
	if !item.CoverageComplete {
		item.CounterEvidence = append(item.CounterEvidence, "Agent 报告存在丢弃桶，自动限制已禁用")
	}
	item.EvidenceCategories = uniqueStrings(item.EvidenceCategories)
	item.RiskSignals = uniqueStrings(item.RiskSignals)
	item.CounterEvidence = uniqueStrings(item.CounterEvidence)
	geoQuality := connectionAuditGeoQuality(selectedReports)
	independence := math.Min(1, float64(len(item.EvidenceCategories))/2)
	item.Confidence = roundAuditFloat(0.45*identityQuality + 0.25*item.CoverageQuality + 0.20*independence + 0.10*geoQuality)
	item.AutoActionEligible = item.IdentityMode == "device_bound" && item.RiskScore >= 85 && item.Confidence >= policy.AutoActionConfidence && len(item.EvidenceCategories) >= 2 && item.CoverageComplete && strongest != nil
	switch {
	case item.RiskScore >= 95 && item.Confidence >= 0.90 && strongest != nil:
		item.RecommendedAction = "reject_device_authentication"
	case item.RiskScore >= 85 && item.AutoActionEligible:
		item.RecommendedAction = "suspend_device_subscription"
	case item.RiskScore >= 70:
		item.RecommendedAction = "rebind_device_and_limit_raw_requests"
	case item.RiskScore >= 55:
		item.RecommendedAction = "notify_operator"
	default:
		item.RecommendedAction = "observe"
	}
}

func (s *Store) listConnectionAuditReportsForRisk(ctx context.Context, userID int64, since time.Time, limit int) ([]model.ConnectionAuditReport, error) {
	if limit < 1 {
		limit = 10000
	}
	return s.listRecentConnectionAudits(ctx, userID, since.UTC().Format(time.RFC3339Nano), limit)
}

// listConnectionAuditReportsStartedSince returns this user's reports that began
// at or after since.
//
// A report always satisfies started_at <= ended_at, so every row this wants is
// inside the ended_at window of the same cutoff. Reading that superset through
// the ended_at index and dropping the rest here keeps the answer identical
// without a second index over the same rows: this table is the database's
// heaviest writer, and each index it carries is another B-tree every insert has
// to update. The superset only adds reports that ended inside the window but
// began before it, which the caller's short window keeps small.
func (s *Store) listConnectionAuditReportsStartedSince(ctx context.Context, userID int64, since time.Time, limit int) ([]model.ConnectionAuditReport, error) {
	if limit < 1 {
		limit = 10000
	}
	cutoff := since.UTC()
	reports, err := s.listRecentConnectionAudits(ctx, userID, cutoff.Format(time.RFC3339Nano), limit)
	if err != nil {
		return nil, err
	}
	out := make([]model.ConnectionAuditReport, 0, len(reports))
	for _, report := range reports {
		if report.StartedAt.UTC().Before(cutoff) {
			continue
		}
		out = append(out, report)
	}
	return out, nil
}

func (s *Store) connectionAuditSharedRouteUsers(ctx context.Context, since time.Time) (map[string]int, error) {
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, `select route_id,count(distinct user_id) from connection_audit_reports where route_id!='' and ended_at>=? group by route_id`, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var routeID string
		var users int
		if err := rows.Scan(&routeID, &users); err != nil {
			return nil, err
		}
		out[routeID] = users
	}
	return out, rows.Err()
}

func connectionAuditHasSharedRoute(reports []model.ConnectionAuditReport, sharedRoutes map[string]int) bool {
	for _, report := range reports {
		if sharedRoutes[report.RouteID] > 1 {
			return true
		}
	}
	return false
}

func connectionAuditDistinctCountries(reports []model.ConnectionAuditReport) int {
	countries := map[string]struct{}{}
	for _, report := range reports {
		code := strings.ToUpper(strings.TrimSpace(report.SourceCountryCode))
		if code != "" && connectionAuditPublicSourceIP(report.SourceIP) {
			countries[code] = struct{}{}
		}
	}
	return len(countries)
}

func connectionAuditMeaningfulReport(report model.ConnectionAuditReport) bool {
	if report.InternalProbe || report.ProbeState == "confirmed" || report.ProbeState == "candidate" || report.UploadBytes+report.DownloadBytes <= 0 {
		return false
	}
	return !report.PayloadFirstAt.IsZero() && !report.PayloadLastAt.Before(report.PayloadFirstAt)
}

func connectionAuditIndependentNetwork(report model.ConnectionAuditReport) string {
	country := strings.ToUpper(strings.TrimSpace(report.SourceCountryCode))
	isp := strings.ToLower(strings.TrimSpace(report.SourceISP))
	if country == "" {
		return ""
	}
	if isp == "" {
		return "country:" + country
	}
	return country + "\x00" + isp
}

func connectionAuditOnlineDevices(item *model.ConnectionAuditUserSummary, reports []model.ConnectionAuditReport, presence []model.ConnectionPresenceEvent, at time.Time) float64 {
	exactObserved, legacyObserved := false, false
	exactActive := map[string]struct{}{}
	legacyNetworks := map[string]struct{}{}
	legacyPrefixes := map[string]struct{}{}
	legacyIPs := map[string]struct{}{}
	for _, report := range reports {
		if report.DeviceIDHash == "" {
			legacyObserved = true
		} else {
			exactObserved = true
		}
		if !connectionAuditMeaningfulReport(report) {
			continue
		}
		ttl := connectionAuditPresenceTCP
		if strings.EqualFold(report.Network, "udp") {
			ttl = connectionAuditPresenceUDP
		}
		if report.PayloadLastAt.Before(at.Add(-ttl)) || report.PayloadLastAt.After(at.Add(5*time.Second)) {
			continue
		}
		if report.DeviceIDHash != "" {
			exactActive[report.DeviceIDHash] = struct{}{}
			continue
		}
		legacyIPs[report.SourceIP] = struct{}{}
		if network := connectionAuditIndependentNetwork(report); network != "" {
			legacyNetworks[network] = struct{}{}
		}
		if prefix := auditSubnet(report.SourceIP); prefix != "" {
			legacyPrefixes[prefix] = struct{}{}
		}
	}
	for _, event := range presence {
		if event.DeviceIDHash == "" {
			legacyObserved = true
		} else {
			exactObserved = true
		}
		if !connectionAuditMeaningfulPresence(event, at) {
			continue
		}
		if event.DeviceIDHash != "" {
			exactActive[event.DeviceIDHash] = struct{}{}
			continue
		}
		legacyIPs[event.SourceIP] = struct{}{}
		if strings.TrimSpace(event.RouteID) != "" {
			legacyNetworks[event.RouteID] = struct{}{}
		}
		if prefix := auditSubnet(event.SourceIP); prefix != "" {
			legacyPrefixes[prefix] = struct{}{}
		}
	}
	switch {
	case exactObserved && legacyObserved:
		item.IdentityMode = "mixed"
	case exactObserved:
		item.IdentityMode = "device_bound"
	default:
		item.IdentityMode = "legacy_unbound"
	}
	exactCount := len(exactActive)
	legacyActive := len(legacyIPs) > 0
	legacyLower, legacyUpper := 0, 0
	legacyEstimate := 0.0
	if legacyActive {
		legacyLower = 1
		networkCount := max(1, len(legacyNetworks))
		clusterCount := max(networkCount, len(legacyPrefixes))
		clusterCount = max(clusterCount, len(legacyIPs))
		legacyUpper = clusterCount
		legacyEstimate = 1 + 0.70*float64(networkCount-1) + 0.25*float64(max(0, clusterCount-networkCount))
		if legacyEstimate > float64(legacyUpper) {
			legacyEstimate = float64(legacyUpper)
		}
	}
	item.OnlineDeviceLower = exactCount + legacyLower
	item.OnlineDeviceEstimate = math.Round((float64(exactCount)+legacyEstimate)*10) / 10
	item.OnlineDeviceUpper = exactCount + legacyUpper
	if item.IdentityMode == "device_bound" {
		item.OnlineDeviceCount = exactCount
		item.OnlineDeviceLower = exactCount
		item.OnlineDeviceEstimate = float64(exactCount)
		item.OnlineDeviceUpper = exactCount
		return 1
	}
	if item.IdentityMode == "mixed" {
		return 0.65
	}
	return 0.40
}

func connectionAuditMeaningfulPresence(event model.ConnectionPresenceEvent, at time.Time) bool {
	if !event.Meaningful || event.PayloadLastAt.IsZero() || event.PayloadLastAt.After(at.Add(5*time.Second)) {
		return false
	}
	ttl := connectionAuditPresenceTCP
	if strings.EqualFold(event.Network, "udp") {
		ttl = connectionAuditPresenceUDP
	}
	return !event.PayloadLastAt.Before(at.Add(-ttl))
}

// connectionAuditCoverage reports how much of the window the evidence covers.
//
// It used to answer only "did the kernel drop buckets", so an evidence set the
// loader had truncated was still reported as complete. That is the wrong answer
// twice over: the panel showed a whole-window risk assessment built from a
// fraction of it, and CoverageComplete gates automatic device restriction, so a
// restriction could be decided on evidence that silently omitted most of the
// window.
func connectionAuditCoverage(reports []model.ConnectionAuditReport, truncated bool) (float64, bool) {
	if len(reports) == 0 {
		return 1, !truncated
	}
	type collectionCoverage struct {
		capacity int
		dropped  int64
	}
	collections := map[string]collectionCoverage{}
	for _, report := range reports {
		key := fmt.Sprintf("%d\x00%d\x00%s", report.ServerID, report.CollectionGeneration, report.CollectionEndedAt.UTC().Format(time.RFC3339Nano))
		collections[key] = collectionCoverage{capacity: max(1, report.BucketCapacity), dropped: max(int64(0), report.DroppedBucketCount)}
	}
	quality := 0.0
	complete := !truncated
	for _, coverage := range collections {
		if coverage.dropped > 0 {
			complete = false
		}
		quality += float64(coverage.capacity) / float64(int64(coverage.capacity)+coverage.dropped)
	}
	return roundAuditFloat(quality / float64(len(collections))), complete
}

func connectionAuditGeoQuality(reports []model.ConnectionAuditReport) float64 {
	public, resolved := 0, 0
	for _, report := range reports {
		if !connectionAuditPublicSourceIP(report.SourceIP) {
			continue
		}
		public++
		if strings.TrimSpace(report.SourceCountryCode) != "" && strings.TrimSpace(report.GeoDatabaseRevision) != "" {
			resolved++
		}
	}
	if public == 0 {
		return 0.5
	}
	return float64(resolved) / float64(public)
}

func connectionAuditNode(report model.ConnectionAuditReport) string {
	inboundID := int64(0)
	if report.InboundID != nil {
		inboundID = *report.InboundID
	}
	return fmt.Sprintf("%d:%d", report.ServerID, inboundID)
}

func connectionAuditNodeFanout(reports []model.ConnectionAuditReport) int {
	byIdentity := map[string][]model.ConnectionAuditReport{}
	for _, report := range reports {
		if report.InternalProbe || report.ProbeState == "confirmed" || report.ProbeState == "candidate" || report.ConnectionCount <= 0 {
			continue
		}
		identity := connectionAuditReportIdentity(report)
		byIdentity[identity.key()] = append(byIdentity[identity.key()], report)
	}
	maximum := 0
	for _, items := range byIdentity {
		sort.SliceStable(items, func(i, j int) bool { return items[i].StartedAt.Before(items[j].StartedAt) })
		// Sliding 10s window with a node occurrence map: enter increments,
		// leave decrements, and distinct count is the map size. Equivalent to
		// rescanning each window, but O(n) after the per-identity sort.
		nodeCounts := map[string]int{}
		for left, right := 0, 0; right < len(items); right++ {
			rightNode := connectionAuditNode(items[right])
			nodeCounts[rightNode]++
			for left <= right && items[right].StartedAt.Sub(items[left].StartedAt) > 10*time.Second {
				leftNode := connectionAuditNode(items[left])
				if nodeCounts[leftNode] <= 1 {
					delete(nodeCounts, leftNode)
				} else {
					nodeCounts[leftNode]--
				}
				left++
			}
			maximum = max(maximum, len(nodeCounts))
		}
	}
	return maximum
}

func connectionAuditNonProbeActivePeak(reports []model.ConnectionAuditReport) int64 {
	var peak int64
	for _, report := range reports {
		if report.InternalProbe || report.ProbeState == "confirmed" || report.ProbeState == "candidate" {
			continue
		}
		peak = max(peak, report.ActivePeak)
	}
	return peak
}

// connectionAuditUserBatchSize bounds how many users share one batch query so
// the IN clause and result sets stay bounded as the user count grows.
const connectionAuditUserBatchSize = 100

type connectionAuditOverviewBatch struct {
	reportsByUser  map[int64][]model.ConnectionAuditReport
	episodesByUser map[int64][]model.ConnectionProbeEpisode
	robustZByUser  map[int64]float64
	// truncatedUsers marks users whose report load hit its limit, so the
	// evidence behind their risk assessment covers less than the window asked
	// for. On a production Controller the busiest user had 864,676 reports in a
	// 30-day window against a 50,000-row limit: the newest 22.6 hours of it.
	truncatedUsers map[int64]bool
}

// loadConnectionAuditOverviewBatch replaces the per-user N+1 report, probe
// episode, and robust-Z queries with a handful of batch queries. Results are
// grouped by user_id in Go and truncated with the exact same per-user limits
// and ordering the per-user queries used, so the risk engine inputs are
// identical.
func (s *Store) loadConnectionAuditOverviewBatch(ctx context.Context, userIDs []int64, since time.Time, at time.Time) (*connectionAuditOverviewBatch, error) {
	out := &connectionAuditOverviewBatch{
		reportsByUser:  make(map[int64][]model.ConnectionAuditReport, len(userIDs)),
		episodesByUser: make(map[int64][]model.ConnectionProbeEpisode, len(userIDs)),
		robustZByUser:  make(map[int64]float64, len(userIDs)),
		truncatedUsers: make(map[int64]bool, len(userIDs)),
	}
	if len(userIDs) == 0 {
		return out, nil
	}
	sinceText := since.UTC().Format(time.RFC3339Nano)
	for offset := 0; offset < len(userIDs); offset += connectionAuditUserBatchSize {
		end := offset + connectionAuditUserBatchSize
		if end > len(userIDs) {
			end = len(userIDs)
		}
		batch := userIDs[offset:end]
		reports, err := s.batchConnectionAuditReportsForRisk(ctx, batch, sinceText, connectionAuditRiskReportLimit)
		if err != nil {
			return nil, err
		}
		for userID, items := range reports {
			out.reportsByUser[userID] = items
			if len(items) >= connectionAuditRiskReportLimit {
				out.truncatedUsers[userID] = true
			}
		}
		episodes, err := s.batchConnectionProbeEpisodes(ctx, batch, sinceText, 200)
		if err != nil {
			return nil, err
		}
		for userID, items := range episodes {
			out.episodesByUser[userID] = items
		}
		buckets, err := s.batchConnectionAuditRobustZBuckets(ctx, batch, at)
		if err != nil {
			return nil, err
		}
		for userID, items := range buckets {
			out.robustZByUser[userID] = computeConnectionAuditRobustZ(items, at)
		}
	}
	return out, nil
}

func inClause(count int) string {
	placeholders := make([]string, count)
	for index := range placeholders {
		placeholders[index] = "?"
	}
	return strings.Join(placeholders, ",")
}

// batchConnectionAuditReportsForRisk loads the most recent risk-limit reports
// per user in one query, preserving the per-user ended_at DESC truncation of
// listConnectionAuditReportsForRisk.
// connectionAuditEvaluationColumns is the subset of a report the risk
// evaluation reads.
//
// The evaluation path loaded all 47 columns of up to
// connectionAuditRiskReportLimit rows per user and then read 20 of them. On a
// production Controller that was 65,013 rows for the busiest user, reloaded
// every time the queue re-evaluated them, and it was the single largest
// consumer of Controller CPU.
//
// The set below is exactly what evaluateConnectionAuditUser and everything it
// calls touch - 26 of the 47. A report loaded this way is deliberately partial,
// which is a real hazard: a risk rule that starts reading a 27th field would
// silently see a zero value.
//
// The guard against that is not this comment but
// TestConnectionAuditUserDetailUsesSingleUserRiskPath, which compares the
// summary produced from a full row load against the one produced from this
// projection and requires them to be identical. Three separate omissions were
// caught by it while this list was being derived: node identity (server_id, inbound_id), the fanout window (started_at, ended_at) and geo quality
// (geo_database_revision).
const connectionAuditEvaluationColumns = `server_id,user_id,inbound_id,device_id_hash,source_ip,route_id,
	source_country_code,source_country,source_isp,geo_database_revision,network,connection_count,
	upload_bytes,download_bytes,payload_first_at,payload_last_at,probe_state,internal_probe,
	active_peak,bucket_capacity,dropped_bucket_count,collection_generation,collection_ended_at,
	started_at,ended_at`

func scanConnectionAuditEvaluationRow(rows *sql.Rows) (model.ConnectionAuditReport, error) {
	var item model.ConnectionAuditReport
	var payloadFirstAt, payloadLastAt sql.NullString
	var collectionEndedAt, startedAt, endedAt string
	var internalProbe int
	var inboundID sql.NullInt64
	if err := rows.Scan(&item.ServerID, &item.UserID, &inboundID, &item.DeviceIDHash, &item.SourceIP, &item.RouteID,
		&item.SourceCountryCode, &item.SourceCountry, &item.SourceISP, &item.GeoDatabaseRevision, &item.Network, &item.ConnectionCount,
		&item.UploadBytes, &item.DownloadBytes, &payloadFirstAt, &payloadLastAt, &item.ProbeState, &internalProbe,
		&item.ActivePeak, &item.BucketCapacity, &item.DroppedBucketCount, &item.CollectionGeneration, &collectionEndedAt,
		&startedAt, &endedAt); err != nil {
		return item, err
	}
	item.InternalProbe = internalProbe == 1
	if inboundID.Valid {
		value := inboundID.Int64
		item.InboundID = &value
	}
	if payloadFirstAt.Valid {
		item.PayloadFirstAt = parseTime(payloadFirstAt.String)
	}
	if payloadLastAt.Valid {
		item.PayloadLastAt = parseTime(payloadLastAt.String)
	}
	item.CollectionEndedAt = parseTime(collectionEndedAt)
	item.StartedAt = parseTime(startedAt)
	item.EndedAt = parseTime(endedAt)
	return item, nil
}

// connectionAuditEvaluationReports loads one user's reports for risk
// evaluation, newest first.
func (s *Store) connectionAuditEvaluationReports(ctx context.Context, userID int64, since string, limit int) ([]model.ConnectionAuditReport, error) {
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, `select `+connectionAuditEvaluationColumns+`
		from connection_audit_reports
		where user_id=? and ended_at>=?
		order by ended_at desc
		limit ?`, userID, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ConnectionAuditReport{}
	for rows.Next() {
		item, scanErr := scanConnectionAuditEvaluationRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// connectionAuditRiskReportColumns is the row shape both report loaders below
// read, kept in one place so the single-user and batch forms cannot drift.
const connectionAuditRiskReportColumns = `report_id,server_id,user_id,inbound_id,path_id,device_id_hash,credential_epoch,client_instance_id_hash,
	source_ip,route_id,source_geo_code,source_country_code,source_country,source_province,source_city,source_isp,geo_database_revision,
	network,connection_count,closed_count,duration_total_ms,duration_max_ms,
	upload_bytes,download_bytes,payload_first_at,payload_last_at,duration_le_1s_count,duration_le_5s_count,duration_le_20s_count,duration_gt_20s_count,
	probe_state,internal_probe,presence_sequence,active_peak,active_at_end,collection_generation,bucket_capacity,dropped_bucket_count,
	collection_started_at,collection_ended_at,started_at,ended_at,created_at`

func (s *Store) batchConnectionAuditReportsForRisk(ctx context.Context, userIDs []int64, since string, limit int) (map[int64][]model.ConnectionAuditReport, error) {
	// The risk queue evaluates one user at a time, and for one user the window
	// function is the same answer as an ordered limit - with none of the work.
	// row_number() has to number every row in the window before the outer
	// filter can drop any, so it read and materialised the user's whole day to
	// return a prefix of it. Ordered by the index instead, SQLite stops once it
	// has the rows asked for.
	if len(userIDs) == 1 {
		items, err := s.connectionAuditEvaluationReports(ctx, userIDs[0], since, limit)
		if err != nil {
			return nil, err
		}
		return map[int64][]model.ConnectionAuditReport{userIDs[0]: items}, nil
	}
	args := []any{since}
	for _, userID := range userIDs {
		args = append(args, userID)
	}
	args = append(args, limit)
	query := `select
		report_id,server_id,user_id,inbound_id,path_id,device_id_hash,credential_epoch,client_instance_id_hash,
		source_ip,route_id,source_geo_code,source_country_code,source_country,source_province,source_city,source_isp,geo_database_revision,
		network,connection_count,closed_count,duration_total_ms,duration_max_ms,
		upload_bytes,download_bytes,payload_first_at,payload_last_at,duration_le_1s_count,duration_le_5s_count,duration_le_20s_count,duration_gt_20s_count,
		probe_state,internal_probe,presence_sequence,active_peak,active_at_end,collection_generation,bucket_capacity,dropped_bucket_count,
		collection_started_at,collection_ended_at,started_at,ended_at,created_at
		from (
			select r.report_id,r.server_id,r.user_id,r.inbound_id,r.path_id,r.device_id_hash,r.credential_epoch,r.client_instance_id_hash,
			r.source_ip,r.route_id,r.source_geo_code,r.source_country_code,r.source_country,r.source_province,r.source_city,r.source_isp,r.geo_database_revision,
			r.network,r.connection_count,r.closed_count,r.duration_total_ms,r.duration_max_ms,
			r.upload_bytes,r.download_bytes,r.payload_first_at,r.payload_last_at,r.duration_le_1s_count,r.duration_le_5s_count,r.duration_le_20s_count,r.duration_gt_20s_count,
			r.probe_state,r.internal_probe,r.presence_sequence,r.active_peak,r.active_at_end,r.collection_generation,r.bucket_capacity,r.dropped_bucket_count,
			r.collection_started_at,r.collection_ended_at,r.started_at,r.ended_at,r.created_at,
			row_number() over (partition by r.user_id order by r.ended_at desc) as _rn
			from connection_audit_reports r
			where r.ended_at>=? and r.user_id in (` + inClause(len(userIDs)) + `)
		) where _rn<=?` // #nosec G201 -- placeholders are generated as ?,? only.
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]model.ConnectionAuditReport{}
	for rows.Next() {
		item, scanErr := scanConnectionAuditReportRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out[item.UserID] = append(out[item.UserID], item)
	}
	return out, rows.Err()
}

// batchConnectionProbeEpisodes loads probe episodes for many users in one
// query, ordered per user by ended_at DESC like listConnectionProbeEpisodes.
func (s *Store) batchConnectionProbeEpisodes(ctx context.Context, userIDs []int64, since string, limit int) (map[int64][]model.ConnectionProbeEpisode, error) {
	args := []any{}
	for _, userID := range userIDs {
		args = append(args, userID)
	}
	args = append(args, since)
	query := `select id,user_id,device_id_hash,state,score,node_count,connection_count,upload_bytes,download_bytes,started_at,ended_at,updated_at
		from connection_probe_episodes where user_id in (` + inClause(len(userIDs)) + `) and ended_at>=? order by user_id,ended_at desc` // #nosec G201 -- placeholders are generated as ?,? only.
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]model.ConnectionProbeEpisode{}
	for rows.Next() {
		var episode model.ConnectionProbeEpisode
		var startedAt, endedAt, updatedAt string
		if err := rows.Scan(&episode.ID, &episode.UserID, &episode.DeviceIDHash, &episode.State, &episode.Score, &episode.NodeCount, &episode.ConnectionCount, &episode.UploadBytes, &episode.DownloadBytes, &startedAt, &endedAt, &updatedAt); err != nil {
			return nil, err
		}
		episode.StartedAt = parseTime(startedAt)
		episode.EndedAt = parseTime(endedAt)
		episode.UpdatedAt = parseTime(updatedAt)
		if len(out[episode.UserID]) < limit {
			out[episode.UserID] = append(out[episode.UserID], episode)
		}
	}
	return out, rows.Err()
}

type auditHourBucket struct {
	at    time.Time
	value float64
}

// batchConnectionAuditRobustZBuckets loads the 28-day hourly connection-count
// buckets for many users. When the hourly rollup read path is active and a
// user has no dirty hours in range, buckets come from connection_audit_hourly.
// Otherwise the original raw GROUP BY path remains the source of truth.
func (s *Store) batchConnectionAuditRobustZBuckets(ctx context.Context, userIDs []int64, at time.Time) (map[int64][]auditHourBucket, error) {
	at = at.UTC()
	currentStart := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), 0, 0, 0, time.UTC)
	since := currentStart.Add(-28 * 24 * time.Hour)
	until := currentStart.Add(time.Hour)
	state, err := s.GetAuditRollupState(ctx)
	if err == nil && state.BackfillComplete && state.ReadPath == "hourly" && state.AlgorithmVersion == connectionAuditHourlyAlgorithm {
		// A dirty hour invalidates that hour, not the user's whole window.
		//
		// Falling back to raw for the entire 28 days as soon as one bucket was
		// dirty meant the rollup was never used for exactly the users it
		// matters for: an active user always has a dirty current hour, so every
		// evaluation re-aggregated every report they had ever filed. On a
		// production Controller that was 937k rows, every 15 seconds.
		dirty, dirtyErr := s.connectionAuditHourlyDirtyHours(ctx, userIDs, since, until)
		if dirtyErr != nil {
			return nil, dirtyErr
		}
		hourlyUsers := make([]int64, 0, len(userIDs))
		rawUsers := make([]int64, 0)
		for _, userID := range userIDs {
			// Past a bound the per-hour repair stops being cheaper than one
			// window aggregate, so a large backlog keeps the old path.
			if len(dirty[userID]) > connectionAuditMaxRepairedHours {
				rawUsers = append(rawUsers, userID)
				continue
			}
			hourlyUsers = append(hourlyUsers, userID)
		}
		out := map[int64][]auditHourBucket{}
		if len(hourlyUsers) > 0 {
			hourly, loadErr := s.loadConnectionAuditHourlyBuckets(ctx, hourlyUsers, since, until)
			if loadErr != nil {
				return nil, loadErr
			}
			for userID, buckets := range hourly {
				out[userID] = buckets
			}
			for _, userID := range hourlyUsers {
				hours := dirty[userID]
				if len(hours) == 0 {
					continue
				}
				repaired, repairErr := s.connectionAuditRawHourBuckets(ctx, userID, hours)
				if repairErr != nil {
					return nil, repairErr
				}
				out[userID] = mergeAuditHourBuckets(out[userID], hours, repaired)
			}
		}
		if len(rawUsers) > 0 {
			raw, rawErr := s.batchConnectionAuditRobustZBucketsRaw(ctx, rawUsers, at)
			if rawErr != nil {
				return nil, rawErr
			}
			for userID, buckets := range raw {
				out[userID] = buckets
			}
		}
		return out, nil
	}
	return s.batchConnectionAuditRobustZBucketsRaw(ctx, userIDs, at)
}

func (s *Store) batchConnectionAuditRobustZBucketsRaw(ctx context.Context, userIDs []int64, at time.Time) (map[int64][]auditHourBucket, error) {
	at = at.UTC()
	currentStart := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), 0, 0, 0, time.UTC)
	args := []any{currentStart.Add(-28 * 24 * time.Hour).Format(time.RFC3339Nano), currentStart.Add(time.Hour).Format(time.RFC3339Nano)}
	for _, userID := range userIDs {
		args = append(args, userID)
	}
	query := `select user_id,strftime('%Y-%m-%dT%H:00:00Z',started_at) as hour_bucket,coalesce(sum(connection_count),0)
		from connection_audit_reports
		where started_at>=? and started_at<? and internal_probe=0 and probe_state not in ('confirmed','candidate') and dropped_bucket_count=0 and user_id in (` + inClause(len(userIDs)) + `)
		group by user_id,hour_bucket` // #nosec G201 -- placeholders are generated as ?,? only.
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]auditHourBucket{}
	for rows.Next() {
		var userID int64
		var rawBucket string
		var value float64
		if err := rows.Scan(&userID, &rawBucket, &value); err != nil {
			return nil, err
		}
		out[userID] = append(out[userID], auditHourBucket{at: parseTime(rawBucket), value: value})
	}
	return out, rows.Err()
}

// computeConnectionAuditRobustZ applies the median/MAD robust-Z math to the
// hourly buckets of one user, replicating connectionAuditRobustZ exactly.
func computeConnectionAuditRobustZ(buckets []auditHourBucket, at time.Time) float64 {
	at = at.UTC()
	currentStart := time.Date(at.Year(), at.Month(), at.Day(), at.Hour(), 0, 0, 0, time.UTC)
	current := 0.0
	history := []float64{}
	for _, bucket := range buckets {
		if bucket.at.Equal(currentStart) {
			current = bucket.value
			continue
		}
		if bucket.at.Before(currentStart) && bucket.at.Weekday() == at.Weekday() && bucket.at.Hour() == at.Hour() {
			history = append(history, bucket.value)
		}
	}
	if len(history) < 3 {
		return 0
	}
	median := medianAuditValues(history)
	deviations := make([]float64, 0, len(history))
	for _, value := range history {
		deviations = append(deviations, math.Abs(value-median))
	}
	mad := medianAuditValues(deviations)
	robustZ := (current - median) / (1.4826*mad + math.Max(1, 0.1*median))
	if robustZ < 0 {
		return 0
	}
	return math.Round(robustZ*10) / 10
}

func (s *Store) connectionAuditRobustZ(ctx context.Context, userID int64, at time.Time) (float64, error) {
	buckets, err := s.batchConnectionAuditRobustZBuckets(ctx, []int64{userID}, at)
	if err != nil {
		return 0, err
	}
	return computeConnectionAuditRobustZ(buckets[userID], at), nil
}

func medianAuditValues(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	values = append([]float64(nil), values...)
	sort.Float64s(values)
	middle := len(values) / 2
	if len(values)%2 == 1 {
		return values[middle]
	}
	return (values[middle-1] + values[middle]) / 2
}

func normalizedAuditValue(value float64, threshold model.AuditThreshold) float64 {
	soft, hard := float64(threshold.Soft), float64(threshold.Hard)
	if value <= soft {
		return 0
	}
	if hard <= soft {
		return 1
	}
	return clampFloat((value-soft)/(hard-soft), 0, 1)
}

func clampFloat(value, lower, upper float64) float64 {
	return math.Max(lower, math.Min(upper, value))
}

func roundAuditFloat(value float64) float64 {
	return math.Round(value*100) / 100
}

func (s *Store) refreshConnectionProbeEpisodes(ctx context.Context, userID int64, at time.Time) error {
	if userID <= 0 {
		return nil
	}
	cutoff := at.Add(-10*time.Minute - connectionAuditProbeWindow)
	assignedNodes, err := s.connectionAuditAssignedNodes(ctx, userID, at.Add(-24*time.Hour))
	if err != nil {
		return err
	}
	reports, err := s.listConnectionAuditReportsStartedSince(ctx, userID, cutoff, 50000)
	if err != nil {
		return err
	}
	byIdentity := map[string][]model.ConnectionAuditReport{}
	for _, report := range reports {
		if report.InternalProbe {
			continue
		}
		key := connectionAuditReportIdentity(report).key()
		byIdentity[key] = append(byIdentity[key], report)
	}
	history, err := s.historyDB()
	if err != nil {
		return err
	}
	// Match the health path: acquire the core writer before the history writer.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	historyTx, err := history.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer historyTx.Rollback()
	cutoffRaw := cutoff.UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `delete from connection_probe_episodes where user_id=? and ended_at>=?`, userID, cutoffRaw); err != nil {
		return err
	}
	if _, err := historyTx.ExecContext(ctx, `update connection_audit_reports set probe_state='' where user_id=? and ended_at>=? and internal_probe=0`, userID, cutoffRaw); err != nil {
		return err
	}
	// Per-state batched probe_state writes: one statement per distinct state
	// per refresh instead of one statement per report. The state set is closed
	// (candidate / confirmed / normal_traffic), so grouping by state reproduces
	// exactly the same rows the per-report updates produced.
	reportIDsByState := map[string][]string{}
	dirtyHours := map[int64][]time.Time{}
	for key, items := range byIdentity {
		sort.SliceStable(items, func(i, j int) bool { return items[i].StartedAt.Before(items[j].StartedAt) })
		for start := 0; start < len(items); {
			end := start + 1
			for end < len(items) && !items[end].StartedAt.After(items[start].StartedAt.Add(connectionAuditProbeWindow)) {
				end++
			}
			group := items[start:end]
			threshold := connectionProbeCandidateThreshold(len(assignedNodes[key]))
			episode, state := classifyConnectionProbeEpisode(userID, group, threshold, at)
			if state != "" {
				for _, report := range group {
					reportIDsByState[state] = append(reportIDsByState[state], report.ReportID)
					dirtyHours[userID] = append(dirtyHours[userID], report.StartedAt)
				}
				if _, err := tx.ExecContext(ctx, `insert into connection_probe_episodes(id,user_id,device_id_hash,state,score,node_count,connection_count,upload_bytes,download_bytes,started_at,ended_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?)`, episode.ID, episode.UserID, episode.DeviceIDHash, episode.State, episode.Score, episode.NodeCount, episode.ConnectionCount, episode.UploadBytes, episode.DownloadBytes, episode.StartedAt.UTC().Format(time.RFC3339Nano), episode.EndedAt.UTC().Format(time.RFC3339Nano), now()); err != nil {
					return err
				}
			}
			start = end
		}
	}
	states := make([]string, 0, len(reportIDsByState))
	for state := range reportIDsByState {
		states = append(states, state)
	}
	sort.Strings(states)
	for _, state := range states {
		ids := reportIDsByState[state]
		for offset := 0; offset < len(ids); offset += connectionAuditProbeBatchSize {
			end := offset + connectionAuditProbeBatchSize
			if end > len(ids) {
				end = len(ids)
			}
			chunk := ids[offset:end]
			args := make([]any, 0, len(chunk)+1)
			args = append(args, state)
			for _, id := range chunk {
				args = append(args, id)
			}
			if _, err := historyTx.ExecContext(ctx, `update connection_audit_reports set probe_state=? where report_id in (`+inClause(len(chunk))+`)`, args...); err != nil {
				return err
			}
		}
	}
	// Clearing probe_state for the window also changes Robust-Z eligibility.
	for _, report := range reports {
		if report.InternalProbe {
			continue
		}
		dirtyHours[userID] = append(dirtyHours[userID], report.StartedAt)
	}
	if err := markConnectionAuditHoursDirtyTx(historyTx, ctx, dirtyHours); err != nil {
		return err
	}
	if err := historyTx.Commit(); err != nil {
		return err
	}
	return tx.Commit()
}

// RefreshConnectionProbeEpisodes rebuilds recent derived probe state for one
// user. Controller scheduling keeps this expensive scan off ingest requests.
func (s *Store) RefreshConnectionProbeEpisodes(ctx context.Context, userID int64, at time.Time) error {
	return s.refreshConnectionProbeEpisodes(ctx, userID, at)
}

func (s *Store) connectionAuditAssignedNodes(ctx context.Context, userID int64, since time.Time) (map[string]map[string]struct{}, error) {
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	rows, err := history.QueryContext(ctx, `select distinct device_id_hash,source_ip,server_id,coalesce(inbound_id,0)
		from connection_audit_reports where user_id=? and ended_at>=? and internal_probe=0`, userID, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	assignedNodes := map[string]map[string]struct{}{}
	for rows.Next() {
		var report model.ConnectionAuditReport
		var inboundID int64
		report.UserID = userID
		if err := rows.Scan(&report.DeviceIDHash, &report.SourceIP, &report.ServerID, &inboundID); err != nil {
			return nil, err
		}
		if inboundID != 0 {
			report.InboundID = &inboundID
		}
		key := connectionAuditReportIdentity(report).key()
		if assignedNodes[key] == nil {
			assignedNodes[key] = map[string]struct{}{}
		}
		assignedNodes[key][connectionAuditNode(report)] = struct{}{}
	}
	return assignedNodes, rows.Err()
}

func connectionProbeCandidateThreshold(assigned int) int {
	return min(8, max(4, int(math.Ceil(0.25*float64(assigned)))))
}

func classifyConnectionProbeEpisode(userID int64, reports []model.ConnectionAuditReport, threshold int, at time.Time) (model.ConnectionProbeEpisode, string) {
	if len(reports) == 0 {
		return model.ConnectionProbeEpisode{}, ""
	}
	nodes := map[string]struct{}{}
	connectionsByNode := map[string]int64{}
	bytesByNode := map[string]int64{}
	var connections, upload, download, closed, shortClosed int64
	startedAt, endedAt := reports[0].StartedAt, reports[0].EndedAt
	latestStart := startedAt
	deviceID := reports[0].DeviceIDHash
	cancelled := false
	activeAfterBudget := false
	for _, report := range reports {
		node := connectionAuditNode(report)
		nodes[node] = struct{}{}
		connectionsByNode[node] += report.ConnectionCount
		bytesByNode[node] += report.UploadBytes + report.DownloadBytes
		connections += report.ConnectionCount
		upload += report.UploadBytes
		download += report.DownloadBytes
		closed += report.ClosedCount
		shortClosed += report.DurationLE1SCount + report.DurationLE5SCount
		if report.StartedAt.Before(startedAt) {
			startedAt = report.StartedAt
		}
		if report.StartedAt.After(latestStart) {
			latestStart = report.StartedAt
		}
		if report.EndedAt.After(endedAt) {
			endedAt = report.EndedAt
		}
		if report.DurationMaxMS > int64((20*time.Second)/time.Millisecond) && report.UploadBytes+report.DownloadBytes > 256*1024 {
			cancelled = true
		}
		if report.ActiveAtEnd > 0 && report.CollectionEndedAt.After(startedAt.Add(connectionAuditProbeWindow)) {
			activeAfterBudget = true
		}
	}
	if len(nodes) < threshold {
		return model.ConnectionProbeEpisode{}, ""
	}
	totalBytes := upload + download
	if totalBytes > 4*1024*1024 || activeAfterBudget {
		cancelled = true
	}
	for _, count := range connectionsByNode {
		if count > 5 {
			cancelled = true
		}
	}
	score := 25
	if latestStart.Sub(startedAt) <= 10*time.Second {
		score += 15
	}
	if closed > 0 && float64(shortClosed)/float64(closed) >= 0.90 {
		score += 20
	}
	nodeBytes := make([]float64, 0, len(bytesByNode))
	for _, value := range bytesByNode {
		nodeBytes = append(nodeBytes, float64(value))
	}
	if medianAuditValues(nodeBytes) <= 64*1024 && totalBytes <= 4*1024*1024 {
		score += 20
	}
	perNodeWithinBudget := true
	for _, count := range connectionsByNode {
		if count > 3 {
			perNodeWithinBudget = false
			break
		}
	}
	if perNodeWithinBudget {
		score += 10
	}
	if !at.Before(startedAt.Add(connectionAuditProbeWindow)) && !activeAfterBudget {
		score += 10
	}
	state := "candidate"
	if cancelled {
		state = "normal_traffic"
	} else if score >= 75 {
		state = "confirmed"
	}
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%d", userID, connectionAuditReportIdentity(reports[0]).key(), startedAt.UnixNano())))
	episode := model.ConnectionProbeEpisode{ID: "probe_" + hex.EncodeToString(digest[:12]), UserID: userID, DeviceIDHash: deviceID, State: state, Score: min(100, score), NodeCount: len(nodes), ConnectionCount: connections, UploadBytes: upload, DownloadBytes: download, StartedAt: startedAt, EndedAt: endedAt, UpdatedAt: at}
	return episode, state
}

func (s *Store) listConnectionProbeEpisodes(ctx context.Context, userID int64, since time.Time, limit int) ([]model.ConnectionProbeEpisode, error) {
	if limit < 1 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `select id,user_id,device_id_hash,state,score,node_count,connection_count,upload_bytes,download_bytes,started_at,ended_at,updated_at from connection_probe_episodes where user_id=? and ended_at>=? order by ended_at desc limit ?`, userID, since.UTC().Format(time.RFC3339Nano), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ConnectionProbeEpisode{}
	for rows.Next() {
		var episode model.ConnectionProbeEpisode
		var startedAt, endedAt, updatedAt string
		if err := rows.Scan(&episode.ID, &episode.UserID, &episode.DeviceIDHash, &episode.State, &episode.Score, &episode.NodeCount, &episode.ConnectionCount, &episode.UploadBytes, &episode.DownloadBytes, &startedAt, &endedAt, &updatedAt); err != nil {
			return nil, err
		}
		episode.StartedAt = parseTime(startedAt)
		episode.EndedAt = parseTime(endedAt)
		episode.UpdatedAt = parseTime(updatedAt)
		out = append(out, episode)
	}
	return out, rows.Err()
}

// connectionAuditRawWindowHours is how far back report-level evidence exists.
// A window longer than this is served with rollup totals and a shorter evidence
// window rather than silently answering from whatever survived the last purge.
func (s *Store) connectionAuditRawWindowHours(ctx context.Context) int {
	settings, err := s.ListSettings(ctx)
	if err != nil {
		return DefaultConnectionAuditRetentionDays * 24
	}
	return ConnectionAuditRetentionDays(settings) * 24
}

// applyRollupWindowTotals replaces the window totals that were computed from
// the shorter evidence window with the exact totals for the requested window.
//
// Only the totals are replaced. Everything derived from the reports themselves
// - risk score, clone evidence, node fanout, online devices, coverage - keeps
// the value the evidence window produced, because the rollup cannot reconstruct
// it and pretending otherwise would be the opposite of useful.
func (s *Store) applyRollupWindowTotals(ctx context.Context, users []model.ConnectionAuditUserSummary, since, until time.Time) (time.Time, error) {
	covered := time.Time{}
	if len(users) == 0 {
		return covered, nil
	}
	userIDs := make([]int64, 0, len(users))
	for index := range users {
		userIDs = append(userIDs, users[index].UserID)
	}
	totals, err := s.ConnectionAuditWindowTotalsFromRollup(ctx, userIDs, since, until)
	if err != nil {
		return covered, err
	}
	for index := range users {
		item := &users[index]
		windowTotals := totals[item.UserID]
		if windowTotals == nil {
			continue
		}
		if !windowTotals.CoveredFromHour.IsZero() && (covered.IsZero() || windowTotals.CoveredFromHour.Before(covered)) {
			covered = windowTotals.CoveredFromHour
		}
		item.ConnectionCount = windowTotals.ConnectionCount
		item.ReportCount = windowTotals.ReportCount
		item.UploadBytes = windowTotals.UploadBytes
		item.DownloadBytes = windowTotals.DownloadBytes
		if windowTotals.ActivePeak > item.ActivePeak {
			item.ActivePeak = windowTotals.ActivePeak
		}
		if windowTotals.LastEndedAt.After(item.LastSeenAt) {
			item.LastSeenAt = windowTotals.LastEndedAt
		}
		if windowTotals.SourceIPCount > 0 {
			item.SourceIPCount = windowTotals.SourceIPCount
		}
		if windowTotals.ServerCount > 0 {
			item.ServerCount = windowTotals.ServerCount
		}
		if windowTotals.RegionCount > 0 {
			item.SourceRegionCount = windowTotals.RegionCount
		}
		if len(windowTotals.SourceIPs) > 0 {
			subnets := map[string]struct{}{}
			for _, ip := range windowTotals.SourceIPs {
				if prefix := auditSubnet(ip); prefix != "" {
					subnets[prefix] = struct{}{}
				}
			}
			if len(subnets) > 0 {
				item.SourceSubnetCount = len(subnets)
			}
		}
		if !windowTotals.DimensionsComplete {
			item.CounterEvidence = uniqueStrings(append(item.CounterEvidence, "窗口内某些小时的去重取值超出上限，来源数量为下限估计"))
		}
	}
	return covered, nil
}

// rollupCoveredHours reports how much of the requested window the rollup
// actually measured. An installation upgraded into the extended rollup carries
// hours whose totals columns were never computed; those hours are excluded from
// the totals, and this is what the console states instead of implying the whole
// window was quiet.
func rollupCoveredHours(covered, now time.Time, windowHours int) int {
	if covered.IsZero() {
		return 0
	}
	hours := int(now.Sub(covered).Hours()) + 1
	if hours > windowHours {
		return windowHours
	}
	if hours < 0 {
		return 0
	}
	return hours
}
