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

const defaultLatencyProbeIntervalSeconds = 120

// timeNow is a seam so plan-version allocation can be exercised against a fixed
// clock instead of racing the wall clock inside a test.
var timeNow = time.Now

func normalizeLatencyProbeSettings(server *model.Server) {
	if server.LatencyProbeMode != model.LatencyProbeModeICMP {
		server.LatencyProbeMode = model.LatencyProbeModeTCP
	}
	switch server.LatencyProbePublicTarget {
	case model.ConnectivityProbeTargetCloudflare, model.ConnectivityProbeTarget12306, model.ConnectivityProbeTargetGoogle:
	default:
		server.LatencyProbePublicTarget = model.ConnectivityProbeTargetAuto
	}
	if server.LatencyProbeIntervalSeconds < 30 || server.LatencyProbeIntervalSeconds > 86400 {
		server.LatencyProbeIntervalSeconds = defaultLatencyProbeIntervalSeconds
	}
	if server.LatencyProbeSampleCount < 1 || server.LatencyProbeSampleCount > 10 {
		server.LatencyProbeSampleCount = 3
	}
	if server.LatencyProbeMaxTargets < 1 || server.LatencyProbeMaxTargets > 256 {
		server.LatencyProbeMaxTargets = 64
	}
}

func (s *Store) attachServerLatencySettings(ctx context.Context, servers []model.Server) error {
	if len(servers) == 0 {
		return nil
	}
	byID := make(map[int64]*model.Server, len(servers))
	for i := range servers {
		servers[i].LatencyProbeEnabled = true
		servers[i].LatencyProbeMode = model.LatencyProbeModeTCP
		servers[i].LatencyProbePublicTarget = model.ConnectivityProbeTargetAuto
		servers[i].LatencyProbeIntervalSeconds = defaultLatencyProbeIntervalSeconds
		servers[i].LatencyProbeSampleCount = 3
		servers[i].LatencyProbeMaxTargets = 64
		byID[servers[i].ID] = &servers[i]
	}
	serverIDs, placeholders := serverIDQueryArgs(servers)
	rows, err := s.db.QueryContext(ctx, `select server_id,enabled,mode,public_target,interval_seconds,sample_count,max_targets,resource_version,monitoring_target_task_id from server_latency_probe_settings where server_id in (`+placeholders+`)`, serverIDs...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, targetTaskID int64
		var enabled, interval, samples, maxTargets int
		var mode, publicTarget, resourceVersion string
		if err := rows.Scan(&id, &enabled, &mode, &publicTarget, &interval, &samples, &maxTargets, &resourceVersion, &targetTaskID); err != nil {
			return err
		}
		server := byID[id]
		if server == nil {
			continue
		}
		server.MonitoringTargetTaskID = targetTaskID
		server.LatencyProbeEnabled = enabled != 0
		server.LatencyProbeMode = model.LatencyProbeMode(mode)
		server.LatencyProbePublicTarget = model.ConnectivityTarget(publicTarget)
		server.LatencyProbeIntervalSeconds = interval
		server.LatencyProbeSampleCount = samples
		server.LatencyProbeMaxTargets = maxTargets
		server.LatencyProbeResourceVersion = resourceVersion
		normalizeLatencyProbeSettings(server)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for index := range servers {
		if !servers[index].LatencyProbeEnabled {
			servers[index].ConnectivityStatus = "disabled"
		}
	}
	return nil
}

// LatencyProbePlanVersion resolves the version an Agent sees for one rendered
// probe plan. The version is persisted next to the digest of the plan it was
// issued for, which gives the two properties the Agent contract depends on:
// one version never describes two different plans, and the version never moves
// backwards. Deriving it from input timestamps alone cannot do that - deleting
// or unassigning the most recently updated task shrinks the set the maximum is
// taken over, and a detected region change alters the plan without touching any
// of those timestamps.
//
// digest identifies the plan content; floor is the timestamp-derived lower
// bound, so an installation upgrading into this column still issues a version
// above whatever its Agents already hold. A plan whose digest is unchanged is
// answered from the stored value without writing anything.
func (s *Store) LatencyProbePlanVersion(ctx context.Context, serverID int64, digest string, floor int64) (int64, error) {
	if serverID <= 0 {
		return 0, errors.New("latency probe plan version requires a server")
	}
	if strings.TrimSpace(digest) == "" {
		return 0, errors.New("latency probe plan version requires a plan digest")
	}
	// Version assignment is rare (only a real content change reaches the write),
	// so one serialization point keeps concurrent rebuilds of the same plan from
	// handing out two versions for identical content.
	s.latencyPlanVersionMu.Lock()
	defer s.latencyPlanVersionMu.Unlock()
	var stored int64
	var storedDigest string
	err := s.db.QueryRowContext(ctx, `select plan_version,plan_digest from server_latency_probe_settings where server_id=?`, serverID).Scan(&stored, &storedDigest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if stored > 0 && storedDigest == digest {
		return stored, nil
	}
	next := stored
	if floor > next {
		next = floor
	}
	// The floor is built from record timestamps, so it stops being a floor the
	// moment the stored binding is lost: `plan_version` arrived as an added
	// column defaulting to 0, which left every existing server with no binding
	// while its timestamps stayed exactly where they were. Allocating from that
	// state reproduces the identical number for content that has since changed,
	// and an Agent still holding the old plan at that version then rejects every
	// delivery forever - the version matches, the bytes do not, and nothing
	// moves either side off it. Wall time is always past any record timestamp,
	// so including it here makes a reissued version impossible without leaving
	// the UnixNano space Agents already hold versions in.
	if wall := timeNow().UnixNano(); wall > next {
		next = wall
	}
	next++
	ts := now()
	if _, err := s.db.ExecContext(ctx, `insert into server_latency_probe_settings(server_id,plan_version,plan_digest,updated_at) values(?,?,?,?) on conflict(server_id) do update set plan_version=excluded.plan_version,plan_digest=excluded.plan_digest`, serverID, next, digest, ts); err != nil {
		return 0, err
	}
	return next, nil
}

// LatencyProbePlanBinding is the version a server's current plan content was
// issued under. It is what an Agent-reported plan identity is compared against.
type LatencyProbePlanBinding struct {
	ServerID    int64
	PlanVersion int64
	PlanDigest  string
}

func (s *Store) ListLatencyProbePlanBindings(ctx context.Context) ([]LatencyProbePlanBinding, error) {
	rows, err := s.db.QueryContext(ctx, `select server_id,plan_version,plan_digest from server_latency_probe_settings where plan_version>0 order by server_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LatencyProbePlanBinding{}
	for rows.Next() {
		var item LatencyProbePlanBinding
		if err := rows.Scan(&item.ServerID, &item.PlanVersion, &item.PlanDigest); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// RebindLatencyProbePlanVersion drops the stored version/content binding for one
// server, so the next rendered plan is issued a fresh version above wall time.
//
// A node that refused the current version - it already holds that version with
// different content - can never be brought onto it: the version is answered from
// the stored digest, the digest still matches, and the same refused version is
// sent again forever. Only a new version can be accepted, and only clearing the
// binding produces one without inventing a content change.
func (s *Store) RebindLatencyProbePlanVersion(ctx context.Context, serverID int64) error {
	if serverID <= 0 {
		return errors.New("latency probe plan rebind requires a server")
	}
	s.latencyPlanVersionMu.Lock()
	defer s.latencyPlanVersionMu.Unlock()
	_, err := s.db.ExecContext(ctx, `update server_latency_probe_settings set plan_digest='' where server_id=?`, serverID)
	return err
}

func (s *Store) UpdateServerLatencyProbeSettings(ctx context.Context, server *model.Server) error {
	if server == nil || server.ID <= 0 {
		return errors.New("latency probe requires a server")
	}
	normalizeLatencyProbeSettings(server)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := updateServerLatencyProbeSettingsTx(ctx, tx, server); err != nil {
		return err
	}
	return tx.Commit()
}

func updateServerLatencyProbeSettingsTx(ctx context.Context, tx *sql.Tx, server *model.Server) error {
	normalizeLatencyProbeSettings(server)
	var oldEnabled int
	var oldMode, oldPublicTarget string
	oldErr := tx.QueryRowContext(ctx, `select enabled,mode,public_target from server_latency_probe_settings where server_id=?`, server.ID).Scan(&oldEnabled, &oldMode, &oldPublicTarget)
	if oldErr != nil && oldErr != sql.ErrNoRows {
		return oldErr
	}
	updatedAt := server.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	if _, err := tx.ExecContext(ctx, `insert into server_latency_probe_settings(server_id,enabled,mode,public_target,interval_seconds,sample_count,max_targets,resource_version,updated_at,monitoring_target_task_id) values(?,?,?,?,?,?,?,?,?,?) on conflict(server_id) do update set enabled=excluded.enabled,mode=excluded.mode,public_target=excluded.public_target,interval_seconds=excluded.interval_seconds,sample_count=excluded.sample_count,max_targets=excluded.max_targets,resource_version=excluded.resource_version,updated_at=excluded.updated_at,monitoring_target_task_id=excluded.monitoring_target_task_id`, server.ID, boolInt(server.LatencyProbeEnabled), server.LatencyProbeMode, server.LatencyProbePublicTarget, server.LatencyProbeIntervalSeconds, server.LatencyProbeSampleCount, server.LatencyProbeMaxTargets, server.LatencyProbeResourceVersion, updatedAt.Format(time.RFC3339Nano), server.MonitoringTargetTaskID); err != nil {
		return err
	}
	newEnabled := boolInt(server.LatencyProbeEnabled)
	if oldErr == sql.ErrNoRows || oldEnabled != newEnabled {
		state := "disabled"
		if server.LatencyProbeEnabled {
			state = "enabled"
		}
		if _, err := recordConnectivitySettingEvent(ctx, tx, server.ID, server.LatencyProbeEnabled, updatedAt, "latency-setting:"+updatedAt.Format(time.RFC3339Nano)+":"+state, "latency_setting"); err != nil {
			return err
		}
	}
	publicChanged := oldErr == nil && oldEnabled == 1 && newEnabled == 1 && (oldMode != string(server.LatencyProbeMode) || oldPublicTarget != string(server.LatencyProbePublicTarget))
	if publicChanged {
		if _, err := tx.ExecContext(ctx, `update server_telemetry set connectivity_available=-1,connectivity_latency_ms=0,connectivity_checked_at=null,connectivity_error='' where server_id=?`, server.ID); err != nil {
			return err
		}
		if _, err := insertConnectivityEvent(ctx, tx, model.ServerConnectivityEvent{ServerID: server.ID, Kind: model.ConnectivityEventProbeTargetChanged, Source: "latency_setting", EffectiveAt: updatedAt, EventKey: "latency-target:" + updatedAt.Format(time.RFC3339Nano) + ":" + string(server.LatencyProbeMode) + ":" + string(server.LatencyProbePublicTarget)}); err != nil {
			return err
		}
	}
	if newEnabled == 0 {
		if _, err := tx.ExecContext(ctx, `update server_telemetry set connectivity_available=-1,connectivity_latency_ms=0,connectivity_checked_at=null,connectivity_error='' where server_id=?`, server.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateUnifiedLatencyProbeSettings(ctx context.Context) error {
	const key = "migration.controller-db-20260813-unified-latency-probes"
	var marker string
	if err := s.db.QueryRowContext(ctx, `select value from app_settings where key=?`, key).Scan(&marker); err == nil {
		return nil
	} else if err != sql.ErrNoRows {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `update server_latency_probe_settings set enabled=coalesce((select connectivity_probe_enabled from server_telemetry where server_id=server_latency_probe_settings.server_id),1),mode='tcp',public_target=coalesce((select connectivity_probe_target from server_telemetry where server_id=server_latency_probe_settings.server_id),'auto'),interval_seconds=60,regions_json='[]',provinces_json='[]',carriers_json='[]'`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into server_latency_probe_settings(server_id,enabled,mode,public_target,interval_seconds,sample_count,regions_json,max_targets,resource_version,updated_at) select s.id,coalesce(t.connectivity_probe_enabled,1),'tcp',coalesce(t.connectivity_probe_target,'auto'),60,3,'[]',64,'',? from servers s left join server_telemetry t on t.server_id=s.id where not exists(select 1 from server_latency_probe_settings l where l.server_id=s.id)`, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?)`, key, "completed", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListLatencyProbeResults(ctx context.Context, serverID int64, limit int) ([]model.LatencyProbeResult, error) {
	if limit <= 0 || limit > 4096 {
		limit = 512
	}
	if _, err := s.historyDB(); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `select probe_id,kind,task_id,task_name,mode,province,carrier,host,ip,port,available,latency_ms,min_latency_ms,p95_latency_ms,jitter_ms,sample_count,success_count,error,checked_at from server_latency_probe_results where server_id=? order by checked_at desc,id desc limit ?`, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []model.LatencyProbeResult{}
	for rows.Next() {
		var item model.LatencyProbeResult
		var available int
		var checked string
		if err := rows.Scan(&item.ProbeID, &item.Kind, &item.TaskID, &item.TaskName, &item.Mode, &item.Province, &item.Carrier, &item.Host, &item.IP, &item.Port, &available, &item.LatencyMS, &item.MinLatencyMS, &item.P95LatencyMS, &item.JitterMS, &item.SampleCount, &item.SuccessCount, &item.Error, &checked); err != nil {
			return nil, err
		}
		item.Available = available != 0
		item.CheckedAt = parseTime(checked)
		if item.Kind == "regional" && strings.TrimSpace(item.TaskName) == "" {
			item.TaskName = latencyProbeTargetLabel(item.Province, item.Carrier)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

const maxRegionalLatencyPointBuckets = 360

func (s *Store) ListRegionalLatencyPoints(ctx context.Context, serverID int64, from, to time.Time, bucket time.Duration) ([]model.ServerRegionalLatencyPoint, *time.Time, error) {
	result, err := s.QueryLatencyBuckets(ctx, serverID, from, to, bucket)
	return result.Points, result.DataStart, err
}

func LatencyProbeTargetKey(kind string, taskID int64, province, carrier string) string {
	if kind == "public" {
		return "public"
	}
	if taskID > 0 {
		return "task_" + strconv.FormatInt(taskID, 10)
	}
	return strings.TrimSpace(province) + " · " + strings.TrimSpace(carrier)
}

const latencyBucketsSQL = `
		select
			case when kind='public' then 'public' when task_id>0 then 'task_'||task_id else trim(province)||' · '||trim(carrier) end as target_key,
			cast((unixepoch(checked_at)-unixepoch(?))/? as integer) as bucket_index,
			max(kind), max(task_id),
			max(case when kind='public' then '公网探测' when trim(task_name)<>'' then task_name else trim(province)||' · '||trim(carrier) end),
			max(mode), max(province), max(carrier),
			sum(case when available=1 and success_count>0 and latency_ms>0 then latency_ms else 0 end),
			count(case when available=1 and success_count>0 and latency_ms>0 then 1 end),
			min(case when available=1 and latency_ms>0 then latency_ms end),
			max(case when available=1 and latency_ms>0 then latency_ms end),
			sum(sample_count), sum(success_count), count(*),
			sum(case when available=1 then 1 else 0 end),
			avg(case when available=1 and latency_ms>0 then latency_ms end), min(checked_at),
            min(case when available=1 and success_count>0 and latency_ms>0 then latency_ms end),
            max(case when available=1 and success_count>0 and latency_ms>0 then latency_ms end),
 count(case when available=1 and latency_ms>0 then 1 end), max(checked_at)
		from server_latency_probe_results
		where server_id=? and checked_at>=? and checked_at<? and kind in ('public','regional','custom')
		group by target_key, bucket_index
		order by target_key, bucket_index`

type LatencyBucketResult struct {
	Points          []model.ServerRegionalLatencyPoint
	Stats           []model.LatencyProbeTargetStat
	DataStart       *time.Time
	PublicPoints    []model.ServerRegionalLatencyPoint
	Failures        []LatencyFailurePoint
	ObservedThrough time.Time
}

func (s *Store) ListLatencyProbeTargetStats(ctx context.Context, serverID int64, from, to time.Time, bucket time.Duration) ([]model.LatencyProbeTargetStat, error) {
	result, err := s.queryLatencyBuckets(ctx, serverID, from, to, bucket, false, 0)
	return result.Stats, err
}

func (s *Store) QueryLatencyBuckets(ctx context.Context, serverID int64, from, to time.Time, bucket time.Duration) (LatencyBucketResult, error) {
	return s.queryLatencyBuckets(ctx, serverID, from, to, bucket, true, 0)
}

var ErrLatencyPointBudget = errors.New("history_too_large: reduce max_points or window")

func (s *Store) QueryLatencyChartBuckets(ctx context.Context, serverID int64, from, to time.Time, bucket time.Duration) (LatencyBucketResult, error) {
	if from.Nanosecond() != 0 || to.Nanosecond() != 0 {
		return LatencyBucketResult{}, errors.New("chart bounds must use whole seconds")
	}
	return s.queryLatencyBuckets(ctx, serverID, from, to, bucket, true, 12000)
}

func (s *Store) queryLatencyBuckets(ctx context.Context, serverID int64, from, to time.Time, bucket time.Duration, includeDataStart bool, pointBudget int) (LatencyBucketResult, error) {
	result := LatencyBucketResult{Points: make([]model.ServerRegionalLatencyPoint, 0)}
	from = from.UTC()
	to = to.UTC()
	if serverID <= 0 || from.IsZero() || to.IsZero() || !to.After(from) || bucket < time.Second {
		return result, errors.New("invalid latency probe target stat query")
	}
	bucketSeconds := int64(bucket / time.Second)
	bucketCount := int64((to.Sub(from) + bucket - 1) / bucket)
	if bucketSeconds <= 0 || bucketCount > maxRegionalLatencyPointBuckets {
		return result, errors.New("latency probe target stat query exceeds 360 buckets")
	}

	if _, err := s.historyDB(); err != nil {
		return result, err
	}
	if includeDataStart {
		var dataStartText sql.NullString
		if err := s.db.QueryRowContext(ctx, `select min(checked_at) from (select min(checked_at) as checked_at from server_latency_probe_results where server_id=? and kind='regional' union all select min(checked_at) from server_latency_probe_results where server_id=? and kind='custom')`, serverID, serverID).Scan(&dataStartText); err != nil {
			return result, err
		}
		if dataStartText.Valid && dataStartText.String != "" {
			at := parseTime(dataStartText.String)
			result.DataStart = &at
		}
	}
	fromText := from.Format(time.RFC3339Nano)
	toText := to.Format(time.RFC3339Nano)
	if pointBudget > 0 {
		fromText = from.Format("2006-01-02T15:04:05.000000000Z")
		toText = to.Format("2006-01-02T15:04:05.000000000Z")
	}
	query := latencyBucketsSQL
	if pointBudget > 0 {
		query += " limit " + strconv.Itoa(pointBudget+1)
	}
	rows, err := s.db.QueryContext(ctx, query, fromText, bucketSeconds, serverID, fromText, toText)
	if err != nil {
		return result, err
	}
	defer rows.Close()

	type targetTotal struct {
		stat                     model.LatencyProbeTargetStat
		latencySum, latencyCount int64
	}
	byKey := make(map[string]*targetTotal)
	rowCount := 0
	for rows.Next() {
		rowCount++
		if pointBudget > 0 && rowCount > pointBudget {
			return result, ErrLatencyPointBudget
		}
		var stat model.LatencyProbeTargetStat
		var bucketIndex, latencySum, latencyCount int64
		var minMS, maxMS, pointMin, pointMax sql.NullInt64
		var peakMS sql.NullFloat64
		var checkedAt, observedAt string
		var publicCount int64
		if err := rows.Scan(&stat.Key, &bucketIndex, &stat.Kind, &stat.TaskID, &stat.TaskName, &stat.Mode, &stat.Province, &stat.Carrier,
			&latencySum, &latencyCount, &minMS, &maxMS, &stat.SampleCount, &stat.SuccessCount, &stat.ReportCount, &stat.AvailableCount, &peakMS, &checkedAt, &pointMin, &pointMax, &publicCount, &observedAt); err != nil {
			return result, err
		}
		if observed := parseTime(observedAt); observed.After(result.ObservedThrough) {
			result.ObservedThrough = observed
		}
		if stat.Kind == "public" {
			at := from.Add(time.Duration(bucketIndex) * bucket)
			if publicCount > 0 {
				result.PublicPoints = append(result.PublicPoints, model.ServerRegionalLatencyPoint{Kind: "public", Available: true, CheckedAt: at, LatencyMS: peakMS.Float64, MinLatencyMS: minMS.Int64, MaxLatencyMS: maxMS.Int64, Count: publicCount})
			}
			if failed := stat.ReportCount - stat.AvailableCount; failed > 0 {
				result.Failures = append(result.Failures, LatencyFailurePoint{At: at, Count: failed})
			}
		}
		if strings.TrimSpace(stat.Key) == "" || stat.Key == " · " {
			continue
		}
		total := byKey[stat.Key]
		if total == nil {
			total = &targetTotal{stat: model.LatencyProbeTargetStat{Key: stat.Key}}
			byKey[stat.Key] = total
		}
		item := &total.stat
		item.Kind = max(item.Kind, stat.Kind)
		item.TaskID = max(item.TaskID, stat.TaskID)
		item.TaskName = max(item.TaskName, stat.TaskName)
		item.Mode = max(item.Mode, stat.Mode)
		item.Province = max(item.Province, stat.Province)
		item.Carrier = max(item.Carrier, stat.Carrier)
		total.latencySum += latencySum
		total.latencyCount += latencyCount
		item.SampleCount += stat.SampleCount
		item.SuccessCount += stat.SuccessCount
		item.ReportCount += stat.ReportCount
		item.AvailableCount += stat.AvailableCount
		if minMS.Valid && (item.MinMS == nil || minMS.Int64 < *item.MinMS) {
			value := minMS.Int64
			item.MinMS = &value
		}
		if maxMS.Valid && (item.MaxMS == nil || maxMS.Int64 > *item.MaxMS) {
			value := maxMS.Int64
			item.MaxMS = &value
		}
		if bucketIndex < 0 || bucketIndex >= bucketCount {
			continue
		}
		if stat.Kind != "public" {
			bucketAt := from.Add(time.Duration(bucketIndex) * bucket)
			if latencyCount > 0 {
				result.Points = append(result.Points, model.ServerRegionalLatencyPoint{
					TaskID: stat.TaskID, TaskName: stat.TaskName, Province: stat.Province, Carrier: stat.Carrier,
					Kind: "regional", Available: true, CheckedAt: bucketAt,
					LatencyMS: float64(latencySum) / float64(latencyCount), MinLatencyMS: pointMin.Int64, MaxLatencyMS: pointMax.Int64, Count: latencyCount,
				})
			}
			result.Points = appendRegionalFailurePoint(result.Points, stat.TaskID, stat.TaskName, stat.Province, stat.Carrier, bucketAt, stat.ReportCount-stat.AvailableCount)
		}
		at := parseTime(checkedAt)
		if peakMS.Valid && (item.PeakLatencyMS == nil || peakMS.Float64 > *item.PeakLatencyMS) {
			value := peakMS.Float64
			item.PeakLatencyMS = &value
			item.PeakLatencyAt = &at
		}
		loss := latencyProbeLossPercent(stat.SampleCount, stat.SuccessCount, stat.ReportCount, stat.AvailableCount)
		if loss != nil && (item.PeakLossPercent == nil || *loss > *item.PeakLossPercent) {
			item.PeakLossPercent = loss
			item.PeakLossAt = &at
		}
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	stats := make([]model.LatencyProbeTargetStat, 0, len(byKey))
	for _, total := range byKey {
		stat := total.stat
		if total.latencyCount > 0 {
			average := float64(total.latencySum) / float64(total.latencyCount)
			stat.AvgMS = &average
		}
		if stat.MinMS != nil && stat.MaxMS != nil {
			jitter := float64(*stat.MaxMS - *stat.MinMS)
			stat.JitterMS = &jitter
		}
		attachLatencyProbeTargetRates(&stat)
		stats = append(stats, stat)
	}
	sort.Slice(stats, func(i, j int) bool {
		if (stats[i].Kind == "public") != (stats[j].Kind == "public") {
			return stats[i].Kind == "public"
		}
		if stats[i].TaskName != stats[j].TaskName {
			return stats[i].TaskName < stats[j].TaskName
		}
		return stats[i].Key < stats[j].Key
	})
	sort.Slice(result.Points, func(i, j int) bool {
		left, right := result.Points[i], result.Points[j]
		if !left.CheckedAt.Equal(right.CheckedAt) {
			return left.CheckedAt.Before(right.CheckedAt)
		}
		if left.TaskName != right.TaskName {
			return left.TaskName < right.TaskName
		}
		if left.TaskID != right.TaskID {
			return left.TaskID < right.TaskID
		}
		return left.Available && !right.Available
	})
	result.Stats = stats
	return result, nil
}

func attachLatencyProbeTargetRates(stat *model.LatencyProbeTargetStat) {
	stat.LossPercent = latencyProbeLossPercent(stat.SampleCount, stat.SuccessCount, stat.ReportCount, stat.AvailableCount)
	if stat.LossPercent == nil {
		return
	}
	success := 100 - *stat.LossPercent
	stat.SuccessPercent = &success
}

func latencyProbeLossPercent(sampleCount, successCount, reportCount, availableCount int64) *float64 {
	if sampleCount > 0 {
		value := (1 - float64(successCount)/float64(sampleCount)) * 100
		if value < 0 {
			value = 0
		}
		return &value
	}
	if reportCount > 0 {
		value := (1 - float64(availableCount)/float64(reportCount)) * 100
		if value < 0 {
			value = 0
		}
		return &value
	}
	return nil
}

func (s *Store) SaveLatencyProbeResults(ctx context.Context, serverID int64, report model.LatencyProbeResultReport) error {
	started := time.Now()
	defer func() {
		if time.Since(started) > 200*time.Millisecond {
			s.latencyIngestSlowUntil.Store(time.Now().Add(30 * time.Second).UnixNano())
		}
	}()
	if serverID <= 0 || strings.TrimSpace(report.ReportID) == "" || strings.TrimSpace(report.ResourceVersion) == "" {
		return errors.New("latency probe result is missing server, report, or resource version")
	}
	checkedAt := report.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	taskIDSet := map[int64]struct{}{}
	for _, item := range report.Items {
		if strings.TrimSpace(item.ProbeID) != "" && item.TaskID > 0 {
			taskIDSet[item.TaskID] = struct{}{}
		}
	}
	validTasks := map[int64]bool{}
	if len(taskIDSet) > 0 {
		ids := make([]int64, 0, len(taskIDSet))
		for id := range taskIDSet {
			ids = append(ids, id)
		}
		rows, err := s.db.QueryContext(ctx, `select id from latency_probe_tasks where id in (`+int64Placeholders(len(ids))+`)`, int64Args(ids)...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			validTasks[id] = true
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		_ = rows.Close()
	}
	history, err := s.historyDB()
	if err != nil {
		return err
	}
	historyTx, err := history.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer historyTx.Rollback()
	insertedAny := false
	publicItems := []model.LatencyProbeResult{}
	for _, item := range report.Items {
		if strings.TrimSpace(item.ProbeID) == "" {
			continue
		}
		if item.TaskID > 0 && !validTasks[item.TaskID] {
			continue
		}
		if len(item.MeasurementRevision) > 64 {
			return errors.New("invalid measurement revision")
		}
		if len(item.Error) > 240 {
			item.Error = item.Error[:240]
		}
		result, err := historyTx.ExecContext(ctx, `insert or ignore into server_latency_probe_results(server_id,report_id,resource_version,probe_id,kind,task_id,task_name,mode,province,carrier,host,ip,port,available,latency_ms,min_latency_ms,p95_latency_ms,jitter_ms,sample_count,success_count,error,checked_at,created_at,measurement_revision) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, serverID, report.ReportID, report.ResourceVersion, item.ProbeID, item.Kind, item.TaskID, item.TaskName, item.Mode, item.Province, item.Carrier, item.Host, item.IP, item.Port, boolInt(item.Available), item.LatencyMS, item.MinLatencyMS, item.P95LatencyMS, item.JitterMS, item.SampleCount, item.SuccessCount, item.Error, checkedAt.Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano), item.MeasurementRevision)
		if err != nil {
			return err
		}
		inserted, _ := result.RowsAffected()
		if inserted > 0 {
			insertedAny = true
		}
		if item.Kind == "public" {
			publicItems = append(publicItems, item)
		}
	}
	if err := historyTx.Commit(); err != nil {
		return err
	}
	if insertedAny {
		s.invalidateLateLatency(serverID, checkedAt)
		s.invalidateMonitoringDisplay(serverID)
	}
	if len(publicItems) > 0 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		publicInserted := false
		for _, item := range publicItems {
			available := item.Available
			created, err := insertConnectivityEvent(ctx, tx, model.ServerConnectivityEvent{
				ServerID:    serverID,
				Kind:        model.ConnectivityEventProbeResult,
				Available:   &available,
				LatencyMS:   int(item.LatencyMS),
				Error:       item.Error,
				Source:      "latency_probe",
				EffectiveAt: checkedAt,
				EventKey:    "latency:" + report.ReportID + ":" + item.ProbeID,
			})
			if err != nil {
				return err
			}
			if created {
				publicInserted = true
			}
			var previousChecked sql.NullString
			if err := tx.QueryRowContext(ctx, `select connectivity_checked_at from server_telemetry where server_id=?`, serverID).Scan(&previousChecked); err != nil && err != sql.ErrNoRows {
				return err
			}
			if !previousChecked.Valid || checkedAt.After(parseTime(previousChecked.String)) {
				currentAvailable := boolInt(item.Available)
				updateCurrent := true
				var connectionKind, connectionAt string
				connectionErr := tx.QueryRowContext(ctx, `select kind,effective_at from (select * from (select id,kind,effective_at from server_connectivity_events indexed by idx_server_connectivity_events_server_kind_time where server_id=? and kind=? order by effective_at desc,id desc limit 1) union all select * from (select id,kind,effective_at from server_connectivity_events indexed by idx_server_connectivity_events_server_kind_time where server_id=? and kind=? order by effective_at desc,id desc limit 1)) order by effective_at desc,id desc limit 1`, serverID, model.ConnectivityEventControllerConnected, serverID, model.ConnectivityEventControllerDisconnected).Scan(&connectionKind, &connectionAt)
				if connectionErr != nil && connectionErr != sql.ErrNoRows {
					return connectionErr
				}
				if connectionErr == nil {
					if model.ConnectivityEventKind(connectionKind) == model.ConnectivityEventControllerConnected {
						currentAvailable = 1
					} else if !checkedAt.After(parseTime(connectionAt)) {
						updateCurrent = false
					}
				}
				if updateCurrent {
					_, err = tx.ExecContext(ctx, `update server_telemetry set connectivity_available=?,connectivity_latency_ms=?,connectivity_checked_at=?,connectivity_error=?,updated_at=? where server_id=?`, currentAvailable, item.LatencyMS, checkedAt.Format(time.RFC3339Nano), item.Error, time.Now().UTC().Format(time.RFC3339Nano), serverID)
				}
				if err != nil {
					return err
				}
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if !insertedAny && publicInserted {
			s.invalidateLateLatency(serverID, checkedAt)
			s.invalidateMonitoringDisplay(serverID)
		}
	}
	return nil
}

func (s *Store) DeleteLatencyProbeResults(ctx context.Context, serverID int64) error {
	history, err := s.historyDB()
	if err != nil {
		return err
	}
	tx, err := history.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `update latency_rollup_state set generation=generation+1,updated_at=? where id=1`, now()); err != nil {
		return err
	}
	for _, query := range []string{`delete from server_latency_probe_results where server_id=?`, `delete from latency_rollup_buckets where server_id=?`} {
		if _, err := tx.ExecContext(ctx, query, serverID); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.invalidateLatencyHistory(serverID)
	s.invalidateMonitoringDisplay(serverID)
	return nil
}

// appendRegionalFailurePoint records the failed reports of one probe-task
// bucket as an unavailable point so charts can break that task's curve at the
// failure instead of guessing from sampling gaps. Count is the failed reports.
func appendRegionalFailurePoint(points []model.ServerRegionalLatencyPoint, taskID int64, taskName, province, carrier string, at time.Time, failed int64) []model.ServerRegionalLatencyPoint {
	if failed <= 0 {
		return points
	}
	return append(points, model.ServerRegionalLatencyPoint{
		TaskID: taskID, TaskName: taskName, Province: province, Carrier: carrier,
		Kind: "regional", Available: false, CheckedAt: at, Count: failed,
	})
}
