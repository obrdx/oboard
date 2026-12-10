package store

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

var (
	// Keep each retention delete short so Agent callbacks can use the serialized
	// writer between batches. A large batch held the writer long enough to make
	// authorization and runtime-user pulls wait behind maintenance.
	maintenanceBatchSize  = 100
	maintenanceMaxBatches = 50
)

const (
	subscriptionBucketRetention = 24 * time.Hour
	// maintenanceReclaimPages bounds one incremental vacuum pass. At the 4 KiB
	// default page size this returns up to 64 MiB per pass, which is far
	// above the steady-state churn of the retention deletes above.
	maintenanceReclaimPages = 16384
	// maintenanceWALTruncateFrames is the WAL size, in frames, past which the
	// passive checkpoint is assumed to be losing to readers.
	maintenanceWALTruncateFrames = 4096
	// maintenanceWALForceTruncateFrames is the size past which a truncating
	// checkpoint is attempted even though a reader is still holding the
	// backfill back.
	//
	// A passive checkpoint never resets the WAL file: it only backfills frames
	// older than the oldest live read snapshot. On a Controller that is always
	// serving somebody - a fleet of Agents reporting, a panel polling - the
	// backfill can sit at one frame for hours while the log keeps extending,
	// and every page read then pays to search an ever larger WAL index. A
	// production Controller was found at 318k WAL frames (1.3 GB) with the
	// backfill pinned, spending a fifth of a saturated CPU inside
	// walFindFrame alone. Waiting for a quiet moment that never comes is worse
	// than a bounded wait: the truncating attempt below is limited by the
	// connection's busy timeout and simply reports failure if readers outlast
	// it.
	maintenanceWALForceTruncateFrames = 65536
	// maintenanceCheckpointEveryBatches asks SQLite to flush WAL frames after
	// this many delete batches so a catch-up pass cannot rebuild a multi-GB
	// WAL while it is the only thing shrinking the reporting tables.
	maintenanceCheckpointEveryBatches = 5

	// Low-priority audit rollup budget: accounting retention always runs
	// first; dirty drain and hourly backfill are capped so they cannot starve
	// writer availability under backlog.
	maintenanceHourlyDirtyDrainLimit   = 64
	maintenanceHourlyBackfillPageLimit = 200
	maintenanceRollupMaxWall           = 2 * time.Second

	ServerMonitoringRetentionDaysSetting = "server_monitoring_retention_days"
	DefaultServerMonitoringRetentionDays = 7
	MinServerMonitoringRetentionDays     = 1
	MaxServerMonitoringRetentionDays     = 30

	// Connection audit retention is by far the heaviest thing this database
	// stores: on a production Controller the reports and their indexes were
	// 1.0 GB of a 1.87 GB database at 20 days, heading for about 2.5 GB at the
	// fixed 30 days it used to keep.
	//
	// It is now an operator setting with a short default. The fixed 30 days
	// bought very little: a user's risk evaluation loads at most
	// connectionAuditRiskReportLimit reports, and for a busy user that ceiling
	// is reached inside a day, so the raw rows behind it were stored, indexed
	// and backed up without any consumer able to read them.
	//
	// Window totals no longer depend on this. They are merged from the hourly
	// rollup, which keeps its own 30 days and reproduces the same numbers
	// exactly, so shortening this only shortens how far back report-level
	// evidence - clone detection, node fanout, online devices - can look. That
	// is stated to the operator as the evidence window rather than hidden.
	ConnectionAuditRetentionDaysSetting = "connection_audit_retention_days"
	DefaultConnectionAuditRetentionDays = 2
	MinConnectionAuditRetentionDays     = 1
	MaxConnectionAuditRetentionDays     = 30
)

const (
	historicalTaskRetention          = 30 * 24 * time.Hour
	trafficReportRetention           = 14 * 24 * time.Hour
	trafficStatsRetention            = 45 * 24 * time.Hour
	trafficReconciliationRetention   = 30 * 24 * time.Hour
	trafficSupersededStreamRetention = 24 * time.Hour
	toolCallAuditRetention           = 90 * 24 * time.Hour
	agentTaskPayloadCompactionAge    = 7 * 24 * time.Hour
	accessChangePayloadCompactionAge = 14 * 24 * time.Hour
	accessChangeRetention            = 90 * 24 * time.Hour

	largeTableMaintenanceBatchSize  = 500
	largeTableMaintenanceMaxBatches = 20
)

type MaintenanceResult struct {
	SLAProjectionBucketsDeleted   int64
	ConnectionAuditsDeleted       int64
	SubscriptionAuditsDeleted     int64
	ProbeEpisodesDeleted          int64
	RateBucketsDeleted            int64
	ServerMetricSamplesDeleted    int64
	LatencyProbeResultsDeleted    int64
	LatencySummaryBucketsDeleted  int64
	ConnectivityProbesDeleted     int64
	AgentTasksDeleted             int64
	TaskOperationsDeleted         int64
	FreePagesReclaimed            int64
	DNSBenchmarkRunsDeleted       int64
	GlobalProbeRunsDeleted        int64
	DNSBenchmarkResultsDeleted    int64
	MTUDetectionsDeleted          int64
	InboundProbesDeleted          int64
	PortForwardProbesDeleted      int64
	NotificationDeliveriesDeleted int64
	TrafficReportsDeleted         int64
	TrafficStatsDeleted           int64
	TrafficReconciliationDeleted  int64
	TrafficStreamsDeleted         int64
	TrafficTailStreamsDeleted     int64
	StaleOAuthPoliciesDeleted     int64
	ToolCallAuditsDeleted         int64
	AgentTaskPayloadsCompacted    int64
	AccessChangePayloadsCompacted int64
	AccessChangesDeleted          int64
	HourlyDirtyDrained            int
	HourlyBackfillAdvanced        int
	RollupBudgetExhausted         bool
	WALBusyFrames                 int
	WALLogFrames                  int
	WALCheckpointedFrames         int
	HistoryWALBusyFrames          int
	HistoryWALLogFrames           int
	HistoryWALCheckpointedFrames  int
	HistoryFreePagesReclaimed     int64
	HistoryCleanupProcessed       int
	MetricHourlyBucketsBuilt      int64
	MetricDailyBucketsBuilt       int64
	MetricHourlyBucketsDeleted    int64
	MetricDailyBucketsDeleted     int64
	NeedsCatchUp                  bool
}

func (s *Store) RunMaintenance(ctx context.Context, at time.Time) (MaintenanceResult, error) {
	at = at.UTC()
	result := MaintenanceResult{}
	settings, err := s.ListSettings(ctx)
	if err != nil {
		return result, fmt.Errorf("load monitoring retention setting: %w", err)
	}
	monitoringRetention := time.Duration(ServerMonitoringRetentionDays(settings)) * 24 * time.Hour
	auditRetention := time.Duration(ConnectionAuditRetentionDays(settings)) * 24 * time.Hour
	metricAggregationOK := true
	if built, err := s.BuildMetricHourly(ctx, at); err != nil {
		metricAggregationOK = false
		result.NeedsCatchUp = true
		logHistoryMaintenanceError("resource hourly aggregation", err)
	} else {
		result.MetricHourlyBucketsBuilt = built
	}
	if built, err := s.BuildMetricDaily(ctx, at); err != nil {
		metricAggregationOK = false
		result.NeedsCatchUp = true
		logHistoryMaintenanceError("resource daily aggregation", err)
	} else {
		result.MetricDailyBucketsBuilt = built
	}
	jobs := []struct {
		name    string
		query   string
		custom  func(context.Context, time.Time) (int64, bool, error)
		cutoff  time.Time
		count   *int64
		history bool
	}{
		{
			name:    "connection audit retention",
			query:   `delete from connection_audit_reports where rowid in (select rowid from connection_audit_reports where ended_at < ? order by ended_at limit ?)`,
			cutoff:  at.Add(-auditRetention),
			count:   &result.ConnectionAuditsDeleted,
			history: true,
		},
		{
			name:   "subscription audit retention",
			query:  `delete from subscription_pull_audits where id in (select id from subscription_pull_audits where requested_at < ? order by requested_at limit ?)`,
			cutoff: at.Add(-subscriptionAuditRetention),
			count:  &result.SubscriptionAuditsDeleted,
		},
		{
			name:   "connection probe episode retention",
			query:  `delete from connection_probe_episodes where rowid in (select rowid from connection_probe_episodes where ended_at < ? order by ended_at limit ?)`,
			cutoff: at.Add(-auditRetention),
			count:  &result.ProbeEpisodesDeleted,
		},
		{
			name:   "subscription rate bucket retention",
			query:  `delete from subscription_rate_buckets where rowid in (select rowid from subscription_rate_buckets where updated_at < ? order by updated_at limit ?)`,
			cutoff: at.Add(-subscriptionBucketRetention),
			count:  &result.RateBucketsDeleted,
		},
		{
			name: "server metric sample retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				if !metricAggregationOK {
					return 0, false, nil
				}
				return s.deleteMaintenanceBatches(ctx, `delete from server_metric_samples where rowid in (select rowid from server_metric_samples where sampled_at < ? order by sampled_at limit ?)`, cutoff)
			},
			cutoff:  at.Add(-monitoringRetention),
			count:   &result.ServerMetricSamplesDeleted,
			history: true,
		},
		{
			name: "latency probe result retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				deleted, hitLimit, err := s.deleteLatencyRetentionBatches(ctx, `delete from server_latency_probe_results where rowid in (select rowid from server_latency_probe_results where checked_at < ? order by checked_at limit ?)`, cutoff)
				if deleted > 0 {
					s.invalidateMonitoringDisplay()
				}
				return deleted, hitLimit, err
			},
			cutoff:  at.Add(-monitoringRetention),
			count:   &result.LatencyProbeResultsDeleted,
			history: true,
		},
		{name: "latency summary retention", custom: s.latencyRollupRetention, cutoff: at.Add(-time.Duration(LatencyRollupRetentionDays(settings)) * 24 * time.Hour), count: &result.LatencySummaryBucketsDeleted, history: true},
		{
			name:   "connectivity event retention",
			custom: s.pruneExpiredConnectivityEvents,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.ConnectivityProbesDeleted,
		},
		{name: "SLA projection retention", custom: s.purgeSLAProjection, cutoff: at.Add(-monitoringRetention), count: &result.SLAProjectionBucketsDeleted},
		{
			name:   "agent task retention",
			custom: s.pruneExpiredAgentTasks,
			cutoff: at.Add(-historicalTaskRetention),
			count:  &result.AgentTasksDeleted,
		},
		{
			name: "task operation retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				n, err := s.PruneTaskOperations(ctx, cutoff, 500)
				return n, n == 500, err
			},
			cutoff: at.Add(-historicalTaskRetention),
			count:  &result.TaskOperationsDeleted,
		},
		{
			name:   "dns benchmark run retention",
			query:  `delete from dns_benchmark_runs where id in (select id from dns_benchmark_runs where created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.DNSBenchmarkRunsDeleted,
		},
		{
			name:   "dns benchmark result retention",
			query:  `delete from dns_benchmark_results where id in (select id from dns_benchmark_results where created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.DNSBenchmarkResultsDeleted,
		},
		{
			name:   "global probe retention",
			query:  `delete from global_probe_runs where id in (select id from global_probe_runs where status<>'running' and created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.GlobalProbeRunsDeleted,
		},
		{
			name:   "mtu detection retention",
			query:  `delete from mtu_detection_results where id in (select id from mtu_detection_results where created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.MTUDetectionsDeleted,
		},
		{
			name:   "inbound probe retention",
			query:  `delete from inbound_probe_results where id in (select id from inbound_probe_results where created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.InboundProbesDeleted,
		},
		{
			name:   "port forward probe retention",
			query:  `delete from port_forward_probe_results where id in (select id from port_forward_probe_results where created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-monitoringRetention),
			count:  &result.PortForwardProbesDeleted,
		},
		{
			name:   "notification delivery retention",
			query:  `delete from notification_deliveries where id in (select id from notification_deliveries where status in ('sent','failed','cancelled') and created_at < ? order by created_at limit ?)`,
			cutoff: at.Add(-historicalTaskRetention),
			count:  &result.NotificationDeliveriesDeleted,
		},
		{
			name: "traffic report retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				return s.deleteIndexedMaintenanceBatches(ctx, "idx_traffic_reports_created", `delete from traffic_reports where rowid in (select rowid from traffic_reports where created_at < ? order by created_at limit ?)`, cutoff, largeTableMaintenanceBatchSize, largeTableMaintenanceMaxBatches)
			},
			cutoff: at.Add(-trafficReportRetention),
			count:  &result.TrafficReportsDeleted,
		},
		{
			name: "traffic stats retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				deleted, hitCap, err := s.deleteIndexedMaintenanceBatches(ctx, "idx_traffic_stats_created", `delete from traffic_stats where id in (select id from traffic_stats where created_at < ? order by created_at limit ?)`, cutoff, largeTableMaintenanceBatchSize, largeTableMaintenanceMaxBatches)
				if err != nil {
					return deleted, hitCap, err
				}
				if deleted > 0 {
					if _, pruneErr := s.pruneEmptyTrafficHourly(ctx); pruneErr != nil {
						return deleted, hitCap, pruneErr
					}
				}
				return deleted, hitCap, nil
			},
			cutoff: at.Add(-trafficStatsRetention),
			count:  &result.TrafficStatsDeleted,
		},
		{
			name: "traffic reconciliation retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				return s.deleteIndexedMaintenanceBatches(ctx, "idx_traffic_reconciliation_created", `delete from traffic_reconciliation_events where id in (select id from traffic_reconciliation_events where created_at < ? order by created_at limit ?)`, cutoff, largeTableMaintenanceBatchSize, largeTableMaintenanceMaxBatches)
			},
			cutoff: at.Add(-trafficReconciliationRetention),
			count:  &result.TrafficReconciliationDeleted,
		},
		{
			name: "traffic counter stream retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				return s.pruneTrafficCounterStreams(ctx, at)
			},
			cutoff: at.Add(-trafficStatsRetention),
			count:  &result.TrafficStreamsDeleted,
		},
		{
			name:   "traffic tail stream retention",
			query:  `delete from traffic_tail_streams where id in (select id from traffic_tail_streams where julianday(captured_at) < julianday(?) order by id limit ?)`,
			cutoff: at.Add(-trafficReportRetention),
			count:  &result.TrafficTailStreamsDeleted,
		},
		{
			name: "stale oauth approval policy cleanup",
			custom: func(ctx context.Context, _ time.Time) (int64, bool, error) {
				n, err := s.PruneStaleOAuthApprovalPolicies(ctx)
				return n, false, err
			},
			cutoff: at,
			count:  &result.StaleOAuthPoliciesDeleted,
		},
		{
			name: "tool call audit retention",
			custom: func(ctx context.Context, cutoff time.Time) (int64, bool, error) {
				return s.deleteIndexedMaintenanceBatches(ctx, "idx_tool_call_audits_created", `delete from tool_call_audits where id in (select id from tool_call_audits where created_at < ? order by created_at limit ?)`, cutoff, largeTableMaintenanceBatchSize, largeTableMaintenanceMaxBatches)
			},
			cutoff: at.Add(-toolCallAuditRetention),
			count:  &result.ToolCallAuditsDeleted,
		},
		{
			name:   "agent task payload compaction",
			custom: s.compactHistoricalAgentTaskPayloads,
			cutoff: at.Add(-agentTaskPayloadCompactionAge),
			count:  &result.AgentTaskPayloadsCompacted,
		},
		{
			name:   "access change projection compaction",
			custom: s.compactTerminalAccessChangeProjections,
			cutoff: at.Add(-accessChangePayloadCompactionAge),
			count:  &result.AccessChangePayloadsCompacted,
		},
		{
			name:   "access change retention",
			query:  `delete from access_changes where id in (select id from access_changes where status in ('finalized','failed','cancelled') and updated_at < ? order by id limit ?)`,
			cutoff: at.Add(-accessChangeRetention),
			count:  &result.AccessChangesDeleted,
		},
	}
	for _, job := range jobs {
		var deleted int64
		var hitCap bool
		var jobErr error
		if job.custom != nil {
			deleted, hitCap, jobErr = job.custom(ctx, job.cutoff)
		} else {
			deleted, hitCap, jobErr = s.deleteMaintenanceBatches(ctx, job.query, job.cutoff)
		}
		*job.count = deleted
		if hitCap {
			result.NeedsCatchUp = true
		}
		if jobErr != nil {
			if job.history {
				result.NeedsCatchUp = true
				logHistoryMaintenanceError(job.name, jobErr)
				continue
			}
			_ = s.recordWALCheckpoint(ctx, &result)
			return result, fmt.Errorf("%s: %w", job.name, jobErr)
		}
	}
	if metricAggregationOK {
		hourlyDeleted, dailyDeleted, purgeErr := s.PurgeMetricHistoryBefore(ctx, at.Add(-time.Duration(MetricHourlyRetentionDays(settings))*24*time.Hour), at.Add(-time.Duration(MetricDailyRetentionDays(settings))*24*time.Hour))
		result.MetricHourlyBucketsDeleted = hourlyDeleted
		result.MetricDailyBucketsDeleted = dailyDeleted
		if purgeErr != nil {
			result.NeedsCatchUp = true
			logHistoryMaintenanceError("resource aggregate retention", purgeErr)
		}
	}
	// The hourly rollup outlives the raw reports on purpose. It is one row per
	// user per hour - a few thousand rows for a fleet - and it is what the
	// 28-day robust-Z baseline reads, so shortening raw retention must not take
	// the long-term signal with it. Raw reports are still never purged early
	// just because hourly rows exist.
	if _, err := s.PurgeConnectionAuditHourlyBefore(ctx, at.Add(-connectionAuditHourlyRetention)); err != nil {
		result.NeedsCatchUp = true
		logHistoryMaintenanceError("connection audit hourly retention", err)
	}
	// Low-priority rollup work after accounting deletes. Cap wall time so a
	// dirty backlog cannot monopolize the writer during maintenance.
	rollupStarted := time.Now()
	drained, err := s.DrainConnectionAuditHourlyDirty(ctx, maintenanceHourlyDirtyDrainLimit)
	if err != nil {
		result.NeedsCatchUp = true
		logHistoryMaintenanceError("connection audit hourly dirty drain", err)
	}
	result.HourlyDirtyDrained = drained
	if time.Since(rollupStarted) < maintenanceRollupMaxWall {
		advanced, complete, backfillErr := s.BackfillConnectionAuditHourlyPages(ctx, maintenanceHourlyBackfillPageLimit)
		if backfillErr != nil {
			result.NeedsCatchUp = true
			logHistoryMaintenanceError("connection audit hourly backfill", backfillErr)
			advanced, complete = 0, false
		}
		result.HourlyBackfillAdvanced = advanced
		if !complete && advanced >= maintenanceHourlyBackfillPageLimit {
			result.NeedsCatchUp = true
		}
	} else {
		result.RollupBudgetExhausted = true
		result.NeedsCatchUp = true
	}
	if drained >= maintenanceHourlyDirtyDrainLimit {
		result.NeedsCatchUp = true
	}
	// Throttle PRAGMA optimize and page-cache shrink to at most once every 30
	// minutes so 30-second catch-up passes do not spam PRAGMAs or evict warm
	// SQLite reader page caches on every tick.
	nowUnix := at.UnixNano()
	lastOpt := s.lastOptimizeAt.Load()
	runOptimizeAndShrink := lastOpt == 0 || nowUnix-lastOpt >= int64(30*time.Minute)
	if runOptimizeAndShrink {
		if _, err := s.db.ExecContext(ctx, `pragma optimize`); err != nil {
			return result, fmt.Errorf("optimize SQLite database: %w", err)
		}
		if s.HistoryAvailable() {
			if _, err := s.history.ExecContext(ctx, `pragma optimize`); err != nil {
				logHistoryMaintenanceError("optimize SQLite history database", err)
			}
		}
		s.lastOptimizeAt.Store(nowUnix)
	}
	// Return a bounded slice of the pages the deletes above freed to the
	// filesystem. This is a no-op when the database is not in incremental
	// auto-vacuum mode, and bounded so one maintenance pass cannot hold the
	// writer while it rewrites a large backlog.
	reclaimed, err := s.reclaimFreePages(ctx, maintenanceReclaimPages)
	if err != nil {
		return result, fmt.Errorf("reclaim free SQLite pages: %w", err)
	}
	result.FreePagesReclaimed = reclaimed
	if s.HistoryAvailable() {
		historyReclaimed, historyErr := s.reclaimHistoryFreePages(ctx, maintenanceReclaimPages)
		if historyErr != nil {
			result.NeedsCatchUp = true
			logHistoryMaintenanceError("history free page reclaim", historyErr)
		} else {
			result.HistoryFreePagesReclaimed = historyReclaimed
		}
	}
	if err := s.recordWALCheckpoint(ctx, &result); err != nil {
		return result, err
	}
	if s.HistoryAvailable() {
		if err := s.recordHistoryWALCheckpoint(ctx, &result); err != nil {
			result.NeedsCatchUp = true
			logHistoryMaintenanceError("history WAL checkpoint", err)
		}
		if processed, err := s.drainHistoryCleanupQueue(ctx, 8); err != nil {
			result.NeedsCatchUp = true
			logHistoryMaintenanceError("history cleanup queue", err)
		} else {
			result.HistoryCleanupProcessed = processed
		}
	}
	if err := s.recordMaintenanceResult(ctx, at, result); err != nil {
		return result, fmt.Errorf("record maintenance result: %w", err)
	}
	if runOptimizeAndShrink {
		s.shrinkSQLiteMemory(ctx)
	}
	return result, nil
}

func (s *Store) shrinkSQLiteMemory(ctx context.Context) {
	_, _ = s.db.ExecContext(ctx, `pragma shrink_memory`)
	shrinkSQLitePool(ctx, s.db.reader)
	if history, err := s.historyDB(); err == nil {
		_, _ = history.ExecContext(ctx, `pragma shrink_memory`)
		shrinkSQLitePool(ctx, history.reader)
	}
}

// shrinkSQLitePool borrows up to the currently idle reader connections at once
// so PRAGMA shrink_memory reaches every pooled connection rather than just the
// first idle slot.
func shrinkSQLitePool(ctx context.Context, pool *sql.DB) {
	if pool == nil {
		return
	}
	idle := pool.Stats().Idle
	if idle <= 0 {
		_, _ = pool.ExecContext(ctx, `pragma shrink_memory`)
		return
	}
	if idle > 16 {
		idle = 16
	}
	conns := make([]*sql.Conn, 0, idle)
	for i := 0; i < idle; i++ {
		conn, err := pool.Conn(ctx)
		if err != nil {
			break
		}
		_, _ = conn.ExecContext(ctx, `pragma shrink_memory`)
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// CheckpointWAL flushes as many WAL frames as current readers allow. A
// truncating checkpoint is attempted only after the passive pass still leaves
// the log above the threshold; a busy reader is not an error.
func (s *Store) CheckpointWAL(ctx context.Context) (MaintenanceResult, error) {
	return s.CheckpointWALIfNeeded(ctx, 0)
}

// CheckpointWALIfNeeded runs passive (and when needed, truncating) WAL
// checkpoints only for databases whose on-disk WAL file is at least
// minWALBytes. Passing 0 checkpoints unconditionally.
func (s *Store) CheckpointWALIfNeeded(ctx context.Context, minWALBytes int64) (MaintenanceResult, error) {
	result := MaintenanceResult{}
	if minWALBytes <= 0 || s.walBytesAtLeast(s.path, minWALBytes) {
		if err := s.recordWALCheckpoint(ctx, &result); err != nil {
			return result, err
		}
	}
	if s.HistoryAvailable() && (minWALBytes <= 0 || s.walBytesAtLeast(s.historyPath, minWALBytes)) {
		if err := s.recordHistoryWALCheckpoint(ctx, &result); err != nil {
			s.recordHistoryError(err)
		}
	}
	return result, nil
}

func (s *Store) walBytesAtLeast(path string, minBytes int64) bool {
	fsPath := sqliteFilesystemPath(path)
	if fsPath == "" {
		return true
	}
	return fileSizeOrZero(fsPath+"-wal") >= minBytes
}

func (s *Store) recordWALCheckpoint(ctx context.Context, result *MaintenanceResult) error {
	// wal_checkpoint returns (busy, log, checkpointed). busy=0 does not mean
	// every frame was backfilled into the main database; compare log vs
	// checkpointed. A database with no WAL reports (0, 0, 0).
	if err := s.db.WriteQueryRowContext(ctx, `pragma wal_checkpoint(passive)`).Scan(
		&result.WALBusyFrames,
		&result.WALLogFrames,
		&result.WALCheckpointedFrames,
	); err != nil {
		return fmt.Errorf("passive WAL checkpoint: %w", err)
	}
	if !shouldTruncateWAL(result.WALBusyFrames, result.WALLogFrames, result.WALCheckpointedFrames) {
		return nil
	}
	var busy, log, checkpointed int
	if err := s.db.WriteQueryRowContext(ctx, `pragma wal_checkpoint(truncate)`).Scan(&busy, &log, &checkpointed); err == nil && busy == 0 {
		result.WALBusyFrames, result.WALLogFrames, result.WALCheckpointedFrames = busy, log, checkpointed
	}
	return nil
}

func (s *Store) recordHistoryWALCheckpoint(ctx context.Context, result *MaintenanceResult) error {
	history, err := s.historyDB()
	if err != nil {
		return err
	}
	if err := history.WriteQueryRowContext(ctx, `pragma wal_checkpoint(passive)`).Scan(
		&result.HistoryWALBusyFrames,
		&result.HistoryWALLogFrames,
		&result.HistoryWALCheckpointedFrames,
	); err != nil {
		return fmt.Errorf("passive history WAL checkpoint: %w", err)
	}
	if !shouldTruncateWAL(result.HistoryWALBusyFrames, result.HistoryWALLogFrames, result.HistoryWALCheckpointedFrames) {
		return nil
	}
	var busy, log, checkpointed int
	if err := history.WriteQueryRowContext(ctx, `pragma wal_checkpoint(truncate)`).Scan(&busy, &log, &checkpointed); err == nil && busy == 0 {
		result.HistoryWALBusyFrames, result.HistoryWALLogFrames, result.HistoryWALCheckpointedFrames = busy, log, checkpointed
	}
	return nil
}

// shouldTruncateWAL decides whether to follow a passive checkpoint with a
// truncating one.
//
// The cheap case is a log that is already fully backfilled: truncating then
// costs nothing and returns the file's space. The expensive case is a log that
// has grown far past what a passive checkpoint will ever reclaim because a
// reader is pinning the backfill - there the wait is worth paying, because the
// alternative is an unbounded WAL and the read amplification that comes with
// it.
func shouldTruncateWAL(busy, log, checkpointed int) bool {
	if log <= maintenanceWALTruncateFrames {
		return false
	}
	pending := log - checkpointed
	if pending < 0 {
		pending = 0
	}
	if busy == 0 && pending == 0 {
		return true
	}
	return log > maintenanceWALForceTruncateFrames
}

// reclaimFreePages returns up to maxPages free pages to the filesystem.
func (s *Store) reclaimFreePages(ctx context.Context, maxPages int) (int64, error) {
	var before int64
	if err := s.db.QueryRowContext(ctx, `pragma freelist_count`).Scan(&before); err != nil {
		return 0, err
	}
	if before == 0 {
		return 0, nil
	}
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`pragma incremental_vacuum(%d)`, maxPages)); err != nil {
		return 0, err
	}
	var after int64
	if err := s.db.QueryRowContext(ctx, `pragma freelist_count`).Scan(&after); err != nil {
		return 0, err
	}
	if after >= before {
		return 0, nil
	}
	return before - after, nil
}

func (s *Store) reclaimHistoryFreePages(ctx context.Context, maxPages int) (int64, error) {
	history, err := s.historyDB()
	if err != nil {
		return 0, err
	}
	var before int64
	if err := history.QueryRowContext(ctx, `pragma freelist_count`).Scan(&before); err != nil {
		return 0, err
	}
	if before == 0 {
		return 0, nil
	}
	if _, err := history.ExecContext(ctx, fmt.Sprintf(`pragma incremental_vacuum(%d)`, maxPages)); err != nil {
		return 0, err
	}
	var after int64
	if err := history.QueryRowContext(ctx, `pragma freelist_count`).Scan(&after); err != nil {
		return 0, err
	}
	if after >= before {
		return 0, nil
	}
	return before - after, nil
}

// ConnectionAuditRetentionDays reports how long raw connection audit reports
// are kept. The audit window a caller may ask for is clamped to this, so the
// console cannot offer a range the database no longer holds.
func ConnectionAuditRetentionDays(settings map[string]string) int {
	days, err := strconv.Atoi(strings.TrimSpace(settings[ConnectionAuditRetentionDaysSetting]))
	if err != nil || days < MinConnectionAuditRetentionDays || days > MaxConnectionAuditRetentionDays {
		return DefaultConnectionAuditRetentionDays
	}
	return days
}

func ServerMonitoringRetentionDays(settings map[string]string) int {
	days, err := strconv.Atoi(strings.TrimSpace(settings[ServerMonitoringRetentionDaysSetting]))
	if err != nil || days < MinServerMonitoringRetentionDays || days > MaxServerMonitoringRetentionDays {
		return DefaultServerMonitoringRetentionDays
	}
	return days
}

func (s *Store) deleteMaintenanceBatches(ctx context.Context, query string, cutoff time.Time) (int64, bool, error) {
	return s.deleteMaintenanceBatchesReporting(ctx, query, cutoff, false)
}
func (s *Store) deleteMaintenanceBatchesReporting(ctx context.Context, query string, cutoff time.Time, reportServers bool) (int64, bool, error) {
	return s.deleteMaintenanceBatchesWithProjection(ctx, query, cutoff, reportServers, "")
}
func (s *Store) deleteLatencyRetentionBatches(ctx context.Context, query string, cutoff time.Time) (int64, bool, error) {
	return s.deleteMaintenanceBatchesWithProjection(ctx, query, cutoff, true, "latency")
}
func (s *Store) deleteMaintenanceBatchesWithProjection(ctx context.Context, query string, cutoff time.Time, reportServers bool, projection string) (int64, bool, error) {
	var deleted int64
	cutoffText := cutoff.UTC().Format(time.RFC3339Nano)
	db, err := s.maintenanceDB(query)
	if err != nil {
		return 0, false, err
	}
	for batch := 0; batch < maintenanceMaxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return deleted, true, err
		}
		var rows int64
		if projection != "" {
			remove := s.deleteLatencyRetentionBatch
			if projection == "sla" {
				remove = s.deleteSLAEventRetentionBatch
			}
			count, ids, err := remove(ctx, query, cutoffText, maintenanceBatchSize)
			if err != nil {
				return deleted, deleted > 0, err
			}
			rows = count
			if len(ids) > 0 {
				s.invalidateLatencyHistory(ids...)
			}
		} else if reportServers {
			resultRows, err := db.WriteQueryContext(ctx, query+" returning server_id", cutoffText, maintenanceBatchSize)
			if err != nil {
				return deleted, deleted > 0, err
			}
			ids := make(map[int64]struct{})
			for resultRows.Next() {
				var id int64
				if err := resultRows.Scan(&id); err != nil {
					resultRows.Close()
					return deleted, true, err
				}
				ids[id] = struct{}{}
				rows++
			}
			readErr := resultRows.Err()
			closeErr := resultRows.Close()
			affected := make([]int64, 0, len(ids))
			for id := range ids {
				affected = append(affected, id)
			}
			if len(affected) > 0 {
				s.invalidateLatencyHistory(affected...)
			}
			if readErr != nil {
				return deleted, true, readErr
			}
			if closeErr != nil {
				return deleted, true, closeErr
			}
		} else {
			res, err := db.ExecContext(ctx, query, cutoffText, maintenanceBatchSize)
			if err != nil {
				return deleted, deleted > 0, err
			}
			rows, err = res.RowsAffected()
			if err != nil {
				return deleted, deleted > 0, err
			}
		}
		deleted += rows
		if rows < int64(maintenanceBatchSize) {
			return deleted, false, nil
		}
		if (batch+1)%maintenanceCheckpointEveryBatches == 0 {
			if db == s.history {
				var checkpointResult MaintenanceResult
				if err := s.recordHistoryWALCheckpoint(ctx, &checkpointResult); err != nil {
					return deleted, true, err
				}
			} else if _, err := s.CheckpointWAL(ctx); err != nil {
				return deleted, true, err
			}
		}
	}
	return deleted, true, nil
}

// pruneExpiredConnectivityEvents deletes reporting events older than cutoff
// while keeping the newest row of each kind per server so SLA windows can
// still reconstruct a baseline. The previous correlated subquery scanned every
// old probe_result once per candidate row and could consume the whole
// maintenance budget on a large table.
func (s *Store) pruneExpiredConnectivityEvents(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	cutoffText := cutoff.UTC().Format(time.RFC3339Nano)
	var snapshot int64
	if err := s.db.QueryRowContext(ctx, `select coalesce(max(id),0) from server_connectivity_events`).Scan(&snapshot); err != nil {
		return 0, false, err
	}
	rows, err := s.db.QueryContext(ctx, `
		select id from (
			select id, row_number() over (partition by server_id, kind order by effective_at desc, id desc) as rn
			from server_connectivity_events
			where effective_at < ? and id<=?
		) ranked
		where rn = 1`, cutoffText, snapshot)
	if err != nil {
		return 0, false, err
	}
	keepIDs := make([]int64, 0, 64)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, false, err
		}
		keepIDs = append(keepIDs, id)
	}
	if err := rows.Close(); err != nil {
		return 0, false, err
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	notKeep := ""
	if len(keepIDs) > 0 {
		notKeep = "and id not in (" + formatInt64SQLList(keepIDs) + ")"
	}
	query := `delete from server_connectivity_events where rowid in (
		select rowid from server_connectivity_events
		where effective_at < ? and id<=` + strconv.FormatInt(snapshot, 10) + ` ` + notKeep + `
		order by effective_at
		limit ?
	)`
	return s.deleteMaintenanceBatchesWithProjection(ctx, query, cutoff, true, "sla")
}

func formatInt64SQLList(ids []int64) string {
	if len(ids) == 0 {
		return "0"
	}
	var builder strings.Builder
	builder.Grow(len(ids) * 8)
	for index, id := range ids {
		if index > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(strconv.FormatInt(id, 10))
	}
	return builder.String()
}

func (s *Store) deleteIndexedMaintenanceBatches(ctx context.Context, indexName, query string, cutoff time.Time, batchSize, maxBatches int) (int64, bool, error) {
	present, err := s.indexExistsIn(ctx, s.db, indexName)
	if err != nil || !present {
		return 0, false, err
	}
	if batchSize <= 0 {
		batchSize = maintenanceBatchSize
	}
	if maxBatches <= 0 {
		maxBatches = maintenanceMaxBatches
	}
	var deleted int64
	cutoffText := cutoff.UTC().Format(time.RFC3339Nano)
	for batch := 0; batch < maxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return deleted, true, err
		}
		res, err := s.db.ExecContext(ctx, query, cutoffText, batchSize)
		if err != nil {
			return deleted, deleted > 0, err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return deleted, deleted > 0, err
		}
		deleted += rows
		if rows < int64(batchSize) {
			return deleted, false, nil
		}
		if (batch+1)%maintenanceCheckpointEveryBatches == 0 {
			if _, err := s.CheckpointWAL(ctx); err != nil {
				return deleted, true, err
			}
		}
	}
	return deleted, true, nil
}

func (s *Store) pruneExpiredAgentTasks(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	rows, err := s.db.QueryContext(ctx, `select max(id) from agent_tasks where type in ('apply_deployment','apply_core_config') group by server_id, type`)
	if err != nil {
		return 0, false, err
	}
	keepIDs := make([]int64, 0, 64)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, false, err
		}
		keepIDs = append(keepIDs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, false, err
	}
	if err := rows.Close(); err != nil {
		return 0, false, err
	}
	notKeep := ""
	if len(keepIDs) > 0 {
		notKeep = "and id not in (" + formatInt64SQLList(keepIDs) + ")"
	}
	query := `delete from agent_tasks where id in (
		select id from agent_tasks
		where status in ('succeeded','failed','rollback_failed')
			and completed_at is not null and completed_at < ?
			` + notKeep + `
		order by completed_at
		limit ?
	)`
	return s.deleteMaintenanceBatches(ctx, query, cutoff)
}

func (s *Store) pruneTrafficCounterStreams(ctx context.Context, at time.Time) (int64, bool, error) {
	supersededCutoff := at.UTC().Add(-trafficSupersededStreamRetention).Format(time.RFC3339Nano)
	closedCutoff := at.UTC().Add(-trafficStatsRetention).Format(time.RFC3339Nano)
	const query = `delete from traffic_counter_streams where id in (
		select id from (
			select id, last_seen_at, period_key, user_id,
				row_number() over (partition by server_id, counter_source, stream_id, period_key order by last_seen_at desc, id desc) as rn
			from traffic_counter_streams
		) ranked
		where (ranked.rn > 1 and ranked.last_seen_at < ?)
			or (ranked.last_seen_at < ? and not exists (
				select 1 from traffic_periods tp
				where tp.user_id = ranked.user_id and tp.period_key = ranked.period_key and julianday(tp.ends_at) >= julianday(?)
			))
		limit ?
	)`
	var deleted int64
	for batch := 0; batch < largeTableMaintenanceMaxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return deleted, true, err
		}
		res, err := s.db.ExecContext(ctx, query, supersededCutoff, closedCutoff, closedCutoff, largeTableMaintenanceBatchSize)
		if err != nil {
			return deleted, deleted > 0, err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return deleted, deleted > 0, err
		}
		deleted += rows
		if rows < int64(largeTableMaintenanceBatchSize) {
			return deleted, false, nil
		}
		if (batch+1)%maintenanceCheckpointEveryBatches == 0 {
			if _, err := s.CheckpointWAL(ctx); err != nil {
				return deleted, true, err
			}
		}
	}
	return deleted, true, nil
}

func (s *Store) compactHistoricalAgentTaskPayloads(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	present, err := s.indexExistsIn(ctx, s.db, "idx_agent_tasks_status_completed")
	if err != nil || !present {
		return 0, false, err
	}
	cutoffText := cutoff.UTC().Format(time.RFC3339Nano)
	rows, err := s.db.QueryContext(ctx, `select max(id) from agent_tasks where type in ('apply_deployment','apply_core_config') group by server_id, type`)
	if err != nil {
		return 0, false, err
	}
	keepIDs := make([]int64, 0, 64)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, false, err
		}
		keepIDs = append(keepIDs, id)
	}
	if err := rows.Close(); err != nil {
		return 0, false, err
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	notKeep := ""
	if len(keepIDs) > 0 {
		notKeep = "and id not in (" + formatInt64SQLList(keepIDs) + ")"
	}
	query := `update agent_tasks set payload_json='{}' where id in (
		select id from agent_tasks
		where status in ('succeeded','failed','rollback_failed')
			and completed_at is not null and completed_at < ?
			and type in ('apply_deployment','apply_core_config')
			and length(payload_json) > 2
			` + notKeep + `
		order by completed_at
		limit ?
	)`
	var compacted int64
	for batch := 0; batch < largeTableMaintenanceMaxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return compacted, true, err
		}
		res, err := s.db.ExecContext(ctx, query, cutoffText, largeTableMaintenanceBatchSize)
		if err != nil {
			return compacted, compacted > 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return compacted, compacted > 0, err
		}
		compacted += n
		if n < int64(largeTableMaintenanceBatchSize) {
			return compacted, false, nil
		}
		if (batch+1)%maintenanceCheckpointEveryBatches == 0 {
			if _, err := s.CheckpointWAL(ctx); err != nil {
				return compacted, true, err
			}
		}
	}
	return compacted, true, nil
}

func (s *Store) compactTerminalAccessChangeProjections(ctx context.Context, cutoff time.Time) (int64, bool, error) {
	cutoffText := cutoff.UTC().Format(time.RFC3339Nano)
	query := `update access_changes set prepare_projection_json='{}', finalize_projection_json='{}' where id in (
		select id from access_changes
		where status in ('finalized','failed','cancelled')
			and updated_at < ?
			and (length(prepare_projection_json) > 2 or length(finalize_projection_json) > 2)
		order by id
		limit ?
	)`
	var compacted int64
	for batch := 0; batch < largeTableMaintenanceMaxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return compacted, true, err
		}
		res, err := s.db.ExecContext(ctx, query, cutoffText, maintenanceBatchSize)
		if err != nil {
			return compacted, compacted > 0, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return compacted, compacted > 0, err
		}
		compacted += n
		if n < int64(maintenanceBatchSize) {
			return compacted, false, nil
		}
	}
	return compacted, true, nil
}

func logHistoryMaintenanceError(operation string, err error) {
	if err != nil {
		log.Printf("%s skipped: %v", operation, err)
	}
}
