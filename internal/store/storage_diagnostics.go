package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DatabaseLastMaintenanceAtSetting             = "database_last_maintenance_at"
	DatabaseLastMaintenanceSummarySetting        = "database_last_maintenance_summary"
	DatabaseHistoryLastMaintenanceAtSetting      = "database_history_last_maintenance_at"
	DatabaseHistoryLastMaintenanceSummarySetting = "database_history_last_maintenance_summary"
	// ConnectionAuditRetentionHours is the default raw connection-audit
	// retention window in hours. The effective value follows the operator setting.
	ConnectionAuditRetentionHours = DefaultConnectionAuditRetentionDays * 24
)

// StorageDiagnostics is a lightweight snapshot for the settings UI. It only
// stats database files and reads small control rows — never a heavy ANALYZE or
// full-table scan on every refresh.
type StorageDiagnostics struct {
	DBBytes                         int64                 `json:"db_bytes"`
	WALBytes                        int64                 `json:"wal_bytes"`
	SHMBytes                        int64                 `json:"shm_bytes"`
	PageCount                       int64                 `json:"page_count,omitempty"`
	PageSize                        int64                 `json:"page_size,omitempty"`
	FreelistCount                   int64                 `json:"freelist_count,omitempty"`
	MaintenanceHint                 string                `json:"maintenance_hint,omitempty"`
	IncrementalVacuumPending        bool                  `json:"incremental_vacuum_pending"`
	AuditRollupState                map[string]any        `json:"audit_rollup_state"`
	DirtyHourlyCount                int64                 `json:"dirty_hourly_count"`
	ConnectionAuditRetentionHours   int                   `json:"connection_audit_retention_hours"`
	SubscriptionAuditRetentionHours int                   `json:"subscription_audit_retention_hours"`
	ServerMonitoringRetentionDays   int                   `json:"server_monitoring_retention_days"`
	LastMaintenanceAt               string                `json:"last_maintenance_at,omitempty"`
	LastMaintenanceSummary          map[string]any        `json:"last_maintenance_summary,omitempty"`
	AnalyzedAt                      time.Time             `json:"analyzed_at"`
	HistoryAvailable                bool                  `json:"history_available"`
	TableSpaceAvailable             bool                  `json:"table_space_available"`
	TableSpacePending               bool                  `json:"table_space_pending"`
	Core                            DatabaseHealth        `json:"core"`
	History                         DatabaseHealth        `json:"history"`
	Tables                          []HistoryTableSpace   `json:"tables"`
	Performance                     []DatabasePerformance `json:"performance"`
}

// GetStorageDiagnostics returns recent storage analysis without heavy scans.
func (s *Store) GetStorageDiagnostics(ctx context.Context) (StorageDiagnostics, error) {
	out := StorageDiagnostics{
		ConnectionAuditRetentionHours:   ConnectionAuditRetentionHours,
		SubscriptionAuditRetentionHours: ConnectionAuditRetentionHours,
		AuditRollupState: map[string]any{
			"backfill_cursor":   "",
			"backfill_complete": false,
			"read_path":         "raw",
			"algorithm_version": 1,
			"updated_at":        "",
		},
		AnalyzedAt: time.Now().UTC(),
	}
	settings, err := s.ListSettings(ctx)
	if err != nil {
		return out, err
	}
	out.ServerMonitoringRetentionDays = ServerMonitoringRetentionDays(settings)
	out.ConnectionAuditRetentionHours = ConnectionAuditRetentionDays(settings) * 24
	out.SubscriptionAuditRetentionHours = int(subscriptionAuditRetention / time.Hour)
	out.LastMaintenanceAt = strings.TrimSpace(settings[DatabaseLastMaintenanceAtSetting])
	if raw := strings.TrimSpace(settings[DatabaseLastMaintenanceSummarySetting]); raw != "" {
		var summary map[string]any
		if json.Unmarshal([]byte(raw), &summary) == nil {
			out.LastMaintenanceSummary = summary
		}
	}

	out.HistoryAvailable = s.HistoryAvailable()
	out.Core = s.databaseHealth(ctx, "core", s.path, s.db, 0, out.LastMaintenanceAt, out.LastMaintenanceSummary)
	out.Core.Checkpoint = databaseCheckpointSummary(settings)
	out.DBBytes = out.Core.DBBytes
	out.WALBytes = out.Core.WALBytes
	out.SHMBytes = out.Core.SHMBytes
	if out.Core.PageCount > 0 && out.Core.PageSize > 0 {
		out.PageCount = out.Core.PageCount
		out.PageSize = out.Core.PageSize
		out.FreelistCount = out.Core.FreelistCount
		dbBytes := out.PageCount * out.PageSize
		if dbBytes > 512<<20 && float64(out.FreelistCount)/float64(out.PageCount) > 0.25 {
			out.MaintenanceHint = "建议进行数据库维护"
		}
	}

	if state, ok, err := s.readAuditRollupStateForDiagnostics(ctx); err != nil {
		return out, err
	} else if ok {
		out.AuditRollupState = state
	}

	if count, err := s.countConnectionAuditHourlyDirty(ctx); err != nil {
		return out, err
	} else {
		out.DirtyHourlyCount = count
	}
	if pending, err := s.incrementalVacuumPending(ctx); err != nil {
		return out, err
	} else if pending {
		out.IncrementalVacuumPending = true
		if out.MaintenanceHint == "" {
			out.MaintenanceHint = "增量 vacuum 转换待显式维护"
		}
	}
	historyMaintenanceAt := strings.TrimSpace(settings[DatabaseHistoryLastMaintenanceAtSetting])
	historyMaintenance := maintenanceSnapshot(settings[DatabaseHistoryLastMaintenanceSummarySetting])
	out.History = s.databaseHealth(ctx, "history", s.historyPath, s.history, s.historySchemaVersion, historyMaintenanceAt, historyMaintenance)
	out.History.Checkpoint = databaseCheckpointSummary(settings)
	out.History.OpenedAt = ""
	if !s.historyOpenedAt.IsZero() {
		out.History.OpenedAt = s.historyOpenedAt.Format(time.RFC3339Nano)
	}
	out.Tables, out.TableSpaceAvailable, out.TableSpacePending = s.tableSpaceSnapshot()
	out.Performance = []DatabasePerformance{s.databasePerformance("core", s.db), s.databasePerformance("history", s.history)}
	return out, nil
}

func (s *Store) incrementalVacuumPending(ctx context.Context) (bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `select value from oboard_maintenance_flags where name='incremental_vacuum_pending'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return false, nil
		}
		return false, err
	}
	return value == "1", nil
}

func (s *Store) readAuditRollupStateForDiagnostics(ctx context.Context) (map[string]any, bool, error) {
	if !s.HistoryAvailable() {
		return nil, false, nil
	}
	var cursor, readPath, updated string
	var complete, algorithm int
	err := s.db.QueryRowContext(ctx, `select backfill_cursor,backfill_complete,read_path,algorithm_version,updated_at from audit_rollup_state where id=1`).
		Scan(&cursor, &complete, &readPath, &algorithm, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		// Table may not exist yet on older installations mid-upgrade.
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil, false, nil
		}
		return nil, false, err
	}
	return map[string]any{
		"backfill_cursor":   cursor,
		"backfill_complete": complete != 0,
		"read_path":         readPath,
		"algorithm_version": algorithm,
		"updated_at":        updated,
	}, true, nil
}

func (s *Store) countConnectionAuditHourlyDirty(ctx context.Context) (int64, error) {
	if !s.HistoryAvailable() {
		return 0, nil
	}
	var count int64
	err := s.db.QueryRowContext(ctx, `select count(*) from connection_audit_hourly_dirty`).Scan(&count)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return 0, nil
		}
		return 0, err
	}
	return count, nil
}

func (s *Store) recordMaintenanceResult(ctx context.Context, at time.Time, result MaintenanceResult) error {
	summary, err := json.Marshal(map[string]any{
		"connection_audits_deleted":   result.ConnectionAuditsDeleted,
		"subscription_audits_deleted": result.SubscriptionAuditsDeleted,
		"probe_episodes_deleted":      result.ProbeEpisodesDeleted,
		"rate_buckets_deleted":        result.RateBucketsDeleted,
		"server_metrics_deleted":            result.ServerMetricSamplesDeleted,
		"traffic_reports_deleted":           result.TrafficReportsDeleted,
		"traffic_stats_deleted":             result.TrafficStatsDeleted,
		"traffic_reconciliation_deleted":    result.TrafficReconciliationDeleted,
		"tool_call_audits_deleted":          result.ToolCallAuditsDeleted,
		"agent_task_payloads_compacted":     result.AgentTaskPayloadsCompacted,
		"access_change_payloads_compacted":  result.AccessChangePayloadsCompacted,
		"access_changes_deleted":            result.AccessChangesDeleted,
		"metric_hourly_built":               result.MetricHourlyBucketsBuilt,
		"metric_daily_built":          result.MetricDailyBucketsBuilt,
		"metric_hourly_deleted":       result.MetricHourlyBucketsDeleted,
		"metric_daily_deleted":        result.MetricDailyBucketsDeleted,
		"pages_reclaimed":             result.FreePagesReclaimed,
		"hourly_dirty_drained":        result.HourlyDirtyDrained,
		"hourly_backfill_advanced":    result.HourlyBackfillAdvanced,
		"rollup_budget_exhausted":     result.RollupBudgetExhausted,
		"wal_busy":                    result.WALBusyFrames,
		"wal_log":                     result.WALLogFrames,
		"wal_checkpointed":            result.WALCheckpointedFrames,
		"history_wal_busy":            result.HistoryWALBusyFrames,
		"history_wal_log":             result.HistoryWALLogFrames,
		"history_wal_checkpointed":    result.HistoryWALCheckpointedFrames,
		"history_pages_reclaimed":     result.HistoryFreePagesReclaimed,
		"history_cleanup_processed":   result.HistoryCleanupProcessed,
		"needs_catch_up":              result.NeedsCatchUp,
	})
	if err != nil {
		return err
	}
	updates := map[string]string{
		DatabaseLastMaintenanceAtSetting:      at.UTC().Format(time.RFC3339Nano),
		DatabaseLastMaintenanceSummarySetting: string(summary),
	}
	if s.HistoryAvailable() {
		updates[DatabaseHistoryLastMaintenanceAtSetting] = at.UTC().Format(time.RFC3339Nano)
		updates[DatabaseHistoryLastMaintenanceSummarySetting] = string(summary)
	}
	return s.SetSettings(ctx, updates)
}

func sqliteFilesystemPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || sqliteMemoryDatabase(path) {
		return ""
	}
	if strings.HasPrefix(path, "file:") {
		if parsed, err := url.Parse(path); err == nil {
			path = parsed.Path
			if path == "" {
				path = parsed.Opaque
			}
		} else {
			path = strings.TrimPrefix(path, "file:")
		}
	}
	if queryAt := strings.IndexByte(path, '?'); queryAt >= 0 {
		path = path[:queryAt]
	}
	path = strings.TrimSpace(path)
	if path == "" || path == ":memory:" {
		return ""
	}
	if !filepath.IsAbs(path) {
		if abs, err := filepath.Abs(path); err == nil {
			return abs
		}
	}
	return path
}

func fileSizeOrZero(path string) int64 {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	return info.Size()
}
