package store

import (
	"context"
	"fmt"
	"log"
	"time"
)

// Index migrations that are too large to run while a Controller is starting.
//
// Schema DDL runs inside Open, before the Controller listens. That is fine for
// creating an index on an empty or small table, and wrong for rebuilding one
// over a reporting table that has grown for weeks: the process is not serving
// while it runs. On a production Controller - 2 cores, 1.06M audit reports -
// rebuilding the two indexes below took more than three minutes, which is
// longer than the updater waits for the new program to answer its health probe.
// The update was rolled back, and by then the host was loaded enough that the
// restored program missed the same window, so the rollback failed too and the
// host sat without a Controller until it recovered.
//
// These therefore run after the server is already serving. Nothing depends on
// them for correctness: until a new index exists, its queries fall back to
// whatever else the planner finds, which is what they used before. The old
// index is dropped only once the new one is in place, so no query is ever left
// without both.
type deferredIndex struct {
	name     string
	table    string
	create   string
	replaces string
}

var deferredIndexes = []deferredIndex{
	{
		name: "idx_traffic_stats_inbound", table: "traffic_stats",
		create: `create index if not exists idx_traffic_stats_inbound on traffic_stats(inbound_id) where inbound_id is not null`,
	},
	{
		name: "idx_traffic_reports_inbound", table: "traffic_reports",
		create: `create index if not exists idx_traffic_reports_inbound on traffic_reports(inbound_id) where inbound_id is not null`,
	},
	{
		name: "idx_traffic_reports_path", table: "traffic_reports",
		create: `create index if not exists idx_traffic_reports_path on traffic_reports(path_id) where path_id is not null`,
	},
	{
		name: "idx_connection_audit_inbound", table: "connection_audit_reports",
		create: `create index if not exists idx_connection_audit_inbound on connection_audit_reports(inbound_id) where inbound_id is not null`,
	},
	{
		name: "idx_connection_audit_path", table: "connection_audit_reports",
		create: `create index if not exists idx_connection_audit_path on connection_audit_reports(path_id) where path_id is not null`,
	},
	{
		name:     "idx_connection_audit_user_window",
		table:    "connection_audit_reports",
		create:   `create index if not exists idx_connection_audit_user_window on connection_audit_reports(user_id, ended_at desc, source_ip, server_id, connection_count, active_peak)`,
		replaces: "idx_connection_audit_user_time",
	},
	{
		name:     "idx_connection_audit_source_window",
		table:    "connection_audit_reports",
		create:   `create index if not exists idx_connection_audit_source_window on connection_audit_reports(source_ip, ended_at desc, user_id)`,
		replaces: "idx_connection_audit_source_time",
	},
	{
		name:   "idx_latency_rollup_buckets_server_res_bucket",
		table:  "latency_rollup_buckets",
		create: `create index if not exists idx_latency_rollup_buckets_server_res_bucket on latency_rollup_buckets(server_id, resolution_seconds, bucket_start)`,
	},
	{
		name:   "idx_connection_audit_hourly_dimensions_hour",
		table:  "connection_audit_hourly_dimensions",
		create: `create index if not exists idx_connection_audit_hourly_dimensions_hour on connection_audit_hourly_dimensions(utc_hour)`,
	},
	{
		name:   "idx_connection_audit_hourly_dirty_hour",
		table:  "connection_audit_hourly_dirty",
		create: `create index if not exists idx_connection_audit_hourly_dirty_hour on connection_audit_hourly_dirty(utc_hour)`,
	},
	{
		name:   "idx_agent_tasks_server_id_desc",
		table:  "agent_tasks",
		create: `create index if not exists idx_agent_tasks_server_id_desc on agent_tasks(server_id, id desc)`,
	},
	{
		name:   "idx_agent_tasks_status_completed",
		table:  "agent_tasks",
		create: `create index if not exists idx_agent_tasks_status_completed on agent_tasks(status, completed_at) where completed_at is not null`,
	},
	{
		name:   "idx_audit_logs_action_id",
		table:  "audit_logs",
		create: `create index if not exists idx_audit_logs_action_id on audit_logs(action, id desc)`,
	},
	{
		name:   "idx_audit_logs_created_at",
		table:  "audit_logs",
		create: `create index if not exists idx_audit_logs_created_at on audit_logs(created_at)`,
	},
	{
		name:   "idx_account_activity_v1_inbox_pending_order",
		table:  "account_activity_v1_inbox",
		create: `create index if not exists idx_account_activity_v1_inbox_pending_order on account_activity_v1_inbox(minute, server, stream, seq) where payload is not null`,
	},
	{
		name:   "idx_traffic_leases_valid_until",
		table:  "traffic_leases",
		create: `create index if not exists idx_traffic_leases_valid_until on traffic_leases(valid_until) where valid_until is not null and valid_until<>''`,
	},
	{
		name:   "idx_traffic_reports_created",
		table:  "traffic_reports",
		create: `create index if not exists idx_traffic_reports_created on traffic_reports(created_at)`,
	},
	{
		name:   "idx_traffic_stats_created",
		table:  "traffic_stats",
		create: `create index if not exists idx_traffic_stats_created on traffic_stats(created_at)`,
	},
	{
		name:   "idx_traffic_reconciliation_created",
		table:  "traffic_reconciliation_events",
		create: `create index if not exists idx_traffic_reconciliation_created on traffic_reconciliation_events(created_at)`,
	},
	{
		name:   "idx_traffic_reconciliation_open_id",
		table:  "traffic_reconciliation_events",
		create: `create index if not exists idx_traffic_reconciliation_open_id on traffic_reconciliation_events(id desc) where resolved_at is null`,
	},
	{
		name:   "idx_inbound_probe_created",
		table:  "inbound_probe_results",
		create: `create index if not exists idx_inbound_probe_created on inbound_probe_results(created_at)`,
	},
	{
		name:   "idx_tool_call_audits_created",
		table:  "tool_call_audits",
		create: `create index if not exists idx_tool_call_audits_created on tool_call_audits(created_at desc)`,
	},
	{
		name:   "idx_plugin_runs_finished",
		table:  "plugin_runs",
		create: `create index if not exists idx_plugin_runs_finished on plugin_runs(finished_at) where finished_at is not null`,
	},
	{
		name:   "idx_server_latency_probe_results_server_task_checked",
		table:  "server_latency_probe_results",
		create: `create index if not exists idx_server_latency_probe_results_server_task_checked on server_latency_probe_results(server_id, task_id, checked_at desc)`,
	},
}

// PendingDeferredIndexes names the deferred migrations that have not finished,
// either because the new index is missing or because the one it replaces is
// still present.
func (s *Store) PendingDeferredIndexes(ctx context.Context) ([]string, error) {
	pending := []string{}
	for _, item := range deferredIndexes {
		if deferredIndexIsHistory(item) && !s.HistoryAvailable() {
			pending = append(pending, item.name)
			continue
		}
		done, err := s.deferredIndexApplied(ctx, item)
		if err != nil {
			return nil, err
		}
		if !done {
			pending = append(pending, item.name)
		}
	}
	return pending, nil
}

func (s *Store) deferredIndexApplied(ctx context.Context, item deferredIndex) (bool, error) {
	db, err := s.deferredIndexDB(item)
	if err != nil {
		return false, err
	}
	present, err := s.indexExistsIn(ctx, db, item.name)
	if err != nil || !present {
		return false, err
	}
	if item.replaces == "" {
		return true, nil
	}
	superseded, err := s.indexExistsIn(ctx, db, item.replaces)
	if err != nil {
		return false, err
	}
	return !superseded, nil
}

func (s *Store) indexExistsIn(ctx context.Context, db *countingDB, name string) (bool, error) {
	var count int
	if err := db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='index' and name=?`, name).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) indexExists(ctx context.Context, name string) (bool, error) {
	if history, err := s.historyDB(); err == nil {
		if present, err := s.indexExistsIn(ctx, history, name); err != nil || present {
			return present, err
		}
	}
	return s.indexExistsIn(ctx, s.db, name)
}

func deferredIndexIsHistory(item deferredIndex) bool {
	for _, table := range historyTables {
		if item.table == table {
			return true
		}
	}
	return false
}

func (s *Store) deferredIndexDB(item deferredIndex) (*countingDB, error) {
	if deferredIndexIsHistory(item) {
		return s.historyDB()
	}
	return s.db, nil
}

// MigrateDeferredIndexes brings the deferred indexes up to date. It is
// idempotent and safe to call on every start: an index that is already in place
// costs one lookup.
//
// Core indexes always run first so a degraded history database never stalls
// core indexing or core retention maintenance. Each pair is created before its
// predecessor is dropped, and each step commits on its own, so an interruption
// leaves a state a later call completes rather than one it has to undo.
func (s *Store) MigrateDeferredIndexes(ctx context.Context) error {
	applyItem := func(item deferredIndex) error {
		done, err := s.deferredIndexApplied(ctx, item)
		if err != nil {
			return err
		}
		if done {
			return nil
		}
		db, err := s.deferredIndexDB(item)
		if err != nil {
			return err
		}
		present, err := s.indexExistsIn(ctx, db, item.name)
		if err != nil {
			return err
		}
		if !present {
			startedAt := time.Now()
			log.Printf("building deferred index %s on %s", item.name, item.table)
			if _, err := db.ExecContext(ctx, item.create); err != nil {
				return fmt.Errorf("build deferred index %s: %w", item.name, err)
			}
			log.Printf("built deferred index %s in %s", item.name, time.Since(startedAt).Round(time.Millisecond))
		}
		if item.replaces != "" {
			if _, err := db.ExecContext(ctx, `drop index if exists `+item.replaces); err != nil {
				return fmt.Errorf("drop superseded index %s: %w", item.replaces, err)
			}
		}
		return nil
	}
	for _, item := range deferredIndexes {
		if deferredIndexIsHistory(item) {
			continue
		}
		if err := applyItem(item); err != nil {
			return err
		}
	}
	if !s.HistoryAvailable() {
		return s.lastHistoryError()
	}
	for _, item := range deferredIndexes {
		if !deferredIndexIsHistory(item) {
			continue
		}
		if err := applyItem(item); err != nil {
			return err
		}
	}
	return nil
}
