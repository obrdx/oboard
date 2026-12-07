package store

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

const (
	tableSpaceCacheTTL       = time.Hour
	tableSpaceRefreshTimeout = 10 * time.Minute
)

type DatabaseHealth struct {
	Role              string         `json:"role"`
	Status            string         `json:"status"`
	Path              string         `json:"path"`
	SchemaVersion     int            `json:"schema_version"`
	DBBytes           int64          `json:"db_bytes"`
	WALBytes          int64          `json:"wal_bytes"`
	SHMBytes          int64          `json:"shm_bytes"`
	PageCount         int64          `json:"page_count"`
	PageSize          int64          `json:"page_size"`
	FreelistCount     int64          `json:"freelist_count"`
	Growth24hBytes    int64          `json:"growth_24h_bytes"`
	LastMaintenanceAt string         `json:"last_maintenance_at,omitempty"`
	LastMaintenance   map[string]any `json:"last_maintenance,omitempty"`
	Checkpoint        map[string]any `json:"checkpoint,omitempty"`
	LastError         string         `json:"last_error,omitempty"`
	OpenedAt          string         `json:"opened_at,omitempty"`
}

func (s *Store) databaseHealth(ctx context.Context, role, path string, db *countingDB, schemaVersion int, maintenanceAt string, maintenance map[string]any) DatabaseHealth {
	health := DatabaseHealth{Role: role, Status: "normal", Path: sqliteFilesystemPath(path), SchemaVersion: schemaVersion, LastMaintenanceAt: maintenanceAt, LastMaintenance: maintenance}
	if strings.TrimSpace(health.Path) != "" && !sqliteMemoryDatabase(path) {
		health.DBBytes = fileSizeOrZero(health.Path)
		health.WALBytes = fileSizeOrZero(health.Path + "-wal")
		health.SHMBytes = fileSizeOrZero(health.Path + "-shm")
	}
	if role == "history" && !s.HistoryAvailable() {
		health.Status = "error"
		if err := s.lastHistoryError(); err != nil {
			health.LastError = err.Error()
		}
	} else if db != nil {
		if err := db.QueryRowContext(ctx, `pragma page_count`).Scan(&health.PageCount); err != nil {
			health.Status = "error"
			health.LastError = err.Error()
		}
		if err := db.QueryRowContext(ctx, `pragma page_size`).Scan(&health.PageSize); err != nil {
			health.Status = "error"
			health.LastError = err.Error()
		}
		if err := db.QueryRowContext(ctx, `pragma freelist_count`).Scan(&health.FreelistCount); err != nil {
			health.Status = "error"
			health.LastError = err.Error()
		}
	}
	if role == "history" && s.HistoryAvailable() && health.LastError == "" {
		if history, err := s.historyDB(); err != nil {
			health.Status = "error"
			health.LastError = err.Error()
		} else {
			var value int
			if err := history.QueryRowContext(ctx, `select 1 from oboard_history_meta where id=1`).Scan(&value); err != nil {
				health.Status = "error"
				health.LastError = err.Error()
			}
		}
	}
	health.Growth24hBytes = s.databaseGrowth24h(ctx, role, health.DBBytes+health.WALBytes)
	return health
}

func (s *Store) databaseGrowth24h(ctx context.Context, role string, current int64) int64 {
	if current <= 0 {
		return 0
	}
	nowTime := time.Now().UTC()
	var lastAt string
	_ = s.db.QueryRowContext(ctx, `select sampled_at from database_diagnostics_samples where role=? and db_bytes>0 order by sampled_at desc limit 1`, role).Scan(&lastAt)
	if lastAt == "" || nowTime.Sub(parseTime(lastAt)) >= time.Hour {
		_, _ = s.db.ExecContext(ctx, `insert into database_diagnostics_samples(sampled_at,role,db_bytes,wal_bytes) values(?,?,?,?)`, nowTime.Format(time.RFC3339Nano), role, current, 0)
		_, _ = s.db.ExecContext(ctx, `delete from database_diagnostics_samples where sampled_at<?`, nowTime.Add(-8*24*time.Hour).Format(time.RFC3339Nano))
	}
	var baseline int64
	err := s.db.QueryRowContext(ctx, `select db_bytes+wal_bytes from database_diagnostics_samples where role=? and db_bytes>0 and sampled_at<=? order by sampled_at desc limit 1`, role, nowTime.Add(-24*time.Hour).Format(time.RFC3339Nano)).Scan(&baseline)
	if err != nil || baseline <= 0 {
		return 0
	}
	return current - baseline
}

// tableSpaceSnapshot returns the last dbstat table-space scan without running
// one. dbstat walks every B-tree page, which takes seconds on a large database,
// so a stale or missing snapshot only schedules one background refresh and the
// caller keeps the previous result. pending is true until the first scan of
// this process has finished.
func (s *Store) tableSpaceSnapshot() (tables []HistoryTableSpace, available, pending bool) {
	s.tableSpaceMu.Lock()
	defer s.tableSpaceMu.Unlock()
	if !s.tableSpaceClosed && !s.tableSpaceRefreshing && (s.tableSpaceAt.IsZero() || time.Since(s.tableSpaceAt) >= tableSpaceCacheTTL) {
		s.tableSpaceRefreshing = true
		s.tableSpaceWG.Add(1)
		go s.refreshTableSpace()
	}
	return append([]HistoryTableSpace(nil), s.tableSpace...), s.tableSpaceAvailable, s.tableSpaceAt.IsZero()
}

func (s *Store) refreshTableSpace() {
	defer s.tableSpaceWG.Done()
	base := s.tableSpaceCtx
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, tableSpaceRefreshTimeout)
	defer cancel()
	out, available := s.scanTableSpace(ctx)
	s.tableSpaceMu.Lock()
	defer s.tableSpaceMu.Unlock()
	s.tableSpaceRefreshing = false
	if base.Err() != nil {
		return
	}
	s.tableSpace = out
	s.tableSpaceAvailable = available
	s.tableSpaceAt = time.Now()
}

func (s *Store) scanTableSpace(ctx context.Context) ([]HistoryTableSpace, bool) {
	core, coreOK := collectDatabaseTableSpace(ctx, s.db, "core")
	history := []HistoryTableSpace{}
	historyOK := true
	if historyDB, err := s.historyDB(); err == nil {
		history, historyOK = collectDatabaseTableSpace(ctx, historyDB, "history")
	}
	out := append([]HistoryTableSpace(nil), core...)
	out = append(out, history...)
	s.recordTableSpaceSnapshot(ctx, "core", core)
	s.recordTableSpaceSnapshot(ctx, "history", history)
	s.applyTableGrowth(ctx, "core", out)
	s.applyTableGrowth(ctx, "history", out)
	sort.Slice(out, func(i, j int) bool {
		return out[i].DataBytes+out[i].IndexBytes > out[j].DataBytes+out[j].IndexBytes
	})
	if len(out) > 30 {
		out = out[:30]
	}
	return out, coreOK && historyOK
}

func (s *Store) recordTableSpaceSnapshot(ctx context.Context, role string, tables []HistoryTableSpace) {
	if len(tables) == 0 {
		return
	}
	nowTime := time.Now().UTC()
	var lastAt string
	_ = s.db.QueryRowContext(ctx, `select sampled_at from database_diagnostics_samples where role=? and table_stats_json<>'' order by sampled_at desc limit 1`, role).Scan(&lastAt)
	if lastAt != "" && nowTime.Sub(parseTime(lastAt)) < time.Hour {
		return
	}
	values := map[string]int64{}
	for _, item := range tables {
		values[item.Table] = item.DataBytes + item.IndexBytes
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return
	}
	_, _ = s.db.ExecContext(ctx, `insert into database_diagnostics_samples(sampled_at,role,table_stats_json) values(?,?,?)`, nowTime.Format(time.RFC3339Nano), role, string(raw))
}

func (s *Store) applyTableGrowth(ctx context.Context, role string, tables []HistoryTableSpace) {
	var raw string
	cutoff := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339Nano)
	if err := s.db.QueryRowContext(ctx, `select table_stats_json from database_diagnostics_samples where role=? and table_stats_json<>'' and sampled_at<=? order by sampled_at desc limit 1`, role, cutoff).Scan(&raw); err != nil || raw == "" {
		return
	}
	baseline := map[string]int64{}
	if json.Unmarshal([]byte(raw), &baseline) != nil {
		return
	}
	for i := range tables {
		if tables[i].Database != role {
			continue
		}
		if before, ok := baseline[tables[i].Table]; ok {
			tables[i].Growth24h = tables[i].DataBytes + tables[i].IndexBytes - before
		}
	}
}

func collectDatabaseTableSpace(ctx context.Context, db *countingDB, role string) ([]HistoryTableSpace, bool) {
	metaRows, err := db.QueryContext(ctx, `select type,name,tbl_name from sqlite_master where type in ('table','index') and name not like 'sqlite_%'`)
	if err != nil {
		return []HistoryTableSpace{}, false
	}
	type object struct {
		kind, name, table string
	}
	objects := []object{}
	for metaRows.Next() {
		var item object
		if err := metaRows.Scan(&item.kind, &item.name, &item.table); err != nil {
			metaRows.Close()
			return []HistoryTableSpace{}, false
		}
		objects = append(objects, item)
	}
	if err := metaRows.Err(); err != nil {
		metaRows.Close()
		return []HistoryTableSpace{}, false
	}
	_ = metaRows.Close()

	// Query dbstat one object at a time so each statement releases its WAL read
	// snapshot immediately instead of pinning WAL checkpoints for minutes.
	sizes := make(map[string]int64, len(objects))
	for _, item := range objects {
		var bytes int64
		if err := db.QueryRowContext(ctx, `select coalesce(sum(pgsize),0) from dbstat where name=?`, item.name).Scan(&bytes); err != nil {
			return []HistoryTableSpace{}, false
		}
		sizes[item.name] = bytes
	}
	byTable := map[string]*HistoryTableSpace{}
	for _, item := range objects {
		if item.kind == "table" {
			byTable[item.name] = &HistoryTableSpace{Database: role, Table: item.name, DataBytes: sizes[item.name], Exact: false}
		}
	}
	for _, item := range objects {
		if item.kind != "index" {
			continue
		}
		if table := byTable[item.table]; table != nil {
			table.IndexBytes += sizes[item.name]
		}
	}
	out := make([]HistoryTableSpace, 0, len(byTable))
	for _, item := range byTable {
		item.RowCount = estimateTableRows(ctx, db, item.Table)
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DataBytes+out[i].IndexBytes > out[j].DataBytes+out[j].IndexBytes
	})
	if len(out) > 30 {
		out = out[:30]
	}
	return out, true
}

func estimateTableRows(ctx context.Context, db *countingDB, table string) int64 {
	var count int64
	query := `select coalesce(max(rowid),0) from "` + strings.ReplaceAll(table, `"`, ``) + `"`
	if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil {
		return 0
	}
	return count
}

func (s *Store) databasePerformance(role string, db *countingDB) DatabasePerformance {
	if db == nil {
		return DatabasePerformance{Role: role}
	}
	stats := db.Stats()
	return s.databaseMetrics.snapshot(role, stats.WaitCount, stats.WaitDuration, stats.OpenConnections, stats.InUse)
}

func maintenanceSnapshot(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out map[string]any
	if json.Unmarshal([]byte(raw), &out) != nil {
		return nil
	}
	return out
}

func databaseCheckpointSummary(settings map[string]string) map[string]any {
	if raw := strings.TrimSpace(settings[`database_last_maintenance_summary`]); raw != "" {
		return maintenanceSnapshot(raw)
	}
	return nil
}
