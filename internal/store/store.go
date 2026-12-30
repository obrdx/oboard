package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

type Store struct {
	subscriptionLimiter             subscriptionMemoryLimiter
	subscriptionActivitySchemaMu    sync.Mutex
	subscriptionActivitySchemaReady bool
	db                             *countingDB
	history                        *countingDB
	historyReady                   bool
	legacyHistory                  bool
	databaseMetrics                *databaseMetrics
	path                           string
	historyPath                    string
	historySchemaVersion           int
	historyLastErrorMu             sync.RWMutex
	historyLastError               string
	historyLastErrorAt             time.Time
	historyOpenedAt                time.Time
	tableSpaceMu                   sync.Mutex
	tableSpaceAt                   time.Time
	tableSpace                     []HistoryTableSpace
	tableSpaceAvailable            bool
	tableSpaceRefreshing           bool
	tableSpaceClosed               bool
	tableSpaceCtx                  context.Context
	tableSpaceCancel               context.CancelFunc
	tableSpaceWG                   sync.WaitGroup
	metricSamples                  metricSampleAdmission
	latencyPlanVersionMu           sync.Mutex
	latencyHistoryMu               sync.Mutex
	latencyRollupBusy              atomic.Bool
	latencyIngestSlowUntil         atomic.Int64
	latencyHistoryVersion          uint64
	latencyHistory                 map[int64]latencyHistoryRevision
	monitoringDisplayMu            sync.RWMutex
	monitoringDisplayVersion       atomic.Uint64
	monitoringDisplayServerVer     map[int64]uint64
	monitoringDisplayCache         map[monitoringDisplayCacheKey]*model.ServerMonitoringDisplay
	// settingsRevision is a process-local monotonic counter bumped on every
	// settings write. The Controller caches ListSettings behind it so hot
	// paths (health reports, audit gates) avoid a per-message settings query.
	settingsRevision atomic.Int64
	// nodeMetadataRevision is a process-local monotonic counter bumped whenever
	// assignable_node_metadata changes, so plan-rule reconciler and subscription
	// lookups can skip redundant catalog builds.
	nodeMetadataRevision atomic.Uint64
	// slaDetailsMigrated caches that no sla_projection_servers rows remain at
	// details_version=0 so RunSLAProjectionBatch avoids a writer UPDATE per tick.
	slaDetailsMigrated atomic.Bool
	// trafficPolicyStructuralRevision bumps only on structural quota/speed/period
	// changes or quota state transitions (active <-> quota_exceeded), not on
	// ordinary traffic byte accounting, so runtimeUserPackageCache stays warm.
	trafficPolicyStructuralRevision atomic.Uint64
	// metricSampleMinInterval bounds server_metric_samples writes; zero means
	// the default applies. Resolved from SQLiteOptions at open time.
	metricSampleMinInterval time.Duration
	// leaseExpirySweepAt is the last instant the traffic lease expiry sweep
	// scanned the table, in Unix nanoseconds. The sweep used to run once per
	// user per traffic report even though a lease stays valid for 24 hours.
	leaseExpirySweepAt atomic.Int64
	lastOptimizeAt     atomic.Int64
	ruleSetPreResolveMu sync.Mutex
	ruleSetPreResolve   map[int64]ruleSetPreResolveCacheEntry
}

type SQLiteOptions struct {
	// MaxOpenConns bounds the read pool. WAL stores also keep one serialized
	// writer so write-lock waiters cannot exhaust read connections.
	MaxOpenConns int
	MaxIdleConns int
	// ConnMaxIdleTime retires idle burst reader connections so their
	// modernc.org/memory page caches return to the OS.
	ConnMaxIdleTime time.Duration
	BusyTimeout     time.Duration
	// MetricSampleMinInterval bounds server_metric_samples writes to at most
	// one sample per server per interval. Zero keeps the default 120 seconds.
	MetricSampleMinInterval time.Duration
	// CacheKB is the writer SQLite page cache in kibibytes. Zero keeps the
	// default below.
	CacheKB int
	// ReaderCacheKB bounds each read-only pool connection's SQLite page cache
	// in kibibytes. Zero defaults to min(CacheKB, defaultSQLiteReaderCacheKB).
	ReaderCacheKB int
	// MmapBytes caps read-only database mmap size per database file. Zero uses
	// defaultSQLiteMmapBytes unless DisableMmap is true.
	MmapBytes   int64
	DisableMmap bool
}

func DefaultSQLiteOptions() SQLiteOptions {
	return SQLiteOptions{
		MaxOpenConns:            8,
		MaxIdleConns:            4,
		ConnMaxIdleTime:         2 * time.Minute,
		BusyTimeout:             5 * time.Second,
		MetricSampleMinInterval: defaultMetricSampleMinInterval,
		CacheKB:                 defaultSQLiteCacheKB,
		ReaderCacheKB:           defaultSQLiteReaderCacheKB,
		MmapBytes:               defaultSQLiteMmapBytes,
	}
}

const (
	UserGroupSystemAdmins          = "administrators"
	UserGroupSystemUsers           = "users"
	bootstrapAdminSetting          = "system.bootstrap_admin_user_id"
	configVersionSetting           = "system.config_version_sequence"
	defaultMetricSampleMinInterval = 120 * time.Second
	defaultSQLiteCacheKB           = 8192
	defaultSQLiteReaderCacheKB     = 4096
	minSQLiteCacheKB               = 2048
	maxSQLiteCacheKB               = 262144
	// defaultSQLiteMmapBytes maps hot database pages read-only into the address
	// space while keeping file-backed RSS bounded on small hosts.
	defaultSQLiteMmapBytes = 32 * 1024 * 1024
	maxSQLiteMmapBytes     = 256 * 1024 * 1024
	// sqliteJournalSizeLimitBytes caps the WAL after a successful checkpoint
	// so a busy reader cannot leave a multi-GB log on disk indefinitely.
	sqliteJournalSizeLimitBytes = 64 * 1024 * 1024
	// sqliteAutoVacuumIncremental is SQLite's numeric auto_vacuum mode 2.
	sqliteAutoVacuumIncremental        = 2
	serverConnectivityEventsColumnsSQL = `(id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, kind text not null check(kind in ('probe_result','server_offline','probe_enabled','probe_disabled','probe_target_changed','controller_connected','controller_disconnected')), available integer check(available is null or available in (0,1)), latency_ms integer not null default 0, error text not null default '', source text not null default '', effective_at text not null, event_key text not null, created_at text not null, unique(server_id,event_key))`
)

const serverSelectSQL = `select id,name,coalesce(agent_id,''),coalesce(agent_token_hash,''),chain_secret,coalesce(enrollment_hash,''),enrollment_expires_at,entry_address,coalesce(public_ipv4,''),coalesce(public_ipv6,''),coalesce(interface_ipv6,''),coalesce(region_code,''),coalesce(detected_region_code,''),coalesce(region_mode,'auto'),coalesce(entry_ip_mode,'auto'),entry_ddns_record_id,coalesce((select d.domain from probe_ddns_records d where d.id=servers.entry_ddns_record_id and d.server_id=servers.id),''),listen_ip,coalesce(listen_mode,'auto'),ip_stack,udp_inbound_mode,mtu_mode,mtu_value,mtu_probe_host,mtu_probe_port,mtu_overhead_bytes,stealth_enabled,coalesce(bbr_qdisc,''),coalesce(bbr_cake_bandwidth_mbit,0),coalesce(tcp_tuning,''),port_range_start,port_range_end,internal_port_range_start,internal_port_range_end,port_policy_revision,status,os,coalesce(distro_id,''),coalesce(distro_version,''),coalesce(distro_name,''),coalesce(libc,''),coalesce(service_manager,''),coalesce(package_manager,''),arch,kernel,cpu,coalesce(cpu_cores,0),memory_bytes,cpu_usage_percent,memory_used_bytes,memory_total_bytes,coalesce(swap_used_bytes,0),coalesce(swap_total_bytes,0),agent_memory_bytes,disk_bytes,disk_total_bytes,tcp_connection_count,udp_connection_count,process_count,coalesce(agent_version,''),coalesce(agent_build,''),sing_box_version,coalesce(kernel_capabilities_json,'[]'),coalesce(tcp_fastopen_state,''),coalesce(tcp_fastopen_value,0),host_booted_at,connection_audit_enabled,coalesce(display_tags_json,'[]'),last_seen_at,created_at,updated_at from servers`

const serverTelemetrySelectSQL = `select server_id,monitoring_mode,resource_history_enabled,traffic_reset_mode,traffic_reset_day,traffic_limit_bytes,time_correction_mode,time_check_status,time_offset_ms,time_effective_offset_ms,time_check_source,time_check_error,time_logical_active,time_unsupported_paths_json,time_checked_at,period_start,period_end,traffic_upload_bytes,traffic_download_bytes,network_upload_bps,network_download_bps,last_reported_at,connectivity_available,connectivity_latency_ms,connectivity_checked_at,connectivity_error,offline_notify_enabled,offline_after_seconds,service_start_at,expires_at,expiry_long_term,renewal_cycle,auto_renew_enabled,expiry_notify_enabled,last_auto_renewed_at,billing_price_cents,billing_currency,period_key,proxy_period_key,proxy_upload_bytes,proxy_download_bytes,proxy_upload_bps,proxy_download_bps,proxy_reported_at from server_telemetry`

const userSelectSQL = `select u.id,u.username,u.nickname,u.password_hash,coalesce(u.session_version,0),u.role,u.status,u.proxy_uuid,u.proxy_password,coalesce(sua.random_id,''),u.speed_limit_mbps,u.traffic_limit_bytes,u.traffic_used_bytes,u.traffic_reset_mode,u.traffic_reset_day,coalesce(u.subscription_token,''),coalesce(p.burn_after_read,0),p.burned_at,coalesce(a.enabled,0),coalesce(a.public_key,''),coalesce(sa.suspended,0),sa.suspended_at,coalesce(sa.suspension_reason,''),coalesce(u.device_limit,0),coalesce(u.legacy_proxy_enabled,1),u.created_at,u.updated_at from users u left join ssh_user_aliases sua on sua.user_id=u.id left join subscription_token_policies p on p.user_id=u.id left join subscription_age_keys a on a.user_id=u.id left join subscription_access_states sa on sa.user_id=u.id`

func Open(path string) (*Store, error) {
	return OpenWithOptions(path, DefaultSQLiteOptions())
}

func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func OpenForRestore(path string) (*Store, error) {
	opts := DefaultSQLiteOptions()
	opts.MaxOpenConns = 1
	opts.MaxIdleConns = 1
	return openPairWithOptions(path, HistoryPathFor(path), opts, true, true)
}

func OpenForRestorePair(path, historyPath string) (*Store, error) {
	opts := DefaultSQLiteOptions()
	opts.MaxOpenConns = 1
	opts.MaxIdleConns = 1
	return openPair(path, historyPath, opts, true)
}

func OpenWithOptions(path string, opts SQLiteOptions) (*Store, error) {
	return open(path, opts, false)
}

func open(path string, opts SQLiteOptions, restore bool) (*Store, error) {
	return openPair(path, HistoryPathFor(path), opts, restore)
}

func openPair(path, historyPath string, opts SQLiteOptions, restore bool) (*Store, error) {
	return openPairWithOptions(path, historyPath, opts, restore, false)
}

func openPairWithOptions(path, historyPath string, opts SQLiteOptions, restore, allowHistoryReset bool) (*Store, error) {
	if opts.MaxOpenConns < 1 {
		return nil, errors.New("SQLite MaxOpenConns must be positive")
	}
	if opts.MaxIdleConns < 0 || opts.MaxIdleConns > opts.MaxOpenConns {
		return nil, errors.New("SQLite MaxIdleConns must be between zero and MaxOpenConns")
	}
	if opts.BusyTimeout <= 0 {
		return nil, errors.New("SQLite BusyTimeout must be positive")
	}
	mmapBytes, err := resolvedSQLiteMmapBytes(opts)
	if err != nil {
		return nil, err
	}
	dsn, err := sqliteDSNWithMmap(path, opts.BusyTimeout, opts.CacheKB, mmapBytes, restore)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	memory := sqliteMemoryDatabase(path)
	if !memory {
		journalMode := "WAL"
		if restore {
			journalMode = "DELETE"
		}
		var activeMode string
		if err := db.QueryRowContext(ctx, `pragma journal_mode=`+journalMode).Scan(&activeMode); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set SQLite journal mode %s: %w", journalMode, err)
		}
		if !strings.EqualFold(activeMode, journalMode) {
			_ = db.Close()
			return nil, fmt.Errorf("set SQLite journal mode %s: active mode is %s", journalMode, activeMode)
		}
		if !restore {
			// Reclaim is a storage property, not schema, so it is established
			// before the tables exist on a fresh database and converted once
			// on an existing one. Failing here would trade a working panel for
			// a smaller file, so it only warns.
			if err := enableIncrementalVacuum(ctx, db); err != nil {
				log.Printf("SQLite incremental vacuum unavailable, database file will not reclaim space: %v", err)
			}
		}
	}
	s := &Store{db: newCountingDB(db), path: strings.TrimSpace(path), historyPath: strings.TrimSpace(historyPath)}
	s.tableSpaceCtx, s.tableSpaceCancel = context.WithCancel(context.Background())
	s.databaseMetrics = newDatabaseMetrics()
	s.db.role = "core"
	s.db.metrics = s.databaseMetrics
	opened := false
	defer func() {
		if !opened {
			_ = s.Close()
		}
	}()
	if opts.MetricSampleMinInterval < 0 {
		opts.MetricSampleMinInterval = 0
	}
	s.metricSampleMinInterval = opts.MetricSampleMinInterval
	legacyHistory, err := s.legacyHistoryTablesPresent(ctx)
	if err != nil {
		return nil, err
	}
	s.legacyHistory = legacyHistory
	if err := s.ensureHistoryMetadata(ctx); err != nil {
		return nil, err
	}
	if err := s.migrate(ctx, restore); err != nil {
		return nil, err
	}
	if err := s.openHistory(ctx, opts, restore, allowHistoryReset); err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, deviceRetirementSchema); err != nil {
		return nil, err
	}
	if err := s.InitTaskOperations(ctx); err != nil {
		return nil, err
	}
	if err := s.initConfigurationOperations(ctx); err != nil {
		return nil, err
	}
	if err := s.InitAccountAuditSchema(ctx); err != nil {
		return nil, err
	}
	if err := s.InitAccountActivityPipelineSchema(ctx); err != nil {
		return nil, err
	}
	if err := s.EnsureAccountSubscriptionActivitySchema(ctx); err != nil {
		return nil, err
	}
	if !restore {
		if _, err := db.ExecContext(ctx, `pragma optimize=0x10002`); err != nil {
			return nil, fmt.Errorf("optimize SQLite database: %w", err)
		}
	}
	// SQLite may create the file with the process umask. Tighten owner-only
	// mode after open so session secrets, encrypted DNS tokens, and certificate
	// private keys are not world-readable on multi-user hosts.
	if err := secureSQLiteFile(path); err != nil {
		return nil, err
	}
	// Startup, in-memory databases and restore use the original connection.
	if !memory && !restore {
		readerCacheKB := resolvedReaderCacheKB(opts)
		readerDSN, err := sqliteDSNWithSync(path, opts.BusyTimeout, readerCacheKB, mmapBytes, false, 0, true)
		if err != nil {
			return nil, err
		}
		reader, err := sql.Open("sqlite", readerDSN)
		if err != nil {
			return nil, err
		}
		reader.SetMaxOpenConns(opts.MaxOpenConns)
		reader.SetMaxIdleConns(opts.MaxIdleConns)
		if opts.ConnMaxIdleTime > 0 {
			reader.SetConnMaxIdleTime(opts.ConnMaxIdleTime)
		}
		if err := reader.PingContext(ctx); err != nil {
			_ = reader.Close()
			return nil, err
		}
		s.db.reader = reader
	}
	opened = true
	return s, nil
}

func resolvedSQLiteMmapBytes(opts SQLiteOptions) (int64, error) {
	if opts.DisableMmap {
		return 0, nil
	}
	if opts.MmapBytes < 0 || opts.MmapBytes > maxSQLiteMmapBytes {
		return 0, errors.New("SQLite MmapBytes is out of range")
	}
	if opts.MmapBytes == 0 {
		return defaultSQLiteMmapBytes, nil
	}
	return opts.MmapBytes, nil
}

func resolvedReaderCacheKB(opts SQLiteOptions) int {
	writerKB := opts.CacheKB
	if writerKB == 0 {
		writerKB = defaultSQLiteCacheKB
	}
	readerKB := opts.ReaderCacheKB
	if readerKB <= 0 {
		readerKB = defaultSQLiteReaderCacheKB
	}
	if readerKB > writerKB {
		readerKB = writerKB
	}
	if readerKB < minSQLiteCacheKB {
		readerKB = minSQLiteCacheKB
	}
	return readerKB
}

func sqliteDSN(path string, busyTimeout time.Duration, cacheKB int, restore bool) (string, error) {
	return sqliteDSNWithMmap(path, busyTimeout, cacheKB, defaultSQLiteMmapBytes, restore)
}

func sqliteDSNWithMmap(path string, busyTimeout time.Duration, cacheKB int, mmapBytes int64, restore bool) (string, error) {
	syncMode := 2
	if restore {
		syncMode = 0
	}
	return sqliteDSNWithSync(path, busyTimeout, cacheKB, mmapBytes, restore, syncMode, false)
}

func sqliteDSNWithSync(path string, busyTimeout time.Duration, cacheKB int, mmapBytes int64, restore bool, syncMode int, readOnly bool) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("SQLite path is required")
	}
	timeoutMS := busyTimeout.Milliseconds()
	if timeoutMS < 1 {
		return "", errors.New("SQLite BusyTimeout must be at least one millisecond")
	}
	if cacheKB == 0 {
		cacheKB = defaultSQLiteCacheKB
	}
	if cacheKB < minSQLiteCacheKB || cacheKB > maxSQLiteCacheKB {
		return "", errors.New("SQLite CacheKB is out of range")
	}
	if mmapBytes < 0 || mmapBytes > maxSQLiteMmapBytes {
		return "", errors.New("SQLite MmapBytes is out of range")
	}
	dsn := path
	if path == ":memory:" {
		dsn = "file::memory:"
	} else if !strings.HasPrefix(path, "file:") {
		dsn = "file:" + path
	}
	pragmas := url.Values{}
	if queryAt := strings.IndexByte(dsn, '?'); queryAt >= 0 {
		var err error
		pragmas, err = url.ParseQuery(dsn[queryAt+1:])
		if err != nil {
			return "", fmt.Errorf("parse SQLite DSN query: %w", err)
		}
		dsn = dsn[:queryAt]
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		// SQLite treats # as a URI fragment, even inside a directory name.
		// Escape filesystem paths before adding the driver's query options.
		dsn = (&url.URL{Scheme: "file", Path: strings.TrimPrefix(dsn, "file:")}).String()
	}
	pragmas.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", timeoutMS))
	// A negative cache_size is a size in kibibytes rather than a page count,
	// so the budget stays fixed regardless of page size.
	pragmas.Add("_pragma", fmt.Sprintf("cache_size(-%d)", cacheKB))
	pragmas.Add("_pragma", fmt.Sprintf("mmap_size(%d)", mmapBytes))
	pragmas.Add("_pragma", "temp_store(MEMORY)")
	pragmas.Add("_pragma", "foreign_keys(1)")
	if readOnly {
		pragmas.Add("_pragma", "query_only(1)")
		return dsn + "?" + pragmas.Encode(), nil
	}
	pragmas.Add("_pragma", fmt.Sprintf("journal_size_limit(%d)", sqliteJournalSizeLimitBytes))
	if !restore && syncMode > 0 {
		// Core DB uses synchronous(2)=FULL for accounting/authorization durability;
		// history DB uses synchronous(1)=NORMAL to avoid per-commit WAL fsync stalls.
		pragmas.Add("_pragma", fmt.Sprintf("synchronous(%d)", syncMode))
	}
	// Store transactions are read-modify-write operations. Reserving the single
	// SQLite writer before their first read avoids deferred-transaction upgrade
	// failures, which do not reliably wait for busy_timeout.
	pragmas.Set("_txlock", "immediate")
	return dsn + "?" + pragmas.Encode(), nil
}

// enableIncrementalVacuum puts the database into incremental auto-vacuum so
// deleted reporting rows can be returned to the filesystem.
//
// On an empty database the mode is a free property change and VACUUM is cheap.
// On an existing database SQLite requires a full rewrite; that must not block
// ordinary Controller startup. Existing libraries set a pending flag and let
// explicit maintenance (`RunIncrementalVacuumConversion`) finish the rewrite
// under an operator-visible budget.
func enableIncrementalVacuum(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var mode int
	if err := conn.QueryRowContext(ctx, `pragma auto_vacuum`).Scan(&mode); err != nil {
		return fmt.Errorf("read SQLite auto_vacuum: %w", err)
	}
	if mode == sqliteAutoVacuumIncremental {
		return nil
	}
	if _, err := conn.ExecContext(ctx, `pragma auto_vacuum=incremental`); err != nil {
		return fmt.Errorf("set SQLite auto_vacuum: %w", err)
	}
	var tables int
	if err := conn.QueryRowContext(ctx, `select count(*) from sqlite_master`).Scan(&tables); err != nil {
		return fmt.Errorf("inspect SQLite schema: %w", err)
	}
	if tables > 0 {
		// Persist the pending conversion via a one-row marker table so
		// maintenance can finish without rewriting on every open.
		if _, err := conn.ExecContext(ctx, `create table if not exists oboard_maintenance_flags (
			name text primary key,
			value text not null,
			updated_at text not null
		)`); err != nil {
			return fmt.Errorf("create maintenance flags: %w", err)
		}
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		if _, err := conn.ExecContext(ctx, `insert into oboard_maintenance_flags(name,value,updated_at) values('incremental_vacuum_pending','1',?)
			on conflict(name) do update set value='1', updated_at=excluded.updated_at`, ts); err != nil {
			return fmt.Errorf("mark incremental vacuum pending: %w", err)
		}
		log.Printf("SQLite incremental vacuum conversion deferred to explicit maintenance (existing database)")
		return nil
	}
	if _, err := conn.ExecContext(ctx, `vacuum`); err != nil {
		return fmt.Errorf("compact SQLite database: %w", err)
	}
	var confirmed int
	if err := conn.QueryRowContext(ctx, `pragma auto_vacuum`).Scan(&confirmed); err != nil {
		return fmt.Errorf("verify SQLite auto_vacuum: %w", err)
	}
	if confirmed != sqliteAutoVacuumIncremental {
		return fmt.Errorf("SQLite auto_vacuum=%d after vacuum, want %d", confirmed, sqliteAutoVacuumIncremental)
	}
	return nil
}

// RunIncrementalVacuumConversion performs the deferred full-database rewrite
// when startup left incremental vacuum pending. Callers must ensure enough
// free disk (roughly 2x database size) before invoking this.
func (s *Store) RunIncrementalVacuumConversion(ctx context.Context) error {
	var pending string
	err := s.db.QueryRowContext(ctx, `select value from oboard_maintenance_flags where name='incremental_vacuum_pending'`).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil
		}
		return err
	}
	if pending != "1" {
		return nil
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `pragma auto_vacuum=incremental`); err != nil {
		return err
	}
	log.Printf("running deferred SQLite incremental vacuum conversion")
	if _, err := conn.ExecContext(ctx, `vacuum`); err != nil {
		return fmt.Errorf("compact SQLite database: %w", err)
	}
	var confirmed int
	if err := conn.QueryRowContext(ctx, `pragma auto_vacuum`).Scan(&confirmed); err != nil {
		return err
	}
	if confirmed != sqliteAutoVacuumIncremental {
		return fmt.Errorf("SQLite auto_vacuum=%d after vacuum, want %d", confirmed, sqliteAutoVacuumIncremental)
	}
	_, err = conn.ExecContext(ctx, `delete from oboard_maintenance_flags where name='incremental_vacuum_pending'`)
	return err
}

// IsSQLiteBusy reports transient SQLite writer conflicts, including extended
// result codes such as SQLITE_BUSY_SNAPSHOT.
func IsSQLiteBusy(err error) bool {
	var coded interface{ Code() int }
	if !errors.As(err, &coded) {
		return false
	}
	return coded.Code()&0xff == 5 // SQLITE_BUSY
}

func sqliteMemoryDatabase(path string) bool {
	path = strings.TrimSpace(path)
	if path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return true
	}
	queryAt := strings.IndexByte(path, '?')
	if queryAt < 0 {
		return false
	}
	values, err := url.ParseQuery(path[queryAt+1:])
	return err == nil && strings.EqualFold(values.Get("mode"), "memory")
}

func secureSQLiteFile(path string) error {
	path = strings.TrimSpace(path)
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return nil
	}
	// DSN forms such as "file:path?..." are not regular files.
	if strings.Contains(path, "?") || strings.HasPrefix(path, "file:") {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	if info.Mode().Perm()&0o077 == 0 {
		return nil
	}
	return os.Chmod(path, 0o600)
}

func (s *Store) Close() error {
	s.tableSpaceMu.Lock()
	s.tableSpaceClosed = true
	s.tableSpaceMu.Unlock()
	if s.tableSpaceCancel != nil {
		s.tableSpaceCancel()
	}
	s.tableSpaceWG.Wait()
	var historyErr error
	if s.history != nil {
		historyErr = s.history.Close()
	}
	return errors.Join(historyErr, s.db.Close())
}

func (s *Store) ReadPoolStats() sql.DBStats {
	if s.db.reader == nil {
		return sql.DBStats{}
	}
	return s.db.reader.Stats()
}

func (s *Store) DBStats() sql.DBStats { return s.db.Stats() }

// SQLStatementCount returns the number of SQL statements executed through
// Store databases in this process since it started. It is used by hot-path
// tests to assert that per-report work stays constant as the managed fleet
// grows.
func (s *Store) SQLStatementCount() int64 {
	total := s.db.stmts.Load()
	if s.history != nil {
		total += s.history.stmts.Load()
	}
	return total
}

// SQLWriteTransactionCount returns the number of write transactions started
// through the core Store database in this process since it started.
func (s *Store) SQLWriteTransactionCount() int64 { return s.db.txs.Load() }

// SQLAutocommitWriteCount returns the number of standalone write/DDL statements
// executed outside explicit transactions on Store databases.
func (s *Store) SQLAutocommitWriteCount() int64 {
	total := s.db.writes.Load()
	if s.history != nil {
		total += s.history.writes.Load()
	}
	return total
}

// SQLHistoryStatementCount returns SQL statements routed to the history DB.
func (s *Store) SQLHistoryStatementCount() int64 {
	if s.history == nil {
		return 0
	}
	return s.history.stmts.Load()
}

// SQLHistoryWriteCount returns write transactions + autocommit writes on the
// history DB.
func (s *Store) SQLHistoryWriteCount() int64 {
	if s.history == nil {
		return 0
	}
	return s.history.txs.Load() + s.history.writes.Load()
}

// SQLCoreWriteOpCount returns explicit write transactions plus standalone
// autocommit write/DDL statements on the core DB.
func (s *Store) SQLCoreWriteOpCount() int64 {
	return s.db.txs.Load() + s.db.writes.Load()
}

func (s *Store) CheckHealth(ctx context.Context) error {
	for _, query := range []string{
		serverSelectSQL + ` limit 0`,
		serverTelemetrySelectSQL + ` limit 0`,
	} {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Migrate(ctx context.Context) error {
	return s.migrate(ctx, false)
}

func (s *Store) migrate(ctx context.Context, restore bool) error {
	legacy, err := s.legacyDNSSchemaPresent(ctx)
	if err != nil {
		return err
	}
	if legacy && restore {
		return errors.New("backup uses a retired DNS schema and must be restored with a compatible Controller version first")
	}
	if legacy {
		if err := s.resetLegacyDNSSchema(ctx); err != nil {
			return err
		}
	}
	schema := []string{
		`create table if not exists probe_monitors (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, name text not null, kind text not null, target text not null, mode text not null, port integer not null, interval_seconds integer not null, enabled integer not null, revision integer not null, next_at integer not null default 0, checked_at text not null default '', status text not null default 'pending', error text not null default '', result text not null default 'null')`,
		`create table if not exists global_probe_runs (id integer primary key autoincrement, kind text not null, status text not null, error text not null default '', request_json text not null, progress_done integer not null default 0, progress_total integer not null default 0, result_json text not null default 'null', server_ids_json text not null default '[]', principal_id text not null default '', requested_by text not null default '', created_at text not null, finished_at text)`,
		`create table if not exists global_probe_server_results (run_id integer not null references global_probe_runs(id) on delete cascade, server_id integer not null references servers(id) on delete cascade, server_name text not null, status text not null, error text not null default '', result_json text not null default 'null', finished_at text not null, primary key(run_id, server_id))`,
		`create index if not exists idx_global_probe_runs_created on global_probe_runs(created_at)`,
		`create table if not exists probe_route_versions (id integer primary key autoincrement, monitor_id integer not null references probe_monitors(id) on delete cascade, checked_at text not null, last_seen_at text not null, asn_path text not null, trace text not null)`,
		`create table if not exists vpngate_pools (id integer primary key autoincrement, name text not null unique, policy_json text not null default '{}', created_at text not null, updated_at text not null)`,
		`create table if not exists vpngate_nodes (id integer primary key autoincrement, node_key text not null unique, host_name text not null default '', ip text not null, port integer not null, network text not null, country_code text not null default '', country_name text not null default '', score integer not null default 0, ping_ms integer not null default 0, speed_bps integer not null default 0, sessions integer not null default 0, uptime_ms integer not null default 0, operator text not null default '', spec_json text not null, first_seen_at text not null, last_seen_at text not null)`,
		`create table if not exists vpngate_ip_quality (ip text primary key, quality_json text not null, checked_at text not null)`,
		`create table if not exists vpngate_pool_servers (pool_id integer not null references vpngate_pools(id) on delete cascade, server_id integer not null references servers(id) on delete cascade, state_json text not null default '{}', updated_at text not null, primary key(pool_id, server_id))`,
		`create table if not exists vpngate_catalog_state (id integer primary key check (id = 1), fetched_at text not null default '', source text not null default '', entries integer not null default 0, skipped integer not null default 0, error text not null default '')`,
		`create index if not exists idx_probe_route_versions_monitor on probe_route_versions(monitor_id,id desc)`,
		`create table if not exists probe_ddns_records (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, name text not null, dns_credential_id integer references dns_credentials(id) on delete set null, domain text not null, line text not null default '', record_types text not null default 'a', proxy_enabled integer not null default 0, interval_seconds integer not null default 300, enabled integer not null default 1, interface_name text not null default '', interface_address text not null default '', interface_prefix text not null default '', address_family text not null default '', exclude_private integer not null default 0, revision integer not null default 1, next_at integer not null default 0, status text not null default '', error text not null default '', current_address text not null default '', last_synced_at text, created_at text not null, updated_at text not null)`,
		`drop index if exists idx_probe_ddns_server_domain`,
		`create table if not exists app_settings (key text primary key, value text not null, updated_at text not null)`,
		`create table if not exists database_diagnostics_samples (id integer primary key autoincrement, sampled_at text not null, role text not null, db_bytes integer not null default 0, wal_bytes integer not null default 0, page_count integer not null default 0, freelist_count integer not null default 0, table_stats_json text not null default '')`,
		`create index if not exists idx_database_diagnostics_samples_role_time on database_diagnostics_samples(role,sampled_at desc)`,
		`create table if not exists history_cleanup_queue (kind text not null, object_id integer not null, created_at text not null, attempts integer not null default 0, last_error text not null default '', primary key(kind,object_id))`,
		`create table if not exists routing_cache_revision (id integer primary key check(id=1), revision integer not null default 0)`,
		`create table if not exists configuration_revision (id integer primary key check(id=1), revision integer not null default 0)`,
		`create table if not exists traffic_policy_revision (id integer primary key check(id=1), revision integer not null default 0)`,
		`insert or ignore into traffic_policy_revision(id,revision) values(1,0)`,
		`create table if not exists server_latency_probe_settings (server_id integer primary key references servers(id) on delete cascade, enabled integer not null default 1, mode text not null default 'tcp', public_target text not null default 'auto', monitoring_target_task_id integer not null default 0, interval_seconds integer not null default 120, sample_count integer not null default 3, regions_json text not null default '[]', provinces_json text not null default '[]', carriers_json text not null default '[]', max_targets integer not null default 64, resource_version text not null default '', plan_version integer not null default 0, plan_digest text not null default '', updated_at text not null)`,
		`create table if not exists latency_probe_tasks (id integer primary key autoincrement, name text not null, preset_id text not null default '', province text not null, carrier text not null, method text not null default 'tcp', family text not null default 'auto', address text not null default '', port integer not null default 80, interval_seconds integer not null default 60, enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create unique index if not exists idx_latency_probe_tasks_name on latency_probe_tasks(name)`,
		`create table if not exists latency_probe_task_servers (task_id integer not null references latency_probe_tasks(id) on delete cascade, server_id integer not null references servers(id) on delete cascade, primary key(task_id,server_id))`,
		`create index if not exists idx_latency_probe_task_servers_server on latency_probe_task_servers(server_id)`,
		`create table if not exists controller_backups (id text primary key, name text not null, origin text not null, local_path text not null default '', local_status text not null default 'available', remote_key text not null default '', remote_target text not null default '', remote_status text not null default 'disabled', remote_error text not null default '', size_bytes integer not null default 0, source_version text not null default '', format_version integer not null default 1, protected integer not null default 0, created_at text not null, updated_at text not null)`,
		`create table if not exists rate_limits (key_hash text primary key, window_start text not null, count integer not null, updated_at text not null)`,
		`create table if not exists api_principals (id text primary key, owner_user_id integer references users(id) on delete set null, name text not null, type text not null, enabled integer not null default 1, scopes_json text not null default '[]', resource_filter_json text not null default '{}', allowed_cidrs_json text not null default '[]', rate_limit_per_minute integer not null default 60, max_concurrency integer not null default 4, expires_at text, last_used_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists api_tokens (id text primary key, principal_id text not null references api_principals(id) on delete cascade, token_hash text not null unique, prefix text not null, expires_at text not null, revoked_at text, last_used_at text, created_at text not null)`,
		`create table if not exists oauth_clients (id text primary key, name text not null, redirect_uris_json text not null default '[]', identity_type text not null default 'preregistered', metadata_uri text not null default '', metadata_hash text not null default '', metadata_etag text not null default '', metadata_fetched_at text, client_metadata_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists oauth_approval_profiles (id text primary key, name text not null, auto_approve_risk integer not null default 0 check(auto_approve_risk between 0 and 3), created_at text not null, updated_at text not null)`,
		`create table if not exists oauth_grants (id text primary key, client_id text not null references oauth_clients(id) on delete cascade, user_id integer not null references users(id) on delete cascade, principal_id text not null unique references api_principals(id) on delete cascade, access_level text not null default 'read', resource_boundary_v2_json text not null default '{}', approval_profile_id text not null references oauth_approval_profiles(id) on delete restrict, offline_access integer not null default 0, policy_version integer not null default 1, role_version integer not null default 1, consent_version integer not null default 1, status text not null default 'active', resource_key text not null default 'mcp', expires_at text, last_used_at text, last_authorized_at text, revoked_at text, revoke_reason text not null default '', created_at text not null)`,
		`create table if not exists oauth_authorization_codes (code_hash text primary key, grant_id text not null references oauth_grants(id) on delete cascade, client_id text not null references oauth_clients(id) on delete cascade, user_id integer not null references users(id) on delete cascade, principal_id text not null references api_principals(id) on delete cascade, redirect_uri text not null, resource text not null, code_challenge text not null, requested_scopes_json text not null default '[]', expires_at text not null, created_at text not null)`,
		`create table if not exists oauth_access_tokens (token_hash text primary key, grant_id text not null references oauth_grants(id) on delete cascade, principal_id text not null references api_principals(id) on delete cascade, client_id text not null references oauth_clients(id) on delete cascade, user_id integer not null references users(id) on delete cascade, resource text not null, expires_at text not null, revoked_at text, created_at text not null)`,
		`create table if not exists oauth_refresh_tokens (token_hash text primary key, family_id text not null, grant_id text not null references oauth_grants(id) on delete cascade, parent_token_hash text not null default '', principal_id text not null references api_principals(id) on delete cascade, client_id text not null references oauth_clients(id) on delete cascade, user_id integer not null references users(id) on delete cascade, resource text not null, expires_at text not null, consumed_at text, revoked_at text, reuse_detected_at text, created_at text not null)`,
		`create table if not exists oauth_consumed_codes (code_hash text primary key, grant_id text not null references oauth_grants(id) on delete cascade, access_token_hash text not null default '', refresh_family_id text not null default '', replayed_at text, expires_at text not null)`,
		`create table if not exists approval_policies (id text primary key, principal_id text not null references api_principals(id) on delete cascade, capability text not null, resource_filter_json text not null default '{}', mode text not null, allow_risk4 integer not null default 0, expires_at text, created_at text not null, updated_at text not null, unique(principal_id,capability))`,
		`create table if not exists automation_changesets (id text primary key, principal_id text not null, actor_user_id integer references users(id) on delete set null, status text not null, reason text not null default '', idempotency_key text not null, base_revisions_json text not null default '{}', plan_hash text not null default '', risk_class integer not null default 0, auto_apply integer not null default 0, validation_json text not null default '{}', blast_radius_json text not null default '{}', result_json text not null default '{}', expires_at text not null, created_at text not null, updated_at text not null, validated_at text, approved_at text, applied_at text, completed_at text, unique(principal_id,idempotency_key))`,
		`create table if not exists automation_operations (id text primary key, changeset_id text not null references automation_changesets(id) on delete cascade, position integer not null, capability text not null, input_json text not null, secret_refs_json text not null default '[]', resource_refs_json text not null default '{}', risk_class integer not null default 0, status text not null default 'pending', result_json text not null default '{}', error_code text not null default '', error_message text not null default '', created_at text not null, completed_at text, unique(changeset_id,position))`,
		`create table if not exists automation_approvals (id text primary key, changeset_id text not null references automation_changesets(id) on delete cascade, approver_id integer not null references users(id) on delete restrict, decision text not null, plan_hash text not null, comment text not null default '', approved_risk integer not null default 0, created_at text not null)`,
		`create table if not exists automation_secret_inputs (id text primary key, changeset_id text not null references automation_changesets(id) on delete cascade, purpose text not null, value_encrypted text not null, expires_at text not null, consumed_at text, created_at text not null)`,
		`create table if not exists automation_workflows (id text primary key, principal_id text not null references api_principals(id) on delete cascade, grant_id text references oauth_grants(id) on delete cascade, kind text not null, status text not null, reason text not null default '', idempotency_key text not null, changeset_id text references automation_changesets(id) on delete set null, current_step text not null default '', correlation_id text not null, affected_resources_json text not null default '[]', next_action_json text not null default '{}', error_code text not null default '', error_message text not null default '', created_at text not null, updated_at text not null, completed_at text, unique(principal_id,idempotency_key))`,
		`create table if not exists automation_workflow_steps (id text primary key, workflow_id text not null references automation_workflows(id) on delete cascade, position integer not null, name text not null, status text not null, attempt integer not null default 1, idempotency_key text not null, input_digest text not null, output_digest text not null default '', retryable integer not null default 0, next_action_json text not null default '{}', error_code text not null default '', correlation_id text not null, started_at text, finished_at text, created_at text not null, updated_at text not null, unique(workflow_id,position))`,
		`create table if not exists automation_external_actions (id text primary key, grant_id text not null default '', workflow_id text not null default '', kind text not null, payload_encrypted text not null, expires_at text not null, consumed_at text, created_at text not null)`,
		`create index if not exists idx_automation_external_actions_workflow on automation_external_actions(workflow_id)`,
		`delete from automation_external_actions where workflow_id<>'' and exists (select 1 from automation_external_actions preferred where preferred.workflow_id=automation_external_actions.workflow_id and ((automation_external_actions.consumed_at is not null and preferred.consumed_at is null) or ((automation_external_actions.consumed_at is null)=(preferred.consumed_at is null) and preferred.created_at>automation_external_actions.created_at) or ((automation_external_actions.consumed_at is null)=(preferred.consumed_at is null) and preferred.created_at=automation_external_actions.created_at and preferred.id>automation_external_actions.id)))`,
		`create unique index if not exists idx_automation_external_actions_one_workflow on automation_external_actions(workflow_id) where workflow_id<>''`,
		`create table if not exists mcp_prepared_plans (id text primary key, principal_id text not null, grant_id text not null, recipe_id text not null, recipe_version text not null, operations_json text not null, expected_revisions_json text not null, plan_hash text not null, risk_class integer not null default 0, approval_mode text not null default '', summary_json text not null default '{}', verification_json text not null default '{}', commit_key text not null default '', claimed_at text, consumed_at text, changeset_id text not null default '', workflow_id text not null default '', created_at text not null, expires_at text not null)`,
		`create index if not exists idx_mcp_prepared_plans_expiry on mcp_prepared_plans(expires_at,consumed_at)`,
		`create table if not exists mcp_task_continuations (id text primary key, principal_id text not null, grant_id text not null, recipe_id text not null, recipe_version text not null, goal text not null default '', params_json text not null default '{}', target_refs_json text not null default '[]', state_json text not null default '{}', created_at text not null, expires_at text not null)`,
		`create index if not exists idx_mcp_task_continuations_expiry on mcp_task_continuations(expires_at)`,
		`create table if not exists mcp_fast_path_metrics (id text primary key, principal_id text not null, grant_id text not null, recipe_id text not null default '', recipe_version text not null default '', fast_path_used integer not null default 1, phase text not null, status text not null, duration_ms integer not null default 0, fallback_reason text not null default '', needs_input_count integer not null default 0, candidate_resolution_count integer not null default 0, validation_failure integer not null default 0, changeset_id text not null default '', workflow_id text not null default '', final_workflow_status text not null default '', created_at text not null)`,
		`create index if not exists idx_mcp_fast_path_metrics_created on mcp_fast_path_metrics(created_at desc)`,
		`create index if not exists idx_mcp_fast_path_metrics_workflow on mcp_fast_path_metrics(workflow_id,created_at desc)`,
		`create table if not exists tool_call_audits (id text primary key, principal_id text not null, client_name text not null default '', model_provider text not null default '', capability text not null, scope text not null default '', data_classification text not null, affected_resources_json text not null default '{}', approval_id text not null default '', request_id text not null, arguments_hash text not null, result text not null, source_ip text not null, created_at text not null)`,
		`create table if not exists ai_providers (id text primary key, name text not null, provider_kind text not null default 'openai', default_model text not null default '', routing_strategy text not null default 'ordered_failover', base_url text not null default '', model text not null default '', api_format text not null default 'chat_completions', credential_encrypted text not null default '', enabled integer not null default 0, allow_raw_audit integer not null default 0, daily_token_limit integer not null default 0, capability_json text not null default '', last_used_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists ai_provider_endpoints (id text primary key, provider_id text not null references ai_providers(id) on delete cascade, name text not null, base_url text not null, api_style text not null, auth_mode text not null, credential_encrypted text not null default '', anthropic_version text not null default '', headers_json text not null default '{}', models_path text not null default '', generate_path text not null default '', model_override text not null default '', priority integer not null default 100, enabled integer not null default 1, timeout_ms integer not null default 60000, max_retries integer not null default 2, allow_private_network integer not null default 0, created_at text not null, updated_at text not null)`,
		`create table if not exists ai_provider_endpoint_capabilities (id integer primary key autoincrement, provider_id text not null references ai_providers(id) on delete cascade, endpoint_id text not null references ai_provider_endpoints(id) on delete cascade, model text not null, config_digest text not null, capability_json text not null, tested_at text not null, unique(endpoint_id,model,config_digest))`,
		`create table if not exists ai_audit_reviews (id text primary key, request_id text not null unique, provider_id text not null references ai_providers(id) on delete restrict, requested_by integer not null references users(id) on delete restrict, status text not null, scope_json text not null, evidence_types_json text not null, window_started_at text not null, window_ended_at text not null, snapshot_at text not null, privacy_mode text not null, resolved_user_ids_json text not null default '[]', resolved_server_ids_json text not null default '[]', final_output_json text not null default '{}', error text not null default '', input_tokens integer not null default 0, output_tokens integer not null default 0, created_at text not null, updated_at text not null, completed_at text)`,
		`create table if not exists ai_audit_review_evidence (ref text not null, review_id text not null references ai_audit_reviews(id) on delete cascade, kind text not null, user_id integer references users(id) on delete set null, server_id integer references servers(id) on delete set null, payload_json text not null, created_at text not null, primary key(review_id,ref))`,
		`create table if not exists ai_audit_review_jobs (id text primary key, review_id text not null references ai_audit_reviews(id) on delete cascade, provider_id text not null references ai_providers(id) on delete restrict, stage integer not null, position integer not null, kind text not null, status text not null, input_json text not null, output_json text not null default '{}', error text not null default '', error_detail text not null default '', attempts integer not null default 0, input_tokens integer not null default 0, output_tokens integer not null default 0, lease_owner text not null default '', lease_until text, created_at text not null, updated_at text not null, completed_at text, unique(review_id,stage,position))`,
		`create table if not exists ai_audit_review_routes (job_id text primary key references ai_audit_review_jobs(id) on delete cascade, route_json text not null, created_at text not null)`,
		`create table if not exists audit_feature_snapshots (id text primary key, user_id integer not null references users(id) on delete cascade, window text not null, window_started_at text not null, window_ended_at text not null, feature_version integer not null, rule_score integer not null, anomaly_score integer, features_json text not null, fingerprint text not null, created_at text not null)`,
		`create table if not exists audit_incidents (id text primary key, user_id integer not null references users(id) on delete cascade, status text not null, classification text not null default '', severity text not null, rule_score integer not null, anomaly_score integer, fingerprint text not null, latest_snapshot_id text references audit_feature_snapshots(id) on delete set null, opened_at text not null, updated_at text not null, resolved_at text)`,
		`create table if not exists operator_feedback (id text primary key, incident_id text not null references audit_incidents(id) on delete cascade, actor_user_id integer not null references users(id) on delete restrict, label text not null, comment text not null default '', created_at text not null)`,
		`create table if not exists event_outbox (id text primary key, topic text not null, aggregate_id text not null, payload_json text not null, status text not null default 'pending', attempts integer not null default 0, available_at text not null, lease_owner text not null default '', lease_until text, created_at text not null, completed_at text)`,
		`create unique index if not exists idx_audit_incident_fingerprint on audit_incidents(fingerprint)`,
		`create index if not exists idx_audit_feature_user_window on audit_feature_snapshots(user_id,window,created_at desc)`,
		`create index if not exists idx_ai_audit_reviews_created on ai_audit_reviews(created_at desc)`,
		`create index if not exists idx_ai_audit_review_jobs_queue on ai_audit_review_jobs(status,created_at)`,
		`create index if not exists idx_ai_audit_review_evidence_review on ai_audit_review_evidence(review_id,kind,ref)`,
		`create index if not exists idx_ai_provider_endpoints_provider on ai_provider_endpoints(provider_id)`,
		`create index if not exists idx_ai_provider_endpoints_route on ai_provider_endpoints(provider_id,enabled,priority)`,
		`create index if not exists idx_ai_provider_endpoint_capabilities_lookup on ai_provider_endpoint_capabilities(endpoint_id,model,tested_at desc)`,
		`create table if not exists users (id integer primary key autoincrement, username text not null unique, nickname text not null default '', password_hash text not null, session_version integer not null default 0, role text not null, status text not null, proxy_uuid text not null, proxy_password text not null, speed_limit_mbps integer not null default 0, traffic_limit_bytes integer not null default 0, traffic_used_bytes integer not null default 0, traffic_reset_mode text not null default 'monthly', traffic_reset_day integer not null default 1, subscription_token text unique, device_limit integer not null default 0, legacy_proxy_enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists user_devices (id text primary key, device_id_hash text not null unique, user_id integer not null references users(id) on delete cascade, name text not null, token_hash text not null unique, token_prefix text not null, credential_epoch integer not null default 1, status text not null default 'active', subscription_suspended integer not null default 0, proxy_access_state text not null default 'active', last_subscription_at text, last_proxy_activity_at text, revoked_at text, subscription_suspended_at text, created_at text not null, updated_at text not null)`,
		`create index if not exists idx_user_devices_user on user_devices(user_id,status,created_at)`,
		`create table if not exists subscription_rate_buckets (bucket_key text primary key, level real not null, updated_at text not null)`,
		`create table if not exists ssh_user_aliases (user_id integer primary key references users(id) on delete cascade, random_id text not null unique, created_at text not null)`,
		`create table if not exists subscription_token_policies (user_id integer primary key references users(id) on delete cascade, burn_after_read integer not null default 0, burned_at text, updated_at text not null)`,
		`create table if not exists subscription_one_time_tokens (token text primary key, user_id integer not null references users(id) on delete cascade, created_at text not null)`,
		`create table if not exists subscription_custom_paths (user_id integer primary key references users(id) on delete cascade, alias text not null unique, created_at text not null, updated_at text not null)`,
		`create table if not exists subscription_custom_path_user_policies (user_id integer primary key references users(id) on delete cascade, mode text not null, updated_at text not null)`,
		`create table if not exists subscription_custom_path_group_policies (group_id integer primary key references user_groups(id) on delete cascade, mode text not null, updated_at text not null)`,
		`create table if not exists subscription_age_keys (user_id integer primary key references users(id) on delete cascade, enabled integer not null default 0, public_key text not null default '', updated_at text not null)`,
		`create table if not exists subscription_client_templates (format text primary key, content text not null, revision integer not null, base_builtin_digest text not null, updated_by integer, updated_at text not null)`,
		`create table if not exists subscription_pull_audits (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, device_id_hash text not null default '', representation_id text not null default '', subscription_revision text not null default '', raw_request_weight real not null default 1, logical_pull_weight real not null default 1, logical_fetch_id text not null default '', route_id text not null default '', route_novelty_weight real not null default 0, dedupe_reason text not null default '', conditional_request integer not null default 0, source_ip text not null, source_country_code text not null default '', source_country text not null default '', source_province text not null default '', source_city text not null default '', source_isp text not null default '', geo_database_revision text not null default '', user_agent text not null default '', client_name text not null default '', format text not null default '', requested_format text not null default '', auto_detected integer not null default 0, profile_id integer, age_encrypted integer not null default 0, token_kind text not null default '', outcome text not null, reason text not null default '', risk_eligible integer not null default 0, requested_at text not null, created_at text not null)`,
		`create table if not exists subscription_access_states (user_id integer primary key references users(id) on delete cascade, suspended integer not null default 0, suspended_at text, suspension_reason text not null default '', trigger_audit_id integer references subscription_pull_audits(id) on delete set null, trigger_snapshot_json text not null default '', evaluation_started_at text not null, resumed_at text, resumed_by integer references users(id) on delete set null, updated_at text not null)`,
		`create table if not exists user_authentication (user_id integer primary key references users(id) on delete cascade, totp_enabled integer not null default 0, totp_secret_encrypted text not null default '', recovery_code_hashes_json text not null default '[]', totp_last_used_step integer not null default -1, webauthn_user_handle text unique, updated_at text not null)`,
		`create table if not exists user_onboarding_tours (user_id integer not null references users(id) on delete cascade, tour_key text not null, status text not null, updated_at text not null, primary key(user_id,tour_key))`,
		`create table if not exists passkey_credentials (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, name text not null, credential_id text not null unique, credential_json text not null, created_at text not null, last_used_at text)`,
		`create table if not exists auth_challenges (token_hash text primary key, kind text not null, user_id integer references users(id) on delete cascade, data_encrypted text not null, expires_at text not null, created_at text not null)`,
		`create table if not exists revoked_user_sessions (token_hash text primary key, user_id integer not null references users(id) on delete cascade, expires_at text not null, created_at text not null)`,
		`create table if not exists ssh_server_host_keys (server_id integer primary key references servers(id) on delete cascade, public_key text not null, fingerprint text not null, config_version integer not null, updated_at text not null)`,
		`create table if not exists ssh_deployment_plans (server_id integer primary key references servers(id) on delete cascade, plan_digest text not null, config_version integer not null, updated_at text not null)`,
		`create table if not exists ssh_password_deployments (server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, device_id_hash text not null default '', credential_epoch integer not null default 0, credential_status text not null default 'active', password_digest text not null, config_version integer not null, updated_at text not null, primary key(server_id,user_id,device_id_hash,credential_epoch))`,
		`create table if not exists servers (id integer primary key autoincrement, name text not null, agent_id text unique, agent_token_hash text, chain_secret text not null, enrollment_hash text, enrollment_expires_at text, entry_address text, public_ipv4 text not null default '', public_ipv6 text not null default '', region_code text not null default '', detected_region_code text not null default '', region_mode text not null default 'auto', entry_ip_mode text not null default 'auto', entry_ddns_record_id integer, listen_ip text, ip_stack text not null default 'auto', udp_inbound_mode text not null default 'allow', mtu_mode text not null default 'detect', mtu_value integer not null default 0, mtu_probe_host text not null default '1.1.1.1', mtu_probe_port integer not null default 443, mtu_overhead_bytes integer not null default 0, stealth_enabled integer not null default 0, bbr_qdisc text not null default '', bbr_cake_bandwidth_mbit integer not null default 0, tcp_tuning text not null default '', port_range_start integer not null default 10000, port_range_end integer not null default 20000, internal_port_range_start integer not null default 30000, internal_port_range_end integer not null default 59999, port_policy_revision integer not null default 1, status text not null, os text, distro_id text not null default '', distro_version text not null default '', distro_name text not null default '', libc text not null default '', service_manager text not null default '', package_manager text not null default '', arch text, kernel text, cpu text, cpu_cores integer not null default 0, memory_bytes integer not null default 0, cpu_usage_percent real not null default 0, memory_used_bytes integer not null default 0, memory_total_bytes integer not null default 0, swap_used_bytes integer not null default 0, swap_total_bytes integer not null default 0, agent_memory_bytes integer not null default 0, disk_bytes integer not null default 0, disk_total_bytes integer not null default 0, tcp_connection_count integer not null default 0, udp_connection_count integer not null default 0, process_count integer not null default 0, agent_version text not null default '', agent_build text not null default '', sing_box_version text, kernel_capabilities_json text not null default '[]', tcp_fastopen_state text not null default '', tcp_fastopen_value integer not null default 0, host_booted_at text, connection_audit_enabled integer not null default 0, display_tags_json text not null default '[]', last_seen_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists subscription_relays (id integer primary key autoincrement, name text not null, public_url text not null unique, status text not null default 'pending', token_hash text not null default '', signing_secret_encrypted text not null default '', enrollment_hash text, enrollment_expires_at text, version text not null default '', build text not null default '', commit_hash text not null default '', os text not null default '', arch text not null default '', service_manager text not null default '', update_target_version text not null default '', update_target_build text not null default '', update_requested_at text, last_update_error text not null default '', last_seen_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists dns_credentials (id integer primary key autoincrement, name text not null unique, provider text not null, zone_name text not null, zone_id text not null default '', config_encrypted text not null, enabled integer not null default 1, verified_at text, last_error text not null default '', created_at text not null, updated_at text not null)`,
		`create table if not exists dns_credential_zones (id integer primary key autoincrement, credential_id integer not null references dns_credentials(id) on delete cascade, zone_name text not null, provider_zone_id text not null default '', server_id integer references servers(id) on delete set null, created_at text not null, updated_at text not null)`,
		`create table if not exists dns_record_metadata (dns_zone_id integer not null references dns_credential_zones(id) on delete cascade, provider_record_id text not null, probe_ddns_id integer, comment text not null default '', server_id integer references servers(id) on delete set null, inbound_id integer references inbounds(id) on delete set null, updated_at text not null, primary key(dns_zone_id,provider_record_id))`,
		`create table if not exists inbounds (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, name text not null, protocol text not null, listen_ip text not null, port integer not null, advertise_port integer not null default 0, entry_ip_mode text not null default 'auto', external_ip text not null default '', dns_sync_enabled integer not null default 0, dns_credential_id integer references dns_credentials(id) on delete set null, dns_domain text not null default '', dns_proxy_enabled integer not null default 0, dns_record_types text not null default 'auto', ddns_enabled integer not null default 0, ddns_interval_seconds integer not null default 300, dns_sync_status text not null default '', dns_sync_error text not null default '', dns_last_synced_at text, tls integer not null default 0, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists google_eab_credentials (id integer primary key autoincrement, key_id text not null unique, remark text not null default '', hmac_key_encrypted text not null, created_at text not null, updated_at text not null)`,
		`create table if not exists certificates (id integer primary key autoincrement, name text not null, primary_domain text not null, domains_json text not null default '[]', wildcard integer not null default 0, challenge_type text not null, dns_credential_id integer references dns_credentials(id) on delete set null, issuance_server_id integer references servers(id) on delete set null, acme_ca text not null default 'letsencrypt', account_email text not null default '', google_eab_credential_id integer references google_eab_credentials(id) on delete restrict, eab_key_id text not null default '', eab_hmac_key_encrypted text not null default '', status text not null default 'pending', certificate_pem text not null default '', fullchain_pem text not null default '', private_key_encrypted text not null default '', revision text not null default '', not_before text, not_after text, auto_renew integer not null default 1, validation_records_json text not null default '[]', last_error text not null default '', last_issued_at text, last_renewal_attempt_at text, created_at text not null, updated_at text not null, issuance_origin text not null default 'manual')`,
		`create table if not exists inbound_certificate_bindings (inbound_id integer primary key references inbounds(id) on delete cascade, certificate_id integer references certificates(id) on delete set null, mode text not null default 'auto', server_name text not null default '', created_at text not null, updated_at text not null)`,
		`create table if not exists user_groups (id integer primary key autoincrement, name text not null unique, description text not null default '', role text not null default 'viewer', system_key text not null default '', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists user_group_members (id integer primary key autoincrement, group_id integer not null references user_groups(id) on delete cascade, user_id integer not null references users(id) on delete cascade, enabled integer not null default 1, created_at text not null, updated_at text not null, unique(group_id,user_id))`,
		`create table if not exists outbounds (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, next_server_id integer references servers(id) on delete set null, name text not null, protocol text not null, target_address text not null, target_port integer not null, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists routing_rule_sets (id integer primary key autoincrement, name text not null unique, url text not null, format text not null, mihomo_behavior text not null default '', etag text not null default '', last_modified text not null default '', content blob not null default x'', revision text not null default '', status text not null default 'pending', last_error text not null default '', last_attempt_at text, last_success_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists family_split_templates (id integer primary key autoincrement, name text not null, created_at text not null, updated_at text not null)`,
		`create table if not exists routing_rules (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, scope text not null default 'server', proxy_path_id integer references proxy_paths(id) on delete cascade, stage_step_id integer references proxy_path_steps(id) on delete cascade, sort_position integer not null default 0, match_source text not null default 'inline', rule_set_id integer references routing_rule_sets(id) on delete restrict, name text not null, priority integer not null default 100, match_json text not null default '{}', action text not null, outbound_id integer references outbounds(id) on delete set null, external_outbound_id integer references external_outbounds(id) on delete set null, target_proxy_path_id integer references proxy_paths(id) on delete cascade, family_split_template_id integer references family_split_templates(id) on delete restrict, family_dns_strategy text not null default 'auto', target_server_id integer references servers(id) on delete set null, outbound_tag text not null default '', sync_group_id text not null default '', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists external_outbounds (id integer primary key autoincrement, server_id integer references servers(id) on delete set null, name text not null, protocol text not null, scope text not null default 'global', target_address text not null default '', target_port integer not null default 0, config_json text not null default '{}', region_mode text not null default 'auto', region_code text not null default '', expose_to_users integer not null default 0, enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists proxy_paths (id integer primary key autoincrement, inbound_id integer references inbounds(id) on delete cascade, kind text not null default 'chain', branch_source_step_id integer references proxy_path_steps(id) on delete set null, name_mode text not null default 'auto', name_template_json text not null default '[]', exit_region_mode text not null default 'auto', exit_region_code text not null default '', secret text not null default '', enabled integer not null default 1, template_id integer references family_split_templates(id) on delete cascade, family text not null default '', created_at text not null, updated_at text not null)`,
		`create table if not exists proxy_path_steps (id integer primary key autoincrement, path_id integer not null references proxy_paths(id) on delete cascade, position integer not null, node_type text not null, transport_mode text not null default 'singbox', processing_role integer not null default 0, server_id integer references servers(id) on delete set null, inbound_id integer references inbounds(id) on delete set null, external_outbound_id integer references external_outbounds(id) on delete set null, config_json text not null default '{}', created_at text not null, updated_at text not null)`,
		`create table if not exists proxy_path_port_allocations (id integer primary key autoincrement, kind text not null, scope_key text not null, server_id integer not null references servers(id) on delete cascade, pool text not null default 'public', listen_ip text not null default '', network text not null default 'tcp_udp', generation integer not null default 1, ordinal integer not null default 0, port integer not null, state text not null default 'active', policy_revision integer not null default 0, created_at text not null, updated_at text not null, unique(kind,scope_key,server_id,generation,ordinal))`,
		`create table if not exists warp_profiles (id integer primary key autoincrement, server_id integer not null unique references servers(id) on delete cascade, name text not null, status text not null default 'needed', config_json text not null default '{}', underlay_json text not null default '{}', mtu integer not null default 0, dns_strategy text not null default '', last_requested_at text, error text not null default '', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists interconnect_networks (id integer primary key autoincrement, name text not null, provider text not null default 'cloudflare_mesh', account_id text not null, organization text not null, token_encrypted text not null default '', mesh_cidr text not null default '100.96.0.0/12', managed_scope_json text not null default '{}', status text not null default 'pending', last_checked_at text, last_error text not null default '', created_at text not null, updated_at text not null)`,
		`create unique index if not exists idx_interconnect_networks_name_nocase on interconnect_networks(lower(trim(name)))`,
		`create table if not exists server_mesh_members (server_id integer primary key references servers(id) on delete cascade, network_id integer not null references interconnect_networks(id) on delete restrict, desired_state text not null default 'inactive', activation_state text not null default 'inactive', cf_node_id text not null default '', cf_node_name text not null default '', actual_identity text not null default '', mesh_ip text not null default '', mesh_ipv6 text not null default '', mesh_interface text not null default '', client_version text not null default '', client_channel text not null default '', warp_memory_bytes integer not null default 0, warp_rss_bytes integer not null default 0, warp_swap_bytes integer not null default 0, warp_memory_limit_mb integer not null default 0, config_generation integer not null default 1, connection_state text not null default 'unknown', route_verified integer not null default 0, dns_verified integer not null default 0, distro_supported integer not null default 1, unsupported_reason text not null default '', conflict_reason text not null default '', pending_cloud_cleanup integer not null default 0, last_reported_at text, last_checked_at text, last_error text not null default '', failure_code text not null default '', failed_stage text not null default '', retryable integer not null default 0, created_at text not null, updated_at text not null)`,
		`create index if not exists idx_server_mesh_members_network on server_mesh_members(network_id,activation_state)`,
		`create table if not exists mesh_operations (id text primary key, kind text not null, network_id integer not null default 0, server_id integer not null default 0, target_server_id integer not null default 0, stage text not null default '', status text not null default 'pending', cf_node_id text not null default '', agent_task_id integer not null default 0, steps_json text not null default '[]', attempt_count integer not null default 1, last_error text not null default '', failure_code text not null default '', failed_stage text not null default '', retryable integer not null default 0, cleanup_state text not null default '', created_by text not null default '', created_at text not null, updated_at text not null, completed_at text)`,
		`create index if not exists idx_mesh_operations_server on mesh_operations(server_id,created_at desc)`,
		`create index if not exists idx_mesh_operations_status on mesh_operations(status,updated_at desc)`,
		`create unique index if not exists idx_mesh_operations_one_active_activate on mesh_operations(network_id,server_id) where kind='activate' and status in ('pending','running','waiting')`,
		`create table if not exists mesh_cloud_cleanups (id integer primary key autoincrement, network_id integer not null, server_id integer, cf_node_id text not null, reason text not null default '', status text not null default 'pending', attempts integer not null default 0, last_error text not null default '', created_at text not null, updated_at text not null)`,
		`create index if not exists idx_mesh_cloud_cleanups_status on mesh_cloud_cleanups(status,updated_at asc)`,
		`create table if not exists mesh_link_probes (id integer primary key autoincrement, network_id integer not null, source_server_id integer not null references servers(id) on delete cascade, target_server_id integer not null references servers(id) on delete cascade, step_id integer not null default 0, target_mesh_ip text not null default '', target_port integer not null default 0, protocol text not null default '', status text not null default 'failed', latency_ms integer not null default 0, exit_ip text not null default '', error text not null default '', checked_at text not null)`,
		`create index if not exists idx_mesh_link_probes_pair on mesh_link_probes(source_server_id,target_server_id,checked_at desc)`,
		`create table if not exists dns_lists (id integer primary key autoincrement, name text not null unique, kind text not null, revision integer not null default 1, candidates_json text not null, enabled integer not null default 1, protected integer not null default 0, owner_server_id integer, created_at text not null, updated_at text not null)`,
		`create table if not exists snell_listener_runtime(inbound_id integer primary key references inbounds(id) on delete cascade, server_id integer not null, listener_mode text not null, port integer not null, protocol_version integer not null, config_version integer not null, updated_at text not null)`,
		`create table if not exists snell_runtime_confirmations (server_id integer primary key references servers(id) on delete cascade, config_version integer not null, digest text not null)`,

		`create table if not exists snell_profiles (id integer primary key autoincrement, name text not null unique, version integer not null default 4, psk text not null default '', obfs_mode text not null default 'none', obfs_host text not null default '', mode text not null default 'default', reuse integer not null default 0, tcp_fast_open integer not null default 1, shaping_json text not null default '', remark text not null default '', builtin integer not null default 0, enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create index if not exists idx_snell_profiles_name on snell_profiles(name)`,
		`insert or ignore into snell_profiles(name,version,psk,obfs_mode,obfs_host,mode,reuse,remark,builtin,enabled,created_at,updated_at) values('Snell v4 标准',4,'','none','','default',0,'Snell v4 参数模板。Server PSK 由入口独立持有；未指定时创建入口时自动生成并持久化。每个用户的 UserKey 来自其代理凭据。',1,1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`,
		`insert or ignore into snell_profiles(name,version,psk,obfs_mode,obfs_host,mode,reuse,remark,builtin,enabled,created_at,updated_at) values('Snell v4 HTTP 混淆',4,'','http','','default',0,'v4 搭配 HTTP 型混淆，需填写混淆 Host',1,1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`,
		`insert or ignore into snell_profiles(name,version,psk,obfs_mode,obfs_host,mode,reuse,remark,builtin,enabled,created_at,updated_at) select 'Snell v6 标准',6,'','none','','default',0,'v6 默认整形模式；每个授权身份使用独立 PSK，整形特征随该凭据变化。预设不保证抗 DPI 效果。',1,1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z' where not exists (select 1 from snell_profiles where builtin=1 and name='Snell v6 标准（测试）')`,
		`insert or ignore into snell_profiles(name,version,psk,obfs_mode,obfs_host,mode,reuse,remark,builtin,enabled,created_at,updated_at) select 'Snell v6 unshaped',6,'','none','','unshaped',0,'v6 无整形模式；每个授权身份使用独立 PSK。',1,1,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z' where not exists (select 1 from snell_profiles where builtin=1 and name='Snell v6 unshaped（测试）')`,
		`create table if not exists node_presets (id integer primary key autoincrement, name text not null unique, protocol text not null, kind text not null, config_json text not null default '{}', default_port integer not null default 443, remark text not null default '', builtin integer not null default 0, enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create index if not exists idx_node_presets_protocol_kind on node_presets(protocol,kind)`,
		`create table if not exists server_dns_policies (server_id integer primary key references servers(id) on delete cascade, encrypted_list_id integer references dns_lists(id) on delete restrict, bootstrap_list_id integer not null references dns_lists(id) on delete restrict, revision integer not null default 1, strategy text not null default 'auto', auto_test text not null default 'periodic', test_interval_seconds integer not null default 86400, encrypted_selected_json text not null default '[]', bootstrap_selected_json text not null default '[]', encrypted_selection_revision integer not null default 0, bootstrap_selection_revision integer not null default 0, last_attempt_at text, last_success_at text, last_error text not null default '', needs_benchmark integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists port_forwards (id integer primary key autoincrement, name text not null, source_server_id integer not null references servers(id) on delete cascade, target_server_id integer references servers(id) on delete cascade, listen_ip text not null default '', listen_port integer not null, target_address text not null default '', target_port integer not null, protocol text not null default 'tcp', backend text not null default 'realm', probe_mode text not null default 'apply', probe_interval_seconds integer not null default 300, priority integer not null default 100, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null, cluster_mode text not null default 'single', cluster_config_json text not null default '{}', cluster_state_json text not null default '{}', check(backend='realm'), check(probe_mode in ('never','apply','periodic')), check(cluster_mode in ('single','roundrobin','iphash','failover')))`,
		`create table if not exists tunnels (id integer primary key autoincrement, name text not null, source_server_id integer not null references servers(id) on delete cascade, target_server_id integer not null references servers(id) on delete cascade, type text not null, local_address text not null default '', peer_address text not null default '', listen_port integer not null default 0, target_endpoint text not null default '', target_port integer not null default 0, priority integer not null default 100, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists agent_tasks (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, type text not null, payload_json text not null, status text not null, result_json text not null default '{}', config_version integer not null default 0, nonce text not null, created_at text not null, updated_at text not null, completed_at text)`,
		`create table if not exists configuration_sync_states (server_id integer primary key references servers(id) on delete cascade, wanted_revision integer not null, wanted_digest text not null default '', state text not null check(state in ('pending','preparing','queued','running','synced','failed')), last_config_version integer not null default 0, last_task_id integer not null default 0, retry_count integer not null default 0, next_retry_at text, last_error text not null default '', trigger_reason text not null default '', sync_strategy text not null default '', changed_at text not null, updated_at text not null)`,
		`create index if not exists idx_configuration_sync_queue on configuration_sync_states(state,next_retry_at,wanted_revision,server_id)`,
		`create table if not exists authorization_states (server_id integer primary key references servers(id) on delete cascade, desired_revision integer not null default 0, desired_digest text not null default '', desired_keys_json text not null default '[]', evaluated_routing_revision integer not null default 0, issued_sequence integer not null default 0, last_issued_expires_at text, delivered_revision integer not null default 0, delivered_sequence integer not null default 0, delivered_message_id text not null default '', delivered_at text, confirmed_revision integer not null default 0, confirmed_sequence integer not null default 0, confirmed_digest text not null default '', confirmed_boot_id text not null default '', confirmed_at text, pending_reason text not null default '', last_error text not null default '', retryable integer not null default 1, updated_at text not null)`,
		`create table if not exists authorization_denials (server_id integer not null references servers(id) on delete cascade, credential_id text not null, deny_revision integer not null, lease_bound_until text not null, confirmed_at text, created_at text not null, primary key(server_id, credential_id))`,
		`create table if not exists runtime_user_states (server_id integer primary key references servers(id) on delete cascade, desired_revision integer not null default 0, desired_digest text not null default '', evaluated_routing_revision integer not null default 0, delivered_revision integer not null default 0, delivered_message_id text not null default '', delivered_at text, confirmed_revision integer not null default 0, confirmed_digest text not null default '', confirmed_boot_id text not null default '', confirmed_at text, pending_reason text not null default '', last_error text not null default '', retryable integer not null default 1, updated_at text not null)`,
		`create index if not exists idx_authorization_denials_pending on authorization_denials(server_id) where confirmed_at is null`,
		`create table if not exists external_outbound_probe_results (external_outbound_id integer primary key references external_outbounds(id) on delete cascade, fingerprint text not null, task_id integer not null, status text not null, exit_ip text not null default '', region_code text not null default '', error text not null default '', checked_at text not null)`,
		`create table if not exists proxy_path_egress_results (path_id integer primary key references proxy_paths(id) on delete cascade, external_outbound_id integer not null references external_outbounds(id) on delete cascade, owner_server_id integer not null references servers(id) on delete cascade, topology_fingerprint text not null, config_version integer not null default 0, task_id integer references agent_tasks(id) on delete set null, status text not null default 'pending', last_exit_ip text not null default '', last_region_code text not null default '', geo_database_revision text not null default '', last_error text not null default '', last_attempt_at text, last_success_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists deployment_failure_dismissals (config_version integer primary key, actor_id integer not null, dismissed_at text not null)`,
		`create table if not exists audit_logs (id integer primary key autoincrement, actor_id integer references users(id) on delete set null, action text not null, target text not null, detail text not null, ip text not null, created_at text not null)`,
		`create table if not exists traffic_stats (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, user_id integer references users(id) on delete cascade, inbound_id integer references inbounds(id) on delete set null, upload_bytes integer not null, download_bytes integer not null, created_at text not null)`,
		`create table if not exists traffic_periods (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, period_key text not null, started_at text not null, ends_at text not null, upload_bytes integer not null default 0, download_bytes integer not null default 0, traffic_limit_bytes integer not null default 0, state text not null default 'active', updated_at text not null, billed_upload_bytes integer not null default 0 check(billed_upload_bytes>=0), billed_download_bytes integer not null default 0 check(billed_download_bytes>=0), unique(user_id,period_key))`,
		`create table if not exists traffic_period_transitions (user_id integer not null references users(id) on delete cascade, source_period_key text not null, target_period_key text not null, created_at text not null, primary key(user_id,source_period_key))`,
		`create table if not exists traffic_reports (report_id text primary key, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, inbound_id integer references inbounds(id) on delete set null, path_id integer references proxy_paths(id) on delete set null, period_key text not null, upload_bytes integer not null, download_bytes integer not null, started_at text not null, ended_at text not null, created_at text not null, protocol_version integer not null default 1, counter_source text not null default '', stream_id text not null default '', counter_epoch text not null default '', from_upload_bytes integer not null default 0, to_upload_bytes integer not null default 0, from_download_bytes integer not null default 0, to_download_bytes integer not null default 0, accept_status text not null default '', billing_revision integer, rate_x100 integer not null default 100 check(rate_x100 between 1 and 10000), billed_upload_bytes integer not null default 0 check(billed_upload_bytes>=0), billed_download_bytes integer not null default 0 check(billed_download_bytes>=0))`,
		`create table if not exists connection_presence_events (agent_id text not null, sequence integer not null, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, inbound_id integer not null default 0, path_id integer not null default 0, device_id_hash text not null default '', credential_epoch integer not null default 0, source_ip text not null, route_id text not null default '', network text not null, event text not null, state text not null, active_connections integer not null default 0, meaningful integer not null default 0, payload_last_at text, event_at text not null, created_at text not null, primary key(agent_id,sequence))`,
		`create table if not exists connection_presence_states (server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, inbound_id integer not null default 0, path_id integer not null default 0, device_id_hash text not null default '', credential_epoch integer not null default 0, source_ip text not null, route_id text not null default '', network text not null, active_connections integer not null default 0, meaningful integer not null default 0, payload_last_at text, last_event_at text not null, last_sequence integer not null, updated_at text not null, primary key(server_id,user_id,inbound_id,path_id,device_id_hash,credential_epoch,source_ip,network))`,
		`create table if not exists connection_presence_agents (agent_id text primary key, server_id integer not null references servers(id) on delete cascade, dropped_count integer not null default 0, updated_at text not null)`,
		`create table if not exists connection_probe_episodes (id text primary key, user_id integer not null references users(id) on delete cascade, device_id_hash text not null default '', state text not null, score integer not null, node_count integer not null, connection_count integer not null, upload_bytes integer not null default 0, download_bytes integer not null default 0, started_at text not null, ended_at text not null, updated_at text not null)`,
		`create index if not exists idx_connection_probe_user_time on connection_probe_episodes(user_id,ended_at desc)`,
		`create table if not exists traffic_leases (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, period_key text not null, lease_bytes integer not null default 0, consumed_bytes integer not null default 0, updated_at text not null, unique(server_id,user_id,period_key))`,
		`create table if not exists server_telemetry (server_id integer primary key references servers(id) on delete cascade, monitoring_mode text not null default 'lightweight', resource_history_enabled integer not null default 1, traffic_reset_mode text not null default 'monthly', traffic_reset_day integer not null default 1, traffic_limit_bytes integer not null default 0, connectivity_probe_enabled integer not null default 0, connectivity_probe_target text not null default 'auto', time_correction_mode text not null default 'off', time_check_status text not null default 'unknown', time_offset_ms integer not null default 0, time_effective_offset_ms integer not null default 0, time_check_source text not null default '', time_check_error text not null default '', time_logical_active integer not null default 0, time_unsupported_paths_json text not null default '[]', time_checked_at text, period_key text not null default '', period_start text not null default '', period_end text not null default '', traffic_upload_bytes integer not null default 0, traffic_download_bytes integer not null default 0, proxy_period_key text not null default '', proxy_upload_bytes integer not null default 0, proxy_download_bytes integer not null default 0, proxy_upload_bps integer not null default 0, proxy_download_bps integer not null default 0, proxy_reported_at text, raw_upload_bytes integer not null default 0, raw_download_bytes integer not null default 0, network_upload_bps integer not null default 0, network_download_bps integer not null default 0, last_reported_at text, connectivity_available integer not null default -1, connectivity_latency_ms integer not null default 0, connectivity_checked_at text, connectivity_error text not null default '', service_start_at text, expires_at text, expiry_long_term integer not null default 0, renewal_cycle text not null default 'monthly', auto_renew_enabled integer not null default 0, expiry_notify_enabled integer not null default 1, last_auto_renewed_at text, billing_price_cents integer, billing_currency text not null default 'CNY', updated_at text not null)`,
		`create table if not exists server_connectivity_events ` + serverConnectivityEventsColumnsSQL,
		// No foreign key to servers: this row has to outlive the server it
		// removes so external cleanup can still be resumed after the row is
		// gone.
		`create table if not exists server_deletions (server_id integer primary key, name text not null default '', stage text not null, payload_json text not null default '{}', attempts integer not null default 0, last_error text not null default '', requested_at text not null, updated_at text not null)`,
		`create table if not exists dns_benchmark_runs (id integer primary key autoincrement, request_id text not null unique, server_id integer not null references servers(id) on delete cascade, policy_revision integer not null, encrypted_list_id integer not null, encrypted_list_revision integer not null, bootstrap_list_id integer not null, bootstrap_list_revision integer not null, trigger text not null, apply_on_success integer not null default 0, requested_by integer references users(id) on delete set null, task_id integer references agent_tasks(id) on delete set null, apply_task_id integer references agent_tasks(id) on delete set null, status text not null, error text not null default '', started_at text, completed_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists dns_benchmark_results (id integer primary key autoincrement, report_id text not null unique, request_id text not null default '', server_id integer not null references servers(id) on delete cascade, policy_revision integer not null, encrypted_list_id integer not null, encrypted_list_revision integer not null, bootstrap_list_id integer not null, bootstrap_list_revision integer not null, encrypted_json text not null, bootstrap_json text not null, status text not null, error text not null default '', created_at text not null)`,
		`create table if not exists mtu_detection_results (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, mode text not null default 'detect', target_host text not null default '', target_port integer not null default 0, interface_name text not null default '', current_mtu integer not null default 0, path_mtu integer not null default 0, recommended_mtu integer not null default 0, applied_mtu integer not null default 0, confidence text not null default '', error text not null default '', result_json text not null default '{}', created_at text not null)`,
		`create table if not exists port_forward_probe_results (id integer primary key autoincrement, port_forward_id integer not null, server_id integer not null references servers(id) on delete cascade, mode text not null, available integer not null default 0, latency_ms integer not null default 0, sample_count integer not null default 0, error text not null default '', result_json text not null default '{}', created_at text not null)`,
		`create table if not exists port_forward_traffic (port_forward_id integer primary key, server_id integer not null references servers(id) on delete cascade, upload_bytes integer not null default 0, download_bytes integer not null default 0, last_reported_at text not null default '', reset_at text not null default '')`,
		`create table if not exists port_forward_traffic_reports (report_id text primary key, server_id integer not null references servers(id) on delete cascade, created_at text not null)`,
		`create table if not exists inbound_probe_results (id integer primary key autoincrement, inbound_id integer not null references inbounds(id) on delete cascade, server_id integer not null references servers(id) on delete cascade, config_version integer not null default 0, mode text not null, transport text not null, endpoint text not null default '', available integer not null default 0, confirmed integer not null default 0, latency_ms integer not null default 0, min_latency_ms integer not null default 0, p95_latency_ms integer not null default 0, jitter_ms integer not null default 0, sample_count integer not null default 0, success_count integer not null default 0, error text not null default '', result_json text not null default '{}', created_at text not null)`,
		`create table if not exists notification_channels (id integer primary key autoincrement, owner_user_id integer not null references users(id) on delete cascade, name text not null, type text not null, enabled integer not null default 1, enabled_since text not null default '', events text not null default 'server_offline,server_online', config_json text not null default '{}', templates_json text not null default '{}', created_at text not null, updated_at text not null)`,
		`create table if not exists notification_channel_user_targets (channel_id integer not null references notification_channels(id) on delete cascade, user_id integer not null references users(id) on delete cascade, created_at text not null, primary key(channel_id,user_id))`,
		`create table if not exists notification_announcements (id integer primary key autoincrement, actor_user_id integer not null references users(id) on delete cascade, actor_name text not null, title text not null, body text not null, user_ids_json text not null default '[]', queued_count integer not null default 0, created_at text not null)`,
		`create table if not exists qga_status(server_id integer primary key references servers(id) on delete cascade,agent text not null,report text not null,received_at text not null)`,
		`create table if not exists qga_policy(server_id integer primary key references servers(id) on delete cascade,agent text not null,revision integer not null,request text not null)`,
		`create table if not exists qga_events(seq integer primary key autoincrement,server_id integer not null references servers(id) on delete cascade,agent text not null,event_id text not null,expires integer not null,body text not null, unique(server_id,agent,event_id))`,
		`create index if not exists qga_timeline on qga_events(server_id,agent,seq desc)`,
		`create index if not exists qga_expiry on qga_events(expires)`,
		`create table if not exists notification_deliveries (id integer primary key autoincrement, channel_id integer not null references notification_channels(id) on delete cascade, event text not null, event_key text not null, title text not null, body text not null, context_json text not null default '{}', status text not null default 'pending', attempts integer not null default 0, error text not null default '', next_attempt_at text not null, created_at text not null, updated_at text not null, sent_at text, unique(channel_id,event,event_key))`,
		`create table if not exists server_offline_notices (server_id integer primary key references servers(id) on delete cascade, status text not null, since_at text not null, notify_at text not null, group_key text not null default '', notified integer not null default 0, updated_at text not null)`,
		`create table if not exists node_incidents (id integer primary key autoincrement, server_id integer not null, server_name text not null, kind text not null default 'server_offline', status text not null check(status in ('active','recovering','resolved')), version integer not null default 1, first_offline_at text not null, detected_at text not null, recovery_candidate_at text, recovery_deadline_at text, recovered_at text, resolved_at text, outage_duration_seconds integer not null default 0, offline_threshold_seconds integer not null, recovery_threshold_seconds integer not null, flap_count integer not null default 0, snapshot_json text not null default '{}', created_at text not null, updated_at text not null)`,
		`create unique index if not exists idx_node_incidents_one_open on node_incidents(server_id,kind) where status in ('active','recovering')`,
		`create index if not exists idx_node_incidents_status_time on node_incidents(status,recovery_deadline_at,detected_at desc)`,
		`create table if not exists node_incident_telegram_messages (id integer primary key autoincrement, incident_id integer not null references node_incidents(id) on delete cascade, channel_id integer references notification_channels(id) on delete set null, chat_id integer not null, message_id integer not null default 0, fallback_message_id integer not null default 0, last_event_version integer not null default 0, last_edited_at text, last_error text not null default '', created_at text not null, updated_at text not null, unique(incident_id,chat_id))`,
		`create table if not exists node_publication_isolations (id integer primary key autoincrement, incident_id integer not null references node_incidents(id) on delete restrict, inbound_id integer references inbounds(id) on delete set null, proxy_path_id integer references proxy_paths(id) on delete set null, inbound_name text not null, server_id integer not null, recovery_policy text not null check(recovery_policy in ('manual','auto')), restore_at text, status text not null check(status in ('hidden','restored','removed')), actor_user_id integer not null, restored_by integer, restored_at text, created_at text not null, updated_at text not null)`,
		`create unique index if not exists idx_node_publication_one_hidden on node_publication_isolations(inbound_id) where status='hidden' and inbound_id is not null`,
		`create index if not exists idx_node_publication_incident on node_publication_isolations(incident_id,status)`,
		`create table if not exists node_incident_actions (id integer primary key autoincrement, incident_id integer not null references node_incidents(id) on delete restrict, actor_user_id integer not null, kind text not null, status text not null check(status in ('deployment_pending','succeeded','failed')), inbound_ids_json text not null, changeset_id text not null, config_version integer not null default 0, task_count integer not null default 0, error text not null default '', created_at text not null, completed_at text, updated_at text not null)`,
		`create index if not exists idx_node_incident_actions_pending on node_incident_actions(status,config_version)`,
		`create table if not exists telegram_binding_codes (code_hash text primary key, user_id integer not null references users(id) on delete cascade, expires_at text not null, consumed_at text, created_at text not null)`,
		`create index if not exists idx_telegram_binding_codes_expiry on telegram_binding_codes(expires_at,consumed_at)`,
		`create table if not exists telegram_bindings (id integer primary key autoincrement, channel_id integer not null references notification_channels(id) on delete cascade, user_id integer not null references users(id) on delete cascade, chat_id integer not null, telegram_user_id integer not null, chat_type text not null, created_at text not null, updated_at text not null, unique(channel_id,chat_id,telegram_user_id))`,
		`create index if not exists idx_telegram_bindings_user on telegram_bindings(user_id,channel_id)`,
		`create table if not exists telegram_bot_state (token_hash text primary key, update_offset integer not null default 0, lease_owner text not null default '', lease_until text, updated_at text not null)`,
		`create table if not exists telegram_action_tokens (token_hash text primary key, chat_id integer not null, message_id integer not null default 0, action text not null, payload_json text not null, expires_at text not null, consumed_at text, created_at text not null)`,
		`create index if not exists idx_telegram_action_tokens_expiry on telegram_action_tokens(expires_at, consumed_at)`,
		`create table if not exists operation_confirmations (token_hash text primary key, capability text not null, event_id integer references node_incidents(id) on delete cascade, event_version integer not null default 0, actor_user_id integer not null references users(id) on delete cascade, payload_json text not null, expires_at text not null, consumed_at text, created_at text not null)`,
		`create index if not exists idx_operation_confirmations_expiry on operation_confirmations(expires_at,consumed_at)`,
		`create table if not exists notification_broadcasts (id integer primary key autoincrement, actor_user_id integer not null, actor_name text not null, title text not null, body text not null, filter_json text not null, idempotency_key text not null unique, status text not null check(status in ('pending','sending','completed','partial','failed')), recipient_count integer not null default 0, success_count integer not null default 0, failure_count integer not null default 0, created_at text not null, completed_at text)`,
		`create table if not exists notification_broadcast_targets (id integer primary key autoincrement, broadcast_id integer not null references notification_broadcasts(id) on delete cascade, user_id integer not null, binding_id integer references telegram_bindings(id) on delete set null, channel_id integer references notification_channels(id) on delete set null, chat_id integer, status text not null check(status in ('pending','sent','failed')), attempts integer not null default 0, error text not null default '', next_attempt_at text not null, sent_at text, created_at text not null, updated_at text not null, unique(broadcast_id,user_id,binding_id))`,
		`create index if not exists idx_notification_broadcast_targets_due on notification_broadcast_targets(status,next_attempt_at,attempts)`,
		`create table if not exists subscription_plans (id integer primary key autoincrement, name text not null unique, description text not null default '', enabled integer not null default 1, revision integer not null default 0, active_revision_id integer references subscription_plan_revisions(id) on delete set null, draft_revision_id integer references subscription_plan_revisions(id) on delete set null, lock_version integer not null default 1, current_revision_id integer references subscription_plan_revisions(id) on delete set null, latest_revision_id integer references subscription_plan_revisions(id) on delete set null, pending_revision_id integer references subscription_plan_revisions(id) on delete set null, created_at text not null, updated_at text not null)`,
		`create table if not exists subscription_plan_revisions (id integer primary key autoincrement, plan_id integer not null references subscription_plans(id) on delete cascade, revision integer not null, version_no integer, based_on_revision_id integer, change_kind text not null default '', change_summary text not null default '', activation_change_id integer, status text not null default 'draft', speed_limit_mbps integer not null default 0, traffic_limit_bytes integer not null default 0, traffic_reset_mode text not null default 'monthly', traffic_reset_day integer not null default 1, created_by integer references users(id) on delete set null, created_at text not null, activated_at text, unique(plan_id, revision))`,
		`create table if not exists subscription_plan_revision_nodes (id integer primary key autoincrement, revision_id integer not null references subscription_plan_revisions(id) on delete cascade, node_type text not null, node_id integer not null, display_group text not null default '', source_type text not null default 'explicit', source_rule_id integer not null default 0, created_at text not null, unique(revision_id, node_type, node_id))`,
		`create table if not exists subscription_plan_revision_rules (id integer primary key autoincrement, revision_id integer not null references subscription_plan_revisions(id) on delete cascade, rule_id integer not null, kind text not null, scope_key text not null, created_at text not null, unique(revision_id,rule_id))`,
		`create table if not exists subscription_plan_revision_node_exclusions (revision_id integer not null references subscription_plan_revisions(id) on delete cascade, node_type text not null, node_id integer not null, created_at text not null, primary key(revision_id,node_type,node_id))`,
		`create table if not exists node_groups (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, kind text not null, system_key text not null default '', name text not null, position integer not null default 0, created_at text not null, updated_at text not null)`,
		`create table if not exists node_sources (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, group_id integer not null unique references node_groups(id) on delete cascade, url_fingerprint text not null, url_encrypted text not null, etag text not null default '', last_modified text not null default '', status text not null default 'pending', last_error text not null default '', last_attempt_at text, last_success_at text, created_at text not null, updated_at text not null)`,
		`create table if not exists imported_nodes (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, group_id integer not null references node_groups(id) on delete cascade, source_id integer references node_sources(id) on delete cascade, protocol text not null, name text not null, fingerprint text not null, config_encrypted text not null, position integer not null default 0, enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists subscription_outputs (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, name text not null, is_default integer not null default 0, enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`create table if not exists subscription_output_groups (output_id integer not null references subscription_outputs(id) on delete cascade, group_id integer not null references node_groups(id) on delete cascade, position integer not null, primary key(output_id,group_id), unique(output_id,position))`,
		`create table if not exists subscription_plan_rule_reconcile_states (plan_id integer primary key references subscription_plans(id) on delete cascade, catalog_digest text not null default '', desired_digest text not null default '', status text not null default 'idle', last_error text not null default '', last_reconciled_at text, updated_at text not null)`,
		`create table if not exists subscription_plan_reconcile_states (plan_id integer primary key references subscription_plans(id) on delete cascade, applying_revision_id integer references subscription_plan_revisions(id) on delete set null, status text not null default 'idle', last_access_change_id integer references access_changes(id) on delete set null, blocked_reason text not null default '', blocked_json text not null default '{}', attempt_count integer not null default 0, created_at text not null, updated_at text not null)`,
		`create table if not exists assignable_node_metadata (node_type text not null, node_id integer not null, display_name_override text, lock_version integer not null default 1, created_by integer references users(id) on delete set null, updated_by integer references users(id) on delete set null, created_at text not null, updated_at text not null, primary key(node_type,node_id))`,
		`create table if not exists node_order_templates (id integer primary key autoincrement, name text not null unique, description text not null default '', enabled integer not null default 1, revision integer not null default 1, policy_json text not null, created_by integer references users(id) on delete set null, updated_by integer references users(id) on delete set null, created_at text not null, updated_at text not null)`,
		`create table if not exists user_plan_bindings (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, plan_id integer not null references subscription_plans(id) on delete cascade, enabled integer not null default 1, status text not null default 'active', starts_at text, expires_at text, traffic_reset_anchor_at text, assigned_by integer references users(id) on delete set null, created_at text not null, updated_at text not null, deployed_at text, expiry_synced_at text, traffic_reset_hour_aligned integer not null default 0)`,
		`create table if not exists user_node_exceptions (id integer primary key autoincrement, user_id integer not null references users(id) on delete cascade, node_type text not null, node_id integer not null, effect text not null, reason text not null default '', status text not null default 'active', starts_at text, expires_at text not null default '', created_by integer references users(id) on delete set null, created_at text not null, expiry_synced_at text, change_id integer references access_changes(id) on delete set null)`,
		`create table if not exists access_changes (id integer primary key autoincrement, change_type text not null, source_plan_id integer references subscription_plans(id) on delete cascade, candidate_revision_id integer not null default 0, expected_active_revision_id integer not null default 0, status text not null default 'preparing', preview_hash text not null default '', affected_user_count integer not null default 0, activate_at text, payload_json text not null default '{}', prepare_projection_json text not null default '{}', finalize_projection_json text not null default '{}', error text not null default '', created_by integer references users(id) on delete set null, created_at text not null, activated_at text, finalized_at text, failed_at text, updated_at text not null)`,
		`create table if not exists access_change_targets (access_change_id integer not null references access_changes(id) on delete cascade, server_id integer not null references servers(id) on delete cascade, prepare_task_id integer not null default 0, finalize_task_id integer not null default 0, status text not null default 'pending', error text not null default '', updated_at text not null, primary key(access_change_id, server_id))`,
		`create index if not exists idx_tasks_server_status_id on agent_tasks(server_id, status, id)`,
		`drop index if exists idx_tasks_server_status`,
		`create index if not exists idx_tasks_status_updated on agent_tasks(status, updated_at)`,
		`create index if not exists idx_tasks_config_version on agent_tasks(config_version desc)`,
		`create index if not exists idx_tasks_server_type_version on agent_tasks(server_id, type, config_version desc)`,
		`create index if not exists idx_controller_backups_created on controller_backups(created_at desc)`,
		`create index if not exists idx_traffic_server on traffic_stats(server_id, created_at)`,
		`create index if not exists idx_traffic_reports_user_period on traffic_reports(user_id, period_key)`,
		// idx_connection_audit_user_window carries the columns the per-user risk
		// window aggregate reads, so it is answered without seeking the report
		// table. It is built by MigrateDeferredIndexes rather than here: over a
		// grown reporting table the build outlasts the window the updater waits
		// for a starting Controller in. See internal/store/deferred_indexes.go.
		// Every audit insert updates each index on this table, and the table is
		// the heaviest writer in the database. A report always satisfies
		// started_at <= ended_at, so the one caller that wanted a started_at
		// window reads the ended_at superset and filters in memory instead of
		// keeping a second B-tree over the same rows.
		`drop index if exists idx_connection_audit_user_started`,
		// idx_connection_audit_source_window carries user_id so the
		// shared-address probe is answered from the index. Deferred for the same
		// reason as the user window index above.
		`create index if not exists idx_traffic_periods_user on traffic_periods(user_id, period_key)`,
		`create index if not exists idx_traffic_periods_user_started on traffic_periods(user_id, started_at desc)`,
		`create index if not exists idx_traffic_period_transitions_target on traffic_period_transitions(user_id,target_period_key)`,
		`create index if not exists idx_traffic_leases_server on traffic_leases(server_id, period_key)`,
		`create index if not exists idx_agent_tasks_type_config_version on agent_tasks(type, config_version desc)`,
		`create index if not exists idx_server_connectivity_events_server_time on server_connectivity_events(server_id,effective_at)`,
		`create index if not exists idx_server_connectivity_events_server_kind_time on server_connectivity_events(server_id,kind,effective_at desc)`,
		`create index if not exists idx_server_connectivity_events_kind_time on server_connectivity_events(kind,effective_at)`,
		`create index if not exists idx_user_group_members_group on user_group_members(group_id, enabled)`,
		`create index if not exists idx_user_group_members_user on user_group_members(user_id, enabled)`,
		`create index if not exists idx_port_forwards_source on port_forwards(source_server_id, enabled, priority)`,
		`create index if not exists idx_tunnels_source on tunnels(source_server_id, enabled, priority)`,
		`create index if not exists idx_dns_bench_server on dns_benchmark_results(server_id, created_at)`,
		`create index if not exists idx_dns_lists_kind_enabled on dns_lists(kind, enabled)`,
		`create index if not exists idx_dns_runs_server_created on dns_benchmark_runs(server_id, created_at)`,
		`create index if not exists idx_mtu_detection_server on mtu_detection_results(server_id, created_at)`,
		`create index if not exists idx_forward_probe_server on port_forward_probe_results(server_id, created_at)`,
		`create index if not exists idx_port_forward_traffic_server on port_forward_traffic(server_id)`,
		`create index if not exists idx_port_forward_traffic_reports_created on port_forward_traffic_reports(created_at)`,
		`create index if not exists idx_inbound_probe_inbound on inbound_probe_results(inbound_id, created_at)`,
		`create index if not exists idx_notification_targets_user on notification_channel_user_targets(user_id, channel_id)`,
		`create index if not exists idx_notification_delivery_pending on notification_deliveries(status, next_attempt_at, attempts)`,
		`create unique index if not exists idx_user_plan_bindings_active on user_plan_bindings(user_id) where enabled=1`,
		`create index if not exists idx_user_plan_bindings_plan on user_plan_bindings(plan_id, enabled)`,
		`create unique index if not exists idx_plan_revisions_one_active on subscription_plan_revisions(plan_id) where status='active'`,
		`create unique index if not exists idx_plan_revisions_one_draft on subscription_plan_revisions(plan_id) where status='draft'`,
		`create index if not exists idx_plan_revision_nodes_revision on subscription_plan_revision_nodes(revision_id)`,
		`create index if not exists idx_plan_revision_nodes_node on subscription_plan_revision_nodes(node_type, node_id)`,
		`create unique index if not exists idx_node_groups_user_name on node_groups(user_id,lower(name))`,
		`create unique index if not exists idx_node_groups_system on node_groups(user_id,system_key) where system_key<>''`,
		`create index if not exists idx_node_sources_refresh on node_sources(status,last_attempt_at)`,
		`create unique index if not exists idx_imported_nodes_source_fingerprint on imported_nodes(source_id,fingerprint) where source_id is not null`,
		`create index if not exists idx_imported_nodes_user_group on imported_nodes(user_id,group_id,position,id)`,
		`create unique index if not exists idx_subscription_outputs_user_name on subscription_outputs(user_id,lower(name))`,
		`create unique index if not exists idx_subscription_outputs_default on subscription_outputs(user_id) where is_default=1`,
		`create index if not exists idx_plan_revision_rules_revision on subscription_plan_revision_rules(revision_id,rule_id)`,
		`create index if not exists idx_node_order_templates_enabled on node_order_templates(enabled,updated_at desc)`,
		`create index if not exists idx_user_node_exceptions_user on user_node_exceptions(user_id, expires_at)`,
		`create index if not exists idx_user_node_exceptions_node on user_node_exceptions(node_type, node_id, expires_at)`,
		`create index if not exists idx_access_changes_status on access_changes(status)`,
		`create index if not exists idx_access_change_targets_change on access_change_targets(access_change_id)`,
		`create index if not exists idx_subscription_one_time_tokens_user on subscription_one_time_tokens(user_id)`,
		`create index if not exists idx_subscription_pull_audits_user_time on subscription_pull_audits(user_id,requested_at desc)`,
		`create index if not exists idx_subscription_audit_user_risk_time on subscription_pull_audits(user_id,requested_at desc) where risk_eligible=1`,
		`create index if not exists idx_subscription_audit_route_risk_time on subscription_pull_audits(route_id,requested_at desc,user_id) where risk_eligible=1 and route_id<>''`,
		`create index if not exists idx_subscription_pull_audits_source_time on subscription_pull_audits(source_ip,requested_at desc)`,
		`create index if not exists idx_subscription_pull_audits_time on subscription_pull_audits(requested_at desc)`,
		`create index if not exists idx_connection_probe_episodes_time on connection_probe_episodes(ended_at)`,
		`create index if not exists idx_subscription_rate_buckets_updated on subscription_rate_buckets(updated_at)`,
		`create index if not exists idx_passkey_credentials_user on passkey_credentials(user_id)`,
		`create index if not exists idx_auth_challenges_expiry on auth_challenges(expires_at)`,
		`create index if not exists idx_revoked_user_sessions_expiry on revoked_user_sessions(expires_at)`,
		`create index if not exists idx_dns_credential_zones_credential on dns_credential_zones(credential_id, zone_name)`,
		`create index if not exists idx_dns_credential_zones_server on dns_credential_zones(server_id)`,
		`create index if not exists idx_proxy_path_port_allocations_server on proxy_path_port_allocations(server_id)`,
		`create index if not exists idx_ssh_password_deployments_user on ssh_password_deployments(user_id, server_id)`,
		`create index if not exists idx_connection_presence_events_time on connection_presence_events(event_at, user_id)`,
		`create index if not exists idx_connection_presence_states_user on connection_presence_states(user_id, last_event_at)`,
		`create index if not exists idx_connection_presence_states_last_event on connection_presence_states(last_event_at)`,
		`create table if not exists server_remote_access_policies (server_id integer primary key references servers(id) on delete cascade, remote_terminal_enabled integer not null default 1, mcp_enabled integer not null default 0, created_at text not null, updated_at text not null)`,
		`create table if not exists server_remote_access_status (server_id integer primary key references servers(id) on delete cascade, capabilities_json text not null default '[]', local_mode text not null default 'standard', local_allow_json text not null default '{}', updated_at text not null)`,
		`create table if not exists mcp_privileged_grants (id integer primary key autoincrement, oauth_grant_id text not null unique references oauth_grants(id) on delete cascade, oauth_client_id text not null, authorized_user_id integer not null references users(id) on delete cascade, capabilities_json text not null default '[]', resource_boundary_json text not null default '{}', expires_at text, revoked_at text, created_by_user_id integer not null references users(id) on delete restrict, created_at text not null, updated_at text not null, last_step_up_at text, revision integer not null default 1)`,
		`create index if not exists idx_mcp_privileged_grants_client on mcp_privileged_grants(oauth_client_id,authorized_user_id)`,
		`create table if not exists remote_access_audit (id integer primary key autoincrement, event_type text not null, actor_type text not null default '', actor_user_id integer references users(id) on delete set null, oauth_client_id text not null default '', oauth_grant_id text not null default '', server_id integer references servers(id) on delete set null, session_id text not null default '', request_id text not null default '', capability text not null default '', result text not null default '', started_at text not null, ended_at text, duration_ms integer not null default 0, source_ip text not null default '', metadata_json text not null default '{}')`,
		`create index if not exists idx_remote_access_audit_time on remote_access_audit(started_at desc)`,
		`create index if not exists idx_remote_access_audit_server on remote_access_audit(server_id,started_at desc)`,
		`create table if not exists step_up_challenges (id text primary key, user_id integer not null references users(id) on delete cascade, session_id text not null, session_version integer not null default 0, purpose text not null, resource_type text not null default '', resource_id text not null default '', nonce text not null unique, webauthn_session_json text not null default '{}', consumed_at text, expires_at text not null, created_at text not null)`,
		`create index if not exists idx_step_up_challenges_expiry on step_up_challenges(expires_at)`,
		`create table if not exists consumed_step_up_tokens (token_hash text primary key, expires_at text not null)`,
		`create index if not exists idx_consumed_step_up_tokens_expiry on consumed_step_up_tokens(expires_at)`,
		`create table if not exists traffic_counter_streams (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, counter_source text not null, stream_id text not null, counter_epoch text not null, period_key text not null, inbound_id integer not null default 0, path_id integer not null default 0, accepted_upload_bytes integer not null default 0, accepted_download_bytes integer not null default 0, status text not null default 'healthy', last_error text not null default '', agent_instance_id text not null default '', first_seen_at text not null, last_seen_at text not null, updated_at text not null, billing_revision integer not null default 0, billing_start_up integer not null default 0, billing_start_down integer not null default 0, unique(server_id,counter_source,stream_id,counter_epoch,period_key))`,
		`create index if not exists idx_traffic_counter_streams_lookup on traffic_counter_streams(server_id,user_id,period_key,last_seen_at)`,
		`create table if not exists traffic_reconciliation_events (id integer primary key autoincrement, server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, source text not null default '', stream_id text not null default '', counter_epoch text not null default '', period_key text not null default '', kind text not null, detail text not null default '', created_at text not null, resolved_at text)`,
		`create index if not exists idx_traffic_reconciliation_open on traffic_reconciliation_events(user_id,server_id,created_at desc)`,
		`create table if not exists controller_update_runs (id integer primary key autoincrement, source text not null default 'manual', current_version text not null default '', current_build text not null default '', target_version text not null default '', target_build text not null default '', phase text not null, started_at text not null, updated_at text not null, finished_at text, backup_path text not null default '', backup_total_pages integer not null default 0, backup_remaining_pages integer not null default 0, backup_size_bytes integer not null default 0, download_duration_ms integer not null default 0, backup_duration_ms integer not null default 0, install_duration_ms integer not null default 0, restart_duration_ms integer not null default 0, total_duration_ms integer not null default 0, error text not null default '')`,
		`create unique index if not exists idx_controller_update_runs_one_active on controller_update_runs((1)) where phase not in ('succeeded','failed','cancelled')`,
		`create table if not exists agent_fleet_update_state (id integer primary key check(id=1), paused integer not null default 0, rolling integer not null default 0, target_build text not null default '', attempted integer not null default 0, succeeded integer not null default 0, failed integer not null default 0, last_pause_reason text not null default '', updated_at text not null)`,
		`insert or ignore into agent_fleet_update_state(id,paused,target_build,attempted,succeeded,failed,last_pause_reason,updated_at) values(1,0,'',0,0,0,'','1970-01-01T00:00:00Z')`,
		`create table if not exists agent_update_retries (server_id integer primary key references servers(id) on delete cascade, target_build text not null default '', attempts integer not null default 0, next_retry_at text, last_error text not null default '', updated_at text not null, failure_round integer not null default 0)`,
		`create index if not exists idx_servers_agent_update_scan on servers(status, agent_build, id)`,
		`create index if not exists idx_agent_tasks_update_active on agent_tasks(type, status, server_id)`,
		`create index if not exists idx_traffic_leases_user_period on traffic_leases(user_id, period_key, server_id)`,
		`create index if not exists idx_traffic_counter_streams_user on traffic_counter_streams(user_id, period_key)`,
		`create index if not exists idx_notification_delivery_due on notification_deliveries(next_attempt_at, id) where status in ('pending','failed') and attempts < 3`,
		`create index if not exists idx_notification_delivery_status_created on notification_deliveries(status, created_at)`,
		`create index if not exists idx_node_publication_isolations_restore on node_publication_isolations(restore_at) where status='hidden' and restore_at is not null`,
		`create index if not exists idx_server_connectivity_events_effective on server_connectivity_events(effective_at)`,
		`create index if not exists idx_database_diagnostics_samples_time on database_diagnostics_samples(sampled_at)`,
		`create index if not exists idx_rate_limits_updated_at on rate_limits(updated_at)`,
	}
	for _, stmt := range schema {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if err := s.ensureColumn(ctx, "notification_channels", "enabled_since", `alter table notification_channels add column enabled_since text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "notification_deliveries", "context_json", `alter table notification_deliveries add column context_json text not null default '{}'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "node_publication_isolations", "restore_at", `alter table node_publication_isolations add column restore_at text`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "node_publication_isolations", "proxy_path_id", `alter table node_publication_isolations add column proxy_path_id integer references proxy_paths(id) on delete set null`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create unique index if not exists idx_node_publication_one_hidden_path on node_publication_isolations(proxy_path_id) where status='hidden' and proxy_path_id is not null`); err != nil {
		return err
	}
	if err := s.migratePluginSchema(ctx); err != nil {
		return err
	}
	if err := s.migrateAgentUpdateIndexes(ctx); err != nil {
		return err
	}
	if err := s.ensureNullablePortForwardTargetServer(ctx); err != nil {
		return err
	}
	if err := s.migratePortForwardRealmOnlyBackend(ctx); err != nil {
		return err
	}
	if err := s.migratePortForwardClusters(ctx); err != nil {
		return err
	}
	if err := s.seedNodePresets(ctx); err != nil {
		return err
	}
	if err := s.migrateRemoveVLESSTLSVisionPreset(ctx); err != nil {
		return err
	}
	if err := s.migrateAnyTLSPaddingPresets(ctx); err != nil {
		return err
	}
	if err := s.migrateExistingAnyTLSPaddingMetadata(ctx); err != nil {
		return err
	}
	if err := s.migrateHY2Presets(ctx); err != nil {
		return err
	}
	if err := s.migrateTrafficLedgerV2(ctx); err != nil {
		return err
	}
	if err := s.migrateBilling(ctx); err != nil {
		return err
	}
	if err := s.migrateServerDeliveryFlags(ctx); err != nil {
		return err
	}
	if err := s.migrateTrafficPolicyRevision(ctx); err != nil {
		return err
	}
	if err := s.migrateRoutingCacheRevisionTriggers(ctx); err != nil {
		return err
	}
	if err := s.migrateRoutingRuleScopes(ctx); err != nil {
		return err
	}
	if err := s.migrateFamilySplitTemplates(ctx); err != nil {
		return err
	}
	if err := s.ensureOptionalEncryptedDNSList(ctx); err != nil {
		return err
	}
	if err := s.ensureServerDNSListOwner(ctx); err != nil {
		return err
	}
	for _, stmt := range []string{
		`create index if not exists idx_routing_rules_stage_order on routing_rules(proxy_path_id,stage_step_id,sort_position,id) where scope='path_stage'`,
		`create index if not exists idx_routing_rules_rule_set on routing_rules(rule_set_id) where rule_set_id is not null`,
		`create index if not exists idx_routing_rules_target_path on routing_rules(target_proxy_path_id) where target_proxy_path_id is not null`,
		`create index if not exists idx_routing_rules_family_split_template on routing_rules(family_split_template_id) where family_split_template_id is not null`,
		`create index if not exists idx_routing_rules_sync_group on routing_rules(sync_group_id) where sync_group_id<>''`,
		`create index if not exists idx_routing_rule_sets_refresh on routing_rule_sets(status,last_success_at)`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if err := s.ensureColumn(ctx, "configuration_sync_states", "problems_json", `alter table configuration_sync_states add column problems_json text not null default '[]'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "server_telemetry", "connectivity_probe_target", `alter table server_telemetry add column connectivity_probe_target text not null default 'auto'`); err != nil {
		return err
	}
	snellTFOColumnAdded := false
	for _, column := range []struct {
		table, name, statement string
	}{
		{"server_telemetry", "service_start_at", `alter table server_telemetry add column service_start_at text`},
		{"server_telemetry", "expires_at", `alter table server_telemetry add column expires_at text`},
		{"server_telemetry", "expiry_long_term", `alter table server_telemetry add column expiry_long_term integer not null default 0`},
		{"server_telemetry", "renewal_cycle", `alter table server_telemetry add column renewal_cycle text not null default 'monthly'`},
		{"server_telemetry", "auto_renew_enabled", `alter table server_telemetry add column auto_renew_enabled integer not null default 0`},
		{"server_telemetry", "expiry_notify_enabled", `alter table server_telemetry add column expiry_notify_enabled integer not null default 1`},
		{"server_telemetry", "last_auto_renewed_at", `alter table server_telemetry add column last_auto_renewed_at text`},
		{"server_telemetry", "billing_price_cents", `alter table server_telemetry add column billing_price_cents integer`},
		{"server_telemetry", "billing_currency", `alter table server_telemetry add column billing_currency text not null default 'CNY'`},
		{"server_telemetry", "traffic_limit_bytes", `alter table server_telemetry add column traffic_limit_bytes integer not null default 0`},
		{"server_latency_probe_settings", "monitoring_target_task_id", `alter table server_latency_probe_settings add column monitoring_target_task_id integer not null default 0`},
		{"server_latency_probe_settings", "mode", `alter table server_latency_probe_settings add column mode text not null default 'tcp'`},
		{"server_latency_probe_settings", "public_target", `alter table server_latency_probe_settings add column public_target text not null default 'auto'`},
		{"server_latency_probe_settings", "regions_json", `alter table server_latency_probe_settings add column regions_json text not null default '[]'`},
		{"server_latency_probe_settings", "plan_version", `alter table server_latency_probe_settings add column plan_version integer not null default 0`},
		{"server_latency_probe_settings", "plan_digest", `alter table server_latency_probe_settings add column plan_digest text not null default ''`},
		{"server_latency_probe_results", "report_id", `alter table server_latency_probe_results add column report_id text not null default ''`},
		{"server_latency_probe_results", "kind", `alter table server_latency_probe_results add column kind text not null default 'regional'`},
		{"server_latency_probe_results", "mode", `alter table server_latency_probe_results add column mode text not null default 'icmp'`},
		{"server_latency_probe_results", "host", `alter table server_latency_probe_results add column host text not null default ''`},
		{"server_latency_probe_results", "port", `alter table server_latency_probe_results add column port integer not null default 0`},
		{"server_latency_probe_results", "task_id", `alter table server_latency_probe_results add column task_id integer not null default 0`},
		{"server_latency_probe_results", "task_name", `alter table server_latency_probe_results add column task_name text not null default ''`},
		{"snell_profiles", "tcp_fast_open", `alter table snell_profiles add column tcp_fast_open integer not null default 0`},
		{"snell_profiles", "shaping_json", `alter table snell_profiles add column shaping_json text not null default ''`},
		{"servers", "tcp_fastopen_state", `alter table servers add column tcp_fastopen_state text not null default ''`},
		{"servers", "tcp_fastopen_value", `alter table servers add column tcp_fastopen_value integer not null default 0`},
	} {
		if !s.legacyHistory && isHistoryTable(column.table) {
			continue
		}
		added, err := s.ensureColumnAdded(ctx, column.table, column.name, column.statement)
		if err != nil {
			return err
		}
		if column.table == "snell_profiles" && column.name == "tcp_fast_open" && added {
			snellTFOColumnAdded = true
		}
	}
	if err := s.migratePresetTCPFastOpen(ctx, snellTFOColumnAdded); err != nil {
		return err
	}
	if err := s.migrateUnifiedLatencyProbeSettings(ctx); err != nil {
		return err
	}
	if err := s.migrateNetworkProbeTaskFields(ctx); err != nil {
		return err
	}
	if err := s.migrateLatencyProbeTasks(ctx); err != nil {
		return err
	}
	if err := s.migrateLatencyProbeTaskPresetIDs(ctx); err != nil {
		return err
	}
	if s.legacyHistory {
		exists, err := s.tableExists(ctx, "server_latency_probe_results")
		if err != nil {
			return err
		}
		if exists {
			if _, err := s.db.ExecContext(ctx, `create unique index if not exists idx_server_latency_probe_results_report_target on server_latency_probe_results(server_id,report_id,probe_id) where report_id<>''`); err != nil {
				return err
			}
			if _, err := s.db.ExecContext(ctx, `create index if not exists idx_server_latency_probe_results_server_kind_checked on server_latency_probe_results(server_id,kind,checked_at)`); err != nil {
				return err
			}
		}
	}
	if err := s.ensureConnectivityEventKinds(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `drop table if exists ssh_user_keys`); err != nil {
		return err
	}
	if err := s.ensureNullableAuthChallengeUser(ctx); err != nil {
		return err
	}
	if err := s.ensureSSHPasswordDeploymentDeviceIdentity(ctx); err != nil {
		return err
	}
	// Subscription output filters: each output carries an ordered Sub-Store style
	// filter pipeline applied at render time over the merged node list. Existing
	// outputs default to an empty rule list (no filtering).
	if err := s.ensureColumn(ctx, "subscription_outputs", "filters_json", `alter table subscription_outputs add column filters_json text not null default ''`); err != nil {
		return err
	}
	// Subscription node ordering: each revision carries a versioned JSON
	// ordering policy and each revision node carries an optional manual
	// position. Existing revisions default to the legacy comparator so an
	// upgrade never reorders an issued subscription.
	if err := s.ensureColumn(ctx, "subscription_plan_revisions", "node_order_policy_json", `alter table subscription_plan_revisions add column node_order_policy_json text not null default '`+model.DefaultSubscriptionNodeOrderPolicyJSON()+`'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revision_nodes", "sort_position", `alter table subscription_plan_revision_nodes add column sort_position integer`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revision_nodes", "display_name_override", `alter table subscription_plan_revision_nodes add column display_name_override text`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revisions", "order_template_id", `alter table subscription_plan_revisions add column order_template_id integer references node_order_templates(id) on delete set null`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revisions", "order_template_revision", `alter table subscription_plan_revisions add column order_template_revision integer not null default 0`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revisions", "order_source_plan_id", `alter table subscription_plan_revisions add column order_source_plan_id integer references subscription_plans(id) on delete set null`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revisions", "order_source_revision_id", `alter table subscription_plan_revisions add column order_source_revision_id integer references subscription_plan_revisions(id) on delete set null`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "subscription_plan_revisions", "order_source_mode", `alter table subscription_plan_revisions add column order_source_mode text not null default ''`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create unique index if not exists idx_plan_revision_node_sort_position on subscription_plan_revision_nodes(revision_id, sort_position) where sort_position is not null`); err != nil {
		return err
	}
	// Immutable plan version model (phase 1): the plan row gains
	// lock_version/current/latest/pending pointers and each revision gains
	// version metadata. The legacy draft/active/archived columns are kept for
	// read compatibility and removed only by a later table rebuild. Existing
	// plans are backfilled so an upgrade never reorders an issued
	// subscription: current = old active, latest = old draft (frozen as an
	// unapplied legacy migration version) or old active when no draft exists.
	for _, migration := range []struct {
		table  string
		column string
		sql    string
	}{} {
		if err := s.ensureColumn(ctx, migration.table, migration.column, migration.sql); err != nil {
			return err
		}
	}
	for _, migration := range []struct {
		table  string
		column string
		sql    string
	}{
		{"oauth_authorization_codes", "grant_id", `alter table oauth_authorization_codes add column grant_id text not null default ''`},
		{"oauth_access_tokens", "grant_id", `alter table oauth_access_tokens add column grant_id text not null default ''`},
		{"oauth_refresh_tokens", "grant_id", `alter table oauth_refresh_tokens add column grant_id text not null default ''`},
		{"oauth_refresh_tokens", "parent_token_hash", `alter table oauth_refresh_tokens add column parent_token_hash text not null default ''`},
		{"oauth_refresh_tokens", "reuse_detected_at", `alter table oauth_refresh_tokens add column reuse_detected_at text`},
	} {
		if err := s.ensureColumn(ctx, migration.table, migration.column, migration.sql); err != nil {
			return err
		}
	}
	// MCP OAuth v2: OAuthClient no longer stores a permission ceiling, and
	// OAuthGrant becomes the single authorization source with a coarse access
	// level and a versioned resource boundary. Legacy scopes/resource filters
	// are kept only as migration/audit snapshots.
	for _, migration := range []struct {
		table  string
		column string
		sql    string
	}{
		{"oauth_clients", "identity_type", `alter table oauth_clients add column identity_type text not null default 'preregistered'`},
		{"oauth_clients", "metadata_uri", `alter table oauth_clients add column metadata_uri text not null default ''`},
		{"oauth_clients", "metadata_hash", `alter table oauth_clients add column metadata_hash text not null default ''`},
		{"oauth_clients", "metadata_etag", `alter table oauth_clients add column metadata_etag text not null default ''`},
		{"oauth_clients", "metadata_fetched_at", `alter table oauth_clients add column metadata_fetched_at text`},
		{"oauth_grants", "access_level", `alter table oauth_grants add column access_level text not null default 'read'`},
		{"oauth_grants", "resource_boundary_v2_json", `alter table oauth_grants add column resource_boundary_v2_json text not null default '{}'`},
		{"oauth_grants", "policy_version", `alter table oauth_grants add column policy_version integer not null default 1`},
		{"oauth_grants", "role_version", `alter table oauth_grants add column role_version integer not null default 1`},
		{"oauth_grants", "status", `alter table oauth_grants add column status text not null default 'active'`},
		{"oauth_grants", "revoke_reason", `alter table oauth_grants add column revoke_reason text not null default ''`},
		{"oauth_grants", "resource_key", `alter table oauth_grants add column resource_key text not null default 'mcp'`},
		{"oauth_grants", "last_authorized_at", `alter table oauth_grants add column last_authorized_at text`},
		{"oauth_authorization_codes", "requested_scopes_json", `alter table oauth_authorization_codes add column requested_scopes_json text not null default '[]'`},
	} {
		if err := s.ensureColumn(ctx, migration.table, migration.column, migration.sql); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		`create index if not exists idx_oauth_grants_user_client on oauth_grants(user_id,client_id,created_at desc)`,
		`create index if not exists idx_oauth_access_grant on oauth_access_tokens(grant_id,expires_at)`,
		`create index if not exists idx_oauth_refresh_grant on oauth_refresh_tokens(grant_id,family_id)`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if err := s.MigrateOAuthV2(ctx); err != nil {
		return err
	}
	if err := s.BackfillOAuthGrantAuthorizationFields(ctx); err != nil {
		return err
	}
	if err := s.MigrateOAuthGrantDedupe(ctx); err != nil {
		return err
	}
	if err := s.EnsureOAuthGrantLiveUniqueIndex(ctx); err != nil {
		return err
	}
	if err := s.DropLegacyOAuthScopeColumns(ctx); err != nil {
		return err
	}
	for _, column := range []struct {
		name string
		sql  string
	}{} {
		if err := s.ensureColumn(ctx, "users", column.name, column.sql); err != nil {
			return err
		}
	}
	for _, column := range []struct {
		name string
		sql  string
	}{} {
		if err := s.ensureColumn(ctx, "subscription_pull_audits", column.name, column.sql); err != nil {
			return err
		}
	}
	if err := s.ensureColumn(ctx, "servers", "connection_audit_enabled", `alter table servers add column connection_audit_enabled integer not null default 0`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "stealth_enabled", `alter table servers add column stealth_enabled integer not null default 0`); err != nil {
		return err
	}
	// Per-server BBR install override; '' follows the panel-wide setting
	// (controller-db-20261020-server-bbr-qdisc-override).
	if err := s.ensureColumn(ctx, "servers", "bbr_qdisc", `alter table servers add column bbr_qdisc text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "bbr_cake_bandwidth_mbit", `alter table servers add column bbr_cake_bandwidth_mbit integer not null default 0`); err != nil {
		return err
	}
	// Per-server TCP tuning install override; '' follows the panel-wide setting
	// (controller-db-20261105-server-tcp-tuning-override).
	if err := s.ensureColumn(ctx, "servers", "tcp_tuning", `alter table servers add column tcp_tuning text not null default ''`); err != nil {
		return err
	}
	// Server default entry through one of its DDNS records
	// (controller-db-20261106-server-entry-ddns).
	if err := s.ensureColumn(ctx, "servers", "entry_ddns_record_id", `alter table servers add column entry_ddns_record_id integer`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "listen_mode", `alter table servers add column listen_mode text not null default 'auto'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "interface_ipv6", `alter table servers add column interface_ipv6 text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "kernel_capabilities_json", `alter table servers add column kernel_capabilities_json text not null default '[]'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "display_tags_json", `alter table servers add column display_tags_json text not null default '[]'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "swap_used_bytes", `alter table servers add column swap_used_bytes integer not null default 0`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "swap_total_bytes", `alter table servers add column swap_total_bytes integer not null default 0`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "cpu_cores", `alter table servers add column cpu_cores integer not null default 0`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "host_booted_at", `alter table servers add column host_booted_at text`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "access_changes", "kind", `alter table access_changes add column kind text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "access_changes", "old_scope_json", `alter table access_changes add column old_scope_json text not null default '{}'`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "network_inventory_json", `alter table servers add column network_inventory_json text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "network_inventory_hash", `alter table servers add column network_inventory_hash text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "network_inventory_updated_at", `alter table servers add column network_inventory_updated_at text`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "internal_port_range_start", `alter table servers add column internal_port_range_start integer not null default 30000`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "internal_port_range_end", `alter table servers add column internal_port_range_end integer not null default 59999`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "servers", "port_policy_revision", `alter table servers add column port_policy_revision integer not null default 1`); err != nil {
		return err
	}
	if err := s.ensureProxyCredentials(ctx); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "probe_ddns_records", "interface_prefix", `alter table probe_ddns_records add column interface_prefix text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "probe_ddns_records", "line", `alter table probe_ddns_records add column line text not null default ''`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "dns_record_metadata", "probe_ddns_id", `alter table dns_record_metadata add column probe_ddns_id integer`); err != nil {
		return err
	}
	if err := s.migrateProbeDDNSOwnership(ctx); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "inbounds", "ddns_record_id", `alter table inbounds add column ddns_record_id integer references probe_ddns_records(id) on delete set null`); err != nil {
		return err
	}
	if err := s.migrateConfigurationRevisionTriggers(ctx); err != nil {
		return err
	}
	if err := s.migrateProbeDDNS(ctx); err != nil {
		return err
	}
	if err := s.migrateDeliveryPolicyRevisions(ctx); err != nil {
		return err
	}
	for _, column := range []struct {
		name string
		sql  string
	}{} {
		if err := s.ensureColumn(ctx, "servers", column.name, column.sql); err != nil {
			return err
		}
	}
	for _, column := range []struct {
		name string
		sql  string
	}{} {
		if err := s.ensureColumn(ctx, "proxy_path_port_allocations", column.name, column.sql); err != nil {
			return err
		}
	}
	if err := s.migrateProxyPathPortAllocations(ctx); err != nil {
		return err
	}
	serverTelemetryColumns := []struct {
		name string
		sql  string
	}{
		{"offline_notify_enabled", `alter table server_telemetry add column offline_notify_enabled integer not null default 1`},
		{"offline_after_seconds", `alter table server_telemetry add column offline_after_seconds integer not null default 0`},
	}
	for _, column := range serverTelemetryColumns {
		if err := s.ensureColumn(ctx, "server_telemetry", column.name, column.sql); err != nil {
			return err
		}
	}
	if err := s.migrateServerProxyTraffic(ctx); err != nil {
		return err
	}
	if err := s.migrateTrafficHourly(ctx); err != nil {
		return err
	}
	for _, column := range []struct {
		name string
		sql  string
	}{} {
		if err := s.ensureColumn(ctx, "server_metric_samples", column.name, column.sql); err != nil {
			return err
		}
	}
	connectionAuditGeoColumns := []struct {
		name string
		sql  string
	}{}
	for _, column := range connectionAuditGeoColumns {
		if err := s.ensureColumn(ctx, "connection_audit_reports", column.name, column.sql); err != nil {
			return err
		}
	}
	for _, stmt := range []string{
		// device_id_hash is carried on every report but is never a search key:
		// no query on this table filters, groups or orders by it, and it has no
		// foreign key. The index was 78 MB of the audit footprint and one of
		// seven B-trees maintained on every insert into the heaviest writer in
		// the database, for nothing. server_id keeps its index because the
		// cascade from servers needs it, and route_id keeps its own because the
		// shared-route probe skip-scans it.
		`drop index if exists idx_connection_audit_device_time`,
		`create index if not exists idx_subscription_pull_audits_device_time on subscription_pull_audits(device_id_hash,requested_at desc)`,
		`create index if not exists idx_subscription_pull_audits_route_time on subscription_pull_audits(route_id,requested_at desc)`,
	} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	for _, column := range []struct {
		table string
		name  string
		sql   string
	}{
		{table: "server_mesh_members", name: "failure_code", sql: `alter table server_mesh_members add column failure_code text not null default ''`},
		{table: "server_mesh_members", name: "failed_stage", sql: `alter table server_mesh_members add column failed_stage text not null default ''`},
		{table: "server_mesh_members", name: "retryable", sql: `alter table server_mesh_members add column retryable integer not null default 0`},
		{table: "server_mesh_members", name: "client_channel", sql: `alter table server_mesh_members add column client_channel text not null default ''`},
		{table: "server_mesh_members", name: "warp_memory_bytes", sql: `alter table server_mesh_members add column warp_memory_bytes integer not null default 0`},
		{table: "server_mesh_members", name: "warp_rss_bytes", sql: `alter table server_mesh_members add column warp_rss_bytes integer not null default 0`},
		{table: "server_mesh_members", name: "warp_swap_bytes", sql: `alter table server_mesh_members add column warp_swap_bytes integer not null default 0`},
		{table: "server_mesh_members", name: "warp_memory_limit_mb", sql: `alter table server_mesh_members add column warp_memory_limit_mb integer not null default 0`},
		{table: "mesh_operations", name: "failure_code", sql: `alter table mesh_operations add column failure_code text not null default ''`},
		{table: "mesh_operations", name: "failed_stage", sql: `alter table mesh_operations add column failed_stage text not null default ''`},
		{table: "mesh_operations", name: "retryable", sql: `alter table mesh_operations add column retryable integer not null default 0`},
	} {
		if err := s.ensureColumn(ctx, column.table, column.name, column.sql); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, `create index if not exists idx_certificates_google_eab_credential on certificates(google_eab_credential_id)`); err != nil {
		return err
	}
	if err := s.dropColumn(ctx, "proxy_paths", "name", `alter table proxy_paths drop column name`); err != nil {
		return err
	}
	// BBR + FQ and TCP tuning are panel-wide install switches; the former
	// per-server columns are dropped (controller-db-20260924-server-install-tuning-global).
	for _, column := range []string{"bbr_enabled", "tcp_tuning_enabled"} {
		if err := s.dropColumn(ctx, "servers", column, `alter table servers drop column `+column); err != nil {
			return err
		}
	}
	for _, column := range []string{"speed_limit_mbps", "traffic_limit_bytes", "traffic_reset_mode", "traffic_reset_day"} {
		if err := s.dropColumn(ctx, "user_groups", column, `alter table user_groups drop column `+column); err != nil {
			return err
		}
	}
	if err := s.ensureProxyPathStepPositions(ctx); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `insert into dns_credential_zones(credential_id,zone_name,provider_zone_id,created_at,updated_at) select id,zone_name,zone_id,created_at,updated_at from dns_credentials where zone_name<>'' and not exists(select 1 from dns_credential_zones where credential_id=dns_credentials.id)`); err != nil {
		return err
	}
	if err := s.ensureBuiltinUserGroups(ctx); err != nil {
		return err
	}
	if err := s.ensureSSHUserAliases(ctx); err != nil {
		return err
	}
	if err := s.migratePlanRevisions(ctx); err != nil {
		return err
	}
	if err := s.migratePlanVersionPointers(ctx); err != nil {
		return err
	}
	if err := s.migrateServerDefaultBBRQdisc(ctx); err != nil {
		return err
	}
	if err := s.migrateVPNGatePoolEnabledColumn(ctx); err != nil {
		return err
	}
	if err := s.MigratePlanReconcileStates(ctx); err != nil {
		return err
	}
	if err := s.migrateUserNodeExceptionLifecycle(ctx); err != nil {
		return err
	}
	if err := s.migrateUserPlanBindingDeployTracking(ctx); err != nil {
		return err
	}
	// Freeze Snell server PSKs before dropping inbound_users; that table is
	// the pre-plan-revision source for the first bound user password.
	if err := s.migrateSnellServerPSK(ctx); err != nil {
		return err
	}
	if err := s.migrateSnellSharedListeners(ctx); err != nil {
		return err
	}
	if err := s.migrateSnellProfileRemark(ctx); err != nil {
		return err
	}
	if err := s.migrateSnellV6StandardRemark(ctx); err != nil {
		return err
	}
	if err := s.migrateSnellV6IdentityProfiles(ctx); err != nil {
		return err
	}
	if err := s.migrateSnellV6ShapingProfiles(ctx); err != nil {
		return err
	}
	// The legacy authorization tables are removed after the plan revision
	// migration backfills subscription_plan_nodes into revision snapshots.
	for _, legacyTable := range []string{"subscription_plan_nodes", "subscription_profiles", "subscription_assignments", "inbound_users", "inbound_access_grants", "external_outbound_access_grants"} {
		if _, err := s.db.ExecContext(ctx, `drop table if exists `+legacyTable); err != nil {
			return err
		}
	}
	if err := s.ensureNodeWorkspaceDefaults(ctx); err != nil {
		return err
	}
	if err := s.ensureDefaultDNSLists(ctx); err != nil {
		return err
	}
	if err := s.backfillServerDNSPolicies(ctx); err != nil {
		return err
	}
	if err := s.ensureSLAProjectionSchema(ctx); err != nil {
		return err
	}
	if err := s.ensureLatencyLegacyArchive(ctx); err != nil {
		return err
	}
	if err := s.migrateCertificateIssuanceOrigin(ctx); err != nil {
		return err
	}
	return s.SeedConnectivityHistory(ctx, time.Now().UTC())
}

// backfillServerDNSPolicies repairs servers that hold no DNS policy row.
// CreateServer writes one in the same transaction, but resetLegacyDNSSchema
// drops the whole table when it retires the legacy DNS schema, and nothing ever
// recreated the rows for servers that already existed. Those servers then fail
// every core-config build with "server N has no dns policy", which breaks
// users-snapshot and runtime user delivery for that node permanently.
//
// A missing policy is repaired from the same protected default lists a new
// server binds, so the panel and the node agree on one visible, editable
// policy. Generating config from an implicit default instead would leave the
// node resolving through resolvers the panel never shows.
func (s *Store) backfillServerDNSPolicies(ctx context.Context) error {
	var missing int
	if err := s.db.QueryRowContext(ctx, `select count(*) from servers s where not exists(select 1 from server_dns_policies p where p.server_id=s.id)`).Scan(&missing); err != nil {
		return err
	}
	if missing == 0 {
		return nil
	}
	var encryptedID, bootstrapID int64
	if err := s.db.QueryRowContext(ctx, `select id from dns_lists where kind=? and protected=1 and enabled=1 order by id limit 1`, model.DNSListEncrypted).Scan(&encryptedID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// Without a protected default there is nothing correct to bind. A
			// panel that refuses to start would be worse than a node that keeps
			// reporting the existing error, so this only warns.
			log.Printf("server dns policy backfill skipped for %d server(s): no protected encrypted DNS list", missing)
			return nil
		}
		return err
	}
	if err := s.db.QueryRowContext(ctx, `select id from dns_lists where kind=? and protected=1 and enabled=1 order by id limit 1`, model.DNSListBootstrap).Scan(&bootstrapID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			log.Printf("server dns policy backfill skipped for %d server(s): no protected bootstrap DNS list", missing)
			return nil
		}
		return err
	}
	ts := now()
	result, err := s.db.ExecContext(ctx, `insert into server_dns_policies(server_id,encrypted_list_id,bootstrap_list_id,revision,strategy,auto_test,test_interval_seconds,created_at,updated_at)
		select s.id,?,?,1,'auto',?,?,?,? from servers s
		where not exists(select 1 from server_dns_policies p where p.server_id=s.id)`, encryptedID, bootstrapID, model.DefaultDNSAutoTest, model.DefaultDNSTestIntervalSeconds, ts, ts)
	if err != nil {
		return err
	}
	repaired, _ := result.RowsAffected()
	log.Printf("server dns policy backfill created %d missing policy row(s)", repaired)
	return nil
}

func (s *Store) migrateSnellServerPSK(ctx context.Context) error {
	type pending struct {
		id     int64
		config string
	}
	rows, err := s.db.QueryContext(ctx, `select id,config_json from inbounds where protocol='snell'`)
	if err != nil {
		return err
	}
	var items []pending
	for rows.Next() {
		var item pending
		if err := rows.Scan(&item.id, &item.config); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, item)
	}
	scanErr := rows.Err()
	closeErr := rows.Close()
	if scanErr != nil {
		return scanErr
	}
	if closeErr != nil {
		return closeErr
	}
	if len(items) == 0 {
		return nil
	}
	hasInboundUsers, err := s.tableExists(ctx, "inbound_users")
	if err != nil {
		return err
	}
	var updates []pending
	for _, item := range items {
		cfg := map[string]any{}
		if strings.TrimSpace(item.config) != "" {
			if err := json.Unmarshal([]byte(item.config), &cfg); err != nil || cfg == nil {
				cfg = map[string]any{}
			}
		}
		psk, _ := cfg["psk"].(string)
		psk = strings.TrimSpace(psk)
		version := 4
		switch v := cfg["version"].(type) {
		case float64:
			version = int(v)
		case int:
			version = v
		}
		if psk != "" && core.ValidateSnellPSKForVersion(psk, version) == nil {
			continue
		}
		frozen, err := s.snellLegacyBoundPassword(ctx, item.id, hasInboundUsers)
		if err != nil {
			return err
		}
		if frozen != "" {
			cfg["psk"] = frozen
		} else {
			b := make([]byte, 24)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			cfg["psk"] = base64.RawURLEncoding.EncodeToString(b)
		}
		encoded, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		updates = append(updates, pending{id: item.id, config: string(encoded)})
	}
	for _, up := range updates {
		if _, err := s.db.ExecContext(ctx, `update inbounds set config_json=? where id=?`, up.config, up.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) snellLegacyBoundPassword(ctx context.Context, inboundID int64, hasInboundUsers bool) (string, error) {
	if hasInboundUsers {
		var pw sql.NullString
		if err := s.db.QueryRowContext(ctx, `select u.proxy_password from inbound_users iu join users u on u.id=iu.user_id where iu.inbound_id=? and iu.enabled=1 and u.proxy_password<>'' order by iu.id limit 1`, inboundID).Scan(&pw); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		} else if frozen := strings.TrimSpace(pw.String); pw.Valid && frozen != "" {
			return frozen, nil
		}
	}
	var pw sql.NullString
	err := s.db.QueryRowContext(ctx, `select u.proxy_password from user_plan_bindings b join users u on u.id=b.user_id join subscription_plans p on p.id=b.plan_id join subscription_plan_revision_nodes n on n.revision_id=p.current_revision_id where n.node_type='inbound' and n.node_id=? and coalesce(b.status,'active')='active' and coalesce(b.enabled,1)=1 and u.proxy_password<>'' order by b.id limit 1`, inboundID).Scan(&pw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if frozen := strings.TrimSpace(pw.String); pw.Valid && frozen != "" {
		return frozen, nil
	}
	return "", nil
}

func (s *Store) migrateSnellProfileRemark(ctx context.Context) error {
	const oldRemark = "v4 基础参数，无混淆；psk 为空时取绑定用户密码"
	const newRemark = "Snell v4 参数模板。Server PSK 由入口独立持有；未指定时创建入口时自动生成并持久化。每个用户的 UserKey 来自其代理凭据。"
	_, err := s.db.ExecContext(ctx, `update snell_profiles set remark=?, updated_at=? where builtin=1 and remark=?`, newRemark, time.Now().UTC().Format(time.RFC3339Nano), oldRemark)
	return err
}

// migrateSnellV6StandardRemark marks the unhardened v6 preset as the low
// hardening level and points operators with carrier bit-density DPI toward
// the hardened presets. Existing databases keep the seeded row (including
// the legacy "（测试）" name), so the remark is rewritten for both names and
// legacy "（测试）"-suffixed rows are renamed to the current names.
func (s *Store) migrateSnellV6StandardRemark(ctx context.Context) error {
	const oldRemark = "v6 标准模式；测试版协议，客户端需 Surge iOS 5.20+/Mac 6.7+"
	const newRemark = "v6 标准模式（低，未加固）：PSK 随机生成，适合无按位密度 DPI 的线路；有 DPI 的线路选加固-中/加固-高。客户端需 Surge iOS 5.20+/Mac 6.7+"
	if _, err := s.db.ExecContext(ctx, `update snell_profiles set remark=?, updated_at=? where builtin=1 and name='Snell v6 标准（测试）' and remark=?`, newRemark, time.Now().UTC().Format(time.RFC3339Nano), oldRemark); err != nil {
		return err
	}
	// Seeds skip legacy aliases. If a failed upgrade or custom profile already
	// occupies the new name, preserve both IDs and their inbound references.
	for _, rename := range [][2]string{
		{"Snell v6 标准（测试）", "Snell v6 标准"},
		{"Snell v6 unshaped（测试）", "Snell v6 unshaped"},
		{"Snell v6 unsafe-raw（测试）", "Snell v6 unsafe-raw"},
	} {
		if _, err := s.db.ExecContext(ctx, `update snell_profiles set name=?, updated_at=? where builtin=1 and name=? and not exists (select 1 from snell_profiles where name=?)`, rename[1], time.Now().UTC().Format(time.RFC3339Nano), rename[0], rename[1]); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureNullableAuthChallengeUser(ctx context.Context) error {
	var notNull int
	if err := s.db.QueryRowContext(ctx, `select "notnull" from pragma_table_info('auth_challenges') where name='user_id'`).Scan(&notNull); err != nil {
		return err
	}
	if notNull == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := []string{
		`drop index if exists idx_auth_challenges_expiry`,
		`alter table auth_challenges rename to auth_challenges_required_user`,
		`create table auth_challenges (token_hash text primary key, kind text not null, user_id integer references users(id) on delete cascade, data_encrypted text not null, expires_at text not null, created_at text not null)`,
		`insert into auth_challenges(token_hash,kind,user_id,data_encrypted,expires_at,created_at) select token_hash,kind,user_id,data_encrypted,expires_at,created_at from auth_challenges_required_user`,
		`drop table auth_challenges_required_user`,
		`create index idx_auth_challenges_expiry on auth_challenges(expires_at)`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ensureSSHPasswordDeploymentDeviceIdentity rebuilds ssh_password_deployments
// created before the device-identity credential model: create-if-not-exists
// cannot add device_id_hash/credential_epoch/credential_status or widen the
// primary key, and every subscription pull reads this table. Legacy rows
// survive as the single legacy credential identity.
func (s *Store) ensureSSHPasswordDeploymentDeviceIdentity(ctx context.Context) error {
	var hasDeviceColumn int
	if err := s.db.QueryRowContext(ctx, `select count(*) from pragma_table_info('ssh_password_deployments') where name='device_id_hash'`).Scan(&hasDeviceColumn); err != nil {
		return err
	}
	if hasDeviceColumn == 1 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := []string{
		`drop index if exists idx_ssh_password_deployments_user`,
		`alter table ssh_password_deployments rename to ssh_password_deployments_legacy_identity`,
		`create table ssh_password_deployments (server_id integer not null references servers(id) on delete cascade, user_id integer not null references users(id) on delete cascade, device_id_hash text not null default '', credential_epoch integer not null default 0, credential_status text not null default 'active', password_digest text not null, config_version integer not null, updated_at text not null, primary key(server_id,user_id,device_id_hash,credential_epoch))`,
		`insert into ssh_password_deployments(server_id,user_id,device_id_hash,credential_epoch,credential_status,password_digest,config_version,updated_at) select server_id,user_id,'',0,'active',password_digest,config_version,updated_at from ssh_password_deployments_legacy_identity`,
		`drop table ssh_password_deployments_legacy_identity`,
		`create index idx_ssh_password_deployments_user on ssh_password_deployments(user_id, server_id)`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// migrateProxyPathPortAllocations rebuilds the generated-listener port table
// when it still carries the pre-generation three-field unique key. That
// constraint cannot hold an active and a preparing row for the same logical
// owner, so saving a new generation would silently overwrite the live port.
// The rebuild is a no-op for fresh tables (which already use the generation
// key) and idempotent for databases rebuilt by an earlier run.
func (s *Store) migrateProxyPathPortAllocations(ctx context.Context) error {
	legacy, err := s.proxyPathPortAllocationLegacyKeyPresent(ctx)
	if err != nil {
		return err
	}
	if !legacy {
		return nil
	}
	generation, err := s.proxyPathPortAllocationGenerationKeyPresent(ctx)
	if err != nil {
		return err
	}
	if generation {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var before int
	if err := tx.QueryRowContext(ctx, `select count(*) from proxy_path_port_allocations`).Scan(&before); err != nil {
		return err
	}
	statements := []string{
		`drop index if exists idx_proxy_path_port_allocations_server`,
		`alter table proxy_path_port_allocations rename to proxy_path_port_allocations_legacy`,
		`create table proxy_path_port_allocations (id integer primary key autoincrement, kind text not null, scope_key text not null, server_id integer not null references servers(id) on delete cascade, pool text not null default 'public', listen_ip text not null default '', network text not null default 'tcp_udp', generation integer not null default 1, ordinal integer not null default 0, port integer not null, state text not null default 'active', policy_revision integer not null default 0, created_at text not null, updated_at text not null, unique(kind,scope_key,server_id,generation,ordinal), check(pool in ('public','internal')), check(network in ('tcp','udp','tcp_udp')), check(state in ('active','preparing','retiring')), check(generation>0), check(ordinal>=0), check(port between 1 and 65535))`,
		`insert into proxy_path_port_allocations(kind,scope_key,server_id,pool,listen_ip,network,generation,ordinal,port,state,policy_revision,created_at,updated_at) select kind,scope_key,server_id, case when kind in ('trusted_forward_inner','tunnel_ssh_loopback') then 'internal' else 'public' end, case when kind in ('trusted_forward_inner','tunnel_ssh_loopback') then '127.0.0.1' when kind='tunnel_wireguard' then '*' else coalesce(listen_ip,'') end, case kind when 'tunnel_ssh_loopback' then 'tcp' when 'tunnel_wireguard' then 'udp' else coalesce(network,'tcp_udp') end, coalesce(generation,1), coalesce(ordinal,0), port, coalesce(state,'active'), coalesce(policy_revision,0), created_at, updated_at from proxy_path_port_allocations_legacy`,
		`drop table proxy_path_port_allocations_legacy`,
		`create index idx_proxy_path_port_allocations_server on proxy_path_port_allocations(server_id)`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("proxy_path_port_allocations rebuild: %w", err)
		}
	}
	var after int
	if err := tx.QueryRowContext(ctx, `select count(*) from proxy_path_port_allocations`).Scan(&after); err != nil {
		return err
	}
	if after != before {
		return fmt.Errorf("proxy_path_port_allocations rebuild changed row count from %d to %d", before, after)
	}
	generation, err = s.proxyPathPortAllocationGenerationKeyPresentTx(ctx, tx)
	if err != nil {
		return err
	}
	if !generation {
		return errors.New("proxy_path_port_allocations rebuild did not produce the generation unique key")
	}
	return tx.Commit()
}

// ensureNullablePortForwardTargetServer upgrades the previous server-to-server
// model so an independent forward may terminate at an explicit address.
func (s *Store) ensureNullablePortForwardTargetServer(ctx context.Context) error {
	var notNull int
	if err := s.db.QueryRowContext(ctx, `select "notnull" from pragma_table_info('port_forwards') where name='target_server_id'`).Scan(&notNull); err != nil {
		return err
	}
	if notNull == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`create table port_forwards_nullable_target (id integer primary key autoincrement, name text not null, source_server_id integer not null references servers(id) on delete cascade, target_server_id integer references servers(id) on delete cascade, listen_ip text not null default '', listen_port integer not null, target_address text not null default '', target_port integer not null, protocol text not null default 'tcp', backend text not null default 'auto', probe_mode text not null default 'apply', probe_interval_seconds integer not null default 300, sample_rate real not null default 0, priority integer not null default 100, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null)`,
		`insert into port_forwards_nullable_target(id,name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,backend,probe_mode,probe_interval_seconds,sample_rate,priority,config_json,enabled,created_at,updated_at) select id,name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,backend,probe_mode,probe_interval_seconds,sample_rate,priority,config_json,enabled,created_at,updated_at from port_forwards`,
		`drop table port_forwards`,
		`alter table port_forwards_nullable_target rename to port_forwards`,
		`create index idx_port_forwards_source on port_forwards(source_server_id, enabled, priority)`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("migrate nullable port forward target: %w", err)
		}
	}
	return tx.Commit()
}

// migratePortForwardRealmOnlyBackend collapses the former auto/nft/builtin
// backend choice onto Realm, drops the sampling column the removed builtin data
// path fed, and releases the loopback ports the removed trusted-forward inner
// listeners held.
func (s *Store) migratePortForwardRealmOnlyBackend(ctx context.Context) error {
	var sampleRate int
	if err := s.db.QueryRowContext(ctx, `select count(*) from pragma_table_info('port_forwards') where name='sample_rate'`).Scan(&sampleRate); err != nil {
		return err
	}
	var legacyBackends int
	if err := s.db.QueryRowContext(ctx, `select count(*) from port_forwards where backend<>'realm' or probe_mode not in ('never','apply','periodic')`).Scan(&legacyBackends); err != nil {
		return err
	}
	var staleAllocations int
	if err := s.db.QueryRowContext(ctx, `select count(*) from proxy_path_port_allocations where kind='trusted_forward_inner'`).Scan(&staleAllocations); err != nil {
		return err
	}
	if sampleRate == 0 && legacyBackends == 0 && staleAllocations == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statements := []string{
		`create table port_forwards_realm_only (id integer primary key autoincrement, name text not null, source_server_id integer not null references servers(id) on delete cascade, target_server_id integer references servers(id) on delete cascade, listen_ip text not null default '', listen_port integer not null, target_address text not null default '', target_port integer not null, protocol text not null default 'tcp', backend text not null default 'realm', probe_mode text not null default 'apply', probe_interval_seconds integer not null default 300, priority integer not null default 100, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null, check(backend='realm'), check(probe_mode in ('never','apply','periodic')))`,
		`insert into port_forwards_realm_only(id,name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,backend,probe_mode,probe_interval_seconds,priority,config_json,enabled,created_at,updated_at) select id,name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,'realm', case when probe_mode in ('sampled','periodic_sampled') then 'periodic' when probe_mode in ('never','apply','periodic') then probe_mode else 'apply' end, probe_interval_seconds,priority,config_json,enabled,created_at,updated_at from port_forwards`,
		`drop table port_forwards`,
		`alter table port_forwards_realm_only rename to port_forwards`,
		`create index if not exists idx_port_forwards_source on port_forwards(source_server_id, enabled, priority)`,
		`delete from proxy_path_port_allocations where kind='trusted_forward_inner'`,
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("migrate port forwards to realm-only backend: %w", err)
		}
	}
	return tx.Commit()
}

// migratePortForwardClusters adds cluster_mode, cluster_config_json, and
// cluster_state_json columns to existing port_forwards tables so single-target
// forwards keep working as cluster_mode='single' without recreating the table.
func (s *Store) migratePortForwardClusters(ctx context.Context) error {
	for _, migration := range []struct {
		column string
		sql    string
	}{
		{"cluster_mode", `alter table port_forwards add column cluster_mode text not null default 'single'`},
		{"cluster_config_json", `alter table port_forwards add column cluster_config_json text not null default '{}'`},
		{"cluster_state_json", `alter table port_forwards add column cluster_state_json text not null default '{}'`},
	} {
		if err := s.ensureColumn(ctx, "port_forwards", migration.column, migration.sql); err != nil {
			return err
		}
	}
	return nil
}

// proxyPathPortAllocationLegacyKeyPresent reports whether the table still
// carries the pre-generation unique index (kind, scope_key, server_id). Such a
// database cannot hold two generations of one owner and must be rebuilt before
// the ledger can save a preparing row beside an active one.
func (s *Store) proxyPathPortAllocationLegacyKeyPresent(ctx context.Context) (bool, error) {
	columns, err := s.proxyPathPortAllocationUniqueKeyColumns(ctx)
	if err != nil {
		return false, err
	}
	return len(columns) == 3 && columns[0] == "kind" && columns[1] == "scope_key" && columns[2] == "server_id", nil
}

// proxyPathPortAllocationGenerationKeyPresent reports whether the table uses
// the generation-aware unique index (kind, scope_key, server_id, generation,
// ordinal) that allows one logical owner to hold several generations at once.
func (s *Store) proxyPathPortAllocationGenerationKeyPresent(ctx context.Context) (bool, error) {
	columns, err := s.proxyPathPortAllocationUniqueKeyColumns(ctx)
	if err != nil {
		return false, err
	}
	return len(columns) == 5 && columns[0] == "kind" && columns[1] == "scope_key" && columns[2] == "server_id" && columns[3] == "generation" && columns[4] == "ordinal", nil
}

// proxyPathPortAllocationUniqueKeyColumns returns the columns of the widest
// unique auto index on the allocation table. A rebuilt table has exactly one
// (the generation key); a legacy table has the three-field key.
func (s *Store) proxyPathPortAllocationUniqueKeyColumns(ctx context.Context) ([]string, error) {
	return s.proxyPathPortAllocationUniqueKeyColumnsTx(ctx, nil)
}

func (s *Store) proxyPathPortAllocationUniqueKeyColumnsTx(ctx context.Context, tx *sql.Tx) ([]string, error) {
	var queryer interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	} = s.db
	if tx != nil {
		queryer = tx
	}
	rows, err := queryer.QueryContext(ctx, `select name from pragma_index_list('proxy_path_port_allocations') where "unique"=1 and origin='u'`)
	if err != nil {
		return nil, err
	}
	var indexes []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		indexes = append(indexes, name)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	best := []string{}
	for _, index := range indexes {
		columns, err := s.proxyPathPortAllocationIndexColumns(ctx, queryer, index)
		if err != nil {
			return nil, err
		}
		if len(columns) > len(best) {
			best = columns
		}
	}
	return best, nil
}

func (s *Store) proxyPathPortAllocationIndexColumns(ctx context.Context, queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, index string) ([]string, error) {
	rows, err := queryer.QueryContext(ctx, `select name from pragma_index_info(?) order by seqno`, index)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			return nil, err
		}
		columns = append(columns, column)
	}
	return columns, rows.Err()
}

func (s *Store) proxyPathPortAllocationGenerationKeyPresentTx(ctx context.Context, tx *sql.Tx) (bool, error) {
	columns, err := s.proxyPathPortAllocationUniqueKeyColumnsTx(ctx, tx)
	if err != nil {
		return false, err
	}
	return len(columns) == 5 && columns[0] == "kind" && columns[1] == "scope_key" && columns[2] == "server_id" && columns[3] == "generation" && columns[4] == "ordinal", nil
}

// ensureProxyPathStepPositions compacts each path's positions to a dense 1..N
// sequence and then enforces uniqueness. Position is the only ordering source
// for an ordered chain, so a duplicate would make every consumer fall back to
// its (position, id) tie-break and would collide the synthetic resource IDs
// derived from position.
func (s *Store) ensureProxyPathStepPositions(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `select id,path_id from proxy_path_steps order by path_id asc,position asc,id asc`)
	if err != nil {
		return err
	}
	type ordered struct {
		id     int64
		pathID int64
	}
	items := []ordered{}
	for rows.Next() {
		var item ordered
		if err := rows.Scan(&item.id, &item.pathID); err != nil {
			return errors.Join(err, rows.Close())
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	// Shift every row out of the target range first so the rewrite cannot trip
	// the unique index halfway through.
	if _, err := tx.ExecContext(ctx, `update proxy_path_steps set position=-position where position>0`); err != nil {
		return err
	}
	next := map[int64]int{}
	for _, item := range items {
		next[item.pathID]++
		if _, err := tx.ExecContext(ctx, `update proxy_path_steps set position=? where id=?`, next[item.pathID], item.id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `create unique index if not exists idx_proxy_path_steps_position on proxy_path_steps(path_id,position)`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ensureColumn(ctx context.Context, table, column, alterSQL string) error {
	_, err := s.ensureColumnAdded(ctx, table, column, alterSQL)
	return err
}

func (s *Store) ensureColumnAdded(ctx context.Context, table, column, alterSQL string) (bool, error) {
	var tableCount int
	if err := s.db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='table' and name=?`, table).Scan(&tableCount); err != nil {
		return false, err
	}
	if tableCount == 0 {
		return false, nil
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `select count(*) from pragma_table_info(?) where name=?`, table, column).Scan(&count); err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}
	if _, err := s.db.ExecContext(ctx, alterSQL); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) migrateRoutingRuleScopes(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	columns := []struct {
		name string
		sql  string
	}{
		{"dns_resolver", `alter table routing_rules add column dns_resolver text not null default ''`},
	}
	for _, column := range columns {
		var count int
		if err := tx.QueryRowContext(ctx, `select count(*) from pragma_table_info('routing_rules') where name=?`, column.name).Scan(&count); err != nil {
			return err
		}
		if count == 0 {
			if _, err := tx.ExecContext(ctx, column.sql); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `update routing_rules set scope='server',match_source='inline',proxy_path_id=null,stage_step_id=null,rule_set_id=null where scope is null or trim(scope)=''`); err != nil {
		return err
	}
	return tx.Commit()
}

// dropColumn removes a column once. SQLite refuses to drop a column any
// trigger body mentions, and the revision triggers now read the columns that
// map a changed row to the servers it affects, so the managed triggers are
// dropped first and reinstalled from the current definitions afterwards.
func (s *Store) dropColumn(ctx context.Context, table, column, alterSQL string) error {
	var count int
	if err := s.db.QueryRowContext(ctx, `select count(*) from pragma_table_info(?) where name=?`, table, column).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	if err := s.dropTriggersReferencingTable(ctx, table); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, alterSQL); err != nil {
		return err
	}
	return s.migrateManagedRevisionTriggers(ctx)
}

func (s *Store) resetLegacyDNSSchema(ctx context.Context) error {
	legacy, err := s.legacyDNSSchemaPresent(ctx)
	if err != nil {
		return err
	}
	if !legacy {
		return nil
	}
	// DNS storage is intentionally destructive. The project has no supported
	// migration from dns_profiles; a development database is rebuilt instead.
	for _, stmt := range []string{"drop table if exists dns_benchmark_results", "drop table if exists dns_benchmark_runs", "drop table if exists server_dns_policies", "drop table if exists dns_profiles", "drop table if exists dns_lists"} {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) legacyDNSSchemaPresent(ctx context.Context) (bool, error) {
	var profilesExists int
	if err := s.db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='table' and name='dns_profiles'`).Scan(&profilesExists); err != nil {
		return false, err
	}
	legacyResults := false
	var resultsExists int
	if err := s.db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='table' and name='dns_benchmark_results'`).Scan(&resultsExists); err != nil {
		return false, err
	}
	if resultsExists > 0 {
		var resultColumns int
		if err := s.db.QueryRowContext(ctx, `select count(*) from pragma_table_info('dns_benchmark_results') where name='report_id'`).Scan(&resultColumns); err == nil {
			legacyResults = resultColumns == 0
		}
	}
	return profilesExists != 0 || legacyResults, nil
}

func (s *Store) ensureDefaultDNSLists(ctx context.Context) error {
	ts := now()
	defaults := []struct {
		name       string
		kind       model.DNSListKind
		candidates []model.DNSCandidate
	}{
		{
			name: "默认加密 DNS",
			kind: model.DNSListEncrypted,
			candidates: []model.DNSCandidate{
				{Tag: "cloudflare-doh", Transport: model.DNSTransportDoH, Server: "cloudflare-dns.com", Port: 443, Path: "/dns-query", TLSName: "cloudflare-dns.com"},
				{Tag: "google-dot", Transport: model.DNSTransportDoT, Server: "dns.google", Port: 853, TLSName: "dns.google"},
				{Tag: "quad9-doq", Transport: model.DNSTransportDoQ, Server: "dns.quad9.net", Port: 853, TLSName: "dns.quad9.net"},
			},
		},
		{
			name: "默认底层 DNS",
			kind: model.DNSListBootstrap,
			candidates: []model.DNSCandidate{
				{Tag: "cloudflare-udp", Transport: model.DNSTransportUDP, Server: "1.1.1.1", Port: 53},
				{Tag: "google-tcp", Transport: model.DNSTransportTCP, Server: "8.8.8.8", Port: 53},
				{Tag: "quad9-udp", Transport: model.DNSTransportUDP, Server: "9.9.9.9", Port: 53},
				{Tag: "cloudflare-udp-v6", Transport: model.DNSTransportUDP, Server: "2606:4700:4700::1111", Port: 53},
				{Tag: "google-tcp-v6", Transport: model.DNSTransportTCP, Server: "2001:4860:4860::8888", Port: 53},
				{Tag: "quad9-udp-v6", Transport: model.DNSTransportUDP, Server: "2620:fe::fe", Port: 53},
			},
		},
	}
	for _, item := range defaults {
		encoded, err := json.Marshal(item.candidates)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `insert into dns_lists(name,kind,revision,candidates_json,enabled,protected,created_at,updated_at)
			select ?,?,1,?,1,1,?,? where not exists(select 1 from dns_lists where kind=? and protected=1)`, item.name, item.kind, string(encoded), ts, ts, item.kind); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ensureBuiltinUserGroups(ctx context.Context) error {
	ts := now()
	if _, err := s.db.ExecContext(ctx, `insert into user_groups(name,description,role,system_key,enabled,created_at,updated_at)
		select '管理员组','系统管理员账号；该分组不可删除。','admin',?,1,?,?
		where not exists(select 1 from user_groups where system_key=?)`, UserGroupSystemAdmins, ts, ts, UserGroupSystemAdmins); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `insert into user_groups(name,description,role,system_key,enabled,created_at,updated_at)
		select '普通用户组','普通用户默认分组，不包含后台管理权限。','viewer',?,1,?,?
		where not exists(select 1 from user_groups where system_key=?)`, UserGroupSystemUsers, ts, ts, UserGroupSystemUsers); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `update user_groups set role='admin',enabled=1,updated_at=? where system_key=? and (role<>'admin' or enabled<>1)`, ts, UserGroupSystemAdmins); err != nil {
		return err
	}
	var adminID int64
	if err := s.db.QueryRowContext(ctx, `select id from users where role='admin' order by id limit 1`).Scan(&adminID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if adminID != 0 {
		if err := s.SetBootstrapAdmin(ctx, adminID); err != nil {
			return err
		}
		if err := s.AssignUserToBuiltinGroup(ctx, adminID, UserGroupSystemAdmins); err != nil {
			return err
		}
	}
	_, err := s.db.ExecContext(ctx, `insert into user_group_members(group_id,user_id,enabled,created_at,updated_at)
		select g.id,u.id,1,?,? from users u join user_groups g on g.system_key=?
		where u.role<>'admin' and u.role<>'none' and not exists(select 1 from user_group_members m where m.user_id=u.id)`, ts, ts, UserGroupSystemUsers)
	return err
}

func (s *Store) SetBootstrapAdmin(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?) on conflict(key) do nothing`, bootstrapAdminSetting, fmt.Sprint(userID), now())
	return err
}

func (s *Store) BootstrapAdminUserID(ctx context.Context) (int64, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `select value from app_settings where key=?`, bootstrapAdminSetting).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	id, convErr := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if convErr != nil || id <= 0 {
		return 0, nil
	}
	return id, nil
}

func (s *Store) IsBootstrapAdmin(ctx context.Context, userID int64) (bool, error) {
	id, err := s.BootstrapAdminUserID(ctx)
	if err != nil {
		return false, err
	}
	return id > 0 && id == userID, nil
}

func (s *Store) AssignUserToBuiltinGroup(ctx context.Context, userID int64, systemKey string) error {
	var groupID int64
	if err := s.db.QueryRowContext(ctx, `select id from user_groups where system_key=?`, systemKey).Scan(&groupID); err != nil {
		return err
	}
	v := &model.UserGroupMember{GroupID: groupID, UserID: userID, Enabled: true}
	return s.CreateUserGroupMember(ctx, v)
}

func (s *Store) EffectiveUserRole(ctx context.Context, user model.User) (model.Role, error) {
	role := user.Role
	rows, err := s.db.QueryContext(ctx, `select g.role from user_groups g join user_group_members m on m.group_id=g.id where m.user_id=? and m.enabled=1 and g.enabled=1`, user.ID)
	if err != nil {
		return role, err
	}
	defer rows.Close()
	rank := map[model.Role]int{model.RoleNone: 0, model.RoleViewer: 1, model.RoleOperator: 2, model.RoleAdmin: 3}
	for rows.Next() {
		var candidate model.Role
		if err := rows.Scan(&candidate); err != nil {
			return role, err
		}
		if rank[candidate] > rank[role] {
			role = candidate
		}
	}
	return role, rows.Err()
}

func (s *Store) ListSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `select key,value from app_settings order by key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	return out, rows.Err()
}

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `select value from app_settings where key=?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// GetSettingPair reads both values from the same database snapshot.
func (s *Store) GetSettingPair(ctx context.Context, first, second string) (string, string, error) {
	var a, b string
	err := s.db.QueryRowContext(ctx, `select
		coalesce((select value from app_settings where key=?), ''),
		coalesce((select value from app_settings where key=?), '')`, first, second).Scan(&a, &b)
	return a, b, err
}

func (s *Store) SetSettingIfAbsent(ctx context.Context, key, value string) (string, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?) on conflict(key) do nothing`, key, value, now)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.settingsRevision.Add(1)
	}
	return s.GetSetting(ctx, key)
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if key == ProxyDSCPGlobalSetting {
		return s.SetSettings(ctx, map[string]string{key: value})
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?) on conflict(key) do update set value=excluded.value, updated_at=excluded.updated_at`, key, value, now)
	if err == nil {
		s.settingsRevision.Add(1)
	}
	return err
}

// guardedConfigTaskTypesSQL lists the task types an Agent runs behind its
// monotonic applied-version watermark. Only these belong to the config version
// sequence: probe and benchmark tasks store unrelated correlation values in the
// same column, and letting those into the floor drags the sequence onto a
// foreign scale that no longer means anything.
func guardedConfigTaskTypesSQL() string {
	return `'` + model.AgentTaskTypeApplyDeployment + `','` + model.AgentTaskTypeApplyCoreConfig + `'`
}

// NextConfigVersion allocates one process- and database-wide monotonic version.
// A single UPSERT keeps concurrent deployment and core-refresh requests from
// reusing a version, while the task-table floor handles databases created by
// older builds that did not persist the sequence setting.
func (s *Store) NextConfigVersion(ctx context.Context) (int64, error) {
	candidate := time.Now().UnixMilli()
	var raw string
	err := s.db.WriteQueryRowContext(ctx, `insert into app_settings(key,value,updated_at)
		values(?,cast(max(?,coalesce((select max(config_version)+1 from agent_tasks where config_version>0 and type in (`+guardedConfigTaskTypesSQL()+`)),?)) as text),?)
		on conflict(key) do update set
			value=cast(max(cast(app_settings.value as integer)+1,cast(excluded.value as integer)) as text),
			updated_at=excluded.updated_at
		returning value`, configVersionSetting, candidate, candidate, now()).Scan(&raw)
	if err != nil {
		return 0, err
	}
	version, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || version <= 0 {
		return 0, fmt.Errorf("invalid allocated config version %q", raw)
	}
	return version, nil
}

// SetSettings applies related runtime settings as one durable state change.
func (s *Store) SetSettings(ctx context.Context, values map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for key, value := range values {
		if key == ProxyDSCPGlobalSetting {
			if err := setGlobalProxyDSCPTx(ctx, tx, value); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?) on conflict(key) do update set value=excluded.value, updated_at=excluded.updated_at`, key, value, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.settingsRevision.Add(1)
	return nil
}

// SettingsRevision returns the process-local settings mutation counter. The
// Controller settings snapshot is valid while this value is unchanged.
func (s *Store) SettingsRevision() int64 {
	return s.settingsRevision.Load()
}

func (s *Store) CheckIntegrity(ctx context.Context) error {
	var integrity string
	if err := s.db.QueryRowContext(ctx, `pragma integrity_check`).Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return fmt.Errorf("SQLite integrity check failed: %s", integrity)
	}
	rows, err := s.db.QueryContext(ctx, `pragma foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("SQLite foreign key check failed")
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if s.historyPath != "" || s.history != nil {
		history, err := s.historyDB()
		if err != nil {
			return err
		}
		var historyIntegrity string
		if err := history.QueryRowContext(ctx, `pragma integrity_check`).Scan(&historyIntegrity); err != nil {
			return err
		}
		if historyIntegrity != "ok" {
			return fmt.Errorf("history SQLite integrity check failed: %s", historyIntegrity)
		}
	}
	return nil
}

func normalizeTrafficResetMode(mode string) string {
	switch strings.TrimSpace(strings.ToLower(mode)) {
	case "month_day", "day", "custom_day":
		return "month_day"
	default:
		return "monthly"
	}
}

func normalizeTrafficResetDay(day int) int {
	if day < 1 {
		return 1
	}
	if day > 31 {
		return 31
	}
	return day
}

func (s *Store) AllowRate(ctx context.Context, keyHash string, limit int, window time.Duration, maxEntries int) (allowed bool, err error) {
	if strings.TrimSpace(keyHash) == "" || limit <= 0 || window <= 0 {
		return true, nil
	}
	if maxEntries < 1 {
		maxEntries = 1
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `begin immediate`); err != nil {
		return false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `rollback`)
		}
	}()
	nowTime := time.Now().UTC()
	nowValue := nowTime.Format(time.RFC3339Nano)
	var startValue string
	var count int
	err = conn.QueryRowContext(ctx, `select window_start,count from rate_limits where key_hash=?`, keyHash).Scan(&startValue, &count)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := conn.ExecContext(ctx, `delete from rate_limits where updated_at < ?`, nowTime.Add(-4*window).Format(time.RFC3339Nano)); err != nil {
			return false, err
		}
		var entries int
		if err := conn.QueryRowContext(ctx, `select count(*) from rate_limits`).Scan(&entries); err != nil {
			return false, err
		}
		if entries >= maxEntries {
			if _, err := conn.ExecContext(ctx, `commit`); err != nil {
				return false, err
			}
			committed = true
			return false, nil
		}
		if _, err := conn.ExecContext(ctx, `insert into rate_limits(key_hash,window_start,count,updated_at) values(?,?,1,?)`, keyHash, nowValue, nowValue); err != nil {
			return false, err
		}
		allowed = true
	case err != nil:
		return false, err
	default:
		start, parseErr := time.Parse(time.RFC3339Nano, startValue)
		if parseErr != nil || nowTime.Sub(start) >= window {
			if _, err := conn.ExecContext(ctx, `update rate_limits set window_start=?,count=1,updated_at=? where key_hash=?`, nowValue, nowValue, keyHash); err != nil {
				return false, err
			}
			allowed = true
		} else if count >= limit {
			allowed = false
		} else {
			if _, err := conn.ExecContext(ctx, `update rate_limits set count=count+1,updated_at=? where key_hash=?`, nowValue, keyHash); err != nil {
				return false, err
			}
			allowed = true
		}
	}
	if _, err := conn.ExecContext(ctx, `commit`); err != nil {
		return false, err
	}
	committed = true
	return allowed, nil
}

// BootstrapAdmin atomically creates the first administrator and records its
// immutable bootstrap identity. The immediate transaction serializes this
// decision across controller processes sharing the same SQLite database.
func (s *Store) BootstrapAdmin(ctx context.Context, u *model.User) (created bool, err error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `begin immediate`); err != nil {
		return false, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `rollback`)
		}
	}()

	var count int
	if err := conn.QueryRowContext(ctx, `select count(*) from users where role='admin'`).Scan(&count); err != nil {
		return false, err
	}
	if count != 0 {
		return false, nil
	}

	ts := now()
	u.LegacyProxyEnabled = true
	res, err := conn.ExecContext(ctx, `insert into users(username,nickname,password_hash,session_version,role,status,proxy_uuid,proxy_password,speed_limit_mbps,traffic_limit_bytes,traffic_used_bytes,traffic_reset_mode,traffic_reset_day,subscription_token,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, u.Username, u.Nickname, u.PasswordHash, u.SessionVersion, model.RoleAdmin, u.Status, u.ProxyUUID, u.ProxyPassword, u.SpeedLimitMbps, u.TrafficLimitBytes, u.TrafficUsedBytes, normalizeTrafficResetMode(u.TrafficResetMode), normalizeTrafficResetDay(u.TrafficResetDay), nullEmpty(u.SubscriptionToken), ts, ts)
	if err != nil {
		return false, err
	}
	u.ID, err = res.LastInsertId()
	if err != nil {
		return false, err
	}
	u.Role = model.RoleAdmin
	u.CreatedAt = parseTime(ts)
	u.UpdatedAt = u.CreatedAt
	if _, err := conn.ExecContext(ctx, `insert into subscription_token_policies(user_id,burn_after_read,burned_at,updated_at) values(?,?,?,?)`, u.ID, boolInt(u.SubscriptionBurnAfterRead), timePtrString(u.SubscriptionBurnedAt), ts); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, `insert into subscription_age_keys(user_id,enabled,public_key,updated_at) values(?,?,?,?)`, u.ID, boolInt(u.SubscriptionAgeEnabled), strings.TrimSpace(u.SubscriptionAgePublicKey), ts); err != nil {
		return false, err
	}
	if u.SSHRandomID, err = assignSSHUserAlias(ctx, conn, u.ID, ts); err != nil {
		return false, err
	}
	if err := ensureNodeWorkspaceDefaultsForUser(ctx, conn, u.ID, ts); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?) on conflict(key) do update set value=excluded.value,updated_at=excluded.updated_at`, bootstrapAdminSetting, fmt.Sprint(u.ID), ts); err != nil {
		return false, err
	}
	var groupID int64
	if err := conn.QueryRowContext(ctx, `select id from user_groups where system_key=?`, UserGroupSystemAdmins).Scan(&groupID); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, `insert into user_group_members(group_id,user_id,enabled,created_at,updated_at) values(?,?,?,?,?)`, groupID, u.ID, 1, ts, ts); err != nil {
		return false, err
	}
	if _, err := conn.ExecContext(ctx, `commit`); err != nil {
		return false, err
	}
	committed = true
	s.settingsRevision.Add(1)
	return true, nil
}

func (s *Store) CreateUser(ctx context.Context, u *model.User) error {
	ts := now()
	if !u.LegacyProxyEnabledSet {
		u.LegacyProxyEnabled = true
	}
	u.CreatedAt = parseTime(ts)
	u.UpdatedAt = u.CreatedAt
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `insert into users(username,nickname,password_hash,session_version,role,status,proxy_uuid,proxy_password,speed_limit_mbps,traffic_limit_bytes,traffic_used_bytes,traffic_reset_mode,traffic_reset_day,subscription_token,device_limit,legacy_proxy_enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, u.Username, u.Nickname, u.PasswordHash, u.SessionVersion, u.Role, u.Status, u.ProxyUUID, u.ProxyPassword, u.SpeedLimitMbps, u.TrafficLimitBytes, u.TrafficUsedBytes, normalizeTrafficResetMode(u.TrafficResetMode), normalizeTrafficResetDay(u.TrafficResetDay), nullEmpty(u.SubscriptionToken), u.DeviceLimit, boolInt(u.LegacyProxyEnabled), ts, ts)
	if err != nil {
		return err
	}
	u.ID, _ = res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `insert into subscription_token_policies(user_id,burn_after_read,burned_at,updated_at) values(?,?,?,?)`, u.ID, boolInt(u.SubscriptionBurnAfterRead), timePtrString(u.SubscriptionBurnedAt), ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into subscription_age_keys(user_id,enabled,public_key,updated_at) values(?,?,?,?)`, u.ID, boolInt(u.SubscriptionAgeEnabled), strings.TrimSpace(u.SubscriptionAgePublicKey), ts); err != nil {
		return err
	}
	if u.SSHRandomID, err = assignSSHUserAlias(ctx, tx, u.ID, ts); err != nil {
		return err
	}
	if err := ensureNodeWorkspaceDefaultsForUser(ctx, tx, u.ID, ts); err != nil {
		return err
	}
	return tx.Commit()
}

type sshAliasExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func assignSSHUserAlias(ctx context.Context, exec sshAliasExecutor, userID int64, createdAt string) (string, error) {
	const firstID int64 = 100_000_000_000
	span := big.NewInt(900_000_000_000)
	for attempt := 0; attempt < 32; attempt++ {
		value, err := rand.Int(rand.Reader, span)
		if err != nil {
			return "", err
		}
		alias := strconv.FormatInt(firstID+value.Int64(), 10)
		if _, err := exec.ExecContext(ctx, `insert into ssh_user_aliases(user_id,random_id,created_at) values(?,?,?)`, userID, alias, createdAt); err == nil {
			return alias, nil
		} else if !strings.Contains(strings.ToLower(err.Error()), "unique") {
			return "", err
		}
	}
	return "", errors.New("could not allocate a unique SSH user alias")
}

func (s *Store) ensureSSHUserAliases(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `select id from users where not exists(select 1 from ssh_user_aliases where user_id=users.id) order by id`)
	if err != nil {
		return err
	}
	var userIDs []int64
	for rows.Next() {
		var userID int64
		if err := rows.Scan(&userID); err != nil {
			return errors.Join(err, rows.Close())
		}
		userIDs = append(userIDs, userID)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, userID := range userIDs {
		if _, err := assignSSHUserAlias(ctx, tx, userID, now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateUser(ctx context.Context, u *model.User) error {
	u.UpdatedAt = time.Now().UTC()
	ts := u.UpdatedAt.Format(time.RFC3339Nano)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `update users set username=?, nickname=?, password_hash=coalesce(nullif(?,''),password_hash), role=?, status=?, proxy_uuid=?, proxy_password=?, speed_limit_mbps=?, traffic_limit_bytes=?, traffic_used_bytes=?, traffic_reset_mode=?, traffic_reset_day=?, subscription_token=?, device_limit=?, legacy_proxy_enabled=?, updated_at=? where id=?`, u.Username, u.Nickname, u.PasswordHash, u.Role, u.Status, u.ProxyUUID, u.ProxyPassword, u.SpeedLimitMbps, u.TrafficLimitBytes, u.TrafficUsedBytes, normalizeTrafficResetMode(u.TrafficResetMode), normalizeTrafficResetDay(u.TrafficResetDay), nullEmpty(u.SubscriptionToken), u.DeviceLimit, boolInt(u.LegacyProxyEnabled), ts, u.ID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `insert into subscription_token_policies(user_id,burn_after_read,burned_at,updated_at) values(?,?,?,?) on conflict(user_id) do update set burn_after_read=excluded.burn_after_read,burned_at=excluded.burned_at,updated_at=excluded.updated_at`, u.ID, boolInt(u.SubscriptionBurnAfterRead), timePtrString(u.SubscriptionBurnedAt), ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into subscription_age_keys(user_id,enabled,public_key,updated_at) values(?,?,?,?) on conflict(user_id) do update set enabled=excluded.enabled,public_key=excluded.public_key,updated_at=excluded.updated_at`, u.ID, boolInt(u.SubscriptionAgeEnabled), strings.TrimSpace(u.SubscriptionAgePublicKey), ts); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) BumpSessionVersion(ctx context.Context, userID int64) (int64, error) {
	ts := now()
	res, err := s.db.ExecContext(ctx, `update users set session_version=coalesce(session_version,0)+1, updated_at=? where id=?`, ts, userID)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, sql.ErrNoRows
	}
	var version int64
	if err := s.db.QueryRowContext(ctx, `select coalesce(session_version,0) from users where id=?`, userID).Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

func (s *Store) RotateUserProxyIdentity(ctx context.Context, userID int64, proxyUUID, proxyPassword string) error {
	if userID <= 0 || strings.TrimSpace(proxyUUID) == "" || strings.TrimSpace(proxyPassword) == "" {
		return errors.New("invalid proxy identity")
	}
	ts := now()
	res, err := s.db.ExecContext(ctx, `update users set proxy_uuid=?, proxy_password=?, updated_at=? where id=?`, strings.TrimSpace(proxyUUID), strings.TrimSpace(proxyPassword), ts, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdateUserSubscriptionToken(ctx context.Context, userID int64, token string) error {
	ts := now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `update users set subscription_token=?, updated_at=? where id=?`, nullEmpty(token), ts, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `insert into subscription_token_policies(user_id,burn_after_read,burned_at,updated_at) values(?,0,null,?) on conflict(user_id) do update set burned_at=null,updated_at=excluded.updated_at`, userID, ts); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetUserSubscriptionBurnAfterRead(ctx context.Context, userID int64, enabled bool) error {
	ts := now()
	res, err := s.db.ExecContext(ctx, `insert into subscription_token_policies(user_id,burn_after_read,burned_at,updated_at)
		select id,?,null,? from users where id=?
		on conflict(user_id) do update set burn_after_read=excluded.burn_after_read,updated_at=excluded.updated_at`, boolInt(enabled), ts, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) CreateOneTimeSubscriptionToken(ctx context.Context, userID int64, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("subscription token required")
	}
	res, err := s.db.ExecContext(ctx, `insert into subscription_one_time_tokens(token,user_id,created_at)
		select ?,id,? from users
		where id=? and status='active' and not exists(select 1 from users where subscription_token=?)`, token, now(), userID, token)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteOneTimeSubscriptionTokensForUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from subscription_one_time_tokens where user_id=?`, userID)
	return err
}

// ConsumeSubscriptionToken atomically invalidates a one-time token. Persistent
// tokens are only revalidated and remain unchanged.
func (s *Store) ConsumeSubscriptionToken(ctx context.Context, userID int64, token string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `delete from subscription_one_time_tokens
		where token=? and user_id=? and exists(select 1 from users where id=? and status='active')`, token, userID, userID)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n == 1 {
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	var burnAfterRead int
	var burnedAt sql.NullString
	err = tx.QueryRowContext(ctx, `select coalesce(p.burn_after_read,0),p.burned_at
		from users u left join subscription_token_policies p on p.user_id=u.id
		where u.id=? and u.subscription_token=? and u.status='active'`, userID, token).Scan(&burnAfterRead, &burnedAt)
	if err != nil {
		return false, err
	}
	if burnAfterRead == 0 {
		return false, tx.Commit()
	}
	if burnedAt.Valid {
		return false, sql.ErrNoRows
	}
	ts := now()
	res, err = tx.ExecContext(ctx, `update subscription_token_policies set burned_at=?,updated_at=? where user_id=? and burn_after_read=1 and burned_at is null`, ts, ts, userID)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n != 1 {
		return false, sql.ErrNoRows
	}
	res, err = tx.ExecContext(ctx, `update users set subscription_token=null,updated_at=? where id=? and subscription_token=? and status='active'`, ts, userID, token)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return false, err
	} else if n != 1 {
		return false, sql.ErrNoRows
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) DeleteSubscriptionTokenPolicyForUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from subscription_token_policies where user_id=?`, userID)
	return err
}

func (s *Store) SetUserSubscriptionAge(ctx context.Context, userID int64, enabled bool, publicKey string) error {
	publicKey = strings.TrimSpace(publicKey)
	res, err := s.db.ExecContext(ctx, `insert into subscription_age_keys(user_id,enabled,public_key,updated_at)
		select id,?,?,? from users where id=?
		on conflict(user_id) do update set enabled=excluded.enabled,public_key=excluded.public_key,updated_at=excluded.updated_at`, boolInt(enabled), publicKey, now(), userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteSubscriptionAgeForUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from subscription_age_keys where user_id=?`, userID)
	return err
}

func (s *Store) Delete(ctx context.Context, table string, id int64) error {
	query, ok := deleteSQLForTable(table)
	if !ok {
		return errors.New("invalid table")
	}
	if table == "users" {
		if err := s.deleteUserCoreTx(ctx, query, id); err != nil {
			return err
		}
		if err := s.deleteUserAuditHistory(ctx, id); err != nil {
			log.Printf("queue history cleanup for deleted user %d: %v", id, err)
			if queueErr := s.QueueHistoryCleanup(ctx, "user", id); queueErr != nil {
				return queueErr
			}
		}
		return nil
	}
	if _, err := s.db.ExecContext(ctx, query, id); err != nil {
		return err
	}
	if table == "inbounds" || table == "external_outbounds" {
		s.nodeMetadataRevision.Add(1)
	}
	if table == "inbounds" || table == "proxy_paths" {
		kind := "inbound"
		column := "inbound_id"
		if table == "proxy_paths" {
			kind = "proxy_path"
			column = "path_id"
		}
		history, err := s.historyDB()
		if err != nil {
			if queueErr := s.QueueHistoryCleanup(ctx, kind, id); queueErr != nil {
				return queueErr
			}
			return nil
		}
		if _, err := history.ExecContext(ctx, `update connection_audit_reports set `+column+`=null where `+column+`=?`, id); err != nil {
			if queueErr := s.QueueHistoryCleanup(ctx, kind, id); queueErr != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) deleteUserCoreTx(ctx context.Context, deleteQuery string, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var principalIDs, profileIDs []string
	seenPrincipal := map[string]struct{}{}
	seenProfile := map[string]struct{}{}
	rows, err := tx.QueryContext(ctx, `select principal_id,approval_profile_id from oauth_grants where user_id=?`, userID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var principalID, profileID string
		if err := rows.Scan(&principalID, &profileID); err != nil {
			return errors.Join(err, rows.Close())
		}
		if principalID != "" {
			if _, ok := seenPrincipal[principalID]; !ok {
				seenPrincipal[principalID] = struct{}{}
				principalIDs = append(principalIDs, principalID)
			}
		}
		if profileID != "" {
			if _, ok := seenProfile[profileID]; !ok {
				seenProfile[profileID] = struct{}{}
				profileIDs = append(profileIDs, profileID)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	pRows, err := tx.QueryContext(ctx, `select id from api_principals where owner_user_id=? and type=?`, userID, model.APIPrincipalOAuth)
	if err != nil {
		return err
	}
	for pRows.Next() {
		var principalID string
		if err := pRows.Scan(&principalID); err != nil {
			return errors.Join(err, pRows.Close())
		}
		if principalID != "" {
			if _, ok := seenPrincipal[principalID]; !ok {
				seenPrincipal[principalID] = struct{}{}
				principalIDs = append(principalIDs, principalID)
			}
		}
	}
	if err := pRows.Err(); err != nil {
		return errors.Join(err, pRows.Close())
	}
	if err := pRows.Close(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, deleteQuery, userID); err != nil {
		return err
	}
	for _, principalID := range principalIDs {
		if _, err := tx.ExecContext(ctx, `delete from approval_policies where principal_id=?`, principalID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `delete from api_principals where id=? and type=?`, principalID, model.APIPrincipalOAuth); err != nil {
			return err
		}
	}
	for _, profileID := range profileIDs {
		if _, err := tx.ExecContext(ctx, `delete from oauth_approval_profiles where id=? and not exists (select 1 from oauth_grants where approval_profile_id=?)`, profileID, profileID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UsernameExists(ctx context.Context, username string) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx, `select exists(select 1 from users where lower(username)=lower(?))`, username).Scan(&exists)
	return exists != 0, err
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	rows, err := s.db.QueryContext(ctx, userSelectSQL+` where u.username=?`, username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanUsers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) GetUserByPasskey(ctx context.Context, credentialID, userHandle string) (*model.User, error) {
	rows, err := s.db.QueryContext(ctx, userSelectSQL+` where u.id=(
		select p.user_id from passkey_credentials p
		join user_authentication a on a.user_id=p.user_id
		where p.credential_id=? and a.webauthn_user_handle=?)`, credentialID, userHandle)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanUsers(rows)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) GetUserBySubscriptionToken(ctx context.Context, token string) (*model.User, error) {
	rows, err := s.db.QueryContext(ctx, userSelectSQL+` where u.subscription_token=? and u.status='active' and (coalesce(p.burn_after_read,0)=0 or p.burned_at is null)`, token)
	if err != nil {
		return nil, err
	}
	items, err := scanUsers(rows)
	closeErr := rows.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(items) != 0 {
		return &items[0], nil
	}
	rows, err = s.db.QueryContext(ctx, userSelectSQL+` where u.status='active' and exists(
		select 1 from subscription_one_time_tokens t where t.user_id=u.id and t.token=?)`, token)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err = scanUsers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := s.db.QueryContext(ctx, userSelectSQL+` order by u.id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanUsers(rows)
}

func (s *Store) GetUser(ctx context.Context, id int64) (*model.User, error) {
	rows, err := s.db.QueryContext(ctx, userSelectSQL+` where u.id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanUsers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func scanUsers(rows *sql.Rows) ([]model.User, error) {
	var out []model.User
	for rows.Next() {
		var u model.User
		var ca, ua string
		var burnAfterRead int
		var burnedAt sql.NullString
		var ageEnabled int
		var suspended int
		var legacyProxyEnabled int
		var suspendedAt sql.NullString
		if err := rows.Scan(&u.ID, &u.Username, &u.Nickname, &u.PasswordHash, &u.SessionVersion, &u.Role, &u.Status, &u.ProxyUUID, &u.ProxyPassword, &u.SSHRandomID, &u.SpeedLimitMbps, &u.TrafficLimitBytes, &u.TrafficUsedBytes, &u.TrafficResetMode, &u.TrafficResetDay, &u.SubscriptionToken, &burnAfterRead, &burnedAt, &ageEnabled, &u.SubscriptionAgePublicKey, &suspended, &suspendedAt, &u.SubscriptionSuspendReason, &u.DeviceLimit, &legacyProxyEnabled, &ca, &ua); err != nil {
			return nil, err
		}
		u.SubscriptionBurnAfterRead = burnAfterRead != 0
		u.SubscriptionBurnedAt = parseNullTime(burnedAt)
		u.SubscriptionAgeEnabled = ageEnabled != 0
		u.SubscriptionSuspended = suspended != 0
		u.LegacyProxyEnabled = legacyProxyEnabled != 0
		u.SubscriptionSuspendedAt = parseNullTime(suspendedAt)
		u.TrafficResetMode = normalizeTrafficResetMode(u.TrafficResetMode)
		u.TrafficResetDay = normalizeTrafficResetDay(u.TrafficResetDay)
		u.CreatedAt = parseTime(ca)
		u.UpdatedAt = parseTime(ua)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CreateServer(ctx context.Context, v *model.Server) error {
	return s.createServer(ctx, v, nil, model.ServerTrafficWindow{})
}

func (s *Store) CreateServerWithTraffic(ctx context.Context, v *model.Server, used int64, window model.ServerTrafficWindow) error {
	if used < 0 || window.Key == "" {
		return errors.New("valid initial server traffic and window required")
	}
	return s.createServer(ctx, v, &used, window)
}

func (s *Store) createServer(ctx context.Context, v *model.Server, used *int64, window model.ServerTrafficWindow) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	if !v.ResourceHistoryConfigured {
		v.ResourceHistoryEnabled = true
	}
	v.ResourceHistoryConfigured = true
	if strings.TrimSpace(v.ChainSecret) == "" {
		secret, err := randomServerChainSecret()
		if err != nil {
			return err
		}
		v.ChainSecret = secret
	}
	normalizeServerEntryIP(v)
	normalizeServerRegion(v)
	if v.PortPolicyRevision <= 0 {
		v.PortPolicyRevision = 1
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result := v
	created := *v
	v = &created
	var recycled bool
	if err := tx.QueryRowContext(ctx, `with occupied(id) as (
		select id from servers union select server_id from server_deletions
		union select object_id from history_cleanup_queue where kind='server'
		union select cast(json_extract(j.value,'$.server_id') as integer)
		from app_settings s,json_each(case when json_valid(s.value) then s.value else '[]' end) j
		where s.key='controller_base_path_migration_targets' and json_extract(j.value,'$.server_id')>0
	), candidates(id) as (
		select 1 union select id+1 from occupied where id<9223372036854775807
	) select min(id),min(id)<=coalesce((select seq from sqlite_sequence where name='servers'),0)
	from candidates where id not in (select id from occupied)`).Scan(&v.ID, &recycled); err != nil {
		return err
	}
	if recycled {
		if err := releaseServerReferencesTx(ctx, tx, v.ID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `insert into servers(id,name,agent_id,agent_token_hash,chain_secret,enrollment_hash,entry_address,public_ipv4,public_ipv6,interface_ipv6,region_code,detected_region_code,region_mode,entry_ip_mode,entry_ddns_record_id,listen_ip,listen_mode,ip_stack,udp_inbound_mode,mtu_mode,mtu_value,mtu_probe_host,mtu_probe_port,mtu_overhead_bytes,stealth_enabled,bbr_qdisc,bbr_cake_bandwidth_mbit,tcp_tuning,port_range_start,port_range_end,internal_port_range_start,internal_port_range_end,status,os,distro_id,distro_version,distro_name,libc,service_manager,package_manager,arch,kernel,cpu,memory_bytes,cpu_usage_percent,memory_used_bytes,memory_total_bytes,agent_memory_bytes,disk_bytes,disk_total_bytes,tcp_connection_count,udp_connection_count,process_count,agent_version,agent_build,sing_box_version,connection_audit_enabled,port_policy_revision,last_seen_at,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ID, v.Name, nullEmpty(v.AgentID), nullEmpty(v.AgentTokenHash), v.ChainSecret, nullEmpty(v.EnrollmentHash), v.EntryAddress, v.PublicIPv4, v.PublicIPv6, v.InterfaceIPv6, v.RegionCode, v.DetectedRegionCode, v.RegionMode, v.EntryIPMode, v.EntryDDNSRecordID, v.ListenIP, v.ListenMode, v.IPStack, v.UDPInboundMode, v.MTUMode, v.MTUValue, v.MTUProbeHost, v.MTUProbePort, v.MTUOverheadBytes, boolInt(v.StealthEnabled), v.BBRQdisc, v.BBRCakeBandwidthMbit, v.TCPTuning, v.PortRangeStart, v.PortRangeEnd, v.InternalPortRangeStart, v.InternalPortRangeEnd, v.Status, v.OS, v.DistroID, v.DistroVersion, v.DistroName, v.Libc, v.ServiceManager, v.PackageManager, v.Arch, v.Kernel, v.CPU, v.MemoryBytes, v.CPUUsagePercent, v.MemoryUsedBytes, v.MemoryTotalBytes, v.AgentMemoryBytes, v.DiskBytes, v.DiskTotalBytes, v.TCPConnectionCount, v.UDPConnectionCount, v.ProcessCount, v.AgentVersion, v.AgentBuild, v.SingBoxVersion, boolInt(v.ConnectionAuditEnabled), v.PortPolicyRevision, nilTime(v.LastSeenAt), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	if len(v.KernelCapabilities) > 0 {
		if _, err := tx.ExecContext(ctx, `update servers set kernel_capabilities_json=? where id=?`, stringSliceJSON(v.KernelCapabilities), v.ID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `update servers set display_tags_json=? where id=?`, displayTagsJSON(v.DisplayTags), v.ID); err != nil {
		return err
	}
	if err := initializeServerTelemetrySettings(ctx, tx, v); err != nil {
		return err
	}
	if err := updateServerLatencyProbeSettingsTx(ctx, tx, v); err != nil {
		return err
	}
	if _, err := ensureServerDNSPolicy(ctx, tx, v.ID); err != nil {
		return err
	}
	if used != nil {
		if err := setServerTrafficUsed(ctx, tx, v.ID, *used, window); err != nil {
			return err
		}
		v.TrafficUploadBytes = uint64(*used)
		v.TrafficDownloadBytes = 0
		v.TrafficPeriodStart = window.Start.UTC().Format(time.RFC3339Nano)
		v.TrafficPeriodEnd = window.End.UTC().Format(time.RFC3339Nano)
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if recycled {
		s.invalidateMonitoringDisplay(v.ID)
		s.invalidateLatencyHistory(v.ID)
		s.ForgetMetricSampleAdmission(v.ID)
		s.nodeMetadataRevision.Add(1)
	}
	*result = *v
	return nil
}

func (s *Store) UpdateServer(ctx context.Context, v *model.Server) error {
	return s.UpdateServerSettings(ctx, v, ServerUpdateOptions{})
}

func (s *Store) UpdateServerWithTraffic(ctx context.Context, v *model.Server, used int64, window model.ServerTrafficWindow) error {
	return s.UpdateServerSettings(ctx, v, ServerUpdateOptions{TrafficUsedBytes: &used, TrafficWindow: window})
}

var ErrServerRevisionConflict = errors.New("server revision conflict: reload the server before saving")

type ServerUpdateOptions struct {
	ResetAgentUpdateOnNewBuild *bool
	ConfigurationIntent        *ServerConfigurationIntent
	// RejectWhenDeleting makes a management save fail once the server's
	// deletion has been claimed. Agent-driven health updates deliberately do
	// not set it: they only refresh state that is about to be removed anyway,
	// and failing them would turn a delete into an Agent-visible error.
	RejectWhenDeleting bool

	ExpectedUpdatedAt     *time.Time
	TrafficUsedBytes      *int64
	TrafficCycleAction    ServerTrafficCycleAction
	TrafficWindow         model.ServerTrafficWindow
	AuthorizationFastLane *bool
	RuntimeUsersEnabled   *bool
	// PortAllocationRewrite moves managed listeners into a new port range in the
	// same transaction as the range itself. Every removed row must still hold
	// the port the plan was computed from, otherwise the save is a revision
	// conflict and nothing is written.
	PortAllocationRewrite *PortAllocationRewrite
}

type PortAllocationRewrite struct {
	Removed []model.ProxyPathPortAllocation
	Added   []model.ProxyPathPortAllocation
}

func (s *Store) UpdateServerReportedAgent(ctx context.Context, server *model.Server) (bool, error) {
	reset := false
	err := s.UpdateServerSettings(ctx, server, ServerUpdateOptions{ResetAgentUpdateOnNewBuild: &reset})
	return reset, err
}

func (s *Store) UpdateServerSettings(ctx context.Context, v *model.Server, options ServerUpdateOptions) error {
	used, window := options.TrafficUsedBytes, options.TrafficWindow
	if v == nil || v.ID <= 0 {
		return errors.New("server update requires a server")
	}
	result := v
	updated := *v
	v = &updated
	v.UpdatedAt = time.Now().UTC()
	normalizeServerEntryIP(v)
	normalizeServerRegion(v)
	// Note: enrollment_hash is intentionally not cleared via empty string here —
	// coalesce(nullif('',''), enrollment_hash) would preserve the old hash.
	// Use SetServerEnrollmentHash / ClaimServerEnrollment for one-time token lifecycle.
	var metricTrafficHistory serverMetricTrafficHistory
	if used == nil && options.TrafficCycleAction == ServerTrafficCycleActionRecalculate {
		metricTrafficHistory = s.readServerMetricTrafficHistory(ctx, v.ID, window.Start, window.End)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var previousAgentBuild string
	if options.ResetAgentUpdateOnNewBuild != nil {
		if err := tx.QueryRowContext(ctx, `select coalesce(agent_build,'') from servers where id=?`, v.ID).Scan(&previousAgentBuild); err != nil {
			return err
		}
	}
	if options.RejectWhenDeleting {
		claimed, err := serverDeletionClaimedTx(ctx, tx, v.ID)
		if err != nil {
			return err
		}
		if claimed {
			return ErrServerDeleting
		}
	}
	if !v.CreatedAt.IsZero() {
		var createdAt string
		if err := tx.QueryRowContext(ctx, `select created_at from servers where id=?`, v.ID).Scan(&createdAt); err != nil {
			return err
		}
		if !parseTime(createdAt).Equal(v.CreatedAt) {
			return ErrServerRevisionConflict
		}
	}
	if options.ExpectedUpdatedAt != nil {
		var revision string
		if err := tx.QueryRowContext(ctx, `select updated_at from servers where id=?`, v.ID).Scan(&revision); err != nil {
			return err
		}
		if !parseTime(revision).Equal(*options.ExpectedUpdatedAt) {
			return ErrServerRevisionConflict
		}
		if !v.UpdatedAt.After(*options.ExpectedUpdatedAt) {
			v.UpdatedAt = options.ExpectedUpdatedAt.Add(time.Nanosecond)
		}
	}

	var previousConfiguration *model.Server
	if options.ConfigurationIntent != nil {
		previousConfiguration = &model.Server{}
		if err := tx.QueryRowContext(ctx, `select ip_stack,listen_mode,listen_ip,udp_inbound_mode from servers where id=?`, v.ID).Scan(&previousConfiguration.IPStack, &previousConfiguration.ListenMode, &previousConfiguration.ListenIP, &previousConfiguration.UDPInboundMode); err != nil {
			return err
		}
	}
	row, err := tx.ExecContext(ctx, `update servers set name=?, agent_id=coalesce(nullif(?,''),agent_id), agent_token_hash=coalesce(nullif(?,''),agent_token_hash), chain_secret=coalesce(nullif(?,''),chain_secret), enrollment_hash=coalesce(nullif(?,''),enrollment_hash), entry_address=?, public_ipv4=?, public_ipv6=?, interface_ipv6=?, region_code=?, detected_region_code=?, region_mode=?, entry_ip_mode=?, entry_ddns_record_id=?, listen_ip=?, listen_mode=?, ip_stack=?, udp_inbound_mode=?, mtu_mode=?, mtu_value=?, mtu_probe_host=?, mtu_probe_port=?, mtu_overhead_bytes=?, stealth_enabled=?, bbr_qdisc=?, bbr_cake_bandwidth_mbit=?, tcp_tuning=?, port_range_start=?, port_range_end=?, internal_port_range_start=?, internal_port_range_end=?, port_policy_revision=case when ?<=0 then port_policy_revision else ? end, status=?, os=?, distro_id=?, distro_version=?, distro_name=?, libc=?, service_manager=?, package_manager=?, arch=?, kernel=?, cpu=?, cpu_cores=?, memory_bytes=?, cpu_usage_percent=?, memory_used_bytes=?, memory_total_bytes=?, agent_memory_bytes=?, disk_bytes=?, disk_total_bytes=?, tcp_connection_count=?, udp_connection_count=?, process_count=?, agent_version=?, agent_build=?, sing_box_version=?, kernel_capabilities_json=?, connection_audit_enabled=?, last_seen_at=?, updated_at=? where id=?`, v.Name, v.AgentID, v.AgentTokenHash, v.ChainSecret, v.EnrollmentHash, v.EntryAddress, v.PublicIPv4, v.PublicIPv6, v.InterfaceIPv6, v.RegionCode, v.DetectedRegionCode, v.RegionMode, v.EntryIPMode, v.EntryDDNSRecordID, v.ListenIP, v.ListenMode, v.IPStack, v.UDPInboundMode, v.MTUMode, v.MTUValue, v.MTUProbeHost, v.MTUProbePort, v.MTUOverheadBytes, boolInt(v.StealthEnabled), v.BBRQdisc, v.BBRCakeBandwidthMbit, v.TCPTuning, v.PortRangeStart, v.PortRangeEnd, v.InternalPortRangeStart, v.InternalPortRangeEnd, v.PortPolicyRevision, v.PortPolicyRevision, v.Status, v.OS, v.DistroID, v.DistroVersion, v.DistroName, v.Libc, v.ServiceManager, v.PackageManager, v.Arch, v.Kernel, v.CPU, v.CPUCores, v.MemoryBytes, v.CPUUsagePercent, v.MemoryUsedBytes, v.MemoryTotalBytes, v.AgentMemoryBytes, v.DiskBytes, v.DiskTotalBytes, v.TCPConnectionCount, v.UDPConnectionCount, v.ProcessCount, v.AgentVersion, v.AgentBuild, v.SingBoxVersion, stringSliceJSON(v.KernelCapabilities), boolInt(v.ConnectionAuditEnabled), nilTime(v.LastSeenAt), v.UpdatedAt.Format(time.RFC3339Nano), v.ID)
	if err != nil {
		return err
	}
	if count, err := row.RowsAffected(); err != nil {
		return err
	} else if count != 1 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `update servers set display_tags_json=? where id=?`, displayTagsJSON(v.DisplayTags), v.ID); err != nil {
		return err
	}
	var previousTimeMode string
	var previousTelemetryUpdatedAt sql.NullString
	if err := tx.QueryRowContext(ctx, `select time_correction_mode, updated_at from server_telemetry where server_id=?`, v.ID).Scan(&previousTimeMode, &previousTelemetryUpdatedAt); err != nil && err != sql.ErrNoRows {
		return err
	}
	if err := s.updateServerTelemetrySettingsTx(ctx, tx, v); err != nil {
		return err
	}
	if err := updateServerLatencyProbeSettingsTx(ctx, tx, v); err != nil {
		return err
	}
	if used != nil {
		if err := setServerTrafficUsed(ctx, tx, v.ID, *used, window); err != nil {
			return err
		}
		v.TrafficUploadBytes, v.TrafficDownloadBytes = uint64(*used), 0
		v.TrafficPeriodStart, v.TrafficPeriodEnd = window.Start.UTC().Format(time.RFC3339Nano), window.End.UTC().Format(time.RFC3339Nano)
		if *used == 0 {
			v.ProxyTrafficUploadBytes, v.ProxyTrafficDownloadBytes = 0, 0
		} else if options.TrafficCycleAction == ServerTrafficCycleActionRecalculate {
			proxyUp, proxyDown, err := sumServerProxyTrafficTx(ctx, tx, v.ID, window.Start, window.End)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `update server_telemetry set proxy_period_key=?, proxy_upload_bytes=?, proxy_download_bytes=? where server_id=?`, window.Key, proxyUp, proxyDown, v.ID); err != nil {
				return err
			}
			v.ProxyTrafficUploadBytes, v.ProxyTrafficDownloadBytes = proxyUp, proxyDown
		}
	} else if options.TrafficCycleAction == ServerTrafficCycleActionReset {
		if err := setServerTrafficUsed(ctx, tx, v.ID, 0, window); err != nil {
			return err
		}
		v.TrafficUploadBytes, v.TrafficDownloadBytes = 0, 0
		v.ProxyTrafficUploadBytes, v.ProxyTrafficDownloadBytes = 0, 0
		v.TrafficPeriodStart, v.TrafficPeriodEnd = window.Start.UTC().Format(time.RFC3339Nano), window.End.UTC().Format(time.RFC3339Nano)
	} else if options.TrafficCycleAction == ServerTrafficCycleActionRecalculate {
		hostUp, hostDown, proxyUp, proxyDown, err := recalculateServerTrafficTx(ctx, tx, v.ID, window, metricTrafficHistory, parseNullTime(previousTelemetryUpdatedAt))
		if err != nil {
			return err
		}
		v.TrafficUploadBytes, v.TrafficDownloadBytes = hostUp, hostDown
		v.ProxyTrafficUploadBytes, v.ProxyTrafficDownloadBytes = proxyUp, proxyDown
		v.TrafficPeriodStart, v.TrafficPeriodEnd = window.Start.UTC().Format(time.RFC3339Nano), window.End.UTC().Format(time.RFC3339Nano)
	}
	if previousTimeMode != string(v.TimeCorrectionMode) {
		if _, err := tx.ExecContext(ctx, `update server_telemetry set time_check_status='pending',time_check_error='',time_unsupported_paths_json='[]',time_checked_at=NULL,updated_at=? where server_id=?`, v.UpdatedAt.Format(time.RFC3339Nano), v.ID); err != nil {
			return err
		}
	}
	if options.AuthorizationFastLane != nil || options.RuntimeUsersEnabled != nil {
		flags, err := updateServerDeliveryFlagsTx(ctx, tx, v.ID, options.AuthorizationFastLane, options.RuntimeUsersEnabled)
		if err != nil {
			return err
		}
		v.AuthorizationFastLane, v.RuntimeUsersEnabled = flags.AuthorizationFastLane, flags.RuntimeUsersEnabled
	}
	if rewrite := options.PortAllocationRewrite; rewrite != nil {
		if err := rewriteServerPortAllocationsTx(ctx, tx, v.ID, *rewrite); err != nil {
			return err
		}
	}
	operationID, err := recordServerConfigurationIntent(ctx, tx, v, previousConfiguration, options.ConfigurationIntent)
	if err != nil {
		return err
	}
	retryReset := false
	if options.ResetAgentUpdateOnNewBuild != nil && agentReportedNewBuild(previousAgentBuild, v.AgentBuild) {
		res, err := tx.ExecContext(ctx, `delete from agent_update_retries where server_id=?`, v.ID)
		if err != nil {
			return err
		}
		count, err := res.RowsAffected()
		if err != nil {
			return err
		}
		retryReset = count > 0
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if options.ResetAgentUpdateOnNewBuild != nil {
		*options.ResetAgentUpdateOnNewBuild = retryReset
	}
	if options.ConfigurationIntent != nil {
		options.ConfigurationIntent.OperationID = operationID
	}
	*result = *v
	return nil
}

// UpdateServerRuntimeState persists Agent health-report state without touching
// updated_at, so periodic heartbeats never churn the routing-topology revision
// that MCP plan/validate/submit operations depend on. Only administrative
// edits (UpdateServer) advance updated_at.
func (s *Store) UpdateServerRuntimeState(ctx context.Context, v *model.Server) error {
	_, err := s.db.ExecContext(ctx, `update servers set status=?, os=?, distro_id=?, distro_version=?, distro_name=?, libc=?, service_manager=?, package_manager=?, arch=?, kernel=?, cpu=?, cpu_cores=?, memory_bytes=?, cpu_usage_percent=?, memory_used_bytes=?, memory_total_bytes=?, swap_used_bytes=?, swap_total_bytes=?, agent_memory_bytes=?, disk_bytes=?, disk_total_bytes=?, tcp_connection_count=?, udp_connection_count=?, process_count=?, agent_version=?, agent_build=?, sing_box_version=?, kernel_capabilities_json=?, tcp_fastopen_state=?, tcp_fastopen_value=?, host_booted_at=?, public_ipv4=?, public_ipv6=?, interface_ipv6=?, detected_region_code=?, last_seen_at=? where id=?`,
		v.Status, v.OS, v.DistroID, v.DistroVersion, v.DistroName, v.Libc, v.ServiceManager, v.PackageManager, v.Arch, v.Kernel, v.CPU, v.CPUCores, v.MemoryBytes, v.CPUUsagePercent, v.MemoryUsedBytes, v.MemoryTotalBytes, v.SwapUsedBytes, v.SwapTotalBytes, v.AgentMemoryBytes, v.DiskBytes, v.DiskTotalBytes, v.TCPConnectionCount, v.UDPConnectionCount, v.ProcessCount, v.AgentVersion, v.AgentBuild, v.SingBoxVersion, stringSliceJSON(v.KernelCapabilities), model.NormalizeTCPFastOpenState(v.TCPFastOpenState), v.TCPFastOpenValue, nilTime(v.HostBootedAt), v.PublicIPv4, v.PublicIPv6, v.InterfaceIPv6, v.DetectedRegionCode, nilTime(v.LastSeenAt), v.ID)
	if err != nil {
		return err
	}
	if err := s.updateServerTelemetrySettingsWithTransition(ctx, v); err != nil {
		return err
	}
	return nil
}

// SetServerEnrollmentHash stores or clears a one-time enrollment hash.
// Pass an empty hash to clear (unlike UpdateServer, which cannot clear via "").
// expiresAt is required when setting a hash; cleared tokens also clear expiry.
func (s *Store) SetServerEnrollmentHash(ctx context.Context, serverID int64, hash string, expiresAt time.Time) error {
	ts := now()
	if strings.TrimSpace(hash) != "" {
		// Handing out a fresh enrollment token for a server that is being
		// deleted is how a removed node comes back: the Agent would re-enroll
		// into a record the operator already removed.
		claimed, err := s.HasServerDeletion(ctx, serverID)
		if err != nil {
			return err
		}
		if claimed {
			return ErrServerDeleting
		}
	}
	if strings.TrimSpace(hash) == "" {
		_, err := s.db.ExecContext(ctx, `update servers set enrollment_hash=NULL, enrollment_expires_at=NULL, updated_at=? where id=?`, ts, serverID)
		return err
	}
	if expiresAt.IsZero() {
		return errors.New("enrollment token expiry is required")
	}
	_, err := s.db.ExecContext(ctx, `update servers set enrollment_hash=?, enrollment_expires_at=?, updated_at=? where id=?`, hash, expiresAt.UTC().Format(time.RFC3339Nano), ts, serverID)
	return err
}

// PinServerBBRQdisc records the BBR choice an issued install command carries on
// a server that still follows the panel, so a later panel-wide change no longer
// reaches it. An explicit server override is never replaced.
func (s *Store) PinServerBBRQdisc(ctx context.Context, serverID int64, qdisc string, cakeMbit int) error {
	if strings.TrimSpace(qdisc) == "" {
		return errors.New("bbr qdisc is required")
	}
	_, err := s.db.ExecContext(ctx, `update servers set bbr_qdisc=?, bbr_cake_bandwidth_mbit=?, updated_at=? where id=? and bbr_qdisc=''`, qdisc, cakeMbit, now(), serverID)
	return err
}

// ClaimServerEnrollment atomically consumes a one-time enrollment hash and binds
// long-term Agent credentials. Returns sql.ErrNoRows when the hash is missing,
// expired, or already consumed (including concurrent claims).
func (s *Store) ClaimServerEnrollment(ctx context.Context, enrollmentHash, agentID, agentTokenHash string) (*model.Server, error) {
	if strings.TrimSpace(enrollmentHash) == "" || strings.TrimSpace(agentID) == "" || strings.TrimSpace(agentTokenHash) == "" {
		return nil, sql.ErrNoRows
	}
	ts := now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Clear expired tokens first so they cannot race with a claim.
	if _, err := tx.ExecContext(ctx, `update servers set enrollment_hash=NULL, enrollment_expires_at=NULL, updated_at=? where enrollment_hash=? and enrollment_expires_at is not null and enrollment_expires_at < ?`, ts, enrollmentHash, ts); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `update servers set agent_id=?, agent_token_hash=?, enrollment_hash=NULL, enrollment_expires_at=NULL, status=?, last_seen_at=?, updated_at=? where enrollment_hash=? and (enrollment_expires_at is null or enrollment_expires_at >= ?)`, agentID, agentTokenHash, model.ServerOnline, ts, ts, enrollmentHash, ts)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n != 1 {
		return nil, sql.ErrNoRows
	}
	var serverID int64
	if err := tx.QueryRowContext(ctx, `select id from servers where agent_id=?`, agentID).Scan(&serverID); err != nil {
		return nil, err
	}
	// The node that enrolled here has nothing installed. Its predecessor's
	// confirmations describe an Agent that no longer exists, and a watermark
	// nobody can honour keeps the fast lanes from ever delivering again.
	if err := clearDeliveredLaneStateTx(ctx, tx, serverID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetServerByAgent(ctx, agentID)
}

// clearDeliveredLaneStateTx forgets what a previous Agent incarnation had
// received and confirmed on the authorization and runtime-user lanes. Desired
// state is deliberately left alone: it is what the new incarnation still has to
// be given.
func clearDeliveredLaneStateTx(ctx context.Context, tx *sql.Tx, serverID int64) error {
	ts := now()
	if _, err := tx.ExecContext(ctx, `update authorization_states set delivered_revision=0,delivered_sequence=0,delivered_message_id='',delivered_at=null,confirmed_revision=0,confirmed_sequence=0,confirmed_digest='',confirmed_boot_id='',confirmed_at=null,updated_at=? where server_id=?`, ts, serverID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `update runtime_user_states set delivered_revision=0,delivered_message_id='',delivered_at=null,confirmed_revision=0,confirmed_digest='',confirmed_boot_id='',confirmed_at=null,updated_at=? where server_id=?`, ts, serverID)
	return err
}

func (s *Store) ListServers(ctx context.Context) ([]model.Server, error) {
	rows, err := s.db.QueryContext(ctx, serverSelectSQL+` order by id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanServers(rows)
	if err != nil {
		return nil, err
	}
	if err := s.attachServerTelemetry(ctx, items); err != nil {
		return nil, err
	}
	return items, s.attachServerLatencySettings(ctx, items)
}

// ListServerAgentReachability returns only the fields configuration-sync views
// need to decide whether an Agent can be reached. page-data used to call
// ListServers for that, which also loaded telemetry and latency settings.
func (s *Store) ListServerAgentReachability(ctx context.Context) ([]model.Server, error) {
	rows, err := s.db.QueryContext(ctx, `select id,coalesce(agent_id,''),status from servers order by id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Server{}
	for rows.Next() {
		var item model.Server
		if err := rows.Scan(&item.ID, &item.AgentID, &item.Status); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) AgentSessionMatches(ctx context.Context, id int64, agentID string, createdAt time.Time) bool {
	var created string
	err := s.db.QueryRowContext(ctx, `select created_at from servers where id=? and agent_id=?`, id, agentID).Scan(&created)
	return err == nil && parseTime(created).Equal(createdAt)
}

// ServerInstanceMatches checks the same identity as GetServer without loading
// the server's presentation fields. An unenrolled record has an empty Agent ID.
func (s *Store) ServerInstanceMatches(ctx context.Context, id int64, agentID string, createdAt time.Time) bool {
	var currentAgentID, created string
	err := s.db.QueryRowContext(ctx, `select coalesce(agent_id,''),created_at from servers where id=?`, id).Scan(&currentAgentID, &created)
	return err == nil && currentAgentID == agentID && parseTime(created).Equal(createdAt)
}

const accessDeliverySelect = `select id,name,coalesce(agent_id,''),coalesce(agent_token_hash,''),status,created_at,coalesce(kernel_capabilities_json,'[]') from servers`

func (s *Store) GetAccessDeliveryServer(ctx context.Context, id int64) (*model.Server, error) {
	return scanAccessDeliveryServer(s.db.QueryRowContext(ctx, accessDeliverySelect+` where id=?`, id))
}

func (s *Store) GetAccessDeliveryAgent(ctx context.Context, agentID string) (*model.Server, error) {
	return scanAccessDeliveryServer(s.db.QueryRowContext(ctx, accessDeliverySelect+` where agent_id=?`, agentID))
}

func scanAccessDeliveryServer(row *sql.Row) (*model.Server, error) {
	var item model.Server
	var caps, created string
	if err := row.Scan(&item.ID, &item.Name, &item.AgentID, &item.AgentTokenHash, &item.Status, &created, &caps); err != nil {
		return nil, err
	}
	item.CreatedAt = parseTime(created)
	_ = json.Unmarshal([]byte(caps), &item.KernelCapabilities)
	return &item, nil
}

func (s *Store) GetServer(ctx context.Context, id int64) (*model.Server, error) {
	rows, err := s.db.QueryContext(ctx, serverSelectSQL+` where id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanServers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	if err := s.attachServerTelemetry(ctx, items); err != nil {
		return nil, err
	}
	if err := s.attachServerLatencySettings(ctx, items); err != nil {
		return nil, err
	}
	return &items[0], nil
}

func (s *Store) GetServerByAgent(ctx context.Context, agentID string) (*model.Server, error) {
	rows, err := s.db.QueryContext(ctx, serverSelectSQL+` where agent_id=?`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanServers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	if err := s.attachServerTelemetry(ctx, items); err != nil {
		return nil, err
	}
	if err := s.attachServerLatencySettings(ctx, items); err != nil {
		return nil, err
	}
	return &items[0], nil
}

func scanServers(rows *sql.Rows) ([]model.Server, error) {
	var out []model.Server
	for rows.Next() {
		var v model.Server
		var last, enrollExp, hostBooted sql.NullString
		var entryDDNSRecordID sql.NullInt64
		var kernelCapabilitiesJSON, displayTagsJSON, ca, ua string
		if err := rows.Scan(&v.ID, &v.Name, &v.AgentID, &v.AgentTokenHash, &v.ChainSecret, &v.EnrollmentHash, &enrollExp, &v.EntryAddress, &v.PublicIPv4, &v.PublicIPv6, &v.InterfaceIPv6, &v.RegionCode, &v.DetectedRegionCode, &v.RegionMode, &v.EntryIPMode, &entryDDNSRecordID, &v.EntryDDNSDomain, &v.ListenIP, &v.ListenMode, &v.IPStack, &v.UDPInboundMode, &v.MTUMode, &v.MTUValue, &v.MTUProbeHost, &v.MTUProbePort, &v.MTUOverheadBytes, &v.StealthEnabled, &v.BBRQdisc, &v.BBRCakeBandwidthMbit, &v.TCPTuning, &v.PortRangeStart, &v.PortRangeEnd, &v.InternalPortRangeStart, &v.InternalPortRangeEnd, &v.PortPolicyRevision, &v.Status, &v.OS, &v.DistroID, &v.DistroVersion, &v.DistroName, &v.Libc, &v.ServiceManager, &v.PackageManager, &v.Arch, &v.Kernel, &v.CPU, &v.CPUCores, &v.MemoryBytes, &v.CPUUsagePercent, &v.MemoryUsedBytes, &v.MemoryTotalBytes, &v.SwapUsedBytes, &v.SwapTotalBytes, &v.AgentMemoryBytes, &v.DiskBytes, &v.DiskTotalBytes, &v.TCPConnectionCount, &v.UDPConnectionCount, &v.ProcessCount, &v.AgentVersion, &v.AgentBuild, &v.SingBoxVersion, &kernelCapabilitiesJSON, &v.TCPFastOpenState, &v.TCPFastOpenValue, &hostBooted, &v.ConnectionAuditEnabled, &displayTagsJSON, &last, &ca, &ua); err != nil {
			return nil, err
		}
		if entryDDNSRecordID.Valid && entryDDNSRecordID.Int64 > 0 {
			id := entryDDNSRecordID.Int64
			v.EntryDDNSRecordID = &id
		}
		if enrollExp.Valid && enrollExp.String != "" {
			t := parseTime(enrollExp.String)
			v.EnrollmentExpiresAt = &t
		}
		if hostBooted.Valid && hostBooted.String != "" {
			t := parseTime(hostBooted.String)
			v.HostBootedAt = &t
		}
		_ = json.Unmarshal([]byte(kernelCapabilitiesJSON), &v.KernelCapabilities)
		v.DisplayTags = parseDisplayTagsJSON(displayTagsJSON)
		v.TCPFastOpenState = model.NormalizeTCPFastOpenState(v.TCPFastOpenState)
		normalizeServerEntryIP(&v)
		normalizeServerRegion(&v)
		if v.IPStack == "" {
			v.IPStack = model.IPStackAuto
		}
		if v.ListenMode == "" {
			v.ListenMode = model.ListenModeAuto
		}
		if v.UDPInboundMode == "" {
			v.UDPInboundMode = model.UDPInboundAllow
		}
		if v.MTUMode == "" {
			v.MTUMode = model.MTUModeDetect
		}
		if v.MTUProbeHost == "" {
			v.MTUProbeHost = "1.1.1.1"
		}
		if v.MTUProbePort == 0 {
			v.MTUProbePort = 443
		}
		if v.PortPolicyRevision <= 0 {
			v.PortPolicyRevision = 1
		}
		v.LastSeenAt = parseNullTime(last)
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func stringSliceJSON(values []string) string {
	encoded, err := json.Marshal(values)
	if err != nil {
		return "[]"
	}
	return string(encoded)
}

func displayTagsJSON(tags []model.ServerDisplayTag) string {
	if tags == nil {
		tags = []model.ServerDisplayTag{}
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return "[]"
	}
	return string(encoded)
}

func parseDisplayTagsJSON(raw string) []model.ServerDisplayTag {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []model.ServerDisplayTag{}
	}
	var tags []model.ServerDisplayTag
	if err := json.Unmarshal([]byte(raw), &tags); err != nil {
		return []model.ServerDisplayTag{}
	}
	normalized, err := model.NormalizeServerDisplayTags(tags)
	if err != nil {
		return []model.ServerDisplayTag{}
	}
	return normalized
}

func randomServerChainSecret() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func normalizeServerMonitoringMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "standard":
		return "standard"
	default:
		return "lightweight"
	}
}

func normalizeTimeCorrectionMode(mode model.TimeCorrectionMode) model.TimeCorrectionMode {
	switch mode {
	case model.TimeCorrectionAuto, model.TimeCorrectionNTP:
		return mode
	default:
		return model.TimeCorrectionOff
	}
}

func normalizeRenewalCycle(cycle model.ServerRenewalCycle) model.ServerRenewalCycle {
	switch cycle {
	case model.ServerRenewalCycleMonthly, model.ServerRenewalCycleQuarterly, model.ServerRenewalCycleSemiannual, model.ServerRenewalCycleAnnual, model.ServerRenewalCycleOneTime:
		return cycle
	default:
		return model.ServerRenewalCycleMonthly
	}
}

func normalizeBillingCurrencyOrDefault(raw string) string {
	normalized, err := model.NormalizeBillingCurrency(raw)
	if err != nil {
		return model.DefaultBillingCurrency
	}
	return normalized
}

func nullableBillingPriceCents(price *float64) any {
	cents := model.BillingPriceToCents(price)
	if cents == nil {
		return nil
	}
	return *cents
}

func initializeServerTelemetrySettings(ctx context.Context, tx *sql.Tx, server *model.Server) error {
	if _, err := tx.ExecContext(ctx, `insert into server_telemetry(server_id,monitoring_mode,resource_history_enabled,traffic_reset_mode,traffic_reset_day,traffic_limit_bytes,time_correction_mode,offline_notify_enabled,offline_after_seconds,service_start_at,expires_at,expiry_long_term,renewal_cycle,auto_renew_enabled,expiry_notify_enabled,last_auto_renewed_at,billing_price_cents,billing_currency,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, server.ID, normalizeServerMonitoringMode(server.MonitoringMode), boolInt(server.ResourceHistoryEnabled), normalizeTrafficResetMode(server.TrafficResetMode), normalizeTrafficResetDay(server.TrafficResetDay), server.TrafficLimitBytes, normalizeTimeCorrectionMode(server.TimeCorrectionMode), boolInt(server.OfflineNotifyEnabled), server.OfflineAfterSeconds, timePtrString(server.ServiceStartAt), timePtrString(server.ExpiresAt), boolInt(server.ExpiryLongTerm), normalizeRenewalCycle(server.RenewalCycle), boolInt(server.AutoRenewEnabled), boolInt(server.ExpiryNotifyEnabled), timePtrString(server.LastAutoRenewedAt), nullableBillingPriceCents(server.BillingPrice), normalizeBillingCurrencyOrDefault(server.BillingCurrency), server.CreatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return nil
}

func (s *Store) updateServerTelemetrySettingsWithTransition(ctx context.Context, server *model.Server) error {
	if server == nil || server.ID <= 0 {
		return errors.New("server telemetry requires a server")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.updateServerTelemetrySettingsTx(ctx, tx, server); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) updateServerTelemetrySettingsTx(ctx context.Context, tx *sql.Tx, server *model.Server) error {
	server.MonitoringMode = normalizeServerMonitoringMode(server.MonitoringMode)
	server.TrafficResetMode = normalizeTrafficResetMode(server.TrafficResetMode)
	server.TrafficResetDay = normalizeTrafficResetDay(server.TrafficResetDay)
	server.TimeCorrectionMode = normalizeTimeCorrectionMode(server.TimeCorrectionMode)
	updatedAt := server.UpdatedAt.UTC()
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	var previousResourceHistory int
	previousErr := tx.QueryRowContext(ctx, `select resource_history_enabled from server_telemetry where server_id=?`, server.ID).Scan(&previousResourceHistory)
	if previousErr != nil && previousErr != sql.ErrNoRows {
		return previousErr
	}
	if _, err := tx.ExecContext(ctx, `insert into server_telemetry(server_id,monitoring_mode,resource_history_enabled,traffic_reset_mode,traffic_reset_day,traffic_limit_bytes,time_correction_mode,offline_notify_enabled,offline_after_seconds,service_start_at,expires_at,expiry_long_term,renewal_cycle,auto_renew_enabled,expiry_notify_enabled,last_auto_renewed_at,billing_price_cents,billing_currency,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		on conflict(server_id) do update set monitoring_mode=excluded.monitoring_mode,resource_history_enabled=excluded.resource_history_enabled,traffic_reset_mode=excluded.traffic_reset_mode,traffic_reset_day=excluded.traffic_reset_day,traffic_limit_bytes=excluded.traffic_limit_bytes,time_correction_mode=excluded.time_correction_mode,offline_notify_enabled=excluded.offline_notify_enabled,offline_after_seconds=excluded.offline_after_seconds,service_start_at=excluded.service_start_at,expires_at=excluded.expires_at,expiry_long_term=excluded.expiry_long_term,renewal_cycle=excluded.renewal_cycle,auto_renew_enabled=excluded.auto_renew_enabled,expiry_notify_enabled=excluded.expiry_notify_enabled,last_auto_renewed_at=excluded.last_auto_renewed_at,billing_price_cents=excluded.billing_price_cents,billing_currency=excluded.billing_currency,updated_at=excluded.updated_at`, server.ID, server.MonitoringMode, boolInt(server.ResourceHistoryEnabled), server.TrafficResetMode, server.TrafficResetDay, server.TrafficLimitBytes, server.TimeCorrectionMode, boolInt(server.OfflineNotifyEnabled), server.OfflineAfterSeconds, timePtrString(server.ServiceStartAt), timePtrString(server.ExpiresAt), boolInt(server.ExpiryLongTerm), normalizeRenewalCycle(server.RenewalCycle), boolInt(server.AutoRenewEnabled), boolInt(server.ExpiryNotifyEnabled), timePtrString(server.LastAutoRenewedAt), nullableBillingPriceCents(server.BillingPrice), normalizeBillingCurrencyOrDefault(server.BillingCurrency), updatedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if previousErr == nil && previousResourceHistory != 0 && !server.ResourceHistoryEnabled {
		history, err := s.historyDB()
		if err != nil {
			return err
		}
		if _, err := history.ExecContext(ctx, `update server_metric_samples set cpu_usage_percent=0,memory_used_bytes=0,memory_total_bytes=0,swap_used_bytes=0,swap_total_bytes=0,disk_used_bytes=0,disk_total_bytes=0,tcp_connection_count=0,udp_connection_count=0,process_count=0,resource_recorded=0 where server_id=? and resource_recorded<>0`, server.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetServerTrafficUsed(ctx context.Context, serverID int64, used int64, window model.ServerTrafficWindow) error {
	return setServerTrafficUsed(ctx, s.db, serverID, used, window)
}

func setServerTrafficUsed(ctx context.Context, db serverLifecycleDB, serverID int64, used int64, window model.ServerTrafficWindow) error {
	if serverID <= 0 {
		return errors.New("server id required")
	}
	if used < 0 {
		return errors.New("traffic used must be >= 0")
	}
	if window.Key == "" {
		return errors.New("traffic window required")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.ExecContext(ctx, `update server_telemetry set period_key=?, period_start=?, period_end=?, traffic_upload_bytes=?, traffic_download_bytes=?, updated_at=? where server_id=?`, window.Key, window.Start.UTC().Format(time.RFC3339Nano), window.End.UTC().Format(time.RFC3339Nano), uint64(used), uint64(0), now, serverID); err != nil {
		return err
	}
	// A reset starts the period over for both counters. Setting a non-zero
	// value only calibrates the host counter against the provider's figure.
	if used == 0 {
		_, err := db.ExecContext(ctx, `update server_telemetry set proxy_period_key=?, proxy_upload_bytes=0, proxy_download_bytes=0 where server_id=?`, window.Key, serverID)
		return err
	}
	return nil
}

func (s *Store) attachServerTelemetry(ctx context.Context, servers []model.Server) error {
	if len(servers) == 0 {
		return nil
	}
	byID := make(map[int64]*model.Server, len(servers))
	for i := range servers {
		servers[i].MonitoringMode = "lightweight"
		servers[i].ResourceHistoryEnabled = true
		servers[i].ResourceHistoryConfigured = true
		servers[i].TrafficResetMode = "monthly"
		servers[i].TrafficResetDay = 1
		servers[i].OfflineNotifyEnabled = true
		servers[i].OfflineAfterSeconds = 0
		servers[i].ExpiryNotifyEnabled = true
		servers[i].RenewalCycle = model.ServerRenewalCycleMonthly
		servers[i].BillingCurrency = model.DefaultBillingCurrency
		servers[i].TimeCorrectionMode = model.TimeCorrectionOff
		servers[i].ConnectivityProbeTarget = model.ConnectivityProbeTargetAuto
		servers[i].TimeCheckStatus = "unknown"
		servers[i].ConnectivityStatus = "disabled"
		byID[servers[i].ID] = &servers[i]
	}
	serverIDs, placeholders := serverIDQueryArgs(servers)
	rows, err := s.db.QueryContext(ctx, serverTelemetrySelectSQL+` where server_id in (`+placeholders+`)`, serverIDs...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var mode, resetMode, correctionMode, timeStatus, timeSource, timeError, timeUnsupportedPathsJSON, periodStart, periodEnd, reportedAt, checkedAt, connectivityError string
		var resourceHistoryEnabled, resetDay, logicalActive, available, offlineNotifyEnabled, offlineAfterSeconds, expiryLongTerm, autoRenewEnabled, expiryNotifyEnabled int
		var timeOffset, timeEffectiveOffset, trafficLimit int64
		var up, down, upBPS, downBPS uint64
		var latency int64
		var renewalCycle, billingCurrency string
		var billingPriceCents sql.NullInt64
		var timeChecked, reported, checked, serviceStartAt, expiresAt, lastAutoRenewed, proxyReported sql.NullString
		var periodKey, proxyPeriodKey string
		var proxyUp, proxyDown, proxyUpBPS, proxyDownBPS uint64
		if err := rows.Scan(&id, &mode, &resourceHistoryEnabled, &resetMode, &resetDay, &trafficLimit, &correctionMode, &timeStatus, &timeOffset, &timeEffectiveOffset, &timeSource, &timeError, &logicalActive, &timeUnsupportedPathsJSON, &timeChecked, &periodStart, &periodEnd, &up, &down, &upBPS, &downBPS, &reported, &available, &latency, &checked, &connectivityError, &offlineNotifyEnabled, &offlineAfterSeconds, &serviceStartAt, &expiresAt, &expiryLongTerm, &renewalCycle, &autoRenewEnabled, &expiryNotifyEnabled, &lastAutoRenewed, &billingPriceCents, &billingCurrency, &periodKey, &proxyPeriodKey, &proxyUp, &proxyDown, &proxyUpBPS, &proxyDownBPS, &proxyReported); err != nil {
			return err
		}
		server := byID[id]
		if server == nil {
			continue
		}
		server.MonitoringMode = normalizeServerMonitoringMode(mode)
		server.ResourceHistoryEnabled = resourceHistoryEnabled != 0
		server.TrafficResetMode = normalizeTrafficResetMode(resetMode)
		server.TrafficResetDay = normalizeTrafficResetDay(resetDay)
		server.TrafficLimitBytes = trafficLimit
		server.OfflineNotifyEnabled = offlineNotifyEnabled != 0
		server.OfflineAfterSeconds = offlineAfterSeconds
		server.ServiceStartAt = parseNullTime(serviceStartAt)
		server.ExpiresAt = parseNullTime(expiresAt)
		server.ExpiryLongTerm = expiryLongTerm != 0
		server.RenewalCycle = normalizeRenewalCycle(model.ServerRenewalCycle(renewalCycle))
		server.AutoRenewEnabled = autoRenewEnabled != 0
		server.ExpiryNotifyEnabled = expiryNotifyEnabled != 0
		server.LastAutoRenewedAt = parseNullTime(lastAutoRenewed)
		if billingPriceCents.Valid {
			cents := billingPriceCents.Int64
			server.BillingPrice = model.BillingPriceFromCents(&cents)
		} else {
			server.BillingPrice = nil
		}
		server.BillingCurrency = normalizeBillingCurrencyOrDefault(billingCurrency)
		server.TimeCorrectionMode = normalizeTimeCorrectionMode(model.TimeCorrectionMode(correctionMode))
		server.TimeCheckStatus = timeStatus
		server.TimeOffsetMS = timeOffset
		server.TimeEffectiveOffsetMS = timeEffectiveOffset
		server.TimeCheckSource = timeSource
		server.TimeCheckError = timeError
		server.TimeLogicalActive = logicalActive == 1
		_ = json.Unmarshal([]byte(timeUnsupportedPathsJSON), &server.TimeUnsupportedPaths)
		server.TrafficPeriodStart = periodStart
		server.TrafficPeriodEnd = periodEnd
		server.TrafficUploadBytes = up
		server.TrafficDownloadBytes = down
		server.NetworkUploadBPS = upBPS
		server.NetworkDownloadBPS = downBPS
		server.ProxyTrafficUploadBytes, server.ProxyTrafficDownloadBytes = proxyPeriodTraffic(periodKey, proxyPeriodKey, proxyUp, proxyDown)
		server.ProxyUploadBPS, server.ProxyDownloadBPS = proxyRate(parseNullTime(proxyReported), proxyUpBPS, proxyDownBPS, time.Now())
		server.ConnectivityLatencyMS = latency
		server.ConnectivityError = connectivityError
		if available == 1 {
			server.ConnectivityStatus = "available"
		} else if available == 0 {
			server.ConnectivityStatus = "unavailable"
		} else {
			server.ConnectivityStatus = "pending"
		}
		if reported.Valid {
			reportedAt = reported.String
			t := parseTime(reportedAt)
			server.TelemetryUpdatedAt = &t
		}
		if checked.Valid {
			checkedAt = checked.String
			t := parseTime(checkedAt)
			server.ConnectivityCheckedAt = &t
		}
		if timeChecked.Valid {
			t := parseTime(timeChecked.String)
			server.TimeCheckedAt = &t
		}
	}
	return rows.Err()
}

func serverIDQueryArgs(servers []model.Server) ([]any, string) {
	args := make([]any, len(servers))
	placeholders := make([]string, len(servers))
	for index := range servers {
		args[index] = servers[index].ID
		placeholders[index] = "?"
	}
	return args, strings.Join(placeholders, ",")
}

func (s *Store) UpdateServerTimeCheck(ctx context.Context, serverID int64, result model.TimeCheckResult) error {
	if serverID <= 0 {
		return errors.New("time check requires a server")
	}
	checkedAt := result.CheckedAt.UTC()
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `insert into server_telemetry(server_id,updated_at) values(?,?) on conflict(server_id) do nothing`, serverID, now())
	if err != nil {
		return err
	}
	unsupportedPaths, _ := json.Marshal(result.UnsupportedTimePaths)
	_, err = s.db.ExecContext(ctx, `update server_telemetry set time_check_status=?,time_offset_ms=?,time_effective_offset_ms=?,time_check_source=?,time_check_error=?,time_logical_active=?,time_unsupported_paths_json=?,time_checked_at=?,updated_at=? where server_id=?`, result.Status, result.RawOffsetMS, result.EffectiveOffsetMS, result.Source, result.Error, boolInt(result.LogicalTimeActive), string(unsupportedPaths), checkedAt.Format(time.RFC3339Nano), now(), serverID)
	return err
}

func rateWithinProbeTolerance(reported, calculated uint64) bool {
	var diff uint64
	if reported > calculated {
		diff = reported - calculated
	} else {
		diff = calculated - reported
	}
	return diff <= calculated*2+(1<<20)
}

func (s *Store) UpdateServerTelemetryReport(ctx context.Context, serverID int64, report model.HealthReport, window model.ServerTrafficWindow) error {
	if serverID <= 0 || window.Key == "" || window.Start.IsZero() || window.End.IsZero() {
		return errors.New("invalid server telemetry report window")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := report.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	nowText := ts.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `insert into server_telemetry(server_id,updated_at) values(?,?) on conflict(server_id) do nothing`, serverID, nowText); err != nil {
		return err
	}
	var periodKey string
	var periodUp, periodDown, previousUp, previousDown uint64
	var lastRawAt, previousChecked sql.NullString
	var previousAvailable, resourceHistoryEnabled int
	var previousLatency int64
	var previousError string
	if err := tx.QueryRowContext(ctx, `select period_key,traffic_upload_bytes,traffic_download_bytes,raw_upload_bytes,raw_download_bytes,last_reported_at,connectivity_available,connectivity_latency_ms,connectivity_checked_at,connectivity_error,resource_history_enabled from server_telemetry where server_id=?`, serverID).Scan(&periodKey, &periodUp, &periodDown, &previousUp, &previousDown, &lastRawAt, &previousAvailable, &previousLatency, &previousChecked, &previousError, &resourceHistoryEnabled); err != nil {
		return err
	}
	periodChanged := periodKey != window.Key
	hasBaseline := lastRawAt.Valid && !periodChanged
	if periodChanged {
		periodUp, periodDown = 0, 0
	}
	var uploadDelta, downloadDelta uint64
	var elapsed float64
	if hasBaseline {
		last := parseTime(lastRawAt.String)
		elapsed = ts.Sub(last).Seconds()
		if elapsed > 0 && elapsed <= 10*60 {
			if report.NetworkTotalUploadBytes >= previousUp {
				uploadDelta = report.NetworkTotalUploadBytes - previousUp
			}
			if report.NetworkTotalDownloadBytes >= previousDown {
				downloadDelta = report.NetworkTotalDownloadBytes - previousDown
			}
			maxDelta := uint64(elapsed * float64(uint64(100<<30)))
			if uploadDelta > maxDelta {
				uploadDelta = 0
			}
			if downloadDelta > maxDelta {
				downloadDelta = 0
			}
		}
	}
	periodUp += uploadDelta
	periodDown += downloadDelta
	uploadBPS, downloadBPS := report.NetworkUploadBPS, report.NetworkDownloadBPS
	if elapsed > 0 {
		calculatedUp := uint64(float64(uploadDelta) / elapsed)
		calculatedDown := uint64(float64(downloadDelta) / elapsed)
		if !rateWithinProbeTolerance(uploadBPS, calculatedUp) {
			uploadBPS = calculatedUp
		}
		if !rateWithinProbeTolerance(downloadBPS, calculatedDown) {
			downloadBPS = calculatedDown
		}
	}
	available, latency, checkedAt, connectivityError := previousAvailable, previousLatency, previousChecked, previousError
	_, err = tx.ExecContext(ctx, `update server_telemetry set period_key=?,period_start=?,period_end=?,traffic_upload_bytes=?,traffic_download_bytes=?,raw_upload_bytes=?,raw_download_bytes=?,network_upload_bps=?,network_download_bps=?,last_reported_at=?,connectivity_available=?,connectivity_latency_ms=?,connectivity_checked_at=?,connectivity_error=?,updated_at=? where server_id=?`, window.Key, window.Start.UTC().Format(time.RFC3339Nano), window.End.UTC().Format(time.RFC3339Nano), periodUp, periodDown, report.NetworkTotalUploadBytes, report.NetworkTotalDownloadBytes, uploadBPS, downloadBPS, nowText, available, latency, nullableString(checkedAt), connectivityError, nowText, serverID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	cpuUsage, memoryUsed, memoryTotal := report.CPUUsagePercent, report.MemoryUsedBytes, report.MemoryTotalBytes
	swapUsed, swapTotal := report.SwapUsedBytes, report.SwapTotalBytes
	diskUsed, diskTotal := report.DiskBytes, report.DiskTotalBytes
	tcpConnections, udpConnections, processes := report.TCPConnectionCount, report.UDPConnectionCount, report.ProcessCount
	if resourceHistoryEnabled == 0 {
		cpuUsage, memoryUsed, memoryTotal = 0, 0, 0
		swapUsed, swapTotal = 0, 0
		diskUsed, diskTotal = 0, 0
		tcpConnections, udpConnections, processes = 0, 0, 0
	}
	interval := s.metricSampleMinInterval
	if interval <= 0 {
		interval = defaultMetricSampleMinInterval
	}
	var lastSample sql.NullString
	history, err := s.historyDB()
	if err != nil {
		return nil
	}
	if err := history.QueryRowContext(ctx, `select max(sampled_at) from server_metric_samples where server_id=?`, serverID).Scan(&lastSample); err != nil {
		s.recordHistoryError(err)
		return nil
	}
	rateLimited := false
	if lastSample.Valid {
		if last := parseTime(lastSample.String); !last.IsZero() && ts.Sub(last) < interval {
			rateLimited = true
		}
	}
	if !rateLimited {
		if _, err := history.ExecContext(ctx, `insert into server_metric_samples(server_id,cpu_usage_percent,memory_used_bytes,memory_total_bytes,swap_used_bytes,swap_total_bytes,disk_used_bytes,disk_total_bytes,tcp_connection_count,udp_connection_count,process_count,resource_recorded,network_upload_bps,network_download_bps,traffic_upload_bytes,traffic_download_bytes,connectivity_available,connectivity_latency_ms,sampled_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, serverID, cpuUsage, memoryUsed, memoryTotal, swapUsed, swapTotal, diskUsed, diskTotal, tcpConnections, udpConnections, processes, resourceHistoryEnabled, uploadBPS, downloadBPS, periodUp, periodDown, available, latency, nowText); err != nil {
			s.recordHistoryError(err)
		}
	}
	return nil
}

func nullableString(value sql.NullString) any {
	if value.Valid {
		return value.String
	}
	return nil
}

func optionalPositiveID(value int64) any {
	if value > 0 {
		return value
	}
	return nil
}

func (s *Store) ListServerMetricSamples(ctx context.Context, serverID int64, limit int) ([]model.ServerMetricSample, error) {
	if limit <= 0 || limit > 2880 {
		limit = 120
	}
	columns := `id,server_id,cpu_usage_percent,memory_used_bytes,memory_total_bytes,disk_used_bytes,disk_total_bytes,tcp_connection_count,udp_connection_count,process_count,resource_recorded,network_upload_bps,network_download_bps,traffic_upload_bytes,traffic_download_bytes,connectivity_available,connectivity_latency_ms,sampled_at`
	query := `select ` + columns + ` from server_metric_samples`
	args := []any{}
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	if serverID > 0 {
		query += ` where server_id=?`
		args = append(args, serverID)
		query += ` order by sampled_at desc limit ?`
		args = append(args, limit)
	} else {
		serverRows, err := s.db.QueryContext(ctx, `select id from servers order by id`)
		if err != nil {
			return nil, err
		}
		ids := []int64{}
		for serverRows.Next() {
			var id int64
			if err := serverRows.Scan(&id); err != nil {
				_ = serverRows.Close()
				return nil, err
			}
			ids = append(ids, id)
		}
		if err := serverRows.Close(); err != nil {
			return nil, err
		}
		if err := serverRows.Err(); err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return []model.ServerMetricSample{}, nil
		}
		parts := make([]string, 0, len(ids))
		args = make([]any, 0, len(ids)*2)
		for _, id := range ids {
			parts = append(parts, `select * from (select `+columns+` from server_metric_samples where server_id=? order by sampled_at desc limit ?)`)
			args = append(args, id)
			args = append(args, limit)
		}
		query = `select ` + columns + ` from (` + strings.Join(parts, ` union all `) + `) order by server_id,sampled_at`
	}
	rows, err := history.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ServerMetricSample{}
	for rows.Next() {
		var item model.ServerMetricSample
		var available, resourceRecorded int
		var sampledAt string
		if err := rows.Scan(&item.ID, &item.ServerID, &item.CPUUsagePercent, &item.MemoryUsedBytes, &item.MemoryTotalBytes, &item.DiskUsedBytes, &item.DiskTotalBytes, &item.TCPConnectionCount, &item.UDPConnectionCount, &item.ProcessCount, &resourceRecorded, &item.NetworkUploadBPS, &item.NetworkDownloadBPS, &item.TrafficUploadBytes, &item.TrafficDownloadBytes, &available, &item.ConnectivityLatencyMS, &sampledAt); err != nil {
			return nil, err
		}
		item.ResourceRecorded = resourceRecorded != 0
		if available >= 0 {
			value := available == 1
			item.ConnectivityAvailable = &value
		}
		item.SampledAt = parseTime(sampledAt)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if serverID > 0 {
		for left, right := 0, len(out)-1; left < right; left, right = left+1, right-1 {
			out[left], out[right] = out[right], out[left]
		}
	}
	if err := s.overlayPublicLatencyOnMetricSamples(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ListServerResourceMetricPoints(ctx context.Context, serverID int64, from time.Time, bucket time.Duration) ([]model.ServerResourceMetricPoint, error) {
	if serverID <= 0 || from.IsZero() || bucket <= 0 {
		return nil, errors.New("invalid server resource metric query")
	}
	history, err := s.historyDB()
	if err != nil {
		return nil, err
	}
	settings, err := s.ListSettings(ctx)
	if err != nil {
		return nil, err
	}
	nowTime := time.Now().UTC()
	rawFrom := nowTime.Add(-time.Duration(ServerMonitoringRetentionDays(settings)) * 24 * time.Hour)
	hourlyFrom := nowTime.Add(-time.Duration(DefaultMetricHourlyRetentionDays) * 24 * time.Hour)
	points := []model.ServerResourceMetricPoint{}
	if from.Before(hourlyFrom) {
		dailyEnd := hourlyFrom
		if rawFrom.Before(dailyEnd) {
			dailyEnd = rawFrom
		}
		items, err := queryAggregatedMetricPoints(ctx, history, `server_metric_daily`, serverID, from.UTC(), dailyEnd)
		if err != nil {
			return nil, err
		}
		points = append(points, items...)
	}
	if from.Before(rawFrom) {
		start := from
		if start.Before(hourlyFrom) {
			start = hourlyFrom
		}
		items, err := queryAggregatedMetricPoints(ctx, history, `server_metric_hourly`, serverID, start.UTC(), rawFrom)
		if err != nil {
			return nil, err
		}
		points = append(points, items...)
	}
	rows, err := history.QueryContext(ctx, `select cpu_usage_percent,memory_used_bytes,memory_total_bytes,swap_used_bytes,swap_total_bytes,disk_used_bytes,disk_total_bytes,tcp_connection_count,udp_connection_count,process_count,network_upload_bps,network_download_bps,sampled_at from server_metric_samples where server_id=? and resource_recorded=1 and sampled_at>=? order by sampled_at`, serverID, from.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type aggregate struct {
		at                   time.Time
		cpuTotal             float64
		memoryUsedTotal      uint64
		memoryTotalTotal     uint64
		swapUsedTotal        uint64
		swapTotalTotal       uint64
		diskUsedTotal        uint64
		diskTotalTotal       uint64
		tcpConnectionTotal   uint64
		udpConnectionTotal   uint64
		processTotal         uint64
		networkUploadTotal   uint64
		networkDownloadTotal uint64
		count                uint64
	}
	groups := map[time.Time]*aggregate{}
	order := []time.Time{}
	for rows.Next() {
		var cpu float64
		var memoryUsed, memoryTotal, swapUsed, swapTotal, diskUsed, diskTotal, tcpConnections, udpConnections, processes, networkUpload, networkDownload uint64
		var sampledAt string
		if err := rows.Scan(&cpu, &memoryUsed, &memoryTotal, &swapUsed, &swapTotal, &diskUsed, &diskTotal, &tcpConnections, &udpConnections, &processes, &networkUpload, &networkDownload, &sampledAt); err != nil {
			return nil, err
		}
		at := parseTime(sampledAt)
		key := at.Truncate(bucket)
		group := groups[key]
		if group == nil {
			group = &aggregate{}
			groups[key] = group
			order = append(order, key)
		}
		group.at = at
		group.cpuTotal += cpu
		group.memoryUsedTotal += memoryUsed
		group.memoryTotalTotal += memoryTotal
		group.swapUsedTotal += swapUsed
		group.swapTotalTotal += swapTotal
		group.diskUsedTotal += diskUsed
		group.diskTotalTotal += diskTotal
		group.tcpConnectionTotal += tcpConnections
		group.udpConnectionTotal += udpConnections
		group.processTotal += processes
		group.networkUploadTotal += networkUpload
		group.networkDownloadTotal += networkDownload
		group.count++
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rawPoints := make([]model.ServerResourceMetricPoint, 0, len(order))
	for _, key := range order {
		group := groups[key]
		if group == nil || group.count == 0 {
			continue
		}
		rawPoints = append(rawPoints, model.ServerResourceMetricPoint{
			SampledAt:          group.at,
			CPUUsagePercent:    group.cpuTotal / float64(group.count),
			MemoryUsedBytes:    group.memoryUsedTotal / group.count,
			MemoryTotalBytes:   group.memoryTotalTotal / group.count,
			SwapUsedBytes:      group.swapUsedTotal / group.count,
			SwapTotalBytes:     group.swapTotalTotal / group.count,
			DiskUsedBytes:      group.diskUsedTotal / group.count,
			DiskTotalBytes:     group.diskTotalTotal / group.count,
			TCPConnectionCount: group.tcpConnectionTotal / group.count,
			UDPConnectionCount: group.udpConnectionTotal / group.count,
			ProcessCount:       group.processTotal / group.count,
			NetworkUploadBPS:   group.networkUploadTotal / group.count,
			NetworkDownloadBPS: group.networkDownloadTotal / group.count,
		})
	}
	if len(points) == 0 {
		return rawPoints, nil
	}
	for _, point := range rawPoints {
		if len(points) == 0 || point.SampledAt.After(points[len(points)-1].SampledAt) {
			points = append(points, point)
		}
	}
	return points, nil
}

func queryAggregatedMetricPoints(ctx context.Context, db *countingDB, table string, serverID int64, from, to time.Time) ([]model.ServerResourceMetricPoint, error) {
	if !to.After(from) {
		return []model.ServerResourceMetricPoint{}, nil
	}
	rows, err := db.QueryContext(ctx, `select cpu_avg,memory_used_avg,memory_total_avg,swap_used_avg,swap_total_avg,disk_used_avg,disk_total_avg,tcp_avg,udp_avg,process_avg,network_upload_avg,network_download_avg,bucket_start from `+table+` where server_id=? and bucket_start>=? and bucket_start<? order by bucket_start`, serverID, from.UTC().Format(time.RFC3339Nano), to.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ServerResourceMetricPoint{}
	for rows.Next() {
		var point model.ServerResourceMetricPoint
		var bucketStart string
		if err := rows.Scan(&point.CPUUsagePercent, &point.MemoryUsedBytes, &point.MemoryTotalBytes, &point.SwapUsedBytes, &point.SwapTotalBytes, &point.DiskUsedBytes, &point.DiskTotalBytes, &point.TCPConnectionCount, &point.UDPConnectionCount, &point.ProcessCount, &point.NetworkUploadBPS, &point.NetworkDownloadBPS, &bucketStart); err != nil {
			return nil, err
		}
		point.SampledAt = parseTime(bucketStart)
		out = append(out, point)
	}
	return out, rows.Err()
}

func (s *Store) DeleteServerTelemetry(ctx context.Context, serverID int64) error {
	history, err := s.historyDB()
	if err != nil {
		return err
	}
	if _, err := history.ExecContext(ctx, `delete from server_metric_samples where server_id=?`, serverID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `delete from server_connectivity_events where server_id=?`, serverID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from server_telemetry where server_id=?`, serverID); err != nil {
		return err
	}
	return tx.Commit()
}

// UpsertHealthTransition persists an Agent health report addressed by AgentID.
// The controller hot path uses ApplyHealthReport (keyed by server id, single
// transaction, no telemetry settings writes); this wrapper keeps the AgentID
// form for enrollment/recovery flows and tests.
func (s *Store) UpsertHealthTransition(ctx context.Context, report model.HealthReport, window model.ServerTrafficWindow) (model.ServerStatus, model.ServerStatus, error) {
	server, err := s.GetServerByAgent(ctx, report.AgentID)
	if err != nil {
		return "", "", err
	}
	result, err := s.ApplyHealthReport(ctx, server.ID, report, window)
	if err != nil {
		return result.OldStatus, result.NewStatus, err
	}
	return result.OldStatus, result.NewStatus, nil
}

func applyDetectedPublicIPs(server *model.Server, report model.HealthReport) {
	if ip, family := cleanPublicIP(report.PublicIPv4); family == "ipv4" {
		server.PublicIPv4 = ip
	}
	if ip, family := cleanPublicIP(report.PublicIPv6); family == "ipv6" {
		server.PublicIPv6 = ip
	}
	if ip, family := cleanPublicIP(report.InterfaceIPv6); family == "ipv6" {
		server.InterfaceIPv6 = ip
	} else {
		server.InterfaceIPv6 = ""
	}
	normalizeServerEntryIP(server)
}

func normalizeServerEntryIP(server *model.Server) {
	if server.EntryIPMode == "" {
		server.EntryIPMode = model.EntryIPModeAuto
	}
	server.EntryAddress = strings.TrimSpace(server.EntryAddress)
	if server.EntryIPMode != model.EntryIPModeDDNS {
		server.EntryDDNSRecordID = nil
		server.EntryDDNSDomain = ""
	}
	switch server.EntryIPMode {
	case model.EntryIPModeCustom:
		return
	case model.EntryIPModeIPv4, model.EntryIPModeIPv6:
		return
	case model.EntryIPModeDDNS:
		if server.EntryDDNSRecordID == nil || *server.EntryDDNSRecordID <= 0 {
			server.EntryIPMode = model.EntryIPModeAuto
			server.EntryDDNSRecordID = nil
			server.EntryDDNSDomain = ""
		}
	default:
		server.EntryIPMode = model.EntryIPModeAuto
	}
}

func normalizeServerRegion(server *model.Server) {
	server.RegionCode = normalizeRegionCode(server.RegionCode)
	server.DetectedRegionCode = normalizeRegionCode(server.DetectedRegionCode)
	if strings.EqualFold(strings.TrimSpace(server.RegionMode), "manual") && server.RegionCode != "" {
		server.RegionMode = "manual"
		return
	}
	server.RegionMode = "auto"
	server.RegionCode = ""
}

func normalizeRegionCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return ""
	}
	return code
}

func cleanPublicIP(raw string) (string, string) {
	raw = strings.Trim(strings.TrimSpace(raw), "[]")
	if raw == "" {
		return "", ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() {
		return "", ""
	}
	if addr.Is4() {
		return addr.String(), "ipv4"
	}
	return addr.String(), "ipv6"
}

func (s *Store) MarkStaleServersOfflineEffective(ctx context.Context, now time.Time, defaultAfter time.Duration) ([]model.Server, error) {
	defaultSeconds := int64(defaultAfter / time.Second)
	if defaultSeconds <= 0 {
		defaultSeconds = 1
	}
	rows, err := s.db.QueryContext(ctx, `select s.id,s.name,coalesce(s.agent_id,''),s.status,s.last_seen_at,coalesce(t.offline_notify_enabled,1),coalesce(t.offline_after_seconds,0)
		from servers s left join server_telemetry t on t.server_id=s.id
		where s.status in ('online','degraded','unknown') and s.agent_id is not null and s.agent_id<>'' and s.last_seen_at is not null
		and unixepoch(?) - unixepoch(s.last_seen_at) >= case when coalesce(t.offline_after_seconds,0)>0 then t.offline_after_seconds else ? end`, now.UTC().Format(time.RFC3339Nano), defaultSeconds)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stale := make([]model.Server, 0)
	for rows.Next() {
		var item model.Server
		var lastSeen string
		var notifyEnabled int
		if err := rows.Scan(&item.ID, &item.Name, &item.AgentID, &item.Status, &lastSeen, &notifyEnabled, &item.OfflineAfterSeconds); err != nil {
			return nil, err
		}
		lastSeenAt := parseTime(lastSeen)
		item.LastSeenAt = &lastSeenAt
		item.OfflineNotifyEnabled = notifyEnabled != 0
		stale = append(stale, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(stale) == 0 {
		return nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	marked := []model.Server{}
	for _, item := range stale {
		// A status transition is runtime state, not topology content: it must
		// not churn servers.updated_at (the routing-topology revision source).
		// last_seen_at stays the last accepted heartbeat. Overwriting it with the
		// sweep time made a dead Agent look recently seen and hid the gap the
		// presence view is supposed to show.
		res, err := tx.ExecContext(ctx, `update servers set status='offline' where id=? and status in ('online','degraded','unknown')`, item.ID)
		if err != nil {
			return nil, err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if affected == 1 {
			threshold := defaultAfter
			if item.OfflineAfterSeconds > 0 {
				threshold = time.Duration(item.OfflineAfterSeconds) * time.Second
			}
			effectiveAt := item.LastSeenAt.UTC().Add(threshold)
			available := false
			if _, err := insertConnectivityEvent(ctx, tx, model.ServerConnectivityEvent{ServerID: item.ID, Kind: model.ConnectivityEventServerOffline, Available: &available, Source: "offline_monitor", EffectiveAt: effectiveAt, EventKey: "offline:" + effectiveAt.Format(time.RFC3339Nano)}); err != nil {
				return nil, err
			}
			marked = append(marked, item)
		}
	}
	if len(marked) == 0 {
		return nil, tx.Commit()
	}
	return marked, tx.Commit()
}

func (s *Store) CreateInbound(ctx context.Context, v *model.Inbound) error {
	if v.Protocol != model.ProtocolSSH && strings.TrimSpace(v.ConfigJSON) != "" {
		if err := core.ValidatePersistedInboundConfigJSON(v.Protocol, v.ConfigJSON); err != nil {
			return err
		}
	}
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	if v.EntryIPMode == "" {
		v.EntryIPMode = model.EntryIPModeAuto
	}
	if v.DNSRecordTypes == "" {
		v.DNSRecordTypes = "auto"
	}
	res, err := s.db.ExecContext(ctx, `insert into inbounds(server_id,name,protocol,listen_ip,port,advertise_port,entry_ip_mode,external_ip,dns_sync_enabled,dns_credential_id,dns_domain,dns_proxy_enabled,dns_record_types,ddns_record_id,dns_sync_status,dns_sync_error,dns_last_synced_at,tls,config_json,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Name, v.Protocol, v.ListenIP, v.Port, v.AdvertisePort, v.EntryIPMode, v.ExternalIP, boolInt(v.DNSSyncEnabled), v.DNSCredentialID, v.DNSDomain, boolInt(v.DNSProxyEnabled), v.DNSRecordTypes, v.DDNSRecordID, v.DNSSyncStatus, v.DNSSyncError, timePtrString(v.DNSLastSyncedAt), boolInt(v.TLS), v.ConfigJSON, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}
func (s *Store) UpdateInbound(ctx context.Context, v *model.Inbound) error {
	if v.Protocol != model.ProtocolSSH && strings.TrimSpace(v.ConfigJSON) != "" {
		if err := core.ValidatePersistedInboundConfigJSON(v.Protocol, v.ConfigJSON); err != nil {
			return err
		}
	}
	if v.EntryIPMode == "" {
		v.EntryIPMode = model.EntryIPModeAuto
	}
	if v.DNSRecordTypes == "" {
		v.DNSRecordTypes = "auto"
	}
	_, err := s.db.ExecContext(ctx, `update inbounds set server_id=?,name=?,protocol=?,listen_ip=?,port=?,advertise_port=?,entry_ip_mode=?,external_ip=?,dns_sync_enabled=?,dns_credential_id=?,dns_domain=?,dns_proxy_enabled=?,dns_record_types=?,ddns_record_id=?,dns_sync_status=?,dns_sync_error=?,dns_last_synced_at=?,tls=?,config_json=?,enabled=?,updated_at=? where id=?`, v.ServerID, v.Name, v.Protocol, v.ListenIP, v.Port, v.AdvertisePort, v.EntryIPMode, v.ExternalIP, boolInt(v.DNSSyncEnabled), v.DNSCredentialID, v.DNSDomain, boolInt(v.DNSProxyEnabled), v.DNSRecordTypes, v.DDNSRecordID, v.DNSSyncStatus, v.DNSSyncError, timePtrString(v.DNSLastSyncedAt), boolInt(v.TLS), v.ConfigJSON, boolInt(v.Enabled), now(), v.ID)
	return err
}
func (s *Store) ListInbounds(ctx context.Context) ([]model.Inbound, error) {
	rows, err := s.db.QueryContext(ctx, `select i.id,i.server_id,i.name,i.protocol,i.listen_ip,i.port,coalesce(i.advertise_port,0),coalesce(i.entry_ip_mode,'auto'),coalesce(i.external_ip,''),coalesce(i.dns_sync_enabled,0),i.dns_credential_id,coalesce(i.dns_domain,''),coalesce(i.dns_proxy_enabled,0),coalesce(i.dns_record_types,'auto'),i.ddns_record_id,coalesce(d.domain,''),coalesce(i.dns_sync_status,''),coalesce(i.dns_sync_error,''),i.dns_last_synced_at,i.tls,i.config_json,i.enabled,i.created_at,i.updated_at,coalesce(b.mode,''),b.certificate_id,coalesce(b.server_name,''),coalesce(sr.listener_mode,''),coalesce(sr.port,0),coalesce(sr.protocol_version,0),coalesce(sr.config_version,0) from inbounds i left join probe_ddns_records d on d.id=i.ddns_record_id left join inbound_certificate_bindings b on b.inbound_id=i.id left join snell_listener_runtime sr on sr.inbound_id=i.id order by i.id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Inbound
	for rows.Next() {
		var v model.Inbound
		var tls, en, dnsSync, dnsProxy int
		var ca, ua string
		var dnsCredentialID, certificateID, ddnsRecordID sql.NullInt64
		var dnsSynced sql.NullString
		if err := rows.Scan(&v.ID, &v.ServerID, &v.Name, &v.Protocol, &v.ListenIP, &v.Port, &v.AdvertisePort, &v.EntryIPMode, &v.ExternalIP, &dnsSync, &dnsCredentialID, &v.DNSDomain, &dnsProxy, &v.DNSRecordTypes, &ddnsRecordID, &v.DDNSDomain, &v.DNSSyncStatus, &v.DNSSyncError, &dnsSynced, &tls, &v.ConfigJSON, &en, &ca, &ua, &v.CertificateMode, &certificateID, &v.CertificateDomain, &v.SnellActiveMode, &v.SnellActivePort, &v.SnellActiveVersion, &v.SnellConfigVersion); err != nil {
			return nil, err
		}
		if v.EntryIPMode == "" {
			v.EntryIPMode = model.EntryIPModeAuto
		}
		if v.DNSRecordTypes == "" {
			v.DNSRecordTypes = "auto"
		}
		v.DNSSyncEnabled = dnsSync == 1
		if dnsCredentialID.Valid {
			v.DNSCredentialID = &dnsCredentialID.Int64
		}
		if certificateID.Valid {
			v.CertificateID = &certificateID.Int64
		}
		v.DNSProxyEnabled = dnsProxy == 1
		if ddnsRecordID.Valid {
			v.DDNSRecordID = &ddnsRecordID.Int64
		}
		if dnsSynced.Valid && dnsSynced.String != "" {
			t := parseTime(dnsSynced.String)
			v.DNSLastSyncedAt = &t
		}
		v.TLS = tls == 1
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) UpdateInboundDNSSyncResult(ctx context.Context, id int64, status, syncError string, syncedAt *time.Time) error {
	_, err := s.db.ExecContext(ctx, `update inbounds set dns_sync_status=?, dns_sync_error=?, dns_last_synced_at=coalesce(?,dns_last_synced_at), updated_at=? where id=?`, status, syncError, timePtrString(syncedAt), now(), id)
	return err
}

func (s *Store) GetInbound(ctx context.Context, id int64) (*model.Inbound, error) {
	items, err := s.ListInbounds(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) ApplySSHDeploymentState(ctx context.Context, hostKey model.SSHServerHostKey, deployments []model.SSHPasswordDeployment, taskID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if current, err := sshDeploymentWriteCurrent(ctx, tx, hostKey.ServerID, hostKey.ConfigVersion, taskID); !current || err != nil {
		return err
	}

	ts := now()
	if _, err := tx.ExecContext(ctx, `insert into ssh_server_host_keys(server_id,public_key,fingerprint,config_version,updated_at) values(?,?,?,?,?) on conflict(server_id) do update set public_key=excluded.public_key,fingerprint=excluded.fingerprint,config_version=excluded.config_version,updated_at=excluded.updated_at`, hostKey.ServerID, hostKey.PublicKey, hostKey.Fingerprint, hostKey.ConfigVersion, ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into ssh_deployment_plans(server_id,plan_digest,config_version,updated_at) values(?,?,?,?) on conflict(server_id) do update set plan_digest=excluded.plan_digest,config_version=excluded.config_version,updated_at=excluded.updated_at`, hostKey.ServerID, hostKey.PlanDigest, hostKey.ConfigVersion, ts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from ssh_password_deployments where server_id=?`, hostKey.ServerID); err != nil {
		return err
	}
	for _, deployment := range deployments {
		if deployment.UserID <= 0 || deployment.ServerID != 0 && deployment.ServerID != hostKey.ServerID || strings.TrimSpace(deployment.PasswordDigest) == "" {
			return errors.New("invalid SSH password deployment state")
		}
		status := strings.TrimSpace(deployment.CredentialStatus)
		if status == "" {
			status = "active"
		}
		if _, err := tx.ExecContext(ctx, `insert into ssh_password_deployments(server_id,user_id,device_id_hash,credential_epoch,credential_status,password_digest,config_version,updated_at) values(?,?,?,?,?,?,?,?)`, hostKey.ServerID, deployment.UserID, strings.TrimSpace(deployment.DeviceIDHash), deployment.CredentialEpoch, status, deployment.PasswordDigest, hostKey.ConfigVersion, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ClearSSHDeploymentState(ctx context.Context, task model.AgentTask) error {
	serverID := task.ServerID
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if current, err := sshDeploymentWriteCurrent(ctx, tx, serverID, task.ConfigVersion, task.ID); !current || err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `delete from ssh_password_deployments where server_id=?`, serverID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from ssh_server_host_keys where server_id=?`, serverID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from ssh_deployment_plans where server_id=?`, serverID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetSSHServerHostKey(ctx context.Context, serverID int64) (*model.SSHServerHostKey, error) {
	var v model.SSHServerHostKey
	var updatedAt string
	err := s.db.QueryRowContext(ctx, `select h.server_id,h.public_key,h.fingerprint,coalesce(p.plan_digest,''),h.config_version,h.updated_at from ssh_server_host_keys h left join ssh_deployment_plans p on p.server_id=h.server_id where h.server_id=?`, serverID).Scan(&v.ServerID, &v.PublicKey, &v.Fingerprint, &v.PlanDigest, &v.ConfigVersion, &updatedAt)
	if err != nil {
		return nil, err
	}
	v.UpdatedAt = parseTime(updatedAt)
	return &v, nil
}

func (s *Store) ListSSHPasswordDeploymentsForUser(ctx context.Context, userID int64) ([]model.SSHPasswordDeployment, error) {
	rows, err := s.db.QueryContext(ctx, `select server_id,user_id,device_id_hash,credential_epoch,credential_status,password_digest,config_version,updated_at from ssh_password_deployments where user_id=? order by server_id,device_id_hash,credential_epoch`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SSHPasswordDeployment{}
	for rows.Next() {
		var item model.SSHPasswordDeployment
		var updatedAt string
		if err := rows.Scan(&item.ServerID, &item.UserID, &item.DeviceIDHash, &item.CredentialEpoch, &item.CredentialStatus, &item.PasswordDigest, &item.ConfigVersion, &updatedAt); err != nil {
			return nil, err
		}
		item.UpdatedAt = parseTime(updatedAt)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) CreateUserGroup(ctx context.Context, v *model.UserGroup) error {
	if v.Role == "" {
		v.Role = model.RoleViewer
	}
	policy := v.SubscriptionCustomPathPolicy
	if policy == "" {
		policy = model.SubscriptionCustomPathInherit
	}
	switch policy {
	case model.SubscriptionCustomPathInherit, model.SubscriptionCustomPathAllow, model.SubscriptionCustomPathDeny:
	default:
		return fmt.Errorf("invalid subscription custom path policy %q", policy)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	v.SubscriptionCustomPathPolicy = policy
	res, err := tx.ExecContext(ctx, `insert into user_groups(name,description,role,system_key,enabled,created_at,updated_at) values(?,?,?,?,?,?,?)`, v.Name, v.Description, v.Role, v.SystemKey, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	if policy != model.SubscriptionCustomPathInherit {
		if _, err := tx.ExecContext(ctx, `insert into subscription_custom_path_group_policies(group_id,mode,updated_at) values(?,?,?) on conflict(group_id) do update set mode=excluded.mode,updated_at=excluded.updated_at`, v.ID, policy, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateUserGroup(ctx context.Context, v *model.UserGroup) error {
	switch v.SubscriptionCustomPathPolicy {
	case "", model.SubscriptionCustomPathInherit, model.SubscriptionCustomPathAllow, model.SubscriptionCustomPathDeny:
	default:
		return fmt.Errorf("invalid subscription custom path policy %q", v.SubscriptionCustomPathPolicy)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	if _, err := tx.ExecContext(ctx, `update user_groups set name=?,description=?,role=?,system_key=?,enabled=?,updated_at=? where id=?`, v.Name, v.Description, v.Role, v.SystemKey, boolInt(v.Enabled), ts, v.ID); err != nil {
		return err
	}
	switch v.SubscriptionCustomPathPolicy {
	case model.SubscriptionCustomPathInherit:
		if _, err := tx.ExecContext(ctx, `delete from subscription_custom_path_group_policies where group_id=?`, v.ID); err != nil {
			return err
		}
	case model.SubscriptionCustomPathAllow, model.SubscriptionCustomPathDeny:
		if _, err := tx.ExecContext(ctx, `insert into subscription_custom_path_group_policies(group_id,mode,updated_at) select id,?,? from user_groups where id=? on conflict(group_id) do update set mode=excluded.mode,updated_at=excluded.updated_at`, v.SubscriptionCustomPathPolicy, ts, v.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListUserGroups(ctx context.Context) ([]model.UserGroup, error) {
	rows, err := s.db.QueryContext(ctx, `select g.id,g.name,g.description,g.role,g.system_key,g.enabled,coalesce(p.mode,'inherit'),g.created_at,g.updated_at from user_groups g left join subscription_custom_path_group_policies p on p.group_id=g.id order by case g.system_key when 'administrators' then 0 when 'users' then 1 else 2 end,g.id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanUserGroups(rows)
}

func (s *Store) GetUserGroup(ctx context.Context, id int64) (*model.UserGroup, error) {
	rows, err := s.db.QueryContext(ctx, `select g.id,g.name,g.description,g.role,g.system_key,g.enabled,coalesce(p.mode,'inherit'),g.created_at,g.updated_at from user_groups g left join subscription_custom_path_group_policies p on p.group_id=g.id where g.id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanUserGroups(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func scanUserGroups(rows *sql.Rows) ([]model.UserGroup, error) {
	var out []model.UserGroup
	for rows.Next() {
		var v model.UserGroup
		var enabled int
		var policy string
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.Name, &v.Description, &v.Role, &v.SystemKey, &enabled, &policy, &ca, &ua); err != nil {
			return nil, err
		}
		v.Enabled = enabled == 1
		v.SubscriptionCustomPathPolicy = model.SubscriptionCustomPathPolicy(policy)
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) CreateUserGroupMember(ctx context.Context, v *model.UserGroupMember) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	_, err := s.db.ExecContext(ctx, `insert into user_group_members(group_id,user_id,enabled,created_at,updated_at) values(?,?,?,?,?) on conflict(group_id,user_id) do update set enabled=excluded.enabled, updated_at=excluded.updated_at`, v.GroupID, v.UserID, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	current, err := s.GetUserGroupMemberByPair(ctx, v.GroupID, v.UserID)
	if err != nil {
		return err
	}
	*v = *current
	return nil
}

func (s *Store) UpdateUserGroupMember(ctx context.Context, v *model.UserGroupMember) error {
	_, err := s.db.ExecContext(ctx, `update user_group_members set group_id=?,user_id=?,enabled=?,updated_at=? where id=?`, v.GroupID, v.UserID, boolInt(v.Enabled), now(), v.ID)
	return err
}

func (s *Store) ListUserGroupMembers(ctx context.Context) ([]model.UserGroupMember, error) {
	rows, err := s.db.QueryContext(ctx, `select id,group_id,user_id,enabled,created_at,updated_at from user_group_members order by id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanUserGroupMembers(rows)
}

func (s *Store) GetUserGroupMember(ctx context.Context, id int64) (*model.UserGroupMember, error) {
	rows, err := s.db.QueryContext(ctx, `select id,group_id,user_id,enabled,created_at,updated_at from user_group_members where id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanUserGroupMembers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) GetUserGroupMemberByPair(ctx context.Context, groupID, userID int64) (*model.UserGroupMember, error) {
	rows, err := s.db.QueryContext(ctx, `select id,group_id,user_id,enabled,created_at,updated_at from user_group_members where group_id=? and user_id=?`, groupID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanUserGroupMembers(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func scanUserGroupMembers(rows *sql.Rows) ([]model.UserGroupMember, error) {
	var out []model.UserGroupMember
	for rows.Next() {
		var v model.UserGroupMember
		var enabled int
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.GroupID, &v.UserID, &enabled, &ca, &ua); err != nil {
			return nil, err
		}
		v.Enabled = enabled == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) DeleteUserGroupMembersForGroup(ctx context.Context, groupID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from user_group_members where group_id=?`, groupID)
	return err
}

func (s *Store) DeleteUserGroupMembersForUser(ctx context.Context, userID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from user_group_members where user_id=?`, userID)
	return err
}

func (s *Store) CreateOutbound(ctx context.Context, v *model.Outbound) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	res, err := s.db.ExecContext(ctx, `insert into outbounds(server_id,next_server_id,name,protocol,target_address,target_port,config_json,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.NextServerID, v.Name, v.Protocol, v.TargetAddress, v.TargetPort, v.ConfigJSON, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}
func (s *Store) UpdateOutbound(ctx context.Context, v *model.Outbound) error {
	_, err := s.db.ExecContext(ctx, `update outbounds set server_id=?,next_server_id=?,name=?,protocol=?,target_address=?,target_port=?,config_json=?,enabled=?,updated_at=? where id=?`, v.ServerID, v.NextServerID, v.Name, v.Protocol, v.TargetAddress, v.TargetPort, v.ConfigJSON, boolInt(v.Enabled), now(), v.ID)
	return err
}
func (s *Store) ListOutbounds(ctx context.Context) ([]model.Outbound, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,next_server_id,name,protocol,target_address,target_port,config_json,enabled,created_at,updated_at from outbounds order by id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Outbound
	for rows.Next() {
		var v model.Outbound
		var next sql.NullInt64
		var en int
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.ServerID, &next, &v.Name, &v.Protocol, &v.TargetAddress, &v.TargetPort, &v.ConfigJSON, &en, &ca, &ua); err != nil {
			return nil, err
		}
		if next.Valid {
			v.NextServerID = &next.Int64
		}
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) GetOutbound(ctx context.Context, id int64) (*model.Outbound, error) {
	items, err := s.ListOutbounds(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func setStoredRoutingRuleBinding(v *model.RoutingRule) {
	switch v.Action {
	case model.RouteActionInterface:
		v.OutboundTag = v.InterfaceName
	case model.RouteActionSourcePrefix:
		v.OutboundTag = v.SourcePrefix
	case model.RouteActionProxyPath:
		switch {
		case strings.TrimSpace(v.InterfaceName) != "":
			v.OutboundTag = v.InterfaceName
		case strings.TrimSpace(v.SourcePrefix) != "":
			v.OutboundTag = v.SourcePrefix
		default:
			v.OutboundTag = ""
		}
	}
}

func (s *Store) CreateRoutingRule(ctx context.Context, v *model.RoutingRule) error {
	setStoredRoutingRuleBinding(v)
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	res, err := s.db.ExecContext(ctx, `insert into routing_rules(server_id,scope,proxy_path_id,stage_step_id,sort_position,match_source,rule_set_id,dns_resolver,name,priority,match_json,action,outbound_id,external_outbound_id,target_proxy_path_id,family_split_template_id,family_dns_strategy,target_server_id,outbound_tag,sync_group_id,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Scope, v.ProxyPathID, v.StageStepID, v.SortPosition, v.MatchSource, v.RuleSetID, v.DNSResolver, v.Name, v.Priority, v.MatchJSON, v.Action, v.OutboundID, v.ExternalOutboundID, v.TargetProxyPathID, v.FamilySplitTemplateID, v.FamilyDNSStrategy, v.TargetServerID, v.OutboundTag, v.SyncGroupID, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateRoutingRule(ctx context.Context, v *model.RoutingRule) error {
	setStoredRoutingRuleBinding(v)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	if _, err := tx.ExecContext(ctx, `update routing_rules set server_id=?,scope=?,proxy_path_id=?,stage_step_id=?,sort_position=?,match_source=?,rule_set_id=?,dns_resolver=?,name=?,priority=?,match_json=?,action=?,outbound_id=?,external_outbound_id=?,target_proxy_path_id=?,family_split_template_id=?,family_dns_strategy=?,target_server_id=?,outbound_tag=?,sync_group_id=?,enabled=?,updated_at=? where id=?`, v.ServerID, v.Scope, v.ProxyPathID, v.StageStepID, v.SortPosition, v.MatchSource, v.RuleSetID, v.DNSResolver, v.Name, v.Priority, v.MatchJSON, v.Action, v.OutboundID, v.ExternalOutboundID, v.TargetProxyPathID, v.FamilySplitTemplateID, v.FamilyDNSStrategy, v.TargetServerID, v.OutboundTag, v.SyncGroupID, boolInt(v.Enabled), ts, v.ID); err != nil {
		return err
	}
	if strings.TrimSpace(v.SyncGroupID) != "" {
		if _, err := tx.ExecContext(ctx, `update routing_rules set name=?,match_source=?,rule_set_id=?,dns_resolver=?,match_json=?,updated_at=? where sync_group_id=? and id<>?`, v.Name, v.MatchSource, v.RuleSetID, v.DNSResolver, v.MatchJSON, ts, v.SyncGroupID, v.ID); err != nil {
			return err
		}
	}
	v.UpdatedAt = parseTime(ts)
	return tx.Commit()
}

func (s *Store) DeleteRoutingRules(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			return errors.New("routing rule ids must be positive")
		}
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `delete from routing_rules where id in (`+strings.Join(placeholders, ",")+`)`, args...) // #nosec G202 -- placeholders contains only generated question marks.
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != int64(len(ids)) {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) CreateSyncedRoutingRule(ctx context.Context, v *model.RoutingRule, sourceRuleID int64, groupID string) error {
	groupID = strings.TrimSpace(groupID)
	if sourceRuleID <= 0 || groupID == "" {
		return errors.New("source routing rule and sync group are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var sourceGroup string
	if err := tx.QueryRowContext(ctx, `select sync_group_id from routing_rules where id=?`, sourceRuleID).Scan(&sourceGroup); err != nil {
		return err
	}
	if strings.TrimSpace(sourceGroup) == "" {
		sourceGroup = groupID
		if _, err := tx.ExecContext(ctx, `update routing_rules set sync_group_id=?,updated_at=? where id=?`, sourceGroup, now(), sourceRuleID); err != nil {
			return err
		}
	}
	v.SyncGroupID = sourceGroup
	setStoredRoutingRuleBinding(v)
	ts := now()
	res, err := tx.ExecContext(ctx, `insert into routing_rules(server_id,scope,proxy_path_id,stage_step_id,sort_position,match_source,rule_set_id,dns_resolver,name,priority,match_json,action,outbound_id,external_outbound_id,target_proxy_path_id,family_split_template_id,family_dns_strategy,target_server_id,outbound_tag,sync_group_id,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Scope, v.ProxyPathID, v.StageStepID, v.SortPosition, v.MatchSource, v.RuleSetID, v.DNSResolver, v.Name, v.Priority, v.MatchJSON, v.Action, v.OutboundID, v.ExternalOutboundID, v.TargetProxyPathID, v.FamilySplitTemplateID, v.FamilyDNSStrategy, v.TargetServerID, v.OutboundTag, v.SyncGroupID, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	v.CreatedAt, v.UpdatedAt = parseTime(ts), parseTime(ts)
	return tx.Commit()
}

func (s *Store) ListRoutingRules(ctx context.Context) ([]model.RoutingRule, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,scope,proxy_path_id,stage_step_id,sort_position,match_source,rule_set_id,dns_resolver,name,priority,match_json,action,outbound_id,external_outbound_id,target_proxy_path_id,family_split_template_id,family_dns_strategy,target_server_id,outbound_tag,sync_group_id,enabled,created_at,updated_at from routing_rules order by case when scope='path_stage' then 0 else 1 end,proxy_path_id,sort_position,priority,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RoutingRule
	for rows.Next() {
		var v model.RoutingRule
		var pathID, stageStepID, ruleSetID, outboundID, externalID, targetPathID, templateID, targetID sql.NullInt64
		var en int
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.ServerID, &v.Scope, &pathID, &stageStepID, &v.SortPosition, &v.MatchSource, &ruleSetID, &v.DNSResolver, &v.Name, &v.Priority, &v.MatchJSON, &v.Action, &outboundID, &externalID, &targetPathID, &templateID, &v.FamilyDNSStrategy, &targetID, &v.OutboundTag, &v.SyncGroupID, &en, &ca, &ua); err != nil {
			return nil, err
		}
		if pathID.Valid {
			v.ProxyPathID = &pathID.Int64
		}
		if stageStepID.Valid {
			v.StageStepID = &stageStepID.Int64
		}
		if ruleSetID.Valid {
			v.RuleSetID = &ruleSetID.Int64
		}
		if outboundID.Valid {
			v.OutboundID = &outboundID.Int64
		}
		if externalID.Valid {
			v.ExternalOutboundID = &externalID.Int64
		}
		if targetPathID.Valid {
			v.TargetProxyPathID = &targetPathID.Int64
		}
		if templateID.Valid {
			v.FamilySplitTemplateID = &templateID.Int64
		}
		if targetID.Valid {
			v.TargetServerID = &targetID.Int64
		}
		switch v.Action {
		case model.RouteActionInterface:
			v.InterfaceName = v.OutboundTag
		case model.RouteActionSourcePrefix:
			v.SourcePrefix = v.OutboundTag
		case model.RouteActionProxyPath:
			if _, err := netip.ParsePrefix(v.OutboundTag); err == nil {
				v.SourcePrefix = v.OutboundTag
			} else {
				v.InterfaceName = v.OutboundTag
			}
		}
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) GetRoutingRule(ctx context.Context, id int64) (*model.RoutingRule, error) {
	items, err := s.ListRoutingRules(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) CreateExternalOutbound(ctx context.Context, v *model.ExternalOutbound) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	res, err := s.db.ExecContext(ctx, `insert into external_outbounds(server_id,name,protocol,scope,target_address,target_port,config_json,region_mode,region_code,expose_to_users,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Name, v.Protocol, v.Scope, v.TargetAddress, v.TargetPort, v.ConfigJSON, v.RegionMode, v.RegionCode, boolInt(v.ExposeToUsers), boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateExternalOutbound(ctx context.Context, v *model.ExternalOutbound) error {
	_, err := s.db.ExecContext(ctx, `update external_outbounds set server_id=?,name=?,protocol=?,scope=?,target_address=?,target_port=?,config_json=?,region_mode=?,region_code=?,expose_to_users=?,enabled=?,updated_at=? where id=?`, v.ServerID, v.Name, v.Protocol, v.Scope, v.TargetAddress, v.TargetPort, v.ConfigJSON, v.RegionMode, v.RegionCode, boolInt(v.ExposeToUsers), boolInt(v.Enabled), now(), v.ID)
	return err
}

func (s *Store) ListExternalOutbounds(ctx context.Context) ([]model.ExternalOutbound, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,name,protocol,scope,target_address,target_port,config_json,coalesce(region_mode,'auto'),coalesce(region_code,''),expose_to_users,enabled,created_at,updated_at from external_outbounds order by id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ExternalOutbound
	for rows.Next() {
		var v model.ExternalOutbound
		var serverID sql.NullInt64
		var expose, en int
		var ca, ua string
		if err := rows.Scan(&v.ID, &serverID, &v.Name, &v.Protocol, &v.Scope, &v.TargetAddress, &v.TargetPort, &v.ConfigJSON, &v.RegionMode, &v.RegionCode, &expose, &en, &ca, &ua); err != nil {
			return nil, err
		}
		if serverID.Valid {
			v.ServerID = &serverID.Int64
		}
		v.ExposeToUsers = expose == 1
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := s.loadExternalOutboundProbes(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetExternalOutbound(ctx context.Context, id int64) (*model.ExternalOutbound, error) {
	items, err := s.ListExternalOutbounds(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) CreateProxyPath(ctx context.Context, v *model.ProxyPath) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	if err := encodeProxyPathNameTemplate(v); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `insert into proxy_paths(inbound_id,kind,branch_source_step_id,name_mode,name_template_json,exit_region_mode,exit_region_code,secret,enabled,template_id,family,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?)`, zeroToNull(v.InboundID), v.Kind, v.BranchSourceStepID, v.NameMode, v.NameTemplateJSON, v.ExitRegionMode, v.ExitRegionCode, v.Secret, boolInt(v.Enabled), v.TemplateID, v.Family, ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) CreateProxyPathComposition(ctx context.Context, path *model.ProxyPath, steps []model.ProxyPathStep) error {
	if len(steps) == 0 {
		return errors.New("proxy path composition requires at least one step")
	}
	ts := now()
	if err := encodeProxyPathNameTemplate(path); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	path.CreatedAt = parseTime(ts)
	path.UpdatedAt = path.CreatedAt
	if path.ID <= 0 {
		return errors.New("proxy path composition id is required")
	}
	_, err = tx.ExecContext(ctx, `insert into proxy_paths(id,inbound_id,kind,branch_source_step_id,name_mode,name_template_json,exit_region_mode,exit_region_code,secret,enabled,template_id,family,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, path.ID, zeroToNull(path.InboundID), path.Kind, path.BranchSourceStepID, path.NameMode, path.NameTemplateJSON, path.ExitRegionMode, path.ExitRegionCode, path.Secret, boolInt(path.Enabled), path.TemplateID, path.Family, ts, ts)
	if err != nil {
		return err
	}
	for index := range steps {
		step := &steps[index]
		step.PathID = path.ID
		step.CreatedAt = parseTime(ts)
		step.UpdatedAt = step.CreatedAt
		result, err := tx.ExecContext(ctx, `insert into proxy_path_steps(path_id,position,node_type,transport_mode,processing_role,server_id,inbound_id,external_outbound_id,config_json,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?)`, step.PathID, step.Position, step.NodeType, step.TransportMode, boolInt(step.ProcessingRole), step.ServerID, step.InboundID, step.ExternalOutboundID, step.ConfigJSON, ts, ts)
		if err != nil {
			return err
		}
		step.ID, err = result.LastInsertId()
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ActivateProxyPathComposition(ctx context.Context, pathID, routingRuleID int64) error {
	if pathID <= 0 {
		return errors.New("proxy path id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	result, err := tx.ExecContext(ctx, `update proxy_paths set enabled=1,updated_at=? where id=? and enabled=0`, ts, pathID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		if err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if routingRuleID > 0 {
		result, err = tx.ExecContext(ctx, `update routing_rules set action=?,target_proxy_path_id=?,outbound_id=null,external_outbound_id=null,target_server_id=null,outbound_tag='',updated_at=? where id=?`, model.RouteActionProxyPath, pathID, ts, routingRuleID)
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		if err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
	}
	return tx.Commit()
}

func (s *Store) ActivateProxyPathWithRoutingRule(ctx context.Context, pathID int64, rule *model.RoutingRule, sourceRuleID int64, groupID string) error {
	if pathID <= 0 || rule == nil {
		return errors.New("proxy path and routing rule are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	result, err := tx.ExecContext(ctx, `update proxy_paths set enabled=1,updated_at=? where id=? and enabled=0`, ts, pathID)
	if err != nil {
		return err
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		if err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if sourceRuleID > 0 {
		var sourceGroup string
		if err := tx.QueryRowContext(ctx, `select sync_group_id from routing_rules where id=?`, sourceRuleID).Scan(&sourceGroup); err != nil {
			return err
		}
		if strings.TrimSpace(sourceGroup) == "" {
			sourceGroup = strings.TrimSpace(groupID)
			if sourceGroup == "" {
				return errors.New("routing rule sync group is required")
			}
			if _, err := tx.ExecContext(ctx, `update routing_rules set sync_group_id=?,updated_at=? where id=?`, sourceGroup, ts, sourceRuleID); err != nil {
				return err
			}
		}
		rule.SyncGroupID = sourceGroup
	}
	result, err = tx.ExecContext(ctx, `insert into routing_rules(server_id,scope,proxy_path_id,stage_step_id,sort_position,match_source,rule_set_id,dns_resolver,name,priority,match_json,action,outbound_id,external_outbound_id,target_proxy_path_id,family_split_template_id,family_dns_strategy,target_server_id,outbound_tag,sync_group_id,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, rule.ServerID, rule.Scope, rule.ProxyPathID, rule.StageStepID, rule.SortPosition, rule.MatchSource, rule.RuleSetID, rule.DNSResolver, rule.Name, rule.Priority, rule.MatchJSON, rule.Action, rule.OutboundID, rule.ExternalOutboundID, rule.TargetProxyPathID, rule.FamilySplitTemplateID, rule.FamilyDNSStrategy, rule.TargetServerID, rule.OutboundTag, rule.SyncGroupID, boolInt(rule.Enabled), ts, ts)
	if err != nil {
		return err
	}
	rule.ID, err = result.LastInsertId()
	if err != nil {
		return err
	}
	rule.CreatedAt, rule.UpdatedAt = parseTime(ts), parseTime(ts)
	return tx.Commit()
}

func (s *Store) CreateProxyPathSteps(ctx context.Context, steps []model.ProxyPathStep) error {
	if len(steps) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	for index := range steps {
		step := &steps[index]
		step.CreatedAt = parseTime(ts)
		step.UpdatedAt = step.CreatedAt
		result, err := tx.ExecContext(ctx, `insert into proxy_path_steps(path_id,position,node_type,transport_mode,processing_role,server_id,inbound_id,external_outbound_id,config_json,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?)`, step.PathID, step.Position, step.NodeType, step.TransportMode, boolInt(step.ProcessingRole), step.ServerID, step.InboundID, step.ExternalOutboundID, step.ConfigJSON, ts, ts)
		if err != nil {
			return err
		}
		step.ID, err = result.LastInsertId()
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateProxyPath(ctx context.Context, v *model.ProxyPath) error {
	if err := encodeProxyPathNameTemplate(v); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `update proxy_paths set inbound_id=?,kind=?,branch_source_step_id=?,name_mode=?,name_template_json=?,exit_region_mode=?,exit_region_code=?,secret=?,enabled=?,template_id=?,family=?,updated_at=? where id=?`, zeroToNull(v.InboundID), v.Kind, v.BranchSourceStepID, v.NameMode, v.NameTemplateJSON, v.ExitRegionMode, v.ExitRegionCode, v.Secret, boolInt(v.Enabled), v.TemplateID, v.Family, now(), v.ID)
	return err
}

func (s *Store) ListProxyPaths(ctx context.Context) ([]model.ProxyPath, error) {
	rows, err := s.db.QueryContext(ctx, `select id,inbound_id,coalesce(kind,'chain'),branch_source_step_id,coalesce(name_mode,'auto'),coalesce(name_template_json,'[]'),coalesce(exit_region_mode,'auto'),coalesce(exit_region_code,''),coalesce(secret,''),enabled,template_id,coalesce(family,''),created_at,updated_at from proxy_paths order by id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ProxyPath
	for rows.Next() {
		var v model.ProxyPath
		var inboundID, templateID sql.NullInt64
		var en int
		var ca, ua string
		if err := rows.Scan(&v.ID, &inboundID, &v.Kind, &v.BranchSourceStepID, &v.NameMode, &v.NameTemplateJSON, &v.ExitRegionMode, &v.ExitRegionCode, &v.Secret, &en, &templateID, &v.Family, &ca, &ua); err != nil {
			return nil, err
		}
		if inboundID.Valid {
			v.InboundID = inboundID.Int64
		}
		if templateID.Valid {
			v.TemplateID = &templateID.Int64
		}
		if err := decodeProxyPathNameTemplate(&v); err != nil {
			return nil, err
		}
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func queryInt64sTx(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return ids, nil
}

func cascadeDeleteProxyPathBranchesTx(ctx context.Context, tx *sql.Tx, deletedStepIDs []int64, deletedPathIDs []int64) error {
	_, err := cascadeDeleteProxyPathBranchesCollectTx(ctx, tx, deletedStepIDs, deletedPathIDs)
	return err
}

func cascadeDeleteProxyPathBranchesCollectTx(ctx context.Context, tx *sql.Tx, deletedStepIDs []int64, deletedPathIDs []int64) ([]int64, error) {
	stepSet := make(map[int64]struct{})
	for _, sid := range deletedStepIDs {
		if sid > 0 {
			stepSet[sid] = struct{}{}
		}
	}
	pathSet := make(map[int64]struct{})
	for _, pid := range deletedPathIDs {
		if pid > 0 {
			pathSet[pid] = struct{}{}
		}
	}

	for len(stepSet) > 0 {
		currentStepIDs := make([]int64, 0, len(stepSet))
		for sid := range stepSet {
			currentStepIDs = append(currentStepIDs, sid)
		}
		stepSet = make(map[int64]struct{})

		for _, sid := range currentStepIDs {
			childIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_paths where branch_source_step_id=?`, sid)
			if err != nil {
				return nil, err
			}
			for _, childID := range childIDs {
				if _, seen := pathSet[childID]; seen {
					continue
				}
				pathSet[childID] = struct{}{}
				childStepIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_path_steps where path_id=?`, childID)
				if err != nil {
					return nil, err
				}
				for _, childStepID := range childStepIDs {
					stepSet[childStepID] = struct{}{}
				}
			}
		}
	}

	pathIDs := make([]int64, 0, len(pathSet))
	for pathID := range pathSet {
		pathIDs = append(pathIDs, pathID)
	}
	sort.Slice(pathIDs, func(i, j int) bool { return pathIDs[i] < pathIDs[j] })
	if _, err := removeAssignableNodeFromPlansTx(ctx, tx, model.AssignableNodeProxyPath, pathIDs...); err != nil {
		return nil, err
	}
	if len(pathIDs) > 0 {
		args := append([]any{string(model.AssignableNodeProxyPath)}, int64Args(pathIDs)...)
		if _, err := tx.ExecContext(ctx, `delete from assignable_node_metadata where node_type=? and node_id in (`+int64Placeholders(len(pathIDs))+`)`, args...); err != nil {
			return nil, err
		}
	}
	for _, childID := range pathIDs {
		if _, err := tx.ExecContext(ctx, `delete from proxy_path_steps where path_id=?`, childID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `delete from proxy_paths where id=?`, childID); err != nil {
			return nil, err
		}
	}
	if len(pathIDs) > 0 {
		if err := pruneDanglingUserNodeExceptionsTx(ctx, tx); err != nil {
			return nil, err
		}
	}
	return pathIDs, nil
}

func (s *Store) ClearProxyPathBranchSourcesFromPosition(ctx context.Context, pathID int64, position int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stepIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_path_steps where path_id=? and position>=?`, pathID, position)
	if err != nil {
		return err
	}

	if len(stepIDs) > 0 {
		if err := cascadeDeleteProxyPathBranchesTx(ctx, tx, stepIDs, nil); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `update proxy_paths set branch_source_step_id=null,updated_at=? where branch_source_step_id in (select id from proxy_path_steps where path_id=? and position>=?)`, now(), pathID, position); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ClearProxyPathBranchSource(ctx context.Context, pathID int64) error {
	_, err := s.db.ExecContext(ctx, `update proxy_paths set branch_source_step_id=null,updated_at=? where id=? and branch_source_step_id is not null`, now(), pathID)
	return err
}

func encodeProxyPathNameTemplate(v *model.ProxyPath) error {
	if v.Kind == "" {
		v.Kind = model.ProxyPathKindChain
	}
	if v.NameMode == "" {
		v.NameMode = model.ProxyPathNameAuto
	}
	if v.NameTemplate == nil {
		v.NameTemplate = []model.ProxyPathNamePart{}
	}
	b, err := json.Marshal(v.NameTemplate)
	if err != nil {
		return err
	}
	v.NameTemplateJSON = string(b)
	return nil
}

func decodeProxyPathNameTemplate(v *model.ProxyPath) error {
	if v.NameMode == "" {
		v.NameMode = model.ProxyPathNameAuto
	}
	v.NameTemplate = []model.ProxyPathNamePart{}
	if strings.TrimSpace(v.NameTemplateJSON) == "" {
		return nil
	}
	return json.Unmarshal([]byte(v.NameTemplateJSON), &v.NameTemplate)
}

func (s *Store) GetProxyPath(ctx context.Context, id int64) (*model.ProxyPath, error) {
	items, err := s.ListProxyPaths(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) DeleteProxyPath(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	deletedStepIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_path_steps where path_id=?`, id)
	if err != nil {
		return err
	}

	deletedPathIDs, err := cascadeDeleteProxyPathBranchesCollectTx(ctx, tx, deletedStepIDs, []int64{id})
	if err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	return s.detachConnectionAuditHistory(ctx, "path_id", "proxy_path", deletedPathIDs)
}

// ListProxyPathPortAllocations returns every persisted generated-listener port.
// Ports are stored rather than re-derived so that the value an operator can see
// is the value that gets deployed, and so an unrelated topology change cannot
// shift a listener that is already live.
func (s *Store) ListProxyPathPortAllocations(ctx context.Context) ([]model.ProxyPathPortAllocation, error) {
	rows, err := s.db.QueryContext(ctx, `select id,kind,scope_key,server_id,coalesce(pool,''),coalesce(listen_ip,''),coalesce(network,''),generation,ordinal,port,state,policy_revision,created_at,updated_at from proxy_path_port_allocations order by kind asc,scope_key asc,server_id asc,generation asc,ordinal asc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ProxyPathPortAllocation
	for rows.Next() {
		var v model.ProxyPathPortAllocation
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.Kind, &v.ScopeKey, &v.ServerID, &v.Pool, &v.ListenIP, &v.Network, &v.Generation, &v.Ordinal, &v.Port, &v.State, &v.PolicyRevision, &ca, &ua); err != nil {
			return nil, err
		}
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

// SaveProxyPathPortAllocations persists newly allocated ports and removes the
// records that are no longer claimed by any generated listener. Both run in one
// transaction so a concurrent reader never sees a partially rewritten set.
func (s *Store) SaveProxyPathPortAllocations(ctx context.Context, added []model.ProxyPathPortAllocation, removedIDs []int64) error {
	if len(added) == 0 && len(removedIDs) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	for _, item := range added {
		if _, err := tx.ExecContext(ctx, `insert into proxy_path_port_allocations(kind,scope_key,server_id,pool,listen_ip,network,generation,ordinal,port,state,policy_revision,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?) on conflict(kind,scope_key,server_id,generation,ordinal) do update set pool=excluded.pool,listen_ip=excluded.listen_ip,network=excluded.network,port=excluded.port,state=excluded.state,policy_revision=excluded.policy_revision,updated_at=excluded.updated_at`, item.Kind, item.ScopeKey, item.ServerID, item.Pool, item.ListenIP, item.Network, item.Generation, item.Ordinal, item.Port, item.State, item.PolicyRevision, ts, ts); err != nil {
			return err
		}
	}
	for _, id := range removedIDs {
		if _, err := tx.ExecContext(ctx, `delete from proxy_path_port_allocations where id=?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func rewriteServerPortAllocationsTx(ctx context.Context, tx *sql.Tx, serverID int64, rewrite PortAllocationRewrite) error {
	ts := now()
	for _, item := range rewrite.Removed {
		if item.ID <= 0 || item.ServerID != serverID {
			return ErrServerRevisionConflict
		}
		res, err := tx.ExecContext(ctx, `delete from proxy_path_port_allocations where id=? and server_id=? and kind=? and scope_key=? and port=?`, item.ID, serverID, item.Kind, item.ScopeKey, item.Port)
		if err != nil {
			return err
		}
		if count, err := res.RowsAffected(); err != nil {
			return err
		} else if count != 1 {
			return ErrServerRevisionConflict
		}
	}
	for _, item := range rewrite.Added {
		if item.ServerID != serverID {
			return ErrServerRevisionConflict
		}
		if _, err := tx.ExecContext(ctx, `insert into proxy_path_port_allocations(kind,scope_key,server_id,pool,listen_ip,network,generation,ordinal,port,state,policy_revision,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?)`, item.Kind, item.ScopeKey, item.ServerID, item.Pool, item.ListenIP, item.Network, item.Generation, item.Ordinal, item.Port, item.State, item.PolicyRevision, ts, ts); err != nil {
			return err
		}
	}
	return nil
}

// truncateProxyPathStepsTx handles every path whose step matched the query,
// which must select (path_id, min(position)). Ordinary proxy paths losing a
// dependency cannot remain silently shortened and cannot be repaired once
// disabled, so they are deleted together with their plan membership, access
// exceptions, metadata, and branches attached at or after the broken hop;
// unaffected branches copied from an earlier prefix hop are detached and kept.
// Template-owned family_branch rows keep their row and only drop steps from
// the broken hop onward.
func truncateProxyPathStepsTx(ctx context.Context, tx *sql.Tx, matchQuery string, args ...any) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, matchQuery, args...)
	if err != nil {
		return nil, err
	}
	type cut struct {
		pathID   int64
		position int
	}
	cuts := []cut{}
	for rows.Next() {
		var item cut
		if err := rows.Scan(&item.pathID, &item.position); err != nil {
			return nil, errors.Join(err, rows.Close())
		}
		cuts = append(cuts, item)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(cuts) == 0 {
		return nil, nil
	}

	familyCuts := make([]cut, 0)
	ordinaryCuts := make([]cut, 0, len(cuts))
	invalidatedPathIDs := make([]int64, 0, len(cuts))
	var cascadeStepIDs []int64
	ts := now()

	for _, item := range cuts {
		var kind string
		var hasTemplate int
		err := tx.QueryRowContext(ctx, `select coalesce(kind,'chain'), template_id is not null from proxy_paths where id=?`, item.pathID).Scan(&kind, &hasTemplate)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		stepIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_path_steps where path_id=? and position>=?`, item.pathID, item.position)
		if err != nil {
			return nil, err
		}
		cascadeStepIDs = append(cascadeStepIDs, stepIDs...)
		if model.ProxyPathKind(kind) == model.ProxyPathKindFamilyBranch || hasTemplate != 0 {
			familyCuts = append(familyCuts, item)
			if _, err := tx.ExecContext(ctx, `insert into audit_logs(action,target,detail,ip,created_at) values('dependency_invalidated','proxy_path',?,'',?)`, fmt.Sprintf("path_id=%d family_branch dependency removed at step position=%d; steps truncated", item.pathID, item.position), ts); err != nil {
				return nil, err
			}
			continue
		}
		ordinaryCuts = append(ordinaryCuts, item)
		invalidatedPathIDs = append(invalidatedPathIDs, item.pathID)
		if _, err := tx.ExecContext(ctx, `insert into audit_logs(action,target,detail,ip,created_at) values('dependency_invalidated','proxy_path',?,'',?)`, fmt.Sprintf("path_id=%d dependency removed at step position=%d; path deleted", item.pathID, item.position), ts); err != nil {
			return nil, err
		}
	}

	// Detach branches copied from surviving prefix hops before deleting the
	// invalidated path's steps, so healthy branches that never touched the
	// removed dependency remain intact.
	for _, item := range ordinaryCuts {
		if _, err := tx.ExecContext(ctx, `update proxy_paths set branch_source_step_id=null,updated_at=? where branch_source_step_id in (select id from proxy_path_steps where path_id=? and position<?)`, ts, item.pathID, item.position); err != nil {
			return nil, err
		}
	}

	deletedPathIDs, err := cascadeDeleteProxyPathBranchesCollectTx(ctx, tx, cascadeStepIDs, invalidatedPathIDs)
	if err != nil {
		return nil, err
	}

	for _, item := range familyCuts {
		if _, err := tx.ExecContext(ctx, `delete from proxy_path_steps where path_id=? and position>=?`, item.pathID, item.position); err != nil {
			return nil, err
		}
	}
	return deletedPathIDs, nil
}

func (s *Store) DeleteProxyPathsForInbound(ctx context.Context, inboundID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	deletedPathIDs, err := deleteProxyPathsForInboundTx(ctx, tx, inboundID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.detachConnectionAuditHistory(ctx, "path_id", "proxy_path", deletedPathIDs)
}

func deleteProxyPathsForInboundTx(ctx context.Context, tx *sql.Tx, inboundID int64) ([]int64, error) {
	// A path rooted at this inbound loses its entry point entirely.
	rootPathIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_paths where inbound_id=?`, inboundID)
	if err != nil {
		return nil, err
	}
	rootStepIDs, err := queryInt64sTx(ctx, tx, `select s.id from proxy_path_steps s join proxy_paths p on p.id=s.path_id where p.inbound_id=?`, inboundID)
	if err != nil {
		return nil, err
	}
	deletedRoot, err := cascadeDeleteProxyPathBranchesCollectTx(ctx, tx, rootStepIDs, rootPathIDs)
	if err != nil {
		return nil, err
	}
	// A path that traverses this inbound as a hop is invalidated and removed.
	deletedHop, err := truncateProxyPathStepsTx(ctx, tx, `select path_id,min(position) from proxy_path_steps where inbound_id=? group by path_id`, inboundID)
	if err != nil {
		return nil, err
	}
	return uniqueSortedInt64s(deletedRoot, deletedHop), nil
}

func (s *Store) DeleteProxyPathStepsForExternal(ctx context.Context, externalID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	deletedPathIDs, err := truncateProxyPathStepsTx(ctx, tx, `select path_id,min(position) from proxy_path_steps where external_outbound_id=? group by path_id`, externalID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.detachConnectionAuditHistory(ctx, "path_id", "proxy_path", deletedPathIDs)
}

// CleanupRoutingForServer removes topology edges owned by or targeting a
// server. Ordinary paths that lose a dependency are deleted together with
// their plan references and access exceptions.
func (s *Store) CleanupRoutingForServer(ctx context.Context, serverID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	deletedPathIDs, err := cleanupRoutingForServerTx(ctx, tx, serverID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.detachConnectionAuditHistory(ctx, "path_id", "proxy_path", deletedPathIDs)
}

func cleanupRoutingForServerTx(ctx context.Context, tx *sql.Tx, serverID int64) ([]int64, error) {
	deletedPathIDs, err := truncateProxyPathStepsTx(ctx, tx, `select s.path_id,min(s.position) from proxy_path_steps s left join inbounds i on i.id=s.inbound_id where s.server_id=? or i.server_id=? group by s.path_id`, serverID, serverID)
	if err != nil {
		return nil, err
	}
	if err := cleanupPortForwardClusterTargetsForServerTx(ctx, tx, serverID); err != nil {
		return nil, err
	}
	statements := []struct {
		query string
		args  []any
	}{
		{`delete from port_forward_probe_results where port_forward_id in (select id from port_forwards where source_server_id=? or target_server_id=?)`, []any{serverID, serverID}},
		{`delete from port_forward_traffic where server_id=? or port_forward_id in (select id from port_forwards where source_server_id=? or target_server_id=?)`, []any{serverID, serverID, serverID}},
		{`delete from port_forward_traffic_reports where server_id=?`, []any{serverID}},
		{`delete from port_forwards where source_server_id=? or target_server_id=?`, []any{serverID, serverID}},
		{`delete from tunnels where source_server_id=? or target_server_id=?`, []any{serverID, serverID}},
		{`delete from routing_rules where server_id=? or target_server_id=?`, []any{serverID, serverID}},
		{`delete from outbounds where server_id=? or next_server_id=?`, []any{serverID, serverID}},
		{`delete from warp_profiles where server_id=?`, []any{serverID}},
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement.query, statement.args...); err != nil {
			return nil, err
		}
	}
	return deletedPathIDs, nil
}

// PruneOrphanedProxyPathSteps repairs topology left by older Controller builds
// that allowed a server or target inbound to be deleted without removing paths.
func (s *Store) PruneOrphanedProxyPathSteps(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	deletedPathIDs, err := truncateProxyPathStepsTx(ctx, tx, `select s.path_id,min(s.position) from proxy_path_steps s left join servers sv on sv.id=s.server_id left join inbounds i on i.id=s.inbound_id where (s.server_id is not null and sv.id is null) or (s.inbound_id is not null and i.id is null) group by s.path_id`)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.detachConnectionAuditHistory(ctx, "path_id", "proxy_path", deletedPathIDs)
}

// A sibling must share the entire prefix and continue through a different
// next hop. Each branch stores its own step IDs.
const sharedBranchPrefixSQL = `select exists(
	select 1 from proxy_path_steps leaf
	join proxy_paths parent on parent.id=leaf.path_id
	join proxy_paths sibling on sibling.inbound_id=parent.inbound_id and sibling.id!=parent.id
	join proxy_path_steps next on next.path_id=sibling.id and next.position=leaf.position
	where leaf.id=? and leaf.path_id=? and leaf.position=?
	and exists(select 1 from proxy_path_steps where path_id=parent.id and position<leaf.position)
	and not exists(select 1 from proxy_path_steps where path_id=parent.id and position>leaf.position)
	and not (next.node_type=leaf.node_type and next.server_id is leaf.server_id
		and next.inbound_id is leaf.inbound_id and next.external_outbound_id is leaf.external_outbound_id)
	and (select count(*) from proxy_path_steps where path_id=sibling.id and position<leaf.position)
		=(select count(*) from proxy_path_steps where path_id=parent.id and position<leaf.position)
	and not exists(select 1 from proxy_path_steps p where p.path_id=parent.id and p.position<leaf.position
		and not exists(select 1 from proxy_path_steps q where q.path_id=sibling.id and q.position=p.position
			and q.node_type=p.node_type and q.server_id is p.server_id and q.inbound_id is p.inbound_id
			and q.external_outbound_id is p.external_outbound_id and q.transport_mode is p.transport_mode))
)`

func (s *Store) HasSiblingForLeaf(ctx context.Context, step model.ProxyPathStep) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, sharedBranchPrefixSQL, step.ID, step.PathID, step.Position).Scan(&exists)
	return exists, err
}

func (s *Store) DeleteSharedPrefixLeafPath(ctx context.Context, step model.ProxyPathStep) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, sharedBranchPrefixSQL, step.ID, step.PathID, step.Position).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errors.New("branch topology changed; retry deletion")
	}
	// Cascade only from the removed leaf. Prefix branches own their copied
	// steps and their source references are cleared by ON DELETE SET NULL.
	if err := cascadeDeleteProxyPathBranchesTx(ctx, tx, []int64{step.ID}, []int64{step.PathID}); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteProxyPathStepsFromPosition removes one path edge and everything that
// depends on it. Proxy path steps are an ordered chain, so retaining later
// steps after removing an earlier edge would silently reconnect a different
// topology than the operator selected.
func (s *Store) DeleteProxyPathStepsFromPosition(ctx context.Context, pathID int64, position int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	deletedStepIDs, err := queryInt64sTx(ctx, tx, `select id from proxy_path_steps where path_id=? and position>=?`, pathID, position)
	if err != nil {
		return err
	}

	if err := cascadeDeleteProxyPathBranchesTx(ctx, tx, deletedStepIDs, nil); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `delete from proxy_path_steps where path_id=? and position>=?`, pathID, position); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) CreateProxyPathStep(ctx context.Context, v *model.ProxyPathStep) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	res, err := s.db.ExecContext(ctx, `insert into proxy_path_steps(path_id,position,node_type,transport_mode,processing_role,server_id,inbound_id,external_outbound_id,config_json,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?)`, v.PathID, v.Position, v.NodeType, v.TransportMode, boolInt(v.ProcessingRole), v.ServerID, v.InboundID, v.ExternalOutboundID, v.ConfigJSON, ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateProxyPathStep(ctx context.Context, v *model.ProxyPathStep) error {
	_, err := s.db.ExecContext(ctx, `update proxy_path_steps set path_id=?,position=?,node_type=?,transport_mode=?,processing_role=?,server_id=?,inbound_id=?,external_outbound_id=?,config_json=?,updated_at=? where id=?`, v.PathID, v.Position, v.NodeType, v.TransportMode, boolInt(v.ProcessingRole), v.ServerID, v.InboundID, v.ExternalOutboundID, v.ConfigJSON, now(), v.ID)
	return err
}

func (s *Store) ListProxyPathSteps(ctx context.Context) ([]model.ProxyPathStep, error) {
	rows, err := s.db.QueryContext(ctx, `select id,path_id,position,node_type,coalesce(transport_mode,'singbox'),coalesce(processing_role,0),server_id,inbound_id,external_outbound_id,coalesce(config_json,'{}'),created_at,updated_at from proxy_path_steps order by path_id asc,position asc,id asc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ProxyPathStep
	for rows.Next() {
		var v model.ProxyPathStep
		var inboundID, externalID, serverID sql.NullInt64
		var processing int
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.PathID, &v.Position, &v.NodeType, &v.TransportMode, &processing, &serverID, &inboundID, &externalID, &v.ConfigJSON, &ca, &ua); err != nil {
			return nil, err
		}
		v.ProcessingRole = processing == 1
		if serverID.Valid {
			v.ServerID = &serverID.Int64
		}
		if inboundID.Valid {
			v.InboundID = &inboundID.Int64
		}
		if externalID.Valid {
			v.ExternalOutboundID = &externalID.Int64
		}
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) ListProxyPathStepsForPath(ctx context.Context, pathID int64) ([]model.ProxyPathStep, error) {
	items, err := s.ListProxyPathSteps(ctx)
	if err != nil {
		return nil, err
	}
	out := []model.ProxyPathStep{}
	for _, item := range items {
		if item.PathID == pathID {
			out = append(out, item)
		}
	}
	return out, nil
}

func (s *Store) GetProxyPathStep(ctx context.Context, id int64) (*model.ProxyPathStep, error) {
	items, err := s.ListProxyPathSteps(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) CreateWARPProfile(ctx context.Context, v *model.WARPProfile) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	if v.UnderlayJSON == "" {
		v.UnderlayJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `insert into warp_profiles(server_id,name,status,config_json,underlay_json,mtu,dns_strategy,last_requested_at,error,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Name, v.Status, v.ConfigJSON, v.UnderlayJSON, v.MTU, v.DNSStrategy, nilTime(v.LastRequestedAt), v.Error, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateWARPProfile(ctx context.Context, v *model.WARPProfile) error {
	if v.UnderlayJSON == "" {
		v.UnderlayJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx, `update warp_profiles set server_id=?,name=?,status=?,config_json=?,underlay_json=?,mtu=?,dns_strategy=?,last_requested_at=?,error=?,enabled=?,updated_at=? where id=?`, v.ServerID, v.Name, v.Status, v.ConfigJSON, v.UnderlayJSON, v.MTU, v.DNSStrategy, nilTime(v.LastRequestedAt), v.Error, boolInt(v.Enabled), now(), v.ID)
	return err
}

func (s *Store) ListWARPProfiles(ctx context.Context) ([]model.WARPProfile, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,name,status,config_json,coalesce(underlay_json,'{}'),mtu,dns_strategy,last_requested_at,error,enabled,created_at,updated_at from warp_profiles order by id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.WARPProfile
	for rows.Next() {
		var v model.WARPProfile
		var last sql.NullString
		var en int
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.ServerID, &v.Name, &v.Status, &v.ConfigJSON, &v.UnderlayJSON, &v.MTU, &v.DNSStrategy, &last, &v.Error, &en, &ca, &ua); err != nil {
			return nil, err
		}
		if last.Valid {
			t := parseTime(last.String)
			v.LastRequestedAt = &t
		}
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) GetWARPProfile(ctx context.Context, id int64) (*model.WARPProfile, error) {
	items, err := s.ListWARPProfiles(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) GetWARPProfileForServer(ctx context.Context, serverID int64) (*model.WARPProfile, error) {
	items, err := s.ListWARPProfiles(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ServerID == serverID {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) EnsureWARPProfileForServer(ctx context.Context, serverID int64) (*model.WARPProfile, error) {
	profile, err := s.GetWARPProfileForServer(ctx, serverID)
	if err == nil {
		return profile, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	profile = &model.WARPProfile{
		ServerID:   serverID,
		Name:       fmt.Sprintf("WARP / server-%d", serverID),
		Status:     model.WARPStatusNeeded,
		ConfigJSON: "{}",
		Enabled:    true,
	}
	if err := s.CreateWARPProfile(ctx, profile); err != nil {
		// A concurrent rule/path write may have created the server singleton.
		if existing, getErr := s.GetWARPProfileForServer(ctx, serverID); getErr == nil {
			return existing, nil
		}
		return nil, err
	}
	return profile, nil
}

func (s *Store) ApplyWARPReport(ctx context.Context, report model.WARPConfigReport) error {
	profile, err := s.GetWARPProfile(ctx, report.ProfileID)
	if err != nil {
		return err
	}
	if profile.ServerID != report.ServerID {
		return fmt.Errorf("warp profile %d belongs to server %d, not %d", profile.ID, profile.ServerID, report.ServerID)
	}
	profile.Status = report.Status
	if profile.Status == "" {
		profile.Status = model.WARPStatusFailed
	}
	if strings.TrimSpace(report.ConfigJSON) != "" {
		profile.ConfigJSON = report.ConfigJSON
	}
	if report.MTU > 0 {
		profile.MTU = report.MTU
	}
	profile.Error = report.Error
	return s.UpdateWARPProfile(ctx, profile)
}

func (s *Store) CreateDNSList(ctx context.Context, v *model.DNSList) error {
	encoded, err := json.Marshal(v.Candidates)
	if err != nil {
		return err
	}
	ts := now()
	if v.Revision <= 0 {
		v.Revision = 1
	}
	res, err := s.db.ExecContext(ctx, `insert into dns_lists(name,kind,revision,candidates_json,enabled,protected,owner_server_id,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)`, strings.TrimSpace(v.Name), v.Kind, v.Revision, string(encoded), boolInt(v.Enabled), boolInt(v.Protected), zeroToNull(v.OwnerServerID), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	return nil
}

func (s *Store) UpdateDNSList(ctx context.Context, v *model.DNSList) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var protected int
	var oldCandidates string
	var oldRevision int64
	var oldKind model.DNSListKind
	var owner int64
	if err := tx.QueryRowContext(ctx, `select protected,candidates_json,revision,kind,coalesce(owner_server_id,0) from dns_lists where id=?`, v.ID).Scan(&protected, &oldCandidates, &oldRevision, &oldKind, &owner); err != nil {
		return false, err
	}
	if owner != 0 {
		return false, ErrServerOwnedDNSList
	}
	if v.Kind != oldKind {
		return false, errors.New("dns list kind cannot be changed")
	}
	v.Protected = protected == 1
	if v.Protected {
		v.Enabled = true
	}
	encoded, err := json.Marshal(v.Candidates)
	if err != nil {
		return false, err
	}
	candidatesChanged := oldCandidates != string(encoded)
	revision := oldRevision
	if candidatesChanged {
		revision++
	}
	ts := now()
	if _, err := tx.ExecContext(ctx, `update dns_lists set name=?,kind=?,revision=?,candidates_json=?,enabled=?,updated_at=? where id=?`, strings.TrimSpace(v.Name), v.Kind, revision, string(encoded), boolInt(v.Enabled), ts, v.ID); err != nil {
		return false, err
	}
	if candidatesChanged {
		var query string
		if v.Kind == model.DNSListEncrypted {
			query = `update server_dns_policies set revision=revision+1,encrypted_selected_json='[]',encrypted_selection_revision=0,last_error='',needs_benchmark=1,updated_at=? where encrypted_list_id=?`
		} else {
			query = `update server_dns_policies set revision=revision+1,bootstrap_selected_json='[]',bootstrap_selection_revision=0,last_error='',needs_benchmark=1,updated_at=? where bootstrap_list_id=?`
		}
		if _, err := tx.ExecContext(ctx, query, ts, v.ID); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	v.Revision = revision
	v.UpdatedAt = parseTime(ts)
	return candidatesChanged, nil
}

func (s *Store) ListDNSLists(ctx context.Context, enabledOnly bool) ([]model.DNSList, error) {
	query := `select l.id,l.name,l.kind,l.revision,l.candidates_json,l.enabled,l.protected,coalesce(l.owner_server_id,0),l.created_at,l.updated_at,
		(select count(*) from server_dns_policies p where p.encrypted_list_id=l.id or p.bootstrap_list_id=l.id)
		from dns_lists l`
	if enabledOnly {
		query += ` where l.enabled=1`
	}
	query += ` order by l.protected desc,l.kind,l.name,l.id`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSList
	for rows.Next() {
		var item model.DNSList
		var candidates, created, updated string
		var enabled, protected int
		if err := rows.Scan(&item.ID, &item.Name, &item.Kind, &item.Revision, &candidates, &enabled, &protected, &item.OwnerServerID, &created, &updated, &item.UsageCount); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(candidates), &item.Candidates); err != nil {
			return nil, fmt.Errorf("decode dns list %d: %w", item.ID, err)
		}
		item.Enabled = enabled == 1
		item.Protected = protected == 1
		item.CreatedAt = parseTime(created)
		item.UpdatedAt = parseTime(updated)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetDNSList(ctx context.Context, id int64) (*model.DNSList, error) {
	var item model.DNSList
	var candidates, created, updated string
	var enabled, protected int
	err := s.db.QueryRowContext(ctx, `select l.id,l.name,l.kind,l.revision,l.candidates_json,l.enabled,l.protected,coalesce(l.owner_server_id,0),l.created_at,l.updated_at,
		(select count(*) from server_dns_policies p where p.encrypted_list_id=l.id or p.bootstrap_list_id=l.id)
		from dns_lists l where l.id=?`, id).Scan(&item.ID, &item.Name, &item.Kind, &item.Revision, &candidates, &enabled, &protected, &item.OwnerServerID, &created, &updated, &item.UsageCount)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(candidates), &item.Candidates); err != nil {
		return nil, fmt.Errorf("decode dns list %d: %w", item.ID, err)
	}
	item.Enabled = enabled == 1
	item.Protected = protected == 1
	item.CreatedAt = parseTime(created)
	item.UpdatedAt = parseTime(updated)
	return &item, nil
}

func (s *Store) DeleteDNSList(ctx context.Context, id int64) error {
	var protected, usage int
	var owner int64
	if err := s.db.QueryRowContext(ctx, `select protected,coalesce(owner_server_id,0),(select count(*) from server_dns_policies where encrypted_list_id=? or bootstrap_list_id=?) from dns_lists where id=?`, id, id, id).Scan(&protected, &owner, &usage); err != nil {
		return err
	}
	if owner != 0 {
		return ErrServerOwnedDNSList
	}
	if protected == 1 {
		return errors.New("protected dns list cannot be deleted")
	}
	if usage > 0 {
		return fmt.Errorf("dns list is used by %d server policies", usage)
	}
	_, err := s.db.ExecContext(ctx, `delete from dns_lists where id=?`, id)
	return err
}

// SetDefaultDNSList makes the given list the sole default of its kind. Newly
// created server DNS policies use the default list of each kind. The previous
// default of the same kind is demoted to an ordinary list.
func (s *Store) SetDefaultDNSList(ctx context.Context, id int64) (*model.DNSList, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var kind model.DNSListKind
	var enabled int
	var owner int64
	if err := tx.QueryRowContext(ctx, `select kind,enabled,coalesce(owner_server_id,0) from dns_lists where id=?`, id).Scan(&kind, &enabled, &owner); err != nil {
		return nil, err
	}
	if owner != 0 {
		return nil, ErrServerOwnedDNSList
	}
	if enabled == 0 {
		return nil, errors.New("disabled dns list cannot be set as default")
	}
	ts := now()
	if _, err := tx.ExecContext(ctx, `update dns_lists set protected=0,updated_at=? where kind=? and id<>?`, ts, kind, id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `update dns_lists set protected=1,enabled=1,updated_at=? where id=?`, ts, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetDNSList(ctx, id)
}

type serverLifecycleDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) EnsureServerDNSPolicy(ctx context.Context, serverID int64) (*model.ServerDNSPolicy, error) {
	return ensureServerDNSPolicy(ctx, s.db, serverID)
}

func ensureServerDNSPolicy(ctx context.Context, db serverLifecycleDB, serverID int64) (*model.ServerDNSPolicy, error) {
	if item, err := scanDNSPolicy(db.QueryRowContext(ctx, dnsPolicySelectSQL+` where server_id=?`, serverID)); err == nil {
		return item, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var encryptedID, bootstrapID int64
	if err := db.QueryRowContext(ctx, `select id from dns_lists where kind=? and protected=1 and enabled=1 order by id limit 1`, model.DNSListEncrypted).Scan(&encryptedID); err != nil {
		return nil, err
	}
	if err := db.QueryRowContext(ctx, `select id from dns_lists where kind=? and protected=1 and enabled=1 order by id limit 1`, model.DNSListBootstrap).Scan(&bootstrapID); err != nil {
		return nil, err
	}
	ts := now()
	_, err := db.ExecContext(ctx, `insert into server_dns_policies(server_id,encrypted_list_id,bootstrap_list_id,revision,strategy,auto_test,test_interval_seconds,created_at,updated_at) values(?,?,?,1,'auto',?,?,?,?) on conflict(server_id) do nothing`, serverID, encryptedID, bootstrapID, model.DefaultDNSAutoTest, model.DefaultDNSTestIntervalSeconds, ts, ts)
	if err != nil {
		return nil, err
	}
	return scanDNSPolicy(db.QueryRowContext(ctx, dnsPolicySelectSQL+` where server_id=?`, serverID))
}

// dnsPolicySelectSQL also returns the candidates of each bound list the server
// owns (NULL for a shared list), from which the group source is derived.
const dnsPolicySelectSQL = `select server_id,coalesce(encrypted_list_id,0),bootstrap_list_id,revision,strategy,auto_test,test_interval_seconds,encrypted_selected_json,bootstrap_selected_json,encrypted_selection_revision,bootstrap_selection_revision,last_attempt_at,last_success_at,last_error,needs_benchmark,created_at,updated_at,
	(select l.candidates_json from dns_lists l where l.id=server_dns_policies.encrypted_list_id and l.owner_server_id=server_dns_policies.server_id),
	(select l.candidates_json from dns_lists l where l.id=server_dns_policies.bootstrap_list_id and l.owner_server_id=server_dns_policies.server_id)
	from server_dns_policies`

func scanDNSPolicy(scanner interface{ Scan(...any) error }) (*model.ServerDNSPolicy, error) {
	var item model.ServerDNSPolicy
	var encrypted, bootstrap, created, updated string
	var attempted, succeeded, encryptedCustom, bootstrapCustom sql.NullString
	var needsBenchmark int
	if err := scanner.Scan(&item.ServerID, &item.EncryptedListID, &item.BootstrapListID, &item.Revision, &item.Strategy, &item.AutoTest, &item.TestIntervalSeconds, &encrypted, &bootstrap, &item.EncryptedSelectionRevision, &item.BootstrapSelectionRevision, &attempted, &succeeded, &item.LastError, &needsBenchmark, &created, &updated, &encryptedCustom, &bootstrapCustom); err != nil {
		return nil, err
	}
	item.EncryptedSource, item.BootstrapSource = model.DNSSourceShared, model.DNSSourceShared
	if item.EncryptedListID == 0 {
		item.EncryptedSource = model.DNSSourceNone
	}
	if encryptedCustom.Valid {
		item.EncryptedSource = model.DNSSourceCustom
		if err := json.Unmarshal([]byte(encryptedCustom.String), &item.EncryptedCandidates); err != nil {
			return nil, err
		}
	}
	if bootstrapCustom.Valid {
		item.BootstrapSource = model.DNSSourceCustom
		if err := json.Unmarshal([]byte(bootstrapCustom.String), &item.BootstrapCandidates); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal([]byte(encrypted), &item.EncryptedSelected); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(bootstrap), &item.BootstrapSelected); err != nil {
		return nil, err
	}
	if item.EncryptedSelected == nil {
		item.EncryptedSelected = []model.DNSCandidate{}
	}
	if item.BootstrapSelected == nil {
		item.BootstrapSelected = []model.DNSCandidate{}
	}
	item.LastAttemptAt = parseNullTime(attempted)
	item.LastSuccessAt = parseNullTime(succeeded)
	item.NeedsBenchmark = needsBenchmark == 1
	item.CreatedAt = parseTime(created)
	item.UpdatedAt = parseTime(updated)
	return &item, nil
}

func (s *Store) GetServerDNSPolicy(ctx context.Context, serverID int64) (*model.ServerDNSPolicy, error) {
	return scanDNSPolicy(s.db.QueryRowContext(ctx, dnsPolicySelectSQL+` where server_id=?`, serverID))
}

func (s *Store) ListServerDNSPolicies(ctx context.Context) ([]model.ServerDNSPolicy, error) {
	rows, err := s.db.QueryContext(ctx, dnsPolicySelectSQL+` order by server_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ServerDNSPolicy
	for rows.Next() {
		item, err := scanDNSPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}

func (s *Store) CreateDNSBenchmarkRun(ctx context.Context, v *model.DNSBenchmarkRun) error {
	ts := now()
	if v.Status == "" {
		v.Status = "pending"
	}
	res, err := s.db.ExecContext(ctx, `insert into dns_benchmark_runs(request_id,server_id,policy_revision,encrypted_list_id,encrypted_list_revision,bootstrap_list_id,bootstrap_list_revision,trigger,apply_on_success,requested_by,task_id,apply_task_id,status,error,started_at,completed_at,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.RequestID, v.ServerID, v.PolicyRevision, v.EncryptedListID, v.EncryptedListRevision, v.BootstrapListID, v.BootstrapListRevision, v.Trigger, boolInt(v.ApplyOnSuccess), v.RequestedBy, v.TaskID, v.ApplyTaskID, v.Status, v.Error, nilTime(v.StartedAt), nilTime(v.CompletedAt), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	return nil
}

func (s *Store) AttachDNSBenchmarkTask(ctx context.Context, requestID string, taskID int64) error {
	_, err := s.db.ExecContext(ctx, `update dns_benchmark_runs set task_id=?,status='running',started_at=coalesce(started_at,?),updated_at=? where request_id=?`, taskID, now(), now(), requestID)
	return err
}

func (s *Store) UpdateDNSBenchmarkRunApply(ctx context.Context, requestID string, taskID *int64, status, message string) error {
	ts := now()
	completed := any(nil)
	if status == "applied" || status == "apply_failed" {
		completed = ts
	}
	_, err := s.db.ExecContext(ctx, `update dns_benchmark_runs set apply_task_id=coalesce(?,apply_task_id),status=?,error=?,completed_at=coalesce(?,completed_at),updated_at=? where request_id=?`, taskID, status, message, completed, ts, requestID)
	return err
}

func (s *Store) CompleteDNSBenchmarkApplyTask(ctx context.Context, taskID int64, succeeded bool, message string) error {
	status := "apply_failed"
	if succeeded {
		status = "applied"
		message = ""
	}
	ts := now()
	_, err := s.db.ExecContext(ctx, `update dns_benchmark_runs set status=?,error=?,completed_at=?,updated_at=? where apply_task_id=?`, status, message, ts, ts, taskID)
	return err
}

// FailDNSBenchmarkRunForTask closes a benchmark run whose task ended without a
// result report: the Agent rejected the plan, never reached the resolvers, or
// the task timed out. When the run still describes the server's current policy
// and lists, the failure is also recorded on the policy; otherwise the panel
// would keep showing an untouched "waiting for a test" state with no error.
func (s *Store) FailDNSBenchmarkRunForTask(ctx context.Context, taskID int64, resultJSON string) error {
	message := dnsBenchmarkTaskFailureMessage(resultJSON)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var run model.DNSBenchmarkRun
	err = tx.QueryRowContext(ctx, `select server_id,policy_revision,encrypted_list_id,encrypted_list_revision,bootstrap_list_id,bootstrap_list_revision from dns_benchmark_runs where task_id=? and status in ('pending','running')`, taskID).Scan(&run.ServerID, &run.PolicyRevision, &run.EncryptedListID, &run.EncryptedListRevision, &run.BootstrapListID, &run.BootstrapListRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}
	ts := now()
	if _, err := tx.ExecContext(ctx, `update dns_benchmark_runs set status='failed',error=?,completed_at=?,updated_at=? where task_id=? and status in ('pending','running')`, message, ts, ts, taskID); err != nil {
		return err
	}
	// The no-usable-candidates sentinel switches the server to local DNS, so
	// only a real benchmark report may store it on the policy.
	if message != "" && message != model.DNSBenchmarkNoUsableCandidatesError {
		if _, err := tx.ExecContext(ctx, `update server_dns_policies set last_attempt_at=?,last_error=?,needs_benchmark=1,updated_at=?
			where server_id=? and revision=? and coalesce(encrypted_list_id,0)=? and bootstrap_list_id=?
			and coalesce((select revision from dns_lists where id=server_dns_policies.encrypted_list_id),0)=?
			and (select revision from dns_lists where id=server_dns_policies.bootstrap_list_id)=?`,
			ts, message, ts, run.ServerID, run.PolicyRevision, run.EncryptedListID, run.BootstrapListID, run.EncryptedListRevision, run.BootstrapListRevision); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// dnsBenchmarkTaskFailureMessage turns a failed task result into the operator
// message recorded on the run and policy.
func dnsBenchmarkTaskFailureMessage(resultJSON string) string {
	var payload struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal([]byte(resultJSON), &payload); err != nil {
		return truncateDNSBenchmarkMessage(strings.TrimSpace(resultJSON))
	}
	if message := strings.TrimSpace(payload.Error); message != "" {
		return truncateDNSBenchmarkMessage(message)
	}
	return truncateDNSBenchmarkMessage(strings.TrimSpace(payload.Message))
}

func truncateDNSBenchmarkMessage(message string) string {
	const limit = 512
	if len(message) <= limit {
		return message
	}
	return strings.ToValidUTF8(message[:limit], "")
}

type DNSBenchmarkStoreOutcome struct {
	Duplicate      bool
	Stale          bool
	Success        bool
	PlainFallback  bool
	ApplyRequested bool
}

func (s *Store) RecordDNSBenchmarkResult(ctx context.Context, v *model.DNSBenchmarkResult) (DNSBenchmarkStoreOutcome, error) {
	var outcome DNSBenchmarkStoreOutcome
	if strings.TrimSpace(v.ReportID) == "" {
		return outcome, errors.New("dns benchmark report_id is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return outcome, err
	}
	defer tx.Rollback()
	var existing int
	if err := tx.QueryRowContext(ctx, `select count(*) from dns_benchmark_results where report_id=?`, v.ReportID).Scan(&existing); err != nil {
		return outcome, err
	}
	if existing > 0 {
		outcome.Duplicate = true
		return outcome, tx.Commit()
	}
	policy, err := scanDNSPolicy(tx.QueryRowContext(ctx, dnsPolicySelectSQL+` where server_id=?`, v.ServerID))
	if err != nil {
		return outcome, err
	}
	var encryptedRevision, bootstrapRevision int64
	var encryptedJSON, bootstrapJSON string
	// A plain-DNS-only policy binds no encrypted list, so there is no encrypted
	// revision to compare and no encrypted selection to canonicalize.
	plainOnly := policy.EncryptedListID == 0
	if !plainOnly {
		if err := tx.QueryRowContext(ctx, `select revision,candidates_json from dns_lists where id=?`, policy.EncryptedListID).Scan(&encryptedRevision, &encryptedJSON); err != nil {
			return outcome, err
		}
	}
	if err := tx.QueryRowContext(ctx, `select revision,candidates_json from dns_lists where id=?`, policy.BootstrapListID).Scan(&bootstrapRevision, &bootstrapJSON); err != nil {
		return outcome, err
	}
	outcome.Stale = policy.Revision != v.PolicyRevision || policy.EncryptedListID != v.EncryptedListID || encryptedRevision != v.EncryptedListRevision || policy.BootstrapListID != v.BootstrapListID || bootstrapRevision != v.BootstrapListRevision
	var encryptedSelected []model.DNSCandidate
	var encryptedErr error
	if !plainOnly {
		encryptedSelected, encryptedErr = canonicalDNSSelection(encryptedJSON, v.Encrypted)
	}
	bootstrapSelected, bootstrapErr := canonicalDNSSelection(bootstrapJSON, v.Bootstrap)
	resultError := strings.TrimSpace(v.Error)
	if encryptedErr != nil || bootstrapErr != nil {
		resultError = model.DNSBenchmarkNoUsableCandidatesError
	}
	outcome.Success = !outcome.Stale && resultError == "" && len(bootstrapSelected) > 0 && (plainOnly || len(encryptedSelected) > 0)
	outcome.PlainFallback = !outcome.Stale && resultError == model.DNSBenchmarkNoUsableCandidatesError
	status := "failed"
	if outcome.Stale {
		status = "stale"
	} else if outcome.Success {
		status = "succeeded"
	}
	v.Status = status
	v.Error = resultError
	encResult, _ := json.Marshal(v.Encrypted)
	bootstrapResult, _ := json.Marshal(v.Bootstrap)
	ts := now()
	if _, err := tx.ExecContext(ctx, `insert into dns_benchmark_results(report_id,request_id,server_id,policy_revision,encrypted_list_id,encrypted_list_revision,bootstrap_list_id,bootstrap_list_revision,encrypted_json,bootstrap_json,status,error,created_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ReportID, v.RequestID, v.ServerID, v.PolicyRevision, v.EncryptedListID, v.EncryptedListRevision, v.BootstrapListID, v.BootstrapListRevision, string(encResult), string(bootstrapResult), status, resultError, ts); err != nil {
		return outcome, err
	}
	if !outcome.Stale {
		if outcome.Success {
			if encryptedSelected == nil {
				encryptedSelected = []model.DNSCandidate{}
			}
			encSelected, _ := json.Marshal(encryptedSelected)
			bootSelected, _ := json.Marshal(bootstrapSelected)
			if _, err := tx.ExecContext(ctx, `update server_dns_policies set encrypted_selected_json=?,bootstrap_selected_json=?,encrypted_selection_revision=?,bootstrap_selection_revision=?,last_attempt_at=?,last_success_at=?,last_error='',needs_benchmark=0,updated_at=? where server_id=?`, string(encSelected), string(bootSelected), encryptedRevision, bootstrapRevision, ts, ts, ts, v.ServerID); err != nil {
				return outcome, err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `update server_dns_policies set last_attempt_at=?,last_error=?,needs_benchmark=1,updated_at=? where server_id=?`, ts, resultError, ts, v.ServerID); err != nil {
				return outcome, err
			}
		}
	}
	if v.RequestID != "" {
		var apply int
		var runPolicyRevision, runEncryptedID, runEncryptedRevision, runBootstrapID, runBootstrapRevision int64
		if err := tx.QueryRowContext(ctx, `select apply_on_success,policy_revision,encrypted_list_id,encrypted_list_revision,bootstrap_list_id,bootstrap_list_revision from dns_benchmark_runs where request_id=? and server_id=?`, v.RequestID, v.ServerID).Scan(&apply, &runPolicyRevision, &runEncryptedID, &runEncryptedRevision, &runBootstrapID, &runBootstrapRevision); err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				return outcome, err
			}
		} else {
			runMatches := runPolicyRevision == v.PolicyRevision && runEncryptedID == v.EncryptedListID && runEncryptedRevision == v.EncryptedListRevision && runBootstrapID == v.BootstrapListID && runBootstrapRevision == v.BootstrapListRevision
			outcome.ApplyRequested = apply == 1 && runMatches
			if !runMatches {
				status = "stale"
			}
			if _, err := tx.ExecContext(ctx, `update dns_benchmark_runs set status=?,error=?,completed_at=?,updated_at=? where request_id=?`, status, resultError, ts, ts, v.RequestID); err != nil {
				return outcome, err
			}
		}
	}
	v.CreatedAt = parseTime(ts)
	return outcome, tx.Commit()
}

func canonicalDNSSelection(candidatesJSON string, group model.DNSBenchmarkGroup) ([]model.DNSCandidate, error) {
	var candidates []model.DNSCandidate
	if err := json.Unmarshal([]byte(candidatesJSON), &candidates); err != nil {
		return nil, err
	}
	usable := map[string]bool{}
	for _, item := range group.Items {
		if item.Error == "" {
			usable[item.Tag] = true
		}
	}
	byTag := map[string]model.DNSCandidate{}
	for _, candidate := range candidates {
		byTag[candidate.Tag] = candidate
	}
	selected := make([]model.DNSCandidate, 0, 2)
	seen := map[string]bool{}
	for _, tag := range group.BestTags {
		candidate, ok := byTag[tag]
		if !ok || !usable[tag] || seen[tag] {
			continue
		}
		seen[tag] = true
		selected = append(selected, candidate)
		if len(selected) == 2 {
			break
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("no usable candidates")
	}
	return selected, nil
}

func (s *Store) ListDNSBenchmarkResults(ctx context.Context, serverID int64, limit int) ([]model.DNSBenchmarkResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `select id,report_id,request_id,server_id,policy_revision,encrypted_list_id,encrypted_list_revision,bootstrap_list_id,bootstrap_list_revision,encrypted_json,bootstrap_json,status,error,created_at from dns_benchmark_results`
	args := []any{}
	if serverID > 0 {
		query += ` where server_id=?`
		args = append(args, serverID)
	}
	query += ` order by id desc limit ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.DNSBenchmarkResult
	for rows.Next() {
		var item model.DNSBenchmarkResult
		var encrypted, bootstrap, created string
		if err := rows.Scan(&item.ID, &item.ReportID, &item.RequestID, &item.ServerID, &item.PolicyRevision, &item.EncryptedListID, &item.EncryptedListRevision, &item.BootstrapListID, &item.BootstrapListRevision, &encrypted, &bootstrap, &item.Status, &item.Error, &created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(encrypted), &item.Encrypted); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(bootstrap), &item.Bootstrap); err != nil {
			return nil, err
		}
		item.CreatedAt = parseTime(created)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) AddMTUDetectionResult(ctx context.Context, v model.MTUDetectionResult) error {
	ts := now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `insert into mtu_detection_results(server_id,mode,target_host,target_port,interface_name,current_mtu,path_mtu,recommended_mtu,applied_mtu,confidence,error,result_json,created_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Mode, v.TargetHost, v.TargetPort, v.InterfaceName, v.CurrentMTU, v.PathMTU, v.RecommendedMTU, v.AppliedMTU, v.Confidence, v.Error, v.ResultJSON, ts); err != nil {
		return err
	}
	if v.RecommendedMTU > 0 {
		if _, err := tx.ExecContext(ctx, `update servers set mtu_value=?, updated_at=? where id=? and mtu_mode!='apply'`, v.RecommendedMTU, ts, v.ServerID); err != nil {
			return err
		}
	}
	if v.AppliedMTU > 0 {
		if _, err := tx.ExecContext(ctx, `update servers set mtu_value=?, updated_at=? where id=?`, v.AppliedMTU, ts, v.ServerID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListMTUDetectionResults(ctx context.Context, serverID int64, limit int) ([]model.MTUDetectionResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `select id,server_id,mode,target_host,target_port,interface_name,current_mtu,path_mtu,recommended_mtu,applied_mtu,confidence,error,result_json,created_at from mtu_detection_results`
	args := []any{}
	if serverID > 0 {
		query += ` where server_id=?`
		args = append(args, serverID)
	}
	query += ` order by id desc limit ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.MTUDetectionResult
	for rows.Next() {
		var v model.MTUDetectionResult
		var ca string
		if err := rows.Scan(&v.ID, &v.ServerID, &v.Mode, &v.TargetHost, &v.TargetPort, &v.InterfaceName, &v.CurrentMTU, &v.PathMTU, &v.RecommendedMTU, &v.AppliedMTU, &v.Confidence, &v.Error, &v.ResultJSON, &ca); err != nil {
			return nil, err
		}
		v.CreatedAt = parseTime(ca)
		var details struct {
			Methods []model.MTUDetectionMethod `json:"methods"`
		}
		if json.Unmarshal([]byte(v.ResultJSON), &details) == nil {
			v.Methods = details.Methods
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func encodePortForwardClusterFields(v model.PortForward) (string, string, string) {
	mode := strings.ToLower(strings.TrimSpace(string(v.ClusterMode)))
	if mode == "" {
		mode = string(model.ForwardClusterModeSingle)
	}
	cfgJSON := "{}"
	if mode != string(model.ForwardClusterModeSingle) && v.ClusterConfig != nil {
		if raw, err := json.Marshal(v.ClusterConfig); err == nil && len(raw) > 0 {
			cfgJSON = string(raw)
		}
	}
	stateJSON := "{}"
	if mode != string(model.ForwardClusterModeSingle) && v.ClusterState != nil {
		if raw, err := json.Marshal(v.ClusterState); err == nil && len(raw) > 0 {
			stateJSON = string(raw)
		}
	}
	return mode, cfgJSON, stateJSON
}

func decodePortForwardClusterFields(v *model.PortForward, mode, cfgJSON, stateJSON string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = string(model.ForwardClusterModeSingle)
	}
	v.ClusterMode = model.ForwardClusterMode(mode)
	if v.ClusterMode == model.ForwardClusterModeSingle {
		v.ClusterConfig = nil
		v.ClusterState = nil
		return
	}
	if strings.TrimSpace(cfgJSON) != "" && strings.TrimSpace(cfgJSON) != "{}" {
		var cfg model.ForwardClusterConfig
		if json.Unmarshal([]byte(cfgJSON), &cfg) == nil {
			cfg.Mode = v.ClusterMode
			v.ClusterConfig = &cfg
		}
	}
	if strings.TrimSpace(stateJSON) != "" && strings.TrimSpace(stateJSON) != "{}" {
		var state model.ForwardClusterState
		if json.Unmarshal([]byte(stateJSON), &state) == nil {
			v.ClusterState = &state
		}
	}
}

func cleanupPortForwardClusterTargetsForServerTx(ctx context.Context, tx *sql.Tx, serverID int64) error {
	rows, err := tx.QueryContext(ctx, `select id,cluster_mode,cluster_config_json,cluster_state_json from port_forwards where cluster_mode<>'single' and source_server_id<>?`, serverID)
	if err != nil {
		return err
	}
	type clusterRow struct {
		id        int64
		mode      string
		cfgJSON   string
		stateJSON string
	}
	var candidates []clusterRow
	for rows.Next() {
		var row clusterRow
		if err := rows.Scan(&row.id, &row.mode, &row.cfgJSON, &row.stateJSON); err != nil {
			_ = rows.Close()
			return err
		}
		candidates = append(candidates, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, row := range candidates {
		var cfg model.ForwardClusterConfig
		if err := json.Unmarshal([]byte(row.cfgJSON), &cfg); err != nil {
			continue
		}
		kept := make([]model.ForwardClusterTarget, 0, len(cfg.Targets))
		removedIDs := map[string]bool{}
		for _, target := range cfg.Targets {
			if target.TargetServerID == serverID {
				removedIDs[target.ID] = true
				continue
			}
			kept = append(kept, target)
		}
		if len(removedIDs) == 0 {
			continue
		}
		if len(kept) == 0 {
			if _, err := tx.ExecContext(ctx, `delete from port_forward_probe_results where port_forward_id=?`, row.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `delete from port_forward_traffic where port_forward_id=?`, row.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `delete from port_forwards where id=?`, row.id); err != nil {
				return err
			}
			continue
		}
		cfg.Targets = kept
		nextCfgBytes, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		nextStateJSON := row.stateJSON
		var state model.ForwardClusterState
		if json.Unmarshal([]byte(row.stateJSON), &state) == nil {
			filter := func(ids []string) []string {
				out := make([]string, 0, len(ids))
				for _, id := range ids {
					if !removedIDs[id] {
						out = append(out, id)
					}
				}
				return out
			}
			state.ActiveTargetIDs = filter(state.ActiveTargetIDs)
			state.ManualDegradedTargetIDs = filter(state.ManualDegradedTargetIDs)
			state.LatchedDegradedIDs = filter(state.LatchedDegradedIDs)
			if removedIDs[state.OverrideTargetID] {
				state.OverrideTargetID = ""
			}
			if b, err := json.Marshal(state); err == nil {
				nextStateJSON = string(b)
			}
		}
		if _, err := tx.ExecContext(ctx, `update port_forwards set target_address=?,target_port=?,cluster_config_json=?,cluster_state_json=?,updated_at=? where id=?`, kept[0].TargetAddress, kept[0].TargetPort, string(nextCfgBytes), nextStateJSON, now(), row.id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) CreatePortForward(ctx context.Context, v *model.PortForward) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	mode, cfgJSON, stateJSON := encodePortForwardClusterFields(*v)
	v.ClusterMode = model.ForwardClusterMode(mode)
	res, err := s.db.ExecContext(ctx, `insert into port_forwards(name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,backend,probe_mode,probe_interval_seconds,priority,config_json,enabled,created_at,updated_at,cluster_mode,cluster_config_json,cluster_state_json) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.Name, v.SourceServerID, optionalPositiveID(v.TargetServerID), v.ListenIP, v.ListenPort, v.TargetAddress, v.TargetPort, v.Protocol, v.Backend, v.ProbeMode, v.ProbeIntervalSeconds, v.Priority, v.ConfigJSON, boolInt(v.Enabled), ts, ts, mode, cfgJSON, stateJSON)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdatePortForward(ctx context.Context, v *model.PortForward) error {
	mode, cfgJSON, stateJSON := encodePortForwardClusterFields(*v)
	v.ClusterMode = model.ForwardClusterMode(mode)
	_, err := s.db.ExecContext(ctx, `update port_forwards set name=?,source_server_id=?,target_server_id=?,listen_ip=?,listen_port=?,target_address=?,target_port=?,protocol=?,backend=?,probe_mode=?,probe_interval_seconds=?,priority=?,config_json=?,enabled=?,updated_at=?,cluster_mode=?,cluster_config_json=?,cluster_state_json=? where id=?`, v.Name, v.SourceServerID, optionalPositiveID(v.TargetServerID), v.ListenIP, v.ListenPort, v.TargetAddress, v.TargetPort, v.Protocol, v.Backend, v.ProbeMode, v.ProbeIntervalSeconds, v.Priority, v.ConfigJSON, boolInt(v.Enabled), now(), mode, cfgJSON, stateJSON, v.ID)
	return err
}

func (s *Store) UpdatePortForwardClusterState(ctx context.Context, id int64, state model.ForwardClusterState) (bool, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return false, err
	}
	nextJSON := string(raw)
	res, err := s.db.ExecContext(ctx, `update port_forwards set cluster_state_json=?, updated_at=? where id=? and cluster_mode<>'single' and cluster_state_json<>?`, nextJSON, now(), id, nextJSON)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	return affected > 0, nil
}

func (s *Store) ListPortForwards(ctx context.Context) ([]model.PortForward, error) {
	rows, err := s.db.QueryContext(ctx, `select id,name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,backend,probe_mode,probe_interval_seconds,priority,config_json,enabled,created_at,updated_at,cluster_mode,cluster_config_json,cluster_state_json from port_forwards order by priority asc,id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.PortForward
	for rows.Next() {
		var v model.PortForward
		var targetServerID sql.NullInt64
		var en int
		var ca, ua, clusterMode, clusterCfgJSON, clusterStateJSON string
		if err := rows.Scan(&v.ID, &v.Name, &v.SourceServerID, &targetServerID, &v.ListenIP, &v.ListenPort, &v.TargetAddress, &v.TargetPort, &v.Protocol, &v.Backend, &v.ProbeMode, &v.ProbeIntervalSeconds, &v.Priority, &v.ConfigJSON, &en, &ca, &ua, &clusterMode, &clusterCfgJSON, &clusterStateJSON); err != nil {
			return nil, err
		}
		if targetServerID.Valid {
			v.TargetServerID = targetServerID.Int64
		}
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		decodePortForwardClusterFields(&v, clusterMode, clusterCfgJSON, clusterStateJSON)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) GetPortForward(ctx context.Context, id int64) (*model.PortForward, error) {
	items, err := s.ListPortForwards(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *Store) CreateTunnel(ctx context.Context, v *model.Tunnel) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	res, err := s.db.ExecContext(ctx, `insert into tunnels(name,source_server_id,target_server_id,type,local_address,peer_address,listen_port,target_endpoint,target_port,priority,config_json,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.Name, v.SourceServerID, v.TargetServerID, v.Type, v.LocalAddress, v.PeerAddress, v.ListenPort, v.TargetEndpoint, v.TargetPort, v.Priority, v.ConfigJSON, boolInt(v.Enabled), ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateTunnel(ctx context.Context, v *model.Tunnel) error {
	_, err := s.db.ExecContext(ctx, `update tunnels set name=?,source_server_id=?,target_server_id=?,type=?,local_address=?,peer_address=?,listen_port=?,target_endpoint=?,target_port=?,priority=?,config_json=?,enabled=?,updated_at=? where id=?`, v.Name, v.SourceServerID, v.TargetServerID, v.Type, v.LocalAddress, v.PeerAddress, v.ListenPort, v.TargetEndpoint, v.TargetPort, v.Priority, v.ConfigJSON, boolInt(v.Enabled), now(), v.ID)
	return err
}

func (s *Store) ListTunnels(ctx context.Context) ([]model.Tunnel, error) {
	rows, err := s.db.QueryContext(ctx, `select id,name,source_server_id,target_server_id,type,local_address,peer_address,listen_port,target_endpoint,target_port,priority,config_json,enabled,created_at,updated_at from tunnels order by priority asc,id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTunnels(rows)
}

func (s *Store) GetTunnel(ctx context.Context, id int64) (*model.Tunnel, error) {
	items, err := s.ListTunnels(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

func scanTunnels(rows *sql.Rows) ([]model.Tunnel, error) {
	var out []model.Tunnel
	for rows.Next() {
		var v model.Tunnel
		var en int
		var ca, ua string
		if err := rows.Scan(&v.ID, &v.Name, &v.SourceServerID, &v.TargetServerID, &v.Type, &v.LocalAddress, &v.PeerAddress, &v.ListenPort, &v.TargetEndpoint, &v.TargetPort, &v.Priority, &v.ConfigJSON, &en, &ca, &ua); err != nil {
			return nil, err
		}
		v.Enabled = en == 1
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) AddPortForwardProbeResult(ctx context.Context, v model.PortForwardProbeResult) error {
	_, err := s.db.ExecContext(ctx, `insert into port_forward_probe_results(port_forward_id,server_id,mode,available,latency_ms,sample_count,error,result_json,created_at) values(?,?,?,?,?,?,?,?,?)`, v.PortForwardID, v.ServerID, v.Mode, boolInt(v.Available), v.LatencyMS, v.SampleCount, v.Error, v.ResultJSON, now())
	return err
}

func (s *Store) ListPortForwardProbeResults(ctx context.Context, serverID int64, portForwardID int64, limit int) ([]model.PortForwardProbeResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	const baseQuery = `select id,port_forward_id,server_id,mode,available,latency_ms,sample_count,error,result_json,created_at from port_forward_probe_results`
	query := baseQuery
	args := []any{}
	switch {
	case serverID > 0 && portForwardID > 0:
		query = baseQuery + ` where server_id=? and port_forward_id=?`
		args = append(args, serverID, portForwardID)
	case serverID > 0:
		query = baseQuery + ` where server_id=?`
		args = append(args, serverID)
	case portForwardID > 0:
		query = baseQuery + ` where port_forward_id=?`
		args = append(args, portForwardID)
	}
	query += " order by id desc limit ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.PortForwardProbeResult
	for rows.Next() {
		var v model.PortForwardProbeResult
		var available int
		var created string
		if err := rows.Scan(&v.ID, &v.PortForwardID, &v.ServerID, &v.Mode, &available, &v.LatencyMS, &v.SampleCount, &v.Error, &v.ResultJSON, &created); err != nil {
			return nil, err
		}
		v.Available = available == 1
		v.CreatedAt = parseTime(created)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) AddInboundProbeResult(ctx context.Context, v model.InboundProbeResult) error {
	_, err := s.db.ExecContext(ctx, `insert into inbound_probe_results(inbound_id,server_id,config_version,mode,transport,endpoint,available,confirmed,latency_ms,min_latency_ms,p95_latency_ms,jitter_ms,sample_count,success_count,error,result_json,created_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.InboundID, v.ServerID, v.ConfigVersion, v.Mode, v.Transport, v.Endpoint, boolInt(v.Available), boolInt(v.Confirmed), v.LatencyMS, v.MinLatencyMS, v.P95LatencyMS, v.JitterMS, v.SampleCount, v.SuccessCount, v.Error, v.ResultJSON, now())
	return err
}

func (s *Store) DeletePortForwardProbeResults(ctx context.Context, portForwardID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from port_forward_probe_results where port_forward_id=?`, portForwardID)
	return err
}

func (s *Store) ListInboundProbeResults(ctx context.Context, serverID, inboundID int64, limit int) ([]model.InboundProbeResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	const baseQuery = `select id,inbound_id,server_id,config_version,mode,transport,endpoint,available,confirmed,latency_ms,min_latency_ms,p95_latency_ms,jitter_ms,sample_count,success_count,error,result_json,created_at from inbound_probe_results`
	query := baseQuery
	args := []any{}
	switch {
	case serverID > 0 && inboundID > 0:
		query = baseQuery + ` where server_id=? and inbound_id=?`
		args = append(args, serverID, inboundID)
	case serverID > 0:
		query = baseQuery + ` where server_id=?`
		args = append(args, serverID)
	case inboundID > 0:
		query = baseQuery + ` where inbound_id=?`
		args = append(args, inboundID)
	}
	query += " order by id desc limit ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.InboundProbeResult
	for rows.Next() {
		var v model.InboundProbeResult
		var available, confirmed int
		var created string
		if err := rows.Scan(&v.ID, &v.InboundID, &v.ServerID, &v.ConfigVersion, &v.Mode, &v.Transport, &v.Endpoint, &available, &confirmed, &v.LatencyMS, &v.MinLatencyMS, &v.P95LatencyMS, &v.JitterMS, &v.SampleCount, &v.SuccessCount, &v.Error, &v.ResultJSON, &created); err != nil {
			return nil, err
		}
		v.Available = available == 1
		v.Confirmed = confirmed == 1
		v.CreatedAt = parseTime(created)
		out = append(out, v)
	}
	return out, rows.Err()
}

// CreateTask queues one Agent task. A server whose deletion was already
// claimed accepts no new work: the task would either run against a node that is
// being removed or recreate state the delete just cleaned up.
func (s *Store) CreateTask(ctx context.Context, v *model.AgentTask) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	var completed any
	if isTerminalTaskStatus(v.Status) {
		completed = ts
		t := parseTime(ts)
		v.CompletedAt = &t
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	claimed, err := serverDeletionClaimedTx(ctx, tx, v.ServerID)
	if err != nil {
		return err
	}
	if claimed {
		return ErrServerDeleting
	}
	res, err := tx.ExecContext(ctx, `insert into agent_tasks(server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at) values(?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Type, v.PayloadJSON, v.Status, v.ResultJSON, v.ConfigVersion, v.Nonce, ts, ts, completed)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return tx.Commit()
}

func isTerminalTaskStatus(status string) bool {
	switch status {
	case "succeeded", "failed", "rollback_failed":
		return true
	default:
		return false
	}
}

// IsTerminalTaskStatus reports whether a task has settled and must not accept
// further Agent-supplied results.
func IsTerminalTaskStatus(status string) bool { return isTerminalTaskStatus(status) }

func (s *Store) ActiveTaskByServerType(ctx context.Context, serverID int64, taskType string) (*model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where server_id=? and type=? and status in ('pending','running') order by id desc limit 1`, serverID, taskType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanTasks(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) LatestTaskByServerType(ctx context.Context, serverID int64, taskType string) (*model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where server_id=? and type=? order by id desc limit 1`, serverID, taskType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanTasks(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) FailStaleActiveTasksByServerType(ctx context.Context, serverID int64, taskType string, olderThan time.Time, result string) error {
	if result == "" {
		result = "{}"
	}
	ts := now()
	_, err := s.db.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where server_id=? and type=? and status in ('pending','running') and updated_at < ?`, result, ts, ts, serverID, taskType, olderThan.UTC().Format(time.RFC3339Nano))
	return err
}

// SupersedePendingTasksByServerType fails queued tasks that a newer identical
// operation is about to replace. Automatic recovery and enrollment pushes use
// this so a stale pre-outage apply_deployment is never delivered after the
// fresh desired state was queued for the same server.
func (s *Store) SupersedePendingTasksByServerType(ctx context.Context, serverID int64, taskType string, reason string) error {
	if reason == "" {
		reason = "已被新的下发取代"
	}
	result, _ := json.Marshal(map[string]any{
		"message": reason,
		"error":   reason,
	})
	ts := now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if taskType == model.AgentTaskTypeApplyDeployment || taskType == model.AgentTaskTypeApplyCoreConfig {
		// A sync row waiting on a task retired here would never see a result
		// and stay queued; reopen it so the next reconcile decides what to send.
		if _, err := tx.ExecContext(ctx, `update configuration_sync_states set state='pending',trigger_reason=?,retry_count=0,next_retry_at=null,last_error='',problems_json='[]',updated_at=?
			where server_id=? and state in ('queued','running') and last_config_version in (select config_version from agent_tasks where server_id=? and type=? and status='pending')`, ConfigurationSyncTriggerSuperseded, ts, serverID, serverID, taskType); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where server_id=? and type=? and status='pending'`, string(result), ts, ts, serverID, taskType); err != nil {
		return err
	}
	return tx.Commit()
}

// SupersedeStaleGuardedTasks cancels queued configuration tasks that a newer
// one has overtaken. Both guarded types share the Agent's single applied
// watermark, so a lower-versioned task of either type would be skipped on
// arrival anyway; retiring it here keeps the queue and the task list honest
// about what will actually run.
func (s *Store) SupersedeStaleGuardedTasks(ctx context.Context, serverID, keepFromVersion int64, reason string) error {
	if serverID <= 0 || keepFromVersion <= 0 {
		return nil
	}
	if reason == "" {
		reason = "已被更新的配置下发取代"
	}
	result, err := json.Marshal(map[string]any{"message": reason, "error": reason})
	if err != nil {
		return err
	}
	ts := now()
	_, err = s.db.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where server_id=? and status='pending' and config_version>0 and config_version<? and type in (`+guardedConfigTaskTypesSQL()+`)`, string(result), ts, ts, serverID, keepFromVersion)
	return err
}

// MaxGuardedConfigVersion reports the highest config version already recorded
// for one server across the version-guarded task types. Callers assert against
// it so a task that cannot advance the Agent's watermark is never queued.
func (s *Store) MaxGuardedConfigVersion(ctx context.Context, serverID int64) (int64, error) {
	if serverID <= 0 {
		return 0, nil
	}
	var version sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `select max(config_version) from agent_tasks where server_id=? and type in (`+guardedConfigTaskTypesSQL()+`)`, serverID).Scan(&version); err != nil {
		return 0, err
	}
	return version.Int64, nil
}

// SupersedePendingOperationalTasks fails queued diagnostics and host-ops tasks
// so configuration deployments are not blocked behind long-running log
// collection or network diagnosis work.
func (s *Store) SupersedePendingOperationalTasks(ctx context.Context, serverID int64, reason string) error {
	if serverID <= 0 {
		return nil
	}
	if reason == "" {
		reason = "配置下发优先，诊断类任务已取消"
	}
	types := []string{
		model.AgentTaskTypeDiagnoseNetwork,
		model.AgentTaskTypeCollectLogs,
		model.AgentTaskTypeManageLogs,
		model.AgentTaskTypeListNetworkInterfaces,
		model.AgentTaskTypeProbeInbounds,
		model.AgentTaskTypeProbeInboundsExternal,
		model.AgentTaskTypeProbePortForwards,
		model.AgentTaskTypeProbeExternalEgress,
		model.AgentTaskTypeProbeLatencyTargets,
		model.AgentTaskTypeNetworkPing,
		model.AgentTaskTypeNetworkPingBatch,
		model.AgentTaskTypeNetworkTrace,
		model.AgentTaskTypeNetworkTCP,
		model.AgentTaskTypeNetworkDNS,
		model.AgentTaskTypeNetworkHTTP,
		model.AgentTaskTypeGoogleRegion,
		model.AgentTaskTypeLANRequest,
	}
	result, err := json.Marshal(map[string]any{
		"message":    reason,
		"error":      reason,
		"superseded": true,
	})
	if err != nil {
		return err
	}
	ts := now()
	args := make([]any, 0, len(types)+4)
	args = append(args, string(result), ts, ts, serverID)
	placeholders := make([]string, 0, len(types))
	for _, taskType := range types {
		placeholders = append(placeholders, "?")
		args = append(args, taskType)
	}
	_, err = s.db.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where server_id=? and status='pending' and type in (`+strings.Join(placeholders, ",")+`)`, args...)
	return err
}

func (s *Store) SupersedePendingTask(ctx context.Context, taskID int64, reason string) error {
	if taskID <= 0 {
		return nil
	}
	if reason == "" {
		reason = "已被新的下发取代"
	}
	result, _ := json.Marshal(map[string]any{
		"message": reason,
		"error":   reason,
		"skipped": true,
	})
	ts := now()
	_, err := s.db.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where id=? and status='pending'`, string(result), ts, ts, taskID)
	return err
}

func (s *Store) ListPendingTasksByType(ctx context.Context, taskType string) ([]model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where type=? and status='pending' order by id`, taskType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows)
}

// ListPendingTasksByServerAndType returns one server's pending tasks of one
// type. Per-server callers must use this rather than reading every pending task
// of that type and filtering in Go: that turns one node's decision into a scan
// of the whole fleet's queue, once per node.
func (s *Store) ListPendingTasksByServerAndType(ctx context.Context, serverID int64, taskType string) ([]model.AgentTask, error) {
	if serverID <= 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where server_id=? and type=? and status='pending' order by id`, serverID, taskType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows)
}

// ServerEverDeployedOrHasState reports whether the server either has a past
// successful deployment/core-config baseline or currently participates in any
// deployment-relevant desired state. Automatic pushes after recovery or
// re-enrollment are gated on this so brand-new servers without any topology do
// not receive empty-config deployments, while servers whose topology was fully
// removed still get the latest (possibly empty) desired state.
func (s *Store) ServerEverDeployedOrHasState(ctx context.Context, serverID int64) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select
		(select count(*) from agent_tasks where server_id=? and type in ('apply_deployment','apply_core_config') and status='succeeded') +
		(select count(*) from inbounds where server_id=? and enabled=1) +
		(select count(*) from port_forwards where enabled=1 and (source_server_id=? or target_server_id=?)) +
		(select count(*) from tunnels where enabled=1 and (source_server_id=? or target_server_id=?)) +
		(select count(*) from proxy_path_steps ps join proxy_paths p on p.id=ps.path_id where p.enabled=1 and ps.server_id=?) +
		(select count(*) from proxy_paths p join inbounds i on i.id=p.inbound_id where p.enabled=1 and i.enabled=1 and i.server_id=?) +
		(select count(*) from warp_profiles where server_id=? and enabled=1)`,
		serverID, serverID, serverID, serverID, serverID, serverID, serverID, serverID, serverID).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// SetTaskStateForTest rewrites task status and updated_at for cross-package timeout tests.
func (s *Store) SetTaskStateForTest(ctx context.Context, id int64, status string, updatedAt time.Time) error {
	if status == "" {
		_, err := s.db.ExecContext(ctx, `update agent_tasks set updated_at=? where id=?`, updatedAt.UTC().Format(time.RFC3339Nano), id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `update agent_tasks set status=?, updated_at=? where id=?`, status, updatedAt.UTC().Format(time.RFC3339Nano), id)
	return err
}

// SetProxyPathStepServerForTest rewrites a step's server_id on a connection
// with foreign-key enforcement disabled so cross-package tests can seed the
// orphaned topology PruneOrphanedProxyPathSteps repairs. Regular pool
// connections keep enforcement on; the update cannot otherwise introduce an
// orphaned reference.
func (s *Store) SetProxyPathStepServerForTest(ctx context.Context, stepID, serverID int64) error {
	return s.withForeignKeysDisabled(ctx, func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `update proxy_path_steps set server_id=? where id=?`, serverID, stepID)
		return err
	})
}

// SetProxyPathStepProcessingRoleForTest rewrites a step's derived processing
// role so cross-package tests can seed a state that
// normalizeEnabledProxyPathProcessingRoles repairs.
func (s *Store) SetProxyPathStepProcessingRoleForTest(ctx context.Context, stepID int64, role bool) error {
	_, err := s.db.ExecContext(ctx, `update proxy_path_steps set processing_role=? where id=?`, boolInt(role), stepID)
	return err
}

func (s *Store) NodeMetadataRevision() uint64 { return s.nodeMetadataRevision.Load() }

func (s *Store) TrafficPolicyStructuralRevision() uint64 {
	return s.trafficPolicyStructuralRevision.Load()
}

func (s *Store) HasAnyPlanMembershipRules(ctx context.Context) (bool, error) {
	var exists int
	if err := s.db.QueryRowContext(ctx, `select exists(select 1 from subscription_plan_revision_rules limit 1)`).Scan(&exists); err != nil {
		return false, err
	}
	return exists == 1, nil
}

func (s *Store) FailTimedOutTasks(ctx context.Context, pendingOlderThan, runningOlderThan, updateAgentRunningOlderThan time.Time, pendingResult, runningResult, runningUpdateAgentResult string) ([]model.AgentTask, error) {
	ts := now()
	failed := []model.AgentTask{}
	if pendingResult == "" {
		pendingResult = "{}"
	}
	if runningResult == "" {
		runningResult = "{}"
	}
	if runningUpdateAgentResult == "" {
		runningUpdateAgentResult = runningResult
	}
	// Fast read-only probe so the 30s monitor tick skips acquiring the single
	// SQLite writer connection when no task has timed out.
	var hasCandidates int
	var probeClauses []string
	var probeArgs []any
	if !runningOlderThan.IsZero() {
		probeClauses = append(probeClauses, `(status='running' and type<>? and updated_at<?)`)
		probeArgs = append(probeArgs, model.AgentTaskTypeUpdateAgent, runningOlderThan.UTC().Format(time.RFC3339Nano))
	}
	if !updateAgentRunningOlderThan.IsZero() {
		probeClauses = append(probeClauses, `(status='running' and type=? and updated_at<?)`)
		probeArgs = append(probeArgs, model.AgentTaskTypeUpdateAgent, updateAgentRunningOlderThan.UTC().Format(time.RFC3339Nano))
	}
	if !pendingOlderThan.IsZero() {
		probeClauses = append(probeClauses, `(status='pending' and updated_at<?)`)
		probeArgs = append(probeArgs, pendingOlderThan.UTC().Format(time.RFC3339Nano))
	}
	if len(probeClauses) == 0 {
		return failed, nil
	}
	if err := s.db.QueryRowContext(ctx, `select exists(select 1 from agent_tasks where `+strings.Join(probeClauses, ` or `)+` limit 1)`, probeArgs...).Scan(&hasCandidates); err != nil {
		return nil, err
	}
	if hasCandidates == 0 {
		return failed, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	failStatus := func(status string, olderThan time.Time, result string, taskTypes ...string) error {
		if olderThan.IsZero() {
			return nil
		}
		query := `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where status=? and updated_at < ?`
		update := `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where status=? and updated_at < ?`
		args := []any{status, olderThan.UTC().Format(time.RFC3339Nano)}
		updateArgs := []any{result, ts, ts, status, olderThan.UTC().Format(time.RFC3339Nano)}
		// A trailing exclusion type ("name!") scopes the window to every type
		// except the one named, which keeps the generic sweep from claiming a
		// type that runs under its own longer window.
		excludeType := ""
		if len(taskTypes) > 0 && strings.HasSuffix(taskTypes[len(taskTypes)-1], "!") {
			excludeType = strings.TrimSuffix(taskTypes[len(taskTypes)-1], "!")
			taskTypes = taskTypes[:len(taskTypes)-1]
		}
		if excludeType != "" {
			query += ` and type <> ?`
			update += ` and type <> ?`
			args = append(args, excludeType)
			updateArgs = append(updateArgs, excludeType)
		}
		if len(taskTypes) > 0 {
			placeholders := make([]string, 0, len(taskTypes))
			for _, taskType := range taskTypes {
				placeholders = append(placeholders, "?")
				args = append(args, taskType)
				updateArgs = append(updateArgs, taskType)
			}
			query += ` and type in (` + strings.Join(placeholders, ",") + `)`
			update += ` and type in (` + strings.Repeat("?,", len(taskTypes)-1) + "?)"
		}
		query += ` order by id`
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		items, err := scanTasks(rows)
		closeErr := rows.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if len(items) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, update, updateArgs...); err != nil {
			return err
		}
		for i := range items {
			items[i].Status = "failed"
			items[i].ResultJSON = result
			items[i].UpdatedAt = parseTime(ts)
			completed := parseTime(ts)
			items[i].CompletedAt = &completed
		}
		failed = append(failed, items...)
		return nil
	}
	// update_agent gets its own running window: the Agent-side release
	// download alone is bounded at 4 minutes and the socket-level dispatch
	// timeout is 10 minutes, so the generic 5-minute sweep would fail a slow
	// but healthy update and then reject the result the Agent still reports.
	if err := failStatus("running", runningOlderThan, runningResult, model.AgentTaskTypeUpdateAgent+"!"); err != nil {
		return nil, err
	}
	if err := failStatus("running", updateAgentRunningOlderThan, runningUpdateAgentResult, model.AgentTaskTypeUpdateAgent); err != nil {
		return nil, err
	}
	if err := failStatus("pending", pendingOlderThan, pendingResult); err != nil {
		return nil, err
	}
	return failed, tx.Commit()
}

func (s *Store) CompleteTask(ctx context.Context, id int64, status, result string) error {
	_, err := s.CompleteTaskChanged(ctx, id, status, result)
	return err
}

// CompleteTaskChanged transitions a pending or running task to a terminal
// status and reports whether this call actually performed the transition. An
// idempotent replay of the same terminal status returns (false, nil) so callers
// do not double-count fleet or retry metrics.
func (s *Store) CompleteTaskChanged(ctx context.Context, id int64, status, result string) (bool, error) {
	if !isTerminalTaskStatus(status) {
		return false, fmt.Errorf("invalid terminal task status %q", status)
	}
	if result == "" {
		result = "{}"
	}
	ts := now()
	res, err := s.db.ExecContext(ctx, `update agent_tasks set status=?, result_json=?, updated_at=?, completed_at=? where id=? and status in ('pending','running')`, status, result, ts, ts, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 1 {
		return true, nil
	}
	// Idempotent success when the task is already in the requested terminal state.
	var current string
	err = s.db.QueryRowContext(ctx, `select status from agent_tasks where id=?`, id).Scan(&current)
	if err != nil {
		return false, err
	}
	if current == status {
		return false, nil
	}
	return false, fmt.Errorf("task %d is not completable (status=%s)", id, current)
}

// RequeueTaskIfRunning returns an in-flight task to the pending queue after an
// Agent connection drops before the task result is reported. The conditional
// update avoids racing with a late /agent/task-results report that may have
// completed the task already.
//
// An update_agent task that already recorded installed_waiting_restart stays
// running: the install report is the confirmation slot, and a restart-induced
// disconnect must not wipe it back to pending.
func (s *Store) RequeueTaskIfRunning(ctx context.Context, id int64, result string) error {
	if result == "" {
		result = "{}"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var typ, currentResult, status string
	err = tx.QueryRowContext(ctx, `select type, result_json, status from agent_tasks where id=?`, id).Scan(&typ, &currentResult, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status != "running" {
		return nil
	}
	if typ == model.AgentTaskTypeUpdateAgent && agentTaskResultAwaitingRestart(currentResult) {
		return nil
	}
	ts := now()
	// Match the current result so a concurrent install report that flipped the
	// task into installed_waiting_restart is left untouched.
	if _, err := tx.ExecContext(ctx, `update agent_tasks set status='pending', result_json=?, updated_at=? where id=? and status='running' and result_json=?`, result, ts, id, currentResult); err != nil {
		return err
	}
	return tx.Commit()
}

func agentTaskResultAwaitingRestart(result string) bool {
	var payload struct {
		AwaitingRestart bool `json:"awaiting_restart"`
	}
	return json.Unmarshal([]byte(result), &payload) == nil && payload.AwaitingRestart
}

func agentTaskClaimPrioritySQL() string {
	return `case type
		when '` + model.AgentTaskTypeApplyDeployment + `' then 0
		when '` + model.AgentTaskTypeApplyCoreConfig + `' then 1
		when '` + model.AgentTaskTypeApplyTrafficPolicy + `' then 2
		when '` + model.AgentTaskTypeUpdateAgentConfig + `' then 3
		when '` + model.AgentTaskTypeCheckTime + `' then 4
		when '` + model.AgentTaskTypeIssueCertificateHTTP + `' then 5
		when '` + model.AgentTaskTypeUpdateAgent + `' then 6
		when '` + model.AgentTaskTypeUninstallAgent + `' then 7
		when '` + model.AgentTaskTypeProbeMeshLink + `' then 7
		when '` + model.AgentTaskTypeCFMeshManage + `' then 7
		when '` + model.AgentTaskTypeDetectMTU + `' then 8
		when '` + model.AgentTaskTypeBenchmarkDNS + `' then 9
		when '` + model.AgentTaskTypeProbeExternalEgress + `' then 10
		when '` + model.AgentTaskTypeProbeInbounds + `' then 11
		when '` + model.AgentTaskTypeProbePortForwards + `' then 12
		when '` + model.AgentTaskTypeProbeLatencyTargets + `' then 13
		when '` + model.AgentTaskTypeCollectLogs + `' then 40
		when '` + model.AgentTaskTypeManageLogs + `' then 41
		when '` + model.AgentTaskTypeDiagnoseNetwork + `' then 42
		when '` + model.AgentTaskTypeListNetworkInterfaces + `' then 43
		when '` + model.AgentTaskTypeRemoteExec + `' then 44
		when '` + model.AgentTaskTypeRemoteOperation + `' then 45
		else 20
	end`
}

// guardedClaimOrderSQL sorts the two configuration types ahead of everything
// else and drains them in config version order. Type priority alone can hand an
// Agent a newer deployment before an older core refresh, and because both share
// one applied watermark the loser is then skipped as superseded — correct, but
// wasted work and a confusing task list. Non-guarded types tie here and fall
// through to agentTaskClaimPrioritySQL unchanged.
func guardedClaimOrderSQL() string {
	guarded := guardedConfigTaskTypesSQL()
	return `case when type in (` + guarded + `) then 0 else 1 end,
		case when type in (` + guarded + `) then config_version else 0 end`
}

// NextTask claims the oldest pending task of one server with a single atomic
// statement: the UPDATE is conditioned on the task still being pending and
// RETURNING returns the claimed row, so concurrent consumers (duplicate Agent
// connections, recovery scans) can never run the same task twice and no
// separate transaction is required. sql.ErrNoRows means nothing to claim.
func (s *Store) NextTask(ctx context.Context, serverID int64) (*model.AgentTask, error) {
	var task model.AgentTask
	var createdAt, updatedAt string
	var completedAt sql.NullString
	ts := now()
	err := s.db.WriteQueryRowContext(ctx, `update agent_tasks set status='running', updated_at=? where id=(select id from agent_tasks where server_id=? and status='pending' order by `+guardedClaimOrderSQL()+`, `+agentTaskClaimPrioritySQL()+`, id limit 1) returning id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at`, ts, serverID).Scan(&task.ID, &task.ServerID, &task.Type, &task.PayloadJSON, &task.Status, &task.ResultJSON, &task.ConfigVersion, &task.Nonce, &createdAt, &updatedAt, &completedAt)
	if err != nil {
		return nil, err
	}
	task.CreatedAt = parseTime(createdAt)
	task.UpdatedAt = parseTime(ts)
	task.CompletedAt = parseNullTime(completedAt)
	return &task, nil
}
func (s *Store) GetTask(ctx context.Context, id int64) (*model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanTasks(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) ListTasks(ctx context.Context, limit int) ([]model.AgentTask, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks order by id desc limit ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows)
}

// ListTaskTimeline returns a light projection of recent tasks for summary
// surfaces such as the dashboard. Payload and result JSON are intentionally
// omitted: those bodies dominate page-data responses, and detail surfaces
// fetch full tasks through ListTasks or the per-task endpoint.
func (s *Store) ListTaskTimeline(ctx context.Context, limit int) ([]model.AgentTask, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	return s.listTaskTimelinePage(ctx, 0, limit)
}

// dashboardTimelineChunkSize and dashboardTimelineMaxRows bound the adaptive
// fetch used by ListDashboardTaskTimeline: pages of newest tasks by id are
// grouped until the most recent groupLimit timeline groups converge, capped at
// the 300-row reference timeline so a pathological history can never read more
// than the old query.
const (
	dashboardTimelineChunkSize = 100
	dashboardTimelineMaxRows   = 300
)

// ListDashboardTaskTimeline returns the newest tasks needed to form the
// groupLimit most recent dashboard timeline groups. It mirrors the grouping
// semantics of web/src/task-groups.ts (config-version deployment bundles,
// batchable types bucketed by two-minute creation windows, single tasks) so
// the dashboard can render its recent activity from a small row set instead of
// the full 300-task timeline. A deployment spanning many servers is never
// truncated to one task: the group only forms once every member task has been
// read.
func (s *Store) ListDashboardTaskTimeline(ctx context.Context, groupLimit int) ([]model.AgentTask, error) {
	if groupLimit <= 0 {
		groupLimit = 6
	}
	seen := []model.AgentTask{}
	var previousTop []string
	for offset := 0; offset < dashboardTimelineMaxRows; offset += dashboardTimelineChunkSize {
		rows, err := s.listTaskTimelinePage(ctx, offset, dashboardTimelineChunkSize)
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			break
		}
		seen = append(seen, rows...)
		top := timelineGroupKeys(seen, groupLimit)
		if len(top) == groupLimit && len(previousTop) == groupLimit && stringSlicesEqual(top, previousTop) {
			// The top groups did not change after one more chunk of older
			// tasks; older rows can only add members to already-formed groups
			// and cannot reorder or replace the headline groups.
			break
		}
		previousTop = top
	}
	return seen, nil
}

func (s *Store) listTaskTimelinePage(ctx context.Context, offset, limit int) ([]model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,status,config_version,created_at,updated_at,completed_at from agent_tasks order by id desc limit ? offset ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTaskTimeline(rows)
}

func scanTaskTimeline(rows *sql.Rows) ([]model.AgentTask, error) {
	out := []model.AgentTask{}
	for rows.Next() {
		var item model.AgentTask
		var createdAt, updatedAt string
		var completedAt sql.NullString
		if err := rows.Scan(&item.ID, &item.ServerID, &item.Type, &item.Status, &item.ConfigVersion, &createdAt, &updatedAt, &completedAt); err != nil {
			return nil, err
		}
		item.CreatedAt = parseTime(createdAt)
		item.UpdatedAt = parseTime(updatedAt)
		item.CompletedAt = parseNullTime(completedAt)
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func stringSlicesEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (s *Store) LatestDeploymentTasks(ctx context.Context) ([]model.AgentTask, error) {
	var version sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `select max(config_version) from agent_tasks where config_version > 0 and type = ?`, model.AgentTaskTypeApplyDeployment).Scan(&version); err != nil {
		return nil, err
	}
	if !version.Valid || version.Int64 <= 0 {
		return []model.AgentTask{}, nil
	}
	return s.listTaskSummariesByConfigVersion(ctx, version.Int64)
}

func (s *Store) listTaskSummariesByConfigVersion(ctx context.Context, version int64) ([]model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,status,config_version,created_at,updated_at,completed_at from agent_tasks where config_version=? order by id`, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTaskTimeline(rows)
}

func (s *Store) DismissDeploymentFailure(ctx context.Context, configVersion, actorID int64) error {
	if configVersion <= 0 || actorID <= 0 {
		return errors.New("config version and actor are required")
	}
	_, err := s.db.ExecContext(ctx, `insert into deployment_failure_dismissals(config_version,actor_id,dismissed_at) values(?,?,?) on conflict(config_version) do update set actor_id=excluded.actor_id,dismissed_at=excluded.dismissed_at`, configVersion, actorID, now())
	return err
}

func (s *Store) GetDeploymentFailureDismissal(ctx context.Context, configVersion int64) (*model.DeploymentFailureDismissal, error) {
	var item model.DeploymentFailureDismissal
	var dismissedAt string
	err := s.db.QueryRowContext(ctx, `select config_version,actor_id,dismissed_at from deployment_failure_dismissals where config_version=?`, configVersion).Scan(&item.ConfigVersion, &item.ActorID, &dismissedAt)
	if err != nil {
		return nil, err
	}
	item.DismissedAt = parseTime(dismissedAt)
	return &item, nil
}

func (s *Store) LastSuccessfulTaskByServerType(ctx context.Context, serverID int64, taskType string) (*model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where server_id=? and type=? and status = 'succeeded' order by id desc limit 1`, serverID, taskType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanTasks(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

// LastSuccessfulTaskRefByServerType locates the newest succeeded task of one
// type by id and config version alone. It exists so a caller that memoizes a
// task projection can revalidate its entry without reading the payload again.
func (s *Store) LastSuccessfulTaskRefByServerType(ctx context.Context, serverID int64, taskType string) (int64, int64, error) {
	var id, configVersion int64
	err := s.db.QueryRowContext(ctx, `select id,config_version from agent_tasks where server_id=? and type=? and status = 'succeeded' order by id desc limit 1`, serverID, taskType).Scan(&id, &configVersion)
	if err != nil {
		return 0, 0, err
	}
	return id, configVersion, nil
}

// TaskDocuments reads the payload and result of one task. Both documents are
// immutable once a task is terminal, so a projection derived from them stays
// valid for the lifetime of that task id.
func (s *Store) TaskDocuments(ctx context.Context, id int64) (string, string, error) {
	var payloadJSON, resultJSON string
	err := s.db.QueryRowContext(ctx, `select payload_json,result_json from agent_tasks where id=?`, id).Scan(&payloadJSON, &resultJSON)
	if err != nil {
		return "", "", err
	}
	return payloadJSON, resultJSON, nil
}

// LastSuccessfulConfigTaskByServer returns the actual config baseline seen by
// an Agent. A focused apply_core_config can be newer than the last full
// deployment and must participate in deployment diffing.
func (s *Store) LastSuccessfulConfigTaskByServer(ctx context.Context, serverID int64) (*model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where server_id=? and type in (?,?) and status='succeeded' order by config_version desc,id desc limit 1`, serverID, model.AgentTaskTypeApplyDeployment, model.AgentTaskTypeApplyCoreConfig)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanTasks(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) ListTasksByServer(ctx context.Context, serverID int64, limit int) ([]model.AgentTask, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where server_id=? order by id desc limit ?`, serverID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows)
}

func (s *Store) ListTasksByConfigVersion(ctx context.Context, version int64) ([]model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks where config_version=? order by id`, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows)
}
func scanTasks(rows *sql.Rows) ([]model.AgentTask, error) {
	var out []model.AgentTask
	for rows.Next() {
		var v model.AgentTask
		var ca, ua string
		var co sql.NullString
		if err := rows.Scan(&v.ID, &v.ServerID, &v.Type, &v.PayloadJSON, &v.Status, &v.ResultJSON, &v.ConfigVersion, &v.Nonce, &ca, &ua, &co); err != nil {
			return nil, err
		}
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		v.CompletedAt = parseNullTime(co)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) AddAudit(ctx context.Context, a model.AuditLog) error {
	_, err := s.db.ExecContext(ctx, `insert into audit_logs(actor_id,action,target,detail,ip,created_at) values(?,?,?,?,?,?)`, a.ActorID, a.Action, a.Target, a.Detail, a.IP, now())
	return err
}

func (s *Store) CreateNotificationChannel(ctx context.Context, v *model.NotificationChannel) error {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	if v.Events == "" {
		v.Events = "traffic_quota_exceeded,admin_announcement"
	}
	if v.ConfigJSON == "" {
		v.ConfigJSON = "{}"
	}
	if v.TemplatesJSON == "" {
		v.TemplatesJSON = "{}"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `insert into notification_channels(owner_user_id,name,type,enabled,events,config_json,templates_json,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)`, v.OwnerUserID, v.Name, v.Type, boolInt(v.Enabled), v.Events, v.ConfigJSON, v.TemplatesJSON, ts, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	if err := replaceNotificationChannelTargets(ctx, tx, v.ID, v.UserIDs, ts); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpdateNotificationChannel(ctx context.Context, v *model.NotificationChannel) error {
	v.UpdatedAt = time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var wasEnabled bool
	if err := tx.QueryRowContext(ctx, `select enabled from notification_channels where id=? and owner_user_id=?`, v.ID, v.OwnerUserID).Scan(&wasEnabled); err != nil {
		return err
	}
	if !v.Enabled || !wasEnabled {
		if err := discardChannelNotifications(ctx, tx, v.ID); err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, `update notification_channels set name=?,type=?,enabled_since=case when enabled=0 and ?=1 then ? else enabled_since end,enabled=?,events=?,config_json=?,templates_json=?,updated_at=? where id=? and owner_user_id=?`, v.Name, v.Type, boolInt(v.Enabled), v.UpdatedAt.Format(time.RFC3339Nano), boolInt(v.Enabled), v.Events, v.ConfigJSON, v.TemplatesJSON, v.UpdatedAt.Format(time.RFC3339Nano), v.ID, v.OwnerUserID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	if err := replaceNotificationChannelTargets(ctx, tx, v.ID, v.UserIDs, v.UpdatedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListNotificationChannelsByOwner(ctx context.Context, ownerUserID int64) ([]model.NotificationChannel, error) {
	rows, err := s.db.QueryContext(ctx, notificationChannelSelect+` where c.owner_user_id=? group by c.id order by c.id desc`, ownerUserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNotificationChannels(rows)
}

func (s *Store) ListEnabledNotificationChannels(ctx context.Context, event string) ([]model.NotificationChannel, error) {
	rows, err := s.db.QueryContext(ctx, notificationChannelSelect+` where c.enabled=1 group by c.id order by c.id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanNotificationChannels(rows)
	if err != nil {
		return nil, err
	}
	out := items[:0]
	for _, item := range items {
		if eventEnabled(item.Events, event) {
			out = append(out, item)
		}
	}
	return out, nil
}

func (s *Store) ListEnabledNotificationChannelsUnfiltered(ctx context.Context) ([]model.NotificationChannel, error) {
	rows, err := s.db.QueryContext(ctx, notificationChannelSelect+` where c.enabled=1 group by c.id order by c.id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNotificationChannels(rows)
}

func (s *Store) GetNotificationChannel(ctx context.Context, id int64) (*model.NotificationChannel, error) {
	rows, err := s.db.QueryContext(ctx, notificationChannelSelect+` where c.id=? group by c.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items, err := scanNotificationChannels(rows)
	if err != nil || len(items) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) DeleteNotificationChannel(ctx context.Context, id, ownerUserID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `delete from notification_channel_user_targets where channel_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from notification_deliveries where channel_id=?`, id); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `delete from notification_channels where id=? and owner_user_id=?`, id, ownerUserID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) DeleteNotificationDataForUser(ctx context.Context, userID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `delete from notification_deliveries where channel_id in (select id from notification_channels where owner_user_id=?)`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from notification_channel_user_targets where channel_id in (select id from notification_channels where owner_user_id=?) or user_id=?`, userID, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `delete from notification_channels where owner_user_id=?`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

const notificationChannelSelect = `select c.id,c.owner_user_id,coalesce(u.username,''),c.name,c.type,c.enabled,c.events,c.config_json,c.templates_json,c.created_at,c.updated_at,c.enabled_since,coalesce(group_concat(t.user_id),'') from notification_channels c left join users u on u.id=c.owner_user_id left join notification_channel_user_targets t on t.channel_id=c.id`

func scanNotificationChannels(rows *sql.Rows) ([]model.NotificationChannel, error) {
	var out []model.NotificationChannel
	for rows.Next() {
		var v model.NotificationChannel
		var enabled int
		var ca, ua, enabledSince, targets string
		if err := rows.Scan(&v.ID, &v.OwnerUserID, &v.OwnerUsername, &v.Name, &v.Type, &enabled, &v.Events, &v.ConfigJSON, &v.TemplatesJSON, &ca, &ua, &enabledSince, &targets); err != nil {
			return nil, err
		}
		v.Enabled = enabled == 1
		v.EnabledSince = parseTime(enabledSince)
		for _, value := range strings.Split(targets, ",") {
			if id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && id > 0 {
				v.UserIDs = append(v.UserIDs, id)
			}
		}
		v.CreatedAt = parseTime(ca)
		v.UpdatedAt = parseTime(ua)
		out = append(out, v)
	}
	return out, rows.Err()
}

func replaceNotificationChannelTargets(ctx context.Context, tx *sql.Tx, channelID int64, userIDs []int64, ts string) error {
	if _, err := tx.ExecContext(ctx, `delete from notification_channel_user_targets where channel_id=?`, channelID); err != nil {
		return err
	}
	seen := map[int64]bool{}
	for _, userID := range userIDs {
		if userID <= 0 || seen[userID] {
			continue
		}
		seen[userID] = true
		if _, err := tx.ExecContext(ctx, `insert into notification_channel_user_targets(channel_id,user_id,created_at) values(?,?,?)`, channelID, userID, ts); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) CreateNotificationAnnouncement(ctx context.Context, v *model.NotificationAnnouncement) error {
	userIDs, err := json.Marshal(v.UserIDs)
	if err != nil {
		return err
	}
	ts := now()
	v.CreatedAt = parseTime(ts)
	res, err := s.db.ExecContext(ctx, `insert into notification_announcements(actor_user_id,actor_name,title,body,user_ids_json,queued_count,created_at) values(?,?,?,?,?,?,?)`, v.ActorUserID, v.ActorName, v.Title, v.Body, string(userIDs), v.QueuedCount, ts)
	if err != nil {
		return err
	}
	v.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateNotificationAnnouncementQueuedCount(ctx context.Context, id int64, count int) error {
	_, err := s.db.ExecContext(ctx, `update notification_announcements set queued_count=? where id=?`, count, id)
	return err
}

func (s *Store) ListNotificationAnnouncements(ctx context.Context, limit int) ([]model.NotificationAnnouncement, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `select id,actor_user_id,actor_name,title,body,user_ids_json,queued_count,created_at from notification_announcements order by id desc limit ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNotificationAnnouncements(rows)
}

func (s *Store) ListNotificationAnnouncementsForUser(ctx context.Context, userID int64, limit int) ([]model.NotificationAnnouncement, error) {
	if userID <= 0 {
		return []model.NotificationAnnouncement{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `select a.id,a.actor_user_id,a.actor_name,a.title,a.body,a.user_ids_json,a.queued_count,a.created_at from notification_announcements a where exists(select 1 from json_each(a.user_ids_json) recipient where cast(recipient.value as integer)=?) order by a.id desc limit ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNotificationAnnouncements(rows)
}

func scanNotificationAnnouncements(rows *sql.Rows) ([]model.NotificationAnnouncement, error) {
	out := []model.NotificationAnnouncement{}
	for rows.Next() {
		var item model.NotificationAnnouncement
		var userIDs, created string
		if err := rows.Scan(&item.ID, &item.ActorUserID, &item.ActorName, &item.Title, &item.Body, &userIDs, &item.QueuedCount, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(userIDs), &item.UserIDs)
		item.CreatedAt = parseTime(created)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) QueueNotificationDelivery(ctx context.Context, v *model.NotificationDelivery) (bool, error) {
	return queueNotificationDelivery(ctx, s.db, v)
}
func queueNotificationDelivery(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, v *model.NotificationDelivery) (bool, error) {
	ts := now()
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	if v.NextAttemptAt.IsZero() {
		v.NextAttemptAt = v.CreatedAt
	}
	if v.OccurredAt.IsZero() {
		v.OccurredAt = v.CreatedAt
	}
	contextJSON := strings.TrimSpace(v.ContextJSON)
	if contextJSON == "" {
		contextJSON = "{}"
	}
	v.ContextJSON = contextJSON
	res, err := db.ExecContext(ctx, `insert or ignore into notification_deliveries(channel_id,event,event_key,title,body,context_json,status,attempts,error,next_attempt_at,created_at,updated_at) select ?,?,?,?,?,?,'pending',0,'',?,?,? where exists (select 1 from notification_channels where id=? and enabled=1 and (enabled_since='' or julianday(enabled_since)<=julianday(?)))`, v.ChannelID, v.Event, v.EventKey, v.Title, v.Body, contextJSON, v.NextAttemptAt.UTC().Format(time.RFC3339Nano), ts, ts, v.ChannelID, v.OccurredAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	v.ID, _ = res.LastInsertId()
	return true, nil
}

func (s *Store) CountNotificationDeliveriesByChannelType(ctx context.Context, event string) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `select c.type, count(*) from notification_deliveries d join notification_channels c on c.id=d.channel_id where d.event=? group by c.type`, event)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var count int
		if err := rows.Scan(&kind, &count); err != nil {
			return nil, err
		}
		out[kind] = count
	}
	return out, rows.Err()
}

func (s *Store) ListPendingNotificationDeliveries(ctx context.Context, at time.Time, limit int) ([]model.NotificationDelivery, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `select d.id,d.channel_id,d.event,d.event_key,d.title,d.body,coalesce(d.context_json,'{}'),d.status,d.attempts,d.error,d.next_attempt_at,d.created_at,d.updated_at,d.sent_at,c.owner_user_id,coalesce(u.username,''),c.name,c.type,c.enabled,c.events,c.config_json,c.templates_json,c.created_at,c.updated_at from notification_deliveries d join notification_channels c on c.id=d.channel_id left join users u on u.id=c.owner_user_id where d.status in ('pending','failed') and d.attempts<3 and julianday(d.next_attempt_at)<=julianday(?) and c.enabled=1 and (c.enabled_since='' or julianday(d.created_at)>=julianday(c.enabled_since)) order by d.id limit ?`, at.UTC().Format(time.RFC3339Nano), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.NotificationDelivery{}
	for rows.Next() {
		var item model.NotificationDelivery
		var next, created, updated, channelCreated, channelUpdated string
		var sent sql.NullString
		var enabled int
		if err := rows.Scan(&item.ID, &item.ChannelID, &item.Event, &item.EventKey, &item.Title, &item.Body, &item.ContextJSON, &item.Status, &item.Attempts, &item.Error, &next, &created, &updated, &sent, &item.Channel.OwnerUserID, &item.Channel.OwnerUsername, &item.Channel.Name, &item.Channel.Type, &enabled, &item.Channel.Events, &item.Channel.ConfigJSON, &item.Channel.TemplatesJSON, &channelCreated, &channelUpdated); err != nil {
			return nil, err
		}
		item.NextAttemptAt = parseTime(next)
		item.CreatedAt = parseTime(created)
		item.UpdatedAt = parseTime(updated)
		item.SentAt = parseNullTime(sent)
		item.Channel.ID = item.ChannelID
		item.Channel.Enabled = enabled == 1
		item.Channel.CreatedAt = parseTime(channelCreated)
		item.Channel.UpdatedAt = parseTime(channelUpdated)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) CompleteNotificationDelivery(ctx context.Context, id int64, sendErr error, retryAt time.Time) error {
	ts := now()
	if sendErr == nil {
		_, err := s.db.ExecContext(ctx, `update notification_deliveries set status='sent',attempts=attempts+1,error='',updated_at=?,sent_at=? where id=? and status in ('pending','failed')`, ts, ts, id)
		return err
	}
	errorText := truncateUTF8Bytes(strings.TrimSpace(sendErr.Error()), 500)
	_, err := s.db.ExecContext(ctx, `update notification_deliveries set status='failed',attempts=attempts+1,error=?,next_attempt_at=?,updated_at=? where id=? and status in ('pending','failed')`, errorText, retryAt.UTC().Format(time.RFC3339Nano), ts, id)
	return err
}

// CancelNotificationDelivery marks a pending or retryable notification delivery
// cancelled so skipped items never starve newer deliveries in the queue.
func (s *Store) CancelNotificationDelivery(ctx context.Context, id int64, reason string) error {
	_, err := s.db.ExecContext(ctx, `update notification_deliveries set status='cancelled',error=?,updated_at=? where id=? and status in ('pending','failed')`, truncateUTF8Bytes(strings.TrimSpace(reason), 500), now(), id)
	return err
}

func eventEnabled(events, event string) bool {
	for _, item := range strings.Split(events, ",") {
		if strings.TrimSpace(item) == event {
			return true
		}
	}
	return false
}

func (s *Store) ListAuditPage(ctx context.Context, limit, offset int, action string) ([]model.AuditLog, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	query := `select id,actor_id,action,target,detail,ip,created_at from audit_logs`
	args := []any{}
	if strings.TrimSpace(action) != "" {
		query += ` where action=?`
		args = append(args, action)
	}
	query += ` order by id desc limit ? offset ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AuditLog
	for rows.Next() {
		var v model.AuditLog
		var actor sql.NullInt64
		var ca string
		if err := rows.Scan(&v.ID, &actor, &v.Action, &v.Target, &v.Detail, &v.IP, &ca); err != nil {
			return nil, err
		}
		if actor.Valid {
			v.ActorID = &actor.Int64
		}
		v.CreatedAt = parseTime(ca)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) AddTrafficReports(ctx context.Context, reports []model.TrafficReport, period model.TrafficPeriod) ([]string, error) {
	accepted := []string{}
	if len(reports) == 0 {
		return accepted, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	ts := now()
	if _, err := tx.ExecContext(ctx, `insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,traffic_limit_bytes,state,updated_at) values(?,?,?,?,0,0,?,?,?) on conflict(user_id,period_key) do update set started_at=excluded.started_at,ends_at=excluded.ends_at,traffic_limit_bytes=excluded.traffic_limit_bytes,updated_at=excluded.updated_at`, period.UserID, period.PeriodKey, period.StartedAt.Format(time.RFC3339Nano), period.EndsAt.Format(time.RFC3339Nano), period.Limit, periodState(period.Upload+period.Download, period.Limit), ts); err != nil {
		return nil, err
	}
	for _, report := range reports {
		if strings.TrimSpace(report.ReportID) == "" || report.UserID <= 0 || report.Upload < 0 || report.Download < 0 {
			continue
		}
		res, err := tx.ExecContext(ctx, `insert or ignore into traffic_reports(report_id,server_id,user_id,inbound_id,path_id,period_key,upload_bytes,download_bytes,started_at,ended_at,created_at) values(?,?,?,?,?,?,?,?,?,?,?)`, report.ReportID, report.ServerID, report.UserID, report.InboundID, report.PathID, report.PeriodKey, report.Upload, report.Download, report.StartedAt.Format(time.RFC3339Nano), report.EndedAt.Format(time.RFC3339Nano), ts)
		if err != nil {
			return nil, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			// The report was already committed during an earlier attempt. Returning
			// its ID lets an Agent safely clear a retry after a lost response.
			accepted = append(accepted, report.ReportID)
			continue
		}
		accepted = append(accepted, report.ReportID)
		if _, err := tx.ExecContext(ctx, `update traffic_reports set billed_upload_bytes=upload_bytes,billed_download_bytes=download_bytes where report_id=?`, report.ReportID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,inbound_id,upload_bytes,download_bytes,created_at) values(?,?,?,?,?,?)`, report.ServerID, report.UserID, report.InboundID, report.Upload, report.Download, ts); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `update traffic_periods set upload_bytes=upload_bytes+?, download_bytes=download_bytes+?,billed_upload_bytes=billed_upload_bytes+?,billed_download_bytes=billed_download_bytes+?, state=case when traffic_limit_bytes>0 and billed_upload_bytes+billed_download_bytes+?+?>=traffic_limit_bytes then 'quota_exceeded' else 'active' end, updated_at=? where user_id=? and period_key=?`, report.Upload, report.Download, report.Upload, report.Download, report.Upload, report.Download, ts, report.UserID, report.PeriodKey); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `insert into traffic_leases(server_id,user_id,period_key,lease_bytes,consumed_bytes,updated_at) values(?,?,?,0,?,?) on conflict(server_id,user_id,period_key) do update set consumed_bytes=consumed_bytes+excluded.consumed_bytes, updated_at=excluded.updated_at`, report.ServerID, report.UserID, report.PeriodKey, report.Upload+report.Download, ts); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `update users set traffic_used_bytes=(select coalesce(billed_upload_bytes+billed_download_bytes,0) from traffic_periods where user_id=? and period_key=?), updated_at=? where id=?`, period.UserID, period.PeriodKey, ts, period.UserID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if len(accepted) > 0 {
		s.trafficPolicyStructuralRevision.Add(1)
	}
	return accepted, nil
}

type TrafficLeaseAllocation struct {
	RemainingBytes int64
	ResetBytes     int64
}

// trafficLeaseChunk is the allocation unit for one user's quota on one server.
// A lease is topped up only once its remaining half is spent.
func trafficLeaseChunk(limitBytes int64) int64 {
	chunk := limitBytes / 10
	if chunk < 64<<20 {
		chunk = 64 << 20
	}
	if chunk > 2<<30 {
		chunk = 2 << 30
	}
	if chunk > limitBytes {
		chunk = limitBytes
	}
	return chunk
}

// trafficLeaseExpirySweepInterval bounds the full-table expiry scan. A lease is
// issued for 24 hours and re-validated on every policy sync, so a sweep this
// coarse still marks an abandoned lease long before anything reads it.
const trafficLeaseExpirySweepInterval = 30 * time.Second

// trafficLeaseRefreshBefore is how much of a lease's 24-hour validity may be
// spent before a policy sync rewrites its validity window. A reporting server
// therefore refreshes the row a few times a day instead of on every report.
const trafficLeaseRefreshBefore = 12 * time.Hour

// currentTrafficLeaseAllocation answers the common case without touching the
// writer lock: the lease exists, is active, is far from expiry, and still holds
// more than half a chunk, so the write path would have changed nothing but the
// sync timestamps. It reports false whenever any of that is untrue.
func (s *Store) currentTrafficLeaseAllocation(ctx context.Context, serverID, userID int64, periodKey string, limitBytes int64, at time.Time) (TrafficLeaseAllocation, bool) {
	var leaseBytes, consumedBytes int64
	var state, validUntil string
	if err := s.db.QueryRowContext(ctx, `select lease_bytes, consumed_bytes, coalesce(nullif(state,''),'active'), coalesce(valid_until,'') from traffic_leases where server_id=? and user_id=? and period_key=?`, serverID, userID, periodKey).Scan(&leaseBytes, &consumedBytes, &state, &validUntil); err != nil {
		return TrafficLeaseAllocation{}, false
	}
	return trafficLeaseIsHealthy(leaseBytes, consumedBytes, state, validUntil, limitBytes, at)
}

func (s *Store) EnsureTrafficLeaseAllocation(ctx context.Context, serverID, userID int64, periodKey string, limitBytes, usedBytes int64) (TrafficLeaseAllocation, error) {
	if limitBytes <= 0 || serverID <= 0 || userID <= 0 || periodKey == "" {
		return TrafficLeaseAllocation{}, nil
	}
	sweepAt := time.Now().UTC()
	if allocation, ok := s.currentTrafficLeaseAllocation(ctx, serverID, userID, periodKey, limitBytes, sweepAt); ok {
		return allocation, nil
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return TrafficLeaseAllocation{}, err
	}
	defer conn.Close()
	// Reserve SQLite's writer lock before reading existing allocations. A
	// deferred transaction would allow two policy syncs to calculate from the
	// same remaining quota and over-allocate it.
	if _, err := conn.ExecContext(ctx, `begin immediate`); err != nil {
		return TrafficLeaseAllocation{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `rollback`)
		}
	}()
	shouldSweep := sweepAt.Sub(time.Unix(0, s.leaseExpirySweepAt.Load())) >= trafficLeaseExpirySweepInterval
	if shouldSweep {
		if _, err := conn.ExecContext(ctx, `update traffic_leases set state=?, updated_at=? where coalesce(nullif(state,''),'active')=? and valid_until<>'' and valid_until<?`, trafficLeaseExpiredUnsettled, now(), trafficLeaseActive, now()); err != nil {
			return TrafficLeaseAllocation{}, err
		}
	}
	nowTime := time.Now().UTC()
	ts := nowTime.Format(time.RFC3339Nano)
	validUntil := nowTime.Add(24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := conn.ExecContext(ctx, `insert into traffic_leases(server_id,user_id,period_key,lease_bytes,consumed_bytes,lease_revision,state,issued_at,last_synced_at,valid_until,updated_at) values(?,?,?,0,0,1,'active',?,?,?,?) on conflict(server_id,user_id,period_key) do nothing`, serverID, userID, periodKey, ts, ts, validUntil, ts); err != nil {
		return TrafficLeaseAllocation{}, err
	}
	var currentLease, currentConsumed, otherUnconsumed int64
	var currentState string
	var currentValidUntil sql.NullString
	if err := conn.QueryRowContext(ctx, `select lease_bytes, consumed_bytes, coalesce(nullif(state,''),'active'), valid_until from traffic_leases where server_id=? and user_id=? and period_key=?`, serverID, userID, periodKey).Scan(&currentLease, &currentConsumed, &currentState, &currentValidUntil); err != nil {
		return TrafficLeaseAllocation{}, err
	}
	if currentState == "expired_unsettled" || currentState == "released" {
		currentState = "active"
	}
	var durableUsed int64
	if err := conn.QueryRowContext(ctx, `select billed_upload_bytes+billed_download_bytes from traffic_periods where user_id=? and period_key=?`, userID, periodKey).Scan(&durableUsed); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return TrafficLeaseAllocation{}, err
	} else if err == nil && durableUsed > usedBytes {
		usedBytes = durableUsed
	}
	if err := conn.QueryRowContext(ctx, `select coalesce(sum(case when coalesce(nullif(state,''),'active') in ('active','expired_unsettled') and lease_bytes>consumed_bytes then lease_bytes-consumed_bytes else 0 end),0) from traffic_leases where server_id<>? and user_id=? and period_key=?`, serverID, userID, periodKey).Scan(&otherUnconsumed); err != nil {
		return TrafficLeaseAllocation{}, err
	}
	currentRemaining := currentLease - currentConsumed
	if currentRemaining < 0 {
		currentRemaining = 0
	}
	globalRemaining := limitBytes - usedBytes
	if globalRemaining < 0 {
		globalRemaining = 0
	}
	available := globalRemaining - otherUnconsumed - currentRemaining
	if available < 0 {
		available = 0
	}
	chunk := trafficLeaseChunk(limitBytes)
	if currentRemaining < chunk/2 && available > 0 {
		grant := chunk - currentRemaining
		if grant > available {
			grant = available
		}
		if currentLease < currentConsumed {
			currentLease = currentConsumed
		}
		currentLease += grant
		currentRemaining += grant
		if _, err := conn.ExecContext(ctx, `update traffic_leases set lease_bytes=?, state=?, lease_revision=lease_revision+1, last_synced_at=?, valid_until=?, updated_at=? where server_id=? and user_id=? and period_key=?`, currentLease, currentState, ts, validUntil, ts, serverID, userID, periodKey); err != nil {
			return TrafficLeaseAllocation{}, err
		}
		if err := bumpTrafficPolicyRevisionTx(conn, ctx); err != nil {
			return TrafficLeaseAllocation{}, err
		}
	} else if _, err := conn.ExecContext(ctx, `update traffic_leases set state=?, last_synced_at=?, valid_until=?, updated_at=? where server_id=? and user_id=? and period_key=?`, currentState, ts, validUntil, ts, serverID, userID, periodKey); err != nil {
		return TrafficLeaseAllocation{}, err
	}
	if _, err := conn.ExecContext(ctx, `commit`); err != nil {
		return TrafficLeaseAllocation{}, err
	}
	committed = true
	if shouldSweep {
		s.leaseExpirySweepAt.Store(sweepAt.UnixNano())
	}
	return TrafficLeaseAllocation{RemainingBytes: currentRemaining, ResetBytes: currentLease}, nil
}

func (s *Store) GetTrafficPeriod(ctx context.Context, userID int64, periodKey string) (model.TrafficPeriod, error) {
	row := s.db.QueryRowContext(ctx, trafficPeriodSelectSQL+` where user_id=? and period_key=?`, userID, periodKey)
	return scanTrafficPeriod(row)
}

const trafficPeriodSelectSQL = `select id,user_id,period_key,started_at,ends_at,billed_upload_bytes,billed_download_bytes,traffic_limit_bytes,state,updated_at from traffic_periods`

func scanTrafficPeriod(row interface{ Scan(dest ...any) error }) (model.TrafficPeriod, error) {
	var p model.TrafficPeriod
	var start, end, updated string
	err := row.Scan(&p.ID, &p.UserID, &p.PeriodKey, &start, &end, &p.Upload, &p.Download, &p.Limit, &p.State, &updated)
	if err != nil {
		return model.TrafficPeriod{}, err
	}
	p.StartedAt = parseTime(start)
	p.EndsAt = parseTime(end)
	p.UpdatedAt = parseTime(updated)
	return p, nil
}

// ListTrafficPeriodsByUsers loads every stored period for the given users in
// one query so listing pages do not look up (user_id, period_key) per row.
func (s *Store) ListTrafficPeriodsByUsers(ctx context.Context, userIDs []int64) (map[int64]map[string]model.TrafficPeriod, error) {
	out := map[int64]map[string]model.TrafficPeriod{}
	args, placeholders := int64IDQueryArgs(userIDs)
	if len(args) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, trafficPeriodSelectSQL+` where user_id in (`+placeholders+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		period, err := scanTrafficPeriod(rows)
		if err != nil {
			return nil, err
		}
		byKey := out[period.UserID]
		if byKey == nil {
			byKey = map[string]model.TrafficPeriod{}
			out[period.UserID] = byKey
		}
		byKey[period.PeriodKey] = period
	}
	return out, rows.Err()
}

// ListTrafficPeriodTransitionsByUsers loads period-key remaps for listing so
// ResolveTrafficPeriodKey is not one query per user. It is the source→target
// projection of the transition sets the runtime policy pass already loads.
func (s *Store) ListTrafficPeriodTransitionsByUsers(ctx context.Context, userIDs []int64) (map[int64]map[string]string, error) {
	sets, err := s.TrafficPeriodTransitions(ctx, userIDs)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]map[string]string, len(sets))
	for userID, set := range sets {
		out[userID] = set.Forward()
	}
	return out, nil
}

func int64IDQueryArgs(ids []int64) ([]any, string) {
	seen := make(map[int64]struct{}, len(ids))
	args := make([]any, 0, len(ids))
	placeholders := make([]string, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		args = append(args, id)
		placeholders = append(placeholders, "?")
	}
	return args, strings.Join(placeholders, ",")
}

func (s *Store) ResolveTrafficPeriodKey(ctx context.Context, userID int64, periodKey string) (string, bool, error) {
	current := periodKey
	changed := false
	for range 16 {
		var next string
		err := s.db.QueryRowContext(ctx, `select target_period_key from traffic_period_transitions where user_id=? and source_period_key=?`, userID, current).Scan(&next)
		if errors.Is(err, sql.ErrNoRows) {
			return current, changed, nil
		}
		if err != nil {
			return "", false, err
		}
		if next == "" || next == current {
			return current, changed, nil
		}
		current = next
		changed = true
	}
	return "", false, errTrafficPeriodTransitionTooDeep
}

var errTrafficPeriodTransitionTooDeep = errors.New("traffic period transition chain is too deep")

func (s *Store) PreviousTrafficPeriodKey(ctx context.Context, userID int64, targetPeriodKey string) (string, bool) {
	var source string
	err := s.db.QueryRowContext(ctx, `select source_period_key from traffic_period_transitions where user_id=? and target_period_key=? order by created_at desc limit 1`, userID, targetPeriodKey).Scan(&source)
	return source, err == nil && source != ""
}

// trafficPeriodConflictState is the state an existing period row takes when the
// window is re-ensured. It evaluates quota exhaustion against the incoming
// limit (0 means unlimited and always returns 'active').
const trafficPeriodConflictState = `case when excluded.traffic_limit_bytes>0 and traffic_periods.billed_upload_bytes+traffic_periods.billed_download_bytes>=excluded.traffic_limit_bytes then 'quota_exceeded' else 'active' end`

// Every traffic report re-ensures the window of every accounting user on the
// server, so the conflict branch only writes when the window, the limit, or the
// derived state actually moved. Rewriting an identical row produced one WAL
// frame per user per report and dominated the checkpoint load.
// trafficPeriodUpsertSQL writes one desired accounting window. The WHERE clause
// makes an unchanged window a no-op; trafficPeriodNeedsWrite mirrors it so the
// batched form can skip the statement entirely.
const trafficPeriodUpsertSQL = `insert into traffic_periods(user_id,period_key,started_at,ends_at,upload_bytes,download_bytes,traffic_limit_bytes,state,updated_at) values(?,?,?,?,0,0,?,'active',?) on conflict(user_id,period_key) do update set started_at=excluded.started_at,ends_at=excluded.ends_at,traffic_limit_bytes=excluded.traffic_limit_bytes,state=` + trafficPeriodConflictState + `,updated_at=excluded.updated_at where traffic_periods.started_at<>excluded.started_at or traffic_periods.ends_at<>excluded.ends_at or traffic_periods.traffic_limit_bytes<>excluded.traffic_limit_bytes or traffic_periods.state<>(` + trafficPeriodConflictState + `)`

func (s *Store) EnsureTrafficPeriod(ctx context.Context, userID int64, periodKey string, start, end time.Time, limit int64) (model.TrafficPeriod, error) {
	ts := now()
	res, err := s.db.ExecContext(ctx, trafficPeriodUpsertSQL, userID, periodKey, start.Format(time.RFC3339Nano), end.Format(time.RFC3339Nano), limit, ts)
	if err != nil {
		return model.TrafficPeriod{}, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.trafficPolicyStructuralRevision.Add(1)
	}
	return s.GetTrafficPeriod(ctx, userID, periodKey)
}

func periodState(used, limit int64) string {
	if limit > 0 && used >= limit {
		return "quota_exceeded"
	}
	return "active"
}

func (s *Store) Dashboard(ctx context.Context) (model.DashboardSummary, error) {
	var d model.DashboardSummary
	queries := []struct {
		query string
		dest  []any
	}{
		{`select count(*),
			coalesce(sum(case when status='online' then 1 else 0 end),0),
			coalesce(sum(case when status='offline' then 1 else 0 end),0),
			coalesce(sum(case when status='degraded' then 1 else 0 end),0)
			from servers`, []any{&d.ServersTotal, &d.ServersOnline, &d.ServersOffline, &d.ServersDegraded}},
		{`select count(*),
			coalesce(sum(case when status='active' then 1 else 0 end),0)
			from users`, []any{&d.UsersTotal, &d.UsersActive}},
		{`select coalesce(sum(upload_bytes),0),coalesce(sum(download_bytes),0)
			from (
				select upload_bytes, download_bytes,
					row_number() over (partition by user_id order by started_at desc) as rn
				from traffic_periods
			) latest
			where rn = 1`, []any{&d.TrafficUpload, &d.TrafficDownload}},
		// One aggregate over agent_tasks meant a full scan of the largest task
		// table on every dashboard load: sum(case when status=...) cannot use
		// the (status, updated_at) index, and max(config_version) cannot use
		// its own index either. On a production Controller with 28,520 rows
		// that was 635 ms per load. As separate counts each status is a
		// covering-index range and the maximum is an index seek, which returned
		// the same four numbers in well under a millisecond.
		{`select
			(select count(*) from agent_tasks where status='pending'),
			(select count(*) from agent_tasks where status='running'),
			(select count(*) from agent_tasks where status='failed')
				+ (select count(*) from agent_tasks where status='rollback_failed'),
			(select coalesce(max(config_version),0) from agent_tasks)`,
			[]any{&d.PendingTasks, &d.RunningTasks, &d.FailedTasks, &d.LastConfigVersion}},
	}
	for _, item := range queries {
		if err := s.db.QueryRowContext(ctx, item.query).Scan(item.dest...); err != nil {
			return model.DashboardSummary{}, err
		}
	}
	return d, nil
}

type FullRoutingConfig struct {
	Servers                  []model.Server                  `json:"servers"`
	Inbounds                 []model.Inbound                 `json:"inbounds"`
	UserGroups               []model.UserGroup               `json:"user_groups"`
	UserGroupMembers         []model.UserGroupMember         `json:"user_group_members"`
	Outbounds                []model.Outbound                `json:"outbounds"`
	RoutingRules             []model.RoutingRule             `json:"routing_rules"`
	RoutingRuleSets          []model.RoutingRuleSet          `json:"routing_rule_sets"`
	ExternalOutbounds        []model.ExternalOutbound        `json:"external_outbounds"`
	ProxyPaths               []model.ProxyPath               `json:"proxy_paths"`
	ProxyPathSteps           []model.ProxyPathStep           `json:"proxy_path_steps"`
	ProxyPathEgressResults   []model.ProxyPathEgressResult   `json:"proxy_path_egress_results"`
	WARPProfiles             []model.WARPProfile             `json:"warp_profiles"`
	InterconnectNetworks     []model.InterconnectNetwork     `json:"interconnect_networks,omitempty"`
	ServerMeshMembers        []model.ServerMeshMember        `json:"server_mesh_members,omitempty"`
	DNSLists                 []model.DNSList                 `json:"dns_lists"`
	ServerDNSPolicies        []model.ServerDNSPolicy         `json:"server_dns_policies"`
	Users                    []model.User                    `json:"users"`
	UserDevices              []model.UserDevice              `json:"user_devices"`
	ProxyPathPortAllocations []model.ProxyPathPortAllocation `json:"proxy_path_port_allocations"`
	SubscriptionPlans        []model.SubscriptionPlan        `json:"subscription_plans,omitempty"`
	ActivePlanNodes          []model.SubscriptionPlanNode    `json:"active_plan_nodes,omitempty"`
	PlanBindings             []model.UserPlanBinding         `json:"plan_bindings,omitempty"`
	UserNodeExceptions       []model.UserNodeException       `json:"user_node_exceptions,omitempty"`
	SubscriptionPlanNodes    []model.SubscriptionPlanNode    `json:"-"`
	SubscriptionPlanBindings []model.UserPlanBinding         `json:"-"`
}

func (s *Store) FullRoutingConfigData(ctx context.Context) (FullRoutingConfig, error) {
	servers, err := s.ListServers(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	in, err := s.ListInbounds(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	out, err := s.ListOutbounds(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	dnsLists, err := s.ListDNSLists(ctx, false)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	dnsPolicies, err := s.ListServerDNSPolicies(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	users, err := s.ListUsers(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	userDevices, err := s.ListActiveUserDevices(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	portAllocations, err := s.ListProxyPathPortAllocations(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	rules, err := s.ListRoutingRules(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	ruleSets, err := s.ListRoutingRuleSetMetadata(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	if len(ruleSets) > 0 {
		var dnsRuleSetIDs map[int64]bool
		for _, rule := range rules {
			if rule.MatchSource == model.RoutingMatchSourceRuleSet && rule.RuleSetID != nil && strings.TrimSpace(rule.DNSResolver) != "" && rule.Action != model.RouteActionBlock {
				if dnsRuleSetIDs == nil {
					dnsRuleSetIDs = make(map[int64]bool)
				}
				dnsRuleSetIDs[*rule.RuleSetID] = true
			}
		}
		if len(dnsRuleSetIDs) > 0 {
			for i := range ruleSets {
				if !dnsRuleSetIDs[ruleSets[i].ID] {
					continue
				}
				errText, preErr := s.routingRuleSetPreResolveError(ctx, ruleSets[i].ID, ruleSets[i].Revision)
				if preErr != nil {
					return FullRoutingConfig{}, preErr
				}
				ruleSets[i].PreResolveError = &errText
			}
		}
	}
	external, err := s.ListExternalOutbounds(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	proxyPaths, err := s.ListProxyPaths(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	proxyPathSteps, err := s.ListProxyPathSteps(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	proxyPathEgressResults, err := s.ListProxyPathEgressResults(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	warp, err := s.ListWARPProfiles(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	interconnectNetworks, err := s.ListInterconnectNetworks(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	serverMeshMembers, err := s.ListServerMeshMembers(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	groups, err := s.ListUserGroups(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	members, err := s.ListUserGroupMembers(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	plans, err := s.ListSubscriptionPlans(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	activePlanNodes, err := s.ListAllPlanNodes(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	planBindings, err := s.ListEffectiveUserPlanBindings(ctx, time.Now())
	if err != nil {
		return FullRoutingConfig{}, err
	}
	planExceptions, err := s.ListUserNodeExceptions(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	subscriptionNodes, err := s.ListSubscriptionPlanNodes(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	subscriptionBindings, err := s.ListSubscriptionPlanBindings(ctx)
	if err != nil {
		return FullRoutingConfig{}, err
	}
	return FullRoutingConfig{SubscriptionPlanNodes: subscriptionNodes, SubscriptionPlanBindings: subscriptionBindings, Servers: servers, Inbounds: in, UserGroups: groups, UserGroupMembers: members, Outbounds: out, RoutingRules: rules, RoutingRuleSets: ruleSets, ExternalOutbounds: external, ProxyPaths: proxyPaths, ProxyPathSteps: proxyPathSteps, ProxyPathEgressResults: proxyPathEgressResults, WARPProfiles: warp, InterconnectNetworks: interconnectNetworks, ServerMeshMembers: serverMeshMembers, DNSLists: dnsLists, ServerDNSPolicies: dnsPolicies, Users: users, UserDevices: userDevices, ProxyPathPortAllocations: portAllocations, SubscriptionPlans: plans, ActivePlanNodes: activePlanNodes, PlanBindings: planBindings, UserNodeExceptions: planExceptions}, nil
}

func nullEmpty(v string) any {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return v
}

func now() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func parseTime(v string) time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t
	}
	return time.Time{}
}

func parseNullTime(v sql.NullString) *time.Time {
	if !v.Valid || strings.TrimSpace(v.String) == "" {
		return nil
	}
	t := parseTime(v.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func timePtrString(v *time.Time) any {
	if v == nil || v.IsZero() {
		return nil
	}
	return v.UTC().Format(time.RFC3339Nano)
}

func nilTime(v *time.Time) any {
	if v == nil {
		return nil
	}
	return v.UTC().Format(time.RFC3339Nano)
}

func expiresAtDB(v *time.Time) any {
	if v == nil {
		return ""
	}
	return v.UTC().Format(time.RFC3339Nano)
}
func deleteSQLForTable(t string) (string, bool) {
	switch t {
	case "users":
		return `delete from users where id=?`, true
	case "servers":
		return `delete from servers where id=?`, true
	case "inbounds":
		return `delete from inbounds where id=?`, true
	case "user_groups":
		return `delete from user_groups where id=?`, true
	case "user_group_members":
		return `delete from user_group_members where id=?`, true
	case "outbounds":
		return `delete from outbounds where id=?`, true
	case "routing_rules":
		return `delete from routing_rules where id=?`, true
	case "routing_rule_sets":
		return `delete from routing_rule_sets where id=?`, true
	case "external_outbounds":
		return `delete from external_outbounds where id=?`, true
	case "proxy_paths":
		return `delete from proxy_paths where id=?`, true
	case "proxy_path_steps":
		return `delete from proxy_path_steps where id=?`, true
	case "warp_profiles":
		return `delete from warp_profiles where id=?`, true
	case "port_forwards":
		return `delete from port_forwards where id=?`, true
	case "tunnels":
		return `delete from tunnels where id=?`, true
	case "notification_channels":
		return `delete from notification_channels where id=?`, true
	case "server_dns_policies":
		return `delete from server_dns_policies where server_id=?`, true
	default:
		return "", false
	}
}

func (s *Store) ValidateServerExists(ctx context.Context, ids ...int64) error {
	for _, id := range ids {
		if _, err := s.GetServer(ctx, id); err != nil {
			return fmt.Errorf("server %d: %w", id, err)
		}
	}
	return nil
}
