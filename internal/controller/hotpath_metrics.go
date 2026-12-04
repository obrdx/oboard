package controller

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/OboardProject/oboard/internal/store"
)

type backgroundWorkerCounters struct {
	ticks         atomic.Int64
	sqlStatements atomic.Int64
	writeOps      atomic.Int64
	durationNS    atomic.Int64
}

type hotPathWorkerSnapshot struct {
	Ticks         int64   `json:"ticks"`
	SQLStatements int64   `json:"sql_statements"`
	WriteOps      int64   `json:"write_ops"`
	DurationMS    float64 `json:"duration_ms"`
}

// hotPathCounters records how often the steady-state Agent paths performed real
// work versus how often they proved the work was unnecessary. Every counter is
// a process-wide scalar: no server, user, credential, or task identity is ever
// used as a label, so the diagnostic surface stays low cardinality no matter
// how large the fleet grows. Per-node detail belongs in a focused test or a
// controlled diagnostic, never here.
type hotPathCounters struct {
	// Remote access capability persistence.
	remoteAccessWritten atomic.Int64
	remoteAccessSkipped atomic.Int64
	remoteAccessFailed  atomic.Int64

	// Connection presence cleanup after audit is switched off.
	presenceClearPerformed atomic.Int64
	presenceClearSkipped   atomic.Int64
	presenceClearFailed    atomic.Int64

	// Latency probe plan generation.
	probePlanHit             atomic.Int64
	probePlanRebuilt         atomic.Int64
	probePlanInvalidated     atomic.Int64
	probePlanResourceRefresh atomic.Int64
	probePlanStaleServed     atomic.Int64
	probePlanFailed          atomic.Int64
	probePlanVersionAssigned atomic.Int64

	// Authorization projection and lease issuance.
	authorizationProjectionHit       atomic.Int64
	authorizationProjectionBuilt     atomic.Int64
	authorizationProjectionShared    atomic.Int64
	authorizationProjectionDiscarded atomic.Int64
	authorizationLeaseReused         atomic.Int64
	authorizationLeaseIssued         atomic.Int64

	// Directed reconciliation.
	authorizationSyncSkipped        atomic.Int64
	authorizationSyncEvaluated      atomic.Int64
	authorizationSyncOfflineSkipped atomic.Int64
	runtimeUsersSyncSkipped         atomic.Int64
	runtimeUsersSyncEvaluated       atomic.Int64
	runtimeUsersSyncOfflineSkipped  atomic.Int64

	workerMu sync.Mutex
	workers  map[string]*backgroundWorkerCounters
}

func (c *hotPathCounters) worker(name string) *backgroundWorkerCounters {
	c.workerMu.Lock()
	defer c.workerMu.Unlock()
	if c.workers == nil {
		c.workers = map[string]*backgroundWorkerCounters{}
	}
	entry := c.workers[name]
	if entry == nil {
		entry = &backgroundWorkerCounters{}
		c.workers[name] = entry
	}
	return entry
}

func (s *Server) trackWorkerTick(name string) func() {
	if s == nil {
		return func() {}
	}
	started := time.Now()
	var sqlBefore, writeBefore int64
	if s.store != nil {
		sqlBefore = s.store.SQLStatementCount()
		writeBefore = s.store.SQLCoreWriteOpCount() + s.store.SQLHistoryWriteCount()
	}
	entry := s.hotPath.worker(name)
	return func() {
		entry.ticks.Add(1)
		entry.durationNS.Add(time.Since(started).Nanoseconds())
		if s.store != nil {
			if delta := s.store.SQLStatementCount() - sqlBefore; delta > 0 {
				entry.sqlStatements.Add(delta)
			}
			if delta := (s.store.SQLCoreWriteOpCount() + s.store.SQLHistoryWriteCount()) - writeBefore; delta > 0 {
				entry.writeOps.Add(delta)
			}
		}
	}
}

// hotPathSnapshot is the machine-readable form used by diagnostics and tests.
type hotPathSnapshot struct {
	AuthorizationTriggers   map[string]int64                 `json:"authorization_sync_triggers"`
	RuntimeUsersTriggers    map[string]int64                 `json:"runtime_users_sync_triggers"`
	BackgroundWorkers       map[string]hotPathWorkerSnapshot `json:"background_workers,omitempty"`
	ReaderWaitCount         int64                            `json:"sqlite_reader_wait_count"`
	ReaderWaitMS            float64                          `json:"sqlite_reader_wait_ms"`
	ReaderMaxIdleClosed     int64                            `json:"sqlite_reader_max_idle_closed"`
	ReaderMaxIdleTimeClosed int64                            `json:"sqlite_reader_max_idle_time_closed"`
	ReaderMaxLifetimeClosed int64                            `json:"sqlite_reader_max_lifetime_closed"`
	RemoteAccessWritten     int64                            `json:"remote_access_status_written"`
	RemoteAccessSkipped     int64                            `json:"remote_access_status_skipped"`
	RemoteAccessFailed      int64                            `json:"remote_access_status_failed"`

	PresenceClearPerformed int64 `json:"presence_clear_performed"`
	PresenceClearSkipped   int64 `json:"presence_clear_skipped"`
	PresenceClearFailed    int64 `json:"presence_clear_failed"`

	ProbePlanHit             int64 `json:"probe_plan_hit"`
	ProbePlanRebuilt         int64 `json:"probe_plan_rebuilt"`
	ProbePlanInvalidated     int64 `json:"probe_plan_invalidated"`
	ProbePlanResourceRefresh int64 `json:"probe_plan_resource_refresh"`
	ProbePlanStaleServed     int64 `json:"probe_plan_stale_served"`
	ProbePlanFailed          int64 `json:"probe_plan_failed"`
	ProbePlanVersionAssigned int64 `json:"probe_plan_version_assigned"`

	AuthorizationProjectionHit       int64 `json:"authorization_projection_hit"`
	AuthorizationProjectionBuilt     int64 `json:"authorization_projection_built"`
	AuthorizationProjectionShared    int64 `json:"authorization_projection_shared"`
	AuthorizationProjectionDiscarded int64 `json:"authorization_projection_discarded"`
	AuthorizationLeaseReused         int64 `json:"authorization_lease_reused"`
	AuthorizationLeaseIssued         int64 `json:"authorization_lease_issued"`

	AuthorizationSyncSkipped        int64 `json:"authorization_sync_skipped"`
	AuthorizationSyncEvaluated      int64 `json:"authorization_sync_evaluated"`
	AuthorizationSyncOfflineSkipped int64 `json:"authorization_sync_offline_skipped"`
	RuntimeUsersSyncSkipped         int64 `json:"runtime_users_sync_skipped"`
	RuntimeUsersSyncEvaluated       int64 `json:"runtime_users_sync_evaluated"`
	RuntimeUsersSyncOfflineSkipped  int64 `json:"runtime_users_sync_offline_skipped"`

	SQLStatements          int64 `json:"sql_statements"`
	SQLWriteTransactons    int64 `json:"sql_write_transactions"`
	SQLAutocommitWrites    int64 `json:"sql_autocommit_writes"`
	HistorySQLStatements   int64 `json:"history_sql_statements"`
	HistorySQLWriteOps     int64 `json:"history_sql_write_ops"`
}

func (c *hotPathCounters) snapshot(db *store.Store) hotPathSnapshot {
	snapshot := hotPathSnapshot{
		RemoteAccessWritten: c.remoteAccessWritten.Load(),
		RemoteAccessSkipped: c.remoteAccessSkipped.Load(),
		RemoteAccessFailed:  c.remoteAccessFailed.Load(),

		PresenceClearPerformed: c.presenceClearPerformed.Load(),
		PresenceClearSkipped:   c.presenceClearSkipped.Load(),
		PresenceClearFailed:    c.presenceClearFailed.Load(),

		ProbePlanHit:             c.probePlanHit.Load(),
		ProbePlanRebuilt:         c.probePlanRebuilt.Load(),
		ProbePlanInvalidated:     c.probePlanInvalidated.Load(),
		ProbePlanResourceRefresh: c.probePlanResourceRefresh.Load(),
		ProbePlanStaleServed:     c.probePlanStaleServed.Load(),
		ProbePlanFailed:          c.probePlanFailed.Load(),
		ProbePlanVersionAssigned: c.probePlanVersionAssigned.Load(),

		AuthorizationProjectionHit:       c.authorizationProjectionHit.Load(),
		AuthorizationProjectionBuilt:     c.authorizationProjectionBuilt.Load(),
		AuthorizationProjectionShared:    c.authorizationProjectionShared.Load(),
		AuthorizationProjectionDiscarded: c.authorizationProjectionDiscarded.Load(),
		AuthorizationLeaseReused:         c.authorizationLeaseReused.Load(),
		AuthorizationLeaseIssued:         c.authorizationLeaseIssued.Load(),

		AuthorizationSyncSkipped:        c.authorizationSyncSkipped.Load(),
		AuthorizationSyncEvaluated:      c.authorizationSyncEvaluated.Load(),
		AuthorizationSyncOfflineSkipped: c.authorizationSyncOfflineSkipped.Load(),
		RuntimeUsersSyncSkipped:         c.runtimeUsersSyncSkipped.Load(),
		RuntimeUsersSyncEvaluated:       c.runtimeUsersSyncEvaluated.Load(),
		RuntimeUsersSyncOfflineSkipped:  c.runtimeUsersSyncOfflineSkipped.Load(),
	}
	c.workerMu.Lock()
	if len(c.workers) > 0 {
		snapshot.BackgroundWorkers = make(map[string]hotPathWorkerSnapshot, len(c.workers))
		for name, entry := range c.workers {
			snapshot.BackgroundWorkers[name] = hotPathWorkerSnapshot{
				Ticks:         entry.ticks.Load(),
				SQLStatements: entry.sqlStatements.Load(),
				WriteOps:      entry.writeOps.Load(),
				DurationMS:    float64(entry.durationNS.Load()) / float64(time.Millisecond),
			}
		}
	}
	c.workerMu.Unlock()
	if db != nil {
		reader := db.ReadPoolStats()
		snapshot.ReaderWaitCount = reader.WaitCount
		snapshot.ReaderWaitMS = float64(reader.WaitDuration) / float64(time.Millisecond)
		snapshot.ReaderMaxIdleClosed = reader.MaxIdleClosed
		snapshot.ReaderMaxIdleTimeClosed = reader.MaxIdleTimeClosed
		snapshot.ReaderMaxLifetimeClosed = reader.MaxLifetimeClosed
		snapshot.SQLStatements = db.SQLStatementCount()
		snapshot.SQLWriteTransactons = db.SQLWriteTransactionCount()
		snapshot.SQLAutocommitWrites = db.SQLAutocommitWriteCount()
		snapshot.HistorySQLStatements = db.SQLHistoryStatementCount()
		snapshot.HistorySQLWriteOps = db.SQLHistoryWriteCount()
	}
	return snapshot
}

// hotPathMetrics returns the current counters together with the Store SQL
// counters so one sample can separate "did less computation" from "issued
// fewer statements" and "started fewer write transactions".
func (s *Server) hotPathMetrics() hotPathSnapshot {
	out := s.hotPath.snapshot(s.store)
	out.AuthorizationTriggers = s.authorizationHints.triggerCounts()
	out.RuntimeUsersTriggers = s.runtimeUsersHints.triggerCounts()
	return out
}
