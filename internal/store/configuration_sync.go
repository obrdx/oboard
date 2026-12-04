package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const (
	// ConfigurationSyncTriggerRevision is a management write that advanced the
	// desired-state watermark. Unchanged servers stay failed or no-op; they
	// must not allocate a new config_version.
	ConfigurationSyncTriggerRevision = "revision"
	// ConfigurationSyncTriggerOperatorRetry is an explicit retry of a failed
	// sync. The same payload may be requeued, but never at the old
	// config_version: every delivery must advance the Agent's watermark.
	ConfigurationSyncTriggerOperatorRetry = "operator_retry"
	// ConfigurationSyncTriggerAgentDrift means a previously synced Agent no
	// longer matches the last successful payload and must be redeployed.
	ConfigurationSyncTriggerAgentDrift = "agent_drift"
	// ConfigurationSyncTriggerSuperseded means the Agent skipped the queued task
	// because it already holds a newer configuration. Planning restarts from the
	// projection rather than from the outcome of that obsolete task.
	ConfigurationSyncTriggerSuperseded = "superseded"
	// ConfigurationSyncTriggerBlockedOffline means the dispatcher refused to
	// queue because the shared presence view was not ready. The wanted
	// revision stays put and is sent once, after backoff, when presence recovers.
	ConfigurationSyncTriggerBlockedOffline = "blocked_offline"
	// ConfigurationSyncMaxPreparationRetries bounds automatic retries of
	// prepare-time failures that never queued an Agent task. A task that
	// already ran and failed stays failed until the operator retries or the
	// desired projection actually changes.
	ConfigurationSyncMaxPreparationRetries = 6
)

// ConfigurationSyncState is the durable bridge between a saved desired state
// and the Agent task queue. The database remains authoritative across process
// restarts; the Controller worker only provides prompt reconciliation.
type ConfigurationSyncState struct {
	ServerID          int64
	WantedRevision    uint64
	WantedDigest      string
	State             string
	LastConfigVersion int64
	LastTaskID        int64
	RetryCount        int
	NextRetryAt       *time.Time
	LastError         string
	Problems          []model.ConfigurationSyncProblem
	TriggerReason     string
	SyncStrategy      string
	ChangedAt         time.Time
	UpdatedAt         time.Time
}

// MarkConfigurationSyncPending records that servers should converge to revision.
// A same-revision call leaves an existing synced/failed/queued state unchanged so
// runtime traffic or quota edits cannot reopen a fleet deployment.
func (s *Store) MarkConfigurationSyncPending(ctx context.Context, revision uint64, serverIDs []int64) ([]int64, error) {
	if revision == 0 {
		return nil, fmt.Errorf("configuration revision must be positive")
	}
	if len(serverIDs) == 0 {
		rows, err := s.db.QueryContext(ctx, `select id from servers where coalesce(agent_id,'')<>'' order by id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			serverIDs = append(serverIDs, id)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if len(serverIDs) == 0 {
		return nil, nil
	}
	unique := make(map[int64]struct{}, len(serverIDs))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, serverID := range serverIDs {
		if serverID <= 0 {
			continue
		}
		unique[serverID] = struct{}{}
		err := markConfigurationSyncPendingTx(ctx, tx, serverID, revision, now)
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	out := make([]int64, 0, len(unique))
	for id := range unique {
		out = append(out, id)
	}
	return out, nil
}

// EnsureConfigurationSyncRevision repairs the post-commit handoff gap during
// startup. An equal current revision is left untouched, matching
// MarkConfigurationSyncPending, so a Controller restart or a same-revision
// mark (for example a user quota PATCH) does not redeploy synced servers.
func (s *Store) EnsureConfigurationSyncRevision(ctx context.Context, serverID int64, revision uint64) (bool, error) {
	if serverID <= 0 || revision == 0 {
		return false, fmt.Errorf("server id and configuration revision must be positive")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := s.db.ExecContext(ctx, `
		insert into configuration_sync_states(server_id,wanted_revision,wanted_digest,state,last_config_version,last_task_id,retry_count,next_retry_at,last_error,trigger_reason,sync_strategy,changed_at,updated_at)
		values(?,?,?,'pending',0,0,0,null,'',?,'',?,?)
		on conflict(server_id) do update set
			wanted_revision=excluded.wanted_revision,
			wanted_digest=excluded.wanted_digest,
			state='pending',
			retry_count=0,
			next_retry_at=null,
			last_error='',problems_json='[]',
			trigger_reason=excluded.trigger_reason,
			changed_at=excluded.changed_at,
			updated_at=excluded.updated_at
		where configuration_sync_states.wanted_revision < excluded.wanted_revision`,
		serverID, revision, fmt.Sprintf("routing:%d", revision), ConfigurationSyncTriggerRevision, now, now)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// MarkConfigurationSyncDrift opens exactly one recovery for a server whose
// running state no longer matches the last successful payload. A drift report
// that arrives while a recovery is already preparing, queued, or running must
// not reopen it: the Agent reports drift on every heartbeat until the recovery
// lands, and reopening would rebuild the same deployment forever.
// It reports whether a new recovery was opened.
func (s *Store) MarkConfigurationSyncDrift(ctx context.Context, serverID int64, revision uint64) (bool, error) {
	if serverID <= 0 || revision == 0 {
		return false, fmt.Errorf("server id and configuration revision must be positive")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := s.db.ExecContext(ctx, `update configuration_sync_states set wanted_revision=case when ?>wanted_revision then ? else wanted_revision end,wanted_digest=case when ?>wanted_revision then ? else wanted_digest end,state='pending',trigger_reason=?,next_retry_at=null,last_error='',problems_json='[]',changed_at=?,updated_at=? where server_id=? and state not in ('failed','preparing','queued','running') and not (state='pending' and ifnull(trigger_reason,'')=?)`, revision, revision, revision, fmt.Sprintf("routing:%d", revision), ConfigurationSyncTriggerAgentDrift, now, now, serverID, ConfigurationSyncTriggerAgentDrift)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

// MarkConfigurationSyncWaiting returns a claimed desired state to the pending
// queue without counting a retry or presenting it as a failure. It is used for
// prerequisites that are already progressing elsewhere, such as managed
// certificate issuance.
func (s *Store) MarkConfigurationSyncWaiting(ctx context.Context, serverID int64, revision uint64, retryAt time.Time, reason string, problems ...model.ConfigurationSyncProblem) error {
	encoded, encodeErr := model.EncodeConfigurationSyncProblems(problems)
	if encodeErr != nil {
		return encodeErr
	}
	if len(problems) > 0 {
		reason = problems[0].Message
	}
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='pending',next_retry_at=?,last_error=?,problems_json=?,updated_at=? where server_id=? and wanted_revision=? and state='preparing'`, retryAt.UTC().Format(time.RFC3339Nano), strings.TrimSpace(reason), encoded, time.Now().UTC().Format(time.RFC3339Nano), serverID, revision)
	return err
}

// ConfigurationSyncStateBatchSize bounds how many servers one reconcile pass
// prepares. Ordering is oldest wanted revision first, so an earlier save is
// never starved by a newer one, and the caller re-signals while a full batch
// comes back. Without the bound a fleet-wide mark - the periodic sweep, or one
// change that really does touch everything - would compute every server's
// projection in a single pass.
const ConfigurationSyncStateBatchSize = 64

func (s *Store) ListConfigurationSyncStates(ctx context.Context, now time.Time) ([]ConfigurationSyncState, error) {
	formattedNow := now.UTC().Format(time.RFC3339Nano)
	query := fmt.Sprintf(`select server_id,wanted_revision,wanted_digest,state,last_config_version,last_task_id,retry_count,next_retry_at,last_error,ifnull(trigger_reason,''),ifnull(sync_strategy,''),changed_at,updated_at,problems_json from configuration_sync_states where (state='pending' and (next_retry_at is null or next_retry_at<=?)) or (state='failed' and last_config_version=0 and retry_count<%d and (next_retry_at is null or next_retry_at<=?)) order by wanted_revision,server_id limit %d`, ConfigurationSyncMaxPreparationRetries, ConfigurationSyncStateBatchSize)
	rows, err := s.db.QueryContext(ctx, query, formattedNow, formattedNow)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigurationSyncState{}
	for rows.Next() {
		item, err := scanConfigurationSyncState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// MarkConfigurationSyncNoop records that an automatic reconciler compared
// DeploymentProjectionDigest and found no data-plane change. The wanted
// revision is accepted without creating an Agent task.
func (s *Store) MarkConfigurationSyncNoop(ctx context.Context, serverID int64, revision uint64, digest string) error {
	if serverID <= 0 || revision == 0 {
		return fmt.Errorf("server id and configuration revision must be positive")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='synced',wanted_digest=?,sync_strategy='semantic_noop',last_error='',problems_json='[]',next_retry_at=null,updated_at=? where server_id=? and wanted_revision=?`, strings.TrimSpace(digest), now, serverID, revision)
	return err
}

func (s *Store) UpdateConfigurationSyncWantedDigest(ctx context.Context, serverID int64, digest string) error {
	if serverID <= 0 {
		return fmt.Errorf("server id must be positive")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set wanted_digest=?,updated_at=? where server_id=? and state='synced'`, strings.TrimSpace(digest), now, serverID)
	return err
}

func (s *Store) RecoverConfigurationSyncStates(ctx context.Context) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='failed',next_retry_at=null,updated_at=? where state in ('preparing','queued') and last_config_version>0 and exists (select 1 from agent_tasks where agent_tasks.server_id=configuration_sync_states.server_id and agent_tasks.type in ('apply_deployment','apply_core_config') and agent_tasks.config_version=configuration_sync_states.last_config_version and agent_tasks.status='failed') and not exists (select 1 from agent_tasks where agent_tasks.server_id=configuration_sync_states.server_id and agent_tasks.type in ('apply_deployment','apply_core_config') and agent_tasks.config_version=configuration_sync_states.last_config_version and agent_tasks.status in ('pending','running'))`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='pending',next_retry_at=null,last_error='',problems_json='[]',updated_at=? where state in ('preparing','queued') and not exists (select 1 from agent_tasks where agent_tasks.server_id=configuration_sync_states.server_id and agent_tasks.type in ('apply_deployment','apply_core_config') and agent_tasks.config_version=configuration_sync_states.last_config_version and agent_tasks.status in ('pending','running','failed'))`, now); err != nil {
		return err
	}
	// A prepare-time SQLITE_BUSY is a Controller writer conflict, not a broken
	// desired state. Reopen those rows so a restart (or a code upgrade) does
	// not leave the fleet blocked after the six-attempt budget was spent on
	// the same transient lock.
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='pending',retry_count=0,next_retry_at=null,last_error='',problems_json='[]',updated_at=? where state='failed' and last_config_version=0 and (instr(last_error,'SQLITE_BUSY')>0 or instr(last_error,'database is locked')>0)`, now)
	return err
}

func (s *Store) ClaimConfigurationSync(ctx context.Context, serverID int64, revision uint64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='preparing',updated_at=? where server_id=? and wanted_revision=? and state in ('pending','failed')`, time.Now().UTC().Format(time.RFC3339Nano), serverID, revision)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count == 1, err
}

func (s *Store) MarkConfigurationSyncPreparationFailure(ctx context.Context, serverID int64, revision uint64, resultError string, problems ...model.ConfigurationSyncProblem) error {
	encoded, encodeErr := model.EncodeConfigurationSyncProblems(problems)
	if encodeErr != nil {
		return encodeErr
	}
	if len(problems) > 0 {
		resultError = problems[0].Message
	}
	var retryCount int
	if err := s.db.QueryRowContext(ctx, `select retry_count from configuration_sync_states where server_id=? and wanted_revision=?`, serverID, revision).Scan(&retryCount); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	retryCount++
	backoff := time.Second * time.Duration(1<<minInt(retryCount-1, 5))
	if backoff > 30*time.Second {
		backoff = 30 * time.Second
	}
	if len(resultError) > 2000 {
		resultError = resultError[:2000]
	}
	manualProblems := append([]model.ConfigurationSyncProblem(nil), problems...)
	for i := range manualProblems {
		if manualProblems[i].RetryPolicy == "automatic" {
			manualProblems[i].RetryPolicy = "manual"
		}
	}
	manualEncoded, err := model.EncodeConfigurationSyncProblems(manualProblems)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx, `update configuration_sync_states set state='failed',retry_count=?,next_retry_at=?,last_error=?,problems_json=case when last_config_version>0 or ?>=? then ? else ? end,updated_at=? where server_id=? and wanted_revision=? and state='preparing'`, retryCount, now.Add(backoff).Format(time.RFC3339Nano), strings.TrimSpace(resultError), retryCount, ConfigurationSyncMaxPreparationRetries, manualEncoded, encoded, now.Format(time.RFC3339Nano), serverID, revision)
	return err
}

func (s *Store) MarkConfigurationSyncQueued(ctx context.Context, serverID int64, revision uint64, configVersion, taskID int64, payloadDigest string) error {
	return s.markConfigurationSyncQueued(ctx, serverID, revision, configVersion, taskID, payloadDigest, false, 0)
}

// Only a freshly prepared deployment may capture an unapplied delivery policy.
// Adopting an existing task must never confirm a policy saved after that task.
func (s *Store) MarkConfigurationSyncDeploymentQueued(ctx context.Context, serverID int64, revision uint64, configVersion, taskID int64, payloadDigest string) error {
	return s.markConfigurationSyncQueued(ctx, serverID, revision, configVersion, taskID, payloadDigest, true, 0)
}

// A copied payload may inherit only evidence already attached to its source task.
func (s *Store) MarkConfigurationSyncRetryQueued(ctx context.Context, serverID int64, revision uint64, configVersion, taskID, previousTaskID int64, payloadDigest string) error {
	return s.markConfigurationSyncQueued(ctx, serverID, revision, configVersion, taskID, payloadDigest, false, previousTaskID)
}

func (s *Store) markConfigurationSyncQueued(ctx context.Context, serverID int64, revision uint64, configVersion, taskID int64, payloadDigest string, prepared bool, previousTaskID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `update configuration_sync_states set state='queued',sync_strategy='task',wanted_digest=?,last_config_version=?,last_task_id=?,next_retry_at=null,last_error='',problems_json='[]',updated_at=? where server_id=? and wanted_revision=? and (?=0 or state='preparing')`, strings.TrimSpace(payloadDigest), configVersion, taskID, time.Now().UTC().Format(time.RFC3339Nano), serverID, revision, boolInt(prepared || previousTaskID > 0))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 1 {
		if err := bindConfigurationOperations(ctx, tx, serverID, revision, configVersion, taskID, prepared, previousTaskID); err != nil {
			return err
		}
	}
	if prepared && count == 1 {
		if _, err := tx.ExecContext(ctx, `update server_delivery_flags set processing_revision=revision,processing_config_version=? where server_id=? and revision<=? and revision>applied_revision
			and exists(select 1 from agent_tasks where id=? and server_id=? and config_version=? and type='apply_deployment' and json_extract(payload_json,'$.force_refresh')=1)`, configVersion, serverID, revision, taskID, serverID, configVersion); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MarkConfigurationSyncUnchangedFailure restores a claimed row to failed when
// the current projection matches the last failed apply_deployment. It does not
// increment retry_count or allocate a later retry, so the operator-facing
// blocked state stays stable until an explicit retry or a real change.
func (s *Store) MarkConfigurationSyncUnchangedFailure(ctx context.Context, serverID int64, revision uint64, resultError string) error {
	if len(resultError) > 2000 {
		resultError = resultError[:2000]
	}
	resultError = strings.TrimSpace(resultError)
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='failed',next_retry_at=null,problems_json=case when ? in ('',last_error) then problems_json else '[]' end,last_error=case when ?='' then last_error else ? end,updated_at=? where server_id=? and wanted_revision=? and state='preparing'`, resultError, resultError, resultError, time.Now().UTC().Format(time.RFC3339Nano), serverID, revision)
	return err
}

func (s *Store) MarkConfigurationSyncResult(ctx context.Context, serverID, configVersion int64, succeeded bool, resultError string) error {
	now := time.Now().UTC()
	if succeeded {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `update server_delivery_flags set applied_revision=max(applied_revision,processing_revision)
			where server_id=? and processing_config_version=? and exists(select 1 from configuration_sync_states where server_id=? and last_config_version=? and state in ('queued','running') and wanted_revision>=server_delivery_flags.processing_revision)`, serverID, configVersion, serverID, configVersion); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update configuration_sync_states set state=case when exists(select 1 from server_delivery_flags f where f.server_id=configuration_sync_states.server_id and f.revision>f.applied_revision) then 'pending' else 'synced' end,last_error='',problems_json='[]',next_retry_at=null,updated_at=? where server_id=? and last_config_version=? and state in ('queued','running')`, now.Format(time.RFC3339Nano), serverID, configVersion); err != nil {
			return err
		}
		return tx.Commit()
	}
	var retryCount int
	if err := s.db.QueryRowContext(ctx, `select retry_count from configuration_sync_states where server_id=? and last_config_version=? and state in ('queued','running')`, serverID, configVersion).Scan(&retryCount); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	retryCount++
	backoff := time.Second * time.Duration(1<<minInt(retryCount-1, 5))
	if backoff > 30*time.Second {
		backoff = 30 * time.Second
	}
	if len(resultError) > 2000 {
		resultError = resultError[:2000]
	}
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='failed',retry_count=?,next_retry_at=?,last_error=?,problems_json='[]',updated_at=? where server_id=? and last_config_version=? and state in ('queued','running')`, retryCount, now.Add(backoff).Format(time.RFC3339Nano), strings.TrimSpace(resultError), now.Format(time.RFC3339Nano), serverID, configVersion)
	return err
}

// MarkConfigurationSyncSuperseded reopens a sync whose task the Agent skipped
// because it already holds a newer configuration. The state cannot stay pinned
// to a version that will never be applied, and recording a failure would be
// wrong twice over: nothing is broken, and a failed state can only be left by
// an operator retry, which would rebuild the very task that was obsolete. It
// returns to pending so the next reconcile pass decides from the current
// desired projection whether anything still has to be sent.
func (s *Store) MarkConfigurationSyncSuperseded(ctx context.Context, serverID, configVersion int64) error {
	if serverID <= 0 || configVersion <= 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='pending',trigger_reason=?,retry_count=0,next_retry_at=null,last_error='',problems_json='[]',updated_at=? where server_id=? and last_config_version=? and state in ('queued','running')`, ConfigurationSyncTriggerSuperseded, now, serverID, configVersion)
	return err
}

func (s *Store) RetryFailedConfigurationSync(ctx context.Context, serverIDs []int64) (int64, error) {
	args := []any{ConfigurationSyncTriggerOperatorRetry, time.Now().UTC().Format(time.RFC3339Nano)}
	query := `update configuration_sync_states set state='pending',retry_count=0,next_retry_at=null,last_error='',problems_json='[]',trigger_reason=?,updated_at=? where state='failed'`
	if len(serverIDs) > 0 {
		placeholders := make([]string, 0, len(serverIDs))
		for _, id := range serverIDs {
			if id <= 0 {
				continue
			}
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
		if len(placeholders) == 0 {
			return 0, nil
		}
		query += ` and server_id in (` + strings.Join(placeholders, ",") + `)`
	}
	result, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) ListAllConfigurationSyncStates(ctx context.Context) ([]ConfigurationSyncState, error) {
	rows, err := s.db.QueryContext(ctx, `select server_id,wanted_revision,wanted_digest,state,last_config_version,last_task_id,retry_count,next_retry_at,last_error,ifnull(trigger_reason,''),ifnull(sync_strategy,''),changed_at,updated_at,problems_json from configuration_sync_states order by server_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ConfigurationSyncState{}
	for rows.Next() {
		item, err := scanConfigurationSyncState(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// DeferConfigurationSync puts a claimed sync back to pending without creating
// an Agent task. A newer wanted revision already stored on the row is kept.
// retry_count advances so the next wait grows.
func (s *Store) DeferConfigurationSync(ctx context.Context, serverID int64, revision uint64, retryAt time.Time, trigger, reason string) error {
	if serverID <= 0 || revision == 0 {
		return fmt.Errorf("server id and configuration revision must be positive")
	}
	if trigger == "" {
		trigger = ConfigurationSyncTriggerBlockedOffline
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 2000 {
		reason = reason[:2000]
	}
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set state='pending', trigger_reason=?, retry_count=retry_count+1, next_retry_at=?, last_error=?, updated_at=? where server_id=? and wanted_revision=? and state in ('pending','preparing')`, trigger, retryAt.UTC().Format(time.RFC3339Nano), reason, time.Now().UTC().Format(time.RFC3339Nano), serverID, revision)
	return err
}

// ReleaseOfflineConfigurationHold lets a server whose heartbeat just resumed
// be prepared on the next reconcile instead of waiting out the offline backoff.
func (s *Store) ReleaseOfflineConfigurationHold(ctx context.Context, serverID int64) error {
	if serverID <= 0 {
		return nil
	}
	var held int
	if err := s.db.QueryRowContext(ctx, `select 1 from configuration_sync_states where server_id=? and state='pending' and trigger_reason=?`, serverID, ConfigurationSyncTriggerBlockedOffline).Scan(&held); errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `update configuration_sync_states set next_retry_at=null, updated_at=? where server_id=? and state='pending' and trigger_reason=?`, time.Now().UTC().Format(time.RFC3339Nano), serverID, ConfigurationSyncTriggerBlockedOffline)
	return err
}

// ConfigurationSyncHeartbeatSummary returns only the three fields needed by
// Agent heartbeats without reading or unmarshaling problems_json.
func (s *Store) ConfigurationSyncHeartbeatSummary(ctx context.Context, serverID int64) (wantedRevision uint64, state string, lastConfigVersion int64, err error) {
	err = s.db.QueryRowContext(ctx, `select wanted_revision,state,last_config_version from configuration_sync_states where server_id=?`, serverID).Scan(&wantedRevision, &state, &lastConfigVersion)
	return
}

func (s *Store) ConfigurationSyncState(ctx context.Context, serverID int64) (ConfigurationSyncState, error) {
	row := s.db.QueryRowContext(ctx, `select server_id,wanted_revision,wanted_digest,state,last_config_version,last_task_id,retry_count,next_retry_at,last_error,ifnull(trigger_reason,''),ifnull(sync_strategy,''),changed_at,updated_at,problems_json from configuration_sync_states where server_id=?`, serverID)
	return scanConfigurationSyncState(row)
}

type configurationSyncScanner interface {
	Scan(dest ...any) error
}

func scanConfigurationSyncState(scanner configurationSyncScanner) (ConfigurationSyncState, error) {
	var item ConfigurationSyncState
	var nextRetry, changedAt, updatedAt sql.NullString
	var problemsJSON string
	if err := scanner.Scan(&item.ServerID, &item.WantedRevision, &item.WantedDigest, &item.State, &item.LastConfigVersion, &item.LastTaskID, &item.RetryCount, &nextRetry, &item.LastError, &item.TriggerReason, &item.SyncStrategy, &changedAt, &updatedAt, &problemsJSON); err != nil {
		return ConfigurationSyncState{}, err
	}
	if err := json.Unmarshal([]byte(problemsJSON), &item.Problems); err != nil {
		return ConfigurationSyncState{}, fmt.Errorf("invalid stored sync problems: %w", err)
	}
	var err error
	if nextRetry.Valid && strings.TrimSpace(nextRetry.String) != "" {
		parsed, parseErr := parseConfigurationSyncTime(nextRetry.String)
		if parseErr != nil {
			return ConfigurationSyncState{}, parseErr
		}
		item.NextRetryAt = &parsed
	}
	item.ChangedAt, err = parseConfigurationSyncTime(changedAt.String)
	if err != nil {
		return ConfigurationSyncState{}, err
	}
	item.UpdatedAt, err = parseConfigurationSyncTime(updatedAt.String)

	return item, err
}

func parseConfigurationSyncTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid configuration sync timestamp: %w", err)
	}
	return parsed, nil
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

const configurationSyncPendingSQL = `
			insert into configuration_sync_states(server_id,wanted_revision,wanted_digest,state,last_config_version,last_task_id,retry_count,next_retry_at,last_error,trigger_reason,sync_strategy,changed_at,updated_at)
			values(?,?,?,'pending',0,0,0,null,'',?,'',?,?)
			on conflict(server_id) do update set
				wanted_revision=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then excluded.wanted_revision else configuration_sync_states.wanted_revision end,
				wanted_digest=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then excluded.wanted_digest else configuration_sync_states.wanted_digest end,
				state=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then 'pending' else configuration_sync_states.state end,
				retry_count=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then 0 else configuration_sync_states.retry_count end,
				next_retry_at=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then null else configuration_sync_states.next_retry_at end,
				last_error=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then '' else configuration_sync_states.last_error end,
				problems_json=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then '[]' else configuration_sync_states.problems_json end,
				trigger_reason=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then excluded.trigger_reason else configuration_sync_states.trigger_reason end,
				sync_strategy=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then '' else configuration_sync_states.sync_strategy end,
				changed_at=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then excluded.changed_at else configuration_sync_states.changed_at end,
				updated_at=case when excluded.wanted_revision>configuration_sync_states.wanted_revision then excluded.updated_at else configuration_sync_states.updated_at end
			where excluded.wanted_revision>configuration_sync_states.wanted_revision`
