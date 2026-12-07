package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func agentReportedNewBuild(previous, reported string) bool {
	previous, reported = strings.TrimSpace(previous), strings.TrimSpace(reported)
	if reported == "" || reported == previous {
		return false
	}
	if previous == "" {
		return true
	}
	oldNumber, oldErr := strconv.ParseUint(previous, 10, 64)
	newNumber, newErr := strconv.ParseUint(reported, 10, 64)
	if oldErr == nil && newErr == nil {
		return newNumber > oldNumber
	}
	return reported > previous
}

const agentTaskSelectSQL = `select id,server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at from agent_tasks`

// AgentUpdateCandidate is the lightweight row used by the fleet coordinator.
type AgentUpdateCandidate struct {
	ServerID   int64
	AgentID    string
	AgentBuild string
	Status     model.ServerStatus
}

// AgentFleetCounts is the bounded summary for Agent fleet update status.
type AgentFleetCounts struct {
	Total    int
	Current  int
	Pending  int
	Running  int
	Offline  int
	Enrolled int
	Outdated int
}

// AgentFleetState is the persisted coordinator pause/circuit-breaker snapshot.
type AgentFleetState struct {
	Paused              bool
	Rolling             bool
	ManualRollTaskFloor *int64
	TargetBuild         string
	Attempted           int
	Succeeded           int
	Failed              int
	LastPauseReason     string
	UpdatedAt           time.Time
}

// AgentUpdateRetry is the per-server retry gate for one target build.
type AgentUpdateRetry struct {
	ServerID     int64
	TargetBuild  string
	Attempts     int
	FailureRound int
	NextRetryAt  *time.Time
	LastError    string
	UpdatedAt    time.Time
}

type AgentUpdateFailure struct {
	ServerID    int64      `json:"server_id"`
	ServerName  string     `json:"server_name"`
	Attempts    int        `json:"attempts"`
	MaxAttempts int        `json:"max_attempts"`
	LastError   string     `json:"last_error"`
	NextRetryAt *time.Time `json:"next_retry_at,omitempty"`
	AutoStopped bool       `json:"auto_stopped"`
}

const agentUpdateAttemptLimitSQL = `case when r.failure_round=0 then 5 when r.failure_round=1 then 3 when r.failure_round=2 then 2 when r.failure_round<6 then 1 else 0 end`

func agentUpdateAttemptLimit(round int) int {
	switch round {
	case 0:
		return 5
	case 1:
		return 3
	case 2:
		return 2
	case 3, 4, 5:
		return 1
	default:
		return 0
	}
}

func projectedAgentUpdateRound(target, previous string, attempts, round int) int {
	if strings.TrimSpace(target) != strings.TrimSpace(previous) && attempts > 0 && round < 6 {
		return round + 1
	}
	return round
}

func (s *Store) migrateAgentUpdateIndexes(ctx context.Context) error {
	ts := now()
	if _, err := s.db.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where type='update_agent' and status in ('pending','running') and exists (select 1 from agent_tasks newer where newer.server_id=agent_tasks.server_id and newer.type='update_agent' and newer.status in ('pending','running') and newer.id>agent_tasks.id)`, `{"message":"superseded duplicate update_agent"}`, ts, ts); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `create unique index if not exists idx_agent_tasks_one_active_update on agent_tasks(server_id) where type='update_agent' and status in ('pending','running')`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "agent_fleet_update_state", "rolling", `alter table agent_fleet_update_state add column rolling integer not null default 0`); err != nil {
		return err
	}
	if err := s.ensureColumn(ctx, "agent_update_retries", "failure_round", `alter table agent_update_retries add column failure_round integer not null default 0`); err != nil {
		return err
	}
	return s.ensureColumn(ctx, "agent_fleet_update_state", "manual_roll_task_floor", `alter table agent_fleet_update_state add column manual_roll_task_floor integer`)
}

// ListAgentUpdateCandidates returns at most limit online enrolled servers whose
// stored agent_build is not the target. Callers still apply buildNeedsUpdate.
func (s *Store) ListAgentUpdateCandidates(ctx context.Context, targetBuild string, limit int) ([]AgentUpdateCandidate, error) {
	targetBuild = strings.TrimSpace(targetBuild)
	if limit < 1 {
		limit = 1
	}
	rows, err := s.db.QueryContext(ctx, `select servers.id, coalesce(servers.agent_id,''), coalesce(servers.agent_build,''), servers.status from servers left join agent_update_retries r on r.server_id=servers.id where servers.status=? and servers.agent_id is not null and servers.agent_id<>'' and coalesce(servers.agent_build,'')<>? and not exists (select 1 from agent_tasks t where t.server_id=servers.id and t.type=? and t.status in ('pending','running')) and (r.server_id is null or (r.target_build<>? and (r.attempts=0 and r.failure_round<6 or r.attempts>0 and r.failure_round<5)) or (r.target_build=? and r.attempts < `+agentUpdateAttemptLimitSQL+` and (r.next_retry_at is null or r.next_retry_at<=?))) order by servers.id limit ?`, model.ServerOnline, targetBuild, model.AgentTaskTypeUpdateAgent, targetBuild, targetBuild, now(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AgentUpdateCandidate, 0, limit)
	for rows.Next() {
		var item AgentUpdateCandidate
		if err := rows.Scan(&item.ServerID, &item.AgentID, &item.AgentBuild, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListFailedAgentUpdateCandidates(ctx context.Context, targetBuild string, limit int) ([]AgentUpdateCandidate, error) {
	if limit < 1 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `select servers.id, coalesce(servers.agent_id,''), coalesce(servers.agent_build,''), servers.status from servers join agent_update_retries r on r.server_id=servers.id where servers.status=? and servers.agent_id is not null and servers.agent_id<>'' and coalesce(servers.agent_build,'')<>? and (r.attempts>0 or r.last_error<>'') and not exists (select 1 from agent_tasks t where t.server_id=servers.id and t.type=? and t.status in ('pending','running')) order by r.updated_at desc limit ?`, model.ServerOnline, strings.TrimSpace(targetBuild), model.AgentTaskTypeUpdateAgent, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AgentUpdateCandidate, 0, limit)
	for rows.Next() {
		var item AgentUpdateCandidate
		if err := rows.Scan(&item.ServerID, &item.AgentID, &item.AgentBuild, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) LatestAgentUpdateTaskID(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `select coalesce(max(id),0) from agent_tasks where type=?`, model.AgentTaskTypeUpdateAgent).Scan(&id)
	return id, err
}

func (s *Store) ListManualRollAgentCandidates(ctx context.Context, targetBuild string, taskFloor int64, limit int) ([]AgentUpdateCandidate, error) {
	if limit < 1 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `select servers.id, coalesce(servers.agent_id,''), coalesce(servers.agent_build,''), servers.status from servers where servers.status=? and servers.agent_id is not null and servers.agent_id<>'' and coalesce(servers.agent_build,'')<>? and not exists (select 1 from agent_tasks t where t.server_id=servers.id and t.type=? and t.status in ('pending','running')) and not exists (select 1 from agent_tasks t where t.server_id=servers.id and t.type=? and t.id>? and json_extract(t.payload_json,'$.auto_update')=0) order by servers.id limit ?`, model.ServerOnline, strings.TrimSpace(targetBuild), model.AgentTaskTypeUpdateAgent, model.AgentTaskTypeUpdateAgent, taskFloor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AgentUpdateCandidate, 0, limit)
	for rows.Next() {
		var item AgentUpdateCandidate
		if err := rows.Scan(&item.ServerID, &item.AgentID, &item.AgentBuild, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) CountOfflineManualRollCandidates(ctx context.Context, targetBuild string, taskFloor int64) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select count(*) from servers where status<>? and agent_id is not null and agent_id<>'' and coalesce(agent_build,'')<>? and not exists (select 1 from agent_tasks t where t.server_id=servers.id and t.type=? and t.id>? and json_extract(t.payload_json,'$.auto_update')=0)`, model.ServerOnline, strings.TrimSpace(targetBuild), model.AgentTaskTypeUpdateAgent, taskFloor).Scan(&count)
	return count, err
}

// CountAgentUpdateFleet returns fleet-wide counters without loading telemetry.
func (s *Store) CountAgentUpdateFleet(ctx context.Context, targetBuild string) (AgentFleetCounts, error) {
	targetBuild = strings.TrimSpace(targetBuild)
	var counts AgentFleetCounts
	if err := s.db.QueryRowContext(ctx, `select
		count(*),
		coalesce(sum(case when agent_id is not null and agent_id<>'' then 1 else 0 end),0),
		coalesce(sum(case when status=? and agent_id is not null and agent_id<>'' and coalesce(agent_build,'')=? then 1 else 0 end),0),
		coalesce(sum(case when status=? and agent_id is not null and agent_id<>'' and coalesce(agent_build,'')<>? then 1 else 0 end),0),
		coalesce(sum(case when status<>? and agent_id is not null and agent_id<>'' then 1 else 0 end),0),
		coalesce(sum(case when agent_id is not null and agent_id<>'' and coalesce(agent_build,'')<>? then 1 else 0 end),0)
		from servers`, model.ServerOnline, targetBuild, model.ServerOnline, targetBuild, model.ServerOnline, targetBuild).Scan(
		&counts.Total, &counts.Enrolled, &counts.Current, &counts.Pending, &counts.Offline, &counts.Outdated,
	); err != nil {
		return AgentFleetCounts{}, err
	}
	if err := s.db.QueryRowContext(ctx, `select count(*) from agent_tasks where type=? and status in ('pending','running')`, model.AgentTaskTypeUpdateAgent).Scan(&counts.Running); err != nil {
		return AgentFleetCounts{}, err
	}
	if counts.Pending > counts.Running {
		counts.Pending -= counts.Running
	} else {
		counts.Pending = 0
	}
	return counts, nil
}

// MarkAgentUpdateAwaitingRestart records the intermediate phase of an
// update_agent task without completing it.
//
// The Agent replaces the binaries, reports the result, and only then arms its
// own restart. Treating that first report as terminal success declared the
// update done while the process was still the old build, and it emptied the
// active-task slot that the reconnect confirmation looks up. The task stays
// 'running' until the Agent comes back on the expected build, which also keeps
// the fleet coordinator's concurrency slot occupied for the whole transition.
func (s *Store) MarkAgentUpdateAwaitingRestart(ctx context.Context, id int64, result string) error {
	if result == "" {
		result = "{}"
	}
	res, err := s.db.ExecContext(ctx, `update agent_tasks set result_json=?, updated_at=? where id=? and type=? and status='running'`, result, now(), id, model.AgentTaskTypeUpdateAgent)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return errors.New("update_agent task is not running")
	}
	return nil
}

// ListRunningTasksByType returns running tasks of one type that have not been
// touched since olderThan. The caller decides what to do with them.
func (s *Store) ListRunningTasksByType(ctx context.Context, taskType string, olderThan time.Time) ([]model.AgentTask, error) {
	rows, err := s.db.QueryContext(ctx, agentTaskSelectSQL+` where type=? and status='running' and updated_at < ? order by id`, taskType, olderThan.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows)
}

// CountActiveAgentUpdates returns pending+running update_agent tasks.
func (s *Store) CountActiveAgentUpdates(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select count(*) from agent_tasks where type=? and status in ('pending','running')`, model.AgentTaskTypeUpdateAgent).Scan(&count)
	return count, err
}

// CountOnlineEnrolledAgents returns online servers with a non-empty agent_id.
func (s *Store) CountOnlineEnrolledAgents(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select count(*) from servers where status=? and agent_id is not null and agent_id<>''`, model.ServerOnline).Scan(&count)
	return count, err
}

// EnqueueUniqueAgentTask inserts one pending task unless an active task of the
// same type already exists for the server. All update_agent sources must use it.
func (s *Store) EnqueueUniqueAgentTask(ctx context.Context, v *model.AgentTask, staleBefore time.Time) (*model.AgentTask, bool, error) {
	task, created, _, err := s.EnqueueUniqueAgentTaskWithTimeouts(ctx, v, staleBefore)
	return task, created, err
}

// EnqueueUniqueAgentTaskWithTimeouts inserts one pending task unless an active
// task of the same type already exists, and also returns any stale active tasks
// that were timed out so callers can account for those failures.
func (s *Store) EnqueueUniqueAgentTaskWithTimeouts(ctx context.Context, v *model.AgentTask, staleBefore time.Time) (*model.AgentTask, bool, []model.AgentTask, error) {
	if v == nil {
		return nil, false, nil, errors.New("task is required")
	}
	if strings.TrimSpace(v.Type) == "" {
		return nil, false, nil, errors.New("task type is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, nil, err
	}
	defer tx.Rollback()
	ts := now()
	var timedOut []model.AgentTask
	if !staleBefore.IsZero() {
		cutoff := staleBefore.UTC().Format(time.RFC3339Nano)
		staleRows, err := tx.QueryContext(ctx, agentTaskSelectSQL+` where server_id=? and type=? and status in ('pending','running') and updated_at < ? order by id`, v.ServerID, v.Type, cutoff)
		if err != nil {
			return nil, false, nil, err
		}
		timedOut, err = scanTasks(staleRows)
		closeErr := staleRows.Close()
		if err != nil {
			return nil, false, nil, err
		}
		if closeErr != nil {
			return nil, false, nil, closeErr
		}
		if len(timedOut) > 0 {
			const timeoutResult = `{"message":"更新任务超时，已允许重新创建"}`
			if _, err := tx.ExecContext(ctx, `update agent_tasks set status='failed', result_json=?, updated_at=?, completed_at=? where server_id=? and type=? and status in ('pending','running') and updated_at < ?`, timeoutResult, ts, ts, v.ServerID, v.Type, cutoff); err != nil {
				return nil, false, nil, err
			}
			completed := parseTime(ts)
			for i := range timedOut {
				timedOut[i].Status = "failed"
				timedOut[i].ResultJSON = timeoutResult
				timedOut[i].UpdatedAt = completed
				timedOut[i].CompletedAt = &completed
			}
		}
	}
	rows, err := tx.QueryContext(ctx, agentTaskSelectSQL+` where server_id=? and type=? and status in ('pending','running') order by id desc limit 1`, v.ServerID, v.Type)
	if err != nil {
		return nil, false, nil, err
	}
	existing, err := scanTasks(rows)
	rows.Close()
	if err != nil {
		return nil, false, nil, err
	}
	if len(existing) > 0 {
		if err := tx.Commit(); err != nil {
			return nil, false, nil, err
		}
		return &existing[0], false, timedOut, nil
	}
	if v.ResultJSON == "" {
		v.ResultJSON = "{}"
	}
	if v.Status == "" {
		v.Status = "pending"
	}
	v.CreatedAt = parseTime(ts)
	v.UpdatedAt = v.CreatedAt
	var completed any
	if isTerminalTaskStatus(v.Status) {
		completed = ts
		t := parseTime(ts)
		v.CompletedAt = &t
	}
	res, err := tx.ExecContext(ctx, `insert into agent_tasks(server_id,type,payload_json,status,result_json,config_version,nonce,created_at,updated_at,completed_at) values(?,?,?,?,?,?,?,?,?,?)`, v.ServerID, v.Type, v.PayloadJSON, v.Status, v.ResultJSON, v.ConfigVersion, v.Nonce, ts, ts, completed)
	if err != nil {
		if IsSQLiteConstraint(err) {
			rows, lookupErr := tx.QueryContext(ctx, agentTaskSelectSQL+` where server_id=? and type=? and status in ('pending','running') order by id desc limit 1`, v.ServerID, v.Type)
			if lookupErr != nil {
				return nil, false, nil, lookupErr
			}
			items, scanErr := scanTasks(rows)
			rows.Close()
			if scanErr != nil {
				return nil, false, nil, scanErr
			}
			if err := tx.Commit(); err != nil {
				return nil, false, nil, err
			}
			if len(items) > 0 {
				return &items[0], false, timedOut, nil
			}
		}
		return nil, false, nil, err
	}
	v.ID, _ = res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return nil, false, nil, err
	}
	return v, true, timedOut, nil
}

func (s *Store) GetAgentFleetState(ctx context.Context) (AgentFleetState, error) {
	var state AgentFleetState
	var paused int
	var rolling int
	var manualFloor sql.NullInt64
	var updated string
	err := s.db.QueryRowContext(ctx, `select paused,rolling,manual_roll_task_floor,target_build,attempted,succeeded,failed,last_pause_reason,updated_at from agent_fleet_update_state where id=1`).Scan(&paused, &rolling, &manualFloor, &state.TargetBuild, &state.Attempted, &state.Succeeded, &state.Failed, &state.LastPauseReason, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentFleetState{}, nil
	}
	if err != nil {
		return AgentFleetState{}, err
	}
	state.Paused = paused == 1
	state.Rolling = rolling == 1
	if manualFloor.Valid {
		floor := manualFloor.Int64
		state.ManualRollTaskFloor = &floor
	}
	state.UpdatedAt = parseTime(updated)
	return state, nil
}

func (s *Store) SaveAgentFleetState(ctx context.Context, state AgentFleetState) error {
	ts := now()
	_, err := s.db.ExecContext(ctx, `insert into agent_fleet_update_state(id,paused,rolling,manual_roll_task_floor,target_build,attempted,succeeded,failed,last_pause_reason,updated_at) values(1,?,?,?,?,?,?,?,?,?) on conflict(id) do update set paused=excluded.paused,rolling=excluded.rolling,manual_roll_task_floor=excluded.manual_roll_task_floor,target_build=excluded.target_build,attempted=excluded.attempted,succeeded=excluded.succeeded,failed=excluded.failed,last_pause_reason=excluded.last_pause_reason,updated_at=excluded.updated_at`, boolInt(state.Paused), boolInt(state.Rolling), state.ManualRollTaskFloor, strings.TrimSpace(state.TargetBuild), state.Attempted, state.Succeeded, state.Failed, state.LastPauseReason, ts)
	return err
}

// UpdateAgentFleetState performs an atomic read-modify-write on
// agent_fleet_update_state under a serialized write transaction. Returning
// false from fn leaves the row unchanged.
func (s *Store) UpdateAgentFleetState(ctx context.Context, fn func(*AgentFleetState) bool) (AgentFleetState, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return AgentFleetState{}, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `begin immediate`); err != nil {
		return AgentFleetState{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `rollback`)
		}
	}()
	var state AgentFleetState
	var paused, rolling int
	var manualFloor sql.NullInt64
	var updated string
	err = conn.QueryRowContext(ctx, `select paused,rolling,manual_roll_task_floor,target_build,attempted,succeeded,failed,last_pause_reason,updated_at from agent_fleet_update_state where id=1`).Scan(&paused, &rolling, &manualFloor, &state.TargetBuild, &state.Attempted, &state.Succeeded, &state.Failed, &state.LastPauseReason, &updated)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AgentFleetState{}, err
	}
	if err == nil {
		state.Paused = paused == 1
		state.Rolling = rolling == 1
		if manualFloor.Valid {
			floor := manualFloor.Int64
			state.ManualRollTaskFloor = &floor
		}
		state.UpdatedAt = parseTime(updated)
	}
	if fn == nil || !fn(&state) {
		if _, err := conn.ExecContext(ctx, `commit`); err != nil {
			return AgentFleetState{}, err
		}
		committed = true
		return state, nil
	}
	ts := now()
	if _, err := conn.ExecContext(ctx, `insert into agent_fleet_update_state(id,paused,rolling,manual_roll_task_floor,target_build,attempted,succeeded,failed,last_pause_reason,updated_at) values(1,?,?,?,?,?,?,?,?,?) on conflict(id) do update set paused=excluded.paused,rolling=excluded.rolling,manual_roll_task_floor=excluded.manual_roll_task_floor,target_build=excluded.target_build,attempted=excluded.attempted,succeeded=excluded.succeeded,failed=excluded.failed,last_pause_reason=excluded.last_pause_reason,updated_at=excluded.updated_at`, boolInt(state.Paused), boolInt(state.Rolling), state.ManualRollTaskFloor, strings.TrimSpace(state.TargetBuild), state.Attempted, state.Succeeded, state.Failed, state.LastPauseReason, ts); err != nil {
		return AgentFleetState{}, err
	}
	if _, err := conn.ExecContext(ctx, `commit`); err != nil {
		return AgentFleetState{}, err
	}
	committed = true
	state.UpdatedAt = parseTime(ts)
	return state, nil
}

func (s *Store) GetAgentUpdateRetry(ctx context.Context, serverID int64, targetBuild string) (AgentUpdateRetry, error) {
	var item AgentUpdateRetry
	var next sql.NullString
	var updated string
	err := s.db.QueryRowContext(ctx, `select server_id,target_build,attempts,failure_round,next_retry_at,last_error,updated_at from agent_update_retries where server_id=?`, serverID).Scan(&item.ServerID, &item.TargetBuild, &item.Attempts, &item.FailureRound, &next, &item.LastError, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentUpdateRetry{ServerID: serverID, TargetBuild: strings.TrimSpace(targetBuild)}, nil
	}
	if err != nil {
		return AgentUpdateRetry{}, err
	}
	if strings.TrimSpace(item.TargetBuild) != strings.TrimSpace(targetBuild) {
		item.FailureRound = projectedAgentUpdateRound(targetBuild, item.TargetBuild, item.Attempts, item.FailureRound)
		item.TargetBuild = strings.TrimSpace(targetBuild)
		item.Attempts = 0
		item.NextRetryAt = nil
		return item, nil
	}
	if next.Valid && next.String != "" {
		t := parseTime(next.String)
		item.NextRetryAt = &t
	}
	item.UpdatedAt = parseTime(updated)
	return item, nil
}

func (s *Store) RecordManualAgentUpdateFailure(ctx context.Context, serverID int64, targetBuild, errorText string) error {
	_, err := s.db.ExecContext(ctx, `insert into agent_update_retries(server_id,target_build,attempts,failure_round,next_retry_at,last_error,updated_at) values(?,?,0,0,null,?,?) on conflict(server_id) do update set target_build=case when agent_update_retries.attempts=0 and agent_update_retries.failure_round=0 and excluded.target_build<>'' then excluded.target_build else agent_update_retries.target_build end,last_error=excluded.last_error,updated_at=excluded.updated_at`, serverID, strings.TrimSpace(targetBuild), strings.TrimSpace(errorText), now())
	return err
}

func (s *Store) SaveAgentUpdateRetry(ctx context.Context, item AgentUpdateRetry) error {
	ts := now()
	_, err := s.db.ExecContext(ctx, `insert into agent_update_retries(server_id,target_build,attempts,failure_round,next_retry_at,last_error,updated_at) values(?,?,?,?,?,?,?) on conflict(server_id) do update set target_build=excluded.target_build,attempts=excluded.attempts,failure_round=excluded.failure_round,next_retry_at=excluded.next_retry_at,last_error=excluded.last_error,updated_at=excluded.updated_at`, item.ServerID, strings.TrimSpace(item.TargetBuild), item.Attempts, item.FailureRound, timePtrString(item.NextRetryAt), item.LastError, ts)
	return err
}

func (s *Store) ListAgentUpdateFailures(ctx context.Context, targetBuild string, limit int) ([]AgentUpdateFailure, int, error) {
	if limit < 1 {
		limit = 1
	}
	targetBuild = strings.TrimSpace(targetBuild)
	const whereCurrentOrAutoStopped = `where (r.attempts>0 or r.last_error<>'') and servers.agent_id is not null and servers.agent_id<>'' and coalesce(servers.agent_build,'')<>? and (?='' or r.target_build=? or (r.attempts=0 and r.failure_round>=6) or (r.attempts>0 and r.failure_round>=5))`
	rows, err := s.db.QueryContext(ctx, `select r.server_id, servers.name, r.target_build, r.attempts, r.failure_round, r.next_retry_at, r.last_error from agent_update_retries r join servers on servers.id=r.server_id `+whereCurrentOrAutoStopped+` order by r.updated_at desc limit ?`, targetBuild, targetBuild, targetBuild, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items := make([]AgentUpdateFailure, 0, limit)
	for rows.Next() {
		var item AgentUpdateFailure
		var retryTarget string
		var failureRound int
		var next sql.NullString
		if err := rows.Scan(&item.ServerID, &item.ServerName, &retryTarget, &item.Attempts, &failureRound, &next, &item.LastError); err != nil {
			return nil, 0, err
		}
		if strings.TrimSpace(retryTarget) != targetBuild {
			failureRound = projectedAgentUpdateRound(targetBuild, retryTarget, item.Attempts, failureRound)
			item.Attempts = 0
		} else if next.Valid && next.String != "" {
			parsed := parseTime(next.String)
			item.NextRetryAt = &parsed
		}
		item.MaxAttempts = agentUpdateAttemptLimit(failureRound)
		item.AutoStopped = failureRound >= 6
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	var total int
	err = s.db.QueryRowContext(ctx, `select count(*) from agent_update_retries r join servers on servers.id=r.server_id `+whereCurrentOrAutoStopped, targetBuild, targetBuild, targetBuild).Scan(&total)
	return items, total, err
}

func (s *Store) ClearAgentUpdateRetry(ctx context.Context, serverID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from agent_update_retries where server_id=?`, serverID)
	return err
}

func (s *Store) ReleaseAgentUpdateRetryDelays(ctx context.Context, targetBuild string) error {
	_, err := s.db.ExecContext(ctx, `update agent_update_retries as r set next_retry_at=null where target_build=? and attempts < `+agentUpdateAttemptLimitSQL, strings.TrimSpace(targetBuild))
	return err
}

func (s *Store) CountExhaustedAgentUpdates(ctx context.Context, targetBuild string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select count(*) from agent_update_retries r join servers on servers.id=r.server_id where ((r.target_build=? and r.attempts>=`+agentUpdateAttemptLimitSQL+`) or (r.target_build<>? and r.attempts>0 and r.failure_round>=5)) and servers.agent_id is not null and servers.agent_id<>'' and coalesce(servers.agent_build,'')<>?`, strings.TrimSpace(targetBuild), strings.TrimSpace(targetBuild), strings.TrimSpace(targetBuild)).Scan(&count)
	return count, err
}

func (s *Store) CountStoppedAgentUpdates(ctx context.Context, targetBuild string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select count(*) from agent_update_retries r join servers on servers.id=r.server_id where (r.failure_round>=6 or (r.target_build<>? and r.attempts>0 and r.failure_round>=5)) and servers.agent_id is not null and servers.agent_id<>'' and coalesce(servers.agent_build,'')<>?`, strings.TrimSpace(targetBuild), strings.TrimSpace(targetBuild)).Scan(&count)
	return count, err
}

// RelayUpdateCandidate is the lightweight row used by relay rolling updates.
type RelayUpdateCandidate struct {
	ID    int64
	Build string
}

func (s *Store) ListRelayUpdateCandidates(ctx context.Context, targetBuild string, limit int) ([]RelayUpdateCandidate, error) {
	targetBuild = strings.TrimSpace(targetBuild)
	if limit < 1 {
		limit = 1
	}
	rows, err := s.db.QueryContext(ctx, `select id, coalesce(build,'') from subscription_relays where token_hash<>'' and update_requested_at is null and coalesce(build,'')<>? order by id limit ?`, targetBuild, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RelayUpdateCandidate, 0, limit)
	for rows.Next() {
		var item RelayUpdateCandidate
		if err := rows.Scan(&item.ID, &item.Build); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) CountActiveRelayUpdates(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `select count(*) from subscription_relays where update_requested_at is not null`).Scan(&count)
	return count, err
}
