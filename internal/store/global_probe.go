package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

var ErrGlobalProbeBusy = errors.New("已有拨测正在进行，请等待完成后再发起")

// activeNetworkDiagnosticQuery counts every native or plugin network
// diagnostic still queued or running on one server; a server runs at most one.
const activeNetworkDiagnosticQuery = "select count(*) from agent_tasks where server_id=? and type in ('probe_network_trace','probe_network_ping','probe_network_ping_batch','probe_network_tcp','probe_network_dns','probe_network_http','probe_google_region') and status in ('pending','running')"

const globalProbeRunColumns = "id,kind,status,error,request_json,progress_done,progress_total,server_ids_json,principal_id,requested_by,created_at,finished_at"

// CreateGlobalProbeRun records a new running run. At most
// GlobalProbeMaxRunning runs execute at once and each principal runs one.
func (s *Store) CreateGlobalProbeRun(ctx context.Context, run *model.GlobalProbeRun) error {
	request, err := json.Marshal(run.Request)
	if err != nil {
		return err
	}
	servers, err := json.Marshal(run.ServerIDs)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var total, mine int
	if err = tx.QueryRowContext(ctx, "select count(*), coalesce(sum(principal_id=?),0) from global_probe_runs where status='running'", run.PrincipalID).Scan(&total, &mine); err != nil {
		return err
	}
	if total >= model.GlobalProbeMaxRunning || mine > 0 {
		return ErrGlobalProbeBusy
	}
	ts := time.Now().UTC()
	result, err := tx.ExecContext(ctx, "insert into global_probe_runs(kind,status,error,request_json,progress_done,progress_total,result_json,server_ids_json,principal_id,requested_by,created_at) values(?,?,?,?,0,?,'null',?,?,?,?)",
		run.Kind, model.GlobalProbeRunning, "", string(request), run.Progress.Total, string(servers), run.PrincipalID, run.RequestedBy, ts.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	if run.ID, err = result.LastInsertId(); err != nil {
		return err
	}
	run.Status, run.CreatedAt = model.GlobalProbeRunning, ts
	return tx.Commit()
}

func (s *Store) UpdateGlobalProbeProgress(ctx context.Context, id int64, progress model.GlobalProbeProgress) error {
	_, err := s.db.ExecContext(ctx, "update global_probe_runs set progress_done=?,progress_total=? where id=? and status='running'", progress.Done, progress.Total, id)
	return err
}

// SaveGlobalProbeServerResult stores one server's summarized result. The
// result must already be trimmed: raw Agent reports are never stored here.
func (s *Store) SaveGlobalProbeServerResult(ctx context.Context, runID int64, item model.GlobalProbeServerResult) error {
	raw := []byte("null")
	if len(item.Result) > 0 {
		raw = item.Result
	}
	if len(raw) > 16*1024 {
		return errors.New("拨测结果过大")
	}
	_, err := s.db.ExecContext(ctx, `insert into global_probe_server_results(run_id,server_id,server_name,status,error,result_json,finished_at) values(?,?,?,?,?,?,?)
		on conflict(run_id,server_id) do update set server_name=excluded.server_name,status=excluded.status,error=excluded.error,result_json=excluded.result_json,finished_at=excluded.finished_at`,
		runID, item.ServerID, item.ServerName, item.Status, item.Error, string(raw), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) FinishGlobalProbeRun(ctx context.Context, id int64, status, message string, result any) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if len(raw) > 256*1024 {
		return errors.New("拨测结果过大")
	}
	_, err = s.db.ExecContext(ctx, "update global_probe_runs set status=?,error=?,result_json=?,finished_at=? where id=? and status='running'", status, message, string(raw), time.Now().UTC().Format(time.RFC3339Nano), id)
	return err
}

// FailInterruptedGlobalProbeRuns closes runs left running by a previous
// Controller process; their in-memory measurements are gone.
func (s *Store) FailInterruptedGlobalProbeRuns(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "update global_probe_runs set status=?,error=?,finished_at=? where status='running'", model.GlobalProbeFailed, "主控重启，拨测已中断", time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func scanGlobalProbeRun(row interface{ Scan(...any) error }) (model.GlobalProbeRun, error) {
	var run model.GlobalProbeRun
	var request, servers, created string
	var finished sql.NullString
	if err := row.Scan(&run.ID, &run.Kind, &run.Status, &run.Error, &request, &run.Progress.Done, &run.Progress.Total, &servers, &run.PrincipalID, &run.RequestedBy, &created, &finished); err != nil {
		return run, err
	}
	_ = json.Unmarshal([]byte(request), &run.Request)
	_ = json.Unmarshal([]byte(servers), &run.ServerIDs)
	if run.ServerIDs == nil {
		run.ServerIDs = []int64{}
	}
	run.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if finished.Valid && finished.String != "" {
		at, err := time.Parse(time.RFC3339Nano, finished.String)
		if err == nil {
			run.FinishedAt = &at
		}
	}
	return run, nil
}

// ListGlobalProbeRuns returns recent runs without their results.
func (s *Store) ListGlobalProbeRuns(ctx context.Context, limit int) ([]model.GlobalProbeRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, "select "+globalProbeRunColumns+" from global_probe_runs order by id desc limit ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.GlobalProbeRun{}
	for rows.Next() {
		run, err := scanGlobalProbeRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

func (s *Store) GetGlobalProbeRun(ctx context.Context, id int64) (*model.GlobalProbeRun, error) {
	run, err := scanGlobalProbeRun(s.db.QueryRowContext(ctx, "select "+globalProbeRunColumns+" from global_probe_runs where id=?", id))
	if err != nil {
		return nil, err
	}
	var result string
	if err = s.db.QueryRowContext(ctx, "select result_json from global_probe_runs where id=?", id).Scan(&result); err != nil {
		return nil, err
	}
	if result != "" && result != "null" {
		run.Result = json.RawMessage(result)
	}
	rows, err := s.db.QueryContext(ctx, "select server_id,server_name,status,error,result_json,finished_at from global_probe_server_results where run_id=? order by server_id", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	run.ServerResults = []model.GlobalProbeServerResult{}
	for rows.Next() {
		var item model.GlobalProbeServerResult
		var raw, finished string
		if err := rows.Scan(&item.ServerID, &item.ServerName, &item.Status, &item.Error, &raw, &finished); err != nil {
			return nil, err
		}
		if raw != "" && raw != "null" {
			item.Result = json.RawMessage(raw)
		}
		item.FinishedAt, _ = time.Parse(time.RFC3339Nano, finished)
		run.ServerResults = append(run.ServerResults, item)
	}
	return &run, rows.Err()
}

// CreateGlobalProbeTask queues one signed monitor-origin diagnostic for a
// global probe. It refuses when the server already has a diagnostic in flight.
func (s *Store) CreateGlobalProbeTask(ctx context.Context, server model.Server, task *model.AgentTask) error {
	if (task.Type != model.AgentTaskTypeNetworkPingBatch && task.Type != model.AgentTaskTypeNetworkTrace) || task.ServerID != server.ID {
		return errors.New("invalid global probe task")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = runtimeSecurityServerTx(ctx, tx, server); err != nil {
		return err
	}
	var count int
	if err = tx.QueryRowContext(ctx, activeNetworkDiagnosticQuery, server.ID).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return ErrNetworkDiagnosticBusy
	}
	task.ID, err = operationTaskInsert(ctx, tx, *task, now())
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ScrubGlobalProbeTask removes the raw Agent report from a finished global
// probe task once its summary has been kept. It reports whether the task was
// terminal, so a caller can retry for a task that is still running.
func (s *Store) ScrubGlobalProbeTask(ctx context.Context, taskID int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `update agent_tasks set result_json='{"status":"summarized"}' where id=? and type in ('probe_network_ping_batch','probe_network_trace') and status in ('succeeded','failed','superseded','rollback_failed')`, taskID)
	if err != nil {
		return false, err
	}
	n, _ := result.RowsAffected()
	if n == 1 {
		return true, nil
	}
	var status string
	if err := s.db.QueryRowContext(ctx, "select status from agent_tasks where id=?", taskID).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	return status != "pending" && status != "running", nil
}

// ListFinishedGlobalProbeRuns returns all non-running runs (id, principal_id,
// server_ids) so callers can enforce principal visibility before clearing.
func (s *Store) ListFinishedGlobalProbeRuns(ctx context.Context) ([]model.GlobalProbeRun, error) {
	rows, err := s.db.QueryContext(ctx, "select id,principal_id,server_ids_json from global_probe_runs where status<>'running' order by id desc")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.GlobalProbeRun{}
	for rows.Next() {
		var run model.GlobalProbeRun
		var servers string
		if err := rows.Scan(&run.ID, &run.PrincipalID, &servers); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(servers), &run.ServerIDs)
		if run.ServerIDs == nil {
			run.ServerIDs = []int64{}
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// DeleteGlobalProbeRun deletes one finished global probe run and cascades its
// per-server results. Running runs are never deleted.
func (s *Store) DeleteGlobalProbeRun(ctx context.Context, id int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, "delete from global_probe_runs where id=? and status<>'running'", id)
	if err != nil {
		return false, err
	}
	n, _ := result.RowsAffected()
	return n > 0, nil
}

// DeleteGlobalProbeRuns deletes the specified finished global probe runs in
// bounded parameter chunks and cascades their per-server results.
func (s *Store) DeleteGlobalProbeRuns(ctx context.Context, ids []int64) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	total := 0
	const chunkSize = 200
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		chunk := ids[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			placeholders[i] = "?"
			args[i] = id
		}
		res, err := tx.ExecContext(ctx, "delete from global_probe_runs where status<>'running' and id in ("+strings.Join(placeholders, ",")+")", args...)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += int(n)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return total, nil
}
