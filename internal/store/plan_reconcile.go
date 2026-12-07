package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func (s *Store) ListSubscriptionPlansToReconcile(ctx context.Context) ([]model.SubscriptionPlan, error) {
	rows, err := s.db.QueryContext(ctx, planSelectSQL+` where coalesce(p.latest_revision_id,0)>0 and (
		coalesce(p.current_revision_id,0)<>p.latest_revision_id or coalesce(p.pending_revision_id,0)>0 or exists (
			select 1 from subscription_plan_reconcile_states rs where rs.plan_id=p.id and rs.status<>'idle'
		)) order by p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSubscriptionPlans(rows)
}

func (s *Store) GetPlanReconcileState(ctx context.Context, planID int64) (*model.PlanReconcileState, error) {
	row := s.db.QueryRowContext(ctx, `select plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at from subscription_plan_reconcile_states where plan_id=?`, planID)
	var state model.PlanReconcileState
	var applying, lastChange sql.NullInt64
	var createdAt, updatedAt string
	if err := row.Scan(&state.PlanID, &applying, &state.Status, &lastChange, &state.BlockedReason, &state.BlockedJSON, &state.AttemptCount, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		return nil, err
	}
	if applying.Valid {
		v := applying.Int64
		state.ApplyingRevisionID = &v
	}
	if lastChange.Valid {
		v := lastChange.Int64
		state.LastAccessChangeID = &v
	}
	state.CreatedAt = parseTime(createdAt)
	state.UpdatedAt = parseTime(updatedAt)
	if state.BlockedJSON == "" {
		state.BlockedJSON = "{}"
	}
	if state.Status == "" {
		state.Status = "idle"
	}
	return &state, nil
}

func (s *Store) ListPlanReconcileStates(ctx context.Context) ([]model.PlanReconcileState, error) {
	rows, err := s.db.QueryContext(ctx, `select plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at from subscription_plan_reconcile_states`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.PlanReconcileState
	for rows.Next() {
		var state model.PlanReconcileState
		var applying, lastChange sql.NullInt64
		var createdAt, updatedAt string
		if err := rows.Scan(&state.PlanID, &applying, &state.Status, &lastChange, &state.BlockedReason, &state.BlockedJSON, &state.AttemptCount, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		if applying.Valid {
			v := applying.Int64
			state.ApplyingRevisionID = &v
		}
		if lastChange.Valid {
			v := lastChange.Int64
			state.LastAccessChangeID = &v
		}
		state.CreatedAt = parseTime(createdAt)
		state.UpdatedAt = parseTime(updatedAt)
		out = append(out, state)
	}
	return out, rows.Err()
}

func (s *Store) UpsertPlanReconcileState(ctx context.Context, state model.PlanReconcileState) error {
	now := now()
	if state.CreatedAt.IsZero() {
		state.CreatedAt = parseTime(now)
	}
	state.UpdatedAt = parseTime(now)
	_, err := s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)
		on conflict(plan_id) do update set applying_revision_id=excluded.applying_revision_id, status=excluded.status, last_access_change_id=excluded.last_access_change_id, blocked_reason=excluded.blocked_reason, blocked_json=excluded.blocked_json, attempt_count=excluded.attempt_count, updated_at=excluded.updated_at`,
		state.PlanID, state.ApplyingRevisionID, state.Status, state.LastAccessChangeID, state.BlockedReason, state.BlockedJSON, state.AttemptCount, state.CreatedAt.UTC().Format(time.RFC3339Nano), state.UpdatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) SetPlanReconcileIdle(ctx context.Context, planID int64) error {
	now := now()
	_, err := s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)
		on conflict(plan_id) do update set applying_revision_id=null, status='idle', last_access_change_id=null, blocked_reason='', blocked_json='{}', attempt_count=0, updated_at=excluded.updated_at`,
		planID, nil, "idle", nil, "", "{}", 0, now, now)
	return err
}

func (s *Store) SetPlanReconcileIdleIfConverged(ctx context.Context, planID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `update subscription_plans set pending_revision_id=null where id=?
  and coalesce(current_revision_id,0)>0 and current_revision_id=latest_revision_id
  and not exists (select 1 from access_changes where source_plan_id=? and status in ('preparing','activating','finalizing'))`, planID, planID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	ts := now()
	_, err = tx.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,status,created_at,updated_at) values(?,'idle',?,?)
  on conflict(plan_id) do update set applying_revision_id=null,status='idle',last_access_change_id=null,blocked_reason='',blocked_json='{}',attempt_count=0,updated_at=excluded.updated_at`, planID, ts, ts)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetPlanReconcileApplying(ctx context.Context, planID, revisionID, accessChangeID int64, status string) error {
	now := now()
	_, err := s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)
		on conflict(plan_id) do update set applying_revision_id=excluded.applying_revision_id, status=excluded.status, last_access_change_id=excluded.last_access_change_id, blocked_reason='', blocked_json='{}', attempt_count=0, updated_at=excluded.updated_at`,
		planID, revisionID, status, accessChangeID, "", "{}", 0, now, now)
	return err
}

func (s *Store) SetPlanReconcileWaiting(ctx context.Context, planID int64, reason, blockedJSON string) error {
	now := now()
	if blockedJSON == "" {
		blockedJSON = "{}"
	}
	_, err := s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,null,'waiting_dependency',null,?,?,0,?,?)
		on conflict(plan_id) do update set status='waiting_dependency', blocked_reason=excluded.blocked_reason, blocked_json=excluded.blocked_json, updated_at=excluded.updated_at`,
		planID, reason, blockedJSON, now, now)
	return err
}

// FailStalePreparingPlanChange closes a prepare that has stopped moving.
// The published current revision is not changed and revision nodes are left
// in place. The returned revision is the candidate that was blocked.
func (s *Store) FailStalePreparingPlanChange(ctx context.Context, planID int64, olderThan time.Time, reason string) (int64, bool, error) {
	if planID <= 0 {
		return 0, false, nil
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "应用超过 15 分钟没有进展"
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	ts := now()
	var revisionID int64
	err = tx.QueryRowContext(ctx, `update access_changes set status='failed', error=?, failed_at=?, updated_at=?
		where id=(select id from access_changes where source_plan_id=? and status='preparing' and activated_at is null and julianday(updated_at) < julianday(?) order by id desc limit 1)
		returning candidate_revision_id`, reason, ts, ts, planID, olderThan.UTC().Format(time.RFC3339Nano)).Scan(&revisionID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if _, err := tx.ExecContext(ctx, `update subscription_plans set pending_revision_id=null where id=? and coalesce(pending_revision_id,0)=?`, planID, revisionID); err != nil {
		return 0, false, err
	}
	var revision any
	if revisionID > 0 {
		revision = revisionID
	}
	if _, err := tx.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,'blocked',null,?,'{}',1,?,?)
		on conflict(plan_id) do update set applying_revision_id=excluded.applying_revision_id, status='blocked', blocked_reason=excluded.blocked_reason, updated_at=excluded.updated_at`,
		planID, revision, reason, ts, ts); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return revisionID, true, nil
}

// SetPlanReconcileBlocked records a revision that did not publish. current
// stays where it is; a newer latest revision is what unblocks the next attempt.
func (s *Store) SetPlanReconcileBlocked(ctx context.Context, planID, revisionID int64, reason string) error {
	ts := now()
	var revision any
	if revisionID > 0 {
		revision = revisionID
	}
	_, err := s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,'blocked',null,?,'{}',1,?,?)
		on conflict(plan_id) do update set applying_revision_id=excluded.applying_revision_id, status='blocked', blocked_reason=excluded.blocked_reason, updated_at=excluded.updated_at`,
		planID, revision, reason, ts, ts)
	return err
}

// ProxyPathInCurrentPlan reports whether any plan's published revision lists
// this path. A draft or pending revision does not count.
func (s *Store) ProxyPathInCurrentPlan(ctx context.Context, pathID int64) (bool, error) {
	if pathID <= 0 {
		return false, nil
	}
	var found int
	err := s.db.QueryRowContext(ctx, `select exists(
		select 1 from subscription_plan_revision_nodes n
		join subscription_plans p on p.current_revision_id=n.revision_id
		where n.node_type=? and n.node_id=?)`, string(model.AssignableNodeProxyPath), pathID).Scan(&found)
	return found == 1, err
}

func (s *Store) SetPlanReconcileFailed(ctx context.Context, planID int64, reason string) error {
	now := now()
	_, err := s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,null,'failed',null,?,'{}',1,?,?)
		on conflict(plan_id) do update set status='failed', blocked_reason=excluded.blocked_reason, attempt_count=attempt_count+1, updated_at=excluded.updated_at`,
		planID, reason, now, now)
	return err
}

func (s *Store) HasOpenPlanAccessChange(ctx context.Context, planID int64) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `select count(*) from access_changes where source_plan_id=? and status in ('preparing','activating','finalizing')`, planID).Scan(&n)
	return n > 0, err
}

func (s *Store) GetOpenPlanAccessChange(ctx context.Context, planID int64) (*model.AccessChange, error) {
	row := s.db.QueryRowContext(ctx, `select id,change_type,source_plan_id,candidate_revision_id,expected_active_revision_id,status,preview_hash,affected_user_count,activate_at,payload_json,prepare_projection_json,finalize_projection_json,error,created_by,created_at,activated_at,finalized_at,failed_at,updated_at,coalesce(kind,''),coalesce(old_scope_json,'{}') from access_changes where source_plan_id=? and status in ('preparing','activating','finalizing') order by id desc limit 1`, planID)
	return scanAccessChange(row)
}

func scanAccessChange(row *sql.Row) (*model.AccessChange, error) {
	var c model.AccessChange
	var previewHash, payloadJSON, prepareJSON, finalizeJSON, errMsg sql.NullString
	var activateAt, activatedAt, finalizedAt, failedAt, createdAt, updatedAt sql.NullString
	var createdBy sql.NullInt64
	var sourcePlanID sql.NullInt64
	if err := row.Scan(&c.ID, &c.ChangeType, &sourcePlanID, &c.CandidateRevisionID, &c.ExpectedActiveRevisionID, &c.Status, &previewHash, &c.AffectedUserCount, &activateAt, &payloadJSON, &prepareJSON, &finalizeJSON, &errMsg, &createdBy, &createdAt, &activatedAt, &finalizedAt, &failedAt, &updatedAt, &c.Kind, &c.OldScopeJSON); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		return nil, err
	}
	if sourcePlanID.Valid {
		c.SourcePlanID = sourcePlanID.Int64
	}
	if previewHash.Valid {
		c.PreviewHash = previewHash.String
	}
	if payloadJSON.Valid {
		c.PayloadJSON = payloadJSON.String
	}
	if prepareJSON.Valid {
		c.PrepareProjectionJSON = prepareJSON.String
	}
	if finalizeJSON.Valid {
		c.FinalizeProjectionJSON = finalizeJSON.String
	}
	if errMsg.Valid {
		c.Error = errMsg.String
	}
	if createdBy.Valid {
		c.CreatedBy = &createdBy.Int64
	}
	if createdAt.Valid {
		c.CreatedAt = parseTime(createdAt.String)
	}
	if activateAt.Valid && activateAt.String != "" {
		t := parseTime(activateAt.String)
		c.ActivateAt = &t
	}
	if activatedAt.Valid && activatedAt.String != "" {
		t := parseTime(activatedAt.String)
		c.ActivatedAt = &t
	}
	if finalizedAt.Valid && finalizedAt.String != "" {
		t := parseTime(finalizedAt.String)
		c.FinalizedAt = &t
	}
	if failedAt.Valid && failedAt.String != "" {
		t := parseTime(failedAt.String)
		c.FailedAt = &t
	}
	if updatedAt.Valid && updatedAt.String != "" {
		c.UpdatedAt = parseTime(updatedAt.String)
	}
	return &c, nil
}

func (s *Store) SetPendingIfEmpty(ctx context.Context, planID, revisionID int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `update subscription_plans set pending_revision_id=? where id=? and coalesce(pending_revision_id,0)=0 and exists (select 1 from access_changes where source_plan_id=? and candidate_revision_id=? and status in ('preparing','activating','finalizing'))`, revisionID, planID, planID, revisionID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) ClearPendingRevision(ctx context.Context, planID, expectedPendingID int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `update subscription_plans set pending_revision_id=null where id=? and coalesce(pending_revision_id,0)=?`, planID, expectedPendingID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) MigratePlanReconcileStates(ctx context.Context) error {
	// For each plan with a non-null pending_revision_id, create a reconcile state
	// that reflects the current applying revision. This preserves the old
	// pending as the worker's applying pointer without blocking new saves.
	rows, err := s.db.QueryContext(ctx, `select id,coalesce(pending_revision_id,0),coalesce(current_revision_id,0),coalesce(latest_revision_id,0) from subscription_plans where pending_revision_id is not null`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type pending struct {
		planID, pendingID, currentID, latestID int64
	}
	var pendings []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.planID, &p.pendingID, &p.currentID, &p.latestID); err != nil {
			return err
		}
		pendings = append(pendings, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range pendings {
		var status string = "queued"
		var lastChangeID sql.NullInt64
		// Try to find the access change for this pending revision
		err := s.db.QueryRowContext(ctx, `select id, status from access_changes where source_plan_id=? and candidate_revision_id=? order by id desc limit 1`, p.planID, p.pendingID).Scan(&lastChangeID, &status)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if errors.Is(err, sql.ErrNoRows) {
			status = "queued"
			lastChangeID = sql.NullInt64{}
		} else {
			switch status {
			case "preparing":
				status = "preparing"
			case "activating":
				status = "activating"
			case "finalizing":
				status = "finalizing"
			case "failed":
				status = "failed"
			default:
				status = "queued"
			}
		}
		now := now()
		if lastChangeID.Valid {
			_, err = s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,?,?,?,?,?,?,?) on conflict(plan_id) do nothing`, p.planID, p.pendingID, status, lastChangeID.Int64, "", "{}", 0, now, now)
		} else {
			_, err = s.db.ExecContext(ctx, `insert into subscription_plan_reconcile_states(plan_id,applying_revision_id,status,last_access_change_id,blocked_reason,blocked_json,attempt_count,created_at,updated_at) values(?,?,?,?,?,?,?,?,?) on conflict(plan_id) do nothing`, p.planID, p.pendingID, status, nil, "", "{}", 0, now, now)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
