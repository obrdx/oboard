package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/OboardProject/oboard/internal/model"
	"time"
)

func (s *Store) QGADesired(ctx context.Context, v model.Server) (model.QGARequest, error) {
	req := model.QGARequest{Policy: model.QGAPolicy{Mode: "observe", Deny: []string{}}}
	var raw string
	err := s.db.QueryRowContext(ctx, "select request from qga_policy where server_id=? and agent=?", v.ID, v.AgentID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return req, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &req)
	}
	return req, err
}
func (s *Store) QueueQGA(ctx context.Context, v model.Server, previous int64, req model.QGARequest, nonce string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := runtimeSecurityServerTx(ctx, tx, v); err != nil {
		return 0, err
	}
	var rev int64
	var busy bool
	if err = tx.QueryRowContext(ctx, `select coalesce((select revision from qga_policy where server_id=? and agent=?),0),exists(select 1 from agent_tasks where server_id=? and type=? and status in ('pending','running'))`, v.ID, v.AgentID, v.ID, model.QGATask).Scan(&rev, &busy); err != nil {
		return 0, err
	}
	if rev != previous || req.Revision <= rev || busy || !req.Policy.Valid() {
		return 0, ErrServerRevisionConflict
	}
	raw, _ := json.Marshal(req)
	if _, err = tx.ExecContext(ctx, "insert into qga_policy values(?,?,?,?) on conflict(server_id) do update set agent=excluded.agent,revision=excluded.revision,request=excluded.request", v.ID, v.AgentID, req.Revision, string(raw)); err != nil {
		return 0, err
	}
	id, err := operationTaskInsert(ctx, tx, model.AgentTask{ServerID: v.ID, Type: model.QGATask, PayloadJSON: string(raw), Nonce: nonce, Status: "pending", ResultJSON: "{}"}, now())
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}
func (s *Store) RecordQGA(ctx context.Context, v model.Server, b model.QGABatch, notifications map[string][]model.NotificationDelivery) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := runtimeSecurityServerTx(ctx, tx, v); err != nil {
		return false, err
	}
	raw, _ := json.Marshal(b.Status)
	if _, err = tx.ExecContext(ctx, `insert into qga_status values(?,?,?,?) on conflict(server_id) do update set agent=excluded.agent,report=excluded.report,received_at=excluded.received_at`, v.ID, v.AgentID, string(raw), now()); err != nil {
		return false, err
	}
	queued := false
	for _, e := range b.Events {
		raw, _ := json.Marshal(e)
		days := map[string]int{"low": 30, "medium": 90, "high": 180, "info": 30}[e.Risk]
		res, err := tx.ExecContext(ctx, `insert into qga_events(server_id,agent,event_id,expires,body) values(?,?,?,?,?) on conflict(server_id,agent,event_id) do nothing`, v.ID, v.AgentID, e.ID, time.Now().AddDate(0, 0, days).Unix(), string(raw))
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		for _, delivery := range notifications[e.ID] {
			inserted, err := queueNotificationDelivery(ctx, tx, &delivery)
			if err != nil {
				return false, err
			}
			queued = queued || inserted
		}
	}
	if _, err = tx.ExecContext(ctx, "delete from qga_events where seq in(select seq from qga_events where expires<=? limit 512)", time.Now().Unix()); err != nil {
		return false, err
	}
	return queued, tx.Commit()
}
func (s *Store) QGAView(ctx context.Context, v model.Server, before int64) (map[string]any, error) {
	desired, err := s.QGADesired(ctx, v)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"server_id": v.ID, "desired": desired, "online": v.Status == model.ServerOnline}
	var raw, received string
	if err = s.db.QueryRowContext(ctx, "select report,received_at from qga_status where server_id=? and agent=?", v.ID, v.AgentID).Scan(&raw, &received); err == nil {
		out["status"] = json.RawMessage(raw)
		out["received_at"] = received
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if t, err := s.LatestTaskByServerType(ctx, v.ID, model.QGATask); err == nil {
		out["task_status"] = t.Status
		out["task_id"] = t.ID
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if before == 0 {
		before = 1<<63 - 1
	}
	rows, err := s.db.QueryContext(ctx, "select seq,body from qga_events where server_id=? and agent=? and seq<? and expires>? order by seq desc limit 101", v.ID, v.AgentID, before, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []json.RawMessage{}
	var last int64
	for rows.Next() {
		if len(events) == 100 {
			out["before"] = last
			break
		}
		if err := rows.Scan(&last, &raw); err != nil {
			return nil, err
		}
		events = append(events, json.RawMessage(raw))
	}
	out["events"] = events
	return out, rows.Err()
}
