package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/OboardProject/oboard/internal/model"
)

var ErrBillingConflict = errors.New("倍率配置已变化，请刷新后重新预览")

func (s *Store) BillingVersion(ctx context.Context) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, "select coalesce(max(id),0) from billing_changes").Scan(&id)
	return id, err
}

func (s *Store) BillingState(ctx context.Context) (model.BillingState, error) {
	b := model.BillingState{Groups: map[int64]model.BillingGroup{}, Nodes: map[string]model.BillingNode{}, Users: map[int64][]model.BillingRule{}, Plans: map[int64][]model.BillingRule{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if err = tx.QueryRowContext(ctx, "select coalesce(max(id),0) from billing_changes").Scan(&b.Version); err != nil {
		return b, err
	}
	if b.Version == 0 {
		return b, nil
	}
	read := func(q string, scan func(*sql.Rows) error) error {
		rows, e := tx.QueryContext(ctx, q)
		if e != nil {
			return e
		}
		defer rows.Close()
		for rows.Next() {
			if e = scan(rows); e != nil {
				return e
			}
		}
		return rows.Err()
	}
	if err = read("select id,name,description,rate_x100,lock_version from billing_groups where archived_at is null", func(r *sql.Rows) error {
		var g model.BillingGroup
		if e := r.Scan(&g.ID, &g.Name, &g.Description, &g.Rate, &g.Version); e != nil {
			return e
		}
		b.Groups[g.ID] = g
		return nil
	}); err != nil {
		return b, err
	}
	if err = read("select node_type,node_id,coalesce(group_id,0),coalesce(rate_x100,0) from billing_nodes", func(r *sql.Rows) error {
		var n model.BillingNode
		if e := r.Scan(&n.Kind, &n.ID, &n.Group, &n.Rate); e != nil {
			return e
		}
		b.Nodes[planRevisionNodeKey(model.AssignableNodeType(n.Kind), n.ID)] = n
		return nil
	}); err != nil {
		return b, err
	}
	for _, q := range []struct {
		sql  string
		dest map[int64][]model.BillingRule
	}{
		{`select user_id,target_type,target_id,rate_x100,coalesce(expires_at,0) from user_billing_rates order by user_id,target_type,target_id`, b.Users},
		{`select revision_id,target_type,target_id,rate_x100,0 from subscription_plan_revision_rates where revision_id in (select current_revision_id from subscription_plans union select latest_revision_id from subscription_plans union select pending_revision_id from subscription_plans) order by revision_id,target_type,target_id`, b.Plans}} {
		if err = read(q.sql, func(rows *sql.Rows) error {
			var id int64
			var r model.BillingRule
			if e := rows.Scan(&id, &r.Kind, &r.ID, &r.Rate, &r.Expires); e != nil {
				return e
			}
			q.dest[id] = append(q.dest[id], r)
			return nil
		}); err != nil {
			return b, err
		}
	}
	return b, nil
}

type BillingChange struct {
	Operation string
	Actor     string
	Input     model.BillingInput
	Before    any
	Servers   []int64
	ID        int64
}

func (c *BillingChange) record(ctx context.Context, tx *sql.Tx, rev int64) error {
	var version int64
	if err := tx.QueryRowContext(ctx, "select coalesce(max(id),0) from billing_changes").Scan(&version); err != nil {
		return err
	}
	if version != c.Input.Version {
		return ErrBillingConflict
	}
	before, err := json.Marshal(c.Before)
	if err != nil {
		return err
	}
	after, err := json.Marshal(c.Input)
	if err != nil {
		return err
	}
	ts := now()
	status := "queued"
	if len(c.Servers) == 0 {
		status = "confirmed"
	}
	res, err := tx.ExecContext(ctx, `insert into billing_changes(operation,actor_ref,reason,before_json,after_json,plan_revision_id,status,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)`, c.Operation, c.Actor, c.Input.Reason, string(before), string(after), rev, status, ts, ts)
	if err != nil {
		return err
	}
	c.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	for _, sid := range c.Servers {
		if _, err = tx.ExecContext(ctx, "insert into billing_deliveries(change_id,server_id,state,updated_at) values(?,?,'queued',?)", c.ID, sid, ts); err != nil {
			return err
		}
	}
	return bumpTrafficPolicyRevisionTx(tx, ctx)
}

func (s *Store) SaveBilling(ctx context.Context, c *BillingChange) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	i := c.Input
	g := i.Group
	ts := now()
	switch c.Operation {
	case "billing_groups.create":
		var res sql.Result
		res, err = tx.ExecContext(ctx, "insert into billing_groups(name,name_key,description,rate_x100,created_at,updated_at) values(?,?,?,?,?,?)", g.Name, strings.ToLower(g.Name), g.Description, g.Rate, ts, ts)
		if err == nil {
			c.Input.Group.ID, err = res.LastInsertId()
		}
	case "billing_groups.update":
		_, err = tx.ExecContext(ctx, "update billing_groups set name=?,name_key=?,description=?,rate_x100=?,updated_at=?,lock_version=lock_version+1 where id=? and archived_at is null", g.Name, strings.ToLower(g.Name), g.Description, g.Rate, ts, g.ID)
	case "billing_groups.archive":
		var used bool
		err = tx.QueryRowContext(ctx, `select exists(select 1 from billing_nodes where group_id=? union all select 1 from user_billing_rates where target_type='group' and target_id=? union all select 1 from subscription_plan_revision_rates r join subscription_plans p on r.revision_id in(p.current_revision_id,p.latest_revision_id,p.pending_revision_id) where r.target_type='group' and r.target_id=?)`, g.ID, g.ID, g.ID).Scan(&used)
		if err != nil {
			return err
		}
		if used {
			return errors.New("计费组仍有引用，请先移除节点或覆盖规则")
		}
		_, err = tx.ExecContext(ctx, "update billing_groups set archived_at=?,lock_version=lock_version+1 where id=?", ts, g.ID)
	case "billing_nodes.update":
		for _, n := range i.Nodes {
			if _, err = tx.ExecContext(ctx, `insert into billing_nodes(node_type,node_id,group_id,rate_x100,updated_at) values(?,?,nullif(?,0),nullif(?,0),?) on conflict(node_type,node_id) do update set group_id=excluded.group_id,rate_x100=excluded.rate_x100,updated_at=excluded.updated_at,lock_version=lock_version+1`, n.Kind, n.ID, n.Group, n.Rate, ts); err != nil {
				return err
			}
		}
	case "users.billing.update", "users.billing.batch":
		if i.UserGroupID > 0 {
			rows, e := tx.QueryContext(ctx, `select user_id from user_group_members where group_id=? and enabled=1 order by user_id`, i.UserGroupID)
			if e != nil {
				return e
			}
			var members []int64
			for rows.Next() {
				var uid int64
				if e = rows.Scan(&uid); e != nil {
					rows.Close()
					return e
				}
				members = append(members, uid)
			}
			if e = rows.Err(); e != nil {
				return e
			}
			rows.Close()
			if !slices.Equal(members, i.UserIDs) {
				return ErrBillingConflict
			}
		}
		for _, uid := range i.UserIDs {
			if _, err = tx.ExecContext(ctx, "insert into user_billing_sets(user_id,updated_at) values(?,?) on conflict(user_id) do update set updated_at=excluded.updated_at,lock_version=lock_version+1", uid, ts); err != nil {
				return err
			}
			if c.Operation == "users.billing.update" {
				if _, err = tx.ExecContext(ctx, "delete from user_billing_rates where user_id=?", uid); err != nil {
					return err
				}
			}
			for _, r := range i.Rules {
				if i.Action == "remove" {
					_, err = tx.ExecContext(ctx, "delete from user_billing_rates where user_id=? and target_type=? and target_id=?", uid, r.Kind, r.ID)
				} else {
					_, err = tx.ExecContext(ctx, `insert into user_billing_rates values(?,?,?,?,nullif(?,0),?) on conflict(user_id,target_type,target_id) do update set rate_x100=excluded.rate_x100,expires_at=excluded.expires_at,reason=excluded.reason`, uid, r.Kind, r.ID, r.Rate, r.Expires, i.Reason)
				}
				if err != nil {
					return err
				}
			}
		}
	default:
		return errors.New("unknown billing operation")
	}
	if err != nil {
		return err
	}
	if err = c.record(ctx, tx, 0); err != nil {
		return err
	}
	return tx.Commit()
}

type BillingIssue struct {
	User, Inbound, Path, Plan, Rate, Target, From int64
	Source, Rule                                  string
}

func (s *Store) IssueRates(ctx context.Context, sid, version int64, items []BillingIssue) (map[BillingIssue]int64, error) {
	ids := map[BillingIssue]int64{}
	rows, err := s.db.QueryContext(ctx, `select id,user_id,inbound_id,path_id,source,rate_x100,rule_source,rule_target_id,valid_from,coalesce(plan_revision_id,0) from billing_rate_snapshots where server_id=? and change_id=?`, sid, version)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k BillingIssue
		var id int64
		if err = rows.Scan(&id, &k.User, &k.Inbound, &k.Path, &k.Source, &k.Rate, &k.Rule, &k.Target, &k.From, &k.Plan); err != nil {
			rows.Close()
			return nil, err
		}
		ids[k] = id
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var pending []BillingIssue
	for _, k := range items {
		if ids[k] == 0 {
			pending = append(pending, k)
		}
	}
	if len(pending) == 0 {
		return ids, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var current int64
	if err = tx.QueryRowContext(ctx, "select coalesce(max(id),0) from billing_changes").Scan(&current); err != nil {
		return nil, err
	}
	if current != version {
		return nil, ErrBillingConflict
	}
	for _, k := range pending {
		var id int64
		err = tx.QueryRowContext(ctx, `insert into billing_rate_snapshots(change_id,server_id,user_id,inbound_id,path_id,source,rate_x100,rule_source,rule_target_id,plan_revision_id,valid_from) values(?,?,?,?,?,?,?,?,?,?,?) on conflict do update set id=id returning id`, version, sid, k.User, k.Inbound, k.Path, k.Source, k.Rate, k.Rule, k.Target, k.Plan, k.From).Scan(&id)
		if err != nil {
			return nil, err
		}
		ids[k] = id
		if k.From == 0 {
			_, err = tx.ExecContext(ctx, `insert into billing_bindings(server_id,user_id,inbound_id,path_id,source,desired_id,updated_at) values(?,?,?,?,?,?,?) on conflict(server_id,user_id,inbound_id,path_id,source) do update set desired_id=excluded.desired_id,updated_at=excluded.updated_at where billing_bindings.desired_id<excluded.desired_id`, sid, k.User, k.Inbound, k.Path, k.Source, id, now())
			if err != nil {
				return nil, err
			}
		}
	}
	if err = bumpTrafficPolicyRevisionTx(tx, ctx); err != nil {
		return nil, err
	}
	return ids, tx.Commit()
}

func (s *Store) ConfirmBilling(ctx context.Context, sid int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	var pending bool
	if err := s.db.QueryRowContext(ctx, `select exists(select 1 from billing_bindings where server_id=? and applied_id is not desired_id)`, sid).Scan(&pending); err != nil || !pending {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ts := now()
	res, err := tx.ExecContext(ctx, `update billing_bindings set applied_id=desired_id,applied_at=?,updated_at=? where server_id=? and applied_id is not desired_id and desired_id in (select value from json_each(?))`, ts, ts, sid, string(encoded))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	var version int64
	if err = tx.QueryRowContext(ctx, `select coalesce(max(r.change_id),0) from billing_bindings b join billing_rate_snapshots r on b.applied_id=r.id where b.server_id=? and b.applied_id in(select value from json_each(?))`, sid, string(encoded)).Scan(&version); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `update billing_deliveries set state='confirmed',updated_at=? where server_id=? and change_id<=? and state='queued' and not exists(select 1 from billing_bindings b join billing_rate_snapshots r on b.desired_id=r.id where b.server_id=? and r.change_id>=billing_deliveries.change_id and b.desired_id is not b.applied_id)`, ts, sid, version, sid); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `update billing_changes set status='confirmed',updated_at=? where status='queued' and id<=? and not exists(select 1 from billing_deliveries d where d.change_id=billing_changes.id and state<>'confirmed')`, ts, version)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) BillingHistory(ctx context.Context, id int64) ([]map[string]any, error) {
	rows, err := s.db.QueryContext(ctx, `select id,operation,actor_ref,reason,status,created_at,after_json,coalesce((select group_concat(server_id) from billing_deliveries d where d.change_id=billing_changes.id and state='queued'),'') from billing_changes where ?=0 or id=? order by id desc limit 50`, id, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var n int64
		var op, actor, reason, status, ts, data, waiting string
		if err := rows.Scan(&n, &op, &actor, &reason, &status, &ts, &data, &waiting); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"change_id": n, "operation": op, "actor": actor, "reason": reason, "status": status, "created_at": ts, "input": json.RawMessage(data), "waiting": waiting})
	}
	return out, rows.Err()
}

func (s *Store) BillingUsage(ctx context.Context, uid int64) ([]map[string]any, error) {
	rows, err := s.db.QueryContext(ctx, `select r.period_key,coalesce(r.inbound_id,0),coalesce(r.path_id,0),coalesce(s.rate_x100,r.rate_x100),sum(coalesce(s.upload_bytes,r.upload_bytes)+coalesce(s.download_bytes,r.download_bytes)),sum(coalesce(s.billed_upload_bytes,r.billed_upload_bytes)+coalesce(s.billed_download_bytes,r.billed_download_bytes)) from traffic_reports r left join billing_segments s on s.report_id=r.report_id where r.user_id=? group by 1,2,3,4 order by max(r.created_at) desc limit 200`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var key string
		var in, path, rate, raw, billed int64
		if err := rows.Scan(&key, &in, &path, &rate, &raw, &billed); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"period_key": key, "inbound_id": in, "path_id": path, "rate_x100": rate, "actual_bytes": raw, "billed_bytes": billed})
	}
	return out, rows.Err()
}

func (s *Store) AppliedRates(ctx context.Context, uid, at int64) (map[string]int64, error) {
	out := map[string]int64{}
	rows, err := s.db.QueryContext(ctx, `select a.inbound_id,a.path_id,r.rate_x100 from billing_bindings b join billing_rate_snapshots a on a.id=b.applied_id join billing_rate_snapshots r on r.server_id=a.server_id and r.user_id=a.user_id and r.source=a.source and r.inbound_id=a.inbound_id and r.path_id=a.path_id and r.change_id=a.change_id and r.plan_revision_id=a.plan_revision_id where b.user_id=? and cast(r.valid_from as integer)<=? order by a.id,cast(r.valid_from as integer)`, uid, at)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var in, path, rate int64
		if err = rows.Scan(&in, &path, &rate); err != nil {
			return nil, err
		}
		key := fmt.Sprintf("inbound:%d", in)
		if path > 0 {
			key = fmt.Sprintf("proxy_path:%d", path)
		}
		out[key] = rate
	}
	return out, rows.Err()
}

func (s *Store) ActualPeriodBytes(ctx context.Context, user int64, period string) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, "select upload_bytes+download_bytes from traffic_periods where user_id=? and period_key=?", user, period).Scan(&n)
	return n, err
}
