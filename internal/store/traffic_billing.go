package store

import (
	"context"
	"database/sql"
	"errors"
	"math"

	"github.com/OboardProject/oboard/internal/model"
)

func (s *Store) migrateBilling(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS billing_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL CHECK(length(trim(name)) BETWEEN 1 AND 80),
  name_key TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  rate_x100 INTEGER NOT NULL CHECK(typeof(rate_x100)='integer' AND rate_x100 BETWEEN 1 AND 10000),
  lock_version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, archived_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS billing_group_name ON billing_groups(name_key) WHERE archived_at IS NULL;

CREATE TABLE IF NOT EXISTS billing_nodes (
  node_type TEXT NOT NULL CHECK(node_type IN ('inbound','proxy_path')),
  node_id INTEGER NOT NULL CHECK(node_id>0),
  group_id INTEGER REFERENCES billing_groups(id) ON DELETE RESTRICT,
  rate_x100 INTEGER CHECK(rate_x100 IS NULL OR
    (typeof(rate_x100)='integer' AND rate_x100 BETWEEN 1 AND 10000)),
  lock_version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL,
  PRIMARY KEY(node_type,node_id)
);
CREATE INDEX IF NOT EXISTS billing_nodes_group ON billing_nodes(group_id,node_type,node_id);

CREATE TABLE IF NOT EXISTS subscription_plan_revision_rates (
  revision_id INTEGER NOT NULL REFERENCES subscription_plan_revisions(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL, target_id INTEGER NOT NULL,
  rate_x100 INTEGER NOT NULL CHECK(typeof(rate_x100)='integer' AND rate_x100 BETWEEN 1 AND 10000),
  CHECK((target_type='all' AND target_id=0) OR
        (target_type IN ('group','inbound','proxy_path') AND target_id>0)),
  PRIMARY KEY(revision_id,target_type,target_id)
);
CREATE INDEX IF NOT EXISTS plan_rates_target ON subscription_plan_revision_rates(target_type,target_id,revision_id);

CREATE TABLE IF NOT EXISTS user_billing_sets (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  lock_version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_billing_rates (
  user_id INTEGER NOT NULL REFERENCES user_billing_sets(user_id) ON DELETE CASCADE,
  target_type TEXT NOT NULL, target_id INTEGER NOT NULL,
  rate_x100 INTEGER NOT NULL CHECK(typeof(rate_x100)='integer' AND rate_x100 BETWEEN 1 AND 10000),
  expires_at TEXT, reason TEXT NOT NULL CHECK(length(trim(reason)) BETWEEN 1 AND 500),
  CHECK((target_type='all' AND target_id=0) OR
        (target_type IN ('group','inbound','proxy_path') AND target_id>0)),
  PRIMARY KEY(user_id,target_type,target_id)
);
CREATE INDEX IF NOT EXISTS user_rates_target ON user_billing_rates(target_type,target_id,user_id);
CREATE INDEX IF NOT EXISTS user_rates_expiry ON user_billing_rates(expires_at) WHERE expires_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS billing_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  operation TEXT NOT NULL, actor_ref TEXT NOT NULL, reason TEXT NOT NULL,
  before_json TEXT NOT NULL, after_json TEXT NOT NULL,
  plan_revision_id INTEGER, status TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS billing_changes_plan ON billing_changes(plan_revision_id,id);
CREATE TABLE IF NOT EXISTS billing_deliveries (
  change_id INTEGER NOT NULL REFERENCES billing_changes(id),
  server_id INTEGER NOT NULL, state TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT,
  error_code TEXT, updated_at TEXT NOT NULL,
  PRIMARY KEY(change_id,server_id)
);
CREATE INDEX IF NOT EXISTS billing_delivery_queue ON billing_deliveries(state,next_attempt_at,server_id);

CREATE TABLE IF NOT EXISTS billing_rate_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  change_id INTEGER NOT NULL REFERENCES billing_changes(id),
  server_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  inbound_id INTEGER NOT NULL, path_id INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL CHECK(source IN ('core','ssh')),
  rate_x100 INTEGER NOT NULL CHECK(typeof(rate_x100)='integer' AND rate_x100 BETWEEN 1 AND 10000),
  rule_source TEXT NOT NULL, rule_target_id INTEGER NOT NULL,
  plan_revision_id INTEGER, valid_from TEXT NOT NULL, valid_until TEXT,
  CHECK(inbound_id>0)
);
CREATE INDEX IF NOT EXISTS billing_snapshot_subject ON billing_rate_snapshots
  (server_id,user_id,inbound_id,path_id,source,id);
CREATE TABLE IF NOT EXISTS billing_bindings (
  server_id INTEGER NOT NULL, user_id INTEGER NOT NULL, inbound_id INTEGER NOT NULL,
  path_id INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL,
  desired_id INTEGER REFERENCES billing_rate_snapshots(id),
  applied_id INTEGER REFERENCES billing_rate_snapshots(id),
  applied_at TEXT, updated_at TEXT NOT NULL,
  PRIMARY KEY(server_id,user_id,inbound_id,path_id,source)
);
CREATE INDEX IF NOT EXISTS billing_bindings_user ON billing_bindings(user_id,server_id);

CREATE INDEX IF NOT EXISTS billing_snapshots_for_server ON billing_rate_snapshots(server_id,change_id);
CREATE TABLE IF NOT EXISTS billing_segments(
 report_id TEXT NOT NULL REFERENCES traffic_reports(report_id) ON DELETE CASCADE,
 position INTEGER NOT NULL, snapshot_id INTEGER NOT NULL,rate_x100 INTEGER NOT NULL,
 upload_bytes INTEGER NOT NULL,download_bytes INTEGER NOT NULL,
 billed_upload_bytes INTEGER NOT NULL,billed_download_bytes INTEGER NOT NULL,
 PRIMARY KEY(report_id,position));
CREATE UNIQUE INDEX IF NOT EXISTS billing_decision ON billing_rate_snapshots(server_id,user_id,inbound_id,path_id,source,change_id,valid_from,rate_x100,rule_source,rule_target_id,plan_revision_id);
CREATE TRIGGER IF NOT EXISTS billing_delete_server AFTER DELETE ON servers BEGIN
 DELETE FROM billing_bindings WHERE server_id=old.id;
 DELETE FROM billing_rate_snapshots WHERE server_id=old.id;
 UPDATE billing_changes SET status='cancelled' WHERE id IN (SELECT change_id FROM billing_deliveries WHERE server_id=old.id AND state='queued');
 DELETE FROM billing_deliveries WHERE server_id=old.id;
 END;
CREATE TRIGGER IF NOT EXISTS billing_delete_user AFTER DELETE ON users BEGIN DELETE FROM billing_bindings WHERE user_id=old.id; END;
CREATE TRIGGER IF NOT EXISTS billing_delete_inbound AFTER DELETE ON inbounds BEGIN
 DELETE FROM billing_nodes WHERE node_type='inbound' AND node_id=old.id;
 DELETE FROM user_billing_rates WHERE target_type='inbound' AND target_id=old.id;
 DELETE FROM billing_bindings WHERE inbound_id=old.id;
 END;
CREATE TRIGGER IF NOT EXISTS billing_delete_proxy_path AFTER DELETE ON proxy_paths BEGIN
 DELETE FROM billing_nodes WHERE node_type='proxy_path' AND node_id=old.id;
 DELETE FROM user_billing_rates WHERE target_type='proxy_path' AND target_id=old.id;
 DELETE FROM billing_bindings WHERE path_id=old.id;
 END;
`); err != nil {
		return err
	}
	// Restores may rebuild stream checkpoints independently of report history.
	for _, migration := range []struct{ table, column, sql string }{
		{"traffic_counter_streams", "billing_revision", `ALTER TABLE traffic_counter_streams ADD COLUMN billing_revision INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE traffic_counter_streams ADD COLUMN billing_start_up INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE traffic_counter_streams ADD COLUMN billing_start_down INTEGER NOT NULL DEFAULT 0;`},
		{"traffic_reports", "billed_upload_bytes", `ALTER TABLE traffic_reports ADD COLUMN billing_revision INTEGER;
 ALTER TABLE traffic_reports ADD COLUMN rate_x100 INTEGER NOT NULL DEFAULT 100 CHECK(rate_x100 BETWEEN 1 AND 10000);
 ALTER TABLE traffic_reports ADD COLUMN billed_upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK(billed_upload_bytes>=0);
 ALTER TABLE traffic_reports ADD COLUMN billed_download_bytes INTEGER NOT NULL DEFAULT 0 CHECK(billed_download_bytes>=0);
 UPDATE traffic_reports SET billed_upload_bytes=upload_bytes,billed_download_bytes=download_bytes;`},
		{"traffic_periods", "billed_upload_bytes", `ALTER TABLE traffic_periods ADD COLUMN billed_upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK(billed_upload_bytes>=0);
 ALTER TABLE traffic_periods ADD COLUMN billed_download_bytes INTEGER NOT NULL DEFAULT 0 CHECK(billed_download_bytes>=0);
 UPDATE traffic_periods SET billed_upload_bytes=upload_bytes,billed_download_bytes=download_bytes;`},
	} {
		var exists bool
		if err = tx.QueryRowContext(ctx, "select exists(select 1 from pragma_table_info(?) where name=?)", migration.table, migration.column).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err = tx.ExecContext(ctx, migration.sql); err != nil {
				return err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS billing_reports_by_user ON traffic_reports(user_id,period_key,created_at,report_id)"); err != nil {
		return err
	}
	return tx.Commit()
}

type billingPart struct{ rev, rate, u, d, bu, bd int64 }

var errBadBilling = errors.New("invalid billing boundary")

func charge(from, to, rate int64) (int64, error) {
	if from < 0 || to < from || rate < 1 || rate > 10000 {
		return 0, errBadBilling
	}
	n := to - from
	tail := (n%100*rate + (from%100*rate)%100) / 100
	if n/100 > (math.MaxInt64-tail)/rate {
		return 0, errBadBilling
	}
	return n/100*rate + tail, nil
}

func priceReport(ctx context.Context, tx trafficTx, server int64, r model.TrafficReport) (int64, int64, []billingPart, error) {
	if r.FromUploadBytes < 0 || r.FromDownloadBytes < 0 || len(r.Billing) > 1024 {
		return 0, 0, nil, errBadBilling
	}
	u, d := r.ToUploadBytes, r.ToDownloadBytes
	var up, down int64
	var parts []billingPart
	for i := len(r.Billing) - 1; i >= -1; i-- {
		m := model.BillingMark{Rate: 100}
		if i >= 0 {
			m = r.Billing[i]
			if m.Upload < 0 || m.Download < 0 || m.Upload > u || m.Download > d || m.Revision <= 0 {
				return 0, 0, nil, errBadBilling
			}
			var rate int64
			err := tx.QueryRowContext(ctx, `select rate_x100 from billing_rate_snapshots where id=? and server_id=? and user_id=? and inbound_id=? and path_id=? and source=?`, m.Revision, server, r.UserID, optionalInt64(r.InboundID), optionalInt64(r.PathID), r.CounterSource).Scan(&rate)
			if errors.Is(err, sql.ErrNoRows) || err == nil && rate != m.Rate {
				return 0, 0, nil, errBadBilling
			}
			if err != nil {
				return 0, 0, nil, err
			}
		}
		a, b := min(u, max(r.FromUploadBytes, m.Upload)), min(d, max(r.FromDownloadBytes, m.Download))
		bu, err := charge(a-m.Upload, u-m.Upload, m.Rate)
		if err != nil {
			return 0, 0, nil, err
		}
		bd, err := charge(b-m.Download, d-m.Download, m.Rate)
		if err != nil {
			return 0, 0, nil, err
		}
		if bu > math.MaxInt64-up-down || bd > math.MaxInt64-up-down-bu {
			return 0, 0, nil, errBadBilling
		}
		up += bu
		down += bd
		if len(r.Billing) > 0 && (a != u || b != d) {
			parts = append(parts, billingPart{m.Revision, m.Rate, u - a, d - b, bu, bd})
		}
		u, d = m.Upload, m.Download
	}
	return up, down, parts, nil
}

// A continued segment must use its original rounding origin. Only a new
// segment can start at or after the last accepted raw checkpoint.
func continuousBilling(last model.BillingMark, r model.TrafficReport) bool {
	if len(r.Billing) == 0 {
		return last.Revision == 0
	}
	if last.Revision == 0 {
		return true
	}
	for _, m := range r.Billing {
		if m.Revision == last.Revision {
			return m.Upload == last.Upload && m.Download == last.Download
		}
		if m.Upload == r.FromUploadBytes && m.Download == r.FromDownloadBytes {
			return true
		}
	}
	return false
}
