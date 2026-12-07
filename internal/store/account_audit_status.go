package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const accountAuditStatusReadLimit = 4096

type AccountAuditStatus struct {
	Status                  string           `json:"status"`
	PendingEventCount       *int64           `json:"pending_event_count"`
	PendingInboxReports     *int64           `json:"pending_inbox_reports"`
	PendingInboxBytes       *int64           `json:"pending_inbox_bytes"`
	PendingEvaluations      *int64           `json:"pending_evaluations"`
	PendingNotifications    *int64           `json:"pending_notifications"`
	OldestBacklogAgeSeconds *int64           `json:"oldest_backlog_age_seconds"`
	LastSnapshotTime        *string          `json:"last_snapshot_time"`
	Unavailable             []string         `json:"unavailable"`
	Degradation             []string         `json:"degradation"`
	Limits                  map[string]int64 `json:"limits"`
}

// AccountAuditStatus reads bounded indexed windows only; an exhausted window is
// unavailable rather than an approximate count. Nil IDs mean unrestricted access.
func (s *Store) AccountAuditStatus(ctx context.Context, ids []int64, global bool, now time.Time) (AccountAuditStatus, error) {
	out := AccountAuditStatus{Status: "pending", Unavailable: []string{}, Degradation: []string{}, Limits: map[string]int64{"status_read_rows": accountAuditStatusReadLimit, "inbox_reports": 4096, "inbox_bytes": 64 << 20, "inbox_reports_per_node": 256, "snapshot_freshness_seconds": 180}}
	if len(ids) > 4096 {
		return out, fmt.Errorf("audit resource filter too large")
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	scopeCond := func(column string) (string, []any) {
		if ids == nil {
			return "", nil
		}
		if len(ids) == 0 {
			return "0", nil
		}
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		return column + " IN (" + strings.TrimRight(strings.Repeat("?,", len(ids)), ",") + ")", args
	}
	scopeWhere := func(column string) (string, []any) {
		cond, args := scopeCond(column)
		if cond == "" {
			return "", nil
		}
		return " WHERE " + cond, args
	}
	scopeAnd := func(column string) (string, []any) {
		cond, args := scopeCond(column)
		if cond == "" {
			return "", nil
		}
		return " AND " + cond, args
	}
	var oldest int64
	ageKnown := true
	count := func(field, query string, args []any, target **int64) error {
		var scanned, n, stamp int64
		if err := tx.QueryRowContext(ctx, query, args...).Scan(&scanned, &n, &stamp); err != nil {
			return err
		}
		if scanned > accountAuditStatusReadLimit {
			out.Unavailable = append(out.Unavailable, field)
			out.Degradation = append(out.Degradation, field+"_read_budget_exceeded")
			ageKnown = false
			return nil
		}
		*target = &n
		if stamp > 0 && (oldest == 0 || stamp < oldest) {
			oldest = stamp
		}
		return nil
	}
	andClause, args := scopeAnd("e.user_id")
	err = count("pending_event_count", `SELECT COUNT(*),COUNT(*),COALESCE(MIN(unixepoch(first_seen_at)),0) FROM (SELECT e.first_seen_at FROM account_audit_events e LEFT JOIN account_audit_workflow w ON w.event_id=e.id WHERE e.status<>'recovered' AND COALESCE(w.status,'pending')='pending'`+andClause+` LIMIT 4097)`, args, &out.PendingEventCount)
	if err != nil {
		return out, err
	}
	where, args := scopeWhere("user_id")
	activityAnd, activityArgs := scopeAnd("account")
	err = count("pending_evaluations", `SELECT COUNT(*),COUNT(*),0 FROM (SELECT user_id FROM (SELECT user_id FROM account_audit_dirty`+where+` LIMIT 4097) UNION SELECT account FROM (SELECT account FROM account_activity_v1_dirty WHERE revision>evaluated`+activityAnd+` LIMIT 4097) LIMIT 4097)`, append(args, activityArgs...), &out.PendingEvaluations)
	if err != nil {
		return out, err
	}
	if out.PendingEvaluations == nil || *out.PendingEvaluations > 0 {
		ageKnown = false
	}
	andClause, args = scopeAnd("e.user_id")
	err = count("pending_notifications", `SELECT COUNT(*),COUNT(*),COALESCE(MIN(created_at),0) FROM (SELECT n.created_at FROM account_audit_notifications n JOIN account_audit_events e ON e.id=n.event_id WHERE n.status IN ('pending','leased')`+andClause+` LIMIT 4097)`, args, &out.PendingNotifications)
	if err != nil {
		return out, err
	}
	if global {
		var n, bytes, stamp, perNode int64
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(n),0),COALESCE(SUM(size),0),COALESCE(MIN(minute),0),COALESCE(MAX(n),0) FROM (SELECT server,COUNT(*) n,SUM(size) size,MIN(minute) minute FROM (SELECT server,payload_bytes size,minute FROM account_activity_v1_inbox WHERE payload IS NOT NULL ORDER BY minute LIMIT 4097) GROUP BY server)`).Scan(&n, &bytes, &stamp, &perNode)
		if err != nil {
			return out, err
		}
		if n > 4096 {
			out.Unavailable = append(out.Unavailable, "pending_inbox_reports", "pending_inbox_bytes")
			out.Degradation = append(out.Degradation, "inbox_read_budget_exceeded")
			ageKnown = false
		} else {
			out.PendingInboxReports = &n
			out.PendingInboxBytes = &bytes
			if stamp > 0 && (oldest == 0 || stamp < oldest) {
				oldest = stamp
			}
			if n >= 4096 || bytes >= 64<<20 || perNode >= 256 {
				out.Degradation = append(out.Degradation, "inbox_capacity_reached")
			}
		}
	} else {
		out.Unavailable = append(out.Unavailable, "pending_inbox_reports", "pending_inbox_bytes")
		ageKnown = false
	}
	andClause, args = scopeAnd("u.id")
	nowText := now.UTC().Format(time.RFC3339Nano)
	snapshotArgs := make([]any, 0, 5+len(args))
	snapshotArgs = append(snapshotArgs, now.Add(-180*time.Second).Unix(), nowText, nowText, nowText, nowText)
	snapshotArgs = append(snapshotArgs, args...)
	var scanned, missing, stale int64
	var last sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(as_of IS NULL),0),COALESCE(SUM(as_of IS NOT NULL AND (unixepoch(as_of) IS NULL OR unixepoch(as_of)<? OR snapshot_status<>'evaluated')),0),MAX(as_of) FROM (SELECT a.as_of,COALESCE(json_extract(a.snapshot,'$.status'),'pending') snapshot_status FROM users u LEFT JOIN account_audit_snapshots a ON a.user_id=u.id WHERE (a.user_id IS NOT NULL OR EXISTS (SELECT 1 FROM account_audit_dirty d WHERE d.user_id=u.id) OR EXISTS (SELECT 1 FROM account_activity_v1_dirty ad WHERE ad.account=u.id AND ad.revision>ad.evaluated) OR (u.status='active' AND (EXISTS (SELECT 1 FROM user_plan_bindings b JOIN subscription_plans p ON p.id=b.plan_id JOIN subscription_plan_revision_nodes rn ON rn.revision_id=COALESCE(p.current_revision_id,p.active_revision_id) WHERE b.user_id=u.id AND b.enabled=1 AND b.status='active' AND p.enabled=1 AND (b.starts_at IS NULL OR b.starts_at='' OR julianday(b.starts_at)<=julianday(?)) AND (b.expires_at IS NULL OR b.expires_at='' OR julianday(b.expires_at)>julianday(?)) AND ((rn.node_type='inbound' AND EXISTS (SELECT 1 FROM inbounds i WHERE i.id=rn.node_id AND i.enabled=1)) OR (rn.node_type='proxy_path' AND EXISTS (SELECT 1 FROM proxy_paths pp JOIN inbounds i ON i.id=pp.inbound_id WHERE pp.id=rn.node_id AND pp.enabled=1 AND i.enabled=1)))) OR EXISTS (SELECT 1 FROM user_node_exceptions e WHERE e.user_id=u.id AND e.status='active' AND e.effect='allow' AND (e.starts_at IS NULL OR e.starts_at='' OR julianday(e.starts_at)<=julianday(?)) AND (e.expires_at IS NULL OR e.expires_at='' OR julianday(e.expires_at)>julianday(?)) AND ((e.node_type='inbound' AND EXISTS (SELECT 1 FROM inbounds i WHERE i.id=e.node_id AND i.enabled=1)) OR (e.node_type='proxy_path' AND EXISTS (SELECT 1 FROM proxy_paths pp JOIN inbounds i ON i.id=pp.inbound_id WHERE pp.id=e.node_id AND pp.enabled=1 AND i.enabled=1)))) OR EXISTS (SELECT 1 FROM account_subscription_activity sa WHERE sa.user_id=u.id))))`+andClause+` LIMIT 4097)`, snapshotArgs...).Scan(&scanned, &missing, &stale, &last)
	if err != nil {
		return out, err
	}
	if scanned > 4096 {
		out.Unavailable = append(out.Unavailable, "last_snapshot_time")
		out.Degradation = append(out.Degradation, "snapshot_read_budget_exceeded")
	} else {
		if last.Valid {
			out.LastSnapshotTime = &last.String
			out.Status = "available"
		}
		if missing > 0 {
			out.Status = "pending"
			out.Degradation = append(out.Degradation, "snapshots_missing")
		}
		if stale > 0 {
			out.Degradation = append(out.Degradation, "snapshots_stale_or_incomplete")
		}
	}
	if ageKnown {
		age := int64(0)
		if oldest > 0 && now.Unix() > oldest {
			age = now.Unix() - oldest
		}
		out.OldestBacklogAgeSeconds = &age
	} else {
		out.Unavailable = append(out.Unavailable, "oldest_backlog_age_seconds")
	}
	if len(out.Degradation) > 0 && out.Status != "pending" {
		out.Status = "degraded"
	}
	return out, tx.Commit()
}
