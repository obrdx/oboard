package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const portForwardTrafficReportDedupRetention = 7 * 24 * time.Hour

func (s *Store) RecordPortForwardTrafficReport(ctx context.Context, serverID int64, reportID string, sampledAt time.Time, items []model.PortForwardTrafficReportItem) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	nowTS := now()
	res, err := tx.ExecContext(ctx, `insert or ignore into port_forward_traffic_reports(report_id,server_id,created_at) values(?,?,?)`, reportID, serverID, nowTS)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if affected == 0 {
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return false, nil
	}

	reportedTS := nowTS
	if !sampledAt.IsZero() {
		reportedTS = sampledAt.UTC().Format(time.RFC3339Nano)
	}
	for _, item := range items {
		if item.UploadBytes <= 0 && item.DownloadBytes <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			insert into port_forward_traffic(port_forward_id,server_id,upload_bytes,download_bytes,last_reported_at,reset_at)
			values(?,?,?,?,?,'')
			on conflict(port_forward_id) do update set
				server_id=excluded.server_id,
				upload_bytes=port_forward_traffic.upload_bytes + excluded.upload_bytes,
				download_bytes=port_forward_traffic.download_bytes + excluded.download_bytes,
				last_reported_at=case
					when port_forward_traffic.last_reported_at='' or excluded.last_reported_at > port_forward_traffic.last_reported_at
					then excluded.last_reported_at
					else port_forward_traffic.last_reported_at
				end
		`, item.PortForwardID, serverID, item.UploadBytes, item.DownloadBytes, reportedTS); err != nil {
			return false, err
		}
	}

	cutoff := time.Now().UTC().Add(-portForwardTrafficReportDedupRetention).Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `delete from port_forward_traffic_reports where created_at < ?`, cutoff); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) ListPortForwardTraffic(ctx context.Context, serverID, portForwardID int64) ([]model.PortForwardTraffic, error) {
	const base = `select port_forward_id,server_id,upload_bytes,download_bytes,last_reported_at,reset_at from port_forward_traffic`
	var (
		query string
		args  []any
	)
	switch {
	case serverID > 0 && portForwardID != 0:
		query = base + ` where server_id=? and port_forward_id=? order by port_forward_id asc`
		args = []any{serverID, portForwardID}
	case serverID > 0:
		query = base + ` where server_id=? order by port_forward_id asc`
		args = []any{serverID}
	case portForwardID != 0:
		query = base + ` where port_forward_id=? order by port_forward_id asc`
		args = []any{portForwardID}
	default:
		query = base + ` order by port_forward_id asc`
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PortForwardTraffic, 0)
	for rows.Next() {
		var item model.PortForwardTraffic
		var lastReported, resetAt string
		if err := rows.Scan(&item.PortForwardID, &item.ServerID, &item.UploadBytes, &item.DownloadBytes, &lastReported, &resetAt); err != nil {
			return nil, err
		}
		item.TotalBytes = item.UploadBytes + item.DownloadBytes
		if strings.TrimSpace(lastReported) != "" {
			parsed := parseTime(lastReported)
			item.LastReportedAt = &parsed
		}
		if strings.TrimSpace(resetAt) != "" {
			parsed := parseTime(resetAt)
			item.ResetAt = &parsed
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetPortForwardTraffic(ctx context.Context, portForwardID int64) (*model.PortForwardTraffic, error) {
	items, err := s.ListPortForwardTraffic(ctx, 0, portForwardID)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, sql.ErrNoRows
	}
	return &items[0], nil
}

func (s *Store) ResetPortForwardTraffic(ctx context.Context, portForwardID, serverID int64) (*model.PortForwardTraffic, error) {
	ts := now()
	_, err := s.db.ExecContext(ctx, `
		insert into port_forward_traffic(port_forward_id,server_id,upload_bytes,download_bytes,last_reported_at,reset_at)
		values(?,?,0,0,'',?)
		on conflict(port_forward_id) do update set
			server_id=excluded.server_id,
			upload_bytes=0,
			download_bytes=0,
			reset_at=excluded.reset_at
	`, portForwardID, serverID, ts)
	if err != nil {
		return nil, err
	}
	return s.GetPortForwardTraffic(ctx, portForwardID)
}

func (s *Store) DeletePortForwardTraffic(ctx context.Context, portForwardID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from port_forward_traffic where port_forward_id=?`, portForwardID)
	return err
}
