package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

var ErrDeviceLimitReached = errors.New("user device limit reached")

const userDeviceSelect = `select id,device_id_hash,user_id,name,token_hash,token_prefix,credential_epoch,status,subscription_suspended,proxy_access_state,last_subscription_at,last_proxy_activity_at,revoked_at,subscription_suspended_at,created_at,updated_at from user_devices`

func (s *Store) CreateUserDevice(ctx context.Context, device *model.UserDevice) error {
	if device == nil || strings.TrimSpace(device.ID) == "" || strings.TrimSpace(device.DeviceIDHash) == "" || device.UserID <= 0 || strings.TrimSpace(device.Name) == "" || strings.TrimSpace(device.TokenHash) == "" {
		return errors.New("invalid user device")
	}
	if device.CredentialEpoch <= 0 {
		device.CredentialEpoch = 1
	}
	device.Status = "active"
	device.ProxyAccessState = "active"
	ts := now()
	res, err := s.db.ExecContext(ctx, `insert into user_devices(id,device_id_hash,user_id,name,token_hash,token_prefix,credential_epoch,status,subscription_suspended,proxy_access_state,created_at,updated_at)
		select ?,?,u.id,?,?,?,?,?,0,?,?,? from users u where u.id=? and u.status='active' and (coalesce(u.device_limit,0)<=0 or (select count(*) from user_devices d where d.user_id=u.id and d.status='active')<u.device_limit)`,
		device.ID, device.DeviceIDHash, strings.TrimSpace(device.Name), device.TokenHash, device.TokenPrefix, device.CredentialEpoch, device.Status, device.ProxyAccessState, ts, ts, device.UserID)
	if err != nil {
		return err
	}
	count, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		var exists int
		if err := s.db.QueryRowContext(ctx, `select count(*) from users where id=? and status='active'`, device.UserID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return sql.ErrNoRows
		}
		return ErrDeviceLimitReached
	}
	device.CreatedAt = parseTime(ts)
	device.UpdatedAt = device.CreatedAt
	return nil
}

func (s *Store) ListUserDevices(ctx context.Context, userID int64) ([]model.UserDevice, error) {
	rows, err := s.db.QueryContext(ctx, userDeviceSelect+` where user_id=? order by created_at,id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanUserDevices(rows)
}

func (s *Store) ListAllUserDevices(ctx context.Context) ([]model.UserDevice, error) {
	rows, err := s.db.QueryContext(ctx, userDeviceSelect+` order by user_id,created_at,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanUserDevices(rows)
}

func (s *Store) ListActiveUserDevices(ctx context.Context) ([]model.UserDevice, error) {
	rows, err := s.db.QueryContext(ctx, userDeviceSelect+` where status='active' order by user_id,created_at,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanUserDevices(rows)
}

func (s *Store) GetUserDevice(ctx context.Context, userID int64, deviceID string) (*model.UserDevice, error) {
	return scanUserDevice(s.db.QueryRowContext(ctx, userDeviceSelect+` where user_id=? and id=?`, userID, deviceID))
}

func (s *Store) RevokeUserDevice(ctx context.Context, userID int64, deviceID string) (*model.UserDevice, error) {
	ts := now()
	res, err := s.db.ExecContext(ctx, `update user_devices set status='revoked',subscription_suspended=1,proxy_access_state='reject_new',revoked_at=?,subscription_suspended_at=coalesce(subscription_suspended_at,?),updated_at=? where user_id=? and id=?`, ts, ts, ts, userID, deviceID)
	if err != nil {
		return nil, err
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) SetUserDeviceSubscriptionSuspended(ctx context.Context, userID int64, deviceID string, suspended bool) (*model.UserDevice, error) {
	var at any
	if suspended {
		at = now()
	}
	res, err := s.db.ExecContext(ctx, `update user_devices set subscription_suspended=?,subscription_suspended_at=?,updated_at=? where user_id=? and id=? and status='active'`, boolInt(suspended), at, now(), userID, deviceID)
	if err != nil {
		return nil, err
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) SetUserDeviceProxyAccessState(ctx context.Context, userID int64, deviceID, state string) (*model.UserDevice, error) {
	state = strings.ToLower(strings.TrimSpace(state))
	if state != "active" && state != "reject_new" {
		return nil, errors.New("invalid device proxy access state")
	}
	res, err := s.db.ExecContext(ctx, `update user_devices set proxy_access_state=?,updated_at=? where user_id=? and id=? and status='active'`, state, now(), userID, deviceID)
	if err != nil {
		return nil, err
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		if err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return s.GetUserDevice(ctx, userID, deviceID)
}

func (s *Store) MarkUserDeviceProxyActivity(ctx context.Context, deviceIDHash string, at time.Time) error {
	if strings.TrimSpace(deviceIDHash) == "" {
		return nil
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `update user_devices set last_proxy_activity_at=?,updated_at=? where device_id_hash=?`, at.UTC().Format(time.RFC3339Nano), now(), deviceIDHash)
	return err
}

// MarkUserDevicesProxyActivity bulk-updates device proxy activity for a
// report batch. Values are keyed by device_id_hash and only the latest
// activity time per device is written, replacing the per-report UPDATE loop.
func (s *Store) MarkUserDevicesProxyActivity(ctx context.Context, activity map[string]time.Time) error {
	hashes := make([]string, 0, len(activity))
	for hash := range activity {
		hashes = append(hashes, hash)
	}
	sort.Strings(hashes)
	if len(hashes) == 0 {
		return nil
	}
	// One statement covers every device of the batch instead of one UPDATE
	// per report.
	query := `update user_devices set last_proxy_activity_at=case device_id_hash`
	args := []any{}
	for _, hash := range hashes {
		query += ` when ? then ?`
		args = append(args, hash, activity[hash].UTC().Format(time.RFC3339Nano))
	}
	query += ` end, updated_at=? where device_id_hash in (` + inClause(len(hashes)) + `)`
	args = append(args, now())
	for _, hash := range hashes {
		args = append(args, hash)
	}
	_, err := s.db.ExecContext(ctx, query, args...)
	return err
}

type userDeviceScanner interface {
	Scan(...any) error
}

func scanUserDevice(scanner userDeviceScanner) (*model.UserDevice, error) {
	var item model.UserDevice
	var suspended int
	var lastSubscription, lastProxy, revoked, suspendedAt sql.NullString
	var created, updated string
	if err := scanner.Scan(&item.ID, &item.DeviceIDHash, &item.UserID, &item.Name, &item.TokenHash, &item.TokenPrefix, &item.CredentialEpoch, &item.Status, &suspended, &item.ProxyAccessState, &lastSubscription, &lastProxy, &revoked, &suspendedAt, &created, &updated); err != nil {
		return nil, err
	}
	item.SubscriptionSuspended = suspended != 0
	item.LastSubscriptionAt = parseNullTime(lastSubscription)
	item.LastProxyActivityAt = parseNullTime(lastProxy)
	item.RevokedAt = parseNullTime(revoked)
	item.SubscriptionSuspendedAt = parseNullTime(suspendedAt)
	item.CreatedAt = parseTime(created)
	item.UpdatedAt = parseTime(updated)
	return &item, nil
}

func scanUserDevices(rows *sql.Rows) ([]model.UserDevice, error) {
	out := []model.UserDevice{}
	for rows.Next() {
		item, err := scanUserDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	return out, rows.Err()
}
