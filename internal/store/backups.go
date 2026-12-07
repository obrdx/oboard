package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

const controllerBackupSecretsSetting = "controller_backup_secret_config"

func (s *Store) CreateControllerBackup(ctx context.Context, v *model.ControllerBackup) error {
	ts := now()
	if v.ID == "" {
		return errors.New("backup id is required")
	}
	_, err := s.db.ExecContext(ctx, `insert into controller_backups(id,name,origin,local_path,local_status,remote_key,remote_target,remote_status,remote_error,size_bytes,source_version,format_version,protected,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, v.ID, v.Name, v.Origin, v.LocalPath, v.LocalStatus, v.RemoteKey, v.RemoteTarget, v.RemoteStatus, v.RemoteError, v.SizeBytes, v.SourceVersion, v.FormatVersion, boolInt(v.Protected), ts, ts)
	if err != nil {
		return err
	}
	v.CreatedAt, v.UpdatedAt = parseTime(ts), parseTime(ts)
	return nil
}

func (s *Store) ListControllerBackups(ctx context.Context) ([]model.ControllerBackup, error) {
	rows, err := s.db.QueryContext(ctx, `select id,name,origin,local_path,local_status,remote_key,remote_target,remote_status,remote_error,size_bytes,source_version,format_version,protected,created_at,updated_at from controller_backups order by created_at desc,id desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []model.ControllerBackup{}
	for rows.Next() {
		var v model.ControllerBackup
		var protected int
		var createdAt, updatedAt string
		if err := rows.Scan(&v.ID, &v.Name, &v.Origin, &v.LocalPath, &v.LocalStatus, &v.RemoteKey, &v.RemoteTarget, &v.RemoteStatus, &v.RemoteError, &v.SizeBytes, &v.SourceVersion, &v.FormatVersion, &protected, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		v.Protected = protected == 1
		v.CreatedAt, v.UpdatedAt = parseTime(createdAt), parseTime(updatedAt)
		items = append(items, v)
	}
	return items, rows.Err()
}

func (s *Store) GetControllerBackup(ctx context.Context, id string) (*model.ControllerBackup, error) {
	var v model.ControllerBackup
	var protected int
	var createdAt, updatedAt string
	err := s.db.QueryRowContext(ctx, `select id,name,origin,local_path,local_status,remote_key,remote_target,remote_status,remote_error,size_bytes,source_version,format_version,protected,created_at,updated_at from controller_backups where id=?`, id).Scan(&v.ID, &v.Name, &v.Origin, &v.LocalPath, &v.LocalStatus, &v.RemoteKey, &v.RemoteTarget, &v.RemoteStatus, &v.RemoteError, &v.SizeBytes, &v.SourceVersion, &v.FormatVersion, &protected, &createdAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	v.Protected = protected == 1
	v.CreatedAt, v.UpdatedAt = parseTime(createdAt), parseTime(updatedAt)
	return &v, nil
}

func (s *Store) UpdateControllerBackupRemote(ctx context.Context, id, key, target, status, message string) error {
	_, err := s.db.ExecContext(ctx, `update controller_backups set remote_key=?,remote_target=?,remote_status=?,remote_error=?,updated_at=? where id=?`, key, target, status, message, now(), id)
	return err
}

func (s *Store) UpdateControllerBackupLocal(ctx context.Context, id, localPath, status string, size int64) error {
	_, err := s.db.ExecContext(ctx, `update controller_backups set local_path=?,local_status=?,size_bytes=?,updated_at=? where id=?`, localPath, status, size, now(), id)
	return err
}

func (s *Store) CompleteControllerBackup(ctx context.Context, id, name, localPath string, size int64, sourceVersion string, formatVersion int) error {
	_, err := s.db.ExecContext(ctx, `update controller_backups set name=?,local_path=?,local_status=?,size_bytes=?,source_version=?,format_version=?,updated_at=? where id=?`, name, localPath, "available", size, sourceVersion, formatVersion, now(), id)
	return err
}

func (s *Store) ExpireControllerBackupLocal(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `update controller_backups set local_path='',local_status='expired',updated_at=? where id=?`, now(), id)
	return err
}

func (s *Store) ExpireControllerBackupRemote(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `update controller_backups set remote_status='expired',remote_error='',updated_at=? where id=?`, now(), id)
	return err
}

func (s *Store) DeleteControllerBackup(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `delete from controller_backups where id=?`, id)
	return err
}

func (s *Store) RewrapEncryptedSecrets(ctx context.Context, sourceSecret, targetSecret string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := rewrapColumn(ctx, tx, `select id,config_encrypted from dns_credentials where config_encrypted<>''`, `update dns_credentials set config_encrypted=?,updated_at=? where id=?`, sourceSecret, targetSecret, "dns-credential"); err != nil {
		return err
	}
	if err := rewrapColumn(ctx, tx, `select id,private_key_encrypted from certificates where private_key_encrypted<>''`, `update certificates set private_key_encrypted=?,updated_at=? where id=?`, sourceSecret, targetSecret, "certificate-private-key"); err != nil {
		return err
	}
	if err := rewrapColumn(ctx, tx, `select id,eab_hmac_key_encrypted from certificates where eab_hmac_key_encrypted<>''`, `update certificates set eab_hmac_key_encrypted=?,updated_at=? where id=?`, sourceSecret, targetSecret, "certificate-eab-hmac-key"); err != nil {
		return err
	}
	if err := rewrapColumn(ctx, tx, `select id,hmac_key_encrypted from google_eab_credentials where hmac_key_encrypted<>''`, `update google_eab_credentials set hmac_key_encrypted=?,updated_at=? where id=?`, sourceSecret, targetSecret, "google-eab-hmac-key"); err != nil {
		return err
	}
	if err := rewrapColumn(ctx, tx, `select id,signing_secret_encrypted from subscription_relays where signing_secret_encrypted<>''`, `update subscription_relays set signing_secret_encrypted=?,updated_at=? where id=?`, sourceSecret, targetSecret, "subscription-relay-signing-secret"); err != nil {
		return err
	}
	if err := rewrapColumn(ctx, tx, `select id,token_encrypted from interconnect_networks where token_encrypted<>''`, `update interconnect_networks set token_encrypted=?,updated_at=? where id=?`, sourceSecret, targetSecret, "interconnect-network-token"); err != nil {
		return err
	}
	// After restoring a database snapshot, require fresh host identity
	// verification from each Agent before treating cloned Mesh registrations as
	// verified/online.
	if _, err := tx.ExecContext(ctx, `update server_mesh_members set connection_state=?,route_verified=0,dns_verified=0,last_reported_at=null,updated_at=? where activation_state<>?`, model.MeshConnectionUnknown, now(), model.MeshActivationInactive); err != nil {
		return err
	}
	if err := rewrapPluginSecrets(ctx, tx, sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapProxyCredentials(ctx, tx, sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapUserTOTPSecrets(ctx, tx, sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapAIProviderCredentials(ctx, tx, sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapNodeWorkspaceSecrets(ctx, tx, sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapSettingSecret(ctx, tx, "ip_data_provider_keys", sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapSettingSecretWithPurpose(ctx, tx, "telegram_bot_config", "telegram-bot-config", sourceSecret, targetSecret); err != nil {
		return err
	}
	if err := rewrapSettingSecret(ctx, tx, controllerBackupSecretsSetting, sourceSecret, targetSecret); err != nil {
		return err
	}
	// Ephemeral encrypted artifacts (login challenges, one-time external actions,
	// and sealed automation inputs) cannot remain valid across a secret change.
	for _, stmt := range []string{
		`delete from auth_challenges`,
		`delete from automation_external_actions`,
		`delete from automation_secret_inputs`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `update users set session_version=session_version+1`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.settingsRevision.Add(1)
	return nil
}

func rewrapColumn(ctx context.Context, tx *sql.Tx, selectSQL, updateSQL, sourceSecret, targetSecret, purpose string) error {
	rows, err := tx.QueryContext(ctx, selectSQL)
	if err != nil {
		return err
	}
	type item struct {
		id    int64
		value string
	}
	var items []item
	for rows.Next() {
		var row item
		if err := rows.Scan(&row.id, &row.value); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, row)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	ts := now()
	for _, row := range items {
		plain, err := security.DecryptSecret(sourceSecret, purpose, row.value)
		if err != nil {
			return fmt.Errorf("restore protected data: %w", err)
		}
		wrapped, err := security.EncryptSecret(targetSecret, purpose, plain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, updateSQL, wrapped, ts, row.id); err != nil {
			return err
		}
	}
	return nil
}

func rewrapUserTOTPSecrets(ctx context.Context, tx *sql.Tx, sourceSecret, targetSecret string) error {
	rows, err := tx.QueryContext(ctx, `select user_id,totp_secret_encrypted from user_authentication where totp_secret_encrypted<>''`)
	if err != nil {
		return err
	}
	type item struct {
		userID int64
		value  string
	}
	var items []item
	for rows.Next() {
		var row item
		if err := rows.Scan(&row.userID, &row.value); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, row)
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	ts := now()
	for _, row := range items {
		purpose := fmt.Sprintf("user-totp:%d", row.userID)
		plain, err := security.DecryptSecret(sourceSecret, purpose, row.value)
		if err != nil {
			return fmt.Errorf("restore user totp secret: %w", err)
		}
		wrapped, err := security.EncryptSecret(targetSecret, purpose, plain)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `update user_authentication set totp_secret_encrypted=?,updated_at=? where user_id=?`, wrapped, ts, row.userID); err != nil {
			return err
		}
	}
	return nil
}

func rewrapAIProviderCredentials(ctx context.Context, tx *sql.Tx, sourceSecret, targetSecret string) error {
	for _, target := range []struct {
		selectSQL     string
		updateSQL     string
		purposePrefix string
		label         string
	}{
		{
			selectSQL:     `select id,credential_encrypted from ai_provider_endpoints where credential_encrypted<>''`,
			updateSQL:     `update ai_provider_endpoints set credential_encrypted=?,updated_at=? where id=?`,
			purposePrefix: "ai-provider-endpoint-credential:",
			label:         "ai provider endpoint credential",
		},
		{
			selectSQL:     `select id,credential_encrypted from ai_providers where credential_encrypted<>''`,
			updateSQL:     `update ai_providers set credential_encrypted=?,updated_at=? where id=?`,
			purposePrefix: "ai-provider-credential:",
			label:         "ai provider credential",
		},
	} {
		rows, err := tx.QueryContext(ctx, target.selectSQL)
		if err != nil {
			return err
		}
		type item struct {
			id    string
			value string
		}
		var items []item
		for rows.Next() {
			var row item
			if err := rows.Scan(&row.id, &row.value); err != nil {
				_ = rows.Close()
				return err
			}
			items = append(items, row)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return err
		}
		ts := now()
		for _, row := range items {
			purpose := target.purposePrefix + row.id
			plain, err := security.DecryptSecret(sourceSecret, purpose, row.value)
			if err != nil {
				return fmt.Errorf("restore %s: %w", target.label, err)
			}
			wrapped, err := security.EncryptSecret(targetSecret, purpose, plain)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, target.updateSQL, wrapped, ts, row.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewrapNodeWorkspaceSecrets(ctx context.Context, tx *sql.Tx, sourceSecret, targetSecret string) error {
	for _, target := range []struct {
		selectSQL     string
		updateSQL     string
		purposeFormat string
		label         string
	}{
		{
			selectSQL:     `select id,user_id,url_fingerprint,url_encrypted from node_sources where url_encrypted<>''`,
			updateSQL:     `update node_sources set url_encrypted=?,updated_at=? where id=?`,
			purposeFormat: "node-source-url:%d:%s",
			label:         "node source url",
		},
		{
			selectSQL:     `select id,user_id,fingerprint,config_encrypted from imported_nodes where config_encrypted<>''`,
			updateSQL:     `update imported_nodes set config_encrypted=?,updated_at=? where id=?`,
			purposeFormat: "private-node:%d:%s",
			label:         "imported node config",
		},
	} {
		rows, err := tx.QueryContext(ctx, target.selectSQL)
		if err != nil {
			return err
		}
		type item struct {
			id          int64
			userID      int64
			fingerprint string
			value       string
		}
		var items []item
		for rows.Next() {
			var row item
			if err := rows.Scan(&row.id, &row.userID, &row.fingerprint, &row.value); err != nil {
				_ = rows.Close()
				return err
			}
			items = append(items, row)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return err
		}
		ts := now()
		for _, row := range items {
			purpose := fmt.Sprintf(target.purposeFormat, row.userID, row.fingerprint)
			plain, err := security.DecryptSecret(sourceSecret, purpose, row.value)
			if err != nil {
				return fmt.Errorf("restore %s: %w", target.label, err)
			}
			wrapped, err := security.EncryptSecret(targetSecret, purpose, plain)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, target.updateSQL, wrapped, ts, row.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewrapSettingSecret(ctx context.Context, tx *sql.Tx, key, sourceSecret, targetSecret string) error {
	return rewrapSettingSecretWithPurpose(ctx, tx, key, key, sourceSecret, targetSecret)
}

func rewrapSettingSecretWithPurpose(ctx context.Context, tx *sql.Tx, key, purpose, sourceSecret, targetSecret string) error {
	var wrapped string
	err := tx.QueryRowContext(ctx, `select value from app_settings where key=?`, key).Scan(&wrapped)
	if errors.Is(err, sql.ErrNoRows) || err == nil && wrapped == "" {
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := security.DecryptSecret(sourceSecret, purpose, wrapped)
	if err != nil {
		return fmt.Errorf("restore %s: %w", key, err)
	}
	if wrapped, err = security.EncryptSecret(targetSecret, purpose, plain); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `update app_settings set value=?,updated_at=? where key=?`, wrapped, now(), key)
	return err
}
