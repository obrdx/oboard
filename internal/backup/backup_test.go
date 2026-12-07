package backup

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

type fixedRemoteResolver struct {
	addrs []net.IPAddr
	err   error
}

func (r fixedRemoteResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.addrs, r.err
}

type recordingRemoteDialer struct {
	called bool
}

func (d *recordingRemoteDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.called = true
	return nil, errors.New("unexpected dial")
}

func TestBackupDestinationRejectsPrivateHTTPS(t *testing.T) {
	for _, endpoint := range []string{
		"https://127.0.0.1",
		"https://169.254.169.254",
		"https://10.0.0.1",
		"https://[fd00::1]",
	} {
		destination := Destination{Provider: "webdav", Endpoint: endpoint, Enabled: true}
		if err := ValidateDestination(destination); err == nil {
			t.Fatalf("ValidateDestination(%q) accepted a private address", endpoint)
		}
	}
	publicDestination := Destination{Provider: "webdav", Endpoint: "https://backup.example", Enabled: true}
	resolver := fixedRemoteResolver{addrs: []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}}
	if err := validateDestinationWithResolver(publicDestination, resolver); err != nil {
		t.Fatalf("public destination rejected: %v", err)
	}
}

func TestBackupTransportRevalidatesResolvedAddress(t *testing.T) {
	dialer := &recordingRemoteDialer{}
	resolver := fixedRemoteResolver{addrs: []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}}
	transport := newRemoteTransport(resolver, dialer, false)
	if _, err := transport.DialContext(context.Background(), "tcp", "backup.example:443"); err == nil {
		t.Fatal("backup transport accepted a private resolved address")
	}
	if dialer.called {
		t.Fatal("backup transport dialed a blocked address")
	}
}

func TestEncryptedBackupRestoresDataAndRewrapsSecrets(t *testing.T) {
	root := t.TempDir()
	sourceDBPath := filepath.Join(root, "source.sqlite")
	source, err := store.Open(sourceDBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	ctx := context.Background()
	if err := source.SetSetting(ctx, "backup-value", "present"); err != nil {
		t.Fatal(err)
	}
	sourceSecret := "source-secret-with-at-least-thirty-two-characters"
	targetSecret := "target-secret-with-at-least-thirty-two-characters"
	wrapped, err := security.EncryptSecret(sourceSecret, "dns-credential", `{"token":"secret"}`)
	if err != nil {
		t.Fatal(err)
	}
	credential := &model.DNSCredential{Name: "backup", Provider: "cloudflare", ConfigEncrypted: wrapped, Enabled: true}
	if err := source.CreateDNSCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	user := &model.User{Username: "restore-plugin", PasswordHash: "test", Role: model.RoleAdmin, Status: "active", ProxyUUID: "restore-plugin-uuid", ProxyPassword: "test"}
	must(source.CreateUser(ctx, user))
	installation := model.PluginInstallation{PluginKey: "acme.restore-check", Name: "restore plugin", PublisherIdentity: model.PluginPublisherLocal}
	pkg := model.PluginPackage{PluginKey: installation.PluginKey, Version: "1.0.0", SHA256: strings.Repeat("a", 64), ManifestJSON: json.RawMessage(`{}`), Source: "function main(){}", PublisherIdentity: model.PluginPublisherLocal, SignatureState: model.PluginSignatureUnsigned, SourceKind: model.PluginSourceUpload}
	instance, err := source.InstallPluginPackage(ctx, &installation, &pkg, "default")
	must(err)
	_, err = source.SetPluginGrant(ctx, model.PluginGrant{InstanceID: instance.ID, PackageID: pkg.ID, GrantJSON: json.RawMessage(`{"capabilities":{"state.read":{}}}`), ApprovedByUserID: user.ID}, 0)
	must(err)
	pluginSecret, err := security.EncryptSecret(sourceSecret, "plugin-secret", "plugin-test-secret")
	must(err)
	must(source.SetPluginSecret(ctx, instance.ID, "API_TOKEN", pluginSecret))
	run := model.PluginRun{UUID: "prun_restore", InstallationID: installation.ID, InstanceID: instance.ID, PackageID: pkg.ID, PluginKey: installation.PluginKey, PluginVersion: "1.0.0", Trigger: model.PluginTriggerManual, IdempotencyKey: "restore-run", RecoveryGeneration: 1}
	_, err = source.CreatePluginRun(ctx, &run)
	must(err)
	must(source.SetSettings(ctx, map[string]string{model.PluginSettingEnabled: "true"}))
	backupSettingsPlain := `{"recovery_password":"backup-password","remote":{"access_key":"access","secret_key":"secret"}}`
	backupSettingsWrapped, err := security.EncryptSecret(sourceSecret, "controller_backup_secret_config", backupSettingsPlain)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.SetSetting(ctx, "controller_backup_secret_config", backupSettingsWrapped); err != nil {
		t.Fatal(err)
	}
	acmeHome := filepath.Join(root, "acme")
	if err := os.MkdirAll(acmeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acmeHome, "account.conf"), []byte("account"), 0o600); err != nil {
		t.Fatal(err)
	}
	backupRoot := filepath.Join(root, "backups")
	manager, err := New(Config{Root: backupRoot, DatabasePath: sourceDBPath, HistoryDatabasePath: source.HistoryPath(), ACMEHome: acmeHome, MasterSecret: sourceSecret, SourceVersion: "1.2.3", Snapshot: func(ctx context.Context, dest string) error {
		return source.Backup(ctx, dest, store.BackupOptions{})
	}, HistorySnapshot: func(ctx context.Context, dest string) error {
		return source.BackupHistory(ctx, dest, store.BackupOptions{})
	}})
	if err != nil {
		t.Fatal(err)
	}
	created, err := manager.Create(ctx, "recovery-password")
	if err != nil {
		t.Fatal(err)
	}
	requestedID, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	createdWithID, err := manager.CreateWithID(ctx, "recovery-password", requestedID)
	if err != nil {
		t.Fatal(err)
	}
	if createdWithID.Manifest.ID != requestedID {
		t.Fatalf("backup id = %q, want %q", createdWithID.Manifest.ID, requestedID)
	}
	if _, err := manager.Validate(created.Path, "wrong-password"); err == nil {
		t.Fatal("backup accepted an incorrect password")
	}
	inspection, err := manager.Inspect(created.Path)
	if err != nil || inspection.Manifest.ID != created.Manifest.ID {
		t.Fatalf("inspection = %#v, err=%v", inspection, err)
	}
	manager.config.MasterSecret = ""
	if _, err := manager.StageRestore(ctx, created.Path, "recovery-password", "1.2.3"); err == nil {
		t.Fatal("restore accepted an empty target encryption secret")
	}
	manager.config.MasterSecret = targetSecret
	staged, err := manager.StageRestore(ctx, created.Path, "recovery-password", "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	restored, err := store.Open(filepath.Join(staged.StageRoot, "database.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if _, err := restored.GetPluginGrant(ctx, instance.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("restore preserved a plugin grant: %v", err)
	}
	restoredInstance, err := restored.GetPluginInstance(ctx, instance.ID)
	if err != nil || !restoredInstance.PermissionReviewRequired {
		t.Fatalf("restored instance must require a fresh permission review: %+v %v", restoredInstance, err)
	}
	restoredRun, err := restored.GetPluginRun(ctx, run.ID)
	if err != nil || restoredRun.Status != model.PluginRunCancelled {
		t.Fatalf("restored plugin run must be cancelled: %+v %v", restoredRun, err)
	}
	encryptedPluginSecret, err := restored.GetPluginSecretEncrypted(ctx, instance.ID, "API_TOKEN")
	must(err)
	if plain, err := security.DecryptSecret(targetSecret, "plugin-secret", encryptedPluginSecret); err != nil || plain != "plugin-test-secret" {
		t.Fatalf("plugin secret was not re-encrypted for the target installation: %v", err)
	}
	pluginSettings, err := restored.ListSettings(ctx)
	if err != nil || pluginSettings[model.PluginSettingEnabled] != "false" || pluginSettings[model.PluginSettingSchedulerPaused] != "true" {
		t.Fatalf("restore must disable plugin execution and pause scheduling: %v %v", pluginSettings, err)
	}
	settings, err := restored.ListSettings(ctx)
	if err != nil || settings["backup-value"] != "present" {
		t.Fatalf("restored settings = %#v, err=%v", settings, err)
	}
	restoredCredential, err := restored.GetDNSCredential(ctx, credential.ID)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := security.DecryptSecret(targetSecret, "dns-credential", restoredCredential.ConfigEncrypted)
	if err != nil || plain != `{"token":"secret"}` {
		t.Fatalf("rewrapped credential = %q, err=%v", plain, err)
	}
	restoredSettings, err := restored.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	restoredBackupSettings, err := security.DecryptSecret(targetSecret, "controller_backup_secret_config", restoredSettings["controller_backup_secret_config"])
	if err != nil || restoredBackupSettings != backupSettingsPlain {
		t.Fatalf("rewrapped backup settings = %q, err=%v", restoredBackupSettings, err)
	}
	if _, err := os.Stat(filepath.Join(staged.StageRoot, "acme", "account.conf")); err != nil {
		t.Fatal(err)
	}
	if err := ApplyPendingRestore(Config{Root: backupRoot, DatabasePath: filepath.Join(root, "target.sqlite"), ACMEHome: filepath.Join(root, "target-acme")}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "target-acme", "account.conf")); err != nil {
		t.Fatal(err)
	}
}

func TestManagerRemovesZeroByteBackups(t *testing.T) {
	root := t.TempDir()
	manager, err := New(Config{Root: filepath.Join(root, "backups"), DatabasePath: filepath.Join(root, "database.sqlite"), MasterSecret: "manager-secret-with-at-least-thirty-two-characters", Snapshot: func(context.Context, string) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	zero := filepath.Join(manager.config.Root, "oboard-backup-zero.obk")
	if err := os.WriteFile(zero, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	valid := filepath.Join(manager.config.Root, "oboard-backup-valid.obk")
	if err := os.WriteFile(valid, []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(manager.config.Root, "notes.txt")
	if err := os.WriteFile(unrelated, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := manager.RemoveZeroByteBackups()
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != filepath.Base(zero) {
		t.Fatalf("removed zero-byte backups = %#v", removed)
	}
	if _, err := os.Stat(zero); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("zero-byte backup was not removed: %v", err)
	}
	if _, err := os.Stat(valid); err != nil {
		t.Fatalf("valid backup was removed: %v", err)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("unrelated file was removed: %v", err)
	}
}

func TestManagerLocalFilesStayWithinRoot(t *testing.T) {
	root := t.TempDir()
	manager := &Manager{config: Config{Root: filepath.Join(root, "backups")}}
	if err := os.MkdirAll(manager.config.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.obk")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if manager.ContainsLocal(outside) {
		t.Fatal("outside file was accepted")
	}
	if _, err := manager.OpenLocal(outside); err == nil {
		t.Fatal("outside file was opened")
	}
	if err := manager.RemoveLocal(outside); err == nil {
		t.Fatal("outside file was removed")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.CreateLocal("../escape.obk"); err == nil {
		t.Fatal("escaping file name was accepted")
	}
	link := filepath.Join(manager.config.Root, "outside-link.obk")
	if err := os.Symlink(outside, link); err == nil {
		if _, err := manager.OpenLocal(link); err == nil {
			t.Fatal("escaping symbolic link was opened")
		}
	}
}

func TestWebDAVUploadAndDelete(t *testing.T) {
	var put, downloaded, deleted bool
	var stored []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != "user" || password != "password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case "MKCOL":
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			put = true
			stored, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			downloaded = true
			_, _ = w.Write(stored)
		case http.MethodDelete:
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "backup.obk")
	if err := os.WriteFile(path, []byte("backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	destination := Destination{Provider: "webdav", Endpoint: server.URL + "/backup", Prefix: "oboard", Enabled: true}
	secrets := RemoteSecrets{Username: "user", Password: "password"}
	if err := TestDestination(context.Background(), nil, destination, secrets); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Upload(context.Background(), nil, destination, secrets, "oboard/backup.obk", source); err != nil {
		_ = source.Close()
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	downloadedPath := filepath.Join(t.TempDir(), "downloaded.obk")
	output, err := os.OpenFile(downloadedPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Download(context.Background(), nil, destination, secrets, "oboard/backup.obk", output); err != nil {
		_ = output.Close()
		t.Fatal(err)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(downloadedPath)
	if err != nil || string(contents) != "backup" {
		t.Fatalf("downloaded backup = %q, err=%v", contents, err)
	}
	if err := Delete(context.Background(), nil, destination, secrets, "oboard/backup.obk"); err != nil {
		t.Fatal(err)
	}
	if !put || !downloaded || !deleted {
		t.Fatalf("put=%v downloaded=%v deleted=%v", put, downloaded, deleted)
	}
}

func TestBackupVersionCompatibility(t *testing.T) {
	tests := []struct {
		source string
		target string
		ok     bool
	}{
		{source: "1.2.3", target: "1.2.3", ok: true},
		{source: "1.2.3", target: "1.3.0", ok: true},
		{source: "1.2.3", target: "2.0.0", ok: true},
		{source: "2.0.0", target: "1.9.9", ok: false},
		{source: "1.2.3-rc.1", target: "1.2.3", ok: true},
		{source: "1.2.3", target: "1.2.3-rc.1", ok: false},
		{source: "1.2.3-rc.2", target: "1.2.3-rc.10", ok: true},
		{source: "dev", target: "dev", ok: true},
		{source: "dev", target: "1.2.3", ok: false},
		{source: "9.9.9", target: "dev", ok: true},
	}
	for _, test := range tests {
		if got := CheckCompatibility(test.source, test.target) == nil; got != test.ok {
			t.Errorf("CheckCompatibility(%q, %q) = %v, want %v", test.source, test.target, got, test.ok)
		}
	}
}

func TestS3CompatibleUploadDownloadAndDelete(t *testing.T) {
	objects := map[string][]byte{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=access/") || r.Header.Get("x-amz-content-sha256") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodPut:
			objects[r.URL.Path], _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			value, exists := objects[r.URL.Path]
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(value)
		case http.MethodDelete:
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	destination := Destination{Provider: "s3", Endpoint: server.URL, Bucket: "backups", Prefix: "oboard", Region: "us-east-1", ForcePathStyle: true, Enabled: true}
	secrets := RemoteSecrets{AccessKey: "access", SecretKey: "secret"}
	if err := TestDestination(context.Background(), nil, destination, secrets); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "source.obk")
	if err := os.WriteFile(source, []byte("s3-backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := ObjectKey(destination, "source.obk")
	input, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := Upload(context.Background(), nil, destination, secrets, key, input); err != nil {
		_ = input.Close()
		t.Fatal(err)
	}
	if err := input.Close(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "target.obk")
	output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Download(context.Background(), nil, destination, secrets, key, output); err != nil {
		_ = output.Close()
		t.Fatal(err)
	}
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	value, err := os.ReadFile(target)
	if err != nil || string(value) != "s3-backup" {
		t.Fatalf("downloaded S3 backup = %q, err=%v", value, err)
	}
	if err := Delete(context.Background(), nil, destination, secrets, key); err != nil {
		t.Fatal(err)
	}
}

func TestPendingRestoreRollsBackDatabaseWhenACMESwitchFails(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	sourcePath := filepath.Join(root, "source.sqlite")
	source, err := store.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.SetSetting(ctx, "restore-value", "source"); err != nil {
		t.Fatal(err)
	}
	backupRoot := filepath.Join(root, "backups")
	sourceACME := filepath.Join(root, "source-acme")
	if err := os.MkdirAll(sourceACME, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceACME, "account.conf"), []byte("account"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := New(Config{Root: backupRoot, DatabasePath: sourcePath, HistoryDatabasePath: source.HistoryPath(), ACMEHome: sourceACME, MasterSecret: "source-secret-with-at-least-thirty-two-characters", SourceVersion: "1.2.3", Snapshot: func(ctx context.Context, dest string) error {
		return source.Backup(ctx, dest, store.BackupOptions{})
	}, HistorySnapshot: func(ctx context.Context, dest string) error {
		return source.BackupHistory(ctx, dest, store.BackupOptions{})
	}})
	if err != nil {
		t.Fatal(err)
	}
	created, err := manager.Create(ctx, "recovery-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(root, "target.sqlite")
	target, err := store.Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.SetSetting(ctx, "restore-value", "target"); err != nil {
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	manager.config.DatabasePath = targetPath
	manager.config.MasterSecret = "target-secret-with-at-least-thirty-two-characters"
	if _, err := manager.StageRestore(ctx, created.Path, "recovery-password", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	blockedParent := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blockedParent, []byte("blocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ApplyPendingRestore(Config{Root: backupRoot, DatabasePath: targetPath, ACMEHome: filepath.Join(blockedParent, "acme")}); err == nil {
		t.Fatal("restore unexpectedly succeeded")
	}
	reopened, err := store.Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	settings, err := reopened.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if settings["restore-value"] != "target" {
		t.Fatalf("database was not rolled back: %#v", settings)
	}
}

func TestS3MultipartUpload(t *testing.T) {
	previous := s3MultipartMinBytes
	s3MultipartMinBytes = 8
	t.Cleanup(func() { s3MultipartMinBytes = previous })
	var initiated, completed int
	parts := map[string][]byte{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-amz-content-sha256") != unsignedPayload {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
			initiated++
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><UploadId>upload-1</UploadId></InitiateMultipartUploadResult>`)
		case r.Method == http.MethodPut && r.URL.Query().Get("uploadId") == "upload-1":
			body, _ := io.ReadAll(r.Body)
			parts[r.URL.Query().Get("partNumber")] = append([]byte(nil), body...)
			w.Header().Set("ETag", `"etag-`+r.URL.Query().Get("partNumber")+`"`)
		case r.Method == http.MethodPost && r.URL.Query().Get("uploadId") == "upload-1":
			completed++
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "backup.obk")
	payload := bytes.Repeat([]byte("abc"), 10)
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	destination := Destination{Provider: "s3", Endpoint: server.URL, Bucket: "backups", Region: "us-east-1", ForcePathStyle: true, Enabled: true}
	secrets := RemoteSecrets{AccessKey: "access", SecretKey: "secret"}
	if err := Upload(context.Background(), nil, destination, secrets, "backup.obk", file); err != nil {
		t.Fatal(err)
	}
	if initiated != 1 || completed != 1 || len(parts) != 1 || !bytes.Equal(parts["1"], payload) {
		t.Fatalf("initiated=%d completed=%d parts=%v", initiated, completed, parts)
	}
}

func TestCanonicalQueryRFC3986(t *testing.T) {
	values := url.Values{}
	values.Set("uploadId", "abc~123 def/ghi")
	values.Set("partNumber", "1")
	values.Add("a~b", "x~y")
	parsed := &url.URL{RawQuery: values.Encode()}
	got := canonicalQuery(parsed)
	want := "a~b=x~y&partNumber=1&uploadId=abc~123%20def%2Fghi"
	if got != want {
		t.Fatalf("canonicalQuery = %q, want %q", got, want)
	}
}

func TestApplyPendingRestoreRemovesStaleSQLiteSidecars(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	sourcePath := filepath.Join(root, "source.sqlite")
	source, err := store.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.SetSetting(ctx, "restore-sidecar-key", "from-backup"); err != nil {
		t.Fatal(err)
	}
	backupRoot := filepath.Join(root, "backups")
	manager, err := New(Config{
		Root:                backupRoot,
		DatabasePath:        sourcePath,
		HistoryDatabasePath: source.HistoryPath(),
		ACMEHome:            filepath.Join(root, "source-acme"),
		MasterSecret:        "source-secret-with-at-least-thirty-two-characters",
		SourceVersion:       "1.2.3",
		Snapshot: func(ctx context.Context, dest string) error {
			return source.Backup(ctx, dest, store.BackupOptions{})
		},
		HistorySnapshot: func(ctx context.Context, dest string) error {
			return source.BackupHistory(ctx, dest, store.BackupOptions{})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	created, err := manager.Create(ctx, "recovery-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	targetPath := filepath.Join(root, "target.sqlite")
	target, err := store.Open(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	historyPath := target.HistoryPath()
	if err := target.SetSetting(ctx, "restore-sidecar-key", "stale-target"); err != nil {
		t.Fatal(err)
	}
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	// Plant corrupt stale -wal/-shm sidecars on target DB and target history DB.
	for _, sidecar := range []string{targetPath + "-wal", targetPath + "-shm", historyPath + "-wal", historyPath + "-shm"} {
		if err := os.WriteFile(sidecar, []byte("stale-uncheckpointed-wal-garbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	manager.config.DatabasePath = targetPath
	manager.config.HistoryDatabasePath = historyPath
	manager.config.MasterSecret = "target-secret-with-at-least-thirty-two-characters"
	if _, err := manager.StageRestore(ctx, created.Path, "recovery-password", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := ApplyPendingRestore(Config{Root: backupRoot, DatabasePath: targetPath, HistoryDatabasePath: historyPath, ACMEHome: filepath.Join(root, "target-acme")}); err != nil {
		t.Fatalf("ApplyPendingRestore: %v", err)
	}
	for _, sidecar := range []string{targetPath + "-wal", targetPath + "-shm", historyPath + "-wal", historyPath + "-shm"} {
		if _, err := os.Stat(sidecar); !os.IsNotExist(err) {
			t.Fatalf("stale sidecar %s survived restore: %v", sidecar, err)
		}
	}
	reopened, err := store.Open(targetPath)
	if err != nil {
		t.Fatalf("reopen restored DB: %v", err)
	}
	defer reopened.Close()
	settings, err := reopened.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if settings["restore-sidecar-key"] != "from-backup" {
		t.Fatalf("restored value = %q, want from-backup", settings["restore-sidecar-key"])
	}
}
