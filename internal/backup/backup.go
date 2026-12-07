package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/pgzip"
	"github.com/metacubex/age"

	"github.com/OboardProject/oboard/internal/store"
)

const (
	FormatVersion    = 2
	maxArchiveBytes  = int64(8 << 30)
	maxPayloadBytes  = int64(6 << 30)
	maxArchiveFiles  = 10000
	tarBlockSize     = 512
	pendingFileName  = "pending-restore.json"
	manifestFileName = "manifest.json"
	payloadFileName  = "payload.age"
)

type SnapshotFunc func(context.Context, string) error

type Config struct {
	Root                string
	DatabasePath        string
	HistoryDatabasePath string
	ACMEHome            string
	MasterSecret        string
	SourceVersion       string
	Snapshot            SnapshotFunc
	HistorySnapshot     SnapshotFunc
}

type Manager struct {
	config Config
	spaceProbe func(string) (backupVolume, error)
}

type Manifest struct {
	FormatVersion int                `json:"format_version"`
	ID            string             `json:"id"`
	CreatedAt     string             `json:"created_at"`
	SourceVersion string             `json:"source_version"`
	PayloadSHA256 string             `json:"payload_sha256"`
	PayloadSize   int64              `json:"payload_size"`
	Databases     []DatabaseManifest `json:"databases,omitempty"`
	Consistency   string             `json:"consistency,omitempty"`
}

type DatabaseManifest struct {
	Role          string `json:"role"`
	Filename      string `json:"filename"`
	SnapshotAt    string `json:"snapshot_at"`
	SchemaVersion int    `json:"schema_version"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
}

type Created struct {
	Manifest Manifest
	Path     string
	Size     int64
}

// ArchiveProgress is reported while a backup is copied, compacted, and sealed.
type ArchiveProgress struct {
	Phase   string
	Percent float64
}

type archiveProgressKey struct{}

// WithArchiveProgress returns a context that receives archive phase updates.
func WithArchiveProgress(ctx context.Context, progress func(ArchiveProgress)) context.Context {
	if progress == nil {
		return ctx
	}
	return context.WithValue(ctx, archiveProgressKey{}, progress)
}

// ReportProgress delivers a phase update when the context carries a reporter.
func ReportProgress(ctx context.Context, phase string, percent float64) {
	fn, _ := ctx.Value(archiveProgressKey{}).(func(ArchiveProgress))
	if fn == nil {
		return
	}
	if percent < 0 {
		percent = 0
	}
	if percent > 100 {
		percent = 100
	}
	fn(ArchiveProgress{Phase: phase, Percent: percent})
}

type Inspection struct {
	Manifest Manifest `json:"manifest"`
}

type StagedRestore struct {
	Manifest  Manifest
	StageRoot string
}

type pendingRestore struct {
	ID              string `json:"id"`
	StageRoot       string `json:"stage_root"`
	Database        string `json:"database"`
	HistoryDatabase string `json:"history_database"`
	ACME            string `json:"acme"`
}

func New(config Config) (*Manager, error) {
	config.Root = strings.TrimSpace(config.Root)
	config.DatabasePath = strings.TrimSpace(config.DatabasePath)
	config.HistoryDatabasePath = strings.TrimSpace(config.HistoryDatabasePath)
	if config.HistoryDatabasePath == "" {
		config.HistoryDatabasePath = store.HistoryPathFor(config.DatabasePath)
	}
	if config.Root == "" || config.DatabasePath == "" || strings.TrimSpace(config.MasterSecret) == "" || config.Snapshot == nil {
		return nil, errors.New("主控备份配置不完整")
	}
	if err := os.MkdirAll(config.Root, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(config.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := root.Chmod(".", 0o700); err != nil {
		return nil, err
	}
	return &Manager{config: config}, nil
}

func (m *Manager) Root() string { return m.config.Root }

func (m *Manager) RemoveZeroByteBackups() ([]string, error) {
	entries, err := os.ReadDir(m.config.Root)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(m.config.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var removed []string
	for _, entry := range entries {
		if entry.IsDir() || !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".obk") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.Size() != 0 {
			continue
		}
		if err := root.Remove(entry.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed = append(removed, entry.Name())
	}
	return removed, nil
}

func (m *Manager) ContainsLocal(candidate string) bool {
	_, err := m.localName(candidate)
	return err == nil
}

func (m *Manager) localName(candidate string) (string, error) {
	root, err := filepath.Abs(m.config.Root)
	if err != nil {
		return "", err
	}
	candidate, err = filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	name, err := filepath.Rel(root, candidate)
	if err != nil || name == "." || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
		return "", errors.New("备份文件路径无效")
	}
	return name, nil
}

func (m *Manager) OpenLocal(candidate string) (*os.File, error) {
	name, err := m.localName(candidate)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(m.config.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(name)
}

func (m *Manager) StatLocal(candidate string) (os.FileInfo, error) {
	name, err := m.localName(candidate)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(m.config.Root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(name)
}

func (m *Manager) RemoveLocal(candidate string) error {
	name, err := m.localName(candidate)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(m.config.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Remove(name)
}

func (m *Manager) CreateLocal(name string) (string, *os.File, error) {
	if name == "" || name == "." || filepath.Base(name) != name {
		return "", nil, errors.New("备份文件名无效")
	}
	root, err := os.OpenRoot(m.config.Root)
	if err != nil {
		return "", nil, err
	}
	defer root.Close()
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", nil, err
	}
	return filepath.Join(m.config.Root, name), file, nil
}

func (m *Manager) Create(ctx context.Context, password string) (Created, error) {
	return m.CreateWithProgress(ctx, password, "", nil)
}

func (m *Manager) CreateWithID(ctx context.Context, password, requestedID string) (Created, error) {
	return m.CreateWithProgress(ctx, password, requestedID, nil)
}

func (m *Manager) CreateWithProgress(ctx context.Context, password, requestedID string, progress func(ArchiveProgress)) (Created, error) {
	if strings.TrimSpace(password) == "" {
		return Created{}, errors.New("请设置备份恢复密码")
	}
	if requestedID != "" && !validBackupID(requestedID) {
		return Created{}, errors.New("备份文件ID无效")
	}
	if err := m.ensureFreeSpace(); err != nil {
		return Created{}, err
	}
	id, err := randomID()
	if err != nil {
		return Created{}, err
	}
	if requestedID != "" {
		id = requestedID
	}
	ctx = WithArchiveProgress(ctx, progress)
	ReportProgress(ctx, "snapshot", 0)
	work, err := os.MkdirTemp(m.config.Root, ".backup-")
	if err != nil {
		return Created{}, err
	}
	defer os.RemoveAll(work)
	database := filepath.Join(work, "database.sqlite")
	if err := m.config.Snapshot(ctx, database); err != nil {
		return Created{}, fmt.Errorf("创建数据库快照失败：%w", err)
	}
	historyDatabase := ""
	if m.config.HistorySnapshot != nil {
		historyDatabase = filepath.Join(work, "history.sqlite")
		if err := m.config.HistorySnapshot(ctx, historyDatabase); err != nil {
			return Created{}, fmt.Errorf("创建历史数据库快照失败：%w", err)
		}
	}
	ReportProgress(ctx, "compact", 0)
	if err := store.ShrinkBackupSnapshot(ctx, database); err != nil {
		return Created{}, fmt.Errorf("整理数据库快照失败：%w", err)
	}
	if historyDatabase != "" {
		if err := store.ShrinkBackupSnapshot(ctx, historyDatabase); err != nil {
			return Created{}, fmt.Errorf("整理历史数据库快照失败：%w", err)
		}
	}
	ReportProgress(ctx, "archive", 0)
	createdAt := time.Now().UTC()
	name := "oboard-backup-" + createdAt.Format("20060102T150405Z") + "-" + id + ".obk"
	output := filepath.Join(m.config.Root, name)
	databases, err := buildDatabaseManifests(database, historyDatabase)
	if err != nil {
		return Created{}, err
	}
	manifest, err := m.writeStreamingArchive(ctx, output, database, historyDatabase, password, Manifest{
		FormatVersion: FormatVersion,
		ID:            id,
		CreatedAt:     createdAt.Format(time.RFC3339Nano),
		SourceVersion: m.config.SourceVersion,
		Databases:     databases,
		Consistency:   "core_and_history_are_independent_sqlite_snapshots",
	})
	if err != nil {
		return Created{}, err
	}
	info, err := os.Stat(output)
	if err != nil {
		return Created{}, err
	}
	if info.Size() > maxArchiveBytes {
		_ = os.Remove(output)
		return Created{}, fmt.Errorf("备份文件超过 %d GiB 限制", maxArchiveBytes>>30)
	}
	ReportProgress(ctx, "archive", 100)
	return Created{Manifest: manifest, Path: output, Size: info.Size()}, nil
}

func buildDatabaseManifests(corePath, historyPath string) ([]DatabaseManifest, error) {
	out := []DatabaseManifest{}
	for _, item := range []struct {
		role string
		path string
	}{
		{role: "core", path: corePath},
		{role: "history", path: historyPath},
	} {
		if strings.TrimSpace(item.path) == "" {
			continue
		}
		info, err := os.Stat(item.path)
		if err != nil {
			return nil, err
		}
		digest, size, err := fileSHA256(item.path)
		if err != nil {
			return nil, err
		}
		if size != info.Size() {
			return nil, errors.New("数据库快照大小校验失败")
		}
		out = append(out, DatabaseManifest{
			Role:          item.role,
			Filename:      filepath.Base(item.path),
			SnapshotAt:    time.Now().UTC().Format(time.RFC3339Nano),
			SchemaVersion: databaseSchemaVersion(item.path, item.role),
			Size:          size,
			SHA256:        digest,
		})
	}
	return out, nil
}

func databaseSchemaVersion(path, role string) int {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return 0
	}
	defer db.Close()
	var version int
	if role == "history" {
		if err := db.QueryRow(`select schema_version from oboard_history_meta where id=1`).Scan(&version); err != nil {
			return 0
		}
		return version
	}
	if err := db.QueryRow(`pragma user_version`).Scan(&version); err != nil {
		return 0
	}
	return version
}

func directorySize(root string) int64 {
	root = strings.TrimSpace(root)
	if root == "" {
		return 0
	}
	var total int64
	_ = filepath.WalkDir(root, func(item string, entry fs.DirEntry, err error) error {
		if err != nil || entry == nil || entry.IsDir() {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (m *Manager) SaveUpload(input io.Reader) (string, int64, error) {
	id, err := randomID()
	if err != nil {
		return "", 0, err
	}
	output, file, err := m.CreateLocal("oboard-upload-" + id + ".obk")
	if err != nil {
		return "", 0, err
	}
	written, copyErr := io.Copy(file, io.LimitReader(input, maxArchiveBytes+1))
	closeErr := file.Close()
	if copyErr != nil {
		_ = os.Remove(output)
		return "", 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(output)
		return "", 0, closeErr
	}
	if written > maxArchiveBytes {
		_ = os.Remove(output)
		return "", 0, fmt.Errorf("备份文件超过 %d GiB 限制", maxArchiveBytes>>30)
	}
	return output, written, nil
}

func (m *Manager) Inspect(archivePath string) (Inspection, error) {
	manifest, _, err := readEnvelope(archivePath, "")
	if err != nil {
		return Inspection{}, err
	}
	return Inspection{Manifest: manifest}, nil
}

func (m *Manager) Verify(archivePath string) (Manifest, error) {
	work, err := os.MkdirTemp(m.config.Root, ".verify-")
	if err != nil {
		return Manifest{}, err
	}
	defer os.RemoveAll(work)
	manifest, _, err := readEnvelope(archivePath, filepath.Join(work, payloadFileName))
	return manifest, err
}

func (m *Manager) Validate(archivePath, password string) (Manifest, error) {
	work, err := os.MkdirTemp(m.config.Root, ".validate-")
	if err != nil {
		return Manifest{}, err
	}
	defer os.RemoveAll(work)
	manifest, _, err := extractArchive(archivePath, password, work)
	return manifest, err
}

func (m *Manager) StageRestore(ctx context.Context, archivePath, password, targetVersion string) (StagedRestore, error) {
	restoreRoot := filepath.Join(m.config.Root, ".restore")
	if err := os.MkdirAll(restoreRoot, 0o700); err != nil {
		return StagedRestore{}, err
	}
	stage, err := os.MkdirTemp(restoreRoot, "stage-")
	if err != nil {
		return StagedRestore{}, err
	}
	manifest, restored, err := prepareRestore(ctx, archivePath, password, targetVersion, m.config.MasterSecret, stage, nil)
	if err != nil {
		_ = os.RemoveAll(stage)
		return StagedRestore{}, err
	}
	database := filepath.Join(stage, "database.sqlite")
	err = restored.SetSetting(ctx, "controller_backup_restore_reconcile", "true")
	closeErr := restored.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.RemoveAll(stage)
		return StagedRestore{}, err
	}
	historyDatabase := filepath.Join(stage, "history.sqlite")
	if !pathExists(historyDatabase) {
		historyDatabase = store.HistoryPathFor(database)
	}
	pending := pendingRestore{ID: manifest.ID, StageRoot: stage, Database: database, HistoryDatabase: historyDatabase, ACME: filepath.Join(stage, "acme")}
	data, err := json.Marshal(pending)
	if err != nil {
		_ = os.RemoveAll(stage)
		return StagedRestore{}, err
	}
	if err := os.WriteFile(filepath.Join(m.config.Root, pendingFileName), data, 0o600); err != nil {
		_ = os.RemoveAll(stage)
		return StagedRestore{}, err
	}
	return StagedRestore{Manifest: manifest, StageRoot: stage}, nil
}

func ApplyPendingRestore(config Config) error {
	data, err := os.ReadFile(filepath.Join(config.Root, pendingFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var pending pendingRestore
	if err := json.Unmarshal(data, &pending); err != nil {
		return fmt.Errorf("读取待恢复状态失败：%w", err)
	}
	restoreRoot := filepath.Join(config.Root, ".restore")
	stageRoot := filepath.Clean(pending.StageRoot)
	historyBase := filepath.Base(pending.HistoryDatabase)
	if !validBackupID(pending.ID) || !within(restoreRoot, pending.StageRoot) || filepath.Clean(pending.Database) != filepath.Join(stageRoot, "database.sqlite") || (filepath.Clean(pending.HistoryDatabase) != filepath.Join(stageRoot, "history.sqlite") && filepath.Clean(pending.HistoryDatabase) != filepath.Join(stageRoot, "database-history.sqlite")) || historyBase == "" || filepath.Clean(pending.ACME) != filepath.Join(stageRoot, "acme") {
		return errors.New("待恢复状态包含无效路径")
	}
	targetHistory := strings.TrimSpace(config.HistoryDatabasePath)
	if targetHistory == "" {
		targetHistory = store.HistoryPathFor(config.DatabasePath)
	}
	databaseExisted := pathExists(config.DatabasePath)
	databaseRollback := config.DatabasePath + ".restore-rollback-" + pending.ID
	databaseSidecars, err := stashSQLiteSidecars(config.DatabasePath, pending.ID)
	if err != nil {
		return err
	}
	if err := replaceFile(pending.Database, config.DatabasePath, pending.ID); err != nil {
		if rollbackErr := restoreSQLiteSidecars(databaseSidecars); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
		return err
	}
	historyExisted := pathExists(targetHistory)
	historyRollback := targetHistory + ".restore-rollback-" + pending.ID
	historySidecars, err := stashSQLiteSidecars(targetHistory, pending.ID)
	if err != nil {
		rollbackErr := errors.Join(
			rollbackPath(config.DatabasePath, databaseRollback, databaseExisted),
			restoreSQLiteSidecars(databaseSidecars),
		)
		if rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("恢复核心数据库回滚失败：%w", rollbackErr))
		}
		return err
	}
	if err := replaceFile(pending.HistoryDatabase, targetHistory, pending.ID); err != nil {
		rollbackErr := errors.Join(
			restoreSQLiteSidecars(historySidecars),
			rollbackPath(config.DatabasePath, databaseRollback, databaseExisted),
			restoreSQLiteSidecars(databaseSidecars),
		)
		if rollbackErr != nil {
			return errors.Join(err, fmt.Errorf("恢复核心数据库回滚失败：%w", rollbackErr))
		}
		return err
	}
	if err := replaceTree(pending.ACME, config.ACMEHome, pending.ID); err != nil {
		historyRollbackErr := errors.Join(
			rollbackPath(targetHistory, historyRollback, historyExisted),
			restoreSQLiteSidecars(historySidecars),
		)
		if rollbackErr := errors.Join(
			rollbackPath(config.DatabasePath, databaseRollback, databaseExisted),
			restoreSQLiteSidecars(databaseSidecars),
		); rollbackErr != nil {
			return errors.Join(err, historyRollbackErr, fmt.Errorf("恢复数据库回滚失败：%w", rollbackErr))
		}
		if historyRollbackErr != nil {
			return errors.Join(err, fmt.Errorf("恢复历史数据库回滚失败：%w", historyRollbackErr))
		}
		return err
	}
	if err := os.Remove(filepath.Join(config.Root, pendingFileName)); err != nil {
		return err
	}
	_ = os.Remove(databaseRollback)
	_ = os.Remove(historyRollback)
	removeStashedSidecars(databaseSidecars)
	removeStashedSidecars(historySidecars)
	_ = os.RemoveAll(config.ACMEHome + ".restore-rollback-" + pending.ID)
	return os.RemoveAll(pending.StageRoot)
}

func (m *Manager) writeStreamingArchive(ctx context.Context, destination, database, historyDatabase, password string, manifest Manifest) (Manifest, error) {
	temp, err := os.CreateTemp(filepath.Dir(destination), ".backup-envelope-")
	if err != nil {
		return Manifest{}, err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return Manifest{}, err
	}
	modTime := time.Now().UTC().Truncate(time.Second)
	header, err := tarHeaderBlock(payloadFileName, 0, modTime)
	if err != nil {
		_ = temp.Close()
		return Manifest{}, err
	}
	if _, err := temp.Write(header); err != nil {
		_ = temp.Close()
		return Manifest{}, err
	}
	hash := sha256.New()
	limited := &limitedWriter{w: io.MultiWriter(temp, hash), limit: maxPayloadBytes}
	err = m.writePayload(ctx, limited, database, historyDatabase, password)
	payloadSize := limited.n
	if err == nil && payloadSize > maxPayloadBytes {
		err = fmt.Errorf("备份数据超过 %d GiB 限制", maxPayloadBytes>>30)
	}
	pad := (tarBlockSize - (payloadSize % tarBlockSize)) % tarBlockSize
	if err == nil && pad > 0 {
		_, err = temp.Write(make([]byte, pad))
	}
	if err == nil {
		header, err = tarHeaderBlock(payloadFileName, payloadSize, modTime)
	}
	if err == nil {
		_, err = temp.WriteAt(header, 0)
	}
	if err == nil {
		manifest.PayloadSHA256 = hex.EncodeToString(hash.Sum(nil))
		manifest.PayloadSize = payloadSize
		tw := tar.NewWriter(temp)
		var data []byte
		data, err = json.Marshal(manifest)
		if err == nil {
			err = addPayloadBytes(tw, manifestFileName, data)
		}
		if closeErr := tw.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		err = temp.Sync()
	}
	closeErr := temp.Close()
	if err != nil {
		return Manifest{}, err
	}
	if closeErr != nil {
		return Manifest{}, closeErr
	}
	if err := os.Rename(tempName, destination); err != nil {
		return Manifest{}, err
	}
	if err := syncDir(filepath.Dir(destination)); err != nil {
		_ = os.Remove(destination)
		return Manifest{}, err
	}
	return manifest, nil
}

func (m *Manager) writePayload(ctx context.Context, output io.Writer, database, historyDatabase, password string) error {
	// Return the transient scrypt key-derivation buffer to the OS once the
	// backup archive finishes instead of letting it sit on the Go heap.
	defer debug.FreeOSMemory()
	recipient, err := age.NewScryptRecipient(password)
	if err != nil {
		return err
	}
	ageWriter, err := age.Encrypt(output, recipient)
	if err != nil {
		return err
	}
	gzipWriter, err := pgzip.NewWriterLevel(ageWriter, pgzip.BestSpeed)
	if err != nil {
		_ = ageWriter.Close()
		return err
	}
	workers := backupGzipWorkers()
	if workers > 2 {
		workers = 2
	}
	if err := gzipWriter.SetConcurrency(256<<10, workers); err != nil {
		_ = gzipWriter.Close()
		_ = ageWriter.Close()
		return err
	}
	tarWriter := tar.NewWriter(gzipWriter)
	err = addPayloadFileProgress(ctx, tarWriter, database, "database.sqlite", func(written, total int64) {
		if total <= 0 {
			return
		}
		ReportProgress(ctx, "archive", float64(written)/float64(total)*100)
	})
	if err == nil && strings.TrimSpace(historyDatabase) != "" {
		err = addPayloadFileProgress(ctx, tarWriter, historyDatabase, "history.sqlite", nil)
	}
	if err == nil {
		secret, marshalErr := json.Marshal(map[string]string{"master_secret": m.config.MasterSecret})
		if marshalErr != nil {
			err = marshalErr
		} else {
			err = addPayloadBytes(tarWriter, "secrets.json", secret)
		}
	}
	if err == nil && strings.TrimSpace(m.config.ACMEHome) != "" {
		err = addPayloadTree(tarWriter, m.config.ACMEHome, "acme")
	}
	closeTar := tarWriter.Close()
	closeGzip := gzipWriter.Close()
	closeAge := ageWriter.Close()
	if err != nil {
		return err
	}
	for _, closeErr := range []error{closeTar, closeGzip, closeAge} {
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func backupGzipWorkers() int {
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		return 1
	}
	if workers > 4 {
		return 4
	}
	return workers
}

func tarHeaderBlock(name string, size int64, modTime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	writer := tar.NewWriter(&buf)
	if err := writer.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o600,
		Size:     size,
		Typeflag: tar.TypeReg,
		ModTime:  modTime,
		Format:   tar.FormatUSTAR,
	}); err != nil {
		return nil, err
	}
	// Flush and Close require the declared body. Only the 512-byte header is needed.
	if buf.Len() != tarBlockSize {
		return nil, errors.New("备份文件头无效")
	}
	return buf.Bytes(), nil
}

type limitedWriter struct {
	w     io.Writer
	n     int64
	limit int64
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.n+int64(len(p)) > w.limit {
		return 0, fmt.Errorf("备份数据超过 %d GiB 限制", w.limit>>30)
	}
	n, err := w.w.Write(p)
	w.n += int64(n)
	return n, err
}

func writeEnvelope(destination string, manifest Manifest, payload string) error {
	temp, err := os.CreateTemp(filepath.Dir(destination), ".backup-envelope-")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	writer := tar.NewWriter(temp)
	data, err := json.Marshal(manifest)
	if err == nil {
		err = addPayloadBytes(writer, manifestFileName, data)
	}
	if err == nil {
		err = addPayloadFile(writer, payload, payloadFileName)
	}
	closeTar := writer.Close()
	closeFile := temp.Close()
	if err != nil {
		return err
	}
	if closeTar != nil {
		return closeTar
	}
	if closeFile != nil {
		return closeFile
	}
	return os.Rename(tempName, destination)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readEnvelope(archivePath, payloadDestination string) (Manifest, int64, error) {
	file, err := openPath(archivePath)
	if err != nil {
		return Manifest{}, 0, err
	}
	defer file.Close()
	reader := tar.NewReader(io.LimitReader(file, maxArchiveBytes+1))
	var manifest Manifest
	var gotManifest, gotPayload bool
	var payloadSize int64
	var payloadWriter *os.File
	if payloadDestination != "" {
		payloadWriter, err = createPath(payloadDestination, 0o600)
		if err != nil {
			return Manifest{}, 0, err
		}
		defer payloadWriter.Close()
	}
	for entries := 0; ; entries++ {
		if entries > 2 {
			return Manifest{}, 0, errors.New("备份文件包含多余内容")
		}
		header, nextErr := reader.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return Manifest{}, 0, nextErr
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || header.Size > maxPayloadBytes {
			return Manifest{}, 0, errors.New("备份文件包含不安全内容")
		}
		switch header.Name {
		case manifestFileName:
			if gotManifest || header.Size > 1<<20 {
				return Manifest{}, 0, errors.New("备份清单无效")
			}
			data, readErr := io.ReadAll(io.LimitReader(reader, header.Size+1))
			if readErr != nil || int64(len(data)) != header.Size {
				return Manifest{}, 0, errors.New("备份清单不完整")
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				return Manifest{}, 0, errors.New("备份清单无效")
			}
			gotManifest = true
		case payloadFileName:
			if gotPayload {
				return Manifest{}, 0, errors.New("备份数据重复")
			}
			payloadSize = header.Size
			if payloadWriter != nil {
				written, copyErr := io.Copy(payloadWriter, io.LimitReader(reader, header.Size+1))
				if copyErr != nil || written != header.Size {
					return Manifest{}, 0, errors.New("备份数据不完整")
				}
			} else if _, err := io.Copy(io.Discard, io.LimitReader(reader, header.Size+1)); err != nil {
				return Manifest{}, 0, err
			}
			gotPayload = true
		default:
			return Manifest{}, 0, errors.New("备份文件包含未知内容")
		}
	}
	if !gotManifest || !gotPayload || (manifest.FormatVersion != 1 && manifest.FormatVersion != FormatVersion) || !validBackupID(manifest.ID) || len(manifest.PayloadSHA256) != sha256.Size*2 || manifest.PayloadSize != payloadSize {
		return Manifest{}, 0, errors.New("备份文件不完整或格式不受支持")
	}
	if payloadDestination != "" {
		if err := payloadWriter.Close(); err != nil {
			return Manifest{}, 0, err
		}
		payloadWriter = nil
		sha, _, err := fileSHA256(payloadDestination)
		if err != nil || !strings.EqualFold(sha, manifest.PayloadSHA256) {
			return Manifest{}, 0, errors.New("备份数据完整性校验失败")
		}
	}
	return manifest, payloadSize, nil
}

func extractArchive(archivePath, password, stage string) (Manifest, string, error) {
	return extractArchiveWithReport(archivePath, password, stage, nil)
}

func extractArchiveWithReport(archivePath, password, stage string, record func(string, error)) (result Manifest, sourceSecret string, err error) {
	payload := filepath.Join(stage, payloadFileName)
	manifest, _, err := readEnvelope(archivePath, payload)
	if record != nil {
		record("archive_format", err)
	}
	if err != nil {
		return Manifest{}, "", err
	}
	if record != nil {
		defer func() { record("decryption_and_files", err) }()
	}
	input, err := openPath(payload)
	if err != nil {
		return Manifest{}, "", err
	}
	defer input.Close()
	defer debug.FreeOSMemory()
	identity, err := age.NewScryptIdentity(password)
	if err != nil {
		return Manifest{}, "", err
	}
	decrypted, err := age.Decrypt(input, identity)
	if err != nil {
		return Manifest{}, "", errors.New("恢复密码错误或备份文件已损坏")
	}
	gzipReader, err := gzip.NewReader(io.LimitReader(decrypted, maxPayloadBytes+1))
	if err != nil {
		return Manifest{}, "", errors.New("备份数据无效")
	}
	defer gzipReader.Close()
	reader := tar.NewReader(gzipReader)
	var gotDatabase, gotHistory, gotSecrets bool
	var secretData []byte
	var total int64
	for entries := 0; ; entries++ {
		if entries > maxArchiveFiles {
			return Manifest{}, "", errors.New("备份包含的文件过多")
		}
		header, nextErr := reader.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return Manifest{}, "", nextErr
		}
		name := path.Clean(strings.TrimPrefix(header.Name, "./"))
		if name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) || header.Size < 0 || header.Size > maxPayloadBytes {
			return Manifest{}, "", errors.New("备份包含不安全路径")
		}
		target := filepath.Join(stage, filepath.FromSlash(name))
		if !strings.HasPrefix(target, stage+string(filepath.Separator)) {
			return Manifest{}, "", errors.New("备份包含不安全路径")
		}
		if header.Typeflag == tar.TypeDir {
			if name != "acme" && !strings.HasPrefix(name, "acme/") {
				return Manifest{}, "", errors.New("备份包含未知目录")
			}
			if err := os.MkdirAll(target, 0o700); err != nil {
				return Manifest{}, "", err
			}
			continue
		}
		if header.Typeflag != tar.TypeReg {
			return Manifest{}, "", errors.New("备份包含不安全文件")
		}
		total += header.Size
		if total > maxPayloadBytes {
			return Manifest{}, "", errors.New("备份解压后超过允许大小")
		}
		switch {
		case name == "database.sqlite":
			if gotDatabase {
				return Manifest{}, "", errors.New("备份数据库重复")
			}
			if err := writeTarFile(reader, filepath.Join(stage, "database.sqlite"), header.Size); err != nil {
				return Manifest{}, "", err
			}
			gotDatabase = true
		case name == "history.sqlite" || name == "database-history.sqlite":
			if gotHistory {
				return Manifest{}, "", errors.New("备份历史数据库重复")
			}
			if err := writeTarFile(reader, filepath.Join(stage, "history.sqlite"), header.Size); err != nil {
				return Manifest{}, "", err
			}
			gotHistory = true
		case name == "secrets.json":
			if gotSecrets || header.Size > 1<<20 {
				return Manifest{}, "", errors.New("备份恢复信息无效")
			}
			secretData, err = io.ReadAll(io.LimitReader(reader, header.Size+1))
			if err != nil || int64(len(secretData)) != header.Size {
				return Manifest{}, "", errors.New("备份恢复信息不完整")
			}
			gotSecrets = true
		case strings.HasPrefix(name, "acme/"):
			if err := writeTarFile(reader, target, header.Size); err != nil {
				return Manifest{}, "", err
			}
		default:
			return Manifest{}, "", errors.New("备份包含未知文件")
		}
	}
	if !gotDatabase || !gotSecrets {
		return Manifest{}, "", errors.New("备份内容不完整")
	}
	expectedHistory := false
	for _, database := range manifest.Databases {
		if database.Filename != "database.sqlite" && database.Filename != "history.sqlite" {
			return Manifest{}, "", errors.New("备份数据库清单包含未知文件")
		}
		path := filepath.Join(stage, database.Filename)
		if database.Role == "history" {
			expectedHistory = true
		}
		digest, size, hashErr := fileSHA256(path)
		if hashErr != nil || size != database.Size || !strings.EqualFold(digest, database.SHA256) {
			return Manifest{}, "", errors.New("备份数据库快照校验失败")
		}
	}
	if expectedHistory && !gotHistory {
		return Manifest{}, "", errors.New("备份缺少历史数据库")
	}
	var secrets map[string]string
	if err := json.Unmarshal(secretData, &secrets); err != nil || strings.TrimSpace(secrets["master_secret"]) == "" {
		return Manifest{}, "", errors.New("备份恢复信息无效")
	}
	return manifest, secrets["master_secret"], nil
}

func addPayloadBytes(writer *tar.Writer, name string, value []byte) error {
	if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(value)), Typeflag: tar.TypeReg, ModTime: time.Now().UTC()}); err != nil {
		return err
	}
	_, err := writer.Write(value)
	return err
}

func addPayloadFile(writer *tar.Writer, source, name string) error {
	return addPayloadFileProgress(context.Background(), writer, source, name, nil)
}

func addPayloadFileProgress(ctx context.Context, writer *tar.Writer, source, name string, onBytes func(written, total int64)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := statPath(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPayloadBytes {
		return errors.New("备份源文件无效")
	}
	input, err := openPath(source)
	if err != nil {
		return err
	}
	defer input.Close()
	if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: info.Size(), Typeflag: tar.TypeReg, ModTime: time.Now().UTC(), Format: tar.FormatUSTAR}); err != nil {
		return err
	}
	var reader io.Reader = input
	if onBytes != nil && info.Size() > 0 {
		reader = &progressReader{r: input, total: info.Size(), onBytes: onBytes}
	}
	written, err := io.Copy(writer, reader)
	if err != nil {
		return err
	}
	if written != info.Size() {
		return errors.New("备份源文件读取不完整")
	}
	return nil
}

type progressReader struct {
	r       io.Reader
	total   int64
	read    int64
	onBytes func(written, total int64)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.read += int64(n)
		r.onBytes(r.read, r.total)
	}
	return n, err
}

func addPayloadTree(writer *tar.Writer, source, prefix string) error {
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("证书续期状态目录无效")
	}
	entries := 0
	return filepath.WalkDir(source, func(item string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if item == source {
			return nil
		}
		entries++
		if entries > maxArchiveFiles {
			return errors.New("证书续期状态文件过多")
		}
		relative, err := filepath.Rel(source, item)
		if err != nil {
			return err
		}
		name := path.Join(prefix, filepath.ToSlash(relative))
		itemInfo, err := entry.Info()
		if err != nil {
			return err
		}
		if itemInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("证书续期状态不能包含符号链接")
		}
		if itemInfo.IsDir() {
			return writer.WriteHeader(&tar.Header{Name: name, Mode: 0o700, Typeflag: tar.TypeDir, ModTime: time.Now().UTC()})
		}
		if !itemInfo.Mode().IsRegular() {
			return errors.New("证书续期状态包含不支持的文件")
		}
		return addPayloadFile(writer, item, name)
	})
}

func writeTarFile(reader *tar.Reader, destination string, size int64) error {
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	output, err := createPath(destination, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(output, io.LimitReader(reader, size+1))
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written != size {
		return errors.New("备份文件读取不完整")
	}
	return nil
}

func fileSHA256(filePath string) (string, int64, error) {
	input, err := openPath(filePath)
	if err != nil {
		return "", 0, err
	}
	defer input.Close()
	hash := sha256.New()
	count, err := io.Copy(hash, input)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), count, nil
}

func randomID() (string, error) {
	value := make([]byte, 12)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func NewID() (string, error) {
	return randomID()
}

func validBackupID(value string) bool {
	if len(value) != 24 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 12 && strings.ToLower(value) == value
}

func compatibleVersion(source, target string) bool {
	source = strings.TrimSpace(strings.TrimPrefix(source, "v"))
	target = strings.TrimSpace(strings.TrimPrefix(target, "v"))
	if source == target || strings.Contains(target, "dev") {
		return true
	}
	if strings.Contains(source, "dev") {
		return false
	}
	parse := func(value string) ([3]int, string, bool) {
		var result [3]int
		value = strings.SplitN(value, "+", 2)[0]
		versionParts := strings.SplitN(value, "-", 2)
		parts := strings.Split(versionParts[0], ".")
		if len(parts) != 3 {
			return result, "", false
		}
		for i := range parts {
			v, err := strconv.Atoi(parts[i])
			if err != nil || v < 0 {
				return result, "", false
			}
			result[i] = v
		}
		prerelease := ""
		if len(versionParts) == 2 {
			prerelease = versionParts[1]
		}
		return result, prerelease, true
	}
	sourceVersion, sourcePrerelease, sourceOK := parse(source)
	targetVersion, targetPrerelease, targetOK := parse(target)
	if !sourceOK || !targetOK {
		return false
	}
	for i := range sourceVersion {
		if targetVersion[i] != sourceVersion[i] {
			return targetVersion[i] > sourceVersion[i]
		}
	}
	if sourcePrerelease == targetPrerelease {
		return true
	}
	if sourcePrerelease == "" {
		return false
	}
	if targetPrerelease == "" {
		return true
	}
	return comparePrerelease(targetPrerelease, sourcePrerelease) >= 0
}

func comparePrerelease(left, right string) int {
	leftParts := strings.Split(left, ".")
	rightParts := strings.Split(right, ".")
	for i := 0; i < len(leftParts) && i < len(rightParts); i++ {
		if leftParts[i] == rightParts[i] {
			continue
		}
		leftNumber, leftErr := strconv.Atoi(leftParts[i])
		rightNumber, rightErr := strconv.Atoi(rightParts[i])
		switch {
		case leftErr == nil && rightErr == nil:
			if leftNumber < rightNumber {
				return -1
			}
			return 1
		case leftErr == nil:
			return -1
		case rightErr == nil:
			return 1
		case leftParts[i] < rightParts[i]:
			return -1
		default:
			return 1
		}
	}
	if len(leftParts) < len(rightParts) {
		return -1
	}
	if len(leftParts) > len(rightParts) {
		return 1
	}
	return 0
}

func CheckCompatibility(source, target string) error {
	if compatibleVersion(source, target) {
		return nil
	}
	return fmt.Errorf("来源版本 %s 不能恢复到主控版本 %s，请先升级目标主控", source, target)
}

func within(root, candidate string) bool {
	root, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidate, err = filepath.Abs(candidate)
	if err != nil {
		return false
	}
	relative, err := filepath.Rel(root, candidate)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator))
}

func replaceFile(source, destination, id string) error {
	if !within(filepath.Dir(source), source) {
		return errors.New("恢复数据库路径无效")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	pending := destination + ".restore-new-" + id
	rollback := destination + ".restore-rollback-" + id
	_ = os.Remove(pending)
	if err := copyRegularFile(source, pending, 0o600); err != nil {
		return err
	}
	if _, err := os.Stat(destination); err == nil {
		_ = os.Remove(rollback)
		if err := os.Rename(destination, rollback); err != nil {
			_ = os.Remove(pending)
			return err
		}
	}
	if err := os.Rename(pending, destination); err != nil {
		_ = os.Remove(pending)
		if rollbackErr := rollbackPath(destination, rollback, pathExists(rollback)); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
		return err
	}
	return nil
}

func replaceTree(source, destination, id string) error {
	if _, err := os.Stat(source); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	pending := destination + ".restore-new-" + id
	rollback := destination + ".restore-rollback-" + id
	_ = os.RemoveAll(pending)
	if err := copyTree(source, pending); err != nil {
		return err
	}
	if _, err := os.Stat(destination); err == nil {
		_ = os.RemoveAll(rollback)
		if err := os.Rename(destination, rollback); err != nil {
			_ = os.RemoveAll(pending)
			return err
		}
	}
	if err := os.Rename(pending, destination); err != nil {
		_ = os.RemoveAll(pending)
		if rollbackErr := rollbackPath(destination, rollback, pathExists(rollback)); rollbackErr != nil {
			return errors.Join(err, rollbackErr)
		}
		return err
	}
	return nil
}

type stashedSidecar struct {
	original string
	rollback string
}

func stashSQLiteSidecars(dbPath, id string) ([]stashedSidecar, error) {
	var stashed []stashedSidecar
	for _, suffix := range []string{"-wal", "-shm"} {
		sidecar := dbPath + suffix
		if !pathExists(sidecar) {
			continue
		}
		rollback := sidecar + ".restore-rollback-" + id
		_ = os.Remove(rollback)
		if err := os.Rename(sidecar, rollback); err != nil {
			return nil, errors.Join(err, restoreSQLiteSidecars(stashed))
		}
		stashed = append(stashed, stashedSidecar{original: sidecar, rollback: rollback})
	}
	return stashed, nil
}

func restoreSQLiteSidecars(stashed []stashedSidecar) error {
	var errs []error
	for _, item := range stashed {
		if err := rollbackPath(item.original, item.rollback, true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func removeStashedSidecars(stashed []stashedSidecar) {
	for _, item := range stashed {
		_ = os.Remove(item.rollback)
	}
}

func rollbackPath(destination, rollback string, existed bool) error {
	if err := os.RemoveAll(destination); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !existed {
		return nil
	}
	return os.Rename(rollback, destination)
}

func pathExists(value string) bool {
	_, err := os.Stat(value)
	return err == nil
}

func copyTree(source, destination string) error {
	return filepath.WalkDir(source, func(item string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(source, item)
		if err != nil {
			return err
		}
		target := destination
		if relative != "." {
			target = filepath.Join(destination, relative)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("恢复数据不能包含符号链接")
		}
		if info.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !info.Mode().IsRegular() {
			return errors.New("恢复数据包含不支持的文件")
		}
		return copyRegularFile(item, target, 0o600)
	})
}

func copyRegularFile(source, destination string, mode os.FileMode) error {
	input, err := openPath(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := createPath(destination, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(output, input)
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func openPath(filePath string) (*os.File, error) {
	clean := filepath.Clean(filePath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(filepath.Base(clean))
}

func statPath(filePath string) (os.FileInfo, error) {
	clean := filepath.Clean(filePath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(filepath.Base(clean))
}

func createPath(filePath string, mode os.FileMode) (*os.File, error) {
	clean := filepath.Clean(filePath)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.OpenFile(filepath.Base(clean), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
}
