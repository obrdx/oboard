package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/backup"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/version"
)

const (
	controllerBackupEnabledSetting          = "controller_backup_enabled"
	controllerBackupScheduleSetting         = "controller_backup_schedule"
	controllerBackupTimeSetting             = "controller_backup_time"
	controllerBackupWeekdaySetting          = "controller_backup_weekday"
	controllerBackupLocalRetentionSetting   = "controller_backup_local_retention"
	controllerBackupRemoteRetentionSetting  = "controller_backup_remote_retention"
	controllerBackupDestinationSetting      = "controller_backup_destination"
	controllerBackupSecretsSetting          = "controller_backup_secret_config"
	controllerBackupLastPeriodSetting       = "controller_backup_last_period"
	controllerBackupLastSuccessSetting      = "controller_backup_last_success_at"
	controllerBackupLastErrorSetting        = "controller_backup_last_error"
	controllerBackupRestoreReconcileSetting = "controller_backup_restore_reconcile"
	controllerBackupUpdateRetentionSetting  = "controller_backup_update_retention"
	controllerBackupPreRestoreRetention     = 1
	controllerBackupPreRestoreMaxAge        = 7 * 24 * time.Hour
)

type BackupRetentionClass string

const (
	BackupRetentionRegular    BackupRetentionClass = "regular"
	BackupRetentionPreUpdate  BackupRetentionClass = "pre_update"
	BackupRetentionPreRestore BackupRetentionClass = "pre_restore"
)

var errBackupRecoveryPasswordRequired = errors.New("请先设置备份恢复密码")

type controllerBackupSecrets struct {
	RecoveryPassword string               `json:"recovery_password"`
	Remote           backup.RemoteSecrets `json:"remote"`
}

type controllerBackupJob struct {
	ID           string
	Settings     controllerBackupSettingsState
	Origin       string
	UploadRemote bool
	Protected    bool
	Period       string
}

type backupProgressView struct {
	ID      string  `json:"id"`
	Phase   string  `json:"phase"`
	Percent float64 `json:"percent"`
}

type controllerBackupSettingsState struct {
	Enabled         bool               `json:"enabled"`
	Schedule        string             `json:"schedule"`
	Time            string             `json:"time"`
	Weekday         int                `json:"weekday"`
	LocalRetention  int                `json:"local_retention"`
	RemoteRetention int                `json:"remote_retention"`
	UpdateRetention int                `json:"update_retention"`
	Destination     backup.Destination `json:"destination"`
	Secrets         controllerBackupSecrets
	Timezone        string `json:"-"`
	LastSuccessAt   string `json:"last_success_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
}

type controllerBackupSettingsRequest struct {
	Enabled          *bool              `json:"enabled"`
	Schedule         string             `json:"schedule"`
	Time             string             `json:"time"`
	Weekday          int                `json:"weekday"`
	LocalRetention   int                `json:"local_retention"`
	RemoteRetention  int                `json:"remote_retention"`
	UpdateRetention  *int               `json:"update_retention"`
	Destination      backup.Destination `json:"destination"`
	RecoveryPassword string             `json:"recovery_password"`
	S3AccessKey      string             `json:"s3_access_key"`
	S3SecretKey      string             `json:"s3_secret_key"`
	WebDAVUsername   string             `json:"webdav_username"`
	WebDAVPassword   string             `json:"webdav_password"`
}

func (s *Server) ConfigureControllerBackups(dbPath string) {
	directory := strings.TrimSpace(os.Getenv("OBOARD_BACKUP_DIR"))
	if directory == "" {
		directory = filepath.Join(filepath.Dir(dbPath), "backups")
	}
	acmeHome := strings.TrimSpace(os.Getenv("OBOARD_ACME_HOME"))
	if acmeHome == "" {
		acmeHome = filepath.Join(filepath.Dir(dbPath), "acme")
	}
	s.acmeHome = acmeHome
	historyPath := ""
	if s.store != nil {
		historyPath = s.store.HistoryPath()
	}
	manager, err := backup.New(backup.Config{Root: directory, DatabasePath: dbPath, HistoryDatabasePath: historyPath, ACMEHome: acmeHome, MasterSecret: s.sessionSecret, SourceVersion: version.Version, Snapshot: func(ctx context.Context, dest string) error {
		return s.store.Backup(ctx, dest, store.BackupOptions{})
	}, HistorySnapshot: func(ctx context.Context, dest string) error {
		return s.store.BackupHistory(ctx, dest, store.BackupOptions{})
	}})
	if err != nil {
		log.Printf("configure controller backups: %v", err)
		return
	}
	s.backupManager = manager
	s.backupConfigured = true
}

func (s *Server) SetControllerBackupRestart(restart func()) {
	s.backupRestart = restart
}

func (s *Server) enqueueControllerBackup(ctx context.Context, origin string, uploadRemote, protected bool) (*model.ControllerBackup, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	settings, err := s.loadControllerBackupSettings(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(settings.Secrets.RecoveryPassword) == "" {
		return nil, errBackupRecoveryPasswordRequired
	}
	return s.enqueueControllerBackupSettings(ctx, settings, origin, uploadRemote, protected, "")
}

func (s *Server) enqueueControllerBackupSettings(ctx context.Context, settings controllerBackupSettingsState, origin string, uploadRemote, protected bool, period string) (*model.ControllerBackup, error) {
	id, err := backup.NewID()
	if err != nil {
		return nil, err
	}
	item := &model.ControllerBackup{ID: id, Origin: origin, LocalStatus: "pending", RemoteStatus: "disabled", SourceVersion: version.Version}
	if err := s.store.CreateControllerBackup(ctx, item); err != nil {
		return nil, err
	}
	if !s.backupJobsStarted {
		s.backupJobsStarted = true
		go s.runControllerBackupJobs()
	}
	job := controllerBackupJob{ID: id, Settings: settings, Origin: origin, UploadRemote: uploadRemote, Protected: protected, Period: period}
	select {
	case s.backupJobs <- job:
		return item, nil
	default:
		_ = s.store.UpdateControllerBackupLocal(ctx, id, "", "failed", 0)
		return nil, errors.New("备份任务队列已满，请稍后重试")
	}
}

func (s *Server) runControllerBackupJobs() {
	for job := range s.backupJobs {
		s.runControllerBackupJob(job)
	}
}

func (s *Server) runControllerBackupJob(job controllerBackupJob) {
	s.backupRunMu.Lock()
	defer s.backupRunMu.Unlock()
	ctx := backup.WithArchiveProgress(context.Background(), func(progress backup.ArchiveProgress) {
		s.noteBackupProgress(job.ID, progress.Phase, progress.Percent)
	})
	item, err := s.createControllerDataBackupWithPasswordAndID(ctx, job.Settings, job.Settings.Secrets.RecoveryPassword, job.Origin, job.UploadRemote, job.Protected, job.ID)
	s.clearBackupProgress()
	if job.Period != "" {
		s.finishScheduledControllerBackup(ctx, job, item, err)
		return
	}
	if err != nil {
		if item == nil {
			_ = s.store.UpdateControllerBackupLocal(ctx, job.ID, "", "failed", 0)
		}
		_ = s.store.SetSetting(ctx, controllerBackupLastErrorSetting, "手动备份失败："+localizeBackupErrorMessage(err.Error()))
		return
	}
	_ = s.store.SetSetting(ctx, controllerBackupLastErrorSetting, "")
}

func (s *Server) finishScheduledControllerBackup(ctx context.Context, job controllerBackupJob, item *model.ControllerBackup, err error) {
	if err != nil && item == nil {
		s.backupMu.Lock()
		if s.scheduledBackupPeriod == job.Period {
			s.scheduledBackupPeriod = ""
		}
		s.backupMu.Unlock()
		_ = s.store.UpdateControllerBackupLocal(ctx, job.ID, "", "failed", 0)
		message := localizeBackupErrorMessage(err.Error())
		_ = s.store.SetSetting(ctx, controllerBackupLastErrorSetting, "自动备份失败："+message)
		s.notifyBackupFailure(ctx, job.Period, "自动备份", message)
		return
	}
	lastError := ""
	if item != nil && item.RemoteStatus == "failed" {
		lastError = "本地自动备份已完成，但第三方上传失败：" + localizeBackupErrorMessage(item.RemoteError)
		s.notifyBackupFailure(ctx, job.Period, "第三方上传", localizeBackupErrorMessage(item.RemoteError))
	}
	_ = s.store.SetSettings(ctx, map[string]string{
		controllerBackupLastPeriodSetting:  job.Period,
		controllerBackupLastSuccessSetting: time.Now().UTC().Format(time.RFC3339Nano),
		controllerBackupLastErrorSetting:   lastError,
	})
}

func (s *Server) noteBackupProgress(id, phase string, percent float64) {
	previous, _ := s.backupProgress.Load().(backupProgressView)
	next := backupProgressView{ID: id, Phase: phase, Percent: percent}
	s.backupProgress.Store(next)
	now := time.Now().UnixNano()
	last := s.backupProgressPublish.Load()
	if previous.Phase == phase && last != 0 && now-last < int64(250*time.Millisecond) && percent < 100 {
		return
	}
	s.backupProgressPublish.Store(now)
	s.publishRealtime("backups")
}

func (s *Server) clearBackupProgress() {
	s.backupProgress.Store(backupProgressView{})
	s.backupProgressPublish.Store(0)
	s.publishRealtime("backups")
}

func (s *Server) currentBackupProgress() (backupProgressView, bool) {
	view, ok := s.backupProgress.Load().(backupProgressView)
	return view, ok && view.ID != "" && view.Phase != ""
}

func (s *Server) failPendingControllerBackupJobs(ctx context.Context) {
	items, err := s.store.ListControllerBackups(ctx)
	if err != nil {
		log.Printf("mark pending Controller backups failed: %v", err)
		return
	}
	for _, item := range items {
		if item.LocalStatus != "pending" {
			continue
		}
		_ = s.store.UpdateControllerBackupLocal(ctx, item.ID, "", "failed", 0)
		_ = s.store.SetSetting(ctx, controllerBackupLastErrorSetting, "上次手动备份未完成，请重试")
	}
}

func (s *Server) StartControllerBackups(ctx context.Context) {
	if !s.backupConfigured || s.backupManager == nil {
		return
	}
	startupCtx := context.WithoutCancel(ctx)
	s.backupMu.Lock()
	s.failPendingControllerBackupJobs(startupCtx)
	s.reconcileControllerBackupFiles(startupCtx)
	s.backupMu.Unlock()
	go s.reconcileRestoredDeployment(startupCtx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runScheduledControllerBackup(context.WithoutCancel(ctx))
		}
	}
}

func (s *Server) runScheduledControllerBackup(ctx context.Context) {
	doneTick := s.trackWorkerTick("controller_backups")
	defer doneTick()
	cached := s.runtimeSettings(ctx)
	if !settingBool(cached, controllerBackupEnabledSetting, false) || strings.TrimSpace(cached[controllerBackupSecretsSetting]) == "" {
		return
	}
	s.backupMu.Lock()
	settings, err := s.loadControllerBackupSettings(ctx)
	if err != nil || !settings.Enabled || strings.TrimSpace(settings.Secrets.RecoveryPassword) == "" {
		s.backupMu.Unlock()
		return
	}
	period, due := scheduledBackupPeriod(settings, time.Now())
	if !due || s.scheduledBackupPeriod == period {
		s.backupMu.Unlock()
		return
	}
	items := s.runtimeSettings(ctx)
	if items[controllerBackupLastPeriodSetting] == period {
		s.backupMu.Unlock()
		return
	}
	s.scheduledBackupPeriod = period
	s.backupMu.Unlock()
	if _, err := s.enqueueControllerBackupSettings(ctx, settings, "automatic", true, false, period); err != nil {
		s.backupMu.Lock()
		if s.scheduledBackupPeriod == period {
			s.scheduledBackupPeriod = ""
		}
		s.backupMu.Unlock()
		message := localizeBackupErrorMessage(err.Error())
		_ = s.store.SetSetting(ctx, controllerBackupLastErrorSetting, "自动备份失败："+message)
		s.notifyBackupFailure(ctx, period, "自动备份", message)
	}
}

func scheduledBackupPeriod(settings controllerBackupSettingsState, current time.Time) (string, bool) {
	location, err := time.LoadLocation(settings.Timezone)
	if err == nil {
		current = current.In(location)
	}
	scheduledClock, err := time.Parse("15:04", settings.Time)
	if err != nil {
		return "", false
	}
	if settings.Schedule == "weekly" {
		daysSinceScheduled := (int(current.Weekday()) - settings.Weekday + 7) % 7
		scheduledDate := current.AddDate(0, 0, -daysSinceScheduled)
		scheduledAt := time.Date(scheduledDate.Year(), scheduledDate.Month(), scheduledDate.Day(), scheduledClock.Hour(), scheduledClock.Minute(), 0, 0, current.Location())
		if current.Before(scheduledAt) {
			return "", false
		}
		year, week := scheduledAt.ISOWeek()
		return fmt.Sprintf("weekly:%d-%02d", year, week), true
	}
	scheduledAt := time.Date(current.Year(), current.Month(), current.Day(), scheduledClock.Hour(), scheduledClock.Minute(), 0, 0, current.Location())
	if current.Before(scheduledAt) {
		return "", false
	}
	return "daily:" + current.Format("2006-01-02"), true
}

func (s *Server) loadControllerBackupSettings(ctx context.Context) (controllerBackupSettingsState, error) {
	items, err := s.store.ListSettings(ctx)
	if err != nil {
		return controllerBackupSettingsState{}, err
	}
	state := controllerBackupSettingsState{
		Enabled:         settingBool(items, controllerBackupEnabledSetting, false),
		Schedule:        strings.TrimSpace(items[controllerBackupScheduleSetting]),
		Time:            strings.TrimSpace(items[controllerBackupTimeSetting]),
		Weekday:         settingInt(items, controllerBackupWeekdaySetting, 0, 0, 6),
		LocalRetention:  settingInt(items, controllerBackupLocalRetentionSetting, 3, 1, 100),
		RemoteRetention: settingInt(items, controllerBackupRemoteRetentionSetting, 30, 1, 365),
		UpdateRetention: settingInt(items, controllerBackupUpdateRetentionSetting, 2, 0, 10),
		Timezone:        strings.TrimSpace(items["traffic_timezone"]),
		LastSuccessAt:   items[controllerBackupLastSuccessSetting],
		LastError:       items[controllerBackupLastErrorSetting],
	}
	if state.Schedule != "daily" && state.Schedule != "weekly" {
		state.Schedule = "daily"
	}
	if _, err := time.Parse("15:04", state.Time); err != nil {
		state.Time = "03:00"
	}
	if state.Timezone == "" {
		state.Timezone = "Asia/Shanghai"
	}
	if _, err := time.LoadLocation(state.Timezone); err != nil {
		state.Timezone = "Asia/Shanghai"
	}
	if raw := strings.TrimSpace(items[controllerBackupDestinationSetting]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &state.Destination); err != nil {
			return controllerBackupSettingsState{}, errors.New("备份目标设置已损坏，请重新保存")
		}
	}
	if raw := strings.TrimSpace(items[controllerBackupSecretsSetting]); raw != "" {
		plain, err := security.DecryptSecret(s.sessionSecret, controllerBackupSecretsSetting, raw)
		if err != nil {
			return controllerBackupSettingsState{}, errors.New("备份加密设置无法读取，请重新设置恢复密码")
		}
		if err := json.Unmarshal([]byte(plain), &state.Secrets); err != nil {
			return controllerBackupSettingsState{}, errors.New("备份加密设置已损坏，请重新设置恢复密码")
		}
	}
	return state, nil
}

func publicControllerBackupSettings(settings controllerBackupSettingsState) map[string]any {
	return map[string]any{
		"enabled":                settings.Enabled,
		"schedule":               settings.Schedule,
		"time":                   settings.Time,
		"weekday":                settings.Weekday,
		"local_retention":        settings.LocalRetention,
		"remote_retention":       settings.RemoteRetention,
		"update_retention":       settings.UpdateRetention,
		"destination":            settings.Destination,
		"password_configured":    settings.Secrets.RecoveryPassword != "",
		"destination_configured": settings.Destination.Enabled && destinationSecretsConfigured(settings.Destination, settings.Secrets.Remote),
		"last_success_at":        settings.LastSuccessAt,
		"last_error":             localizeBackupErrorMessage(settings.LastError),
	}
}

func destinationSecretsConfigured(destination backup.Destination, secrets backup.RemoteSecrets) bool {
	switch strings.ToLower(strings.TrimSpace(destination.Provider)) {
	case "s3":
		return strings.TrimSpace(secrets.AccessKey) != "" && strings.TrimSpace(secrets.SecretKey) != ""
	case "webdav":
		return strings.TrimSpace(secrets.Username) != "" && strings.TrimSpace(secrets.Password) != ""
	default:
		return false
	}
}

func controllerBackupRemoteReady(item model.ControllerBackup, settings controllerBackupSettingsState) bool {
	return settings.Destination.Enabled && item.RemoteStatus == "available" && item.RemoteKey != "" && item.RemoteTarget == backup.DestinationID(settings.Destination)
}

func (s *Server) controllerBackups(w http.ResponseWriter, r *http.Request) {
	if !s.backupConfigured || s.backupManager == nil {
		fail(w, errors.New("主控备份目录不可用，请检查 OBOARD_BACKUP_DIR"), http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings, err := s.loadControllerBackupSettings(r.Context())
		if err != nil {
			fail(w, localizeBackupError(err), 500)
			return
		}
		items, err := s.store.ListControllerBackups(r.Context())
		if err != nil {
			fail(w, localizeBackupError(err), 500)
			return
		}
		for i := range items {
			items[i].RemoteReady = controllerBackupRemoteReady(items[i], settings)
			items[i].RemoteError = localizeBackupErrorMessage(items[i].RemoteError)
		}
		updateBackups, _, _ := s.listControllerUpdateBackups()
		updateRetention := s.controllerUpdateRetention()
		payload := map[string]any{"settings": publicControllerBackupSettings(settings), "backups": items, "update_backups": updateBackups, "update_retention": updateRetention}
		if progress, ok := s.currentBackupProgress(); ok {
			payload["progress"] = progress
		}
		write(w, 200, payload)
	case http.MethodPost:
		var req struct {
			UploadRemote *bool `json:"upload_remote"`
		}
		if !decode(w, r, &req) {
			return
		}
		uploadRemote := true
		if req.UploadRemote != nil {
			uploadRemote = *req.UploadRemote
		}
		item, err := s.enqueueControllerBackup(r.Context(), "manual", uploadRemote, false)
		if err != nil {
			if errors.Is(err, errBackupRecoveryPasswordRequired) {
				fail(w, err, http.StatusConflict)
			} else {
				fail(w, localizeBackupError(err), 500)
			}
			return
		}
		auditReq(s, r, "create", "controller-backup", item.ID)
		write(w, http.StatusAccepted, map[string]any{"backup": item})
	default:
		method(w)
	}
}

func (s *Server) controllerBackupSettings(w http.ResponseWriter, r *http.Request) {
	if !s.backupConfigured || s.backupManager == nil {
		fail(w, errors.New("主控备份目录不可用，请检查 OBOARD_BACKUP_DIR"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		settings, err := s.loadControllerBackupSettings(r.Context())
		if err != nil {
			fail(w, localizeBackupError(err), 500)
			return
		}
		write(w, 200, map[string]any{"settings": publicControllerBackupSettings(settings)})
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		method(w)
		return
	}
	var req controllerBackupSettingsRequest
	if !decode(w, r, &req) {
		return
	}
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	state, err := s.loadControllerBackupSettings(r.Context())
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	if req.Enabled != nil {
		state.Enabled = *req.Enabled
	}
	if req.Schedule != "" {
		state.Schedule = strings.ToLower(strings.TrimSpace(req.Schedule))
	}
	if state.Schedule != "daily" && state.Schedule != "weekly" {
		fail(w, errors.New("备份计划只能选择每日或每周"), 400)
		return
	}
	if req.Time != "" {
		state.Time = strings.TrimSpace(req.Time)
	}
	if _, err := time.Parse("15:04", state.Time); err != nil {
		fail(w, errors.New("备份时间格式应为 HH:MM"), 400)
		return
	}
	if req.Weekday >= 0 && req.Weekday <= 6 {
		state.Weekday = req.Weekday
	}
	if req.LocalRetention != 0 {
		state.LocalRetention = req.LocalRetention
	}
	if req.RemoteRetention != 0 {
		state.RemoteRetention = req.RemoteRetention
	}
	if req.UpdateRetention != nil {
		state.UpdateRetention = *req.UpdateRetention
	}
	if state.LocalRetention < 1 || state.LocalRetention > 100 || state.RemoteRetention < 1 || state.RemoteRetention > 365 || state.UpdateRetention < 0 || state.UpdateRetention > 10 {
		fail(w, errors.New("本地保留数量应为 1 至 100，远端保留数量应为 1 至 365，更新快照保留数量应为 0 至 10"), 400)
		return
	}
	state.Destination = req.Destination
	state.Destination.Provider = strings.ToLower(strings.TrimSpace(state.Destination.Provider))
	if err := backup.ValidateDestination(state.Destination); err != nil {
		fail(w, fmt.Errorf("备份目标无效：%s", localizeBackupErrorMessage(err.Error())), 400)
		return
	}
	if strings.TrimSpace(req.RecoveryPassword) != "" {
		if len([]rune(req.RecoveryPassword)) < 6 {
			fail(w, errors.New("恢复密码至少需要 6 个字符"), 400)
			return
		}
		state.Secrets.RecoveryPassword = req.RecoveryPassword
	}
	if req.S3AccessKey != "" {
		state.Secrets.Remote.AccessKey = req.S3AccessKey
	}
	if req.S3SecretKey != "" {
		state.Secrets.Remote.SecretKey = req.S3SecretKey
	}
	if req.WebDAVUsername != "" {
		state.Secrets.Remote.Username = req.WebDAVUsername
	}
	if req.WebDAVPassword != "" {
		state.Secrets.Remote.Password = req.WebDAVPassword
	}
	if strings.TrimSpace(state.Secrets.RecoveryPassword) == "" {
		fail(w, errors.New("请设置备份恢复密码后再保存"), http.StatusConflict)
		return
	}
	if state.Destination.Enabled && !destinationSecretsConfigured(state.Destination, state.Secrets.Remote) {
		fail(w, errors.New("请填写已启用备份目标的访问凭据"), http.StatusConflict)
		return
	}
	destinationData, err := json.Marshal(state.Destination)
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	secretData, err := json.Marshal(state.Secrets)
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	wrapped, err := security.EncryptSecret(s.sessionSecret, controllerBackupSecretsSetting, string(secretData))
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	values := map[string]string{
		controllerBackupEnabledSetting:         strconv.FormatBool(state.Enabled),
		controllerBackupScheduleSetting:        state.Schedule,
		controllerBackupTimeSetting:            state.Time,
		controllerBackupWeekdaySetting:         strconv.Itoa(state.Weekday),
		controllerBackupLocalRetentionSetting:  strconv.Itoa(state.LocalRetention),
		controllerBackupRemoteRetentionSetting: strconv.Itoa(state.RemoteRetention),
		controllerBackupUpdateRetentionSetting: strconv.Itoa(state.UpdateRetention),
		controllerBackupDestinationSetting:     string(destinationData),
		controllerBackupSecretsSetting:         wrapped,
	}
	if err := s.store.SetSettings(r.Context(), values); err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	// Enforce update backup retention immediately when the user changes it.
	s.retainControllerUpdateBackups()
	auditReq(s, r, "update", "controller-backup", "settings")
	write(w, 200, map[string]any{"settings": publicControllerBackupSettings(state)})
}

func (s *Server) controllerBackupTestDestination(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	state, err := s.loadControllerBackupSettings(r.Context())
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	var req controllerBackupSettingsRequest
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Destination.Provider) != "" || strings.TrimSpace(req.Destination.Endpoint) != "" {
		state.Destination = req.Destination
		state.Destination.Provider = strings.ToLower(strings.TrimSpace(state.Destination.Provider))
	}
	if req.S3AccessKey != "" {
		state.Secrets.Remote.AccessKey = req.S3AccessKey
	}
	if req.S3SecretKey != "" {
		state.Secrets.Remote.SecretKey = req.S3SecretKey
	}
	if req.WebDAVUsername != "" {
		state.Secrets.Remote.Username = req.WebDAVUsername
	}
	if req.WebDAVPassword != "" {
		state.Secrets.Remote.Password = req.WebDAVPassword
	}
	if !state.Destination.Enabled {
		fail(w, errors.New("请先启用第三方备份目标"), http.StatusConflict)
		return
	}
	if !destinationSecretsConfigured(state.Destination, state.Secrets.Remote) {
		fail(w, errors.New("请填写第三方备份目标的访问凭据"), http.StatusConflict)
		return
	}
	if err := backup.TestDestination(r.Context(), nil, state.Destination, state.Secrets.Remote); err != nil {
		fail(w, fmt.Errorf("第三方备份目标无法连接：%s", localizeBackupErrorMessage(err.Error())), http.StatusBadGateway)
		return
	}
	auditReq(s, r, "test", "controller-backup", state.Destination.Provider)
	write(w, 200, map[string]any{"message": "第三方备份目标连接成功"})
}

func (s *Server) controllerBackupUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	if !s.backupConfigured || s.backupManager == nil {
		fail(w, errors.New("主控备份目录不可用，请检查 OBOARD_BACKUP_DIR"), http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(8<<30)+(16<<20))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		fail(w, errors.New("备份文件无法读取或超过允许大小"), 400)
		return
	}
	defer r.MultipartForm.RemoveAll()
	file, _, err := r.FormFile("backup")
	if err != nil {
		fail(w, errors.New("请选择备份文件"), 400)
		return
	}
	defer file.Close()
	password := r.FormValue("recovery_password")
	if strings.TrimSpace(password) == "" {
		fail(w, errors.New("请输入该备份的恢复密码"), 400)
		return
	}
	s.backupRunMu.Lock()
	defer s.backupRunMu.Unlock()
	path, size, err := s.backupManager.SaveUpload(io.Reader(file))
	if err != nil {
		fail(w, localizeBackupError(err), 400)
		return
	}
	manifest, err := s.backupManager.Validate(path, password)
	if err != nil {
		_ = os.Remove(path)
		fail(w, localizeBackupError(err), 400)
		return
	}
	if err := backup.CheckCompatibility(manifest.SourceVersion, version.Version); err != nil {
		_ = os.Remove(path)
		fail(w, fmt.Errorf("该备份与当前主控版本不兼容：%s", localizeBackupErrorMessage(err.Error())), http.StatusConflict)
		return
	}
	item := &model.ControllerBackup{ID: manifest.ID, Name: filepath.Base(path), Origin: "uploaded", LocalPath: path, LocalStatus: "available", RemoteStatus: "disabled", SizeBytes: size, SourceVersion: manifest.SourceVersion, FormatVersion: manifest.FormatVersion}
	if err := s.store.CreateControllerBackup(r.Context(), item); err != nil {
		_ = os.Remove(path)
		fail(w, localizeBackupError(err), 500)
		return
	}
	state, _ := s.loadControllerBackupSettings(r.Context())
	_ = s.enforceControllerBackupRetention(r.Context(), state)
	auditReq(s, r, "upload", "controller-backup", item.ID)
	write(w, http.StatusCreated, map[string]any{"backup": item, "inspection": backup.Inspection{Manifest: manifest}})
}

func (s *Server) controllerBackupSubroutes(w http.ResponseWriter, r *http.Request) {
	parts := pathParts(r.URL.Path, "/api/v1/backups/")
	if len(parts) < 1 || strings.TrimSpace(parts[0]) == "" {
		notFound(w, r)
		return
	}
	item, err := s.store.GetControllerBackup(r.Context(), parts[0])
	if err != nil {
		fail(w, errors.New("备份不存在"), http.StatusNotFound)
		return
	}
	if len(parts) == 2 && parts[1] == "download" {
		s.controllerBackupDownload(w, r, item)
		return
	}
	if len(parts) == 2 && parts[1] == "restore" {
		s.controllerBackupRestore(w, r, item)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodDelete {
		s.controllerBackupDelete(w, r, item)
		return
	}
	method(w)
}

func (s *Server) controllerBackupDownload(w http.ResponseWriter, r *http.Request, item *model.ControllerBackup) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	if s.backupManager == nil {
		fail(w, errors.New("主控备份目录不可用"), http.StatusServiceUnavailable)
		return
	}
	settings, err := s.loadControllerBackupSettings(r.Context())
	if err != nil {
		fail(w, localizeBackupError(err), http.StatusBadGateway)
		return
	}
	needsFetch := true
	if item.LocalPath != "" && s.backupManager.ContainsLocal(item.LocalPath) {
		if info, statErr := s.backupManager.StatLocal(item.LocalPath); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
			needsFetch = false
		}
	}
	if needsFetch {
		s.backupRunMu.Lock()
		err = s.ensureControllerBackupLocal(r.Context(), settings, item)
		s.backupRunMu.Unlock()
		if err != nil {
			fail(w, localizeBackupError(err), http.StatusBadGateway)
			return
		}
	}
	file, err := s.backupManager.OpenLocal(item.LocalPath)
	if err != nil {
		fail(w, errors.New("本地备份文件不可用"), http.StatusNotFound)
		return
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		fail(w, localizeBackupError(err), 500)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", item.Name))
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, item.Name, info.ModTime(), file)
}

func (s *Server) controllerBackupDelete(w http.ResponseWriter, r *http.Request, item *model.ControllerBackup) {
	if s.backupManager == nil {
		fail(w, errors.New("主控备份目录不可用"), http.StatusServiceUnavailable)
		return
	}
	s.backupRunMu.Lock()
	defer s.backupRunMu.Unlock()
	state, err := s.loadControllerBackupSettings(r.Context())
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	remoteDeleted := false
	if controllerBackupRemoteReady(*item, state) {
		if err := backup.Delete(r.Context(), nil, state.Destination, state.Secrets.Remote, item.RemoteKey); err != nil {
			fail(w, fmt.Errorf("删除远端备份失败：%s", localizeBackupErrorMessage(err.Error())), http.StatusBadGateway)
			return
		}
		remoteDeleted = true
	}
	if item.LocalPath != "" && s.backupManager.ContainsLocal(item.LocalPath) {
		if err := s.backupManager.RemoveLocal(item.LocalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			fail(w, localizeBackupError(err), 500)
			return
		}
	}
	if err := s.store.DeleteControllerBackup(r.Context(), item.ID); err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	auditReq(s, r, "delete", "controller-backup", item.ID)
	message := "本地记录已删除"
	if remoteDeleted {
		message = "本地和第三方备份已删除"
	} else if item.RemoteStatus == "available" {
		message = "本地记录已删除；第三方目标已变更，请在旧存储中手动删除远端文件"
	}
	write(w, 200, map[string]any{"message": message})
}

func (s *Server) controllerBackupRestore(w http.ResponseWriter, r *http.Request, item *model.ControllerBackup) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	if s.backupManager == nil {
		fail(w, errors.New("主控备份目录不可用"), http.StatusServiceUnavailable)
		return
	}
	var req struct {
		RecoveryPassword string `json:"recovery_password"`
	}
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.RecoveryPassword) == "" {
		fail(w, errors.New("请输入备份恢复密码"), 400)
		return
	}
	s.backupRunMu.Lock()
	defer s.backupRunMu.Unlock()
	state, err := s.loadControllerBackupSettings(r.Context())
	if err != nil {
		fail(w, localizeBackupError(err), 500)
		return
	}
	if err := s.ensureControllerBackupLocal(r.Context(), state, item); err != nil {
		fail(w, localizeBackupError(err), http.StatusBadGateway)
		return
	}
	protectionPassword := state.Secrets.RecoveryPassword
	if protectionPassword == "" {
		protectionPassword = req.RecoveryPassword
	}
	if err := s.pruneExpiredPreRestoreBackups(r.Context()); err != nil {
		log.Printf("prune expired pre_restore backups: %v", err)
	}
	if _, err := s.createControllerDataBackupWithPassword(r.Context(), state, protectionPassword, "pre_restore", false, true); err != nil {
		fail(w, fmt.Errorf("恢复前保护备份创建失败：%s", localizeBackupErrorMessage(err.Error())), 500)
		return
	}
	staged, err := s.backupManager.StageRestore(r.Context(), item.LocalPath, req.RecoveryPassword, version.Version)
	if err != nil {
		fail(w, fmt.Errorf("备份无法恢复：%s", localizeBackupErrorMessage(err.Error())), http.StatusConflict)
		return
	}
	auditReq(s, r, "restore", "controller-backup", staged.Manifest.ID)
	write(w, http.StatusAccepted, map[string]any{"message": "备份已验证，主控即将重启并恢复数据", "backup": item})
	if s.backupRestart != nil {
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.backupRestart()
		}()
	}
}

func (s *Server) createControllerDataBackup(ctx context.Context, settings controllerBackupSettingsState, origin string, uploadRemote bool, protected bool) (*model.ControllerBackup, error) {
	return s.createControllerDataBackupWithPassword(ctx, settings, settings.Secrets.RecoveryPassword, origin, uploadRemote, protected)
}

func (s *Server) createControllerDataBackupWithPassword(ctx context.Context, settings controllerBackupSettingsState, password, origin string, uploadRemote bool, protected bool) (*model.ControllerBackup, error) {
	return s.createControllerDataBackupWithPasswordAndID(ctx, settings, password, origin, uploadRemote, protected, "")
}

func (s *Server) createControllerDataBackupWithPasswordAndID(ctx context.Context, settings controllerBackupSettingsState, password, origin string, uploadRemote bool, protected bool, id string) (*model.ControllerBackup, error) {
	if s.backupManager == nil {
		return nil, errors.New("主控备份目录不可用")
	}
	s.cleanupZeroByteControllerBackupFiles(ctx)
	created, err := s.backupManager.CreateWithProgress(ctx, password, id, nil)
	if err != nil {
		return nil, err
	}
	item := &model.ControllerBackup{ID: created.Manifest.ID, Name: filepath.Base(created.Path), Origin: origin, LocalPath: created.Path, LocalStatus: "available", RemoteStatus: "disabled", SizeBytes: created.Size, SourceVersion: created.Manifest.SourceVersion, FormatVersion: created.Manifest.FormatVersion, Protected: protected}
	if id != "" {
		if err := s.store.CompleteControllerBackup(ctx, item.ID, item.Name, item.LocalPath, item.SizeBytes, item.SourceVersion, item.FormatVersion); err != nil {
			_ = s.backupManager.RemoveLocal(created.Path)
			return nil, err
		}
	} else if err := s.store.CreateControllerBackup(ctx, item); err != nil {
		_ = s.backupManager.RemoveLocal(created.Path)
		return nil, err
	}
	if uploadRemote && settings.Destination.Enabled {
		key := backup.ObjectKey(settings.Destination, item.Name)
		target := backup.DestinationID(settings.Destination)
		item.RemoteKey, item.RemoteTarget = key, target
		file, openErr := s.backupManager.OpenLocal(item.LocalPath)
		uploadErr := openErr
		if openErr == nil {
			uploadErr = backup.Upload(ctx, nil, settings.Destination, settings.Secrets.Remote, key, file)
			if closeErr := file.Close(); uploadErr == nil {
				uploadErr = closeErr
			}
		}
		if uploadErr != nil {
			item.RemoteStatus, item.RemoteError = "failed", localizeBackupErrorMessage(uploadErr.Error())
			_ = s.store.UpdateControllerBackupRemote(ctx, item.ID, key, target, item.RemoteStatus, item.RemoteError)
		} else {
			item.RemoteStatus, item.RemoteReady = "available", true
			_ = s.store.UpdateControllerBackupRemote(ctx, item.ID, key, target, item.RemoteStatus, "")
		}
	}
	if err := s.enforceControllerBackupRetention(ctx, settings); err != nil {
		return item, err
	}
	return item, nil
}

func (s *Server) enforceControllerBackupRetention(ctx context.Context, settings controllerBackupSettingsState) error {
	items, err := s.store.ListControllerBackups(ctx)
	if err != nil {
		return err
	}
	localKept := 0
	for _, item := range items {
		if item.LocalPath == "" || item.Protected || item.Origin == "pre_restore" || item.Origin == "pre_update" {
			continue
		}
		localKept++
		if localKept <= settings.LocalRetention {
			continue
		}
		if s.backupManager != nil && s.backupManager.ContainsLocal(item.LocalPath) {
			if err := s.backupManager.RemoveLocal(item.LocalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := s.store.ExpireControllerBackupLocal(ctx, item.ID); err != nil {
			return err
		}
	}
	remoteKept := 0
	currentTarget := backup.DestinationID(settings.Destination)
	for _, item := range items {
		if item.RemoteStatus != "available" || item.RemoteKey == "" || item.RemoteTarget != currentTarget || item.Protected || item.Origin == "pre_restore" || item.Origin == "pre_update" || !settings.Destination.Enabled {
			continue
		}
		remoteKept++
		if remoteKept <= settings.RemoteRetention {
			continue
		}
		if settings.Destination.Enabled {
			if err := backup.Delete(ctx, nil, settings.Destination, settings.Secrets.Remote, item.RemoteKey); err != nil {
				return err
			}
		}
		if err := s.store.ExpireControllerBackupRemote(ctx, item.ID); err != nil {
			return err
		}
	}
	if err := s.enforcePreRestoreRetention(ctx, items); err != nil {
		return err
	}
	return nil
}

func (s *Server) enforcePreRestoreRetention(ctx context.Context, items []model.ControllerBackup) error {
	preRestoreKept := 0
	now := time.Now()
	for _, item := range items {
		if item.Origin != "pre_restore" || !item.Protected {
			continue
		}
		expiredByAge := false
		if !item.CreatedAt.IsZero() && now.Sub(item.CreatedAt) > controllerBackupPreRestoreMaxAge {
			expiredByAge = true
		}
		preRestoreKept++
		shouldKeep := preRestoreKept <= controllerBackupPreRestoreRetention && !expiredByAge
		if shouldKeep {
			continue
		}
		if item.LocalPath != "" && s.backupManager != nil && s.backupManager.ContainsLocal(item.LocalPath) {
			if err := s.backupManager.RemoveLocal(item.LocalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if item.LocalPath != "" {
			if err := s.store.ExpireControllerBackupLocal(ctx, item.ID); err != nil {
				return err
			}
			item.LocalPath = ""
		}
		if item.RemoteStatus == "available" && item.RemoteKey != "" {
			if err := s.store.ExpireControllerBackupRemote(ctx, item.ID); err != nil {
				return err
			}
			item.RemoteStatus = "expired"
		}
		if item.LocalPath == "" && item.RemoteStatus != "available" {
			_ = s.store.DeleteControllerBackup(ctx, item.ID)
		}
	}
	return nil
}

func (s *Server) pruneExpiredPreRestoreBackups(ctx context.Context) error {
	items, err := s.store.ListControllerBackups(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for i := range items {
		item := &items[i]
		if item.Origin != "pre_restore" || !item.Protected {
			continue
		}
		if item.CreatedAt.IsZero() || now.Sub(item.CreatedAt) <= controllerBackupPreRestoreMaxAge {
			continue
		}
		if item.LocalPath != "" && s.backupManager != nil && s.backupManager.ContainsLocal(item.LocalPath) {
			_ = s.backupManager.RemoveLocal(item.LocalPath)
			if err := s.store.ExpireControllerBackupLocal(ctx, item.ID); err == nil {
				item.LocalPath = ""
			}
		}
	}
	return s.enforcePreRestoreRetention(ctx, items)
}

func (s *Server) ensureControllerBackupLocal(ctx context.Context, settings controllerBackupSettingsState, item *model.ControllerBackup) error {
	if s.backupManager == nil {
		return errors.New("主控备份目录不可用")
	}
	if item.LocalPath != "" {
		if info, err := s.backupManager.StatLocal(item.LocalPath); err == nil && info.Mode().IsRegular() {
			return nil
		}
	}
	if !controllerBackupRemoteReady(*item, settings) {
		return errors.New("本地备份已不可用，且当前第三方目标无法取回该副本")
	}
	destination, output, err := s.backupManager.CreateLocal("oboard-remote-" + item.ID + ".obk")
	if errors.Is(err, os.ErrExist) {
		_ = s.backupManager.RemoveLocal(filepath.Join(s.backupManager.Root(), "oboard-remote-"+item.ID+".obk"))
		destination, output, err = s.backupManager.CreateLocal("oboard-remote-" + item.ID + ".obk")
	}
	if err != nil {
		return err
	}
	size, downloadErr := backup.Download(ctx, nil, settings.Destination, settings.Secrets.Remote, item.RemoteKey, output)
	closeErr := output.Close()
	if downloadErr != nil || closeErr != nil {
		_ = s.backupManager.RemoveLocal(destination)
		if downloadErr != nil {
			return fmt.Errorf("从第三方目标取回备份失败：%w", downloadErr)
		}
		return fmt.Errorf("保存第三方备份失败：%w", closeErr)
	}
	manifest, err := s.backupManager.Verify(destination)
	if err != nil || manifest.ID != item.ID {
		_ = s.backupManager.RemoveLocal(destination)
		if err != nil {
			return fmt.Errorf("第三方备份完整性校验失败：%w", err)
		}
		return errors.New("第三方备份与本地记录不匹配")
	}
	if err := s.store.UpdateControllerBackupLocal(ctx, item.ID, destination, "available", size); err != nil {
		_ = s.backupManager.RemoveLocal(destination)
		return err
	}
	item.LocalPath, item.LocalStatus, item.SizeBytes = destination, "available", size
	return nil
}

func (s *Server) cleanupZeroByteControllerBackupFiles(ctx context.Context) {
	if s.backupManager == nil {
		return
	}
	items, err := s.store.ListControllerBackups(ctx)
	if err == nil {
		for _, item := range items {
			if item.LocalPath == "" || !s.backupManager.ContainsLocal(item.LocalPath) {
				continue
			}
			info, statErr := s.backupManager.StatLocal(item.LocalPath)
			if statErr != nil || !info.Mode().IsRegular() || info.Size() != 0 {
				continue
			}
			if removeErr := s.backupManager.RemoveLocal(item.LocalPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				log.Printf("remove zero-byte Controller backup %s: %v", item.LocalPath, removeErr)
				continue
			}
			if item.RemoteStatus == "available" && item.RemoteKey != "" {
				if expireErr := s.store.ExpireControllerBackupLocal(ctx, item.ID); expireErr != nil {
					log.Printf("expire zero-byte Controller backup record %s: %v", item.ID, expireErr)
				}
				continue
			}
			if deleteErr := s.store.DeleteControllerBackup(ctx, item.ID); deleteErr != nil {
				log.Printf("delete zero-byte Controller backup record %s: %v", item.ID, deleteErr)
			}
		}
	}
	if _, err := s.backupManager.RemoveZeroByteBackups(); err != nil {
		log.Printf("remove orphan zero-byte Controller backups: %v", err)
	}
}

func (s *Server) reconcileControllerBackupFiles(ctx context.Context) {
	if s.backupManager == nil {
		return
	}
	s.cleanupZeroByteControllerBackupFiles(ctx)
	items, err := s.store.ListControllerBackups(ctx)
	if err != nil {
		return
	}
	for _, item := range items {
		if item.LocalPath == "" {
			continue
		}
		info, statErr := s.backupManager.StatLocal(item.LocalPath)
		if statErr != nil || !info.Mode().IsRegular() {
			_ = s.store.ExpireControllerBackupLocal(ctx, item.ID)
		}
	}
}

func (s *Server) reconcileRestoredDeployment(ctx context.Context) {
	settings, err := s.store.ListSettings(ctx)
	if err != nil || !settingBool(settings, controllerBackupRestoreReconcileSetting, false) {
		return
	}
	_ = s.store.RevokePluginAuthorityAfterRestore(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/deployments/apply", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), userKey, &model.User{Role: model.RoleAdmin, Username: "restore"}))
	result := httptest.NewRecorder()
	s.applyDeployment(result, req)
	if result.Code != http.StatusAccepted {
		_ = s.store.SetSetting(ctx, controllerBackupLastErrorSetting, "恢复后的节点配置下发失败")
		return
	}
	_ = s.store.SetSettings(ctx, map[string]string{controllerBackupRestoreReconcileSetting: "false", controllerBackupLastErrorSetting: ""})
}
