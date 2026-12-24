package controllerupdate

import "time"

const (
	OperationTimeout  = 40 * time.Minute
	DefaultSocketPath = "/run/oboard/controller-updater.sock"
	ManifestName      = "controller-release-manifest.json"
	ManifestSchema    = 1
)

type Artifact struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type ChannelRequest struct {
	Channel string `json:"channel"`
}

type Manifest struct {
	Schema    int        `json:"schema"`
	Channel   string     `json:"channel"`
	Version   string     `json:"version"`
	Build     string     `json:"build"`
	Commit    string     `json:"commit"`
	Date      string     `json:"date"`
	Artifacts []Artifact `json:"artifacts"`
}

type BuildInfo struct {
	Version string `json:"version"`
	Build   string `json:"build"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

type Status struct {
	Channel                 string            `json:"channel"`
	Current                 BuildInfo         `json:"current"`
	Available               BuildInfo         `json:"available"`
	UpdateAvailable         bool              `json:"update_available"`
	AutoUpdateEnabled       bool              `json:"auto_update_enabled"`
	AutoUpdateIntervalHours int               `json:"auto_update_interval_hours"`
	AutoUpdateBackupEnabled bool              `json:"auto_update_backup_enabled"`
	CanCancel               bool              `json:"can_cancel"`
	State                   string            `json:"status"`
	LastCheckedAt           string            `json:"last_checked_at,omitempty"`
	LastError               string            `json:"last_error,omitempty"`
	BackupPath              string            `json:"backup_path,omitempty"`
	ManualCommand           string            `json:"manual_command,omitempty"`
	Download                *DownloadProgress `json:"download,omitempty"`
	RestartDurationMS       int64             `json:"restart_duration_ms,omitempty"`
	InstallDurationMS       int64             `json:"install_duration_ms,omitempty"`
	Operation               *UpdateOperation  `json:"operation,omitempty"`
}

// UpdateOperation is Controller orchestration state. The privileged updater
// never produces these fields.
type UpdateOperation struct {
	Active          bool                  `json:"active"`
	Phase           string                `json:"phase"`
	StartedAt       string                `json:"started_at,omitempty"`
	TargetBuild     string                `json:"target_build,omitempty"`
	ProgressPercent float64               `json:"progress_percent,omitempty"`
	Backup          *UpdateBackupProgress `json:"backup,omitempty"`
}

type UpdateBackupProgress struct {
	TotalPages     int   `json:"total_pages"`
	RemainingPages int   `json:"remaining_pages"`
	SizeBytes      int64 `json:"size_bytes"`
}

func (s Status) CheckedAt() time.Time {
	value, _ := time.Parse(time.RFC3339Nano, s.LastCheckedAt)
	return value
}

// DownloadProgress contains no URLs or filesystem paths and is safe for all status surfaces.
type DownloadProgress struct {
	TargetBuild    string `json:"target_build"`
	Bytes          int64  `json:"bytes"`
	TotalBytes     int64  `json:"total_bytes"`
	BytesPerSecond int64  `json:"bytes_per_second"`
	Attempt        int    `json:"attempt"`
	DurationMS     int64  `json:"duration_ms"`
	LastProgressAt string `json:"last_progress_at,omitempty"`
	Complete       bool   `json:"complete"`
}
