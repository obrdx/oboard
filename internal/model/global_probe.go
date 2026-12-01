package model

import (
	"encoding/json"
	"time"
)

// Global probes are one-shot, operator-started network measurements from many
// servers at once. They are never scheduled; only summarized results are kept,
// for as long as the monitoring retention setting allows.
const (
	GlobalProbeKindPing     = "ping"
	GlobalProbeKindTrace    = "trace"
	GlobalProbeKindBestPath = "best_path"

	GlobalProbeRunning   = "running"
	GlobalProbeCompleted = "completed"
	GlobalProbePartial   = "partial"
	GlobalProbeFailed    = "failed"
	GlobalProbeCancelled = "cancelled"

	// GlobalProbeModeAuto is the only best-path mode: every segment is
	// measured with ICMP first and with TCP when ICMP is lost, partial or
	// intercepted, and keeps whichever answer is trustworthy.
	GlobalProbeModeAuto = "auto"

	GlobalProbeDestinationServer = "server"
	GlobalProbeDestinationTarget = "target"

	GlobalProbeMaxServers            = 200
	GlobalProbeMaxRelays             = 5
	GlobalProbeDefaultRelays         = 3
	GlobalProbeDefaultRelayPenaltyMS = 2
	GlobalProbeMaxRelayPenaltyMS     = 100
	GlobalProbeMaxRunning            = 2
	GlobalProbeMaxBestPathCandidates = 126
)

type GlobalProbeDestination struct {
	Kind     string `json:"kind"`
	ServerID int64  `json:"server_id,omitempty"`
	Target   string `json:"target,omitempty"`
}

// GlobalProbeRequest is the normalized request of one run. ServerIDs is the
// measured set for ping/trace and the relay candidate set for best_path.
type GlobalProbeRequest struct {
	Kind           string                  `json:"kind"`
	Target         string                  `json:"target,omitempty"`
	IPFamily       string                  `json:"ip_family,omitempty"`
	Mode           string                  `json:"mode,omitempty"`
	Port           int                     `json:"port,omitempty"`
	AllServers     bool                    `json:"all_servers,omitempty"`
	ServerIDs      []int64                 `json:"server_ids,omitempty"`
	SourceServerID int64                   `json:"source_server_id,omitempty"`
	Destination    *GlobalProbeDestination `json:"destination,omitempty"`
	MaxRelays      int                     `json:"max_relays,omitempty"`
	RelayPenaltyMS *float64                `json:"relay_penalty_ms,omitempty"`
	// RelayPort overrides the TCP port a best path measures on every relay
	// and destination server; 0 uses each server's own TCP proxy inbound
	// port, then the first of 22, 80 and 443 that accepts a connection.
	RelayPort int `json:"relay_port,omitempty"`
	Count     int `json:"count,omitempty"`
}

type GlobalProbeProgress struct {
	Done  int `json:"done"`
	Total int `json:"total"`
}

type GlobalProbeRun struct {
	ID            int64                     `json:"id"`
	Kind          string                    `json:"kind"`
	Request       GlobalProbeRequest        `json:"request"`
	Status        string                    `json:"status"`
	Error         string                    `json:"error,omitempty"`
	Progress      GlobalProbeProgress       `json:"progress"`
	Result        json.RawMessage           `json:"result,omitempty"`
	ServerIDs     []int64                   `json:"server_ids"`
	PrincipalID   string                    `json:"-"`
	RequestedBy   string                    `json:"requested_by"`
	CreatedAt     time.Time                 `json:"created_at"`
	FinishedAt    *time.Time                `json:"finished_at,omitempty"`
	ServerResults []GlobalProbeServerResult `json:"server_results,omitempty"`
}

type GlobalProbeServerResult struct {
	ServerID   int64           `json:"server_id"`
	ServerName string          `json:"server_name"`
	Status     string          `json:"status"`
	Error      string          `json:"error,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	FinishedAt time.Time       `json:"finished_at"`
}
