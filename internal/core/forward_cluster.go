package core

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const (
	MaxForwardClusterTargets = 16
	MaxForwardClusterWeight  = 1000
	MaxForwardClusterPrio    = 10000
)

var forwardClusterTargetIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// ForwardClusterEvaluation holds the deterministic runtime scheduling outcome
// for one cluster-enabled port forward rule.
type ForwardClusterEvaluation struct {
	ActiveTargets     []model.ForwardClusterTarget
	BalanceStrategy   string
	Paused            bool
	AllExhausted      bool
	NextState         model.ForwardClusterState
	TargetStatuses    []model.ForwardClusterTargetStatus
	DeploymentChanged bool
	StateChanged      bool
}

func IsPortForwardCluster(f model.PortForward) bool {
	return EffectiveForwardClusterMode(f) != model.ForwardClusterModeSingle
}

func EffectiveForwardClusterMode(f model.PortForward) model.ForwardClusterMode {
	mode := model.ForwardClusterMode(strings.ToLower(strings.TrimSpace(string(f.ClusterMode))))
	if mode == "" && f.ClusterConfig != nil {
		mode = model.ForwardClusterMode(strings.ToLower(strings.TrimSpace(string(f.ClusterConfig.Mode))))
	}
	if mode == "" {
		return model.ForwardClusterModeSingle
	}
	return mode
}

func ValidateForwardClusterMode(v model.ForwardClusterMode) error {
	switch v {
	case "", model.ForwardClusterModeSingle, model.ForwardClusterModeRoundRobin, model.ForwardClusterModeIPHash, model.ForwardClusterModeFailover:
		return nil
	default:
		return fmt.Errorf("unsupported cluster_mode %q", v)
	}
}

func ValidateForwardClusterExhaustedPolicy(v model.ForwardClusterExhaustedPolicy) error {
	switch v {
	case "", model.ForwardClusterExhaustedFallback, model.ForwardClusterExhaustedPause:
		return nil
	default:
		return fmt.Errorf("unsupported exhausted_policy %q", v)
	}
}

func NormalizePortForwardCluster(f *model.PortForward) {
	mode := EffectiveForwardClusterMode(*f)
	f.ClusterMode = mode
	if mode == model.ForwardClusterModeSingle {
		f.ClusterConfig = nil
		f.ClusterState = nil
		f.ClusterStatus = nil
		return
	}
	cfg := model.ForwardClusterConfig{
		Mode:                  mode,
		AutoRecover:           true,
		ExhaustedPolicy:       model.ForwardClusterExhaustedFallback,
		QuotaThresholdPercent: 100,
	}
	if f.ClusterConfig != nil {
		cfg = *f.ClusterConfig
		cfg.Mode = mode
	}
	if cfg.ExhaustedPolicy == "" {
		cfg.ExhaustedPolicy = model.ForwardClusterExhaustedFallback
	} else {
		cfg.ExhaustedPolicy = model.ForwardClusterExhaustedPolicy(strings.ToLower(strings.TrimSpace(string(cfg.ExhaustedPolicy))))
	}
	if cfg.QuotaThresholdPercent == 0 {
		cfg.QuotaThresholdPercent = 100
	}
	usedIDs := make(map[string]bool, len(cfg.Targets))
	normalizedTargets := make([]model.ForwardClusterTarget, 0, len(cfg.Targets))
	for i, target := range cfg.Targets {
		target.ID = strings.TrimSpace(target.ID)
		if target.ID == "" {
			for idx := i + 1; ; idx++ {
				candidate := "t" + strconv.Itoa(idx)
				if !usedIDs[candidate] {
					target.ID = candidate
					break
				}
			}
		}
		usedIDs[target.ID] = true
		target.Name = strings.TrimSpace(target.Name)
		target.TargetAddress = strings.TrimSpace(target.TargetAddress)
		if target.Weight == 0 {
			target.Weight = 1
		}
		if target.Priority == 0 {
			target.Priority = (i + 1) * 10
		}
		normalizedTargets = append(normalizedTargets, target)
	}
	cfg.Targets = normalizedTargets
	f.ClusterConfig = &cfg

	// Cluster rules store managed targets exclusively inside cluster_config so
	// deleting one target server never cascades and deletes the whole cluster.
	f.TargetServerID = 0
	if len(cfg.Targets) > 0 {
		f.TargetAddress = cfg.Targets[0].TargetAddress
		f.TargetPort = cfg.Targets[0].TargetPort
	}
	if f.ClusterState != nil {
		state := SanitizeForwardClusterState(cfg, *f.ClusterState)
		f.ClusterState = &state
	}
}

func SanitizeForwardClusterState(cfg model.ForwardClusterConfig, state model.ForwardClusterState) model.ForwardClusterState {
	validIDs := make(map[string]bool, len(cfg.Targets))
	for _, target := range cfg.Targets {
		validIDs[target.ID] = true
	}
	filterIDs := func(ids []string) []string {
		if len(ids) == 0 {
			return nil
		}
		seen := make(map[string]bool, len(ids))
		out := make([]string, 0, len(ids))
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id == "" || !validIDs[id] || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	state.ActiveTargetIDs = filterIDs(state.ActiveTargetIDs)
	state.ManualDegradedTargetIDs = filterIDs(state.ManualDegradedTargetIDs)
	state.LatchedDegradedIDs = filterIDs(state.LatchedDegradedIDs)
	state.OverrideTargetID = strings.TrimSpace(state.OverrideTargetID)
	if !validIDs[state.OverrideTargetID] {
		state.OverrideTargetID = ""
	}
	return state
}

func ValidatePortForwardCluster(f model.PortForward) error {
	mode := EffectiveForwardClusterMode(f)
	if err := ValidateForwardClusterMode(mode); err != nil {
		return err
	}
	if mode == model.ForwardClusterModeSingle {
		if f.ClusterConfig != nil && len(f.ClusterConfig.Targets) > 0 {
			return errors.New("cluster_config targets require a cluster_mode of roundrobin, iphash, or failover")
		}
		return nil
	}
	if f.ClusterConfig == nil {
		return errors.New("cluster_config is required for forward clusters")
	}
	cfg := *f.ClusterConfig
	if cfg.Mode != "" && cfg.Mode != mode {
		return fmt.Errorf("cluster_config.mode %q does not match cluster_mode %q", cfg.Mode, mode)
	}
	if err := ValidateForwardClusterExhaustedPolicy(cfg.ExhaustedPolicy); err != nil {
		return err
	}
	if cfg.QuotaThresholdPercent < 1 || cfg.QuotaThresholdPercent > 100 {
		return errors.New("quota_threshold_percent must be between 1 and 100")
	}
	if len(cfg.Targets) == 0 {
		return errors.New("cluster_config.targets must contain at least 1 target")
	}
	if len(cfg.Targets) > MaxForwardClusterTargets {
		return fmt.Errorf("cluster_config.targets cannot exceed %d targets", MaxForwardClusterTargets)
	}
	seenIDs := make(map[string]bool, len(cfg.Targets))
	for i, target := range cfg.Targets {
		id := strings.TrimSpace(target.ID)
		if !forwardClusterTargetIDPattern.MatchString(id) {
			return fmt.Errorf("cluster target[%d].id %q must match [a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", i, target.ID)
		}
		if seenIDs[id] {
			return fmt.Errorf("duplicate cluster target id %q", id)
		}
		seenIDs[id] = true
		if len(target.Name) > 128 {
			return fmt.Errorf("cluster target %q name exceeds 128 bytes", id)
		}
		if target.TargetServerID < 0 {
			return fmt.Errorf("cluster target %q target_server_id must be >= 0", id)
		}
		if target.TargetServerID != 0 && target.TargetServerID == f.SourceServerID {
			return fmt.Errorf("cluster target %q cannot point to source server", id)
		}
		addr := strings.TrimSpace(target.TargetAddress)
		if target.TargetServerID == 0 && addr == "" {
			return fmt.Errorf("cluster target %q requires target_address when target_server_id is omitted", id)
		}
		if addr != "" {
			if err := ValidateSafeHost(addr); err != nil {
				return fmt.Errorf("cluster target %q target_address: %w", id, err)
			}
		}
		if err := ValidatePort(target.TargetPort); err != nil {
			return fmt.Errorf("cluster target %q target_port: %w", id, err)
		}
		if target.Weight < 1 || target.Weight > MaxForwardClusterWeight {
			return fmt.Errorf("cluster target %q weight must be between 1 and %d", id, MaxForwardClusterWeight)
		}
		if target.Priority < 1 || target.Priority > MaxForwardClusterPrio {
			return fmt.Errorf("cluster target %q priority must be between 1 and %d", id, MaxForwardClusterPrio)
		}
	}
	return nil
}

// PortForwardReferencedServerIDs returns the unique positive server IDs
// referenced by a port forward rule (source plus all managed targets).
func PortForwardReferencedServerIDs(f model.PortForward) []int64 {
	seen := make(map[int64]bool, 4)
	out := make([]int64, 0, 4)
	add := func(id int64) {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	add(f.SourceServerID)
	if IsPortForwardCluster(f) && f.ClusterConfig != nil {
		for _, target := range f.ClusterConfig.Targets {
			add(target.TargetServerID)
		}
	} else {
		add(f.TargetServerID)
	}
	return out
}

// EffectiveServerTrafficUsedBytes returns the server's current-period traffic
// usage in bytes, accounting for elapsed non-never period rollovers when no
// newer heartbeat has yet arrived.
func EffectiveServerTrafficUsedBytes(server model.Server, now time.Time) uint64 {
	if !now.IsZero() && server.TrafficResetMode != "never" && strings.TrimSpace(server.TrafficPeriodEnd) != "" {
		if endAt, err := parseServerPeriodTime(server.TrafficPeriodEnd); err == nil && !now.Before(endAt) {
			return 0
		}
	}
	if server.TrafficUploadBytes > math.MaxUint64-server.TrafficDownloadBytes {
		return math.MaxUint64
	}
	return server.TrafficUploadBytes + server.TrafficDownloadBytes
}

func parseServerPeriodTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return parsed, nil
	}
	return time.Parse(time.RFC3339, raw)
}

// QuotaThresholdBytes computes floor(limit * percent / 100) without overflow.
func QuotaThresholdBytes(limitBytes int64, percent int) uint64 {
	if limitBytes <= 0 {
		return 0
	}
	if percent <= 0 || percent >= 100 {
		return uint64(limitBytes)
	}
	uLimit := uint64(limitBytes)
	uPct := uint64(percent)
	threshold := (uLimit/100)*uPct + ((uLimit%100)*uPct)/100
	if threshold == 0 {
		return 1
	}
	return threshold
}

// EvaluateForwardCluster computes the effective active target set, Realm
// balance strategy, per-target status breakdown, and next persisted state for
// a cluster-enabled PortForward. It is pure and deterministic.
func EvaluateForwardCluster(f model.PortForward, serversByID map[int64]model.Server, now time.Time) ForwardClusterEvaluation {
	mode := EffectiveForwardClusterMode(f)
	if mode == model.ForwardClusterModeSingle || f.ClusterConfig == nil {
		return ForwardClusterEvaluation{}
	}
	cfg := *f.ClusterConfig
	cfg.Mode = mode
	if cfg.ExhaustedPolicy == "" {
		cfg.ExhaustedPolicy = model.ForwardClusterExhaustedFallback
	}
	if cfg.QuotaThresholdPercent <= 0 || cfg.QuotaThresholdPercent > 100 {
		cfg.QuotaThresholdPercent = 100
	}

	var prev model.ForwardClusterState
	if f.ClusterState != nil {
		prev = SanitizeForwardClusterState(cfg, *f.ClusterState)
	}

	manualDegraded := make(map[string]bool, len(prev.ManualDegradedTargetIDs))
	for _, id := range prev.ManualDegradedTargetIDs {
		manualDegraded[id] = true
	}
	prevLatched := make(map[string]bool, len(prev.LatchedDegradedIDs))
	for _, id := range prev.LatchedDegradedIDs {
		prevLatched[id] = true
	}

	type orderedTarget struct {
		target         model.ForwardClusterTarget
		index          int
		server         model.Server
		hasServer      bool
		missingServer  bool
		usedBytes      uint64
		limitBytes     int64
		percent        float64
		quotaExhausted bool
		manualDegraded bool
		latched        bool
	}

	ordered := make([]orderedTarget, 0, len(cfg.Targets))
	for idx, target := range cfg.Targets {
		if target.Weight <= 0 {
			target.Weight = 1
		}
		if target.Priority <= 0 {
			target.Priority = (idx + 1) * 10
		}
		item := orderedTarget{
			target:         target,
			index:          idx,
			manualDegraded: manualDegraded[target.ID],
		}
		if target.TargetServerID > 0 {
			srv, ok := serversByID[target.TargetServerID]
			if !ok {
				item.missingServer = true
			} else {
				item.hasServer = true
				item.server = srv
				item.limitBytes = srv.TrafficLimitBytes
				item.usedBytes = EffectiveServerTrafficUsedBytes(srv, now)
				if srv.TrafficLimitBytes > 0 {
					item.percent = math.Min(999.9, (float64(item.usedBytes)/float64(srv.TrafficLimitBytes))*100)
					threshold := QuotaThresholdBytes(srv.TrafficLimitBytes, cfg.QuotaThresholdPercent)
					item.quotaExhausted = item.usedBytes >= threshold
				}
			}
		}
		if !cfg.AutoRecover && (item.quotaExhausted || prevLatched[target.ID]) {
			item.latched = true
		}
		ordered = append(ordered, item)
	}

	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].target.Priority != ordered[j].target.Priority {
			return ordered[i].target.Priority < ordered[j].target.Priority
		}
		return ordered[i].index < ordered[j].index
	})

	byID := make(map[string]*orderedTarget, len(ordered))
	for i := range ordered {
		byID[ordered[i].target.ID] = &ordered[i]
	}

	activeIDs := make([]string, 0, len(ordered))
	activeSet := make(map[string]bool, len(ordered))
	var activeTargets []model.ForwardClusterTarget
	var paused bool
	var allExhausted bool

	selectTarget := func(item *orderedTarget) {
		if item == nil || activeSet[item.target.ID] {
			return
		}
		activeSet[item.target.ID] = true
		activeIDs = append(activeIDs, item.target.ID)
		activeTargets = append(activeTargets, item.target)
	}

	// Check manual/plugin active override first.
	overrideUsed := false
	if prev.OverrideTargetID != "" {
		if target, ok := byID[prev.OverrideTargetID]; ok && target.target.Enabled && !target.manualDegraded && !target.missingServer {
			selectTarget(target)
			overrideUsed = true
		}
	}

	if !overrideUsed {
		enabledNonManual := make([]*orderedTarget, 0, len(ordered))
		eligible := make([]*orderedTarget, 0, len(ordered))
		nonExhausted := make([]*orderedTarget, 0, len(ordered))
		for i := range ordered {
			item := &ordered[i]
			if !item.target.Enabled || item.manualDegraded || item.missingServer {
				continue
			}
			enabledNonManual = append(enabledNonManual, item)
			if !item.quotaExhausted {
				nonExhausted = append(nonExhausted, item)
				if !item.latched {
					eligible = append(eligible, item)
				}
			}
		}

		if len(enabledNonManual) == 0 {
			paused = true
		} else {
			// If auto_recover=false latched every non-exhausted target and the
			// active ones just ran out of traffic, un-latch targets that now
			// have quota available so failover can use them instead of pausing.
			if len(eligible) == 0 && len(nonExhausted) > 0 {
				for _, item := range nonExhausted {
					item.latched = false
				}
				eligible = nonExhausted
			}

			if len(eligible) > 0 {
				switch mode {
				case model.ForwardClusterModeFailover:
					var sticky *orderedTarget
					if !cfg.AutoRecover && len(prev.ActiveTargetIDs) > 0 {
						for _, candidate := range eligible {
							if candidate.target.ID == prev.ActiveTargetIDs[0] {
								sticky = candidate
								break
							}
						}
					}
					if sticky != nil {
						selectTarget(sticky)
					} else {
						selectTarget(eligible[0])
					}
				case model.ForwardClusterModeRoundRobin, model.ForwardClusterModeIPHash:
					for _, candidate := range eligible {
						selectTarget(candidate)
					}
				}
			} else {
				// Every enabled non-manually-degraded target is quota-exhausted.
				allExhausted = true
				if cfg.ExhaustedPolicy == model.ForwardClusterExhaustedPause {
					paused = true
				} else {
					switch mode {
					case model.ForwardClusterModeFailover:
						selectTarget(enabledNonManual[len(enabledNonManual)-1])
					case model.ForwardClusterModeRoundRobin, model.ForwardClusterModeIPHash:
						for _, candidate := range enabledNonManual {
							selectTarget(candidate)
						}
					}
				}
			}
		}
	}

	nextLatched := make([]string, 0, len(ordered))
	if !cfg.AutoRecover {
		for _, item := range ordered {
			if item.latched {
				nextLatched = append(nextLatched, item.target.ID)
			}
		}
		if len(nextLatched) == 0 {
			nextLatched = nil
		}
	} else {
		nextLatched = nil
	}

	balanceStrategy := ""
	if len(activeTargets) > 1 && (mode == model.ForwardClusterModeRoundRobin || mode == model.ForwardClusterModeIPHash) {
		balanceStrategy = string(mode)
	}

	deploymentChanged := !slices.Equal(prev.ActiveTargetIDs, activeIDs) || prev.Paused != paused
	nextState := prev
	nextState.ActiveTargetIDs = activeIDs
	nextState.LatchedDegradedIDs = nextLatched
	nextState.AllExhausted = allExhausted
	nextState.Paused = paused
	if prev.OverrideTargetID != "" && !overrideUsed {
		nextState.OverrideTargetID = ""
	}
	if deploymentChanged {
		exhaustedByID := make(map[string]bool, len(ordered))
		for _, item := range ordered {
			exhaustedByID[item.target.ID] = item.quotaExhausted
		}
		nextState.LastSwitchReason = deriveAutoSwitchReason(prev, activeIDs, paused, allExhausted, exhaustedByID)
		nextState.LastSwitchSource = "auto"
		if !now.IsZero() {
			ts := now.UTC()
			nextState.LastSwitchedAt = &ts
		}
	}

	stateChanged := deploymentChanged ||
		!slices.Equal(prev.LatchedDegradedIDs, nextState.LatchedDegradedIDs) ||
		prev.AllExhausted != nextState.AllExhausted ||
		prev.OverrideTargetID != nextState.OverrideTargetID

	statuses := make([]model.ForwardClusterTargetStatus, 0, len(ordered))
	for _, item := range ordered {
		displayName := item.target.Name
		serverName := ""
		resolvedAddr := item.target.TargetAddress
		if item.hasServer {
			serverName = item.server.Name
			if displayName == "" {
				displayName = item.server.Name
			}
			if resolvedAddr == "" {
				resolvedAddr = firstNonEmpty(item.server.EntryAddress, item.server.PublicIPv4, item.server.PublicIPv6, item.server.InterfaceIPv6)
			}
		}
		if displayName == "" {
			displayName = firstNonEmpty(resolvedAddr, item.target.ID)
		}
		status := "standby"
		switch {
		case !item.target.Enabled:
			status = "disabled"
		case item.missingServer:
			status = "missing_server"
		case item.manualDegraded:
			status = "manual_degraded"
		case activeSet[item.target.ID]:
			if item.quotaExhausted {
				status = "active_exhausted"
			} else {
				status = "active"
			}
		case item.quotaExhausted:
			status = "traffic_exhausted"
		case item.latched:
			status = "latched_degraded"
		}
		statuses = append(statuses, model.ForwardClusterTargetStatus{
			ID:                item.target.ID,
			Name:              displayName,
			TargetServerID:    item.target.TargetServerID,
			TargetServerName:  serverName,
			TargetAddress:     resolvedAddr,
			TargetPort:        item.target.TargetPort,
			Weight:            item.target.Weight,
			Priority:          item.target.Priority,
			Enabled:           item.target.Enabled,
			Active:            activeSet[item.target.ID],
			Status:            status,
			ManualDegraded:    item.manualDegraded,
			QuotaExhausted:    item.quotaExhausted,
			TrafficUsedBytes:  item.usedBytes,
			TrafficLimitBytes: item.limitBytes,
			TrafficPercent:    math.Round(item.percent*10) / 10,
		})
	}

	return ForwardClusterEvaluation{
		ActiveTargets:     activeTargets,
		BalanceStrategy:   balanceStrategy,
		Paused:            paused,
		AllExhausted:      allExhausted,
		NextState:         nextState,
		TargetStatuses:    statuses,
		DeploymentChanged: deploymentChanged,
		StateChanged:      stateChanged,
	}
}

func deriveAutoSwitchReason(prev model.ForwardClusterState, nextActive []string, paused, allExhausted bool, exhaustedByID map[string]bool) string {
	if paused {
		if allExhausted {
			return "all_targets_exhausted_paused"
		}
		return "no_eligible_targets_paused"
	}
	if allExhausted {
		return "all_targets_exhausted_fallback"
	}
	prevSet := make(map[string]bool, len(prev.ActiveTargetIDs))
	for _, id := range prev.ActiveTargetIDs {
		prevSet[id] = true
	}
	nextSet := make(map[string]bool, len(nextActive))
	for _, id := range nextActive {
		nextSet[id] = true
	}
	for _, id := range prev.ActiveTargetIDs {
		if !nextSet[id] && exhaustedByID[id] {
			return "target_traffic_exhausted"
		}
	}
	for _, id := range nextActive {
		if !prevSet[id] && len(prev.ActiveTargetIDs) > 0 {
			return "target_traffic_recovered"
		}
	}
	return "cluster_initialized"
}

// BuildPortForwardClusterStatus computes the read-model status view for a
// cluster-enabled PortForward. Single-target forwards return nil.
func BuildPortForwardClusterStatus(f model.PortForward, serversByID map[int64]model.Server, now time.Time) *model.ForwardClusterStatus {
	if !IsPortForwardCluster(f) {
		return nil
	}
	NormalizePortForwardCluster(&f)
	if f.ClusterConfig == nil {
		return nil
	}
	eval := EvaluateForwardCluster(f, serversByID, now)
	activeIDs := eval.NextState.ActiveTargetIDs
	if activeIDs == nil {
		activeIDs = []string{}
	}
	status := &model.ForwardClusterStatus{
		Mode:                    f.ClusterConfig.Mode,
		AutoRecover:             f.ClusterConfig.AutoRecover,
		ExhaustedPolicy:         f.ClusterConfig.ExhaustedPolicy,
		QuotaThresholdPercent:   f.ClusterConfig.QuotaThresholdPercent,
		BalanceStrategy:         eval.BalanceStrategy,
		ActiveTargetIDs:         activeIDs,
		OverrideTargetID:        eval.NextState.OverrideTargetID,
		ManualDegradedTargetIDs: eval.NextState.ManualDegradedTargetIDs,
		AllExhausted:            eval.AllExhausted,
		Paused:                  eval.Paused,
		LastSwitchReason:        eval.NextState.LastSwitchReason,
		LastSwitchSource:        eval.NextState.LastSwitchSource,
		LastSwitchedAt:          eval.NextState.LastSwitchedAt,
		Targets:                 eval.TargetStatuses,
	}
	return status
}
