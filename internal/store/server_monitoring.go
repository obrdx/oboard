package store

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

type monitoringDisplayCacheKey struct {
	serverID  int64
	taskID    int64
	taskName  string
	region    string
	serverVer uint64
	rev       uint64
}

func (s *Store) invalidateMonitoringDisplay(serverIDs ...int64) {
	if s == nil {
		return
	}
	s.monitoringDisplayMu.Lock()
	defer s.monitoringDisplayMu.Unlock()
	if len(serverIDs) == 0 {
		s.monitoringDisplayVersion.Add(1)
		clear(s.monitoringDisplayCache)
		clear(s.monitoringDisplayServerVer)
		return
	}
	if s.monitoringDisplayServerVer == nil {
		s.monitoringDisplayServerVer = make(map[int64]uint64, len(serverIDs))
	}
	drop := make(map[int64]struct{}, len(serverIDs))
	for _, id := range serverIDs {
		s.monitoringDisplayServerVer[id]++
		drop[id] = struct{}{}
	}
	for k := range s.monitoringDisplayCache {
		if _, ok := drop[k.serverID]; ok {
			delete(s.monitoringDisplayCache, k)
		}
	}
}

func cloneMonitoringDisplay(src *model.ServerMonitoringDisplay) *model.ServerMonitoringDisplay {
	if src == nil {
		return nil
	}
	dst := &model.ServerMonitoringDisplay{
		Name:    src.Name,
		Enabled: src.Enabled,
		Series:  make([]model.ServerMonitoringSeries, len(src.Series)),
	}
	for i, series := range src.Series {
		copied := series
		copied.Samples = make([]model.ServerMonitoringSample, len(series.Samples))
		copy(copied.Samples, series.Samples)
		dst.Series[i] = copied
	}
	return dst
}

// AttachServerMonitoringDisplays reads the selected target's latest 20 probe
// rounds. It is separate from runtime server reads and never changes SLA state.
func (s *Store) AttachServerMonitoringDisplays(ctx context.Context, servers []model.Server) error {
	if len(servers) == 0 {
		return nil
	}
	ids, placeholders := serverIDQueryArgs(servers)
	byID := make(map[int64]*model.Server, len(servers))
	for i := range servers {
		server := &servers[i]
		server.MonitoringDisplay = &model.ServerMonitoringDisplay{Name: "公网探测", Enabled: server.LatencyProbeEnabled, Series: []model.ServerMonitoringSeries{}}
		if server.MonitoringTargetTaskID != 0 {
			server.MonitoringDisplay.Name = "探测任务不可用"
			server.MonitoringDisplay.Enabled = false
		}
		byID[server.ID] = server
	}
	rows, err := s.db.QueryContext(ctx, `select m.server_id,t.id,t.name from latency_probe_task_servers m join latency_probe_tasks t on t.id=m.task_id where t.enabled=1 and m.server_id in (`+placeholders+`)`, ids...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var serverID, taskID int64
		var name string
		if err := rows.Scan(&serverID, &taskID, &name); err != nil {
			rows.Close()
			return err
		}
		server := byID[serverID]
		if server.MonitoringTargetTaskID == taskID {
			server.MonitoringDisplay.Name = name
			server.MonitoringDisplay.Enabled = server.LatencyProbeEnabled
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	enabledServers := make([]*model.Server, 0, len(servers))
	for i := range servers {
		if servers[i].MonitoringDisplay.Enabled {
			enabledServers = append(enabledServers, &servers[i])
		}
	}
	if len(enabledServers) == 0 {
		return nil
	}
	rev := s.monitoringDisplayVersion.Load()

	cacheKeys := make(map[int64]monitoringDisplayCacheKey, len(enabledServers))
	missing := make([]*model.Server, 0, len(enabledServers))
	s.monitoringDisplayMu.RLock()
	for _, srv := range enabledServers {
		region, _ := core.EffectiveServerRegion(*srv)
		key := monitoringDisplayCacheKey{
			serverID:  srv.ID,
			taskID:    srv.MonitoringTargetTaskID,
			taskName:  srv.MonitoringDisplay.Name,
			region:    region,
			serverVer: s.monitoringDisplayServerVer[srv.ID],
			rev:       rev,
		}
		cacheKeys[srv.ID] = key
		if cached, ok := s.monitoringDisplayCache[key]; ok {
			srv.MonitoringDisplay = cloneMonitoringDisplay(cached)
		} else {
			missing = append(missing, srv)
		}
	}
	s.monitoringDisplayMu.RUnlock()
	if len(missing) == 0 {
		return nil
	}
	history, err := s.historyDB()
	if err != nil {
		return err
	}

	// Query each uncached server via an indexed top-N subquery combined with
	// UNION ALL instead of a correlated IN (SELECT DISTINCT ...) across the
	// entire latency table.
	parts := make([]string, 0, len(missing))
	args := make([]any, 0, len(missing)*2)
	for _, srv := range missing {
		if srv.MonitoringTargetTaskID == 0 {
			parts = append(parts, `select * from (select server_id,probe_id,kind,province,carrier,checked_at,available,latency_ms,sample_count,success_count from server_latency_probe_results where server_id=? and kind='public' order by checked_at desc, id desc limit 80)`)
			args = append(args, srv.ID)
		} else {
			parts = append(parts, `select * from (select server_id,probe_id,kind,province,carrier,checked_at,available,latency_ms,sample_count,success_count from server_latency_probe_results where server_id=? and task_id=? and kind<>'public' order by checked_at desc, id desc limit 240)`)
			args = append(args, srv.ID, srv.MonitoringTargetTaskID)
		}
	}
	rows, err = history.QueryContext(ctx, strings.Join(parts, ` union all `), args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	type rawPointAgg struct {
		kind         string
		province     string
		carrier      string
		checkedAt    time.Time
		available    bool
		weightedSum  int64
		weightTotal  int64
		sampleCount  int
		successCount int
	}
	type serverMonitoringAcc struct {
		rounds map[string]time.Time
		series map[string]map[string]*rawPointAgg
	}
	perServer := make(map[int64]*serverMonitoringAcc, len(missing))
	for rows.Next() {
		var serverID int64
		var probeID, kind, province, carrier, checked string
		var available, latencyMS, sampleCount, successCount int
		if err := rows.Scan(&serverID, &probeID, &kind, &province, &carrier, &checked, &available, &latencyMS, &sampleCount, &successCount); err != nil {
			return err
		}
		checkedAt, err := time.Parse(time.RFC3339Nano, checked)
		if err != nil {
			return err
		}
		acc := perServer[serverID]
		if acc == nil {
			acc = &serverMonitoringAcc{
				rounds: make(map[string]time.Time, 24),
				series: make(map[string]map[string]*rawPointAgg, 4),
			}
			perServer[serverID] = acc
		}
		acc.rounds[checked] = checkedAt
		byTime := acc.series[probeID]
		if byTime == nil {
			byTime = make(map[string]*rawPointAgg, 24)
			acc.series[probeID] = byTime
		}
		agg := byTime[checked]
		if agg == nil {
			agg = &rawPointAgg{checkedAt: checkedAt}
			byTime[checked] = agg
		}
		if kind > agg.kind {
			agg.kind = kind
		}
		if province > agg.province {
			agg.province = province
		}
		if carrier > agg.carrier {
			agg.carrier = carrier
		}
		if available != 0 {
			agg.available = true
			weight := int64(successCount)
			if weight < 1 {
				weight = 1
			}
			agg.weightedSum += int64(latencyMS) * weight
			agg.weightTotal += weight
		}
		denom := max(1, sampleCount, successCount)
		agg.sampleCount += denom
		if sampleCount == 0 && successCount == 0 {
			agg.successCount += available
		} else {
			clamped := successCount
			if clamped < 0 {
				clamped = 0
			}
			if clamped > denom {
				clamped = denom
			}
			agg.successCount += clamped
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, srv := range missing {
		acc := perServer[srv.ID]
		if acc == nil {
			continue
		}
		roundKeys := make([]string, 0, len(acc.rounds))
		for k := range acc.rounds {
			roundKeys = append(roundKeys, k)
		}
		sort.Slice(roundKeys, func(i, j int) bool { return roundKeys[i] > roundKeys[j] })
		if len(roundKeys) > 20 {
			roundKeys = roundKeys[:20]
		}
		allowedRounds := make(map[string]struct{}, len(roundKeys))
		for _, k := range roundKeys {
			allowedRounds[k] = struct{}{}
		}
		probeIDs := make([]string, 0, len(acc.series))
		for probeID := range acc.series {
			probeIDs = append(probeIDs, probeID)
		}
		sort.Strings(probeIDs)
		for _, probeID := range probeIDs {
			byTime := acc.series[probeID]
			times := make([]string, 0, len(byTime))
			for k := range byTime {
				if _, ok := allowedRounds[k]; ok {
					times = append(times, k)
				}
			}
			if len(times) == 0 {
				continue
			}
			if len(srv.MonitoringDisplay.Series) >= maxMonitoringSeries {
				break
			}
			sort.Strings(times)
			first := byTime[times[0]]
			series := monitoringSeries(*srv, probeID, first.kind, first.province, first.carrier)
			series.Samples = make([]model.ServerMonitoringSample, 0, len(times))
			for _, k := range times {
				agg := byTime[k]
				sample := model.ServerMonitoringSample{
					Available:    agg.available,
					SampleCount:  int64(agg.sampleCount),
					SuccessCount: int64(agg.successCount),
					CheckedAt:    agg.checkedAt,
				}
				if agg.weightTotal > 0 {
					v := float64(agg.weightedSum) / float64(agg.weightTotal)
					sample.LatencyMS = &v
				}
				series.Samples = append(series.Samples, sample)
			}
			srv.MonitoringDisplay.Series = append(srv.MonitoringDisplay.Series, series)
		}
		labelMonitoringSeries(srv.MonitoringDisplay)
	}

	s.monitoringDisplayMu.Lock()
	if s.monitoringDisplayCache == nil {
		s.monitoringDisplayCache = make(map[monitoringDisplayCacheKey]*model.ServerMonitoringDisplay, len(enabledServers))
	} else if len(s.monitoringDisplayCache) > 512 {
		clear(s.monitoringDisplayCache)
	}
	currentRev := s.monitoringDisplayVersion.Load()
	for _, srv := range missing {
		key := cacheKeys[srv.ID]
		if currentRev != key.rev || s.monitoringDisplayServerVer[srv.ID] != key.serverVer {
			continue
		}
		// Remove older cached entries for the same server so cache stays bounded.
		for k := range s.monitoringDisplayCache {
			if k.serverID == srv.ID && k != key {
				delete(s.monitoringDisplayCache, k)
			}
		}
		s.monitoringDisplayCache[key] = cloneMonitoringDisplay(srv.MonitoringDisplay)
	}
	s.monitoringDisplayMu.Unlock()
	return nil
}

const maxMonitoringSeries = 4

// monitoringSeries names one target and picks the latency scale it is judged
// on. A carrier preset target is graded for the route from this server's
// region to the target province; public and custom targets have no known
// location and use the fixed scale.
func monitoringSeries(server model.Server, probeID, kind, province, carrier string) model.ServerMonitoringSeries {
	series := model.ServerMonitoringSeries{ProbeID: probeID, Grade: core.FixedLatencyGrade, Samples: []model.ServerMonitoringSample{}}
	switch kind {
	case "regional":
		series.Label = core.LatencyCarrierShortName(carrier)
		series.Family = core.LatencyProbeTargetFamily(probeID)
		if series.Family == "ipv6" {
			series.Label += "v6"
		}
		region, _ := core.EffectiveServerRegion(server)
		series.Grade, _ = core.RouteLatencyGrade(region, province)
	default:
		series.Label = server.MonitoringDisplay.Name
	}
	if series.Label == "" {
		series.Label = server.MonitoringDisplay.Name
	}
	return series
}

// labelMonitoringSeries keeps labels distinct when one task has several
// targets of the same carrier and family (for example two IPv4 addresses).
func labelMonitoringSeries(display *model.ServerMonitoringDisplay) {
	if display == nil {
		return
	}
	seen := map[string]int{}
	for i := range display.Series {
		label := display.Series[i].Label
		seen[label]++
		if seen[label] > 1 {
			display.Series[i].Label = label + " " + strconv.Itoa(seen[label])
		}
	}
}
