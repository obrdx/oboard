package controller

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/globalprobe"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

// globalProbeRuntime owns the in-memory side of one-shot global probes: the
// Controller-lifetime context runs execute under and their cancel functions.
type globalProbeRuntime struct {
	mu      sync.Mutex
	base    context.Context
	cancels map[int64]context.CancelFunc
}

const (
	globalProbeConcurrency  = 32
	globalProbeTaskWait     = 75 * time.Second
	globalProbeBusyWait     = 60 * time.Second
	globalProbeRunDeadline  = 10 * time.Minute
	globalProbeMeshCount    = 3
	globalProbeMeshInterval = 200
	globalProbeMeshTimeout  = 1000
	globalProbeTargetKey    = "t"
)

// globalProbeFallbackPorts are tried, in this order, on a server that has no
// TCP proxy inbound to measure in a TCP best path. The first one that accepts
// a connection is used as a reference port; it measures the same path but
// says nothing about the proxy itself.
var globalProbeFallbackPorts = []int{22, 80, 443}

// globalFallbackTargets expands one target into one per fallback port.
func globalFallbackTargets(key, address string) []model.NetworkPingBatchTarget {
	out := make([]model.NetworkPingBatchTarget, 0, len(globalProbeFallbackPorts))
	for _, port := range globalProbeFallbackPorts {
		out = append(out, model.NetworkPingBatchTarget{ID: key + "@" + strconv.Itoa(port), Target: address, Port: port})
	}
	return out
}

// collapseGlobalFallback replaces the per-port items of key with the item of
// the first fallback port that answered, or of the first port measured when
// none did. Interception seen on any port marks the result. It returns the
// chosen port, 0 when no port answered.
func collapseGlobalFallback(items map[string]model.NetworkPingBatchItem, key string) int {
	var picked *model.NetworkPingBatchItem
	chosen, intercepted := 0, false
	for _, port := range globalProbeFallbackPorts {
		id := key + "@" + strconv.Itoa(port)
		item, ok := items[id]
		if !ok {
			continue
		}
		delete(items, id)
		intercepted = intercepted || item.Intercepted
		if chosen == 0 && item.Code == "" && item.Received > 0 {
			picked, chosen = &item, port
		} else if picked == nil {
			picked = &item
		}
	}
	if picked == nil {
		return 0
	}
	picked.ID = key
	picked.Intercepted = intercepted
	items[key] = *picked
	return chosen
}

var errGlobalProbeBusy = errors.New("服务器正在执行其他网络诊断")

// StartGlobalProbes binds global probes to the Controller lifetime and closes
// runs a previous process left behind.
func (s *Server) StartGlobalProbes(ctx context.Context) {
	s.globalProbes.mu.Lock()
	s.globalProbes.base = ctx
	s.globalProbes.mu.Unlock()
	if err := s.store.FailInterruptedGlobalProbeRuns(ctx); err != nil {
		log.Printf("close interrupted global probes: %v", err)
	}
}

func (s *Server) globalProbeBase() context.Context {
	s.globalProbes.mu.Lock()
	defer s.globalProbes.mu.Unlock()
	if s.globalProbes.base == nil {
		return context.Background()
	}
	return s.globalProbes.base
}

func (s *Server) launchGlobalProbe(run model.GlobalProbeRun, plan *globalProbePlan) {
	parent, cancelCause := context.WithCancelCause(s.globalProbeBase())
	ctx, timeoutCancel := context.WithTimeout(parent, globalProbeRunDeadline)
	cancel := func() {
		timeoutCancel()
		cancelCause(nil)
	}
	s.globalProbes.mu.Lock()
	if s.globalProbes.cancels == nil {
		s.globalProbes.cancels = map[int64]context.CancelFunc{}
	}
	s.globalProbes.cancels[run.ID] = func() { cancelCause(errGlobalProbeCancelled) }
	s.globalProbes.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			s.globalProbes.mu.Lock()
			delete(s.globalProbes.cancels, run.ID)
			s.globalProbes.mu.Unlock()
		}()
		status, message, result := s.executeGlobalProbe(ctx, run, plan)
		if ctx.Err() != nil && status != model.GlobalProbeCancelled {
			if errors.Is(context.Cause(ctx), errGlobalProbeCancelled) {
				status, message = model.GlobalProbeCancelled, "已取消"
			} else if status == model.GlobalProbeCompleted {
				status, message = model.GlobalProbePartial, "拨测超时，部分服务器未完成"
			}
		}
		finish, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer stop()
		s.finishGlobalProbeRunWithFallback(finish, run.ID, status, message, result)
	}()
}

func (s *Server) finishGlobalProbeRunWithFallback(ctx context.Context, runID int64, status, message string, result any) {
	if err := s.store.FinishGlobalProbeRun(ctx, runID, status, message, result); err != nil {
		log.Printf("finish global probe %d: %v", runID, err)
		if bp, ok := result.(globalBestPathResult); ok {
			bp.Traces = nil
			if len(bp.Routes) > 3 {
				bp.Routes = bp.Routes[:3]
			}
			if retryErr := s.store.FinishGlobalProbeRun(ctx, runID, model.GlobalProbePartial, "拨测结果过大，已裁剪部分路由明细", bp); retryErr == nil {
				return
			}
		}
		fallbackMsg := "拨测结果保存失败：" + err.Error()
		if message != "" {
			fallbackMsg = message + "（结果保存失败：" + err.Error() + "）"
		}
		if retryErr := s.store.FinishGlobalProbeRun(ctx, runID, model.GlobalProbeFailed, fallbackMsg, nil); retryErr != nil {
			log.Printf("finish global probe %d fallback: %v", runID, retryErr)
		}
	}
}

var errGlobalProbeCancelled = errors.New("global probe cancelled")

func (s *Server) cancelGlobalProbe(id int64) bool {
	s.globalProbes.mu.Lock()
	cancel, ok := s.globalProbes.cancels[id]
	s.globalProbes.mu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// globalProbePlan is the validated, server-resolved form of a request.
type globalProbePlan struct {
	request    model.GlobalProbeRequest
	servers    []model.Server
	source     *model.Server
	destServer *model.Server
	family     string
	destTarget string
	destIPv4   string
	destIPv6   string
	destName   string
	penaltyMS  float64
	progress   model.GlobalProbeProgress
	progressMu sync.Mutex
	runID      int64
	excluded   []globalProbeExcluded
	// ports holds the TCP port measured on each server in a TCP best path;
	// destPort is the destination's port. Both stay empty for ICMP.
	ports    map[int64]int
	destPort int
}

type globalProbeExcluded struct {
	ServerID int64  `json:"server_id"`
	Name     string `json:"name"`
	Reason   string `json:"reason"`
}

func (s *Server) globalProbeStep(ctx context.Context, plan *globalProbePlan, addTotal, addDone int) {
	plan.progressMu.Lock()
	plan.progress.Total += addTotal
	plan.progress.Done += addDone
	progress := plan.progress
	plan.progressMu.Unlock()
	_ = s.store.UpdateGlobalProbeProgress(context.WithoutCancel(ctx), plan.runID, progress)
}

func (s *Server) executeGlobalProbe(ctx context.Context, run model.GlobalProbeRun, plan *globalProbePlan) (string, string, any) {
	plan.runID = run.ID
	switch plan.request.Kind {
	case model.GlobalProbeKindPing, model.GlobalProbeKindTrace:
		return s.executeGlobalFanout(ctx, plan)
	case model.GlobalProbeKindBestPath:
		return s.executeGlobalBestPath(ctx, plan)
	}
	return model.GlobalProbeFailed, "未知拨测类型", nil
}

func globalProbeServerReady(server model.Server, capabilities ...string) (string, string) {
	if server.Status != model.ServerOnline || server.AgentID == "" {
		return "offline", "服务器离线"
	}
	for _, capability := range capabilities {
		if !serverSupportsCapability(server, capability) {
			return "unsupported", "请更新 Agent；当前平台不支持该拨测"
		}
	}
	return "", ""
}

func globalTraceCapability(mode string) string {
	if mode == model.TraceModeTCP {
		return model.AgentCapabilityNetworkTraceTCP
	}
	return model.AgentCapabilityNetworkTraceICMP
}

// fanoutTargetFor picks the target address one probing server should measure.
// For a server target in auto mode, it prefers IPv4 when available and falls
// back to IPv6 for IPv6-only probing servers.
func (plan *globalProbePlan) fanoutTargetFor(server model.Server) string {
	if plan.destServer == nil {
		if plan.destTarget != "" {
			return plan.destTarget
		}
		return plan.request.Target
	}
	switch plan.request.IPFamily {
	case model.NetworkFamilyIPv4:
		return plan.destIPv4
	case model.NetworkFamilyIPv6:
		return plan.destIPv6
	default:
		if plan.destIPv4 != "" && (plan.destIPv6 == "" || globalServerAddress(server, model.NetworkFamilyIPv4) != "" || globalServerAddress(server, model.NetworkFamilyIPv6) == "") {
			return plan.destIPv4
		}
		return plan.destIPv6
	}
}

// executeGlobalFanout runs one ping or trace on every selected server.
func (s *Server) executeGlobalFanout(ctx context.Context, plan *globalProbePlan) (string, string, any) {
	request := plan.request
	s.globalProbeStep(ctx, plan, len(plan.servers), 0)
	slots := make(chan struct{}, globalProbeConcurrency)
	var wg sync.WaitGroup
	for _, server := range plan.servers {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(server model.Server) {
			defer wg.Done()
			defer func() { <-slots }()
			item := model.GlobalProbeServerResult{ServerID: server.ID, ServerName: server.Name}
			target := plan.fanoutTargetFor(server)
			var result any
			if request.Kind == model.GlobalProbeKindPing {
				if status, message := globalProbeServerReady(server, model.AgentCapabilityNetworkPingBatch); status != "" {
					item.Status, item.Error = status, message
				} else {
					port := 0
					if request.Mode == model.PingBatchModeTCP {
						port = request.Port
					}
					items, err := s.globalProbeBatch(ctx, server, request.Mode, request.IPFamily, request.Count, 1000, []model.NetworkPingBatchTarget{{ID: globalProbeTargetKey, Target: target, Port: port}})
					item.Status, item.Error, result = globalPingItemOutcome(items, globalProbeTargetKey, serverSupportsCapability(server, model.AgentCapabilityNetworkPingIntercept), err)
				}
			} else {
				if status, message := globalProbeServerReady(server, model.AgentCapabilityRouteMonitor, globalTraceCapability(request.Mode)); status != "" {
					item.Status, item.Error = status, message
				} else {
					trace, err := s.globalProbeTrace(ctx, server, target, request.IPFamily, request.Mode, request.Port)
					switch {
					case err != nil:
						item.Status, item.Error = globalProbeErrorStatus(err), err.Error()
					case trace.Intercepted:
						item.Status, item.Error, result = "intercepted", "疑似透明代理：第一跳就是目标，路由不可信", trace
					default:
						item.Status, result = "ok", trace
					}
				}
			}
			if result != nil {
				item.Result, _ = json.Marshal(result)
			}
			if err := s.store.SaveGlobalProbeServerResult(context.WithoutCancel(ctx), plan.runID, item); err != nil {
				log.Printf("save global probe %d server %d: %v", plan.runID, server.ID, err)
			}
			s.globalProbeStep(ctx, plan, 0, 1)
		}(server)
	}
	wg.Wait()
	saved, err := s.store.GetGlobalProbeRun(context.WithoutCancel(ctx), plan.runID)
	if err != nil {
		return model.GlobalProbeFailed, "读取拨测结果失败", nil
	}
	summary := summarizeGlobalFanout(request.Kind, saved.ServerResults)
	if plan.destServer != nil {
		addr := plan.destIPv4
		if request.IPFamily == model.NetworkFamilyIPv6 || addr == "" {
			addr = plan.destIPv6
		}
		summary.Destination = &globalPathNode{
			Kind:     model.GlobalProbeDestinationServer,
			ServerID: plan.destServer.ID,
			Name:     plan.destName,
			Address:  addr,
		}
	}
	status := model.GlobalProbeCompleted
	if summary.OK == 0 {
		status = model.GlobalProbeFailed
	} else if summary.OK < len(plan.servers) {
		status = model.GlobalProbePartial
	}
	message := ""
	if status == model.GlobalProbeFailed {
		message = "没有服务器完成拨测"
	}
	return status, message, summary
}

func globalProbeErrorStatus(err error) string {
	switch {
	case errors.Is(err, errGlobalProbeBusy):
		return "busy"
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(err.Error(), "超时"):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	return "failed"
}

type globalPingSummary struct {
	ResolvedIP  string  `json:"resolved_ip,omitempty"`
	IPFamily    string  `json:"ip_family,omitempty"`
	Sent        int     `json:"sent"`
	Received    int     `json:"received"`
	LossPercent float64 `json:"loss_percent"`
	MinRTTMS    float64 `json:"min_rtt_ms"`
	AvgRTTMS    float64 `json:"avg_rtt_ms"`
	MaxRTTMS    float64 `json:"max_rtt_ms"`
	// Checked says the Agent ran the interception check; Intercepted that the
	// answers did not come from the real target.
	Checked     bool `json:"interception_checked"`
	Intercepted bool `json:"intercepted,omitempty"`
}

func globalPingItemOutcome(items map[string]model.NetworkPingBatchItem, key string, checked bool, err error) (string, string, any) {
	if err != nil {
		return globalProbeErrorStatus(err), err.Error(), nil
	}
	item, ok := items[key]
	if !ok {
		return "failed", "拨测结果缺少目标", nil
	}
	summary := globalPingSummary{ResolvedIP: item.ResolvedIP, IPFamily: item.IPFamily, Sent: item.Sent, Received: item.Received, LossPercent: item.LossPercent, MinRTTMS: item.MinRTTMS, AvgRTTMS: item.AvgRTTMS, MaxRTTMS: item.MaxRTTMS, Checked: checked, Intercepted: item.Intercepted}
	if item.Code != "" {
		return "failed", globalProbeAgentError(item.Code), summary
	}
	if item.Intercepted {
		return "intercepted", globalInterceptedMessage, summary
	}
	return "ok", "", summary
}

const globalInterceptedMessage = "疑似透明代理：回应不是来自目标，延迟不可信"

func globalProbeAgentError(code string) string {
	switch code {
	case model.NetworkDiagnosticCodeTargetNotAllowed:
		return "目标不是公网地址"
	case model.NetworkDiagnosticCodeResolveFailed:
		return "无法解析目标"
	case model.NetworkDiagnosticCodeExpired:
		return "批次超时，未能测量"
	case model.NetworkDiagnosticCodeInvalidInput:
		return "目标或参数无效"
	case model.NetworkDiagnosticCodeUnsupported:
		return "当前平台不支持"
	}
	return "测量失败"
}

type globalFanoutSummary struct {
	Kind        string                `json:"kind"`
	Destination *globalPathNode       `json:"destination,omitempty"`
	OK          int                   `json:"ok"`
	Failed      int                   `json:"failed"`
	Offline     int                   `json:"offline"`
	Unsupported int                   `json:"unsupported"`
	Busy        int                   `json:"busy"`
	Intercepted int                   `json:"intercepted"`
	Fastest     *globalFanoutExtreme  `json:"fastest,omitempty"`
	Slowest     *globalFanoutExtreme  `json:"slowest,omitempty"`
	RouteGroups []globalTraceASNGroup `json:"route_groups,omitempty"`
}

type globalFanoutExtreme struct {
	ServerID int64   `json:"server_id"`
	Name     string  `json:"name"`
	AvgRTTMS float64 `json:"avg_rtt_ms"`
}

type globalTraceASNGroup struct {
	ASNPath   []string `json:"asn_path"`
	ServerIDs []int64  `json:"server_ids"`
	Reached   int      `json:"reached"`
}

func summarizeGlobalFanout(kind string, results []model.GlobalProbeServerResult) globalFanoutSummary {
	summary := globalFanoutSummary{Kind: kind}
	groups := map[string]*globalTraceASNGroup{}
	for _, item := range results {
		switch item.Status {
		case "ok":
			summary.OK++
		case "offline":
			summary.Offline++
		case "unsupported":
			summary.Unsupported++
		case "busy":
			summary.Busy++
		case "intercepted":
			summary.Intercepted++
		default:
			summary.Failed++
		}
		if item.Status != "ok" {
			continue
		}
		if kind == model.GlobalProbeKindPing {
			var ping globalPingSummary
			if json.Unmarshal(item.Result, &ping) != nil || ping.Received == 0 {
				continue
			}
			extreme := &globalFanoutExtreme{ServerID: item.ServerID, Name: item.ServerName, AvgRTTMS: ping.AvgRTTMS}
			if summary.Fastest == nil || ping.AvgRTTMS < summary.Fastest.AvgRTTMS {
				summary.Fastest = extreme
			}
			if summary.Slowest == nil || ping.AvgRTTMS > summary.Slowest.AvgRTTMS {
				summary.Slowest = extreme
			}
			continue
		}
		var trace globalTraceSummary
		if json.Unmarshal(item.Result, &trace) != nil {
			continue
		}
		key := strings.Join(trace.ASNPath, ">")
		if len(trace.ASNPath) == 0 {
			key = ""
		}
		group := groups[key]
		if group == nil {
			group = &globalTraceASNGroup{ASNPath: append([]string{}, trace.ASNPath...)}
			groups[key] = group
		}
		group.ServerIDs = append(group.ServerIDs, item.ServerID)
		if trace.Reached {
			group.Reached++
		}
	}
	for _, group := range groups {
		summary.RouteGroups = append(summary.RouteGroups, *group)
	}
	sort.SliceStable(summary.RouteGroups, func(i, j int) bool {
		if len(summary.RouteGroups[i].ServerIDs) != len(summary.RouteGroups[j].ServerIDs) {
			return len(summary.RouteGroups[i].ServerIDs) > len(summary.RouteGroups[j].ServerIDs)
		}
		return strings.Join(summary.RouteGroups[i].ASNPath, ">") < strings.Join(summary.RouteGroups[j].ASNPath, ">")
	})
	return summary
}

// globalTraceSummary is the kept form of a trace: one best RTT and one
// attribution per hop, no per-probe samples or router annotations.
type globalTraceSummary struct {
	Target     string           `json:"target"`
	ResolvedIP string           `json:"resolved_ip,omitempty"`
	IPFamily   string           `json:"ip_family,omitempty"`
	Mode       string           `json:"mode"`
	Port       int              `json:"port,omitempty"`
	Reached    bool             `json:"reached"`
	Truncated  bool             `json:"truncated"`
	DurationMS int64            `json:"duration_ms"`
	Provider   string           `json:"provider,omitempty"`
	Hops       []globalTraceHop `json:"hops"`
	ASNPath    []string         `json:"asn_path,omitempty"`
	// Intercepted: the target itself answered the TTL-1 probe, which a remote
	// host cannot do, so something local answered on its behalf.
	Intercepted bool `json:"intercepted,omitempty"`
}

type globalTraceHop struct {
	Hop      int     `json:"hop"`
	Address  string  `json:"address,omitempty"`
	RTTMS    float64 `json:"rtt_ms,omitempty"`
	Timeout  bool    `json:"timeout"`
	ASN      string  `json:"asn,omitempty"`
	Owner    string  `json:"owner,omitempty"`
	ISP      string  `json:"isp,omitempty"`
	Country  string  `json:"country,omitempty"`
	Province string  `json:"province,omitempty"`
	City     string  `json:"city,omitempty"`
	Source   string  `json:"source,omitempty"`
}

func trimGlobalTrace(trace model.NetworkTraceResult) globalTraceSummary {
	out := globalTraceSummary{Target: trace.Target, ResolvedIP: trace.ResolvedIP, IPFamily: trace.IPFamily, Mode: trace.Mode, Port: trace.Port, Reached: trace.Reached, Truncated: trace.Truncated, DurationMS: trace.DurationMS, Provider: trace.Provider, Hops: []globalTraceHop{}}
	for _, hop := range trace.Hops {
		item := globalTraceHop{Hop: hop.Hop, Timeout: true}
		if len(hop.Addresses) > 0 {
			item.Address = hop.Addresses[0]
		}
		for _, probe := range hop.Probes {
			if probe.Timeout || probe.RTTMS <= 0 {
				continue
			}
			if item.Timeout || probe.RTTMS < item.RTTMS {
				item.RTTMS, item.Timeout = probe.RTTMS, false
			}
			if item.Address == "" {
				item.Address = probe.Address
			}
		}
		matched := false
		for _, geo := range hop.Geography {
			if geo.Address != item.Address {
				continue
			}
			if !matched || (item.ASN == "" && geo.ASN != "") {
				item.ASN, item.Owner, item.ISP, item.Country, item.Province, item.City, item.Source = geo.ASN, geo.Owner, geo.ISP, geo.Country, geo.Province, geo.City, geo.Source
				matched = true
			}
			if item.ASN != "" {
				break
			}
		}
		if item.Address != "" {
			item.Timeout = item.Timeout && item.RTTMS == 0
		}
		out.Hops = append(out.Hops, item)
	}
	if path, err := monitorASNPath(trace); err == nil {
		out.ASNPath = path
	}
	if trace.Reached && trace.ResolvedIP != "" && len(out.Hops) > 0 && out.Hops[0].Hop == 1 && out.Hops[0].Address == trace.ResolvedIP {
		out.Intercepted = true
	}
	return out
}

// globalProbeTrace runs one monitor-origin trace and returns its kept form.
func (s *Server) globalProbeTrace(ctx context.Context, server model.Server, target, family, mode string, port int) (globalTraceSummary, error) {
	operationID, err := security.RandomToken(18)
	if err != nil {
		return globalTraceSummary{}, err
	}
	if family == "" {
		family = model.NetworkFamilyAuto
	}
	if mode == "" {
		mode = model.TraceModeICMP
	}
	if mode == model.TraceModeICMP {
		port = 0
	}
	now := time.Now().UTC()
	payload := model.NetworkTraceTaskPayload{NetworkDiagnosticEnvelope: model.NetworkDiagnosticEnvelope{ProtocolVersion: model.NetworkDiagnosticProtocolVersion, OperationID: operationID, Origin: model.NetworkDiagnosticOriginMonitor, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}, Target: target, IPFamily: family, Mode: mode, Port: port, MaxHops: 30, QueriesPerHop: 1, PerHopTimeoutMS: 1000}
	raw, err := s.runGlobalProbeAgentTask(ctx, server, model.AgentTaskTypeNetworkTrace, payload, "路由追踪")
	if err != nil {
		return globalTraceSummary{}, err
	}
	var trace model.NetworkTraceResult
	if len(raw) > 128*1024 || json.Unmarshal([]byte(raw), &trace) != nil || trace.OperationID != operationID || trace.Mode != mode || trace.Port != port {
		return globalTraceSummary{}, errors.New("拨测结果与请求不匹配")
	}
	s.completeTraceGeography(ctx, &trace)
	return trimGlobalTrace(trace), nil
}

// globalProbeBatch runs one batch ping task and returns items keyed by id.
func (s *Server) globalProbeBatch(ctx context.Context, server model.Server, mode, family string, count, timeoutMS int, targets []model.NetworkPingBatchTarget) (map[string]model.NetworkPingBatchItem, error) {
	operationID, err := security.RandomToken(18)
	if err != nil {
		return nil, err
	}
	if mode == "" {
		mode = model.PingBatchModeICMP
	}
	if family == "" {
		family = model.NetworkFamilyAuto
	}
	now := time.Now().UTC()
	payload := model.NetworkPingBatchTaskPayload{NetworkDiagnosticEnvelope: model.NetworkDiagnosticEnvelope{ProtocolVersion: model.NetworkDiagnosticProtocolVersion, OperationID: operationID, Origin: model.NetworkDiagnosticOriginMonitor, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}, Mode: mode, IPFamily: family, Count: count, IntervalMS: globalProbeMeshInterval, TimeoutMS: timeoutMS, Targets: targets}
	if serverSupportsCapability(server, model.AgentCapabilityNetworkPingIntercept) {
		payload.DetectInterception = true
		if mode == model.PingBatchModeTCP {
			payload.CanaryPort = globalCanaryPort(targets)
		}
	}
	raw, err := s.runGlobalProbeAgentTask(ctx, server, model.AgentTaskTypeNetworkPingBatch, payload, "批量 Ping")
	if err != nil {
		return nil, err
	}
	var result model.NetworkPingBatchResult
	if len(raw) > 64*1024 || json.Unmarshal([]byte(raw), &result) != nil || result.OperationID != operationID || result.Mode != mode || len(result.Items) != len(targets) {
		return nil, errors.New("拨测结果与请求不匹配")
	}
	items := make(map[string]model.NetworkPingBatchItem, len(result.Items))
	for index, item := range result.Items {
		if item.ID != targets[index].ID {
			return nil, errors.New("拨测结果与请求不匹配")
		}
		items[item.ID] = item
	}
	return items, nil
}

// runGlobalProbeAgentTask queues one signed monitor-origin task, waits for its
// result and then removes the raw report from the task table, so only the
// caller's summary survives. A busy server is retried briefly.
func (s *Server) runGlobalProbeAgentTask(ctx context.Context, server model.Server, taskType string, payload any, label string) (string, error) {
	raw, _ := json.Marshal(payload)
	nonce, err := security.RandomToken(12)
	if err != nil {
		return "", err
	}
	task := model.AgentTask{ServerID: server.ID, Type: taskType, PayloadJSON: string(raw), Status: "pending", ResultJSON: "{}", Nonce: nonce}
	busyUntil := time.Now().Add(globalProbeBusyWait)
	for {
		err = s.store.CreateGlobalProbeTask(ctx, server, &task)
		if !errors.Is(err, store.ErrNetworkDiagnosticBusy) {
			break
		}
		if time.Now().After(busyUntil) {
			return "", errGlobalProbeBusy
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return "", err
	}
	s.tasks.wake(server.ID)
	defer s.scrubGlobalProbeTask(ctx, task.ID)
	waitCtx, cancel := context.WithTimeout(ctx, globalProbeTaskWait)
	defer cancel()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		current, err := s.store.GetTask(waitCtx, task.ID)
		if err != nil {
			if waitCtx.Err() != nil {
				return "", globalProbeWaitError(ctx, label)
			}
			return "", errors.New("读取拨测结果失败")
		}
		switch current.Status {
		case "succeeded":
			return current.ResultJSON, nil
		case "failed", "superseded", "rollback_failed":
			return "", errors.New(label + "失败：" + globalProbeTaskFailure(current.ResultJSON))
		}
		select {
		case <-waitCtx.Done():
			return "", globalProbeWaitError(ctx, label)
		case <-ticker.C:
		}
	}
}

func globalProbeWaitError(ctx context.Context, label string) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	return errors.New(label + "超时")
}

func globalProbeTaskFailure(raw string) string {
	var failure struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(raw), &failure) == nil && failure.Code != "" {
		return globalProbeAgentError(failure.Code)
	}
	return "请查看 Agent 状态"
}

// scrubGlobalProbeTask supersedes a task that never started and clears the raw
// report of one that finished. A task still running is scrubbed in the
// background once the Agent reports, for at most two minutes.
func (s *Server) scrubGlobalProbeTask(ctx context.Context, taskID int64) {
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	_ = s.store.SupersedePendingTask(cleanup, taskID, "拨测已结束或超时")
	done, err := s.store.ScrubGlobalProbeTask(cleanup, taskID)
	stop()
	if err == nil && done {
		return
	}
	go func() {
		base := context.WithoutCancel(ctx)
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			time.Sleep(3 * time.Second)
			check, stop := context.WithTimeout(base, 5*time.Second)
			done, err := s.store.ScrubGlobalProbeTask(check, taskID)
			stop()
			if err == nil && done {
				return
			}
		}
	}()
}

// ---- best path -----------------------------------------------------------

func globalServerKey(id int64) string { return "s" + strconv.FormatInt(id, 10) }

func globalServerAddress(server model.Server, family string) string {
	if family == model.NetworkFamilyIPv6 {
		if server.PublicIPv6 != "" {
			return server.PublicIPv6
		}
		return server.InterfaceIPv6
	}
	return server.PublicIPv4
}

type globalPathNode struct {
	Kind     string `json:"kind"`
	ServerID int64  `json:"server_id,omitempty"`
	Name     string `json:"name"`
	Address  string `json:"address"`
}

type globalPathLeg struct {
	From        int     `json:"from"`
	To          int     `json:"to"`
	AvgRTTMS    float64 `json:"avg_rtt_ms"`
	LossPercent float64 `json:"loss_percent"`
	// Method is how the segment was measured (icmp or tcp); Port is the TCP
	// port and PortFallback marks a 22/80/443 reference port.
	Method       string `json:"method,omitempty"`
	Port         int    `json:"port,omitempty"`
	PortFallback bool   `json:"port_fallback,omitempty"`
}

type globalPathRoute struct {
	Rank          int              `json:"rank"`
	Direct        bool             `json:"direct"`
	Nodes         []globalPathNode `json:"nodes"`
	Legs          []globalPathLeg  `json:"legs"`
	TotalMS       float64          `json:"total_ms"`
	Score         float64          `json:"score"`
	Relays        int              `json:"relays"`
	ImprovementMS *float64         `json:"improvement_ms,omitempty"`
	// Tier grades the route against the best one and the direct path:
	// excellent (close to the best), good (faster than direct), fair (slower).
	Tier string `json:"tier"`
}

type globalPathTrace struct {
	Leg      int                 `json:"leg"`
	ServerID int64               `json:"server_id"`
	Status   string              `json:"status"`
	Error    string              `json:"error,omitempty"`
	Trace    *globalTraceSummary `json:"trace,omitempty"`
}

type globalBestPathResult struct {
	Family      string                `json:"family"`
	Source      globalPathNode        `json:"source"`
	Destination globalPathNode        `json:"destination"`
	MaxRelays   int                   `json:"max_relays"`
	PenaltyMS   float64               `json:"relay_penalty_ms"`
	Direct      *globalprobe.Edge     `json:"direct,omitempty"`
	Routes      []globalPathRoute     `json:"routes"`
	Traces      []globalPathTrace     `json:"traces"`
	Candidates  int                   `json:"candidates"`
	Measured    int                   `json:"measured"`
	MeshSize    int                   `json:"mesh_size"`
	Excluded    []globalProbeExcluded `json:"excluded"`
	// Untrusted are servers whose measurements were answered by a local or
	// transparent proxy; their edges were discarded. Unreachable are usable
	// candidates that no route could pass through.
	Untrusted   []globalProbeExcluded `json:"untrusted"`
	Unreachable []globalProbeExcluded `json:"unreachable"`
	RouteLimit  int                   `json:"route_limit"`
	MeasuredAt  time.Time             `json:"measured_at"`
}

const globalProbeRouteLimit = 100

func globalEdge(item model.NetworkPingBatchItem) (globalprobe.Edge, bool) {
	if item.Code != "" || item.Sent == 0 || item.Intercepted {
		return globalprobe.Edge{}, false
	}
	edge := globalprobe.Edge{AvgMS: item.AvgRTTMS, LossPercent: item.LossPercent}
	if item.Received == 0 {
		edge.LossPercent = 100
	}
	return edge, true
}

// globalPortBook resolves the TCP port measured on each node of a best path:
// a configured port first, then a reference port discovered on 22, 80 or 443.
type globalPortBook struct {
	mu         sync.RWMutex
	configured map[string]int
	discovered map[string]int
}

// port returns the port to measure and whether it is a reference port.
func (b *globalPortBook) port(key string) (int, bool) {
	if port := b.configured[key]; port > 0 {
		return port, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.discovered[key], true
}

func (b *globalPortBook) discover(key string, port int) {
	if port <= 0 || b.configured[key] > 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.discovered[key] == 0 {
		b.discovered[key] = port
	}
}

// globalProbeBatches runs grouped targets in as few batches as fit, never
// splitting one group (a node's fallback ports) across two batches.
func (s *Server) globalProbeBatches(ctx context.Context, server model.Server, mode, family string, count int, groups [][]model.NetworkPingBatchTarget) (map[string]model.NetworkPingBatchItem, error) {
	items := map[string]model.NetworkPingBatchItem{}
	var batch []model.NetworkPingBatchTarget
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		got, err := s.globalProbeBatch(ctx, server, mode, family, count, globalProbeMeshTimeout, batch)
		batch = nil
		if err != nil {
			return err
		}
		maps.Copy(items, got)
		return nil
	}
	for _, group := range groups {
		if len(batch)+len(group) > model.PingBatchMaxTargets {
			if err := flush(); err != nil {
				return items, err
			}
		}
		batch = append(batch, group...)
	}
	return items, flush()
}

// globalProbeMeasure measures every key from server. Each key is pinged with
// ICMP first; a key whose ICMP was lost, partial or intercepted is measured
// again with TCP, and the cleaner of the two answers is kept, so one route
// may mix ICMP and TCP segments. The flag reports a transparent proxy on
// this server: TCP accepted on a closed port, or ICMP intercepted with no
// clean TCP answer to fall back on.
func (s *Server) globalProbeMeasure(ctx context.Context, server model.Server, family string, count int, keys []string, address func(string) string, book *globalPortBook) (map[string]globalprobe.Edge, bool, error) {
	groups := make([][]model.NetworkPingBatchTarget, 0, len(keys))
	for _, key := range keys {
		groups = append(groups, []model.NetworkPingBatchTarget{{ID: key, Target: address(key)}})
	}
	icmp, err := s.globalProbeBatches(ctx, server, model.PingBatchModeICMP, family, count, groups)
	if err != nil {
		return nil, false, err
	}
	edges := map[string]globalprobe.Edge{}
	retry := []string{}
	for _, key := range keys {
		item, ok := icmp[key]
		if edge, good := globalEdge(item); ok && good && item.Received > 0 && edge.LossPercent == 0 {
			edge.Method = model.PingBatchModeICMP
			edges[key] = edge
			continue
		}
		retry = append(retry, key)
	}
	if len(retry) == 0 || ctx.Err() != nil {
		return edges, false, nil
	}
	groups = groups[:0]
	for _, key := range retry {
		if port, _ := book.port(key); port > 0 {
			groups = append(groups, []model.NetworkPingBatchTarget{{ID: key, Target: address(key), Port: port}})
		} else {
			groups = append(groups, globalFallbackTargets(key, address(key)))
		}
	}
	tcp, err := s.globalProbeBatches(ctx, server, model.PingBatchModeTCP, family, count, groups)
	if err != nil {
		tcp = map[string]model.NetworkPingBatchItem{}
	}
	intercepted := false
	for index, key := range retry {
		port := groups[index][0].Port
		if len(groups[index]) > 1 {
			port = collapseGlobalFallback(tcp, key)
			book.discover(key, port)
		}
		ic, icOK := icmp[key]
		tc, tcOK := tcp[key]
		icEdge, icGood := globalEdge(ic)
		tcEdge, tcGood := globalEdge(tc)
		icClean := icOK && icGood && ic.Received > 0
		tcClean := tcOK && tcGood && tc.Received > 0 && port > 0
		if (tcOK && tc.Intercepted) || (icOK && ic.Intercepted && !tcClean) {
			intercepted = true
		}
		switch {
		case icClean && (!tcClean || icEdge.LossPercent < tcEdge.LossPercent || (icEdge.LossPercent == tcEdge.LossPercent && icEdge.AvgMS <= tcEdge.AvgMS)):
			icEdge.Method = model.PingBatchModeICMP
			edges[key] = icEdge
		case tcClean:
			tcEdge.Method, tcEdge.Port = model.PingBatchModeTCP, port
			edges[key] = tcEdge
		case icOK && icGood:
			edges[key] = icEdge
		case tcOK && tcGood:
			edges[key] = tcEdge
		}
	}
	return edges, intercepted, nil
}

func (s *Server) executeGlobalBestPath(ctx context.Context, plan *globalProbePlan) (string, string, any) {
	request := plan.request
	source := *plan.source
	graph := globalprobe.NewGraph()
	relays := map[string]model.Server{}
	relayKeys := []string{}
	for _, server := range plan.servers {
		key := globalServerKey(server.ID)
		relays[key] = server
		relayKeys = append(relayKeys, key)
	}
	sourceKey := globalServerKey(source.ID)
	meshFamily := plan.family
	book := &globalPortBook{configured: map[string]int{globalProbeTargetKey: plan.destPort, sourceKey: plan.ports[source.ID]}, discovered: map[string]int{}}
	for key, server := range relays {
		book.configured[key] = plan.ports[server.ID]
	}
	address := func(key string) string {
		switch key {
		case globalProbeTargetKey:
			return plan.destTarget
		case sourceKey:
			return globalServerAddress(source, meshFamily)
		}
		return globalServerAddress(relays[key], meshFamily)
	}
	result := globalBestPathResult{Family: plan.family, Source: globalPathNode{Kind: "server", ServerID: source.ID, Name: source.Name, Address: address(sourceKey)}, MaxRelays: request.MaxRelays, PenaltyMS: plan.penaltyMS, Routes: []globalPathRoute{}, Traces: []globalPathTrace{}, Candidates: len(plan.servers), Excluded: plan.excluded, Untrusted: []globalProbeExcluded{}, Unreachable: []globalProbeExcluded{}, RouteLimit: globalProbeRouteLimit}
	if plan.destServer != nil {
		result.Destination = globalPathNode{Kind: "server", ServerID: plan.destServer.ID, Name: plan.destServer.Name, Address: plan.destTarget}
	} else {
		result.Destination = globalPathNode{Kind: "target", Name: plan.destName, Address: plan.destTarget}
	}
	var suspectMu sync.Mutex
	suspects := map[string]string{}
	suspect := func(key, reason string) {
		suspectMu.Lock()
		defer suspectMu.Unlock()
		if _, ok := suspects[key]; !ok {
			suspects[key] = reason
		}
	}
	const interceptedReason = "出口疑似透明代理：远端主机不可能回应的探测得到了回应"
	measure := func(server model.Server, key string, targets []string) (map[string]globalprobe.Edge, error) {
		edges, intercepted, err := s.globalProbeMeasure(ctx, server, meshFamily, request.Count, targets, address, book)
		if intercepted {
			suspect(key, interceptedReason)
		}
		return edges, err
	}

	// Phase 1: the source measures the destination and every candidate.
	s.globalProbeStep(ctx, plan, 1, 0)
	edges, err := measure(source, sourceKey, append([]string{globalProbeTargetKey}, relayKeys...))
	s.globalProbeStep(ctx, plan, 0, 1)
	if err != nil {
		return model.GlobalProbeFailed, "出发服务器测量失败：" + err.Error(), nil
	}
	for key, edge := range edges {
		if key == globalProbeTargetKey {
			direct := edge
			result.Direct = &direct
		}
		graph.Set(sourceKey, key, edge)
	}

	// Phase 2: every candidate the source reached measures the destination
	// and, for the symmetry check, the source.
	reached := []string{}
	for _, key := range relayKeys {
		if w, ok := graph.Get(sourceKey, key); ok && w.LossPercent < 100 {
			reached = append(reached, key)
		}
	}
	s.globalProbeStep(ctx, plan, len(reached), 0)
	s.globalProbeParallel(ctx, reached, func(key string) {
		defer s.globalProbeStep(ctx, plan, 0, 1)
		edges, err := measure(relays[key], key, []string{globalProbeTargetKey, sourceKey})
		if err != nil {
			return
		}
		for id, edge := range edges {
			graph.Set(key, id, edge)
		}
	})
	result.Measured = len(reached)
	if ctx.Err() != nil {
		if errors.Is(context.Cause(ctx), errGlobalProbeCancelled) {
			return model.GlobalProbeCancelled, "已取消", nil
		}
		return model.GlobalProbeFailed, "拨测超时，未完成路径测量", nil
	}

	// Phase 3: the most promising candidates measure each other.
	if request.MaxRelays >= 2 {
		k := min(len(reached), 4*request.MaxRelays, 20)
		mesh := globalprobe.TopCandidates(graph, sourceKey, globalProbeTargetKey, reached, k)
		result.MeshSize = len(mesh)
		if len(mesh) >= 2 {
			s.globalProbeStep(ctx, plan, len(mesh), 0)
			s.globalProbeParallel(ctx, mesh, func(key string) {
				defer s.globalProbeStep(ctx, plan, 0, 1)
				peers := []string{}
				for _, other := range mesh {
					if other != key {
						peers = append(peers, other)
					}
				}
				edges, err := measure(relays[key], key, peers)
				if err != nil {
					return
				}
				for id, edge := range edges {
					graph.Set(key, id, edge)
				}
			})
		}
	}
	if ctx.Err() != nil {
		if errors.Is(context.Cause(ctx), errGlobalProbeCancelled) {
			return model.GlobalProbeCancelled, "已取消", nil
		}
		return model.GlobalProbeFailed, "拨测超时，未完成中转节点互联测量", nil
	}

	// Phase 3b: cross-check both directions between our own servers. A side
	// that is impossibly fast reached a proxy, not the peer; a server whose
	// measurements are mostly like that is not trusted at all.
	symmetry := globalprobe.CheckSymmetry(graph, append([]string{sourceKey}, reached...), globalProbeSymmetryMinMS, globalProbeSymmetryRatio)
	for key, check := range symmetry {
		if check.Untrusted() {
			suspect(key, fmt.Sprintf("出口疑似透明代理：%d 组双向测量中有 %d 组明显快于对向", check.Pairs, len(check.Suspect)))
		}
	}
	if reason, badSource := suspects[sourceKey]; badSource {
		result.Untrusted = append(result.Untrusted, globalProbeExcluded{ServerID: source.ID, Name: source.Name, Reason: reason})
		for key, r := range suspects {
			if key == sourceKey {
				continue
			}
			server := relays[key]
			result.Untrusted = append(result.Untrusted, globalProbeExcluded{ServerID: server.ID, Name: server.Name, Reason: r})
		}
		sort.Slice(result.Untrusted, func(i, j int) bool { return result.Untrusted[i].ServerID < result.Untrusted[j].ServerID })
		result.MeasuredAt = time.Now().UTC()
		return model.GlobalProbeFailed, "出发服务器的出口疑似经过透明代理，测得的延迟不可信", result
	}
	for key, reason := range suspects {
		graph.DeleteFrom(key)
		server := relays[key]
		result.Untrusted = append(result.Untrusted, globalProbeExcluded{ServerID: server.ID, Name: server.Name, Reason: reason})
	}
	sort.Slice(result.Untrusted, func(i, j int) bool { return result.Untrusted[i].ServerID < result.Untrusted[j].ServerID })

	// Phase 4: rank every route the search finds, up to the route limit.
	routes := globalprobe.BestRoutes(graph, sourceKey, globalProbeTargetKey, reached, request.MaxRelays, plan.penaltyMS, globalProbeRouteLimit)
	nodeOf := func(key string) globalPathNode {
		switch key {
		case sourceKey:
			return result.Source
		case globalProbeTargetKey:
			return result.Destination
		}
		server := relays[key]
		return globalPathNode{Kind: "server", ServerID: server.ID, Name: server.Name, Address: address(key)}
	}
	for index, route := range routes {
		item := globalPathRoute{Rank: index + 1, Direct: route.Relays == 0, TotalMS: route.TotalMS, Score: route.Score, Relays: route.Relays}
		for position, key := range route.Nodes {
			item.Nodes = append(item.Nodes, nodeOf(key))
			if position > 0 {
				edge, _ := graph.Get(route.Nodes[position-1], key)
				leg := globalPathLeg{From: position - 1, To: position, AvgRTTMS: edge.AvgMS, LossPercent: edge.LossPercent, Method: edge.Method, Port: edge.Port}
				if edge.Port > 0 {
					_, leg.PortFallback = book.port(key)
				}
				item.Legs = append(item.Legs, leg)
			}
		}
		if result.Direct != nil && result.Direct.LossPercent < 100 && !item.Direct {
			improvement := roundGlobalMS(result.Direct.AvgMS - route.TotalMS)
			item.ImprovementMS = &improvement
		}
		item.Tier = globalRouteTier(route, routes[0], result.Direct)
		result.Routes = append(result.Routes, item)
	}
	used := map[string]bool{}
	for _, route := range routes {
		for _, key := range route.Nodes {
			used[key] = true
		}
	}
	for _, key := range relayKeys {
		if used[key] || suspects[key] != "" {
			continue
		}
		server := relays[key]
		reason := ""
		if edge, ok := graph.Get(sourceKey, key); !ok || edge.LossPercent >= 100 {
			reason = "出发服务器到它不通"
			if port, _ := book.port(key); port == 0 && book.configured[key] == 0 {
				reason = "出发服务器到它不通：ICMP 无回应，也没有可连上的 TCP 端口（入站、22、80、443）"
			}
		} else if edge, ok := graph.Get(key, globalProbeTargetKey); !ok || edge.LossPercent >= 100 {
			reason = "它到终点不通"
		}
		if reason != "" {
			result.Unreachable = append(result.Unreachable, globalProbeExcluded{ServerID: server.ID, Name: server.Name, Reason: reason})
		}
	}
	result.MeasuredAt = time.Now().UTC()
	if len(result.Routes) == 0 {
		return model.GlobalProbeFailed, "没有找到可达路径", result
	}

	// Phase 5: trace every leg of the best route from its own origin.
	best := result.Routes[0]
	traces := make([]globalPathTrace, len(best.Legs))
	legKeys := make([]string, len(best.Legs))
	for index := range best.Legs {
		legKeys[index] = strconv.Itoa(index)
	}
	s.globalProbeStep(ctx, plan, len(best.Legs), 0)
	s.globalProbeParallel(ctx, legKeys, func(raw string) {
		defer s.globalProbeStep(ctx, plan, 0, 1)
		index, _ := strconv.Atoi(raw)
		leg := best.Legs[index]
		from, to := best.Nodes[leg.From], best.Nodes[leg.To]
		item := globalPathTrace{Leg: index, ServerID: from.ServerID}
		origin := source
		if from.ServerID != source.ID {
			origin = relays[globalServerKey(from.ServerID)]
		}
		// Trace with the method that measured the leg; an Agent without TCP
		// trace falls back to ICMP.
		mode, port := model.TraceModeICMP, 0
		if leg.Method == model.PingBatchModeTCP && leg.Port > 0 {
			if status, _ := globalProbeServerReady(origin, model.AgentCapabilityRouteMonitor, model.AgentCapabilityNetworkTraceTCP); status == "" {
				mode, port = model.TraceModeTCP, leg.Port
			}
		}
		if status, message := globalProbeServerReady(origin, model.AgentCapabilityRouteMonitor, globalTraceCapability(mode)); status != "" {
			item.Status, item.Error = status, message
		} else if trace, err := s.globalProbeTrace(ctx, origin, to.Address, meshFamily, mode, port); err != nil {
			item.Status, item.Error = globalProbeErrorStatus(err), err.Error()
		} else {
			item.Status, item.Trace = "ok", &trace
		}
		traces[index] = item
	})
	result.Traces = traces
	if ctx.Err() != nil {
		return model.GlobalProbePartial, "路由追踪未完成", result
	}
	return model.GlobalProbeCompleted, "", result
}

func roundGlobalMS(v float64) float64 { return math.Round(v*1000) / 1000 }

func (s *Server) globalProbeParallel(ctx context.Context, keys []string, work func(string)) {
	slots := make(chan struct{}, globalProbeConcurrency)
	var wg sync.WaitGroup
	for _, key := range keys {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			defer func() { <-slots }()
			work(key)
		}(key)
	}
	wg.Wait()
}

func globalTargetFamily(target string) string {
	if ip, err := netip.ParseAddr(strings.Trim(target, "[]")); err == nil {
		if ip.Unmap().Is4() {
			return model.NetworkFamilyIPv4
		}
		return model.NetworkFamilyIPv6
	}
	return ""
}

func globalFamilyLabel(family string) string {
	if family == model.NetworkFamilyIPv6 {
		return "IPv6"
	}
	return "IPv4"
}

func globalProbeServerName(server model.Server) string {
	if strings.TrimSpace(server.Name) != "" {
		return server.Name
	}
	return fmt.Sprintf("#%d", server.ID)
}

// globalCanaryPort picks a random high port no target uses. A real host
// almost never listens there, while a transparent proxy accepts every port.
func globalCanaryPort(targets []model.NetworkPingBatchTarget) int {
	used := map[int]bool{}
	for _, target := range targets {
		used[target.Port] = true
	}
	for {
		var raw [2]byte
		_, _ = rand.Read(raw[:])
		port := 49152 + int(binary.BigEndian.Uint16(raw[:]))%16384
		if !used[port] {
			return port
		}
	}
}

const (
	globalProbeSymmetryMinMS = 15
	globalProbeSymmetryRatio = 0.35
)

// globalRouteTier grades one route: excellent when it is within 10% (and at
// least 2 ms) of the best score, good when it still beats the direct path,
// fair otherwise. Without a usable direct path, good means within 50%.
func globalRouteTier(route, best globalprobe.Route, direct *globalprobe.Edge) string {
	if route.Score <= best.Score*1.1+2 {
		return "excellent"
	}
	if direct != nil && direct.LossPercent < 100 {
		if route.TotalMS < direct.AvgMS {
			return "good"
		}
		return "fair"
	}
	if route.Score <= best.Score*1.5 {
		return "good"
	}
	return "fair"
}
