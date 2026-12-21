package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/OboardProject/oboard/internal/ipdata"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"log"
	"strings"
	"time"
)

func (s *Server) StartProbeMonitors(ctx context.Context) {
	s.recoverInterruptedProbeMonitors(ctx)
	client := s.ipDataService(ctx)
	defer client.HTTP.CloseIdleConnections()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		doneTick := s.trackWorkerTick("probe_monitors")
		tasks, err := s.store.ListDueProbeMonitors(ctx, time.Now(), 8)
		if err == nil {
			for _, task := range tasks {
				if ctx.Err() != nil {
					doneTick()
					return
				}
				claimed, err := s.store.ClaimProbeMonitor(ctx, task, time.Now())
				if err != nil || !claimed {
					continue
				}
				runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
				status, message, result, route := s.runProbeMonitor(runCtx, client, task)
				cancel()
				if ctx.Err() != nil {
					doneTick()
					return
				}
				routeChanged, finishErr := s.store.FinishProbeMonitorWithChange(ctx, task, status, message, result, route)
				if finishErr != nil {
					log.Printf("save probe monitor %d: %v", task.ID, finishErr)
				} else if routeChanged && route != nil {
					s.notifyRouteMonitorChanged(ctx, task, *route)
				}
			}
		}
		doneTick()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) recoverInterruptedProbeMonitors(ctx context.Context) {
	tasks, err := s.store.ListProbeMonitors(ctx)
	if err != nil {
		log.Printf("probe monitor recovery: list monitors: %v", err)
		return
	}
	for _, task := range tasks {
		if task.Status != "running" {
			continue
		}
		if err := s.store.FinishProbeMonitor(ctx, task, "failed", "主控重启，监控探测已中断", nil, nil); err != nil {
			log.Printf("probe monitor recovery: finish monitor %d: %v", task.ID, err)
			continue
		}
		if task.Enabled {
			if err := s.store.MutateProbeMonitor(ctx, task.ID, task.Revision, "run"); err != nil {
				log.Printf("probe monitor recovery: reschedule monitor %d: %v", task.ID, err)
			}
		}
	}
}

func (s *Server) runProbeMonitor(ctx context.Context, client *ipdata.Service, task model.ProbeMonitor) (string, string, any, *model.ProbeRouteVersion) {
	server, err := s.store.GetServer(ctx, task.ServerID)
	if err != nil {
		return "failed", "服务器不存在", nil, nil
	}
	if task.Kind == "ip_quality" {
		ip := task.Target
		if ip == "" {
			ip = server.PublicIPv4
		}
		if !ipdata.PublicIP(ip) {
			return "failed", "请填写公网 IP 或先配置服务器公网 IPv4", nil, nil
		}
		report := client.Lookup(ctx, ip, ipdata.Scope{Attribution: true, Quality: true})
		google := s.monitorGoogleRegion(ctx, *server, task)
		result := map[string]any{"ip": ip, "attribution": report.Attribution, "quality": report.Quality, "google": google}
		attribution, quality := report.Attribution.Status, report.Quality.Status
		googleFailed := google.Status == "failed" || google.Status == "offline" || google.Status == "unknown"
		switch {
		case attribution == "unknown" && quality == "unknown":
			return "unknown", "所有数据源均未取得结果", result, nil
		case attribution != "ok" || quality != "ok":
			return "partial", "部分数据源未配置或查询失败，已自动使用备用来源", result, nil
		case googleFailed:
			return "partial", "IP 归属与质量已完成，但 Google 地区检测未完成", result, nil
		}
		return "ok", "", result, nil
	}
	if server.Status != model.ServerOnline || server.AgentID == "" {
		return "offline", "服务器离线", nil, nil
	}
	required := model.AgentCapabilityNetworkTraceICMP
	if task.Mode == "tcp" {
		required = model.AgentCapabilityNetworkTraceTCP
	}
	if !serverSupportsCapability(*server, model.AgentCapabilityRouteMonitor) || !serverSupportsCapability(*server, required) {
		return "unsupported", "请更新 Agent；当前平台不支持所选路由探测", nil, nil
	}
	trace, err := s.monitorTrace(ctx, *server, task)
	if err != nil {
		return "failed", err.Error(), nil, nil
	}
	s.completeTraceGeography(ctx, &trace)
	analysis := ipdata.AnalyzeTrace(trace)
	path, err := monitorASNPath(trace)
	if err != nil {
		return "unknown", err.Error(), map[string]any{"route": analysis, "trace": trace}, nil
	}
	version := &model.ProbeRouteVersion{ASNPath: path, Route: &analysis, Trace: trace}
	return "ok", "", map[string]any{"asn_path": path, "route": analysis, "trace": trace}, version
}

func (s *Server) monitorTrace(ctx context.Context, server model.Server, monitor model.ProbeMonitor) (model.NetworkTraceResult, error) {
	var trace model.NetworkTraceResult
	operationID, err := security.RandomToken(18)
	if err != nil {
		return trace, err
	}
	now := time.Now().UTC()
	payload := model.NetworkTraceTaskPayload{NetworkDiagnosticEnvelope: model.NetworkDiagnosticEnvelope{ProtocolVersion: model.NetworkDiagnosticProtocolVersion, OperationID: operationID, Origin: model.NetworkDiagnosticOriginMonitor, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}, Target: monitor.Target, IPFamily: model.NetworkFamilyAuto, Mode: monitor.Mode, Port: monitor.Port, MaxHops: 30, QueriesPerHop: 1, PerHopTimeoutMS: 1000}
	raw, err := s.runMonitorAgentTask(ctx, server, monitor, model.AgentTaskTypeNetworkTrace, payload, "服务器路由探测")
	if err != nil {
		return trace, err
	}
	if len(raw) > 128*1024 || json.Unmarshal([]byte(raw), &trace) != nil || trace.OperationID != operationID || trace.Target != monitor.Target || trace.Mode != monitor.Mode || trace.Port != monitor.Port {
		return trace, errors.New("拨测结果与请求不匹配")
	}
	return trace, nil
}

// monitorGoogleRegion asks the server which country Google serves its own
// public IPv4 as. It is only meaningful when the monitored IP is the server's
// own address, because the Agent can only speak from its own egress.
func (s *Server) monitorGoogleRegion(ctx context.Context, server model.Server, monitor model.ProbeMonitor) googleRegionReport {
	switch {
	case monitor.Target != "" && monitor.Target != server.PublicIPv4:
		return googleRegionReport{Status: "not_applicable", Error: "仅能检测服务器自身的公网 IP"}
	case server.Status != model.ServerOnline || server.AgentID == "":
		return googleRegionReport{Status: "offline", Error: "服务器离线"}
	case !serverSupportsCapability(server, model.AgentCapabilityGoogleRegionProbe):
		return googleRegionReport{Status: "unsupported", Error: "请更新 Agent 后检测"}
	}
	operationID, err := security.RandomToken(18)
	if err != nil {
		return googleRegionReport{Status: "failed", Error: "无法创建检测任务"}
	}
	now := time.Now().UTC()
	payload := model.GoogleRegionTaskPayload{NetworkDiagnosticEnvelope: model.NetworkDiagnosticEnvelope{ProtocolVersion: model.NetworkDiagnosticProtocolVersion, OperationID: operationID, Origin: model.NetworkDiagnosticOriginMonitor, IssuedAt: now, ExpiresAt: now.Add(15 * time.Second)}, IPFamily: model.NetworkFamilyIPv4}
	raw, err := s.runMonitorAgentTask(ctx, server, monitor, model.AgentTaskTypeGoogleRegion, payload, "Google 送中检测")
	if err != nil {
		return googleRegionReport{Status: "failed", Error: err.Error()}
	}
	var result model.GoogleRegionResult
	if len(raw) > 4*1024 || json.Unmarshal([]byte(raw), &result) != nil || result.OperationID != operationID {
		return googleRegionReport{Status: "failed", Error: "检测结果与请求不匹配"}
	}
	return googleRegionFromResult(result)
}

type googleRegionReport struct {
	Status      string `json:"status"`
	CountryCode string `json:"country_code,omitempty"`
	SentToChina bool   `json:"sent_to_china"`
	Error       string `json:"error,omitempty"`
}

func googleRegionFromResult(result model.GoogleRegionResult) googleRegionReport {
	code := strings.ToUpper(result.CountryCode)
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		message := "Google 未返回地区"
		if result.ErrorClass != "" && result.ErrorClass != "region_unknown" {
			message = "无法连接 Google（" + result.ErrorClass + "）"
		}
		return googleRegionReport{Status: "unknown", Error: message}
	}
	return googleRegionReport{Status: "ok", CountryCode: code, SentToChina: code == "CN"}
}

// runMonitorAgentTask queues one signed monitor-origin task and waits for its
// result JSON. A task that could not finish is superseded on return.
func (s *Server) runMonitorAgentTask(ctx context.Context, server model.Server, monitor model.ProbeMonitor, taskType string, payload any, label string) (string, error) {
	raw, _ := json.Marshal(payload)
	nonce, err := security.RandomToken(12)
	if err != nil {
		return "", err
	}
	task := model.AgentTask{ServerID: server.ID, Type: taskType, PayloadJSON: string(raw), Status: "pending", ResultJSON: "{}", Nonce: nonce}
	if err = s.store.CreateProbeMonitorTask(ctx, server, monitor, &task); err != nil {
		return "", err
	}
	s.tasks.wake(server.ID)
	waitCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		_ = s.store.SupersedePendingTask(cleanup, task.ID, "拨测已结束或超时")
	}()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		current, err := s.store.GetTask(waitCtx, task.ID)
		if err != nil {
			return "", errors.New("读取拨测结果失败")
		}
		if current.Status == "succeeded" {
			return current.ResultJSON, nil
		}
		if current.Status == "failed" || current.Status == "superseded" || current.Status == "rollback_failed" {
			return "", errors.New(label + "失败，请查看任务结果")
		}
		select {
		case <-waitCtx.Done():
			return "", errors.New(label + "超时")
		case <-ticker.C:
		}
	}
}

func monitorASNPath(trace model.NetworkTraceResult) ([]string, error) {
	return ipdata.TraceASNPath(trace)
}

func (s *Server) notifyRouteMonitorChanged(ctx context.Context, monitor model.ProbeMonitor, current model.ProbeRouteVersion) {
	history, err := s.store.ProbeRouteHistory(ctx, monitor.ID, 0)
	if err != nil || len(history) < 2 {
		return
	}
	previous := history[1]
	latest := history[0]
	server, err := s.store.GetServer(ctx, monitor.ServerID)
	if err != nil {
		return
	}
	if latest.Route == nil {
		latest.Route = current.Route
	}
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name:    notificationRouteChanged,
		Key:     fmt.Sprintf("monitor:%d:route:%d", monitor.ID, latest.ID),
		Context: notificationContext{ServerID: monitor.ServerID},
		Data: map[string]string{
			"ServerName":    server.Name,
			"ServerID":      fmt.Sprint(server.ID),
			"MonitorName":   monitor.Name,
			"Target":        monitor.Target,
			"PreviousRoute": routeNotificationSummary(previous.Route),
			"CurrentRoute":  routeNotificationSummary(latest.Route),
			"PreviousPath":  routeNotificationPath(previous.Trace),
			"CurrentPath":   routeNotificationPath(latest.Trace),
			"Time":          s.notificationNow(ctx),
		},
	})
}

func routeNotificationSummary(route *model.RouteAnalysis) string {
	if route == nil {
		return "未识别"
	}
	parts := make([]string, 0, 2)
	if strings.TrimSpace(route.Line) != "" {
		parts = append(parts, strings.TrimSpace(route.Line))
	}
	if strings.TrimSpace(route.Summary) != "" && route.Summary != route.Line {
		parts = append(parts, strings.TrimSpace(route.Summary))
	}
	if len(parts) == 0 && len(route.Networks) > 0 {
		return strings.Join(route.Networks, " → ")
	}
	if len(parts) == 0 {
		return "未识别"
	}
	return strings.Join(parts, " · ")
}

func routeNotificationPath(trace model.NetworkTraceResult) string {
	parts := make([]string, 0, len(trace.Hops))
	for _, hop := range trace.Hops {
		for _, address := range hop.Addresses {
			address = strings.TrimSpace(address)
			if address != "" {
				parts = append(parts, address)
				break
			}
		}
	}
	if len(parts) == 0 {
		return "未提取"
	}
	return strings.Join(parts, " → ")
}
