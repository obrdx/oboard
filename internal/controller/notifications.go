package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"
	"unicode/utf8"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/version"
)

const (
	defaultNotificationOfflineAfterSeconds = 120
	defaultNotificationOnlineAfterSeconds  = 300
	notificationOfflineMergeGraceMinutes   = 10
	notificationFallbackInterval           = 5 * time.Minute
	periodicErrorLogInterval               = time.Minute
)

const (
	notificationServerOffline        = "server_offline"
	notificationServerOnline         = "server_online"
	notificationTrafficQuota         = "traffic_quota_exceeded"
	notificationUserRisk             = "user_risk_detected"
	notificationSubscriptionRisk     = "subscription_risk_detected"
	notificationSubscriptionAbnormal = "subscription_abnormal"
	notificationTaskFailed           = "task_failed"
	notificationTaskTimeout          = "task_timeout"
	notificationCertificateFailed    = "certificate_issuance_failed"
	notificationCertificateExpiry    = "certificate_expiring"
	notificationServerExpiry         = "server_expiring"
	notificationBackupFailed         = "backup_failed"
	notificationUpdateFailed         = "controller_update_failed"
	notificationDNSSyncFailed        = "dns_sync_failed"
	notificationAdminAnnouncement    = "admin_announcement"
	notificationServerClockSkew      = "server_clock_skew"
	notificationServerIPChanged      = "server_ip_changed"
	notificationRouteChanged         = "route_changed"
	notificationEgressIPChanged      = "egress_ip_changed"
)

type notificationEvent struct {
	OccurredAt      time.Time
	Name            string
	Key             string
	TargetUserID    int64
	Data            map[string]string
	Context         notificationContext
	OnlyChannelType string
	SkipChannelType string
}

type notificationEventDefinition struct {
	Value       string   `json:"value"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Variables   []string `json:"variables"`
}

var notificationEventDefinitions = []notificationEventDefinition{
	{notificationServerOffline, "服务器失联", "服务器超过设置的离线判断时间未连接时提醒", []string{"ServerName", "ServerID", "LastSeen", "Time"}},
	{notificationServerOnline, "服务器恢复", "失联服务器恢复在线并保持一段时间后提醒", []string{"ServerName", "ServerID", "Time"}},
	{notificationTrafficQuota, "流量达到上限", "所选用户的周期流量达到上限时提醒", []string{"UserName", "UserID", "Used", "Limit", "ResetAt", "Time"}},
	{notificationUserRisk, "账号行为线索", "账号风险快照形成待核实事件时提醒，仅告警，不代表已确认共享或泄露", []string{"UserName", "UserID", "RiskLevel", "RiskScore", "Signals", "SourceIPCount", "ActivePeak", "Time"}},
	{notificationSubscriptionRisk, "订阅扩散线索", "订阅活动产生需要核实的线索，不因评分自动暂停账号", []string{"UserName", "UserID", "RiskLevel", "RiskScore", "Signals", "SourceIPCount", "RegionCount", "PullCount", "Suspended", "Time"}},
	{notificationSubscriptionAbnormal, "订阅异常", "用户订阅在短时间内多次拉取失败或被暂停后仍反复尝试时提醒管理员", []string{"UserName", "UserID", "Count", "Window", "Time"}},
	{notificationTaskFailed, "任务失败", "配置下发、更新或检测任务失败时提醒", []string{"TaskType", "TaskID", "ServerName", "Error", "Time"}},
	{notificationTaskTimeout, "任务超时", "任务等待或执行超过五分钟时提醒", []string{"TaskType", "TaskID", "ServerName", "Error", "Time"}},
	{notificationCertificateFailed, "证书签发失败", "证书首次签发或自动续期失败时提醒", []string{"CertificateName", "Domains", "Issuer", "EABKeyID", "Error", "Time"}},
	{notificationCertificateExpiry, "证书到期", "证书有效期不足三十天或已经到期时提醒", []string{"CertificateName", "Domains", "Issuer", "ExpiresAt", "ExpiryStatus", "Time"}},
	{notificationServerExpiry, "服务器到期", "服务器到期前提醒；默认剩余 7 天提醒一次，进入剩余 3 天后每天提醒到到期当天", []string{"ServerName", "ServerID", "ExpiresAt", "RemainingDays", "Status", "Time"}},
	{notificationBackupFailed, "自动备份失败", "本地自动备份或第三方上传未完成时提醒", []string{"Stage", "Error", "Time"}},
	{notificationUpdateFailed, "主控自动更新失败", "自动检查、备份或安装主控更新失败时提醒", []string{"Stage", "CurrentVersion", "TargetVersion", "Error", "Time"}},
	{notificationDNSSyncFailed, "DDNS 更新失败", "DDNS 或入口 DNS 记录同步失败时提醒", []string{"InboundName", "Domain", "ServerName", "Error", "Time"}},
	{notificationAdminAnnouncement, "管理员通知", "管理员向你发送消息时提醒", []string{"Title", "Message", "Sender", "Time"}},
	{qgaNotification, "QGA 安全事件", "高危操作、监测异常与恢复，按服务器选报中危事件", []string{"ServerName", "ServerID", "Risk", "RPC", "Reason", "Result", "Time", "SHA256"}},
	{notificationServerIPChanged, "服务器公网 IP 变化", "服务器报告的公网 IPv4 或 IPv6 发生变化时提醒", []string{"ServerName", "ServerID", "PreviousIP", "CurrentIP", "Time"}},
	{notificationRouteChanged, "路由信息变化", "路由监控提取的路径、线路或网络归属发生变化时提醒", []string{"ServerName", "ServerID", "MonitorName", "Target", "PreviousRoute", "CurrentRoute", "PreviousPath", "CurrentPath", "Time"}},
	{notificationEgressIPChanged, "出口 IP 变化", "代理路径探测到的出口 IP 发生变化时提醒", []string{"ServerName", "ServerID", "PathName", "PathID", "PreviousIP", "CurrentIP", "Time"}},
}

var defaultNotificationTemplates = map[string]model.NotificationTemplate{
	notificationServerOffline: {
		Title: "服务器失联 · {{.ServerName}}",
		Body:  "{{.ServerName}} 已失去连接\n最后在线：{{.LastSeen}}\n时间：{{.Time}}",
	},
	notificationServerOnline: {
		Title: "服务器恢复 · {{.ServerName}}",
		Body:  "{{.ServerName}} 已恢复在线\n时间：{{.Time}}",
	},
	notificationTrafficQuota: {
		Title: "流量达到上限 · {{.UserName}}",
		Body:  "{{.UserName}} 本周期流量已达到上限\n已用：{{.Used}} / {{.Limit}}\n重置：{{.ResetAt}}",
	},
	notificationUserRisk: {
		Title: "异常使用提醒 · {{.UserName}}",
		Body:  "{{.UserName}}：{{.RiskLevel}}\n规则强度下界：{{.RiskScore}}\n依据与边界：{{.Signals}}\n时间：{{.Time}}",
	},
	notificationSubscriptionRisk: {
		Title: "订阅风险提醒 · {{.UserName}}",
		Body:  "{{.UserName}} 的订阅拉取达到{{.RiskLevel}}\n风险分：{{.RiskScore}}\n状态：{{.Suspended}}\n异常表现：{{.Signals}}\n来源 IP：{{.SourceIPCount}} 个\n地域：{{.RegionCount}} 个\n拉取：{{.PullCount}} 次\n时间：{{.Time}}",
	},
	notificationSubscriptionAbnormal: {
		Title: "订阅异常提醒 · {{.UserName}}",
		Body:  "{{.UserName}} 的订阅在{{.Window}}内出现 {{.Count}} 次异常\n常见原因：订阅链接被分享、客户端配置错误或链接失效\n请登录面板检查该用户的订阅状态。\n时间：{{.Time}}",
	},
	notificationTaskFailed: {
		Title: "任务失败 · {{.TaskType}}",
		Body:  "服务器：{{.ServerName}}\n任务：#{{.TaskID}} {{.TaskType}}\n原因：{{.Error}}\n时间：{{.Time}}",
	},
	notificationTaskTimeout: {
		Title: "任务超时 · {{.TaskType}}",
		Body:  "服务器：{{.ServerName}}\n任务：#{{.TaskID}} {{.TaskType}}\n原因：{{.Error}}\n时间：{{.Time}}",
	},
	notificationCertificateFailed: {
		Title: "证书签发未完成 · {{.CertificateName}}",
		Body:  "域名：{{.Domains}}\n原因：{{.Error}}\n时间：{{.Time}}",
	},
	notificationCertificateExpiry: {
		Title: "证书到期提醒 · {{.CertificateName}}",
		Body:  "证书：{{.CertificateName}}\n域名：{{.Domains}}\n签发机构：{{.Issuer}}\n状态：{{.ExpiryStatus}}\n到期时间：{{.ExpiresAt}}",
	},
	notificationServerExpiry: {
		Title: "服务器到期提醒 · {{.ServerName}}",
		Body:  "状态：{{.Status}}\n到期：{{.ExpiresAt}}\n时间：{{.Time}}",
	},
	notificationBackupFailed: {
		Title: "自动备份失败 · {{.Stage}}",
		Body:  "{{.Stage}}未完成\n原因：{{.Error}}\n时间：{{.Time}}",
	},
	notificationUpdateFailed: {
		Title: "主控自动更新失败 · {{.Stage}}",
		Body:  "当前版本：{{.CurrentVersion}}\n目标版本：{{.TargetVersion}}\n阶段：{{.Stage}}\n原因：{{.Error}}\n时间：{{.Time}}",
	},
	notificationDNSSyncFailed: {
		Title: "DDNS 更新失败 · {{.Domain}}",
		Body:  "服务器：{{.ServerName}}\n入口：{{.InboundName}}\n域名：{{.Domain}}\n原因：{{.Error}}\n时间：{{.Time}}",
	},
	notificationAdminAnnouncement: {
		Title: "{{.Title}}",
		Body:  "{{.Message}}\n\n来自：{{.Sender}}",
	},
	notificationServerClockSkew: {
		Title: "服务器时间偏差过大 · {{.ServerName}}",
		Body:  "服务器：{{.ServerName}}\n时间偏差：{{.Offset}}\n参考来源：{{.Source}}\n时间校准当前关闭，请在服务器设置中开启。\n检测时间：{{.Time}}",
	},
	qgaNotification: {Title: "QGA {{.Risk}} · {{.ServerName}}", Body: "{{.Reason}} · {{.RPC}}\n结果：{{.Result}}\n时间：{{.Time}}{{if .SHA256}}\nSHA-256：{{.SHA256}}{{end}}"},
	notificationServerIPChanged: {
		Title: "公网 IP 变化 · {{.ServerName}}",
		Body:  "服务器：{{.ServerName}}\n原地址：{{.PreviousIP}}\n新地址：{{.CurrentIP}}\n时间：{{.Time}}",
	},
	notificationRouteChanged: {
		Title: "路由信息变化 · {{.MonitorName}}",
		Body:  "服务器：{{.ServerName}}\n目标：{{.Target}}\n原路由：{{.PreviousRoute}}\n新路由：{{.CurrentRoute}}\n原路径：{{.PreviousPath}}\n新路径：{{.CurrentPath}}\n时间：{{.Time}}",
	},
	notificationEgressIPChanged: {
		Title: "出口 IP 变化 · {{.PathName}}",
		Body:  "服务器：{{.ServerName}}\n路径：{{.PathName}}（#{{.PathID}}）\n原地址：{{.PreviousIP}}\n新地址：{{.CurrentIP}}\n时间：{{.Time}}",
	},
}

func (s *Server) StartMonitor(ctx context.Context) {
	if !s.monitorStarted.CompareAndSwap(false, true) {
		return
	}
	defer s.monitorStarted.Store(false)
	s.StartTelegramBots(ctx)
	jobs := []struct {
		initial  time.Duration
		interval time.Duration
		run      func(context.Context)
	}{
		{0, controllerNTPRefreshPeriod, s.refreshControllerTime},
		{0, 30 * time.Second, s.expireTimedOutTasks},
		{200 * time.Millisecond, 30 * time.Second, s.checkOffline},
		{400 * time.Millisecond, 30 * time.Second, s.maybeFinalizeBasePathMigration},
		{600 * time.Millisecond, time.Minute, s.schedulePeriodicInboundProbes},
		{800 * time.Millisecond, time.Minute, s.scheduleDailyTimeChecks},
		{time.Second, time.Minute, s.checkServerExpiry},
		{time.Second, 10 * time.Minute, s.scheduleNodeSourceRefreshes},
	}
	var workers sync.WaitGroup
	for _, job := range jobs {
		workers.Add(1)
		go func() {
			defer workers.Done()
			runPeriodicMonitor(ctx, job.initial, job.interval, job.run)
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		s.runNotificationMonitor(ctx)
	}()
	workers.Add(1)
	go func() {
		defer workers.Done()
		s.runDashboardLiveRateSampler(ctx)
	}()
	<-ctx.Done()
	workers.Wait()
}

func runPeriodicMonitor(ctx context.Context, initial, interval time.Duration, run func(context.Context)) {
	timer := time.NewTimer(initial)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			run(ctx)
			timer.Reset(jitteredMonitorInterval(interval))
		}
	}
}

func jitteredMonitorInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		return time.Millisecond
	}
	spread := interval / 10
	if spread <= 0 {
		return interval
	}
	return interval + time.Duration(rand.Int63n(int64(spread)+1))
}

func (s *Server) runNotificationMonitor(ctx context.Context) {
	s.deliverPendingNotifications(ctx)
	timer := time.NewTimer(jitteredMonitorInterval(notificationFallbackInterval))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.notificationWake:
			s.deliverPendingNotifications(ctx)
		case <-timer.C:
			s.deliverPendingNotifications(ctx)
			timer.Reset(jitteredMonitorInterval(notificationFallbackInterval))
		}
	}
}

func (s *Server) checkOffline(ctx context.Context) {
	s.checkOfflineAt(ctx, time.Now().UTC())
}

func (s *Server) checkOfflineAt(ctx context.Context, now time.Time) {
	s.expireProxyRates(now)
	settings := s.runtimeSettings(ctx)
	defaultAfter := time.Duration(settingInt(settings, settingNotificationServerOfflineAfter, defaultNotificationOfflineAfterSeconds, 30, 86400)) * time.Second
	merge := settingBool(settings, settingNotificationServerMergeOffline, true)
	items, err := s.store.MarkStaleServersOfflineEffective(ctx, now, defaultAfter)
	if err != nil {
		s.logPeriodicError("offline-monitor", "offline monitor failed: %v", err)
		return
	}
	for _, server := range items {
		lastSeen := ""
		if server.LastSeenAt != nil {
			lastSeen = server.LastSeenAt.UTC().Format(time.RFC3339)
		}
		log.Printf("server %d(%s) marked offline (last_seen=%s)", server.ID, safeLogField(server.Name), lastSeen)
		since := now
		if server.LastSeenAt != nil {
			since = server.LastSeenAt.UTC()
		}
		effectiveAfter := defaultAfter
		if server.OfflineAfterSeconds > 0 {
			effectiveAfter = time.Duration(server.OfflineAfterSeconds) * time.Second
		}
		recoveryAfter := time.Duration(settingInt(settings, settingNotificationServerOnlineAfter, defaultNotificationOnlineAfterSeconds, 0, 86400)) * time.Second
		server.Status = model.ServerOffline
		snapshot := s.nodeIncidentSnapshot(ctx, server)
		incident, _, incidentErr := s.store.OpenOrReopenNodeIncident(ctx, server, since, now, effectiveAfter, recoveryAfter, snapshot)
		if incidentErr != nil {
			log.Printf("open node incident for server %d: %v", server.ID, incidentErr)
		} else if server.OfflineNotifyEnabled {
			s.syncNodeIncidentTelegram(ctx, incident)
		}
		if !server.OfflineNotifyEnabled {
			continue
		}
		groupKey := ""
		notifyAt := now
		if merge {
			groupKey = since.Truncate(notificationOfflineMergeGraceMinutes * time.Minute).Format(time.RFC3339)
			notifyAt = now.Add(effectiveAfter)
		}
		if err := s.store.UpsertServerOfflineNotice(ctx, server.ID, store.ServerOfflineNoticeStatusOffline, since, notifyAt, groupKey); err != nil {
			log.Printf("queue offline notice for server %d: %v", server.ID, err)
			continue
		}
		if merge && groupKey != "" {
			latest, err := s.store.ExtendOfflineNoticeGroup(ctx, groupKey, notifyAt)
			if err != nil {
				log.Printf("extend offline notice group %s: %v", groupKey, err)
				continue
			}
			if err := s.store.UpsertServerOfflineNotice(ctx, server.ID, store.ServerOfflineNoticeStatusOffline, since, latest, groupKey); err != nil {
				log.Printf("queue offline notice for server %d: %v", server.ID, err)
			}
		}
	}
	if len(items) > 0 {
		for _, item := range items {
			s.dashboardLiveRates.markOffline(item.ID)
		}
		s.publishRealtime("server_metrics")
		if s.realtime != nil {
			for _, item := range items {
				s.realtime.publishServerPatch(realtimeServerPatch{ServerID: item.ID, Fields: map[string]any{"status": model.ServerOffline}})
			}
		}
	}
	s.fireDueOfflineNotices(ctx, merge, now)
	s.fireDueOnlineNotices(ctx, now)
	if restored, err := s.store.RestoreDueNodePublicationIsolations(ctx, now); err != nil {
		log.Printf("restore timed publication isolations: %v", err)
	} else if restored > 0 {
		s.publishRealtime("subscriptions", "node_incidents")
	}
	s.finalizeRecoveredNodeIncidents(ctx, now)
	s.reconcileNodeIncidentActions(ctx)
}

func (s *Server) fireDueOfflineNotices(ctx context.Context, merge bool, now time.Time) {
	due, err := s.store.ListDueOfflineNotices(ctx, now)
	if err != nil {
		log.Printf("list due offline notices: %v", err)
		return
	}
	if len(due) == 0 {
		return
	}
	ids := make([]int64, 0, len(due))
	telegramIncidentActive := len(s.telegramIncidentTargets(ctx)) > 0
	if merge {
		skipChannelType := ""
		if telegramIncidentActive {
			skipChannelType = "telegram"
		}
		s.enqueueMergedOfflineNotification(ctx, due, skipChannelType)
		for _, item := range due {
			event := notificationEvent{
				Name:       notificationServerOffline,
				OccurredAt: item.SinceAt,
				Key:        fmt.Sprintf("server:%d:offline:%s", item.ServerID, lastSeen(item.LastSeenAt)),
				Context:    notificationContext{ServerID: item.ServerID},
				Data:       map[string]string{"ServerName": item.ServerName, "ServerID": fmt.Sprint(item.ServerID), "LastSeen": lastSeen(item.LastSeenAt), "Time": s.notificationNow(ctx)},
			}
			if telegramIncidentActive {
				event.SkipChannelType = "telegram"
			}
			s.enqueueNotificationEvent(ctx, event)
		}
		for _, item := range due {
			ids = append(ids, item.ServerID)
		}
	} else {
		for _, item := range due {
			event := notificationEvent{
				Name:       notificationServerOffline,
				OccurredAt: item.SinceAt,
				Key:        fmt.Sprintf("server:%d:offline:%s", item.ServerID, lastSeen(item.LastSeenAt)),
				Context:    notificationContext{ServerID: item.ServerID},
				Data:       map[string]string{"ServerName": item.ServerName, "ServerID": fmt.Sprint(item.ServerID), "LastSeen": lastSeen(item.LastSeenAt), "Time": s.notificationNow(ctx)},
			}
			if telegramIncidentActive {
				event.SkipChannelType = "telegram"
			}
			s.enqueueNotificationEvent(ctx, event)
			ids = append(ids, item.ServerID)
		}
	}
	if len(ids) > 0 {
		if err := s.store.DeleteServerOfflineNotices(ctx, ids); err != nil {
			log.Printf("delete offline notices: %v", err)
		}
	}
}

func (s *Server) enqueueMergedOfflineNotification(ctx context.Context, items []model.ServerOfflineNotice, skipChannelType string) int {
	channels, err := s.store.ListEnabledNotificationChannels(ctx, notificationServerOffline)
	if err != nil {
		log.Printf("list merged notification channels: %v", err)
		return 0
	}
	queued := 0
	for _, channel := range channels {
		if channel.Type == skipChannelType {
			continue
		}
		eligible := make([]model.ServerOfflineNotice, 0, len(items))
		for _, item := range items {
			if !item.SinceAt.Before(channel.EnabledSince) {
				eligible = append(eligible, item)
			}
		}
		queued += s.enqueueMergedOfflineNotificationForChannel(ctx, eligible, channel)
	}
	return queued
}

func (s *Server) enqueueMergedOfflineNotificationForChannel(ctx context.Context, items []model.ServerOfflineNotice, channel model.NotificationChannel) int {
	if len(items) == 0 {
		return 0
	}
	names := make([]string, 0, len(items))
	seenLines := make([]string, 0, len(items))
	for _, item := range items {
		names = append(names, item.ServerName)
		seenLines = append(seenLines, item.ServerName+"（"+lastSeen(item.LastSeenAt)+"）")
	}
	ids := make([]int64, len(items))
	for i := range items {
		ids[i] = items[i].ServerID
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	idKey := ""
	for i, id := range ids {
		if i > 0 {
			idKey += ","
		}
		idKey += strconv.FormatInt(id, 10)
	}
	groupedAt := items[0].NotifyAt.UTC().Format(time.RFC3339Nano)
	return s.enqueueNotificationEventToChannels(ctx, notificationEvent{
		Name:       notificationServerOffline,
		OccurredAt: items[0].SinceAt,
		Key:        fmt.Sprintf("servers:offline:merged:%s:%s", groupedAt, idKey),
		Data: map[string]string{
			"ServerName": strings.Join(names, "、"),
			"ServerID":   fmt.Sprint(len(items)),
			"LastSeen":   strings.Join(seenLines, "\n"),
			"Time":       s.notificationNow(ctx),
		},
	}, []model.NotificationChannel{channel})
}

func (s *Server) fireDueOnlineNotices(ctx context.Context, now time.Time) {
	due, err := s.store.ListDueOnlineNotices(ctx, now)
	if err != nil {
		log.Printf("list due online notices: %v", err)
		return
	}
	ids := make([]int64, 0, len(due))
	telegramIncidentActive := len(s.telegramIncidentTargets(ctx)) > 0
	for _, item := range due {
		event := notificationEvent{
			Name:       notificationServerOnline,
			OccurredAt: item.SinceAt,
			Key:        fmt.Sprintf("server:%d:online:%s", item.ServerID, item.SinceAt.Format(time.RFC3339Nano)),
			Data:       map[string]string{"ServerName": item.ServerName, "ServerID": fmt.Sprint(item.ServerID), "Time": s.notificationNow(ctx)},
		}
		if telegramIncidentActive {
			event.SkipChannelType = "telegram"
		}
		s.enqueueNotificationEvent(ctx, event)
		ids = append(ids, item.ServerID)
	}
	if len(ids) > 0 {
		if err := s.store.DeleteServerOfflineNotices(ctx, ids); err != nil {
			log.Printf("delete online notices: %v", err)
		}
	}
}

func (s *Server) handleServerRecovered(ctx context.Context, serverID int64) {
	if err := s.store.CancelServerOfflineNotice(ctx, serverID); err != nil {
		log.Printf("cancel offline notice for server %d: %v", serverID, err)
	}
	s.enqueueRecoveryDeployment(serverID)
	s.retryBasePathMigrationForServer(ctx, serverID)
	if s.agentUpdates != nil {
		s.agentUpdates.Wake()
	}
	server, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return
	}
	settings := s.runtimeSettings(ctx)
	onlineAfter := time.Duration(settingInt(settings, settingNotificationServerOnlineAfter, defaultNotificationOnlineAfterSeconds, 0, 86400)) * time.Second
	now := time.Now().UTC()
	incident, incidentErr := s.store.MarkNodeIncidentRecovering(ctx, serverID, now, onlineAfter)
	if incidentErr != nil {
		log.Printf("mark node incident recovering for server %d: %v", serverID, incidentErr)
	} else if incident != nil && server.OfflineNotifyEnabled {
		s.syncNodeIncidentTelegram(ctx, *incident)
	}
	if !server.OfflineNotifyEnabled {
		return
	}
	if err := s.store.UpsertServerOfflineNotice(ctx, serverID, store.ServerOfflineNoticeStatusOnline, now, now.Add(onlineAfter), ""); err != nil {
		log.Printf("queue online notice for server %d: %v", serverID, err)
	}
}

// enqueueRecoveryDeployment schedules the reconnect push instead of running it
// here.
//
// This used to build the deployment inline, on the health report's own request
// context. A Controller restart makes the whole fleet reconnect within seconds,
// so every one of those reports started a full deployment build at once: a
// production Controller was observed running nine concurrently, which
// saturated the single SQLite writer and turned every Agent endpoint into a
// 503 until they drained. The queue bounds that to a small number at a time and
// collapses repeated reconnects of one server into one push.
func (s *Server) enqueueRecoveryDeployment(serverID int64) {
	s.recoveryDeployments.enqueue(serverID)
}

// queueDeploymentAfterReconnect pushes the current desired state to a server
// that just came back online (offline recovery or re-enrollment). It supersedes
// stale pre-outage apply_deployment tasks so the fresh payload is the one the
// Agent applies, and expands to a full deployment when the server belongs to a
// trusted transparent forwarding prefix whose members must change together.
func (s *Server) queueDeploymentAfterReconnect(ctx context.Context, serverID int64) {
	relevant, err := s.store.ServerEverDeployedOrHasState(ctx, serverID)
	if err != nil {
		log.Printf("check deployment relevance for server %d: %v", serverID, err)
		return
	}
	if !relevant {
		return
	}
	if err := s.store.SupersedePendingTasksByServerType(ctx, serverID, model.AgentTaskTypeApplyDeployment, "服务器恢复在线，新的配置已自动下发"); err != nil {
		log.Printf("supersede stale deployment tasks for server %d: %v", serverID, err)
	}
	// The superseded task's sync row is pending again; let the reconciler settle it.
	defer s.signalConfigurationReconcile()
	revision, revErr := s.store.ConfigurationRevision(ctx)
	tasks, version, err := s.deployConfiguration(ctx, serverID, true)
	if err != nil {
		log.Printf("auto deployment after server %d reconnect failed: %v", serverID, err)
		s.recordFailedRecoveryDeployment(ctx, serverID, err)
		return
	}
	if revErr == nil && revision > 0 {
		s.recordConfigurationSyncTasksQueued(ctx, revision, version, tasks)
	}
	log.Printf("auto deployment queued for recovered server %d: version=%d tasks=%d", serverID, version, len(tasks))
}

func (s *Server) recordConfigurationSyncTasksQueued(ctx context.Context, revision uint64, version int64, tasks []model.AgentTask) {
	if revision == 0 || version <= 0 {
		return
	}
	for _, task := range tasks {
		if task.Type != model.AgentTaskTypeApplyDeployment || task.ServerID <= 0 {
			continue
		}
		_, _ = s.store.EnsureConfigurationSyncRevision(ctx, task.ServerID, revision)
		if err := s.store.MarkConfigurationSyncQueued(ctx, task.ServerID, revision, version, task.ID, configurationTaskPayloadDigest(task)); err != nil {
			log.Printf("mark configuration sync queued for server %d version=%d: %v", task.ServerID, version, err)
		}
	}
}

// recordFailedRecoveryDeployment leaves a visible failed task so operators can
// see that the automatic reconnect push could not be prepared, mirroring the
// immediate-failure task the REST apply creates for offline servers.
func (s *Server) recordFailedRecoveryDeployment(ctx context.Context, serverID int64, cause error) {
	nonce, err := security.RandomToken(12)
	if err != nil {
		return
	}
	result, _ := json.Marshal(map[string]any{
		"message": "服务器恢复在线，自动下发配置失败，请检查后重新执行完整下发",
		"error":   cause.Error(),
	})
	task := model.AgentTask{ServerID: serverID, Type: model.AgentTaskTypeApplyDeployment, PayloadJSON: "{}", Status: "failed", ResultJSON: string(result), ConfigVersion: time.Now().Unix(), Nonce: nonce}
	if err := s.store.CreateTask(ctx, &task); err != nil {
		log.Printf("record failed recovery deployment for server %d: %v", serverID, err)
		return
	}
	s.publishRealtime(realtimeResourcesForTask(task.Type)...)
}

func lastSeen(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Server) notificationChannels(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		fail(w, errors.New("invalid session"), http.StatusUnauthorized)
		return
	}
	role := currentRole(r)
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/notification-channels"), "/")
	parts := []string{}
	if rest != "" {
		parts = strings.Split(rest, "/")
	}

	// POST /notification-channels/test — test an unsaved channel body.
	if len(parts) == 1 && parts[0] == "test" {
		if r.Method != http.MethodPost {
			method(w)
			return
		}
		s.testNotificationChannelBody(w, r, user.ID, role)
		return
	}

	// GET /notification-channels/raw-log — raw messages recorded by test channels.
	if len(parts) == 1 && parts[0] == "raw-log" {
		if r.Method != http.MethodGet {
			method(w)
			return
		}
		if !roleAllows(role, model.RoleAdmin) {
			fail(w, errors.New("admin role required for notification raw logs"), http.StatusForbidden)
			return
		}
		s.notificationRawLog(w, r)
		return
	}

	id := int64(0)
	if len(parts) >= 1 && parts[0] != "" {
		parsed, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || parsed <= 0 {
			fail(w, errors.New("invalid notification channel id"), http.StatusBadRequest)
			return
		}
		id = parsed
	}

	// POST /notification-channels/{id}/test — test a saved channel.
	if len(parts) == 2 && parts[1] == "test" {
		if r.Method != http.MethodPost {
			method(w)
			return
		}
		s.testNotificationChannelByID(w, r, id, user.ID, role)
		return
	}
	if len(parts) > 1 {
		fail(w, errors.New("not found"), http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		if id > 0 {
			item, err := s.store.GetNotificationChannel(r.Context(), id)
			if err != nil || item.OwnerUserID != user.ID {
				fail(w, errors.New("notification channel not found"), http.StatusNotFound)
				return
			}
			write(w, 200, map[string]any{"notification_channel": publicNotificationChannel(*item)})
			return
		}
		items, err := s.store.ListNotificationChannelsByOwner(r.Context(), user.ID)
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"notification_channels": publicNotificationChannels(items)})
	case http.MethodPost:
		if id > 0 {
			fail(w, errors.New("use PATCH to update a channel"), 405)
			return
		}
		var v model.NotificationChannel
		if !decode(w, r, &v) {
			return
		}
		v.OwnerUserID = user.ID
		if err := validateNotificationChannel(&v, role); err != nil {
			fail(w, err, 400)
			return
		}
		if err := s.validateNotificationTargets(r.Context(), &v, user.ID, role); err != nil {
			fail(w, err, 400)
			return
		}
		if err := s.store.CreateNotificationChannel(r.Context(), &v); err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "create", "notification_channel", fmt.Sprint(v.ID))
		write(w, 201, map[string]any{"notification_channel": publicNotificationChannel(v)})
	case http.MethodPatch:
		if id == 0 {
			fail(w, errors.New("missing id"), 400)
			return
		}
		old, err := s.store.GetNotificationChannel(r.Context(), id)
		if err != nil || old.OwnerUserID != user.ID {
			fail(w, errors.New("notification channel not found"), 404)
			return
		}
		var req struct {
			Name          string  `json:"name"`
			Type          string  `json:"type"`
			Enabled       *bool   `json:"enabled"`
			Events        string  `json:"events"`
			ConfigJSON    string  `json:"config_json"`
			TemplatesJSON string  `json:"templates_json"`
			UserIDs       []int64 `json:"user_ids"`
		}
		if !decode(w, r, &req) {
			return
		}
		v := *old
		v.ID = id
		v.OwnerUserID = user.ID
		if strings.TrimSpace(req.Name) != "" {
			v.Name = req.Name
		}
		if strings.TrimSpace(req.Type) != "" {
			v.Type = req.Type
		}
		if strings.TrimSpace(req.Events) != "" {
			v.Events = req.Events
		}
		if req.Enabled != nil {
			v.Enabled = *req.Enabled
		}
		if strings.TrimSpace(req.ConfigJSON) != "" {
			merged, mergeErr := mergeNotificationConfigSecrets(old.ConfigJSON, req.ConfigJSON)
			if mergeErr != nil {
				fail(w, fmt.Errorf("配置 JSON 无效: %w", mergeErr), 400)
				return
			}
			v.ConfigJSON = merged
		}
		if strings.TrimSpace(req.TemplatesJSON) != "" {
			v.TemplatesJSON = req.TemplatesJSON
		}
		if req.UserIDs != nil {
			v.UserIDs = req.UserIDs
		}
		if err := validateNotificationChannel(&v, role); err != nil {
			fail(w, err, 400)
			return
		}
		if err := s.validateNotificationTargets(r.Context(), &v, user.ID, role); err != nil {
			fail(w, err, 400)
			return
		}
		if err := s.store.UpdateNotificationChannel(r.Context(), &v); err != nil {
			fail(w, err, 500)
			return
		}
		auditReq(s, r, "update", "notification_channel", fmt.Sprint(v.ID))
		write(w, 200, map[string]any{"notification_channel": publicNotificationChannel(v)})
	case http.MethodDelete:
		if id == 0 {
			fail(w, errors.New("missing id"), 400)
			return
		}
		if err := s.store.DeleteNotificationChannel(r.Context(), id, user.ID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				fail(w, err, 404)
			} else {
				fail(w, err, 500)
			}
			return
		}
		auditReq(s, r, "delete", "notification_channel", fmt.Sprint(id))
		write(w, 200, map[string]any{"deleted": true})
	default:
		method(w)
	}
}

func (s *Server) notificationRawLog(w http.ResponseWriter, r *http.Request) {
	if s.logs == nil {
		fail(w, errors.New("controller log storage is not configured"), http.StatusServiceUnavailable)
		return
	}
	lines := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("lines")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 2000 {
			fail(w, errors.New("lines must be between 1 and 2000"), 400)
			return
		}
		lines = value
	}
	snapshot, err := s.logs.Snapshot(lines, "notification[test]")
	if err != nil {
		fail(w, err, 500)
		return
	}
	write(w, 200, map[string]any{"logs": snapshot})
}

func (s *Server) testNotificationChannelByID(w http.ResponseWriter, r *http.Request, id, ownerUserID int64, role model.Role) {
	item, err := s.store.GetNotificationChannel(r.Context(), id)
	if err != nil || item.OwnerUserID != ownerUserID {
		fail(w, errors.New("notification channel not found"), http.StatusNotFound)
		return
	}
	if err := validateNotificationChannel(item, role); err != nil {
		fail(w, err, 400)
		return
	}
	title, body := notificationTestMessage(item.Name, item.Type)
	var sendErr error
	if item.Type == "telegram" {
		sendErr = s.sendTelegramChannelNotification(r.Context(), model.NotificationDelivery{Channel: *item, Event: "notify_test", Title: title, Body: body})
	} else {
		sendErr = s.notificationSender(r.Context(), *item, title, body)
	}
	if sendErr != nil {
		fail(w, fmt.Errorf("发送测试通知失败: %w", sanitizeNotificationHTTPError(sendErr)), 502)
		return
	}
	auditReq(s, r, "notify_test", "notification_channel", fmt.Sprint(id))
	write(w, 200, map[string]any{"ok": true, "message": "测试通知已发送"})
}

func (s *Server) testNotificationChannelBody(w http.ResponseWriter, r *http.Request, ownerUserID int64, role model.Role) {
	var v model.NotificationChannel
	if !decode(w, r, &v) {
		return
	}
	v.OwnerUserID = ownerUserID
	if err := validateNotificationChannel(&v, role); err != nil {
		fail(w, err, 400)
		return
	}
	if err := s.validateNotificationTargets(r.Context(), &v, ownerUserID, role); err != nil {
		fail(w, err, 400)
		return
	}
	if v.Type == "telegram" {
		fail(w, errors.New("请先创建 Telegram 通知渠道并绑定账号，再发送测试通知"), http.StatusBadRequest)
		return
	}
	title, body := notificationTestMessage(v.Name, v.Type)
	if err := s.notificationSender(r.Context(), v, title, body); err != nil {
		fail(w, fmt.Errorf("发送测试通知失败: %w", sanitizeNotificationHTTPError(err)), 502)
		return
	}
	auditReq(s, r, "notify_test", "notification_channel", "draft")
	write(w, 200, map[string]any{"ok": true, "message": "测试通知已发送"})
}

func notificationTestMessage(name, channelType string) (string, string) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "未命名通道"
	}
	return "OBoard 测试通知",
		fmt.Sprintf("这是一条来自 OBoard 控制面板的测试消息。\n通道：%s\n类型：%s\n时间：%s",
			name, channelType, time.Now().UTC().Format(time.RFC3339))
}

func validateNotificationChannel(v *model.NotificationChannel, role model.Role) error {
	v.Name = strings.TrimSpace(v.Name)
	v.Type = strings.TrimSpace(strings.ToLower(v.Type))
	if v.Name == "" {
		return errors.New("请填写通道名称")
	}
	if v.Type != "telegram" && v.Type != "bark" && v.Type != "test" {
		return errors.New("通道类型仅支持 Telegram、Bark 或测试")
	}
	events, err := normalizeNotificationEvents(v.Events, role)
	if err != nil {
		return err
	}
	v.Events = strings.Join(events, ",")
	if v.ConfigJSON == "" {
		v.ConfigJSON = "{}"
	}
	var tmp map[string]any
	if err := json.Unmarshal([]byte(v.ConfigJSON), &tmp); err != nil {
		return fmt.Errorf("配置 JSON 无效: %w", err)
	}
	switch v.Type {
	case "telegram":
		v.ConfigJSON = "{}"
	case "bark":
		deviceKey, _ := tmp["device_key"].(string)
		if strings.TrimSpace(deviceKey) == "" {
			return errors.New("通知渠道 Bark 需要填写 Device Key")
		}
		serverURL, _ := tmp["server_url"].(string)
		if strings.TrimSpace(serverURL) == "" {
			tmp["server_url"] = "https://api.day.app"
		} else if err := validateBarkServerURL(serverURL); err != nil {
			return err
		}
		group, _ := tmp["group"].(string)
		group = strings.TrimSpace(group)
		if len([]rune(group)) > 64 {
			return errors.New("Bark 通知分组名称不能超过 64 个字符")
		}
		for _, r := range group {
			if r < 0x20 || r == 0x7f {
				return errors.New("Bark 通知分组名称包含无效字符")
			}
		}
		if group == "" {
			delete(tmp, "group")
		} else {
			tmp["group"] = group
		}
		encoded, err := json.Marshal(tmp)
		if err != nil {
			return err
		}
		v.ConfigJSON = string(encoded)
	case "test":
		v.ConfigJSON = "{}"
	}
	templatesJSON, err := normalizeNotificationTemplates(v.TemplatesJSON, role)
	if err != nil {
		return err
	}
	v.TemplatesJSON = templatesJSON
	return nil
}

func normalizeNotificationEvents(raw string, role model.Role) ([]string, error) {
	allowed := allowedNotificationEventSet(role)
	seen := map[string]bool{}
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		event := strings.TrimSpace(strings.ToLower(part))
		if event == "" {
			continue
		}
		if !allowed[event] {
			return nil, fmt.Errorf("当前账户不能订阅通知事件 %s", event)
		}
		if seen[event] {
			continue
		}
		seen[event] = true
		out = append(out, event)
	}
	if len(out) == 0 {
		return nil, errors.New("请至少选择一个通知事件")
	}
	return out, nil
}

func allowedNotificationEventSet(role model.Role) map[string]bool {
	allowed := map[string]bool{
		notificationTrafficQuota:      true,
		notificationUserRisk:          true,
		notificationAdminAnnouncement: true,
	}
	if roleAllows(role, model.RoleAdmin) {
		allowed[notificationServerOffline] = true
		allowed[notificationServerOnline] = true
		allowed[notificationTaskFailed] = true
		allowed[notificationTaskTimeout] = true
		allowed[notificationCertificateFailed] = true
		allowed[notificationCertificateExpiry] = true
		allowed[notificationServerExpiry] = true
		allowed[notificationBackupFailed] = true
		allowed[notificationUpdateFailed] = true
		allowed[notificationDNSSyncFailed] = true
		allowed[qgaNotification] = true
		allowed[notificationServerIPChanged] = true
		allowed[notificationRouteChanged] = true
		allowed[notificationEgressIPChanged] = true
		allowed[notificationSubscriptionRisk] = true
		allowed[notificationSubscriptionAbnormal] = true
	}
	return allowed
}

func notificationPageConfig(role model.Role) map[string]any {
	allowed := allowedNotificationEventSet(role)
	events := []notificationEventDefinition{}
	templates := map[string]model.NotificationTemplate{}
	for _, definition := range notificationEventDefinitions {
		if !allowed[definition.Value] {
			continue
		}
		events = append(events, definition)
		templates[definition.Value] = defaultNotificationTemplates[definition.Value]
	}
	return map[string]any{"events": events, "templates": templates}
}

func normalizeNotificationTemplates(raw string, role model.Role) (string, error) {
	allowed := allowedNotificationEventSet(role)
	templates := map[string]model.NotificationTemplate{}
	for event := range allowed {
		templates[event] = defaultNotificationTemplates[event]
	}
	if strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "{}" {
		var custom map[string]model.NotificationTemplate
		if err := json.Unmarshal([]byte(raw), &custom); err != nil {
			return "", fmt.Errorf("通知模板 JSON 无效: %w", err)
		}
		for event, value := range custom {
			if !allowed[event] {
				return "", fmt.Errorf("当前账户不能编辑通知模板 %s", event)
			}
			templates[event] = value
		}
	}
	variablesByEvent := map[string]map[string]string{}
	for _, definition := range notificationEventDefinitions {
		if !allowed[definition.Value] {
			continue
		}
		variables := map[string]string{}
		for _, variable := range definition.Variables {
			variables[variable] = "示例"
		}
		variablesByEvent[definition.Value] = variables
	}
	for event, value := range templates {
		value.Title = strings.TrimSpace(value.Title)
		value.Body = strings.TrimSpace(value.Body)
		if value.Title == "" || value.Body == "" {
			return "", fmt.Errorf("通知模板 %s 的标题和正文不能为空", event)
		}
		if len(value.Title) > 500 || len(value.Body) > 5000 {
			return "", fmt.Errorf("通知模板 %s 过长", event)
		}
		variables := variablesByEvent[event]
		if _, err := executeNotificationTemplate(event+"-title", value.Title, variables); err != nil {
			return "", fmt.Errorf("通知模板 %s 标题无效: %w", event, err)
		}
		if _, err := executeNotificationTemplate(event+"-body", value.Body, variables); err != nil {
			return "", fmt.Errorf("通知模板 %s 正文无效: %w", event, err)
		}
		templates[event] = value
	}
	encoded, err := json.Marshal(templates)
	return string(encoded), err
}

func executeNotificationTemplate(name, source string, data map[string]string) (string, error) {
	tmpl, err := template.New(name).Option("missingkey=error").Parse(source)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.Execute(&out, data); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

func (s *Server) validateNotificationTargets(ctx context.Context, channel *model.NotificationChannel, ownerUserID int64, role model.Role) error {
	if !notificationEventsTargetUsers(channel.Events) {
		channel.UserIDs = nil
		return nil
	}
	if !roleAllows(role, model.RoleAdmin) {
		for _, userID := range channel.UserIDs {
			if userID != ownerUserID {
				return errors.New("普通用户只能关注本人")
			}
		}
		channel.UserIDs = []int64{ownerUserID}
		return nil
	}
	if len(channel.UserIDs) == 0 {
		channel.UserIDs = []int64{ownerUserID}
	}
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return err
	}
	valid := map[int64]bool{}
	for _, user := range users {
		if user.Status == "active" {
			valid[user.ID] = true
		}
	}
	seen := map[int64]bool{}
	targets := make([]int64, 0, len(channel.UserIDs))
	for _, userID := range channel.UserIDs {
		if !valid[userID] {
			return fmt.Errorf("通知用户 #%d 不存在或已停用", userID)
		}
		if !seen[userID] {
			seen[userID] = true
			targets = append(targets, userID)
		}
	}
	channel.UserIDs = targets
	return nil
}

func notificationEventsTargetUsers(events string) bool {
	return notificationEventEnabled(events, notificationTrafficQuota) || notificationEventEnabled(events, notificationUserRisk)
}

func notificationEventEnabled(events, event string) bool {
	for _, value := range strings.Split(events, ",") {
		if strings.TrimSpace(value) == event {
			return true
		}
	}
	return false
}

func publicNotificationChannels(items []model.NotificationChannel) []model.NotificationChannel {
	out := make([]model.NotificationChannel, len(items))
	for i := range items {
		out[i] = publicNotificationChannel(items[i])
	}
	return out
}

// publicNotificationChannel redacts secret fields from API responses while
// keeping non-secret identifiers (chat_id / server_url) for UI editing.
func publicNotificationChannel(item model.NotificationChannel) model.NotificationChannel {
	item.ConfigJSON = redactNotificationConfigJSON(item.Type, item.ConfigJSON)
	return item
}

func redactNotificationConfigJSON(channelType, raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "{}"
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return `{"configured":true}`
	}
	switch strings.ToLower(strings.TrimSpace(channelType)) {
	case "telegram":
		if token, _ := cfg["bot_token"].(string); strings.TrimSpace(token) != "" {
			cfg["bot_token"] = "********"
			cfg["bot_token_configured"] = true
		}
	case "bark":
		if key, _ := cfg["device_key"].(string); strings.TrimSpace(key) != "" {
			cfg["device_key"] = "********"
			cfg["device_key_configured"] = true
		}
	default:
		for _, secretKey := range []string{"bot_token", "device_key", "token", "secret", "password", "api_key"} {
			if value, ok := cfg[secretKey].(string); ok && strings.TrimSpace(value) != "" {
				cfg[secretKey] = "********"
				cfg[secretKey+"_configured"] = true
			}
		}
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return `{"configured":true}`
	}
	return string(encoded)
}

func notificationConfigLooksRedacted(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return false
	}
	for _, key := range []string{"bot_token", "device_key", "token", "secret", "password", "api_key"} {
		if value, ok := cfg[key].(string); ok && isRedactedSecret(value) {
			return true
		}
	}
	return false
}

func mergeNotificationConfigSecrets(oldRaw, newRaw string) (string, error) {
	var newCfg map[string]any
	if err := json.Unmarshal([]byte(newRaw), &newCfg); err != nil {
		return "", err
	}
	if newCfg == nil {
		newCfg = map[string]any{}
	}
	var oldCfg map[string]any
	if strings.TrimSpace(oldRaw) != "" {
		_ = json.Unmarshal([]byte(oldRaw), &oldCfg)
	}
	secretKeys := []string{"bot_token", "device_key", "token", "secret", "password", "api_key"}
	for _, key := range secretKeys {
		delete(newCfg, key+"_configured")
		val, exists := newCfg[key]
		needsOld := !exists
		if exists {
			if str, ok := val.(string); ok && (strings.TrimSpace(str) == "" || isRedactedSecret(str)) {
				needsOld = true
			}
		}
		if needsOld && oldCfg != nil {
			if oldVal, ok := oldCfg[key]; ok {
				newCfg[key] = oldVal
			}
		}
	}
	encoded, err := json.Marshal(newCfg)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func isRedactedSecret(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if value == "********" || value == "****" || value == "[redacted]" {
		return true
	}
	// Treat all-asterisk placeholders as redacted.
	for _, r := range value {
		if r != '*' {
			return false
		}
	}
	return len(value) >= 4
}

func (s *Server) notificationNow(ctx context.Context) string {
	settings := s.runtimeSettings(ctx)
	return time.Now().In(trafficLocation(settings)).Format("2006-01-02 15:04:05 MST")
}

func (s *Server) enqueueNotificationEvent(ctx context.Context, event notificationEvent) int {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	if strings.TrimSpace(event.Name) == "" || strings.TrimSpace(event.Key) == "" {
		return 0
	}
	channels, err := s.store.ListEnabledNotificationChannels(ctx, event.Name)
	if err != nil {
		log.Printf("list notification channels for %s: %v", event.Name, err)
		return 0
	}
	return s.enqueueNotificationEventToChannels(ctx, event, channels)
}

func (s *Server) enqueueNotificationEventToChannels(ctx context.Context, event notificationEvent, channels []model.NotificationChannel) int {
	queued := 0
	for _, channel := range channels {
		owner, err := s.store.GetUser(ctx, channel.OwnerUserID)
		if err != nil || owner.Status != "active" {
			continue
		}
		role, err := s.store.EffectiveUserRole(ctx, *owner)
		if err != nil || !notificationChannelEligible(channel, role, event) {
			continue
		}
		if event.OnlyChannelType != "" && channel.Type != event.OnlyChannelType {
			continue
		}
		if event.SkipChannelType != "" && channel.Type == event.SkipChannelType {
			continue
		}
		title, body, err := renderNotificationEvent(channel, event)
		if err != nil {
			log.Printf("render notification %s for channel %d: %v", event.Name, channel.ID, err)
			continue
		}
		delivery := model.NotificationDelivery{OccurredAt: event.OccurredAt, ChannelID: channel.ID, Event: event.Name, EventKey: event.Key, Title: title, Body: body, ContextJSON: notificationContextJSON(event.Context), NextAttemptAt: time.Now().UTC()}
		inserted, err := s.store.QueueNotificationDelivery(ctx, &delivery)
		if err != nil {
			log.Printf("queue notification %s for channel %d: %v", event.Name, channel.ID, err)
			continue
		}
		if inserted {
			queued++
		}
	}
	if queued > 0 {
		s.wakeNotificationDelivery(ctx)
	}
	return queued
}

func (s *Server) enqueueForcedAdminNotification(ctx context.Context, event notificationEvent) int {
	if strings.TrimSpace(event.Name) == "" || strings.TrimSpace(event.Key) == "" {
		return 0
	}
	channels, err := s.store.ListEnabledNotificationChannelsUnfiltered(ctx)
	if err != nil {
		log.Printf("list notification channels for %s: %v", event.Name, err)
		return 0
	}
	queued := 0
	for _, channel := range channels {
		if channel.Type != "telegram" && channel.Type != "bark" {
			continue
		}
		owner, err := s.store.GetUser(ctx, channel.OwnerUserID)
		if err != nil || owner.Status != "active" {
			continue
		}
		role, err := s.store.EffectiveUserRole(ctx, *owner)
		if err != nil || !roleAllows(role, model.RoleAdmin) {
			continue
		}
		title, body, err := renderNotificationEvent(channel, event)
		if err != nil {
			log.Printf("render notification %s for channel %d: %v", event.Name, channel.ID, err)
			continue
		}
		delivery := model.NotificationDelivery{OccurredAt: event.OccurredAt, ChannelID: channel.ID, Event: event.Name, EventKey: event.Key, Title: title, Body: body, ContextJSON: notificationContextJSON(event.Context), NextAttemptAt: time.Now().UTC()}
		inserted, err := s.store.QueueNotificationDelivery(ctx, &delivery)
		if err != nil {
			log.Printf("queue notification %s for channel %d: %v", event.Name, channel.ID, err)
			continue
		}
		if inserted {
			queued++
		}
	}
	if queued > 0 {
		s.wakeNotificationDelivery(ctx)
	}
	return queued
}

func (s *Server) wakeNotificationDelivery(ctx context.Context) {
	select {
	case s.notificationWake <- struct{}{}:
	default:
	}
	if s.monitorStarted.Load() {
		return
	}
	// Tests and startup callers may enqueue before StartMonitor owns the wake
	// channel. Preserve immediate delivery until the monitor is active.
	s.notificationWG.Add(1)
	go func(parent context.Context) {
		defer s.notificationWG.Done()
		deliveryCtx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		s.deliverPendingNotifications(deliveryCtx)
	}(context.WithoutCancel(ctx))
}

func notificationChannelEligible(channel model.NotificationChannel, ownerRole model.Role, event notificationEvent) bool {
	switch event.Name {
	case qgaNotification:
		return roleAllows(ownerRole, model.RoleAdmin)
	case notificationServerOffline, notificationServerOnline, notificationTaskFailed, notificationTaskTimeout, notificationCertificateFailed, notificationCertificateExpiry, notificationServerExpiry, notificationBackupFailed, notificationUpdateFailed, notificationDNSSyncFailed, notificationSubscriptionRisk, notificationSubscriptionAbnormal, notificationServerIPChanged, notificationRouteChanged, notificationEgressIPChanged:
		return roleAllows(ownerRole, model.RoleAdmin)
	case notificationTrafficQuota, notificationUserRisk:
		if channel.OwnerUserID == event.TargetUserID {
			return true
		}
		return roleAllows(ownerRole, model.RoleAdmin) && containsNotificationUserID(channel.UserIDs, event.TargetUserID)
	case notificationAdminAnnouncement:
		return channel.OwnerUserID == event.TargetUserID
	default:
		return false
	}
}

func containsNotificationUserID(items []int64, target int64) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func renderNotificationEvent(channel model.NotificationChannel, event notificationEvent) (string, string, error) {
	templates := map[string]model.NotificationTemplate{}
	if err := json.Unmarshal([]byte(channel.TemplatesJSON), &templates); err != nil {
		templates = map[string]model.NotificationTemplate{}
	}
	value, ok := templates[event.Name]
	if !ok || strings.TrimSpace(value.Title) == "" || strings.TrimSpace(value.Body) == "" {
		value = defaultNotificationTemplates[event.Name]
	}
	title, err := executeNotificationTemplate(event.Name+"-title", value.Title, event.Data)
	if err != nil {
		return "", "", err
	}
	body, err := executeNotificationTemplate(event.Name+"-body", value.Body, event.Data)
	if err != nil {
		return "", "", err
	}
	title = truncateUTF8Bytes(title, 500)
	body = truncateUTF8Bytes(body, 5000)
	return title, body, nil
}

func truncateUTF8Bytes(value string, maxBytes int) string {
	if maxBytes <= 0 || len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}

func (s *Server) deliverPendingNotifications(ctx context.Context) {
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	deliveries, err := s.store.ListPendingNotificationDeliveries(ctx, time.Now().UTC(), 50)
	if err != nil {
		s.logPeriodicError("pending-notifications", "list pending notifications: %v", err)
		s.deliverPendingTelegramBroadcasts(ctx)
		return
	}
	for _, delivery := range deliveries {
		channel, err := s.store.GetNotificationChannel(ctx, delivery.ChannelID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				_ = s.store.CancelNotificationDelivery(ctx, delivery.ID, "notification channel deleted")
			}
			continue
		}
		if !channel.Enabled {
			_ = s.store.CancelNotificationDelivery(ctx, delivery.ID, "notification channel disabled")
			continue
		}
		if delivery.CreatedAt.Before(channel.EnabledSince) {
			_ = s.store.CancelNotificationDelivery(ctx, delivery.ID, "notification predates channel enablement")
			continue
		}
		if (delivery.Event == notificationUserRisk || delivery.Event == notificationSubscriptionRisk) && !s.auditSettingsState(ctx).Enabled {
			_ = s.store.CancelNotificationDelivery(ctx, delivery.ID, "audit disabled")
			continue
		}
		var sendErr error
		if delivery.Channel.Type == "telegram" {
			sendErr = s.sendTelegramChannelNotification(ctx, delivery)
		} else {
			sendErr = s.notificationSender(ctx, delivery.Channel, delivery.Title, delivery.Body)
		}
		sendErr = sanitizeNotificationHTTPError(sendErr)
		retryDelay := time.Minute
		if delivery.Attempts >= 1 {
			retryDelay = 5 * time.Minute
		}
		if err := s.store.CompleteNotificationDelivery(ctx, delivery.ID, sendErr, time.Now().UTC().Add(retryDelay)); err != nil {
			log.Printf("complete notification delivery %d: %v", delivery.ID, err)
			continue
		}
		if sendErr != nil {
			log.Printf("notification %s via %s failed: %v", delivery.Event, delivery.Channel.Type, sendErr)
			_ = s.store.AddAudit(ctx, model.AuditLog{Action: "notify_failed", Target: "notification_channel", Detail: fmt.Sprintf("%d:%s", delivery.ChannelID, delivery.Event), IP: "controller"})
			continue
		}
		_ = s.store.AddAudit(ctx, model.AuditLog{Action: "notify", Target: "notification_channel", Detail: fmt.Sprintf("%d:%s", delivery.ChannelID, delivery.Event), IP: "controller"})
	}
	s.deliverPendingTelegramBroadcasts(ctx)
}

func (s *Server) logPeriodicError(key, format string, args ...any) {
	now := time.Now()
	s.periodicLogMu.Lock()
	if s.periodicLogNext == nil {
		s.periodicLogNext = make(map[string]time.Time)
	}
	if next := s.periodicLogNext[key]; !next.IsZero() && now.Before(next) {
		s.periodicLogMu.Unlock()
		return
	}
	if len(s.periodicLogNext) >= 1024 {
		for existing, until := range s.periodicLogNext {
			if !now.Before(until) {
				delete(s.periodicLogNext, existing)
			}
		}
		if len(s.periodicLogNext) >= 1024 {
			clear(s.periodicLogNext)
		}
	}
	s.periodicLogNext[key] = now.Add(periodicErrorLogInterval)
	s.periodicLogMu.Unlock()
	log.Printf(format, args...)
}

func (s *Server) notificationAnnouncements(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		items, err := s.store.ListNotificationAnnouncements(r.Context(), intQuery(r, "limit", 20))
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"notification_announcements": items})
	case http.MethodPost:
		actor := currentUser(r)
		if actor == nil {
			fail(w, errors.New("invalid session"), 401)
			return
		}
		var req struct {
			Title    string  `json:"title"`
			Body     string  `json:"body"`
			AllUsers bool    `json:"all_users"`
			UserIDs  []int64 `json:"user_ids"`
		}
		if !decode(w, r, &req) {
			return
		}
		req.Title = strings.TrimSpace(req.Title)
		req.Body = strings.TrimSpace(req.Body)
		if req.Title == "" || req.Body == "" {
			fail(w, errors.New("通知标题和内容不能为空"), 400)
			return
		}
		if len([]rune(req.Title)) > 120 || len([]rune(req.Body)) > 3000 {
			fail(w, errors.New("管理员通知内容过长"), 400)
			return
		}
		users, err := s.store.ListUsers(r.Context())
		if err != nil {
			fail(w, err, 500)
			return
		}
		active := map[int64]model.User{}
		for _, user := range users {
			if user.Status == "active" {
				active[user.ID] = user
			}
		}
		targets := []int64{}
		if req.AllUsers {
			for _, user := range users {
				if user.ID == actor.ID || user.Status != "active" {
					continue
				}
				role, err := s.store.EffectiveUserRole(r.Context(), user)
				if err == nil && !roleAllows(role, model.RoleAdmin) {
					targets = append(targets, user.ID)
				}
			}
		} else {
			seen := map[int64]bool{}
			for _, userID := range req.UserIDs {
				if _, ok := active[userID]; !ok {
					fail(w, fmt.Errorf("通知用户 #%d 不存在或已停用", userID), 400)
					return
				}
				if !seen[userID] {
					seen[userID] = true
					targets = append(targets, userID)
				}
			}
		}
		if len(targets) == 0 {
			fail(w, errors.New("请选择至少一个接收用户"), 400)
			return
		}
		sort.Slice(targets, func(i, j int) bool { return targets[i] < targets[j] })
		actorName := strings.TrimSpace(actor.Nickname)
		if actorName == "" {
			actorName = actor.Username
		}
		announcement := model.NotificationAnnouncement{ActorUserID: actor.ID, ActorName: actorName, Title: req.Title, Body: req.Body, UserIDs: targets}
		if err := s.store.CreateNotificationAnnouncement(r.Context(), &announcement); err != nil {
			fail(w, err, 500)
			return
		}
		queued := 0
		for _, userID := range targets {
			queued += s.enqueueNotificationEvent(r.Context(), notificationEvent{
				Name:         notificationAdminAnnouncement,
				Key:          fmt.Sprintf("announcement:%d:user:%d", announcement.ID, userID),
				TargetUserID: userID,
				Data:         map[string]string{"Title": req.Title, "Message": req.Body, "Sender": actorName, "Time": s.notificationNow(r.Context())},
			})
		}
		announcement.QueuedCount = queued
		_ = s.store.UpdateNotificationAnnouncementQueuedCount(r.Context(), announcement.ID, queued)
		s.publishRealtime("notifications", "user_overview")
		auditReq(s, r, "notify", "notification_announcement", fmt.Sprintf("%d:%d", announcement.ID, len(targets)))
		write(w, http.StatusAccepted, map[string]any{"notification_announcement": announcement, "queued_count": queued})
	default:
		method(w)
	}
}

func (s *Server) completeTaskWithNotification(ctx context.Context, taskID int64, status, result string) error {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return err
	}
	if err := s.store.CompleteTask(ctx, taskID, status, result); err != nil {
		return err
	}
	if status == "failed" || status == "rollback_failed" {
		task.Status = status
		task.ResultJSON = result
		s.notifyTaskFailure(ctx, *task)
	}
	return nil
}

func (s *Server) notifyTaskFailure(ctx context.Context, task model.AgentTask) {
	switch task.Type {
	case model.AgentTaskTypeNetworkPing, model.AgentTaskTypeNetworkPingBatch, model.AgentTaskTypeNetworkTrace, model.AgentTaskTypeNetworkTCP, model.AgentTaskTypeNetworkDNS, model.AgentTaskTypeNetworkHTTP, model.AgentTaskTypeGoogleRegion, model.AgentTaskTypeLANRequest:
		// A failed diagnostic is a result for the plugin run or monitor that
		// asked for it, not an operator incident.
		return
	}
	switch task.Type {
	case model.AgentTaskTypeRemoteExec, model.AgentTaskTypeRemoteOperation:
		// Remote exec and remote operations answer a waiting MCP or panel caller
		// synchronously; their failure is that caller's result, and an automated
		// client retrying a bad command must not page the operator per attempt.
		return
	}
	eventName := notificationTaskFailed
	var result struct {
		Timeout bool `json:"timeout"`
	}
	if json.Unmarshal([]byte(task.ResultJSON), &result) == nil && result.Timeout {
		eventName = notificationTaskTimeout
	}
	serverName := fmt.Sprintf("服务器 #%d", task.ServerID)
	if server, err := s.store.GetServer(ctx, task.ServerID); err == nil && strings.TrimSpace(server.Name) != "" {
		serverName = server.Name
	}
	if task.Type == model.QGATask {
		s.enqueueNotificationEvent(ctx, notificationEvent{Name: qgaNotification, Key: fmt.Sprintf("qga:task:%d", task.ID), Context: notificationContext{ServerID: task.ServerID, TaskID: task.ID, TaskType: task.Type}, Data: map[string]string{
			"ServerName": serverName, "ServerID": fmt.Sprint(task.ServerID), "Risk": "高危", "RPC": "qga_policy", "Reason": "防护策略任务失败，请核对本机配置与授权", "Result": "失败", "Time": s.notificationNow(ctx), "SHA256": "",
		}})
		return
	}
	safeTask := task
	safeTask.ResultJSON = scrubSensitiveJSON(task.ResultJSON)
	errorText := strings.TrimSpace(taskResultMessage(safeTask))
	if errorText == "" {
		errorText = "未返回具体原因"
	}
	errorText = truncateUTF8Bytes(errorText, 600)
	if task.Type == model.AgentTaskTypeIssueCertificateHTTP {
		s.notifyHTTPCertificateTaskFailure(ctx, task, errorText)
	}
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name:    eventName,
		Key:     fmt.Sprintf("task:%d:%s", task.ID, eventName),
		Context: notificationContext{ServerID: task.ServerID, TaskID: task.ID, TaskType: task.Type},
		Data: map[string]string{
			"TaskType":   taskNotificationLabel(task),
			"TaskID":     fmt.Sprint(task.ID),
			"ServerName": serverName,
			"Error":      errorText,
			"Time":       s.notificationNow(ctx),
		},
	})
}

func taskNotificationLabel(task model.AgentTask) string {
	if task.Type == model.AgentTaskTypeApplyCoreConfig {
		var payload model.ApplyCoreConfigTaskPayload
		if json.Unmarshal([]byte(task.PayloadJSON), &payload) == nil {
			switch {
			case strings.HasPrefix(payload.Reason, "access_change_plan_publish_"), strings.HasPrefix(payload.Reason, "access_change_plan_restore_"):
				return "套餐变更应用"
			case strings.HasPrefix(payload.Reason, "access_change_user_bindings_"), strings.HasPrefix(payload.Reason, "access_change_exceptions_"):
				return "用户节点授权变更"
			}
		}
	}
	return taskTypeNotificationLabel(task.Type)
}

func (s *Server) notifyHTTPCertificateTaskFailure(ctx context.Context, task model.AgentTask, errorText string) {
	var payload model.IssueCertificateHTTPTaskPayload
	if json.Unmarshal([]byte(task.PayloadJSON), &payload) != nil || payload.CertificateID <= 0 {
		return
	}
	certificate, err := s.store.GetCertificate(ctx, payload.CertificateID)
	if err != nil {
		return
	}
	if certificate.LastRenewalAttemptAt == nil {
		now := time.Now().UTC()
		certificate.LastRenewalAttemptAt = &now
	}
	s.markCertificateIssueFailed(ctx, certificate, errors.New(notificationErrorText(errorText)))
}

func (s *Server) notifyCertificateIssueFailure(ctx context.Context, certificate *model.Certificate) {
	keyID := certificate.EABKeyID
	if certificate.GoogleEABCredentialID != nil {
		if credential, err := s.store.GetGoogleEABCredential(ctx, *certificate.GoogleEABCredentialID); err == nil {
			keyID = credential.KeyID
		}
	}
	if strings.TrimSpace(keyID) == "" {
		keyID = "无需配置"
	}
	errorText := strings.TrimSpace(certificate.LastError)
	if errorText == "" {
		errorText = "签发服务未返回具体原因"
	}
	detail := trimACMEError(errorText)
	errorText = certificateFailureSummary(errorText)
	attempt := time.Now().UTC()
	if certificate.LastRenewalAttemptAt != nil {
		attempt = certificate.LastRenewalAttemptAt.UTC()
	}
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name:    notificationCertificateFailed,
		Key:     fmt.Sprintf("certificate:%d:failed:%s", certificate.ID, attempt.Format(time.RFC3339Nano)),
		Context: notificationContext{CertificateID: certificate.ID, FailureLog: detail},
		Data: map[string]string{
			"CertificateName": certificate.Name,
			"Domains":         notificationCertificateDomains(certificate),
			"Issuer":          notificationCertificateIssuer(certificate.ACMECA),
			"EABKeyID":        keyID,
			"Error":           errorText,
			"Time":            s.notificationNow(ctx),
		},
	})
}

func (s *Server) notifyCertificateExpiring(ctx context.Context, certificate *model.Certificate) {
	if certificate == nil || certificate.NotAfter == nil {
		return
	}
	notAfter := certificate.NotAfter.UTC()
	remaining := time.Until(notAfter)
	status := "剩余 " + strconv.Itoa(max(0, int(remaining.Hours()/24))) + " 天"
	if remaining <= 0 {
		status = "已过期 " + strconv.Itoa(max(0, int(-remaining.Hours()/24))) + " 天"
	}
	settings, _ := s.store.ListSettings(ctx)
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name:    notificationCertificateExpiry,
		Key:     fmt.Sprintf("certificate:%d:expires:%s", certificate.ID, notAfter.Format(time.RFC3339Nano)),
		Context: notificationContext{CertificateID: certificate.ID},
		Data: map[string]string{
			"CertificateName": certificate.Name,
			"Domains":         notificationCertificateDomains(certificate),
			"Issuer":          notificationCertificateIssuer(certificate.ACMECA),
			"ExpiresAt":       notAfter.In(trafficLocation(settings)).Format("2006-01-02 15:04 MST"),
			"ExpiryStatus":    status,
			"Time":            s.notificationNow(ctx),
		},
	})
}

func notificationCertificateDomains(certificate *model.Certificate) string {
	domains := strings.Join(certificate.Domains, ", ")
	if strings.TrimSpace(domains) == "" {
		domains = certificate.PrimaryDomain
	}
	return domains
}

func notificationCertificateIssuer(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "letsencrypt":
		return "Let's Encrypt"
	case "zerossl":
		return "ZeroSSL"
	case "buypass":
		return "Buypass"
	case "google":
		return "Google Trust Services"
	default:
		if strings.TrimSpace(value) == "" {
			return "证书签发机构"
		}
		return value
	}
}

func (s *Server) maybeNotifySubscriptionAbnormal(ctx context.Context, userID int64) {
	if !s.subscriptionAuditEnabled(ctx) {
		return
	}
	if userID <= 0 {
		return
	}
	_, _ = s.store.MarkAccountAuditDirty(ctx, userID)
}

func (s *Server) notifyBackupFailure(ctx context.Context, eventKey, stage, errorText string) {
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name: notificationBackupFailed,
		Key:  "backup:" + eventKey + ":" + notificationValueKey(errorText),
		Data: map[string]string{"Stage": stage, "Error": notificationErrorText(errorText), "Time": s.notificationNow(ctx)},
	})
}

func (s *Server) notifyControllerUpdateFailure(ctx context.Context, stage, targetVersion, errorText string) {
	if strings.TrimSpace(targetVersion) == "" {
		targetVersion = "尚未确定"
	}
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name: notificationUpdateFailed,
		Key:  "controller-update:" + time.Now().UTC().Format("2006-01-02") + ":" + notificationValueKey(stage+"\x00"+targetVersion+"\x00"+errorText),
		Data: map[string]string{
			"Stage":          stage,
			"CurrentVersion": version.Version,
			"TargetVersion":  targetVersion,
			"Error":          notificationErrorText(errorText),
			"Time":           s.notificationNow(ctx),
		},
	})
}

func (s *Server) notifyDNSSyncFailure(ctx context.Context, inbound model.Inbound, serverName string, syncErr error) {
	lastSuccess := "never"
	if inbound.DNSLastSyncedAt != nil {
		lastSuccess = inbound.DNSLastSyncedAt.UTC().Format(time.RFC3339Nano)
	}
	errorText := "域名记录未能更新"
	if syncErr != nil {
		errorText = notificationDNSErrorText(syncErr.Error())
	}
	if strings.TrimSpace(serverName) == "" {
		serverName = fmt.Sprintf("服务器 #%d", inbound.ServerID)
	}
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name:    notificationDNSSyncFailed,
		Key:     fmt.Sprintf("dns:%d:%s:%s", inbound.ID, lastSuccess, notificationValueKey(normalizeDomainName(inbound.DNSDomain))),
		Context: notificationContext{InboundID: inbound.ID, ServerID: inbound.ServerID},
		Data: map[string]string{
			"InboundName": inbound.Name,
			"Domain":      normalizeDomainName(inbound.DNSDomain),
			"ServerName":  serverName,
			"Error":       notificationErrorText(errorText),
			"Time":        s.notificationNow(ctx),
		},
	})
}

func (s *Server) notifyServerIPChange(ctx context.Context, server model.Server, previous, current store.ServerRuntimeState) {
	oldIP := notificationIPPair(previous.PublicIPv4, previous.PublicIPv6)
	newIP := notificationIPPair(current.PublicIPv4, current.PublicIPv6)
	if oldIP == newIP || oldIP == "" || newIP == "" {
		return
	}
	event := notificationEvent{
		Name:    notificationServerIPChanged,
		Key:     fmt.Sprintf("server:%d:ip:%s:%s", server.ID, notificationValueKey(oldIP), notificationValueKey(newIP)),
		Context: notificationContext{ServerID: server.ID},
		Data: map[string]string{
			"ServerName": server.Name,
			"ServerID":   fmt.Sprint(server.ID),
			"PreviousIP": oldIP,
			"CurrentIP":  newIP,
			"Time":       s.notificationNow(ctx),
		},
	}
	if previous.Status == model.ServerOffline && current.Status == model.ServerOnline && server.OfflineNotifyEnabled {
		// The incident Telegram message carries the recovery summary and the
		// address transition. Keep the change event for Bark and test channels.
		event.SkipChannelType = "telegram"
	}
	s.enqueueNotificationEvent(ctx, event)
}

func notificationIPPair(ipv4, ipv6 string) string {
	parts := make([]string, 0, 2)
	if strings.TrimSpace(ipv4) != "" {
		parts = append(parts, strings.TrimSpace(ipv4))
	}
	if strings.TrimSpace(ipv6) != "" {
		parts = append(parts, strings.TrimSpace(ipv6))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " / ")
}

func notificationDNSErrorText(value string) string {
	switch strings.TrimSpace(value) {
	case "DNS credential is not selected":
		return "未选择域名服务凭据"
	case "DNS credential is unavailable":
		return "域名服务凭据不可用"
	case "DNS credential is not verified":
		return "域名服务凭据尚未验证"
	case "DNS proxy is only supported by Cloudflare":
		return "当前域名服务不支持代理加速"
	case "inbound server not found":
		return "入口绑定的服务器不存在"
	default:
		if strings.Contains(value, "has no address for DNS record mode") {
			return "服务器没有可用于更新域名记录的公网地址"
		}
		return notificationErrorText(value)
	}
}

func notificationErrorText(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "未返回具体原因"
	}
	if len(value) > 1000 {
		value = trimUTF8SuffixBytes(value, 1000)
	}
	return value
}

func notificationValueKey(value string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(value)))
	return fmt.Sprintf("%x", sum[:8])
}

func taskTypeNotificationLabel(taskType string) string {
	labels := map[string]string{
		model.AgentTaskTypeApplyDeployment:       "配置部署",
		model.AgentTaskTypeApplyCoreConfig:       "核心配置下发",
		model.AgentTaskTypeUpdateAgent:           "Agent 更新",
		model.AgentTaskTypeUninstallAgent:        "Agent 卸载",
		model.AgentTaskTypeUpdateAgentConfig:     "Agent 设置同步",
		model.AgentTaskTypeProbeInbounds:         "入口探测",
		model.AgentTaskTypeProbeInboundsExternal: "外部入口探测",
		model.AgentTaskTypeProbePortForwards:     "端口转发探测",
		model.AgentTaskTypeProbeExternalEgress:   "第三方出口探测",
		model.AgentTaskTypeProbeLatencyTargets:   "延迟测试",
		model.AgentTaskTypeCollectLogs:           "日志拉取",
		model.AgentTaskTypeManageLogs:            "日志管理",
		model.AgentTaskTypeDiagnoseNetwork:       "网络诊断",
		model.AgentTaskTypeDetectMTU:             "MTU 检测",
		model.AgentTaskTypeCheckTime:             "时间检测",
	}
	if label := labels[strings.TrimSpace(taskType)]; label != "" {
		return label
	}
	if strings.TrimSpace(taskType) == "" {
		return "未知任务"
	}
	return taskType
}

func (s *Server) notifyTrafficQuotaExceeded(ctx context.Context, user model.User, period model.TrafficPeriod) {
	if period.State != "quota_exceeded" || period.Limit <= 0 {
		return
	}
	name := strings.TrimSpace(user.Nickname)
	if name == "" {
		name = user.Username
	}
	settings, _ := s.store.ListSettings(ctx)
	location := trafficLocation(settings)
	s.enqueueNotificationEvent(ctx, notificationEvent{
		Name:         notificationTrafficQuota,
		Key:          fmt.Sprintf("traffic:%d:%s", user.ID, period.PeriodKey),
		TargetUserID: user.ID,
		Data: map[string]string{
			"UserName": name,
			"UserID":   fmt.Sprint(user.ID),
			"Used":     formatNotificationBytes(period.Upload + period.Download),
			"Limit":    formatNotificationBytes(period.Limit),
			"ResetAt":  period.EndsAt.In(location).Format("2006-01-02 15:04 MST"),
			"Time":     s.notificationNow(ctx),
		},
	})
}

func formatNotificationBytes(value int64) string {
	if value < 0 {
		value = 0
	}
	return formatNotificationBytesUnsigned(uint64(value))
}

func formatNotificationBytesUnsigned(value uint64) string {
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	number := float64(value)
	unit := 0
	for number >= 1024 && unit < len(units)-1 {
		number /= 1024
		unit++
	}
	if unit == 0 {
		return fmt.Sprintf("%d %s", value, units[unit])
	}
	return fmt.Sprintf("%.2f %s", number, units[unit])
}

func sendNotification(ctx context.Context, channel model.NotificationChannel, title, body string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	switch channel.Type {
	case "telegram":
		var cfg struct {
			BotToken string `json:"bot_token"`
			ChatID   string `json:"chat_id"`
		}
		if err := json.Unmarshal([]byte(channel.ConfigJSON), &cfg); err != nil {
			return err
		}
		if cfg.BotToken == "" || cfg.ChatID == "" {
			return errors.New("telegram bot_token and chat_id required")
		}
		form := url.Values{}
		form.Set("chat_id", cfg.ChatID)
		form.Set("text", title+"\n"+body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+cfg.BotToken+"/sendMessage", strings.NewReader(form.Encode()))
		if err != nil {
			return sanitizeNotificationHTTPError(err, cfg.BotToken)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return sanitizeNotificationHTTPError(doNotify(req), cfg.BotToken)
	case "bark":
		var cfg struct {
			ServerURL string `json:"server_url"`
			DeviceKey string `json:"device_key"`
			Group     string `json:"group"`
		}
		if err := json.Unmarshal([]byte(channel.ConfigJSON), &cfg); err != nil {
			return err
		}
		if cfg.ServerURL == "" {
			cfg.ServerURL = "https://api.day.app"
		}
		if err := validateBarkServerURL(cfg.ServerURL); err != nil {
			return err
		}
		if cfg.DeviceKey == "" {
			return errors.New("bark device_key required")
		}
		target := barkNotificationTarget(cfg.ServerURL, cfg.DeviceKey, cfg.Group, title, body)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return sanitizeNotificationHTTPError(err, cfg.DeviceKey)
		}
		return sanitizeNotificationHTTPError(doNotify(req), cfg.DeviceKey)
	case "test":
		log.Printf("notification[test] channel=%s title=%q body=%q", channel.Name, title, body)
		return nil
	default:
		return errors.New("unsupported notification channel")
	}
}

func barkNotificationTarget(serverURL, deviceKey, group, title, body string) string {
	target := strings.TrimRight(serverURL, "/") + "/" + url.PathEscape(deviceKey) + "/" + url.PathEscape(title) + "/" + url.PathEscape(body)
	if strings.TrimSpace(group) != "" {
		query := url.Values{}
		query.Set("group", strings.TrimSpace(group))
		target += "?" + query.Encode()
	}
	return target
}

func doNotify(req *http.Request) error {
	return doNotifyWithNetwork(req, net.DefaultResolver, &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second})
}

type notificationResolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type notificationDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func doNotifyWithNetwork(req *http.Request, resolver notificationResolver, dialer notificationDialer) error {
	if req == nil {
		return errors.New("notification request is required")
	}
	if err := validatePublicHTTPSURLWithResolver(req.Context(), req.URL, resolver); err != nil {
		return err
	}
	client := &http.Client{
		Transport:     newNotificationTransport(resolver, dialer),
		Timeout:       10 * time.Second,
		CheckRedirect: notificationRedirectPolicy(resolver),
	}
	resp, err := client.Do(req)
	if err != nil {
		return sanitizeNotificationHTTPError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("notification endpoint returned %s", resp.Status)
	}
	return nil
}

var telegramBotPathSecretPattern = regexp.MustCompile(`(?i)/bot[^/\s?"']+`)

func sanitizeNotificationURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return "<redacted-url>"
	}
	return parsed.Scheme + "://" + parsed.Host + "/<redacted>"
}

func redactNotificationSecrets(text string, secrets []string) string {
	out := telegramBotPathSecretPattern.ReplaceAllString(text, "/bot<redacted>")
	for _, secret := range secrets {
		secret = strings.TrimSpace(secret)
		if secret == "" {
			continue
		}
		out = strings.ReplaceAll(out, secret, "<redacted>")
		if escaped := url.PathEscape(secret); escaped != secret {
			out = strings.ReplaceAll(out, escaped, "<redacted>")
		}
	}
	return out
}

func sanitizeNotificationHTTPError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		inner := uerr.Err
		if inner != nil {
			if msg := inner.Error(); redactNotificationSecrets(msg, secrets) != msg {
				inner = errors.New(redactNotificationSecrets(msg, secrets))
			}
		}
		return &url.Error{
			Op:  uerr.Op,
			URL: sanitizeNotificationURL(uerr.URL),
			Err: inner,
		}
	}
	msg := err.Error()
	redacted := redactNotificationSecrets(msg, secrets)
	if redacted != msg {
		return errors.New(redacted)
	}
	return err
}

func notificationRedirectPolicy(resolver notificationResolver) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if err := validatePublicHTTPSURLWithResolver(req.Context(), req.URL, resolver); err != nil {
			return err
		}
		return nil
	}
}

func newNotificationTransport(resolver notificationResolver, dialer notificationDialer) *http.Transport {
	return &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("invalid notification address: %w", err)
			}
			ips, err := resolvePublicNotificationIPs(ctx, host, resolver)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("notification URL host did not resolve")
			}
			return nil, lastErr
		},
	}
}

func validateBarkServerURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errors.New("无效的 Bark server_url，必须是 HTTPS URL")
	}
	return validatePublicHTTPSURL(u)
}

func validatePublicHTTPSURL(u *url.URL) error {
	return validatePublicHTTPSURLWithResolver(context.Background(), u, net.DefaultResolver)
}

func validatePublicHTTPSURLWithResolver(ctx context.Context, u *url.URL, resolver notificationResolver) error {
	if u == nil {
		return errors.New("missing URL")
	}
	if strings.ToLower(u.Scheme) != "https" {
		return errors.New("notification URL must use https")
	}
	host := strings.Trim(strings.ToLower(u.Hostname()), "[]")
	if host == "" {
		return errors.New("notification URL host is required")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return errors.New("notification URL must not target localhost")
	}
	_, err := resolvePublicNotificationIPs(ctx, host, resolver)
	return err
}

func resolvePublicNotificationIPs(ctx context.Context, host string, resolver notificationResolver) ([]net.IP, error) {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicIP(ip) {
			return nil, errors.New("notification URL must not target private or link-local addresses")
		}
		return []net.IP{ip}, nil
	}
	if resolver == nil {
		return nil, errors.New("notification DNS resolver is unavailable")
	}
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("notification URL host did not resolve: %w", err)
	}
	if len(addrs) == 0 {
		return nil, errors.New("notification URL host did not resolve")
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if !isPublicIP(addr.IP) {
			return nil, errors.New("notification URL must not resolve to private or link-local addresses")
		}
		ips = append(ips, addr.IP)
	}
	return ips, nil
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 169 && ip4[1] == 254 {
			return false
		}
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}
