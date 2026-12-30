package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"
)

const qgaNotification = "qga_security"

var qgaDigest = regexp.MustCompile("^[0-9a-f]{64}$")
var qgaVersion = regexp.MustCompile(`^([0-9]{1,4}\.[0-9]{1,4}(\.[0-9]{1,5})?)?$`)

func validQGA(b model.QGABatch) bool {
	h := b.Status
	if h.Checked.IsZero() || !qgaVersion.MatchString(h.Version) || h.Revision < 0 || len(b.Events) > 64 || !slices.Contains([]string{"missing", "running", "stopped", "unknown"}, h.Service) || !slices.Contains([]string{"off", "partial", "unavailable"}, h.Journal) || !slices.Contains([]string{"observe", "drift", "configured"}, h.Protection) {
		return false
	}
	seen := map[string]bool{}
	for _, e := range b.Events {
		if seen[e.ID] || !qgaDigest.MatchString(e.ID) || e.At.IsZero() || e.Last.Before(e.At) || e.Count < 1 || e.Count > 1000000 || e.Risk == "" || model.QGAReasons[e.Reason] != e.Risk || !model.KnownQGARPC(e.RPC) || !slices.Contains([]string{"未知", "成功", "失败", "已拒绝"}, e.Result) || e.SHA256 != "" && !qgaDigest.MatchString(e.SHA256) {
			return false
		}
		if e.RPC != "monitor" && model.QGAReasons[model.QGARisk(e.RPC, "")] == "high" && e.Risk != "high" {
			return false
		}
		seen[e.ID] = true
	}
	return true
}
func (s *Server) qgaNotices(ctx context.Context, v model.Server, events []model.QGAEvent) (map[string][]model.NotificationDelivery, error) {
	out := map[string][]model.NotificationDelivery{}
	if len(events) == 0 {
		return out, nil
	}
	req, err := s.store.QGADesired(ctx, v)
	if err != nil {
		return nil, err
	}
	var notices []notificationEvent
	var ids []string
	for _, e := range events {
		if e.Risk == "low" || e.Risk == "medium" && !req.Policy.Medium {
			continue
		}
		key := e.ID
		if e.RPC != "monitor" && (e.SHA256 != "" || e.RPC != "guest-exec") {
			key = notificationValueKey(fmt.Sprintf("%s:%s:%s:%s:%d", e.RPC, e.Reason, e.Result, e.SHA256, e.At.Unix()/300))
		}
		risk := map[string]string{"high": "高危", "medium": "中危", "info": "恢复"}[e.Risk]
		notices = append(notices, notificationEvent{Name: qgaNotification, Key: fmt.Sprintf("qga:%d:%s", v.ID, key), OccurredAt: e.At, Context: notificationContext{ServerID: v.ID}, Data: map[string]string{"ServerName": v.Name, "ServerID": fmt.Sprint(v.ID), "Risk": risk, "RPC": e.RPC, "Reason": e.Reason, "Result": e.Result, "Time": e.At.UTC().Format(time.RFC3339), "SHA256": e.SHA256}})
		ids = append(ids, e.ID)
	}
	if len(notices) == 0 {
		return out, nil
	}
	channels, err := s.store.ListEnabledNotificationChannels(ctx, qgaNotification)
	if err != nil {
		return nil, err
	}
	for _, ch := range channels {
		owner, err := s.store.GetUser(ctx, ch.OwnerUserID)
		if err != nil {
			return nil, err
		}
		if owner.Status != "active" {
			continue
		}
		role, err := s.store.EffectiveUserRole(ctx, *owner)
		if err != nil {
			return nil, err
		}
		if !notificationChannelEligible(ch, role, notices[0]) {
			continue
		}
		for i, n := range notices {
			title, body, err := renderNotificationEvent(ch, n)
			if err != nil {
				return nil, err
			}
			out[ids[i]] = append(out[ids[i]], model.NotificationDelivery{OccurredAt: n.OccurredAt, ChannelID: ch.ID, Event: n.Name, EventKey: n.Key, Title: title, Body: body, ContextJSON: notificationContextJSON(n.Context)})
		}
	}
	return out, nil
}
func (s *Server) agentQGA(w http.ResponseWriter, r *http.Request) {
	v, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	if r.Method != "POST" {
		method(w)
		return
	}
	if !s.allowAgentRate(w, "agent-qga:"+v.AgentID, 90, time.Minute) {
		return
	}
	var b model.QGABatch
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if !decode(w, r, &b) {
		return
	}
	if !validQGA(b) {
		fail(w, errors.New("invalid QGA report"), 400)
		return
	}
	deliveries, err := s.qgaNotices(r.Context(), *v, b.Events)
	if err == nil {
		var queued bool
		queued, err = s.store.RecordQGA(r.Context(), *v, b, deliveries)
		if err == nil && queued {
			s.wakeNotificationDelivery(r.Context())
		}
	}
	if err != nil {
		fail(w, errors.New("QGA report not committed"), 503)
		return
	}
	write(w, 200, map[string]bool{"accepted": true})
}

type qgaInput struct {
	ServerID int64           `json:"server_id"`
	Policy   model.QGAPolicy `json:"policy"`
	Revision int64           `json:"revision"`
}

func (s *Server) readQGA(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
	var q struct {
		ServerID int64 `json:"server_id"`
		Before   int64 `json:"before"`
	}
	if strictAutomationInput(raw, &q) != nil || q.Before < 0 || q.ServerID <= 0 || !p.AllowsInt64("server_ids", q.ServerID) || p.Role != model.RoleAdmin {
		return nil, errors.New("QGA access denied")
	}
	v, err := s.store.GetServer(ctx, q.ServerID)
	if err != nil {
		return nil, err
	}
	return s.store.QGAView(ctx, *v, q.Before)
}
func (s *Server) registerQGA() {
	const name = "servers.qga.update"
	load := func(ctx context.Context, p application.Principal, raw json.RawMessage) (qgaInput, *model.Server, error) {
		var q qgaInput
		if strictAutomationInput(raw, &q) != nil || q.ServerID <= 0 || !p.AllowsInt64("server_ids", q.ServerID) || p.Role != model.RoleAdmin || !q.Policy.Valid() {
			return q, nil, errors.New("无权修改或 QGA 策略无效")
		}
		v, err := s.store.GetServer(ctx, q.ServerID)
		if err != nil {
			return q, nil, err
		}
		if v.Status != model.ServerOnline || v.AgentID == "" || !serverSupportsCapability(*v, model.QGACapability) {
			return q, nil, errors.New("请先更新并连接 Linux Agent")
		}
		desired, err := s.store.QGADesired(ctx, *v)
		if err != nil {
			return q, nil, err
		}
		if desired.Revision != q.Revision {
			return q, nil, errors.New("QGA 策略已变化，请刷新后重试")
		}
		return q, v, nil
	}
	instance := func(v *model.Server) string { return v.CreatedAt.UTC().Format(time.RFC3339Nano) + ":" + v.AgentID }
	s.automation.RegisterValidator(name, func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		q, _, err := load(ctx, p, raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{"server_id": q.ServerID, "policy": q.Policy, "rpcs": q.Policy.RPCs()}, nil
	})
	s.automation.RegisterRevisionResolver(name, func(ctx context.Context, p application.Principal, raw json.RawMessage) (map[string]string, error) {
		_, v, err := load(ctx, p, raw)
		if err != nil {
			return nil, err
		}
		return map[string]string{fmt.Sprintf("qga:%d", v.ID): instance(v)}, nil
	})
	s.automation.Register(name, func(ctx context.Context, p application.Principal, raw json.RawMessage) (any, error) {
		q, v, err := load(ctx, p, raw)
		if err != nil {
			return nil, err
		}
		if want, ok := automation.ApprovedResourceRevision(ctx, fmt.Sprintf("qga:%d", v.ID)); ok && want != instance(v) {
			return nil, errors.New("server instance changed")
		}
		nonce, err := security.RandomToken(12)
		if err != nil {
			return nil, err
		}
		req := model.QGARequest{Revision: max(time.Now().UnixMilli(), q.Revision+1), Policy: q.Policy}
		id, err := s.store.QueueQGA(ctx, *v, q.Revision, req, nonce)
		if err != nil {
			return nil, err
		}
		s.tasks.wake(v.ID)
		return map[string]any{"server_id": v.ID, "revision": req.Revision, "task_id": id}, nil
	})
}
func (s *Server) apiQGA(w http.ResponseWriter, r *http.Request, p application.Principal, id int64) {
	if _, ok := s.capabilities.Authorize(p, "servers.qga.read"); !ok || !p.AllowsInt64("server_ids", id) {
		v2Error(w, r, 403, "denied", "无权查看 QGA")
		return
	}
	if r.Method == "GET" {
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		raw, _ := json.Marshal(map[string]int64{"server_id": id, "before": before})
		value, err := s.readQGA(r.Context(), p, raw)
		if err != nil {
			v2HandleError(w, r, err)
			return
		}
		v2Write(w, r, 200, value, nil)
		return
	}
	if r.Method != "POST" {
		method(w)
		return
	}
	if _, ok := s.capabilities.Authorize(p, "servers.qga.update"); !ok || !p.Interactive {
		v2Error(w, r, 403, "denied", "需要交互式管理权限或 Changeset")
		return
	}
	var in struct {
		Policy    model.QGAPolicy `json:"policy"`
		Revision  int64           `json:"revision"`
		RequestID string          `json:"request_id"`
	}
	if !decodeV2(w, r, &in) {
		return
	}
	if len(in.RequestID) < 8 || len(in.RequestID) > 80 {
		v2Error(w, r, 400, "invalid_input", "请求标识无效")
		return
	}
	raw, _ := json.Marshal(qgaInput{id, in.Policy, in.Revision})
	result, err := s.applyConfirmedChangeset(r.Context(), p, []automation.OperationRequest{{Capability: "servers.qga.update", Input: raw, ResourceRefs: json.RawMessage("{}")}}, fmt.Sprintf("qga:%d:%s", id, in.RequestID), "更新 QGA 安全策略")
	if err != nil {
		v2HandleError(w, r, err)
		return
	}
	if result == nil || result.Status != model.ChangesetSucceeded {
		v2Error(w, r, 409, "not_applied", "未提交，请检查审批记录")
		return
	}
	v2Write(w, r, 202, map[string]bool{"queued": true}, nil)
}
