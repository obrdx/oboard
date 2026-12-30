package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestQGAReportAndPolicy(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	s := newTestServer(db, "test-secret", "")
	s.monitorStarted.Store(true)
	admin := &model.User{Username: "admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111112", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	v := &model.Server{Name: "node", AgentID: "qga-agent", Status: model.ServerOnline, KernelCapabilities: []string{model.QGACapability}}
	if err := db.CreateServer(ctx, v); err != nil {
		t.Fatal(err)
	}
	v, err := db.GetServer(ctx, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	channel := &model.NotificationChannel{OwnerUserID: admin.ID, Enabled: true, Type: "telegram", Name: "admin", Events: qgaNotification}
	if err := db.CreateNotificationChannel(ctx, channel); err != nil {
		t.Fatal(err)
	}
	if allowedNotificationEventSet(model.RoleViewer)[qgaNotification] || notificationChannelEligible(*channel, model.RoleViewer, notificationEvent{Name: qgaNotification}) {
		t.Fatal("viewer subscribed")
	}
	if _, err := normalizeNotificationTemplates("{}", model.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().UTC()
	event := model.QGAEvent{ID: strings.Repeat("a", 64), At: ts, Last: ts, Count: 1, RPC: "guest-set-user-password", Risk: "high", Reason: "修改账户密码", Result: "未知"}
	b := model.QGABatch{Status: model.QGAStatus{Service: "running", Journal: "partial", Protection: "observe", Checked: ts}, Events: []model.QGAEvent{event}}
	handle, ok := s.stealthAgentHandler("/api/v1/agent/qga")
	if !ok {
		t.Fatal("missing callback")
	}
	send := func(want int) {
		raw, _ := json.Marshal(b)
		w := httptest.NewRecorder()
		handle(w, withAuthenticatedAgent(httptest.NewRequest("POST", "/api/v1/agent/qga", bytes.NewReader(raw)), v))
		if w.Code != want {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
	}
	send(200)
	send(200)
	b.Events[0].ID = strings.Repeat("b", 64)
	send(200)
	b.Events[0].Reason = "raw password"
	send(400)
	n, err := db.CountNotificationDeliveriesByChannelType(ctx, qgaNotification)
	if err != nil || n["telegram"] != 1 {
		t.Fatal(n, err)
	}
	out, err := db.QGAView(ctx, *v, 0)
	if err != nil || len(out["events"].([]json.RawMessage)) != 2 {
		t.Fatal(out, err)
	}
	query, _ := json.Marshal(map[string]int64{"server_id": v.ID})
	if _, err := s.readQGA(ctx, application.Principal{Role: model.RoleAdmin, ResourceFilter: json.RawMessage(`{"servers":{"mode":"selected","ids":[]}}`)}, query); err == nil {
		t.Fatal("scope bypass")
	}
	if _, err := s.queryManagementCapability(ctx, p, "servers.qga.read", query); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(qgaInput{ServerID: v.ID, Policy: model.QGAPolicy{Monitor: true, Mode: "observe", Deny: []string{}}})
	applyAutomationChangeset(t, s, p, "qga-monitor-test", automation.OperationRequest{Capability: "servers.qga.update", Input: raw})
	s.notifyTaskFailure(ctx, model.AgentTask{ID: 90, ServerID: v.ID, Type: model.QGATask, ResultJSON: `{"message":"secret-data"}`})
	deliveries, err := db.ListPendingNotificationDeliveries(ctx, ts.Add(time.Hour), 10)
	if err != nil || len(deliveries) != 2 {
		t.Fatal(deliveries, err)
	}
	for _, d := range deliveries {
		if strings.Contains(d.Body, "secret-data") || d.Event != qgaNotification {
			t.Fatal(d)
		}
	}
	req, err := db.QGADesired(ctx, *v)
	if err != nil || !req.Policy.Monitor || req.Revision == 0 {
		t.Fatal(req, err)
	}
	if _, err := db.ActiveTaskByServerType(ctx, v.ID, model.QGATask); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QueueQGA(ctx, *v, 0, req, "test"); err == nil {
		t.Fatal("duplicate policy")
	}
}
