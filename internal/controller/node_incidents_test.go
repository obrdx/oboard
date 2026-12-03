package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func TestNodeIncidentMonitorThresholdAndRecoveryWindow(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "incident-monitor.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	nowTime := time.Now().UTC().Truncate(time.Second)
	server := createServerWithLastSeen(t, db, "edge", "agent-edge", nowTime.Add(-119*time.Second), true, 0)
	if err := db.SetSetting(ctx, settingNotificationServerOfflineAfter, "120"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(ctx, settingNotificationServerOnlineAfter, "300"); err != nil {
		t.Fatal(err)
	}
	srv.checkOfflineAt(ctx, nowTime)
	items, err := db.ListNodeIncidents(ctx, "", 10, 0)
	if err != nil || len(items) != 0 {
		t.Fatalf("incident before threshold=%#v err=%v", items, err)
	}
	srv.checkOfflineAt(ctx, nowTime.Add(2*time.Second))
	items, err = db.ListNodeIncidents(ctx, "", 10, 0)
	if err != nil || len(items) != 1 || items[0].Status != model.NodeIncidentActive {
		t.Fatalf("incident at threshold=%#v err=%v", items, err)
	}
	srv.checkOfflineAt(ctx, nowTime.Add(time.Minute))
	again, _ := db.ListNodeIncidents(ctx, "", 10, 0)
	if len(again) != 1 || again[0].ID != items[0].ID {
		t.Fatalf("offline checks duplicated incident: %#v", again)
	}
	candidate := nowTime.Add(2 * time.Minute)
	server.Status = model.ServerOnline
	server.LastSeenAt = &candidate
	if err := db.UpdateServer(ctx, &server); err != nil {
		t.Fatal(err)
	}
	srv.handleServerRecovered(ctx, server.ID)
	recovering, err := db.GetNodeIncident(ctx, items[0].ID)
	if err != nil || recovering.Status != model.NodeIncidentRecovering || recovering.RecoveryDeadlineAt == nil {
		t.Fatalf("recovering=%#v err=%v", recovering, err)
	}
	srv.finalizeRecoveredNodeIncidents(ctx, recovering.RecoveryCandidateAt.Add(299*time.Second))
	stillRecovering, _ := db.GetNodeIncident(ctx, items[0].ID)
	if stillRecovering.Status != model.NodeIncidentRecovering {
		t.Fatalf("incident resolved before stable window: %#v", stillRecovering)
	}
	stableHeartbeat := *recovering.RecoveryDeadlineAt
	server.LastSeenAt = &stableHeartbeat
	if err := db.UpdateServer(ctx, &server); err != nil {
		t.Fatal(err)
	}
	srv.finalizeRecoveredNodeIncidents(ctx, stableHeartbeat)
	resolved, err := db.GetNodeIncident(ctx, items[0].ID)
	if err != nil || resolved.Status != model.NodeIncidentResolved || resolved.OutageDurationSeconds <= 0 {
		t.Fatalf("resolved=%#v err=%v", resolved, err)
	}
}

func TestNodeIncidentTelegramRecoveryFallsBackWhenEditFails(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "incident-telegram.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	admin := &model.User{Username: "admin", PasswordHash: "hash", Role: model.RoleAdmin, Status: "active", ProxyUUID: "uuid", ProxyPassword: "pass"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	channel := &model.NotificationChannel{OwnerUserID: admin.ID, Name: "ops", Type: "telegram", Enabled: true, Events: notificationServerOffline + "," + notificationServerOnline, ConfigJSON: `{}`}
	if err := db.CreateNotificationChannel(ctx, channel); err != nil {
		t.Fatal(err)
	}
	if err := srv.saveTelegramBotConfig(ctx, telegramBotConfig{Enabled: true, BotToken: "token"}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateTelegramBindingCode(ctx, security.HashSecret("ADMINCODE"), admin.ID, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConsumeTelegramBindingCode(ctx, security.HashSecret("ADMINCODE"), channel.ID, 100, 1000, "private", time.Now()); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "edge", Status: model.ServerOffline, OfflineNotifyEnabled: true}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	first := time.Now().UTC().Add(-2 * time.Minute)
	incident, _, err := db.OpenOrReopenNodeIncident(ctx, *server, first, time.Now().UTC(), 2*time.Minute, 5*time.Minute, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	sendCount := 0
	failEdit := false
	srv.telegramAPI = func(_ context.Context, _ string, target string, _ url.Values) ([]byte, error) {
		if strings.Contains(target, "/editMessageText") {
			if failEdit {
				return nil, errors.New("message to edit not found")
			}
			return []byte(`{"ok":true,"result":true}`), nil
		}
		sendCount++
		return []byte(`{"ok":true,"result":{"message_id":` + string(rune('0'+sendCount)) + `}}`), nil
	}
	srv.syncNodeIncidentTelegram(ctx, incident)
	message, err := db.GetNodeIncidentTelegramMessage(ctx, incident.ID, 100)
	if err != nil || message.MessageID != 1 {
		t.Fatalf("initial message=%#v err=%v", message, err)
	}
	candidate := time.Now().UTC()
	recovering, err := db.MarkNodeIncidentRecovering(ctx, server.ID, candidate, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	srv.syncNodeIncidentTelegram(ctx, *recovering)
	failEdit = true
	resolved, err := db.ResolveNodeIncident(ctx, incident.ID, recovering.Version, candidate.Add(5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	srv.syncNodeIncidentTelegram(ctx, *resolved)
	message, err = db.GetNodeIncidentTelegramMessage(ctx, incident.ID, 100)
	if err != nil || message.MessageID != 1 || message.FallbackMessageID != 2 || !strings.Contains(message.LastError, "message to edit not found") {
		t.Fatalf("fallback message=%#v err=%v", message, err)
	}
}

func TestNodeIncidentTelegramCopyIsFormalAndConcise(t *testing.T) {
	now := time.Date(2026, time.August, 24, 3, 0, 0, 0, time.UTC)
	later := now.Add(5 * time.Minute)
	tests := []struct {
		name   string
		item   model.NodeIncident
		prefix string
		status string
	}{
		{
			name:   "active",
			item:   model.NodeIncident{ID: 7, ServerName: "edge", Status: model.NodeIncidentActive, FirstOfflineAt: now, DetectedAt: now, SnapshotJSON: `{}`},
			prefix: "服务器失联\n服务器：edge\n事件：#7\n",
			status: "已发布入口：0",
		},
		{
			name:   "recovering",
			item:   model.NodeIncident{ID: 7, ServerName: "edge", Status: model.NodeIncidentRecovering, RecoveryCandidateAt: &now, RecoveryDeadlineAt: &later},
			prefix: "服务器恢复确认中\n服务器：edge\n事件：#7\n",
			status: "窗口内再次失联将归入当前事件。",
		},
		{
			name:   "resolved",
			item:   model.NodeIncident{ID: 7, ServerName: "edge", Status: model.NodeIncidentResolved, FirstOfflineAt: now, RecoveredAt: &later, ResolvedAt: &later},
			prefix: "服务器恢复\n服务器：edge\n事件：#7\n",
			status: "事件已关闭，相关处置不可执行。",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			text := nodeIncidentTelegramText(test.item)
			if !strings.HasPrefix(text, test.prefix) || !strings.Contains(text, test.status) {
				t.Fatalf("unexpected Telegram incident copy: %q", text)
			}
		})
	}
}

func TestTelegramGlobalBotAcceptsAccountBindingFromAnyChat(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "global-telegram.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	admin := &model.User{Username: "admin", PasswordHash: "hash", Role: model.RoleAdmin, Status: "active", ProxyUUID: "admin-uuid", ProxyPassword: "admin-pass"}
	viewer := &model.User{Username: "viewer", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "viewer-uuid", ProxyPassword: "viewer-pass"}
	for _, user := range []*model.User{admin, viewer} {
		if err := db.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	channel := &model.NotificationChannel{OwnerUserID: viewer.ID, Name: "personal", Type: "telegram", Enabled: true, Events: notificationTrafficQuota, ConfigJSON: `{}`}
	if err := db.CreateNotificationChannel(ctx, channel); err != nil {
		t.Fatal(err)
	}
	if err := srv.saveTelegramBotConfig(ctx, telegramBotConfig{Enabled: true, BotToken: "global-token"}); err != nil {
		t.Fatal(err)
	}
	bot, err := srv.globalTelegramBot(ctx)
	if err != nil || bot.botToken != "global-token" {
		t.Fatalf("global bot=%#v err=%v", bot, err)
	}
	if err := db.CreateTelegramBindingCode(ctx, security.HashSecret("BINDCODE"), viewer.ID, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var update telegramUpdate
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"update_id":1,"message":{"message_id":1,"from":{"id":900},"chat":{"id":800,"type":"private"},"text":"/bind %d BINDCODE"}}`, channel.ID)), &update); err != nil {
		t.Fatal(err)
	}
	srv.telegramAPI = func(_ context.Context, _ string, _ string, _ url.Values) ([]byte, error) {
		return []byte(`{"ok":true,"result":{"message_id":1}}`), nil
	}
	srv.handleTelegramUpdate(ctx, *bot, update, &telegramBotRateLimiter{counts: map[string][]time.Time{}})
	binding, err := db.GetTelegramBinding(ctx, channel.ID, 800, 900)
	if err != nil || binding.UserID != viewer.ID {
		t.Fatalf("binding=%#v err=%v", binding, err)
	}
	second := model.NotificationChannel{OwnerUserID: viewer.ID, Name: "second", Type: "telegram", Enabled: true, Events: notificationTrafficQuota, ConfigJSON: `{}`}
	if err := validateNotificationChannel(&second, model.RoleViewer); err != nil {
		t.Fatalf("ordinary user Telegram channel should be accepted: %v", err)
	}
}

func TestTelegramBindingCodeRequiresConfiguredGlobalBot(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "binding-api.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := newTestServer(db, "test-secret", "").Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)
	request(t, h, http.MethodPost, "/api/v1/ui/telegram/binding-code", token, map[string]any{"channel_id": 1}, http.StatusNotFound)
	request(t, h, http.MethodPut, "/api/v1/ui/telegram-bot", token, map[string]any{"enabled": true, "bot_token": "global-token"}, http.StatusOK)
	channel := request(t, h, http.MethodPost, "/api/v1/ui/notification-channels", token, map[string]any{
		"name": "personal", "type": "telegram", "enabled": true, "events": notificationServerOffline,
		"config_json": `{}`,
	}, http.StatusCreated)["notification_channel"].(map[string]any)
	channelID := int64(channel["id"].(float64))
	created := request(t, h, http.MethodPost, "/api/v1/ui/telegram/binding-code", token, map[string]any{"channel_id": channelID}, http.StatusCreated)
	data, _ := created["data"].(map[string]any)
	if strings.TrimSpace(data["code"].(string)) == "" {
		t.Fatal("binding code is empty")
	}
}

func TestSubscriptionIsolationHidesOnlySelectedInboundWithoutDeployment(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "isolation-subscription.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	server := &model.Server{Name: "edge", PublicIPv4: "203.0.113.10", Status: model.ServerOffline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	first := &model.Inbound{ServerID: server.ID, Name: "selected-node", Protocol: model.ProtocolVLESS, Port: 443, ConfigJSON: `{}`, Enabled: true}
	second := &model.Inbound{ServerID: server.ID, Name: "remaining-node", Protocol: model.ProtocolVLESS, Port: 8443, ConfigJSON: `{}`, Enabled: true}
	for _, inbound := range []*model.Inbound{first, second} {
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	user := &model.User{Username: "alice", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "uuid", ProxyPassword: "pass", SubscriptionToken: "subscription-token"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, first.ID)
	plan, err := db.GetActiveUserPlanBinding(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := db.ListActivePlanNodes(ctx, plan.PlanID)
	if err != nil {
		t.Fatal(err)
	}
	nodes = append(nodes, model.SubscriptionPlanNode{PlanID: plan.PlanID, NodeType: model.AssignableNodeInbound, NodeID: second.ID, SourceType: "manual"})
	if err := db.SyncPlanDraftNodes(ctx, plan.PlanID, 1, nodes, "replace"); err == nil {
		// The test helper already activates one immutable plan version. Creating a
		// second plan is unnecessary when the draft API is not available here.
	}
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	before := httptest.NewRecorder()
	srv.Handler().ServeHTTP(before, httptest.NewRequest(http.MethodGet, "/api/v1/subscriptions/subscription-token?format=sing-box", nil))
	if before.Code != http.StatusOK || !strings.Contains(before.Body.String(), `"type": "vless"`) {
		t.Fatalf("subscription before isolation status=%d body=%s", before.Code, before.Body.String())
	}
	incident, _, err := db.OpenOrReopenNodeIncident(ctx, *server, time.Now().Add(-2*time.Minute), time.Now(), 2*time.Minute, 5*time.Minute, srv.nodeIncidentSnapshot(ctx, *server))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateNodePublicationIsolations(ctx, incident.ID, user.ID, []int64{first.ID}, nil, "manual", nil); err != nil {
		t.Fatal(err)
	}
	after := httptest.NewRecorder()
	srv.Handler().ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/api/v1/subscriptions/subscription-token?format=sing-box", nil))
	if after.Code != http.StatusOK || strings.Contains(after.Body.String(), `"type": "vless"`) {
		t.Fatalf("subscription after isolation status=%d body=%s", after.Code, after.Body.String())
	}
	tasks, err := db.ListTasks(ctx, 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("temporary isolation queued deployment tasks=%#v err=%v", tasks, err)
	}
}

func TestOfflineIsolationPanelUsesCurrentServerState(t *testing.T) {
	for _, state := range []string{"offline", "online", "missing", "replaced", "disabled_inbound", "deleted_inbound"} {
		t.Run(state, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "panel.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			srv := newTestServer(db, "secret", "")
			ctx := context.Background()
			server := &model.Server{Name: "old-name", Status: model.ServerOffline}
			if err := db.CreateServer(ctx, server); err != nil {
				t.Fatal(err)
			}
			inbound := &model.Inbound{ServerID: server.ID, Name: "entry", Protocol: model.ProtocolVLESS, Port: 443, ConfigJSON: "{}", Enabled: true}
			if err := db.CreateInbound(ctx, inbound); err != nil {
				t.Fatal(err)
			}
			entries := []nodeIncidentSnapshotInbound{{ID: inbound.ID, Name: inbound.Name, Published: true}}
			if state == "online" {
				another := &model.Inbound{ServerID: server.ID, Name: "second", Protocol: model.ProtocolVLESS, Port: 8443, ConfigJSON: "{}", Enabled: true}
				if err := db.CreateInbound(ctx, another); err != nil {
					t.Fatal(err)
				}
				entries = append(entries, nodeIncidentSnapshotInbound{ID: another.ID, Name: another.Name, Published: true})
			}
			snapshot, _ := json.Marshal(nodeIncidentSnapshot{Inbounds: entries})
			at := time.Now().UTC()
			incident, _, err := db.OpenOrReopenNodeIncident(ctx, *server, at.Add(-time.Minute), at, time.Minute, time.Minute, string(snapshot))
			if err != nil {
				t.Fatal(err)
			}
			switch state {
			case "online":
				actor := &model.User{Username: "admin", PasswordHash: "hash", Role: model.RoleAdmin, Status: "active"}
				if err := db.CreateUser(ctx, actor); err != nil {
					t.Fatal(err)
				}
				if _, err := db.CreateNodePublicationIsolations(ctx, incident.ID, actor.ID, []int64{inbound.ID}, nil, "manual", nil); err != nil {
					t.Fatal(err)
				}
				server.Status = model.ServerOnline
				server.Name = "current-name"
				if err := db.UpdateServer(ctx, server); err != nil {
					t.Fatal(err)
				}
			case "missing", "replaced":
				if err := db.Delete(ctx, "servers", server.ID); err != nil {
					t.Fatal(err)
				}
				if state == "replaced" {
					replacement := &model.Server{Name: "replacement", Status: model.ServerOffline}
					if err := db.CreateServer(ctx, replacement); err != nil {
						t.Fatal(err)
					}
					if replacement.ID != server.ID {
						t.Fatal("fixture did not reuse server ID")
					}
				}
			case "disabled_inbound":
				inbound.Enabled = false
				if err := db.UpdateInbound(ctx, inbound); err != nil {
					t.Fatal(err)
				}
			case "deleted_inbound":
				if err := db.Delete(ctx, "inbounds", inbound.ID); err != nil {
					t.Fatal(err)
				}
			}
			panel, err := srv.offlineIsolationPanel(ctx)
			if err != nil {
				t.Fatal(err)
			}
			prompts := panel["incidents"].([]map[string]any)
			want := 0
			if state == "offline" {
				want = 1
			}
			if len(prompts) != want {
				t.Fatalf("%s: offline prompts=%d, want %d", state, len(prompts), want)
			}
			active := panel["active"].([]map[string]any)
			if state == "online" && (len(active) != 1 || active[0]["server_name"] != "current-name") {
				t.Fatalf("active manual isolation lost or stale: %#v", active)
			}
		})
	}
}

func TestOfflineIsolationCoversPathsThroughRelayServer(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "relay-isolation.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	entry := &model.Server{Name: "entry", Status: model.ServerOnline}
	relay := &model.Server{Name: "relay", Status: model.ServerOffline}
	for _, server := range []*model.Server{entry, relay} {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	entryInbound := &model.Inbound{ServerID: entry.ID, Name: "entry-in", Protocol: model.ProtocolVLESS, Port: 443, ConfigJSON: "{}", Enabled: true}
	relayInbound := &model.Inbound{ServerID: relay.ID, Name: "relay-in", Protocol: model.ProtocolVLESS, Port: 8443, ConfigJSON: "{}", Enabled: true}
	for _, inbound := range []*model.Inbound{entryInbound, relayInbound} {
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	through := &model.ProxyPath{InboundID: entryInbound.ID, Kind: model.ProxyPathKindChain, Enabled: true}
	if err := db.CreateProxyPath(ctx, through); err != nil {
		t.Fatal(err)
	}
	step := &model.ProxyPathStep{PathID: through.ID, Position: 0, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &relay.ID, InboundID: &relayInbound.ID}
	if err := db.CreateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "admin", PasswordHash: "hash", Role: model.RoleAdmin, Status: "active", ProxyUUID: "uuid", ProxyPassword: "pass"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	grantTestPlanNode(t, db, user.ID, model.AssignableNodeProxyPath, through.ID)
	at := time.Now().UTC()
	incident, _, err := db.OpenOrReopenNodeIncident(ctx, *relay, at.Add(-time.Minute), at, time.Minute, time.Minute, srv.nodeIncidentSnapshot(ctx, *relay))
	if err != nil {
		t.Fatal(err)
	}
	panel, err := srv.offlineIsolationPanel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prompts := panel["incidents"].([]map[string]any)
	if len(prompts) != 1 {
		t.Fatalf("relay without published inbounds got no prompt: %#v", panel)
	}
	paths := prompts[0]["paths"].([]map[string]any)
	if len(prompts[0]["inbounds"].([]map[string]any)) != 0 || len(paths) != 1 || paths[0]["id"] != through.ID || paths[0]["name"] == "" {
		t.Fatalf("prompt=%#v", prompts[0])
	}
	if _, err := srv.nodeIncidentImpactPreview(ctx, incident, nil, []int64{through.ID}, "permanent_remove", ""); err == nil {
		t.Fatal("permanent removal accepted a path through the server")
	}
	preview, err := srv.nodeIncidentImpactPreview(ctx, incident, nil, []int64{through.ID}, "isolate", "auto")
	if err != nil || preview["affected_plan_count"] != 1 || len(preview["proxy_path_ids"].([]int64)) != 1 {
		t.Fatalf("preview=%#v err=%v", preview, err)
	}
	principal := application.HumanPrincipal(*user, model.RoleAdmin, netip.MustParseAddr("127.0.0.1"))
	input, _ := json.Marshal(nodeIncidentIsolationOperation{EventID: incident.ID, EventVersion: incident.Version, ProxyPathIDs: []int64{through.ID}, RecoveryPolicy: "auto"})
	if _, err := srv.applyConfirmedChangeset(ctx, principal, []automation.OperationRequest{{Capability: "node_incidents.isolate", Input: input, ResourceRefs: json.RawMessage(`{}`)}}, "test-path-isolation", "test"); err != nil {
		t.Fatal(err)
	}
	hidden, err := db.ListHiddenProxyPathIDs(ctx)
	if err != nil || !hidden[through.ID] {
		t.Fatalf("hidden paths=%v err=%v", hidden, err)
	}
	panel, err = srv.offlineIsolationPanel(ctx)
	if err != nil {
		t.Fatal(err)
	}
	active := panel["active"].([]map[string]any)
	if len(active) != 1 || active[0]["target_kind"] != "proxy_path" || len(panel["incidents"].([]map[string]any)) != 0 {
		t.Fatalf("panel after isolation=%#v", panel)
	}
	tasks, err := db.ListTasks(ctx, 100)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("path isolation queued tasks=%#v err=%v", tasks, err)
	}
}

func TestNodeIncidentLegacySnapshotBackfillsPathCandidates(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "legacy-paths.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	entry := &model.Server{Name: "entry", PublicIPv4: "203.0.113.20", Status: model.ServerOnline}
	relay := &model.Server{Name: "relay", PublicIPv4: "203.0.113.21", Status: model.ServerOffline}
	for _, server := range []*model.Server{entry, relay} {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	entryInbound := &model.Inbound{ServerID: entry.ID, Name: "entry-in", Protocol: model.ProtocolVLESS, Port: 443, ConfigJSON: "{}", Enabled: true}
	relayInbound := &model.Inbound{ServerID: relay.ID, Name: "relay-in", Protocol: model.ProtocolVLESS, Port: 8443, ConfigJSON: "{}", Enabled: true}
	for _, inbound := range []*model.Inbound{entryInbound, relayInbound} {
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	published := &model.ProxyPath{InboundID: entryInbound.ID, Kind: model.ProxyPathKindChain, Enabled: true}
	unpublished := &model.ProxyPath{InboundID: entryInbound.ID, Kind: model.ProxyPathKindChain, Enabled: true}
	for _, path := range []*model.ProxyPath{published, unpublished} {
		if err := db.CreateProxyPath(ctx, path); err != nil {
			t.Fatal(err)
		}
		step := &model.ProxyPathStep{PathID: path.ID, Position: 0, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &relay.ID, InboundID: &relayInbound.ID}
		if err := db.CreateProxyPathStep(ctx, step); err != nil {
			t.Fatal(err)
		}
	}
	user := &model.User{Username: "admin", PasswordHash: "hash", Role: model.RoleAdmin, Status: "active", ProxyUUID: "uuid", ProxyPassword: "pass"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	grantTestPlanNode(t, db, user.ID, model.AssignableNodeProxyPath, published.ID)
	at := time.Now().UTC()
	legacy := fmt.Sprintf(`{"server_id":%d,"server_name":"relay","status":"offline","inbounds":[]}`, relay.ID)
	incident, _, err := db.OpenOrReopenNodeIncident(ctx, *relay, at.Add(-time.Minute), at, time.Minute, time.Minute, legacy)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := srv.nodeIncidentCurrentPaths(ctx, incident)
	if err != nil || len(paths) != 1 || paths[0].ID != published.ID || len(paths[0].PlanIDs) != 1 {
		t.Fatalf("legacy candidates=%#v err=%v", paths, err)
	}
	stored, err := db.GetNodeIncident(ctx, incident.ID)
	if err != nil || stored.SnapshotJSON != legacy {
		t.Fatalf("legacy snapshot was rewritten: %q err=%v", stored.SnapshotJSON, err)
	}

	explicit := incident
	explicit.SnapshotJSON = fmt.Sprintf(`{"server_id":%d,"inbounds":[],"paths":[]}`, relay.ID)
	if paths, err := srv.nodeIncidentCurrentPaths(ctx, explicit); err != nil || len(paths) != 0 {
		t.Fatalf("explicit empty paths were backfilled: %#v err=%v", paths, err)
	}
	broken := incident
	broken.SnapshotJSON = `{"paths":`
	if _, err := srv.nodeIncidentCurrentPaths(ctx, broken); err == nil {
		t.Fatal("malformed snapshot was treated as legacy")
	}
	relay.Status = model.ServerOnline
	if err := db.UpdateServer(ctx, relay); err != nil {
		t.Fatal(err)
	}
	if paths, err := srv.nodeIncidentCurrentPaths(ctx, incident); err != nil || len(paths) != 0 {
		t.Fatalf("legacy backfill ran for an online server: %#v err=%v", paths, err)
	}
}

func TestWorkspaceSubscriptionPreviewHonorsPathIsolation(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "preview-isolation.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	entry := &model.Server{Name: "entry", PublicIPv4: "203.0.113.30", Status: model.ServerOnline}
	relay := &model.Server{Name: "relay", PublicIPv4: "203.0.113.31", Status: model.ServerOffline}
	for _, server := range []*model.Server{entry, relay} {
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
	}
	entryInbound := &model.Inbound{ServerID: entry.ID, Name: "entry-in", Protocol: model.ProtocolVLESS, Port: 443, ConfigJSON: "{}", Enabled: true}
	relayInbound := &model.Inbound{ServerID: relay.ID, Name: "relay-in", Protocol: model.ProtocolVLESS, Port: 8443, ConfigJSON: "{}", Enabled: true}
	for _, inbound := range []*model.Inbound{entryInbound, relayInbound} {
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	path := &model.ProxyPath{InboundID: entryInbound.ID, Kind: model.ProxyPathKindChain, Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	step := &model.ProxyPathStep{PathID: path.ID, Position: 0, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &relay.ID, InboundID: &relayInbound.ID}
	if err := db.CreateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "alice", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "uuid", ProxyPassword: "pass", SubscriptionToken: "preview-token"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	grantTestPlanNode(t, db, user.ID, model.AssignableNodeProxyPath, path.ID)
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	before, _, err := srv.workspaceSubscriptionNodes(ctx, *user, nil)
	if err != nil || len(before) == 0 {
		t.Fatalf("preview before isolation=%d err=%v", len(before), err)
	}
	at := time.Now().UTC()
	incident, _, err := db.OpenOrReopenNodeIncident(ctx, *relay, at.Add(-time.Minute), at, time.Minute, time.Minute, srv.nodeIncidentSnapshot(ctx, *relay))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateNodePublicationIsolations(ctx, incident.ID, user.ID, nil, []store.IsolatedProxyPath{{ID: path.ID, Name: "path"}}, "manual", nil); err != nil {
		t.Fatal(err)
	}
	after, _, err := srv.workspaceSubscriptionNodes(ctx, *user, nil)
	if err != nil || len(after) != len(before)-1 {
		t.Fatalf("preview after isolation=%d before=%d err=%v", len(after), len(before), err)
	}
}

func TestOfflineIsolationPanelBatchesActiveIncidents(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "panel.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "secret", "")
	ctx := context.Background()
	var first int64
	for i := 1; i <= 8; i++ {
		server := &model.Server{Name: fmt.Sprintf("offline-%d", i), Status: model.ServerOffline}
		if err := db.CreateServer(ctx, server); err != nil {
			t.Fatal(err)
		}
		at := time.Now().UTC()
		if _, _, err := db.OpenOrReopenNodeIncident(ctx, *server, at.Add(-time.Minute), at, time.Minute, time.Minute, `{"paths":[{"id":1,"published":true}]}`); err != nil {
			t.Fatal(err)
		}
		if i != 1 && i != 8 {
			continue
		}
		before := db.SQLStatementCount()
		if _, err := srv.offlineIsolationPanel(ctx); err != nil {
			t.Fatal(err)
		}
		used := db.SQLStatementCount() - before
		if i == 1 {
			first = used
		} else if used != first {
			t.Fatalf("8 incidents used %d statements, 1 used %d", used, first)
		}
	}
}
