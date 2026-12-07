package controller

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/OboardProject/oboard/internal/aiprovider"
	"github.com/OboardProject/oboard/internal/airpc"
	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/auditactivity"
	"github.com/OboardProject/oboard/internal/auditrisk"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/plugin"
	"github.com/OboardProject/oboard/internal/pluginsandbox"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func TestAuditFixesAuditAIPluginMinuteBoundaryEvaluationLag(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "minute-lag.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	enableTestAudit(t, db)
	if err := db.InitAccountActivityPipelineSchema(ctx); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{
		Name: "lag-node", AgentID: "lag-agent", AgentTokenHash: security.HashSecret("lag-token"),
		ListenIP: "0.0.0.0", Status: model.ServerOnline, ConnectionAuditEnabled: true,
		KernelCapabilities: []string{"account_activity_v1"},
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "lag-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "lag-user", PasswordHash: "unused", Role: model.RoleViewer, Status: "active", ProxyUUID: "22222222-2222-4222-8222-222222222222", ProxyPassword: "unused-password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, inbound.ID)
	sut := newTestServer(db, "lag-secret", "")

	start := time.Date(2026, 9, 20, 12, 0, 0, 0, time.UTC)
	// Record 31 minutes [12:00..12:30] so boot-start minute 12:00 rolls out of the
	// 30-minute window [12:01..12:30], and minute 12:31 just closed 1s ago (not yet reported by Agent).
	for minute := 0; minute < 31; minute++ {
		at := start.Add(time.Duration(minute) * time.Minute)
		if err := sut.recordAccountActivityExpectations(ctx, at); err != nil {
			t.Fatal(err)
		}
		report := accountActivityWireReport{
			CollectorStartedAt: start.Add(-time.Minute).UnixNano(),
			CollectorBootID:    "0123456789abcdef0123456789abcdef",
			StreamType:         "kernel",
			Sequence:           int64(minute + 1),
			MinuteUnix:         at.Unix(),
			ClockState:         "aligned",
			Complete:           true,
		}
		body, _ := json.Marshal(report)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/account-activity", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer lag-token")
		req.Header.Set("X-Agent-ID", server.AgentID)
		rr := httptest.NewRecorder()
		sut.agentAccountActivityAt(rr, req, at.Add(61*time.Second))
		if rr.Code != http.StatusOK {
			t.Fatalf("minute %d report status = %d body=%s", minute, rr.Code, rr.Body.String())
		}
		if _, err := db.ApplyPendingAccountActivity(ctx, 64, at.Add(61*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	// Minute 12:31 expectation exists, and now is 12:32:01 (minute 12:31 just closed 1s ago, not yet reported by Agent).
	if err := sut.recordAccountActivityExpectations(ctx, start.Add(31*time.Minute)); err != nil {
		t.Fatal(err)
	}
	now := start.Add(32*time.Minute + time.Second)
	if err := sut.recordAccountActivityExpectations(ctx, now); err != nil {
		t.Fatal(err)
	}
	// Also simulate a subscription pull at `now` (> evalNow) to ensure ordered replay is never violated.
	if err := db.SetAccountSubscriptionCoverage(ctx, true, now); err != nil {
		t.Fatal(err)
	}
	sourceSnap, err := sut.accountAuditSourceSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	group, err := auditactivity.SourceGroup(sourceSnap.key, user.ID, "8.8.8.8", true, sourceSnap.policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordAccountSubscriptionActivity(ctx, user.ID, auditactivity.SubscriptionObservation{
		At: now, Source: group, Representation: "mihomo", ConfigurationRevision: "rev-1",
		TokenVersion: "tok-1", SourceVersion: sourceSnap.policy.ID(),
		Success: true, IdentityTrusted: true, SourceUsable: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := sut.queueAccountActivityDirty(ctx); err != nil {
		t.Fatal(err)
	}

	evalNow := auditEvaluationTime(now)
	if _, err := sut.evaluateAccountAuditWorkAt(ctx, evalNow, now, 0); err != nil {
		t.Fatalf("evaluateAccountAuditWorkAt failed: %v", err)
	}
	page, err := db.ListAccountAuditSnapshots(ctx, store.AccountAuditQuery{UserID: user.ID, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	rows := page.Items.([]store.AccountAuditRow)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	var snap auditrisk.Snapshot
	if err := json.Unmarshal(rows[0].Snapshot, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Quality.CoverageComplete.State != auditrisk.Satisfied {
		t.Fatalf("expected satisfied coverage with minute lag, got %+v", snap.Quality.CoverageComplete)
	}
	if !snap.WindowEnd.Equal(start.Add(31 * time.Minute)) {
		t.Fatalf("WindowEnd = %v, want %v", snap.WindowEnd, start.Add(31*time.Minute))
	}
}

func TestAuditFixesAuditAIPluginDisabledAuditServerNoExpectations(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "disabled-server.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	enableTestAudit(t, db)
	if err := db.InitAccountActivityPipelineSchema(ctx); err != nil {
		t.Fatal(err)
	}
	enabledServer := &model.Server{
		Name: "audit-on", AgentID: "audit-on-agent", AgentTokenHash: security.HashSecret("tok-on"),
		ListenIP: "0.0.0.0", Status: model.ServerOnline, ConnectionAuditEnabled: true,
		KernelCapabilities: []string{"account_activity_v1"},
	}
	disabledServer := &model.Server{
		Name: "audit-off", AgentID: "audit-off-agent", AgentTokenHash: security.HashSecret("tok-off"),
		ListenIP: "0.0.0.0", Status: model.ServerOnline, ConnectionAuditEnabled: false,
		KernelCapabilities: []string{"account_activity_v1"},
	}
	if err := db.CreateServer(ctx, enabledServer); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, disabledServer); err != nil {
		t.Fatal(err)
	}
	inOn := &model.Inbound{ServerID: enabledServer.ID, Name: "in-on", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	inOff := &model.Inbound{ServerID: disabledServer.ID, Name: "in-off", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inOn); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateInbound(ctx, inOff); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "mixed-user", PasswordHash: "unused", Role: model.RoleViewer, Status: "active", ProxyUUID: "33333333-3333-4333-8333-333333333333", ProxyPassword: "unused-password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	plan := &model.SubscriptionPlan{Name: "mixed-plan", Enabled: true}
	if err := db.CreateSubscriptionPlan(ctx, plan, []model.SubscriptionPlanNode{
		{NodeType: model.AssignableNodeInbound, NodeID: inOn.ID},
		{NodeType: model.AssignableNodeInbound, NodeID: inOff.ID},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserPlanBindings(ctx, []model.UserPlanBinding{{UserID: user.ID, PlanID: plan.ID}}); err != nil {
		t.Fatal(err)
	}
	sut := newTestServer(db, "disabled-srv-secret", "")

	start := time.Date(2026, 9, 20, 14, 0, 0, 0, time.UTC)
	for minute := 0; minute < 31; minute++ {
		at := start.Add(time.Duration(minute) * time.Minute)
		if err := sut.recordAccountActivityExpectations(ctx, at); err != nil {
			t.Fatal(err)
		}
		report := accountActivityWireReport{
			CollectorStartedAt: start.Add(-time.Minute).UnixNano(),
			CollectorBootID:    "abcdef0123456789abcdef0123456789",
			StreamType:         "kernel",
			Sequence:           int64(minute + 1),
			MinuteUnix:         at.Unix(),
			ClockState:         "aligned",
			Complete:           true,
		}
		body, _ := json.Marshal(report)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/account-activity", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok-on")
		req.Header.Set("X-Agent-ID", enabledServer.AgentID)
		rr := httptest.NewRecorder()
		sut.agentAccountActivityAt(rr, req, at.Add(61*time.Second))
		if rr.Code != http.StatusOK {
			t.Fatalf("minute %d status = %d", minute, rr.Code)
		}
		if _, err := db.ApplyPendingAccountActivity(ctx, 64, at.Add(61*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := sut.queueAccountActivityDirty(ctx); err != nil {
		t.Fatal(err)
	}
	now := start.Add(31*time.Minute + time.Second)
	if _, err := sut.evaluateAccountAuditWork(ctx, now, 0); err != nil {
		t.Fatal(err)
	}
	page, err := db.ListAccountAuditSnapshots(ctx, store.AccountAuditQuery{UserID: user.ID, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	var snap auditrisk.Snapshot
	if err := json.Unmarshal(page.Items.([]store.AccountAuditRow)[0].Snapshot, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Quality.CoverageComplete.State != auditrisk.Satisfied || snap.Quality.CapabilitySupported.State != auditrisk.Satisfied {
		t.Fatalf("disabled-audit server polluted expectations: coverage=%+v capability=%+v", snap.Quality.CoverageComplete, snap.Quality.CapabilitySupported)
	}
}

func TestAuditFixesAuditAIPluginIdleSubscriptionHistoryAndExposureClamp(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "idle-sub.sqlite")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	enableTestAudit(t, db)
	if err := db.InitAccountActivityPipelineSchema(ctx); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{
		Name: "idle-node", AgentID: "idle-agent", AgentTokenHash: security.HashSecret("idle-token"),
		ListenIP: "0.0.0.0", Status: model.ServerOnline, ConnectionAuditEnabled: true,
		KernelCapabilities: []string{"account_activity_v1"},
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "idle-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "idle-user", PasswordHash: "unused", Role: model.RoleViewer, Status: "active", ProxyUUID: "44444444-4444-4444-8444-444444444444", ProxyPassword: "unused-password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, inbound.ID)
	sut := newTestServer(db, "idle-secret", "")

	start := time.Date(2026, 9, 20, 15, 0, 0, 0, time.UTC)
	now := start.Add(31*time.Minute + time.Second)
	// Continuous 7-day subscription coverage, but user has NEVER pulled a subscription.
	if err := db.SetAccountSubscriptionCoverage(ctx, true, now); err != nil {
		t.Fatal(err)
	}
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	if _, err := rawDB.ExecContext(ctx, `UPDATE account_subscription_coverage SET started_at=? WHERE id=1`, now.Add(-8*24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	// Send minute 0 (boot start), skip minute 1 (so window [1..30] has 1 uncovered minute at i=0
	// making window-wide CoverageComplete Unknown), and cover minutes 2..30 (all idle {0,0}).
	seq := int64(0)
	for minute := 0; minute < 31; minute++ {
		at := start.Add(time.Duration(minute) * time.Minute)
		if err := sut.recordAccountActivityExpectations(ctx, at); err != nil {
			t.Fatal(err)
		}
		if minute == 1 {
			continue
		}
		seq++
		report := accountActivityWireReport{
			CollectorStartedAt: start.Add(-time.Minute).UnixNano(),
			CollectorBootID:    "fedcba9876543210fedcba9876543210",
			StreamType:         "kernel",
			Sequence:           seq,
			MinuteUnix:         at.Unix(),
			ClockState:         "aligned",
			Complete:           true,
		}
		body, _ := json.Marshal(report)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/account-activity", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer idle-token")
		req.Header.Set("X-Agent-ID", server.AgentID)
		rr := httptest.NewRecorder()
		sut.agentAccountActivityAt(rr, req, at.Add(61*time.Second))
		if rr.Code != http.StatusOK {
			t.Fatalf("minute %d status = %d", minute, rr.Code)
		}
		if _, err := db.ApplyPendingAccountActivity(ctx, 64, at.Add(61*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := sut.queueAccountActivityDirty(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := sut.evaluateAccountAuditWork(ctx, now, 0); err != nil {
		t.Fatal(err)
	}
	page, err := db.ListAccountAuditSnapshots(ctx, store.AccountAuditQuery{UserID: user.ID, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	var snap auditrisk.Snapshot
	if err := json.Unmarshal(page.Items.([]store.AccountAuditRow)[0].Snapshot, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Quality.HistoryComplete.State != auditrisk.Satisfied {
		t.Fatalf("idle account HistoryComplete = %+v, want Satisfied", snap.Quality.HistoryComplete)
	}
	if snap.Exposure == nil || snap.Exposure.Lower != 0 || snap.Exposure.Upper != 0 {
		t.Fatalf("idle account Exposure = %+v, want {0, 0}", snap.Exposure)
	}
	for i := range snap.Features.Activity {
		act := snap.Features.Activity[i].Sources
		exp := snap.Features.ExposureActivity[i].Sources
		if exp.Upper > act.Upper || exp.Lower > act.Lower {
			t.Fatalf("minute %d violated ExposureActivity <= Activity: exp=%+v act=%+v", i, exp, act)
		}
		if i > 0 && (exp.Lower != 0 || exp.Upper != 0) {
			t.Fatalf("covered idle minute %d smeared ExposureActivity=%+v", i, exp)
		}
	}

	// Verify clamping also holds when subscription audit is disabled.
	if err := db.SetSetting(ctx, settingSubscriptionAuditEnabled, "false"); err != nil {
		t.Fatal(err)
	}
	sourceSnap, err := sut.accountAuditSourceSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snapDisabled, ok, err := sut.buildAccountAuditSnapshot(ctx, now, user.ID, sourceSnap)
	if err != nil || !ok {
		t.Fatalf("buildAccountAuditSnapshot(sub disabled) = %v %v", ok, err)
	}
	for i := range snapDisabled.Features.Activity {
		if snapDisabled.Features.ExposureActivity[i].Sources.Upper > snapDisabled.Features.Activity[i].Sources.Upper {
			t.Fatalf("disabled-sub minute %d violated clamp: exp=%+v act=%+v", i, snapDisabled.Features.ExposureActivity[i].Sources, snapDisabled.Features.Activity[i].Sources)
		}
	}
}

func TestAuditFixesAuditAIPluginActivityReceiverSkipsRemovedSubjects(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "receiver-skip.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	enableTestAudit(t, db)
	if err := db.InitAccountActivityPipelineSchema(ctx); err != nil {
		t.Fatal(err)
	}
	server := &model.Server{
		Name: "recv-node", AgentID: "recv-agent", AgentTokenHash: security.HashSecret("recv-token"),
		ListenIP: "0.0.0.0", Status: model.ServerOnline, ConnectionAuditEnabled: true,
		KernelCapabilities: []string{"account_activity_v1"},
	}
	otherServer := &model.Server{
		Name: "other-node", AgentID: "other-agent", AgentTokenHash: security.HashSecret("other-token"),
		ListenIP: "0.0.0.0", Status: model.ServerOnline, ConnectionAuditEnabled: true,
		KernelCapabilities: []string{"account_activity_v1"},
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, otherServer); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "recv-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	otherInbound := &model.Inbound{ServerID: otherServer.ID, Name: "other-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateInbound(ctx, otherInbound); err != nil {
		t.Fatal(err)
	}
	validUser := &model.User{Username: "recv-valid", PasswordHash: "unused", Role: model.RoleViewer, Status: "active", ProxyUUID: "55555555-5555-4555-8555-555555555555", ProxyPassword: "unused-password"}
	disabledUser := &model.User{Username: "recv-disabled", PasswordHash: "unused", Role: model.RoleViewer, Status: "disabled", ProxyUUID: "66666666-6666-4666-8666-666666666666", ProxyPassword: "unused-password"}
	unboundUser := &model.User{Username: "recv-unbound", PasswordHash: "unused", Role: model.RoleViewer, Status: "active", ProxyUUID: "77777777-7777-4777-8777-777777777777", ProxyPassword: "unused-password"}
	for _, u := range []*model.User{validUser, disabledUser, unboundUser} {
		if err := db.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	grantTestPlanInboundNode(t, db, validUser.ID, inbound.ID)
	sut := newTestServer(db, "recv-secret", "")

	minuteAt := time.Date(2026, 9, 20, 16, 0, 0, 0, time.UTC)
	if err := sut.recordAccountActivityExpectations(ctx, minuteAt); err != nil {
		t.Fatal(err)
	}
	send := func(report accountActivityWireReport) *httptest.ResponseRecorder {
		body, _ := json.Marshal(report)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/account-activity", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer recv-token")
		req.Header.Set("X-Agent-ID", server.AgentID)
		rr := httptest.NewRecorder()
		sut.agentAccountActivityAt(rr, req, minuteAt.Add(61*time.Second))
		return rr
	}
	// Mixed batch: 1 valid item + deleted inbound + deleted path + disabled user + unbound user.
	mixed := accountActivityWireReport{
		CollectorStartedAt: minuteAt.Add(-time.Minute).UnixNano(),
		CollectorBootID:    "11112222333344445555666677778888",
		StreamType:         "kernel",
		Sequence:           1,
		MinuteUnix:         minuteAt.Unix(),
		ClockState:         "aligned",
		Complete:           true,
		Items: []accountActivityWireItem{
			{UserID: validUser.ID, InboundID: inbound.ID, SourcePrefix: "8.8.4.0/24", ActivityBits: 7, UploadBytes: 4096},
			{UserID: validUser.ID, InboundID: 999999, SourcePrefix: "8.8.5.0/24", ActivityBits: 7, UploadBytes: 1024},
			{UserID: validUser.ID, InboundID: inbound.ID, PathID: 888888, SourcePrefix: "8.8.6.0/24", ActivityBits: 7, UploadBytes: 1024},
			{UserID: disabledUser.ID, InboundID: inbound.ID, SourcePrefix: "8.8.7.0/24", ActivityBits: 7, UploadBytes: 1024},
			{UserID: unboundUser.ID, InboundID: inbound.ID, SourcePrefix: "8.8.8.0/24", ActivityBits: 7, UploadBytes: 1024},
		},
	}
	rr := send(mixed)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"accepted":true`) {
		t.Fatalf("mixed batch rejected instead of skipping removed subjects: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if _, err := db.ApplyPendingAccountActivity(ctx, 64, minuteAt.Add(61*time.Second)); err != nil {
		t.Fatal(err)
	}
	sourceSnap, err := sut.accountAuditSourceSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := db.LoadAccountActivitySources(ctx, validUser.ID, minuteAt, sourceSnap.policy.ID())
	if err != nil || len(sources) != 1 {
		t.Fatalf("valid user's source lost in mixed batch: sources=%+v err=%v", sources, err)
	}

	// Genuine security boundary violation (another server's inbound) must still return 403.
	crossServer := mixed
	crossServer.Sequence = 2
	crossServer.Items = []accountActivityWireItem{
		{UserID: validUser.ID, InboundID: otherInbound.ID, SourcePrefix: "8.8.4.0/24", ActivityBits: 7, UploadBytes: 4096},
	}
	if rr := send(crossServer); rr.Code != http.StatusForbidden {
		t.Fatalf("cross-server inbound report status = %d, want 403", rr.Code)
	}
}

func TestAuditFixesAuditAIPluginPluginRunsByRefNumericAndUUID(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "plugin-ref-secret", "")
	handler := srv.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)
	adminID := int64(login["user"].(map[string]any)["id"].(float64))
	adminPrincipal := userAutomationPrincipal(t, db, adminID)

	// Enable plugin runtime via settings and create a published plugin + instance + run.
	srv.pluginWorker.recordFor("w1", pluginsandbox.IsolationStatus{Available: true, Mode: "bwrap"})
	runtimeEnabled := true
	if _, err := srv.plugins.UpdateSettings(ctx, adminPrincipal, plugin.SettingsUpdate{Enabled: &runtimeEnabled}); err != nil {
		t.Fatal(err)
	}
	manifest := json.RawMessage(`{"id":"acme.ref-test","name":"Ref Test","version":"1.0.0","description":"","runtime":"oboard-js","entry":"main.js","capabilities":[],"environment":[]}`)
	draft := plugin.DraftInput{Manifest: manifest, Source: `function main() { return { ok: true }; }`}
	inst, err := srv.plugins.CreateDraftPlugin(ctx, adminPrincipal, draft)
	if err != nil {
		t.Fatal(err)
	}
	detail, err := srv.plugins.GetInstallation(ctx, adminPrincipal, inst.ID)
	if err != nil || detail.Draft == nil {
		t.Fatalf("GetInstallation = %+v err=%v", detail, err)
	}
	if _, err := srv.plugins.Publish(ctx, adminPrincipal, inst.ID, detail.Draft.Version, draftCandidate); err != nil {
		t.Fatal(err)
	}
	instance, err := srv.plugins.CreateInstance(ctx, adminPrincipal, inst.ID, "default")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.plugins.SetGrant(ctx, adminPrincipal, instance.ID, 0, plugin.Grant{}); err != nil {
		t.Fatal(err)
	}
	if err := srv.plugins.SetInstallationEnabled(ctx, adminPrincipal, inst.ID, true); err != nil {
		t.Fatal(err)
	}
	enabled := true
	if _, err := srv.plugins.UpdateInstance(ctx, adminPrincipal, instance.ID, plugin.InstanceUpdate{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	run, err := srv.plugins.RunManually(ctx, adminPrincipal, instance.ID, "ref-run-key-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(run.UUID, "prun_") {
		t.Fatalf("unexpected run UUID: %q", run.UUID)
	}
	if err := db.AppendPluginRunLogs(ctx, run.ID, []model.PluginRunLog{{Seq: 1, Level: "info", Message: "hello-from-uuid", CreatedAt: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}

	// REST: GET /api/v1/plugin-runs/{uuid}, /{id}, /{uuid}/logs, POST /{uuid}/cancel.
	for _, ref := range []string{strconv.FormatInt(run.ID, 10), run.UUID} {
		got := request(t, handler, http.MethodGet, "/api/v1/plugin-runs/"+ref, token, nil, http.StatusOK)["data"].(map[string]any)["run"].(map[string]any)
		if got["uuid"] != run.UUID {
			t.Fatalf("REST get(%s) uuid = %v, want %s", ref, got["uuid"], run.UUID)
		}
		logsResp := request(t, handler, http.MethodGet, "/api/v1/plugin-runs/"+ref+"/logs", token, nil, http.StatusOK)["data"].(map[string]any)["logs"].([]any)
		if len(logsResp) != 1 || logsResp[0].(map[string]any)["message"] != "hello-from-uuid" {
			t.Fatalf("REST logs(%s) = %#v", ref, logsResp)
		}
	}

	// MCP queryPluginCapability: plugin_runs.get and plugin_runs.logs with UUID and numeric ID.
	for _, ref := range []string{strconv.FormatInt(run.ID, 10), run.UUID} {
		input, _ := json.Marshal(map[string]any{"run_id": ref})
		got, err := srv.queryPluginCapability(ctx, adminPrincipal, "plugin_runs.get", input)
		if err != nil {
			t.Fatalf("MCP plugin_runs.get(%s) err=%v", ref, err)
		}
		if got.(map[string]any)["run"].(model.PluginRun).UUID != run.UUID {
			t.Fatalf("MCP plugin_runs.get(%s) = %+v", ref, got)
		}
		logsGot, err := srv.queryPluginCapability(ctx, adminPrincipal, "plugin_runs.logs", input)
		if err != nil {
			t.Fatalf("MCP plugin_runs.logs(%s) err=%v", ref, err)
		}
		if len(logsGot.(map[string]any)["logs"].([]model.PluginRunLog)) != 1 {
			t.Fatalf("MCP plugin_runs.logs(%s) = %+v", ref, logsGot)
		}
	}

	// REST cancel by UUID.
	cancelled := request(t, handler, http.MethodPost, "/api/v1/plugin-runs/"+run.UUID+"/cancel", token, nil, http.StatusOK)["data"].(map[string]any)["run"].(map[string]any)
	if cancelled["uuid"] != run.UUID || cancelled["status"] != model.PluginRunCancelled {
		t.Fatalf("REST cancel(%s) = %#v", run.UUID, cancelled)
	}

	// MCP automation cancel by UUID on a second run.
	run2, err := srv.plugins.RunManually(ctx, adminPrincipal, instance.ID, "ref-run-key-2")
	if err != nil {
		t.Fatal(err)
	}
	cancelInput, _ := json.Marshal(map[string]any{"run_id": run2.UUID})
	cancelOp := automation.OperationRequest{Capability: "plugin_runs.cancel", Input: cancelInput}
	if _, err := srv.automation.ValidateDraft(ctx, adminPrincipal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{cancelOp}}); err != nil {
		t.Fatalf("automation validate plugin_runs.cancel(uuid) err=%v", err)
	}
	cs, err := srv.automation.Create(ctx, adminPrincipal, automation.CreateRequest{
		Reason: "cancel run by uuid", IdempotencyKey: "cancel-uuid-1",
		Operations: []automation.OperationRequest{cancelOp},
	})
	if err != nil {
		t.Fatalf("automation create plugin_runs.cancel(uuid) err=%v", err)
	}
	if _, err := srv.automation.Validate(ctx, adminPrincipal, cs.ID); err != nil {
		t.Fatalf("automation validate cs plugin_runs.cancel(uuid) err=%v", err)
	}
	approved, err := srv.automation.Approve(ctx, adminPrincipal, cs.ID, "ok")
	if err != nil {
		t.Fatalf("automation approve plugin_runs.cancel(uuid) err=%v", err)
	}
	if approved.Status != model.ChangesetSucceeded {
		if _, err := srv.automation.Apply(ctx, adminPrincipal, cs.ID); err != nil {
			t.Fatalf("automation apply plugin_runs.cancel(uuid) err=%v", err)
		}
	}
	cancelled2, err := srv.plugins.GetRunByRef(ctx, adminPrincipal, run2.UUID)
	if err != nil || cancelled2.Status != model.PluginRunCancelled {
		t.Fatalf("automation cancel(uuid) result = %+v err=%v", cancelled2, err)
	}

	// Invalid refs must be rejected.
	for _, bad := range []string{"0", "-5", "prun_", "prun_bad!char"} {
		if _, err := pluginRunRefPart(bad); err == nil {
			t.Fatalf("invalid run ref %q was accepted", bad)
		}
	}
}

func TestAuditFixesAuditAIPluginPluginHostHardeningAndRoutes(t *testing.T) {
	ctx := context.Background()
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "plugin-host-secret", "")
	handler := srv.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)
	adminID := int64(login["user"].(map[string]any)["id"].(float64))
	adminPrincipal := userAutomationPrincipal(t, db, adminID)

	// 1. pluginHost.HTTPDenied includes server.EntryAddress (with port / IPv6) and fails closed without caching on store error.
	node := &model.Server{
		Name: "host-ip-node", AgentID: "host-ip-agent", AgentTokenHash: security.HashSecret("tok"),
		EntryAddress: "203.0.113.55:443", PublicIPv4: "198.51.100.10", PublicIPv6: "2001:db8::10",
		ListenIP: "0.0.0.0", Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}
	host := &pluginHost{server: srv}
	if !host.HTTPDenied(ctx, netip.MustParseAddr("203.0.113.55")) {
		t.Fatal("HTTPDenied missed server.EntryAddress IP literal")
	}
	if !host.HTTPDenied(ctx, netip.MustParseAddr("198.51.100.10")) {
		t.Fatal("HTTPDenied missed server.PublicIPv4")
	}
	if host.HTTPDenied(ctx, netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("HTTPDenied falsely blocked unrelated public IP")
	}
	// Transient ListServers error must fail closed AND not advance denyUntil.
	errDB, err := store.Open(filepath.Join(t.TempDir(), "closed.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	errSrv := newTestServer(errDB, "secret", "")
	_ = errDB.Close()
	errHost := &pluginHost{server: errSrv}
	if !errHost.HTTPDenied(ctx, netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("HTTPDenied failed open on ListServers error")
	}
	if !errHost.denyUntil.IsZero() {
		t.Fatalf("HTTPDenied cached denyUntil=%v after transient ListServers error", errHost.denyUntil)
	}

	// 2. NotificationChannelExists & SendNotification enforce Enabled and active owner.
	disabledOwner := &model.User{Username: "disabled-owner", PasswordHash: "x", Role: model.RoleAdmin, Status: "disabled"}
	if err := db.CreateUser(ctx, disabledOwner); err != nil {
		t.Fatal(err)
	}
	enabledCh := &model.NotificationChannel{OwnerUserID: adminID, Name: "en", Type: "bark", Enabled: true, ConfigJSON: "{}"}
	disabledCh := &model.NotificationChannel{OwnerUserID: adminID, Name: "dis", Type: "bark", Enabled: false, ConfigJSON: "{}"}
	inactiveOwnerCh := &model.NotificationChannel{OwnerUserID: disabledOwner.ID, Name: "inact", Type: "bark", Enabled: true, ConfigJSON: "{}"}
	for _, ch := range []*model.NotificationChannel{enabledCh, disabledCh, inactiveOwnerCh} {
		if err := db.CreateNotificationChannel(ctx, ch); err != nil {
			t.Fatal(err)
		}
	}
	sentCount := 0
	srv.notificationSender = func(_ context.Context, _ model.NotificationChannel, _, _ string) error {
		sentCount++
		return nil
	}
	if !host.NotificationChannelExists(ctx, enabledCh.ID) {
		t.Fatal("enabled active-owner channel reported missing")
	}
	if host.NotificationChannelExists(ctx, disabledCh.ID) {
		t.Fatal("disabled channel reported as existing")
	}
	if host.NotificationChannelExists(ctx, inactiveOwnerCh.ID) {
		t.Fatal("inactive-owner channel reported as existing")
	}
	if err := host.SendNotification(ctx, enabledCh.ID, "hi", "body"); err != nil || sentCount != 1 {
		t.Fatalf("enabled channel send failed: err=%v count=%d", err, sentCount)
	}
	if err := host.SendNotification(ctx, disabledCh.ID, "hi", "body"); plugin.CodeOf(err) != plugin.CodeResourceDenied {
		t.Fatalf("disabled channel send err=%v, want RESOURCE_DENIED", err)
	}
	if err := host.SendNotification(ctx, inactiveOwnerCh.ID, "hi", "body"); plugin.CodeOf(err) != plugin.CodeResourceDenied {
		t.Fatalf("inactive-owner channel send err=%v, want RESOURCE_DENIED", err)
	}

	// 3. UTF-8 safe truncation in boundedAgentMessage.
	chinese := strings.Repeat("网络探测拒绝", 30)
	truncated := boundedAgentMessage(chinese)
	if len(truncated) > 200 || !utf8.ValidString(truncated) {
		t.Fatalf("boundedAgentMessage produced invalid UTF-8 or exceeded 200 bytes: len=%d valid=%v", len(truncated), utf8.ValidString(truncated))
	}

	// 4. Multi-worker pluginWorkerState isolation tracking.
	var workerState pluginWorkerState
	workerState.recordFor("worker-a", pluginsandbox.IsolationStatus{Available: true, Mode: "bwrap"})
	workerState.recordFor("worker-b", pluginsandbox.IsolationStatus{Available: false, Mode: "none", Reason: "no bwrap"})
	if ok, iso := workerState.snapshotFor("worker-a"); !ok || !iso.Available {
		t.Fatalf("worker-a snapshot = %v %+v", ok, iso)
	}
	if ok, iso := workerState.snapshotFor("worker-b"); !ok || iso.Available {
		t.Fatalf("worker-b snapshot = %v %+v", ok, iso)
	}

	// 5. HTTP route hygiene for /api/v1/plugins/{catalog,servers,users,plans}.
	for _, segment := range []string{"catalog", "servers", "users", "plans"} {
		request(t, handler, http.MethodPost, "/api/v1/plugins/"+segment, token, map[string]any{}, http.StatusMethodNotAllowed)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/plugins/"+segment+"/extra", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET /api/v1/plugins/%s/extra status = %d, want 404", segment, rr.Code)
		}
	}

	// 6. Plugin automation validators reject invalid inputs before apply.
	if _, err := srv.automation.ValidateDraft(ctx, adminPrincipal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "plugins.uninstall", Input: json.RawMessage(`{"plugin_id":"1","confirm":false}`)}}}); err == nil {
		t.Fatal("plugins.uninstall validator accepted confirm=false")
	}
	if _, err := srv.automation.ValidateDraft(ctx, adminPrincipal, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "plugin_instances.create", Input: json.RawMessage(`{"plugin_id":"bad","name":"x"}`)}}}); err == nil {
		t.Fatal("plugin_instances.create validator accepted bad plugin_id")
	}
	if _, err := srv.automation.ValidateDraft(ctx, application.Principal{}, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "plugin_instances.create", Input: json.RawMessage(`{"plugin_id":"1","name":"x"}`)}}}); err == nil {
		t.Fatal("plugin_instances.create validator accepted unauthorized principal")
	}
}

func TestAuditFixesAuditAIPluginAIProviderSSRFAndCredentialExfiltration(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ai-ssrf.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "ai-ssrf-secret", "")
	handler := srv.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	token := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)

	provider := request(t, handler, http.MethodPost, "/api/v1/ai/providers", token, map[string]any{
		"name": "OpenAI", "provider_kind": "openai", "default_model": "gpt-4o", "enabled": true,
	}, http.StatusCreated)["data"].(map[string]any)
	providerID := provider["id"].(string)
	endpoint := request(t, handler, http.MethodPost, "/api/v1/ai/providers/"+providerID+"/endpoints", token, map[string]any{
		"name": "Primary", "base_url": "https://api.openai.com/v1", "api_style": "openai_responses", "auth_mode": "bearer", "api_key": "sk-saved-secret-value",
	}, http.StatusCreated)["data"].(map[string]any)
	endpointID := endpoint["id"].(string)

	// 1. Draft changing BaseURL without supplying a new api_key must be rejected.
	attackerHTTPS := "https://attacker.example/v1"
	if _, _, err := srv.resolveAIRequestEndpoint(ctx, providerID, endpointID, "", &aiEndpointRequest{BaseURL: &attackerHTTPS}, "", "", ""); err == nil {
		t.Fatal("draft base_url override reused saved credential")
	}
	// 2. Legacy base_url override with plaintext HTTP must be rejected (even if a key is supplied).
	if _, _, err := srv.resolveAIRequestEndpoint(ctx, providerID, "", "", nil, "http://attacker.example/v1", "", "new-key"); err == nil {
		t.Fatal("legacy plaintext http:// remote base_url was accepted")
	}
	// 3. Legacy base_url override with different HTTPS host without api_key must be rejected.
	if _, _, err := srv.resolveAIRequestEndpoint(ctx, providerID, "", "", nil, "https://attacker.example/v1", "", ""); err == nil {
		t.Fatal("legacy different https base_url reused saved credential")
	}
	// 4. Legacy base_url override targeting loopback on a public (AllowPrivateNetwork=false) endpoint must be rejected.
	if _, _, err := srv.resolveAIRequestEndpoint(ctx, providerID, "", "", nil, "http://127.0.0.1:8080/v1", "", "new-key"); err == nil {
		t.Fatal("legacy loopback override bypassed AllowPrivateNetwork=false")
	}
	// 5. Same normalized BaseURL (with trailing slash) safely reuses stored credential.
	sameURL := "https://api.openai.com/v1/"
	_, sameEP, err := srv.resolveAIRequestEndpoint(ctx, providerID, endpointID, "", &aiEndpointRequest{BaseURL: &sameURL}, "", "", "")
	if err != nil || sameEP.Credential != "sk-saved-secret-value" {
		t.Fatalf("same normalized base_url failed: ep=%+v err=%v", sameEP, err)
	}
	// 6. Legacy provider without endpoints also normalizes URL and blocks credential reuse on changed BaseURL.
	encKey, err := security.EncryptSecret("ai-ssrf-secret", "ai-provider-credential:aip_legacy", "sk-legacy-secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAIProvider(ctx, &model.AIProvider{
		ID: "aip_legacy", Name: "Legacy", ProviderKind: "openai", DefaultModel: "gpt-4o",
		RoutingStrategy: "ordered_failover", Enabled: true,
		BaseURL: "https://api.openai.com/v1", Model: "gpt-4o", APIFormat: "responses", CredentialEncrypted: encKey,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.resolveAIRequestEndpoint(ctx, "aip_legacy", "", "", nil, "http://attacker.example/v1", "", ""); err == nil {
		t.Fatal("endpoint-less legacy provider accepted plaintext http:// remote URL")
	}
	if _, _, err := srv.resolveAIRequestEndpoint(ctx, "aip_legacy", "", "", nil, "https://attacker.example/v1", "", ""); err == nil {
		t.Fatal("endpoint-less legacy provider reused stored credential on different BaseURL")
	}
}

func TestAuditFixesAuditAIPluginAIRedactionDraftIsolationAndOpenRC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(filepath.Join(t.TempDir(), "ai-redaction-draft.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "ai-redact-secret", "")
	srv.aiTestTimeout = 10 * time.Second
	srv.aiModelDiscoveryTimeout = 10 * time.Second
	socketFile, err := os.CreateTemp("/tmp", "oboard-ai-audit-fix-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := socketFile.Name()
	_ = socketFile.Close()
	_ = os.Remove(socketPath)
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	if err := srv.StartAIWorkerRPC(ctx, socketPath); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, socketPath)
	workerClient := testUnixClient(socketPath)

	handler := srv.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	token := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)

	const secretKey = "sk-super-secret-leak-check-999"
	provider := request(t, handler, http.MethodPost, "/api/v1/ai/providers", token, map[string]any{
		"name": "Local", "provider_kind": "openai", "default_model": "saved-model", "enabled": true,
	}, http.StatusCreated)["data"].(map[string]any)
	providerID := provider["id"].(string)
	endpoint := request(t, handler, http.MethodPost, "/api/v1/ai/providers/"+providerID+"/endpoints", token, map[string]any{
		"name": "Primary", "base_url": "http://127.0.0.1:11434/v1", "api_style": "openai_responses",
		"auth_mode": "bearer", "api_key": secretKey, "allow_private_network": true,
	}, http.StatusCreated)["data"].(map[string]any)
	endpointID := endpoint["id"].(string)

	savedRT := aiprovider.RuntimeEndpoint{
		ID: endpointID, ProviderID: providerID, BaseURL: "http://127.0.0.1:11434/v1",
		APIStyle: aiprovider.APIStyleOpenAIResponses, AuthMode: aiprovider.AuthModeBearer,
		Headers: map[string]string{}, AllowPrivateNetwork: true,
	}
	savedDigest := aiprovider.ConfigDigest(savedRT, "saved-model")
	if err := db.UpsertAIProviderEndpointCapability(ctx, &model.AIProviderCapability{
		ProviderProfileVersion: model.AuditProviderProfileVersion, ProviderID: providerID, EndpointID: endpointID,
		APIStyle: string(aiprovider.APIStyleOpenAIResponses), Model: "saved-model", ConfigDigest: savedDigest,
		TestedAt: time.Now().UTC(), ConnectivityOK: true, AuthenticationOK: true, TextSupported: true,
		AuditReady: true, StructuredOutput: model.AuditProviderStructuredJSONSchema, OutputMode: model.AuditOutputModeStrictSchema,
		MaxVerifiedOutputTokens: 4096,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Model discovery error redacts API key.
	workerErr := make(chan error, 1)
	go func() {
		var lease airpc.ModelDiscoveryLeaseResponse
		if err := testRPCJSON(workerClient, "/v1/model-discovery/lease", airpc.ModelDiscoveryLeaseRequest{WorkerID: "w-disc"}, &lease); err != nil {
			workerErr <- err
			return
		}
		workerErr <- testRPCJSON(workerClient, "/v1/model-discovery/"+lease.Request.ID+"/fail", airpc.ModelDiscoveryFailRequest{
			WorkerID: "w-disc", Error: "upstream rejected key " + secretKey + " on /models",
		}, nil)
	}()
	discResp := request(t, handler, http.MethodPost, "/api/v1/ai/provider-models", token, map[string]any{
		"provider_id": providerID, "endpoint_id": endpointID,
	}, http.StatusBadGateway)
	if err := <-workerErr; err != nil {
		t.Fatal(err)
	}
	discRaw, _ := json.Marshal(discResp)
	if strings.Contains(string(discRaw), secretKey) || !strings.Contains(string(discRaw), "[redacted]") {
		t.Fatalf("model discovery error leaked secret or missed redaction: %s", discRaw)
	}

	// 2. Draft test run (different model) echoes key in content/error/note AND must NOT overwrite saved endpoint capability.
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	draftDigest := aiprovider.ConfigDigest(savedRT, "draft-other-model")
	go func() {
		var lease airpc.AITestLeaseResponse
		if err := testRPCJSON(workerClient, "/v1/ai-test/lease", airpc.AITestLeaseRequest{WorkerID: "w-test"}, &lease); err != nil {
			workerErr <- err
			return
		}
		workerErr <- testRPCJSON(workerClient, "/v1/ai-test/"+lease.Request.ID+"/complete", airpc.AITestCompleteRequest{
			WorkerID: "w-test", OK: true, StatusCode: 200, DurationMS: 42,
			RequestJSON:  `{"token":"` + secretKey + `"}`,
			ResponseJSON: `{"echo":"` + secretKey + `"}`,
			Content:      "echoed key " + secretKey,
			Error:        "warning for " + secretKey,
			Capability: &model.AIProviderCapability{
				ProviderProfileVersion: model.AuditProviderProfileVersion, ProviderID: providerID, EndpointID: endpointID,
				APIStyle: string(aiprovider.APIStyleOpenAIResponses), Model: "draft-other-model", ConfigDigest: draftDigest,
				TestedAt: time.Now().UTC(), ConnectivityOK: true, AuthenticationOK: true, TextSupported: true,
				AuditReady: false, StructuredOutput: model.AuditProviderStructuredNone, OutputMode: model.AuditOutputModeText,
				MaxVerifiedOutputTokens: 2048, Note: "note leaked " + secretKey, Notes: []string{"detail " + secretKey},
			},
		}, nil)
	}()
	testResp := request(t, handler, http.MethodPost, "/api/v1/ai/provider-test", token, map[string]any{
		"provider_id": providerID, "endpoint_id": endpointID, "model": "draft-other-model",
	}, http.StatusOK)
	if err := <-workerErr; err != nil {
		t.Fatal(err)
	}
	testRaw, _ := json.Marshal(testResp)
	if strings.Contains(string(testRaw), secretKey) {
		t.Fatalf("provider test response leaked secret: %s", testRaw)
	}
	if strings.Contains(logBuf.String(), secretKey) {
		t.Fatalf("provider test log leaked secret: %s", logBuf.String())
	}
	persistedProvider, err := db.GetAIProvider(ctx, providerID)
	if err != nil || len(persistedProvider.Endpoints) != 1 {
		t.Fatalf("GetAIProvider = %+v err=%v", persistedProvider, err)
	}
	persisted := persistedProvider.Endpoints[0]
	if persisted.Capability == nil || persisted.Capability.ConfigDigest != savedDigest || !persisted.Capability.AuditReady || persisted.Capability.Model != "saved-model" {
		t.Fatalf("draft test run mutated saved endpoint capability: %+v", persisted.Capability)
	}

	// 3. OpenRC deploy/openrc/oboard-ai-worker must isolate user and not source controller.env.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	openrcPath := filepath.Join(filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..")), "deploy", "openrc", "oboard-ai-worker")
	openrcBytes, err := os.ReadFile(openrcPath)
	if err != nil {
		t.Fatal(err)
	}
	openrcText := string(openrcBytes)
	if strings.Contains(openrcText, "controller.env") {
		t.Fatalf("deploy/openrc/oboard-ai-worker must not source controller.env:\n%s", openrcText)
	}
	if strings.Contains(openrcText, `command_user="oboard:oboard"`) {
		t.Fatalf("deploy/openrc/oboard-ai-worker must not run as oboard:oboard:\n%s", openrcText)
	}
	if !strings.Contains(openrcText, "OBOARD_AI_WORKER_SOCKET=/run/oboard/ai-worker/rpc.sock") {
		t.Fatalf("deploy/openrc/oboard-ai-worker missing OBOARD_AI_WORKER_SOCKET:\n%s", openrcText)
	}
}

func TestAuditFixesAuditAIPluginAIJobFailRedactsAndSweepAdvances(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(filepath.Join(t.TempDir(), "ai-job-fail-sweep.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "ai-job-secret", "")
	socketFile, err := os.CreateTemp("/tmp", "oboard-ai-job-fix-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := socketFile.Name()
	_ = socketFile.Close()
	_ = os.Remove(socketPath)
	t.Cleanup(func() { _ = os.Remove(socketPath) })
	if err := srv.StartAIWorkerRPC(ctx, socketPath); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, socketPath)
	workerClient := testUnixClient(socketPath)

	handler := srv.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	token := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)

	const jobSecret = "sk-audit-job-secret-value-888"
	provider := request(t, handler, http.MethodPost, "/api/v1/ai/providers", token, map[string]any{
		"name": "LocalJob", "base_url": "http://127.0.0.1:11434/v1", "model": "test", "api_key": jobSecret, "enabled": true,
	}, http.StatusCreated)["data"].(map[string]any)
	storedProvider, err := db.GetAIProvider(ctx, provider["id"].(string))
	if err != nil || len(storedProvider.Endpoints) != 1 {
		t.Fatalf("provider=%+v err=%v", storedProvider, err)
	}
	ep := storedProvider.Endpoints[0]
	if err := db.UpsertAIProviderEndpointCapability(ctx, &model.AIProviderCapability{
		ProviderProfileVersion: model.AuditProviderProfileVersion, ProviderID: storedProvider.ID, EndpointID: ep.ID,
		APIStyle: ep.APIStyle, Model: "test",
		ConfigDigest: aiprovider.ConfigDigest(aiprovider.RuntimeEndpoint{ID: ep.ID, BaseURL: ep.BaseURL, APIStyle: aiprovider.APIStyle(ep.APIStyle), AuthMode: ep.AuthMode}, "test"),
		TestedAt:     time.Now().UTC(), ConnectivityOK: true, AuthenticationOK: true, TextSupported: true,
		AuditReady: true, StructuredOutput: model.AuditProviderStructuredJSONSchema, OutputMode: model.AuditOutputModeStrictSchema,
		MaxVerifiedOutputTokens: 4096,
	}); err != nil {
		t.Fatal(err)
	}

	reviewResp := request(t, handler, http.MethodPost, "/api/v1/ui/audit/ai-reviews", token, map[string]any{
		"request_id":     "req-fail-redact",
		"provider_id":    storedProvider.ID,
		"scope":          map[string]any{"users": map[string]any{"mode": "all", "ids": []int64{}}, "servers": map[string]any{"mode": "all", "ids": []int64{}}},
		"evidence_types": []string{"subscription", "connection"},
		"time_range":     map[string]any{"mode": "preset", "preset": "24h"},
	}, http.StatusAccepted)["ai_audit_review"].(map[string]any)
	reviewID := reviewResp["id"].(string)

	var lease airpc.LeaseResponse
	if err := testRPCJSON(workerClient, "/v1/jobs/lease", airpc.LeaseRequest{WorkerID: "w-job"}, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.Job == nil {
		t.Fatal("expected leased audit review job")
	}
	if err := testRPCJSON(workerClient, "/v1/jobs/"+lease.Job.ID+"/fail", airpc.FailRequest{
		WorkerID:    "w-job",
		Error:       "upstream rejected bearer " + jobSecret,
		ErrorDetail: json.RawMessage(`{"message":"bad token ` + jobSecret + `"}`),
	}, nil); err != nil {
		t.Fatal(err)
	}
	failedJob, err := db.GetAuditReviewJobByID(ctx, lease.Job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(failedJob.Error, jobSecret) || !strings.Contains(failedJob.Error, "[redacted]") {
		t.Fatalf("failed job error leaked secret: %q", failedJob.Error)
	}
	if strings.Contains(string(failedJob.ErrorDetail), jobSecret) || !strings.Contains(string(failedJob.ErrorDetail), "[redacted]") {
		t.Fatalf("failed job error_detail leaked secret: %s", failedJob.ErrorDetail)
	}

	// Cancel the earlier failed review so LeaseAuditReviewJob leases stalledJob cleanly.
	if err := db.CancelAuditReview(ctx, reviewID); err != nil {
		t.Fatal(err)
	}
	// Simulate a stalled "running" review where the single stage-0 assistance job committed as succeeded without Advance.
	now := time.Now().UTC()
	stalledReview := &model.AuditReview{
		ID: "air_stalled_test", RequestID: "req-stalled", ProviderID: storedProvider.ID, RequestedBy: 1,
		Status: "queued", Scope: model.AuditReviewScope{}, EvidenceTypes: []string{store.AccountAuditAssistanceEvidence},
		WindowStartedAt: now.Add(-time.Hour), WindowEndedAt: now, SnapshotAt: now, PrivacyMode: "redacted", CreatedAt: now, UpdatedAt: now,
	}
	stalledJob := model.AuditReviewJob{
		ID: "aij_stalled_test", ReviewID: stalledReview.ID, ProviderID: storedProvider.ID,
		Stage: 0, Kind: "finding", Input: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAuditReview(ctx, stalledReview, nil, []model.AuditReviewJob{stalledJob}); err != nil {
		t.Fatal(err)
	}
	leasedStalled, _, err := db.LeaseAuditReviewJob(ctx, "w-stalled", now, time.Minute)
	if err != nil || leasedStalled == nil || leasedStalled.ID != stalledJob.ID {
		t.Fatalf("LeaseAuditReviewJob = %+v err=%v", leasedStalled, err)
	}
	if _, err := db.CompleteAuditReviewJob(ctx, "w-stalled", stalledJob.ID, json.RawMessage(`{"ok":true}`), 10, 5, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	// Next idle /v1/jobs/lease hits sql.ErrNoRows and runs sweepPendingAuditReviews, advancing the stalled review to succeeded.
	var idleLease airpc.LeaseResponse
	if err := testRPCJSON(workerClient, "/v1/jobs/lease", airpc.LeaseRequest{WorkerID: "w-sweeper"}, &idleLease); err != nil {
		t.Fatal(err)
	}
	advancedReview, err := db.GetAuditReview(ctx, stalledReview.ID)
	if err != nil {
		t.Fatal(err)
	}
	if advancedReview.Status != "succeeded" {
		t.Fatalf("stalled running review was not swept/finalized: status=%q", advancedReview.Status)
	}
}
