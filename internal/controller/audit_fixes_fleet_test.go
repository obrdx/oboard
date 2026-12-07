package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/agentlink"
	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/controllerupdate"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/core/agentpresence"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/version"
)

func TestAuditFixesFleetAgentUpdateAccountingRMWAndTimeouts(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "agent-update-audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.SetSettings(ctx, map[string]string{
		agentAutoUpdateSetting:           "false",
		agentUpdateMaxConcurrencySetting: "8",
		"controller_url":                 "https://controller.example",
	}); err != nil {
		t.Fatal(err)
	}
	oldBuild := version.AgentBuild
	version.AgentBuild = "20261207120000"
	t.Cleanup(func() { version.AgentBuild = oldBuild })

	var servers []*model.Server
	for i := 0; i < 4; i++ {
		srv := &model.Server{
			Name:       "fleet-node-" + string(rune('a'+i)),
			Status:     model.ServerOnline,
			AgentID:    "agent-" + string(rune('a'+i)),
			AgentBuild: "20261201000000",
		}
		if err := db.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
		servers = append(servers, srv)
	}
	s := newTestServer(db, "test-secret", "")
	s.stealthTransport.Store(&stealthTransport{addr: "agent.example.com:24443", pin: strings.Repeat("a", 64)})

	// 1. Manual fleet roll must NOT increment auto Attempted counter.
	manualRes := s.agentUpdates.Fill(ctx, true)
	if manualRes.Created != 4 {
		t.Fatalf("manual roll created = %d, want 4", manualRes.Created)
	}
	state, err := db.GetAgentFleetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Attempted != 0 {
		t.Fatalf("manual roll inflated auto Attempted = %d, want 0", state.Attempted)
	}

	// Complete manual tasks so auto-roll can test symmetry and stale timeouts.
	for _, srv := range servers {
		tasks, err := db.ListTasksByServer(ctx, srv.ID, 10)
		if err != nil || len(tasks) == 0 {
			t.Fatalf("expected manual task for server %d: %v", srv.ID, err)
		}
		if _, err := db.CompleteTaskChanged(ctx, tasks[0].ID, "failed", `{"error":"manual fail"}`); err != nil {
			t.Fatal(err)
		}
		s.recordAgentUpdateTaskOutcome(ctx, tasks[0], "failed", "manual fail")
	}
	state, err = db.GetAgentFleetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Attempted != 0 || state.Failed != 0 {
		t.Fatalf("manual roll outcomes mutated auto counters: %+v", state)
	}

	// 2. Auto roll increments Attempted symmetrically and stale timeout feeds failure accounting.
	if err := db.SetSetting(ctx, agentAutoUpdateSetting, "true"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateAgentFleetState(ctx, func(st *store.AgentFleetState) bool {
		st.Rolling = false
		st.ManualRollTaskFloor = nil
		return true
	}); err != nil {
		t.Fatal(err)
	}
	autoRes := s.agentUpdates.Fill(ctx, false)
	if autoRes.Created != 4 {
		t.Fatalf("auto roll created = %d, want 4", autoRes.Created)
	}
	state, err = db.GetAgentFleetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Attempted != 4 {
		t.Fatalf("auto roll Attempted = %d, want 4", state.Attempted)
	}

	// Backdate server 0's active auto task so EnqueueUniqueAgentTaskWithTimeouts times it out.
	tasks0, err := db.ListTasksByServer(ctx, servers[0].ID, 10)
	if err != nil || len(tasks0) == 0 {
		t.Fatalf("tasks0 = %#v err=%v", tasks0, err)
	}
	if err := db.SetTaskStateForTest(ctx, tasks0[0].ID, "running", time.Now().UTC().Add(-20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, existing, err := s.enqueueCoordinatorAgentUpdateWithVersion(ctx, servers[0], model.AgentUpdateRequest{Source: "panel"}, time.Now().Unix()); err != nil || existing {
		t.Fatalf("expected replacement after stale timeout: existing=%v err=%v", existing, err)
	}
	state, err = db.GetAgentFleetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Failed != 1 {
		t.Fatalf("stale timed-out auto update did not feed Failed counter: %+v", state)
	}

	// 3. Concurrent noteAgentUpdateOutcome + setAgentFleetPaused must not lose Paused or counters.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			s.noteAgentUpdateOutcome(ctx, servers[1].ID, "succeeded", "", version.AgentBuild)
		}
	}()
	go func() {
		defer wg.Done()
		if _, err := s.setAgentFleetPaused(ctx, true, "operator pause"); err != nil {
			t.Errorf("setAgentFleetPaused: %v", err)
		}
	}()
	wg.Wait()
	state, err = db.GetAgentFleetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Paused || state.Succeeded != 10 {
		t.Fatalf("concurrent RMW lost update: %+v", state)
	}

	// 4. expireStuckAgentUpdateRestartsBefore must be idempotent via CompleteTaskChanged.
	// Complete any older active task on servers[2] first so stuckTask can be queued cleanly.
	tasks2, _ := db.ListTasksByServer(ctx, servers[2].ID, 10)
	for _, item := range tasks2 {
		if item.Status == "pending" || item.Status == "running" {
			_, _ = db.CompleteTaskChanged(ctx, item.ID, "failed", `{}`)
		}
	}
	stuckTask, err := s.queueAgentTask(ctx, servers[2].ID, model.AgentTaskTypeUpdateAgent, model.UpdateAgentTaskPayload{ExpectedBuild: version.AgentBuild, AutoUpdate: true}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.NextTask(ctx, servers[2].ID); err != nil {
		t.Fatal(err)
	}
	if held, err := s.holdAgentUpdateForRestart(ctx, stuckTask, "succeeded", `{"installed":true}`); err != nil || !held {
		t.Fatalf("holdAgentUpdateForRestart held=%v err=%v", held, err)
	}
	beforeFailed := state.Failed
	s.expireStuckAgentUpdateRestartsBefore(ctx, time.Now().Add(time.Minute))
	s.expireStuckAgentUpdateRestartsBefore(ctx, time.Now().Add(time.Minute))
	state, err = db.GetAgentFleetState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Failed != beforeFailed+1 {
		t.Fatalf("expected exactly +1 failure from stuck restart expiry, got %d -> %d", beforeFailed, state.Failed)
	}
}

func TestAuditFixesFleetTransparentOfflineIsolationAndDirectDeploySync(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "reconciler-audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")

	// Create two servers in a transparent-forward group: entry online, exit offline.
	srvOnline := &model.Server{Name: "entry-online", EntryAddress: "203.0.113.10", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "agent-online"}
	srvOffline := &model.Server{Name: "exit-offline", EntryAddress: "203.0.113.11", PublicIPv4: "203.0.113.11", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOffline, AgentID: "agent-offline"}
	if err := db.CreateServer(ctx, srvOnline); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, srvOffline); err != nil {
		t.Fatal(err)
	}
	// Mark online server as live on control channel so agentHealthView considers it DispatchReady.
	s.registerAgentLive(srvOnline.ID, make(chan any, 1))
	rootIn := &model.Inbound{ServerID: srvOnline.ID, Name: "root", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, rootIn); err != nil {
		t.Fatal(err)
	}
	path := &model.ProxyPath{InboundID: rootIn.ID, Kind: model.ProxyPathKindChain, NameMode: model.ProxyPathNameAuto, ExitRegionMode: "auto", Secret: "sec-1", Enabled: true}
	if err := db.CreateProxyPath(ctx, path); err != nil {
		t.Fatal(err)
	}
	exitID := srvOffline.ID
	step := &model.ProxyPathStep{PathID: path.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportPortForward, ProcessingRole: true, ServerID: &exitID, ConfigJSON: `{}`}
	if err := db.CreateProxyPathStep(ctx, step); err != nil {
		t.Fatal(err)
	}
	rev, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.MarkConfigurationSyncPending(ctx, rev, []int64{srvOnline.ID, srvOffline.ID}); err != nil {
		t.Fatal(err)
	}

	s.reconcileConfiguration(ctx)

	// Offline transparent-group peer must NOT have an apply_deployment task queued.
	for _, srvID := range []int64{srvOnline.ID, srvOffline.ID} {
		tasks, err := db.ListTasksByServer(ctx, srvID, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, task := range tasks {
			if task.Type == model.AgentTaskTypeApplyDeployment {
				t.Fatalf("transparent group with offline peer queued apply_deployment for server %d: %+v", srvID, task)
			}
		}
		syncState, err := db.ConfigurationSyncState(ctx, srvID)
		if err != nil {
			t.Fatal(err)
		}
		if syncState.State != "pending" || (syncState.TriggerReason != store.ConfigurationSyncTriggerBlockedOffline && syncState.TriggerReason != agentpresence.DispatchBlockedChannel) {
			t.Fatalf("server %d sync state = %+v, want pending/blocked_offline or blocked_channel", srvID, syncState)
		}
	}

	// Test recordDirectDeploymentQueued prevents spurious agent_drift on heartbeat.
	standalone := &model.Server{Name: "standalone", EntryAddress: "203.0.113.12", PublicIPv4: "203.0.113.12", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "agent-standalone"}
	if err := db.CreateServer(ctx, standalone); err != nil {
		t.Fatal(err)
	}
	rev, _ = db.ConfigurationRevision(ctx)
	_, _ = db.MarkConfigurationSyncPending(ctx, rev, []int64{standalone.ID})
	directTask := model.AgentTask{
		ID:            999,
		ServerID:      standalone.ID,
		Type:          model.AgentTaskTypeApplyDeployment,
		PayloadJSON:   `{"version":42}`,
		ConfigVersion: 42,
		Status:        "pending",
	}
	s.recordDirectDeploymentQueued(ctx, []model.AgentTask{directTask}, 42)
	syncState, err := db.ConfigurationSyncState(ctx, standalone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if syncState.LastConfigVersion != 42 || syncState.State != "queued" {
		t.Fatalf("recordDirectDeploymentQueued did not update sync state: %+v", syncState)
	}
	// Agent reports applied version 42 + matching digest -> settles to synced without drift.
	s.reconcileAgentAppliedState(ctx, standalone.ID, model.HealthReport{
		AppliedConfigVersion: 42,
		AppliedConfigDigest:  configurationTaskPayloadDigest(directTask),
	})
	syncState, err = db.ConfigurationSyncState(ctx, standalone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if syncState.State != "synced" || syncState.TriggerReason == store.ConfigurationSyncTriggerAgentDrift {
		t.Fatalf("expected clean synced state after direct deploy heartbeat, got %+v", syncState)
	}

	// Test reconcileConfigurationAroundDuplicateDirectPaths only deploys changed servers (not deferred/noop)
	// and uses MarkConfigurationSyncDeploymentQueued so delivery policy processing_revision advances.
	dupSrv := &model.Server{Name: "dup-srv", EntryAddress: "203.0.113.13", PublicIPv4: "203.0.113.13", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "agent-dup"}
	okSrv := &model.Server{Name: "ok-srv", EntryAddress: "203.0.113.14", PublicIPv4: "203.0.113.14", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "agent-ok"}
	offSrv := &model.Server{Name: "off-srv", EntryAddress: "203.0.113.15", PublicIPv4: "203.0.113.15", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOffline, AgentID: "agent-off"}
	for _, srv := range []*model.Server{dupSrv, okSrv, offSrv} {
		if err := db.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
	}
	s.registerAgentLive(dupSrv.ID, make(chan any, 1))
	s.registerAgentLive(okSrv.ID, make(chan any, 1))
	dupIn := &model.Inbound{ServerID: dupSrv.ID, Name: "dup-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 5443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, dupIn); err != nil {
		t.Fatal(err)
	}
	// Create two duplicate direct paths on the same inbound so BuildProxyPathPlans fails and triggers isolation.
	for _, sec := range []string{"dup-sec-1", "dup-sec-2"} {
		if err := db.CreateProxyPath(ctx, &model.ProxyPath{InboundID: dupIn.ID, Kind: model.ProxyPathKindDirect, NameMode: model.ProxyPathNameAuto, ExitRegionMode: "auto", Secret: sec, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	okIn := &model.Inbound{ServerID: okSrv.ID, Name: "ok-in", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 6443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, okIn); err != nil {
		t.Fatal(err)
	}
	rev, _ = db.ConfigurationRevision(ctx)
	if _, err := db.MarkConfigurationSyncPending(ctx, rev, []int64{dupSrv.ID, okSrv.ID, offSrv.ID}); err != nil {
		t.Fatal(err)
	}
	s.reconcileConfiguration(ctx)

	// dupSrv should be marked preparation-failed, okSrv should be queued, and offSrv must NOT have any deployment task!
	dupState, _ := db.ConfigurationSyncState(ctx, dupSrv.ID)
	okState, _ := db.ConfigurationSyncState(ctx, okSrv.ID)
	offTasks, _ := db.ListTasksByServer(ctx, offSrv.ID, 10)
	if dupState.State != "failed" {
		t.Fatalf("dupSrv state = %+v, want failed", dupState)
	}
	if okState.State != "queued" || okState.LastConfigVersion == 0 {
		t.Fatalf("okSrv state = %+v, want queued with version > 0", okState)
	}
	if len(offTasks) != 0 {
		t.Fatalf("reconcileConfigurationAroundDuplicateDirectPaths deployed deferred offline server: %+v", offTasks)
	}
}

func TestAuditFixesFleetConfigComparisonMTUDetection(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mtu-comparison.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")
	srv := &model.Server{
		Name: "mtu-node", EntryAddress: "203.0.113.20", PublicIPv4: "203.0.113.20",
		ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only,
		PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline,
		MTUMode: model.MTUModeApply, MTUValue: 1400, MTUProbeHost: "1.1.1.1", MTUProbePort: 443, MTUOverheadBytes: 80,
	}
	if err := db.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	data, err := db.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current, err := s.currentDeploymentProjection(ctx, *srv, data, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if current.MTU == "" {
		t.Fatal("expected non-empty current.MTU when MTU action is pending")
	}
	// Previous deployment had no MTUDetection (e.g., MTUMode was disabled).
	lastDisabled := lastDeploymentProjection(model.DeploymentTaskPayload{
		Config: model.ApplyCoreConfigTaskPayload{Config: `{}`},
	}, `{}`, *srv)
	// Align non-MTU digests to isolate MTU comparison.
	lastDisabled.DataPlane = current.DataPlane
	lastDisabled.Assets = current.Assets
	lastDisabled.PortForwards = current.PortForwards
	lastDisabled.Tunnels = current.Tunnels
	lastDisabled.SSH = current.SSH
	lastDisabled.DNS = current.DNS
	if current.topologyEqual(lastDisabled) {
		t.Fatal("MTU mode change from disabled to apply was falsely treated as topologyEqual")
	}
	// Matching in-flight MTU plan should be equal.
	plan := mtuPlanFromServer(1, *srv, srv.MTUMode)
	lastSame := lastDeploymentProjection(model.DeploymentTaskPayload{
		Config:       model.ApplyCoreConfigTaskPayload{Config: `{}`},
		MTUDetection: &plan,
	}, `{}`, *srv)
	lastSame.DataPlane = current.DataPlane
	lastSame.Assets = current.Assets
	lastSame.PortForwards = current.PortForwards
	lastSame.Tunnels = current.Tunnels
	lastSame.SSH = current.SSH
	lastSame.DNS = current.DNS
	if !current.topologyEqual(lastSame) {
		t.Fatal("matching pending MTU plan should be topologyEqual")
	}
	// Once Agent reports AppliedMTU=1400, current has no pending MTU work and equals lastSame.
	if err := db.AddMTUDetectionResult(ctx, model.MTUDetectionResult{
		ServerID: srv.ID, Mode: model.MTUModeApply, TargetHost: plan.TargetHost, TargetPort: plan.TargetPort,
		RecommendedMTU: 1400, AppliedMTU: 1400, ResultJSON: `{"overhead_bytes":80,"desired_mtu":1400}`,
	}); err != nil {
		t.Fatal(err)
	}
	settled, err := s.currentDeploymentProjection(ctx, *srv, data, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if settled.MTU != "" {
		t.Fatalf("settled MTU should be empty, got %q", settled.MTU)
	}
	if !settled.topologyEqual(lastSame) {
		t.Fatal("settled MTU projection should match previous deployment without spurious redeploy")
	}
}

type fakeAgentCloser struct {
	mu     sync.Mutex
	closed bool
}

func (f *fakeAgentCloser) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeAgentCloser) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func TestAuditFixesFleetAgentLinkEvictionDownloadAuthIOErrorAndHello(t *testing.T) {
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "agentlink-audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", filepath.Join(root, "web", "dist"))

	// 1. evictAgentSessions closes registered non-websocket (AgentLink) sessions.
	closer := &fakeAgentCloser{}
	s.registerAgentSession(77, "agent-77", closer)
	s.evictAgentSessions(77)
	if !closer.isClosed() {
		t.Fatal("evictAgentSessions did not close registered AgentLink session")
	}
	s.unregisterAgentSession(77, closer)

	// 2. handleAuthenticatedStealthDownloadRequest rejects revoked token / replaced server.
	downloads := filepath.Join(root, "downloads")
	if err := os.MkdirAll(downloads, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(downloads, "release-manifest.json"), []byte("manifest-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &model.Server{Name: "dl-node", AgentID: "agent-dl", AgentTokenHash: security.HashSecret("tok-1"), Status: model.ServerOnline}
	if err := db.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	reqBody, _ := json.Marshal(map[string]any{"stream": "release-manifest.json", "offset": 0, "length": 1024})
	okResp := s.handleAuthenticatedStealthDownloadRequest(srv, &agentlink.RequestFrame{ID: 1, Path: "/download", Body: reqBody})
	if okResp.Status != 200 {
		t.Fatalf("authorized download failed: %+v", okResp)
	}
	revokedSnapshot := *srv
	revokedSnapshot.AgentTokenHash = security.HashSecret("tok-old")
	deniedResp := s.handleAuthenticatedStealthDownloadRequest(&revokedSnapshot, &agentlink.RequestFrame{ID: 2, Path: "/download", Body: reqBody})
	if deniedResp.Status == 200 {
		t.Fatalf("revoked token was allowed to download: %+v", deniedResp)
	}

	// 3. handleStealthDownloadRequest must NOT mask non-EOF read error as 200 null EOF.
	// Create a directory with an allowlisted artifact name so Read returns EISDIR.
	if err := os.Mkdir(filepath.Join(downloads, "release-manifest.json.sig"), 0o700); err != nil {
		t.Fatal(err)
	}
	dirReqBody, _ := json.Marshal(map[string]any{"stream": "release-manifest.json.sig", "offset": 0, "length": 64})
	ioErrResp := s.handleStealthDownloadRequest(&agentlink.RequestFrame{ID: 3, Path: "/download", Body: dirReqBody})
	if ioErrResp.Status != 500 {
		t.Fatalf("non-EOF read error was masked: status=%d body=%s err=%s", ioErrResp.Status, string(ioErrResp.Body), ioErrResp.Error)
	}

	// 4. Full AgentLink session hello includes audit_collection AND closes cleanly on evictAgentSessions.
	cert, pin, err := agentlink.GenerateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	alSrv := agentlink.NewServer(agentlink.ServerConfig{Addr: "127.0.0.1:0", Certificate: cert})
	ln, err := alSrv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		_ = alSrv.Serve(ln, func(session *agentlink.Session) {
			s.handleStealthConnection(session)
		})
	}()
	defer alSrv.Close()

	clientSession, err := agentlink.Dial(ctx, agentlink.ClientConfig{
		Address:    ln.Addr().String(),
		CertSHA256: pin,
		AgentID:    "agent-dl",
		Token:      "tok-1",
		Purpose:    "control",
	})
	if err != nil {
		t.Fatalf("agentlink.Dial: %v", err)
	}
	helloCh := make(chan map[string]json.RawMessage, 1)
	go func() {
		_ = clientSession.Run(func(msg map[string]json.RawMessage) error {
			select {
			case helloCh <- msg:
			default:
			}
			return nil
		}, nil)
	}()
	select {
	case hello := <-helloCh:
		if _, ok := hello["audit_collection"]; !ok {
			t.Fatalf("AgentLink initial hello missing audit_collection: %v", hello)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for AgentLink hello")
	}
	// Evicting sessions on controller side must close the active AgentLink session immediately.
	s.evictAgentSessions(srv.ID)
	select {
	case <-clientSession.Closed():
	case <-time.After(3 * time.Second):
		t.Fatal("AgentLink session was not closed by evictAgentSessions")
	}
}

func TestAuditFixesFleetControllerUpdateFixes(t *testing.T) {
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "controller-update-audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	app := newTestServer(db, "test-secret", "")
	app.controllerBackupDir = filepath.Join(root, "backups")
	configureTestControllerBackup(t, app, db, filepath.Join(root, "controller-update-audit.sqlite"), "test-secret")

	// 1. Pre-update .obk backup is recognized by isControllerUpdateBackupPath and deleted when retention=0.
	backupPath, err := app.createControllerBackup(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(backupPath, ".obk") {
		t.Fatalf("expected .obk pre-update backup, got %s", backupPath)
	}
	if !app.isControllerUpdateBackupPath(backupPath) {
		t.Fatalf("isControllerUpdateBackupPath rejected pre_update .obk backup: %s", backupPath)
	}
	if err := app.recordControllerUpdateBackup(ctx, backupPath, "20261207999999"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(ctx, controllerUpdateBackupRetentionSetting, "0"); err != nil {
		t.Fatal(err)
	}
	settings, _ := db.ListSettings(ctx)
	app.removeSuccessfulControllerUpdateBackup(ctx, settings, controllerupdate.Status{Current: controllerupdate.BuildInfo{Build: "20261207999999"}})
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf(".obk pre-update backup was not deleted when retention=0: %v", err)
	}
	settings, _ = db.ListSettings(ctx)
	if settings[controllerBackupSetting] != "" || settings[controllerBackupTargetBuildSetting] != "" {
		t.Fatalf("backup settings not cleared after retention=0 cleanup: path=%q target=%q", settings[controllerBackupSetting], settings[controllerBackupTargetBuildSetting])
	}

	// 2. Progress operation includes percentage even when only Percent or TotalPages is set.
	op := controllerUpdateOperationFromRun(
		&store.ControllerUpdateRun{Phase: store.ControllerUpdatePhaseBackingUp, TargetBuild: "b2", BackupSizeBytes: 1234},
		&store.BackupProgress{TotalPages: 100, RemainingPages: 40, CompletedPages: 60, Percent: 60},
		true,
	)
	if op == nil || op.ProgressPercent != 60 || op.Backup == nil || op.Backup.TotalPages != 100 {
		t.Fatalf("backup progress missing: %+v", op)
	}

	// 3. parseIntString rejects trailing garbage.
	if _, err := parseIntString("3abc"); err == nil {
		t.Fatal("parseIntString accepted trailing garbage")
	}
	if n, err := parseIntString(" 7 "); err != nil || n != 7 {
		t.Fatalf("parseIntString(7) = %d err=%v", n, err)
	}

	// 4. syncControllerUpdateRunTarget updates target build/version from updater status.
	run := &store.ControllerUpdateRun{TargetBuild: "old-cached", TargetVersion: "v1"}
	if !syncControllerUpdateRunTarget(run, controllerupdate.Status{Available: controllerupdate.BuildInfo{Build: "new-build", Version: "v2"}}) {
		t.Fatal("syncControllerUpdateRunTarget did not detect change")
	}
	if run.TargetBuild != "new-build" || run.TargetVersion != "v2" {
		t.Fatalf("run target not synced: %+v", run)
	}

	// 5. isControllerUpdateRunStaleOnStartup does NOT fail a run already on version.Build when updater transiently errors.
	onTargetRun := &store.ControllerUpdateRun{
		Phase:       store.ControllerUpdatePhaseDownloading,
		TargetBuild: version.Build,
		UpdatedAt:   time.Now().UTC(),
	}
	if app.isControllerUpdateRunStaleOnStartup(onTargetRun, time.Now().UTC(), controllerupdate.Status{}, errors.New("dial unix: connection refused")) {
		t.Fatal("run already on version.Build was wrongly marked stale while updater transiently unavailable")
	}

	// 6. Auto-update wires setControllerUpdateCancel so cancelControllerUpdate aborts cleanly without overwriting DB to installing.
	socketDir, err := os.MkdirTemp("/tmp", "obu-autocancel-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "updater.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	prepareStarted := make(chan struct{})
	prepareCancelled := make(chan struct{})
	updaterSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := controllerupdate.Status{
			Channel:         "dev",
			State:           "available",
			UpdateAvailable: true,
			Available:       controllerupdate.BuildInfo{Version: "dev-auto", Build: "20261207888888"},
		}
		switch r.URL.Path {
		case "/v1/prepare":
			close(prepareStarted)
			<-r.Context().Done()
			close(prepareCancelled)
			return
		case "/v1/cancel":
			status.State = "cancelled"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
	})}
	go func() { _ = updaterSrv.Serve(ln) }()
	t.Cleanup(func() { _ = updaterSrv.Close() })
	app.controllerUpdater = controllerupdate.NewClient(socketPath)

	autoDone := make(chan struct{})
	go func() {
		defer close(autoDone)
		app.installScheduledControllerUpdate(ctx, controllerupdate.Status{
			Channel:         "dev",
			UpdateAvailable: true,
			Available:       controllerupdate.BuildInfo{Version: "dev-auto", Build: "20261207888888"},
		})
	}()
	select {
	case <-prepareStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for auto-update prepare")
	}
	if _, _, err := app.cancelControllerUpdate(ctx); err != nil {
		t.Fatalf("cancelControllerUpdate: %v", err)
	}
	select {
	case <-prepareCancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("auto-update Prepare context was not cancelled")
	}
	select {
	case <-autoDone:
	case <-time.After(3 * time.Second):
		t.Fatal("auto-update goroutine did not exit after cancel")
	}
	latest, err := db.LatestControllerUpdateRun(ctx)
	if err != nil || latest == nil || latest.Phase != store.ControllerUpdatePhaseCancelled {
		t.Fatalf("auto-update run after cancel = %+v err=%v, want cancelled", latest, err)
	}
}

func TestAuditFixesFleetServerDeletionExpiryPowerShellAndDSCP(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "lifecycle-audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")

	// 1. forgetServerRuntimeState forgets syncLanes and does NOT delete serverDeletionLocks while held.
	lock := s.serverDeletionLock(42)
	s.syncLanes.recordProbe(42, &model.LatencyProbeAppliedSnapshot{PlanVersion: 5, PlanDigest: "abc"})
	s.syncLanes.allowUsersAutoResync(42, time.Now().UTC())
	s.forgetServerRuntimeState(42)
	if snap := s.syncLanes.probeSnapshot(); len(snap) != 0 {
		t.Fatalf("syncLanes.probe was not forgotten: %+v", snap)
	}
	if same := s.serverDeletionLock(42); same != lock {
		t.Fatal("forgetServerRuntimeState deleted serverDeletionLocks entry while held")
	}

	// 2. server_expiry anchor-drift and DST boundary fixes.
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// Anchor drift: Jan 31 + monthly across Feb when today is Mar 15 must land on Mar 31, NOT Mar 28.
	jan31 := time.Date(2026, 1, 31, 0, 0, 0, 0, ny)
	mar15 := time.Date(2026, 3, 15, 0, 0, 0, 0, ny)
	renewed := nextRenewalDate(jan31, model.ServerRenewalCycleMonthly, ny, mar15)
	if renewed.Year() != 2026 || renewed.Month() != 3 || renewed.Day() != 31 {
		t.Fatalf("nextRenewalDate drifted from Jan 31: got %s, want 2026-03-31", renewed.Format("2006-01-02"))
	}
	// DST spring-forward: 2026-03-04 EST -> 2026-03-11 EDT is 167h, must still be 7 calendar days.
	mar04 := time.Date(2026, 3, 4, 0, 0, 0, 0, ny)
	mar11 := time.Date(2026, 3, 11, 0, 0, 0, 0, ny)
	if days := calendarDaysBetween(mar04, mar11); days != 7 {
		t.Fatalf("spring-forward DST calendarDaysBetween = %d, want 7", days)
	}
	// Expired yesterday across spring-forward (23h): must be -1, NOT 0 ("今天到期").
	mar08 := time.Date(2026, 3, 8, 0, 0, 0, 0, ny)
	mar09 := time.Date(2026, 3, 9, 0, 0, 0, 0, ny)
	if days := calendarDaysBetween(mar09, mar08); days != -1 {
		t.Fatalf("post-expiry DST calendarDaysBetween = %d, want -1", days)
	}

	// 3. HEAD /install/agent.ps1 returns 412 when AgentLink is inactive, 200 when active.
	if err := db.SetSetting(ctx, "controller_url", "https://controller.example"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.agentInstallPowerShell(rec, httptest.NewRequest(http.MethodHead, "/install/agent.ps1", nil))
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("HEAD /install/agent.ps1 without AgentLink status = %d, want 412", rec.Code)
	}
	s.stealthTransport.Store(&stealthTransport{addr: "agent.example.com:24443", pin: strings.Repeat("a", 64)})
	rec2 := httptest.NewRecorder()
	s.agentInstallPowerShell(rec2, httptest.NewRequest(http.MethodHead, "/install/agent.ps1", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("HEAD /install/agent.ps1 with AgentLink status = %d, want 200", rec2.Code)
	}

	// 4. servers.proxy_dscp.update triggers immediate reconcile when persisted report proves readiness.
	dscpNode := &model.Server{Name: "dscp-imm", AgentID: "agent-dscp-imm", Status: model.ServerOnline, KernelCapabilities: []string{model.ProxyDSCPCapability, model.ProxyDSCPKernelCapability}}
	if err := db.CreateServer(ctx, dscpNode); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveProxyDSCPReport(ctx, *dscpNode, model.ProxyDSCPReport{State: "disabled", Value: 46}); err != nil {
		t.Fatal(err)
	}
	enableTrue := true
	if _, err := db.SetServerProxyDSCP(ctx, *dscpNode, &enableTrue, false); err != nil {
		t.Fatal(err)
	}
	s.reconcileProxyDSCP(ctx, dscpNode, nil)
	dscpTasks, err := db.ListTasksByServer(ctx, dscpNode.ID, 10)
	if err != nil || len(dscpTasks) != 1 || dscpTasks[0].Type != model.AgentTaskTypeProxyDSCP {
		t.Fatalf("expected immediate DSCP task on reconcile with persisted ready report: tasks=%+v err=%v", dscpTasks, err)
	}

	// 5. servers.agent_policy.set has a RevisionResolver enforcing server instance revision.
	admin := &model.User{Username: "admin-pol", PasswordHash: "x", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111199", ProxyPassword: "x"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	polNode := &model.Server{Name: "pol-node", AgentID: "agent-pol", Status: model.ServerOnline, KernelCapabilities: []string{model.AgentCapabilityLocalPolicyRemote}}
	if err := db.CreateServer(ctx, polNode); err != nil {
		t.Fatal(err)
	}
	s.registerAgentLive(polNode.ID, make(chan any, 1))
	polPrincipal := userAutomationPrincipal(t, db, admin.ID)
	allowFalse := false
	polInput, _ := json.Marshal(agentPolicySetOperation{ServerID: polNode.ID, Feature: model.LocalPolicyFeaturePlugins, Allow: &allowFalse})
	draft, err := s.automation.ValidateDraft(ctx, polPrincipal, automation.DraftValidationRequest{
		Operations: []automation.OperationRequest{{Capability: agentPolicySetCapability, Input: polInput, ResourceRefs: json.RawMessage(`{}`)}},
	})
	if err != nil {
		t.Fatalf("ValidateDraft for agent_policy.set failed: %v", err)
	}
	expectedRevKey := "server:" + strconv.FormatInt(polNode.ID, 10)
	if draft.ExpectedRevisions[expectedRevKey] == "" {
		t.Fatalf("agent_policy.set missing RevisionResolver entry %q: %+v", expectedRevKey, draft.ExpectedRevisions)
	}
}

func TestAuditFixesFleetTopologyDetachBoundaryOProtoFamilySplitReuseRuleSetsAndAnyTLS(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "topology-audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	s := newTestServer(db, "test-secret", "")

	// Setup 3 servers: S1, S2, S3
	srv1 := &model.Server{Name: "S1", EntryAddress: "203.0.113.31", PublicIPv4: "203.0.113.31", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "a1", KernelCapabilities: []string{"family_selector_v1"}}
	srv2 := &model.Server{Name: "S2", EntryAddress: "203.0.113.32", PublicIPv4: "203.0.113.32", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "a2", KernelCapabilities: []string{"family_selector_v1"}}
	srv3 := &model.Server{Name: "S3", EntryAddress: "203.0.113.33", PublicIPv4: "203.0.113.33", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline, AgentID: "a3", KernelCapabilities: []string{"family_selector_v1"}}
	for _, srv := range []*model.Server{srv1, srv2, srv3} {
		if err := db.CreateServer(ctx, srv); err != nil {
			t.Fatal(err)
		}
	}
	in1 := &model.Inbound{ServerID: srv1.ID, Name: "in1", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 443, ConfigJSON: `{}`, Enabled: true}
	in2 := &model.Inbound{ServerID: srv2.ID, Name: "in2", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 8443, ConfigJSON: `{}`, Enabled: true}
	for _, in := range []*model.Inbound{in1, in2} {
		if err := db.CreateInbound(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	p1 := &model.ProxyPath{
		InboundID: in1.ID, Kind: model.ProxyPathKindChain,
		NameMode: model.ProxyPathNameCustom, NameTemplate: []model.ProxyPathNamePart{{Kind: model.ProxyPathNameLiteral, Value: "CustomPath"}},
		ExitRegionMode: "manual", ExitRegionCode: "SG", Secret: "path-sec", Enabled: true,
	}
	if err := db.CreateProxyPath(ctx, p1); err != nil {
		t.Fatal(err)
	}
	s2ID, s3ID := srv2.ID, srv3.ID
	in2ID := in2.ID
	st1 := &model.ProxyPathStep{PathID: p1.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &s2ID, InboundID: &in2ID, ConfigJSON: `{}`}
	st2 := &model.ProxyPathStep{PathID: p1.ID, Position: 2, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &s3ID, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}
	for _, st := range []*model.ProxyPathStep{st1, st2} {
		if err := db.CreateProxyPathStep(ctx, st); err != nil {
			t.Fatal(err)
		}
	}

	// 1. topology.detach boundary check rejects unauthorized target inbound server & affected hop server.
	restricted := application.Principal{
		ID:             "restricted-op",
		Role:           model.RoleAdmin,
		ResourceFilter: json.RawMessage(`{"servers":{"mode":"selected","ids":[` + strconv.FormatInt(srv1.ID, 10) + `]}}`),
	}
	detachInput, _ := json.Marshal(topologyDetachRequest{
		RootServerID: srv1.ID, TargetType: topologyTargetInbound, TargetID: in2.ID, Confirm: true,
	})
	if _, err := s.automation.ValidateDraft(ctx, restricted, automation.DraftValidationRequest{
		Operations: []automation.OperationRequest{{Capability: "topology.detach", Input: detachInput, ResourceRefs: json.RawMessage(`{}`)}},
	}); err == nil {
		t.Fatal("topology.detach allowed detaching an inbound on an unauthorized server")
	}

	// 2. authorizeProxyPathStepCandidate does NOT crash with GetInbound(0) on family_branch paths or zero IDs.
	tpl := &model.FamilySplitTemplate{Name: "DualStack"}
	if err := db.CreateFamilySplitTemplate(ctx, tpl, "sec-v4", "sec-v6"); err != nil {
		t.Fatal(err)
	}
	allPaths, _ := db.ListProxyPaths(ctx)
	v4Branch, _, err := core.FamilySplitTemplatePaths(allPaths, tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	fullAdmin := application.Principal{ID: "admin-1", Role: model.RoleAdmin}
	zeroID := int64(0)
	if err := s.authorizeProxyPathStepCandidate(ctx, fullAdmin, model.ProxyPathStep{
		PathID: v4Branch.ID, NodeType: model.ProxyPathStepWARP, ServerID: &zeroID, InboundID: &zeroID,
	}); err != nil {
		t.Fatalf("authorizeProxyPathStepCandidate failed on family_branch WARP step: %v", err)
	}

	// 3. validateFamilyBranchGraft rejects tunnel on non-server_inbound and checks offline target on collapsed tunnel hop.
	offlineTarget := &model.Server{Name: "S-Off", EntryAddress: "203.0.113.34", PublicIPv4: "203.0.113.34", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOffline}
	if err := db.CreateServer(ctx, offlineTarget); err != nil {
		t.Fatal(err)
	}
	s1ID, offID := srv1.ID, offlineTarget.ID
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: v4Branch.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &s1ID, ConfigJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateProxyPathStep(ctx, &model.ProxyPathStep{PathID: v4Branch.ID, Position: 2, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportTunnel, ServerID: &offID, ConfigJSON: `{"type":"ssh"}`}); err != nil {
		t.Fatal(err)
	}
	if err := s.validateFamilyBranchGraft(ctx, p1.ID, nil, tpl.ID, 0); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("expected offline target error for collapsed tunnel hop, got: %v", err)
	}

	// 4. proxyPathReuse preserves existing path fields on useExisting and rejects extending a direct path.
	directPath := &model.ProxyPath{InboundID: in1.ID, Kind: model.ProxyPathKindDirect, NameMode: model.ProxyPathNameAuto, ExitRegionMode: "auto", Secret: "direct-sec", Enabled: true}
	if err := db.CreateProxyPath(ctx, directPath); err != nil {
		t.Fatal(err)
	}
	directStep := &model.ProxyPathStep{PathID: directPath.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &s2ID, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}
	if err := db.CreateProxyPathStep(ctx, directStep); err != nil {
		t.Fatal(err)
	}
	if _, err := s.planProxyPathReuse(ctx, proxyPathReuseRequest{
		Sources: []proxyPathReuseSource{{StepID: directStep.ID}}, TargetServerID: srv3.ID, TargetKind: "generated", ChainProtocol: model.ProtocolSS,
	}, false); err == nil {
		t.Fatal("extending terminal step of a direct path must be rejected")
	}
	// Extending chain path p1 at terminal step st2 preserves custom NameMode, NameTemplate, ExitRegionMode, ExitRegionCode.
	extServer := &model.Server{Name: "S4", EntryAddress: "203.0.113.35", PublicIPv4: "203.0.113.35", ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only, PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, extServer); err != nil {
		t.Fatal(err)
	}
	reusePlan, err := s.planProxyPathReuse(ctx, proxyPathReuseRequest{
		Sources: []proxyPathReuseSource{{StepID: st2.ID}}, TargetServerID: extServer.ID, TargetKind: "generated", ChainProtocol: model.ProtocolSS,
	}, false)
	if err != nil {
		t.Fatalf("planProxyPathReuse extend chain failed: %v", err)
	}
	if len(reusePlan.Writes) != 1 || reusePlan.Writes[0].Path.NameMode != model.ProxyPathNameCustom || reusePlan.Writes[0].Path.ExitRegionMode != "manual" || reusePlan.Writes[0].Path.ExitRegionCode != "SG" {
		t.Fatalf("extending existing path lost metadata: %+v", reusePlan.Writes[0].Path)
	}

	// 5. managedOProtoConfig preserves oproto-<next>-send when relay link precedes upstream link.
	if err := db.SetSetting(ctx, "controller_url", "https://controller.example"); err != nil {
		t.Fatal(err)
	}
	s.oproto.mu.Lock()
	s.oproto.floor = "gen-test-1"
	s.oproto.mu.Unlock()
	linksRaw, _ := json.Marshal(oprotoLinkSet{
		Generation: "gen-test-1",
		Links: []oprotoLink{
			// Relay sender link B appears FIRST with SourcePort=0 and empty SourceInbounds.
			{Name: "linkb", SenderID: srv2.ID, ReceiverID: srv3.ID, Receiver: "203.0.113.33:24002", ReceiveListen: "0.0.0.0", Target: "203.0.113.99:443"},
			// Upstream link A arrives at S2 and chains into linkb.
			{Name: "linka", SenderID: srv1.ID, ReceiverID: srv2.ID, Receiver: "203.0.113.32:24001", ReceiveListen: "0.0.0.0", Target: "203.0.113.99:443", NextLink: "linkb"},
		},
	})
	if err := db.SetSetting(ctx, oprotoStoredLinks, string(linksRaw)); err != nil {
		t.Fatal(err)
	}
	baseCfg := `{"dns":{"servers":[{"tag":"dns-local","type":"local"}]},"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}`
	outCfg, err := s.managedOProtoConfig(ctx, srv2.ID, baseCfg)
	if err != nil {
		t.Fatalf("managedOProtoConfig failed when relay link preceded upstream link: %v", err)
	}
	if !strings.Contains(outCfg, `"oproto-linkb-send"`) || !strings.Contains(outCfg, `"oproto-linka-recv"`) {
		t.Fatalf("managedOProtoConfig lost relay outbound or receiver inbound: %s", outCfg)
	}

	// 6. PATCH /api/v1/routing-rule-sets/:id enforces ValidateRoutingDNSOverride.
	rs := &model.RoutingRuleSet{
		Name: "domains", URL: "https://example.com/domains.json", Format: model.RoutingRuleSetFormatSingBoxSource,
		Content: []byte(`{"version":1,"rules":[{"domain_suffix":["example.com"]}]}`), Revision: "rev-1", Status: model.RoutingRuleSetStatusReady,
	}
	if err := db.CreateRoutingRuleSet(ctx, rs); err != nil {
		t.Fatal(err)
	}
	rsID := rs.ID
	dnsRule := &model.RoutingRule{
		ServerID: srv1.ID, Name: "dns-override-rule", Scope: model.RoutingRuleScopeServer,
		MatchSource: model.RoutingMatchSourceRuleSet, MatchJSON: `{}`, RuleSetID: &rsID, Action: model.RouteActionDirect, DNSResolver: "encrypted_primary", Enabled: true,
	}
	if err := db.CreateRoutingRule(ctx, dnsRule); err != nil {
		t.Fatal(err)
	}
	s.routingRuleSetFetcher = func(ctx context.Context, item model.RoutingRuleSet, conditional bool) (*fetchedRoutingRuleSet, error) {
		return &fetchedRoutingRuleSet{
			content:  []byte(`{"version":1,"rules":[{"ip_cidr":["1.1.1.0/24"]}]}`),
			revision: "rev-ip-only",
		}, nil
	}
	patchBody := `{"name":"domains","url":"https://example.com/ips.json","format":"singbox_source"}`
	rec := httptest.NewRecorder()
	s.routingRuleSets(rec, httptest.NewRequest(http.MethodPatch, "/api/v1/routing-rule-sets/"+strconv.FormatInt(rs.ID, 10), strings.NewReader(patchBody)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH routing-rule-set with IP-CIDR content referenced by DNS-override rule returned %d (%s), want 400", rec.Code, rec.Body.String())
	}

	// 7. AnyTLS kind=anytls-large-padding defaults to light_v1 auto-tuned and infers back to anytls-large-padding.
	anyTLS := model.Inbound{Protocol: model.ProtocolAnyTLS, Kind: "anytls-large-padding", ConfigJSON: `{}`}
	if err := applyInboundKindDefaults(&anyTLS, nil); err != nil {
		t.Fatal(err)
	}
	if anyTLS.AnyTLSPadding == nil || anyTLS.AnyTLSPadding.PresetID != core.AnyTLSPaddingLightV1 {
		t.Fatalf("anytls-large-padding did not select light_v1 preset: %+v", anyTLS.AnyTLSPadding)
	}
	prepared, err := core.PrepareAnyTLSPaddingForCreate(anyTLS.ConfigJSON, anyTLS.AnyTLSPadding, nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	anyTLS.ConfigJSON = prepared
	if gotKind := inferredInboundKind(anyTLS); gotKind != "anytls-large-padding" {
		t.Fatalf("inferredInboundKind(tuned light_v1) = %q, want anytls-large-padding", gotKind)
	}

	// 8. proxyPathReuseApply resolves exit regions on returned proxy paths.
	reuseReqBody, _ := json.Marshal(proxyPathReuseRequest{
		Sources: []proxyPathReuseSource{{InboundID: in1.ID}}, TargetServerID: extServer.ID, TargetKind: "generated", ChainProtocol: model.ProtocolSS,
	})
	reuseRec := httptest.NewRecorder()
	s.proxyPathReuseApply(reuseRec, httptest.NewRequest(http.MethodPost, "/api/v1/proxy-paths/reuse/apply", strings.NewReader(string(reuseReqBody))))
	if reuseRec.Code != http.StatusCreated {
		t.Fatalf("proxyPathReuseApply status = %d body=%s", reuseRec.Code, reuseRec.Body.String())
	}
	var reuseResp struct {
		ProxyPaths []model.ProxyPath `json:"proxy_paths"`
	}
	if err := json.Unmarshal(reuseRec.Body.Bytes(), &reuseResp); err != nil {
		t.Fatal(err)
	}
	if len(reuseResp.ProxyPaths) != 1 || reuseResp.ProxyPaths[0].ExitRegionStatus == "" {
		t.Fatalf("proxyPathReuseApply did not resolve exit regions: %+v", reuseResp.ProxyPaths)
	}

	// 9. setControllerUpdateChannel rejects concurrent channel switch when controllerUpdateRunMu is locked.
	s.controllerUpdateRunMu.Lock()
	_, code, chErr := s.setControllerUpdateChannel(ctx, "stable")
	s.controllerUpdateRunMu.Unlock()
	if code != http.StatusConflict || !errors.Is(chErr, errControllerUpdateBusy) {
		t.Fatalf("setControllerUpdateChannel while busy: code=%d err=%v", code, chErr)
	}

	// 10. planServerPortPolicyMigration populates Tunnels and ServerMeshMembers so moved listeners avoid tunnel ports.
	tunnelHost := &model.Server{
		Name: "TunnelHost", EntryAddress: "203.0.113.50", PublicIPv4: "203.0.113.50",
		ListenIP: "0.0.0.0", IPStack: model.IPStackIPv4Only,
		PortRangeStart: 30000, PortRangeEnd: 30002, InternalPortRangeStart: 20000, InternalPortRangeEnd: 20100,
		Status: model.ServerOnline,
	}
	if err := db.CreateServer(ctx, tunnelHost); err != nil {
		t.Fatal(err)
	}
	tRoot := &model.Inbound{ServerID: srv1.ID, Name: "troot", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 4443, ConfigJSON: `{}`, Enabled: true}
	if err := db.CreateInbound(ctx, tRoot); err != nil {
		t.Fatal(err)
	}
	tPath := &model.ProxyPath{InboundID: tRoot.ID, Kind: model.ProxyPathKindChain, NameMode: model.ProxyPathNameAuto, ExitRegionMode: "auto", Secret: "tsec", Enabled: true}
	if err := db.CreateProxyPath(ctx, tPath); err != nil {
		t.Fatal(err)
	}
	thID := tunnelHost.ID
	tStep := &model.ProxyPathStep{PathID: tPath.ID, Position: 1, NodeType: model.ProxyPathStepServerInbound, TransportMode: model.ProxyPathTransportSingBox, ServerID: &thID, ConfigJSON: `{"chain_protocol":"shadowsocks","chain_method":"2022-blake3-aes-128-gcm"}`}
	if err := db.CreateProxyPathStep(ctx, tStep); err != nil {
		t.Fatal(err)
	}
	// Build and persist real port allocations so tunnelHost has an allocated port inside [30000..30002].
	migData, err := db.FullRoutingConfigData(ctx)
	if err != nil {
		t.Fatal(err)
	}
	migLedger := core.NewProxyPathPortLedger(nil)
	if _, err := core.BuildProxyPathPlansWithLedger(migData.ProxyPaths, migData.ProxyPathSteps, migData.Servers, migData.Inbounds, migLedger); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveProxyPathPortAllocations(ctx, migLedger.Pending(), nil); err != nil {
		t.Fatal(err)
	}
	var currentPort int
	for _, alloc := range migLedger.Pending() {
		if alloc.ServerID == tunnelHost.ID && alloc.Kind == model.ProxyPathPortKindChainService {
			currentPort = alloc.Port
			break
		}
	}
	if currentPort == 0 {
		t.Fatalf("expected chain service allocation on tunnelHost: %+v", migLedger.Pending())
	}
	// Propose a new port range [31000..31001] where 31000 is occupied by a standalone tunnel on tunnelHost.
	if err := db.CreateTunnel(ctx, &model.Tunnel{
		Name: "t-occ", Type: model.TunnelTypeWireGuard, SourceServerID: tunnelHost.ID, TargetServerID: srv1.ID,
		ListenPort: 31000, TargetPort: 31000, LocalAddress: "10.9.0.1/30", PeerAddress: "10.9.0.2/30", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	proposed := *tunnelHost
	proposed.PortRangeStart = 31000
	proposed.PortRangeEnd = 31001
	migPlan, err := s.planServerPortPolicyMigration(ctx, *tunnelHost, proposed)
	if err != nil {
		t.Fatalf("planServerPortPolicyMigration failed: %v", err)
	}
	if migPlan == nil || migPlan.Empty() {
		t.Fatalf("expected non-empty migration plan moving port %d into [31000..31001]", currentPort)
	}
	for _, alloc := range migPlan.Added {
		if alloc.ServerID == tunnelHost.ID && alloc.Port == 31000 {
			t.Fatalf("port policy migration collided with standalone tunnel port 31000: %+v", migPlan)
		}
	}
}
