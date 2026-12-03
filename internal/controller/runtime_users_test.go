package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func TestRuntimeUsersFastLaneEnvelopeAndAck(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "users-test-secret", "")
	server := &model.Server{
		Name: "users-node", PublicIPv4: "203.0.113.19", AgentID: "users-agent",
		AgentTokenHash: security.HashSecret("users-token"), Status: model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityRuntimeUsers, model.KernelCapabilityRuntimeUsers, model.AgentCapabilityRuntimeUsersVLESS},
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "account", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "vless", Protocol: model.ProtocolVLESS, Port: 443, Enabled: true, ConfigJSON: "{}"}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, inbound.ID)
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}

	controlCh := make(chan any, 4)
	srv.registerAgentLive(server.ID, controlCh)
	defer srv.unregisterAgentLive(server.ID, controlCh)
	srv.runtimeUserTopologies = map[int64]*model.RuntimeUserTopology{server.ID: {BootID: "old-boot", Outbounds: []string{"direct"}}}
	srv.reconcileRuntimeUsersSync(ctx, false)
	select {
	case <-controlCh:
		t.Fatal("pushed snapshot with missing inbound")
	default:
	}
	pull := httptest.NewRequest(http.MethodGet, "/api/v1/agent/users-snapshot", nil)
	pull.Header.Set("X-Agent-ID", server.AgentID)
	pull.Header.Set("Authorization", "Bearer users-token")
	response := httptest.NewRecorder()
	srv.agentUsersSnapshot(response, pull)
	var held model.UsersEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &held); err != nil || response.Code != http.StatusOK || held.UsersJSON != "" {
		t.Fatalf("missing topology pull: %d %v", response.Code, err)
	}
	stateHeld, err := db.RuntimeUserState(ctx, server.ID)
	if err != nil || stateHeld.PendingReason != store.RuntimeUsersPendingAwaitingDeployment || stateHeld.DeliveredRevision != 0 {
		t.Fatalf("missing topology state=%+v err=%v", stateHeld, err)
	}
	rejected := model.UsersAck{Revision: stateHeld.DesiredRevision}
	if !srv.allowUsersFallback(ctx, server.ID, rejected) || srv.allowUsersFallback(ctx, server.ID, rejected) {
		t.Fatal("identical fallback was not coalesced")
	}
	srv.runtimeUserTopologies[server.ID] = &model.RuntimeUserTopology{BootID: "new-boot", Inbounds: []string{"in-" + strconv.FormatInt(inbound.ID, 10)}, Outbounds: []string{"direct"}}
	if !srv.allowUsersFallback(ctx, server.ID, rejected) {
		t.Fatal("new kernel was throttled")
	}
	srv.reconcileRuntimeUsersSync(ctx, false)
	var envelope model.UsersEnvelope
	select {
	case payload := <-controlCh:
		var ok bool
		envelope, ok = payload.(model.UsersEnvelope)
		if !ok {
			t.Fatalf("unexpected control payload %T", payload)
		}
	default:
		t.Fatal("worker did not push a users_update on the live socket")
	}
	if envelope.Type != model.AgentControlUsersUpdate || envelope.ServerID != server.ID || envelope.MessageID == "" {
		t.Fatalf("envelope shape: %+v", envelope)
	}
	var req model.UsersInstallRequest
	if err := json.Unmarshal([]byte(envelope.UsersJSON), &req); err != nil {
		t.Fatal(err)
	}
	fields := security.UsersEnvelopeFields{ServerID: envelope.ServerID, MessageID: envelope.MessageID, Revision: req.UsersRevision, Digest: req.UsersDigest, UsersJSON: envelope.UsersJSON}
	if !security.VerifyUsersEnvelope(server.AgentTokenHash, fields, envelope.Signature) {
		t.Fatal("envelope signature does not verify with the Agent token hash")
	}
	if security.VerifyUsersEnvelope(security.HashSecret("other"), fields, envelope.Signature) {
		t.Fatal("envelope signature verified with a foreign key")
	}
	if req.Mode != "full" || req.UsersRevision != 1 || len(req.Entries) != 1 || req.Entries[0].InboundTag != "in-"+strconv.FormatInt(inbound.ID, 10) || req.Entries[0].AuthUser == "" || req.Entries[0].AuthorizationKey == "" {
		t.Fatalf("unexpected users package %+v", req)
	}
	state, err := db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.DeliveredRevision != 1 || state.DeliveredMessageID != envelope.MessageID || state.Confirmed() {
		t.Fatalf("delivery not recorded or confirmed prematurely: %+v", state)
	}
	srv.reconcileRuntimeUsersSync(ctx, false)
	select {
	case payload := <-controlCh:
		t.Fatalf("duplicate push while unconfirmed: %+v", payload)
	default:
	}

	// The delivered payload names the content identity the revision was
	// allocated against. Without it the node cannot tell a redelivery carrying
	// refreshed lease counters from a different desired state.
	if req.ContentDigest == "" || req.ContentDigest != state.DesiredDigest {
		t.Fatalf("delivered content digest %q does not match the desired binding %q", req.ContentDigest, state.DesiredDigest)
	}
	applied := map[string]any{"revision": req.UsersRevision, "digest": req.UsersDigest, "boot_id": "boot-1", "content_digest": req.ContentDigest}
	ackRaw, _ := json.Marshal(map[string]any{"type": model.AgentControlUsersAck, "message_id": envelope.MessageID, "revision": req.UsersRevision, "digest": req.UsersDigest, "confirmed": true, "boot_id": "boot-1", "applied": applied})
	var ackMessage map[string]json.RawMessage
	_ = json.Unmarshal(ackRaw, &ackMessage)
	srv.handleUsersAck(ctx, server, ackMessage)
	state, _ = db.RuntimeUserState(ctx, server.ID)
	// The lane records the content identity, not the delivered snapshot digest:
	// only the former is comparable with the desired binding.
	if !state.Confirmed() || state.ConfirmedBootID != "boot-1" || state.ConfirmedDigest != req.ContentDigest {
		t.Fatalf("ack did not confirm: %+v", state)
	}

	if err := db.SetUserPlanBindings(ctx, []model.UserPlanBinding{{UserID: user.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := srv.reconcileProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	srv.wakeRuntimeUsersSync()
	srv.reconcileRuntimeUsersSync(ctx, false)
	var revoke model.UsersEnvelope
	select {
	case payload := <-controlCh:
		revoke = payload.(model.UsersEnvelope)
	default:
		t.Fatal("users revoke was not pushed")
	}
	var revokeReq model.UsersInstallRequest
	_ = json.Unmarshal([]byte(revoke.UsersJSON), &revokeReq)
	if revokeReq.UsersRevision != 2 || len(revokeReq.Entries) != 0 {
		t.Fatalf("revoke package: %+v", revokeReq)
	}
	srv.recordUsersAck(ctx, server, model.UsersAck{Revision: 1, Confirmed: true, BootID: "boot-1"})
	state, _ = db.RuntimeUserState(ctx, server.ID)
	if state.Confirmed() {
		t.Fatalf("stale ack confirmed revision 2: %+v", state)
	}

	handler := srv.Handler()
	httpReq := httptest.NewRequest(http.MethodGet, "/api/v1/agent/users-snapshot", nil)
	httpReq.Header.Set("X-Agent-ID", server.AgentID)
	httpReq.Header.Set("Authorization", "Bearer users-token")
	httpReq.Header.Set(headerUsersAppliedRevision, strconv.FormatInt(revokeReq.UsersRevision, 10))
	httpReq.Header.Set(headerUsersAppliedDigest, revokeReq.UsersDigest)
	httpReq.Header.Set(headerUsersBootID, "boot-2")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("pull status %d: %s", rec.Code, rec.Body.String())
	}
	var pulled model.UsersEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &pulled); err != nil {
		t.Fatal(err)
	}
	var pulledReq model.UsersInstallRequest
	_ = json.Unmarshal([]byte(pulled.UsersJSON), &pulledReq)
	pulledFields := security.UsersEnvelopeFields{ServerID: pulled.ServerID, MessageID: pulled.MessageID, Revision: pulledReq.UsersRevision, Digest: pulledReq.UsersDigest, UsersJSON: pulled.UsersJSON}
	if !security.VerifyUsersEnvelope(server.AgentTokenHash, pulledFields, pulled.Signature) || pulledReq.UsersRevision != 2 {
		t.Fatalf("pulled envelope invalid: %+v", pulledReq)
	}
	state, _ = db.RuntimeUserState(ctx, server.ID)
	if !state.Confirmed() || state.ConfirmedBootID != "boot-2" {
		t.Fatalf("pull headers did not confirm: %+v", state)
	}
	anon := httptest.NewRequest(http.MethodGet, "/api/v1/agent/users-snapshot", nil)
	anonRec := httptest.NewRecorder()
	handler.ServeHTTP(anonRec, anon)
	if anonRec.Code == http.StatusOK {
		t.Fatal("unauthenticated pull succeeded")
	}
}

func TestRuntimeUsersLaneMarksAgentUpgradeWithoutCaps(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "users-test-secret", "")
	server := &model.Server{Name: "old-node", PublicIPv4: "203.0.113.20", AgentID: "old-agent", AgentTokenHash: security.HashSecret("old-token"), Status: model.ServerOnline}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "account", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "vless", Protocol: model.ProtocolVLESS, Port: 443, Enabled: true, ConfigJSON: "{}"}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, inbound.ID)
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	controlCh := make(chan any, 4)
	srv.registerAgentLive(server.ID, controlCh)
	defer srv.unregisterAgentLive(server.ID, controlCh)
	srv.reconcileRuntimeUsersSync(ctx, true)
	select {
	case payload := <-controlCh:
		t.Fatalf("incapable agent received users_update: %+v", payload)
	default:
	}
	state, err := db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.PendingReason != store.RuntimeUsersPendingAgentUpgrade {
		t.Fatalf("pending reason = %q", state.PendingReason)
	}
}

func TestRuntimeUsersPullSkipsEmptyScope(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "users-test-secret", "")
	server := &model.Server{
		Name: "ss-node", PublicIPv4: "203.0.113.21", AgentID: "ss-agent",
		AgentTokenHash: security.HashSecret("ss-token"), Status: model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityRuntimeUsers, model.KernelCapabilityRuntimeUsers, model.AgentCapabilityRuntimeUsersShadowsocks},
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "account", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "ss", Protocol: model.ProtocolSS, Port: 8388, Enabled: true, ConfigJSON: `{"method":"aes-128-gcm"}`}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, inbound.ID)
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/users-snapshot", nil)
	req.Header.Set("X-Agent-ID", server.AgentID)
	req.Header.Set("Authorization", "Bearer ss-token")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("pull status %d: %s", rec.Code, rec.Body.String())
	}
	var envelope model.UsersEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.UsersJSON != "" {
		t.Fatalf("pull returned an installable package for an empty scope: %s", envelope.UsersJSON)
	}
	state, err := db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Confirmed() {
		t.Fatalf("empty scope left the users lane pending: %+v", state)
	}
	// The confirmed digest must be the content identity the revision was
	// allocated against. The snapshot digest also covers the revision, so
	// storing it made the lane disagree with itself and the health report
	// read a revision conflict that every pull wrote back.
	if state.ConfirmedDigest == "" || state.ConfirmedDigest != state.DesiredDigest {
		t.Fatalf("empty scope confirmed digest %q does not match the desired binding %q", state.ConfirmedDigest, state.DesiredDigest)
	}
	if state.DesiredRevision != 1 {
		t.Fatalf("empty scope allocated more than one revision: %+v", state)
	}

	// The sync worker's empty-scope branch records the same identity. A
	// resync releases the binding so the recovery scan actually runs the
	// server instead of skipping it as settled.
	controlCh := make(chan any, 2)
	srv.registerAgentLive(server.ID, controlCh)
	defer srv.unregisterAgentLive(server.ID, controlCh)
	if err := db.ForceRuntimeUsersResync(ctx, server.ID); err != nil {
		t.Fatal(err)
	}
	srv.reconcileRuntimeUsersSync(ctx, true)
	state, err = db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Confirmed() || state.ConfirmedDigest != state.DesiredDigest {
		t.Fatalf("sync path empty-scope confirmation diverged from the binding: %+v", state)
	}
}

// A node that reports holding the desired revision while the lane carries a
// revision conflict refuses exactly the redelivery a pull would ship. While the
// repair rate limiter holds the real fix back, the pull must answer with an
// empty envelope the Agent skips, keep the refusal marker visible for the
// health report, and leave the binding untouched instead of describing the
// lane as merely awaiting confirmation.
func TestRuntimeUsersPullSkipsRedeliveryDuringRevisionConflict(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "users-test-secret", "")
	server := &model.Server{
		Name: "conflict-node", PublicIPv4: "203.0.113.22", AgentID: "conflict-agent",
		AgentTokenHash: security.HashSecret("conflict-token"), Status: model.ServerOnline,
		KernelCapabilities: []string{model.AgentCapabilityRuntimeUsers, model.KernelCapabilityRuntimeUsers, model.AgentCapabilityRuntimeUsersVLESS},
	}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "account", PasswordHash: "hash", Role: model.RoleViewer, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111112", ProxyPassword: "password"}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	inbound := &model.Inbound{ServerID: server.ID, Name: "vless", Protocol: model.ProtocolVLESS, Port: 443, Enabled: true, ConfigJSON: "{}"}
	if err := db.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	grantTestPlanInboundNode(t, db, user.ID, inbound.ID)
	if err := srv.InitializeProxyCredentials(ctx); err != nil {
		t.Fatal(err)
	}

	pull := func(revision int64) model.UsersEnvelope {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/agent/users-snapshot", nil)
		req.Header.Set("X-Agent-ID", server.AgentID)
		req.Header.Set("Authorization", "Bearer conflict-token")
		req.Header.Set(headerUsersAppliedRevision, strconv.FormatInt(revision, 10))
		req.Header.Set(headerUsersAppliedDigest, "snapshot")
		req.Header.Set(headerUsersBootID, "boot-1")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("pull status %d: %s", rec.Code, rec.Body.String())
		}
		var envelope model.UsersEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
			t.Fatal(err)
		}
		return envelope
	}

	// The first pull allocates the desired revision and delivers it.
	first := pull(0)
	if first.UsersJSON == "" {
		t.Fatal("first pull delivered no package")
	}
	state, err := db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	desiredDigest := state.DesiredDigest

	// A divergent report repairs immediately, which also spends the repair
	// rate limiter for this server.
	srv.recordUsersApplied(ctx, server, &model.UsersAppliedSnapshot{
		Revision: state.DesiredRevision, ContentDigest: "divergent-content", BootID: "boot-1",
	})
	// The next pull allocates the repaired revision and delivers it.
	second := pull(state.DesiredRevision)
	if second.UsersJSON == "" {
		t.Fatal("repaired pull delivered no package")
	}
	state, err = db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.DesiredRevision != 2 || state.DesiredDigest != desiredDigest {
		t.Fatalf("repair did not rebind the same content: %+v", state)
	}

	// The node reports holding that revision while the lane carries a recorded
	// refusal of it. The repair is rate-limited, so the pull must not ship the
	// package the node will refuse.
	if err := db.MarkRuntimeUsersPending(ctx, server.ID, store.RuntimeUsersPendingRevisionConflict, "users revision 2 already applied with a different digest", false); err != nil {
		t.Fatal(err)
	}
	conflicted := pull(2)
	if conflicted.UsersJSON != "" {
		t.Fatal("pull shipped a package the node is known to refuse")
	}
	state, err = db.RuntimeUserState(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.PendingReason != store.RuntimeUsersPendingRevisionConflict || state.DesiredRevision != 2 || state.DesiredDigest != desiredDigest {
		t.Fatalf("conflict pull disturbed the lane: %+v", state)
	}
}
