package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/auditactivity"
	"github.com/OboardProject/oboard/internal/auditrisk"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

func openAuditFixStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "audit-fix.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestAuditFixPluginHistoryPruneUTF8AndRefLookup(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	inst := &model.PluginInstallation{
		PluginKey:         "example/audit-fix",
		Name:              "Audit Fix Plugin",
		PublisherIdentity: "pub-test",
		Enabled:           true,
	}
	pkg := &model.PluginPackage{
		PluginKey:         "example/audit-fix",
		Version:           "1.0.0",
		SHA256:            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ManifestJSON:      json.RawMessage(`{"id":"example/audit-fix","name":"Audit Fix Plugin","version":"1.0.0"}`),
		Source:            "export default {};",
		PublisherIdentity: "pub-test",
		SignatureState:    "unsigned",
		SourceKind:        "upload",
	}
	instance, err := s.InstallPluginPackage(ctx, inst, pkg, "default")
	if err != nil {
		t.Fatal(err)
	}

	// Verify UTF-8 prefix listing and UTF-8 byte-accurate quota enforcement.
	if _, err := s.PutPluginState(ctx, instance.ID, "配置/alpha", json.RawMessage(`"你好"`), nil, 10, 64); err != nil {
		t.Fatalf("PutPluginState UTF-8: %v", err)
	}
	if _, err := s.PutPluginState(ctx, instance.ID, "其他/beta", json.RawMessage(`"ok"`), nil, 10, 64); err != nil {
		t.Fatalf("PutPluginState second: %v", err)
	}
	entries, err := s.ListPluginState(ctx, instance.ID, "配置/", 10)
	if err != nil {
		t.Fatalf("ListPluginState UTF-8 prefix: %v", err)
	}
	if len(entries) != 1 || entries[0].Key != "配置/alpha" {
		t.Fatalf("unexpected UTF-8 prefix entries: %+v", entries)
	}
	// Each Chinese character is 3 UTF-8 bytes (1 rune); 30 chars = 90 bytes > 64-byte quota.
	bigUTF8 := `"` + strings.Repeat("汉", 30) + `"`
	if _, err := s.PutPluginState(ctx, instance.ID, "k", json.RawMessage(bigUTF8), nil, 10, 64); err == nil {
		t.Fatal("expected UTF-8 byte quota rejection")
	}

	// Create a finished run + logs + audit event and test GetPluginRunByRef + PrunePluginHistory.
	oldTime := time.Now().UTC().Add(-48 * time.Hour)
	run := &model.PluginRun{
		UUID:           "prun_0123456789abcdef01234567",
		InstallationID: inst.ID,
		InstanceID:     instance.ID,
		PackageID:      pkg.ID,
		PluginKey:      inst.PluginKey,
		PluginVersion:  pkg.Version,
		Trigger:        "manual",
		TriggerJSON:    json.RawMessage(`{}`),
		Status:         model.PluginRunQueued,
		ResultJSON:     json.RawMessage(`{}`),
	}
	if _, err := s.CreatePluginRun(ctx, run); err != nil {
		t.Fatalf("CreatePluginRun: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, `update plugin_runs set status='succeeded', finished_at=?, queued_at=? where id=?`, oldTime.Format(time.RFC3339Nano), oldTime.Format(time.RFC3339Nano), run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into plugin_run_logs(run_id,seq,level,message,created_at) values(?,1,'info','old log',?)`, run.ID, oldTime.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into plugin_audit_events(created_at,installation_id,instance_id,plugin_key,plugin_version,run_uuid,capability,resource,result) values(?,?,?,?,?,?,?,'k','allowed')`, oldTime.Format(time.RFC3339Nano), inst.ID, instance.ID, inst.PluginKey, pkg.Version, run.UUID, "state.read"); err != nil {
		t.Fatal(err)
	}

	byID, err := s.GetPluginRunByRef(ctx, "1")
	if err != nil || byID.ID != run.ID {
		t.Fatalf("GetPluginRunByRef numeric = (%+v, %v)", byID, err)
	}
	byUUID, err := s.GetPluginRunByRef(ctx, run.UUID)
	if err != nil || byUUID.ID != run.ID {
		t.Fatalf("GetPluginRunByRef uuid = (%+v, %v)", byUUID, err)
	}

	cutoff := time.Now().UTC().Add(-time.Hour)
	if err := s.PrunePluginHistory(ctx, cutoff, cutoff); err != nil {
		t.Fatalf("PrunePluginHistory failed (rowid regression): %v", err)
	}
	for _, table := range []string{"plugin_run_logs", "plugin_runs", "plugin_audit_events"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `select count(*) from `+table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("table %s still has %d rows after PrunePluginHistory", table, count)
		}
	}
}

func TestAuditFixTrafficPeriodLimitToggleAndLedgerActiveEpoch(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	u := &model.User{Username: "quota-toggle", Role: model.RoleViewer, Status: "active", ProxyUUID: "uuid-qt", ProxyPassword: "pass"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	srv := &model.Server{Name: "traffic-srv", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}

	nowTime := time.Now().UTC()
	start := nowTime.Add(-time.Hour)
	end := nowTime.Add(24 * time.Hour)
	periodKey := "2026-12"

	// Create period with limit 50, then record 100 bytes used -> quota_exceeded.
	if _, err := s.EnsureTrafficPeriod(ctx, u.ID, periodKey, start, end, 50); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `update traffic_periods set upload_bytes=60, download_bytes=40,billed_upload_bytes=60,billed_download_bytes=40, state='quota_exceeded' where user_id=? and period_key=?`, u.ID, periodKey); err != nil {
		t.Fatal(err)
	}
	// Removing limit (limit -> 0) must flip quota_exceeded -> active!
	got, err := s.EnsureTrafficPeriod(ctx, u.ID, periodKey, start, end, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "active" {
		t.Fatalf("EnsureTrafficPeriod limit->0 kept state=%q, want active", got.State)
	}
	// Re-imposing limit (0 -> 50 when used=100) via EnsureTrafficPeriods must flip active -> quota_exceeded!
	periods, err := s.EnsureTrafficPeriods(ctx, []TrafficPeriodRequest{{
		UserID:     u.ID,
		PeriodKey:  periodKey,
		StartedAt:  start,
		EndsAt:     end,
		LimitBytes: 50,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if periods[u.ID].State != "quota_exceeded" {
		t.Fatalf("EnsureTrafficPeriods 0->50 kept state=%q, want quota_exceeded", periods[u.ID].State)
	}

	// Insert superseded stale/error counter_epoch + active healthy counter_epoch.
	oldSeen := nowTime.Add(-2 * time.Hour).Format(time.RFC3339Nano)
	freshSeen := nowTime.Add(-5 * time.Second).Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `insert into traffic_counter_streams(server_id,user_id,inbound_id,path_id,counter_source,stream_id,counter_epoch,period_key,accepted_upload_bytes,accepted_download_bytes,first_seen_at,last_seen_at,status,last_error,updated_at) values
		(?,?,0,0,'sing-box','stream-1','epoch-old',?,10,10,?,?,'error','old boom',?),
		(?,?,0,0,'sing-box','stream-1','epoch-new',?,20,20,?,?,'healthy','',?)`,
		srv.ID, u.ID, periodKey, oldSeen, oldSeen, oldSeen,
		srv.ID, u.ID, periodKey, freshSeen, freshSeen, freshSeen); err != nil {
		t.Fatal(err)
	}
	ledger, err := s.GetTrafficLedger(ctx, u.ID, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if ledger.Period.Key != periodKey {
		t.Fatalf("default periodKey = %q, want %q", ledger.Period.Key, periodKey)
	}
	if len(ledger.Servers) != 1 || ledger.Servers[0].Sync.Status != "healthy" || len(ledger.Servers[0].Streams) != 1 || ledger.Servers[0].Streams[0].CounterEpoch != "epoch-new" {
		t.Fatalf("superseded epoch poisoned ledger: %+v", ledger.Servers)
	}

	// Add an old superseded epoch (>7d) and old tail stream (>30d) and verify RunMaintenance prunes both.
	ancient := nowTime.Add(-40 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := s.db.ExecContext(ctx, `update traffic_counter_streams set last_seen_at=?, updated_at=? where counter_epoch='epoch-old'`, ancient, ancient); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert into traffic_tail_streams(server_id,user_id,inbound_id,path_id,counter_source,stream_id,counter_epoch,period_key,accepted_upload_bytes,accepted_download_bytes,captured_at) values(?,?,0,0,'sing-box','s1','e1',?,1,1,?)`, srv.ID, u.ID, periodKey, ancient); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RunMaintenance(ctx, nowTime); err != nil {
		t.Fatalf("RunMaintenance: %v", err)
	}
	var oldEpochs, oldTails int
	_ = s.db.QueryRowContext(ctx, `select count(*) from traffic_counter_streams where counter_epoch='epoch-old'`).Scan(&oldEpochs)
	_ = s.db.QueryRowContext(ctx, `select count(*) from traffic_tail_streams`).Scan(&oldTails)
	if oldEpochs != 0 || oldTails != 0 {
		t.Fatalf("maintenance missed pruning: oldEpochs=%d oldTails=%d", oldEpochs, oldTails)
	}
}

func TestAuditFixOAuthApprovalPolicyCleanup(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	u := &model.User{Username: "oauth-owner", Role: model.RoleAdmin, Status: "active"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	mkGrant := func(grantID, principalID string, policies []model.ApprovalPolicy) {
		t.Helper()
		client := &model.OAuthClient{ID: "client-" + grantID, Name: "Test Client " + grantID, RedirectURIs: []string{"https://example.com/cb"}, IdentityType: "public", ClientMetadata: json.RawMessage(`{}`), Enabled: true}
		if err := s.CreateOAuthClient(ctx, client); err != nil {
			t.Fatal(err)
		}
		owner := u.ID
		p := &model.APIPrincipal{ID: principalID, OAuthGrantID: grantID, OwnerUserID: &owner, Name: principalID, Type: model.APIPrincipalOAuth, Enabled: true, Scopes: []string{"read", "operate"}, ResourceFilter: json.RawMessage(`{}`)}
		prof := &model.OAuthApprovalProfile{ID: "prof-" + grantID, Name: "prof-" + grantID, AutoApproveRisk: 3}
		g := &model.OAuthGrant{ID: grantID, ClientID: client.ID, UserID: u.ID, PrincipalID: principalID, ApprovalProfileID: prof.ID, AccessLevel: "operate", EffectiveRole: model.RoleAdmin, ResourceBoundaryJSON: json.RawMessage(`{}`)}
		if err := s.CreateOAuthGrant(ctx, g, p, prof, policies); err != nil {
			t.Fatal(err)
		}
	}

	mkGrant("g-revoke-reason", "p-revoke-reason", []model.ApprovalPolicy{{ID: "pol-1", PrincipalID: "p-revoke-reason", Capability: "*", Mode: model.ApprovalAutomatic, AllowRisk4: true, ResourceFilter: json.RawMessage(`{}`)}})
	mkGrant("g-revoke-auth", "p-revoke-auth", []model.ApprovalPolicy{{ID: "pol-2", PrincipalID: "p-revoke-auth", Capability: "*", Mode: model.ApprovalAutomatic, AllowRisk4: true, ResourceFilter: json.RawMessage(`{}`)}})
	mkGrant("g-active", "p-active", []model.ApprovalPolicy{
		{ID: "pol-auto", PrincipalID: "p-active", Capability: "*", Mode: model.ApprovalAutomatic, AllowRisk4: true, ResourceFilter: json.RawMessage(`{}`)},
		{ID: "pol-deny", PrincipalID: "p-active", Capability: "servers.delete", Mode: model.ApprovalDenied, AllowRisk4: true, ResourceFilter: json.RawMessage(`{}`)},
	})

	if err := s.RevokeOAuthGrantReason(ctx, "g-revoke-reason", time.Now().UTC(), "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeOAuthAuthorization(ctx, "g-revoke-auth", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `select count(*) from approval_policies where principal_id in ('p-revoke-reason','p-revoke-auth')`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("revoked OAuth approval policies leaked: count=%d err=%v", count, err)
	}

	removed, err := s.PruneStaleOAuthApprovalPolicies(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("PruneStaleOAuthApprovalPolicies removed=%d, want 1 (redundant automatic policy)", removed)
	}
	var denyLeft int
	if err := s.db.QueryRowContext(ctx, `select count(*) from approval_policies where id='pol-deny'`).Scan(&denyLeft); err != nil || denyLeft != 1 {
		t.Fatalf("explicit denied policy on active OAuth principal was removed: left=%d err=%v", denyLeft, err)
	}

	// Deleting user must remove remaining OAuth principal and its approval policies.
	if err := s.Delete(ctx, "users", u.ID); err != nil {
		t.Fatal(err)
	}
	var remainingPrincipals, remainingPolicies int
	_ = s.db.QueryRowContext(ctx, `select count(*) from api_principals where id='p-active'`).Scan(&remainingPrincipals)
	_ = s.db.QueryRowContext(ctx, `select count(*) from approval_policies where principal_id='p-active'`).Scan(&remainingPolicies)
	if remainingPrincipals != 0 || remainingPolicies != 0 {
		t.Fatalf("Delete user left OAuth principal/policies: principals=%d policies=%d", remainingPrincipals, remainingPolicies)
	}
}

func TestAuditFixRewrapEncryptedSecretsAllStores(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	oldSecret := "old-master-secret-with-at-least-thirty-two-bytes"
	newSecret := "new-master-secret-with-at-least-thirty-two-bytes"
	ts := time.Now().UTC().Format(time.RFC3339Nano)

	u := &model.User{Username: "rewrap-user", Role: model.RoleAdmin, Status: "active"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	totpEnc, err := security.EncryptSecret(oldSecret, "user-totp:"+strconvInt64(u.ID), "JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	tgEnc, err := security.EncryptSecret(oldSecret, "telegram-bot-config", `{"token":"123:ABC"}`)
	if err != nil {
		t.Fatal(err)
	}
	aiProvEnc, err := security.EncryptSecret(oldSecret, "ai-provider-credential:prov-1", "sk-prov-old")
	if err != nil {
		t.Fatal(err)
	}
	aiEndpEnc, err := security.EncryptSecret(oldSecret, "ai-provider-endpoint-credential:ep-1", "sk-ep-old")
	if err != nil {
		t.Fatal(err)
	}
	var defaultGroupID int64
	if err := s.db.QueryRowContext(ctx, `select id from node_groups where user_id=? limit 1`, u.ID).Scan(&defaultGroupID); err != nil {
		t.Fatal(err)
	}
	srcEnc, err := security.EncryptSecret(oldSecret, "node-source-url:"+strconvInt64(u.ID)+":fp-src-1", "https://sub.example.com/feed")
	if err != nil {
		t.Fatal(err)
	}
	nodeEnc, err := security.EncryptSecret(oldSecret, "private-node:"+strconvInt64(u.ID)+":fp-node-1", `{"type":"ss","password":"secret"}`)
	if err != nil {
		t.Fatal(err)
	}

	stmts := []struct {
		q    string
		args []any
	}{
		{`insert into user_authentication(user_id,totp_enabled,totp_secret_encrypted,webauthn_user_handle,updated_at) values(?,1,?,'h1',?)`, []any{u.ID, totpEnc, ts}},
		{`insert or replace into app_settings(key,value,updated_at) values('telegram_bot_config',?,?)`, []any{tgEnc, ts}},
		{`insert into ai_providers(id,name,provider_kind,base_url,model,api_format,credential_encrypted,enabled,created_at,updated_at) values('prov-1','P','openai','https://api.example.com','m','chat_completions',?,1,?,?)`, []any{aiProvEnc, ts, ts}},
		{`insert into ai_provider_endpoints(id,provider_id,name,base_url,api_style,auth_mode,credential_encrypted,enabled,priority,created_at,updated_at) values('ep-1','prov-1','E','https://api.example.com','openai_chat_completions','bearer',?,1,1,?,?)`, []any{aiEndpEnc, ts, ts}},
		{`insert into node_sources(user_id,group_id,url_fingerprint,url_encrypted,created_at,updated_at) values(?,?,'fp-src-1',?,?,?)`, []any{u.ID, defaultGroupID, srcEnc, ts, ts}},
		{`insert into imported_nodes(user_id,group_id,protocol,name,fingerprint,config_encrypted,created_at,updated_at) values(?,?,'ss','node','fp-node-1',?,?,?)`, []any{u.ID, defaultGroupID, nodeEnc, ts, ts}},
		{`insert into auth_challenges(token_hash,kind,user_id,data_encrypted,expires_at,created_at) values('ch-1','login',?,'ephemeral',?,?)`, []any{u.ID, ts, ts}},
	}
	for _, st := range stmts {
		if _, err := s.db.ExecContext(ctx, st.q, st.args...); err != nil {
			t.Fatalf("seed %s: %v", st.q, err)
		}
	}

	if err := s.RewrapEncryptedSecrets(ctx, oldSecret, newSecret); err != nil {
		t.Fatalf("RewrapEncryptedSecrets: %v", err)
	}

	check := func(name, query, purpose, want string, args ...any) {
		t.Helper()
		var enc string
		if err := s.db.QueryRowContext(ctx, query, args...).Scan(&enc); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		plain, err := security.DecryptSecret(newSecret, purpose, enc)
		if err != nil || plain != want {
			t.Fatalf("%s decrypt under newSecret = (%q, %v), want %q", name, plain, err, want)
		}
	}
	check("totp", `select totp_secret_encrypted from user_authentication where user_id=?`, "user-totp:"+strconvInt64(u.ID), "JBSWY3DPEHPK3PXP", u.ID)
	check("telegram", `select value from app_settings where key='telegram_bot_config'`, "telegram-bot-config", `{"token":"123:ABC"}`)
	check("ai_provider", `select credential_encrypted from ai_providers where id='prov-1'`, "ai-provider-credential:prov-1", "sk-prov-old")
	check("ai_endpoint", `select credential_encrypted from ai_provider_endpoints where id='ep-1'`, "ai-provider-endpoint-credential:ep-1", "sk-ep-old")
	check("node_source", `select url_encrypted from node_sources where url_fingerprint='fp-src-1'`, "node-source-url:"+strconvInt64(u.ID)+":fp-src-1", "https://sub.example.com/feed")
	check("imported_node", `select config_encrypted from imported_nodes where fingerprint='fp-node-1'`, "private-node:"+strconvInt64(u.ID)+":fp-node-1", `{"type":"ss","password":"secret"}`)

	var challenges int
	if err := s.db.QueryRowContext(ctx, `select count(*) from auth_challenges`).Scan(&challenges); err != nil || challenges != 0 {
		t.Fatalf("ephemeral auth_challenges not cleared: %d %v", challenges, err)
	}
}

func TestAuditFixDegradedHistoryIsolationAndConnectionAuditAtomic(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	srv := &model.Server{Name: "degraded-srv", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	task := model.LatencyProbeTask{Name: "degraded-task", Method: model.LatencyProbeModeICMP, Address: "1.1.1.1", Enabled: true, ServerIDs: []int64{srv.ID}}
	if err := s.SaveLatencyProbeTask(ctx, &task); err != nil {
		t.Fatal(err)
	}

	// Simulate degraded history database.
	s.disableHistory(errors.New("disk read failure"))
	initialErr := s.lastHistoryError().Error()
	for range 5 {
		s.recordHistoryError(ErrHistoryUnavailable)
	}
	if got := s.lastHistoryError().Error(); got != initialErr {
		t.Fatalf("historyLastError mutated/grew on ErrHistoryUnavailable: got %q, want %q", got, initialErr)
	}

	// Drop a core deferred index and ensure MigrateDeferredIndexes still rebuilds core indexes despite degraded history.
	if _, err := s.db.ExecContext(ctx, `drop index if exists idx_plugin_runs_finished`); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateDeferredIndexes(ctx); !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("MigrateDeferredIndexes error = %v, want ErrHistoryUnavailable", err)
	}
	var rebuilt int
	if err := s.db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='index' and name='idx_plugin_runs_finished'`).Scan(&rebuilt); err != nil || rebuilt != 1 {
		t.Fatalf("core deferred index was not rebuilt while history was degraded: %d %v", rebuilt, err)
	}

	// CheckIntegrity and ConnectionAudit* must fail cleanly with ErrHistoryUnavailable.
	if err := s.CheckIntegrity(ctx); !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("CheckIntegrity = %v, want ErrHistoryUnavailable", err)
	}
	if _, err := s.ConnectionAuditOverview(ctx, 24, false, DefaultAuditPolicy()); !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("ConnectionAuditOverview = %v, want ErrHistoryUnavailable", err)
	}

	// DeleteLatencyProbeTask must succeed on core and enqueue history cleanup.
	if err := s.DeleteLatencyProbeTask(ctx, task.ID); err != nil {
		t.Fatalf("DeleteLatencyProbeTask under degraded history: %v", err)
	}
	var queued int
	if err := s.db.QueryRowContext(ctx, `select count(*) from history_cleanup_queue where kind='latency_probe_task' and object_id=?`, task.ID).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("latency_probe_task cleanup not queued: %d %v", queued, err)
	}

	// AddConnectionAuditReportsResult must not return accepted IDs when history write fails.
	res, err := s.AddConnectionAuditReportsResult(ctx, []model.ConnectionAuditReport{{
		ReportID:  "uncommitted-report",
		ServerID:  srv.ID,
		UserID:    1,
		SourceIP:  "203.0.113.10",
		StartedAt: time.Now().UTC().Add(-time.Minute),
		EndedAt:   time.Now().UTC(),
	}})
	if !errors.Is(err, ErrHistoryUnavailable) {
		t.Fatalf("AddConnectionAuditReportsResult err = %v, want ErrHistoryUnavailable", err)
	}
	if len(res.AcceptedReportIDs) != 0 {
		t.Fatalf("AddConnectionAuditReportsResult leaked uncommitted IDs: %+v", res.AcceptedReportIDs)
	}
}

func TestAuditFixServerDeletionCleanupAndSLARecycling(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	srv1 := &model.Server{Name: "srv-recycle-1", Status: model.ServerOnline}
	srv2 := &model.Server{Name: "srv-recycle-2", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv1); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateServer(ctx, srv2); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	nowUnix := time.Now().UTC().Unix()

	// Seed all account_activity_v1_* tables, mesh_operations, mesh_cloud_cleanups, global_probe_runs, and advance SLA enroll_cursor past srv1.ID.
	seedSQL := []struct {
		q    string
		args []any
	}{
		{`insert into account_activity_v1_boot_generation(server,stream,started_at) values(?,'kernel',?)`, []any{srv1.ID, nowUnix}},
		{`insert into account_activity_v1_retired_boot(server,stream,boot,started_at,high,floor,retired_at) values(?,'kernel','retired',?,10,2,?)`, []any{srv1.ID, nowUnix, nowUnix}},
		{`insert into account_activity_v1_inbox(server,stream,boot,seq,minute,digest,payload,gap,payload_bytes) values(?,'kernel','b1',1,?,X'01',X'7B7D',0,2)`, []any{srv1.ID, nowUnix}},
		{`insert into account_activity_v1_stream(server,stream,boot,retired,high,floor) values(?,'kernel','b1',X'',1,0)`, []any{srv1.ID}},
		{`insert into account_activity_v1_counter(server,stream,boot,minute,account,inbound,path,source,version,seq,up,down,bits) values(?,'kernel','b1',?,1,1,0,'s','v1',1,10,10,1)`, []any{srv1.ID, nowUnix}},
		{`insert into account_activity_v1_checkpoint(server,stream,boot,minute,account,inbound,path,source,version,seq,up,down,bits) values(?,'kernel','b1',?,1,1,0,'s','v1',1,10,10,1)`, []any{srv1.ID, nowUnix}},
		{`insert into account_activity_v1_expected(account,server,stream,minute,capable) values(1,?,'kernel',?,1)`, []any{srv1.ID, nowUnix}},
		{`insert into account_activity_v1_coverage(server,stream,minute,version,complete,aligned) values(?,'kernel',?,'v1',1,1)`, []any{srv1.ID, nowUnix}},
		{`insert into mesh_operations(id,kind,network_id,server_id,status,created_at,updated_at) values('op-1','activate',0,?,'succeeded',?,?)`, []any{srv1.ID, ts, ts}},
		{`insert into mesh_cloud_cleanups(network_id,server_id,cf_node_id,status,created_at,updated_at) values(0,?,'cf-1','pending',?,?)`, []any{srv1.ID, ts, ts}},
		{`insert into global_probe_runs(kind,status,request_json,server_ids_json,principal_id,created_at) values('ping','succeeded','{}',?,'p1',?)`, []any{`[` + strconvInt64(srv1.ID) + `,` + strconvInt64(srv2.ID) + `]`, ts}},
		{`update sla_projection_state set enroll_cursor=? where id=1`, []any{srv2.ID}},
	}
	for _, st := range seedSQL {
		if _, err := s.db.ExecContext(ctx, st.q, st.args...); err != nil {
			t.Fatalf("seed %s: %v", st.q, err)
		}
	}

	if err := s.DeleteServer(ctx, srv1.ID); err != nil {
		t.Fatalf("DeleteServer: %v", err)
	}
	for _, table := range []string{
		"account_activity_v1_boot_generation",
		"account_activity_v1_retired_boot",
		"account_activity_v1_inbox",
		"account_activity_v1_stream",
		"account_activity_v1_counter",
		"account_activity_v1_checkpoint",
		"account_activity_v1_expected",
		"account_activity_v1_coverage",
	} {
		var count int
		if err := s.db.QueryRowContext(ctx, `select count(*) from `+table+` where server=?`, srv1.ID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s still has %d rows for deleted server %d (err=%v)", table, count, srv1.ID, err)
		}
	}
	var meshOps, cleanupAttached int
	_ = s.db.QueryRowContext(ctx, `select count(*) from mesh_operations where server_id=?`, srv1.ID).Scan(&meshOps)
	_ = s.db.QueryRowContext(ctx, `select count(*) from mesh_cloud_cleanups where server_id=?`, srv1.ID).Scan(&cleanupAttached)
	if meshOps != 0 || cleanupAttached != 0 {
		t.Fatalf("mesh cleanup missed rows: ops=%d cleanups=%d", meshOps, cleanupAttached)
	}
	var runServerIDs string
	if err := s.db.QueryRowContext(ctx, `select server_ids_json from global_probe_runs limit 1`).Scan(&runServerIDs); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(runServerIDs, strconvInt64(srv1.ID)) {
		t.Fatalf("global_probe_runs.server_ids_json retained deleted server ID: %s", runServerIDs)
	}

	// Drain history cleanup queue so srv1.ID becomes eligible for recycling, then create a new server at srv1.ID.
	if _, err := s.PurgeServerHistoryBatch(ctx, srv1.ID, 1000); err != nil {
		t.Fatalf("PurgeServerHistoryBatch: %v", err)
	}
	if _, err := s.drainHistoryCleanupQueue(ctx, 100); err != nil {
		t.Fatalf("drainHistoryCleanupQueue: %v", err)
	}
	recycled := &model.Server{Name: "srv-recycled", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, recycled); err != nil {
		t.Fatal(err)
	}
	if recycled.ID != srv1.ID {
		t.Fatalf("expected recycled ID %d, got %d", srv1.ID, recycled.ID)
	}
	if _, err := s.scanSLAProjectionEvents(ctx, time.Now().UTC(), 100); err != nil {
		t.Fatalf("scanSLAProjectionEvents init: %v", err)
	}
	if _, err := s.scanSLAProjectionEvents(ctx, time.Now().UTC(), 100); err != nil {
		t.Fatalf("scanSLAProjectionEvents enroll: %v", err)
	}
	var enrolled int
	if err := s.db.QueryRowContext(ctx, `select count(*) from sla_projection_servers where server_id=?`, recycled.ID).Scan(&enrolled); err != nil || enrolled != 1 {
		t.Fatalf("recycled server %d was skipped by SLA projection: enrolled=%d err=%v", recycled.ID, enrolled, err)
	}
}

func TestAuditFixBuiltinSnellTFOSurvivesRestartAndExactPresetCounts(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "presets.sqlite")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := s.ListSnellProfiles(ctx)
	if err != nil || len(profiles) == 0 {
		t.Fatalf("ListSnellProfiles: %v len=%d", err, len(profiles))
	}
	target := profiles[0]
	target.TCPFastOpen = false
	if _, err := s.UpdateSnellProfile(ctx, &target); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	reloaded, err := s.GetSnellProfile(ctx, target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.TCPFastOpen {
		t.Fatal("builtin Snell profile tcp_fast_open=false was overwritten to true on restart")
	}

	// Verify exact JSON match prevents LIKE prefix collision (preset ID 1 vs 10).
	srv := &model.Server{Name: "preset-srv", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	p1 := &model.NodePreset{Kind: "ss-2022-128", Name: "p1", Protocol: "shadowsocks", ConfigJSON: `{"method":"2022-blake3-aes-128-gcm"}`}
	if err := s.CreateNodePreset(ctx, p1); err != nil {
		t.Fatal(err)
	}
	// Create an inbound referencing node_preset_id = p1.ID*10 (shares prefix with p1.ID).
	inb := &model.Inbound{ServerID: srv.ID, Name: "ss-1", Protocol: "shadowsocks", ListenIP: "0.0.0.0", Port: 20001, ConfigJSON: `{"node_preset_id":` + strconvInt64(p1.ID*10) + `}`, Enabled: true}
	if err := s.CreateInbound(ctx, inb); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteNodePreset(ctx, p1.ID); err != nil {
		t.Fatalf("DeleteNodePreset hit LIKE prefix collision: %v", err)
	}
}

func TestAuditFixCompleteTaskChangedFleetStateAndAgentFailures(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	srv1 := &model.Server{Name: "upd-1", AgentID: "agent-1", Status: model.ServerOnline}
	srv2 := &model.Server{Name: "upd-2", AgentID: "agent-2", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv1); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateServer(ctx, srv2); err != nil {
		t.Fatal(err)
	}
	task := &model.AgentTask{ServerID: srv1.ID, Type: model.AgentTaskTypeUpdateAgent, Status: "pending", PayloadJSON: `{}`}
	if err := s.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	changed, err := s.CompleteTaskChanged(ctx, task.ID, "succeeded", `{"ok":true}`)
	if err != nil || !changed {
		t.Fatalf("first CompleteTaskChanged = (%v, %v), want (true, nil)", changed, err)
	}
	changed, err = s.CompleteTaskChanged(ctx, task.ID, "succeeded", `{"ok":true}`)
	if err != nil || changed {
		t.Fatalf("second CompleteTaskChanged = (%v, %v), want (false, nil)", changed, err)
	}

	// UpdateAgentFleetState atomicity.
	state, err := s.UpdateAgentFleetState(ctx, func(st *AgentFleetState) bool {
		st.Paused = true
		st.LastPauseReason = "circuit_open"
		return true
	})
	if err != nil || !state.Paused || state.LastPauseReason != "circuit_open" {
		t.Fatalf("UpdateAgentFleetState = (%+v, %v)", state, err)
	}

	// ListAgentUpdateFailures excludes stale old-build errors (< 6 rounds) but keeps auto-stopped (>= 6 rounds).
	if err := s.SaveAgentUpdateRetry(ctx, AgentUpdateRetry{ServerID: srv1.ID, TargetBuild: "old-build", Attempts: 1, FailureRound: 1, LastError: "old transient"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAgentUpdateRetry(ctx, AgentUpdateRetry{ServerID: srv2.ID, TargetBuild: "old-build", Attempts: 6, FailureRound: 6, LastError: "auto stopped"}); err != nil {
		t.Fatal(err)
	}
	failures, total, err := s.ListAgentUpdateFailures(ctx, "new-build", 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(failures) != 1 || failures[0].ServerID != srv2.ID {
		t.Fatalf("ListAgentUpdateFailures = (%+v, total=%d), want only auto-stopped srv2", failures, total)
	}
}

func TestAuditFixDeviceRetirementPostGraceAndUserGroupCustomPathPolicy(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	// UserGroup subscription_custom_path_policy persistence + partial update preservation.
	grp := &model.UserGroup{Name: "custom-path-vip", Role: model.RoleViewer, Enabled: true, SubscriptionCustomPathPolicy: model.SubscriptionCustomPathAllow}
	if err := s.CreateUserGroup(ctx, grp); err != nil {
		t.Fatal(err)
	}
	gotGrp, err := s.GetUserGroup(ctx, grp.ID)
	if err != nil || gotGrp.SubscriptionCustomPathPolicy != model.SubscriptionCustomPathAllow {
		t.Fatalf("GetUserGroup policy = %+v err=%v", gotGrp, err)
	}
	// Updating with empty policy preserves existing override.
	if err := s.UpdateUserGroup(ctx, &model.UserGroup{ID: grp.ID, Name: "custom-path-vip-2", Role: model.RoleViewer, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	gotGrp, err = s.GetUserGroup(ctx, grp.ID)
	if err != nil || gotGrp.SubscriptionCustomPathPolicy != model.SubscriptionCustomPathAllow {
		t.Fatalf("partial UpdateUserGroup lost policy: %+v err=%v", gotGrp, err)
	}
	// Setting back to inherit clears override.
	gotGrp.SubscriptionCustomPathPolicy = model.SubscriptionCustomPathInherit
	if err := s.UpdateUserGroup(ctx, gotGrp); err != nil {
		t.Fatal(err)
	}
	gotGrp, err = s.GetUserGroup(ctx, grp.ID)
	if err != nil || gotGrp.SubscriptionCustomPathPolicy != model.SubscriptionCustomPathInherit {
		t.Fatalf("inherit UpdateUserGroup failed: %+v err=%v", gotGrp, err)
	}

	// Device retirement post-grace direct revoke from review (no deadlock).
	u := &model.User{Username: "retire-u", Role: model.RoleViewer, Status: "active", ProxyUUID: "uuid-r", ProxyPassword: "pass"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-24 * time.Hour)
	nowTime := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx, `insert into user_devices(id,device_id_hash,user_id,name,token_hash,token_prefix,credential_epoch,status,proxy_access_state,created_at,updated_at) values('dev-1','dh-1',?,'dev-1','hash-r','pre',1,'active','active',?,?)`, u.ID, past.Format(time.RFC3339Nano), past.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `insert or replace into device_retirement_initial_grace(id,deadline) values(1,?)`, past.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	batch, err := s.StartDeviceRetirement(ctx, "admin", "post-grace", nowTime.Add(time.Hour), nowTime)
	if err != nil {
		t.Fatalf("StartDeviceRetirement: %v", err)
	}
	if err := s.ReviewDeviceRetirement(ctx, batch.ID, u.ID, "account_authorized", "done"); err != nil {
		t.Fatalf("ReviewDeviceRetirement: %v", err)
	}
	if err := s.RevokeDeviceRetirement(ctx, batch.ID, nowTime); err != nil {
		t.Fatalf("RevokeDeviceRetirement post-grace deadlocked: %v", err)
	}
}

func TestAuditFixAccountAuditStatusSubscriptionActivityAndMetricDailyCutoff(t *testing.T) {
	ctx := context.Background()
	s := openAuditFixStore(t)

	// Admin without proxy access + disabled user must not cause snapshots_missing.
	admin := &model.User{Username: "plain-admin", Role: model.RoleAdmin, Status: "active"}
	disabled := &model.User{Username: "disabled-u", Role: model.RoleViewer, Status: "disabled"}
	active := &model.User{Username: "active-proxy-u", Role: model.RoleViewer, Status: "active"}
	for _, u := range []*model.User{admin, disabled, active} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	nowTime := time.Now().UTC().Truncate(time.Minute)
	snap := auditrisk.Snapshot{
		AccountID:   active.ID,
		Status:      "evaluated",
		AsOf:        nowTime,
		WindowEnd:   nowTime,
		WindowStart: nowTime.Add(-30 * time.Minute),
		Activity:    &auditrisk.Score{Lower: 0, Upper: 0, Status: "complete"},
		Policy:      auditrisk.DefaultPolicy(),
		Versions:    auditrisk.Versions{Model: "v1", Source: "v1", Baseline: "v1"},
	}
	if err := s.SaveAccountAuditSnapshot(ctx, snap, 1); err != nil {
		t.Fatal(err)
	}
	// Insert >4096 clean (revision=evaluated) rows in account_activity_v1_dirty to confirm budget isn't tripped.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := int64(10000); i < 14200; i++ {
		if _, err := tx.ExecContext(ctx, `insert into account_activity_v1_dirty(account,revision,evaluated) values(?,1,1)`, i); err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	status, err := s.AccountAuditStatus(ctx, nil, true, nowTime)
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != "available" || len(status.Degradation) != 0 || status.PendingEvaluations == nil || *status.PendingEvaluations != 0 {
		t.Fatalf("AccountAuditStatus = %+v, want available with 0 pending and no degradation", status)
	}

	// Idle account subscription features with 7d continuous coverage + sub-second heartbeat tolerance.
	if err := s.SetAccountSubscriptionCoverage(ctx, true, nowTime); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `update account_subscription_coverage set started_at=?, last_at=? where id=1`, nowTime.Add(-8*24*time.Hour).Unix(), nowTime.Add(time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	idleFeatures, err := s.LoadAccountSubscriptionFeaturesForVersion(ctx, active.ID, nowTime, "src-v1")
	if err != nil {
		t.Fatal(err)
	}
	if !idleFeatures.HistoryComplete || idleFeatures.CandidateUpper != 0 || idleFeatures.State.SourceVersion != "src-v1" {
		t.Fatalf("idle account features = %+v, want HistoryComplete=true CandidateUpper=0", idleFeatures)
	}
	// Record observation at nowTime while coverage last_at is nowTime+1s (sub-second race): must NOT poison HistoryUnknownUntil.
	obs := auditactivity.SubscriptionObservation{
		At:                    nowTime,
		Source:                "s1",
		Representation:        "mihomo",
		ConfigurationRevision: "rev1",
		TokenVersion:          "tok1",
		SourceVersion:         "src-v1",
		Success:               true,
		IdentityTrusted:       true,
		SourceUsable:          true,
	}
	if err := s.RecordAccountSubscriptionActivity(ctx, active.ID, obs); err != nil {
		t.Fatal(err)
	}
	afterObs, err := s.LoadAccountSubscriptionFeatures(ctx, active.ID, nowTime)
	if err != nil {
		t.Fatal(err)
	}
	if !afterObs.HistoryComplete || !afterObs.State.HistoryUnknownUntil.IsZero() {
		t.Fatalf("sub-second heartbeat race poisoned subscription history: %+v", afterObs)
	}

	// PurgeMetricHistoryBefore must preserve server_metric_daily on the cutoff day.
	srv := &model.Server{Name: "daily-cutoff-srv", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	cutoffDay := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := s.history.ExecContext(ctx, `insert into server_metric_daily(server_id,bucket_start,sample_count,updated_at) values(?,'2026-12-04',1,?),(?,'2026-12-05',1,?)`, srv.ID, nowTime.Format(time.RFC3339Nano), srv.ID, nowTime.Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PurgeMetricHistoryBefore(ctx, cutoffDay, cutoffDay); err != nil {
		t.Fatal(err)
	}
	var keptDay string
	if err := s.history.QueryRowContext(ctx, `select bucket_start from server_metric_daily where server_id=?`, srv.ID).Scan(&keptDay); err != nil || keptDay != "2026-12-05" {
		t.Fatalf("PurgeMetricHistoryBefore deleted cutoff day: kept=%q err=%v", keptDay, err)
	}

	// Latency observed_through must be UTC.
	acc := newLatencyAccumulator(nowTime.Add(-time.Hour), nowTime.Add(time.Minute), time.Minute)
	acc.add(latencyRollupDelta{
		key:   latencyRollupKey{start: nowTime.Unix(), revision: "r1"},
		kind:  "public",
		first: nowTime.UnixNano(),
		last:  nowTime.UnixNano(),
		basis: "measurement_v1",
	}, nowTime)
	res := acc.result()
	if res.ObservedThrough.Location() != time.UTC {
		t.Fatalf("ObservedThrough location = %v, want UTC", res.ObservedThrough.Location())
	}
}

func strconvInt64(v int64) string {
	return json.Number(strings.TrimSpace(fmtInt64(v))).String()
}

func fmtInt64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
