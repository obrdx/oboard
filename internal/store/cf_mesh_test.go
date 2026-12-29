package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestStoreCFMeshFailureMetadataColumnMigration(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "legacy-mesh.db")

	// Bootstrap a valid database, then replace server_mesh_members and mesh_operations
	// with their exact pre-P0 schema (without failure_code, failed_stage, retryable).
	seed, err := Open(dbPath)
	if err != nil {
		t.Fatalf("seed Open failed: %v", err)
	}
	srv := &model.Server{Name: "kt-15", AgentID: "agent-kt15", AgentTokenHash: "hash-kt15", EntryAddress: "198.51.100.15"}
	if err := seed.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	net, err := seed.CreateInterconnectNetwork(ctx, model.InterconnectNetwork{
		Name:         "main",
		AccountID:    "acc-1",
		Organization: "obrdx",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = seed.Close()

	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyDDL := []string{
		`drop table server_mesh_members`,
		`drop table mesh_operations`,
		`create table server_mesh_members (server_id integer primary key references servers(id) on delete cascade, network_id integer not null references interconnect_networks(id) on delete restrict, desired_state text not null default 'inactive', activation_state text not null default 'inactive', cf_node_id text not null default '', cf_node_name text not null default '', actual_identity text not null default '', mesh_ip text not null default '', mesh_ipv6 text not null default '', mesh_interface text not null default '', client_version text not null default '', config_generation integer not null default 1, connection_state text not null default 'unknown', route_verified integer not null default 0, dns_verified integer not null default 0, distro_supported integer not null default 1, unsupported_reason text not null default '', conflict_reason text not null default '', pending_cloud_cleanup integer not null default 0, last_reported_at text, last_checked_at text, last_error text not null default '', created_at text not null, updated_at text not null)`,
		`create table mesh_operations (id text primary key, kind text not null, network_id integer not null default 0, server_id integer not null default 0, target_server_id integer not null default 0, stage text not null default '', status text not null default 'pending', cf_node_id text not null default '', agent_task_id integer not null default 0, steps_json text not null default '[]', attempt_count integer not null default 1, last_error text not null default '', cleanup_state text not null default '', created_by text not null default '', created_at text not null, updated_at text not null, completed_at text)`,
	}
	for _, stmt := range legacyDDL {
		if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
			_ = rawDB.Close()
			t.Fatalf("exec legacy ddl %q: %v", stmt, err)
		}
	}
	if _, err := rawDB.ExecContext(ctx, `insert into server_mesh_members(server_id, network_id, desired_state, activation_state, created_at, updated_at) values(?, ?, 'active', 'error', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')`, srv.ID, net.ID); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `insert into mesh_operations(id, kind, network_id, server_id, stage, status, created_at, updated_at) values('mop_old', 'activate', ?, ?, 'failed', 'failed', '2026-12-03T00:00:00Z', '2026-12-03T00:00:00Z')`, net.ID, srv.ID); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	_ = rawDB.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open on legacy mesh schema failed: %v", err)
	}
	defer st.Close()

	member, err := st.GetServerMeshMember(ctx, srv.ID)
	if err != nil || member == nil || member.ServerID != srv.ID {
		t.Fatalf("expected existing server_mesh_members row preserved, got %+v err=%v", member, err)
	}
	member.FailureCode = model.CFMeshFailureMissingDependency
	member.FailedStage = model.MeshStageInstall
	member.Retryable = true
	savedMember, err := st.UpsertServerMeshMember(ctx, *member)
	if err != nil || savedMember.FailureCode != model.CFMeshFailureMissingDependency || savedMember.FailedStage != model.MeshStageInstall || !savedMember.Retryable {
		t.Fatalf("expected migrated member failure columns writable, got %+v err=%v", savedMember, err)
	}

	op, err := st.GetMeshOperation(ctx, "mop_old")
	if err != nil || op == nil || op.ID != "mop_old" {
		t.Fatalf("expected existing mesh_operations row preserved, got %+v err=%v", op, err)
	}
	op.FailureCode = model.CFMeshFailureFetchTokenFailed
	op.FailedStage = model.MeshStageFetchToken
	op.Retryable = true
	savedOp, err := st.UpsertMeshOperation(ctx, *op)
	if err != nil || savedOp.FailureCode != model.CFMeshFailureFetchTokenFailed || savedOp.FailedStage != model.MeshStageFetchToken || !savedOp.Retryable {
		t.Fatalf("expected migrated operation failure columns writable, got %+v err=%v", savedOp, err)
	}
}

func TestStoreCFMeshClientChannelAndMemoryColumnsMigration(t *testing.T) {
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "prev-mesh-mem.db")

	seed, err := Open(dbPath)
	if err != nil {
		t.Fatalf("seed Open failed: %v", err)
	}
	srv := &model.Server{Name: "softbank", AgentID: "agent-sb", AgentTokenHash: "hash-sb", EntryAddress: "198.51.100.20"}
	if err := seed.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	net, err := seed.CreateInterconnectNetwork(ctx, model.InterconnectNetwork{
		Name:         "main",
		AccountID:    "acc-1",
		Organization: "obrdx",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = seed.Close()

	// Recreate the exact previous server_mesh_members schema (has failure_code/failed_stage/retryable,
	// lacks client_channel/warp_memory_bytes/warp_rss_bytes/warp_swap_bytes/warp_memory_limit_mb).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	prevDDL := []string{
		`drop table server_mesh_members`,
		`create table server_mesh_members (server_id integer primary key references servers(id) on delete cascade, network_id integer not null references interconnect_networks(id) on delete restrict, desired_state text not null default 'inactive', activation_state text not null default 'inactive', cf_node_id text not null default '', cf_node_name text not null default '', actual_identity text not null default '', mesh_ip text not null default '', mesh_ipv6 text not null default '', mesh_interface text not null default '', client_version text not null default '', config_generation integer not null default 1, connection_state text not null default 'unknown', route_verified integer not null default 0, dns_verified integer not null default 0, distro_supported integer not null default 1, unsupported_reason text not null default '', conflict_reason text not null default '', pending_cloud_cleanup integer not null default 0, last_reported_at text, last_checked_at text, last_error text not null default '', failure_code text not null default '', failed_stage text not null default '', retryable integer not null default 0, created_at text not null, updated_at text not null)`,
	}
	for _, stmt := range prevDDL {
		if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
			_ = rawDB.Close()
			t.Fatalf("exec prev ddl %q: %v", stmt, err)
		}
	}
	if _, err := rawDB.ExecContext(ctx, `insert into server_mesh_members(server_id, network_id, desired_state, activation_state, client_version, mesh_ip, created_at, updated_at) values(?, ?, 'active', 'active', '2026.9.3927.0', '100.96.0.5', '2026-12-20T00:00:00Z', '2026-12-20T00:00:00Z')`, srv.ID, net.ID); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	_ = rawDB.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open on previous mesh schema failed: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("repeated Migrate failed: %v", err)
	}

	member, err := st.GetServerMeshMember(ctx, srv.ID)
	if err != nil || member == nil || member.ClientVersion != "2026.9.3927.0" || member.ClientChannel != "" || member.WarpMemoryLimitMB != 0 {
		t.Fatalf("expected existing row preserved with zero defaults, got %+v err=%v", member, err)
	}
	member.ClientChannel = model.CFMeshChannelBeta
	member.ClientVersion = "2026.10.2792.1"
	member.WarpMemoryBytes = 72 * 1024 * 1024
	member.WarpRSSBytes = 85 * 1024 * 1024
	member.WarpSwapBytes = 4 * 1024 * 1024
	member.WarpMemoryLimitMB = 384
	saved, err := st.UpsertServerMeshMember(ctx, *member)
	if err != nil || saved.ClientChannel != model.CFMeshChannelBeta || saved.WarpMemoryBytes != 72*1024*1024 || saved.WarpMemoryLimitMB != 384 {
		t.Fatalf("expected migrated client channel & memory columns persisted, got %+v err=%v", saved, err)
	}
}
