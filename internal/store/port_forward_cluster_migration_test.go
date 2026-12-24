package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

// TestPortForwardClusterColumnsPreviousSchema starts from the real previous
// port_forwards table (without cluster_mode, cluster_config_json, and
// cluster_state_json) and verifies idempotent upgrade, existing rule retention,
// and cluster persistence + server-deletion cleanup.
func TestPortForwardClusterColumnsPreviousSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "port-forward-cluster-upgrade.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	entry := &model.Server{Name: "entry-a", Status: model.ServerOnline}
	ix1 := &model.Server{Name: "ix-1", Status: model.ServerOnline}
	ix2 := &model.Server{Name: "ix-2", Status: model.ServerOnline}
	for _, s := range []*model.Server{entry, ix1, ix2} {
		if err := db.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`drop index if exists idx_port_forwards_source`,
		`alter table port_forwards rename to port_forwards_new`,
		`create table port_forwards (id integer primary key autoincrement, name text not null, source_server_id integer not null references servers(id) on delete cascade, target_server_id integer references servers(id) on delete cascade, listen_ip text not null default '', listen_port integer not null, target_address text not null default '', target_port integer not null, protocol text not null default 'tcp', backend text not null default 'realm', probe_mode text not null default 'apply', probe_interval_seconds integer not null default 300, priority integer not null default 100, config_json text not null default '{}', enabled integer not null default 1, created_at text not null, updated_at text not null, check(backend='realm'), check(probe_mode in ('never','apply','periodic')))`,
		`drop table port_forwards_new`,
		`create index idx_port_forwards_source on port_forwards(source_server_id, enabled, priority)`,
		`insert into port_forwards(id,name,source_server_id,target_server_id,listen_ip,listen_port,target_address,target_port,protocol,backend,probe_mode,probe_interval_seconds,priority,config_json,enabled,created_at,updated_at) values(1,'legacy-single',1,2,'0.0.0.0',10000,'203.0.113.10',443,'tcp','realm','periodic',300,100,'{}',1,'2026-12-01T00:00:00Z','2026-12-01T00:00:00Z')`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatalf("prepare previous schema with %q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err = Open(path)
	if err != nil {
		t.Fatalf("open upgraded store: %v", err)
	}
	defer db.Close()

	forwards, err := db.ListPortForwards(ctx)
	if err != nil || len(forwards) != 1 {
		t.Fatalf("forwards=%+v err=%v", forwards, err)
	}
	if forwards[0].ClusterMode != model.ForwardClusterModeSingle || forwards[0].ClusterConfig != nil {
		t.Fatalf("legacy row should default to single mode: %+v", forwards[0])
	}

	cluster := &model.PortForward{
		Name: "A-IX1/2-B", SourceServerID: entry.ID, ListenIP: "0.0.0.0", ListenPort: 10001,
		TargetPort: 20001, Protocol: model.ForwardProtocolTCPUDP, Backend: model.ForwardBackendRealm,
		ProbeMode: "periodic", ProbeIntervalSeconds: 300, Priority: 100, ConfigJSON: "{}", Enabled: true,
		ClusterMode: model.ForwardClusterModeFailover,
		ClusterConfig: &model.ForwardClusterConfig{
			Mode:                  model.ForwardClusterModeFailover,
			AutoRecover:           true,
			ExhaustedPolicy:       model.ForwardClusterExhaustedFallback,
			QuotaThresholdPercent: 100,
			Targets: []model.ForwardClusterTarget{
				{ID: "ix1", TargetServerID: ix1.ID, TargetPort: 20001, Weight: 1, Priority: 10, Enabled: true},
				{ID: "ix2", TargetServerID: ix2.ID, TargetPort: 20002, Weight: 1, Priority: 20, Enabled: true},
			},
		},
		ClusterState: &model.ForwardClusterState{ActiveTargetIDs: []string{"ix1"}},
	}
	if err := db.CreatePortForward(ctx, cluster); err != nil {
		t.Fatal(err)
	}

	// Reopen must remain idempotent and preserve the cluster row.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	stored, err := db.GetPortForward(ctx, cluster.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.ClusterMode != model.ForwardClusterModeFailover || stored.ClusterConfig == nil || len(stored.ClusterConfig.Targets) != 2 {
		t.Fatalf("reopened cluster mismatch: %+v", stored)
	}

	// Deleting IX-1 must prune IX-1 from the cluster without deleting the cluster itself.
	if err := db.DeleteServer(ctx, ix1.ID); err != nil {
		t.Fatal(err)
	}
	afterDelete, err := db.GetPortForward(ctx, cluster.ID)
	if err != nil {
		t.Fatalf("cluster should survive deletion of one target server: %v", err)
	}
	if afterDelete.ClusterConfig == nil || len(afterDelete.ClusterConfig.Targets) != 1 || afterDelete.ClusterConfig.Targets[0].ID != "ix2" {
		t.Fatalf("expected only ix2 target remaining, got %+v", afterDelete.ClusterConfig)
	}
}
