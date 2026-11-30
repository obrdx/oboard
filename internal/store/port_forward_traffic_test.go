package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestPortForwardTrafficPreviousSchemaAndOperations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "oboard.sqlite")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	server := &model.Server{Name: "edge", PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10100}
	if err := db.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	forward := &model.PortForward{
		Name: "pf-1", SourceServerID: server.ID, ListenIP: "0.0.0.0", ListenPort: 10000,
		TargetAddress: "198.51.100.10", TargetPort: 443, Protocol: model.ForwardProtocolTCPUDP,
		Backend: model.ForwardBackendRealm, ProbeMode: "periodic", ProbeIntervalSeconds: 300,
		Priority: 100, ConfigJSON: "{}", Enabled: true,
	}
	if err := db.CreatePortForward(ctx, forward); err != nil {
		t.Fatal(err)
	}

	// Simulate the previous database state before port_forward_traffic tables existed.
	for _, stmt := range []string{
		`drop table if exists port_forward_traffic`,
		`drop table if exists port_forward_traffic_reports`,
	} {
		if _, err := db.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen from real previous state; tables and indexes must be created idempotently
	// without touching existing port_forwards or configuration_revision.
	db, err = Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	revBefore, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}

	sampledAt := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	applied, err := db.RecordPortForwardTrafficReport(ctx, server.ID, "rep-1", sampledAt, []model.PortForwardTrafficReportItem{
		{PortForwardID: forward.ID, UploadBytes: 1024, DownloadBytes: 4096},
	})
	if err != nil || !applied {
		t.Fatalf("first report applied=%v err=%v", applied, err)
	}
	// Duplicate report_id must be idempotent and never double-count.
	applied, err = db.RecordPortForwardTrafficReport(ctx, server.ID, "rep-1", sampledAt, []model.PortForwardTrafficReportItem{
		{PortForwardID: forward.ID, UploadBytes: 1024, DownloadBytes: 4096},
	})
	if err != nil || applied {
		t.Fatalf("duplicate report applied=%v err=%v", applied, err)
	}
	applied, err = db.RecordPortForwardTrafficReport(ctx, server.ID, "rep-2", sampledAt.Add(time.Minute), []model.PortForwardTrafficReportItem{
		{PortForwardID: forward.ID, UploadBytes: 500, DownloadBytes: 1500},
	})
	if err != nil || !applied {
		t.Fatalf("second report applied=%v err=%v", applied, err)
	}

	got, err := db.GetPortForwardTraffic(ctx, forward.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.UploadBytes != 1524 || got.DownloadBytes != 5596 || got.TotalBytes != 7120 || got.LastReportedAt == nil {
		t.Fatalf("unexpected traffic row: %+v", got)
	}

	revAfter, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revAfter != revBefore {
		t.Fatalf("port forward traffic advanced configuration_revision from %d to %d", revBefore, revAfter)
	}

	reset, err := db.ResetPortForwardTraffic(ctx, forward.ID, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reset.UploadBytes != 0 || reset.DownloadBytes != 0 || reset.TotalBytes != 0 || reset.ResetAt == nil {
		t.Fatalf("unexpected reset row: %+v", reset)
	}

	// Later reports accumulate on top of the zeroed counter.
	applied, err = db.RecordPortForwardTrafficReport(ctx, server.ID, "rep-3", sampledAt.Add(2*time.Minute), []model.PortForwardTrafficReportItem{
		{PortForwardID: forward.ID, UploadBytes: 200, DownloadBytes: 300},
	})
	if err != nil || !applied {
		t.Fatalf("post-reset report applied=%v err=%v", applied, err)
	}
	got, err = db.GetPortForwardTraffic(ctx, forward.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.UploadBytes != 200 || got.DownloadBytes != 300 || got.TotalBytes != 500 {
		t.Fatalf("unexpected post-reset traffic: %+v", got)
	}

	// Deleting the forward's server removes its traffic records cleanly.
	if err := db.DeleteServer(ctx, server.ID); err != nil {
		t.Fatal(err)
	}
	remaining, err := db.ListPortForwardTraffic(ctx, 0, 0)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected traffic cleaned on server delete, got=%#v err=%v", remaining, err)
	}
}
