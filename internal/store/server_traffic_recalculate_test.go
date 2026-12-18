package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestServerTrafficCounterDeltaCases(t *testing.T) {
	tests := []struct {
		name               string
		prevUp, prevDown   uint64
		currUp, currDown   uint64
		wantUp, wantDown   uint64
	}{
		{"normal increase", 100, 200, 150, 320, 50, 120},
		{"period rollover", 1000, 2000, 25, 40, 25, 40},
		{"rollover with zero prev upload", 0, 2000, 25, 40, 25, 40},
		{"rollover with zero prev download", 1000, 0, 25, 40, 25, 40},
		{"collapse download into upload", 500, 1000, 1520, 15, 20, 15},
		{"identical", 300, 400, 300, 400, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotUp, gotDown := serverTrafficCounterDelta(tc.prevUp, tc.prevDown, tc.currUp, tc.currDown)
			if gotUp != tc.wantUp || gotDown != tc.wantDown {
				t.Fatalf("delta(%d,%d -> %d,%d) = (%d,%d), want (%d,%d)", tc.prevUp, tc.prevDown, tc.currUp, tc.currDown, gotUp, gotDown, tc.wantUp, tc.wantDown)
			}
		})
	}
}

func TestServerTrafficRecalculateAcrossMetricSamplesAndProxyStats(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "recalc.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	srv := &model.Server{
		Name:             "tokyo",
		ListenIP:         "0.0.0.0",
		PortRangeStart:   10000,
		PortRangeEnd:     11000,
		TrafficResetMode: model.TrafficResetMonthly,
		TrafficResetDay:  1,
	}
	if err := db.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	user := &model.User{
		Username:      "alice",
		PasswordHash:  "hash",
		Role:          model.RoleViewer,
		Status:        "active",
		ProxyUUID:     "11111111-1111-4111-8111-111111111111",
		ProxyPassword: "secret",
	}
	if err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}

	loc := time.UTC
	newStart := time.Date(2026, 12, 10, 0, 0, 0, 0, loc)
	newEnd := time.Date(2027, 1, 10, 0, 0, 0, 0, loc)
	newWindow := model.ServerTrafficWindow{Key: "2026-12-10", Start: newStart, End: newEnd}

	history, err := db.historyDB()
	if err != nil {
		t.Fatal(err)
	}
	insertSample := func(at time.Time, up, down uint64) {
		t.Helper()
		if _, err := history.ExecContext(ctx, `insert into server_metric_samples(server_id,traffic_upload_bytes,traffic_download_bytes,sampled_at) values(?,?,?,?)`,
			srv.ID, up, down, at.UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
	// Baseline strictly before newStart: (1000, 2000)
	insertSample(time.Date(2026, 12, 9, 23, 55, 0, 0, loc), 1000, 2000)
	// Samples inside [newStart, now):
	// +200/+300 -> (1200, 2300)
	insertSample(time.Date(2026, 12, 11, 12, 0, 0, 0, loc), 1200, 2300)
	// Offline SaveMetricReport replay row with (0, 0) must be skipped and not cause double counting.
	insertSample(time.Date(2026, 12, 12, 12, 0, 0, 0, loc), 0, 0)
	// +300/+400 -> (1500, 2700)
	insertSample(time.Date(2026, 12, 13, 12, 0, 0, 0, loc), 1500, 2700)
	// Simulated old period rollover inside the window: drops to (40, 60) -> +40/+60
	insertSample(time.Date(2026, 12, 15, 0, 5, 0, 0, loc), 40, 60)
	// +60/+90 -> (100, 150)
	insertSample(time.Date(2026, 12, 16, 12, 0, 0, 0, loc), 100, 150)

	// Live server_telemetry snapshot 1 minute after the last sample: +25/+35 -> (125, 185)
	liveAt := time.Date(2026, 12, 16, 12, 1, 0, 0, loc)
	if _, err := db.db.ExecContext(ctx, `update server_telemetry set period_key='2026-12-01', period_start='2026-12-01T00:00:00Z', period_end='2027-01-01T00:00:00Z', traffic_upload_bytes=125, traffic_download_bytes=185, last_reported_at=? where server_id=?`,
		liveAt.Format(time.RFC3339Nano), srv.ID); err != nil {
		t.Fatal(err)
	}

	// Proxy traffic_stats: one row before newStart (excluded), two rows inside [newStart, newEnd) (included, including fractional second on boundary).
	for _, row := range []struct {
		at       string
		up, down int64
	}{
		{"2026-12-09T23:59:59.999999999Z", 9999, 8888},
		{"2026-12-10T00:00:00.123456789Z", 111, 222},
		{"2026-12-15T08:00:00Z", 333, 444},
	} {
		if _, err := db.db.ExecContext(ctx, `insert into traffic_stats(server_id,user_id,upload_bytes,download_bytes,created_at) values(?,?,?,?,?)`,
			srv.ID, user.ID, row.up, row.down, row.at); err != nil {
			t.Fatal(err)
		}
	}

	serviceStart := time.Date(2026, 12, 10, 0, 0, 0, 0, loc)
	srv.ServiceStartAt = &serviceStart
	srv.TrafficResetMode = model.TrafficResetMonthDay
	srv.TrafficResetDay = 10

	if err := db.UpdateServerSettings(ctx, srv, ServerUpdateOptions{
		TrafficCycleAction: ServerTrafficCycleActionRecalculate,
		TrafficWindow:      newWindow,
	}); err != nil {
		t.Fatal(err)
	}

	// Expected host: (1200-1000)+(1500-1200)+40+(100-40)+(125-100) = 200+300+40+60+25 = 625
	// Expected down: (2300-2000)+(2700-2300)+60+(150-60)+(185-150) = 300+400+60+90+35 = 885
	// Expected proxy: 111+333 = 444 up, 222+444 = 666 down
	if srv.TrafficUploadBytes != 625 || srv.TrafficDownloadBytes != 885 {
		t.Fatalf("returned host traffic = %d/%d, want 625/885", srv.TrafficUploadBytes, srv.TrafficDownloadBytes)
	}
	if srv.ProxyTrafficUploadBytes != 444 || srv.ProxyTrafficDownloadBytes != 666 {
		t.Fatalf("returned proxy traffic = %d/%d, want 444/666", srv.ProxyTrafficUploadBytes, srv.ProxyTrafficDownloadBytes)
	}

	reloaded, err := db.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.TrafficUploadBytes != 625 || reloaded.TrafficDownloadBytes != 885 {
		t.Fatalf("persisted host traffic = %d/%d, want 625/885", reloaded.TrafficUploadBytes, reloaded.TrafficDownloadBytes)
	}
	if reloaded.ProxyTrafficUploadBytes != 444 || reloaded.ProxyTrafficDownloadBytes != 666 {
		t.Fatalf("persisted proxy traffic = %d/%d, want 444/666", reloaded.ProxyTrafficUploadBytes, reloaded.ProxyTrafficDownloadBytes)
	}
	if reloaded.ServiceStartAt == nil || !reloaded.ServiceStartAt.Equal(serviceStart) {
		t.Fatalf("service_start_at did not persist on update: got %v, want %v", reloaded.ServiceStartAt, serviceStart)
	}
}

func TestServerTrafficRecalculateMergesHourlyAndRawHistory(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "recalc-hourly.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	srv := &model.Server{
		Name:             "osaka",
		ListenIP:         "0.0.0.0",
		PortRangeStart:   10000,
		PortRangeEnd:     11000,
		TrafficResetMode: model.TrafficResetMonthly,
		TrafficResetDay:  1,
	}
	if err := db.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}

	loc := time.UTC
	newStart := time.Date(2026, 12, 5, 0, 0, 0, 0, loc)
	newEnd := time.Date(2027, 1, 5, 0, 0, 0, 0, loc)
	newWindow := model.ServerTrafficWindow{Key: "2026-12-05", Start: newStart, End: newEnd}

	history, err := db.historyDB()
	if err != nil {
		t.Fatal(err)
	}
	// Hourly baseline before Dec 5: (500, 1000)
	if _, err := history.ExecContext(ctx, `insert into server_metric_hourly(server_id,bucket_start,traffic_upload_last,traffic_download_last,last_sampled_at,updated_at) values(?,?,?,?,?,?)`,
		srv.ID, "2026-12-04T23:00:00Z", 500, 1000, "2026-12-04T23:58:00Z", "2026-12-05T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Hourly bucket in [Dec 5, rawFloor): (800, 1600)
	if _, err := history.ExecContext(ctx, `insert into server_metric_hourly(server_id,bucket_start,traffic_upload_last,traffic_download_last,last_sampled_at,updated_at) values(?,?,?,?,?,?)`,
		srv.ID, "2026-12-08T10:00:00Z", 800, 1600, "2026-12-08T10:58:00Z", "2026-12-08T11:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Overlapping hourly bucket for the same hour raw samples begin (must not double-count):
	if _, err := history.ExecContext(ctx, `insert into server_metric_hourly(server_id,bucket_start,traffic_upload_last,traffic_download_last,last_sampled_at,updated_at) values(?,?,?,?,?,?)`,
		srv.ID, "2026-12-12T10:00:00Z", 1100, 2200, "2026-12-12T10:58:00Z", "2026-12-12T11:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Raw samples starting at Dec 12 10:05:
	if _, err := history.ExecContext(ctx, `insert into server_metric_samples(server_id,traffic_upload_bytes,traffic_download_bytes,sampled_at) values(?,?,?,?)`,
		srv.ID, 1050, 2100, "2026-12-12T10:05:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := history.ExecContext(ctx, `insert into server_metric_samples(server_id,traffic_upload_bytes,traffic_download_bytes,sampled_at) values(?,?,?,?)`,
		srv.ID, 1100, 2200, "2026-12-12T10:58:00Z"); err != nil {
		t.Fatal(err)
	}

	srv.TrafficResetMode = model.TrafficResetMonthDay
	srv.TrafficResetDay = 5
	if err := db.UpdateServerSettings(ctx, srv, ServerUpdateOptions{
		TrafficCycleAction: ServerTrafficCycleActionRecalculate,
		TrafficWindow:      newWindow,
	}); err != nil {
		t.Fatal(err)
	}
	// Expected: 1100 - 500 = 600 up, 2200 - 1000 = 1200 down.
	if srv.TrafficUploadBytes != 600 || srv.TrafficDownloadBytes != 1200 {
		t.Fatalf("merged host traffic = %d/%d, want 600/1200", srv.TrafficUploadBytes, srv.TrafficDownloadBytes)
	}
}

func TestServerTrafficCycleResetAndAuthoritativeHealthReportWindow(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "reset-and-health.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	srv := &model.Server{
		Name:             "hk",
		ListenIP:         "0.0.0.0",
		PortRangeStart:   10000,
		PortRangeEnd:     11000,
		TrafficResetMode: model.TrafficResetMonthly,
		TrafficResetDay:  1,
	}
	if err := db.CreateServer(ctx, srv); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	oldWindow := model.ServerTrafficWindow{
		Key:   "2026-12-01",
		Start: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	newWindow := model.ServerTrafficWindow{
		Key:   "2026-12-15",
		Start: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
	}

	// Establish baseline and traffic under day 1.
	if _, err := db.ApplyHealthReport(ctx, srv.ID, model.HealthReport{Status: model.ServerOnline, NetworkTotalUploadBytes: 1000, NetworkTotalDownloadBytes: 2000, Timestamp: t0}, oldWindow); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApplyHealthReport(ctx, srv.ID, model.HealthReport{Status: model.ServerOnline, NetworkTotalUploadBytes: 1300, NetworkTotalDownloadBytes: 2600, Timestamp: t0.Add(30 * time.Second)}, oldWindow); err != nil {
		t.Fatal(err)
	}

	// Switch to day 15 and recalculate (all traffic happened on Dec 16 >= Dec 15 -> 300/600).
	srv, err = db.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	srv.TrafficResetMode = model.TrafficResetMonthDay
	srv.TrafficResetDay = 15
	if err := db.UpdateServerSettings(ctx, srv, ServerUpdateOptions{
		TrafficCycleAction: ServerTrafficCycleActionRecalculate,
		TrafficWindow:      newWindow,
	}); err != nil {
		t.Fatal(err)
	}
	if srv.TrafficUploadBytes != 300 || srv.TrafficDownloadBytes != 600 {
		t.Fatalf("recalculated = %d/%d, want 300/600", srv.TrafficUploadBytes, srv.TrafficDownloadBytes)
	}

	// Immediately receive a health report from an Agent session holding stale oldWindow,
	// with WindowForPolicy reading the DB's authoritative reset day (15).
	res, err := db.ApplyHealthReportWithOptions(ctx, srv.ID, model.HealthReport{
		Status:                    model.ServerOnline,
		NetworkTotalUploadBytes:   1350,
		NetworkTotalDownloadBytes: 2700,
		Timestamp:                 t0.Add(60 * time.Second),
	}, oldWindow, ApplyHealthReportOptions{
		WindowForPolicy: func(mode string, day int) model.ServerTrafficWindow {
			if mode == model.TrafficResetMonthDay && day == 15 {
				return newWindow
			}
			return oldWindow
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Curr.TrafficUploadBytes != 350 || res.Curr.TrafficDownloadBytes != 700 {
		t.Fatalf("after health report = %d/%d, want 350/700 (must not wipe recalculated traffic)", res.Curr.TrafficUploadBytes, res.Curr.TrafficDownloadBytes)
	}

	// Now explicitly choose Reset when switching to day 16 -> zeroes both host and proxy traffic.
	srv, err = db.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	day16Window := model.ServerTrafficWindow{
		Key:   "2026-12-16",
		Start: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2027, 1, 16, 0, 0, 0, 0, time.UTC),
	}
	srv.TrafficResetDay = 16
	if err := db.UpdateServerSettings(ctx, srv, ServerUpdateOptions{
		TrafficCycleAction: ServerTrafficCycleActionReset,
		TrafficWindow:      day16Window,
	}); err != nil {
		t.Fatal(err)
	}
	if srv.TrafficUploadBytes != 0 || srv.TrafficDownloadBytes != 0 || srv.ProxyTrafficUploadBytes != 0 || srv.ProxyTrafficDownloadBytes != 0 {
		t.Fatalf("reset cycle action did not zero counters: %+v", srv)
	}
}
