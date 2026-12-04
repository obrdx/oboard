package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func TestDashboardLiveRateHistorySumsOnlineServersAndWrapsRing(t *testing.T) {
	var history dashboardLiveRateHistory
	t0 := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)

	// Record a live health update before seed to verify seed does not clobber fresher data.
	history.recordHealth(store.ServerRuntimeState{
		ServerID:           1,
		Status:             model.ServerOnline,
		NetworkUploadBPS:   500,
		NetworkDownloadBPS: 900,
	})
	history.seed([]model.Server{
		{ID: 1, Status: model.ServerOnline, NetworkUploadBPS: 1, NetworkDownloadBPS: 2, ProxyUploadBPS: 100, ProxyDownloadBPS: 200},
		{ID: 2, Status: model.ServerOnline, NetworkUploadBPS: 300, NetworkDownloadBPS: 400, ProxyUploadBPS: 50, ProxyDownloadBPS: 80},
		{ID: 3, Status: model.ServerOffline, NetworkUploadBPS: 9999, NetworkDownloadBPS: 9999, ProxyUploadBPS: 9999, ProxyDownloadBPS: 9999},
	}, t0)

	// Out-of-order older proxy traffic update must be ignored.
	history.recordProxy(1, 999, 999, t0.Add(-time.Second))

	first := history.recordSample(t0.Add(3 * time.Second))
	if first.HostUploadBPS != 800 || first.HostDownloadBPS != 1300 || first.ProxyUploadBPS != 150 || first.ProxyDownloadBPS != 280 {
		t.Fatalf("first sample = %+v, want host 800/1300 proxy 150/280", first)
	}

	// Refresh server 2 proxy rate, let server 1 proxy rate expire past 90s.
	history.recordProxy(2, 70, 120, t0.Add(80*time.Second))
	afterStale := history.recordSample(t0.Add(proxyRateStaleAfter + 5*time.Second))
	if afterStale.HostUploadBPS != 800 || afterStale.HostDownloadBPS != 1300 || afterStale.ProxyUploadBPS != 70 || afterStale.ProxyDownloadBPS != 120 {
		t.Fatalf("after stale sample = %+v, want host 800/1300 proxy 70/120", afterStale)
	}

	// Marking server 2 offline drops both its host and proxy rates.
	history.markOffline(2)
	afterOffline := history.recordSample(t0.Add(proxyRateStaleAfter + 8*time.Second))
	if afterOffline.HostUploadBPS != 500 || afterOffline.HostDownloadBPS != 900 || afterOffline.ProxyUploadBPS != 0 || afterOffline.ProxyDownloadBPS != 0 {
		t.Fatalf("after offline sample = %+v, want host 500/900 proxy 0/0", afterOffline)
	}

	// Forgetting server 1 removes it cleanly.
	history.forgetServer(1)
	afterForget := history.recordSample(t0.Add(proxyRateStaleAfter + 11*time.Second))
	if afterForget.HostUploadBPS != 0 || afterForget.HostDownloadBPS != 0 || afterForget.ProxyUploadBPS != 0 || afterForget.ProxyDownloadBPS != 0 {
		t.Fatalf("after forget sample = %+v, want all zero", afterForget)
	}

	// Wrap past ring capacity and verify chronological order and bounded size.
	history.recordHealth(store.ServerRuntimeState{ServerID: 4, Status: model.ServerOnline, NetworkUploadBPS: 10, NetworkDownloadBPS: 20})
	base := t0.Add(5 * time.Minute)
	totalWrites := dashboardLiveRateMaxSamples + 15
	for i := 0; i < totalWrites; i++ {
		history.recordHealth(store.ServerRuntimeState{
			ServerID:           4,
			Status:             model.ServerOnline,
			NetworkUploadBPS:   uint64(i + 1),
			NetworkDownloadBPS: uint64((i + 1) * 2),
		})
		history.recordSample(base.Add(time.Duration(i) * dashboardLiveRateInterval))
	}
	snap := history.snapshot()
	if snap.IntervalMS != int(dashboardLiveRateInterval/time.Millisecond) || snap.MaxSamples != dashboardLiveRateMaxSamples {
		t.Fatalf("snapshot meta = interval=%d max=%d", snap.IntervalMS, snap.MaxSamples)
	}
	if len(snap.Samples) != dashboardLiveRateMaxSamples {
		t.Fatalf("len(samples) = %d, want %d", len(snap.Samples), dashboardLiveRateMaxSamples)
	}
	wantFirst := uint64(totalWrites - dashboardLiveRateMaxSamples + 1)
	wantLast := uint64(totalWrites)
	if snap.Samples[0].HostUploadBPS != wantFirst || snap.Samples[len(snap.Samples)-1].HostUploadBPS != wantLast {
		t.Fatalf("wrapped range = %d..%d, want %d..%d", snap.Samples[0].HostUploadBPS, snap.Samples[len(snap.Samples)-1].HostUploadBPS, wantFirst, wantLast)
	}
	for i := 1; i < len(snap.Samples); i++ {
		if !snap.Samples[i].SampledAt.After(snap.Samples[i-1].SampledAt) {
			t.Fatalf("samples not strictly chronological at index %d: %s <= %s", i, snap.Samples[i].SampledAt, snap.Samples[i-1].SampledAt)
		}
	}
}

func TestDashboardPageDataIncludesLiveRatesWithoutActiveClients(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	srv := newTestServer(db, "test-secret", "")
	node := &model.Server{Name: "live-rate-node", AgentID: "agent-live-rate", ListenIP: "0.0.0.0", Status: model.ServerOnline}
	if err := db.CreateServer(ctx, node); err != nil {
		t.Fatal(err)
	}

	// Health + proxy reports must populate live rate history even with zero UI clients connected.
	now := time.Now().UTC()
	rawHealth, err := json.Marshal(model.HealthReport{
		AgentID:            node.AgentID,
		Status:             model.ServerOnline,
		NetworkUploadBPS:   400_000,
		NetworkDownloadBPS: 600_000,
		Timestamp:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.processAgentSocketMessage(ctx, node, map[string]json.RawMessage{"health_report": rawHealth}, "198.51.100.10")
	srv.publishProxyTraffic(&store.ServerProxyTraffic{ServerID: node.ID, UploadBPS: 12_000, DownloadBPS: 180_000}, now)
	srv.dashboardLiveRates.recordSample(now)
	srv.dashboardLiveRates.recordSample(now.Add(dashboardLiveRateInterval))

	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	page := request(t, h, http.MethodGet, "/api/v1/ui/page-data?page=dashboard&defer_traffic=1", token, nil, http.StatusOK)
	liveRates, ok := page["live_rates"].(map[string]any)
	if !ok {
		t.Fatalf("dashboard live_rates missing: %#v", page["live_rates"])
	}
	if liveRates["interval_ms"] != float64(3000) || liveRates["max_samples"] != float64(120) {
		t.Fatalf("live_rates config = %#v", liveRates)
	}
	samples, ok := liveRates["samples"].([]any)
	if !ok || len(samples) != 2 {
		t.Fatalf("live_rates samples = %#v", liveRates["samples"])
	}
	latest := samples[1].(map[string]any)
	if latest["proxy_upload_bps"] != float64(12_000) || latest["proxy_download_bps"] != float64(180_000) || latest["host_upload_bps"] != float64(400_000) || latest["host_download_bps"] != float64(600_000) {
		t.Fatalf("latest live_rate sample = %#v", latest)
	}

	// Non-operator users must not receive operator fleet live_rates.
	request(t, h, http.MethodPost, "/api/v1/ui/users", token, map[string]any{"username": "viewer", "password": "very-secure-password", "role": "viewer", "status": "active"}, http.StatusCreated)
	viewerLogin := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "viewer", "password": "very-secure-password"}, http.StatusOK)
	viewerPage := request(t, h, http.MethodGet, "/api/v1/ui/page-data?page=dashboard&defer_traffic=1", viewerLogin["token"].(string), nil, http.StatusOK)
	if _, exists := viewerPage["live_rates"]; exists {
		t.Fatalf("viewer dashboard leaked live_rates: %#v", viewerPage["live_rates"])
	}
}
