package controller

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

const (
	dashboardLiveRateInterval   = 3 * time.Second
	dashboardLiveRateMaxSamples = 120
)

type dashboardLiveRateSample struct {
	SampledAt        time.Time `json:"sampled_at"`
	ProxyUploadBPS   uint64    `json:"proxy_upload_bps"`
	ProxyDownloadBPS uint64    `json:"proxy_download_bps"`
	HostUploadBPS    uint64    `json:"host_upload_bps"`
	HostDownloadBPS  uint64    `json:"host_download_bps"`
}

type dashboardLiveRates struct {
	IntervalMS int                       `json:"interval_ms"`
	MaxSamples int                       `json:"max_samples"`
	Samples    []dashboardLiveRateSample `json:"samples"`
}

type liveServerRate struct {
	online           bool
	hasHealth        bool
	hasProxy         bool
	hostUploadBPS    uint64
	hostDownloadBPS  uint64
	proxyUploadBPS   uint64
	proxyDownloadBPS uint64
	proxyReportedAt  time.Time
}

// dashboardLiveRateHistory keeps a rolling in-memory ring buffer of fleet-wide
// proxy and host NIC throughput so opening the dashboard displays recent rate
// history immediately instead of waiting for browser-side collection.
type dashboardLiveRateHistory struct {
	mu      sync.Mutex
	servers map[int64]*liveServerRate
	ring    [dashboardLiveRateMaxSamples]dashboardLiveRateSample
	head    int
	count   int
}

func isServerOnlineStatus(status model.ServerStatus) bool {
	return strings.EqualFold(strings.TrimSpace(string(status)), string(model.ServerOnline))
}

func (h *dashboardLiveRateHistory) ensureServerLocked(serverID int64) *liveServerRate {
	if h.servers == nil {
		h.servers = make(map[int64]*liveServerRate)
	}
	entry := h.servers[serverID]
	if entry == nil {
		entry = &liveServerRate{}
		h.servers[serverID] = entry
	}
	return entry
}

func (h *dashboardLiveRateHistory) seed(servers []model.Server, now time.Time) {
	now = now.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, server := range servers {
		if server.ID <= 0 {
			continue
		}
		entry := h.ensureServerLocked(server.ID)
		if !entry.hasHealth {
			entry.online = isServerOnlineStatus(server.Status)
			entry.hostUploadBPS = server.NetworkUploadBPS
			entry.hostDownloadBPS = server.NetworkDownloadBPS
			entry.hasHealth = true
		}
		if !entry.hasProxy && (server.ProxyUploadBPS > 0 || server.ProxyDownloadBPS > 0) {
			entry.proxyUploadBPS = server.ProxyUploadBPS
			entry.proxyDownloadBPS = server.ProxyDownloadBPS
			entry.proxyReportedAt = now
			entry.hasProxy = true
		}
	}
}

func (h *dashboardLiveRateHistory) recordHealth(curr store.ServerRuntimeState) {
	if curr.ServerID <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	entry := h.ensureServerLocked(curr.ServerID)
	entry.online = isServerOnlineStatus(curr.Status)
	entry.hostUploadBPS = curr.NetworkUploadBPS
	entry.hostDownloadBPS = curr.NetworkDownloadBPS
	entry.hasHealth = true
}

func (h *dashboardLiveRateHistory) noteServerStatus(serverID int64, status model.ServerStatus) {
	if serverID <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	entry := h.ensureServerLocked(serverID)
	if !entry.hasHealth {
		entry.online = isServerOnlineStatus(status)
	}
}

func (h *dashboardLiveRateHistory) recordProxy(serverID int64, uploadBPS, downloadBPS uint64, at time.Time) {
	if serverID <= 0 {
		return
	}
	at = at.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	entry := h.ensureServerLocked(serverID)
	if entry.hasProxy && !entry.proxyReportedAt.IsZero() && at.Before(entry.proxyReportedAt) {
		return
	}
	entry.proxyUploadBPS = uploadBPS
	entry.proxyDownloadBPS = downloadBPS
	entry.proxyReportedAt = at
	entry.hasProxy = true
}

func (h *dashboardLiveRateHistory) markOffline(serverID int64) {
	if serverID <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	entry := h.ensureServerLocked(serverID)
	entry.online = false
	entry.hasHealth = true
}

func (h *dashboardLiveRateHistory) forgetServer(serverID int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.servers, serverID)
}

func (h *dashboardLiveRateHistory) recordSample(now time.Time) dashboardLiveRateSample {
	now = now.UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	sample := dashboardLiveRateSample{SampledAt: now}
	for _, entry := range h.servers {
		if !entry.online {
			continue
		}
		sample.HostUploadBPS += entry.hostUploadBPS
		sample.HostDownloadBPS += entry.hostDownloadBPS
		if !entry.proxyReportedAt.IsZero() && now.Sub(entry.proxyReportedAt) <= proxyRateStaleAfter {
			sample.ProxyUploadBPS += entry.proxyUploadBPS
			sample.ProxyDownloadBPS += entry.proxyDownloadBPS
		}
	}
	h.ring[h.head] = sample
	h.head = (h.head + 1) % len(h.ring)
	if h.count < len(h.ring) {
		h.count++
	}
	return sample
}

func (h *dashboardLiveRateHistory) snapshot() dashboardLiveRates {
	h.mu.Lock()
	defer h.mu.Unlock()
	samples := make([]dashboardLiveRateSample, h.count)
	if h.count > 0 {
		start := (h.head - h.count + len(h.ring)) % len(h.ring)
		first := copy(samples, h.ring[start:min(len(h.ring), start+h.count)])
		if first < h.count {
			copy(samples[first:], h.ring[:h.count-first])
		}
	}
	return dashboardLiveRates{
		IntervalMS: int(dashboardLiveRateInterval / time.Millisecond),
		MaxSamples: dashboardLiveRateMaxSamples,
		Samples:    samples,
	}
}

func (s *Server) runDashboardLiveRateSampler(ctx context.Context) {
	if servers, err := s.store.ListServers(ctx); err == nil {
		s.dashboardLiveRates.seed(servers, time.Now().UTC())
	}
	s.dashboardLiveRates.recordSample(time.Now().UTC())
	ticker := time.NewTicker(dashboardLiveRateInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.dashboardLiveRates.recordSample(now.UTC())
		}
	}
}
