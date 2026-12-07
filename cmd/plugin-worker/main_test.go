package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/pluginrpc"
	"github.com/OboardProject/oboard/internal/pluginruntime"
	"github.com/OboardProject/oboard/internal/pluginsandbox"
)

func TestPluginWorkerRunsConcurrentlyUpToConcurrencyLimit(t *testing.T) {
	var mu sync.Mutex
	leases := []*pluginrpc.RunLease{
		{RunUUID: "prun_1", LeaseGeneration: 1},
		{RunUUID: "prun_2", LeaseGeneration: 1},
	}
	completed := map[string]string{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rpc/plugins/heartbeat":
			_ = json.NewEncoder(w).Encode(pluginrpc.HeartbeatResponse{Enabled: true})
		case "/rpc/plugins/lease":
			mu.Lock()
			var next *pluginrpc.RunLease
			if len(leases) > 0 {
				next = leases[0]
				leases = leases[1:]
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(pluginrpc.LeaseResponse{Run: next})
		case "/rpc/plugins/cancel-check":
			_ = json.NewEncoder(w).Encode(pluginrpc.CancelCheckResponse{Cancelled: false})
		case "/rpc/plugins/complete":
			var req pluginrpc.CompleteRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			completed[req.RunUUID] = req.Status
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	// Both runs must be active simultaneously to release the barrier; sequential execution would time out.
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	bothRunning := make(chan struct{})
	var closeOnce sync.Once

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := &http.Client{Transport: rewritePluginTransport{base: server.URL, rt: server.Client().Transport}}
	w := &worker{
		id:             "plw_test",
		client:         client,
		isolation:      pluginsandbox.IsolationStatus{Available: true, Mode: "test"},
		maxConcurrency: 2,
		runFn: func(runCtx context.Context, _ string, _ pluginruntime.RunnerRequest, _ pluginruntime.CallFunc) pluginruntime.Report {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 {
				closeOnce.Do(func() { close(bothRunning) })
			}
			select {
			case <-bothRunning:
			case <-runCtx.Done():
			}
			return pluginruntime.Report{}
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runLoop(ctx, 20*time.Millisecond)
	}()

	select {
	case <-bothRunning:
	case <-ctx.Done():
		t.Fatal("worker did not execute 2 leased runs concurrently")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(completed)
		mu.Unlock()
		if n == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if maxInFlight.Load() < 2 {
		t.Fatalf("max concurrent runs = %d, want >= 2", maxInFlight.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if completed["prun_1"] != "succeeded" || completed["prun_2"] != "succeeded" {
		t.Fatalf("completed runs = %#v", completed)
	}
}

type rewritePluginTransport struct {
	base string
	rt   http.RoundTripper
}

func (r rewritePluginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rewritten, err := http.NewRequestWithContext(req.Context(), req.Method, r.base+req.URL.RequestURI(), req.Body)
	if err != nil {
		return nil, err
	}
	rewritten.Header = req.Header.Clone()
	return r.rt.RoundTrip(rewritten)
}
