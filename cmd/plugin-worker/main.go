// oboard-plugin-worker leases plugin runs from the Controller over a Unix
// socket and executes each one in a disposable, isolated runner. The worker
// itself only speaks to the Controller socket; it never opens network
// connections, and runners have no network namespace at all.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/OboardProject/oboard/internal/pluginrpc"
	"github.com/OboardProject/oboard/internal/pluginruntime"
	"github.com/OboardProject/oboard/internal/pluginsandbox"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/version"
)

func main() {
	if hasFlag(os.Args[1:], "-isolation-probe") {
		pluginruntime.ServeIsolationProbe()
		return
	}
	if hasFlag(os.Args[1:], "-runner") {
		pluginruntime.ServeRunner()
		return
	}
	showVersion := flag.Bool("version", false, "print version and exit")
	socketPath := flag.String("socket", env("OBOARD_PLUGIN_WORKER_SOCKET", "/run/oboard/plugin-worker/rpc.sock"), "Controller Plugin Worker Unix socket")
	pollInterval := flag.Duration("poll-interval", 2*time.Second, "idle queue poll interval")
	maxConcurrency := flag.Int("max-concurrency", envInt("OBOARD_PLUGIN_WORKER_MAX_CONCURRENCY", defaultMaxWorkerConcurrency), "maximum concurrent plugin runs (1-8)")
	flag.Parse()
	if *showVersion {
		fmt.Println("OBoard Plugin Worker", version.String())
		return
	}
	random, err := security.RandomToken(12)
	if err != nil {
		log.Fatal(err)
	}
	concurrency := clampWorkerConcurrency(*maxConcurrency)
	worker := &worker{
		id:             "plw_" + random,
		client:         unixHTTPClient(*socketPath),
		maxConcurrency: concurrency,
		runFn:          pluginruntime.RunIsolated,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("OBoard Plugin Worker %s started (max_concurrency=%d)", worker.id, concurrency)
	worker.isolation = pluginsandbox.ProbeIsolation()
	if !worker.isolation.Available {
		log.Printf("plugin isolation unavailable: %s", worker.isolation.Reason)
	}
	worker.runLoop(ctx, *pollInterval)
}

const (
	defaultMaxWorkerConcurrency = 8
	minWorkerConcurrency        = 1
	maxWorkerConcurrencyLimit   = 8
)

func clampWorkerConcurrency(n int) int {
	if n < minWorkerConcurrency {
		return minWorkerConcurrency
	}
	if n > maxWorkerConcurrencyLimit {
		return maxWorkerConcurrencyLimit
	}
	return n
}

func envInt(key string, fallback int) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			return parsed
		}
	}
	return fallback
}

func (w *worker) runLoop(ctx context.Context, baseInterval time.Duration) {
	if baseInterval <= 0 {
		baseInterval = 2 * time.Second
	}
	const disabledPollInterval = 15 * time.Second
	concurrency := clampWorkerConcurrency(w.maxConcurrency)
	slots := make(chan struct{}, concurrency)
	slotFreed := make(chan struct{}, 1)
	var activeRuns sync.WaitGroup
	defer activeRuns.Wait()

	timer := time.NewTimer(baseInterval)
	defer timer.Stop()
	for {
		enabled, hbOK := w.heartbeat(ctx)
		if ctx.Err() != nil {
			return
		}
		wait := baseInterval
		if hbOK && !enabled {
			wait = disabledPollInterval
			if wait < baseInterval {
				wait = baseInterval
			}
		} else if w.isolation.Available {
			for {
				select {
				case slots <- struct{}{}:
				default:
					goto waitNext
				}
				run, retryAfter := w.lease(ctx)
				if ctx.Err() != nil {
					<-slots
					return
				}
				if run == nil {
					<-slots
					if retryAfter > wait {
						wait = retryAfter
					}
					break
				}
				activeRuns.Add(1)
				go func(leased *pluginrpc.RunLease) {
					defer func() {
						<-slots
						select {
						case slotFreed <- struct{}{}:
						default:
						}
						activeRuns.Done()
					}()
					w.executeRun(ctx, leased)
				}(run)
			}
		}
	waitNext:
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-slotFreed:
		case <-timer.C:
		}
	}
}

type worker struct {
	id             string
	client         *http.Client
	isolation      pluginsandbox.IsolationStatus
	maxConcurrency int
	runFn          func(context.Context, string, pluginruntime.RunnerRequest, pluginruntime.CallFunc) pluginruntime.Report
}

func (w *worker) post(ctx context.Context, path string, body any, out any, limit int64) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://plugin"+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := w.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit))
	if err != nil {
		return err
	}
	if response.StatusCode >= 300 {
		return fmt.Errorf("controller answered %d", response.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (w *worker) heartbeat(ctx context.Context) (bool, bool) {
	request := pluginrpc.HeartbeatRequest{WorkerID: w.id, ProtocolVersion: pluginrpc.ProtocolVersion, IsolationAvailable: w.isolation.Available, IsolationMode: w.isolation.Mode, IsolationReason: w.isolation.Reason}
	var resp pluginrpc.HeartbeatResponse
	if err := w.post(ctx, "/rpc/plugins/heartbeat", request, &resp, 4096); err != nil {
		return false, false
	}
	return resp.Enabled, true
}

// lease acquires at most one queued run from the Controller.
func (w *worker) lease(ctx context.Context) (*pluginrpc.RunLease, time.Duration) {
	var leased pluginrpc.LeaseResponse
	if err := w.post(ctx, "/rpc/plugins/lease", pluginrpc.LeaseRequest{WorkerID: w.id}, &leased, 4<<20); err != nil || leased.Run == nil {
		if leased.RetryAfterMS > 0 {
			retry := time.Duration(leased.RetryAfterMS) * time.Millisecond
			if retry > 30*time.Second {
				retry = 30 * time.Second
			}
			return nil, retry
		}
		return nil, 0
	}
	return leased.Run, 0
}

func (w *worker) executeRun(ctx context.Context, run *pluginrpc.RunLease) {
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	stopWatch := w.watchCancellation(runCtx, run, cancelRun)
	runner := w.runFn
	if runner == nil {
		runner = pluginruntime.RunIsolated
	}
	report := runner(runCtx, "", pluginruntime.RunnerRequest{Source: run.Source, Environment: run.Environment, Context: run.Context, Limits: run.Limits}, func(method string, arguments json.RawMessage) pluginrpc.CallResponse {
		var response pluginrpc.CallResponse
		request := pluginrpc.CallRequest{WorkerID: w.id, RunUUID: run.RunUUID, LeaseGeneration: run.LeaseGeneration, Method: method, Arguments: arguments}
		if err := w.post(runCtx, "/rpc/plugins/call", request, &response, 2<<20); err != nil {
			if runCtx.Err() != nil {
				return pluginrpc.CallResponse{Code: "CANCELLED", Message: "the run was cancelled"}
			}
			return pluginrpc.CallResponse{Code: "RUNTIME_UNAVAILABLE", Message: "the capability gateway is unavailable"}
		}
		return response
	})
	stopWatch()
	status := statusFor(report.Outcome.Code)
	complete := pluginrpc.CompleteRequest{WorkerID: w.id, RunUUID: run.RunUUID, LeaseGeneration: run.LeaseGeneration, Status: status, ErrorCode: report.Outcome.Code, ErrorMessage: report.Outcome.Message, Result: report.Outcome.Result, Logs: report.Logs, DroppedLogs: report.Dropped}
	completeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := w.post(completeCtx, "/rpc/plugins/complete", complete, nil, 4096); err != nil {
		log.Printf("report plugin run %s: %v", run.RunUUID, err)
	}
}

// statusFor maps a runtime outcome code to the PluginRun terminal status.
func statusFor(code string) string {
	switch code {
	case "":
		return "succeeded"
	case "RUN_TIMEOUT":
		return "timeout"
	case "CANCELLED":
		return "cancelled"
	case "RESOURCE_LIMIT", "LIMIT_EXCEEDED", "STATE_QUOTA_EXCEEDED":
		return "resource_limit"
	case "CAPABILITY_DENIED", "RESOURCE_DENIED", "PERMISSION_REVIEW_REQUIRED":
		return "permission_denied"
	default:
		return "failed"
	}
}

func (w *worker) watchCancellation(ctx context.Context, run *pluginrpc.RunLease, cancelRun context.CancelFunc) func() {
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-watchCtx.Done():
				return
			case <-ticker.C:
			}
			var state pluginrpc.CancelCheckResponse
			checkCtx, cancel := context.WithTimeout(watchCtx, 2*time.Second)
			err := w.post(checkCtx, "/rpc/plugins/cancel-check", pluginrpc.CancelCheckRequest{RunUUID: run.RunUUID, LeaseGeneration: run.LeaseGeneration}, &state, 4096)
			cancel()
			if watchCtx.Err() != nil {
				return
			}
			// An unreachable Controller also stops the run: a runner must
			// never outlive the authority that leased it.
			if err != nil || state.Cancelled {
				cancelRun()
				return
			}
		}
	}()
	return func() { stop(); <-done }
}

func unixHTTPClient(socketPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socketPath)
	}, Proxy: nil, DisableCompression: true, MaxIdleConns: 16, MaxIdleConnsPerHost: 16, IdleConnTimeout: 30 * time.Second}
	return &http.Client{Transport: transport, Timeout: 60 * time.Second}
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}
