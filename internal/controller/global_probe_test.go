package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

// fakeGlobalProbeAgents answers queued global probe tasks with fixed RTTs
// between public addresses, the way an Agent would.
func fakeGlobalProbeAgents(ctx context.Context, t *testing.T, app *Server, rtt func(serverID int64, target string) float64, intercepted ...func(serverID int64, target string) bool) {
	t.Helper()
	var ports []func(int64, string, int) bool
	for _, check := range intercepted {
		ports = append(ports, func(serverID int64, target string, _ int) bool { return check(serverID, target) })
	}
	fakeGlobalProbeAgentPorts(ctx, t, app, func(serverID int64, target string, _ int) float64 { return rtt(serverID, target) }, ports...)
}

// fakeGlobalProbeAgentPorts is fakeGlobalProbeAgents with the measured port,
// which is 0 for ICMP.
func fakeGlobalProbeAgentPorts(ctx context.Context, t *testing.T, app *Server, rtt func(serverID int64, target string, port int) float64, intercepted ...func(serverID int64, target string, port int) bool) {
	t.Helper()
	go func() {
		for ctx.Err() == nil {
			for _, taskType := range []string{model.AgentTaskTypeNetworkPingBatch, model.AgentTaskTypeNetworkTrace} {
				tasks, _ := app.store.ListPendingTasksByType(ctx, taskType)
				for _, task := range tasks {
					var result any
					if taskType == model.AgentTaskTypeNetworkPingBatch {
						var payload model.NetworkPingBatchTaskPayload
						_ = json.Unmarshal([]byte(task.PayloadJSON), &payload)
						out := model.NetworkPingBatchResult{OperationID: payload.OperationID, Mode: payload.Mode}
						for _, target := range payload.Targets {
							value := rtt(task.ServerID, target.Target, target.Port)
							item := model.NetworkPingBatchItem{ID: target.ID, Target: target.Target, ResolvedIP: target.Target, IPFamily: "ipv4", Sent: payload.Count}
							if value > 0 {
								item.Received, item.MinRTTMS, item.AvgRTTMS, item.MaxRTTMS = payload.Count, value, value, value
								item.Intercepted = payload.DetectInterception && len(intercepted) > 0 && intercepted[0](task.ServerID, target.Target, target.Port)
							} else {
								item.LossPercent = 100
							}
							out.Items = append(out.Items, item)
						}
						result = out
					} else {
						var payload model.NetworkTraceTaskPayload
						_ = json.Unmarshal([]byte(task.PayloadJSON), &payload)
						result = model.NetworkTraceResult{OperationID: payload.OperationID, Target: payload.Target, ResolvedIP: payload.Target, IPFamily: "ipv4", Mode: payload.Mode, Port: payload.Port, Reached: true, Hops: []model.NetworkTraceHop{{Hop: 1, Addresses: []string{payload.Target}, Probes: []model.NetworkTraceProbe{{Address: payload.Target, RTTMS: 5}, {Timeout: true}}}}}
					}
					raw, _ := json.Marshal(result)
					_ = app.store.CompleteTask(ctx, task.ID, "succeeded", string(raw))
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
}

func globalProbeTestServer(t *testing.T, app *Server, name, ipv4 string, capabilities ...string) *model.Server {
	t.Helper()
	server := &model.Server{Name: name, AgentID: name + "-agent", AgentTokenHash: security.HashSecret(name), ListenIP: "0.0.0.0", PublicIPv4: ipv4, Status: model.ServerOnline, KernelCapabilities: capabilities, PortRangeStart: 20000, PortRangeEnd: 21000}
	if err := app.store.CreateServer(t.Context(), server); err != nil {
		t.Fatal(err)
	}
	return server
}

func waitGlobalProbe(t *testing.T, app *Server, id int64) *model.GlobalProbeRun {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		run, err := app.store.GetGlobalProbeRun(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if run.Status != model.GlobalProbeRunning {
			return run
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("global probe did not finish")
	return nil
}

func TestGlobalProbeBestPathFindsRelayAndKeepsOnlySummaries(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-probe-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "44444444-4444-4444-8444-444444444444", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	caps := []string{model.AgentCapabilityNetworkPingBatch, model.AgentCapabilityRouteMonitor, model.AgentCapabilityNetworkTraceICMP}
	source := globalProbeTestServer(t, app, "gp-source", "198.51.100.1", caps...)
	relay := globalProbeTestServer(t, app, "gp-relay", "198.51.100.2", caps...)
	slow := globalProbeTestServer(t, app, "gp-slow", "198.51.100.3", caps...)
	old := globalProbeTestServer(t, app, "gp-old", "198.51.100.4")
	const target = "9.9.9.9"
	rtt := map[string]float64{
		fmt.Sprint(source.ID, target): 180, fmt.Sprint(source.ID, relay.PublicIPv4): 20, fmt.Sprint(source.ID, slow.PublicIPv4): 10,
		fmt.Sprint(relay.ID, target): 30, fmt.Sprint(slow.ID, target): 400, fmt.Sprint(slow.ID, relay.PublicIPv4): 5, fmt.Sprint(relay.ID, slow.PublicIPv4): 5,
	}
	fakeGlobalProbeAgents(ctx, t, app, func(serverID int64, address string) float64 { return rtt[fmt.Sprint(serverID, address)] })

	input := json.RawMessage(fmt.Sprintf(`{"kind":"best_path","source_server_id":%d,"destination":{"kind":"target","target":"%s"},"all_servers":true}`, source.ID, target))
	changeset := applyAutomationChangesetResult(t, app, p, "global-best-path", automation.OperationRequest{Capability: "global_probes.run", Input: input})
	var started struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(changeset.Operations[0].Result, &started); err != nil || started.ID == 0 {
		t.Fatalf("run result = %s err=%v", changeset.Operations[0].Result, err)
	}
	run := waitGlobalProbe(t, app, started.ID)
	if run.Status != model.GlobalProbeCompleted {
		t.Fatalf("status=%s error=%s", run.Status, run.Error)
	}
	var result globalBestPathResult
	if err := json.Unmarshal(run.Result, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Routes) == 0 || result.Routes[0].Relays != 2 || result.Routes[0].Nodes[1].ServerID != slow.ID || result.Routes[0].Nodes[2].ServerID != relay.ID || result.Routes[0].TotalMS != 45 {
		t.Fatalf("best route = %+v", result.Routes)
	}
	if result.Routes[0].ImprovementMS == nil || *result.Routes[0].ImprovementMS != 135 {
		t.Fatalf("improvement = %+v", result.Routes[0].ImprovementMS)
	}
	if len(result.Excluded) != 1 || result.Excluded[0].ServerID != old.ID {
		t.Fatalf("excluded = %+v", result.Excluded)
	}
	if len(result.Traces) != 3 || result.Traces[0].Status != "ok" || result.Traces[0].Trace == nil || len(result.Traces[0].Trace.Hops) != 1 {
		t.Fatalf("traces = %+v", result.Traces)
	}
	if strings.Contains(string(run.Result), "probes") || strings.Contains(string(run.Result), "samples") {
		t.Fatalf("raw measurements kept: %s", run.Result)
	}
	tasks, err := db.ListTasks(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	probeTasks := 0
	for _, task := range tasks {
		if task.Type != model.AgentTaskTypeNetworkPingBatch && task.Type != model.AgentTaskTypeNetworkTrace {
			continue
		}
		probeTasks++
		if task.ResultJSON != `{"status":"summarized"}` {
			t.Fatalf("raw report kept on task %d: %s", task.ID, task.ResultJSON)
		}
	}
	if probeTasks == 0 {
		t.Fatal("no probe tasks were queued")
	}

	entry := &model.Inbound{ServerID: source.ID, Name: "gp-entry", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true}
	if err := db.CreateInbound(ctx, entry); err != nil {
		t.Fatal(err)
	}
	empty, err := app.previewGlobalProbePath(ctx, p, globalProbePathSelection{RunID: run.ID, Rank: 1})
	if err != nil {
		t.Fatal(err)
	}
	if validation := empty.(map[string]any)["validation"].(map[string]any); validation["ok"] != false || validation["error"] != "请选择入口" {
		t.Fatalf("preview without entry = %+v", validation)
	}
	preview, err := app.previewGlobalProbePath(ctx, p, globalProbePathSelection{RunID: run.ID, Rank: 1, EntryInboundID: entry.ID})
	if err != nil {
		t.Fatal(err)
	}
	view := preview.(map[string]any)
	if validation := view["validation"].(map[string]any); validation["ok"] != true {
		t.Fatalf("preview validation = %+v", validation)
	}
	draft := view["topology_write_input"].(map[string]any)
	steps := draft["steps"].([]map[string]any)
	if len(steps) != 2 || steps[0]["server_id"] != slow.ID || steps[1]["server_id"] != relay.ID || steps[0]["chain_protocol"] != "oproto" || draft["path"].(map[string]any)["inbound_id"] != entry.ID {
		t.Fatalf("topology input = %+v", draft)
	}
	if !strings.Contains(view["exit_note"].(string), "gp-relay") {
		t.Fatalf("exit note = %v", view["exit_note"])
	}

	restricted := p
	restricted.ID = "other-principal"
	restricted.ResourceFilter, _ = json.Marshal(application.ResourceFilter{Servers: &application.ResourceSelection{Mode: "selected", IDs: []int64{source.ID}}})
	if _, err := app.visibleGlobalProbeRun(ctx, restricted, run.ID); err == nil {
		t.Fatal("run visible outside the resource boundary")
	}
}

func TestGlobalProbePingFanoutAndValidation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-ping-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "55555555-5555-4555-8555-555555555555", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	fast := globalProbeTestServer(t, app, "gp-fast", "198.51.100.11", model.AgentCapabilityNetworkPingBatch)
	offline := globalProbeTestServer(t, app, "gp-offline", "198.51.100.12", model.AgentCapabilityNetworkPingBatch)
	offline.Status = model.ServerOffline
	if err := db.UpdateServer(ctx, offline); err != nil {
		t.Fatal(err)
	}
	fakeGlobalProbeAgents(ctx, t, app, func(int64, string) float64 { return 12.5 })

	for name, body := range map[string]string{
		"private target":   `{"kind":"ping","target":"10.0.0.1","all_servers":true}`,
		"tcp without port": `{"kind":"ping","target":"1.1.1.1","mode":"tcp","all_servers":true}`,
		"relay option":     `{"kind":"ping","target":"1.1.1.1","all_servers":true,"max_relays":2}`,
		"too many relays":  fmt.Sprintf(`{"kind":"best_path","source_server_id":%d,"destination":{"kind":"target","target":"1.1.1.1"},"all_servers":true,"max_relays":6}`, fast.ID),
		"same destination": fmt.Sprintf(`{"kind":"best_path","source_server_id":%d,"destination":{"kind":"server","server_id":%d},"all_servers":true}`, fast.ID, fast.ID),
	} {
		var request model.GlobalProbeRequest
		if err := json.Unmarshal([]byte(body), &request); err != nil {
			t.Fatal(err)
		}
		if _, err := app.buildGlobalProbePlan(ctx, p, request); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}

	run, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindPing, Target: "1.1.1.1", AllServers: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindPing, Target: "1.1.1.1", AllServers: true}); err == nil {
		t.Fatal("a principal may run one global probe at a time")
	}
	done := waitGlobalProbe(t, app, run.ID)
	if done.Status != model.GlobalProbePartial || len(done.ServerResults) != 2 {
		t.Fatalf("run = %+v", done)
	}
	byServer := map[int64]model.GlobalProbeServerResult{}
	for _, item := range done.ServerResults {
		byServer[item.ServerID] = item
	}
	if byServer[offline.ID].Status != "offline" || byServer[fast.ID].Status != "ok" || !strings.Contains(string(byServer[fast.ID].Result), `"avg_rtt_ms":12.5`) || strings.Contains(string(byServer[fast.ID].Result), "samples") {
		t.Fatalf("server results = %+v", done.ServerResults)
	}
	var summary globalFanoutSummary
	if err := json.Unmarshal(done.Result, &summary); err != nil || summary.OK != 1 || summary.Offline != 1 || summary.Fastest == nil || summary.Fastest.ServerID != fast.ID {
		t.Fatalf("summary = %s err=%v", done.Result, err)
	}
}

func TestGlobalProbeHTTPBasePathAndAuthentication(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	app := New(db, "test-secret", "", "/panel", nil)
	admin := &model.User{Username: "http-global-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "66666666-6666-4666-8666-666666666666", ProxyPassword: "unused"}
	if err := db.CreateUser(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	token, err := security.SignSession("test-secret", security.TokenClaims{Subject: admin.ID, Role: string(admin.Role), ClientBinding: sessionClientBinding("test-secret", ""), Expiry: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	handler := app.Handler()
	call := func(method, path, body, auth string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: status=%d body=%s", method, path, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	call(http.MethodGet, "/api/v1/global-probes", "", token, http.StatusNotFound)
	call(http.MethodGet, "/panel/api/v1/global-probes", "", "", http.StatusUnauthorized)
	if body := call(http.MethodGet, "/panel/api/v1/global-probes", "", token, http.StatusOK); !strings.Contains(body, `"runs":[]`) {
		t.Fatalf("list = %s", body)
	}
	call(http.MethodGet, "/panel/api/v1/global-probes/999", "", token, http.StatusBadRequest)
	call(http.MethodPost, "/panel/api/v1/global-probes", `{"action":"run","request_id":"http-global-run","input":{"kind":"ping","target":"10.0.0.1","all_servers":true}}`, token, http.StatusBadRequest)
}

func TestGlobalProbeBestPathDiscardsTransparentProxyExits(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-proxy-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "77777777-7777-4777-8777-777777777777", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	caps := []string{model.AgentCapabilityNetworkPingBatch, model.AgentCapabilityNetworkPingIntercept, model.AgentCapabilityRouteMonitor, model.AgentCapabilityNetworkTraceICMP}
	source := globalProbeTestServer(t, app, "gx-source", "198.51.100.21", caps...)
	honest := globalProbeTestServer(t, app, "gx-honest", "198.51.100.22", caps...)
	faker := globalProbeTestServer(t, app, "gx-faker", "198.51.100.23", caps...)
	flagged := globalProbeTestServer(t, app, "gx-flagged", "198.51.100.24", caps...)
	const target = "9.9.9.9"
	addr := map[int64]string{source.ID: source.PublicIPv4, honest.ID: honest.PublicIPv4, faker.ID: faker.PublicIPv4, flagged.ID: flagged.PublicIPv4}
	rtt := func(from int64, to string) float64 {
		if from == faker.ID {
			return 0.2 // a TUN-mode proxy answers everything locally
		}
		if from == flagged.ID && to == target {
			return 1
		}
		switch {
		case to == target && from == source.ID:
			return 200
		case to == target:
			return 40
		case from == source.ID && to == addr[honest.ID], from == honest.ID && to == addr[source.ID]:
			return 30
		default:
			return 60
		}
	}
	fakeGlobalProbeAgents(ctx, t, app, rtt, func(from int64, to string) bool { return from == flagged.ID && to == target })
	run, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindBestPath, SourceServerID: source.ID, Destination: &model.GlobalProbeDestination{Kind: model.GlobalProbeDestinationTarget, Target: target}, AllServers: true, MaxRelays: 1})
	if err != nil {
		t.Fatal(err)
	}
	done := waitGlobalProbe(t, app, run.ID)
	var result globalBestPathResult
	if err := json.Unmarshal(done.Result, &result); err != nil || done.Status != model.GlobalProbeCompleted {
		t.Fatalf("status=%s error=%s err=%v", done.Status, done.Error, err)
	}
	untrusted := map[int64]bool{}
	for _, item := range result.Untrusted {
		untrusted[item.ServerID] = true
	}
	if !untrusted[faker.ID] || !untrusted[flagged.ID] || untrusted[honest.ID] {
		t.Fatalf("untrusted = %+v", result.Untrusted)
	}
	for _, route := range result.Routes {
		for _, node := range route.Nodes {
			if node.ServerID == faker.ID || node.ServerID == flagged.ID {
				t.Fatalf("route through an untrusted exit: %+v", route)
			}
		}
		if route.Tier == "" {
			t.Fatalf("route without tier: %+v", route)
		}
	}
	if len(result.Routes) != 2 || result.Routes[0].Nodes[1].ServerID != honest.ID || result.Routes[0].Tier != "excellent" || result.Routes[1].Direct != true || result.Routes[1].Tier != "fair" {
		t.Fatalf("routes = %+v", result.Routes)
	}
}

func TestGlobalProbeFailsWhenSourceIsBehindProxy(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-source-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "88888888-8888-4888-8888-888888888888", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	caps := []string{model.AgentCapabilityNetworkPingBatch, model.AgentCapabilityNetworkPingIntercept}
	source := globalProbeTestServer(t, app, "gs-source", "198.51.100.31", caps...)
	globalProbeTestServer(t, app, "gs-relay", "198.51.100.32", caps...)
	fakeGlobalProbeAgents(ctx, t, app, func(from int64, to string) float64 {
		if from == source.ID {
			return 0.3
		}
		return 50
	})
	run, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindBestPath, SourceServerID: source.ID, Destination: &model.GlobalProbeDestination{Kind: model.GlobalProbeDestinationTarget, Target: "9.9.9.9"}, AllServers: true})
	if err != nil {
		t.Fatal(err)
	}
	done := waitGlobalProbe(t, app, run.ID)
	if done.Status != model.GlobalProbeFailed || !strings.Contains(done.Error, "透明代理") {
		t.Fatalf("status=%s error=%s", done.Status, done.Error)
	}
}

func TestGlobalProbeMarksInterceptedPingAndTrace(t *testing.T) {
	items := map[string]model.NetworkPingBatchItem{"t": {ID: "t", Sent: 4, Received: 4, AvgRTTMS: 0.2, Intercepted: true}}
	status, message, result := globalPingItemOutcome(items, "t", true, nil)
	if status != "intercepted" || !strings.Contains(message, "透明代理") || !result.(globalPingSummary).Intercepted || !result.(globalPingSummary).Checked {
		t.Fatalf("status=%s message=%s result=%+v", status, message, result)
	}
	summary := summarizeGlobalFanout(model.GlobalProbeKindPing, []model.GlobalProbeServerResult{{ServerID: 1, Status: "intercepted", Result: json.RawMessage(`{"received":4,"avg_rtt_ms":0.2}`)}, {ServerID: 2, ServerName: "real", Status: "ok", Result: json.RawMessage(`{"received":4,"avg_rtt_ms":30}`)}})
	if summary.Intercepted != 1 || summary.Fastest == nil || summary.Fastest.ServerID != 2 {
		t.Fatalf("an intercepted server must not be the fastest: %+v", summary)
	}
	fake := trimGlobalTrace(model.NetworkTraceResult{Target: "9.9.9.9", ResolvedIP: "9.9.9.9", Reached: true, Hops: []model.NetworkTraceHop{{Hop: 1, Addresses: []string{"9.9.9.9"}, Probes: []model.NetworkTraceProbe{{Address: "9.9.9.9", RTTMS: 0.1}}}}})
	real := trimGlobalTrace(model.NetworkTraceResult{Target: "9.9.9.9", ResolvedIP: "9.9.9.9", Reached: true, Hops: []model.NetworkTraceHop{{Hop: 1, Addresses: []string{"100.64.0.1"}}, {Hop: 2, Addresses: []string{"9.9.9.9"}}}})
	if !fake.Intercepted || real.Intercepted {
		t.Fatalf("fake=%v real=%v", fake.Intercepted, real.Intercepted)
	}
}

func TestGlobalProbeBestPathMixesICMPAndTCPSegments(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-tcp-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "99999999-9999-4999-8999-999999999999", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	caps := []string{model.AgentCapabilityNetworkPingBatch, model.AgentCapabilityNetworkPingIntercept, model.AgentCapabilityRouteMonitor, model.AgentCapabilityNetworkTraceICMP, model.AgentCapabilityNetworkTraceTCP}
	source := globalProbeTestServer(t, app, "gt-source", "198.51.100.41", caps...)
	relay := globalProbeTestServer(t, app, "gt-relay", "198.51.100.42", caps...)
	hijacked := globalProbeTestServer(t, app, "gt-hijacked", "198.51.100.43", caps...)
	for _, inbound := range []*model.Inbound{
		{ServerID: source.ID, Name: "src", Protocol: model.ProtocolVLESS, ListenIP: "0.0.0.0", Port: 10443, ConfigJSON: "{}", Enabled: true},
		{ServerID: relay.ID, Name: "relay-hy2", Protocol: model.ProtocolHY2, ListenIP: "0.0.0.0", Port: 20443, ConfigJSON: "{}", Enabled: true},
		{ServerID: relay.ID, Name: "relay-ss", Protocol: model.ProtocolSS, ListenIP: "0.0.0.0", Port: 20444, ConfigJSON: "{}", Enabled: true},
		{ServerID: hijacked.ID, Name: "hijacked-loopback", Protocol: model.ProtocolVLESS, ListenIP: "127.0.0.1", Port: 30443, ConfigJSON: "{}", Enabled: true},
	} {
		if err := db.CreateInbound(ctx, inbound); err != nil {
			t.Fatal(err)
		}
	}
	const target = "9.9.9.9"
	// The source cannot ping the relay (ICMP filtered) but reaches its proxy
	// inbound over TCP; the relay pings the target fine. The hijacked server
	// has its ICMP answered by a local TUN, while its TCP is honest.
	fakeGlobalProbeAgentPorts(ctx, t, app, func(from int64, to string, port int) float64 {
		switch {
		case from == hijacked.ID && port == 0:
			return 0.2
		case from == hijacked.ID && to == source.PublicIPv4:
			return 60
		case from == source.ID && to == target:
			return 150
		case to == relay.PublicIPv4 || to == source.PublicIPv4:
			if port == 0 {
				return 0
			}
			return 20
		case to == hijacked.PublicIPv4 && port != 22:
			return 0
		case to == target && port != 0 && port != 443:
			return 0
		case to == target:
			return 20
		default:
			return 60
		}
	}, func(from int64, _ string, port int) bool { return from == hijacked.ID && port == 0 })
	if _, err := app.buildGlobalProbePlan(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindBestPath, Mode: model.PingBatchModeTCP, SourceServerID: source.ID, Destination: &model.GlobalProbeDestination{Kind: model.GlobalProbeDestinationTarget, Target: target}, AllServers: true}); err == nil {
		t.Fatal("best path chooses the method itself")
	}
	run, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindBestPath, SourceServerID: source.ID, Destination: &model.GlobalProbeDestination{Kind: model.GlobalProbeDestinationTarget, Target: target}, AllServers: true, MaxRelays: 1})
	if err != nil {
		t.Fatal(err)
	}
	done := waitGlobalProbe(t, app, run.ID)
	var result globalBestPathResult
	if err := json.Unmarshal(done.Result, &result); err != nil || done.Status != model.GlobalProbeCompleted || done.Request.Mode != model.GlobalProbeModeAuto {
		t.Fatalf("status=%s error=%s mode=%s err=%v", done.Status, done.Error, done.Request.Mode, err)
	}
	best := result.Routes[0]
	if best.Nodes[1].ServerID != relay.ID || best.Legs[0].Method != model.PingBatchModeTCP || best.Legs[0].Port != 20444 || best.Legs[0].PortFallback || best.Legs[1].Method != model.PingBatchModeICMP {
		t.Fatalf("best = %+v", best)
	}
	if len(result.Excluded) != 0 || len(result.Untrusted) != 0 {
		t.Fatalf("excluded = %+v untrusted = %+v", result.Excluded, result.Untrusted)
	}
	var viaHijacked *globalPathRoute
	for index, route := range result.Routes {
		if len(route.Nodes) == 3 && route.Nodes[1].ServerID == hijacked.ID {
			viaHijacked = &result.Routes[index]
		}
	}
	if viaHijacked == nil || viaHijacked.Legs[0].Port != 22 || !viaHijacked.Legs[0].PortFallback || viaHijacked.Legs[1].Method != model.PingBatchModeTCP || viaHijacked.Legs[1].Port != 443 {
		t.Fatalf("route via the ICMP-hijacked server = %+v", viaHijacked)
	}
	tasks, err := db.ListTasks(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	traces := map[string]bool{}
	for _, task := range tasks {
		if task.Type == model.AgentTaskTypeNetworkTrace {
			var payload model.NetworkTraceTaskPayload
			_ = json.Unmarshal([]byte(task.PayloadJSON), &payload)
			traces[fmt.Sprintf("%s:%s:%d", payload.Mode, payload.Target, payload.Port)] = true
		}
	}
	if !traces["tcp:198.51.100.42:20444"] || !traces["icmp:9.9.9.9:0"] {
		t.Fatalf("traces = %v", traces)
	}
}

func TestGlobalProbeBestPathFallsBackToReferencePorts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-fallback-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	caps := []string{model.AgentCapabilityNetworkPingBatch, model.AgentCapabilityRouteMonitor, model.AgentCapabilityNetworkTraceTCP}
	source := globalProbeTestServer(t, app, "gf-source", "198.51.100.51", caps...)
	relay := globalProbeTestServer(t, app, "gf-relay", "198.51.100.52", caps...)
	closed := globalProbeTestServer(t, app, "gf-closed", "198.51.100.53", caps...)
	dest := globalProbeTestServer(t, app, "gf-dest", "198.51.100.54", caps...)
	// Only 80 is open on the relay and only 443 on the destination; the
	// closed server accepts nothing and the source has no inbound either.
	open := map[string]int{"198.51.100.52": 80, "198.51.100.54": 443, "198.51.100.51": 22}
	fakeGlobalProbeAgentPorts(ctx, t, app, func(from int64, to string, port int) float64 {
		if port == 0 || open[to] != port {
			return 0
		}
		if from == source.ID && to == "198.51.100.54" {
			return 150
		}
		return 20
	})
	run, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{Kind: model.GlobalProbeKindBestPath, SourceServerID: source.ID, Destination: &model.GlobalProbeDestination{Kind: model.GlobalProbeDestinationServer, ServerID: dest.ID}, AllServers: true, MaxRelays: 1})
	if err != nil {
		t.Fatal(err)
	}
	done := waitGlobalProbe(t, app, run.ID)
	var result globalBestPathResult
	if err := json.Unmarshal(done.Result, &result); err != nil || done.Status != model.GlobalProbeCompleted {
		t.Fatalf("status=%s error=%s err=%v", done.Status, done.Error, err)
	}
	if len(result.Excluded) != 0 {
		t.Fatalf("excluded = %+v", result.Excluded)
	}
	best := result.Routes[0]
	if best.Relays != 1 || best.Nodes[1].ServerID != relay.ID || best.Legs[0].Port != 80 || !best.Legs[0].PortFallback || best.Legs[1].Port != 443 || !best.Legs[1].PortFallback {
		t.Fatalf("best = %+v", best)
	}
	if len(result.Unreachable) != 1 || result.Unreachable[0].ServerID != closed.ID || !strings.Contains(result.Unreachable[0].Reason, "443") {
		t.Fatalf("unreachable = %+v", result.Unreachable)
	}
	if len(result.Traces) != 2 {
		t.Fatalf("traces = %+v", result.Traces)
	}
}

func TestGlobalProbeDeleteAndClearRespectRunningAndScope(t *testing.T) {
	ctx := t.Context()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	admin := &model.User{Username: "global-del-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	s1 := globalProbeTestServer(t, app, "gd-1", "198.51.100.61", model.AgentCapabilityNetworkPingBatch)
	s2 := globalProbeTestServer(t, app, "gd-2", "198.51.100.62", model.AgentCapabilityNetworkPingBatch)

	makeRun := func(principalID string, serverIDs []int64, finishStatus string) *model.GlobalProbeRun {
		run := &model.GlobalProbeRun{
			Kind:        model.GlobalProbeKindPing,
			Request:     model.GlobalProbeRequest{Kind: model.GlobalProbeKindPing, Target: "1.1.1.1", Mode: model.PingBatchModeICMP, ServerIDs: serverIDs},
			ServerIDs:   serverIDs,
			PrincipalID: principalID,
			RequestedBy: "tester",
		}
		if err := db.CreateGlobalProbeRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		for _, sid := range serverIDs {
			if err := db.SaveGlobalProbeServerResult(ctx, run.ID, model.GlobalProbeServerResult{ServerID: sid, ServerName: fmt.Sprintf("s-%d", sid), Status: "ok", Result: json.RawMessage(`{"avg_rtt_ms":10}`)}); err != nil {
				t.Fatal(err)
			}
		}
		if finishStatus != "" {
			if err := db.FinishGlobalProbeRun(ctx, run.ID, finishStatus, "", map[string]any{"ok": len(serverIDs)}); err != nil {
				t.Fatal(err)
			}
		}
		return run
	}

	finishedA := makeRun(p.ID, []int64{s1.ID}, model.GlobalProbeCompleted)
	finishedB := makeRun("other-creator", []int64{s1.ID}, model.GlobalProbeFailed)
	finishedOutOfScope := makeRun("other-creator", []int64{s2.ID}, model.GlobalProbePartial)
	runningRun := makeRun("running-creator", []int64{s1.ID}, "")

	// Running run cannot be deleted.
	if _, err := app.automation.ValidateDraft(ctx, p, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "global_probes.delete", Input: json.RawMessage(fmt.Sprintf(`{"id":%d}`, runningRun.ID))}}}); err == nil || !strings.Contains(err.Error(), "进行中") {
		t.Fatalf("deleting running run must fail, got err=%v", err)
	}

	// Restricted principal (only s1) cannot delete run touching s2.
	restricted := p
	restricted.ID = "restricted-operator"
	restricted.ResourceFilter, _ = json.Marshal(application.ResourceFilter{Servers: &application.ResourceSelection{Mode: "selected", IDs: []int64{s1.ID}}})
	if _, err := app.automation.ValidateDraft(ctx, restricted, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{Capability: "global_probes.delete", Input: json.RawMessage(fmt.Sprintf(`{"id":%d}`, finishedOutOfScope.ID))}}}); err == nil {
		t.Fatal("restricted principal deleted run outside server scope")
	}

	// Per-row delete removes finishedA and its server results.
	delCS := applyAutomationChangesetResult(t, app, p, "gp-del-one", automation.OperationRequest{Capability: "global_probes.delete", Input: json.RawMessage(fmt.Sprintf(`{"id":%d}`, finishedA.ID))})
	if !strings.Contains(string(delCS.Operations[0].Result), `"deleted":true`) {
		t.Fatalf("delete result = %s", delCS.Operations[0].Result)
	}
	if _, err := db.GetGlobalProbeRun(ctx, finishedA.ID); err == nil {
		t.Fatal("deleted run still exists")
	}

	// Restricted clear deletes only visible finished runs (finishedB), keeping out-of-scope and running runs.
	clearRestricted := applyAutomationChangesetResult(t, app, restricted, "gp-clear-restricted", automation.OperationRequest{Capability: "global_probes.clear", Input: json.RawMessage(`{}`)})
	if !strings.Contains(string(clearRestricted.Operations[0].Result), `"deleted":1`) {
		t.Fatalf("restricted clear result = %s", clearRestricted.Operations[0].Result)
	}
	if _, err := db.GetGlobalProbeRun(ctx, finishedB.ID); err == nil {
		t.Fatal("visible finished run was not cleared")
	}
	if _, err := db.GetGlobalProbeRun(ctx, finishedOutOfScope.ID); err != nil {
		t.Fatalf("out-of-scope run was unexpectedly deleted: %v", err)
	}
	if _, err := db.GetGlobalProbeRun(ctx, runningRun.ID); err != nil {
		t.Fatalf("running run was unexpectedly deleted: %v", err)
	}

	// Admin clear via HTTP endpoint deletes remaining finished run and keeps running run.
	token, err := security.SignSession("test-secret", security.TokenClaims{Subject: admin.ID, Role: string(admin.Role), ClientBinding: sessionClientBinding("test-secret", ""), Expiry: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/global-probes", strings.NewReader(`{"action":"clear","request_id":"http-clear-all-1","input":{}}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	app.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":1`) {
		t.Fatalf("http clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	runs, err := db.ListGlobalProbeRuns(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].ID != runningRun.ID {
		t.Fatalf("remaining runs = %+v, want only running #%d", runs, runningRun.ID)
	}
}

func TestGlobalProbePingAndTraceToServerTarget(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	db := openControllerAutomationTestStore(t)
	app := newTestServer(db, "test-secret", "")
	app.StartGlobalProbes(ctx)
	admin := &model.User{Username: "global-srv-target-admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	p := userAutomationPrincipal(t, db, admin.ID)
	caps := []string{model.AgentCapabilityNetworkPingBatch, model.AgentCapabilityRouteMonitor, model.AgentCapabilityNetworkTraceICMP, model.AgentCapabilityNetworkTraceTCP}

	targetSrv := globalProbeTestServer(t, app, "gt-target", "198.51.100.71", caps...)
	targetSrv.PublicIPv6 = "2001:db8::71"
	if err := db.UpdateServer(ctx, targetSrv); err != nil {
		t.Fatal(err)
	}
	v4Prober := globalProbeTestServer(t, app, "gt-v4", "198.51.100.72", caps...)
	v6Prober := globalProbeTestServer(t, app, "gt-v6", "", caps...)
	v6Prober.PublicIPv6 = "2001:db8::73"
	if err := db.UpdateServer(ctx, v6Prober); err != nil {
		t.Fatal(err)
	}
	noIP := globalProbeTestServer(t, app, "gt-noip", "", caps...)

	for name, body := range map[string]string{
		"target and destination":   fmt.Sprintf(`{"kind":"ping","target":"1.1.1.1","destination":{"kind":"server","server_id":%d},"all_servers":true}`, targetSrv.ID),
		"server with target text":  fmt.Sprintf(`{"kind":"ping","destination":{"kind":"server","server_id":%d,"target":"1.1.1.1"},"all_servers":true}`, targetSrv.ID),
		"probe self only":          fmt.Sprintf(`{"kind":"ping","destination":{"kind":"server","server_id":%d},"server_ids":[%d]}`, targetSrv.ID, targetSrv.ID),
		"target server without ip": fmt.Sprintf(`{"kind":"ping","destination":{"kind":"server","server_id":%d},"all_servers":true}`, noIP.ID),
		"ipv6 on ipv4-only target": fmt.Sprintf(`{"kind":"trace","ip_family":"ipv6","destination":{"kind":"server","server_id":%d},"all_servers":true}`, v4Prober.ID),
		"relay port on ping":       fmt.Sprintf(`{"kind":"ping","target":"1.1.1.1","relay_port":443,"all_servers":true}`),
	} {
		var req model.GlobalProbeRequest
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatal(err)
		}
		if _, err := app.buildGlobalProbePlan(ctx, p, req); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}

	restricted := p
	restricted.ID = "restricted-target-operator"
	restricted.ResourceFilter, _ = json.Marshal(application.ResourceFilter{Servers: &application.ResourceSelection{Mode: "selected", IDs: []int64{v4Prober.ID}}})
	if _, err := app.automation.ValidateDraft(ctx, restricted, automation.DraftValidationRequest{Operations: []automation.OperationRequest{{
		Capability: "global_probes.run",
		Input:      json.RawMessage(fmt.Sprintf(`{"kind":"ping","destination":{"kind":"server","server_id":%d},"server_ids":[%d]}`, targetSrv.ID, v4Prober.ID)),
	}}}); err == nil {
		t.Fatal("restricted principal must not target server outside its scope")
	}

	probedTargets := map[int64]string{}
	pingCtx, stopPingMock := context.WithCancel(ctx)
	fakeGlobalProbeAgentPorts(pingCtx, t, app, func(serverID int64, target string, port int) float64 {
		probedTargets[serverID] = target
		return 18.5
	})

	// Auto IP family picks IPv4 for IPv4 probers and IPv6 for IPv6-only probers,
	// and never probes the target server from itself.
	run, err := app.startGlobalProbe(ctx, p, model.GlobalProbeRequest{
		Kind:        model.GlobalProbeKindPing,
		Destination: &model.GlobalProbeDestination{Kind: model.GlobalProbeDestinationServer, ServerID: targetSrv.ID},
		ServerIDs:   []int64{v4Prober.ID, v6Prober.ID, targetSrv.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := waitGlobalProbe(t, app, run.ID)
	stopPingMock()
	if done.Status != model.GlobalProbeCompleted || len(done.ServerResults) != 2 {
		t.Fatalf("ping to server run = %+v", done)
	}
	for _, item := range done.ServerResults {
		if item.ServerID == targetSrv.ID {
			t.Fatalf("target server must not probe itself: %+v", done.ServerResults)
		}
	}
	if probedTargets[v4Prober.ID] != "198.51.100.71" || probedTargets[v6Prober.ID] != "2001:db8::71" {
		t.Fatalf("probedTargets = %+v, want v4->198.51.100.71 and v6->2001:db8::71", probedTargets)
	}
	var summary globalFanoutSummary
	if err := json.Unmarshal(done.Result, &summary); err != nil || summary.Destination == nil || summary.Destination.ServerID != targetSrv.ID || summary.Destination.Name != targetSrv.Name {
		t.Fatalf("summary = %s err=%v", done.Result, err)
	}
	if _, err := app.visibleGlobalProbeRun(ctx, restricted, done.ID); err == nil {
		t.Fatal("run targeting out-of-scope server must not be visible")
	}

	// Answer trace with a realistic two-hop route so it is not flagged as a hop-1 transparent proxy.
	go func() {
		for ctx.Err() == nil {
			tasks, _ := app.store.ListPendingTasksByType(ctx, model.AgentTaskTypeNetworkTrace)
			for _, task := range tasks {
				var payload model.NetworkTraceTaskPayload
				_ = json.Unmarshal([]byte(task.PayloadJSON), &payload)
				res := model.NetworkTraceResult{
					OperationID: payload.OperationID,
					Target:      payload.Target,
					ResolvedIP:  payload.Target,
					IPFamily:    model.NetworkFamilyIPv6,
					Mode:        payload.Mode,
					Port:        payload.Port,
					Reached:     true,
					Hops: []model.NetworkTraceHop{
						{Hop: 1, Addresses: []string{"2001:db8::1"}, Probes: []model.NetworkTraceProbe{{Address: "2001:db8::1", RTTMS: 1.2}}},
						{Hop: 2, Addresses: []string{payload.Target}, Probes: []model.NetworkTraceProbe{{Address: payload.Target, RTTMS: 14.5}}},
					},
				}
				raw, _ := json.Marshal(res)
				_ = app.store.CompleteTask(ctx, task.ID, "succeeded", string(raw))
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	// Trace to server target via automation Changeset with explicit IPv6 + TCP port.
	traceInput := json.RawMessage(fmt.Sprintf(`{"kind":"trace","destination":{"kind":"server","server_id":%d},"ip_family":"ipv6","mode":"tcp","port":443,"server_ids":[%d,%d]}`, targetSrv.ID, v6Prober.ID, targetSrv.ID))
	cs := applyAutomationChangesetResult(t, app, p, "gp-trace-server", automation.OperationRequest{Capability: "global_probes.run", Input: traceInput})
	var started struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(cs.Operations[0].Result, &started); err != nil || started.ID == 0 {
		t.Fatalf("trace start result = %s err=%v", cs.Operations[0].Result, err)
	}
	traceRun := waitGlobalProbe(t, app, started.ID)
	if traceRun.Status != model.GlobalProbeCompleted || len(traceRun.ServerResults) != 1 || traceRun.ServerResults[0].ServerID != v6Prober.ID {
		t.Fatalf("trace to server run = %+v", traceRun)
	}
	var traceSummary globalTraceSummary
	if err := json.Unmarshal(traceRun.ServerResults[0].Result, &traceSummary); err != nil || traceSummary.Target != "2001:db8::71" || traceSummary.Port != 443 || !traceSummary.Reached {
		t.Fatalf("trace result = %s err=%v", traceRun.ServerResults[0].Result, err)
	}
}
