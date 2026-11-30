package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

func TestPortForwardTrafficReportRESTAndMCP(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	ctx := context.Background()

	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	s1 := &model.Server{Name: "edge-1", AgentID: "agent-edge-1", AgentTokenHash: security.HashSecret("tok-edge-1"), PublicIPv4: "203.0.113.10", ListenIP: "0.0.0.0", PortRangeStart: 10000, PortRangeEnd: 10100, Status: model.ServerOnline}
	s2 := &model.Server{Name: "edge-2", AgentID: "agent-edge-2", AgentTokenHash: security.HashSecret("tok-edge-2"), PublicIPv4: "203.0.113.20", ListenIP: "0.0.0.0", PortRangeStart: 20000, PortRangeEnd: 20100, Status: model.ServerOnline}
	if err := db.CreateServer(ctx, s1); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateServer(ctx, s2); err != nil {
		t.Fatal(err)
	}

	pf1 := &model.PortForward{
		Name: "pf-1", SourceServerID: s1.ID, TargetServerID: s2.ID, ListenIP: "0.0.0.0", ListenPort: 10001,
		TargetAddress: "203.0.113.20", TargetPort: 443, Protocol: model.ForwardProtocolTCPUDP,
		Backend: model.ForwardBackendRealm, ProbeMode: "periodic", ProbeIntervalSeconds: 300,
		Priority: 100, ConfigJSON: "{}", Enabled: true,
	}
	pf2 := &model.PortForward{
		Name: "pf-2", SourceServerID: s2.ID, ListenIP: "0.0.0.0", ListenPort: 20001,
		TargetAddress: "198.51.100.5", TargetPort: 8443, Protocol: model.ForwardProtocolTCP,
		Backend: model.ForwardBackendRealm, ProbeMode: "never", ProbeIntervalSeconds: 300,
		Priority: 100, ConfigJSON: "{}", Enabled: true,
	}
	if err := db.CreatePortForward(ctx, pf1); err != nil {
		t.Fatal(err)
	}
	if err := db.CreatePortForward(ctx, pf2); err != nil {
		t.Fatal(err)
	}

	revBefore, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}

	postAgentTraffic := func(agentID, agentToken string, payload model.PortForwardTrafficReport) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/agent/port-forward-traffic", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agentID)
		req.Header.Set("Authorization", "Bearer "+agentToken)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Cross-tenant ownership must be rejected with 403.
	rr := postAgentTraffic(s1.AgentID, "tok-edge-1", model.PortForwardTrafficReport{
		ReportID:  "cross-tenant",
		SampledAt: time.Now().UTC(),
		Items:     []model.PortForwardTrafficReportItem{{PortForwardID: pf2.ID, UploadBytes: 100, DownloadBytes: 200}},
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant status = %d, want 403 (%s)", rr.Code, rr.Body.String())
	}

	// Batch containing one valid forward and one deleted/missing forward must accept valid bytes and report rejected_ids.
	rr = postAgentTraffic(s1.AgentID, "tok-edge-1", model.PortForwardTrafficReport{
		ReportID:  "rep-1",
		SampledAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Items: []model.PortForwardTrafficReportItem{
			{PortForwardID: pf1.ID, UploadBytes: 1500, DownloadBytes: 3500},
			{PortForwardID: 999999, UploadBytes: 50, DownloadBytes: 50},
		},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("first report status = %d body=%s", rr.Code, rr.Body.String())
	}
	var resp model.PortForwardTrafficReportResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !resp.Applied || len(resp.RejectedIDs) != 1 || resp.RejectedIDs[0] != 999999 {
		t.Fatalf("unexpected report response: %+v", resp)
	}

	// Replaying the same report_id is idempotent and does not double-count.
	rr = postAgentTraffic(s1.AgentID, "tok-edge-1", model.PortForwardTrafficReport{
		ReportID:  "rep-1",
		SampledAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Items:     []model.PortForwardTrafficReportItem{{PortForwardID: pf1.ID, UploadBytes: 1500, DownloadBytes: 3500}},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("duplicate report status = %d", rr.Code)
	}
	var dupResp model.PortForwardTrafficReportResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &dupResp)
	if dupResp.Applied {
		t.Fatalf("duplicate report should have applied=false: %+v", dupResp)
	}

	// Operator REST read + page-data must expose the accumulated traffic.
	listed := request(t, h, http.MethodGet, "/api/v1/ui/port-forward-traffic?port_forward_id="+itoa(pf1.ID), token, nil, http.StatusOK)
	rows := listed["port_forward_traffic"].([]any)
	if len(rows) != 1 {
		t.Fatalf("expected 1 traffic row, got %#v", rows)
	}
	row := rows[0].(map[string]any)
	if int64(row["upload_bytes"].(float64)) != 1500 || int64(row["download_bytes"].(float64)) != 3500 || int64(row["total_bytes"].(float64)) != 5000 {
		t.Fatalf("unexpected traffic row: %#v", row)
	}

	// MCP port_forwards.list returns traffic fields on each forward.
	principal := trafficAutomationPrincipal(t, srv, "admin")
	mcpList, err := srv.application.ListPortForwards(ctx, principal)
	if err != nil || len(mcpList) != 2 {
		t.Fatalf("mcpList=%#v err=%v", mcpList, err)
	}
	var found bool
	for _, entry := range mcpList {
		if entry["id"].(int64) == pf1.ID {
			found = true
			if entry["upload_bytes"].(int64) != 1500 || entry["download_bytes"].(int64) != 3500 || entry["total_bytes"].(int64) != 5000 || entry["traffic_updated_at"] == nil {
				t.Fatalf("unexpected MCP port forward traffic view: %#v", entry)
			}
		}
	}
	if !found {
		t.Fatal("pf1 missing from MCP port_forwards.list")
	}

	// MCP port_forwards.reset_traffic resets the counter cleanly.
	resetInput, _ := json.Marshal(map[string]any{"port_forward_id": pf1.ID})
	applyAutomationChangeset(t, srv, principal, "pf-reset-traffic", automation.OperationRequest{
		Capability: "port_forwards.reset_traffic",
		Input:      resetInput,
	})
	afterReset, err := db.GetPortForwardTraffic(ctx, pf1.ID)
	if err != nil || afterReset.UploadBytes != 0 || afterReset.DownloadBytes != 0 || afterReset.TotalBytes != 0 {
		t.Fatalf("MCP reset failed: row=%+v err=%v", afterReset, err)
	}

	// Accumulate again, then reset via REST endpoint.
	rr = postAgentTraffic(s1.AgentID, "tok-edge-1", model.PortForwardTrafficReport{
		ReportID:  "rep-2",
		SampledAt: time.Date(2026, 11, 30, 12, 1, 0, 0, time.UTC),
		Items:     []model.PortForwardTrafficReportItem{{PortForwardID: pf1.ID, UploadBytes: 800, DownloadBytes: 1200}},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("second report status = %d", rr.Code)
	}
	request(t, h, http.MethodPost, "/api/v1/ui/port-forwards/"+itoa(pf1.ID)+"/reset-traffic", token, map[string]any{}, http.StatusOK)
	afterRESTReset, err := db.GetPortForwardTraffic(ctx, pf1.ID)
	if err != nil || afterRESTReset.TotalBytes != 0 {
		t.Fatalf("REST reset failed: row=%+v err=%v", afterRESTReset, err)
	}

	// Neither traffic reports nor resets may advance configuration_revision.
	revAfter, err := db.ConfigurationRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revAfter != revBefore {
		t.Fatalf("traffic reporting/reset advanced configuration_revision from %d to %d", revBefore, revAfter)
	}

	// Deleting the port forward deletes its traffic record.
	request(t, h, http.MethodDelete, "/api/v1/ui/port-forwards/"+itoa(pf1.ID), token, nil, http.StatusOK)
	remaining, err := db.ListPortForwardTraffic(ctx, 0, pf1.ID)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("expected traffic deleted with port forward, got=%#v err=%v", remaining, err)
	}
}
