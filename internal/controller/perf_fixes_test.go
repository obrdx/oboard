package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/capability"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

func TestRecordToolCallNeverWritesInvalidIP(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "mcp-audit-ip.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	ctx := context.Background()

	// Zero SourceIP must be stored as empty string, never "invalid IP".
	srv.recordToolCall(ctx, application.Principal{ID: "p-empty", ClientName: "cli"}, "servers.list", map[string]any{}, "succeeded", capability.DataInternal)
	// Valid SourceIP must be preserved verbatim.
	srv.recordToolCall(ctx, application.Principal{ID: "p-valid", ClientName: "cli", SourceIP: netip.MustParseAddr("203.0.113.42")}, "servers.list", map[string]any{}, "succeeded", capability.DataInternal)

	audits, err := db.ListToolCallAudits(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	byPrincipal := map[string]string{}
	for _, a := range audits {
		byPrincipal[a.PrincipalID] = a.SourceIP
	}
	if got := byPrincipal["p-empty"]; got != "" {
		t.Fatalf("zero SourceIP stored %q, want empty string", got)
	}
	if got := byPrincipal["p-valid"]; got != "203.0.113.42" {
		t.Fatalf("valid SourceIP stored %q, want 203.0.113.42", got)
	}
}

func TestCompressionCoversManagementAndMCPJSONWhileSkippingStreamsAndWire(t *testing.T) {
	body := `{"items":[` + strings.Repeat(`{"id":1,"name":"node"},`, 300) + `{}]}`
	srv := &Server{}

	for _, path := range []string{"/api/v1/ui/servers", "/api/v1/servers", "/api/v1/mcp"} {
		rr := compressed(t, srv.withCompression(jsonHandler(body)), path, "gzip")
		if got := rr.Header().Get("Content-Encoding"); got != "gzip" {
			t.Fatalf("%s Content-Encoding = %q, want gzip", path, got)
		}
	}
	for _, path := range []string{"/api/v1/agent/traffic-reports", "/api/v1/subscriptions/tok", "/api/v1/subscription-relay/heartbeat", "/api/v1/mcp/terminal/abc", "/s/tok", "/downloads/agent.tar.gz"} {
		rr := compressed(t, srv.withCompression(jsonHandler(body)), path, "gzip")
		if got := rr.Header().Get("Content-Encoding"); got != "" {
			t.Fatalf("%s should not be compressed, got %q", path, got)
		}
	}
	// SSE responses on /api/v1/mcp must stay uncompressed.
	sseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: " + strings.Repeat("x", 2048) + "\n\n"))
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rr := httptest.NewRecorder()
	srv.withCompression(sseHandler).ServeHTTP(rr, req)
	if got := rr.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("SSE response on /api/v1/mcp was compressed: %q", got)
	}
}

func TestRoutingSnapshotStableAcrossAccessChangeWrites(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "snap-ac.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := newTestServer(db, "test-secret", "")
	ctx := context.Background()

	first, err := srv.routingSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateAccessChange(ctx, &model.AccessChange{
		ChangeType: "user_plan",
		Status:     model.AccessChangePreparing,
		Kind:       "plan_assign",
	}, nil); err != nil {
		t.Fatal(err)
	}
	second, err := srv.routingSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("expected routingSnapshot pointer to remain cached across access_changes write")
	}
}
