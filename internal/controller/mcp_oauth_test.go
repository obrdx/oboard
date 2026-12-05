package controller

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func testOAuthClient(t *testing.T, db *store.Store, id, name string, redirects []string) *model.OAuthClient {
	t.Helper()
	client := &model.OAuthClient{ID: id, Name: name, RedirectURIs: redirects, IdentityType: "preregistered", ClientMetadata: json.RawMessage(`{}`), Enabled: true}
	if err := db.CreateOAuthClient(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	return client
}

func testGrantRequest(accessLevel string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)
	req.Form = url.Values{"server_mode": {"all"}, "user_mode": {"all"}, "auto_approve_risk": {"0"}, "allow_create_servers": {"1"}}
	if accessLevel == "" {
		accessLevel = "read"
	}
	req.Form.Set("access_level", accessLevel)
	return req
}

func createTestGrant(t *testing.T, server *Server, user model.User, client *model.OAuthClient, scopes []string) (*model.OAuthGrant, *model.APIPrincipal) {
	t.Helper()
	grant, principal, err := server.createOAuthGrantV2(testGrantRequest(""), user, *client, scopes)
	if err != nil {
		t.Fatal(err)
	}
	return grant, principal
}

func issueTestMCPToken(t *testing.T, db *store.Store, grant *model.OAuthGrant, principal *model.APIPrincipal, client *model.OAuthClient, userID int64, resource, plain string) {
	t.Helper()
	access := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", plain), GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: userID, Resource: resource, ExpiresAt: time.Now().Add(time.Hour)}
	if err := db.CreateOAuthTokens(context.Background(), access, nil); err != nil {
		t.Fatal(err)
	}
}

func newMCPTestEnvironment(t *testing.T, accessLevel string, scopes []string) (*store.Store, *Server, *mcp.ClientSession, *model.APIPrincipal, func()) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "oboard.sqlite")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	server := newAgentLinkTestServer(db, "test-secret", "")
	httpServer := httptest.NewServer(server.Handler())
	if err := db.SetSetting(context.Background(), "controller_url", httpServer.URL); err != nil {
		httpServer.Close()
		db.Close()
		t.Fatal(err)
	}
	request(t, server.Handler(), http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		httpServer.Close()
		db.Close()
		t.Fatal(err)
	}
	if accessLevel == "read" || accessLevel == "operator" {
		role := model.RoleViewer
		if accessLevel == "operator" {
			role = model.RoleOperator
		}
		member := &model.User{
			Username: string(role) + "-" + randomTestID(), PasswordHash: "unused", Role: role, Status: "active",
			ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "member-password", SubscriptionToken: "member-subscription",
		}
		if err := db.CreateUser(context.Background(), member); err != nil {
			httpServer.Close()
			db.Close()
			t.Fatal(err)
		}
		user = member
	}
	client := testOAuthClient(t, db, "oc_"+randomTestID(), "MCP test client", []string{"http://127.0.0.1/callback"})
	grant, principal := createTestGrant(t, server, *user, client, scopes)
	if accessLevel == "legacy-read-admin" {
		rawDB, openErr := sql.Open("sqlite", dbPath)
		if openErr != nil {
			t.Fatal(openErr)
		}
		_, updateErr := rawDB.ExecContext(context.Background(), `update oauth_grants set access_level='read',resource_boundary_v2_json='{"version":1,"resources":{"server":{"selection":"none"}}}' where id=?`, grant.ID)
		_ = rawDB.Close()
		if updateErr != nil {
			t.Fatal(updateErr)
		}
	}
	plain := "oba_test-token-" + randomTestID()
	issueTestMCPToken(t, db, grant, principal, client, user.ID, httpServer.URL+"/api/v1/mcp", plain)
	httpClient := &http.Client{Transport: bearerTransport{token: plain, base: http.DefaultTransport}}
	sessionClient := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
	session, err := sessionClient.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: httpServer.URL + "/api/v1/mcp", HTTPClient: httpClient}, nil)
	if err != nil {
		httpServer.Close()
		db.Close()
		t.Fatal(err)
	}
	closeServer := func() {
		session.Close()
		httpServer.Close()
		db.Close()
	}
	return db, server, session, principal, closeServer
}

func randomTestID() string {
	token, _ := security.RandomToken(8)
	return token
}

var finalToolNames = []string{
	"oboard_task", "oboard_commit_task",
	"oboard_discover", "oboard_get_capability_schema",
	"oboard_plan_desired_state", "oboard_validate_desired_state", "oboard_validate_form", "oboard_submit_changeset",
	"oboard_get_changeset", "oboard_get_workflow", "oboard_cancel_workflow", "oboard_retry_workflow_step", "oboard_redeem_external_action",
}

var readToolNames = []string{
	"oboard_task",
	"oboard_discover", "oboard_get_capability_schema",
	"oboard_plan_desired_state", "oboard_validate_desired_state", "oboard_validate_form",
	"oboard_get_changeset", "oboard_get_workflow",
}

func TestMCPOperateGrantListsOnlyFinalTools(t *testing.T) {
	_, _, session, _, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tool := range tools.Tools {
		byName[tool.Name] = tool
	}
	if len(byName) < len(finalToolNames) {
		t.Fatalf("tools/list returned %d tools, want at least %d: %#v", len(byName), len(finalToolNames), tools.Tools)
	}
	for _, name := range finalToolNames {
		if _, ok := byName[name]; !ok {
			t.Fatalf("tools/list is missing %q", name)
		}
	}
	for _, capability := range []string{"servers.list", "users.create", "routing_rules.place"} {
		name := mcpCapabilityToolName(capability)
		if _, ok := byName[name]; !ok {
			t.Fatalf("tools/list is missing dynamic capability tool %q", name)
		}
	}
	for _, name := range []string{
		"server_get_system_info", "server_exec", "server_exec_shell",
		"server_terminal_command", "server_terminal_open", "server_terminal_io", "server_terminal_resize", "server_terminal_close",
	} {
		tool, ok := byName[name]
		if !ok {
			t.Fatalf("operate tools/list is missing stable privileged tool %q", name)
		}
		if slices.Contains([]string{"server_get_system_info", "server_exec", "server_exec_shell", "server_terminal_command", "server_terminal_open"}, name) && !strings.Contains(tool.Description, "always discoverable") {
			t.Fatalf("privileged tool %q description does not explain stable discovery: %q", name, tool.Description)
		}
	}
	if alwaysLoad, ok := byName["oboard_task"].Meta["anthropic/alwaysLoad"].(bool); !ok || !alwaysLoad {
		t.Fatalf("oboard_task must advertise anthropic/alwaysLoad: %#v", byName["oboard_task"].Meta)
	}
	for name, tool := range byName {
		if name != "oboard_task" && tool.Meta != nil {
			if _, ok := tool.Meta["anthropic/alwaysLoad"]; ok {
				t.Fatalf("tool %q must not advertise anthropic/alwaysLoad", name)
			}
		}
	}
	for name, tool := range byName {
		if tool.Title == "" || tool.Description == "" || tool.InputSchema == nil {
			t.Errorf("tool %q needs title, description, and input schema", name)
		}
		schemaJSON, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(schemaJSON, &schema); err != nil {
			t.Fatal(err)
		}
		if schema.Type != "object" {
			t.Errorf("tool %q input schema is not an object: %s", name, schemaJSON)
		}
		var inputDoc any
		if err := json.Unmarshal(schemaJSON, &inputDoc); err != nil {
			t.Fatal(err)
		}
		assertMCPToolSchemaEnumsValid(t, name+".inputSchema", inputDoc)
		if tool.OutputSchema != nil {
			outJSON, err := json.Marshal(tool.OutputSchema)
			if err != nil {
				t.Fatal(err)
			}
			var outDoc any
			if err := json.Unmarshal(outJSON, &outDoc); err != nil {
				t.Fatal(err)
			}
			assertMCPToolSchemaEnumsValid(t, name+".outputSchema", outDoc)
		}
	}
}

func assertMCPToolSchemaEnumsValid(t *testing.T, path string, node any) {
	t.Helper()
	switch typed := node.(type) {
	case map[string]any:
		if rawEnum, ok := typed["enum"]; ok {
			values, isList := rawEnum.([]any)
			if !isList || len(values) == 0 {
				t.Errorf("%s has empty or non-array enum: %#v", path, rawEnum)
			} else {
				for i, entry := range values {
					if str, ok := entry.(string); ok && str == "" {
						t.Errorf("%s.enum[%d] is empty string: %#v", path, i, values)
					}
				}
				if def, hasDefault := typed["default"]; hasDefault {
					matched := false
					for _, entry := range values {
						if entry == def {
							matched = true
							break
						}
					}
					if !matched {
						t.Errorf("%s.default (%#v) is not in enum %#v", path, def, values)
					}
				}
			}
		}
		for key, child := range typed {
			assertMCPToolSchemaEnumsValid(t, path+"."+key, child)
		}
	case []any:
		for i, child := range typed {
			assertMCPToolSchemaEnumsValid(t, fmt.Sprintf("%s[%d]", path, i), child)
		}
	}
}

func TestMCPReadGrantDoesNotListOperateTools(t *testing.T) {
	_, _, session, _, closeServer := newMCPTestEnvironment(t, "read", []string{"oboard:read"})
	defer closeServer()

	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tool := range tools.Tools {
		byName[tool.Name] = tool
	}
	for _, name := range readToolNames {
		if _, ok := byName[name]; !ok {
			t.Fatalf("read grant tools/list is missing %q", name)
		}
	}
	for _, name := range []string{"oboard_commit_task", "oboard_submit_changeset", "oboard_cancel_workflow", "oboard_retry_workflow_step", "oboard_redeem_external_action"} {
		if _, ok := byName[name]; ok {
			t.Fatalf("read grant must not list %q", name)
		}
	}
}

func TestMCPReadGrantStaysReadForAdmin(t *testing.T) {
	_, _, session, _, closeServer := newMCPTestEnvironment(t, "legacy-read-admin", []string{"oboard:read"})
	defer closeServer()

	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "oboard_commit_task" {
			t.Fatal("a read-scoped grant must not list operate tools even for an admin")
		}
	}
}

func TestMCPReadTokenGetsInsufficientScopeForOperateTool(t *testing.T) {
	db, server, handler, _ := newOAuthEndpointTestServer(t)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_stepup", "Step-up client", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read"})
	plain := "oba_step-up-token"
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://panel.example.com/api/v1/mcp", plain)
	call := func(tool string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":{}}}`))
		req.Header.Set("Authorization", "Bearer "+plain)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	out := call("oboard_commit_task")
	challenge := out.Header().Get("WWW-Authenticate")
	if out.Code != http.StatusForbidden || !strings.Contains(challenge, `error="insufficient_scope"`) || !strings.Contains(challenge, `scope="oboard:read oboard:operate"`) {
		t.Fatalf("operate tool with read token status=%d challenge=%q body=%s", out.Code, challenge, out.Body.String())
	}
	if out := call("oboard_task"); out.Code == http.StatusForbidden {
		t.Fatalf("read tool was refused with 403: %s", out.Body.String())
	}
}

func TestMCPRoleDowngradeTakesEffectWithoutReauthorization(t *testing.T) {
	db, _, session, principal, closeServer := newMCPTestEnvironment(t, "operator", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	hasTool := func(name string) bool {
		tools, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range tools.Tools {
			if tool.Name == name {
				return true
			}
		}
		return false
	}
	if !hasTool("oboard_commit_task") {
		t.Fatal("operator did not inherit operate tools")
	}
	if principal.OwnerUserID == nil {
		t.Fatal("OAuth principal is missing its owner")
	}
	user, err := db.GetUser(context.Background(), *principal.OwnerUserID)
	if err != nil {
		t.Fatal(err)
	}
	user.Role = model.RoleViewer
	if err := db.UpdateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if hasTool("oboard_commit_task") {
		t.Fatal("write tools remained available after the user was downgraded to viewer")
	}
	if !hasTool("oboard_task") {
		t.Fatal("read tools disappeared after the user was downgraded to viewer")
	}
}

func TestMCPDiscoverReturnsGrantSummary(t *testing.T) {
	db, _, session, principal, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "oboard_discover", Arguments: map[string]any{"include_denied": true, "detail_level": "full"}})
	if err != nil || result.IsError {
		t.Fatalf("discover error=%v result=%#v", err, result)
	}
	encoded, _ := json.Marshal(result.StructuredContent)
	body := string(encoded)
	for _, fragment := range []string{`"schema_version":"1"`, `"access_level":"operate"`, `"grant_id":"` + principal.OAuthGrantID, `"authorized_capabilities"`, `"workflow_rules"`, `"limits"`, `"recommended_actions"`} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("discover output missing %q: %s", fragment, body)
		}
	}
	audits, err := db.ListToolCallAudits(context.Background(), principal.ID, 10)
	if err != nil || len(audits) != 1 || audits[0].Capability != "discover" {
		t.Fatalf("discover audits = %#v err=%v", audits, err)
	}
}

func TestMCPGrantResourceRead(t *testing.T) {
	_, _, session, _, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	got, err := session.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "oboard://auth/grant"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Contents) != 1 {
		t.Fatalf("grant resource contents = %#v", got.Contents)
	}
	text := got.Contents[0].Text
	for _, fragment := range []string{`"schema_version":"1"`, `"access_level":"operate"`, `"resource_uri":"oboard://auth/grant"`, `"authorization"`, `"revision":"rev_`} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("grant resource missing %q: %s", fragment, text)
		}
	}
}

func TestMCPAuthRejectsApiKeyAndSessionAndWrongAudience(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_auth", "Auth test", []string{"http://127.0.0.1/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read"})
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://panel.example.com/api/v1/mcp", "oba_correct-audience")
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://other.example.com/api/v1/mcp", "oba_wrong-audience")

	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-client","version":"1"}}}`
	for _, test := range []struct {
		name          string
		authorization string
		wantStatus    int
	}{
		{name: "no token", wantStatus: http.StatusUnauthorized},
		{name: "api key", authorization: "Bearer obk_static-token", wantStatus: http.StatusUnauthorized},
		{name: "refresh token", authorization: "Bearer obr_refresh-token", wantStatus: http.StatusUnauthorized},
		{name: "bad token", authorization: "Bearer oba_bogus", wantStatus: http.StatusUnauthorized},
		{name: "wrong audience", authorization: "Bearer oba_wrong-audience", wantStatus: http.StatusUnauthorized},
		{name: "correct audience", authorization: "Bearer oba_correct-audience", wantStatus: http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://panel.example.com/api/v1/mcp", strings.NewReader(initialize))
			req.Host = "panel.example.com"
			if test.authorization != "" {
				req.Header.Set("Authorization", test.authorization)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != test.wantStatus {
				t.Fatalf("%s status=%d body=%s", test.name, response.Code, response.Body.String())
			}
			if test.wantStatus == http.StatusUnauthorized {
				if challenge := response.Header().Get("WWW-Authenticate"); !strings.Contains(challenge, "resource_metadata=") {
					t.Fatalf("%s missing WWW-Authenticate challenge", test.name)
				}
			}
		})
	}
}

func TestMCPAdminReadScopeStaysRead(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_operate", "Operate client", []string{"https://client.example/callback"})

	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read", "offline_access"})
	if grant.AccessLevel != "read" {
		t.Fatalf("grant access level = %q, want read", grant.AccessLevel)
	}
	if !grant.OfflineAccess {
		t.Fatal("grant did not record offline_access")
	}
	if slices.Contains(principal.Scopes, "oboard:operate") {
		t.Fatalf("principal scopes = %#v, must not include oboard:operate", principal.Scopes)
	}
	var boundary mcpauth.ResourceBoundary
	if err := json.Unmarshal(grant.ResourceBoundaryJSON, &boundary); err != nil {
		t.Fatal(err)
	}
	if !boundary.AllowsCreate("server") {
		t.Fatal("boundary did not persist allow_create for servers")
	}
	// The client record must not carry a runtime permission ceiling.
	persisted, err := db.GetOAuthClient(context.Background(), client.ID)
	if err != nil {
		t.Fatal(err)
	}
	encodedClient, _ := json.Marshal(persisted)
	if strings.Contains(string(encodedClient), "allowed_scopes") {
		t.Fatalf("client record still exposes allowed_scopes: %s", encodedClient)
	}
	if persisted.IdentityType != "preregistered" {
		t.Fatalf("client identity type = %q", persisted.IdentityType)
	}
	adminToken := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)
	listed := request(t, handler, http.MethodGet, "/api/v1/oauth-grants", adminToken, nil, http.StatusOK)
	items, _ := listed["data"].([]any)
	if len(items) != 1 {
		t.Fatalf("grant list data = %#v", listed["data"])
	}
	item, _ := items[0].(map[string]any)
	if item["effective_role"] != "admin" || item["access_level"] != "read" {
		t.Fatalf("grant list did not project the current user role: %#v", item)
	}

	request(t, handler, http.MethodDelete, "/api/v1/oauth-grants/"+grant.ID, adminToken, nil, http.StatusOK)
	listed = request(t, handler, http.MethodGet, "/api/v1/oauth-grants", adminToken, nil, http.StatusOK)
	items, _ = listed["data"].([]any)
	if len(items) != 0 {
		t.Fatalf("revoked grant remained in management list: %#v", listed["data"])
	}
	revoked, err := db.GetOAuthGrant(context.Background(), grant.ID)
	if err != nil || revoked.Status != model.OAuthGrantRevoked || revoked.RevokedAt == nil {
		t.Fatalf("revoked grant audit state was not retained: grant=%#v err=%v", revoked, err)
	}
}

func TestOAuthViewerInheritsReadWhenClientRequestsOperateScope(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	admin := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)
	request(t, handler, http.MethodPost, "/api/v1/ui/users", admin, map[string]any{"username": "viewer", "password": "long-viewer-password", "role": "viewer", "status": "active"}, http.StatusCreated)
	viewer := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "viewer", "password": "long-viewer-password"}, http.StatusOK)["token"].(string)
	client := testOAuthClient(t, db, "oc_viewer_operate", "Viewer operate", []string{"https://client.example/callback"})
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	form := url.Values{"client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "response_type": {"code"}, "scope": {"oboard:read oboard:operate"}, "state": {"s"}, "resource": {"https://panel.example.com/api/v1/mcp"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}, "decision": {"approve"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+viewer)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "授权成功") {
		t.Fatalf("viewer authorization status=%d body=%s", response.Code, response.Body.String())
	}
	grants, err := db.ListOAuthGrants(context.Background())
	if err != nil || len(grants) != 1 {
		t.Fatalf("grants=%#v err=%v", grants, err)
	}
	if grants[0].AccessLevel != "read" {
		t.Fatalf("viewer grant access level=%q, want read", grants[0].AccessLevel)
	}
}

func TestOAuthRejectsUnknownCoarseScope(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	handler := newTestServer(db, "test-secret", "").Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	admin := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)
	client := testOAuthClient(t, db, "oc_scope", "Scope client", []string{"https://client.example/callback"})
	form := oauthTestAuthorizationForm(client, "topology:write", base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 43))[:43]))
	form.Set("decision", "approve")
	req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+admin)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	location, _ := url.Parse(response.Header().Get("Location"))
	if response.Code != http.StatusFound || location == nil || location.Query().Get("error") != "invalid_scope" || location.Query().Get("iss") != "https://panel.example.com" || location.Query().Get("state") != "state-test" {
		t.Fatalf("unknown scope status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}

func TestOAuthMetadataRemovesRegistrationEndpoint(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	handler := newTestServer(db, "test-secret", "").Handler()

	auth := httptest.NewRecorder()
	handler.ServeHTTP(auth, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	var authMetadata map[string]any
	if err := json.Unmarshal(auth.Body.Bytes(), &authMetadata); err != nil {
		t.Fatal(err)
	}
	if _, ok := authMetadata["registration_endpoint"]; ok {
		t.Fatalf("authorization metadata still advertises registration_endpoint: %#v", authMetadata)
	}
	if supported, _ := authMetadata["client_id_metadata_document_supported"].(bool); !supported {
		t.Fatalf("authorization metadata does not advertise CIMD support: %#v", authMetadata)
	}
	scopes, _ := authMetadata["scopes_supported"].([]any)
	scopeSet := map[string]bool{}
	for _, scope := range scopes {
		scopeSet[scope.(string)] = true
	}
	for _, want := range []string{"oboard:read", "oboard:operate", "offline_access"} {
		if !scopeSet[want] {
			t.Fatalf("authorization metadata scopes missing %q: %#v", want, authMetadata)
		}
	}

	resource := httptest.NewRecorder()
	handler.ServeHTTP(resource, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/api/v1/mcp", nil))
	var resourceMetadata map[string]any
	if err := json.Unmarshal(resource.Body.Bytes(), &resourceMetadata); err != nil {
		t.Fatal(err)
	}
	resourceScopes, _ := resourceMetadata["scopes_supported"].([]any)
	resourceScopeSet := map[string]bool{}
	for _, scope := range resourceScopes {
		resourceScopeSet[scope.(string)] = true
	}
	for _, want := range []string{"oboard:read", "oboard:operate"} {
		if !resourceScopeSet[want] {
			t.Fatalf("protected resource metadata scopes missing %q: %#v", want, resourceMetadata)
		}
	}
	if resourceScopeSet["offline_access"] {
		t.Fatalf("protected resource metadata must not advertise offline_access: %#v", resourceMetadata)
	}
	if supported, _ := authMetadata["authorization_response_iss_parameter_supported"].(bool); !supported {
		t.Fatalf("authorization metadata does not advertise iss: %#v", authMetadata)
	}
}

func TestOAuthDynamicRegistrationIsRetired(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	handler := newTestServer(db, "test-secret", "").Handler()
	req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"Codex","redirect_uris":["http://127.0.0.1:8765/callback"],"scope":"inventory:read"}`))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusGone {
		t.Fatalf("dynamic registration status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestOAuthClientRegisterReturnsEnvelopedClient(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := newTestServer(db, "test-secret", "")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/oauth-clients", strings.NewReader(`{"client_name":"Hermes MCP","redirect_uris":["http://127.0.0.1/callback"]}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), userKey, model.User{ID: 1, Username: "admin", Role: model.RoleAdmin}))
	response := httptest.NewRecorder()
	server.oauthClients(response, req)
	if response.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		Data model.OAuthClient `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.ID == "" || body.Data.Name != "Hermes MCP" || !body.Data.Enabled || !slices.Equal(body.Data.RedirectURIs, []string{"http://127.0.0.1/callback"}) {
		t.Fatalf("register data=%+v", body.Data)
	}
	if _, err := db.GetOAuthClient(context.Background(), body.Data.ID); err != nil {
		t.Fatalf("registered client not stored: %v", err)
	}
}

func TestOAuthProtectedResourceChallengeRequestsDurableAccess(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com/hidden"); err != nil {
		t.Fatal(err)
	}
	handler := New(db, "test-secret", "", "/hidden", nil).Handler()
	req := httptest.NewRequest(http.MethodPost, "/hidden/api/v1/mcp", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	challenge := response.Header().Get("WWW-Authenticate")
	if !strings.Contains(challenge, `resource_metadata="https://panel.example.com/.well-known/oauth-protected-resource/hidden/api/v1/mcp"`) || !strings.Contains(challenge, `scope="oboard:read oboard:operate"`) || strings.Contains(challenge, "offline_access") {
		t.Fatalf("challenge=%q", challenge)
	}
}

func TestMCPPlanValidateSubmitWorkflow(t *testing.T) {
	db, _, session, principal, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()

	if err := db.UpsertApprovalPolicy(context.Background(), &model.ApprovalPolicy{ID: "mcp_old_required", PrincipalID: principal.ID, Capability: "servers.onboard", Mode: model.ApprovalRequired, ResourceFilter: json.RawMessage("{}")}); err != nil {
		t.Fatal(err)
	}

	planResult, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "oboard_plan_desired_state", Arguments: map[string]any{
		"capability_id": "servers.onboard",
		"goal":          "onboard a PH node",
		"desired_state": map[string]any{
			"server":                 map[string]any{"name": "PH", "region_code": "PH", "auto_renew_enabled": false, "ip_stack": "auto", "listen_ip": "0.0.0.0", "port_range_start": 10000, "port_range_end": 60000},
			"issue_enrollment_token": false,
		},
	}})
	if err != nil || planResult.IsError {
		t.Fatalf("plan error=%v result=%#v", err, planResult)
	}
	planJSON, _ := json.Marshal(planResult.StructuredContent)
	var planEnvelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(planJSON, &planEnvelope); err != nil {
		t.Fatal(err)
	}
	plan, ok := planEnvelope.Data["plan_id"].(string)
	if !ok || plan == "" {
		t.Fatalf("plan output missing plan_id: %s", planJSON)
	}
	planDigest, _ := planEnvelope.Data["plan_digest"].(string)
	if planDigest == "" {
		t.Fatalf("plan output missing plan_digest: %s", planJSON)
	}

	validateResult, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "oboard_validate_desired_state", Arguments: map[string]any{
		"plan": planEnvelope.Data, "plan_digest": planDigest,
	}})
	if err != nil || validateResult.IsError {
		t.Fatalf("validate error=%v result=%#v", err, validateResult)
	}
	validateJSON, _ := json.Marshal(validateResult.StructuredContent)
	if !strings.Contains(string(validateJSON), `"valid":true`) {
		t.Fatalf("validate did not succeed: %s", validateJSON)
	}

	submitResult, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "oboard_submit_changeset", Arguments: map[string]any{
		"validated_plan":    planEnvelope.Data,
		"validation_digest": planDigest,
		"idempotency_key":   "submit-flow-test-001",
		"reason":            "onboard PH from plan",
	}})
	if err != nil || submitResult.IsError {
		t.Fatalf("submit error=%v result=%#v", err, submitResult)
	}
	submitJSON, _ := json.Marshal(submitResult.StructuredContent)
	body := string(submitJSON)
	for _, fragment := range []string{`"schema_version":"1"`, `"changeset_id":"chg_`, `"workflow_id":"wf_`, `"changeset_status":"succeeded"`} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("submit output missing %q: %s", fragment, body)
		}
	}

	changesets, err := db.ListAutomationChangesets(context.Background(), principal.ID, 10)
	if err != nil || len(changesets) != 1 {
		t.Fatalf("changesets=%#v err=%v", changesets, err)
	}
	if changesets[0].Status != model.ChangesetSucceeded {
		t.Fatalf("changeset status=%s, want succeeded", changesets[0].Status)
	}
}

func TestMCPScopeForGrantIncludesOperateCapabilities(t *testing.T) {
	_, server, _, principal, closeServer := newMCPTestEnvironment(t, "operate", []string{"oboard:read", "oboard:operate"})
	defer closeServer()
	appPrincipal := application.Principal{ID: principal.ID, AccessLevel: mcpauth.AccessOperate, Role: model.RoleAdmin, Scopes: principal.Scopes}
	scopes := server.capabilities.ScopesForGrant(appPrincipal)
	if !slices.Contains(scopes, "servers:onboard") || !slices.Contains(scopes, "deployments:apply") {
		t.Fatalf("derived scopes missing write capabilities: %#v", scopes)
	}
}

func TestOAuthRefreshRotationAndReuseRevokesFamily(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_reuse_v2", "Reuse v2", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read", "oboard:operate", "offline_access"})

	now := time.Now().UTC()
	accessRaw, refreshRaw := "oba_reuse-v2-access", "obr_reuse-v2-refresh"
	access := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", accessRaw), GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: user.ID, Resource: "https://panel.example.com/api/v1/mcp", ExpiresAt: now.Add(time.Hour)}
	refresh := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", refreshRaw), FamilyID: "family-v2", GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: user.ID, Resource: "https://panel.example.com/api/v1/mcp", ExpiresAt: now.Add(time.Hour)}
	if err := db.CreateOAuthTokens(context.Background(), access, refresh); err != nil {
		t.Fatal(err)
	}

	rotate := func(refreshToken string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {client.ID}, "resource": {"https://panel.example.com/api/v1/mcp"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	rotated := rotate(refreshRaw)
	if rotated.Code != http.StatusOK {
		t.Fatalf("refresh rotation status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	var rotatedTokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotatedTokens); err != nil {
		t.Fatal(err)
	}
	replayed := rotate(refreshRaw)
	if replayed.Code != http.StatusOK {
		t.Fatalf("refresh replay inside grace status=%d body=%s", replayed.Code, replayed.Body.String())
	}
	var replayedTokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(replayed.Body.Bytes(), &replayedTokens); err != nil {
		t.Fatal(err)
	}
	if replayedTokens.AccessToken != rotatedTokens.AccessToken || replayedTokens.RefreshToken != rotatedTokens.RefreshToken {
		t.Fatalf("refresh replay returned a different token pair: %#v vs %#v", replayedTokens, rotatedTokens)
	}
	if _, _, _, _, err := server.store.AuthenticateMCPAccessToken(context.Background(), security.HashAPISecret("test-secret", rotatedTokens.AccessToken), "https://panel.example.com/api/v1/mcp", time.Now().UTC()); err != nil {
		t.Fatalf("rotated access token invalid after replay: %v", err)
	}
	// Outside the grace window the same token is genuine reuse.
	server.oauthRefreshGrace = 0
	reuse := rotate(refreshRaw)
	if reuse.Code != http.StatusBadRequest || !strings.Contains(reuse.Body.String(), "reuse") {
		t.Fatalf("refresh reuse status=%d body=%s", reuse.Code, reuse.Body.String())
	}
	afterFamily := rotate(rotatedTokens.RefreshToken)
	if afterFamily.Code != http.StatusBadRequest {
		t.Fatalf("rotated token after family revocation status=%d body=%s", afterFamily.Code, afterFamily.Body.String())
	}
	if _, _, _, _, err := server.store.AuthenticateMCPAccessToken(context.Background(), security.HashAPISecret("test-secret", accessRaw), "https://panel.example.com/api/v1/mcp", time.Now().UTC()); err == nil {
		t.Fatal("access token remained valid after refresh reuse")
	}
}

// TestOAuthConcurrentRefreshServesOnePairAndKeepsFamily covers the multi-process
// client race: a Gateway, a CLI and a manual request may all present the same
// stored refresh token. Every caller must get the winning pair and the grant
// must survive, otherwise the client is forced through a full reauthorization.
func TestOAuthConcurrentRefreshServesOnePairAndKeepsFamily(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_concurrent", "Concurrent refresh", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read", "oboard:operate", "offline_access"})

	now := time.Now().UTC()
	refreshRaw := "obr_concurrent-refresh"
	access := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", "oba_concurrent-access"), GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: user.ID, Resource: "https://panel.example.com/api/v1/mcp", ExpiresAt: now.Add(time.Hour)}
	refresh := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", refreshRaw), FamilyID: "family-concurrent", GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: user.ID, Resource: "https://panel.example.com/api/v1/mcp", ExpiresAt: now.Add(time.Hour)}
	if err := db.CreateOAuthTokens(context.Background(), access, refresh); err != nil {
		t.Fatal(err)
	}

	const callers = 4
	bodies := make([]struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}, callers)
	codes := make([]int, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for index := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshRaw}, "client_id": {client.ID}, "resource": {"https://panel.example.com/api/v1/mcp"}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			<-start
			handler.ServeHTTP(out, req)
			codes[index] = out.Code
			_ = json.Unmarshal(out.Body.Bytes(), &bodies[index])
		}()
	}
	close(start)
	wg.Wait()

	for index, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("concurrent refresh %d status=%d", index, code)
		}
		if bodies[index] != bodies[0] {
			t.Fatalf("concurrent refresh %d returned %#v, want %#v", index, bodies[index], bodies[0])
		}
	}
	if _, _, _, _, err := server.store.AuthenticateMCPAccessToken(context.Background(), security.HashAPISecret("test-secret", bodies[0].AccessToken), "https://panel.example.com/api/v1/mcp", time.Now().UTC()); err != nil {
		t.Fatalf("access token from concurrent refresh invalid: %v", err)
	}
	reloaded, err := db.GetOAuthGrant(context.Background(), grant.ID)
	if err != nil || reloaded.RevokedAt != nil || reloaded.Status != model.OAuthGrantActive {
		t.Fatalf("grant after concurrent refresh=%#v error=%v", reloaded, err)
	}
}

// TestOAuthRefreshReplayWithoutCachedPairKeepsFamily covers a Controller restart
// inside the grace window: the losing request fails alone instead of revoking
// the family, so the winner's session keeps working.
func TestOAuthRefreshReplayWithoutCachedPairKeepsFamily(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_replay_gap", "Replay gap", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read", "offline_access"})

	now := time.Now().UTC()
	refreshRaw := "obr_replay-gap-refresh"
	access := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", "oba_replay-gap-access"), GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: user.ID, Resource: "https://panel.example.com/api/v1/mcp", ExpiresAt: now.Add(time.Hour)}
	refresh := &model.OAuthToken{TokenHash: security.HashAPISecret("test-secret", refreshRaw), FamilyID: "family-replay-gap", GrantID: grant.ID, PrincipalID: principal.ID, ClientID: client.ID, UserID: user.ID, Resource: "https://panel.example.com/api/v1/mcp", ExpiresAt: now.Add(time.Hour)}
	if err := db.CreateOAuthTokens(context.Background(), access, refresh); err != nil {
		t.Fatal(err)
	}
	rotate := func(refreshToken string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {client.ID}, "resource": {"https://panel.example.com/api/v1/mcp"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	rotated := rotate(refreshRaw)
	if rotated.Code != http.StatusOK {
		t.Fatalf("refresh rotation status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	var rotatedTokens struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotatedTokens); err != nil {
		t.Fatal(err)
	}
	server.oauthRefreshMu.Lock()
	server.oauthRefreshReplays = nil
	server.oauthRefreshMu.Unlock()

	replayed := rotate(refreshRaw)
	if replayed.Code != http.StatusBadRequest || !strings.Contains(replayed.Body.String(), "already rotated") {
		t.Fatalf("replay without cached pair status=%d body=%s", replayed.Code, replayed.Body.String())
	}
	survivor := rotate(rotatedTokens.RefreshToken)
	if survivor.Code != http.StatusOK {
		t.Fatalf("winning refresh token after replay gap status=%d body=%s", survivor.Code, survivor.Body.String())
	}
}

func TestOAuthGrantRevocationInvalidatesTokens(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	request(t, server.Handler(), http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_revoke_v2", "Revoke v2", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read", "offline_access"})
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://panel.example.com/api/v1/mcp", "oba_revoke-v2-token")
	if err := db.RevokeOAuthGrant(context.Background(), grant.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := server.store.AuthenticateMCPAccessToken(context.Background(), security.HashAPISecret("test-secret", "oba_revoke-v2-token"), "https://panel.example.com/api/v1/mcp", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant access token remained valid")
	}
}

func TestOAuthWithoutOfflineAccessStillIssuesRefreshToken(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	request(t, server.Handler(), http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_online_v2", "Online v2", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read"})
	verifier := strings.Repeat("d", 43)
	sum := sha256.Sum256([]byte(verifier))
	code := &model.OAuthAuthorizationCode{CodeHash: security.HashAPISecret("test-secret", "online-v2-code"), GrantID: grant.ID, ClientID: client.ID, UserID: user.ID, PrincipalID: principal.ID, RedirectURI: client.RedirectURIs[0], Resource: "https://panel.example.com/api/v1/mcp", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), ExpiresAt: time.Now().Add(time.Minute)}
	if err := db.CreateOAuthAuthorizationCode(context.Background(), code); err != nil {
		t.Fatal(err)
	}
	values := url.Values{"grant_type": {"authorization_code"}, "code": {"online-v2-code"}, "client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "code_verifier": {verifier}, "resource": {"https://panel.example.com/api/v1/mcp"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("online-only exchange status=%d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	refreshPlain, _ := payload["refresh_token"].(string)
	if !strings.HasPrefix(refreshPlain, "obr_") {
		t.Fatalf("grant without offline_access request received no refresh token: %s", response.Body.String())
	}
	if value, _ := payload["access_token"].(string); !strings.HasPrefix(value, "oba_") {
		t.Fatalf("grant did not receive an access token: %s", response.Body.String())
	}
	if scope, _ := payload["scope"].(string); scope != "oboard:read offline_access" {
		t.Fatalf("token scope = %q; want granted offline_access reported", scope)
	}
	refreshValues := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshPlain}, "client_id": {client.ID}, "resource": {"https://panel.example.com/api/v1/mcp"}}
	refreshReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refreshValues.Encode()))
	refreshReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refreshed := httptest.NewRecorder()
	server.Handler().ServeHTTP(refreshed, refreshReq)
	if refreshed.Code != http.StatusOK || !strings.Contains(refreshed.Body.String(), `"refresh_token":"obr_`) {
		t.Fatalf("refresh without offline_access request failed: status=%d body=%s", refreshed.Code, refreshed.Body.String())
	}
}

func TestOAuthAuthorizationCodePKCESingleUseAndCoarseScopes(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	sessionToken := login["token"].(string)
	client := testOAuthClient(t, db, "oc_pkce_v2", "PKCE v2", []string{"https://client.example/callback"})
	verifier := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	form := url.Values{"client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "response_type": {"code"}, "scope": {"oboard:read offline_access"}, "state": {"state-test"}, "resource": {"https://panel.example.com/api/v1/mcp"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "decision": {"approve"}}
	authorize := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authorize.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authorize.Header.Set("Authorization", "Bearer "+sessionToken)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, authorize)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "授权成功") {
		t.Fatalf("authorize status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	location, err := oauthSuccessRedirectURL(recorder.Body.String())
	if err != nil || location.Query().Get("code") == "" {
		t.Fatal(err)
	}
	code := location.Query().Get("code")
	exchange := func() *httptest.ResponseRecorder {
		values := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "code_verifier": {verifier}, "resource": {"https://panel.example.com/api/v1/mcp"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	first := exchange()
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"access_token":"oba_`) || !strings.Contains(first.Body.String(), `"refresh_token":"obr_`) || !strings.Contains(first.Body.String(), `"scope":"oboard:read offline_access"`) {
		t.Fatalf("first exchange status=%d body=%s", first.Code, first.Body.String())
	}
	var firstTokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &firstTokens); err != nil {
		t.Fatal(err)
	}
	if location.Query().Get("iss") != "https://panel.example.com" {
		t.Fatalf("authorization response is missing iss: %s", location)
	}
	second := exchange()
	if second.Code != http.StatusBadRequest {
		t.Fatalf("second exchange status=%d body=%s", second.Code, second.Body.String())
	}
	if _, _, _, _, err := db.AuthenticateMCPAccessToken(context.Background(), security.HashAPISecret("test-secret", firstTokens.AccessToken), "https://panel.example.com/api/v1/mcp", time.Now().UTC()); err == nil {
		t.Fatal("authorization code reuse did not revoke the tokens issued from it")
	}
	grants, err := db.ListOAuthGrants(context.Background())
	if err != nil || len(grants) != 1 {
		t.Fatalf("grants=%#v err=%v", grants, err)
	}
	if grants[0].AccessLevel != "read" || !grants[0].OfflineAccess || grants[0].ConsentVersion != 2 {
		t.Fatalf("grant v2 fields missing: %#v", grants[0])
	}
	audits, err := db.ListAuditPage(context.Background(), 100, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	auditJSON, _ := json.Marshal(audits)
	if strings.Contains(string(auditJSON), code) {
		t.Fatalf("OAuth audit contains the authorization code: %s", auditJSON)
	}
}

func TestOAuthAuthorizationCodeConcurrentExchangeIsSingleUse(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	sessionToken := login["token"].(string)
	client := testOAuthClient(t, db, "oc_pkce_race", "PKCE race", []string{"https://client.example/callback"})
	verifier := strings.Repeat("b", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	form := url.Values{"client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "response_type": {"code"}, "scope": {"oboard:read offline_access"}, "state": {"state-race"}, "resource": {"https://panel.example.com/api/v1/mcp"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "decision": {"approve"}}
	authorize := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authorize.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authorize.Header.Set("Authorization", "Bearer "+sessionToken)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, authorize)
	if recorder.Code != http.StatusOK {
		t.Fatalf("authorize status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	location, err := oauthSuccessRedirectURL(recorder.Body.String())
	if err != nil {
		t.Fatal(err)
	}
	code := location.Query().Get("code")
	if code == "" {
		t.Fatal("missing authorization code")
	}
	var wg sync.WaitGroup
	results := make([]int, 8)
	for i := range results {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			values := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "code_verifier": {verifier}, "resource": {"https://panel.example.com/api/v1/mcp"}}
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(values.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			results[index] = out.Code
		}(i)
	}
	wg.Wait()
	ok := 0
	denied := 0
	for _, status := range results {
		switch status {
		case http.StatusOK:
			ok++
		case http.StatusBadRequest:
			denied++
		default:
			t.Fatalf("unexpected token status %d from %#v", status, results)
		}
	}
	// A concurrent replay may revoke the winner before it answers, so at most
	// one exchange succeeds and every other one is refused.
	if ok > 1 || ok+denied != len(results) {
		t.Fatalf("concurrent code exchange statuses=%v want at most one 200 and the rest 400", results)
	}
}

func TestMCPRejectsInvalidOriginHeader(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com/hidden"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBOARD_CORS_ORIGINS", "https://ui.example.com")
	server := New(db, "test-secret", "", "/hidden", nil)
	httpServer := httptest.NewServer(server.Handler())
	defer httpServer.Close()
	request(t, server.Handler(), http.MethodPost, "/hidden/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_origin_v2", "Origin v2", []string{"http://127.0.0.1/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read"})
	plain := "oba_origin-v2-token"
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://panel.example.com/hidden/api/v1/mcp", plain)
	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-client","version":"1"}}}`
	for _, test := range []struct {
		name       string
		origin     string
		wantStatus int
	}{
		{name: "no origin", wantStatus: http.StatusOK},
		{name: "configured public origin", origin: "https://panel.example.com", wantStatus: http.StatusOK},
		{name: "configured CORS origin", origin: "https://ui.example.com", wantStatus: http.StatusOK},
		{name: "unknown host", origin: "https://evil.example.com", wantStatus: http.StatusForbidden},
		{name: "path in origin", origin: "https://panel.example.com/hidden", wantStatus: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, httpServer.URL+"/hidden/api/v1/mcp", strings.NewReader(initialize))
			if err != nil {
				t.Fatal(err)
			}
			if test.origin != "" {
				req.Header.Set("Origin", test.origin)
			}
			req.Header.Set("Authorization", "Bearer "+plain)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			response, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != test.wantStatus {
				t.Fatalf("Origin %q status=%d, want %d", test.origin, response.StatusCode, test.wantStatus)
			}
		})
	}
}

func TestOAuthConsentPageRendersWithPreview(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	sessionToken := login["token"].(string)
	client := testOAuthClient(t, db, "oc_consent", "Consent client", []string{"https://client.example/callback"})
	verifier := strings.Repeat("c", 43)
	sum := sha256.Sum256([]byte(verifier))
	form := oauthTestAuthorizationForm(client, "oboard:read oboard:operate", base64.RawURLEncoding.EncodeToString(sum[:]))
	get := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+form.Encode(), nil)
	get.Header.Set("Authorization", "Bearer "+sessionToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, get)
	if response.Code != http.StatusOK {
		t.Fatalf("consent status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, fragment := range []string{"授予的访问级别", "读写：可提交变更并执行工作流", "账号降权会立即收窄", "Changeset", "Workflow", "实际能力预览", "servers.onboard"} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("consent page missing %q", fragment)
		}
	}
	for _, fragment := range []string{`name="access_level"`, `name="server_mode"`, `name="user_mode"`, `name="auto_approve_risk"`} {
		if strings.Contains(body, fragment) {
			t.Fatalf("consent page still contains secondary permission control %q", fragment)
		}
	}
}

func TestOAuthGrantReuseKeepsSingleLiveGrant(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	sessionToken := login["token"].(string)
	client := testOAuthClient(t, db, "oc_reuse_"+randomTestID(), "Hermes reuse", []string{"https://client.example/callback"})
	verifier := strings.Repeat("c", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	authorizeOnce := func(scope string) string {
		t.Helper()
		form := oauthTestAuthorizationForm(client, scope, challenge)
		form.Set("decision", "approve")
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("authorize status=%d body=%s", rec.Code, rec.Body.String())
		}
		location, locErr := oauthSuccessRedirectURL(rec.Body.String())
		if locErr != nil || location.Query().Get("code") == "" {
			t.Fatal(locErr)
		}
		return location.Query().Get("code")
	}
	for i := 0; i < 3; i++ {
		code := authorizeOnce("oboard:read offline_access")
		values := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "code_verifier": {verifier}, "resource": {"https://panel.example.com/api/v1/mcp"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"refresh_token":"obr_`) {
			t.Fatalf("exchange %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	grants, err := db.ListOAuthGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	live := 0
	for _, item := range grants {
		if item.RevokedAt == nil && item.Status != model.OAuthGrantRevoked {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("live grants=%d, want 1: %#v", live, grants)
	}
}

func TestOAuthReauthorizeWithoutOfflineStillIssuesRefresh(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	sessionToken := login["token"].(string)
	client := testOAuthClient(t, db, "oc_offline_"+randomTestID(), "Hermes offline", []string{"https://client.example/callback"})
	verifier := strings.Repeat("e", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	exchange := func(code string) *httptest.ResponseRecorder {
		values := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "code_verifier": {verifier}, "resource": {"https://panel.example.com/api/v1/mcp"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	authorize := func(scope string) string {
		form := oauthTestAuthorizationForm(client, scope, challenge)
		form.Set("decision", "approve")
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+sessionToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		location, locErr := oauthSuccessRedirectURL(rec.Body.String())
		if locErr != nil {
			t.Fatal(locErr)
		}
		return location.Query().Get("code")
	}
	first := exchange(authorize("oboard:read offline_access"))
	if first.Code != http.StatusOK || !strings.Contains(first.Body.String(), `"refresh_token":"obr_`) {
		t.Fatalf("offline exchange failed: %s", first.Body.String())
	}
	var firstPayload map[string]any
	_ = json.Unmarshal(first.Body.Bytes(), &firstPayload)
	refreshPlain, _ := firstPayload["refresh_token"].(string)
	second := exchange(authorize("oboard:read"))
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"refresh_token":"obr_`) {
		t.Fatalf("reauthorize without offline_access should still return a refresh token: %s", second.Body.String())
	}
	values := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshPlain}, "client_id": {client.ID}, "resource": {"https://panel.example.com/api/v1/mcp"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"access_token":"oba_`) {
		t.Fatalf("existing refresh family should still work: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMCPServerInstructionsStatic(t *testing.T) {
	instructions := mcpServerInstructions
	for _, fragment := range []string{"oboard_task", "oboard_commit_task", "fallback_required", "Changeset", "Workflow", "one-time", "approval", "Never perform SSH", "Never request, reveal, persist, repeat, or log", "certificate_mode=auto", "Do not wait for a ready certificate", "subscription_plan.delete", "user_node_authorizations.list/set/revoke", "explicit host-level diagnosis", "server_terminal_command", "native MCP names", "prefix or sanitize", "oboard-js", "plugins.list/get/catalog", "plugin_instances.get/environment.update/run", "Do not invent a tool per plugin", "Environment values are configuration, not permission"} {
		if !strings.Contains(instructions, fragment) {
			t.Fatalf("instructions missing %q", fragment)
		}
	}
	if strings.Index(instructions, "oboard_task") > strings.Index(instructions, "Treat every tool result") {
		t.Fatal("Fast Path guidance must precede general safety detail")
	}
}

var oauthSuccessRedirectPattern = regexp.MustCompile(`content="1\.2; url=([^"]+)"`)

func oauthSuccessRedirectURL(body string) (*url.URL, error) {
	match := oauthSuccessRedirectPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		return nil, errors.New("success page does not contain the auto-redirect URL")
	}
	raw := strings.ReplaceAll(match[1], "&amp;", "&")
	return url.Parse(raw)
}

func oauthTestAuthorizationForm(client *model.OAuthClient, scope, challenge string) url.Values {
	return url.Values{"client_id": {client.ID}, "redirect_uri": {client.RedirectURIs[0]}, "response_type": {"code"}, "scope": {scope}, "state": {"state-test"}, "resource": {"https://panel.example.com/api/v1/mcp"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
}

func newOAuthEndpointTestServer(t *testing.T) (*store.Store, *Server, http.Handler, string) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.SetSetting(context.Background(), "controller_url", "https://panel.example.com"); err != nil {
		t.Fatal(err)
	}
	server := newTestServer(db, "test-secret", "")
	handler := server.Handler()
	request(t, handler, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	session := request(t, handler, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)["token"].(string)
	return db, server, handler, session
}

func oauthAuthorizeGet(handler http.Handler, form url.Values, session string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+form.Encode(), nil)
	if session != "" {
		req.Header.Set("Authorization", "Bearer "+session)
	}
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	return out
}

func TestOAuthAuthorizeWithoutSessionRedirectsToLogin(t *testing.T) {
	db, _, handler, _ := newOAuthEndpointTestServer(t)
	client := testOAuthClient(t, db, "oc_login", "Login client", []string{"https://client.example/callback"})
	form := oauthTestAuthorizationForm(client, "oboard:read", strings.Repeat("c", 43))
	out := oauthAuthorizeGet(handler, form, "")
	if out.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", out.Code, out.Body.String())
	}
	location, err := url.Parse(out.Header().Get("Location"))
	if err != nil || location.Path != "/" {
		t.Fatalf("location=%q", out.Header().Get("Location"))
	}
	back, err := url.Parse(location.Query().Get("oauth_return"))
	if err != nil || back.Path != "/oauth/authorize" || back.Query().Get("client_id") != client.ID {
		t.Fatalf("oauth_return=%q", location.Query().Get("oauth_return"))
	}
}

func TestOAuthAuthorizeAcceptsCIMDURLAndLoopbackPort(t *testing.T) {
	db, _, handler, session := newOAuthEndpointTestServer(t)
	metadataURL := "https://client.example/oauth/client.json"
	fetched := time.Now().UTC()
	client := &model.OAuthClient{ID: "oc_cimd", Name: "CIMD client", RedirectURIs: []string{"http://127.0.0.1/callback"}, IdentityType: "cimd", MetadataURI: metadataURL, MetadataFetchedAt: &fetched, ClientMetadata: json.RawMessage(`{}`), Enabled: true}
	if err := db.CreateOAuthClient(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	form := oauthTestAuthorizationForm(client, "oboard:read", strings.Repeat("c", 43))
	form.Set("client_id", metadataURL)
	form.Set("redirect_uri", "http://127.0.0.1:49152/callback")
	if out := oauthAuthorizeGet(handler, form, session); out.Code != http.StatusOK || !strings.Contains(out.Body.String(), "CIMD client") {
		t.Fatalf("CIMD consent status=%d body=%s", out.Code, out.Body.String())
	}
	form.Set("redirect_uri", "http://127.0.0.1:49152/other")
	if out := oauthAuthorizeGet(handler, form, session); out.Code != http.StatusBadRequest || out.Header().Get("Location") != "" {
		t.Fatalf("mismatched loopback path status=%d location=%q", out.Code, out.Header().Get("Location"))
	}
}

func TestOAuthAuthorizeRedirectsInvalidTarget(t *testing.T) {
	db, _, handler, session := newOAuthEndpointTestServer(t)
	client := testOAuthClient(t, db, "oc_target", "Target client", []string{"https://client.example/callback"})
	form := oauthTestAuthorizationForm(client, "oboard:read", strings.Repeat("c", 43))
	form.Set("resource", "HTTPS://Panel.Example.com:443/api/v1/mcp/")
	if out := oauthAuthorizeGet(handler, form, session); out.Code != http.StatusOK {
		t.Fatalf("normalized resource status=%d body=%s", out.Code, out.Body.String())
	}
	form.Set("resource", "https://other.example.com/api/v1/mcp")
	out := oauthAuthorizeGet(handler, form, session)
	location, _ := url.Parse(out.Header().Get("Location"))
	if out.Code != http.StatusFound || location == nil || location.Host != "client.example" || location.Query().Get("error") != "invalid_target" {
		t.Fatalf("status=%d location=%q", out.Code, out.Header().Get("Location"))
	}
}

func TestOAuthAccessTokenIsRejectedByRESTAPI(t *testing.T) {
	db, server, handler, _ := newOAuthEndpointTestServer(t)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_rest", "REST client", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read"})
	plain := "oba_rest-audience-token"
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://panel.example.com/api/v1/mcp", plain)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers", nil)
	req.Header.Set("Authorization", "Bearer "+plain)
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	if out.Code != http.StatusUnauthorized || !strings.Contains(out.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("REST with MCP token status=%d body=%s", out.Code, out.Body.String())
	}
}

func TestOAuthRevokeRequiresIssuingClient(t *testing.T) {
	db, server, handler, _ := newOAuthEndpointTestServer(t)
	user, err := db.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	client := testOAuthClient(t, db, "oc_revoke", "Revoke client", []string{"https://client.example/callback"})
	grant, principal := createTestGrant(t, server, *user, client, []string{"oboard:read"})
	plain := "oba_revoke-token"
	issueTestMCPToken(t, db, grant, principal, client, user.ID, "https://panel.example.com/api/v1/mcp", plain)
	revoke := func(values url.Values) int {
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out.Code
	}
	active := func() bool {
		_, _, _, _, err := db.AuthenticateMCPAccessToken(context.Background(), security.HashAPISecret("test-secret", plain), "https://panel.example.com/api/v1/mcp", time.Now().UTC())
		return err == nil
	}
	if code := revoke(url.Values{"token": {plain}}); code != http.StatusBadRequest || !active() {
		t.Fatalf("revoke without client_id status=%d active=%v", code, active())
	}
	if code := revoke(url.Values{"token": {plain}, "client_id": {"oc_other"}}); code != http.StatusOK || !active() {
		t.Fatalf("revoke by another client status=%d active=%v", code, active())
	}
	if code := revoke(url.Values{"token": {plain}, "client_id": {client.ID}}); code != http.StatusOK || active() {
		t.Fatalf("revoke by issuing client status=%d active=%v", code, active())
	}
}

func TestMCPInvalidOriginIsForbiddenBeforeAuthentication(t *testing.T) {
	_, _, handler, _ := newOAuthEndpointTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://evil.example.com")
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, req)
	if out.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", out.Code, out.Body.String())
	}
}
