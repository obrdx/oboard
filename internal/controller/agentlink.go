package controller

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/agentlink"
	"github.com/OboardProject/oboard/internal/core/agentpresence"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

// The stealth agent transport: a dedicated TLS listener that carries the same
// control-channel messages, agent callbacks, and release downloads as the
// standard WebSocket + HTTPS surfaces, with no HTTP anywhere. See
// internal/agentlink for the wire protocol.
//
// The listener is opt-in (OBOARD_STEALTH_ADDR). Its certificate is dedicated
// and self-signed with a random subject; agents pin its SHA-256 out of band
// through the panel-generated install command or the enrollment response.

// stealthTransport is the Controller-side listener state.
type stealthTransport struct {
	server     *agentlink.Server
	listener   net.Listener
	listenAddr string
	done       chan struct{}
	pin        string
	addr       string
}

// loadOrCreateStealthCert loads the dedicated listener certificate or
// generates it on first start. The key is written 0600 beside the database.
func loadOrCreateStealthCert(certPath, keyPath string) (tls.Certificate, string, error) {
	if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if len(pair.Certificate) > 0 {
			sum := agentlink.SHA256Hex(pair.Certificate[0])
			return pair, sum, nil
		}
	}
	pair, pin, err := agentlink.GenerateSelfSignedCert()
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM, keyPEM, err := agentlink.EncodeCertPEM(pair)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	return pair, pin, nil
}

// allowRateRaw is the process-local bounded rate limit for high-frequency
// AgentLink connections without acquiring the SQLite writer lock per connection.
func (s *Server) allowRateRaw(key string, limit int, window time.Duration) bool {
	if s.agentLinkRate != nil {
		return s.agentLinkRate.allow(key, limit, window, time.Now())
	}
	keyHash := security.HashSecret(key)
	allowed, err := s.store.AllowRate(context.Background(), keyHash, limit, window, 10_000)
	return err == nil && allowed
}

// StealthTransportInfo reports the listener state for settings and the panel.
func (s *Server) StealthTransportInfo() (addr, pin string, enabled bool) {
	current := s.stealthTransport.Load()
	if current == nil {
		return "", "", false
	}
	return current.addr, current.pin, true
}

// handleStealthConnection authenticates one inbound connection and runs the
// session. Unauthenticated connections get the zero-banner treatment: the
// server has said nothing since the handshake and closes on timeout or
// invalid auth.
func (s *Server) handleStealthConnection(session *agentlink.Session) {
	auth, err := session.ReadAuth()
	if err != nil {
		// No reply: a prober or a dead connection. Close quietly.
		_ = session.Close()
		return
	}
	remoteIP := stealthRemoteIP(session)
	if auth.EnrollmentToken != "" {
		s.handleStealthEnroll(session, auth, remoteIP)
		return
	}
	server, ok := s.authStealthAgent(session, auth, remoteIP)
	if !ok {
		return
	}
	switch auth.Purpose {
	case "", "control":
		s.runStealthSession(session, server, remoteIP)
	case "rpc":
		s.registerAgentSession(server.ID, server.AgentID, session)
		defer s.unregisterAgentSession(server.ID, session)
		_ = session.Run(func(map[string]json.RawMessage) error { return errors.New("RPC sessions cannot send control messages") }, func(req *agentlink.RequestFrame) *agentlink.ResponseFrame {
			if strings.TrimSpace(req.Path) == "/download" {
				return s.handleAuthenticatedStealthDownloadRequest(server, req)
			}
			return s.handleStealthRequest(server, req, remoteIP)
		})
	case "interactive":
		s.registerAgentSession(server.ID, server.AgentID, session)
		defer s.unregisterAgentSession(server.ID, session)
		s.attachAgentLinkTerminal(session, server, auth)
	default:
		_ = session.Close()
	}
}

// authStealthAgent mirrors authAgent's semantics over the binary protocol.
func (s *Server) authStealthAgent(session *agentlink.Session, auth *agentlink.AuthRequest, ip string) (*model.Server, bool) {
	agentID := strings.TrimSpace(auth.AgentID)
	if s.agentAuthBlocked(ip) {
		session.RejectAuth("too many failed agent authentications")
		return nil, false
	}
	if s.unknownAgentIdentity(agentID) || agentID == "" || strings.TrimSpace(auth.Token) == "" {
		s.rejectAgentAuth(nil, ip, 0, agentpresence.AuthIdentityUnknown, "invalid agent credentials")
		session.RejectAuth(agentpresence.AuthIdentityUnknown + ": invalid agent credentials")
		return nil, false
	}
	lookupCtx, cancel := context.WithTimeout(context.Background(), agentAuthLookupTimeout)
	defer cancel()
	server, err := s.store.GetServerByAgent(lookupCtx, agentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.rememberUnknownAgent(agentID)
			s.rejectAgentAuth(nil, ip, 0, agentpresence.AuthIdentityUnknown, "invalid agent credentials")
		}
		session.RejectAuth(agentpresence.AuthIdentityUnknown + ": invalid agent credentials")
		return nil, false
	}
	if !hmac.Equal([]byte(server.AgentTokenHash), []byte(security.HashSecret(auth.Token))) {
		s.rejectAgentAuth(nil, ip, server.ID, agentpresence.AuthTokenMismatch, "agent token does not match the controller binding")
		session.RejectAuth(agentpresence.AuthTokenMismatch + ": agent token does not match the controller binding")
		return nil, false
	}
	s.forgetUnknownAgent(agentID)
	s.noteAgentAuthSuccess(ip)
	s.clearAgentIdentityRejection(server.ID)
	if auth.Purpose != "" && auth.Purpose != "control" && auth.Purpose != "rpc" && auth.Purpose != "interactive" {
		session.RejectAuth("invalid session purpose")
		return nil, false
	}
	if auth.Purpose == "interactive" && s.agentLinkTerminal(server, auth) == nil {
		session.RejectAuth("invalid interactive proof")
		return nil, false
	}
	if err := session.AcceptAuth(nil); err != nil {
		return nil, false
	}
	return server, true
}

// handleStealthEnroll performs enrollment over the transport so a stealth
// install never touches the HTTP surface.
func (s *Server) handleStealthEnroll(session *agentlink.Session, auth *agentlink.AuthRequest, ip string) {
	if !s.allowStealthRate("stealth-enroll:"+ip, 10, time.Minute) {
		session.RejectAuth("too many enrollment attempts")
		return
	}
	agentID, err := security.RandomToken(16)
	if err != nil {
		session.RejectAuth("enrollment failed")
		return
	}
	agentToken, err := security.RandomToken(32)
	if err != nil {
		session.RejectAuth("enrollment failed")
		return
	}
	hash := security.HashSecret(auth.EnrollmentToken)
	server, err := s.store.ClaimServerEnrollment(context.Background(), hash, agentID, security.HashSecret(agentToken))
	if err != nil {
		session.RejectAuth("invalid enrollment token")
		return
	}
	var health model.HealthReport
	if len(auth.Health) > 0 {
		_ = json.Unmarshal(auth.Health, &health)
	}
	if health.OS != "" {
		server.OS = health.OS
		server.DistroID = health.DistroID
		server.DistroVersion = health.DistroVersion
		server.DistroName = health.DistroName
		server.Libc = health.Libc
		server.ServiceManager = health.ServiceManager
		server.PackageManager = health.PackageManager
		server.Arch = health.Arch
		applyDetectedEntryIPs(server, health, ip)
		if code := normalizeControllerRegionCode(health.RegionCode); code != "" {
			server.DetectedRegionCode = code
		}
		server.SingBoxVersion = health.SingBoxVersion
		server.KernelCapabilities = normalizeKernelCapabilities(health.KernelCapabilities)
		server.CPU = health.CPU
		if health.CPUCores > 0 {
			server.CPUCores = health.CPUCores
		}
		server.HostBootedAt = model.DeriveHostBootedAt(server.HostBootedAt, health.HostUptimeSeconds, time.Now().UTC())
		server.MemoryBytes = health.MemoryBytes
		server.CPUUsagePercent = health.CPUUsagePercent
		server.MemoryUsedBytes = health.MemoryUsedBytes
		server.MemoryTotalBytes = health.MemoryTotalBytes
		server.SwapUsedBytes = health.SwapUsedBytes
		server.SwapTotalBytes = health.SwapTotalBytes
		server.AgentMemoryBytes = health.AgentMemoryBytes
		server.AgentVersion = health.AgentVersion
		server.AgentBuild = health.AgentBuild
		reset, err := s.store.UpdateServerReportedAgent(context.Background(), server)
		if err != nil {
			session.RejectAuth("enrollment failed")
			return
		}
		if reset {
			s.publishRealtime("agent-updates")
			if s.agentUpdates != nil {
				s.agentUpdates.Wake()
			}
		}
	}
	s.evictAgentSessions(server.ID)
	s.noteAgentAuthSuccess(ip)
	s.invalidateAuthorizationLease(server.ID)
	s.wakeAuthorizationSyncFor(accessSyncReasonReconnect, server.ID)
	s.wakeRuntimeUsersSyncFor(accessSyncReasonReconnect, server.ID)
	s.enqueueRecoveryDeployment(server.ID)
	_ = s.store.AddAudit(context.Background(), model.AuditLog{Action: "agent_enroll", Target: "server", Detail: server.Name, IP: ip})
	log.Printf("agent enrolled (stealth transport) server=%d(%s) agent_id=%s remote=%s", server.ID, safeLogField(server.Name), safeLogField(agentID), safeLogField(ip))
	response := agentlink.AuthEnrollResponse{
		ServerID:               server.ID,
		AgentID:                agentID,
		AgentToken:             agentToken,
		ConnectionAuditEnabled: s.effectiveConnectionAuditEnabled(context.Background(), server),
	}
	payload, err := json.Marshal(response)
	if err != nil {
		session.RejectAuth("enrollment failed")
		return
	}
	if err := session.AcceptAuth(payload); err != nil {
		return
	}
	s.runStealthSession(session, server, ip)
}

// runStealthSession bridges the binary transport onto the shared agent
// session loop: same hello, same task dispatch, same heartbeat.
func (s *Server) runStealthSession(session *agentlink.Session, server *model.Server, remoteIP string) {
	log.Printf("agent connected (stealth transport) server=%d(%s) agent_id=%s remote=%s", server.ID, safeLogField(server.Name), safeLogField(server.AgentID), safeLogField(remoteIP))
	connectedAt := time.Now()
	s.registerAgentSession(server.ID, server.AgentID, session)
	s.trackAgentConnection(context.Background(), server.ID, true, connectedAt.UTC())
	controlCh := make(chan any, 16)
	s.registerAgentLive(server.ID, controlCh)
	connectedAgentID := server.AgentID
	s.invalidateAuthorizationLease(server.ID)
	s.wakeAuthorizationSyncFor(accessSyncReasonReconnect, server.ID)
	s.wakeRuntimeUsersSyncFor(accessSyncReasonReconnect, server.ID)
	defer func() {
		s.unregisterAgentSession(server.ID, session)
		s.unregisterAgentLive(server.ID, controlCh)
		s.trackAgentDisconnection(server)
		log.Printf("agent disconnected (stealth transport) server=%d(%s) connected_for=%s", server.ID, safeLogField(server.Name), time.Since(connectedAt).Round(time.Second))
	}()
	mode, _ := serverMonitoringPolicy(server)
	auditEnabled := s.effectiveConnectionAuditEnabled(context.Background(), server)
	s.syncConnectionAuditPresence(context.Background(), server, auditEnabled)
	hello := map[string]any{"type": "hello", "server_id": server.ID, "monitoring_mode": mode, "connection_audit_enabled": auditEnabled, "audit_collection": s.effectiveAuditCollection(context.Background(), server.ID)}
	for key, value := range s.configurationHeartbeatFields(context.Background(), server.ID) {
		hello[key] = value
	}
	if plan, err := s.cachedLatencyProbePlanForServer(context.Background(), *server); err == nil {
		hello["latency_probe_plan"] = plan
	}
	writeAgentJSON := func(payload any) error {
		return session.WriteMessage(s.withControllerTime(payload))
	}
	_ = writeAgentJSON(hello)
	sessionCtx, cancelSession := context.WithCancel(context.Background())
	defer cancelSession()
	reads := make(chan agentSocketRead, 64)
	sessionDownload := func(req *agentlink.RequestFrame) *agentlink.ResponseFrame {
		if strings.TrimSpace(req.Path) == "/download" {
			return s.handleAuthenticatedStealthDownloadRequest(server, req)
		}
		return s.handleStealthRequest(server, req, remoteIP)
	}
	go func() {
		defer cancelSession()
		err := session.Run(func(envelope map[string]json.RawMessage) error {
			select {
			case reads <- agentSocketRead{message: envelope}:
				return nil
			case <-session.Closed():
				return agentlink.ErrClosed
			case <-sessionCtx.Done():
				return agentlink.ErrClosed
			}
		}, sessionDownload)
		if err == nil {
			err = agentlink.ErrClosed
		}
		select {
		case reads <- agentSocketRead{err: err}:
		default:
		}
	}()
	// RPC responses and data streams are written from the session goroutine;
	// cancelling sessionCtx guarantees agentSessionLoop exits immediately on
	// session close even when the reads channel buffer is full.
	go func() {
		select {
		case <-session.Closed():
			cancelSession()
		case <-sessionCtx.Done():
		}
	}()
	s.agentSessionLoop(sessionCtx, server, connectedAgentID, remoteIP, controlCh, reads, writeAgentJSON, stealthTransportPing{session: session}, stealthKeepalivePingInterval)
	_ = session.Close()
}

// stealthTransportPing adapts the binary session to the loop's keepalive.
type stealthTransportPing struct {
	session *agentlink.Session
}

func (p stealthTransportPing) ping() error { return p.session.Ping() }

const stealthKeepalivePingInterval = 30 * time.Second

// stealthAgentRoutes maps transport RPC paths to the existing HTTP handlers.
// The handlers stay unchanged; the bridge replays each request through them
// with a recorder, so auth semantics, validation, rate limits, and response
// shapes cannot drift between the two surfaces.
func (s *Server) stealthAgentHandler(path string) (http.HandlerFunc, bool) {
	switch path {
	case "/api/v1/agent/assets":
		return s.agentManagedAssets, true
	case "/api/v1/agent/authorization":
		return s.agentAuthorization, true
	case "/api/v1/agent/users-snapshot":
		return s.agentUsersSnapshot, true
	case "/api/v1/agent/task-results":
		return s.agentTaskResults, true
	case "/api/v1/agent/traffic-reports":
		return s.agentTrafficReports, true
	case "/api/v1/agent/connection-reports":
		return s.agentConnectionReports, true
	case "/api/v1/agent/account-activity":
		return s.agentAccountActivity, true
	case "/api/v1/agent/inbound-probes":
		return s.agentInboundProbes, true
	case "/api/v1/agent/port-forward-probes":
		return s.agentPortForwardProbes, true
	case "/api/v1/agent/port-forward-traffic":
		return s.agentPortForwardTraffic, true
	case "/api/v1/agent/dns-benchmarks":
		return s.agentDNSBenchmarks, true
	case "/api/v1/agent/mtu-detections":
		return s.agentMTUDetections, true
	case "/api/v1/agent/certificate-issues":
		return s.agentCertificateIssues, true
	default:
		return nil, false
	}
}

func (s *Server) verifyStealthAgentSession(server *model.Server, reqID int64, path string) (*model.Server, *agentlink.ResponseFrame) {
	if server == nil {
		return nil, agentIdentityFrame(reqID, agentpresence.AuthIdentityUnknown, "invalid agent credentials")
	}
	current, err := s.agentCallbackServer(context.Background(), server.AgentID, path)
	if err != nil || current == nil || current.ID != server.ID {
		s.noteAgentIdentityRejection(server.ID, agentpresence.AuthIdentityUnknown)
		return nil, agentIdentityFrame(reqID, agentpresence.AuthIdentityUnknown, "invalid agent credentials")
	}
	if !current.CreatedAt.Equal(server.CreatedAt) {
		s.noteAgentIdentityRejection(server.ID, agentpresence.AuthIdentityReplaced)
		return nil, agentIdentityFrame(reqID, agentpresence.AuthIdentityReplaced, agentpresence.AuthReason(agentpresence.AuthIdentityReplaced))
	}
	if current.AgentTokenHash != server.AgentTokenHash {
		s.noteAgentIdentityRejection(server.ID, agentpresence.AuthTokenMismatch)
		return nil, agentIdentityFrame(reqID, agentpresence.AuthTokenMismatch, agentpresence.AuthReason(agentpresence.AuthTokenMismatch))
	}
	return current, nil
}

func (s *Server) handleAuthenticatedStealthDownloadRequest(server *model.Server, req *agentlink.RequestFrame) *agentlink.ResponseFrame {
	if _, denied := s.verifyStealthAgentSession(server, req.ID, "/download"); denied != nil {
		return denied
	}
	return s.handleStealthDownloadRequest(req)
}

// handleStealthDownloadRequest serves one download chunk over the transport.
// The request body is {stream, offset, length}; the response body is the
// JSON-encoded chunk; the agent requests only the next needed offset.
func (s *Server) handleStealthDownloadRequest(req *agentlink.RequestFrame) *agentlink.ResponseFrame {
	var request struct {
		Stream string `json:"stream"`
		Offset int64  `json:"offset"`
		Length int64  `json:"length"`
	}
	if len(req.Body) > 0 {
		if err := json.Unmarshal(req.Body, &request); err != nil {
			return &agentlink.ResponseFrame{ID: req.ID, Status: 400, Error: "invalid download request"}
		}
	}
	if request.Offset < 0 || request.Length <= 0 || request.Length > 1<<20 {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 400, Error: "invalid chunk length"}
	}
	root, err := filepath.Abs(downloadsDir(s.staticDir))
	if err != nil {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 500, Error: err.Error()}
	}
	name := filepath.Base(strings.TrimSpace(request.Stream))
	switch name {
	case "oboard-agent-linux-amd64", "oboard-agent-linux-arm64", "oboard-sb-linux-amd64", "oboard-sb-linux-arm64", "oboard-realm-linux-amd64", "oboard-realm-linux-arm64", "oboard-agent-windows-amd64", "oboard-agent-windows-arm64", "oboard-sb-windows-amd64", "oboard-sb-windows-arm64", "oboard-realm-windows-amd64", "oboard-realm-windows-arm64", "release-manifest.json", "release-manifest.json.sig":
	default:
		return &agentlink.ResponseFrame{ID: req.ID, Status: 404, Error: "unknown artifact"}
	}
	file, err := os.Open(filepath.Join(root, name)) // #nosec G304 -- name is allowlisted above.
	if err != nil {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 404, Error: "artifact unavailable"}
	}
	defer file.Close()
	if request.Offset > 0 {
		if _, err := file.Seek(request.Offset, io.SeekStart); err != nil {
			return &agentlink.ResponseFrame{ID: req.ID, Status: 500, Error: err.Error()}
		}
	}
	buf := make([]byte, request.Length)
	n, readErr := file.Read(buf)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 500, Error: readErr.Error()}
	}
	if n == 0 {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 200, Body: []byte("null")}
	}
	chunk := buf[:n]
	encoded, err := json.Marshal(chunk)
	if err != nil {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 500, Error: err.Error()}
	}
	return &agentlink.ResponseFrame{ID: req.ID, Status: 200, Body: encoded}
}

// handleStealthRequest dispatches one RPC over the transport by replaying it
// through the standard HTTP handler with the session's agent identity
// pre-authenticated.
func (s *Server) handleStealthRequest(server *model.Server, req *agentlink.RequestFrame, remoteIP string) *agentlink.ResponseFrame {
	path := strings.TrimSpace(req.Path)
	current, denied := s.verifyStealthAgentSession(server, req.ID, path)
	if denied != nil {
		return denied
	}
	server = current
	handler, ok := s.stealthAgentHandler(path)
	if !ok {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 404, Error: "not found"}
	}
	method := http.MethodPost
	if path == "/api/v1/agent/authorization" || path == "/api/v1/agent/users-snapshot" {
		method = http.MethodGet
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(context.Background(), method, "http://agentlink"+path, body)
	if err != nil {
		return &agentlink.ResponseFrame{ID: req.ID, Status: 500, Error: err.Error()}
	}
	httpReq.RemoteAddr = net.JoinHostPort(remoteIP, "0")
	if body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	for _, key := range []string{
		"X-Oboard-Authorization-Revision", "X-Oboard-Authorization-Sequence", "X-Oboard-Authorization-Digest", "X-Oboard-Authorization-Boot-Id",
		"X-Oboard-Users-Revision", "X-Oboard-Users-Digest", "X-Oboard-Users-Boot-Id", "X-Oboard-Users-Content-Digest",
	} {
		if values := http.Header(req.Headers).Values(key); len(values) == 1 && len(values[0]) <= 1024 {
			httpReq.Header.Set(key, values[0])
		}
	}
	// The session authenticated once at connection setup; the handlers'
	// authAgent call resolves the identity from the request context.
	httpReq = withAuthenticatedAgent(httpReq, server)
	recorder := newStealthRecorder()
	handler(recorder, httpReq)
	return &agentlink.ResponseFrame{ID: req.ID, Status: recorder.status, Body: recorder.body.Bytes(), Headers: recorder.header}
}

// stealthRecorder is a minimal ResponseWriter capturing status and body.
type stealthRecorder struct {
	status  int
	body    bytes.Buffer
	errText string
	header  http.Header
}

func newStealthRecorder() *stealthRecorder {
	return &stealthRecorder{status: 200, header: http.Header{}}
}

func (r *stealthRecorder) Header() http.Header         { return r.header }
func (r *stealthRecorder) WriteHeader(status int)      { r.status = status }
func (r *stealthRecorder) Write(b []byte) (int, error) { return r.body.Write(b) }

func stealthJSONResponse(id int64, status int, body any) *agentlink.ResponseFrame {
	encoded, err := json.Marshal(body)
	if err != nil {
		return &agentlink.ResponseFrame{ID: id, Status: 500, Error: err.Error()}
	}
	return &agentlink.ResponseFrame{ID: id, Status: status, Body: encoded}
}

func stealthRemoteIP(session *agentlink.Session) string {
	if addr := session.RemoteAddr(); addr != "" {
		if host, _, err := net.SplitHostPort(addr); err == nil {
			return host
		}
		return addr
	}
	return "unknown"
}

func (s *Server) allowStealthRate(key string, limit int, window time.Duration) bool {
	return s.allowRateRaw(key, limit, window)
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}
