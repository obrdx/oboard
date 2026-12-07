package controller

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

func serverSupportsAuthorizationLease(server model.Server) bool {
	for _, capability := range server.KernelCapabilities {
		if capability == model.AgentCapabilityAuthorizationLease {
			return true
		}
	}
	return false
}

func serverSupportsAuthorizationControl(server model.Server) bool {
	for _, capability := range server.KernelCapabilities {
		if capability == model.AgentCapabilityAuthorizationControl {
			return true
		}
	}
	return false
}

// authorizationEnvelopeFor signs the lease for one server. Every transport
// (control message, HTTP pull, traffic response) carries the same envelope so
// the Agent verifies and applies through one path.
func (s *Server) authorizationEnvelopeFor(server model.Server, lease *model.AuthorizationLease, messageType string) (model.AuthorizationEnvelope, error) {
	leaseJSON, err := json.Marshal(lease)
	if err != nil {
		return model.AuthorizationEnvelope{}, err
	}
	return s.authorizationEnvelopeForJSON(server, lease, string(leaseJSON), messageType), nil
}

func (s *Server) authorizationEnvelopeForJSON(server model.Server, lease *model.AuthorizationLease, leaseJSON string, messageType string) model.AuthorizationEnvelope {
	messageID := newAuthorizationMessageID()
	envelope := model.AuthorizationEnvelope{Type: messageType, MessageID: messageID, ServerID: server.ID, LeaseJSON: leaseJSON}
	envelope.Signature = security.SignAuthorizationEnvelope(server.AgentTokenHash, security.AuthorizationEnvelopeFields{
		ServerID: server.ID, MessageID: messageID, Revision: lease.Revision, Sequence: lease.Sequence, IssuedAt: lease.IssuedAt, ExpiresAt: lease.ExpiresAt, LeaseJSON: envelope.LeaseJSON,
	})
	return envelope
}

// authorizationRedeliveryAfter is how long an unconfirmed delivery of the
// current revision suppresses a duplicate push. It is well under the recovery
// scan so a lost acknowledgement costs at most one scan period.
const authorizationRedeliveryAfter = 10 * time.Second

func newAuthorizationMessageID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "authz-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

// wakeAuthorizationSync is a coalesced hint that some server's desired
// authorization may have changed, without naming which. The worker falls back
// to the ledger's own stale query for the scope. It keeps a database-backed
// recovery scan, so a lost hint only delays delivery.
func (s *Server) wakeAuthorizationSync() {
	s.wakeAuthorizationSyncFor("unspecified")
}

// wakeAuthorizationSyncFor is the directed form: it names the servers that may
// owe work and why. Hints for the same server merge, so a burst of changes
// costs one reconciliation rather than one per change, and a reason that
// invalidates the ledger's "confirmed" answer - a reconnect, a revoke - is
// preserved through the merge.
func (s *Server) wakeAuthorizationSyncFor(reason string, serverIDs ...int64) {
	s.authorizationHints.countTrigger(reason)
	s.authorizationHints.note(reason, serverIDs)
	if s.authorizationSyncWake == nil {
		return
	}
	select {
	case s.authorizationSyncWake <- struct{}{}:
	default:
	}
}

// StartAuthorizationSyncWorker delivers signed authorization snapshots to
// Agents outside the task queue. A wake evaluates only servers whose ledger is
// stale for the current routing revision or still unconfirmed; the periodic
// pass evaluates every enrolled server so time-driven boundaries (binding
// expiry, scheduled start) that change no database row are still delivered,
// including after a restart that missed them.
func (s *Server) StartAuthorizationSyncWorker(ctx context.Context) {
	recoveryMin, recoveryMax := s.taskRecoveryScanMin, s.taskRecoveryScanMax
	if recoveryMin <= 0 {
		recoveryMin = defaultTaskRecoveryScanMin
	}
	if recoveryMax <= recoveryMin {
		recoveryMax = recoveryMin + defaultTaskRecoveryScanMin
	}
	next := func() time.Duration {
		span := int64(recoveryMax - recoveryMin)
		if span <= 0 {
			return recoveryMin
		}
		n, err := rand.Int(rand.Reader, big.NewInt(span))
		if err != nil {
			return recoveryMin
		}
		return recoveryMin + time.Duration(n.Int64())
	}
	s.authorizationHints.countTrigger("startup")
	s.reconcileAuthorizationSync(ctx, true)
	timer := time.NewTimer(next())
	defer timer.Stop()
	var boundaryTimer *time.Timer
	stopBoundary := func() {
		if boundaryTimer != nil {
			if !boundaryTimer.Stop() {
				select {
				case <-boundaryTimer.C:
				default:
				}
			}
			boundaryTimer = nil
		}
	}
	defer stopBoundary()
	for {
		stopBoundary()
		var boundary <-chan time.Time
		if wait, ok := s.authorizationBoundaryWait(ctx); ok {
			boundaryTimer = time.NewTimer(wait)
			boundary = boundaryTimer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-s.authorizationSyncWake:
			timer.Stop()
			s.reconcileAuthorizationSync(ctx, false)
			timer.Reset(next())
		case <-timer.C:
			s.authorizationHints.countTrigger(accessSyncReasonRecovery)
			s.reconcileAuthorizationSync(ctx, true)
			timer.Reset(next())
		case <-boundary:
			boundaryTimer = nil
			s.authorizationHints.countTrigger(accessSyncReasonDeadline)
			timer.Stop()
			s.reconcileAuthorizationSync(ctx, true)
			timer.Reset(next())
		}
	}
}

// authorizationBoundaryWait returns the duration until the next time-driven
// grant transition within the next hour, or false when none is scheduled.
func (s *Server) authorizationBoundaryWait(ctx context.Context) (time.Duration, bool) {
	projection, err := s.authorizationProjection(ctx)
	if err != nil {
		return 0, false
	}
	now := time.Now().UTC()
	next := projection.nextTransition(now)
	if next.IsZero() {
		return 0, false
	}
	wait := next.Sub(now) + 50*time.Millisecond
	if wait > time.Hour {
		return 0, false
	}
	if wait < 0 {
		wait = 0
	}
	return wait, true
}

// reconcileAuthorizationSync evaluates and delivers authorization for servers.
//
// The three entry points share this one implementation rather than each
// carrying their own copy of the algorithm: a directed wake names its servers,
// an undirected wake asks the ledger which rows are stale, and the periodic
// recovery scan reads the whole enrolled fleet's ledger summary in one query.
// In every case a server that is confirmed for the current routing revision and
// has crossed no business boundary is dropped before any lease work.
func (s *Server) reconcileAuthorizationSync(ctx context.Context, full bool) {
	hints, forceFull := s.authorizationHints.drainFull()
	if forceFull {
		full = true
	}
	routingRevision, err := s.store.RoutingCacheRevision(ctx)
	if err != nil {
		log.Printf("authorization sync: routing revision: %v", err)
		return
	}
	var candidates []store.AccessSyncCandidate
	switch {
	case full:
		candidates, err = s.store.ListAuthorizationSyncCandidates(ctx)
	case len(hints) > 0:
		// The directed scope is authoritative for this round; the ledger summary
		// is still loaded so the settled check can drop hints that need nothing.
		candidates, err = s.store.ListAuthorizationSyncCandidates(ctx)
	default:
		var stale []int64
		stale, err = s.store.StaleAuthorizationServerIDs(ctx, routingRevision)
		for _, serverID := range stale {
			candidates = append(candidates, store.AccessSyncCandidate{ServerID: serverID})
		}
	}
	if err != nil {
		log.Printf("authorization sync: list servers: %v", err)
		return
	}
	// One projection for the round answers every server's boundary question.
	// A projection that cannot be built simply makes nothing settled, which is
	// the behaviour the recovery scan had before.
	projection, projectionErr := s.authorizationProjection(ctx)
	if projectionErr != nil {
		projection = nil
	}
	now := time.Now().UTC()
	plan := planAccessSyncRound(candidates, routingRevision, hints, func(serverID int64) bool {
		return s.authorizationTimeBoundarySettled(projection, serverID, now)
	})
	s.hotPath.authorizationSyncSkipped.Add(int64(plan.skipped))
	s.hotPath.authorizationSyncEvaluated.Add(int64(len(plan.work)))
	runAccessSyncPlan(ctx, plan, s.accessSyncDatabaseSem, s.syncServerAuthorization)
	if _, err := s.store.PruneAuthorizationDenials(ctx, time.Now().UTC()); err != nil {
		log.Printf("authorization sync: prune denials: %v", err)
	}
}

// syncServerAuthorization computes the current lease for one server, records
// the ledger, and pushes the signed envelope when the desired revision is not
// yet confirmed. It never blocks on the Agent task slot.
func (s *Server) syncServerAuthorization(ctx context.Context, serverID int64, forceRebuild bool) {
	s.authorizationSyncMu.Lock()
	if s.authorizationSyncInFlight[serverID] {
		s.authorizationSyncMu.Unlock()
		return
	}
	s.authorizationSyncInFlight[serverID] = true
	s.authorizationSyncMu.Unlock()
	defer func() {
		s.authorizationSyncMu.Lock()
		delete(s.authorizationSyncInFlight, serverID)
		s.authorizationSyncMu.Unlock()
	}()
	// The ledger decides whether this server needs anything at all. Loading the
	// full server object first would pay for every stable node just to conclude
	// that it is already confirmed.
	state, err := s.store.AuthorizationStateSummary(ctx, serverID)
	if err != nil {
		return
	}
	routingRevision, err := s.store.RoutingCacheRevision(ctx)
	if err != nil {
		return
	}
	if !forceRebuild && state.EvaluatedRoutingRevision == routingRevision && state.Confirmed() {
		return
	}
	// An Agent that is already recorded as offline for this exact revision has
	// nothing new to receive. Issuing another lease and signing another envelope
	// for it would only produce a message with nowhere to go.
	if state.PendingReason == store.AuthorizationPendingAgentOffline && state.EvaluatedRoutingRevision == routingRevision && !s.agentControlOnline(serverID) {
		s.hotPath.authorizationSyncOfflineSkipped.Add(1)
		return
	}
	server, err := s.store.GetAccessDeliveryServer(ctx, serverID)
	if err != nil {
		return
	}
	if server.AgentID == "" {
		_ = s.store.MarkAuthorizationPending(ctx, serverID, store.AuthorizationPendingUnenrolled, "", false)
		return
	}
	lease, leaseJSON, err := s.currentAuthorizationLeaseWithJSON(ctx, serverID)
	if err != nil {
		log.Printf("authorization sync server=%d: issue lease: %v", serverID, err)
		_ = s.store.MarkAuthorizationPending(ctx, serverID, store.AuthorizationPendingDeliveryFailed, err.Error(), true)
		return
	}
	state, err = s.store.AuthorizationStateSummary(ctx, serverID)
	if err != nil {
		return
	}
	if state.Confirmed() {
		return
	}
	if state.DeliveredRevision == lease.Revision && state.DeliveredAt != nil && time.Since(*state.DeliveredAt) < authorizationRedeliveryAfter && state.PendingReason != store.AuthorizationPendingAgentUpgrade {
		// The current revision is already in flight on some transport; give the
		// Agent time to acknowledge before re-sending the same snapshot.
		return
	}
	if !s.authorizationFastLaneEnabled(ctx, *server) {
		// Older Agents, or a server whose fast lane is turned off, learn
		// about revokes through the task queue and traffic responses.
		reason := store.AuthorizationPendingAgentUpgrade
		if serverSupportsAuthorizationControl(*server) {
			reason = store.AuthorizationPendingCompatibilityTask
		}
		if state.DeliveredRevision >= lease.Revision && state.PendingReason == reason {
			return
		}
		if serverSupportsAuthorizationLease(*server) && server.Status == model.ServerOnline {
			if err := s.queueAuthorizationRefreshTask(ctx, *server, lease, "authorization_revision_"+strconv.FormatInt(lease.Revision, 10)); err != nil {
				log.Printf("authorization sync server=%d: queue compatibility task: %v", serverID, err)
			} else {
				_ = s.store.RecordAuthorizationDelivery(ctx, serverID, lease.Revision, lease.Sequence, "task")
			}
		}
		_ = s.store.MarkAuthorizationPending(ctx, serverID, reason, "", true)
		return
	}
	if !s.agentControlOnline(serverID) {
		_ = s.store.MarkAuthorizationPending(ctx, serverID, store.AuthorizationPendingAgentOffline, "", true)
		return
	}
	var envelope model.AuthorizationEnvelope
	if leaseJSON != "" {
		envelope = s.authorizationEnvelopeForJSON(*server, lease, leaseJSON, model.AgentControlAuthorizationUpdate)
	} else {
		envelope, err = s.authorizationEnvelopeFor(*server, lease, model.AgentControlAuthorizationUpdate)
		if err != nil {
			_ = s.store.MarkAuthorizationPending(ctx, serverID, store.AuthorizationPendingDeliveryFailed, err.Error(), true)
			return
		}
	}
	if !s.sendAgentControl(serverID, envelope) {
		_ = s.store.MarkAuthorizationPending(ctx, serverID, store.AuthorizationPendingAgentOffline, "", true)
		return
	}
	if err := s.store.RecordAuthorizationDelivery(ctx, serverID, lease.Revision, lease.Sequence, envelope.MessageID); err != nil {
		log.Printf("authorization sync server=%d: record delivery: %v", serverID, err)
	}
	log.Printf("authorization delivered server=%d(%s) revision=%d sequence=%d grants=%d denied=%d message=%s", serverID, safeLogField(server.Name), lease.Revision, lease.Sequence, len(lease.Grants), len(lease.Denied), envelope.MessageID)
}

// queueAuthorizationRefreshTask is the compatibility path for Agents without
// authorization_control_v1: the lease travels inside an apply_traffic_policy
// task and therefore waits for the single task slot.
func (s *Server) queueAuthorizationRefreshTask(ctx context.Context, server model.Server, lease *model.AuthorizationLease, reason string) error {
	pending, err := s.store.ListPendingTasksByServerAndType(ctx, server.ID, model.AgentTaskTypeApplyTrafficPolicy)
	if err != nil {
		return err
	}
	for _, task := range pending {
		var previous model.ApplyTrafficPolicyTaskPayload
		if json.Unmarshal([]byte(task.PayloadJSON), &previous) == nil && previous.Authorization != nil && previous.PolicyRevision == 0 && len(previous.Policies) == 0 {
			if previous.Authorization.Revision >= lease.Revision {
				return nil
			}
			if err := s.store.SupersedePendingTask(ctx, task.ID, "授权状态已由新任务取代"); err != nil {
				return err
			}
		}
	}
	payload := model.ApplyTrafficPolicyTaskPayload{Authorization: lease, Reason: reason, Policies: map[string]model.TrafficRuntimePolicy{}}
	_, err = s.queueAgentTask(ctx, server.ID, model.AgentTaskTypeApplyTrafficPolicy, payload, lease.Revision)
	return err
}

// queueAuthorizationRefresh is retained for call sites that used to queue an
// apply_traffic_policy task after a credential change. It now only wakes the
// authorization worker, which decides the transport per server.
func (s *Server) queueAuthorizationRefresh(ctx context.Context, serverIDs []int64, reason string) error {
	_ = serverIDs
	_ = reason
	s.wakeAuthorizationSync()
	return nil
}

// handleAuthorizationAck records an Agent acknowledgement received on the
// control channel. An acknowledgement that names a revision below the desired
// one leaves the ledger unconfirmed and re-wakes the worker so the current
// snapshot is re-sent.
func (s *Server) handleAuthorizationAck(ctx context.Context, server *model.Server, raw map[string]json.RawMessage) {
	var ack model.AuthorizationAck
	if payload, ok := raw["authorization_ack"]; ok {
		if err := json.Unmarshal(payload, &ack); err != nil {
			return
		}
	} else {
		encoded, err := json.Marshal(raw)
		if err != nil {
			return
		}
		if err := json.Unmarshal(encoded, &ack); err != nil {
			return
		}
	}
	s.recordAuthorizationAck(ctx, server, ack)
}

func (s *Server) continueWhenDisconnectedRequiresUpgrade(ctx context.Context, server *model.Server) bool {
	if server == nil || !settingBool(s.runtimeSettings(ctx), settingAgentContinueWhenDisconnected, false) {
		return false
	}
	agentReady, kernelReady := false, false
	for _, capability := range server.KernelCapabilities {
		agentReady = agentReady || capability == "offline_service_control_v1"
		kernelReady = kernelReady || capability == "offline_service_v1"
	}
	return !agentReady || !kernelReady
}

func (s *Server) recordAuthorizationAck(ctx context.Context, server *model.Server, ack model.AuthorizationAck) {
	if ack.Revision <= 0 {
		return
	}
	if s.continueWhenDisconnectedRequiresUpgrade(ctx, server) {
		_ = s.store.MarkAuthorizationPending(ctx, server.ID, store.AuthorizationPendingAgentUpgrade, "主控失联后继续服务需要更新 Agent 和内核", false)
		return
	}
	if !ack.Confirmed {
		reason := store.AuthorizationPendingRuntimeUnavailable
		if strings.TrimSpace(ack.Error) == "" {
			ack.Error = "agent did not confirm authorization"
		}
		_ = s.store.MarkAuthorizationPending(ctx, server.ID, reason, ack.Error, true)
		log.Printf("authorization not confirmed server=%d(%s) revision=%d sequence=%d error=%s", server.ID, safeLogField(server.Name), ack.Revision, ack.Sequence, safeLogField(ack.Error))
		return
	}
	advanced, err := s.store.RecordAuthorizationConfirmation(ctx, server.ID, ack.Revision, ack.Sequence, ack.Digest, ack.BootID)
	if err != nil {
		log.Printf("record authorization confirmation server=%d: %v", server.ID, err)
		return
	}
	state, err := s.store.AuthorizationStateSummary(ctx, server.ID)
	if err != nil {
		return
	}
	if !state.Confirmed() {
		s.wakeAuthorizationSyncFor("unconfirmed")
	}
	if advanced {
		s.publishRealtime("authorization")
	}
}

// recordAuthorizationTaskResult confirms the revision carried by a
// compatibility apply_traffic_policy task when the Agent reports success.
func (s *Server) recordAuthorizationTaskResult(ctx context.Context, server *model.Server, task model.AgentTask, status string) {
	var payload model.ApplyTrafficPolicyTaskPayload
	if json.Unmarshal([]byte(task.PayloadJSON), &payload) != nil || payload.Authorization == nil {
		return
	}
	if status != "succeeded" {
		_ = s.store.MarkAuthorizationPending(ctx, server.ID, store.AuthorizationPendingDeliveryFailed, "apply_traffic_policy "+status, true)
		s.wakeAuthorizationSyncFor("delivery_failed")
		return
	}
	s.recordAuthorizationAck(ctx, server, model.AuthorizationAck{Revision: payload.Authorization.Revision, Sequence: payload.Authorization.Sequence, Digest: payload.Authorization.Digest, Confirmed: true})
}

// recordAuthorizationApplied consumes the opaque confirmation metadata an Agent
// reports in health reports and pull requests.
func (s *Server) recordAuthorizationApplied(ctx context.Context, server *model.Server, applied *model.AuthorizationAppliedSnapshot) {
	if applied == nil || applied.Revision <= 0 {
		return
	}
	if s.continueWhenDisconnectedRequiresUpgrade(ctx, server) {
		_ = s.store.MarkAuthorizationPending(ctx, server.ID, store.AuthorizationPendingAgentUpgrade, "主控失联后继续服务需要更新 Agent 和内核", false)
		return
	}
	// This is the node describing its own state, not acknowledging a message,
	// so a report from a new incarnation replaces a watermark left by the one
	// it replaced - including when the new node is behind.
	advanced, err := s.store.RestateAuthorizationConfirmation(ctx, server.ID, applied.Revision, applied.Sequence, applied.Digest, applied.BootID)
	if err != nil {
		log.Printf("record authorization applied server=%d: %v", server.ID, err)
		return
	}
	state, err := s.store.AuthorizationStateSummary(ctx, server.ID)
	if err != nil {
		return
	}
	if !state.Confirmed() {
		s.wakeAuthorizationSyncFor("unconfirmed")
	}
	if advanced {
		s.publishRealtime("authorization")
	}
}

// agentAuthorization serves GET /api/v1/agent/authorization: the same signed
// envelope the control channel pushes, for Agents that poll on start, after a
// reconnect, or when they detect a revision gap. The request headers carry the
// Agent's currently applied identity so the pull doubles as a confirmation.
func (s *Server) agentAuthorization(w http.ResponseWriter, r *http.Request) {
	server, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowAgentRate(w, "agent-authorization:"+server.AgentID, 30, time.Minute) {
		return
	}
	if applied := parseAppliedAuthorizationHeaders(r); applied != nil {
		s.recordAuthorizationApplied(r.Context(), server, applied)
	}
	lease, leaseJSON, err := s.currentAuthorizationLeaseWithJSON(r.Context(), server.ID)
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	var envelope model.AuthorizationEnvelope
	if leaseJSON != "" {
		envelope = s.authorizationEnvelopeForJSON(*server, lease, leaseJSON, "")
	} else {
		envelope, err = s.authorizationEnvelopeFor(*server, lease, "")
		if err != nil {
			fail(w, err, http.StatusInternalServerError)
			return
		}
	}
	if err := s.store.RecordAuthorizationDelivery(r.Context(), server.ID, lease.Revision, lease.Sequence, envelope.MessageID); err != nil {
		log.Printf("authorization pull server=%d: record delivery: %v", server.ID, err)
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, http.StatusOK, envelope)
}

const (
	headerAuthorizationAppliedRevision = "X-Oboard-Authorization-Revision"
	headerAuthorizationAppliedSequence = "X-Oboard-Authorization-Sequence"
	headerAuthorizationAppliedDigest   = "X-Oboard-Authorization-Digest"
	headerAuthorizationBootID          = "X-Oboard-Authorization-Boot-Id"
)

func parseAppliedAuthorizationHeaders(r *http.Request) *model.AuthorizationAppliedSnapshot {
	revision, err := strconv.ParseInt(strings.TrimSpace(r.Header.Get(headerAuthorizationAppliedRevision)), 10, 64)
	if err != nil || revision <= 0 {
		return nil
	}
	sequence, _ := strconv.ParseInt(strings.TrimSpace(r.Header.Get(headerAuthorizationAppliedSequence)), 10, 64)
	digest := strings.TrimSpace(r.Header.Get(headerAuthorizationAppliedDigest))
	bootID := strings.TrimSpace(r.Header.Get(headerAuthorizationBootID))
	if len(digest) > 128 || len(bootID) > 128 {
		return nil
	}
	return &model.AuthorizationAppliedSnapshot{Revision: revision, Sequence: sequence, Digest: digest, BootID: bootID}
}
