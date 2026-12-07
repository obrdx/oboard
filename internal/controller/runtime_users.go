package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

const runtimeUsersRedeliveryAfter = 10 * time.Second

func serverSupportsRuntimeUsersLane(server model.Server) bool {
	hasAgent := false
	hasKernel := false
	for _, capability := range server.KernelCapabilities {
		if capability == model.AgentCapabilityRuntimeUsers {
			hasAgent = true
		}
		if capability == model.KernelCapabilityRuntimeUsers {
			hasKernel = true
		}
	}
	return hasAgent && hasKernel
}

func (s *Server) usersEnvelopeFor(server model.Server, pkg core.RuntimeUserPackage, messageType string) (model.UsersEnvelope, error) {
	usersJSON, err := json.Marshal(pkg.Request())
	if err != nil {
		return model.UsersEnvelope{}, err
	}
	return s.usersEnvelopeForJSON(server, pkg, string(usersJSON), messageType), nil
}

func (s *Server) usersEnvelopeForJSON(server model.Server, pkg core.RuntimeUserPackage, usersJSON string, messageType string) model.UsersEnvelope {
	messageID := newUsersMessageID()
	envelope := model.UsersEnvelope{Type: messageType, MessageID: messageID, ServerID: server.ID, UsersJSON: usersJSON}
	envelope.Signature = security.SignUsersEnvelope(server.AgentTokenHash, security.UsersEnvelopeFields{
		ServerID: server.ID, MessageID: messageID, Revision: pkg.UsersRevision, Digest: pkg.UsersDigest, UsersJSON: envelope.UsersJSON,
	})
	return envelope
}

func newUsersMessageID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "users-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

func (s *Server) wakeRuntimeUsersSync() {
	s.wakeRuntimeUsersSyncFor("unspecified")
}

// wakeRuntimeUsersSyncFor is the directed form of the wake above: it names the
// servers that may owe a user set and why. See wakeAuthorizationSyncFor.
func (s *Server) wakeRuntimeUsersSyncFor(reason string, serverIDs ...int64) {
	s.runtimeUsersHints.countTrigger(reason)
	s.runtimeUsersHints.note(reason, serverIDs)
	if s.runtimeUsersSyncWake == nil {
		return
	}
	select {
	case s.runtimeUsersSyncWake <- struct{}{}:
	default:
	}
}

func (s *Server) StartRuntimeUsersSyncWorker(ctx context.Context) {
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
	s.runtimeUsersHints.countTrigger("startup")
	s.reconcileRuntimeUsersSync(ctx, true)
	timer := time.NewTimer(next())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.runtimeUsersSyncWake:
			timer.Stop()
			s.reconcileRuntimeUsersSync(ctx, false)
			timer.Reset(next())
		case <-timer.C:
			s.runtimeUsersHints.countTrigger(accessSyncReasonRecovery)
			s.reconcileRuntimeUsersSync(ctx, true)
			timer.Reset(next())
		}
	}
}

// reconcileRuntimeUsersSync mirrors reconcileAuthorizationSync: one
// implementation shared by the directed wake, the undirected wake and the
// periodic recovery scan, with a settled check that runs before any package is
// built.
func (s *Server) reconcileRuntimeUsersSync(ctx context.Context, full bool) {
	hints := s.runtimeUsersHints.drain()
	routingRevision, err := s.store.RoutingCacheRevision(ctx)
	if err != nil {
		log.Printf("runtime users sync: routing revision: %v", err)
		return
	}
	var candidates []store.AccessSyncCandidate
	if full || len(hints) > 0 {
		candidates, err = s.store.ListRuntimeUsersSyncCandidates(ctx)
	} else {
		var stale []int64
		stale, err = s.store.StaleRuntimeUserServerIDs(ctx, routingRevision)
		for _, serverID := range stale {
			candidates = append(candidates, store.AccessSyncCandidate{ServerID: serverID})
		}
	}
	if err != nil {
		log.Printf("runtime users sync: list servers: %v", err)
		return
	}
	generation := s.runtimeUserPackageGeneration()
	plan := planAccessSyncRound(candidates, routingRevision, hints, func(serverID int64) bool {
		return s.runtimeUsersTimeBoundarySettled(serverID, generation)
	})
	s.hotPath.runtimeUsersSyncSkipped.Add(int64(plan.skipped))
	s.hotPath.runtimeUsersSyncEvaluated.Add(int64(len(plan.work)))
	runAccessSyncPlan(ctx, plan, s.accessSyncDatabaseSem, s.syncServerRuntimeUsers)
}

func (s *Server) buildRuntimeUserPackage(ctx context.Context, server model.Server, revision int64) (pkg core.RuntimeUserPackage, err error) {
	span := startHotPath("runtime_user_package_build")
	defer func() { span.end(err) }()

	// Prefer the shared routing snapshot so concurrent package builds across
	// servers reuse one consistent FullRoutingConfig + access view instead of
	// each paying FullRoutingConfigData + credential decrypt again.
	snap, err := s.routingSnapshot(ctx)
	if err != nil {
		return core.RuntimeUserPackage{}, err
	}
	for _, configured := range snap.data.Servers {
		if configured.ID == server.ID {
			return s.projectRuntimeUserPackage(ctx, configured, snap, revision)
		}
	}
	return core.RuntimeUserPackage{}, sql.ErrNoRows
}

// projectRuntimeUserPackage builds the installable user package without the
// deploy-side side effects of a full core-config generation: no certificate
// materialization, no DNS policy hard-fail, no port allocation persistence,
// and no authorization-lease attachment.
//
// Everything server-independent comes from the shared routing snapshot: its
// users already carry decrypted proxy credentials, and its projection inputs
// are derived once per revision. This path must not decrypt credentials or
// rebuild the access snapshot again, because it runs once per server on every
// fleet poll cycle.
func (s *Server) projectRuntimeUserPackage(ctx context.Context, server model.Server, snap *routingSnapshot, revision int64) (core.RuntimeUserPackage, error) {
	data := snap.data
	shared := snap.runtimeProjectionInputs()
	data.ProxyPaths = shared.proxyPaths
	bindings, pathBindings, userPolicies := shared.inboundBindings, shared.pathBindings, shared.userPolicies
	accountingUsers := core.TrafficAccountingUsersForServer(server.ID, data.ProxyPaths, data.ProxyPathSteps, data.Inbounds, bindings, pathBindings)
	trafficPolicies, err := s.trafficRuntimePolicies(ctx, server.ID, data.Users, accountingUsers, userPolicies)
	if err != nil {
		return core.RuntimeUserPackage{}, err
	}
	// Read-only ledger: generation may consult existing allocations but this
	// path must never persist new ports.
	ledger := core.NewProxyPathPortLedger(data.ProxyPathPortAllocations)
	// DNS is optional for user projection. BuildDNSConfig already substitutes a
	// default state when nil, so a missing per-server policy must not block
	// delivering users for an otherwise valid topology.
	var dnsState *core.DNSConfigState
	if state, dnsErr := core.DNSConfigStateForServer(server.ID, data.DNSLists, data.ServerDNSPolicies); dnsErr == nil {
		dnsState = state
	}
	pkg, err := core.ProjectServerRuntimeUsers(server, data.Inbounds, data.Outbounds, dnsState, data.Users, core.ConfigOptions{
		RoutingRules: data.RoutingRules, RoutingRuleSets: data.RoutingRuleSets, ExternalOutbounds: data.ExternalOutbounds,
		ProxyPaths: data.ProxyPaths, ProxyPathSteps: data.ProxyPathSteps, Servers: data.Servers, Inbounds: data.Inbounds,
		WARPProfiles: data.WARPProfiles, InterconnectNetworks: data.InterconnectNetworks, ServerMeshMembers: data.ServerMeshMembers, InboundUsers: bindings, ProxyPathUsers: pathBindings,
		UserPolicies: userPolicies, TrafficPolicies: trafficPolicies,
		PortLedger: ledger,
	})
	if err != nil {
		return core.RuntimeUserPackage{}, err
	}
	pkg.UsersRevision = revision
	digest, err := core.UsersDigest(revision, pkg.Scope, pkg.Entries)
	if err != nil {
		return core.RuntimeUserPackage{}, err
	}
	pkg.UsersDigest = digest
	// Both delivery paths gate on the content digest; computing it here keeps a
	// cached package from re-hashing every entry on each Agent pull.
	if pkg.ContentDigest, err = core.UsersContentDigest(pkg.Scope, pkg.Entries); err != nil {
		return core.RuntimeUserPackage{}, err
	}
	pkg.Mode = "full"
	return pkg, nil
}

// runtimeUserContentDigest returns the package's cached users-lane gate,
// computing it only for a package that did not come from the build path.
func runtimeUserContentDigest(pkg core.RuntimeUserPackage) (string, error) {
	if pkg.ContentDigest != "" {
		return pkg.ContentDigest, nil
	}
	return core.UsersContentDigest(pkg.Scope, pkg.Entries)
}

func (s *Server) syncServerRuntimeUsers(ctx context.Context, serverID int64, forceRebuild bool) {
	s.runtimeUsersSyncMu.Lock()
	if s.runtimeUsersSyncInFlight[serverID] {
		s.runtimeUsersSyncMu.Unlock()
		return
	}
	s.runtimeUsersSyncInFlight[serverID] = true
	s.runtimeUsersSyncMu.Unlock()
	defer func() {
		s.runtimeUsersSyncMu.Lock()
		delete(s.runtimeUsersSyncInFlight, serverID)
		s.runtimeUsersSyncMu.Unlock()
	}()
	// The ledger decides first: a stable node must not pay for a server load or
	// a package build to conclude it is already confirmed.
	state, err := s.store.RuntimeUserState(ctx, serverID)
	if err != nil {
		return
	}
	routingRevision, err := s.store.RoutingCacheRevision(ctx)
	if err != nil {
		return
	}
	// Wake path revision gate: confirmed servers already evaluated for the
	// current routing revision skip full package generation. A forced pass -
	// a reconnect, a revoke, or a business boundary the ledger cannot express -
	// still rebuilds, so a missed deadline cannot stick.
	if !forceRebuild && state.EvaluatedRoutingRevision == routingRevision && state.Confirmed() {
		return
	}
	// An offline Agent already recorded at this revision gains nothing from
	// another package build and another signed envelope.
	if state.PendingReason == store.RuntimeUsersPendingAgentOffline && state.EvaluatedRoutingRevision == routingRevision && !s.agentControlOnline(serverID) {
		s.hotPath.runtimeUsersSyncOfflineSkipped.Add(1)
		return
	}
	server, err := s.store.GetAccessDeliveryServer(ctx, serverID)
	if err != nil {
		return
	}
	if server.AgentID == "" {
		_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingUnenrolled, "", false)
		return
	}
	probeRevision := state.DesiredRevision
	if probeRevision <= 0 {
		probeRevision = 1
	}
	pkg, builtRevision, err := s.currentRuntimeUserPackage(ctx, *server, probeRevision)
	if err != nil {
		log.Printf("runtime users sync server=%d: build package: %v", serverID, err)
		_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingDeliveryFailed, err.Error(), true)
		return
	}
	routingRevision = builtRevision
	contentDigest, err := runtimeUserContentDigest(pkg)
	if err != nil {
		_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingDeliveryFailed, err.Error(), true)
		return
	}
	evaluation, err := s.store.EvaluateRuntimeUsersDesired(ctx, serverID, routingRevision, contentDigest, time.Now().UTC())
	if err != nil {
		return
	}
	// Record which package generation this evaluation belongs to. Any business
	// deadline firing bumps that generation, so the next recovery scan cannot
	// mistake "the routing revision did not change" for "no time boundary
	// passed".
	s.markRuntimeUsersEvaluated(serverID, s.runtimeUserPackageGeneration())
	state = evaluation.State
	if pkg.UsersRevision != state.DesiredRevision {
		pkg.UsersRevision = state.DesiredRevision
		pkg.UsersDigest, err = core.UsersDigest(pkg.UsersRevision, pkg.Scope, pkg.Entries)
		if err != nil {
			return
		}
	}
	pkg.Mode = "full"
	if !s.runtimeUsersLaneEnabled(ctx, *server) {
		reason := store.RuntimeUsersPendingAgentUpgrade
		if serverSupportsRuntimeUsersLane(*server) {
			reason = store.RuntimeUsersPendingCoreConfigFallback
		}
		if state.PendingReason == reason && state.DeliveredRevision >= pkg.UsersRevision {
			return
		}
		_ = s.store.MarkRuntimeUsersPending(ctx, serverID, reason, "", true)
		return
	}
	if len(pkg.Scope) == 0 {
		// The confirmed digest is the content identity the revision was
		// allocated against, so it must be the content digest: the snapshot
		// digest also covers the revision, and storing it here made the lane
		// disagree with itself on every empty-scope server - the health report
		// read a conflict that no cleanup could clear, because each pull wrote
		// the mismatch back.
		_, _ = s.store.RecordRuntimeUsersConfirmation(ctx, serverID, pkg.UsersRevision, contentDigest, "")
		return
	}
	if state.Confirmed() {
		return
	}
	if state.DeliveredRevision == pkg.UsersRevision && state.DeliveredAt != nil && time.Since(*state.DeliveredAt) < runtimeUsersRedeliveryAfter && state.PendingReason != store.RuntimeUsersPendingAgentUpgrade {
		return
	}
	if s.holdRuntimeUsersForTopology(ctx, serverID, pkg, state) {
		return
	}
	if !s.agentControlOnline(serverID) {
		_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingAgentOffline, "", true)
		return
	}
	parts, singleJSON := chunkRuntimeUserPackagesWithJSON(pkg)
	var lastMessageID string
	for index, part := range parts {
		var envelope model.UsersEnvelope
		if index == 0 && len(parts) == 1 && singleJSON != "" {
			envelope = s.usersEnvelopeForJSON(*server, part, singleJSON, model.AgentControlUsersUpdate)
		} else {
			var err error
			envelope, err = s.usersEnvelopeFor(*server, part, model.AgentControlUsersUpdate)
			if err != nil {
				_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingDeliveryFailed, err.Error(), true)
				return
			}
		}
		if !s.sendAgentControl(serverID, envelope) {
			_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingAgentOffline, "", true)
			return
		}
		lastMessageID = envelope.MessageID
	}
	if err := s.store.RecordRuntimeUsersDelivery(ctx, serverID, pkg.UsersRevision, lastMessageID); err != nil {
		log.Printf("runtime users sync server=%d: record delivery: %v", serverID, err)
	}
	log.Printf("runtime users delivered server=%d(%s) revision=%d entries=%d chunks=%d message=%s", serverID, safeLogField(server.Name), pkg.UsersRevision, len(pkg.Entries), len(parts), lastMessageID)
}

const (
	runtimeUsersChunkEntryLimit = 128
	runtimeUsersChunkBytesLimit = 256 << 10
)

func chunkRuntimeUserPackages(pkg core.RuntimeUserPackage) []core.RuntimeUserPackage {
	parts, _ := chunkRuntimeUserPackagesWithJSON(pkg)
	return parts
}

func chunkRuntimeUserPackagesWithJSON(pkg core.RuntimeUserPackage) ([]core.RuntimeUserPackage, string) {
	// The encoded size does not depend on the chunk size, so it is measured once
	// and reused both for the sizing check and for signing the single-chunk fast path.
	encodedSize := -1
	var raw []byte
	if encoded, err := json.Marshal(pkg.Request()); err == nil {
		raw = encoded
		encodedSize = len(raw)
	}
	if len(pkg.Entries) <= runtimeUsersChunkEntryLimit && encodedSize >= 0 && encodedSize <= runtimeUsersChunkBytesLimit {
		return []core.RuntimeUserPackage{pkg}, string(raw)
	}
	if len(pkg.Entries) == 0 {
		return []core.RuntimeUserPackage{pkg}, string(raw)
	}
	size := runtimeUsersChunkEntryLimit
	if size < 1 {
		size = 1
	}
	for size > 1 {
		if encodedSize < 0 || encodedSize/((len(pkg.Entries)+size-1)/size) <= runtimeUsersChunkBytesLimit {
			break
		}
		size /= 2
	}
	total := (len(pkg.Entries) + size - 1) / size
	if total <= 1 {
		return []core.RuntimeUserPackage{pkg}, string(raw)
	}
	out := make([]core.RuntimeUserPackage, 0, total)
	for index := 0; index < total; index++ {
		start := index * size
		end := start + size
		if end > len(pkg.Entries) {
			end = len(pkg.Entries)
		}
		part := pkg
		part.Entries = append([]model.UsersInstallEntry(nil), pkg.Entries[start:end]...)
		payload, _ := json.Marshal(part.Entries)
		sum := sha256SumHex(payload)
		part.Chunk = &model.UsersInstallChunk{Index: index, Total: total, SHA256: sum}
		out = append(out, part)
	}
	return out, ""
}

func sha256SumHex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

type usersFallbackIdentity struct {
	target     string
	kernelBoot string
	revision   int64
	applied    model.UsersAppliedSnapshot
}

type usersFallbackAttempt struct {
	usersFallbackIdentity
	delay time.Duration
	next  time.Time
}

func (s *Server) allowUsersFallback(ctx context.Context, serverID int64, ack model.UsersAck) bool {
	state, err := s.store.RuntimeUserState(ctx, serverID)
	if err != nil || state.DesiredRevision != ack.Revision || state.Confirmed() {
		return false
	}
	config, err := s.store.ConfigurationSyncState(ctx, serverID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	identity := usersFallbackIdentity{target: config.WantedDigest, revision: ack.Revision, applied: model.UsersAppliedSnapshot{Revision: state.ConfirmedRevision, BootID: state.ConfirmedBootID, Digest: state.ConfirmedDigest}}
	if identity.target == "" {
		identity.target = strconv.FormatUint(config.WantedRevision, 10)
	}
	if ack.Applied != nil {
		identity.applied = *ack.Applied
	}
	s.runtimeUsersSyncMu.Lock()
	defer s.runtimeUsersSyncMu.Unlock()
	if s.usersFallbackAttempts == nil {
		s.usersFallbackAttempts = make(map[int64]usersFallbackAttempt)
	}
	if topology := s.runtimeUserTopologies[serverID]; topology != nil {
		identity.kernelBoot = topology.BootID
	}
	previous := s.usersFallbackAttempts[serverID]
	now := time.Now()
	delay := 15 * time.Minute
	if previous.usersFallbackIdentity == identity {
		if now.Before(previous.next) {
			return false
		}
		delay = min(2*previous.delay, time.Hour)
	}
	s.usersFallbackAttempts[serverID] = usersFallbackAttempt{usersFallbackIdentity: identity, delay: delay, next: now.Add(delay)}
	return true
}

func (s *Server) handleUsersAck(ctx context.Context, server *model.Server, raw map[string]json.RawMessage) {
	var ack model.UsersAck
	if payload, ok := raw["users_ack"]; ok {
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
	s.recordUsersAck(ctx, server, ack)
}

func (s *Server) recordUsersAck(ctx context.Context, server *model.Server, ack model.UsersAck) {
	if ack.Revision <= 0 {
		return
	}
	if !ack.Confirmed {
		if ack.Runtimes["kernel"] == "incomplete" || strings.Contains(ack.Error, "incomplete") {
			return
		}
		reason := store.RuntimeUsersPendingRuntimeUnavailable
		retryable := true
		refused := false
		switch {
		case ack.Runtimes["kernel"] == "missing_inbound" || ack.Runtimes["kernel"] == "missing_outbound":
			reason = store.RuntimeUsersPendingAwaitingDeployment
		case strings.Contains(ack.Error, "does not advertise") || strings.Contains(ack.Error, "does not support"):
			reason = store.RuntimeUsersPendingCoreConfigFallback
		case usersRevisionConflictError(ack.Error):
			// Retrying cannot help: the node refuses this revision, and the
			// revision only moves when the content changes.
			reason = store.RuntimeUsersPendingRevisionConflict
			retryable = false
			refused = true
		}
		if strings.TrimSpace(ack.Error) == "" {
			ack.Error = "agent did not confirm users"
		}
		// Record the refusal before restating the node's snapshot: the report
		// path reads the marker as the divergence evidence a node without a
		// content identity can otherwise never offer, and it repairs the
		// divergence by allocating a new revision for the same content.
		_ = s.store.MarkRuntimeUsersPending(ctx, server.ID, reason, ack.Error, retryable)
		if refused {
			// Record what the node actually holds, so the divergence is visible
			// instead of the lane reporting a confirmed watermark it no longer
			// describes.
			s.recordUsersApplied(ctx, server, ack.Applied)
		}
		if reason == store.RuntimeUsersPendingCoreConfigFallback && s.allowUsersFallback(ctx, server.ID, ack) {
			_ = s.queueCoreConfigRefreshForServers(ctx, []int64{server.ID}, "runtime_users_fallback")
		}
		log.Printf("runtime users not confirmed server=%d(%s) revision=%d error=%s", server.ID, safeLogField(server.Name), ack.Revision, safeLogField(ack.Error))
		return
	}
	advanced, err := s.store.RecordRuntimeUsersConfirmation(ctx, server.ID, ack.Revision, ackUsersContentDigest(ack), ack.BootID)
	if err != nil {
		log.Printf("record runtime users confirmation server=%d: %v", server.ID, err)
		return
	}
	state, err := s.store.RuntimeUserState(ctx, server.ID)
	if err != nil {
		return
	}
	if !state.Confirmed() {
		s.wakeRuntimeUsersSyncFor("unconfirmed")
	}
	if advanced {
		s.publishRealtime("authorization")
	}
}

// usersRevisionConflictError recognises the Agent's refusal of a revision it
// already holds with different content. The lane has to treat that differently
// from a runtime failure, because no number of retries changes the answer.
func usersRevisionConflictError(message string) bool {
	return strings.Contains(message, "already applied with a different")
}

// ackUsersContentDigest picks the identity the lane stores as confirmed: the
// node's content digest for the revision it just applied. Only that is
// comparable with the desired digest the revision was allocated against; the
// acknowledged snapshot digest also covers the lease counters and therefore
// never equals it. A node that reports no content identity leaves it empty
// rather than storing a value that would silently never match.
func ackUsersContentDigest(ack model.UsersAck) string {
	if ack.Applied != nil && ack.Applied.Revision == ack.Revision {
		return ack.Applied.ContentDigest
	}
	return ""
}

func (s *Server) recordUsersApplied(ctx context.Context, server *model.Server, applied *model.UsersAppliedSnapshot) {
	if applied == nil || applied.Revision <= 0 {
		return
	}
	// A node reporting its own installed state, not an acknowledgement: a new
	// incarnation replaces the watermark its predecessor left behind, even when
	// it is behind, so the lane redelivers instead of believing state that is
	// no longer on the node.
	advanced, err := s.store.RestateRuntimeUserConfirmation(ctx, server.ID, applied.Revision, applied.ContentDigest, applied.BootID)
	if err != nil {
		log.Printf("record runtime users applied server=%d: %v", server.ID, err)
		return
	}
	state, err := s.store.RuntimeUserState(ctx, server.ID)
	if err != nil {
		return
	}
	if s.repairDivergedUsersRevision(ctx, server, state, applied) {
		return
	}
	if !state.Confirmed() {
		s.wakeRuntimeUsersSyncFor("unconfirmed")
	}
	if advanced {
		s.publishRealtime("authorization")
	}
}

// repairDivergedUsersRevision resolves a node that holds the desired revision
// with different content than the revision was allocated for.
//
// Neither side can leave that state by itself. The node refuses the revision it
// already holds, and the Controller re-derives the same revision because the
// content did not change - so the lane reports a confirmed watermark for a
// payload the node never installed, and the node keeps running credentials whose
// authorization is no longer being renewed. Allocating a new revision for the
// same content is the way out: a higher revision is the one thing the node's
// gate always accepts, and no configuration is lost because the content is
// already the content the node should be running.
//
// Divergence is established either by both content identities being known and
// differing, or by the lane carrying a recorded refusal of this revision: a
// refusal is definitive on its own, and it is the only evidence a node older
// than the content-identity contract - which reports no content digest to
// compare - can ever offer. Without it, such a node could only be repaired by
// an operator clicking through the health report.
//
// It runs from the reporting path rather than the acknowledgement path on
// purpose: the Agent's periodic snapshot pull applies without acknowledging, so
// the refusal that this repairs never reaches the Controller as an ack at all.
func (s *Server) repairDivergedUsersRevision(ctx context.Context, server *model.Server, state store.RuntimeUserState, applied *model.UsersAppliedSnapshot) bool {
	if state.DesiredRevision <= 0 || applied.Revision != state.DesiredRevision {
		return false
	}
	if applied.ContentDigest != "" && state.DesiredDigest != "" {
		if applied.ContentDigest == state.DesiredDigest {
			// The node reports the desired revision with the desired content. A
			// carried refusal marker predates this binding - the content moved
			// past the refused revision and the node applied the new one - so it
			// is stale rather than live, and clearing it beats allocating a
			// revision the node has nothing to gain from.
			if state.PendingReason == store.RuntimeUsersPendingRevisionConflict {
				_ = s.store.MarkRuntimeUsersPending(ctx, server.ID, "", "", true)
			}
			return false
		}
	} else if state.PendingReason != store.RuntimeUsersPendingRevisionConflict {
		// No refusal on record and at least one identity missing: a node that
		// reports no content identity is simply older than this contract, not
		// diverged.
		return false
	}
	if !s.syncLanes.allowUsersAutoResync(server.ID, time.Now()) {
		// Already repaired recently. The configuration health report carries the
		// finding so an operator sees a divergence that repair did not settle,
		// instead of this path allocating a revision per heartbeat.
		return false
	}
	if err := s.store.ForceRuntimeUsersResync(ctx, server.ID); err != nil {
		log.Printf("runtime users resync server=%d: %v", server.ID, err)
		return false
	}
	log.Printf("runtime users revision %d diverged on server=%d(%s); allocating a new revision", state.DesiredRevision, server.ID, safeLogField(server.Name))
	s.bumpRuntimeUserPackageGeneration()
	s.wakeRuntimeUsersSyncFor("diverged")
	s.publishRealtime("authorization")
	return true
}

func (s *Server) agentUsersSnapshot(w http.ResponseWriter, r *http.Request) {
	server, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowAgentRate(w, "agent-users:"+server.AgentID, 30, time.Minute) {
		return
	}
	if !s.runtimeUsersLaneEnabled(r.Context(), *server) {
		reason := store.RuntimeUsersPendingAgentUpgrade
		if serverSupportsRuntimeUsersLane(*server) {
			reason = store.RuntimeUsersPendingCoreConfigFallback
		}
		_ = s.store.MarkRuntimeUsersPending(r.Context(), server.ID, reason, "", true)
		w.Header().Set("Cache-Control", "no-store")
		write(w, http.StatusOK, model.UsersEnvelope{ServerID: server.ID})
		return
	}
	applied := parseAppliedUsersHeaders(r)
	if applied != nil {
		s.recordUsersApplied(r.Context(), server, applied)
	}
	state, err := s.store.RuntimeUserState(r.Context(), server.ID)
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	revision := state.DesiredRevision
	if revision <= 0 {
		revision = 1
	}
	pkg, routingRevision, err := s.currentRuntimeUserPackage(r.Context(), *server, revision)
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	contentDigest, err := runtimeUserContentDigest(pkg)
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	evaluation, err := s.store.EvaluateRuntimeUsersDesired(r.Context(), server.ID, routingRevision, contentDigest, time.Now().UTC())
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	if pkg.UsersRevision != evaluation.State.DesiredRevision {
		pkg.UsersRevision = evaluation.State.DesiredRevision
		pkg.UsersDigest, err = core.UsersDigest(pkg.UsersRevision, pkg.Scope, pkg.Entries)
		if err != nil {
			fail(w, err, http.StatusInternalServerError)
			return
		}
	}
	pkg.Mode = "full"
	// A node that reported holding this revision while the lane carries a
	// revision conflict refuses exactly this redelivery: the revision only
	// moves when the content changes, so the package below is the one it
	// already refused. The report path above repairs the divergence by
	// allocating a new revision; while the repair rate limiter holds that back,
	// answer with an empty envelope the Agent skips instead of shipping a
	// package the node will refuse and re-recording a delivery that would
	// describe the lane as merely awaiting confirmation.
	if applied != nil && applied.Revision == evaluation.State.DesiredRevision &&
		evaluation.State.PendingReason == store.RuntimeUsersPendingRevisionConflict {
		w.Header().Set("Cache-Control", "no-store")
		write(w, http.StatusOK, model.UsersEnvelope{ServerID: server.ID})
		return
	}
	// An empty scope means this server has no runtime-managed inbound, and the
	// kernel rejects an install without one. Answer with an empty envelope the
	// Agent skips instead of signing a package it can only fail to apply.
	if len(pkg.Scope) == 0 {
		// Same identity rule as the sync path: the confirmed digest must be the
		// content digest the revision was allocated against, never the
		// revision-bearing snapshot digest.
		_, _ = s.store.RecordRuntimeUsersConfirmation(r.Context(), server.ID, pkg.UsersRevision, contentDigest, "")
		w.Header().Set("Cache-Control", "no-store")
		write(w, http.StatusOK, model.UsersEnvelope{ServerID: server.ID})
		return
	}
	if s.holdRuntimeUsersForTopology(r.Context(), server.ID, pkg, evaluation.State) {
		w.Header().Set("Cache-Control", "no-store")
		write(w, http.StatusOK, model.UsersEnvelope{ServerID: server.ID})
		return
	}
	envelope, err := s.usersEnvelopeFor(*server, pkg, "")
	if err != nil {
		fail(w, err, http.StatusInternalServerError)
		return
	}
	if err := s.store.RecordRuntimeUsersDelivery(r.Context(), server.ID, pkg.UsersRevision, envelope.MessageID); err != nil {
		log.Printf("runtime users pull server=%d: record delivery: %v", server.ID, err)
	}
	w.Header().Set("Cache-Control", "no-store")
	write(w, http.StatusOK, envelope)
}

const (
	headerUsersAppliedRevision = "X-Oboard-Users-Revision"
	headerUsersAppliedDigest   = "X-Oboard-Users-Digest"
	headerUsersBootID          = "X-Oboard-Users-Boot-Id"
	// The node's content identity for the revision it holds. Absent from a node
	// that applied its current revision before it recorded one.
	headerUsersAppliedContent = "X-Oboard-Users-Content-Digest"
)

// serverDeliveryLaneStates is one request-scoped load of authorization, runtime
// user, and delivery-flag ledgers. page-data used to list those tables twice:
// once to annotate servers and again to decorate configuration_sync.
type serverDeliveryLaneStates struct {
	auth  map[int64]store.AuthorizationState
	users map[int64]store.RuntimeUserState
	flags map[int64]store.ServerDeliveryFlags
	ok    bool
}

func (s *Server) loadServerDeliveryLaneStates(ctx context.Context) serverDeliveryLaneStates {
	auths, err := s.store.ListAuthorizationStates(ctx)
	if err != nil {
		return serverDeliveryLaneStates{}
	}
	users, err := s.store.ListRuntimeUserStates(ctx)
	if err != nil {
		return serverDeliveryLaneStates{}
	}
	flags, err := s.store.ListServerDeliveryFlags(ctx)
	if err != nil {
		flags = map[int64]store.ServerDeliveryFlags{}
	}
	authByID := make(map[int64]store.AuthorizationState, len(auths))
	for _, auth := range auths {
		authByID[auth.ServerID] = auth
	}
	usersByID := make(map[int64]store.RuntimeUserState, len(users))
	for _, state := range users {
		usersByID[state.ServerID] = state
	}
	return serverDeliveryLaneStates{auth: authByID, users: usersByID, flags: flags, ok: true}
}

func (s *Server) annotateServerDeliveryStatus(ctx context.Context, items []model.Server) {
	s.annotateServerDeliveryStatusFromLaneStates(ctx, items, s.loadServerDeliveryLaneStates(ctx))
}

func (s *Server) annotateServerDeliveryStatusFromLaneStates(ctx context.Context, items []model.Server, states serverDeliveryLaneStates) {
	if len(items) == 0 {
		return
	}
	if !states.ok {
		for i := range items {
			s.annotateOneServerDeliveryStatus(ctx, &items[i])
		}
		return
	}
	for i := range items {
		auth := states.auth[items[i].ID]
		if auth.ServerID == 0 {
			auth = store.AuthorizationState{ServerID: items[i].ID, Retryable: true}
		}
		userState := states.users[items[i].ID]
		if userState.ServerID == 0 {
			userState = store.RuntimeUserState{ServerID: items[i].ID, Retryable: true}
		}
		deliveryFlags, ok := states.flags[items[i].ID]
		if !ok {
			deliveryFlags = store.ServerDeliveryFlags{ServerID: items[i].ID, AuthorizationFastLane: true, RuntimeUsersEnabled: true}
		}
		applyServerDeliveryAnnotation(&items[i], auth, userState, deliveryFlags)
	}
	hasSSH := false
	for _, item := range items {
		hasSSH = hasSSH || states.flags[item.ID].HasSSHInbounds
	}
	if hasSSH {
		s.annotateSSHUserDeliveryStatuses(ctx, items)
	}
}

func (s *Server) annotateOneServerDeliveryStatus(ctx context.Context, server *model.Server) {
	if server == nil {
		return
	}
	auth, err := s.store.AuthorizationState(ctx, server.ID)
	if err != nil {
		auth = store.AuthorizationState{ServerID: server.ID, Retryable: true}
	}
	users, err := s.store.RuntimeUserState(ctx, server.ID)
	if err != nil {
		users = store.RuntimeUserState{ServerID: server.ID, Retryable: true}
	}
	flags, err := s.store.ServerDeliveryFlags(ctx, server.ID)
	if err != nil {
		flags = store.ServerDeliveryFlags{ServerID: server.ID, AuthorizationFastLane: true, RuntimeUsersEnabled: true}
	}
	applyServerDeliveryAnnotation(server, auth, users, flags)
	if flags.HasSSHInbounds {
		s.annotateSSHUserDelivery(ctx, server)
	}
}

func applyServerDeliveryAnnotation(server *model.Server, auth store.AuthorizationState, users store.RuntimeUserState, flags store.ServerDeliveryFlags) {
	if server == nil {
		return
	}
	server.AuthorizationRevision = auth.DesiredRevision
	server.AuthorizationConfirmed = auth.Confirmed()
	server.AuthorizationPendingReason = auth.PendingReason
	server.UsersRevision = users.DesiredRevision
	server.UsersConfirmed = users.Confirmed()
	server.UsersPendingReason = users.PendingReason
	if users.PendingReason == store.RuntimeUsersPendingAgentUpgrade || users.PendingReason == store.RuntimeUsersPendingCoreConfigFallback {
		server.UsersFallback = "apply_core_config"
	} else {
		server.UsersFallback = ""
	}
	applyDeliveryFlagsToServer(server, flags)
}

func parseAppliedUsersHeaders(r *http.Request) *model.UsersAppliedSnapshot {
	revision, err := strconv.ParseInt(strings.TrimSpace(r.Header.Get(headerUsersAppliedRevision)), 10, 64)
	if err != nil || revision <= 0 {
		return nil
	}
	digest := strings.TrimSpace(r.Header.Get(headerUsersAppliedDigest))
	bootID := strings.TrimSpace(r.Header.Get(headerUsersBootID))
	if len(digest) > 128 || len(bootID) > 128 {
		return nil
	}
	content := strings.TrimSpace(r.Header.Get(headerUsersAppliedContent))
	if len(content) > 128 {
		return nil
	}
	return &model.UsersAppliedSnapshot{Revision: revision, Digest: digest, BootID: bootID, ContentDigest: content}
}

func (s *Server) holdRuntimeUsersForTopology(ctx context.Context, serverID int64, pkg core.RuntimeUserPackage, state store.RuntimeUserState) bool {
	missing := s.undeployedRuntimeUserRoutes(ctx, serverID, pkg)
	if len(missing) == 0 {
		return false
	}
	message := "等待核心配置生效，缺少 " + strings.Join(missing, ", ")
	if state.PendingReason != store.RuntimeUsersPendingAwaitingDeployment || state.LastError != message {
		log.Printf("runtime users held server=%d revision=%d missing=%s", serverID, pkg.UsersRevision, safeLogField(strings.Join(missing, ",")))
		_ = s.store.MarkRuntimeUsersPending(ctx, serverID, store.RuntimeUsersPendingAwaitingDeployment, message, true)
	}
	return true
}

// Prefer the running kernel's inventory. Older nodes use the last successful
// configuration until they can report their live topology.
func (s *Server) undeployedRuntimeUserRoutes(ctx context.Context, serverID int64, pkg core.RuntimeUserPackage) []string {
	s.runtimeUsersSyncMu.Lock()
	topology := s.runtimeUserTopologies[serverID]
	s.runtimeUsersSyncMu.Unlock()
	if topology != nil {
		inbounds := map[string]bool{}
		outbounds := map[string]bool{}
		for _, tag := range topology.Inbounds {
			inbounds[tag] = true
		}
		for _, tag := range topology.Outbounds {
			outbounds[tag] = true
		}
		return missingRuntimeUserTags(inbounds, outbounds, pkg)
	}
	applied, err := s.lastControllerDesiredConfig(ctx, serverID)
	if err != nil {
		return nil
	}
	return missingRuntimeUserRoutes(applied, pkg)
}

func missingRuntimeUserRoutes(applied string, pkg core.RuntimeUserPackage) []string {
	if strings.TrimSpace(applied) == "" {
		return nil
	}
	defined := core.ConfigOutboundTags(applied)
	if defined == nil {
		return nil
	}
	var cfg struct{ Inbounds []struct{ Tag string } }
	if json.Unmarshal([]byte(applied), &cfg) != nil {
		return nil
	}
	inbounds := make(map[string]bool, len(cfg.Inbounds))
	for _, item := range cfg.Inbounds {
		inbounds[item.Tag] = true
	}
	return missingRuntimeUserTags(inbounds, defined, pkg)
}

func missingRuntimeUserTags(inbounds, defined map[string]bool, pkg core.RuntimeUserPackage) []string {
	seen := map[string]bool{}
	var missing []string
	for _, tag := range pkg.Scope {
		if !inbounds[tag] {
			missing = append(missing, "入站 "+tag)
		}
	}
	for _, entry := range pkg.Entries {
		tag := strings.TrimSpace(entry.RouteOutbound)
		if tag == "" || defined[tag] || seen[tag] {
			continue
		}
		seen[tag] = true
		missing = append(missing, tag)
	}
	sort.Strings(missing)
	if len(missing) > 8 {
		missing = append(missing[:8], "…")
	}
	return missing
}
