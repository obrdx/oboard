package controller

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

type agentTrafficReportEnvelope struct {
	AgentInstanceID string                           `json:"agent_instance_id"`
	PeriodKey       string                           `json:"period_key"`
	Items           json.RawMessage                  `json:"items"`
	Streams         []model.TrafficStreamObservation `json:"streams"`
	Reports         []agentTrafficRangeItem          `json:"reports"`
}

type agentTrafficRangeItem struct {
	ReportID     string `json:"report_id"`
	Source       string `json:"source"`
	StreamID     string `json:"stream_id"`
	CounterEpoch string `json:"counter_epoch"`
	PeriodKey    string `json:"period_key"`
	UserID       int64  `json:"user_id"`
	InboundID    *int64 `json:"inbound_id"`
	PathID       *int64 `json:"path_id"`
	FromUpload   int64  `json:"from_upload_bytes"`
	ToUpload     int64  `json:"to_upload_bytes"`
	FromDownload int64  `json:"from_download_bytes"`
	ToDownload   int64  `json:"to_download_bytes"`
	StartedAt    string `json:"started_at"`
	EndedAt      string `json:"ended_at"`
}

func (s *Server) handleAgentTrafficLedger(w http.ResponseWriter, r *http.Request, server *model.Server, req agentTrafficReportEnvelope) {
	s.trafficReportsReceivedTotal.Add(1)
	if len(req.Streams) > 1000 {
		fail(w, errors.New("too many traffic streams in one report"), 400)
		return
	}
	if len(req.Reports) > 500 {
		fail(w, errors.New("too many traffic items in one report"), 400)
		return
	}
	settings := s.runtimeSettings(r.Context())
	loc := trafficLocation(settings)
	// One immutable routing snapshot per report instead of a full routing
	// rebuild per batch. Every enrolled Agent reports on its own timer, so
	// rebuilding here made the fleet's report rate the rate at which the whole
	// routing configuration was re-read from SQLite.
	routing, err := s.routingSnapshot(r.Context())
	if err != nil {
		log.Printf("agent traffic sync failed stage=routing_snapshot server_id=%d agent=%q reports=%d streams=%d error=%v", server.ID, server.AgentID, len(req.Reports), len(req.Streams), err)
		fail(w, err, 500)
		return
	}
	data := routing.data
	shared := routing.runtimeProjectionInputs()
	planPolicies := shared.userPolicies
	access := newTrafficReportAccess(server, routing)
	// Bounded per-request indexes: period work is keyed by (user_id,
	// resolved_period_key) because one batch can cross a billing boundary.
	batch := newTrafficLedgerBatch(len(req.Reports) + len(req.Streams))
	batch.usersByID = access.userByID
	reports := make([]model.TrafficReport, 0, len(req.Reports))
	// Reports whose user, binding, inbound, or path is gone can never be
	// accounted. They are answered as terminally rejected so the Agent drops
	// them locally instead of resending the same failing batch forever.
	rejected := make([]model.TrafficAcceptedReport, 0)
	tailAccepted := make([]model.TrafficAcceptedReport, 0)
	for _, item := range req.Reports {
		report, period, err := s.validateAgentTrafficRangeItemCached(r, server, item, req.PeriodKey, access, planPolicies, loc, batch)
		if err != nil {
			var rejection *trafficRejection
			if errors.As(err, &rejection) {
				kind, ok := s.legalTrafficTail(r.Context(), server.ID, item.UserID, item.StreamID, rejection.Reason)
				if ok && kind == trafficTailDeletedSnapshot {
					tailAccepted = append(tailAccepted, model.TrafficAcceptedReport{
						ReportID: strings.TrimSpace(item.ReportID), Status: "accepted", Reason: "legal_tail",
						StreamID: strings.TrimSpace(item.StreamID), CounterEpoch: strings.TrimSpace(item.CounterEpoch), PeriodKey: strings.TrimSpace(item.PeriodKey),
					})
					continue
				}
				if ok && kind == trafficTailActiveCheckpoint {
					report, period, err = s.validateAgentTrafficRangeItemAllowInactiveCached(r, server, item, req.PeriodKey, access, planPolicies, loc, batch)
					if err == nil {
						reports = append(reports, report)
						batch.rememberPeriod(period)
						continue
					}
					if !errors.As(err, &rejection) {
						fail(w, err, trafficReportFailureStatus(err))
						return
					}
				}
				if rejection.Reason == "user_deleted" {
					rejection.Reason = "unattributable_traffic"
				}
				log.Printf("traffic ledger rejected report agent=%q server_id=%d user_id=%d inbound_id=%v report_id=%q reason=%s", server.AgentID, server.ID, item.UserID, valueOrZero(item.InboundID), strings.TrimSpace(item.ReportID), rejection.Reason)
				rejected = append(rejected, model.TrafficAcceptedReport{ReportID: strings.TrimSpace(item.ReportID), Status: "rejected", Reason: rejection.Reason})
				continue
			}
			fail(w, err, trafficReportFailureStatus(err))
			return
		}
		reports = append(reports, report)
		batch.rememberPeriod(period)
	}
	streams := make([]model.TrafficStreamObservation, 0, len(req.Streams))
	skippedStreams := 0
	skippedStreamReason := ""
	for _, stream := range req.Streams {
		if err := access.validateStream(stream); err != nil {
			var rejection *trafficRejection
			if errors.As(err, &rejection) {
				kind, ok := s.legalTrafficTail(r.Context(), server.ID, stream.UserID, stream.StreamID, rejection.Reason)
				if ok && kind == trafficTailActiveCheckpoint {
					if err := access.validateStreamAllowInactive(stream); err == nil {
						if period, periodErr := batch.periodFor(r, s, stream.UserID, stream.PeriodKey, planPolicies, loc); periodErr == nil {
							if strings.TrimSpace(period.PeriodKey) != "" {
								stream.PeriodKey = period.PeriodKey
							}
							batch.rememberPeriod(period)
						}
						streams = append(streams, stream)
						continue
					}
				}
				// The stream's owner is gone, or its identity can never be
				// stored; skip the observation instead of failing the
				// accounting batch it travels with.
				skippedStreams++
				if skippedStreamReason == "" {
					skippedStreamReason = rejection.Reason
				}
				continue
			}
			fail(w, err, trafficReportFailureStatus(err))
			return
		}
		if period, periodErr := batch.periodFor(r, s, stream.UserID, stream.PeriodKey, planPolicies, loc); periodErr == nil {
			if strings.TrimSpace(period.PeriodKey) != "" {
				stream.PeriodKey = period.PeriodKey
			}
			batch.rememberPeriod(period)
		}
		streams = append(streams, stream)
	}
	if skippedStreams > 0 {
		// A skipped observation drains once the Agent prunes it. A sustained
		// stream from one Agent is the signal that its local traffic state is
		// wedged, which the previous whole-batch failure never surfaced.
		log.Printf("traffic ledger skipped %d unusable stream observation(s) from agent=%s server_id=%d first_reason=%s",
			skippedStreams, server.AgentID, server.ID, skippedStreamReason)
	}
	result, err := s.store.CommitTrafficLedger(r.Context(), store.TrafficLedgerCommit{
		ServerID: server.ID, AgentInstanceID: strings.TrimSpace(req.AgentInstanceID), Periods: batch.periods, Streams: streams, Reports: reports,
	})
	if err != nil {
		log.Printf("agent traffic sync failed stage=ledger_commit server_id=%d agent=%q reports=%d streams=%d error=%v", server.ID, server.AgentID, len(req.Reports), len(req.Streams), err)
		fail(w, err, 500)
		return
	}
	s.dashboardLiveRates.noteServerStatus(server.ID, server.Status)
	s.publishProxyTraffic(result.ProxyTraffic, time.Now())
	// Traffic reports are accounting + runtime policy reconciliation only.
	// They must never call NextConfigVersion, MarkConfigurationSyncPending,
	// markConfigurationRevision, apply_deployment, or apply_core_config.
	for _, accepted := range result.AcceptedReports {
		if accepted.Status == "accepted" {
			s.trafficReportsAcceptedTotal.Add(1)
		}
	}
	for range tailAccepted {
		s.trafficReportsAcceptedTotal.Add(1)
	}
	reportUserByID := make(map[string]int64, len(reports))
	for _, report := range reports {
		reportUserByID[report.ReportID] = report.UserID
	}
	// Quota notifications are evaluated once per accepted (user, period), not
	// once per report that landed in that window.
	for _, accepted := range result.AcceptedReports {
		if accepted.Status != "accepted" {
			continue
		}
		userID := reportUserByID[accepted.ReportID]
		if userID <= 0 {
			continue
		}
		notifyKey := store.TrafficLedgerPeriodKey(userID, accepted.PeriodKey)
		if !batch.markNotify(notifyKey) {
			continue
		}
		u, ok := access.userByID[userID]
		if !ok {
			continue
		}
		if period, err := s.store.GetTrafficPeriod(r.Context(), u.ID, accepted.PeriodKey); err == nil {
			s.notifyTrafficQuotaExceeded(r.Context(), u, period)
		}
	}
	accountingUsers := core.TrafficAccountingUsersForServer(server.ID, data.ProxyPaths, data.ProxyPathSteps, data.Inbounds, shared.inboundBindings, shared.pathBindings)
	policies, err := s.trafficRuntimePolicies(r.Context(), server.ID, data.Users, accountingUsers, planPolicies)
	if err != nil {
		log.Printf("agent traffic sync failed stage=traffic_limit_compute server_id=%d agent=%q reports=%d streams=%d error=%v", server.ID, server.AgentID, len(req.Reports), len(req.Streams), err)
		fail(w, err, 500)
		return
	}
	s.trafficPolicyRuntimeAppliesTotal.Add(1)
	acceptedReports := result.AcceptedReports
	if len(tailAccepted) > 0 {
		acceptedReports = append(append(make([]model.TrafficAcceptedReport, 0, len(acceptedReports)+len(tailAccepted)), acceptedReports...), tailAccepted...)
	}
	if len(rejected) > 0 {
		s.trafficReportsRejectedTotal.Add(uint64(len(rejected)))
		log.Printf("traffic ledger rejected %d unaccountable report(s) from agent=%s first_reason=%s", len(rejected), server.AgentID, rejected[0].Reason)
		acceptedReports = append(append(make([]model.TrafficAcceptedReport, 0, len(acceptedReports)+len(rejected)), acceptedReports...), rejected...)
	}
	authorization, authorizationJSON, err := s.currentAuthorizationLeaseWithJSON(r.Context(), server.ID)
	if err != nil {
		log.Printf("agent traffic sync failed stage=authorization_issue server_id=%d agent=%q reports=%d streams=%d error=%v", server.ID, server.AgentID, len(req.Reports), len(req.Streams), err)
		fail(w, err, 500)
		return
	}
	var authorizationEnvelope model.AuthorizationEnvelope
	if authorizationJSON != "" {
		authorizationEnvelope = s.authorizationEnvelopeForJSON(*server, authorization, authorizationJSON, "")
	} else {
		authorizationEnvelope, err = s.authorizationEnvelopeFor(*server, authorization, "")
		if err != nil {
			log.Printf("agent traffic sync failed stage=authorization_envelope server_id=%d agent=%q reports=%d streams=%d error=%v", server.ID, server.AgentID, len(req.Reports), len(req.Streams), err)
			fail(w, err, 500)
			return
		}
	}
	revision, _ := s.store.TrafficPolicyRevision(r.Context())
	write(w, 200, map[string]any{
		"authorization":          authorization,
		"authorization_envelope": authorizationEnvelope,
		"ok":                     true,
		"policy_revision":        revision,
		"stream_checkpoints":     result.StreamCheckpoints,
		"accepted_reports":       acceptedReports,
		"accepted_report_ids":    acceptedReportIDs(acceptedReports),
		"policies":               policies,
	})
}

// trafficLedgerBatch holds request-scoped indexes so period resolution, quota
// notification, and ledger metadata are not repeated for every report that
// shares a (user_id, resolved_period_key).
type trafficLedgerBatch struct {
	periods       map[string]model.TrafficPeriod
	byReportedKey map[string]model.TrafficPeriod
	notifySeen    map[string]struct{}
	usersByID     map[int64]model.User
}

func newTrafficLedgerBatch(hint int) *trafficLedgerBatch {
	if hint < 4 {
		hint = 4
	}
	return &trafficLedgerBatch{
		periods:       make(map[string]model.TrafficPeriod, hint),
		byReportedKey: make(map[string]model.TrafficPeriod, hint),
		notifySeen:    make(map[string]struct{}, hint),
	}
}

func (b *trafficLedgerBatch) rememberPeriod(period model.TrafficPeriod) {
	if b == nil || period.UserID <= 0 || strings.TrimSpace(period.PeriodKey) == "" {
		return
	}
	b.periods[store.TrafficLedgerPeriodKey(period.UserID, period.PeriodKey)] = period
}

func (b *trafficLedgerBatch) markNotify(key string) bool {
	if b == nil || key == "" {
		return false
	}
	if _, ok := b.notifySeen[key]; ok {
		return false
	}
	b.notifySeen[key] = struct{}{}
	return true
}

func (b *trafficLedgerBatch) periodFor(r *http.Request, s *Server, userID int64, reportedPeriodKey string, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location) (model.TrafficPeriod, error) {
	reportedPeriodKey = strings.TrimSpace(reportedPeriodKey)
	cacheKey := store.TrafficLedgerPeriodKey(userID, reportedPeriodKey)
	if period, ok := b.byReportedKey[cacheKey]; ok {
		return period, nil
	}
	var cachedUser *model.User
	if b.usersByID != nil {
		if u, ok := b.usersByID[userID]; ok {
			cachedUser = &u
		}
	}
	period, err := s.trafficPeriodForUserCached(r, userID, cachedUser, reportedPeriodKey, planPolicies, loc)
	if err != nil {
		return model.TrafficPeriod{}, err
	}
	b.byReportedKey[cacheKey] = period
	b.rememberPeriod(period)
	return period, nil
}

func (s *Server) validateAgentTrafficRangeItemCached(r *http.Request, server *model.Server, item agentTrafficRangeItem, requestPeriod string, access trafficReportAccess, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location, batch *trafficLedgerBatch) (model.TrafficReport, model.TrafficPeriod, error) {
	if item.UserID <= 0 || strings.TrimSpace(item.ReportID) == "" || strings.TrimSpace(item.StreamID) == "" || strings.TrimSpace(item.CounterEpoch) == "" {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_report", "traffic report is invalid")
	}
	if item.ToUpload < item.FromUpload || item.ToDownload < item.FromDownload || item.FromUpload < 0 || item.FromDownload < 0 {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_report", "traffic report is invalid")
	}
	source := strings.TrimSpace(item.Source)
	if source != "core" && source != "ssh" {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_report", "traffic report source is invalid")
	}
	if err := access.validateIdentity(item.UserID, item.InboundID, item.PathID); err != nil {
		return model.TrafficReport{}, model.TrafficPeriod{}, err
	}
	return s.finishAgentTrafficRangeItemCached(r, server, item, requestPeriod, planPolicies, loc, batch)
}

func (s *Server) validateAgentTrafficRangeItemAllowInactiveCached(r *http.Request, server *model.Server, item agentTrafficRangeItem, requestPeriod string, access trafficReportAccess, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location, batch *trafficLedgerBatch) (model.TrafficReport, model.TrafficPeriod, error) {
	if item.UserID <= 0 || strings.TrimSpace(item.ReportID) == "" || strings.TrimSpace(item.StreamID) == "" || strings.TrimSpace(item.CounterEpoch) == "" {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_report", "traffic report is invalid")
	}
	if item.ToUpload < item.FromUpload || item.ToDownload < item.FromDownload || item.FromUpload < 0 || item.FromDownload < 0 {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_report", "traffic report is invalid")
	}
	source := strings.TrimSpace(item.Source)
	if source != "core" && source != "ssh" {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_report", "traffic report source is invalid")
	}
	if err := access.validateIdentityAllowInactive(item.UserID, item.InboundID, item.PathID); err != nil {
		return model.TrafficReport{}, model.TrafficPeriod{}, err
	}
	return s.finishAgentTrafficRangeItemCached(r, server, item, requestPeriod, planPolicies, loc, batch)
}

func (s *Server) finishAgentTrafficRangeItemCached(r *http.Request, server *model.Server, item agentTrafficRangeItem, requestPeriod string, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location, batch *trafficLedgerBatch) (model.TrafficReport, model.TrafficPeriod, error) {
	source := strings.TrimSpace(item.Source)
	reportedPeriodKey := strings.TrimSpace(item.PeriodKey)
	if reportedPeriodKey == "" {
		reportedPeriodKey = strings.TrimSpace(requestPeriod)
	}
	period, err := batch.periodFor(r, s, item.UserID, reportedPeriodKey, planPolicies, loc)
	if err != nil {
		return model.TrafficReport{}, model.TrafficPeriod{}, err
	}
	if strings.TrimSpace(period.PeriodKey) == "" {
		return model.TrafficReport{}, model.TrafficPeriod{}, trafficReject("invalid_stream", "traffic report has no resolvable period")
	}
	report := model.TrafficReport{
		ReportID: item.ReportID, ServerID: server.ID, UserID: item.UserID, InboundID: item.InboundID, PathID: item.PathID,
		PeriodKey: period.PeriodKey, StartedAt: parseReportTime(item.StartedAt), EndedAt: parseReportTime(item.EndedAt),
		CounterSource: source, StreamID: item.StreamID, CounterEpoch: item.CounterEpoch,
		FromUploadBytes: item.FromUpload, ToUploadBytes: item.ToUpload, FromDownloadBytes: item.FromDownload, ToDownloadBytes: item.ToDownload,
	}
	return report, period, nil
}

const (
	trafficTailActiveCheckpoint = "active_checkpoint"
	trafficTailDeletedSnapshot  = "deleted_snapshot"
)

func (s *Server) legalTrafficTail(ctx context.Context, serverID, userID int64, streamID, reason string) (string, bool) {
	streamID = strings.TrimSpace(streamID)
	if s == nil || s.store == nil || serverID <= 0 || userID <= 0 || streamID == "" {
		return "", false
	}
	switch strings.TrimSpace(reason) {
	case "user_inactive":
		found, err := s.store.HasTrafficCounterStream(ctx, serverID, userID, streamID)
		if err != nil || !found {
			return "", false
		}
		return trafficTailActiveCheckpoint, true
	case "user_deleted":
		found, err := s.store.HasTrafficTailStream(ctx, serverID, userID, streamID)
		if err != nil || !found {
			return "", false
		}
		return trafficTailDeletedSnapshot, true
	default:
		return "", false
	}
}

var errTrafficForbidden = errors.New("inbound does not belong to this agent")

// trafficReportFailureStatus keeps cross-tenant ownership at the request level.
//
// A report against another server's inbound or path is the one authorization
// boundary a correct Agent can never produce: it is only ever given the
// configuration for its own server. Failing the whole request there is
// fail-closed and cannot stall a healthy node, so it stays a 403.
//
// The narrower boundary - this server's own live inbound and live user with no
// current binding - is answered per report instead; see validateIdentity.
func trafficReportFailureStatus(err error) int {
	if errors.Is(err, errTrafficForbidden) {
		return http.StatusForbidden
	}
	return http.StatusBadRequest
}

// trafficRejection marks a report that this Controller will never accept
// because the entity it accounts against is gone or disabled. Failing the whole
// request for these would make the Agent retry the same batch forever, so they
// are answered per report with a terminal status instead.
type trafficRejection struct {
	Reason  string
	Message string
}

func (e *trafficRejection) Error() string { return e.Message }

func trafficReject(reason, message string) error {
	return &trafficRejection{Reason: reason, Message: message}
}

type trafficReportAccess struct {
	server      *model.Server
	data        store.FullRoutingConfig
	userByID    map[int64]model.User
	inboundByID map[int64]model.Inbound
	pathByID    map[int64]model.ProxyPath
	allowed     map[accessPair]struct{}
	accounting  routingAccountingIndex
}

// newTrafficReportAccess borrows the routing snapshot's immutable indexes. The
// snapshot is revision-keyed, so the maps stay valid for the whole request and
// are shared with the other Agent report paths instead of being rebuilt.
func newTrafficReportAccess(server *model.Server, routing *routingSnapshot) trafficReportAccess {
	return trafficReportAccess{
		server:      server,
		data:        routing.data,
		userByID:    routing.usersByID,
		inboundByID: routing.inboundsByID,
		pathByID:    routing.pathsByID,
		allowed:     routing.allowedAccessPairs(),
		accounting:  routing.accountingLookup(),
	}
}

// validateIdentity separates three outcomes. A malformed report is a client
// error, a claim against another server's inbound or path is a security
// violation, and an entity that has been deleted or disabled is terminal for
// that single report only.
func (a trafficReportAccess) validateIdentity(userID int64, inboundID *int64, pathID *int64) error {
	return a.validateIdentityAccess(userID, inboundID, pathID, false)
}

func (a trafficReportAccess) validateIdentityAllowInactive(userID int64, inboundID *int64, pathID *int64) error {
	return a.validateIdentityAccess(userID, inboundID, pathID, true)
}

func (a trafficReportAccess) validateIdentityAccess(userID int64, inboundID *int64, pathID *int64, allowInactive bool) error {
	if inboundID == nil {
		// A structurally malformed report is terminal for that one report,
		// not the batch. The Agent keeps a rejected batch in its local state,
		// so a request-fatal 400 here would make the same batch fail on every
		// retry forever, taking the healthy reports and the lease-renewing
		// policy response down with it. A current Agent never produces one;
		// the reason exists so a wedged Agent drains instead of stalling.
		return trafficReject("invalid_report", "traffic report must identify an inbound")
	}
	inbound, ok := a.inboundByID[*inboundID]
	if !ok {
		return trafficReject("inbound_deleted", "traffic report inbound no longer exists")
	}
	if !inbound.Enabled {
		return trafficReject("inbound_disabled", "traffic report inbound is disabled")
	}
	accountingLocation := inbound.ServerID == a.server.ID
	if pathID != nil {
		if *pathID <= 0 {
			return trafficReject("invalid_report", "traffic report path_id must be positive")
		}
		path, exists := a.pathByID[*pathID]
		if !exists {
			return trafficReject("path_removed", "traffic report proxy path no longer exists")
		}
		accountingLocation = path.InboundID == inbound.ID && a.accounting.isPathLocation(a.server.ID, *pathID)
	} else if a.accounting.requiresPathID[inbound.ID] {
		return trafficReject("invalid_report", "traffic report must identify the transparent proxy path")
	}
	if !accountingLocation {
		return errTrafficForbidden
	}
	u, ok := a.userByID[userID]
	if !ok {
		return trafficReject("user_deleted", "traffic report user no longer exists")
	}
	if u.Status != "active" && !allowInactive {
		return trafficReject("user_inactive", "traffic report user is not active")
	}
	resolvedPath := int64(0)
	if pathID != nil {
		resolvedPath = *pathID
	}
	// Reaching this point means the report is for this server's own live
	// inbound and a live active user (or a verified post-disable legal tail
	// checkpoint when allowInactive is true): cross-tenant ownership was
	// refused above by errTrafficForbidden, and a deleted or disabled subject
	// was answered per report. The active-only binding check only applies to
	// normal active-user reports, because BuildEffectiveAccessSnapshot excludes
	// inactive users and legal tail checkpoints must still be accounted.
	if !allowInactive {
		if _, ok := a.allowed[accessPair{inboundID: *inboundID, userID: userID, pathID: resolvedPath}]; !ok {
			return trafficReject("binding_removed", "traffic report user is not bound to this inbound")
		}
	}
	return nil
}

// validateStream checks the full stream identity the ledger persists, not a
// subset of it. An observation missing any identity component can never be
// stored, so it is terminal for that one observation: letting it through made
// the whole batch fail inside the commit, and because the Agent keeps the
// observation in its local state, the same batch then failed on every retry
// forever - taking the healthy reports and the lease-renewing policy response
// in the same request down with it.
func (a trafficReportAccess) validateStream(stream model.TrafficStreamObservation) error {
	return a.validateStreamAccess(stream, false)
}

func (a trafficReportAccess) validateStreamAllowInactive(stream model.TrafficStreamObservation) error {
	return a.validateStreamAccess(stream, true)
}

func (a trafficReportAccess) validateStreamAccess(stream model.TrafficStreamObservation, allowInactive bool) error {
	if stream.UserID <= 0 || strings.TrimSpace(stream.StreamID) == "" || strings.TrimSpace(stream.CounterEpoch) == "" || strings.TrimSpace(stream.PeriodKey) == "" {
		return trafficReject("invalid_stream", "traffic stream identity is incomplete")
	}
	source := strings.TrimSpace(stream.Source)
	if source != "core" && source != "ssh" {
		return trafficReject("invalid_stream", "traffic stream source is invalid")
	}
	if stream.InboundID > 0 {
		inboundID := stream.InboundID
		var pathID *int64
		if stream.PathID > 0 {
			pathID = &stream.PathID
		}
		return a.validateIdentityAccess(stream.UserID, &inboundID, pathID, allowInactive)
	}
	u, ok := a.userByID[stream.UserID]
	if !ok {
		return trafficReject("user_deleted", "traffic stream user no longer exists")
	}
	if u.Status != "active" && !allowInactive {
		return trafficReject("user_inactive", "traffic stream user is not active")
	}
	return nil
}

func (s *Server) validateAgentTrafficRangeItem(r *http.Request, server *model.Server, item agentTrafficRangeItem, requestPeriod string, access trafficReportAccess, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location) (model.TrafficReport, model.TrafficPeriod, error) {
	return s.validateAgentTrafficRangeItemCached(r, server, item, requestPeriod, access, planPolicies, loc, newTrafficLedgerBatch(1))
}

func (s *Server) validateAgentTrafficRangeItemAllowInactive(r *http.Request, server *model.Server, item agentTrafficRangeItem, requestPeriod string, access trafficReportAccess, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location) (model.TrafficReport, model.TrafficPeriod, error) {
	return s.validateAgentTrafficRangeItemAllowInactiveCached(r, server, item, requestPeriod, access, planPolicies, loc, newTrafficLedgerBatch(1))
}

func (s *Server) finishAgentTrafficRangeItem(r *http.Request, server *model.Server, item agentTrafficRangeItem, requestPeriod string, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location) (model.TrafficReport, model.TrafficPeriod, error) {
	return s.finishAgentTrafficRangeItemCached(r, server, item, requestPeriod, planPolicies, loc, newTrafficLedgerBatch(1))
}

func (s *Server) trafficPeriodForUser(r *http.Request, userID int64, reportedPeriodKey string, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location) (model.TrafficPeriod, error) {
	return s.trafficPeriodForUserCached(r, userID, nil, reportedPeriodKey, planPolicies, loc)
}

func (s *Server) trafficPeriodForUserCached(r *http.Request, userID int64, cachedUser *model.User, reportedPeriodKey string, planPolicies map[int64]core.UserLimitPolicy, loc *time.Location) (model.TrafficPeriod, error) {
	limit, okLimit := planPolicies[userID]
	if !okLimit {
		u := cachedUser
		if u == nil {
			var err error
			u, err = s.store.GetUser(r.Context(), userID)
			if err != nil {
				return model.TrafficPeriod{}, err
			}
		}
		limit = defaultUserLimitPolicy(*u)
	}
	resolvedFromTransition := false
	if resolved, changed, resolveErr := s.store.ResolveTrafficPeriodKey(r.Context(), userID, reportedPeriodKey); resolveErr != nil {
		return model.TrafficPeriod{}, resolveErr
	} else if changed {
		reportedPeriodKey = resolved
		resolvedFromTransition = true
	}
	periodKey := reportedPeriodKey
	var start, end time.Time
	if resolvedFromTransition || strings.Contains(reportedPeriodKey, "#migration-") {
		storedPeriod, periodErr := s.store.GetTrafficPeriod(r.Context(), userID, reportedPeriodKey)
		if periodErr != nil {
			return model.TrafficPeriod{}, periodErr
		}
		start, end = storedPeriod.StartedAt, storedPeriod.EndsAt
		return model.TrafficPeriod{UserID: userID, PeriodKey: storedPeriod.PeriodKey, StartedAt: start, EndsAt: end, Limit: limit.TrafficLimitBytes}, nil
	}
	var windowErr error
	periodKey, start, end, windowErr = trafficWindowForPeriodKeyAligned(time.Now(), reportedPeriodKey, limit.TrafficResetMode, limit.TrafficResetDay, limit.TrafficResetAnchor, limit.TrafficResetHourAligned, loc)
	if windowErr != nil {
		return model.TrafficPeriod{}, windowErr
	}
	return model.TrafficPeriod{UserID: userID, PeriodKey: periodKey, StartedAt: start, EndsAt: end, Limit: limit.TrafficLimitBytes}, nil
}

func acceptedReportIDs(items []model.TrafficAcceptedReport) []string {
	out := []string{}
	for _, item := range items {
		switch item.Status {
		case "accepted", "duplicate", "covered":
			out = append(out, item.ReportID)
		}
	}
	return out
}

func (s *Server) userTrafficLedger(w http.ResponseWriter, r *http.Request, userID int64) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	if userID <= 0 {
		fail(w, errors.New("user id is required"), 400)
		return
	}
	periodKey := strings.TrimSpace(r.URL.Query().Get("period_key"))
	serverID := int64Query(r, "server_id", 0)
	view, err := s.store.GetTrafficLedger(r.Context(), userID, serverID, periodKey)
	if err != nil {
		fail(w, err, 500)
		return
	}
	write(w, 200, map[string]any{"traffic_ledger": view})
}

func (s *Server) trafficLedger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	userID := int64Query(r, "user_id", 0)
	serverID := int64Query(r, "server_id", 0)
	periodKey := strings.TrimSpace(r.URL.Query().Get("period_key"))
	if userID > 0 {
		view, err := s.store.GetTrafficLedger(r.Context(), userID, serverID, periodKey)
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"traffic_ledger": view})
		return
	}
	issues, err := s.store.ListTrafficReconciliationEvents(r.Context(), 0, serverID, periodKey, "", 200)
	if err != nil {
		fail(w, err, 500)
		return
	}
	write(w, 200, map[string]any{"issues": issues})
}

func (s *Server) trafficLedgerReconcile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req struct {
		UserID    int64  `json:"user_id"`
		ServerID  int64  `json:"server_id"`
		PeriodKey string `json:"period_key"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.store.MarkTrafficStreamsRecovering(r.Context(), req.UserID, req.ServerID, strings.TrimSpace(req.PeriodKey)); err != nil {
		fail(w, err, 500)
		return
	}
	if req.UserID > 0 {
		view, err := s.store.GetTrafficLedger(r.Context(), req.UserID, req.ServerID, strings.TrimSpace(req.PeriodKey))
		if err != nil {
			fail(w, err, 500)
			return
		}
		write(w, 200, map[string]any{"ok": true, "traffic_ledger": view})
		return
	}
	issues, err := s.store.ListTrafficReconciliationEvents(r.Context(), 0, req.ServerID, strings.TrimSpace(req.PeriodKey), "", 200)
	if err != nil {
		fail(w, err, 500)
		return
	}
	write(w, 200, map[string]any{"ok": true, "issues": issues})
}

func filterTrafficReconciliationEvents(principal application.Principal, issues []model.TrafficReconciliationEvent) []model.TrafficReconciliationEvent {
	out := make([]model.TrafficReconciliationEvent, 0, len(issues))
	for _, issue := range issues {
		if issue.UserID > 0 && !principal.AllowsInt64("user_ids", issue.UserID) {
			continue
		}
		if issue.ServerID > 0 && !principal.AllowsInt64("server_ids", issue.ServerID) {
			continue
		}
		out = append(out, issue)
	}
	return out
}

func (s *Server) queryTrafficLedgerCapability(ctx context.Context, principal application.Principal, capabilityName string, input json.RawMessage) (any, error) {
	switch capabilityName {
	case "traffic.get_user_ledger":
		var request struct {
			UserID    int64  `json:"user_id"`
			ServerID  int64  `json:"server_id"`
			PeriodKey string `json:"period_key"`
		}
		if err := strictAutomationInput(input, &request); err != nil || request.UserID <= 0 {
			return nil, errors.New("valid user_id is required")
		}
		if !principal.AllowsInt64("user_ids", request.UserID) {
			return nil, errors.New("authorized user not found")
		}
		if request.ServerID > 0 && !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server not found")
		}
		view, err := s.store.GetTrafficLedger(ctx, request.UserID, request.ServerID, strings.TrimSpace(request.PeriodKey))
		if err != nil {
			return nil, err
		}
		filtered := make([]model.TrafficLedgerServer, 0, len(view.Servers))
		for _, srv := range view.Servers {
			if principal.AllowsInt64("server_ids", srv.ServerID) {
				filtered = append(filtered, srv)
			}
		}
		view.Servers = filtered
		return view, nil
	case "traffic.get_server_sync_state":
		var request struct {
			ServerID  int64  `json:"server_id"`
			UserID    int64  `json:"user_id"`
			PeriodKey string `json:"period_key"`
		}
		if err := strictAutomationInput(input, &request); err != nil || request.ServerID <= 0 {
			return nil, errors.New("valid server_id is required")
		}
		if !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server not found")
		}
		periodKey := strings.TrimSpace(request.PeriodKey)
		if request.UserID > 0 {
			if !principal.AllowsInt64("user_ids", request.UserID) {
				return nil, errors.New("authorized user not found")
			}
			return s.store.GetTrafficLedger(ctx, request.UserID, request.ServerID, periodKey)
		}
		issues, err := s.store.ListTrafficReconciliationEvents(ctx, 0, request.ServerID, periodKey, "", 200)
		if err != nil {
			return nil, err
		}
		issues = filterTrafficReconciliationEvents(principal, issues)
		users := make([]map[string]any, 0)
		if routing, snapErr := s.routingSnapshot(ctx); snapErr == nil {
			shared := routing.runtimeProjectionInputs()
			accounting := core.TrafficAccountingUsersForServer(request.ServerID, routing.data.ProxyPaths, routing.data.ProxyPathSteps, routing.data.Inbounds, shared.inboundBindings, shared.pathBindings)
			userIDs := make([]int64, 0, len(accounting))
			for uid := range accounting {
				if principal.AllowsInt64("user_ids", uid) {
					userIDs = append(userIDs, uid)
				}
			}
			sort.Slice(userIDs, func(i, j int) bool { return userIDs[i] < userIDs[j] })
			for _, uid := range userIDs {
				ledger, ledgerErr := s.store.GetTrafficLedger(ctx, uid, request.ServerID, periodKey)
				if ledgerErr != nil || len(ledger.Servers) == 0 {
					continue
				}
				srv := ledger.Servers[0]
				users = append(users, map[string]any{
					"user_id": uid,
					"period":  ledger.Period,
					"lease":   srv.Lease,
					"sync":    srv.Sync,
					"streams": srv.Streams,
				})
			}
		}
		return map[string]any{"server_id": request.ServerID, "users": users, "issues": issues}, nil
	case "traffic.list_reconciliation_issues":
		var request struct {
			UserID    int64  `json:"user_id"`
			ServerID  int64  `json:"server_id"`
			PeriodKey string `json:"period_key"`
			Kind      string `json:"kind"`
		}
		if err := strictAutomationInput(input, &request); err != nil {
			return nil, err
		}
		if request.UserID > 0 && !principal.AllowsInt64("user_ids", request.UserID) {
			return nil, errors.New("authorized user not found")
		}
		if request.ServerID > 0 && !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server not found")
		}
		issues, err := s.store.ListTrafficReconciliationEvents(ctx, request.UserID, request.ServerID, strings.TrimSpace(request.PeriodKey), strings.TrimSpace(request.Kind), 200)
		if err != nil {
			return nil, err
		}
		return map[string]any{"issues": filterTrafficReconciliationEvents(principal, issues)}, nil
	default:
		return nil, errors.New("unsupported query capability")
	}
}
