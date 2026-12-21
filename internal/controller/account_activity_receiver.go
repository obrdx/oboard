package controller

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/OboardProject/oboard/internal/auditactivity"
	"github.com/OboardProject/oboard/internal/store"
)

func (s *Server) agentAccountActivity(w http.ResponseWriter, r *http.Request) {
	s.agentAccountActivityAt(w, r, time.Now().UTC())
}

func (s *Server) agentAccountActivityAt(w http.ResponseWriter, r *http.Request, now time.Time) {
	server, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !s.allowAgentRate(w, "agent-account-activity:"+server.AgentID, 120, time.Minute) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var report accountActivityWireReport
	if err := decoder.Decode(&report); err != nil {
		fail(w, errors.New("invalid account activity report"), 400)
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		fail(w, errors.New("invalid account activity framing"), 400)
		return
	}
	terminal := func(reason string) {
		write(w, http.StatusOK, map[string]any{"accepted": false, "terminal": true, "reason": reason, "sequence": report.Sequence})
	}
	if !s.effectiveConnectionAuditEnabled(r.Context(), server) {
		terminal("disabled")
		return
	}
	if err := validateAccountActivityWire(report); err != nil {
		fail(w, err, 400)
		return
	}
	if report.CollectorStartedAt > now.Add(30*time.Second).UnixNano() {
		fail(w, errors.New("activity collector generation is in the future"), 400)
		return
	}
	if report.MinuteUnix >= now.Truncate(time.Minute).Unix() {
		fail(w, errors.New("activity minute has not ended"), 400)
		return
	}
	routing, err := s.routingSnapshot(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	allowed := routing.allowedAccessPairs()
	accounting := routing.accountingLookup()
	sourceSnap, err := s.accountAuditSourceSnapshot(r.Context())
	if err != nil {
		fail(w, err, 500)
		return
	}
	sourcePolicy := sourceSnap.policy
	defaultPolicy := sourceSnap.defaultPolicy
	mac := hmac.New(sha256.New, sourceSnap.key)

	batch := store.AccountActivityBatch{
		ReceiptDigest:        accountActivityReceiptDigest(s.sessionSecret, report),
		ServerID:             server.ID,
		CollectorBootID:      report.CollectorBootID,
		CollectorStartedAt:   report.CollectorStartedAt,
		StreamType:           report.StreamType,
		Sequence:             report.Sequence,
		MinuteUnix:           report.MinuteUnix,
		SourceVersion:        sourcePolicy.ID(),
		Complete:             report.Complete,
		ClockState:           report.ClockState,
		DroppedUpdates:       report.DroppedUpdates,
		UnknownSourceUpdates: report.UnknownSourceUpdates,
		Items:                make([]store.AccountActivityBatchItem, 0, len(report.Items)),
	}
	for _, item := range report.Items {
		prefix, err := parseActivityWirePrefix(item.SourcePrefix)
		if err != nil {
			fail(w, err, 400)
			return
		}
		inbound, exists := routing.inboundsByID[item.InboundID]
		if !exists {
			continue
		}
		location := inbound.ServerID == server.ID
		if item.PathID > 0 {
			path, exists := routing.pathsByID[item.PathID]
			if !exists {
				continue
			}
			if path.InboundID != inbound.ID {
				fail(w, errors.New("activity path ownership mismatch"), 403)
				return
			}
			location = accounting.isPathLocation(server.ID, path.ID)
			if !location {
				fail(w, errors.New("activity accounting location mismatch"), 403)
				return
			}
			if !path.Enabled {
				continue
			}
		} else if accounting.requiresPathID[inbound.ID] {
			if inbound.ServerID != server.ID {
				fail(w, errors.New("activity accounting location mismatch"), 403)
				return
			}
			continue
		}
		if !location {
			fail(w, errors.New("activity accounting location mismatch"), 403)
			return
		}
		if (report.StreamType == "ssh") != (inbound.Protocol == "ssh") {
			fail(w, errors.New("activity stream mismatch"), 400)
			return
		}
		user, exists := routing.usersByID[item.UserID]
		if !exists || user.Status != "active" || !inbound.Enabled {
			continue
		}
		if _, exists := allowed[accessPair{inboundID: inbound.ID, userID: item.UserID, pathID: item.PathID}]; !exists {
			continue
		}
		group, err := auditactivity.SourceGroupFromPrefix(mac, item.UserID, prefix, sourcePolicy)
		if err != nil {
			fail(w, err, 400)
			return
		}
		counter, err := auditactivity.SourceGroupFromPrefix(mac, item.UserID, prefix, defaultPolicy)
		if err != nil {
			fail(w, err, 400)
			return
		}
		family := uint8(6)
		if prefix.Addr().Is4() {
			family = 4
		}
		cluster := ""
		if s.geoIP != nil {
			if geo, geoErr := s.geoIP.Lookup(prefix.Addr().String()); geoErr == nil && geo.CountryCode != "" && geo.ISP != "" {
				cluster = auditactivity.SourceClusterDigest(mac, item.UserID, geo.CountryCode+"|"+geo.Province+"|"+geo.ISP, sourcePolicy)
			}
		}
		batch.Items = append(batch.Items, store.AccountActivityBatchItem{
			AccountID:         item.UserID,
			InboundID:         item.InboundID,
			PathID:            item.PathID,
			SourceGroup:       group,
			CounterSource:     counter,
			NetworkCluster:    cluster,
			AddressFamily:     family,
			ActivityBits:      item.ActivityBits,
			UploadBytes:       uint64(item.UploadBytes),
			DownloadBytes:     uint64(item.DownloadBytes),
			ActiveConnections: item.ActiveConnections,
		})
	}
	receipt, err := s.store.ReceiveAccountActivityBatch(r.Context(), batch, now)
	switch {
	case errors.Is(err, store.ErrAccountActivityExpired):
		terminal("expired")
	case errors.Is(err, store.ErrAccountActivityConflict):
		log.Printf("reject account activity server=%d stream=%s boot=%s started_at=%d sequence=%d reason=%s", server.ID, report.StreamType, safeLogField(report.CollectorBootID), report.CollectorStartedAt, report.Sequence, safeLogField(err.Error()))
		fail(w, errors.New("activity identity conflict"), 409)
	case errors.Is(err, store.ErrAccountActivityCapacity):
		fail(w, errors.New("activity capacity reached"), 503)
	case errors.Is(err, store.ErrAccountActivityInvalid):
		fail(w, errors.New("invalid activity report"), 400)
	case err != nil:
		fail(w, errors.New("activity persistence unavailable"), 503)
	default:
		write(w, 200, receipt)
	}
}
