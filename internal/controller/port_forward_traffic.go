package controller

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const (
	maxPortForwardTrafficReportIDLen = 128
	maxPortForwardTrafficReportItems = 512
)

func (s *Server) portForwardTraffic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	items, err := s.store.ListPortForwardTraffic(r.Context(), int64Query(r, "server_id", 0), int64Query(r, "port_forward_id", 0))
	if err != nil {
		fail(w, err, 500)
		return
	}
	write(w, 200, map[string]any{"port_forward_traffic": items})
}

func (s *Server) portForwardResetTraffic(w http.ResponseWriter, r *http.Request, id int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	forward, err := s.store.GetPortForward(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, err, 404)
			return
		}
		fail(w, err, 500)
		return
	}
	traffic, err := s.store.ResetPortForwardTraffic(r.Context(), forward.ID, forward.SourceServerID)
	if err != nil {
		fail(w, err, 500)
		return
	}
	auditReq(s, r, "reset_traffic", "port_forward", fmt.Sprint(forward.ID))
	if s.realtime != nil {
		s.realtime.publish("port_forwards")
	}
	write(w, 200, map[string]any{"port_forward_traffic": traffic})
}

func (s *Server) agentPortForwardTraffic(w http.ResponseWriter, r *http.Request) {
	server, ok := s.authAgent(w, r)
	if !ok {
		return
	}
	if !s.allowAgentRate(w, "agent-pf-traffic:"+server.AgentID, 120, time.Minute) {
		return
	}
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var req model.PortForwardTrafficReport
	if !decode(w, r, &req) {
		return
	}
	req.ReportID = strings.TrimSpace(req.ReportID)
	if req.ReportID == "" || len(req.ReportID) > maxPortForwardTrafficReportIDLen {
		fail(w, errors.New("valid report_id required"), 400)
		return
	}
	if len(req.Items) > maxPortForwardTrafficReportItems {
		fail(w, errors.New("too many port forward traffic items"), 400)
		return
	}

	validItems := make([]model.PortForwardTrafficReportItem, 0, len(req.Items))
	rejectedIDs := make([]int64, 0)
	for _, item := range req.Items {
		if item.PortForwardID == 0 || item.UploadBytes < 0 || item.DownloadBytes < 0 {
			fail(w, errors.New("invalid port forward traffic item"), 400)
			return
		}
		forward, err := s.portForwardForAgentReport(r.Context(), item.PortForwardID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				rejectedIDs = append(rejectedIDs, item.PortForwardID)
				continue
			}
			fail(w, err, 500)
			return
		}
		if forward.SourceServerID != server.ID {
			fail(w, errors.New("port forward does not belong to this agent"), 403)
			return
		}
		if item.UploadBytes > 0 || item.DownloadBytes > 0 {
			validItems = append(validItems, item)
		}
	}

	applied, err := s.store.RecordPortForwardTrafficReport(r.Context(), server.ID, req.ReportID, req.SampledAt, validItems)
	if err != nil {
		fail(w, err, 500)
		return
	}
	if applied && len(validItems) > 0 && s.realtime != nil {
		s.realtime.publish("port_forwards")
	}
	write(w, 200, model.PortForwardTrafficReportResponse{
		OK:          true,
		ReportID:    req.ReportID,
		Applied:     applied,
		RejectedIDs: rejectedIDs,
	})
}
