package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/model"
)

const (
	settingServerExpiryNotifyLeadDays = "server_expiry_notify_lead_days"
	settingServerExpiryNotifyTime     = "server_expiry_notify_time"
	defaultServerExpiryNotifyTime     = "00:00"
	serverExpiryAutoRenewGraceDays    = 3
	serverExpiryMaxExtendDays         = 3650
	serverExpiryMaxExtendMonths       = 120
)

// serverExpiryExtension is either a calendar-month extension (same day of
// month, clamped to the month end) or a natural-day extension, never both.
type serverExpiryExtension struct {
	Days   int `json:"days,omitempty"`
	Months int `json:"months,omitempty"`
}

func (e serverExpiryExtension) validate() error {
	switch {
	case e.Days != 0 && e.Months != 0:
		return errors.New("days and months are mutually exclusive")
	case e.Months != 0:
		if e.Months < 1 || e.Months > serverExpiryMaxExtendMonths {
			return errors.New("months must be between 1 and 120")
		}
	case e.Days < 1 || e.Days > serverExpiryMaxExtendDays:
		return errors.New("months must be between 1 and 120, or days between 1 and 3650")
	}
	return nil
}

func (e serverExpiryExtension) apply(base time.Time) time.Time {
	if e.Months > 0 {
		return addMonthsClamped(base, e.Months)
	}
	return base.AddDate(0, 0, e.Days)
}

func (e serverExpiryExtension) result(serverID int64, next time.Time) map[string]any {
	out := map[string]any{"server_id": serverID, "expires_at": next.Format(time.RFC3339Nano)}
	if e.Months > 0 {
		out["months"] = e.Months
	} else {
		out["days"] = e.Days
	}
	return out
}

var defaultServerExpiryNotifyLeadDays = []int{7, 3}

func normalizeServerRenewalCycle(cycle model.ServerRenewalCycle) model.ServerRenewalCycle {
	switch cycle {
	case model.ServerRenewalCycleMonthly, model.ServerRenewalCycleQuarterly, model.ServerRenewalCycleSemiannual, model.ServerRenewalCycleAnnual, model.ServerRenewalCycleOneTime:
		return cycle
	default:
		return model.ServerRenewalCycleMonthly
	}
}

func normalizeExpiryNotifyLeadDays(values []int) ([]int, error) {
	if len(values) != 2 {
		return nil, errors.New("server_expiry_notify_lead_days must contain two values")
	}
	for _, value := range values {
		if value < 1 || value > 365 {
			return nil, errors.New("server_expiry_notify_lead_days must be between 1 and 365")
		}
	}
	if values[0] < values[1] {
		return nil, errors.New("server_expiry_notify_lead_days first value must be at least the daily reminder start")
	}
	return []int{values[0], values[1]}, nil
}

func parseExpiryNotifyLeadDays(raw string) ([]int, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("expiry notify lead days are not configured")
	}
	var values []int
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil, err
	}
	return normalizeExpiryNotifyLeadDays(values)
}

func normalizeExpiryNotifyTime(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	parsed, err := time.Parse("15:04", value)
	if err != nil {
		return "", errors.New("server_expiry_notify_time must be in HH:mm format")
	}
	return parsed.Format("15:04"), nil
}

func expiryNotifySettings(settings map[string]string) ([]int, string) {
	leadDays, err := parseExpiryNotifyLeadDays(settings[settingServerExpiryNotifyLeadDays])
	if err != nil {
		leadDays = append([]int(nil), defaultServerExpiryNotifyLeadDays...)
	}
	notifyTime := defaultServerExpiryNotifyTime
	if normalized, err := normalizeExpiryNotifyTime(settings[settingServerExpiryNotifyTime]); err == nil {
		notifyTime = normalized
	}
	return leadDays, notifyTime
}

func startOfDay(value time.Time) time.Time {
	year, month, day := value.Date()
	return time.Date(year, month, day, 0, 0, 0, 0, value.Location())
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func addMonthsClamped(value time.Time, months int) time.Time {
	year, month, day := value.Date()
	targetMonth := int(month) + months
	year += (targetMonth - 1) / 12
	month = time.Month((targetMonth-1)%12 + 1)
	if day > daysInMonth(year, month) {
		day = daysInMonth(year, month)
	}
	return time.Date(year, month, day, 0, 0, 0, 0, value.Location())
}

func formatServerExpiryStatus(remaining int) string {
	switch {
	case remaining > 0:
		return fmt.Sprintf("还剩 %d 天", remaining)
	case remaining == 0:
		return "今天到期"
	default:
		return fmt.Sprintf("已过期 %d 天", -remaining)
	}
}

func serverExpiryExtensionDates(current *time.Time, extension serverExpiryExtension, loc *time.Location, now time.Time) (string, time.Time) {
	base := startOfDay(now.In(loc))
	previous := "未设置"
	if current != nil {
		base = startOfDay(current.In(loc))
		previous = base.Format("2006-01-02")
	}
	return previous, extension.apply(base)
}

func calendarDaysBetween(from, to time.Time) int {
	fy, fm, fd := from.Date()
	ty, tm, td := to.Date()
	fromUTC := time.Date(fy, fm, fd, 0, 0, 0, 0, time.UTC)
	toUTC := time.Date(ty, tm, td, 0, 0, 0, 0, time.UTC)
	return int(toUTC.Sub(fromUTC) / (24 * time.Hour))
}

func nextRenewalDate(expiry time.Time, cycle model.ServerRenewalCycle, loc *time.Location, today time.Time) time.Time {
	months := 1
	switch normalizeServerRenewalCycle(cycle) {
	case model.ServerRenewalCycleQuarterly:
		months = 3
	case model.ServerRenewalCycleSemiannual:
		months = 6
	case model.ServerRenewalCycleAnnual:
		months = 12
	}
	anchor := startOfDay(expiry.In(loc))
	for i := 1; i <= 120; i++ {
		next := addMonthsClamped(anchor, months*i)
		if !next.Before(today) {
			return next
		}
	}
	return addMonthsClamped(anchor, months*121)
}

func (s *Server) checkServerExpiry(ctx context.Context) {
	s.checkServerExpiryAt(ctx, time.Now().UTC())
}

func (s *Server) checkServerExpiryAt(ctx context.Context, now time.Time) {
	doneTick := s.trackWorkerTick("server_expiry")
	defer doneTick()
	settings := s.runtimeSettings(ctx)
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		log.Printf("list servers for server expiry: %v", err)
		return
	}
	s.runServerAutoRenewalsWithServers(ctx, settings, servers, now)
	s.scheduleServerExpiryNotificationsWithServers(ctx, settings, servers, now)
}

func (s *Server) runServerAutoRenewalsWithServers(ctx context.Context, settings map[string]string, servers []model.Server, now time.Time) {
	loc := trafficLocation(settings)
	today := startOfDay(now.In(loc))
	for i := range servers {
		server := &servers[i]
		if !server.AutoRenewEnabled || server.ExpiryLongTerm || server.ExpiresAt == nil || server.RenewalCycle == model.ServerRenewalCycleOneTime {
			continue
		}
		expiry := startOfDay(server.ExpiresAt.In(loc))
		due := expiry.AddDate(0, 0, serverExpiryAutoRenewGraceDays)
		if today.Before(due) {
			continue
		}
		next := nextRenewalDate(expiry, server.RenewalCycle, loc, today)
		if next.Equal(expiry) {
			continue
		}
		if err := s.store.MarkServerAutoRenewed(ctx, server.ID, next, now); err != nil {
			log.Printf("auto renew server %d: %v", server.ID, err)
			continue
		}
		renewedAt := now
		server.ExpiresAt = &next
		server.LastAutoRenewedAt = &renewedAt
		_ = s.store.AddAudit(ctx, model.AuditLog{
			Action: "renew",
			Target: "server",
			Detail: fmt.Sprintf("%d:auto:%s", server.ID, next.Format(time.RFC3339Nano)),
			IP:     "controller",
		})
		log.Printf("server %d auto renewed from %s to %s", server.ID, expiry.Format(time.RFC3339Nano), next.Format(time.RFC3339Nano))
		if s.realtime != nil {
			s.realtime.publishServerPatch(realtimeServerPatch{
				ServerID: server.ID,
				Fields: map[string]any{
					"expires_at":           next,
					"last_auto_renewed_at": now,
				},
			})
		}
	}
}

func (s *Server) scheduleServerExpiryNotifications(ctx context.Context, settings map[string]string, now time.Time) {
	leadDays, notifyTime := expiryNotifySettings(settings)
	if len(leadDays) != 2 {
		return
	}
	loc := trafficLocation(settings)
	if now.In(loc).Format("15:04") < notifyTime {
		return
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		log.Printf("list servers for expiry notifications: %v", err)
		return
	}
	s.scheduleServerExpiryNotificationsWithServers(ctx, settings, servers, now)
}

func (s *Server) scheduleServerExpiryNotificationsWithServers(ctx context.Context, settings map[string]string, servers []model.Server, now time.Time) {
	leadDays, notifyTime := expiryNotifySettings(settings)
	if len(leadDays) != 2 {
		return
	}
	loc := trafficLocation(settings)
	nowLocal := now.In(loc)
	if nowLocal.Format("15:04") < notifyTime {
		return
	}
	today := startOfDay(nowLocal)
	for _, server := range servers {
		if !server.ExpiryNotifyEnabled || server.ExpiresAt == nil {
			continue
		}
		expiry := startOfDay(server.ExpiresAt.In(loc))
		remaining := calendarDaysBetween(today, expiry)
		shouldSend := remaining == leadDays[0] || (remaining >= 0 && remaining <= leadDays[1])
		if !shouldSend {
			continue
		}
		status := formatServerExpiryStatus(remaining)
		dateKey := today.Format("2006-01-02")
		key := fmt.Sprintf("server:%d:expiry:%s:%d", server.ID, dateKey, remaining)
		s.enqueueNotificationEvent(ctx, notificationEvent{
			Name:    notificationServerExpiry,
			Key:     key,
			Context: notificationContext{ServerID: server.ID},
			Data: map[string]string{
				"ServerName":    server.Name,
				"ServerID":      strconv.FormatInt(server.ID, 10),
				"ExpiresAt":     expiry.Format("2006-01-02"),
				"RemainingDays": strconv.Itoa(remaining),
				"Status":        status,
				"Time":          nowLocal.Format("2006-01-02 15:04:05 MST"),
			},
		})
	}
}

func (s *Server) extendServerExpiry(ctx context.Context, serverID int64, extension serverExpiryExtension) (*model.Server, time.Time, error) {
	if err := extension.validate(); err != nil {
		return nil, time.Time{}, err
	}
	current, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return nil, time.Time{}, err
	}
	if current.ExpiryLongTerm {
		return nil, time.Time{}, errors.New("该服务器已设为长期有效，无需延长到期日期")
	}
	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	loc := trafficLocation(settings)
	base := startOfDay(time.Now().In(loc))
	if current.ExpiresAt != nil {
		base = startOfDay(current.ExpiresAt.In(loc))
	}
	next := extension.apply(base)
	if err := s.store.ExtendServerExpiry(ctx, serverID, next); err != nil {
		return nil, time.Time{}, err
	}
	updated, err := s.store.GetServer(ctx, serverID)
	if err != nil {
		return nil, time.Time{}, err
	}
	return updated, next, nil
}

func (s *Server) extendServerExpiryHandler(w http.ResponseWriter, r *http.Request, serverID int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	var request serverExpiryExtension
	if !decode(w, r, &request) {
		return
	}
	updated, next, err := s.extendServerExpiry(r.Context(), serverID, request)
	if err != nil {
		fail(w, err, http.StatusBadRequest)
		return
	}
	auditReq(s, r, "extend_expiry", "server", fmt.Sprint(serverID))
	items := []model.Server{*updated}
	_ = s.store.AttachServerMonitoringDisplays(r.Context(), items)
	s.annotateOneServerDeliveryStatus(r.Context(), &items[0])
	s.attachAgentHealth(r.Context(), items)
	updated = &items[0]
	response := request.result(serverID, next)
	response["server"] = updated
	write(w, http.StatusOK, response)
}

type serverExtendExpiryOperation struct {
	ServerID int64 `json:"server_id"`
	serverExpiryExtension
}

func decodeServerExtendExpiryOperation(input json.RawMessage) (serverExtendExpiryOperation, error) {
	var request serverExtendExpiryOperation
	if err := strictAutomationInput(input, &request); err != nil {
		return request, err
	}
	if request.ServerID <= 0 {
		return request, errors.New("positive server_id is required")
	}
	if err := request.validate(); err != nil {
		return request, err
	}
	return request, nil
}

func (s *Server) registerServerExpiryOperation() {
	s.automation.RegisterValidator("servers.extend_expiry", func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		request, err := decodeServerExtendExpiryOperation(input)
		if err != nil {
			return nil, err
		}
		if !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server_id is required")
		}
		if _, err := s.store.GetServer(ctx, request.ServerID); err != nil {
			return nil, err
		}
		preview := request.result(request.ServerID, time.Time{})
		delete(preview, "expires_at")
		return preview, nil
	})
	s.automation.RegisterRevisionResolver("servers.extend_expiry", func(ctx context.Context, principal application.Principal, input json.RawMessage) (map[string]string, error) {
		request, err := decodeServerExtendExpiryOperation(input)
		if err != nil || !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server_id is required")
		}
		server, err := s.store.GetServer(ctx, request.ServerID)
		if err != nil {
			return nil, err
		}
		return map[string]string{"server:" + strconv.FormatInt(server.ID, 10): server.UpdatedAt.UTC().Format(time.RFC3339Nano)}, nil
	})
	s.automation.Register("servers.extend_expiry", func(ctx context.Context, principal application.Principal, input json.RawMessage) (any, error) {
		request, err := decodeServerExtendExpiryOperation(input)
		if err != nil {
			return nil, err
		}
		if !principal.AllowsInt64("server_ids", request.ServerID) {
			return nil, errors.New("authorized server_id is required")
		}
		_, next, err := s.extendServerExpiry(ctx, request.ServerID, request.serverExpiryExtension)
		if err != nil {
			return nil, err
		}
		return request.result(request.ServerID, next), nil
	})
}
