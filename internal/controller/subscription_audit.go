package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
	"github.com/OboardProject/oboard/internal/store"
)

type auditSettingsState struct {
	Enabled      bool
	Subscription bool
	Connection   bool
	Action       model.AuditAction
}

func (s *Server) auditSettingsState(ctx context.Context) auditSettingsState {
	state := auditSettingsState{Enabled: false, Subscription: true, Connection: true, Action: model.AuditActionWarn}
	settings := s.runtimeSettings(ctx)
	state.Enabled = settingBool(settings, settingAuditEnabled, false)
	state.Subscription = settingBool(settings, settingSubscriptionAuditEnabled, true)
	state.Connection = settingBool(settings, settingConnectionAuditEnabled, true)
	return state
}

func (s *Server) subscriptionAuditEnabled(ctx context.Context) bool {
	state := s.auditSettingsState(ctx)
	return state.Enabled && state.Subscription
}

func (s *Server) connectionAuditEnabled(ctx context.Context) bool {
	state := s.auditSettingsState(ctx)
	return state.Enabled && state.Connection
}

func (s *Server) effectiveConnectionAuditEnabled(ctx context.Context, server *model.Server) bool {
	return server != nil && server.ConnectionAuditEnabled && s.connectionAuditEnabled(ctx)
}

func (s *Server) auditPolicy(ctx context.Context) model.AuditPolicy {
	policy := store.DefaultAuditPolicy()
	settings := s.runtimeSettings(ctx)
	raw := strings.TrimSpace(settings[settingAuditPolicy])
	if raw == "" {
		return policy
	}
	var saved model.AuditPolicy
	if json.Unmarshal([]byte(raw), &saved) == nil && store.ValidateAuditPolicy(saved) == nil {
		return saved
	}
	return policy
}

func (s *Server) newSubscriptionPullAudit(r *http.Request, userID int64, resolution core.SubscriptionFormatResolution, profileID *int64, ageEncrypted bool) model.SubscriptionPullAudit {
	client := resolution.Match
	if client.ClientName == "" {
		client = core.DetectSubscriptionClient(r.UserAgent())
	}
	item := model.SubscriptionPullAudit{
		UserID: userID, SourceIP: clientIP(r), UserAgent: sanitizeSubscriptionUserAgent(r.UserAgent()),
		ClientName: client.ClientName, RequestedFormat: string(resolution.Requested), Format: string(resolution.Resolved),
		AutoDetected: resolution.Auto, ProfileID: profileID,
		AgeEncrypted: ageEncrypted, RequestedAt: time.Now().UTC(),
	}
	if s.geoIP != nil && connectionAuditPublicIP(item.SourceIP) {
		if geo, err := s.geoIP.Lookup(item.SourceIP); err == nil {
			item.SourceCountryCode = geo.CountryCode
			item.SourceCountry = geo.Country
			item.SourceProvince = geo.Province
			item.SourceCity = geo.City
			item.SourceISP = geo.ISP
			item.GeoDatabaseRevision = geo.Revision
		}
	}
	return item
}

func (s *Server) subscriptionAuditRouteID(event model.SubscriptionPullAudit) string {
	return s.auditRouteID(event.SourceIP, event.SourceCountryCode, event.SourceISP)
}

func (s *Server) auditRouteID(sourceIP, countryCode, networkName string) string {
	address, err := netip.ParseAddr(normalizedIP(sourceIP))
	if err != nil || !address.IsValid() {
		return ""
	}
	address = address.Unmap()
	prefixBits := 56
	if address.Is4() {
		prefixBits = 24
	}
	prefix := netip.PrefixFrom(address, prefixBits).Masked().String()
	country := strings.ToUpper(strings.TrimSpace(countryCode))
	if country == "" {
		country = "ZZ"
	}
	network := strings.ToLower(strings.TrimSpace(networkName))
	if network == "" {
		network = "unknown"
	}
	hash := security.HashAPISecret(s.sessionSecret, "subscription-route-v1\x00"+network+"\x00"+country+"\x00"+prefix)
	return "route_" + hash[:32]
}

func subscriptionETagMatches(raw, current string) bool {
	current = strings.TrimPrefix(strings.TrimSpace(current), "W/")
	if current == "" {
		return false
	}
	for _, candidate := range strings.Split(raw, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" {
			return true
		}
		if strings.TrimPrefix(candidate, "W/") == current {
			return true
		}
	}
	return false
}

func connectionAuditPublicIP(raw string) bool {
	ip, err := netip.ParseAddr(normalizedIP(raw))
	return err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

func sanitizeSubscriptionUserAgent(raw string) string {
	raw = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, raw))
	runes := []rune(raw)
	if len(runes) > 512 {
		raw = string(runes[:512])
	}
	return raw
}

func (s *Server) recordRejectedSubscriptionPull(r *http.Request, userID int64, resolution core.SubscriptionFormatResolution, profileID *int64, ageEncrypted bool, reason string) {
	if !s.subscriptionAuditEnabled(r.Context()) {
		return
	}
	event := s.newSubscriptionPullAudit(r, userID, resolution, profileID, ageEncrypted)
	event.Outcome = "rejected_invalid_request"
	event.Reason = boundedSubscriptionAuditReason(reason)
	token := strings.TrimPrefix(r.URL.Path, "/api/v1/subscriptions/")
	add := s.store.AddRejectedSubscriptionPullAudit
	if _, custom := isSubscriptionCustomCredential(r); custom {
		add = s.store.AddRejectedCustomSubscriptionPullAudit
	}
	if add(r.Context(), token, event) == nil {
		s.publishRealtime("audit", "subscriptions", "user_overview")
		s.maybeNotifySubscriptionAbnormal(r.Context(), userID)
	}
}

func boundedSubscriptionAuditReason(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 240 {
		value = string(runes[:240])
	}
	return value
}

func (s *Server) subscriptionAuditOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	retiredAuditRiskEndpoint(w)
}

func (s *Server) subscriptionAuditOverviewData(ctx context.Context, windowHours int) (model.SubscriptionAuditOverview, error) {
	return model.SubscriptionAuditOverview{}, errors.New("legacy subscription scoring retired; use persisted account audit snapshots")
}

func (s *Server) subscriptionAuditUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/audit/subscriptions/users/")
	userID, err := strconv.ParseInt(strings.Trim(path, "/"), 10, 64)
	if err != nil || userID <= 0 {
		fail(w, errors.New("invalid subscription audit user id"), http.StatusBadRequest)
		return
	}
	retiredAuditRiskEndpoint(w)
}

func (s *Server) combinedAuditOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	retiredAuditRiskEndpoint(w)
}

func (s *Server) resumeUserSubscriptionAccess(w http.ResponseWriter, r *http.Request, userID int64) {
	if r.Method != http.MethodPost {
		method(w)
		return
	}
	claims, ok := r.Context().Value(claimsKey).(security.TokenClaims)
	if !ok || claims.Subject <= 0 || userID <= 0 {
		fail(w, errors.New("invalid administrator session"), http.StatusUnauthorized)
		return
	}
	state, err := s.store.ResumeSubscriptionAccess(r.Context(), userID, claims.Subject)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, sql.ErrNoRows) {
			status = http.StatusNotFound
		}
		fail(w, err, status)
		return
	}
	auditReq(s, r, "resume", "subscription-access", strconv.FormatInt(userID, 10))
	user, _ := s.store.GetUser(r.Context(), userID)
	write(w, http.StatusOK, map[string]any{"subscription_access": state, "user": user})
}

// dashboardConnectionAudit returns the elevated connection-audit risk count for
// the dashboard. The full overview runs per-user risk evaluation and is
// expensive, so the count is served from a short stale-while-revalidate cache:
// a fresh value returns immediately, a stale value returns instantly with a
// `stale` flag, and a cold Controller never blocks the first dashboard request.
// A single background refresh (single-flight, bounded by its own timeout
// context) repopulates the cache, and the realtime bus notifies the UI when the
// count changes so the badge revalidates without polling. When connection
// audit is disabled the count is always zero and no risk evaluation runs.
func (s *Server) dashboardConnectionAudit(ctx context.Context) (map[string]any, error) {
	const windowHours = 24
	if !s.connectionAuditEnabled(ctx) {
		return map[string]any{"window_hours": windowHours, "elevated_risk_count": 0}, nil
	}
	now := time.Now()
	s.connectionAuditCacheMu.Lock()
	startBackground := false
	stale := true
	ready := s.connectionAuditCacheValid
	if ready && now.Sub(s.connectionAuditCacheAt) < dashboardAuditCacheTTL {
		stale = false
	}
	if stale && !s.connectionAuditComputing {
		s.connectionAuditComputing = true
		startBackground = true
	}
	count := s.connectionAuditCacheCount
	s.connectionAuditCacheMu.Unlock()
	if startBackground {
		go s.refreshDashboardConnectionAudit()
	}
	out := map[string]any{"window_hours": windowHours, "elevated_risk_count": count}
	if !ready {
		out["ready"] = false
	}
	if stale {
		out["stale"] = true
	}
	return out, nil
}

// dashboardAuditCacheTTL is how long a computed dashboard risk count is served
// before the next request revalidates it in the background.
const dashboardAuditCacheTTL = 45 * time.Second

// dashboardAuditRefreshTimeout bounds one background overview run so the
// goroutine cannot outlive a Controller shutdown by more than a refresh.
const dashboardAuditRefreshTimeout = 12 * time.Second

// refreshDashboardConnectionAudit recomputes the cached elevated risk count in
// the background. It never uses an HTTP request context, is single-flight
// through connectionAuditComputing, keeps the previous value on failure, and
// publishes a realtime audit invalidation only when the count actually moved.
func (s *Server) refreshDashboardConnectionAudit() {
	ctx, cancel := context.WithTimeout(context.Background(), dashboardAuditRefreshTimeout)
	defer cancel()
	count, err := s.pendingAccountAuditEventCount(ctx)
	if err != nil {
		s.connectionAuditCacheMu.Lock()
		s.connectionAuditComputing = false
		s.connectionAuditCacheMu.Unlock()
		log.Printf("dashboard connection audit refresh failed: %v", err)
		return
	}
	s.connectionAuditCacheMu.Lock()
	changed := !s.connectionAuditCacheValid || s.connectionAuditCacheCount != count
	s.connectionAuditCacheAt = time.Now()
	s.connectionAuditCacheCount = count
	s.connectionAuditCacheValid = true
	s.connectionAuditComputing = false
	s.connectionAuditCacheMu.Unlock()
	if changed {
		s.publishRealtime("audit")
	}
}

func (s *Server) invalidateConnectionAuditCache() {
	s.connectionAuditCacheMu.Lock()
	defer s.connectionAuditCacheMu.Unlock()
	s.connectionAuditCacheValid = false
}
