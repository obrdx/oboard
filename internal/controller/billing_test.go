package controller

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/automation"
	"github.com/OboardProject/oboard/internal/model"
)

func ptrFloat64(v float64) *float64 { return &v }

func TestBuildBillingSummaryCalculationsAndForecast(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, loc)
	expSoon := time.Date(2026, 12, 31, 0, 0, 0, 0, loc)      // 11 days remaining
	expQuarter := time.Date(2027, 1, 31, 0, 0, 0, 0, loc)    // 42 days remaining
	expAnnual := time.Date(2027, 3, 15, 0, 0, 0, 0, loc)     // annual
	expOverdueAuto := time.Date(2026, 12, 15, 0, 0, 0, 0, loc)

	servers := []model.Server{
		{
			ID: 1, Name: "hk-1", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "HK",
			BillingPrice: ptrFloat64(30), BillingCurrency: "CNY", RenewalCycle: model.ServerRenewalCycleMonthly,
			AutoRenewEnabled: true, ExpiresAt: &expSoon,
		},
		{
			ID: 2, Name: "us-1", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "US",
			BillingPrice: ptrFloat64(15), BillingCurrency: "USD", RenewalCycle: model.ServerRenewalCycleQuarterly,
			AutoRenewEnabled: true, ExpiresAt: &expQuarter,
		},
		{
			ID: 3, Name: "jp-1", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "JP",
			BillingPrice: ptrFloat64(120), BillingCurrency: "CNY", RenewalCycle: model.ServerRenewalCycleAnnual,
			AutoRenewEnabled: false, ExpiresAt: &expAnnual,
		},
		{
			ID: 4, Name: "free-oracle", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "SG",
			BillingPrice: ptrFloat64(0), BillingCurrency: "USD", RenewalCycle: model.ServerRenewalCycleMonthly,
		},
		{
			ID: 5, Name: "unpriced", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "DE",
			BillingPrice: nil, BillingCurrency: "CNY", RenewalCycle: model.ServerRenewalCycleMonthly,
		},
		{
			ID: 6, Name: "overdue-auto", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "HK",
			BillingPrice: ptrFloat64(20), BillingCurrency: "CNY", RenewalCycle: model.ServerRenewalCycleMonthly,
			AutoRenewEnabled: true, ExpiresAt: &expOverdueAuto,
		},
	}

	rates := map[string]float64{"CNY": 1.0, "USD": 7.0}
	summary := BuildBillingSummary(servers, "CNY", rates, map[string]float64{"USD": 7.0}, now, loc)

	if summary.TotalServers != 6 || summary.PricedServers != 5 || summary.UnpricedServers != 1 || summary.FreeServers != 1 {
		t.Fatalf("counts = total:%d priced:%d unpriced:%d free:%d", summary.TotalServers, summary.PricedServers, summary.UnpricedServers, summary.FreeServers)
	}
	// Monthly totals in CNY:
	// hk-1: 30/1 = 30
	// us-1: 15*7/3 = 35
	// jp-1: 120/12 = 10
	// free-oracle: 0
	// overdue-auto: 20/1 = 20
	// total monthly = 95.00, annual = 1140.00
	if summary.Totals.Monthly != 95 {
		t.Fatalf("monthly total = %.2f, want 95.00", summary.Totals.Monthly)
	}
	if summary.Totals.Quarterly != 285 || summary.Totals.Semiannual != 570 || summary.Totals.Annual != 1140 {
		t.Fatalf("totals = %+v", summary.Totals)
	}
	if len(summary.MonthlyForecast) != 12 {
		t.Fatalf("forecast len = %d, want 12", len(summary.MonthlyForecast))
	}
	// 2026-12 should have hk-1 (30).
	if summary.MonthlyForecast[0].Month != "2026-12" || summary.MonthlyForecast[0].TotalAmount != 30 {
		t.Fatalf("2026-12 forecast = %+v, want total 30", summary.MonthlyForecast[0])
	}
	// 2027-01 should have hk-1 (30 on 2027-01-31) + us-1 (105 on 2027-01-31) + overdue-auto (20 on 2027-01-15) = 155.
	if summary.MonthlyForecast[1].Month != "2027-01" || summary.MonthlyForecast[1].TotalAmount != 155 {
		t.Fatalf("2027-01 forecast = %+v, want total 155", summary.MonthlyForecast[1])
	}
	// 2027-02 should clamp hk-1 Jan 31 -> Feb 28 (30) + overdue-auto (20) = 50.
	if summary.MonthlyForecast[2].Month != "2027-02" || summary.MonthlyForecast[2].TotalAmount != 50 {
		t.Fatalf("2027-02 forecast = %+v, want total 50", summary.MonthlyForecast[2])
	}
	// Upcoming 30 days: overdue-auto (-5 days, 20) + hk-1 (+11 days, 30) = 50.
	if summary.Upcoming30DaysCount != 2 || summary.Upcoming30DaysTotal != 50 {
		t.Fatalf("upcoming = count:%d total:%.2f, want 2 / 50", summary.Upcoming30DaysCount, summary.Upcoming30DaysTotal)
	}
	if !summary.UpcomingRenewals[0].Overdue || summary.UpcomingRenewals[0].ServerID != 6 {
		t.Fatalf("first upcoming renewal = %+v, want overdue server 6", summary.UpcomingRenewals[0])
	}
	// Currency preview conversion into USD: 95 / 7 = 13.57
	usdSummary := BuildBillingSummary(servers, "USD", rates, map[string]float64{"USD": 7.0}, now, loc)
	if math.Abs(usdSummary.Totals.Monthly-13.57) > 0.01 {
		t.Fatalf("USD monthly = %.2f, want ~13.57", usdSummary.Totals.Monthly)
	}
}

func TestBillingRESTSettingsAndMCPRoundTrip(t *testing.T) {
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	ctx := context.Background()

	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	// Create priced server via UI REST endpoint.
	created := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":             "tokyo-price",
		"renewal_cycle":    "annual",
		"billing_price":    120.5,
		"billing_currency": "usd",
		"expires_at":       "2027-06-01T00:00:00Z",
	}, http.StatusCreated)["server"].(map[string]any)
	if created["billing_price"] != 120.5 || created["billing_currency"] != "USD" {
		t.Fatalf("created server billing = %v / %v", created["billing_price"], created["billing_currency"])
	}
	serverID := int64(created["id"].(float64))

	// Update custom exchange rate and display currency via settings.
	request(t, h, http.MethodPost, "/api/v1/ui/settings", token, map[string]any{
		"billing_display_currency": "CNY",
		"billing_exchange_rates":   map[string]any{"USD": 7.2},
	}, http.StatusOK)

	// Query billing summary via UI endpoint and page-data.
	summaryRes := request(t, h, http.MethodGet, "/api/v1/ui/billing/summary", token, nil, http.StatusOK)
	billing := summaryRes["billing"].(map[string]any)
	totals := billing["totals"].(map[string]any)
	// 120.5 * 7.2 / 12 = 72.30
	if totals["monthly"] != 72.3 {
		t.Fatalf("summary monthly = %v, want 72.3", totals["monthly"])
	}

	pageRes := request(t, h, http.MethodGet, "/api/v1/ui/page-data?page=billing", token, nil, http.StatusOK)
	if pageRes["billing"] == nil {
		t.Fatalf("page-data?page=billing missing billing payload")
	}

	// Clear price via PATCH.
	patched := request(t, h, http.MethodPatch, "/api/v1/ui/servers/1", token, map[string]any{
		"clear_billing_price": true,
	}, http.StatusOK)["server"].(map[string]any)
	if _, hasPrice := patched["billing_price"]; hasPrice {
		t.Fatalf("expected cleared billing_price to be omitted, got %v", patched["billing_price"])
	}

	// MCP round-trip: servers.update + billing.summary + servers.get schema check.
	adminUser, err := db.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	principal := userAutomationPrincipal(t, db, adminUser.ID)
	updatePayload, _ := json.Marshal(map[string]any{
		"server_id": serverID,
		"changes": map[string]any{
			"billing_price":    49.9,
			"billing_currency": "CNY",
			"renewal_cycle":    "monthly",
		},
	})
	applyAutomationChangeset(t, srv, principal, "set-price-mcp", automation.OperationRequest{Capability: "servers.update", Input: updatePayload})

	dto, err := srv.application.GetServer(ctx, principal, serverID)
	if err != nil {
		t.Fatal(err)
	}
	if dto.BillingPrice == nil || *dto.BillingPrice != 49.9 || dto.BillingCurrency != "CNY" {
		t.Fatalf("DTO billing = %v / %q", dto.BillingPrice, dto.BillingCurrency)
	}
	assertCapabilityOutputSchema(t, srv, "servers.get", dto)

	mcpSummary, err := srv.queryManagementCapability(ctx, principal, "billing.summary", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("billing.summary MCP query failed: %v", err)
	}
	typedSummary, ok := mcpSummary.(BillingSummary)
	if !ok || typedSummary.Totals.Monthly != 49.9 {
		t.Fatalf("MCP billing.summary = %#v, want monthly 49.9", mcpSummary)
	}

	// Scoped principal cannot see unauthorized servers in billing.summary.
	scopedPrincipal := application.Principal{
		ID:             "sa-scoped",
		Role:           model.RoleOperator,
		Scopes:         []string{"servers:read"},
		ResourceFilter: json.RawMessage(`{"server_ids":[999]}`),
	}
	scopedSummary, err := srv.queryManagementCapability(ctx, scopedPrincipal, "billing.summary", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("scoped billing.summary failed: %v", err)
	}
	if scoped := scopedSummary.(BillingSummary); scoped.TotalServers != 0 || scoped.Totals.Monthly != 0 {
		t.Fatalf("scoped summary leaked unauthorized servers: %+v", scoped)
	}
}

func TestOneTimeBillingCycleAmortizationValidationAndAutoRenewGuard(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, loc)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, loc)
	end := time.Date(2028, 1, 1, 0, 0, 0, 0, loc) // 730 days (2 * 365)

	servers := []model.Server{
		{
			ID: 1, Name: "promo-2y", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "JP",
			BillingPrice: ptrFloat64(720), BillingCurrency: "CNY", RenewalCycle: model.ServerRenewalCycleOneTime,
			AutoRenewEnabled: false, ServiceStartAt: &start, ExpiresAt: &end,
		},
		{
			ID: 2, Name: "lifetime-buyout", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "US",
			BillingPrice: ptrFloat64(100), BillingCurrency: "USD", RenewalCycle: model.ServerRenewalCycleOneTime,
			AutoRenewEnabled: false,
		},
	}

	rates := map[string]float64{"CNY": 1.0, "USD": 7.0}
	summary := BuildBillingSummary(servers, "CNY", rates, map[string]float64{"USD": 7.0}, now, loc)

	if summary.OneTimeCount != 2 || summary.OneTimeUnamortizedCount != 1 {
		t.Fatalf("one-time counts = count:%d unamortized:%d, want 2 / 1", summary.OneTimeCount, summary.OneTimeUnamortizedCount)
	}
	if summary.OneTimeTotal != 1420 {
		t.Fatalf("one_time_total = %.2f, want 1420.00", summary.OneTimeTotal)
	}
	// promo-2y: 720 CNY / 730 days * 365 / 12 = 30.00 CNY/month, 360.00 CNY/year.
	if summary.Totals.Monthly != 30 || summary.Totals.Annual != 360 {
		t.Fatalf("amortized totals = %+v, want monthly=30 annual=360", summary.Totals)
	}
	// One-time servers must not generate recurring forecast or upcoming renewals or forecast_excluded_count.
	if summary.ForecastExcludedCount != 0 || summary.Upcoming30DaysCount != 0 {
		t.Fatalf("one-time should not enter recurring forecast/upcoming: excluded=%d upcoming=%d", summary.ForecastExcludedCount, summary.Upcoming30DaysCount)
	}
	for _, bucket := range summary.MonthlyForecast {
		if bucket.TotalAmount != 0 || bucket.ServerCount != 0 {
			t.Fatalf("unexpected recurring forecast for one_time server: %+v", bucket)
		}
	}
	if len(summary.ByServer) != 2 || !summary.ByServer[0].Amortized || summary.ByServer[0].TermDays != 730 {
		t.Fatalf("by_server[0] = %+v, want amortized=true term_days=730", summary.ByServer[0])
	}
	if summary.ByServer[1].Amortized || summary.ByServer[1].TermDays != 0 {
		t.Fatalf("by_server[1] = %+v, want amortized=false term_days=0", summary.ByServer[1])
	}

	// REST + auto-renew validation tests.
	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	// Reject one_time with auto_renew_enabled=true.
	request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":               "bad-auto-onetime",
		"renewal_cycle":      "one_time",
		"auto_renew_enabled": true,
	}, http.StatusBadRequest)

	// Reject one_time with expires_at <= service_start_at.
	request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":             "bad-range-onetime",
		"renewal_cycle":    "one_time",
		"service_start_at": "2027-01-01T00:00:00Z",
		"expires_at":       "2026-06-01T00:00:00Z",
	}, http.StatusBadRequest)

	// Create valid one_time server (omitting auto_renew_enabled automatically turns it off).
	created := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":             "good-onetime",
		"renewal_cycle":    "one_time",
		"service_start_at": "2026-01-01T00:00:00Z",
		"expires_at":       "2028-01-01T00:00:00Z",
		"billing_price":    720,
		"billing_currency": "CNY",
	}, http.StatusCreated)["server"].(map[string]any)
	if created["renewal_cycle"] != "one_time" || created["auto_renew_enabled"] != false {
		t.Fatalf("created one_time server = %v / auto=%v", created["renewal_cycle"], created["auto_renew_enabled"])
	}

	// Auto-renewal runner must never advance a one_time server even if forced in DB.
	past := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	srv.runServerAutoRenewalsWithServers(context.Background(), map[string]string{}, []model.Server{{
		ID: int64(created["id"].(float64)), Name: "good-onetime", AutoRenewEnabled: true, RenewalCycle: model.ServerRenewalCycleOneTime, ExpiresAt: &past,
	}}, now)
	after, err := db.GetServer(context.Background(), int64(created["id"].(float64)))
	if err != nil {
		t.Fatal(err)
	}
	if after.LastAutoRenewedAt != nil {
		t.Fatalf("one_time server should never auto-renew, got last_auto_renewed_at=%v", after.LastAutoRenewedAt)
	}
}

func TestExpiryLongTermValidationBillingAndExtendGuard(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, loc)
	servers := []model.Server{
		{
			ID: 1, Name: "aws-elastic", Status: model.ServerOnline, RegionMode: "manual", RegionCode: "US",
			BillingPrice: ptrFloat64(10), BillingCurrency: "USD", RenewalCycle: model.ServerRenewalCycleMonthly,
			ExpiryLongTerm: true, AutoRenewEnabled: false,
		},
	}
	summary := BuildBillingSummary(servers, "CNY", map[string]float64{"CNY": 1, "USD": 7}, map[string]float64{"USD": 7}, now, loc)
	if summary.LongTermCount != 1 || summary.ForecastExcludedCount != 0 || summary.Totals.Monthly != 70 {
		t.Fatalf("long-term billing summary = long_term:%d excluded:%d monthly:%.2f", summary.LongTermCount, summary.ForecastExcludedCount, summary.Totals.Monthly)
	}
	if !summary.ByServer[0].ExpiryLongTerm {
		t.Fatalf("by_server[0].ExpiryLongTerm = false, want true")
	}

	db := openControllerAutomationTestStore(t)
	srv := newTestServer(db, "test-secret", "")
	h := srv.Handler()
	request(t, h, http.MethodPost, "/api/v1/ui/auth/bootstrap", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusCreated)
	login := request(t, h, http.MethodPost, "/api/v1/ui/auth/login", "", map[string]any{"username": "admin", "password": "very-secure-password"}, http.StatusOK)
	token := login["token"].(string)

	// Reject long_term combined with expires_at or auto_renew_enabled=true.
	request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":             "bad-lt-date",
		"expiry_long_term": true,
		"expires_at":       "2027-01-01T00:00:00Z",
	}, http.StatusBadRequest)
	request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":               "bad-lt-auto",
		"expiry_long_term":   true,
		"auto_renew_enabled": true,
	}, http.StatusBadRequest)

	// Create valid long-term elastic server.
	created := request(t, h, http.MethodPost, "/api/v1/ui/servers", token, map[string]any{
		"name":             "elastic-node",
		"expiry_long_term": true,
		"billing_price":    50,
		"billing_currency": "CNY",
		"renewal_cycle":    "monthly",
	}, http.StatusCreated)["server"].(map[string]any)
	if created["expiry_long_term"] != true || created["auto_renew_enabled"] != false {
		t.Fatalf("created long-term = %v / auto=%v", created["expiry_long_term"], created["auto_renew_enabled"])
	}
	if _, hasExpiry := created["expires_at"]; hasExpiry {
		t.Fatalf("long-term server should not have expires_at, got %v", created["expires_at"])
	}

	// Extending expiry on a long-term server is rejected.
	request(t, h, http.MethodPost, "/api/v1/ui/servers/1/extend-expiry", token, map[string]any{"months": 1}, http.StatusBadRequest)

	// Switching to a concrete expires_at automatically clears expiry_long_term.
	patched := request(t, h, http.MethodPatch, "/api/v1/ui/servers/1", token, map[string]any{
		"expires_at": "2027-06-01T00:00:00Z",
	}, http.StatusOK)["server"].(map[string]any)
	if patched["expiry_long_term"] != false || patched["expires_at"] == nil {
		t.Fatalf("switched from long-term to dated = %v / %v", patched["expiry_long_term"], patched["expires_at"])
	}
}
