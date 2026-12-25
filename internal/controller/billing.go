package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/model"
)

const (
	settingBillingDisplayCurrency = "billing_display_currency"
	settingBillingExchangeRates   = "billing_exchange_rates"
)

type BillingTotals struct {
	Daily      float64 `json:"daily"`
	Monthly    float64 `json:"monthly"`
	Quarterly  float64 `json:"quarterly"`
	Semiannual float64 `json:"semiannual"`
	Annual     float64 `json:"annual"`
}

type BillingCurrencyBreakdown struct {
	Currency              string  `json:"currency"`
	ServerCount           int     `json:"server_count"`
	MonthlyTotal          float64 `json:"monthly_total"`
	AnnualTotal           float64 `json:"annual_total"`
	ConvertedMonthlyTotal float64 `json:"converted_monthly_total"`
	SharePercent          float64 `json:"share_percent"`
	RateMissing           bool    `json:"rate_missing,omitempty"`
}

type BillingCycleBreakdown struct {
	Cycle                 model.ServerRenewalCycle `json:"cycle"`
	ServerCount           int                      `json:"server_count"`
	ConvertedMonthlyTotal float64                  `json:"converted_monthly_total"`
	ConvertedAnnualTotal  float64                  `json:"converted_annual_total"`
	SharePercent          float64                  `json:"share_percent"`
}

type BillingRegionBreakdown struct {
	RegionCode            string  `json:"region_code"`
	ServerCount           int     `json:"server_count"`
	ConvertedMonthlyTotal float64 `json:"converted_monthly_total"`
	ConvertedAnnualTotal  float64 `json:"converted_annual_total"`
	SharePercent          float64 `json:"share_percent"`
}

type BillingServerItem struct {
	ServerID         int64                    `json:"server_id"`
	Name             string                   `json:"name"`
	Status           model.ServerStatus       `json:"status"`
	RegionCode       string                   `json:"region_code"`
	BillingPrice     *float64                 `json:"billing_price,omitempty"`
	BillingCurrency  string                   `json:"billing_currency"`
	RenewalCycle     model.ServerRenewalCycle `json:"renewal_cycle"`
	AutoRenewEnabled bool                     `json:"auto_renew_enabled"`
	ServiceStartAt   *time.Time               `json:"service_start_at,omitempty"`
	ExpiresAt        *time.Time               `json:"expires_at,omitempty"`
	ExpiryLongTerm   bool                     `json:"expiry_long_term,omitempty"`
	TermDays         int                      `json:"term_days,omitempty"`
	Amortized        bool                     `json:"amortized,omitempty"`
	MonthlyOriginal  float64                  `json:"monthly_original"`
	ConvertedPrice   float64                  `json:"converted_price"`
	ConvertedMonthly float64                  `json:"converted_monthly"`
	ConvertedAnnual  float64                  `json:"converted_annual"`
	SharePercent     float64                  `json:"share_percent"`
	RateMissing      bool                     `json:"rate_missing,omitempty"`
}

type BillingForecastItem struct {
	ServerID         int64                    `json:"server_id"`
	Name             string                   `json:"name"`
	RegionCode       string                   `json:"region_code"`
	DueDate          string                   `json:"due_date"`
	BillingPrice     float64                  `json:"billing_price"`
	BillingCurrency  string                   `json:"billing_currency"`
	ConvertedAmount  float64                  `json:"converted_amount"`
	RenewalCycle     model.ServerRenewalCycle `json:"renewal_cycle"`
	AutoRenewEnabled bool                     `json:"auto_renew_enabled"`
}

type BillingMonthForecast struct {
	Month       string                `json:"month"`
	TotalAmount float64               `json:"total_amount"`
	ServerCount int                   `json:"server_count"`
	Items       []BillingForecastItem `json:"items"`
}

type BillingUpcomingRenewal struct {
	ServerID         int64                    `json:"server_id"`
	Name             string                   `json:"name"`
	RegionCode       string                   `json:"region_code"`
	ExpiresAt        time.Time                `json:"expires_at"`
	DaysRemaining    int                      `json:"days_remaining"`
	Overdue          bool                     `json:"overdue"`
	BillingPrice     float64                  `json:"billing_price"`
	BillingCurrency  string                   `json:"billing_currency"`
	ConvertedAmount  float64                  `json:"converted_amount"`
	RenewalCycle     model.ServerRenewalCycle `json:"renewal_cycle"`
	AutoRenewEnabled bool                     `json:"auto_renew_enabled"`
	RateMissing      bool                     `json:"rate_missing,omitempty"`
}

type BillingSummary struct {
	DisplayCurrency       string                     `json:"display_currency"`
	EffectiveRates        map[string]float64         `json:"effective_rates"`
	CustomRates           map[string]float64         `json:"custom_rates"`
	MissingCurrencies     []string                   `json:"missing_currencies"`
	TotalServers          int                        `json:"total_servers"`
	PricedServers         int                        `json:"priced_servers"`
	UnpricedServers       int                        `json:"unpriced_servers"`
	FreeServers             int                        `json:"free_servers"`
	UnconvertedServers      int                        `json:"unconverted_servers"`
	OneTimeCount            int                        `json:"one_time_count"`
	OneTimeTotal            float64                    `json:"one_time_total"`
	OneTimeUnamortizedCount int                        `json:"one_time_unamortized_count"`
	LongTermCount           int                        `json:"long_term_count"`
	ForecastExcludedCount   int                        `json:"forecast_excluded_count"`
	Totals                BillingTotals              `json:"totals"`
	Upcoming30DaysTotal   float64                    `json:"upcoming_30d_total"`
	Upcoming30DaysCount   int                        `json:"upcoming_30d_count"`
	ByCurrency            []BillingCurrencyBreakdown `json:"by_currency"`
	ByCycle               []BillingCycleBreakdown    `json:"by_cycle"`
	ByRegion              []BillingRegionBreakdown   `json:"by_region"`
	ByServer              []BillingServerItem        `json:"by_server"`
	MonthlyForecast       []BillingMonthForecast     `json:"monthly_forecast"`
	UpcomingRenewals      []BillingUpcomingRenewal   `json:"upcoming_renewals"`
}

func roundMoney2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	r := math.Round(v*100) / 100
	if r == 0 {
		return 0
	}
	return r
}

func roundPercent1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	r := math.Round(v*10) / 10
	if r == 0 {
		return 0
	}
	return r
}

func normalizeBillingExchangeRates(raw map[string]float64) (map[string]float64, error) {
	out := map[string]float64{}
	for code, rate := range raw {
		normalized, err := model.NormalizeBillingCurrency(code)
		if err != nil {
			return nil, fmt.Errorf("billing_exchange_rates[%q]: %w", code, err)
		}
		if normalized == model.DefaultBillingCurrency {
			continue
		}
		if math.IsNaN(rate) || math.IsInf(rate, 0) || rate <= 0 || rate > 1_000_000 {
			return nil, fmt.Errorf("billing_exchange_rates[%s] 必须大于 0 且不超过 1000000", normalized)
		}
		out[normalized] = math.Round(rate*1000000) / 1000000
	}
	return out, nil
}

func billingSettingsFromMap(items map[string]string) (string, map[string]float64, map[string]float64) {
	displayCurrency := model.DefaultBillingCurrency
	if raw := strings.TrimSpace(items[settingBillingDisplayCurrency]); raw != "" {
		if normalized, err := model.NormalizeBillingCurrency(raw); err == nil {
			displayCurrency = normalized
		}
	}
	customRates := map[string]float64{}
	if raw := strings.TrimSpace(items[settingBillingExchangeRates]); raw != "" {
		var parsed map[string]float64
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			if normalized, err := normalizeBillingExchangeRates(parsed); err == nil {
				customRates = normalized
			}
		}
	}
	effectiveRates := make(map[string]float64, len(model.DefaultBillingExchangeRatesToCNY)+len(customRates))
	for code, rate := range model.DefaultBillingExchangeRatesToCNY {
		effectiveRates[code] = rate
	}
	for code, rate := range customRates {
		effectiveRates[code] = rate
	}
	effectiveRates[model.DefaultBillingCurrency] = 1.0
	return displayCurrency, effectiveRates, customRates
}

func convertBillingAmount(amount float64, fromCurrency, toCurrency string, ratesToCNY map[string]float64) (float64, bool) {
	if fromCurrency == toCurrency {
		return amount, true
	}
	fromRate := ratesToCNY[fromCurrency]
	toRate := ratesToCNY[toCurrency]
	if fromRate <= 0 || toRate <= 0 {
		return 0, false
	}
	return amount * fromRate / toRate, true
}

func effectiveServerRegionCode(server model.Server) string {
	code := strings.ToUpper(strings.TrimSpace(server.DetectedRegionCode))
	if strings.EqualFold(strings.TrimSpace(server.RegionMode), "manual") {
		if manual := strings.ToUpper(strings.TrimSpace(server.RegionCode)); manual != "" {
			code = manual
		}
	} else if code == "" {
		code = strings.ToUpper(strings.TrimSpace(server.RegionCode))
	}
	return code
}

func addCalendarMonthsWithAnchorDay(year int, month time.Month, anchorDay int, deltaMonths int, loc *time.Location) time.Time {
	totalMonths := int(month-1) + deltaMonths
	targetYear := year + totalMonths/12
	rem := totalMonths % 12
	if rem < 0 {
		rem += 12
		targetYear--
	}
	targetMonth := time.Month(rem + 1)
	lastDay := time.Date(targetYear, targetMonth+1, 0, 0, 0, 0, 0, loc).Day()
	day := anchorDay
	if day > lastDay {
		day = lastDay
	}
	if day < 1 {
		day = 1
	}
	return time.Date(targetYear, targetMonth, day, 0, 0, 0, 0, loc)
}

func BuildBillingSummary(servers []model.Server, displayCurrency string, effectiveRates, customRates map[string]float64, now time.Time, loc *time.Location) BillingSummary {
	if loc == nil {
		loc = time.UTC
	}
	normalizedDisplay, err := model.NormalizeBillingCurrency(displayCurrency)
	if err != nil {
		normalizedDisplay = model.DefaultBillingCurrency
	}
	nowLocal := now.In(loc)
	today := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 0, loc)
	windowEnd := time.Date(nowLocal.Year(), nowLocal.Month()+12, 1, 0, 0, 0, 0, loc)

	summary := BillingSummary{
		DisplayCurrency:   normalizedDisplay,
		EffectiveRates:    effectiveRates,
		CustomRates:       customRates,
		MissingCurrencies: []string{},
		TotalServers:      len(servers),
		ByCurrency:        []BillingCurrencyBreakdown{},
		ByCycle:           []BillingCycleBreakdown{},
		ByRegion:          []BillingRegionBreakdown{},
		ByServer:          make([]BillingServerItem, 0, len(servers)),
		MonthlyForecast:   make([]BillingMonthForecast, 0, 12),
		UpcomingRenewals:  []BillingUpcomingRenewal{},
	}

	forecastBuckets := make([]BillingMonthForecast, 12)
	forecastIndex := make(map[string]int, 12)
	for i := 0; i < 12; i++ {
		monthTime := time.Date(nowLocal.Year(), nowLocal.Month()+time.Month(i), 1, 0, 0, 0, 0, loc)
		key := monthTime.Format("2006-01")
		forecastBuckets[i] = BillingMonthForecast{
			Month: key,
			Items: []BillingForecastItem{},
		}
		forecastIndex[key] = i
	}

	type currencyAcc struct {
		count            int
		monthlyOriginal  float64
		annualOriginal   float64
		convertedMonthly float64
		rateMissing      bool
	}
	type cycleAcc struct {
		count            int
		convertedMonthly float64
	}
	type regionAcc struct {
		count            int
		convertedMonthly float64
	}

	currencyMap := map[string]*currencyAcc{}
	cycleMap := map[model.ServerRenewalCycle]*cycleAcc{}
	regionMap := map[string]*regionAcc{}
	missingCurrencySet := map[string]struct{}{}

	var totalMonthlyConverted float64

	for _, srv := range servers {
		cycle := normalizeServerRenewalCycle(srv.RenewalCycle)
		currency, cerr := model.NormalizeBillingCurrency(srv.BillingCurrency)
		if cerr != nil {
			currency = model.DefaultBillingCurrency
		}
		region := effectiveServerRegionCode(srv)

		item := BillingServerItem{
			ServerID:         srv.ID,
			Name:             srv.Name,
			Status:           srv.Status,
			RegionCode:       region,
			BillingCurrency:  currency,
			RenewalCycle:     cycle,
			AutoRenewEnabled: srv.AutoRenewEnabled,
			ServiceStartAt:   srv.ServiceStartAt,
			ExpiresAt:        srv.ExpiresAt,
			ExpiryLongTerm:   srv.ExpiryLongTerm,
		}

		if srv.BillingPrice == nil {
			summary.UnpricedServers++
			summary.ByServer = append(summary.ByServer, item)
			continue
		}

		price := roundMoney2(*srv.BillingPrice)
		priceCopy := price
		item.BillingPrice = &priceCopy
		summary.PricedServers++
		if price == 0 {
			summary.FreeServers++
		}

		isOneTime := model.IsOneTimeRenewalCycle(cycle)
		var termDays int
		if isOneTime && srv.ServiceStartAt != nil && srv.ExpiresAt != nil {
			startDate := startOfDay(srv.ServiceStartAt.In(loc))
			expDate := startOfDay(srv.ExpiresAt.In(loc))
			if days := calendarDaysBetween(startDate, expDate); days > 0 {
				termDays = days
			}
		}

		var monthlyOrig, annualOrig float64
		if isOneTime {
			summary.OneTimeCount++
			if termDays > 0 {
				item.TermDays = termDays
				item.Amortized = true
				dailyOrig := price / float64(termDays)
				annualOrig = dailyOrig * 365
				monthlyOrig = annualOrig / 12
			} else if price > 0 {
				summary.OneTimeUnamortizedCount++
			}
		} else {
			months := float64(model.RenewalCycleMonths(cycle))
			monthlyOrig = price / months
			annualOrig = monthlyOrig * 12
		}
		item.MonthlyOriginal = roundMoney2(monthlyOrig)

		convertedPrice, ok := convertBillingAmount(price, currency, normalizedDisplay, effectiveRates)
		if !ok {
			item.RateMissing = true
			summary.UnconvertedServers++
			missingCurrencySet[currency] = struct{}{}
			acc := currencyMap[currency]
			if acc == nil {
				acc = &currencyAcc{}
				currencyMap[currency] = acc
			}
			acc.count++
			acc.monthlyOriginal += monthlyOrig
			acc.annualOriginal += annualOrig
			acc.rateMissing = true
		} else {
			var convertedMonthly float64
			if isOneTime {
				summary.OneTimeTotal += convertedPrice
				if termDays > 0 {
					convertedMonthly = convertedPrice * 365.0 / (float64(termDays) * 12.0)
				}
			} else {
				months := float64(model.RenewalCycleMonths(cycle))
				convertedMonthly = convertedPrice / months
			}
			item.ConvertedPrice = roundMoney2(convertedPrice)
			item.ConvertedMonthly = roundMoney2(convertedMonthly)
			item.ConvertedAnnual = roundMoney2(convertedMonthly * 12)
			totalMonthlyConverted += convertedMonthly

			cAcc := currencyMap[currency]
			if cAcc == nil {
				cAcc = &currencyAcc{}
				currencyMap[currency] = cAcc
			}
			cAcc.count++
			cAcc.monthlyOriginal += monthlyOrig
			cAcc.annualOriginal += annualOrig
			cAcc.convertedMonthly += convertedMonthly

			cyAcc := cycleMap[cycle]
			if cyAcc == nil {
				cyAcc = &cycleAcc{}
				cycleMap[cycle] = cyAcc
			}
			cyAcc.count++
			cyAcc.convertedMonthly += convertedMonthly

			rAcc := regionMap[region]
			if rAcc == nil {
				rAcc = &regionAcc{}
				regionMap[region] = rAcc
			}
			rAcc.count++
			rAcc.convertedMonthly += convertedMonthly
		}

		summary.ByServer = append(summary.ByServer, item)

		// Upcoming renewals and 12-month cashflow projection apply only to
		// recurring cycles (> 0) with concrete expiry dates; one-time and
		// long-term (elastic/pay-as-you-go) instances do not have fixed renewal dates.
		if srv.ExpiryLongTerm {
			summary.LongTermCount++
		} else if price > 0 && !isOneTime {
			if srv.ExpiresAt == nil {
				summary.ForecastExcludedCount++
			} else {
				expLocal := srv.ExpiresAt.In(loc)
				expDate := time.Date(expLocal.Year(), expLocal.Month(), expLocal.Day(), 0, 0, 0, 0, loc)
				daysRemaining := int(math.Round(expDate.Sub(today).Hours() / 24))
				if daysRemaining <= 30 {
					upcoming := BillingUpcomingRenewal{
						ServerID:         srv.ID,
						Name:             srv.Name,
						RegionCode:       region,
						ExpiresAt:        *srv.ExpiresAt,
						DaysRemaining:    daysRemaining,
						Overdue:          daysRemaining < 0,
						BillingPrice:     price,
						BillingCurrency:  currency,
						RenewalCycle:     cycle,
						AutoRenewEnabled: srv.AutoRenewEnabled,
						RateMissing:      !ok,
					}
					if ok {
						upcoming.ConvertedAmount = roundMoney2(convertedPrice)
						summary.Upcoming30DaysTotal += convertedPrice
					}
					summary.UpcomingRenewals = append(summary.UpcomingRenewals, upcoming)
				}

				if ok {
					stepMonths := model.RenewalCycleMonths(cycle)
					anchorYear, anchorMonth, anchorDay := expDate.Year(), expDate.Month(), expDate.Day()
					step := 0
					due := expDate
					if due.Before(today) {
						if srv.AutoRenewEnabled {
							for due.Before(today) && step < 240 {
								step++
								due = addCalendarMonthsWithAnchorDay(anchorYear, anchorMonth, anchorDay, step*stepMonths, loc)
							}
						} else {
							// Overdue non-auto-renew server: do not fabricate future cashflow.
							due = windowEnd
						}
					}
					for !due.Before(today) && due.Before(windowEnd) && step < 240 {
						monthKey := due.Format("2006-01")
						if idx, exists := forecastIndex[monthKey]; exists {
							forecastBuckets[idx].TotalAmount += convertedPrice
							forecastBuckets[idx].ServerCount++
							forecastBuckets[idx].Items = append(forecastBuckets[idx].Items, BillingForecastItem{
								ServerID:         srv.ID,
								Name:             srv.Name,
								RegionCode:       region,
								DueDate:          due.Format("2006-01-02"),
								BillingPrice:     price,
								BillingCurrency:  currency,
								ConvertedAmount:  roundMoney2(convertedPrice),
								RenewalCycle:     cycle,
								AutoRenewEnabled: srv.AutoRenewEnabled,
							})
						}
						step++
						due = addCalendarMonthsWithAnchorDay(anchorYear, anchorMonth, anchorDay, step*stepMonths, loc)
					}
				}
			}
		}
	}

	for code := range missingCurrencySet {
		summary.MissingCurrencies = append(summary.MissingCurrencies, code)
	}
	sort.Strings(summary.MissingCurrencies)

	summary.Totals = BillingTotals{
		Daily:      roundMoney2(totalMonthlyConverted * 12 / 365),
		Monthly:    roundMoney2(totalMonthlyConverted),
		Quarterly:  roundMoney2(totalMonthlyConverted * 3),
		Semiannual: roundMoney2(totalMonthlyConverted * 6),
		Annual:     roundMoney2(totalMonthlyConverted * 12),
	}
	summary.OneTimeTotal = roundMoney2(summary.OneTimeTotal)
	summary.Upcoming30DaysTotal = roundMoney2(summary.Upcoming30DaysTotal)
	summary.Upcoming30DaysCount = len(summary.UpcomingRenewals)

	// Fill server shares & sort by converted monthly spend descending (priced first).
	for i := range summary.ByServer {
		if totalMonthlyConverted > 0 && summary.ByServer[i].BillingPrice != nil && !summary.ByServer[i].RateMissing {
			var rawMonthly float64
			if converted, ok := convertBillingAmount(*summary.ByServer[i].BillingPrice, summary.ByServer[i].BillingCurrency, normalizedDisplay, effectiveRates); ok {
				if model.IsOneTimeRenewalCycle(summary.ByServer[i].RenewalCycle) {
					if summary.ByServer[i].TermDays > 0 {
						rawMonthly = converted * 365.0 / (float64(summary.ByServer[i].TermDays) * 12.0)
					}
				} else {
					rawMonthly = converted / float64(model.RenewalCycleMonths(summary.ByServer[i].RenewalCycle))
				}
			}
			summary.ByServer[i].SharePercent = roundPercent1(rawMonthly / totalMonthlyConverted * 100)
		}
	}
	sort.Slice(summary.ByServer, func(i, j int) bool {
		a, b := summary.ByServer[i], summary.ByServer[j]
		aPriced, bPriced := a.BillingPrice != nil, b.BillingPrice != nil
		if aPriced != bPriced {
			return aPriced
		}
		if a.ConvertedMonthly != b.ConvertedMonthly {
			return a.ConvertedMonthly > b.ConvertedMonthly
		}
		if a.MonthlyOriginal != b.MonthlyOriginal {
			return a.MonthlyOriginal > b.MonthlyOriginal
		}
		return a.ServerID < b.ServerID
	})

	// Breakdown by original currency.
	for code, acc := range currencyMap {
		share := 0.0
		if totalMonthlyConverted > 0 && !acc.rateMissing {
			share = roundPercent1(acc.convertedMonthly / totalMonthlyConverted * 100)
		}
		summary.ByCurrency = append(summary.ByCurrency, BillingCurrencyBreakdown{
			Currency:              code,
			ServerCount:           acc.count,
			MonthlyTotal:          roundMoney2(acc.monthlyOriginal),
			AnnualTotal:           roundMoney2(acc.annualOriginal),
			ConvertedMonthlyTotal: roundMoney2(acc.convertedMonthly),
			SharePercent:          share,
			RateMissing:           acc.rateMissing,
		})
	}
	sort.Slice(summary.ByCurrency, func(i, j int) bool {
		if summary.ByCurrency[i].ConvertedMonthlyTotal != summary.ByCurrency[j].ConvertedMonthlyTotal {
			return summary.ByCurrency[i].ConvertedMonthlyTotal > summary.ByCurrency[j].ConvertedMonthlyTotal
		}
		return summary.ByCurrency[i].Currency < summary.ByCurrency[j].Currency
	})

	// Breakdown by renewal cycle.
	cycleOrder := []model.ServerRenewalCycle{
		model.ServerRenewalCycleMonthly,
		model.ServerRenewalCycleQuarterly,
		model.ServerRenewalCycleSemiannual,
		model.ServerRenewalCycleAnnual,
		model.ServerRenewalCycleOneTime,
	}
	for _, cycle := range cycleOrder {
		acc := cycleMap[cycle]
		if acc == nil || acc.count == 0 {
			continue
		}
		share := 0.0
		if totalMonthlyConverted > 0 {
			share = roundPercent1(acc.convertedMonthly / totalMonthlyConverted * 100)
		}
		summary.ByCycle = append(summary.ByCycle, BillingCycleBreakdown{
			Cycle:                 cycle,
			ServerCount:           acc.count,
			ConvertedMonthlyTotal: roundMoney2(acc.convertedMonthly),
			ConvertedAnnualTotal:  roundMoney2(acc.convertedMonthly * 12),
			SharePercent:          share,
		})
	}

	// Breakdown by region.
	for code, acc := range regionMap {
		share := 0.0
		if totalMonthlyConverted > 0 {
			share = roundPercent1(acc.convertedMonthly / totalMonthlyConverted * 100)
		}
		summary.ByRegion = append(summary.ByRegion, BillingRegionBreakdown{
			RegionCode:            code,
			ServerCount:           acc.count,
			ConvertedMonthlyTotal: roundMoney2(acc.convertedMonthly),
			ConvertedAnnualTotal:  roundMoney2(acc.convertedMonthly * 12),
			SharePercent:          share,
		})
	}
	sort.Slice(summary.ByRegion, func(i, j int) bool {
		if summary.ByRegion[i].ConvertedMonthlyTotal != summary.ByRegion[j].ConvertedMonthlyTotal {
			return summary.ByRegion[i].ConvertedMonthlyTotal > summary.ByRegion[j].ConvertedMonthlyTotal
		}
		return summary.ByRegion[i].RegionCode < summary.ByRegion[j].RegionCode
	})

	// Finalize forecast buckets and sort items within each month.
	for i := range forecastBuckets {
		forecastBuckets[i].TotalAmount = roundMoney2(forecastBuckets[i].TotalAmount)
		sort.Slice(forecastBuckets[i].Items, func(a, b int) bool {
			if forecastBuckets[i].Items[a].DueDate != forecastBuckets[i].Items[b].DueDate {
				return forecastBuckets[i].Items[a].DueDate < forecastBuckets[i].Items[b].DueDate
			}
			return forecastBuckets[i].Items[a].ConvertedAmount > forecastBuckets[i].Items[b].ConvertedAmount
		})
	}
	summary.MonthlyForecast = forecastBuckets

	sort.Slice(summary.UpcomingRenewals, func(i, j int) bool {
		if summary.UpcomingRenewals[i].DaysRemaining != summary.UpcomingRenewals[j].DaysRemaining {
			return summary.UpcomingRenewals[i].DaysRemaining < summary.UpcomingRenewals[j].DaysRemaining
		}
		return summary.UpcomingRenewals[i].ConvertedAmount > summary.UpcomingRenewals[j].ConvertedAmount
	})

	return summary
}

func (s *Server) buildBillingSummaryForPrincipal(ctx context.Context, principal application.Principal, currencyOverride string) (BillingSummary, error) {
	allServers, err := s.store.ListServers(ctx)
	if err != nil {
		return BillingSummary{}, err
	}
	allowed := make([]model.Server, 0, len(allServers))
	for _, srv := range allServers {
		if principal.AllowsInt64("server_ids", srv.ID) {
			allowed = append(allowed, srv)
		}
	}
	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		return BillingSummary{}, err
	}
	displayCurrency, effectiveRates, customRates := billingSettingsFromMap(settings)
	if trimmed := strings.TrimSpace(currencyOverride); trimmed != "" {
		normalized, err := model.NormalizeBillingCurrency(trimmed)
		if err != nil {
			return BillingSummary{}, err
		}
		displayCurrency = normalized
	}
	return BuildBillingSummary(allowed, displayCurrency, effectiveRates, customRates, time.Now(), trafficLocation(settings)), nil
}

func (s *Server) uiBillingSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		method(w)
		return
	}
	user := currentUser(r)
	if user == nil {
		fail(w, errors.New("unauthorized"), http.StatusUnauthorized)
		return
	}
	principal := application.Principal{Role: user.Role, Scopes: []string{"*"}}
	summary, err := s.buildBillingSummaryForPrincipal(r.Context(), principal, r.URL.Query().Get("currency"))
	if err != nil {
		fail(w, err, http.StatusBadRequest)
		return
	}
	write(w, http.StatusOK, map[string]any{"billing": summary})
}

func (s *Server) apiV1BillingSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		v2Error(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "请求方法不受支持")
		return
	}
	principal, _ := apiPrincipal(r)
	if !principal.HasScope("servers:read") {
		v2Error(w, r, http.StatusForbidden, "scope_denied", "缺少 servers:read 权限")
		return
	}
	summary, err := s.buildBillingSummaryForPrincipal(r.Context(), principal, r.URL.Query().Get("currency"))
	if err != nil {
		v2Error(w, r, http.StatusBadRequest, "invalid_currency", err.Error())
		return
	}
	v2Write(w, r, http.StatusOK, summary, nil)
}
