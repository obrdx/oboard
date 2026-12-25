package model

import (
	"errors"
	"math"
	"strings"
)

const (
	DefaultBillingCurrency = "CNY"
	MaxBillingPrice        = 10_000_000.0
)

// DefaultBillingExchangeRatesToCNY provides built-in offline reference rates
// (units of CNY per 1 unit of foreign currency) when the operator has not
// configured custom overrides.
var DefaultBillingExchangeRatesToCNY = map[string]float64{
	"CNY": 1.0,
	"USD": 7.25,
	"EUR": 7.85,
	"HKD": 0.93,
	"GBP": 9.20,
	"JPY": 0.048,
	"SGD": 5.40,
	"TWD": 0.225,
	"CAD": 5.25,
	"AUD": 4.75,
	"KRW": 0.0052,
}

// NormalizeBillingCurrency validates and normalizes an ISO-4217 3-letter
// uppercase currency code. An empty string defaults to CNY.
func NormalizeBillingCurrency(raw string) (string, error) {
	trimmed := strings.ToUpper(strings.TrimSpace(raw))
	if trimmed == "" {
		return DefaultBillingCurrency, nil
	}
	if len(trimmed) != 3 {
		return "", errors.New("billing_currency 必须为 3 位大写货币代码（例如 CNY、USD、EUR）")
	}
	for i := 0; i < 3; i++ {
		if trimmed[i] < 'A' || trimmed[i] > 'Z' {
			return "", errors.New("billing_currency 必须为 3 位大写货币代码（例如 CNY、USD、EUR）")
		}
	}
	return trimmed, nil
}

// NormalizeBillingPrice validates a nullable instance price and rounds it to
// 2 decimal places. Nil means unset; 0 means free.
func NormalizeBillingPrice(value *float64) (*float64, error) {
	if value == nil {
		return nil, nil
	}
	v := *value
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil, errors.New("billing_price 必须为有效数字")
	}
	if v < 0 || v > MaxBillingPrice {
		return nil, errors.New("billing_price 必须在 0 到 10000000 之间")
	}
	rounded := math.Round(v*100) / 100
	if rounded == 0 {
		rounded = 0
	}
	return &rounded, nil
}

// BillingPriceToCents converts a normalized nullable price into nullable minor
// units (cents) for exact integer storage in SQLite.
func BillingPriceToCents(value *float64) *int64 {
	if value == nil {
		return nil
	}
	cents := int64(math.Round(*value * 100))
	return &cents
}

// BillingPriceFromCents converts nullable minor units from SQLite into a
// nullable decimal amount.
func BillingPriceFromCents(cents *int64) *float64 {
	if cents == nil {
		return nil
	}
	v := float64(*cents) / 100
	return &v
}

// RenewalCycleMonths returns the calendar month count for a recurring server
// renewal cycle, or 0 for one-time billing.
func RenewalCycleMonths(cycle ServerRenewalCycle) int {
	switch cycle {
	case ServerRenewalCycleQuarterly:
		return 3
	case ServerRenewalCycleSemiannual:
		return 6
	case ServerRenewalCycleAnnual:
		return 12
	case ServerRenewalCycleOneTime:
		return 0
	default:
		return 1
	}
}

// IsOneTimeRenewalCycle reports whether the cycle represents a one-time payment.
func IsOneTimeRenewalCycle(cycle ServerRenewalCycle) bool {
	return cycle == ServerRenewalCycleOneTime
}
