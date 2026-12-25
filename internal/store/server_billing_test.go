package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/OboardProject/oboard/internal/model"
)

func TestServerBillingColumnsMigrateFromPreviousSchema(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "server-billing.sqlite")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	server := &model.Server{Name: "billing-node", AgentID: "billing-agent", AgentTokenHash: "billing-token", Status: model.ServerOnline}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"billing_price_cents", "billing_currency", "expiry_long_term"} {
		if _, err := raw.Exec(`alter table server_telemetry drop column ` + column); err != nil {
			t.Fatalf("drop %s: %v", column, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(path)
	if err != nil {
		t.Fatalf("open with previous billing schema: %v", err)
	}
	defer s.Close()
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	if err := s.CheckHealth(ctx); err != nil {
		t.Fatalf("health check after migration: %v", err)
	}

	stored, err := s.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.BillingPrice != nil {
		t.Fatalf("migrated BillingPrice = %v, want nil", *stored.BillingPrice)
	}
	if stored.BillingCurrency != model.DefaultBillingCurrency {
		t.Fatalf("migrated BillingCurrency = %q, want %q", stored.BillingCurrency, model.DefaultBillingCurrency)
	}
	if stored.ExpiryLongTerm {
		t.Fatalf("migrated ExpiryLongTerm = true, want false")
	}
}

func TestServerBillingPriceRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	price := 29.95
	server := &model.Server{
		Name:            "priced-node",
		AgentID:         "priced-agent",
		AgentTokenHash:  "priced-token",
		Status:          model.ServerOnline,
		RenewalCycle:    model.ServerRenewalCycleQuarterly,
		BillingPrice:    &price,
		BillingCurrency: "USD",
	}
	if err := s.CreateServer(ctx, server); err != nil {
		t.Fatal(err)
	}
	stored, err := s.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.BillingPrice == nil || *stored.BillingPrice != 29.95 || stored.BillingCurrency != "USD" {
		t.Fatalf("created billing = %v %q, want 29.95 USD", stored.BillingPrice, stored.BillingCurrency)
	}

	// Update to free (0.0) and verify it is distinct from unset (nil).
	zero := 0.0
	stored.BillingPrice = &zero
	stored.BillingCurrency = "CNY"
	if err := s.UpdateServer(ctx, stored); err != nil {
		t.Fatal(err)
	}
	freeServer, err := s.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if freeServer.BillingPrice == nil || *freeServer.BillingPrice != 0 || freeServer.BillingCurrency != "CNY" {
		t.Fatalf("free billing = %v %q, want 0 CNY", freeServer.BillingPrice, freeServer.BillingCurrency)
	}

	// Clear price back to nil.
	freeServer.BillingPrice = nil
	if err := s.UpdateServer(ctx, freeServer); err != nil {
		t.Fatal(err)
	}
	cleared, err := s.GetServer(ctx, server.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.BillingPrice != nil {
		t.Fatalf("cleared billing = %v, want nil", *cleared.BillingPrice)
	}
}
