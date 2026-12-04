package controller

import (
	"context"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func TestSteadyStateRuntimeSecurityAndDSCPShadowsSkipSQL(t *testing.T) {
	ctx := context.Background()
	db, srv, server, _, _ := hotPathFixture(t)

	now := time.Now().UTC()
	secReport := &model.RuntimeSecurityReport{
		Revision:    0,
		DesiredMode: "standard",
		ActualMode:  "standard",
		State:       "standard",
		CheckedAt:   now,
	}
	srv.recordRuntimeSecurity(ctx, server, secReport)

	stmtsBefore := db.SQLStatementCount()
	srv.recordRuntimeSecurity(ctx, server, secReport)
	if delta := db.SQLStatementCount() - stmtsBefore; delta != 0 {
		t.Fatalf("steady-state recordRuntimeSecurity ran %d SQL statements, want 0", delta)
	}

	dscpReport := &model.ProxyDSCPReport{
		Revision: 0,
		Enabled:  false,
		Value:    46,
		State:    "disabled",
	}
	srv.reconcileProxyDSCP(ctx, server, dscpReport)

	stmtsBefore = db.SQLStatementCount()
	srv.reconcileProxyDSCP(ctx, server, dscpReport)
	if delta := db.SQLStatementCount() - stmtsBefore; delta != 0 {
		t.Fatalf("steady-state reconcileProxyDSCP ran %d SQL statements, want 0", delta)
	}

	// Updating desired DSCP policy bumps SettingsRevision and invalidates the shadow.
	enable := true
	if _, err := db.SetServerProxyDSCP(ctx, *server, &enable, false); err != nil {
		t.Fatal(err)
	}
	stmtsBefore = db.SQLStatementCount()
	srv.reconcileProxyDSCP(ctx, server, dscpReport)
	if delta := db.SQLStatementCount() - stmtsBefore; delta == 0 {
		t.Fatal("reconcileProxyDSCP shadow was not invalidated after SetServerProxyDSCP")
	}
}

func TestAgentLinkRateLimiterEnforcesInMemoryWithoutSQL(t *testing.T) {
	db, srv, _, _, _ := hotPathFixture(t)

	writesBefore := db.SQLCoreWriteOpCount()
	for i := 0; i < 3; i++ {
		if !srv.allowRateRaw("stealth-test:1", 3, time.Minute) {
			t.Fatalf("call %d should be allowed", i+1)
		}
	}
	if srv.allowRateRaw("stealth-test:1", 3, time.Minute) {
		t.Fatal("4th call inside window should be rejected")
	}
	if delta := db.SQLCoreWriteOpCount() - writesBefore; delta != 0 {
		t.Fatalf("allowRateRaw executed %d SQL writes, want 0", delta)
	}
}
