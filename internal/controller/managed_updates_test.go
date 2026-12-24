package controller

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
	"github.com/OboardProject/oboard/internal/version"
)

func TestAutomaticUpdateAllowedAtUsesControllerTimezone(t *testing.T) {
	settings := map[string]string{
		updateWindowEnabledSetting:   "true",
		updateWindowStartHourSetting: "3",
		updateWindowEndHourSetting:   "7",
		"traffic_timezone":           "Asia/Shanghai",
	}
	if !automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 19, 0, 0, 0, time.UTC)) {
		t.Fatal("03:00 in the Controller timezone should be inside the update window")
	}
	if automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 23, 0, 0, 0, time.UTC)) {
		t.Fatal("07:00 in the Controller timezone should be outside the update window")
	}
	settings[updateWindowStartHourSetting], settings[updateWindowEndHourSetting] = "22", "4"
	if !automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 15, 0, 0, 0, time.UTC)) {
		t.Fatal("a cross-midnight update window should include 23:00")
	}
}

func TestAutomaticUpdateAllowedAtDefaultsUnsetTimezoneToAsiaShanghai(t *testing.T) {
	settings := map[string]string{
		updateWindowEnabledSetting:   "true",
		updateWindowStartHourSetting: "3",
		updateWindowEndHourSetting:   "7",
	}
	// 19:00 UTC is 03:00 Asia/Shanghai: must be allowed.
	if !automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 19, 0, 0, 0, time.UTC)) {
		t.Fatal("03:00 Asia/Shanghai should be inside 03:00-07:00 when traffic_timezone is unset")
	}
	// 22:59 UTC is 06:59 Asia/Shanghai: must be allowed.
	if !automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 22, 59, 0, 0, time.UTC)) {
		t.Fatal("06:59 Asia/Shanghai should be inside 03:00-07:00 when traffic_timezone is unset")
	}
	// 23:00 UTC is 07:00 Asia/Shanghai: must be outside.
	if automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 23, 0, 0, 0, time.UTC)) {
		t.Fatal("07:00 Asia/Shanghai should be outside 03:00-07:00 when traffic_timezone is unset")
	}
	// 03:00 UTC is 11:00 Asia/Shanghai: must NOT be allowed (regression against time.LoadLocation("") returning UTC).
	if automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("03:00 UTC (11:00 Asia/Shanghai) must be outside 03:00-07:00 when traffic_timezone is unset")
	}
	// 06:30 UTC is 14:30 Asia/Shanghai: must NOT be allowed.
	if automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 6, 30, 0, 0, time.UTC)) {
		t.Fatal("06:30 UTC (14:30 Asia/Shanghai) must be outside 03:00-07:00 when traffic_timezone is unset")
	}
	// Invalid timezone falls back to Asia/Shanghai without panicking.
	settings["traffic_timezone"] = "Invalid/Timezone"
	if !automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 19, 0, 0, 0, time.UTC)) {
		t.Fatal("invalid traffic_timezone should fall back to Asia/Shanghai")
	}
	if automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("invalid traffic_timezone should not fall back to UTC")
	}
	// Explicit UTC is still honored when configured.
	settings["traffic_timezone"] = "UTC"
	if !automaticUpdateAllowedAt(settings, time.Date(2026, 8, 10, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("explicit UTC traffic_timezone should allow 03:00 UTC")
	}
}

func TestScheduledManagedUpdatesQueueOutdatedTargetsOnce(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	server := &model.Server{Name: "node", Status: model.ServerOnline, AgentID: "agent-1", AgentBuild: "20260101000000"}
	if err := db.CreateServer(context.Background(), server); err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().Add(time.Hour)
	relay := &model.SubscriptionRelay{Name: "relay", PublicURL: "https://relay.example", Status: "pending", EnrollmentHash: "enroll", EnrollmentExpiresAt: &expiresAt}
	if err := db.CreateSubscriptionRelay(context.Background(), relay); err != nil {
		t.Fatal(err)
	}
	relay, err = db.ClaimSubscriptionRelayEnrollment(context.Background(), "enroll", "token", "secret")
	if err != nil {
		t.Fatal(err)
	}
	relay.Status, relay.Build = "online", "20260101000000"
	if err := db.UpdateSubscriptionRelayHeartbeat(context.Background(), relay); err != nil {
		t.Fatal(err)
	}
	oldAgentBuild, oldControllerBuild := version.AgentBuild, version.Build
	version.AgentBuild, version.Build = "20260811030000", "20260811030000"
	t.Cleanup(func() { version.AgentBuild, version.Build = oldAgentBuild, oldControllerBuild })
	if err := db.SetSettings(context.Background(), map[string]string{agentAutoUpdateSetting: "true", subscriptionRelayAutoUpdateSetting: "true"}); err != nil {
		t.Fatal(err)
	}
	s := newAgentLinkTestServer(db, "test-secret", "")
	if err := db.SetSetting(context.Background(), "controller_url", "https://controller.example"); err != nil {
		t.Fatal(err)
	}
	s.agentUpdates.Fill(context.Background(), false)
	s.agentUpdates.fillRelayUpdates(context.Background())
	s.agentUpdates.Fill(context.Background(), false)
	s.agentUpdates.fillRelayUpdates(context.Background())
	tasks, err := db.ListTasksByServer(context.Background(), server.ID, 10)
	if err != nil || len(tasks) != 1 || tasks[0].Type != model.AgentTaskTypeUpdateAgent {
		t.Fatalf("Agent update tasks = %#v, err = %v", tasks, err)
	}
	var payload model.UpdateAgentTaskPayload
	if err := json.Unmarshal([]byte(tasks[0].PayloadJSON), &payload); err != nil || payload.Source != "panel" || payload.ExpectedBuild != version.AgentBuild {
		t.Fatalf("managed update must use Controller resource selection and pinned Agent build: %#v, %v", payload, err)
	}
	updatedRelay, err := db.GetSubscriptionRelay(context.Background(), relay.ID)
	if err != nil || updatedRelay.UpdateRequestedAt == nil || updatedRelay.UpdateTargetBuild != version.Build {
		t.Fatalf("relay update = %#v, err = %v", updatedRelay, err)
	}
}
