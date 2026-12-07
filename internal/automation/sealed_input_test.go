package automation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/OboardProject/oboard/internal/application"
	"github.com/OboardProject/oboard/internal/capability"
	"github.com/OboardProject/oboard/internal/mcpauth"
	"github.com/OboardProject/oboard/internal/model"
)

func TestSealedInputNeverPersistsThePluginSecret(t *testing.T) {
	ctx := context.Background()
	db := openAutomationTestStore(t)
	stored := &model.APIPrincipal{ID: "oauth_admin", Name: "OAuth", Type: model.APIPrincipalOAuth, Enabled: true, Scopes: []string{"plugins:authorize"}, ResourceFilter: json.RawMessage(`{}`), RateLimitPerMinute: 60, MaxConcurrency: 2}
	if err := db.CreateAPIPrincipal(ctx, stored); err != nil {
		t.Fatal(err)
	}
	principal := application.Principal{ID: stored.ID, Type: stored.Type, Role: model.RoleAdmin, AccessLevel: mcpauth.AccessOperate, Scopes: stored.Scopes, ResourceFilter: stored.ResourceFilter}
	const capabilityName, secret = "plugin_instances.secrets.update", "top-secret-value"
	input := json.RawMessage(`{"instance_id":"7","name":"API_KEY","value":"` + secret + `"}`)

	unsealed := NewService(db, capability.NewCatalog())
	register := func(service *Service, seen *[]string) {
		service.RegisterValidator(capabilityName, func(_ context.Context, _ application.Principal, raw json.RawMessage) (any, error) {
			*seen = append(*seen, string(raw))
			return map[string]bool{"valid": true}, nil
		})
		service.Register(capabilityName, func(_ context.Context, _ application.Principal, raw json.RawMessage) (any, error) {
			*seen = append(*seen, string(raw))
			return map[string]bool{"configured": true}, nil
		})
	}
	var ignored []string
	register(unsealed, &ignored)
	if _, err := unsealed.Create(ctx, principal, CreateRequest{IdempotencyKey: "no-key", Operations: []OperationRequest{{Capability: capabilityName, Input: input}}}); err == nil {
		t.Fatal("a sealed field must be refused when no seal key is configured")
	}

	service := NewService(db, capability.NewCatalog())
	service.SetInputSealKey("test-session-secret")
	allow := func(context.Context, application.Principal, model.AutomationOperation) error { return nil }
	service.SetReplayAuthorizer(allow)
	service.SetResultAuthorizer(allow)
	var seen []string
	register(service, &seen)
	item, err := service.Create(ctx, principal, CreateRequest{IdempotencyKey: "secret-1", Operations: []OperationRequest{{Capability: capabilityName, Input: input}}})
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := db.GetAutomationChangeset(ctx, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(persisted.Operations[0].Input), secret) || !strings.Contains(string(persisted.Operations[0].Input), sealedInputPrefix) {
		t.Fatalf("the stored operation must carry only the sealed value: %s", persisted.Operations[0].Input)
	}
	result, err := service.Validate(ctx, principal, item.ID)
	if err != nil || result.Status != model.ChangesetSucceeded {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if len(seen) < 2 {
		t.Fatalf("validator and handler must both run: %v", seen)
	}
	for _, raw := range seen {
		if !strings.Contains(raw, `"value":"`+secret+`"`) {
			t.Fatalf("the validator and handler must receive the plaintext: %s", raw)
		}
	}
	persisted, _ = db.GetAutomationChangeset(ctx, item.ID)
	encoded, _ := json.Marshal(persisted)
	if strings.Contains(string(encoded), secret) {
		t.Fatalf("the applied changeset must not contain the secret: %s", encoded)
	}
	replay, err := service.Create(ctx, principal, CreateRequest{IdempotencyKey: "secret-1", Operations: []OperationRequest{{Capability: capabilityName, Input: input}}})
	if err != nil || replay.ID != item.ID {
		t.Fatalf("an identical retry must replay the sealed changeset: %+v %v", replay, err)
	}
	changed := json.RawMessage(`{"instance_id":"7","name":"API_KEY","value":"another"}`)
	if _, err := service.Create(ctx, principal, CreateRequest{IdempotencyKey: "secret-1", Operations: []OperationRequest{{Capability: capabilityName, Input: changed}}}); err != ErrIdempotencyConflict {
		t.Fatalf("a different secret under the same key must conflict, got %v", err)
	}
}

func TestSealedInputTelegramBotAndRestrictedReplayOpensInput(t *testing.T) {
	ctx := context.Background()
	db := openAutomationTestStore(t)
	stored := &model.APIPrincipal{
		ID: "sa_tg_restricted", Name: "SA", Type: model.APIPrincipalServiceAccount, Enabled: true,
		Scopes: []string{"settings:write"}, ResourceFilter: json.RawMessage(`{"server_ids":[1]}`),
		RateLimitPerMinute: 60, MaxConcurrency: 2,
	}
	if err := db.CreateAPIPrincipal(ctx, stored); err != nil {
		t.Fatal(err)
	}
	principal := application.Principal{
		ID: stored.ID, Type: stored.Type, Role: model.RoleAdmin,
		Scopes: stored.Scopes, ResourceFilter: stored.ResourceFilter,
	}
	service := NewService(db, capability.NewCatalog())
	service.SetInputSealKey("test-session-secret")
	const capName = "telegram_bot.update"
	const token = "123456:ABC-DEF-secret-bot-token"
	var seenByValidator []string
	service.RegisterValidator(capName, func(_ context.Context, _ application.Principal, raw json.RawMessage) (any, error) {
		seenByValidator = append(seenByValidator, string(raw))
		var payload struct {
			BotToken string `json:"bot_token"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil || payload.BotToken != token {
			t.Errorf("validator did not receive plaintext bot_token: %s", raw)
		}
		return map[string]bool{"valid": true}, nil
	})
	service.Register(capName, func(_ context.Context, _ application.Principal, raw json.RawMessage) (any, error) {
		return map[string]bool{"updated": true}, nil
	})

	req := CreateRequest{
		IdempotencyKey: "tg-replay-1",
		Operations:     []OperationRequest{{Capability: capName, Input: json.RawMessage(`{"enabled":true,"bot_token":"` + token + `"}`)}},
	}
	first, err := service.Create(ctx, principal, req)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := db.GetAutomationChangeset(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(persisted.Operations[0].Input), token) {
		t.Fatalf("telegram bot_token leaked into persisted operation: %s", persisted.Operations[0].Input)
	}
	// Restricted non-OAuth replay must open the sealed input before passing it to validator.
	replayed, err := service.Create(ctx, principal, req)
	if err != nil || replayed.ID != first.ID {
		t.Fatalf("restricted replay failed: replayed=%+v err=%v", replayed, err)
	}
	if len(seenByValidator) != 1 || !strings.Contains(seenByValidator[0], token) {
		t.Fatalf("validator should have received opened plaintext on replay: %v", seenByValidator)
	}

	redacted := service.RedactOperationInput(capName, persisted.Operations[0].Input)
	if strings.Contains(string(redacted), token) || strings.Contains(string(redacted), sealedInputPrefix) || !strings.Contains(string(redacted), redactedInputValue) {
		t.Fatalf("RedactOperationInput did not mask bot_token: %s", redacted)
	}
}

func TestSealedInputNestedPathsAndRedaction(t *testing.T) {
	service := NewService(openAutomationTestStore(t), capability.NewCatalog())
	service.SetInputSealKey("test-session-secret")
	raw := json.RawMessage(`{"user":{"username":"alice","password":"super-secret-password"},"optional":null}`)
	sealed, err := service.sealInput(raw, []string{"user.password", "optional"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "super-secret-password") || !strings.Contains(string(sealed), sealedInputPrefix) {
		t.Fatalf("nested field was not sealed: %s", sealed)
	}
	if !strings.Contains(string(sealed), `"optional":null`) {
		t.Fatalf("null field must remain null: %s", sealed)
	}
	sealed2, err := service.sealInput(raw, []string{"user.password", "optional"})
	if err != nil {
		t.Fatal(err)
	}
	if string(sealedDigestForm(sealed)) != string(sealedDigestForm(sealed2)) {
		t.Fatalf("nested sealed digests differ:\n1=%s\n2=%s", sealedDigestForm(sealed), sealedDigestForm(sealed2))
	}
	opened, err := openInputFields(sealed, []string{"user.password", "optional"}, "test-session-secret")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(opened), `"password":"super-secret-password"`) {
		t.Fatalf("nested field was not opened: %s", opened)
	}
	redacted := RedactInput([]string{"password"}, raw)
	if strings.Contains(string(redacted), "super-secret-password") || !strings.Contains(string(redacted), `"password":"[REDACTED]"`) {
		t.Fatalf("RedactInput did not mask nested password: %s", redacted)
	}
}

func TestApproveRefusesOperatorForAdminOnlyChangeset(t *testing.T) {
	ctx := context.Background()
	db := openAutomationTestStore(t)
	admin := &model.User{Username: "admin", PasswordHash: "unused", Role: model.RoleAdmin, Status: "active", ProxyUUID: "11111111-1111-4111-8111-111111111111", ProxyPassword: "unused"}
	opUser := &model.User{Username: "op", PasswordHash: "unused", Role: model.RoleOperator, Status: "active", ProxyUUID: "22222222-2222-4222-8222-222222222222", ProxyPassword: "unused"}
	if err := db.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateUser(ctx, opUser); err != nil {
		t.Fatal(err)
	}
	service := NewService(db, capability.NewCatalog())
	service.RegisterValidator("settings.update", func(context.Context, application.Principal, json.RawMessage) (any, error) {
		return map[string]bool{"valid": true}, nil
	})
	service.Register("settings.update", func(context.Context, application.Principal, json.RawMessage) (any, error) {
		return map[string]bool{"applied": true}, nil
	})
	adminPrincipal := application.Principal{ID: "user:1", UserID: &admin.ID, Role: model.RoleAdmin, Interactive: true, Scopes: []string{"*"}}
	opPrincipal := application.Principal{ID: "user:2", UserID: &opUser.ID, Role: model.RoleOperator, Interactive: true, Scopes: []string{"*"}}

	item, err := service.Create(ctx, adminPrincipal, CreateRequest{
		IdempotencyKey: "admin-only-approve",
		Operations:     []OperationRequest{{Capability: "settings.update", Input: json.RawMessage(`{}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	validated, err := service.Validate(ctx, adminPrincipal, item.ID)
	if err != nil || validated.Status != model.ChangesetAwaitingApproval {
		t.Fatalf("validate=%+v err=%v", validated, err)
	}
	if _, err := service.Approve(ctx, opPrincipal, item.ID, "should fail"); err == nil {
		t.Fatal("operator must not approve an AdminOnly changeset")
	}
	// Changeset must remain awaiting_approval, not mutated to approved/superseded.
	still, err := service.Get(ctx, item.ID)
	if err != nil || still.Status != model.ChangesetAwaitingApproval {
		t.Fatalf("changeset status after rejected operator approve = %s, err=%v", still.Status, err)
	}
}
