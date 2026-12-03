package controller

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

func newOProtoTest(t *testing.T) (*Server, oprotoLink, string) {
	t.Helper()
	db := openControllerAutomationTestStore(t)
	s := newTestServer(db, "synthetic OProto Controller key", "")
	t.Cleanup(s.Close)
	fence := filepath.Join(t.TempDir(), "receive-generation")
	if err := s.ConfigureOProtoFence(fence); err != nil {
		t.Fatal(err)
	}
	link := oprotoLink{Name: "test-hop", SourcePort: 19000, Receiver: "127.0.0.1:19001", ReceiveListen: "::1", Target: "127.0.0.1:19002"}
	for i, id := range []*int64{&link.SenderID, &link.ReceiverID} {
		node := &model.Server{Name: fmt.Sprintf("OProto node %d", i), ListenIP: "127.0.0.1",
			PortRangeStart: 19000, PortRangeEnd: 19100, TrafficResetDay: 1}
		if err := db.CreateServer(t.Context(), node); err != nil {
			t.Fatal(err)
		}
		*id = node.ID
	}
	return s, link, fence
}

func putOProtoTestLink(t *testing.T, s *Server, links ...oprotoLink) oprotoLinkSet {
	t.Helper()
	request, err := json.Marshal(map[string]any{"changes": map[string]any{settingOProtoLinks: links}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.settingsUpdateCandidate(t.Context(), request, true); err != nil {
		t.Fatal(err)
	}
	value, err := s.store.GetSetting(t.Context(), oprotoStoredLinks)
	if err != nil {
		t.Fatal(err)
	}
	set, err := readOProtoLinkSet(value)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func setOProtoTestCold(t *testing.T, s *Server, enabled bool) {
	t.Helper()
	if _, err := s.settingsUpdateCandidate(t.Context(),
		[]byte(fmt.Sprintf(`{"changes":{"oproto_cold_0rtt_enabled":%t}}`, enabled)), true); err != nil {
		t.Fatal(err)
	}
}

func TestOProtoAuthorityRejectsReplayAndReceiveGenerationRollback(t *testing.T) {
	s, link, fence := newOProtoTest(t)
	ctx := t.Context()
	if err := s.store.SetSetting(ctx, "controller_url", "https://controller.example"); err != nil {
		t.Fatal(err)
	}
	if got := s.publicSettingsValues(ctx, nil)[settingOProtoCold]; got != false {
		t.Fatalf("cold default = %v", got)
	}
	original := putOProtoTestLink(t, s, link)
	settings, err := s.store.ListSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, exposed := s.publicSettingsValues(ctx, settings)[oprotoStoredLinks]; exposed {
		t.Fatal("private generation leaked into settings")
	}
	_, handle := s.oprotoCredential(original, link)
	call := func(ctx context.Context, endpoint *Server, operation, epoch string, role byte) *httptest.ResponseRecorder {
		request, _ := json.Marshal(map[string]any{"operation": operation, "handle": hex.EncodeToString(handle[:]),
			"epoch": epoch, "salt": strings.Repeat("a", 32), "stamp": time.Now().Unix()})
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, oprotoAuthorityURL, bytes.NewReader(request))
		req.Header.Set("Authorization", "Bearer "+s.oprotoToken(handle, role))
		w := httptest.NewRecorder()
		endpoint.Handler().ServeHTTP(w, req)
		return w
	}
	if got := call(ctx, s, "epoch", "", 's').Code; got != http.StatusNoContent {
		t.Fatalf("disabled epoch status = %d", got)
	}
	if got := call(ctx, s, "verify", "", 'r').Code; got != http.StatusNoContent {
		t.Fatalf("challenge verification status = %d", got)
	}
	setOProtoTestCold(t, s, true)
	epoch := call(ctx, s, "epoch", "", 's').Body.String()
	if len(epoch) != 32 {
		t.Fatalf("invalid epoch length %d", len(epoch))
	}
	if got := call(ctx, s, "accept", epoch, 's').Code; got != http.StatusUnauthorized {
		t.Fatalf("sender can claim early execution: %d", got)
	}
	var accepted atomic.Int32
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			switch got := call(ctx, s, "accept", epoch, 'r').Code; got {
			case http.StatusNoContent:
				accepted.Add(1)
			case http.StatusConflict:
			default:
				t.Errorf("unexpected claim status %d", got)
			}
		})
	}
	group.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d copies", accepted.Load())
	}
	setOProtoTestCold(t, s, false)
	if got := call(ctx, s, "accept", epoch, 'r').Code; got != http.StatusConflict {
		t.Fatalf("disabled claim status = %d", got)
	}
	setOProtoTestCold(t, s, true)
	if got := call(ctx, s, "accept", epoch, 'r').Code; got != http.StatusConflict {
		t.Fatalf("pre-toggle epoch claim status = %d", got)
	}
	liveEpoch := call(ctx, s, "epoch", "", 's').Body.String()
	restart := newTestServer(s.store, s.sessionSecret, "")
	t.Cleanup(restart.Close)
	if err := restart.ConfigureOProtoFence(fence); err != nil {
		t.Fatal(err)
	}
	if got := call(ctx, restart, "accept", liveEpoch, 'r').Code; got != http.StatusConflict {
		t.Fatalf("pre-restart epoch claim status = %d", got)
	}
	replacement := putOProtoTestLink(t, s, link)
	_, currentHandle := s.oprotoCredential(replacement, link)
	oldHandle := handle
	handle = currentHandle
	if got := call(ctx, s, "verify", "", 'r').Code; got != http.StatusNoContent {
		t.Fatalf("replacement generation did not enter cache: %d", got)
	}
	handle = oldHandle
	raw, _ := json.Marshal(original)
	if err := s.store.SetSetting(ctx, oprotoStoredLinks, string(raw)); err != nil {
		t.Fatal(err)
	}
	if got := call(ctx, s, "verify", "", 'r').Code; got != http.StatusForbidden {
		t.Fatalf("warm cached policy survived database rollback: %d", got)
	}
	rollback := newTestServer(s.store, s.sessionSecret, "")
	t.Cleanup(rollback.Close)
	if err := rollback.ConfigureOProtoFence(fence); err != nil {
		t.Fatal(err)
	}
	if got := call(ctx, rollback, "verify", "", 'r').Code; got != http.StatusForbidden {
		t.Fatalf("rolled-back generation verified: %d", got)
	}
	if got := call(ctx, rollback, "accept", epoch, 'r').Code; got != http.StatusForbidden {
		t.Fatalf("rolled-back generation accepted early data: %d", got)
	}
}
