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

func TestOProtoAuthorityLeaseEpochRotationAndRollbackFence(t *testing.T) {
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
	boot1 := strings.Repeat("1", 32)
	boot2 := strings.Repeat("2", 32)

	call := func(ctx context.Context, endpoint *Server, op, boot string, knownSeq uint64, role byte) (*httptest.ResponseRecorder, oprotoAuthorityReply) {
		payload := map[string]any{"operation": op, "handle": hex.EncodeToString(handle[:]), "known_seq": knownSeq}
		if boot != "" {
			payload["boot_epoch"] = boot
		}
		request, _ := json.Marshal(payload)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, oprotoAuthorityURL, bytes.NewReader(request))
		req.Header.Set("Authorization", "Bearer "+s.oprotoToken(handle, role))
		w := httptest.NewRecorder()
		endpoint.Handler().ServeHTTP(w, req)
		var reply oprotoAuthorityReply
		if w.Code == http.StatusOK {
			_ = json.Unmarshal(w.Body.Bytes(), &reply)
		}
		return w, reply
	}

	// Role separation: sender cannot register boot_epoch, receiver cannot poll sender epoch.
	if w, _ := call(ctx, s, "sync", boot1, 0, 's'); w.Code != http.StatusUnauthorized {
		t.Fatalf("sender called receiver sync: %d", w.Code)
	}
	if w, _ := call(ctx, s, "epoch", "", 0, 'r'); w.Code != http.StatusUnauthorized {
		t.Fatalf("receiver called sender epoch: %d", w.Code)
	}

	// Default disabled: receiver registers boot_epoch and gets empty link_epoch; sender gets empty link_epoch.
	w, rxReply := call(ctx, s, "sync", boot1, 0, 'r')
	if w.Code != http.StatusOK || rxReply.Cold0RTTEnabled || rxReply.LinkEpoch != "" || rxReply.LeaseTTLMs <= 0 {
		t.Fatalf("disabled sync reply: code=%d %+v", w.Code, rxReply)
	}
	w, txReply := call(ctx, s, "epoch", "", 0, 's')
	if w.Code != http.StatusOK || txReply.Cold0RTTEnabled || txReply.LinkEpoch != "" {
		t.Fatalf("disabled epoch reply: code=%d %+v", w.Code, txReply)
	}

	// Enabling cold 0-RTT issues matching link_epoch bound to controller_epoch + receiver boot_epoch.
	setOProtoTestCold(t, s, true)
	w, rxOn := call(ctx, s, "sync", boot1, 0, 'r')
	if w.Code != http.StatusOK || !rxOn.Cold0RTTEnabled || len(rxOn.LinkEpoch) != 32 {
		t.Fatalf("enabled sync reply: code=%d %+v", w.Code, rxOn)
	}
	w, txOn := call(ctx, s, "epoch", "", 0, 's')
	if w.Code != http.StatusOK || !txOn.Cold0RTTEnabled || txOn.LinkEpoch != rxOn.LinkEpoch {
		t.Fatalf("sender/receiver link_epoch mismatch: tx=%+v rx=%+v", txOn, rxOn)
	}

	// Receiver restart (new boot_epoch) must rotate link_epoch and immediately wake sender long-poll.
	woken := make(chan oprotoAuthorityReply, 1)
	go func() {
		_, reply := call(ctx, s, "epoch", "", txOn.Seq, 's')
		woken <- reply
	}()
	time.Sleep(30 * time.Millisecond)
	w, rxReboot := call(ctx, s, "sync", boot2, 0, 'r')
	if w.Code != http.StatusOK || rxReboot.LinkEpoch == "" || rxReboot.LinkEpoch == rxOn.LinkEpoch {
		t.Fatalf("receiver reboot did not rotate link_epoch: old=%s new=%+v", rxOn.LinkEpoch, rxReboot)
	}
	select {
	case txWoke := <-woken:
		if txWoke.LinkEpoch != rxReboot.LinkEpoch {
			t.Fatalf("woken sender epoch mismatch: got=%s want=%s", txWoke.LinkEpoch, rxReboot.LinkEpoch)
		}
	case <-time.After(time.Second):
		t.Fatal("sender long-poll did not wake on receiver reboot")
	}

	// Policy toggle OFF -> ON rotates controller_epoch.
	setOProtoTestCold(t, s, false)
	if w, off := call(ctx, s, "sync", boot2, 0, 'r'); w.Code != http.StatusOK || off.Cold0RTTEnabled || off.LinkEpoch != "" {
		t.Fatalf("off toggle failed: code=%d %+v", w.Code, off)
	}
	setOProtoTestCold(t, s, true)
	w, rxAfterToggle := call(ctx, s, "sync", boot2, 0, 'r')
	if w.Code != http.StatusOK || rxAfterToggle.LinkEpoch == "" || rxAfterToggle.LinkEpoch == rxReboot.LinkEpoch {
		t.Fatalf("toggle did not rotate link_epoch: before=%s after=%+v", rxReboot.LinkEpoch, rxAfterToggle)
	}

	// Controller restart rotates controller_epoch and requires receiver re-registration.
	restart := newTestServer(s.store, s.sessionSecret, "")
	t.Cleanup(restart.Close)
	if err := restart.ConfigureOProtoFence(fence); err != nil {
		t.Fatal(err)
	}
	if w, txPreReg := call(ctx, restart, "epoch", "", 0, 's'); w.Code != http.StatusOK || txPreReg.LinkEpoch != "" {
		t.Fatalf("sender received epoch before receiver re-registered after restart: %+v", txPreReg)
	}
	w, rxAfterRestart := call(ctx, restart, "sync", boot2, 0, 'r')
	if w.Code != http.StatusOK || rxAfterRestart.LinkEpoch == "" || rxAfterRestart.LinkEpoch == rxAfterToggle.LinkEpoch {
		t.Fatalf("controller restart did not rotate link_epoch: before=%s after=%+v", rxAfterToggle.LinkEpoch, rxAfterRestart)
	}

	// Saving new links issues a new generation; rolling DB back triggers 403 Forbidden on both warm and cold servers.
	replacement := putOProtoTestLink(t, s, link)
	_, currentHandle := s.oprotoCredential(replacement, link)
	oldHandle := handle
	handle = currentHandle
	if w, _ := call(ctx, s, "sync", boot2, 0, 'r'); w.Code != http.StatusOK {
		t.Fatalf("replacement generation did not sync: %d", w.Code)
	}
	handle = oldHandle
	raw, _ := json.Marshal(original)
	if err := s.store.SetSetting(ctx, oprotoStoredLinks, string(raw)); err != nil {
		t.Fatal(err)
	}
	if w, _ := call(ctx, s, "sync", boot2, 0, 'r'); w.Code != http.StatusForbidden {
		t.Fatalf("warm cached policy survived database rollback: %d", w.Code)
	}
	if w, _ := call(ctx, s, "epoch", "", 0, 's'); w.Code != http.StatusForbidden {
		t.Fatalf("sender survived database rollback: %d", w.Code)
	}
	rollback := newTestServer(s.store, s.sessionSecret, "")
	t.Cleanup(rollback.Close)
	if err := rollback.ConfigureOProtoFence(fence); err != nil {
		t.Fatal(err)
	}
	if w, _ := call(ctx, rollback, "sync", boot2, 0, 'r'); w.Code != http.StatusForbidden {
		t.Fatalf("rolled-back generation synced on fresh controller: %d", w.Code)
	}
}

func TestOProtoDynamicRoutingShapingAndCycleValidation(t *testing.T) {
	s, first, _ := newOProtoTest(t)
	ctx := t.Context()
	if err := s.store.SetSetting(ctx, "controller_url", "https://controller.example"); err != nil {
		t.Fatal(err)
	}
	third := &model.Server{Name: "OProto egress", ListenIP: "127.0.0.1", PortRangeStart: 19000, PortRangeEnd: 19100, TrafficResetDay: 1}
	if err := s.store.CreateServer(ctx, third); err != nil {
		t.Fatal(err)
	}

	hop1 := oprotoLink{
		Name:           "dyn-hop1",
		SenderID:       first.SenderID,
		ReceiverID:     first.ReceiverID,
		SourceInbounds: []string{"socks-in"},
		Receiver:       "127.0.0.1:19101",
		ReceiveListen:  "127.0.0.1",
		Targets:        []string{"*:*"},
		DenyTargets:    []string{"169.254.169.254:*"},
		NextLink:       "dyn-hop2",
		Mux:            "auto",
		MaxLinks:       6,
		UDP:            "auto",
		QuicMode:       "reject_on_uot",
		Shaping: &oprotoShaping{
			PaddingMode:        "bucket",
			MaxPadBytes:        256,
			MaxOverheadPercent: 12,
			PacingMaxDelayMs:   4,
		},
	}
	hop2 := oprotoLink{
		Name:          "dyn-hop2",
		SenderID:      first.ReceiverID,
		ReceiverID:    third.ID,
		Receiver:      "127.0.0.1:19102",
		ReceiveListen: "127.0.0.1",
		Targets:       []string{"*.example.com:443", "1.1.1.1:53"},
		UDP:           "uot",
		QuicMode:      "reject_on_uot",
		Shaping: &oprotoShaping{
			PaddingMode: "random",
			MaxPadBytes: 128,
		},
	}
	_ = putOProtoTestLink(t, s, hop1, hop2)

	base := `{"inbounds":[{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":1080,"users":[{"username":"u","password":"p"}]}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"dns":{"servers":[{"type":"local","tag":"resolver"}],"final":"resolver"}}`
	senderCfgRaw, err := s.managedOProtoConfig(ctx, first.SenderID, base)
	if err != nil {
		t.Fatalf("sender dynamic config failed: %v", err)
	}
	var senderCfg map[string]any
	_ = json.Unmarshal([]byte(senderCfgRaw), &senderCfg)
	rules := senderCfg["route"].(map[string]any)["rules"].([]any)
	firstRule := rules[0].(map[string]any)
	if firstRule["outbound"] != "oproto-dyn-hop1-send" || firstRule["override_address"] != nil {
		t.Fatalf("dynamic sender rule unexpectedly overrode address: %+v", firstRule)
	}
	var foundQuicMode bool
	for _, ob := range senderCfg["outbounds"].([]any) {
		m := ob.(map[string]any)
		if m["tag"] == "oproto-dyn-hop1-send" && m["quic_mode"] == "reject_on_uot" {
			foundQuicMode = true
		}
	}
	if !foundQuicMode {
		t.Fatalf("expected quic_mode=reject_on_uot in sender outbound: %s", senderCfgRaw)
	}

	relayCfgRaw, err := s.managedOProtoConfig(ctx, first.ReceiverID, oprotoPerfBase)
	if err != nil {
		t.Fatalf("relay dynamic config failed: %v", err)
	}
	var relayCfg map[string]any
	_ = json.Unmarshal([]byte(relayCfgRaw), &relayCfg)
	relayRules := relayCfg["route"].(map[string]any)["rules"].([]any)
	if relayRules[0].(map[string]any)["outbound"] != "oproto-dyn-hop2-send" || relayRules[0].(map[string]any)["override_address"] != nil {
		t.Fatalf("dynamic relay rule mismatch: %+v", relayRules[0])
	}

	// Cycle via next_link must be rejected.
	cycleA := oprotoLink{Name: "cyc-a", SenderID: first.SenderID, ReceiverID: first.ReceiverID, Receiver: "127.0.0.1:19201", ReceiveListen: "127.0.0.1", Targets: []string{"*:*"}, NextLink: "cyc-b"}
	cycleB := oprotoLink{Name: "cyc-b", SenderID: first.ReceiverID, ReceiverID: first.SenderID, Receiver: "127.0.0.1:19202", ReceiveListen: "127.0.0.1", Targets: []string{"*:*"}, NextLink: "cyc-a"}
	badReq, _ := json.Marshal(map[string]any{"changes": map[string]any{settingOProtoLinks: []oprotoLink{cycleA, cycleB}}})
	if _, err := s.settingsUpdateCandidate(ctx, badReq, true); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected forwarding cycle rejection, got: %v", err)
	}

	// Invalid shaping mode must be rejected.
	badShaping := hop2
	badShaping.SourceInbounds = []string{"socks-in"}
	badShaping.Shaping = &oprotoShaping{PaddingMode: "bogus"}
	badShapingReq, _ := json.Marshal(map[string]any{"changes": map[string]any{settingOProtoLinks: []oprotoLink{badShaping}}})
	if _, err := s.settingsUpdateCandidate(ctx, badShapingReq, true); err == nil {
		t.Fatal("invalid shaping padding_mode was accepted")
	}

	// Invalid quic_mode must be rejected.
	badQuic := hop2
	badQuic.SourceInbounds = []string{"socks-in"}
	badQuic.QuicMode = "bogus"
	badQuicReq, _ := json.Marshal(map[string]any{"changes": map[string]any{settingOProtoLinks: []oprotoLink{badQuic}}})
	if _, err := s.settingsUpdateCandidate(ctx, badQuicReq, true); err == nil {
		t.Fatal("invalid quic_mode was accepted")
	}
}
