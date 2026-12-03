package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/security"
)

func TestCFMeshStoreAndBackupRewrap(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "oboard.sqlite"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	srvA := &model.Server{Name: "srv-a", EntryAddress: "198.51.100.1"}
	if err := st.CreateServer(ctx, srvA); err != nil {
		t.Fatalf("create server A: %v", err)
	}

	sourceSecret := "source-master-secret"
	targetSecret := "target-master-secret"
	encToken, err := security.EncryptSecret(sourceSecret, "interconnect-network-token", "cf-mesh-token-123")
	if err != nil {
		t.Fatalf("encrypt token: %v", err)
	}

	net, err := st.CreateInterconnectNetwork(ctx, model.InterconnectNetwork{
		Name:           "主网络",
		AccountID:      "acc-123",
		Organization:   "obrdx",
		TokenEncrypted: encToken,
		MeshCIDR:       "100.96.0.0/12",
		ManagedScope:   model.InterconnectManagedScope{ManageDeviceProfile: true, TOSAccepted: true},
		Status:         model.InterconnectNetworkStatusReady,
	})
	if err != nil {
		t.Fatalf("create network: %v", err)
	}
	if !net.TokenConfigured || net.ID == 0 {
		t.Fatalf("unexpected network: %+v", net)
	}

	reportedAt := time.Now().UTC()
	member, err := st.UpsertServerMeshMember(ctx, model.ServerMeshMember{
		ServerID:        srvA.ID,
		NetworkID:       net.ID,
		DesiredState:    model.MeshDesiredActive,
		ActivationState: model.MeshActivationActive,
		CFNodeID:        "cf-node-1",
		MeshIP:          "100.96.1.10",
		ConnectionState: model.MeshConnectionConnected,
		RouteVerified:   true,
		DNSVerified:     true,
		DistroSupported: true,
		LastReportedAt:  &reportedAt,
	})
	if err != nil {
		t.Fatalf("upsert member: %v", err)
	}
	if !member.Online || member.ReportStale {
		t.Fatalf("expected member online, got %+v", member)
	}

	// Simulate backup restore to a new installation secret:
	// 1. Token is rewrapped cleanly;
	// 2. Member verification state is reset so host identity must be re-verified.
	if err := st.RewrapEncryptedSecrets(ctx, sourceSecret, targetSecret); err != nil {
		t.Fatalf("rewrap secrets: %v", err)
	}
	reloadedNet, err := st.GetInterconnectNetwork(ctx, net.ID)
	if err != nil || reloadedNet == nil {
		t.Fatalf("get network after rewrap: %v", err)
	}
	plain, err := security.DecryptSecret(targetSecret, "interconnect-network-token", reloadedNet.TokenEncrypted)
	if err != nil || plain != "cf-mesh-token-123" {
		t.Fatalf("decrypt rewrapped token failed: plain=%q err=%v", plain, err)
	}
	reloadedMember, err := st.GetServerMeshMember(ctx, srvA.ID)
	if err != nil || reloadedMember == nil {
		t.Fatalf("get member after rewrap: %v", err)
	}
	if reloadedMember.Online || reloadedMember.RouteVerified || reloadedMember.ConnectionState != model.MeshConnectionUnknown {
		t.Fatalf("expected member verification reset after restore, got %+v", reloadedMember)
	}
}
