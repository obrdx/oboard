package controller

import (
	"context"
	"fmt"

	"github.com/OboardProject/oboard/internal/auditactivity"
	"github.com/OboardProject/oboard/internal/store"
)

type accountAuditSourceSnapshot struct {
	revision      int64
	key           []byte
	policy        auditactivity.SourcePolicy
	defaultPolicy auditactivity.SourcePolicy
	auditPolicy   store.AccountAuditPolicy
}

func configuredAccountSourcePolicy(secret string, config store.AccountAuditSourceConfig) ([]byte, auditactivity.SourcePolicy) {
	key, policy := auditactivity.ControllerSourcePolicy(secret)
	policy.Version = fmt.Sprintf("prefix-v2:%d:%d:%d", config.IPv4Bits, config.IPv6Bits, config.Epoch)
	policy.IPv4Bits, policy.IPv6Bits = config.IPv4Bits, config.IPv6Bits
	return key, policy
}

func (s *Server) accountAuditSourceSnapshot(ctx context.Context) (*accountAuditSourceSnapshot, error) {
	revision := s.store.SettingsRevision()
	if cached := s.accountSourceCache.Load(); cached != nil && cached.revision == revision {
		return cached, nil
	}
	config, err := s.store.GetAccountAuditPolicy(ctx)
	if err != nil {
		return nil, err
	}
	key, defaultPolicy := auditactivity.ControllerSourcePolicy(s.sessionSecret)
	policy := defaultPolicy
	policy.Version = fmt.Sprintf("prefix-v2:%d:%d:%d", config.SourceGrouping.IPv4Bits, config.SourceGrouping.IPv6Bits, config.SourceGrouping.Epoch)
	policy.IPv4Bits, policy.IPv6Bits = config.SourceGrouping.IPv4Bits, config.SourceGrouping.IPv6Bits
	snap := &accountAuditSourceSnapshot{
		revision:      revision,
		key:           key,
		policy:        policy,
		defaultPolicy: defaultPolicy,
		auditPolicy:   config,
	}
	s.accountSourceCache.Store(snap)
	return snap, nil
}

func (s *Server) accountAuditSourcePolicy(ctx context.Context) ([]byte, auditactivity.SourcePolicy, error) {
	snap, err := s.accountAuditSourceSnapshot(ctx)
	if err != nil {
		return nil, auditactivity.SourcePolicy{}, err
	}
	return snap.key, snap.policy, nil
}
