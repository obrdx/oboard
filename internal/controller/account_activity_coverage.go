package controller

import (
	"context"
	"time"

	"github.com/OboardProject/oboard/internal/store"
)

func (s *Server) recordAccountActivityExpectations(ctx context.Context, now time.Time) error {
	if !s.auditSettingsState(ctx).Enabled {
		return nil
	}
	routing, err := s.routingSnapshot(ctx)
	if err != nil {
		return err
	}
	accounting := routing.accountingLookup()
	serverSupported := make(map[int64]bool, len(routing.data.Servers))
	for i := range routing.data.Servers {
		server := &routing.data.Servers[i]
		hasCap := false
		for _, capability := range server.KernelCapabilities {
			if capability == "account_activity_v1" {
				hasCap = true
				break
			}
		}
		serverSupported[server.ID] = hasCap && s.effectiveConnectionAuditEnabled(ctx, server)
	}
	type key struct {
		user, node int64
		stream     string
	}
	expected := make(map[key]bool)
	for pair := range routing.allowedAccessPairs() {
		user, exists := routing.usersByID[pair.userID]
		if !exists || user.Status != "active" {
			continue
		}
		inbound, exists := routing.inboundsByID[pair.inboundID]
		if !exists || !inbound.Enabled {
			continue
		}
		stream := "kernel"
		if inbound.Protocol == "ssh" {
			stream = "ssh"
		}
		if pair.pathID > 0 {
			for serverID := range accounting.pathServers[pair.pathID] {
				k := key{pair.userID, serverID, stream}
				if _, exists := expected[k]; !exists && len(expected) >= 131072 {
					return store.ErrAccountActivityCapacity
				}
				expected[k] = serverSupported[serverID]
			}
			continue
		}
		if accounting.requiresPathID[inbound.ID] {
			continue
		}
		k := key{pair.userID, inbound.ServerID, stream}
		if _, exists := expected[k]; !exists && len(expected) >= 131072 {
			return store.ErrAccountActivityCapacity
		}
		expected[k] = serverSupported[inbound.ServerID]
	}
	minuteUnix := now.Truncate(time.Minute).Unix()
	rows := make([]store.AccountActivityExpected, 0, len(expected))
	for k, supported := range expected {
		rows = append(rows, store.AccountActivityExpected{AccountID: k.user, ServerID: k.node, StreamType: k.stream, MinuteUnix: minuteUnix, CapabilitySupported: supported})
	}
	return s.store.SaveAccountActivityExpected(ctx, rows, now)
}
