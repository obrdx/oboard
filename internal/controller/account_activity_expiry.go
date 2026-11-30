package controller

import (
	"context"
	"time"
)

// A shared, bounded sweep advances windows even for subscription-only accounts.
// Reads do not evaluate; only durable dirty markers are handed to the worker.
// Uses the indexed as_of column directly without reading 64 KiB JSON snapshots.
func (s *Server) queueAccountActivityExpiry(ctx context.Context, now time.Time, after int) (int, error) {
	next, err := s.store.QueueExpiredAccountAuditSnapshots(ctx, now.Truncate(time.Minute), int64(after), 64)
	if err != nil {
		return after, err
	}
	return int(next), nil
}
