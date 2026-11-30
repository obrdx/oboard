package controller

import "context"

func (s *Server) pendingAccountAuditEventCount(ctx context.Context) (int, error) {
	return s.store.CountPendingAccountAuditEvents(ctx)
}
