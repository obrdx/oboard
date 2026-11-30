package controller

import "context"

func (s *Server) queueAccountActivityDirty(ctx context.Context) error {
	_, err := s.store.TransferAccountActivityDirty(ctx, 64)
	return err
}
