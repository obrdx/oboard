package controller

import (
	"context"
	"io"
	"time"

	"github.com/OboardProject/oboard/internal/model"
	"github.com/gorilla/websocket"
)

func (s *Server) trackAgentDisconnection(server *model.Server) {
	ctx := context.Background()
	if s.store.AgentSessionMatches(ctx, server.ID, server.AgentID, server.CreatedAt) {
		s.trackAgentConnection(ctx, server.ID, false, time.Now().UTC())
	}
}

type agentConnSession struct {
	agentID string
	closer  io.Closer
}

func (s *Server) registerAgentSession(serverID int64, agentID string, closer io.Closer) {
	if s == nil || closer == nil {
		return
	}
	s.agentConnsMu.Lock()
	defer s.agentConnsMu.Unlock()
	if s.agentConns == nil {
		s.agentConns = map[int64][]agentConnSession{}
	}
	s.agentConns[serverID] = append(s.agentConns[serverID], agentConnSession{agentID: agentID, closer: closer})
}

func (s *Server) unregisterAgentSession(serverID int64, closer io.Closer) {
	if s == nil || closer == nil {
		return
	}
	s.agentConnsMu.Lock()
	defer s.agentConnsMu.Unlock()
	sessions := s.agentConns[serverID]
	for index, item := range sessions {
		if item.closer != closer {
			continue
		}
		sessions = append(sessions[:index], sessions[index+1:]...)
		break
	}
	if len(sessions) == 0 {
		delete(s.agentConns, serverID)
		return
	}
	s.agentConns[serverID] = sessions
}

func (s *Server) registerAgentConn(serverID int64, agentID string, conn *websocket.Conn) {
	if conn == nil {
		return
	}
	s.registerAgentSession(serverID, agentID, conn)
}

func (s *Server) unregisterAgentConn(serverID int64, conn *websocket.Conn) {
	if conn == nil {
		return
	}
	s.unregisterAgentSession(serverID, conn)
}

// evictAgentSessions closes every live Agent websocket or AgentLink session for
// the server. Used after enrollment replaces the Agent identity or on deletion
// so a still-connected previous process cannot receive tasks or frames signed
// with the revoked token hash.
func (s *Server) evictAgentSessions(serverID int64) {
	if s == nil {
		return
	}
	s.agentConnsMu.Lock()
	sessions := append([]agentConnSession(nil), s.agentConns[serverID]...)
	s.agentConnsMu.Unlock()
	for _, item := range sessions {
		if item.closer != nil {
			_ = item.closer.Close()
		}
	}
}
