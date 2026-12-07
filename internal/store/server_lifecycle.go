package store

import (
	"context"
	"log"

	"github.com/OboardProject/oboard/internal/model"
)

// DeleteServer commits routing, plan, inbound and telemetry removal together.
func (s *Store) DeleteServer(ctx context.Context, serverID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	inboundIDs, err := queryInt64sTx(ctx, tx, `select id from inbounds where server_id=?`, serverID)
	if err != nil {
		return err
	}
	if _, err := removeAssignableNodeFromPlansTx(ctx, tx, model.AssignableNodeInbound, inboundIDs...); err != nil {
		return err
	}
	if len(inboundIDs) > 0 {
		args := append([]any{string(model.AssignableNodeInbound)}, int64Args(inboundIDs)...)
		if _, err := tx.ExecContext(ctx, `delete from assignable_node_metadata where node_type=? and node_id in (`+int64Placeholders(len(inboundIDs))+`)`, args...); err != nil {
			return err
		}
	}
	deletedHopPaths, err := cleanupRoutingForServerTx(ctx, tx, serverID)
	if err != nil {
		return err
	}
	var deletedRootPaths []int64
	for _, inboundID := range inboundIDs {
		deletedForInbound, err := deleteProxyPathsForInboundTx(ctx, tx, inboundID)
		if err != nil {
			return err
		}
		deletedRootPaths = append(deletedRootPaths, deletedForInbound...)
		if _, err := tx.ExecContext(ctx, `delete from inbound_probe_results where inbound_id=?`, inboundID); err != nil {
			return err
		}
	}
	deletedPathIDs := uniqueSortedInt64s(deletedHopPaths, deletedRootPaths)
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`delete from server_connectivity_events where server_id=?`, []any{serverID}},
		{`delete from server_telemetry where server_id=?`, []any{serverID}},
		// Incidents and their publication isolations carry server_id without a
		// foreign key, so nothing removes them with the server. An open
		// incident for a node that no longer exists stays active forever: it
		// keeps showing in the console, keeps its isolations applied, and keeps
		// feeding notifications about a server the operator already deleted.
		// Isolations go first because they reference the incident with
		// `on delete restrict`.
		{`delete from node_publication_isolations where server_id=? or incident_id in (select id from node_incidents where server_id=?)`, []any{serverID, serverID}},
		{`delete from node_incidents where server_id=?`, []any{serverID}},
		{`delete from inbounds where server_id=?`, []any{serverID}},
		// The policy binds the server's custom resolver lists with
		// `on delete restrict`, so it goes before them.
		{`delete from server_dns_policies where server_id=?`, []any{serverID}},
		{`delete from dns_lists where owner_server_id=?`, []any{serverID}},
		{`delete from app_settings where key in ('server_proxy_dscp.'||?||'.enabled','server_proxy_dscp.'||?||'.desired','server_proxy_dscp.'||?||'.report')`, []any{serverID, serverID, serverID}},
		{`delete from app_settings where key='server_stealth_layout.'||?`, []any{serverID}},
		{`delete from app_settings where key in ('server_runtime_security.'||?||'.desired', 'server_runtime_security.'||?||'.report')`, []any{serverID, serverID}},
		{`delete from servers where id=?`, []any{serverID}},
	} {
		if _, err := tx.ExecContext(ctx, statement.query, statement.args...); err != nil {
			return err
		}
	}
	if err := releaseServerReferencesTx(ctx, tx, serverID); err != nil {
		return err
	}
	if err := pruneDanglingUserNodeExceptionsTx(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into history_cleanup_queue(kind,object_id,created_at) values('server',?,?) on conflict(kind,object_id) do nothing`, serverID, now()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.settingsRevision.Add(1)
	s.nodeMetadataRevision.Add(1)
	s.invalidateMonitoringDisplay(serverID)
	s.ForgetMetricSampleAdmission(serverID)
	if err := s.detachConnectionAuditHistory(ctx, "path_id", "proxy_path", deletedPathIDs); err != nil {
		log.Printf("detach audit history for paths removed with server %d: %v", serverID, err)
	}
	if s.HistoryAvailable() {
		if err := s.bumpLatencyRollupGeneration(ctx); err != nil {
			log.Printf("invalidate latency rollup after server %d deletion: %v", serverID, err)
		}
	}
	s.invalidateLatencyHistory(serverID)
	return nil
}
