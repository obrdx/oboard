package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/model"
)

const CFMeshReportFreshnessWindow = 3 * time.Minute

func (s *Store) ListInterconnectNetworks(ctx context.Context) ([]model.InterconnectNetwork, error) {
	rows, err := s.db.QueryContext(ctx, `select id,name,provider,account_id,organization,token_encrypted,mesh_cidr,managed_scope_json,status,coalesce(last_checked_at,''),last_error,created_at,updated_at from interconnect_networks order by id asc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.InterconnectNetwork{}
	for rows.Next() {
		item, err := scanInterconnectNetwork(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetInterconnectNetwork(ctx context.Context, id int64) (*model.InterconnectNetwork, error) {
	row := s.db.QueryRowContext(ctx, `select id,name,provider,account_id,organization,token_encrypted,mesh_cidr,managed_scope_json,status,coalesce(last_checked_at,''),last_error,created_at,updated_at from interconnect_networks where id=?`, id)
	item, err := scanInterconnectNetwork(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &item, nil
}

func (s *Store) CreateInterconnectNetwork(ctx context.Context, item model.InterconnectNetwork) (model.InterconnectNetwork, error) {
	ts := now()
	if strings.TrimSpace(item.Provider) == "" {
		item.Provider = model.InterconnectProviderCloudflareMesh
	}
	if strings.TrimSpace(item.MeshCIDR) == "" {
		item.MeshCIDR = model.DefaultCFMeshCIDR
	}
	if strings.TrimSpace(item.Status) == "" {
		item.Status = model.InterconnectNetworkStatusPending
	}
	scopeRaw, err := json.Marshal(item.ManagedScope)
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	res, err := s.db.ExecContext(ctx, `insert into interconnect_networks(name,provider,account_id,organization,token_encrypted,mesh_cidr,managed_scope_json,status,last_checked_at,last_error,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?)`,
		strings.TrimSpace(item.Name), item.Provider, strings.TrimSpace(item.AccountID), strings.TrimSpace(item.Organization),
		item.TokenEncrypted, strings.TrimSpace(item.MeshCIDR), string(scopeRaw), item.Status,
		formatOptionalTime(item.LastCheckedAt), item.LastError, ts, ts,
	)
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	created, err := s.GetInterconnectNetwork(ctx, id)
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	if created == nil {
		return model.InterconnectNetwork{}, sql.ErrNoRows
	}
	return *created, nil
}

func (s *Store) UpdateInterconnectNetwork(ctx context.Context, item model.InterconnectNetwork) (model.InterconnectNetwork, error) {
	ts := now()
	scopeRaw, err := json.Marshal(item.ManagedScope)
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	if strings.TrimSpace(item.MeshCIDR) == "" {
		item.MeshCIDR = model.DefaultCFMeshCIDR
	}
	_, err = s.db.ExecContext(ctx, `update interconnect_networks set name=?,account_id=?,organization=?,token_encrypted=coalesce(nullif(?,''),token_encrypted),mesh_cidr=?,managed_scope_json=?,status=?,last_checked_at=?,last_error=?,updated_at=? where id=?`,
		strings.TrimSpace(item.Name), strings.TrimSpace(item.AccountID), strings.TrimSpace(item.Organization),
		item.TokenEncrypted, strings.TrimSpace(item.MeshCIDR), string(scopeRaw), item.Status,
		formatOptionalTime(item.LastCheckedAt), item.LastError, ts, item.ID,
	)
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	updated, err := s.GetInterconnectNetwork(ctx, item.ID)
	if err != nil {
		return model.InterconnectNetwork{}, err
	}
	if updated == nil {
		return model.InterconnectNetwork{}, sql.ErrNoRows
	}
	return *updated, nil
}

func (s *Store) DeleteInterconnectNetwork(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `delete from interconnect_networks where id=?`, id)
	return err
}

func scanInterconnectNetwork(scanner interface{ Scan(...any) error }) (model.InterconnectNetwork, error) {
	var item model.InterconnectNetwork
	var scopeJSON, lastChecked, createdAt, updatedAt string
	if err := scanner.Scan(&item.ID, &item.Name, &item.Provider, &item.AccountID, &item.Organization, &item.TokenEncrypted, &item.MeshCIDR, &scopeJSON, &item.Status, &lastChecked, &item.LastError, &createdAt, &updatedAt); err != nil {
		return model.InterconnectNetwork{}, err
	}
	item.TokenConfigured = strings.TrimSpace(item.TokenEncrypted) != ""
	if strings.TrimSpace(scopeJSON) != "" {
		_ = json.Unmarshal([]byte(scopeJSON), &item.ManagedScope)
	}
	if lastChecked != "" {
		t := parseTime(lastChecked)
		if !t.IsZero() {
			item.LastCheckedAt = &t
		}
	}
	item.CreatedAt = parseTime(createdAt)
	item.UpdatedAt = parseTime(updatedAt)
	return item, nil
}

func (s *Store) ListServerMeshMembers(ctx context.Context) ([]model.ServerMeshMember, error) {
	rows, err := s.db.QueryContext(ctx, `select m.server_id,coalesce(sv.name,''),m.network_id,coalesce(n.name,''),coalesce(n.organization,''),m.desired_state,m.activation_state,m.cf_node_id,m.cf_node_name,m.actual_identity,m.mesh_ip,m.mesh_ipv6,m.mesh_interface,m.client_version,m.client_channel,m.warp_memory_bytes,m.warp_rss_bytes,m.warp_swap_bytes,m.warp_memory_limit_mb,m.config_generation,m.connection_state,m.route_verified,m.dns_verified,m.distro_supported,m.unsupported_reason,m.conflict_reason,m.pending_cloud_cleanup,coalesce(m.last_reported_at,''),coalesce(m.last_checked_at,''),m.last_error,m.failure_code,m.failed_stage,m.retryable,m.created_at,m.updated_at from server_mesh_members m left join servers sv on sv.id=m.server_id left join interconnect_networks n on n.id=m.network_id order by m.server_id asc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ServerMeshMember{}
	for rows.Next() {
		item, err := scanServerMeshMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetServerMeshMember(ctx context.Context, serverID int64) (*model.ServerMeshMember, error) {
	row := s.db.QueryRowContext(ctx, `select m.server_id,coalesce(sv.name,''),m.network_id,coalesce(n.name,''),coalesce(n.organization,''),m.desired_state,m.activation_state,m.cf_node_id,m.cf_node_name,m.actual_identity,m.mesh_ip,m.mesh_ipv6,m.mesh_interface,m.client_version,m.client_channel,m.warp_memory_bytes,m.warp_rss_bytes,m.warp_swap_bytes,m.warp_memory_limit_mb,m.config_generation,m.connection_state,m.route_verified,m.dns_verified,m.distro_supported,m.unsupported_reason,m.conflict_reason,m.pending_cloud_cleanup,coalesce(m.last_reported_at,''),coalesce(m.last_checked_at,''),m.last_error,m.failure_code,m.failed_stage,m.retryable,m.created_at,m.updated_at from server_mesh_members m left join servers sv on sv.id=m.server_id left join interconnect_networks n on n.id=m.network_id where m.server_id=?`, serverID)
	item, err := scanServerMeshMember(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &item, nil
}

func (s *Store) UpsertServerMeshMember(ctx context.Context, item model.ServerMeshMember) (model.ServerMeshMember, error) {
	ts := now()
	if item.DesiredState == "" {
		item.DesiredState = model.MeshDesiredInactive
	}
	if item.ActivationState == "" {
		item.ActivationState = model.MeshActivationInactive
	}
	if item.ConnectionState == "" {
		item.ConnectionState = model.MeshConnectionUnknown
	}
	if item.ConfigGeneration <= 0 {
		item.ConfigGeneration = 1
	}
	_, err := s.db.ExecContext(ctx, `insert into server_mesh_members(server_id,network_id,desired_state,activation_state,cf_node_id,cf_node_name,actual_identity,mesh_ip,mesh_ipv6,mesh_interface,client_version,client_channel,warp_memory_bytes,warp_rss_bytes,warp_swap_bytes,warp_memory_limit_mb,config_generation,connection_state,route_verified,dns_verified,distro_supported,unsupported_reason,conflict_reason,pending_cloud_cleanup,last_reported_at,last_checked_at,last_error,failure_code,failed_stage,retryable,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) on conflict(server_id) do update set network_id=excluded.network_id,desired_state=excluded.desired_state,activation_state=excluded.activation_state,cf_node_id=excluded.cf_node_id,cf_node_name=excluded.cf_node_name,actual_identity=excluded.actual_identity,mesh_ip=excluded.mesh_ip,mesh_ipv6=excluded.mesh_ipv6,mesh_interface=excluded.mesh_interface,client_version=excluded.client_version,client_channel=excluded.client_channel,warp_memory_bytes=excluded.warp_memory_bytes,warp_rss_bytes=excluded.warp_rss_bytes,warp_swap_bytes=excluded.warp_swap_bytes,warp_memory_limit_mb=excluded.warp_memory_limit_mb,config_generation=excluded.config_generation,connection_state=excluded.connection_state,route_verified=excluded.route_verified,dns_verified=excluded.dns_verified,distro_supported=excluded.distro_supported,unsupported_reason=excluded.unsupported_reason,conflict_reason=excluded.conflict_reason,pending_cloud_cleanup=excluded.pending_cloud_cleanup,last_reported_at=excluded.last_reported_at,last_checked_at=excluded.last_checked_at,last_error=excluded.last_error,failure_code=excluded.failure_code,failed_stage=excluded.failed_stage,retryable=excluded.retryable,updated_at=excluded.updated_at`,
		item.ServerID, item.NetworkID, item.DesiredState, item.ActivationState, item.CFNodeID, item.CFNodeName,
		item.ActualIdentity, item.MeshIP, item.MeshIPv6, item.MeshInterface, item.ClientVersion, item.ClientChannel,
		item.WarpMemoryBytes, item.WarpRSSBytes, item.WarpSwapBytes, item.WarpMemoryLimitMB, item.ConfigGeneration,
		item.ConnectionState, meshBoolInt(item.RouteVerified), meshBoolInt(item.DNSVerified), meshBoolInt(item.DistroSupported),
		item.UnsupportedReason, item.ConflictReason, meshBoolInt(item.PendingCloudCleanup),
		formatOptionalTime(item.LastReportedAt), formatOptionalTime(item.LastCheckedAt), item.LastError,
		item.FailureCode, item.FailedStage, meshBoolInt(item.Retryable), ts, ts,
	)
	if err != nil {
		return model.ServerMeshMember{}, err
	}
	saved, err := s.GetServerMeshMember(ctx, item.ServerID)
	if err != nil {
		return model.ServerMeshMember{}, err
	}
	if saved == nil {
		return model.ServerMeshMember{}, sql.ErrNoRows
	}
	return *saved, nil
}

func (s *Store) DeleteServerMeshMember(ctx context.Context, serverID int64) error {
	_, err := s.db.ExecContext(ctx, `delete from server_mesh_members where server_id=?`, serverID)
	return err
}

func scanServerMeshMember(scanner interface{ Scan(...any) error }) (model.ServerMeshMember, error) {
	var item model.ServerMeshMember
	var routeVerified, dnsVerified, distroSupported, pendingCleanup, retryable int
	var lastReported, lastChecked, createdAt, updatedAt string
	if err := scanner.Scan(&item.ServerID, &item.ServerName, &item.NetworkID, &item.NetworkName, &item.Organization, &item.DesiredState, &item.ActivationState, &item.CFNodeID, &item.CFNodeName, &item.ActualIdentity, &item.MeshIP, &item.MeshIPv6, &item.MeshInterface, &item.ClientVersion, &item.ClientChannel, &item.WarpMemoryBytes, &item.WarpRSSBytes, &item.WarpSwapBytes, &item.WarpMemoryLimitMB, &item.ConfigGeneration, &item.ConnectionState, &routeVerified, &dnsVerified, &distroSupported, &item.UnsupportedReason, &item.ConflictReason, &pendingCleanup, &lastReported, &lastChecked, &item.LastError, &item.FailureCode, &item.FailedStage, &retryable, &createdAt, &updatedAt); err != nil {
		return model.ServerMeshMember{}, err
	}
	item.RouteVerified = routeVerified != 0
	item.DNSVerified = dnsVerified != 0
	item.DistroSupported = distroSupported != 0
	item.PendingCloudCleanup = pendingCleanup != 0
	item.Retryable = retryable != 0
	if lastReported != "" {
		t := parseTime(lastReported)
		if !t.IsZero() {
			item.LastReportedAt = &t
		}
	}
	if lastChecked != "" {
		t := parseTime(lastChecked)
		if !t.IsZero() {
			item.LastCheckedAt = &t
		}
	}
	item.CreatedAt = parseTime(createdAt)
	item.UpdatedAt = parseTime(updatedAt)
	EvaluateServerMeshOnline(&item, time.Now())
	return item, nil
}

func EvaluateServerMeshOnline(member *model.ServerMeshMember, nowTime time.Time) {
	if member == nil {
		return
	}
	if member.LastReportedAt == nil || member.LastReportedAt.IsZero() {
		member.ReportStale = true
		member.Online = false
		return
	}
	member.ReportStale = nowTime.Sub(*member.LastReportedAt) > CFMeshReportFreshnessWindow
	member.Online = member.ConnectionState == model.MeshConnectionConnected && !member.ReportStale && member.MeshIP != "" && member.RouteVerified
}

func (s *Store) UpsertMeshOperation(ctx context.Context, op model.MeshOperation) (model.MeshOperation, error) {
	ts := now()
	if op.Steps == nil {
		op.Steps = []model.MeshOperationStep{}
	}
	stepsRaw, err := json.Marshal(op.Steps)
	if err != nil {
		return model.MeshOperation{}, err
	}
	created := ts
	if !op.CreatedAt.IsZero() {
		created = op.CreatedAt.UTC().Format(time.RFC3339Nano)
	}
	_, err = s.db.ExecContext(ctx, `insert into mesh_operations(id,kind,network_id,server_id,target_server_id,stage,status,cf_node_id,agent_task_id,steps_json,attempt_count,last_error,failure_code,failed_stage,retryable,cleanup_state,created_by,created_at,updated_at,completed_at) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) on conflict(id) do update set stage=excluded.stage,status=excluded.status,cf_node_id=excluded.cf_node_id,agent_task_id=excluded.agent_task_id,steps_json=excluded.steps_json,attempt_count=excluded.attempt_count,last_error=excluded.last_error,failure_code=excluded.failure_code,failed_stage=excluded.failed_stage,retryable=excluded.retryable,cleanup_state=excluded.cleanup_state,updated_at=excluded.updated_at,completed_at=excluded.completed_at`,
		op.ID, op.Kind, op.NetworkID, op.ServerID, op.TargetServerID, op.Stage, op.Status, op.CFNodeID,
		op.AgentTaskID, string(stepsRaw), op.AttemptCount, op.LastError, op.FailureCode, op.FailedStage, meshBoolInt(op.Retryable),
		op.CleanupState, op.CreatedBy, created, ts, formatOptionalTime(op.CompletedAt),
	)
	if err != nil {
		return model.MeshOperation{}, err
	}
	saved, err := s.GetMeshOperation(ctx, op.ID)
	if err != nil {
		return model.MeshOperation{}, err
	}
	if saved == nil {
		return model.MeshOperation{}, sql.ErrNoRows
	}
	return *saved, nil
}

func (s *Store) GetMeshOperation(ctx context.Context, id string) (*model.MeshOperation, error) {
	row := s.db.QueryRowContext(ctx, `select id,kind,network_id,server_id,target_server_id,stage,status,cf_node_id,agent_task_id,steps_json,attempt_count,last_error,failure_code,failed_stage,retryable,cleanup_state,created_by,created_at,updated_at,coalesce(completed_at,'') from mesh_operations where id=?`, id)
	item, err := scanMeshOperation(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &item, nil
}

func (s *Store) ListMeshOperations(ctx context.Context, serverID int64, limit int) ([]model.MeshOperation, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var (
		rows *sql.Rows
		err  error
	)
	if serverID > 0 {
		rows, err = s.db.QueryContext(ctx, `select id,kind,network_id,server_id,target_server_id,stage,status,cf_node_id,agent_task_id,steps_json,attempt_count,last_error,failure_code,failed_stage,retryable,cleanup_state,created_by,created_at,updated_at,coalesce(completed_at,'') from mesh_operations where server_id=? or target_server_id=? order by created_at desc limit ?`, serverID, serverID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `select id,kind,network_id,server_id,target_server_id,stage,status,cf_node_id,agent_task_id,steps_json,attempt_count,last_error,failure_code,failed_stage,retryable,cleanup_state,created_by,created_at,updated_at,coalesce(completed_at,'') from mesh_operations order by created_at desc limit ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.MeshOperation{}
	for rows.Next() {
		item, err := scanMeshOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) ListActiveMeshOperations(ctx context.Context) ([]model.MeshOperation, error) {
	rows, err := s.db.QueryContext(ctx, `select id,kind,network_id,server_id,target_server_id,stage,status,cf_node_id,agent_task_id,steps_json,attempt_count,last_error,failure_code,failed_stage,retryable,cleanup_state,created_by,created_at,updated_at,coalesce(completed_at,'') from mesh_operations where status in ('pending','running','waiting') order by created_at asc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.MeshOperation{}
	for rows.Next() {
		item, err := scanMeshOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetActiveMeshActivation(ctx context.Context, networkID, serverID int64) (*model.MeshOperation, error) {
	row := s.db.QueryRowContext(ctx, `select id,kind,network_id,server_id,target_server_id,stage,status,cf_node_id,agent_task_id,steps_json,attempt_count,last_error,failure_code,failed_stage,retryable,cleanup_state,created_by,created_at,updated_at,coalesce(completed_at,'') from mesh_operations where kind='activate' and network_id=? and server_id=? and status in ('pending','running','waiting') order by created_at desc limit 1`, networkID, serverID)
	item, err := scanMeshOperation(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &item, nil
}

func scanMeshOperation(scanner interface{ Scan(...any) error }) (model.MeshOperation, error) {
	var op model.MeshOperation
	var retryable int
	var stepsJSON, createdAt, updatedAt, completedAt string
	if err := scanner.Scan(&op.ID, &op.Kind, &op.NetworkID, &op.ServerID, &op.TargetServerID, &op.Stage, &op.Status, &op.CFNodeID, &op.AgentTaskID, &stepsJSON, &op.AttemptCount, &op.LastError, &op.FailureCode, &op.FailedStage, &retryable, &op.CleanupState, &op.CreatedBy, &createdAt, &updatedAt, &completedAt); err != nil {
		return model.MeshOperation{}, err
	}
	op.Retryable = retryable != 0
	op.Steps = []model.MeshOperationStep{}
	if strings.TrimSpace(stepsJSON) != "" {
		_ = json.Unmarshal([]byte(stepsJSON), &op.Steps)
	}
	op.CreatedAt = parseTime(createdAt)
	op.UpdatedAt = parseTime(updatedAt)
	if completedAt != "" {
		t := parseTime(completedAt)
		if !t.IsZero() {
			op.CompletedAt = &t
		}
	}
	return op, nil
}

func (s *Store) EnqueueMeshCloudCleanup(ctx context.Context, item model.MeshCloudCleanup) (model.MeshCloudCleanup, error) {
	ts := now()
	if item.Status == "" {
		item.Status = "pending"
	}
	// Deduplicate active cleanup rows for the same (network_id, cf_node_id) so
	// repeated server deletion or offline-remove retries don't pile up duplicates.
	var existingID int64
	err := s.db.QueryRowContext(ctx, `select id from mesh_cloud_cleanups where network_id=? and cf_node_id=? and status!='done' order by id asc limit 1`, item.NetworkID, item.CFNodeID).Scan(&existingID)
	if err == nil && existingID > 0 {
		_, updErr := s.db.ExecContext(ctx, `update mesh_cloud_cleanups set status=?, attempts=attempts+1, last_error=?, updated_at=? where id=?`,
			item.Status, item.LastError, ts, existingID)
		if updErr != nil {
			return model.MeshCloudCleanup{}, updErr
		}
		item.ID = existingID
		item.UpdatedAt = parseTime(ts)
		return item, nil
	}
	res, err := s.db.ExecContext(ctx, `insert into mesh_cloud_cleanups(network_id,server_id,cf_node_id,reason,status,attempts,last_error,created_at,updated_at) values(?,?,?,?,?,?,?,?,?)`,
		item.NetworkID, item.ServerID, strings.TrimSpace(item.CFNodeID), item.Reason, item.Status, item.Attempts, item.LastError, ts, ts,
	)
	if err != nil {
		return model.MeshCloudCleanup{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.MeshCloudCleanup{}, err
	}
	item.ID = id
	item.CreatedAt = parseTime(ts)
	item.UpdatedAt = parseTime(ts)
	return item, nil
}

func (s *Store) ListMeshCloudCleanups(ctx context.Context, includeDone bool) ([]model.MeshCloudCleanup, error) {
	q := `select id,network_id,server_id,cf_node_id,reason,status,attempts,last_error,created_at,updated_at from mesh_cloud_cleanups`
	if !includeDone {
		q += ` where status<>'done'`
	}
	q += ` order by id desc limit 200`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.MeshCloudCleanup{}
	for rows.Next() {
		var item model.MeshCloudCleanup
		var serverID sql.NullInt64
		var createdAt, updatedAt string
		if err := rows.Scan(&item.ID, &item.NetworkID, &serverID, &item.CFNodeID, &item.Reason, &item.Status, &item.Attempts, &item.LastError, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		if serverID.Valid {
			v := serverID.Int64
			item.ServerID = &v
		}
		item.CreatedAt = parseTime(createdAt)
		item.UpdatedAt = parseTime(updatedAt)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) UpdateMeshCloudCleanup(ctx context.Context, id int64, status string, attempts int, lastError string) error {
	_, err := s.db.ExecContext(ctx, `update mesh_cloud_cleanups set status=?,attempts=?,last_error=?,updated_at=? where id=?`, status, attempts, lastError, now(), id)
	return err
}

func (s *Store) RecordMeshLinkProbe(ctx context.Context, item model.MeshLinkProbe) (model.MeshLinkProbe, error) {
	checked := now()
	if !item.CheckedAt.IsZero() {
		checked = item.CheckedAt.UTC().Format(time.RFC3339Nano)
	}
	res, err := s.db.ExecContext(ctx, `insert into mesh_link_probes(network_id,source_server_id,target_server_id,step_id,target_mesh_ip,target_port,protocol,status,latency_ms,exit_ip,error,checked_at) values(?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.NetworkID, item.SourceServerID, item.TargetServerID, item.StepID, item.TargetMeshIP, item.TargetPort,
		item.Protocol, item.Status, item.LatencyMS, item.ExitIP, item.Error, checked,
	)
	if err != nil {
		return model.MeshLinkProbe{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.MeshLinkProbe{}, err
	}
	item.ID = id
	item.CheckedAt = parseTime(checked)
	return item, nil
}

func (s *Store) LatestMeshLinkProbe(ctx context.Context, sourceServerID, targetServerID, stepID int64) (*model.MeshLinkProbe, error) {
	var row *sql.Row
	if stepID > 0 {
		row = s.db.QueryRowContext(ctx, `select id,network_id,source_server_id,target_server_id,step_id,target_mesh_ip,target_port,protocol,status,latency_ms,exit_ip,error,checked_at from mesh_link_probes where source_server_id=? and target_server_id=? and (step_id=? or step_id=0) order by case when step_id=? then 0 else 1 end, checked_at desc limit 1`, sourceServerID, targetServerID, stepID, stepID)
	} else {
		row = s.db.QueryRowContext(ctx, `select id,network_id,source_server_id,target_server_id,step_id,target_mesh_ip,target_port,protocol,status,latency_ms,exit_ip,error,checked_at from mesh_link_probes where source_server_id=? and target_server_id=? order by checked_at desc limit 1`, sourceServerID, targetServerID)
	}
	var item model.MeshLinkProbe
	var checkedAt string
	if err := row.Scan(&item.ID, &item.NetworkID, &item.SourceServerID, &item.TargetServerID, &item.StepID, &item.TargetMeshIP, &item.TargetPort, &item.Protocol, &item.Status, &item.LatencyMS, &item.ExitIP, &item.Error, &checkedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	item.CheckedAt = parseTime(checkedAt)
	return &item, nil
}

func (s *Store) ListLatestMeshLinkProbes(ctx context.Context) ([]model.MeshLinkProbe, error) {
	rows, err := s.db.QueryContext(ctx, `select p.id,p.network_id,p.source_server_id,p.target_server_id,p.step_id,p.target_mesh_ip,p.target_port,p.protocol,p.status,p.latency_ms,p.exit_ip,p.error,p.checked_at from mesh_link_probes p inner join (select source_server_id,target_server_id,step_id,max(id) as max_id from mesh_link_probes group by source_server_id,target_server_id,step_id) latest on p.id=latest.max_id order by p.checked_at desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.MeshLinkProbe{}
	for rows.Next() {
		var item model.MeshLinkProbe
		var checkedAt string
		if err := rows.Scan(&item.ID, &item.NetworkID, &item.SourceServerID, &item.TargetServerID, &item.StepID, &item.TargetMeshIP, &item.TargetPort, &item.Protocol, &item.Status, &item.LatencyMS, &item.ExitIP, &item.Error, &checkedAt); err != nil {
			return nil, err
		}
		item.CheckedAt = parseTime(checkedAt)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAgentTaskPayload(ctx context.Context, taskID int64, payloadJSON string) error {
	_, err := s.db.ExecContext(ctx, `update agent_tasks set payload_json=?,updated_at=? where id=?`, payloadJSON, now(), taskID)
	return err
}

func formatOptionalTime(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func meshBoolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
