package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
)

// Run both on deletion and before allocation: databases may contain references
// to IDs deleted before recycling was introduced. Never widen an empty scope.
func releaseServerReferencesTx(ctx context.Context, tx *sql.Tx, serverID int64) error {
	for _, spec := range []struct {
		table, key, column, suffix, kind string
	}{
		{"api_principals", "id", "resource_filter_json", "", "filter"},
		{"approval_policies", "id", "resource_filter_json", " where mode!='denied'", "filter"},
		{"oauth_grants", "id", "resource_boundary_v2_json", "", "boundary"},
		{"mcp_privileged_grants", "id", "resource_boundary_json", "", "boundary"},
		{"plugin_grants", "instance_id", "grant_json", "", "plugin"},
	} {
		rows, err := tx.QueryContext(ctx, `select `+spec.key+`,`+spec.column+` from `+spec.table+spec.suffix)
		if err != nil {
			return err
		}
		type change struct {
			key   any
			value string
		}
		var changes []change
		for rows.Next() {
			var key any
			var raw string
			if err := rows.Scan(&key, &raw); err != nil {
				rows.Close()
				return err
			}
			if value, changed := removeServerAccess(raw, spec.kind, serverID); changed {
				changes = append(changes, change{key, value})
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, change := range changes {
			extra := ""
			if spec.kind == "plugin" || spec.table == "mcp_privileged_grants" {
				extra = ",revision=revision+1"
			}
			if _, err := tx.ExecContext(ctx, `update `+spec.table+` set `+spec.column+`=?`+extra+` where `+spec.key+`=?`, change.value, change.key); err != nil {
				return err
			}
		}
	}
	// Scrub deleted server ID from global_probe_runs.server_ids_json so scoped
	// principals for a recycled server ID cannot access prior runs.
	if err := scrubGlobalProbeRunServerIDTx(ctx, tx, serverID); err != nil {
		return err
	}
	// Targets retain their historical ID, but can no longer retry or bind a new
	// deployment to the replacement server. Scoped readers cannot see them.
	for _, table := range []string{
		"traffic_tail_streams",
		"device_retirement_targets",
		"device_retirement_nodes",
		"configuration_sync_intents",
	} {
		if _, err := tx.ExecContext(ctx, `delete from `+table+` where server_id=?`, serverID); err != nil {
			return err
		}
	}
	// Clear all account_activity_v1_* tables (no FK to servers(id)) so a
	// recycled server ID starts with a clean boot generation, stream state,
	// pending inbox, checkpoints, counters, expectations, and coverage.
	for _, table := range []string{
		"account_activity_v1_boot_generation",
		"account_activity_v1_retired_boot",
		"account_activity_v1_checkpoint",
		"account_activity_v1_stream",
		"account_activity_v1_inbox",
		"account_activity_v1_counter",
		"account_activity_v1_expected",
		"account_activity_v1_coverage",
	} {
		if _, err := tx.ExecContext(ctx, `delete from `+table+` where server=?`, serverID); err != nil {
			return err
		}
	}
	// Clear per-server CF Mesh operations (avoiding stale active activations
	// blocking a recycled server ID) and detach cloud cleanup records while
	// preserving pending Cloudflare node removals.
	if _, err := tx.ExecContext(ctx, `delete from mesh_operations where server_id=? or target_server_id=?`, serverID, serverID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `update mesh_cloud_cleanups set server_id=null, updated_at=? where server_id=?`, now(), serverID); err != nil {
		return err
	}
	// Defense-in-depth cleanup for pre-recycling databases that may still hold
	// un-FK'd per-server settings, incidents, isolations, or custom DNS lists.
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`delete from node_publication_isolations where server_id=? or incident_id in (select id from node_incidents where server_id=?)`, []any{serverID, serverID}},
		{`delete from node_incidents where server_id=?`, []any{serverID}},
		{`delete from server_dns_policies where server_id=?`, []any{serverID}},
		{`delete from dns_lists where owner_server_id=?`, []any{serverID}},
		{`delete from app_settings where key in ('server_proxy_dscp.'||?||'.enabled','server_proxy_dscp.'||?||'.desired','server_proxy_dscp.'||?||'.report')`, []any{serverID, serverID, serverID}},
		{`delete from app_settings where key='server_stealth_layout.'||?`, []any{serverID}},
		{`delete from app_settings where key in ('server_runtime_security.'||?||'.desired', 'server_runtime_security.'||?||'.report')`, []any{serverID, serverID}},
	} {
		if _, err := tx.ExecContext(ctx, stmt.query, stmt.args...); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `update task_operation_targets set state=case when state in ('succeeded','no_change','failed','rollback_failed','unknown') then state else 'superseded' end,cause_code='server_deleted' where target_type='server' and target_id=?`, strconv.FormatInt(serverID, 10))
	return err
}

func scrubGlobalProbeRunServerIDTx(ctx context.Context, tx *sql.Tx, serverID int64) error {
	rows, err := tx.QueryContext(ctx, `select id,server_ids_json from global_probe_runs where server_ids_json like ?`, "%"+strconv.FormatInt(serverID, 10)+"%")
	if err != nil {
		return err
	}
	type change struct {
		id    int64
		value string
	}
	var changes []change
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return err
		}
		if updated, changed := removeServerID(json.RawMessage(raw), serverID); changed {
			changes = append(changes, change{id: id, value: string(updated)})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range changes {
		if _, err := tx.ExecContext(ctx, `update global_probe_runs set server_ids_json=? where id=?`, c.value, c.id); err != nil {
			return err
		}
	}
	return nil
}

func removeServerAccess(raw, kind string, serverID int64) (string, bool) {
	var root map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &root) != nil || root == nil {
		return raw, false
	}
	changed := false
	switch kind {
	case "filter":
		if ids, removed := removeServerID(root["server_ids"], serverID); removed {
			root["server_ids"] = ids
			changed = true
		}
		if scope, removed := removeServerSelection(root["servers"], "mode", serverID); removed {
			root["servers"] = scope
			changed = true
		}
	case "boundary":
		var resources map[string]json.RawMessage
		if json.Unmarshal(root["resources"], &resources) == nil {
			if scope, removed := removeServerSelection(resources["server"], "selection", serverID); removed {
				resources["server"] = scope
				root["resources"], _ = json.Marshal(resources)
				changed = true
			}
		}
	case "plugin":
		var capabilities map[string]map[string]json.RawMessage
		if json.Unmarshal(root["capabilities"], &capabilities) == nil {
			for name, scope := range capabilities {
				if ids, removed := removeServerID(scope["servers"], serverID); removed {
					if string(ids) == "[]" {
						delete(capabilities, name)
					} else {
						scope["servers"] = ids
					}
					changed = true
				}
			}
			if changed {
				root["capabilities"], _ = json.Marshal(capabilities)
			}
		}
	}
	if !changed {
		return raw, false
	}
	encoded, _ := json.Marshal(root)
	return string(encoded), true
}

func removeServerSelection(raw json.RawMessage, modeKey string, serverID int64) (json.RawMessage, bool) {
	var scope map[string]json.RawMessage
	if json.Unmarshal(raw, &scope) != nil || scope == nil {
		return raw, false
	}
	ids, removed := removeServerID(scope["ids"], serverID)
	if !removed {
		return raw, false
	}
	scope["ids"] = ids
	// all+include_future is intentionally a grant to newly created servers.
	if string(ids) == "[]" && (string(scope[modeKey]) != `"all"` || (modeKey == "selection" && string(scope["include_future"]) != "true")) {
		scope[modeKey] = json.RawMessage(`"none"`)
	}
	encoded, _ := json.Marshal(scope)
	return encoded, true
}

func removeServerID(raw json.RawMessage, serverID int64) (json.RawMessage, bool) {
	var ids []json.RawMessage
	if json.Unmarshal(raw, &ids) != nil {
		return raw, false
	}
	want := strconv.FormatInt(serverID, 10)
	kept := make([]json.RawMessage, 0, len(ids))
	for _, id := range ids {
		var value string
		if json.Unmarshal(id, &value) != nil {
			value = string(id)
		}
		if value != want {
			kept = append(kept, id)
		}
	}
	if len(kept) == len(ids) {
		return raw, false
	}
	encoded, _ := json.Marshal(kept)
	return encoded, true
}
