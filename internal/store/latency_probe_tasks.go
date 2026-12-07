package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
)

const (
	latencyProbeTaskMinInterval = 30
	latencyProbeTaskMaxInterval = 86400
	latencyProbeTaskMaxServers  = 512
	latencyProbeTaskMaxNameLen  = 60
)

func latencyProbeTargetLabel(province, carrier string) string {
	province = strings.TrimSpace(province)
	carrier = strings.TrimSpace(carrier)
	switch {
	case province == "" && carrier == "":
		return ""
	case province == "":
		return carrier
	case carrier == "":
		return province
	default:
		return province + " · " + carrier
	}
}

// LatencyProbeTargetLabel renders the default display label for a probe target.
func LatencyProbeTargetLabel(province, carrier string) string {
	return latencyProbeTargetLabel(province, carrier)
}

func normalizeLatencyProbeTask(task *model.LatencyProbeTask) error {
	if task == nil {
		return errors.New("延迟探测任务为空")
	}
	task.PresetID = strings.TrimSpace(task.PresetID)
	task.Province = strings.TrimSpace(task.Province)
	task.Carrier = strings.TrimSpace(task.Carrier)
	task.Address = strings.TrimSpace(task.Address)
	if task.Address == "" && task.PresetID == "" {
		return errors.New("请填写目标地址或选择运营商预设")
	}
	if task.Address == "" && !ValidLatencyProbePresetID(task.PresetID) {
		return errors.New("运营商预设无效")
	}
	if task.Method == "" {
		task.Method = model.LatencyProbeModeTCP
	}
	switch task.Method {
	case model.LatencyProbeModeTCP:
		if task.Port == 0 {
			task.Port = 80
		}
		if task.Port < 1 || task.Port > 65535 {
			return errors.New("TCP 端口需要在 1–65535 之间")
		}
	case model.LatencyProbeModeICMP:
		task.Port = 0
	case model.LatencyProbeModeHTTP:
		task.Port = 0
		if task.Address == "" {
			return errors.New("HTTP 探测需要填写完整 URL")
		}
	default:
		return errors.New("探测方式必须是 TCP、Ping 或 HTTP")
	}
	task.Family = strings.TrimSpace(task.Family)
	switch task.Family {
	case "":
		task.Family = model.NetworkFamilyAuto
		if task.Address == "" {
			task.Family = model.NetworkFamilyIPv4
		}
	case model.NetworkFamilyAuto, model.NetworkFamilyIPv4, model.NetworkFamilyIPv6:
	default:
		return errors.New("地址族必须是 IPv4、IPv6 或自动")
	}
	if task.Address != "" {
		if err := ValidateNetworkProbeAddress(task.Address, task.Method); err != nil {
			return err
		}
		if literal := NetworkProbeAddressFamily(task.Address, task.Method); literal != "" && task.Family != model.NetworkFamilyAuto && task.Family != literal {
			return errors.New("目标 IP 地址与所选地址族不一致")
		}
		if task.Method == model.LatencyProbeModeHTTP {
			u, _ := url.Parse(task.Address)
			u.Host = strings.ToLower(u.Host)
			task.Address = u.String()
		} else {
			task.Address = strings.ToLower(task.Address)
		}
		task.PresetID, task.Province, task.Carrier = "", "", ""
	}
	task.Name = strings.TrimSpace(task.Name)
	if task.Name == "" {
		task.Name = latencyProbeTargetLabel(task.Province, task.Carrier)
		if task.Name == "" {
			task.Name = task.PresetID
		}
		if task.Name != "" && task.Family == model.NetworkFamilyIPv6 {
			task.Name += " IPv6"
		}
		if task.Name == "" {
			task.Name = string([]rune(task.Address)[:min(len([]rune(task.Address)), latencyProbeTaskMaxNameLen)])
		}
	}
	if len([]rune(task.Name)) > latencyProbeTaskMaxNameLen {
		return errors.New("任务名称过长")
	}
	if task.IntervalSeconds == 0 {
		task.IntervalSeconds = 300
	}
	if task.IntervalSeconds < latencyProbeTaskMinInterval || task.IntervalSeconds > latencyProbeTaskMaxInterval {
		return errors.New("探测间隔需要在 30 秒到 86400 秒之间")
	}
	seen := make(map[int64]bool, len(task.ServerIDs))
	servers := make([]int64, 0, len(task.ServerIDs))
	for _, id := range task.ServerIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			servers = append(servers, id)
		}
	}
	if len(servers) > latencyProbeTaskMaxServers {
		return errors.New("单个任务关联的服务器过多")
	}
	sort.Slice(servers, func(i, j int) bool { return servers[i] < servers[j] })
	task.ServerIDs = servers
	return nil
}

func (s *Store) scanLatencyProbeTasks(ctx context.Context, query string, args ...any) ([]model.LatencyProbeTask, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tasks := make([]model.LatencyProbeTask, 0)
	for rows.Next() {
		var task model.LatencyProbeTask
		var enabled int
		var createdAt, updatedAt string
		if err := rows.Scan(&task.ID, &task.Name, &task.PresetID, &task.Province, &task.Carrier, &task.IntervalSeconds, &task.Method, &task.Family, &task.Address, &task.Port, &enabled, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		task.Enabled = enabled == 1
		task.CreatedAt = parseTime(createdAt)
		task.UpdatedAt = parseTime(updatedAt)
		task.ServerIDs = []int64{}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tasks, nil
}

func (s *Store) attachLatencyProbeTaskServers(ctx context.Context, tasks []model.LatencyProbeTask) error {
	if len(tasks) == 0 {
		return nil
	}
	byID := make(map[int64]*model.LatencyProbeTask, len(tasks))
	for i := range tasks {
		byID[tasks[i].ID] = &tasks[i]
	}
	rows, err := s.db.QueryContext(ctx, `select task_id,server_id from latency_probe_task_servers order by task_id,server_id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var taskID, serverID int64
		if err := rows.Scan(&taskID, &serverID); err != nil {
			return err
		}
		if task := byID[taskID]; task != nil {
			task.ServerIDs = append(task.ServerIDs, serverID)
		}
	}
	return rows.Err()
}

// ListLatencyProbeTasks returns every probe task with its assigned servers.
func (s *Store) ListLatencyProbeTasks(ctx context.Context) ([]model.LatencyProbeTask, error) {
	tasks, err := s.scanLatencyProbeTasks(ctx, `select id,name,preset_id,province,carrier,interval_seconds,method,family,address,port,enabled,created_at,updated_at from latency_probe_tasks order by name,id`)
	if err != nil {
		return nil, err
	}
	if err := s.attachLatencyProbeTaskServers(ctx, tasks); err != nil {
		return nil, err
	}
	return tasks, nil
}

// GetLatencyProbeTask loads one probe task by identifier.
func (s *Store) GetLatencyProbeTask(ctx context.Context, id int64) (*model.LatencyProbeTask, error) {
	tasks, err := s.scanLatencyProbeTasks(ctx, `select id,name,preset_id,province,carrier,interval_seconds,method,family,address,port,enabled,created_at,updated_at from latency_probe_tasks where id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(tasks) == 0 {
		return nil, sql.ErrNoRows
	}
	if err := s.attachLatencyProbeTaskServers(ctx, tasks); err != nil {
		return nil, err
	}
	return &tasks[0], nil
}

// ListLatencyProbeTasksForServer returns the enabled probe tasks assigned to one server.
func (s *Store) ListLatencyProbeTasksForServer(ctx context.Context, serverID int64) ([]model.LatencyProbeTask, error) {
	tasks, err := s.scanLatencyProbeTasks(ctx, `select t.id,t.name,t.preset_id,t.province,t.carrier,t.interval_seconds,t.method,t.family,t.address,t.port,t.enabled,t.created_at,t.updated_at from latency_probe_tasks t join latency_probe_task_servers m on m.task_id=t.id where m.server_id=? and t.enabled=1 order by t.name,t.id`, serverID)
	if err != nil {
		return nil, err
	}
	for i := range tasks {
		tasks[i].ServerIDs = []int64{serverID}
	}
	return tasks, nil
}

// ValidateLatencyProbeTask normalizes a probe task and reports the same rejection
// reasons SaveLatencyProbeTask would raise, without writing anything.
func (s *Store) ValidateLatencyProbeTask(ctx context.Context, task *model.LatencyProbeTask) error {
	if err := normalizeLatencyProbeTask(task); err != nil {
		return err
	}
	var conflicts int
	if err := s.db.QueryRowContext(ctx, `select count(*) from latency_probe_tasks where name=? and id<>?`, task.Name, task.ID).Scan(&conflicts); err != nil {
		return err
	}
	if conflicts > 0 {
		return errors.New("已存在同名的延迟探测任务")
	}
	return nil
}

// SaveLatencyProbeTask creates or updates one probe task together with its server assignment.
func (s *Store) SaveLatencyProbeTask(ctx context.Context, task *model.LatencyProbeTask) error {
	if err := normalizeLatencyProbeTask(task); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var conflicts int
	if err := tx.QueryRowContext(ctx, `select count(*) from latency_probe_tasks where name=? and id<>?`, task.Name, task.ID).Scan(&conflicts); err != nil {
		return err
	}
	if conflicts > 0 {
		return errors.New("已存在同名的延迟探测任务")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if task.ID == 0 {
		result, err := tx.ExecContext(ctx, `insert into latency_probe_tasks(name,preset_id,province,carrier,interval_seconds,method,family,address,port,enabled,created_at,updated_at) values(?,?,?,?,?,?,?,?,?,?,?,?)`, task.Name, task.PresetID, task.Province, task.Carrier, task.IntervalSeconds, task.Method, task.Family, task.Address, task.Port, boolInt(task.Enabled), now, now)
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil {
			return err
		}
		task.ID = id
		task.CreatedAt = parseTime(now)
	} else {
		result, err := tx.ExecContext(ctx, `update latency_probe_tasks set name=?,preset_id=?,province=?,carrier=?,interval_seconds=?,method=?,family=?,address=?,port=?,enabled=?,updated_at=? where id=?`, task.Name, task.PresetID, task.Province, task.Carrier, task.IntervalSeconds, task.Method, task.Family, task.Address, task.Port, boolInt(task.Enabled), now, task.ID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return sql.ErrNoRows
		}
	}
	task.UpdatedAt = parseTime(now)
	if _, err := tx.ExecContext(ctx, `delete from latency_probe_task_servers where task_id=?`, task.ID); err != nil {
		return err
	}
	stored := make([]int64, 0, len(task.ServerIDs))
	for _, serverID := range task.ServerIDs {
		var exists int
		if err := tx.QueryRowContext(ctx, `select count(*) from servers where id=?`, serverID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `insert or ignore into latency_probe_task_servers(task_id,server_id) values(?,?)`, task.ID, serverID); err != nil {
			return err
		}
		stored = append(stored, serverID)
	}
	task.ServerIDs = stored
	return tx.Commit()
}

// DeleteLatencyProbeTask removes one probe task, its server assignment and results.
// The core deletion commits first so a degraded history database never prevents
// removing a core probe task; history rows are cleaned immediately when
// available or queued for background cleanup.
func (s *Store) DeleteLatencyProbeTask(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `delete from latency_probe_tasks where id=?`, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	history, err := s.historyDB()
	if err != nil {
		if queueErr := s.QueueHistoryCleanup(ctx, "latency_probe_task", id); queueErr != nil {
			return queueErr
		}
		s.invalidateLatencyHistory()
		return nil
	}
	serverIDs, err := s.purgeLatencyProbeTaskHistoryNow(ctx, history, id)
	if err != nil {
		if queueErr := s.QueueHistoryCleanup(ctx, "latency_probe_task", id); queueErr != nil {
			return err
		}
		s.invalidateLatencyHistory()
		return nil
	}
	s.invalidateLatencyHistory(serverIDs...)
	return nil
}

func (s *Store) purgeLatencyProbeTaskHistoryNow(ctx context.Context, history *countingDB, id int64) ([]int64, error) {
	serverIDs, err := queryInt64sDB(ctx, history, `select server_id from server_latency_probe_results where task_id=? union select server_id from latency_rollup_buckets where task_id=?`, id, id)
	if err != nil {
		return nil, err
	}
	historyTx, err := history.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer historyTx.Rollback()
	if _, err := historyTx.ExecContext(ctx, `update latency_rollup_state set generation=generation+1,updated_at=? where id=1`, now()); err != nil {
		return nil, err
	}
	if _, err := historyTx.ExecContext(ctx, `delete from latency_rollup_buckets where task_id=?`, id); err != nil {
		return nil, err
	}
	if _, err := historyTx.ExecContext(ctx, `delete from server_latency_probe_results where task_id=?`, id); err != nil {
		return nil, err
	}
	if err := historyTx.Commit(); err != nil {
		return nil, err
	}
	return serverIDs, nil
}

// migrateLatencyProbeTasks converts the former per-server regional selection into standalone probe tasks.
func (s *Store) migrateLatencyProbeTasks(ctx context.Context) error {
	const key = "migration.controller-db-20260905-latency-probe-tasks"
	var marker string
	if err := s.db.QueryRowContext(ctx, `select value from app_settings where key=?`, key).Scan(&marker); err == nil {
		return nil
	} else if err != sql.ErrNoRows {
		return err
	}
	if err := s.ensureColumn(ctx, "server_latency_probe_settings", "regions_json", `alter table server_latency_probe_settings add column regions_json text not null default '[]'`); err != nil {
		return err
	}
	type legacyTask struct {
		interval  int
		serverIDs []int64
	}
	rows, err := s.db.QueryContext(ctx, `select server_id,interval_seconds,regions_json from server_latency_probe_settings where trim(coalesce(regions_json,''))<>'' and regions_json<>'[]'`)
	if err != nil {
		return err
	}
	grouped := map[model.LatencyProbeRegion]*legacyTask{}
	order := []model.LatencyProbeRegion{}
	for rows.Next() {
		var serverID int64
		var interval int
		var regionsJSON string
		if err := rows.Scan(&serverID, &interval, &regionsJSON); err != nil {
			rows.Close()
			return err
		}
		var regions []model.LatencyProbeRegion
		if err := json.Unmarshal([]byte(regionsJSON), &regions); err != nil {
			continue
		}
		if interval < latencyProbeTaskMinInterval {
			interval = latencyProbeTaskMinInterval
		}
		if interval > latencyProbeTaskMaxInterval {
			interval = latencyProbeTaskMaxInterval
		}
		for _, region := range regions {
			region.Province = strings.TrimSpace(region.Province)
			region.Carrier = strings.TrimSpace(region.Carrier)
			if region.Province == "" || region.Carrier == "" {
				continue
			}
			entry := grouped[region]
			if entry == nil {
				entry = &legacyTask{interval: interval}
				grouped[region] = entry
				order = append(order, region)
			}
			if interval < entry.interval {
				entry.interval = interval
			}
			entry.serverIDs = append(entry.serverIDs, serverID)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	sort.Slice(order, func(i, j int) bool {
		if order[i].Province == order[j].Province {
			return order[i].Carrier < order[j].Carrier
		}
		return order[i].Province < order[j].Province
	})
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, region := range order {
		entry := grouped[region]
		name := latencyProbeTargetLabel(region.Province, region.Carrier)
		var exists int
		if err := tx.QueryRowContext(ctx, `select count(*) from latency_probe_tasks where name=?`, name).Scan(&exists); err != nil {
			return err
		}
		if exists > 0 {
			continue
		}
		result, err := tx.ExecContext(ctx, `insert into latency_probe_tasks(name,preset_id,province,carrier,interval_seconds,family,enabled,created_at,updated_at) values(?,?,?,?,?,'ipv4',1,?,?)`, name, LatencyProbePresetIDFor(region.Province, region.Carrier), region.Province, region.Carrier, entry.interval, now, now)
		if err != nil {
			return err
		}
		taskID, err := result.LastInsertId()
		if err != nil {
			return err
		}
		for _, serverID := range entry.serverIDs {
			if _, err := tx.ExecContext(ctx, `insert or ignore into latency_probe_task_servers(task_id,server_id) values(?,?)`, taskID, serverID); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `update server_latency_probe_settings set regions_json='[]' where regions_json<>'[]'`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `insert into app_settings(key,value,updated_at) values(?,?,?)`, key, "completed", now); err != nil {
		return err
	}
	return tx.Commit()
}

// NetworkProbeAddressFamily returns the family of an IP-literal probe target,
// or "" when the target is a hostname.
func NetworkProbeAddressFamily(address string, method model.LatencyProbeMode) string {
	host := address
	if method == model.LatencyProbeModeHTTP {
		u, err := url.Parse(address)
		if err != nil {
			return ""
		}
		host = u.Hostname()
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	if addr.Unmap().Is4() {
		return model.NetworkFamilyIPv4
	}
	return model.NetworkFamilyIPv6
}

// ValidateNetworkProbeAddress validates operator-supplied network probe destinations.
func ValidateNetworkProbeAddress(address string, method model.LatencyProbeMode) error {
	host := address
	if method == model.LatencyProbeModeHTTP {
		u, err := url.Parse(address)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || len(address) > 2048 {
			return errors.New("请输入不含凭据或片段的 HTTP / HTTPS URL")
		}
		if u.Port() != "" {
			port, err := strconv.Atoi(u.Port())
			if err != nil || port < 1 || port > 65535 {
				return errors.New("HTTP 端口无效")
			}
		}
		host = u.Hostname()
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if host == "" || len(host) > 253 {
		return errors.New("请输入 IP 地址或主机名")
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(labels) > 1 && len(labels[len(labels)-1]) < 2 {
		return errors.New("目标域名无效")
	}
	if len(labels) > 1 {
		for _, c := range strings.ToLower(labels[len(labels)-1]) {
			if c < 'a' || c > 'z' {
				return errors.New("目标域名无效")
			}
		}
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("目标域名无效")
		}
		for _, c := range strings.ToLower(label) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return errors.New("目标域名无效")
			}
		}
	}
	return nil
}

func (s *Store) migrateNetworkProbeTaskFields(ctx context.Context) error {
	for _, column := range []struct{ name, ddl string }{
		{"method", "alter table latency_probe_tasks add column method text not null default 'tcp'"},
		{"address", "alter table latency_probe_tasks add column address text not null default ''"},
		{"port", "alter table latency_probe_tasks add column port integer not null default 80"},
		{"preset_id", "alter table latency_probe_tasks add column preset_id text not null default ''"},
	} {
		if err := s.ensureColumn(ctx, "latency_probe_tasks", column.name, column.ddl); err != nil {
			return err
		}
	}
	return s.migrateLatencyProbeTaskFamily(ctx)
}

// migrateLatencyProbeTaskFamily adds the per-task address family. Preset tasks
// created before it measured both families of a preset in one task; they become
// IPv4 tasks, and an operator who wants IPv6 adds a second task. Custom-address
// tasks keep auto, which is the dialing behavior they had.
func (s *Store) migrateLatencyProbeTaskFamily(ctx context.Context) error {
	var tables, present int
	if err := s.db.QueryRowContext(ctx, `select count(*) from sqlite_master where type='table' and name='latency_probe_tasks'`).Scan(&tables); err != nil || tables == 0 {
		return err
	}
	if err := s.db.QueryRowContext(ctx, `select count(*) from pragma_table_info('latency_probe_tasks') where name='family'`).Scan(&present); err != nil || present > 0 {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `alter table latency_probe_tasks add column family text not null default 'auto'`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `update latency_probe_tasks set family='ipv4' where address=''`); err != nil {
		return err
	}
	return tx.Commit()
}

// ValidLatencyProbePresetID reports whether id has the shape of a stable
// probe-resource identifier: lowercase ASCII words joined by single hyphens.
func ValidLatencyProbePresetID(id string) bool {
	if id == "" || len(id) > 64 || id[0] == '-' || id[len(id)-1] == '-' || strings.Contains(id, "--") {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// latencyProbeCarrierCodes is the fixed carrier code table of the v2 probe
// resource (resource/probe/probe-targets-cn-v2.json).
var latencyProbeCarrierCodes = map[string]string{"中国移动": "cm", "中国电信": "ct", "中国联通": "cu", "中国广电": "cbn", "教育网": "edu"}

// LatencyProbePresetIDFor derives the v2 preset ID for a province and
// carrier name, or "" when either is not in the fixed tables.
func LatencyProbePresetIDFor(province, carrier string) string {
	provinceCode := core.LatencyProvinceCode(province)
	carrierCode := latencyProbeCarrierCodes[strings.TrimSpace(carrier)]
	if provinceCode == "" || carrierCode == "" {
		return ""
	}
	return provinceCode + "-" + carrierCode
}

// migrateLatencyProbeTaskPresetIDs binds region tasks, which used to be
// resolved by province and carrier name, to the stable v2 preset ID. A task
// whose names are not in the fixed tables keeps an empty preset and resolves
// no targets until an operator picks a preset again. It only touches rows
// that have neither an address nor a preset, so it is safe on every start.
func (s *Store) migrateLatencyProbeTaskPresetIDs(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `select id,province,carrier from latency_probe_tasks where address='' and preset_id=''`)
	if err != nil {
		return err
	}
	type binding struct {
		id       int64
		presetID string
	}
	bindings := []binding{}
	for rows.Next() {
		var id int64
		var province, carrier string
		if err := rows.Scan(&id, &province, &carrier); err != nil {
			rows.Close()
			return err
		}
		if presetID := LatencyProbePresetIDFor(province, carrier); presetID != "" {
			bindings = append(bindings, binding{id, presetID})
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, item := range bindings {
		if _, err := tx.ExecContext(ctx, `update latency_probe_tasks set preset_id=? where id=? and preset_id=''`, item.presetID, item.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
