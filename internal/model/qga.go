package model

import (
	"slices"
	"strings"
	"time"
)

const QGACapability = "qga_security_v1"
const QGATask = "qga_policy"

type QGAPolicy struct {
	Monitor bool     `json:"monitor"`
	Medium  bool     `json:"medium"`
	Mode    string   `json:"mode"`
	Deny    []string `json:"deny"`
}

var QGAGroups = map[string][]string{
	"exec":        {"guest-exec", "guest-exec-status"},
	"password":    {"guest-set-user-password"},
	"keys_read":   {"guest-ssh-get-authorized-keys"},
	"keys_add":    {"guest-ssh-add-authorized-keys"},
	"keys_remove": {"guest-ssh-remove-authorized-keys"},
	"file_read":   {"guest-file-read"},
	"file_write":  {"guest-file-write", "guest-file-flush"},
	"time":        {"guest-set-time"},
	"shutdown":    {"guest-shutdown"},
	"freeze":      {"guest-fsfreeze-freeze", "guest-fsfreeze-freeze-list", "guest-fsfreeze-thaw"},
}
var QGAQueries = []string{"guest-sync", "guest-sync-delimited", "guest-ping", "guest-info", "guest-get-time", "guest-get-osinfo", "guest-get-host-name", "guest-get-vcpus", "guest-get-memory-blocks", "guest-get-memory-block-info", "guest-get-disks", "guest-get-fsinfo", "guest-get-diskstats", "guest-network-get-interfaces", "guest-fsfreeze-status"}

func (p QGAPolicy) Valid() bool {
	if p.Mode != "custom" {
		return len(p.Deny) == 0 && slices.Contains([]string{"observe", "recommended", "readonly"}, p.Mode)
	}
	seen := map[string]bool{}
	for _, k := range p.Deny {
		if seen[k] || QGAGroups[k] == nil {
			return false
		}
		seen[k] = true
	}
	// Opening a file can itself truncate it. Treat file access as one boundary.
	return len(seen) > 0 && seen["file_read"] == seen["file_write"] && seen["exec"] && seen["file_read"]
}
func (p QGAPolicy) RPCs() []string {
	if p.Mode == "readonly" {
		return slices.Clone(QGAQueries)
	}
	groups := p.Deny
	if p.Mode == "recommended" {
		groups = []string{"exec", "password", "keys_read", "keys_add", "keys_remove", "file_read", "file_write"}
	}
	var out []string
	for _, k := range groups {
		out = append(out, QGAGroups[k]...)
	}
	if slices.Contains(groups, "file_read") {
		out = append(out, "guest-file-open", "guest-file-close", "guest-file-seek")
	}
	slices.Sort(out)
	return out
}

type QGARequest struct {
	Revision int64     `json:"revision"`
	Policy   QGAPolicy `json:"policy"`
}
type QGAStatus struct {
	Service    string    `json:"service"`
	Version    string    `json:"version"`
	Channel    bool      `json:"channel"`
	Journal    string    `json:"journal"`
	Protection string    `json:"protection"`
	Revision   int64     `json:"revision"`
	Dropped    uint64    `json:"dropped"`
	Checked    time.Time `json:"checked"`
}
type QGAEvent struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Last   time.Time `json:"last"`
	RPC    string    `json:"rpc"`
	Risk   string    `json:"risk"`
	Reason string    `json:"reason"`
	Result string    `json:"result"`
	SHA256 string    `json:"sha256,omitempty"`
	Count  int       `json:"count"`
}
type QGABatch struct {
	Status QGAStatus  `json:"status"`
	Events []QGAEvent `json:"events"`
}

var QGAReasons = map[string]string{
	"常规查询": "low", "文件访问": "medium", "状态查询": "medium", "系统变更": "medium", "未知操作": "medium", "网络配置变更": "medium",
	"程序或脚本执行": "high", "编码脚本": "high", "敏感文件访问": "high", "修改账户密码": "high", "SSH 授权密钥访问或变更": "high", "写入系统配置": "high", "日志采集缺口": "high", "防护策略异常": "high", "监测中断": "high", "监测恢复": "info", "防护恢复": "info", "采集队列溢出": "high",
}

func KnownQGARPC(r string) bool {
	if slices.Contains(QGAQueries, r) || slices.Contains([]string{"guest-file-open", "guest-file-close", "guest-file-seek", "guest-network-set-interfaces", "unknown", "monitor"}, r) {
		return true
	}
	for _, v := range QGAGroups {
		if slices.Contains(v, r) {
			return true
		}
	}
	return false
}
func QGARisk(rpc, body string) string {
	s := strings.ToLower(body)
	switch {
	case rpc == "guest-set-user-password":
		return "修改账户密码"
	case strings.HasPrefix(rpc, "guest-ssh-"):
		return "SSH 授权密钥访问或变更"
	case slices.Contains(QGAQueries, rpc):
		return "常规查询"
	case rpc == "guest-exec-status":
		return "状态查询"
	case rpc == "guest-network-set-interfaces":
		return "网络配置变更"
	}
	for _, key := range []string{"history", "/etc/shadow", "/etc/passwd", "/.ssh/", "authorized_keys", "id_rsa", "id_ed25519", "private_key", "/root/", "/etc/ssl/private"} {
		if strings.Contains(s, key) {
			return "敏感文件访问"
		}
	}
	if strings.Contains(s, "/etc/") && (rpc == "guest-exec" || rpc == "guest-file-write" || strings.Contains(s, "mode: w") || strings.Contains(s, "mode: a")) {
		return "写入系统配置"
	}
	if rpc == "guest-exec" {
		return "程序或脚本执行"
	}
	if strings.HasPrefix(rpc, "guest-file-") {
		return "文件访问"
	}
	if rpc == "unknown" {
		return "未知操作"
	}
	return "系统变更"
}
