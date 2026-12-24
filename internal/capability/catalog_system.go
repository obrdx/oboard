package capability

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/OboardProject/oboard/internal/mcpauth"
)

const controllerUpdateForceFinishConfirmation = "强制结束更新任务"

// systemDescriptors builds the system-domain capability set: global settings,
// backups, certificates, approval policies, service accounts, AI providers,
// tool-call audits, and notification channels.

func systemDescriptors(positiveID map[string]any, stringValue, boolValue map[string]any, nullableString, nullableInteger func() map[string]any) []Descriptor {
	adminRead := func(name, description string, input, output json.RawMessage) Descriptor {
		return Descriptor{
			Name: name, Description: description, InputSchema: input, OutputSchema: output,
			RequiredScopes: []string{"settings:read"}, ReadOnly: true, Idempotent: true,
			DataClassification: DataInternal, MCPEnabled: true, AdminOnly: true, MinimumAccess: mcpauth.AccessRead,
			RBACPermission: "admin.settings", ResolveResourceRefs: noRefs,
		}
	}
	adminWrite := func(name, description string, input, output json.RawMessage, risk int, destructive bool) Descriptor {
		return Descriptor{
			Name: name, Description: description, InputSchema: input, OutputSchema: output,
			RequiredScopes: []string{"settings:write"}, RiskClass: risk, ApprovalPolicy: "required",
			Idempotent: true, DataClassification: DataInternal, Destructive: destructive,
			MCPEnabled: true, Executable: true, AdminOnly: true, MinimumAccess: mcpauth.AccessOperate,
			RBACPermission: "admin.settings", ResolveResourceRefs: noRefs,
		}
	}
	stealthConfig := closedObject(map[string]any{
		"enabled":        boolValue,
		"listen_address": map[string]any{"type": "string", "description": "本机监听 IP:端口，支持通配 IP；如 0.0.0.0:24443"},
		"public_address": map[string]any{"type": "string", "minLength": 1, "description": "必填：所有模式 Agent 共用的 AgentLink 专用 IP 或域名:端口；不能使用通配 IP；IPv6 使用 [地址]:端口"},
	}, "enabled", "listen_address", "public_address")
	port := map[string]any{"type": "integer", "minimum": 1, "maximum": 65535}
	oprotoShaping := closedObject(map[string]any{
		"dynamic_record":       boolValue,
		"min_record_size":      map[string]any{"type": "integer", "minimum": 512, "maximum": 65400},
		"max_record_size":      map[string]any{"type": "integer", "minimum": 1024, "maximum": 65400},
		"padding_mode":         map[string]any{"type": "string", "enum": []string{"off", "random", "bucket"}},
		"max_pad_bytes":        map[string]any{"type": "integer", "minimum": 0, "maximum": 2048},
		"max_overhead_percent": map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
		"pacing_max_delay_ms":  map[string]any{"type": "integer", "minimum": 0, "maximum": 25},
		"target_rate_kbps":     map[string]any{"type": "integer", "minimum": 0, "maximum": 10000000},
	})
	oprotoLinks := map[string]any{"type": "array", "maxItems": 64, "items": closedObject(map[string]any{
		"name": stringValue, "sender_server_id": positiveID, "receiver_server_id": positiveID,
		"source_port": port, "source_inbounds": arrayOf(stringValue),
		"receiver": stringValue, "receive_listen": stringValue,
		"target": stringValue, "targets": arrayOf(stringValue), "deny_targets": arrayOf(stringValue),
		"allow_private": boolValue, "next_link": stringValue,
		"mux":       map[string]any{"type": "string", "enum": []string{"auto", "on", "off"}}, "max_links": map[string]any{"type": "integer", "minimum": 1, "maximum": 32},
		"udp":       map[string]any{"type": "string", "enum": []string{"auto", "native", "uot", "off"}},
		"quic_mode": map[string]any{"type": "string", "enum": []string{"allow", "reject_on_uot", "reject"}},
		"shaping":   oprotoShaping,
	}, "name", "sender_server_id", "receiver_server_id", "receiver", "receive_listen")}
	stealthStatus := closedObject(map[string]any{
		"enabled": boolValue, "listen_address": stringValue, "public_address": stringValue,
		"active": boolValue, "error": stringValue, "source": stringValue,
	})
	basePathMigrationAgent := closedObject(map[string]any{
		"server_id": positiveID, "server_name": stringValue, "task_id": map[string]any{"type": "integer"},
		"status": stringValue, "error": stringValue,
	})
	basePathMigration := closedObject(map[string]any{
		"active": boolValue, "direction": stringValue, "current_path": stringValue, "previous_path": stringValue,
		"config_version": map[string]any{"type": "integer"}, "started_at": stringValue,
		"total": map[string]any{"type": "integer"}, "succeeded": map[string]any{"type": "integer"},
		"pending": map[string]any{"type": "integer"}, "running": map[string]any{"type": "integer"},
		"failed": map[string]any{"type": "integer"}, "removed": map[string]any{"type": "integer"},
		"skipped": map[string]any{"type": "integer"}, "percentage": map[string]any{"type": "integer"},
		"can_revoke": boolValue, "can_force": boolValue, "agents": arrayOf(basePathMigrationAgent),
	})
	certificate := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "name": stringValue, "primary_domain": stringValue,
		"wildcard": boolValue, "challenge_type": stringValue, "status": stringValue,
		"not_before": nullableString(), "not_after": nullableString(), "auto_renew": boolValue,
		"issuance_origin": stringValue,
		"last_error":      stringValue, "last_issued_at": nullableString(), "created_at": stringValue, "updated_at": stringValue,
	})
	approvalPolicy := closedObject(map[string]any{
		"id": stringValue, "principal_id": stringValue, "capability": stringValue,
		"mode": stringValue, "allow_risk4": boolValue, "expires_at": nullableString(),
		"resource_filter_configured": boolValue, "created_at": stringValue, "updated_at": stringValue,
	})
	apiPrincipal := closedObject(map[string]any{
		"id": stringValue, "name": stringValue, "enabled": boolValue, "type": stringValue,
		"scopes": stringArray(1, 128), "resource_filter": map[string]any{"type": "object"}, "allowed_cidrs": stringArray(0, 64),
		"rate_limit_per_minute": map[string]any{"type": "integer"},
		"max_concurrency":       map[string]any{"type": "integer"}, "expires_at": nullableString(),
		"last_used_at": nullableString(), "created_at": stringValue, "updated_at": stringValue,
	})
	apiPrincipalFieldProperties := map[string]any{
		"name":                  map[string]any{"type": "string", "minLength": 1, "maxLength": 80},
		"enabled":               boolValue,
		"scopes":                stringArray(1, 128),
		"resource_filter":       map[string]any{"type": "object"},
		"allowed_cidrs":         stringArray(0, 64),
		"rate_limit_per_minute": map[string]any{"type": "integer", "minimum": 1, "maximum": 10000},
		"max_concurrency":       map[string]any{"type": "integer", "minimum": 1, "maximum": 64},
		"expires_at":            nullableString(),
	}
	apiPrincipalCreateFields := closedObject(apiPrincipalFieldProperties, "name", "scopes")
	apiPrincipalUpdateFields := closedObject(apiPrincipalFieldProperties)
	apiToken := closedObject(map[string]any{
		"id": stringValue, "principal_id": stringValue, "prefix": stringValue,
		"expires_at": stringValue, "revoked_at": nullableString(), "last_used_at": nullableString(), "created_at": stringValue,
	})
	aiProvider := closedObject(map[string]any{
		"id": stringValue, "name": stringValue, "enabled": boolValue,
		"api_key_configured": boolValue, "model_count": map[string]any{"type": "integer"},
		"last_error": stringValue, "created_at": stringValue, "updated_at": stringValue,
	})
	toolAudit := closedObject(map[string]any{
		"id": stringValue, "principal_id": stringValue, "capability": stringValue, "status": stringValue,
		"ip": stringValue, "created_at": stringValue,
	})
	notificationChannel := closedObject(map[string]any{
		"id": positiveID, "revision": stringValue, "name": stringValue, "type": stringValue,
		"enabled": boolValue, "events_configured": boolValue, "user_count": map[string]any{"type": "integer"},
		"created_at": stringValue, "updated_at": stringValue,
	})
	telegramBot := closedObject(map[string]any{
		"enabled": boolValue, "configured": boolValue, "token_configured": boolValue,
	})
	controllerBuild := closedObject(map[string]any{
		"version": stringValue, "build": stringValue, "commit": stringValue, "date": stringValue,
	})
	controllerUpdate := closedObject(map[string]any{
		"channel": stringValue, "current": controllerBuild, "available": controllerBuild,
		"update_available": boolValue, "auto_update_enabled": boolValue,
		"auto_update_interval_hours": map[string]any{"type": "integer"}, "auto_update_backup_enabled": boolValue, "can_cancel": boolValue,
		"status": stringValue, "last_checked_at": stringValue, "last_error": stringValue,
		"backup_configured":   boolValue,
		"install_duration_ms": map[string]any{"type": "integer"},
		"restart_duration_ms": map[string]any{"type": "integer"},
		"download": closedObject(map[string]any{
			"target_build": stringValue, "bytes": map[string]any{"type": "integer"}, "total_bytes": map[string]any{"type": "integer"},
			"bytes_per_second": map[string]any{"type": "integer"}, "attempt": map[string]any{"type": "integer"}, "duration_ms": map[string]any{"type": "integer"},
			"last_progress_at": stringValue, "complete": boolValue,
		}),
		"operation": closedObject(map[string]any{
			"active": boolValue, "phase": stringValue, "started_at": stringValue, "target_build": stringValue,
			"progress_percent": map[string]any{"type": "number"},
			"backup": closedObject(map[string]any{
				"total_pages": map[string]any{"type": "integer"}, "remaining_pages": map[string]any{"type": "integer"},
				"size_bytes": map[string]any{"type": "integer"},
			}),
		}),
	})
	agentUpdates := closedObject(map[string]any{
		"target_build": stringValue, "target_version": stringValue, "paused": boolValue, "rolling": boolValue, "manual_rolling": boolValue, "pause_reason": stringValue,
		"attempted": map[string]any{"type": "integer"}, "succeeded": map[string]any{"type": "integer"},
		"failed": map[string]any{"type": "integer"}, "total": map[string]any{"type": "integer"},
		"enrolled": map[string]any{"type": "integer"}, "current": map[string]any{"type": "integer"},
		"pending": map[string]any{"type": "integer"}, "running": map[string]any{"type": "integer"},
		"offline": map[string]any{"type": "integer"}, "max_concurrency": map[string]any{"type": "integer"},
		"effective_concurrency": map[string]any{"type": "integer"}, "startup_quiet_seconds": map[string]any{"type": "integer"},
		"auto_update_enabled": boolValue, "message": stringValue,
		"failure_count": map[string]any{"type": "integer"}, "exhausted_count": map[string]any{"type": "integer"},
		"auto_stopped_count": map[string]any{"type": "integer"}, "manual_created": map[string]any{"type": "integer"},
		"failed_servers": map[string]any{"type": "array", "items": closedObject(map[string]any{
			"server_id": positiveID, "server_name": stringValue, "attempts": map[string]any{"type": "integer"},
			"max_attempts": map[string]any{"type": "integer"}, "last_error": stringValue, "auto_stopped": boolValue,
			"next_retry_at": stringValue,
		})},
	})
	controllerUpdateResult := schemaObject(map[string]any{
		"controller_update": controllerUpdate, "accepted": boolValue,
	}, "controller_update", "accepted")
	notificationChannelFields := closedObject(map[string]any{
		"name":           map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		"type":           map[string]any{"type": "string", "enum": []string{"telegram", "bark"}},
		"enabled":        boolValue,
		"events":         stringArray(1, 64),
		"config_json":    map[string]any{"type": "string", "maxLength": 16384},
		"templates_json": map[string]any{"type": "string", "maxLength": 65536},
		"user_ids":       map[string]any{"type": "array", "maxItems": 256, "items": map[string]any{"type": "integer"}},
	}, "name", "type")
	subscriptionRelay := closedObject(map[string]any{
		"id": positiveID, "name": stringValue, "public_url": stringValue, "status": stringValue,
		"enrolled": boolValue, "active": boolValue, "install_command_preview": stringValue, "version": stringValue, "build": stringValue,
		"commit": stringValue, "os": stringValue, "arch": stringValue, "service_manager": stringValue,
		"update_target_version": stringValue, "update_target_build": stringValue,
		"update_requested_at": nullableString(), "last_seen_at": nullableString(), "last_update_error": stringValue,
		"enrollment_expires_at": nullableString(),
		"created_at":            stringValue, "updated_at": stringValue,
	})
	descriptors := []Descriptor{
		adminRead("settings.get", "读取主控全局设置（审计、订阅、通知、Agent 设置等，不含秘密）", schemaObject(nil), schemaObject(map[string]any{"settings": map[string]any{"type": "object", "properties": map[string]any{"oproto_cold_0rtt_enabled": boolValue, "oproto_links": oprotoLinks, "agent_continue_when_disconnected": boolValue, "stealth_transport": stealthStatus, "storage_diagnostics": storageDiagnosticsSchema()}, "additionalProperties": map[string]any{"type": []string{"string", "number", "integer", "boolean", "array", "object", "null"}}}}, "settings")),
		adminRead("telegram_bot.get", "读取统一 Telegram Bot 状态（不返回 Bot Token）", schemaObject(nil), schemaObject(map[string]any{"telegram_bot": telegramBot}, "telegram_bot")),
		adminRead("controller_update.status", "读取主控更新通道、当前版本、异步更新状态及下载字节、速度、尝试次数和真实耗时", schemaObject(nil), rawSchema(controllerUpdate)),
		adminRead("controller_update.diagnostics", "读取主控更新诊断报告：更新器状态、最近一次更新任务的阶段与耗时，以及主控日志中与更新相关的记录，用于排查更新失败或卡住", schemaObject(nil), schemaObject(map[string]any{
			"generated_at": stringValue, "outcome": stringValue, "report": stringValue,
			"log_lines": map[string]any{"type": "integer"}, "log_available": boolValue, "log_hint": stringValue,
		}, "generated_at", "outcome", "report")),
		adminRead("agent_updates.status", "读取 Agent 滚动更新进度、并发和熔断状态", schemaObject(nil), rawSchema(agentUpdates)),
		adminRead("subscription_relays.list", "列出受管订阅中继及其版本和在线状态（不含身份凭据）", schemaObject(nil), schemaObject(map[string]any{"subscription_relays": arrayOf(subscriptionRelay)}, "subscription_relays")),
		adminRead("backups.list", "列出主控备份与备份设置（不返回恢复密码）", schemaObject(nil), schemaObject(map[string]any{"backups": arrayOf(closedObject(map[string]any{"id": stringValue, "name": stringValue, "origin": stringValue, "local_status": stringValue, "remote_status": stringValue, "size_bytes": map[string]any{"type": "integer"}, "created_at": stringValue})), "settings": closedObject(map[string]any{"enabled": boolValue, "schedule": stringValue, "time": stringValue, "local_retention": map[string]any{"type": "integer"}, "remote_retention": map[string]any{"type": "integer"}, "destination_configured": boolValue, "password_configured": boolValue, "last_success_at": nullableString(), "last_error": stringValue})}, "backups", "settings")),
		adminRead("approval_policies.list", "列出自动化审批策略", schemaObject(nil), rawSchema(arrayOf(approvalPolicy))),
		adminRead("api_principals.list", "列出服务账号（不含令牌）", schemaObject(nil), rawSchema(arrayOf(apiPrincipal))),
		adminRead("api_tokens.list", "列出指定服务账号的令牌元数据（不含令牌明文）", schemaObject(map[string]any{"principal_id": stringValue}, "principal_id"), rawSchema(arrayOf(apiToken))),
		adminRead("ai.providers.list", "列出 AI 供应商（不含 API 密钥）", schemaObject(nil), rawSchema(arrayOf(aiProvider))),
		adminRead("tool_audits.list", "列出自动化工具调用审计", schemaObject(map[string]any{"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 500}}), schemaObject(map[string]any{"audits": arrayOf(toolAudit), "count": map[string]any{"type": "integer"}}, "audits")),
		{Name: "certificates.list", Description: "列出全部 TLS 证书及其状态", InputSchema: schemaObject(nil), OutputSchema: rawSchema(arrayOf(certificate)), RequiredScopes: []string{"certificates:read"}, ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		{Name: "notification_channels.list", Description: "列出通知频道（不含频道密钥）", InputSchema: schemaObject(nil), OutputSchema: rawSchema(arrayOf(notificationChannel)), RequiredScopes: []string{"notifications:read"}, ReadOnly: true, Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, MinimumAccess: mcpauth.AccessRead, ResolveResourceRefs: noRefs},
		adminWrite("settings.update", "修改主控全局设置；stealth_transport 必须单独保存，校验端口后立即生效，所有模式共用 AgentLink，专用地址必填，已有 Agent 使用 AgentLink 时禁止改址或关闭；WebSSH 密码确认开关仅允许管理员在 Web 面板重新验证身份后修改；subscription_relay_url 仅能设为已接入中继的公开地址或空字符串；dns_always_resolve 控制单栈入口是否也允许创建 DNS 解析", schemaObject(map[string]any{"changes": closedObject(map[string]any{
			"stealth_transport": stealthConfig,
			"audit_enabled":     boolValue, "subscription_audit_enabled": boolValue, "connection_audit_enabled": boolValue,
			"audit_action":                           map[string]any{"type": "string", "enum": []string{"restrict", "warn"}},
			"traffic_timezone":                       stringValue,
			"subscription_age_policy":                map[string]any{"type": "string", "enum": []string{"optional", "required"}},
			"dns_always_resolve":                     map[string]any{"type": "boolean", "description": "默认 false。false 时只有双栈入口（entry_ip_mode=auto 且 dns_record_types=both）可以开启 dns_sync_enabled，订阅 Host 用解析域名；仅 IPv4、仅 IPv6、跟随服务器单栈和自定义地址入口不创建解析记录，订阅 Host 直接用 IP，避免为代理入口公开站点式域名。true 时任何入口都可开启 DNS 同步，且已同步入口的订阅 Host 一律使用解析域名。TLS SNI 始终取 certificate_domain，与解析无关；证书通过 DNS-01 申请，不依赖解析到服务器。适用于全部协议。"},
			"auto_sni_enabled":                       map[string]any{"type": "boolean", "description": "默认 false。开启后，新建托管 TLS 证书入口（AnyTLS、Hysteria2、VLESS WS）未显式传入 certificate_domain 时自动按规则生成 SNI，优先于 dns_domain 与 DDNS 继承，彻底与 Host 解耦，且绝不创建 A/AAAA DNS 解析记录。已有入口不受影响。"},
			"auto_sni_base_domain":                   map[string]any{"type": "string", "maxLength": 253, "description": "自动 SNI 使用的固定基础域名（例如 aaa.com）；开启 auto_sni_enabled 时必填。"},
			"auto_sni_subdomain_prefix":              map[string]any{"type": "string", "maxLength": 190, "description": "可选次级域名前缀（例如 speedtest），生成形如 xxx.speedtest.aaa.com 的 SNI，配合泛域名证书 *.speedtest.aaa.com 统一覆盖全网节点；留空则生成 xxx.aaa.com。"},
			"auto_sni_template":                      map[string]any{"type": "string", "maxLength": 64, "description": "动态单标签命名模板，默认 {region}-{server}；支持 {region}、{server}、{server_id}、{port}、{rand}、{rand4}、{rand6}、{rand8}，禁止包含点号（.）以保证单层泛域名覆盖。"},
			"auto_sni_unique_per_inbound":            map[string]any{"type": "boolean", "description": "默认 false：不含随机占位符时同服务器多个 TLS 入口共享同一个 SNI，跨服务器自动去重；true 时同服务器每个入口也会生成独立 SNI。"},
			"subscription_relay_url":                 map[string]any{"type": "string", "maxLength": 2048},
			"subscription_controller_direct_enabled": boolValue,
			"subscription_custom_path_mode":          map[string]any{"type": "string", "enum": []string{"disabled", "selective", "enabled"}},
			"server_default_mtu_mode":                map[string]any{"type": "string", "enum": []string{"disabled", "detect", "apply"}},
			"server_default_bbr_qdisc":               map[string]any{"type": "string", "enum": []string{"off", "fq", "cake", "fq_pie"}, "description": "首次安装 Agent 时与 BBR 搭配的队列算法，默认 fq；off 表示安装时不修改拥塞控制。只在安装阶段生效，已安装服务器需重新运行安装脚本；已签发过接入令牌的服务器保持签发时的选择，不受之后修改影响。内核版本不足时安装脚本自动改用 fq。"},
			"server_default_bbr_cake_bandwidth_mbit": map[string]any{"type": "integer", "minimum": 0, "maximum": 100000, "description": "仅 cake 使用：出站整形带宽（Mbit/s），0 表示不限速。建议设为服务器实际上行带宽的 90%-95%。"},
			"server_default_tcp_tuning_enabled":      boolValue,
			"oproto_cold_0rtt_enabled":               boolValue,
			"oproto_links":                           oprotoLinks,
			"agent_continue_when_disconnected":       boolValue,
			"server_default_time_correction_mode":    map[string]any{"type": "string", "enum": []string{"off", "auto", "ntp"}}, "time_check_ntp_servers": stringArray(0, 8),
			"server_monitoring_retention_days":          map[string]any{"type": "integer", "minimum": 1, "maximum": 30},
			"server_metric_hourly_retention_days":       map[string]any{"type": "integer", "minimum": 7, "maximum": 180},
			"server_metric_daily_retention_days":        map[string]any{"type": "integer", "minimum": 30, "maximum": 730},
			"latency_rollup_retention_days":             map[string]any{"type": "integer", "minimum": 7, "maximum": 365},
			"connection_audit_retention_days":           map[string]any{"type": "integer", "minimum": 1, "maximum": 30},
			"notification_server_offline_after_seconds": map[string]any{"type": "integer", "minimum": 30, "maximum": 86400},
			"notification_server_online_after_seconds":  map[string]any{"type": "integer", "minimum": 0, "maximum": 86400},
			"server_expiry_notify_lead_days":            map[string]any{"type": "array", "minItems": 1, "maxItems": 10, "items": map[string]any{"type": "integer", "minimum": 1, "maximum": 365}},
			"server_expiry_notify_time":                 stringValue,
			"billing_display_currency":                  map[string]any{"type": "string", "pattern": "^[A-Za-z]{3}$", "description": "费用统计默认结算币种（3 位 ISO-4217，默认 CNY）"},
			"billing_exchange_rates":                    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number", "exclusiveMinimum": 0, "maximum": 1000000}, "description": "自定义对 CNY 的汇率映射，如 {\"USD\": 7.25}"},
			"trusted_proxy_cidrs":                       stringArray(0, 64), "controller_log_max_mb": map[string]any{"type": "integer"},
			"controller_log_backups": map[string]any{"type": "integer"}, "registration_enabled": boolValue,
			"remote_terminal_enabled": boolValue, "mcp_enabled": boolValue, "proxy_dscp_enabled": boolValue,
			"resource_download_cn_controller":        boolValue,
			"resource_download_source":               map[string]any{"type": "string", "enum": []string{"controller", "github"}},
			"controller_auto_update_backup_enabled":  map[string]any{"type": "boolean", "description": "默认 false。开启后，主控定时自动更新前先创建加密备份（需已设置备份恢复密码）；关闭时自动更新跳过备份直接升级。"},
			"agent_auto_update_enabled":              boolValue,
			"subscription_relay_auto_update_enabled": boolValue, "update_window_enabled": boolValue,
			"update_window_start_hour":             map[string]any{"type": "integer", "minimum": 0, "maximum": 23},
			"update_window_end_hour":               map[string]any{"type": "integer", "minimum": 0, "maximum": 23},
			"agent_update_max_concurrency":         map[string]any{"type": "integer", "minimum": 0, "maximum": 32},
			"managed_update_startup_quiet_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": 300},
		})}, "changes"), schemaObject(map[string]any{"changed_fields": stringArray(1, 32)}, "changed_fields"), 2, false),
		adminWrite("settings.base_path.retry", "重试面板路径迁移中失败或未创建的 Agent 同步；未接入服务器保持跳过", schemaObject(nil), schemaObject(map[string]any{"migration": basePathMigration}, "migration"), 2, false),
		adminWrite("settings.base_path.force", "强制结束当前面板路径迁移或撤销，忽略仍离线、超时或未更新的 Agent", schemaObject(map[string]any{"confirm": map[string]any{"type": "boolean", "const": true}}, "confirm"), schemaObject(map[string]any{"migration": basePathMigration, "finalized": boolValue}, "migration", "finalized"), 3, true),
		adminWrite("settings.base_path.revoke", "撤销进行中的面板路径迁移，把已更新到新路径的 Agent 改回旧地址；未接入或从未收到新地址的服务器会跳过", schemaObject(map[string]any{"confirm": map[string]any{"type": "boolean", "const": true}}, "confirm"), schemaObject(map[string]any{"redirect_path": stringValue, "migration": basePathMigration}, "redirect_path", "migration"), 3, true),
		adminWrite("telegram_bot.update", "修改统一 Telegram Bot；Bot Token 只写入加密存储，不返回明文", schemaObject(map[string]any{
			"enabled": boolValue, "bot_token": map[string]any{"type": "string", "maxLength": 256},
		}, "enabled"), schemaObject(map[string]any{"telegram_bot": telegramBot}, "telegram_bot"), 3, false),
		adminWrite("controller_update.check", "检查主控更新通道是否有可用版本", schemaObject(nil), controllerUpdateResult, 1, false),
		adminWrite("controller_update.set_channel", "切换主控更新通道并刷新可用版本", schemaObject(map[string]any{"channel": map[string]any{"type": "string", "enum": []string{"stable", "dev"}}}, "channel"), controllerUpdateResult, 3, false),
		adminWrite("controller_update.install", "接受主控更新请求；下载和安装在后台继续。默认跳过更新前备份；skip_backup=false 时先备份数据库。自动更新同样默认不备份，可通过 settings.update 开启 controller_auto_update_backup_enabled", schemaObject(map[string]any{
			"confirm":     map[string]any{"type": "boolean", "const": true},
			"skip_backup": map[string]any{"type": "boolean", "description": "默认 true。true 或省略时跳过更新前数据库备份。false 时先备份。自动更新默认不备份，可通过 controller_auto_update_backup_enabled 开关控制。"},
		}, "confirm"), controllerUpdateResult, 4, false),
		adminWrite("controller_update.cancel", "取消当前可中断的主控更新", schemaObject(map[string]any{"confirm": map[string]any{"type": "boolean", "const": true}}, "confirm"), controllerUpdateResult, 2, false),
		adminWrite("controller_update.force_finish", "不检查当前阶段，强制结束主控更新任务的状态追踪；不会回滚已安装的文件", schemaObject(map[string]any{
			"confirmation": map[string]any{"type": "string", "const": controllerUpdateForceFinishConfirmation},
		}, "confirmation"), controllerUpdateResult, 4, true),
		adminWrite("agent_updates.pause", "暂停 Agent 滚动更新", schemaObject(nil), rawSchema(agentUpdates), 2, false),
		adminWrite("agent_updates.resume", "恢复 Agent 滚动更新", schemaObject(nil), rawSchema(agentUpdates), 2, false),
		adminWrite("agent_updates.retry_failed", "对失败 Agent 各手动重试一次，不改变自动更新额度", schemaObject(nil), rawSchema(agentUpdates), 2, false),
		adminWrite("subscription_relays.create", "创建受管订阅中继并签发一次性接入令牌", schemaObject(map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 80}, "public_url": map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}}, "name", "public_url"), schemaObject(map[string]any{"subscription_relay": subscriptionRelay, "enrollment_expires_at": stringValue}, "subscription_relay", "enrollment_expires_at"), 2, false),
		adminWrite("subscription_relays.update", "修改受管订阅中继名称和公开地址", schemaObject(map[string]any{"relay_id": positiveID, "name": map[string]any{"type": "string", "minLength": 1, "maxLength": 80}, "public_url": map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}}, "relay_id", "name", "public_url"), schemaObject(map[string]any{"subscription_relay": subscriptionRelay}, "subscription_relay"), 2, false),
		adminWrite("subscription_relays.issue_enrollment", "为受管订阅中继重新签发一次性接入令牌", schemaObject(map[string]any{"relay_id": positiveID}, "relay_id"), schemaObject(map[string]any{"relay_id": positiveID, "enrollment_expires_at": stringValue}, "relay_id", "enrollment_expires_at"), 2, false),
		adminWrite("subscription_relays.activate", "将当前在线（最近 2 分钟内有心跳）的受管订阅中继设为订阅公开入口", schemaObject(map[string]any{"relay_id": positiveID}, "relay_id"), schemaObject(map[string]any{"relay_id": positiveID, "active": boolValue}, "relay_id", "active"), 2, false),
		adminWrite("subscription_relays.request_update", "请求指定受管订阅中继更新到当前主控版本", schemaObject(map[string]any{"relay_id": positiveID}, "relay_id"), schemaObject(map[string]any{"relay_id": positiveID, "status": stringValue, "target_version": stringValue, "target_build": stringValue}, "relay_id", "status"), 2, false),
		adminWrite("subscription_relays.delete", "删除受管订阅中继记录", schemaObject(map[string]any{"relay_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "relay_id", "confirm"), schemaObject(map[string]any{"relay_id": positiveID, "deleted": boolValue}, "relay_id", "deleted"), 3, true),
		adminWrite("backups.create", "在后台创建一次手动主控备份", schemaObject(map[string]any{"upload_remote": boolValue}), schemaObject(map[string]any{"backup": closedObject(map[string]any{"id": stringValue, "name": stringValue, "origin": stringValue, "status": stringValue})}, "backup"), 2, false),
		adminWrite("approval_policies.set", "新增或更新一条自动化审批策略", schemaObject(map[string]any{"principal_id": stringValue, "capability": stringValue, "mode": map[string]any{"type": "string", "enum": []string{"denied", "required", "automatic"}}, "allow_risk4": boolValue, "resource_filter": map[string]any{"type": "object"}, "expires_at": nullableString()}, "principal_id", "capability", "mode"), schemaObject(map[string]any{"approval_policy": approvalPolicy}, "approval_policy"), 2, false),
		adminWrite("approval_policies.delete", "删除一条自动化审批策略", schemaObject(map[string]any{"policy_id": stringValue, "confirm": map[string]any{"type": "boolean", "const": true}}, "policy_id", "confirm"), schemaObject(map[string]any{"deleted": boolValue, "policy_id": stringValue}, "deleted"), 2, false),
		adminWrite("api_principals.create", "创建受范围、资源边界和限流约束的服务账号", schemaObject(map[string]any{"service_account": apiPrincipalCreateFields}, "service_account"), schemaObject(map[string]any{"api_principal": apiPrincipal}, "api_principal"), 3, false),
		adminWrite("api_principals.update", "修改服务账号的状态、范围、资源边界或限流", schemaObject(map[string]any{"principal_id": stringValue, "changes": apiPrincipalUpdateFields}, "principal_id", "changes"), schemaObject(map[string]any{"api_principal": apiPrincipal}, "api_principal"), 3, false),
		adminWrite("api_principals.delete", "删除一个服务账号及其令牌", schemaObject(map[string]any{"principal_id": stringValue, "confirm": map[string]any{"type": "boolean", "const": true}}, "principal_id", "confirm"), schemaObject(map[string]any{"deleted": boolValue, "principal_id": stringValue}, "deleted"), 3, true),
		adminWrite("api_tokens.issue", "为服务账号签发一个仅显示一次的访问令牌", schemaObject(map[string]any{"principal_id": stringValue, "expires_at": nullableString()}, "principal_id"), schemaObject(map[string]any{"api_token": stringValue, "token_info": apiToken}, "api_token", "token_info"), 3, false),
		adminWrite("api_tokens.revoke", "撤销指定服务账号的访问令牌", schemaObject(map[string]any{"principal_id": stringValue, "token_id": stringValue, "confirm": map[string]any{"type": "boolean", "const": true}}, "principal_id", "token_id", "confirm"), schemaObject(map[string]any{"revoked": boolValue, "token_info": apiToken}, "revoked", "token_info"), 3, true),
		{Name: "certificates.issue", Description: "为证书发起签发或续期", InputSchema: schemaObject(map[string]any{"certificate_id": positiveID}, "certificate_id"), OutputSchema: schemaObject(map[string]any{"certificate": certificate, "status": stringValue}, "certificate"), RequiredScopes: []string{"certificates:write"}, ResourceTypes: []string{"certificate"}, RiskClass: 2, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: certificateRefFromID},
		{Name: "certificates.delete", Description: "删除一个证书", InputSchema: schemaObject(map[string]any{"certificate_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "certificate_id", "confirm"), OutputSchema: schemaObject(map[string]any{"deleted": boolValue, "certificate_id": positiveID}, "deleted"), RequiredScopes: []string{"certificates:write"}, ResourceTypes: []string{"certificate"}, RiskClass: 3, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, Destructive: true, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: certificateRefFromID},
		{Name: "notification_channels.create", Description: "创建通知频道", InputSchema: schemaObject(map[string]any{"notification_channel": notificationChannelFields}, "notification_channel"), OutputSchema: schemaObject(map[string]any{"notification_channel": notificationChannel}, "notification_channel"), RequiredScopes: []string{"notifications:write"}, RiskClass: 2, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: noRefs},
		{Name: "notification_channels.update", Description: "修改通知频道", InputSchema: schemaObject(map[string]any{"channel_id": positiveID, "changes": notificationChannelFields}, "channel_id", "changes"), OutputSchema: schemaObject(map[string]any{"notification_channel": notificationChannel, "changed_fields": stringArray(1, 32)}, "notification_channel"), RequiredScopes: []string{"notifications:write"}, RiskClass: 2, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: noRefs},
		{Name: "notification_channels.delete", Description: "删除通知频道", InputSchema: schemaObject(map[string]any{"channel_id": positiveID, "confirm": map[string]any{"type": "boolean", "const": true}}, "channel_id", "confirm"), OutputSchema: schemaObject(map[string]any{"deleted": boolValue, "channel_id": positiveID}, "deleted"), RequiredScopes: []string{"notifications:write"}, RiskClass: 3, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, Destructive: true, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: noRefs},
		{Name: "notification_channels.test", Description: "发送一次测试通知", InputSchema: schemaObject(map[string]any{"channel_id": positiveID}, "channel_id"), OutputSchema: schemaObject(map[string]any{"sent": boolValue, "channel_id": positiveID}, "sent"), RequiredScopes: []string{"notifications:write"}, RiskClass: 2, ApprovalPolicy: "required", Idempotent: true, DataClassification: DataInternal, MCPEnabled: true, Executable: true, MinimumAccess: mcpauth.AccessOperate, ResolveResourceRefs: noRefs},
		adminWrite("notification_announcements.create", "向用户发布一条通知公告", schemaObject(map[string]any{"title": map[string]any{"type": "string", "minLength": 1, "maxLength": 200}, "body": map[string]any{"type": "string", "minLength": 1, "maxLength": 4000}, "user_ids": map[string]any{"type": "array", "maxItems": 256, "items": map[string]any{"type": "integer"}}}, "title", "body"), schemaObject(map[string]any{"announcement_id": positiveID, "queued_count": map[string]any{"type": "integer"}}, "announcement_id"), 2, false),
	}
	for index := range descriptors {
		switch descriptors[index].Name {
		case "telegram_bot.update":
			descriptors[index].SensitiveInput = []string{"bot_token"}
			descriptors[index].SealedInput = []string{"bot_token"}
			descriptors[index].DataClassification = DataSensitive
		case "subscription_relays.create", "subscription_relays.issue_enrollment":
			descriptors[index].DataClassification = DataSensitive
			descriptors[index].SensitiveOutput = []string{"enrollment_token"}
		case "api_tokens.issue":
			descriptors[index].DataClassification = DataSensitive
			descriptors[index].SensitiveOutput = []string{"api_token"}
		}
	}
	return descriptors
}

func certificateRefFromID(_ context.Context, input any) ([]mcpauth.ResourceRef, error) {
	object, err := canonicalMap(input)
	if err != nil {
		return nil, err
	}
	id, ok := int64Value(object["certificate_id"])
	if !ok || id <= 0 {
		return nil, errCertificateInput
	}
	return []mcpauth.ResourceRef{{Type: "certificate", ID: strconv.FormatInt(id, 10)}}, nil
}

var errCertificateInput = &systemInputError{message: "certificate_id must be a positive integer ID"}

type systemInputError struct{ message string }

func (e *systemInputError) Error() string { return e.message }

func storageDiagnosticsSchema() map[string]any {
	number := map[string]any{"type": "number"}
	integer := map[string]any{"type": "integer"}
	text := map[string]any{"type": "string"}
	stage := schemaObject(map[string]any{"stage": text, "count": integer, "avg_ms": number, "p50_ms": number, "p95_ms": number, "p99_ms": number, "max_ms": number}, "stage", "count", "avg_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms")
	fields := map[string]any{"window_start": text, "window_end": text, "stages": map[string]any{"type": "array", "items": stage}}
	for _, key := range []string{"count", "sample_count", "reports", "streams", "users", "periods", "accepted", "duplicate", "covered", "rejected", "queries", "writes", "failures", "timeouts", "canceled", "max_reports"} {
		fields[key] = integer
	}
	operation := schemaObject(map[string]any{"role": text, "kind": text, "count": integer, "sample_count": integer, "window_start": text, "window_end": text, "avg_ms": number, "p50_ms": number, "p95_ms": number, "p99_ms": number, "max_ms": number})
	performance := closedObject(map[string]any{
		"traffic_ledger": schemaObject(fields), "role": text, "wait_count": integer, "wait_duration_ms": number,
		"open_connections": integer, "in_use": integer, "busy_errors": integer, "locked_errors": integer,
		"operations": map[string]any{"type": "array", "items": operation},
	})
	// Maintenance summaries and checkpoint results are free-form key/value reports.
	report := map[string]any{"type": "object"}
	health := closedObject(map[string]any{
		"role": text, "status": text, "path": text, "schema_version": integer, "db_bytes": integer, "wal_bytes": integer, "shm_bytes": integer,
		"page_count": integer, "page_size": integer, "freelist_count": integer, "growth_24h_bytes": integer,
		"last_maintenance_at": text, "last_maintenance": report, "checkpoint": report, "last_error": text, "opened_at": text,
	})
	tableSpace := closedObject(map[string]any{"database": text, "table": text, "data_bytes": integer, "index_bytes": integer, "row_count": integer, "exact": map[string]any{"type": "boolean"}, "growth_24h_bytes": integer})
	boolean := map[string]any{"type": "boolean"}
	return closedObject(map[string]any{
		"db_bytes": integer, "wal_bytes": integer, "shm_bytes": integer, "page_count": integer, "page_size": integer, "freelist_count": integer,
		"maintenance_hint": text, "incremental_vacuum_pending": boolean, "audit_rollup_state": report, "dirty_hourly_count": integer,
		"connection_audit_retention_hours": integer, "subscription_audit_retention_hours": integer, "server_monitoring_retention_days": integer,
		"last_maintenance_at": text, "last_maintenance_summary": report, "analyzed_at": text,
		"history_available": boolean, "table_space_available": boolean, "table_space_pending": boolean,
		"core": health, "history": health, "tables": map[string]any{"type": "array", "items": tableSpace},
		"performance": map[string]any{"type": "array", "items": performance},
	})
}
