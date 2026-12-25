import type { MonitoringDisplay } from '../../server-monitoring'
// Wire types shared between the proxy-path canvas components and the main app.
// These mirror the Controller JSON contracts; keep them in sync with
// oboard/internal/model/types.go.

export type Protocol = 'vless' | 'hy2' | 'anytls' | 'shadowsocks' | 'mieru' | 'snell' | 'socks' | 'ssh'
export type ExternalProtocol = Exclude<Protocol, 'ssh'> | 'http' | 'wireguard'
// 'ddns' is server-only: the server's default entry is one of its DDNS records.
export type EntryIPMode = 'auto' | 'ipv4' | 'ipv6' | 'custom' | 'ddns'
export type RegionMode = 'auto' | 'manual'
export type DNSRecordTypes = 'auto' | 'a' | 'aaaa' | 'both'
export type CertificateMode = 'external' | 'auto' | 'exact' | 'wildcard' | 'explicit'
export type TimeCorrectionMode = 'off' | 'auto' | 'ntp'
export type ConnectivityProbeTarget = 'auto' | 'cloudflare' | '12306' | 'google'
export type LatencyProbeMode = 'tcp' | 'icmp'
// A carrier preset of the probe resource. Tasks bind the stable preset id and
// follow its published targets; target ids keep history apart across updates.
export type LatencyProbePresetTarget = { id: string; family: 'ipv4' | 'ipv6'; host: string }
export type LatencyProbePreset = { id: string; province: string; carrier: string; targets: LatencyProbePresetTarget[] }
export type NetworkProbeMethod = 'tcp' | 'icmp' | 'http'

export type LatencyProbeFamily = 'ipv4' | 'ipv6' | 'auto'

export type LatencyProbeTask = {
  method: NetworkProbeMethod
  family: LatencyProbeFamily
  address: string
  port: number
  id: number
  name: string
  preset_id: string
  province: string
  carrier: string
  interval_seconds: number
  enabled: boolean
  server_ids: number[]
  created_at?: string
  updated_at?: string
}

export type Server = {
  id: number
  name: string
  entry_address: string
  public_ipv4: string
  public_ipv6: string
  interface_ipv6: string
  region_code: string
  detected_region_code: string
  region_mode: RegionMode
  entry_ip_mode: EntryIPMode
  entry_ddns_record_id?: number | null
  entry_ddns_domain?: string
  listen_ip: string
  listen_mode: string
  ip_stack: string
  udp_inbound_mode: string
  mtu_mode: string
  mtu_value: number
  mtu_probe_host: string
  mtu_probe_port: number
  mtu_overhead_bytes: number
  stealth_enabled: boolean
  port_range_start: number
  port_range_end: number
  internal_port_range_start: number
  internal_port_range_end: number
  status: string
  os: string
  distro_id: string
  distro_version: string
  distro_name: string
  libc: string
  service_manager: string
  package_manager: string
  arch: string
  cpu: string
  cpu_cores?: number
  host_booted_at?: string
  cpu_usage_percent: number
  memory_used_bytes: number
  memory_total_bytes: number
  swap_used_bytes?: number
  swap_total_bytes?: number
  agent_memory_bytes: number
  disk_bytes: number
  disk_total_bytes: number
  tcp_connection_count: number
  udp_connection_count: number
  process_count: number
  agent_id?: string
  agent_version: string
  agent_build: string
  sing_box_version: string
  kernel_version?: string
  kernel_capabilities?: string[]
  tcp_fastopen_state?: '' | 'unavailable' | 'disabled' | 'client' | 'server' | 'client_server'
  tcp_fastopen_value?: number
  agent_connected?: boolean
  agent_health?: {
    heartbeat_online: boolean
    heartbeat_at?: string
    task_channel_available: boolean
    config_applied: boolean
    dispatch: string
    auth_code?: string
    auth_reason?: string
    duplicate_session?: boolean
    observed_at?: string
  }
  monitoring_mode: 'lightweight' | 'standard'
  resource_history_enabled: boolean
  traffic_reset_mode: string
  traffic_reset_day: number
  traffic_limit_bytes: number
  network_upload_bps: number
  network_download_bps: number
  traffic_upload_bytes: number
  traffic_download_bytes: number
  proxy_traffic_upload_bytes?: number
  proxy_traffic_download_bytes?: number
  proxy_upload_bps?: number
  proxy_download_bps?: number
  traffic_period_start?: string
  traffic_period_end?: string
  monitoring_target_task_id?: number
  monitoring_display?: MonitoringDisplay
  latency_probe_enabled: boolean
  latency_probe_mode: LatencyProbeMode
  latency_probe_public_target: ConnectivityProbeTarget
  latency_probe_interval_seconds?: number
  latency_probe_sample_count?: number
  latency_probe_max_targets?: number
  latency_probe_resource_version?: string
  connection_audit_enabled: boolean
  display_tags?: { text: string; tone?: string }[]
  time_correction_mode: TimeCorrectionMode
  time_check_status: string
  time_offset_ms: number
  time_effective_offset_ms: number
  time_check_source: string
  time_check_error: string
  time_logical_active: boolean
  time_unsupported_paths?: string[]
  time_checked_at?: string
  connectivity_status: string
  connectivity_latency_ms: number
  connectivity_checked_at?: string
  connectivity_error?: string
  telemetry_updated_at?: string
  offline_notify_enabled?: boolean
  offline_after_seconds?: number
  service_start_at?: string
  expires_at?: string
  expiry_long_term?: boolean
  renewal_cycle?: 'monthly' | 'quarterly' | 'semiannual' | 'annual' | 'one_time'
  auto_renew_enabled?: boolean
  expiry_notify_enabled?: boolean
  last_auto_renewed_at?: string
  billing_price?: number | null
  billing_currency?: string
  last_seen_at?: string
  created_at?: string
  updated_at?: string
  authorization_revision?: number
  authorization_confirmed?: boolean
  authorization_pending_reason?: string
  users_revision?: number
  users_confirmed?: boolean
  users_pending_reason?: string
  users_fallback?: string
}

export type Inbound = {
  id: number
  server_id: number
  name: string
  protocol: Protocol
  listen_ip: string
  port: number
  advertise_port: number
  entry_ip_mode: EntryIPMode
  external_ip: string
  dns_sync_enabled: boolean
  dns_credential_id?: number
  dns_domain: string
  dns_proxy_enabled: boolean
  dns_record_types: DNSRecordTypes
  ddns_record_id?: number
  ddns_domain?: string
  dns_sync_status: string
  dns_sync_error: string
  dns_last_synced_at?: string
  tls: boolean
  certificate_mode?: CertificateMode
  certificate_id?: number
  certificate_domain?: string
  config_json: string
  kind?: string
  reality?: { handshake_server?: string; handshake_port?: number; short_id?: string }
  rotate_reality_key?: boolean
  enabled: boolean
}

export type ExternalOutbound = {
  id: number
  server_id?: number
  name: string
  protocol: ExternalProtocol
  scope: 'global' | 'server'
  target_address: string
  target_port: number
  config_json: string
  region_mode: RegionMode
  region_code: string
  detected_region_code?: string
  effective_region_code?: string
  region_source?: string
  region_status?: string
  region_error?: string
  region_probed_at?: string
  expose_to_users: boolean
  enabled: boolean
}

export type ProxyPathNamePart =
  | { kind: 'literal'; value: string }
  | { kind: 'separator'; value: string }
  | { kind: 'server'; server_id: number }
  | { kind: 'external_outbound'; external_outbound_id: number }

export type ProxyPath = {
  id: number
  kind: 'chain' | 'direct' | 'family_branch'
  branch_source_step_id?: number
  name: string
  name_mode: 'auto' | 'custom'
  name_template: ProxyPathNamePart[]
  inbound_id: number
  exit_region_mode: RegionMode
  exit_region_code: string
  detected_exit_region_code?: string
  effective_exit_region_code?: string
  exit_region_source?: string
  exit_region_status?: string
  exit_region_error?: string
  exit_region_probed_at?: string
  enabled: boolean
  template_id?: number
  family?: 'ipv4' | 'ipv6' | ''
}

export type FamilySplitTemplate = {
  id: number
  name: string
  ipv4_path_id: number
  ipv6_path_id: number
  created_at?: string
  updated_at?: string
}

export type ProxyPathTransportMode = 'singbox' | 'port_forward' | 'tunnel'

export type ProxyPathStep = {
  id: number
  path_id: number
  position: number
  node_type: 'server_inbound' | 'imported' | 'warp' | 'vpngate'
  transport_mode?: ProxyPathTransportMode
  processing_role?: boolean
  server_id?: number
  inbound_id?: number
  external_outbound_id?: number
  config_json?: string
}
