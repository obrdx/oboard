import type React from 'react'

export type CertificateDNSRecord = {
  id?: number | string
  name: string
  type?: string
  content: string
  ttl?: number
}

export type CertificateRecord = {
  id: number
  name: string
  primary_domain: string
  domains: string[]
  wildcard: boolean
  challenge_type: 'http01' | 'dns01' | 'dns01_manual' | 'imported'
  dns_credential_id?: number
  issuance_server_id?: number
  acme_ca: string
  account_email: string
  google_eab_credential_id?: number
  eab_key_id?: string
  eab_configured?: boolean
  status: string
  revision?: string
  not_before?: string
  not_after?: string
  auto_renew: boolean
  issuance_origin?: string
  validation_records?: CertificateDNSRecord[]
  last_error?: string
  last_issued_at?: string
  last_renewal_attempt_at?: string
  created_at?: string
  updated_at?: string
}

export type GoogleEABCredential = {
  id: number
  key_id: string
  remark: string
  usage_count: number
  created_at: string
}

export type CertificateDNSCredential = {
  id: number
  name: string
  provider?: string
  enabled?: boolean
  verified_at?: string
  zone_name?: string
  zones?: Array<{ id?: number; zone_name?: string; server_id?: number }>
}

export type CertificateServer = {
  id: number
  name: string
  region_mode?: string
  region_code?: string
  detected_region_code?: string
}

export type CertificateInbound = {
  id: number
  server_id: number
  name: string
  protocol?: string
  port?: number
  certificate_id?: number
  certificate_mode?: string
  certificate_domain?: string
  enabled?: boolean
}

export type CertificateSettingsClient = {
  request: (path: string, init?: RequestInit & { readOnly?: boolean }) => Promise<any>
}

export type CertificateSettingsProps = {
  data: any
  client: CertificateSettingsClient
  load: (page?: string, options?: { background?: boolean }) => Promise<void>
  notify?: (message: string, tone?: 'success' | 'warning' | 'danger' | 'error' | 'info') => void
  localizeError?: (error: unknown) => string
  renderRelatedJumps?: (serverID?: number) => React.ReactNode
}

export type CertificateStatusTone = 'ok' | 'processing' | 'warning' | 'danger' | 'muted'

export type CertificateStatusMeta = {
  label: string
  tone: CertificateStatusTone
}

export const ACME_CA_OPTIONS: Array<{ value: string; label: string; shortLabel: string }> = [
  { value: 'letsencrypt', label: "Let's Encrypt", shortLabel: "Let's Encrypt" },
  { value: 'zerossl', label: 'ZeroSSL', shortLabel: 'ZeroSSL' },
  { value: 'buypass', label: 'Buypass', shortLabel: 'Buypass' },
  { value: 'google', label: 'Google Trust Services', shortLabel: 'Google CA' },
]

export const CHALLENGE_OPTIONS: Array<{ value: 'dns01' | 'dns01_manual' | 'http01'; label: string; note: string }> = [
  { value: 'dns01', label: '面板 DNS-01', note: '通过已配置的 DNS 账号自动添加并清理 TXT 记录，支持泛域名。' },
  { value: 'dns01_manual', label: '手动 DNS-01', note: '提交后手动添加 TXT 记录，解析生效后点击「已解析」继续。' },
  { value: 'http01', label: 'Agent HTTP-01', note: '域名需已解析到目标服务器且开放 80 端口，不支持泛域名。' },
]

export function certificateStatusMeta(status: string): CertificateStatusMeta {
  switch (status) {
    case 'ready':
      return { label: '就绪', tone: 'ok' }
    case 'issuing':
      return { label: '签发中', tone: 'processing' }
    case 'awaiting_dns':
      return { label: '待验证 DNS', tone: 'warning' }
    case 'failed':
      return { label: '失败', tone: 'danger' }
    case 'archived':
      return { label: '已归档', tone: 'muted' }
    case 'pending':
      return { label: '待签发', tone: 'muted' }
    default:
      return { label: status || '未知', tone: 'muted' }
  }
}

export function certificateCAName(ca: string, short = false): string {
  const found = ACME_CA_OPTIONS.find(item => item.value === ca)
  if (found) return short ? found.shortLabel : found.label
  return ca || "Let's Encrypt"
}

export function certificateChallengeLabel(type: string): string {
  switch (type) {
    case 'dns01':
      return 'DNS-01'
    case 'dns01_manual':
      return '手动 DNS-01'
    case 'http01':
      return 'HTTP-01'
    case 'imported':
      return '手动导入'
    default:
      return type || '未知'
  }
}

export function defaultCertificateAccountEmail(rawDomains: unknown): string {
  const domain = String(rawDomains || '')
    .split(/[\s,]+/)
    .map(item => item.trim().toLowerCase().replace(/\.$/, ''))
    .find(Boolean)
    ?.replace(/^\*\./, '') || ''
  return domain ? `admin@${domain}` : ''
}

export function certificatePrimaryDomain(certificate: CertificateRecord): string {
  return certificate.primary_domain || certificate.domains?.[0] || certificate.name || ''
}

export function isAutomaticCertificate(certificate: CertificateRecord): boolean {
  if (certificate.issuance_origin === 'inbound') return true
  const primary = certificatePrimaryDomain(certificate)
  return Boolean(primary && certificate.name === `自动证书 ${primary}`)
}

export function certificateCustomLabel(certificate: CertificateRecord): string {
  const name = String(certificate.name || '').trim()
  const primary = certificatePrimaryDomain(certificate).trim()
  if (!name || name === primary || name === `自动证书 ${primary}`) return ''
  return name
}

export function certificateDaysRemaining(notAfter?: string, nowMs = Date.now()): number | null {
  if (!notAfter) return null
  const expiryMs = Date.parse(notAfter)
  if (Number.isNaN(expiryMs)) return null
  return Math.ceil((expiryMs - nowMs) / 86400000)
}

export function formatCertificateDate(value?: string): string {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

export function normalizeDomainValue(value: string): string {
  return value.trim().toLowerCase().replace(/\.+$/, '')
}

export function normalizePrefixValue(value: string): string {
  return value.trim().toLowerCase().replace(/^\.+|\.+$/g, '')
}

export function certificateCoversWildcardSuffix(certificate: CertificateRecord, suffix: string): boolean {
  if (certificate.status !== 'ready') return false
  const target = `*.${normalizeDomainValue(suffix)}`
  return (certificate.domains || []).some(domain => normalizeDomainValue(domain) === target)
}

export function findCoveringDNSAccount(
  credentials: CertificateDNSCredential[],
  domain: string,
): CertificateDNSCredential | null {
  const target = normalizeDomainValue(domain)
  if (!target) return null
  let best: { credential: CertificateDNSCredential; length: number } | null = null
  for (const credential of credentials) {
    if (!credential || credential.enabled === false) continue
    const zoneNames = Array.isArray(credential.zones) && credential.zones.length > 0
      ? credential.zones.map(zone => normalizeDomainValue(String(zone?.zone_name || '')))
      : [normalizeDomainValue(String(credential.zone_name || ''))]
    for (const zoneName of zoneNames) {
      if (!zoneName) continue
      const matched = target === zoneName || target.endsWith(`.${zoneName}`)
      if (!matched) continue
      if (!best || zoneName.length > best.length || (zoneName.length === best.length && Boolean(credential.verified_at) && !best.credential.verified_at)) {
        best = { credential, length: zoneName.length }
      }
    }
  }
  return best?.credential || null
}

const STATUS_SORT_ORDER: Record<string, number> = {
  awaiting_dns: 0,
  failed: 1,
  issuing: 2,
  pending: 3,
  ready: 4,
  archived: 5,
}

export function sortCertificates(items: CertificateRecord[]): CertificateRecord[] {
  return [...items].sort((a, b) => {
    const rankA = STATUS_SORT_ORDER[a.status] ?? 4
    const rankB = STATUS_SORT_ORDER[b.status] ?? 4
    if (rankA !== rankB) return rankA - rankB
    if (a.status === 'ready' && b.status === 'ready' && a.wildcard !== b.wildcard) {
      return a.wildcard ? -1 : 1
    }
    return certificatePrimaryDomain(a).localeCompare(certificatePrimaryDomain(b))
  })
}
