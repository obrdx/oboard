export type DNSLineOption = {
  id: string
  name: string
  category?: string
  parent_id?: string
}

export type DNSLineListResponse = {
  provider: string
  supported: boolean
  source: 'live' | 'preset' | 'unsupported'
  warning?: string
  lines: DNSLineOption[]
}

export const HUAWEI_DNS_DEFAULT_LINE = 'default_view'
export const ALI_DNS_DEFAULT_LINE = 'default'
export const TENCENT_DNS_DEFAULT_LINE = '默认'

export const HUAWEI_DNS_LINE_PRESETS: DNSLineOption[] = [
  { id: HUAWEI_DNS_DEFAULT_LINE, name: '全网默认', category: 'default' },
  { id: 'Dianxin', name: '电信', category: 'isp' },
  { id: 'Liantong', name: '联通', category: 'isp' },
  { id: 'Yidong', name: '移动', category: 'isp' },
  { id: 'Jiaoyuwang', name: '教育网', category: 'isp' },
  { id: 'Tietong', name: '铁通', category: 'isp' },
  { id: 'Pengboshi', name: '鹏博士', category: 'isp' },
  { id: 'CN', name: '中国大陆', category: 'region' },
  { id: 'Abroad', name: '境外', category: 'region' },
]

export const ALI_DNS_LINE_PRESETS: DNSLineOption[] = [
  { id: ALI_DNS_DEFAULT_LINE, name: '默认', category: 'default' },
  { id: 'telecom', name: '中国电信', category: 'isp' },
  { id: 'unicom', name: '中国联通', category: 'isp' },
  { id: 'mobile', name: '中国移动', category: 'isp' },
  { id: 'edu', name: '中国教育网', category: 'isp' },
  { id: 'drpeng', name: '鹏博士', category: 'isp' },
  { id: 'btvn', name: '广电网', category: 'isp' },
  { id: 'oversea', name: '境外', category: 'region' },
]

export const TENCENT_DNS_LINE_PRESETS: DNSLineOption[] = [
  { id: TENCENT_DNS_DEFAULT_LINE, name: '默认', category: 'default' },
  { id: '电信', name: '电信', category: 'isp' },
  { id: '联通', name: '联通', category: 'isp' },
  { id: '移动', name: '移动', category: 'isp' },
  { id: '教育网', name: '教育网', category: 'isp' },
  { id: '铁通', name: '铁通', category: 'isp' },
  { id: '广电网', name: '广电网', category: 'isp' },
  { id: '鹏博士', name: '鹏博士', category: 'isp' },
  { id: '境外', name: '境外', category: 'region' },
]

const presetsByProvider: Record<string, DNSLineOption[]> = {
  huawei_cloud: HUAWEI_DNS_LINE_PRESETS,
  alidns: ALI_DNS_LINE_PRESETS,
  tencent_dns: TENCENT_DNS_LINE_PRESETS,
}

const allPresetsByID = new Map<string, DNSLineOption>([
  ...HUAWEI_DNS_LINE_PRESETS.map(item => [item.id, item] as const),
  ...ALI_DNS_LINE_PRESETS.map(item => [item.id, item] as const),
  ...TENCENT_DNS_LINE_PRESETS.map(item => [item.id, item] as const),
])

const genericParentIDs = new Set([
  HUAWEI_DNS_DEFAULT_LINE,
  ALI_DNS_DEFAULT_LINE,
  TENCENT_DNS_DEFAULT_LINE,
  'ISP',
  'isp',
  'Region',
  'region',
  'Continent',
  'Country',
  'Area',
  'Overseas',
  'CN',
  'chinese_mainland',
  '国内',
  '运营商',
  '国内运营商',
  '大区',
  '大洲',
  '省份',
  '自定义线路',
  '线路分组',
])

export function dnsProviderSupportsLines(provider?: string): boolean {
  return provider === 'huawei_cloud' || provider === 'alidns' || provider === 'tencent_dns'
}

export function defaultDNSLineForProvider(provider?: string): string {
  switch (provider) {
    case 'huawei_cloud':
      return HUAWEI_DNS_DEFAULT_LINE
    case 'alidns':
      return ALI_DNS_DEFAULT_LINE
    case 'tencent_dns':
      return TENCENT_DNS_DEFAULT_LINE
    default:
      return ''
  }
}

export function dnsLinePresetsForProvider(provider?: string): DNSLineOption[] {
  return presetsByProvider[provider || ''] || HUAWEI_DNS_LINE_PRESETS
}

export function normalizeHuaweiDNSLine(line?: string | null): string {
  const trimmed = String(line || '').trim()
  return trimmed || HUAWEI_DNS_DEFAULT_LINE
}

export function normalizeDNSLineForProvider(provider: string | undefined, line?: string | null): string {
  const trimmed = String(line || '').trim()
  if (!dnsProviderSupportsLines(provider)) return trimmed
  const defaultLine = defaultDNSLineForProvider(provider)
  if (!trimmed) return defaultLine
  if (provider === 'tencent_dns' && trimmed === '0') return TENCENT_DNS_DEFAULT_LINE
  return trimmed
}

export function isDefaultDNSLine(provider: string | undefined, line?: string | null): boolean {
  const trimmed = String(line || '').trim()
  if (!trimmed) return true
  if (provider === 'huawei_cloud') return trimmed === HUAWEI_DNS_DEFAULT_LINE
  if (provider === 'alidns') return trimmed === ALI_DNS_DEFAULT_LINE
  if (provider === 'tencent_dns') return trimmed === TENCENT_DNS_DEFAULT_LINE || trimmed === '0'
  return trimmed === HUAWEI_DNS_DEFAULT_LINE || trimmed === ALI_DNS_DEFAULT_LINE || trimmed === TENCENT_DNS_DEFAULT_LINE
}

export function dnsLineCategoryLabel(category?: string): string {
  switch (category) {
    case 'default':
      return '默认'
    case 'isp':
      return '运营商'
    case 'region':
      return '地域'
    case 'custom':
      return '自定义线路'
    case 'group':
      return '线路分组'
    default:
      return '其他线路'
  }
}

export function dnsLineOptionLabel(option: DNSLineOption, byID: ReadonlyMap<string, DNSLineOption>): string {
  const name = option.name.trim() || option.id
  const parentID = option.parent_id?.trim() || ''
  if (!parentID || parentID === option.id || genericParentIDs.has(parentID)) return name
  const parent = byID.get(parentID) || allPresetsByID.get(parentID)
  const parentName = parent?.name.trim() || ''
  if (!parentName || name === parentName || name.startsWith(parentName) || name.includes(parentName)) return name
  return `${parentName} · ${name}`
}

export function formatDNSLineLabel(line?: string | null, options?: readonly DNSLineOption[], provider?: string): string {
  const normalized = provider ? normalizeDNSLineForProvider(provider, line) : normalizeHuaweiDNSLine(line)
  const byID = new Map<string, DNSLineOption>()
  for (const item of allPresetsByID.values()) byID.set(item.id, item)
  if (provider && presetsByProvider[provider]) {
    for (const item of presetsByProvider[provider]) byID.set(item.id, item)
  }
  if (Array.isArray(options)) {
    for (const item of options) {
      if (item?.id) byID.set(item.id, item)
    }
  }
  const found = byID.get(normalized)
  if (!found) return normalized
  return dnsLineOptionLabel(found, byID)
}

export function mergeDNSLineOptions(live?: readonly DNSLineOption[] | null, currentLine?: string | null, provider?: string): DNSLineOption[] {
  const presets = dnsLinePresetsForProvider(provider)
  const presetByID = new Map(presets.map(item => [item.id, item]))
  const source = Array.isArray(live) && live.length > 0 ? live : presets
  const result: DNSLineOption[] = []
  const seen = new Set<string>()
  for (const item of source) {
    const id = String(item?.id || '').trim()
    if (!id || seen.has(id)) continue
    seen.add(id)
    result.push({
      id,
      name: String(item.name || id).trim() || id,
      category: item.category || presetByID.get(id)?.category || allPresetsByID.get(id)?.category || 'other',
      parent_id: item.parent_id ? String(item.parent_id).trim() : undefined,
    })
  }
  const normalizedCurrent = provider ? normalizeDNSLineForProvider(provider, currentLine) : normalizeHuaweiDNSLine(currentLine)
  if (normalizedCurrent && !seen.has(normalizedCurrent)) {
    const preset = presetByID.get(normalizedCurrent) || allPresetsByID.get(normalizedCurrent)
    result.push(preset || { id: normalizedCurrent, name: normalizedCurrent, category: 'custom' })
  }
  return result
}
