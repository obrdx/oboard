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

const presetByID = new Map(HUAWEI_DNS_LINE_PRESETS.map(item => [item.id, item]))

const genericParentIDs = new Set([
  HUAWEI_DNS_DEFAULT_LINE,
  'ISP',
  'Region',
  'Continent',
  'Country',
  'Area',
  'Overseas',
  'CN',
  'chinese_mainland',
])

export function normalizeHuaweiDNSLine(line?: string | null): string {
  const trimmed = String(line || '').trim()
  return trimmed || HUAWEI_DNS_DEFAULT_LINE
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
  const parent = byID.get(parentID) || presetByID.get(parentID)
  const parentName = parent?.name.trim() || ''
  if (!parentName || name === parentName || name.startsWith(parentName)) return name
  return `${parentName} · ${name}`
}

export function formatDNSLineLabel(line?: string | null, options?: readonly DNSLineOption[]): string {
  const normalized = normalizeHuaweiDNSLine(line)
  const byID = new Map<string, DNSLineOption>()
  for (const item of HUAWEI_DNS_LINE_PRESETS) byID.set(item.id, item)
  if (Array.isArray(options)) {
    for (const item of options) {
      if (item?.id) byID.set(item.id, item)
    }
  }
  const found = byID.get(normalized)
  if (!found) return normalized
  return dnsLineOptionLabel(found, byID)
}

export function mergeDNSLineOptions(live?: readonly DNSLineOption[] | null, currentLine?: string | null): DNSLineOption[] {
  const source = Array.isArray(live) && live.length > 0 ? live : HUAWEI_DNS_LINE_PRESETS
  const result: DNSLineOption[] = []
  const seen = new Set<string>()
  for (const item of source) {
    const id = String(item?.id || '').trim()
    if (!id || seen.has(id)) continue
    seen.add(id)
    result.push({
      id,
      name: String(item.name || id).trim() || id,
      category: item.category || presetByID.get(id)?.category || 'other',
      parent_id: item.parent_id ? String(item.parent_id).trim() : undefined,
    })
  }
  const normalizedCurrent = normalizeHuaweiDNSLine(currentLine)
  if (normalizedCurrent && !seen.has(normalizedCurrent)) {
    const preset = presetByID.get(normalizedCurrent)
    result.push(preset || { id: normalizedCurrent, name: normalizedCurrent, category: 'custom' })
  }
  return result
}
