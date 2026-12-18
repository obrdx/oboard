import { describe, expect, it } from 'vitest'

import {
  ALI_DNS_DEFAULT_LINE,
  ALI_DNS_LINE_PRESETS,
  defaultDNSLineForProvider,
  dnsLineCategoryLabel,
  dnsLinePresetsForProvider,
  dnsProviderSupportsLines,
  formatDNSLineLabel,
  HUAWEI_DNS_DEFAULT_LINE,
  HUAWEI_DNS_LINE_PRESETS,
  isDefaultDNSLine,
  mergeDNSLineOptions,
  normalizeDNSLineForProvider,
  normalizeHuaweiDNSLine,
  TENCENT_DNS_DEFAULT_LINE,
  TENCENT_DNS_LINE_PRESETS,
} from './dns-lines'

describe('DNS line helpers', () => {
  it('detects supported providers and default lines', () => {
    expect(dnsProviderSupportsLines('huawei_cloud')).toBe(true)
    expect(dnsProviderSupportsLines('alidns')).toBe(true)
    expect(dnsProviderSupportsLines('tencent_dns')).toBe(true)
    expect(dnsProviderSupportsLines('tencent_esa')).toBe(false)
    expect(dnsProviderSupportsLines('cloudflare')).toBe(false)
    expect(defaultDNSLineForProvider('huawei_cloud')).toBe(HUAWEI_DNS_DEFAULT_LINE)
    expect(defaultDNSLineForProvider('alidns')).toBe(ALI_DNS_DEFAULT_LINE)
    expect(defaultDNSLineForProvider('tencent_dns')).toBe(TENCENT_DNS_DEFAULT_LINE)
    expect(defaultDNSLineForProvider('cloudflare')).toBe('')
    expect(isDefaultDNSLine('alidns', '')).toBe(true)
    expect(isDefaultDNSLine('alidns', 'default')).toBe(true)
    expect(isDefaultDNSLine('alidns', 'telecom')).toBe(false)
    expect(isDefaultDNSLine('tencent_dns', '默认')).toBe(true)
    expect(isDefaultDNSLine('tencent_dns', '0')).toBe(true)
    expect(isDefaultDNSLine('tencent_dns', '电信')).toBe(false)
  })

  it('normalizes empty line IDs per provider', () => {
    expect(normalizeHuaweiDNSLine('')).toBe(HUAWEI_DNS_DEFAULT_LINE)
    expect(normalizeHuaweiDNSLine(undefined)).toBe(HUAWEI_DNS_DEFAULT_LINE)
    expect(normalizeHuaweiDNSLine(' Dianxin ')).toBe('Dianxin')
    expect(normalizeDNSLineForProvider('alidns', '')).toBe('default')
    expect(normalizeDNSLineForProvider('alidns', ' telecom ')).toBe('telecom')
    expect(normalizeDNSLineForProvider('tencent_dns', '0')).toBe('默认')
    expect(normalizeDNSLineForProvider('tencent_dns', ' 电信 ')).toBe('电信')
  })

  it('formats preset, sub-ISP, and unknown custom line labels across providers', () => {
    expect(formatDNSLineLabel('')).toBe('全网默认')
    expect(formatDNSLineLabel('Dianxin')).toBe('电信')
    expect(formatDNSLineLabel('Liantong')).toBe('联通')
    expect(formatDNSLineLabel('Yidong')).toBe('移动')
    expect(formatDNSLineLabel('Dianxin_Guangdong', [
      ...HUAWEI_DNS_LINE_PRESETS,
      { id: 'Dianxin_Guangdong', name: '广东', category: 'isp', parent_id: 'Dianxin' },
    ])).toBe('电信 · 广东')
    expect(formatDNSLineLabel('Dianxin_Beijing', [
      ...HUAWEI_DNS_LINE_PRESETS,
      { id: 'Dianxin_Beijing', name: '电信_北京', category: 'isp', parent_id: 'Dianxin' },
    ])).toBe('电信_北京')
    expect(formatDNSLineLabel('cust_vip')).toBe('cust_vip')

    // AliDNS
    expect(formatDNSLineLabel('', undefined, 'alidns')).toBe('默认')
    expect(formatDNSLineLabel('telecom', undefined, 'alidns')).toBe('中国电信')
    expect(formatDNSLineLabel('unicom', undefined, 'alidns')).toBe('中国联通')
    expect(formatDNSLineLabel('define_vip', [
      ...ALI_DNS_LINE_PRESETS,
      { id: 'define_vip', name: 'VIP 专线', category: 'custom' },
    ], 'alidns')).toBe('VIP 专线')

    // Tencent DNSPod
    expect(formatDNSLineLabel('', undefined, 'tencent_dns')).toBe('默认')
    expect(formatDNSLineLabel('0', undefined, 'tencent_dns')).toBe('默认')
    expect(formatDNSLineLabel('电信', undefined, 'tencent_dns')).toBe('电信')
    expect(formatDNSLineLabel('10=0-1', [
      ...TENCENT_DNS_LINE_PRESETS,
      { id: '10=0-1', name: '广东', category: 'isp', parent_id: '电信' },
    ], 'tencent_dns')).toBe('电信 · 广东')
  })

  it('retains a saved unknown line ID when falling back to presets', () => {
    const merged = mergeDNSLineOptions(HUAWEI_DNS_LINE_PRESETS, 'cust_office', 'huawei_cloud')
    expect(merged.some(item => item.id === 'cust_office' && item.category === 'custom')).toBe(true)
    const mergedAli = mergeDNSLineOptions(dnsLinePresetsForProvider('alidns'), 'define_office', 'alidns')
    expect(mergedAli.some(item => item.id === 'define_office' && item.category === 'custom')).toBe(true)
    const mergedPod = mergeDNSLineOptions(dnsLinePresetsForProvider('tencent_dns'), '办公室专线', 'tencent_dns')
    expect(mergedPod.some(item => item.id === '办公室专线' && item.category === 'custom')).toBe(true)
    expect(dnsLineCategoryLabel('isp')).toBe('运营商')
    expect(dnsLineCategoryLabel('custom')).toBe('自定义线路')
    expect(dnsLineCategoryLabel('group')).toBe('线路分组')
  })
})
