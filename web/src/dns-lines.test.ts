import { describe, expect, it } from 'vitest'

import {
  dnsLineCategoryLabel,
  formatDNSLineLabel,
  HUAWEI_DNS_DEFAULT_LINE,
  HUAWEI_DNS_LINE_PRESETS,
  mergeDNSLineOptions,
  normalizeHuaweiDNSLine,
} from './dns-lines'

describe('Huawei DNS line helpers', () => {
  it('normalizes empty line IDs to default_view', () => {
    expect(normalizeHuaweiDNSLine('')).toBe(HUAWEI_DNS_DEFAULT_LINE)
    expect(normalizeHuaweiDNSLine(undefined)).toBe(HUAWEI_DNS_DEFAULT_LINE)
    expect(normalizeHuaweiDNSLine(' Dianxin ')).toBe('Dianxin')
  })

  it('formats preset, sub-ISP, and unknown custom line labels cleanly', () => {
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
  })

  it('retains a saved unknown line ID when falling back to presets', () => {
    const merged = mergeDNSLineOptions(HUAWEI_DNS_LINE_PRESETS, 'cust_office')
    expect(merged.some(item => item.id === 'cust_office' && item.category === 'custom')).toBe(true)
    expect(dnsLineCategoryLabel('isp')).toBe('运营商')
    expect(dnsLineCategoryLabel('custom')).toBe('自定义线路')
    expect(dnsLineCategoryLabel('group')).toBe('线路分组')
  })
})
