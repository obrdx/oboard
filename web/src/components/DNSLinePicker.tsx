import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { RefreshCw, Search, X } from 'lucide-react'

import {
  dnsLineCategoryLabel,
  dnsLineOptionLabel,
  dnsLinePresetsForProvider,
  isDefaultDNSLine,
  mergeDNSLineOptions,
  normalizeDNSLineForProvider,
  type DNSLineListResponse,
  type DNSLineOption,
} from '../dns-lines'
import { CustomSelect } from './ui/CustomSelect'

type LineClient = { request: (path: string, init?: RequestInit) => Promise<any> }

const categoryOrder = ['default', 'isp', 'region', 'custom', 'group', 'other']
const categoryRank = new Map(categoryOrder.map((key, index) => [key, index]))

export function DNSLinePicker({
  value,
  onChange,
  provider,
  client,
  zoneID,
  credentialID,
  domain,
  lines: externalLines,
  source: externalSource,
  warning: externalWarning,
  loading: externalLoading,
  onRefresh: externalRefresh,
  disabled,
  ariaLabel = '解析线路',
}: {
  value: string
  onChange: (lineID: string) => void
  provider?: string
  client?: LineClient
  zoneID?: number
  credentialID?: number
  domain?: string
  lines?: DNSLineOption[]
  source?: 'live' | 'preset' | 'unsupported'
  warning?: string
  loading?: boolean
  onRefresh?: () => Promise<void> | void
  disabled?: boolean
  ariaLabel?: string
}) {
  const controlled = externalLines !== undefined
  const presets = useMemo(() => dnsLinePresetsForProvider(provider), [provider])
  const [loadedLines, setLoadedLines] = useState<DNSLineOption[]>(presets)
  const [loadedSource, setLoadedSource] = useState<'live' | 'preset' | 'unsupported'>('preset')
  const [loadedWarning, setLoadedWarning] = useState('')
  const [fetching, setFetching] = useState(false)
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('all')
  const seqRef = useRef(0)

  const targetQuery = useMemo(() => {
    if (zoneID && zoneID > 0) return `dns_zone_id=${zoneID}`
    if (credentialID && credentialID > 0) {
      const normalizedDomain = String(domain || '').trim()
      return normalizedDomain
        ? `dns_credential_id=${credentialID}&domain=${encodeURIComponent(normalizedDomain)}`
        : `dns_credential_id=${credentialID}`
    }
    return ''
  }, [credentialID, domain, zoneID])

  const fetchLines = useCallback(async (refresh = false) => {
    if (controlled || !client || !targetQuery) return
    const seq = ++seqRef.current
    setFetching(true)
    try {
      const path = `/dns-lines?${targetQuery}${refresh ? '&refresh=1' : ''}`
      const result = await client.request(path) as Partial<DNSLineListResponse>
      if (seq !== seqRef.current) return
      if (Array.isArray(result?.lines) && result.lines.length > 0) {
        setLoadedLines(result.lines)
        setLoadedSource(result.source === 'live' ? 'live' : 'preset')
        setLoadedWarning(String(result.warning || ''))
      } else {
        setLoadedLines(presets)
        setLoadedSource('preset')
        setLoadedWarning(String(result?.warning || ''))
      }
    } catch {
      if (seq !== seqRef.current) return
      setLoadedLines(presets)
      setLoadedSource('preset')
      setLoadedWarning('未能读取服务商完整线路列表，当前仅显示常用预设线路')
    } finally {
      if (seq === seqRef.current) setFetching(false)
    }
  }, [client, controlled, presets, targetQuery])

  useEffect(() => {
    if (controlled) return
    setLoadedLines(presets)
    if (!client || !targetQuery) {
      setLoadedSource('preset')
      setLoadedWarning('')
      setFetching(false)
      return
    }
    void fetchLines(false)
    return () => { seqRef.current += 1 }
  }, [client, controlled, fetchLines, presets, targetQuery])

  const effectiveSource = controlled ? (externalSource || 'preset') : loadedSource
  const effectiveWarning = controlled ? (externalWarning || '') : loadedWarning
  const effectiveLoading = controlled ? Boolean(externalLoading) : fetching
  const normalizedValue = normalizeDNSLineForProvider(provider || 'huawei_cloud', value)

  const merged = useMemo(
    () => mergeDNSLineOptions(controlled ? externalLines : loadedLines, normalizedValue, provider),
    [controlled, externalLines, loadedLines, normalizedValue, provider],
  )
  const byID = useMemo(() => new Map(merged.map(item => [item.id, item])), [merged])

  const categories = useMemo(() => {
    const counts = new Map<string, number>()
    for (const item of merged) {
      const cat = item.category || 'other'
      counts.set(cat, (counts.get(cat) || 0) + 1)
    }
    return [...counts.entries()]
      .sort((left, right) => (categoryRank.get(left[0]) ?? 99) - (categoryRank.get(right[0]) ?? 99))
      .map(([key, count]) => ({ key, count }))
  }, [merged])

  const normalizedQuery = query.trim().toLocaleLowerCase('zh-CN')
  const filtered = useMemo(() => {
    return merged.filter(item => {
      const cat = item.category || 'other'
      if (category !== 'all' && cat !== category) return false
      if (!normalizedQuery) return true
      const label = dnsLineOptionLabel(item, byID)
      return [label, item.name, item.id, dnsLineCategoryLabel(cat)]
        .some(part => part.toLocaleLowerCase('zh-CN').includes(normalizedQuery))
    })
  }, [byID, category, merged, normalizedQuery])

  const renderOptionLabel = (item: DNSLineOption) => {
    const label = dnsLineOptionLabel(item, byID)
    const showCode = !isDefaultDNSLine(provider, item.id) && item.id !== label
    return <span className="dns-line-option">
      <span className="dns-line-option-name">{label}</span>
      {showCode && <span className="dns-line-option-code">{item.id}</span>}
    </span>
  }

  const options = useMemo(() => filtered.map(item => {
    const cat = item.category || 'other'
    return {
      value: item.id,
      label: renderOptionLabel(item),
      group: cat,
      groupLabel: <span className="server-picker-group">
        <span className="server-picker-group-name">{dnsLineCategoryLabel(cat)}</span>
      </span>,
    }
  }), [byID, filtered, provider])

  const selected = byID.get(normalizedValue)
  const canRefresh = Boolean((controlled && externalRefresh) || (!controlled && client && targetQuery))
  const triggerRefresh = () => {
    if (controlled) {
      void externalRefresh?.()
    } else {
      void fetchLines(true)
    }
  }

  const header = <div className="server-picker-tools">
    <label className="server-picker-search">
      <Search size={15} aria-hidden="true" />
      <input
        autoFocus
        type="text"
        value={query}
        onChange={event => setQuery(event.target.value)}
        placeholder="搜索运营商、省份或线路 ID"
        aria-label={`搜索${ariaLabel}`}
        autoComplete="off"
        spellCheck={false}
      />
      {query && <button type="button" className="server-picker-clear" aria-label="清除搜索" onClick={() => setQuery('')}>
        <X size={14} aria-hidden="true" />
      </button>}
    </label>
    {categories.length > 1 && <div className="server-picker-regions" role="group" aria-label={`按分类筛选${ariaLabel}`}>
      <button type="button" className={category === 'all' ? 'selected' : ''} aria-pressed={category === 'all'} onClick={() => setCategory('all')}>
        <span>全部</span>
        <span className="server-picker-region-count">{merged.length}</span>
      </button>
      {categories.map(({ key, count }) => <button
        key={key}
        type="button"
        className={category === key ? 'selected' : ''}
        aria-pressed={category === key}
        onClick={() => setCategory(category === key ? 'all' : key)}
      >
        <span>{dnsLineCategoryLabel(key)}</span>
        <span className="server-picker-region-count">{count}</span>
      </button>)}
    </div>}
  </div>

  return <div className="dns-line-picker">
    <div className="dns-line-picker-control">
      <CustomSelect
        value={normalizedValue}
        onChange={next => {
          onChange(next)
          setQuery('')
          setCategory('all')
        }}
        options={options}
        selectedLabel={selected ? renderOptionLabel(selected) : normalizedValue}
        placeholder="选择解析线路"
        menuHeader={header}
        menuMinWidth={300}
        emptyMessage="没有匹配的解析线路"
        ariaLabel={ariaLabel}
        disabled={disabled}
      />
      {canRefresh && <button
        type="button"
        className="ghost icon-button dns-line-picker-refresh"
        disabled={disabled || effectiveLoading}
        onClick={triggerRefresh}
        title="刷新解析线路列表"
        aria-label="刷新解析线路列表"
      >
        <RefreshCw size={14} className={effectiveLoading ? 'spin' : ''} aria-hidden="true" />
      </button>}
    </div>
    {effectiveLoading && <p className="field-hint dns-line-picker-status" role="status">正在读取解析线路列表…</p>}
    {!effectiveLoading && effectiveSource === 'preset' && effectiveWarning && <p className="field-hint dns-line-picker-status">{effectiveWarning}</p>}
  </div>
}
