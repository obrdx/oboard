import React, { useEffect, useId, useRef, useState } from 'react'
import { Loader2, X } from 'lucide-react'

import { defaultDNSLineForProvider, dnsProviderSupportsLines, type DNSLineOption } from '../dns-lines'
import { DNSLinePicker } from './DNSLinePicker'
import { FormField } from './ui/form-field'
import { MotionDialogPanel } from './ui/motion'
import { Select } from './ui/select'
import { Switch } from './ui/switch'

export type DNSRecordDraft = {
  type: string
  name: string
  content: string
  line: string
  comment: string
  ttl: number
  proxied: boolean
}

type DNSRecordSource = Omit<DNSRecordDraft, 'comment' | 'proxied' | 'line'> & {
  line?: string
  comment?: string
  proxied?: boolean
}

type DNSRecordZoneOption = {
  credential: { name: string; provider: string }
  zone: { id: number; zone_name: string; server_id?: number }
}

type DNSRecordDialogClient = {
  request: (path: string, init?: RequestInit) => Promise<any>
}

export function emptyDNSRecordDraft(): DNSRecordDraft {
  return { type: 'A', name: '', content: '', line: '', comment: '', ttl: 300, proxied: false }
}

export function dnsRecordDraftFromRecord(record: DNSRecordSource): DNSRecordDraft {
  const proxied = Boolean(record.proxied)
  return {
    type: record.type.trim().toUpperCase(),
    name: record.name,
    content: record.content,
    line: record.line?.trim() || '',
    comment: record.comment || '',
    ttl: proxied ? 1 : (record.ttl > 0 ? record.ttl : 300),
    proxied,
  }
}

export function dnsRecordPayload<T extends { enabled?: boolean; line?: string }>(draft: DNSRecordDraft, existing?: T) {
  const rawTTL = Number(draft.ttl)
  const ttl = draft.proxied
    ? 1
    : Number.isFinite(rawTTL) && rawTTL >= 1
      ? Math.trunc(rawTTL)
      : 300
  const { line: rawLine, ...rest } = draft
  const line = String(rawLine || '').trim()
  const base = { ...(existing || {} as T) }
  if (!line) delete base.line
  return {
    ...base,
    ...rest,
    ...(line ? { line } : {}),
    ttl,
    type: (draft.type || 'A').trim().toUpperCase(),
    enabled: existing?.enabled ?? true,
  }
}

export function DNSRecordDialog({
  zoneOptions,
  zoneID,
  setZoneID,
  draft,
  setDraft,
  serverName,
  editing,
  saving,
  onCancel,
  onSubmit,
  client,
  dnsLines,
  dnsLinesZoneID,
  dnsLinesSource,
  dnsLinesWarning,
  dnsLinesLoading,
  onRefreshDNSLines,
}: {
  zoneOptions: DNSRecordZoneOption[]
  zoneID: number
  setZoneID: (zoneID: number) => void
  draft: DNSRecordDraft
  setDraft: React.Dispatch<React.SetStateAction<DNSRecordDraft>>
  serverName: (serverID?: number) => string
  editing: boolean
  saving: boolean
  onCancel: () => void
  onSubmit: () => Promise<void>
  client?: DNSRecordDialogClient
  dnsLines?: DNSLineOption[]
  dnsLinesZoneID?: number
  dnsLinesSource?: 'live' | 'preset' | 'unsupported'
  dnsLinesWarning?: string
  dnsLinesLoading?: boolean
  onRefreshDNSLines?: () => Promise<void> | void
}) {
  const formID = useId()
  const selectedOption = zoneOptions.find(item => item.zone.id === zoneID)
  const selectedZoneName = selectedOption?.zone.zone_name?.trim() || ''
  const update = (patch: Partial<DNSRecordDraft>) => setDraft(current => ({ ...current, ...patch }))
  const [hostPrefix, setHostPrefix] = useState(() => {
    if (!draft.name || !selectedZoneName) return draft.name || ''
    if (draft.name === selectedZoneName || draft.name === '@') return '@'
    if (draft.name.endsWith(`.${selectedZoneName}`)) return draft.name.slice(0, -(selectedZoneName.length + 1))
    return draft.name
  })

  const formatOptionLabel = (option: DNSRecordZoneOption) => {
    const accountName = option.credential.name?.trim()
    const zoneName = option.zone.zone_name?.trim()
    const namePart = accountName && accountName !== zoneName ? `${zoneName} (${accountName})` : zoneName
    const serverPart = option.zone.server_id ? ` · ${serverName(option.zone.server_id)}` : ''
    return `${namePart}${serverPart}`
  }

  const handlePrefixChange = (rawPrefix: string) => {
    let prefix = rawPrefix.trim()
    if (selectedZoneName && prefix.endsWith(`.${selectedZoneName}`)) {
      prefix = prefix.slice(0, -(selectedZoneName.length + 1))
    } else if (selectedZoneName && prefix === selectedZoneName) {
      prefix = '@'
    }
    setHostPrefix(prefix)
    update({ name: prefix === '@' || !prefix ? selectedZoneName : `${prefix}.${selectedZoneName}` })
  }

  const handleZoneChange = (nextZoneID: number) => {
    setZoneID(nextZoneID)
    const nextOption = zoneOptions.find(item => item.zone.id === nextZoneID)
    const nextZoneName = nextOption?.zone.zone_name?.trim() || ''
    const nextProvider = nextOption?.credential.provider
    const prevProvider = selectedOption?.credential.provider
    const nextCloudflare = nextProvider === 'cloudflare'
    const nextSupportsLines = dnsProviderSupportsLines(nextProvider)
    const nextLine = !nextSupportsLines
      ? ''
      : nextProvider === prevProvider
        ? (draft.line || defaultDNSLineForProvider(nextProvider))
        : defaultDNSLineForProvider(nextProvider)
    update({
      name: hostPrefix === '@' || !hostPrefix ? nextZoneName : `${hostPrefix}.${nextZoneName}`,
      line: nextLine,
      ...(!nextCloudflare && draft.proxied
        ? { proxied: false, ttl: Number(draft.ttl) <= 1 ? 300 : draft.ttl }
        : !nextCloudflare
          ? { proxied: false }
          : {}),
    })
  }

  const provider = selectedOption?.credential.provider
  const cloudflare = provider === 'cloudflare'
  const supportsLines = dnsProviderSupportsLines(provider)
  const prevProviderRef = useRef(provider)
  useEffect(() => {
    if (!cloudflare && draft.proxied) {
      setDraft(current => current.proxied
        ? { ...current, proxied: false, ttl: Number(current.ttl) <= 1 ? 300 : current.ttl }
        : current)
    }
  }, [cloudflare, draft.proxied, setDraft])
  useEffect(() => {
    const providerChanged = prevProviderRef.current !== provider
    prevProviderRef.current = provider
    if (supportsLines) {
      const defaultLine = defaultDNSLineForProvider(provider)
      if (providerChanged || !draft.line) {
        setDraft(current => current.line === defaultLine && !providerChanged ? current : { ...current, line: providerChanged ? defaultLine : (current.line || defaultLine) })
      }
    } else if (draft.line) {
      setDraft(current => current.line ? { ...current, line: '' } : current)
    }
  }, [provider, supportsLines, draft.line, setDraft])
  const useExternalLines = supportsLines && dnsLines !== undefined && (dnsLinesZoneID === undefined || dnsLinesZoneID === zoneID)
  const canSubmit = Boolean(zoneID && hostPrefix.trim() && draft.content.trim())
  const submitHint = canSubmit ? undefined : '请填写域名、主机记录和记录值'

  return <MotionDialogPanel onCancel={saving ? () => undefined : onCancel} placement="right" className="dns-record-dialog" ariaLabel={editing ? '编辑解析记录' : '添加解析记录'}>
    <header className="dialog-head"><div><h2>{editing ? '编辑解析记录' : '添加解析记录'}</h2><p className="muted">{editing ? `所属域名：${selectedZoneName}` : '为指定域名创建一条子域名解析。'}</p></div><button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭" title="关闭"><X aria-hidden="true" /></button></header>
    <div className="dialog-body">
      <form id={formID} className="form server-dialog-form labeled-form" onSubmit={event => { event.preventDefault(); if (canSubmit && !saving) void onSubmit() }}>
        <FormField label="域名" required><Select aria-label="域名" required disabled={editing} value={zoneID} onChange={event => handleZoneChange(Number(event.target.value))}><option value={0}>选择域名</option>{zoneOptions.map(option => <option key={option.zone.id} value={option.zone.id}>{formatOptionLabel(option)}</option>)}</Select></FormField>
        <FormField label="记录类型" required><Select aria-label="记录类型" required value={draft.type || 'A'} onChange={event => {
          const nextType = event.target.value
          const clearProxied = nextType === 'TXT' && draft.proxied
          update({
            type: nextType,
            proxied: nextType === 'TXT' ? false : draft.proxied,
            ...(clearProxied && Number(draft.ttl) <= 1 ? { ttl: 300 } : {}),
          })
        }}>{['A', 'AAAA', 'CNAME', 'TXT'].map(type => <option key={type} value={type}>{type}</option>)}</Select></FormField>
        <FormField label="主机记录" required hint="支持填写子域名前缀（例如 hkp 或 *）；如需解析主域名请填写 @。">
          <div className="dns-domain-input">
            <input aria-label="主机记录" required value={hostPrefix} onChange={event => handlePrefixChange(event.target.value)} placeholder="例如：hkp 或 @" autoCapitalize="none" autoCorrect="off" spellCheck={false} disabled={!selectedZoneName} />
            <span className="dns-domain-suffix">{selectedZoneName ? `.${selectedZoneName}` : '请先选择域名'}</span>
          </div>
        </FormField>
        <FormField label="记录值" required><input aria-label="记录值" required value={draft.content} onChange={event => update({ content: event.target.value })} autoCapitalize="none" autoCorrect="off" spellCheck={false} placeholder={draft.type === 'AAAA' ? '例如：2001:db8::1' : draft.type === 'CNAME' ? '例如：target.example.com' : draft.type === 'TXT' ? '例如：v=spf1...' : '例如：1.2.3.4'} /></FormField>
        {supportsLines && <FormField label="解析线路" hint={editing && provider === 'huawei_cloud' ? '按运营商、地域或自定义线路返回解析结果；修改线路时会自动重建记录。' : '按运营商、地域或自定义线路返回不同解析结果；默认使用默认线路。'}>
          <DNSLinePicker
            ariaLabel="解析线路"
            provider={provider}
            value={draft.line || defaultDNSLineForProvider(provider)}
            onChange={line => update({ line })}
            client={client}
            zoneID={zoneID}
            lines={useExternalLines ? dnsLines : undefined}
            source={useExternalLines ? dnsLinesSource : undefined}
            warning={useExternalLines ? dnsLinesWarning : undefined}
            loading={useExternalLines ? dnsLinesLoading : undefined}
            onRefresh={useExternalLines ? onRefreshDNSLines : undefined}
            disabled={saving}
          />
        </FormField>}
        <FormField label="TTL" required hint={draft.proxied ? 'Cloudflare 代理开启时使用自动 TTL。' : '记录在解析缓存中的有效时间，单位为秒。'}>
          <input
            aria-label="TTL"
            required
            type="number"
            min={1}
            step={1}
            placeholder="60"
            disabled={draft.proxied}
            value={(draft.ttl as any) === '' || draft.ttl === undefined || draft.ttl === null ? '' : draft.ttl}
            onChange={event => update({ ttl: event.target.value === '' ? ('' as any) : Number(event.target.value) })}
            onBlur={event => {
              const n = Number(event.target.value)
              if (!event.target.value || isNaN(n) || n < 1) update({ ttl: 1 })
            }}
          />
        </FormField>
        <FormField label="解析备注" hint="备注属于这条子域名解析；自动创建时会写入入口和服务器信息。"><input aria-label="解析备注" value={draft.comment} maxLength={100} onChange={event => update({ comment: event.target.value })} placeholder="例如：东京入口" /></FormField>
        {cloudflare && <div className="switch-form-row"><span className="switch-form-label">Cloudflare 代理</span><Switch checked={draft.proxied} disabled={draft.type === 'TXT'} onChange={checked => update({ proxied: checked, ttl: checked ? 1 : (Number(draft.ttl) <= 1 ? 300 : draft.ttl) })} ariaLabel="Cloudflare 代理" /></div>}
      </form>
    </div>
    <footer className="dialog-actions"><button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button><button type="submit" form={formID} disabled={saving || !canSubmit} aria-busy={saving} title={submitHint}>{saving && <Loader2 size={15} className="spin" aria-hidden="true" />}{saving ? (editing ? '保存中…' : '创建中…') : (editing ? '保存修改' : '添加记录')}</button></footer>
  </MotionDialogPanel>
}
