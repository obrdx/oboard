import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle2, RefreshCw } from 'lucide-react'
import { SettingsGroup } from './SettingsLayout'
import { FormField } from '../ui/form-field'
import { Select } from '../ui/select'
import { Switch } from '../ui/switch'

type RequestFn = (path: string, init?: RequestInit & { readOnly?: boolean }) => Promise<any>

type ZoneOption = {
  zoneName: string
  credentialName: string
}

type ServerSummary = {
  id: number
  name: string
  region_mode?: string
  region_code?: string
  detected_region_code?: string
}

export type AutoSNIPreviewResult = {
  configured: boolean
  enabled: boolean
  domain: string
  label: string
  suffix: string
  wildcard_domain: string
  template_has_random: boolean
  template_uses_port: boolean
  dns_sync_created: boolean
  certificate_preference: string
  issuance_domain: string
  covered_by_certificate?: {
    id: number
    name: string
    domains: string[]
    wildcard: boolean
  } | null
  root_wildcard_not_covering: boolean
  dns_credential?: {
    id: number
    name: string
    provider: string
  } | null
  sample_server: boolean
}

type Props = {
  data: any
  client: { request: RequestFn }
  load: (page?: string, options?: { background?: boolean }) => Promise<void>
  notify?: (message: string, tone?: any) => void
  localizeError?: (error: any) => string
  embedded?: boolean
  initialEnabled?: boolean
  onSaved?: () => void
  onCancel?: () => void
}

export const AUTO_SNI_TEMPLATE_PRESETS: Array<{ value: string; label: string }> = [
  { value: '{region}-{server}', label: '地区 + 服务器名（默认）' },
  { value: '{region}-{rand}', label: '地区 + 随机码' },
  { value: '{server}-{rand}', label: '服务器名 + 随机码' },
  { value: '{server}', label: '仅服务器名' },
  { value: '{rand}', label: '纯随机码' },
]

const TEMPLATE_TOKENS: Array<{ token: string; label: string }> = [
  { token: '{region}', label: '地区' },
  { token: '{server}', label: '服务器名' },
  { token: '{server_id}', label: '服务器 ID' },
  { token: '{port}', label: '端口' },
  { token: '{rand}', label: '随机 6 位' },
  { token: '{rand4}', label: '随机 4 位' },
  { token: '{rand8}', label: '随机 8 位' },
]

const CUSTOM_DOMAIN_VALUE = '__custom__'
const CUSTOM_TEMPLATE_VALUE = '__custom__'

const asBool = (value: unknown) => value === true || value === 'true'
const normalizeDomain = (value: string) => value.trim().toLowerCase().replace(/\.+$/, '')
const normalizePrefix = (value: string) => value.trim().toLowerCase().replace(/^\.+|\.+$/g, '')

export function AutoSNISettings({
  data,
  client,
  load,
  notify,
  localizeError,
  embedded = false,
  initialEnabled,
  onSaved,
  onCancel,
}: Props) {
  const settings = data?.settings || {}
  const servers: ServerSummary[] = Array.isArray(data?.servers) ? data.servers : []
  const credentials = Array.isArray(data?.dns_credentials) ? data.dns_credentials : []

  const zoneOptions = useMemo<ZoneOption[]>(() => {
    const seen = new Set<string>()
    const out: ZoneOption[] = []
    const enabledCredentials = credentials
      .filter((item: any) => item && item.enabled !== false)
      .sort((a: any, b: any) => Number(Boolean(b.verified_at)) - Number(Boolean(a.verified_at)) || Number(a.id || 0) - Number(b.id || 0))
    for (const credential of enabledCredentials) {
      const zones = Array.isArray(credential.zones) && credential.zones.length > 0
        ? credential.zones.map((zone: any) => normalizeDomain(String(zone?.zone_name || '')))
        : [normalizeDomain(String(credential.zone_name || ''))]
      for (const zoneName of zones) {
        if (!zoneName || seen.has(zoneName)) continue
        seen.add(zoneName)
        out.push({ zoneName, credentialName: String(credential.name || '') })
      }
    }
    return out
  }, [credentials])

  const savedEnabled = asBool(settings.auto_sni_enabled)
  const savedBaseDomain = normalizeDomain(String(settings.auto_sni_base_domain || ''))
  const savedPrefix = normalizePrefix(String(settings.auto_sni_subdomain_prefix || ''))
  const savedTemplate = String(settings.auto_sni_template || '{region}-{server}').trim() || '{region}-{server}'
  const savedUnique = asBool(settings.auto_sni_unique_per_inbound)

  const resolvedInitialEnabled = initialEnabled !== undefined ? initialEnabled : savedEnabled
  const resolvedInitialBase = savedBaseDomain || (resolvedInitialEnabled && zoneOptions[0]?.zoneName ? zoneOptions[0].zoneName : '')

  const [enabled, setEnabled] = useState(resolvedInitialEnabled)
  const [baseDomain, setBaseDomain] = useState(resolvedInitialBase)
  const [customDomainMode, setCustomDomainMode] = useState(() => Boolean(resolvedInitialBase) && !zoneOptions.some(item => item.zoneName === resolvedInitialBase))
  const [subdomainPrefix, setSubdomainPrefix] = useState(savedPrefix)
  const [template, setTemplate] = useState(savedTemplate)
  const [customTemplateMode, setCustomTemplateMode] = useState(() => !AUTO_SNI_TEMPLATE_PRESETS.some(item => item.value === savedTemplate))
  const [uniquePerInbound, setUniquePerInbound] = useState(savedUnique)
  const [previewServerID, setPreviewServerID] = useState<number>(() => servers[0]?.id || 0)
  const [preview, setPreview] = useState<AutoSNIPreviewResult | null>(null)
  const [previewError, setPreviewError] = useState('')
  const [previewLoading, setPreviewLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const previewSeq = useRef(0)
  const zoneOptionsRef = useRef(zoneOptions)
  zoneOptionsRef.current = zoneOptions
  const savedSignature = JSON.stringify([
    initialEnabled ?? null,
    savedEnabled,
    savedBaseDomain,
    savedPrefix,
    savedTemplate,
    savedUnique,
  ])
  const lastSyncedSignatureRef = useRef(savedSignature)

  useEffect(() => {
    if (lastSyncedSignatureRef.current === savedSignature) return
    lastSyncedSignatureRef.current = savedSignature
    const currentZones = zoneOptionsRef.current
    const nextEnabled = initialEnabled !== undefined ? initialEnabled : savedEnabled
    const nextBase = savedBaseDomain || (nextEnabled && currentZones[0]?.zoneName ? currentZones[0].zoneName : '')
    setEnabled(nextEnabled)
    setBaseDomain(nextBase)
    setCustomDomainMode(Boolean(nextBase) && !currentZones.some(item => item.zoneName === nextBase))
    setSubdomainPrefix(savedPrefix)
    setTemplate(savedTemplate)
    setCustomTemplateMode(!AUTO_SNI_TEMPLATE_PRESETS.some(item => item.value === savedTemplate))
    setUniquePerInbound(savedUnique)
  }, [savedSignature, initialEnabled, savedEnabled, savedBaseDomain, savedPrefix, savedTemplate, savedUnique])

  useEffect(() => {
    if (previewServerID === 0 && servers[0]?.id) {
      setPreviewServerID(servers[0].id)
    } else if (previewServerID > 0 && !servers.some(item => item.id === previewServerID)) {
      setPreviewServerID(servers[0]?.id || 0)
    }
  }, [servers, previewServerID])

  const formatError = useCallback((error: any) => {
    if (localizeError) return localizeError(error?.message || error)
    return String(error?.message || error || '操作失败')
  }, [localizeError])

  const fetchPreview = useCallback(async (avoidDomain = '') => {
    const cleanBase = normalizeDomain(baseDomain)
    if (!cleanBase || !cleanBase.includes('.')) {
      setPreview(null)
      setPreviewError('')
      setPreviewLoading(false)
      return
    }
    const seq = ++previewSeq.current
    setPreviewLoading(true)
    setPreviewError('')
    try {
      const result = await client.request('/inbounds/auto-sni/preview', {
        method: 'POST',
        readOnly: true,
        body: JSON.stringify({
          server_id: previewServerID,
          port: 443,
          avoid_domain: avoidDomain,
          base_domain: cleanBase,
          subdomain_prefix: normalizePrefix(subdomainPrefix),
          template: template.trim() || '{region}-{server}',
          unique_per_inbound: uniquePerInbound,
        }),
      }) as AutoSNIPreviewResult
      if (seq !== previewSeq.current) return
      setPreview(result)
      setPreviewError('')
    } catch (error: any) {
      if (seq !== previewSeq.current) return
      setPreview(null)
      setPreviewError(formatError(error))
    } finally {
      if (seq === previewSeq.current) setPreviewLoading(false)
    }
  }, [baseDomain, subdomainPrefix, template, uniquePerInbound, previewServerID, client, formatError])

  useEffect(() => {
    const cleanBase = normalizeDomain(baseDomain)
    if (!cleanBase || !cleanBase.includes('.')) {
      setPreview(null)
      setPreviewError('')
      return
    }
    const timer = setTimeout(() => { void fetchPreview() }, 180)
    return () => clearTimeout(timer)
  }, [baseDomain, subdomainPrefix, template, uniquePerInbound, previewServerID, fetchPreview])

  const handleToggleEnabled = (next: boolean) => {
    setEnabled(next)
    if (next && !normalizeDomain(baseDomain) && zoneOptions.length > 0) {
      setBaseDomain(zoneOptions[0].zoneName)
      setCustomDomainMode(false)
    }
  }

  const handleDomainSelect = (value: string) => {
    if (value === CUSTOM_DOMAIN_VALUE) {
      setCustomDomainMode(true)
      return
    }
    setCustomDomainMode(false)
    setBaseDomain(value)
  }

  const handleTemplatePresetChange = (value: string) => {
    if (value === CUSTOM_TEMPLATE_VALUE) {
      setCustomTemplateMode(true)
      return
    }
    setCustomTemplateMode(false)
    setTemplate(value)
  }

  const appendTemplateToken = (token: string) => {
    setCustomTemplateMode(true)
    setTemplate(current => {
      const trimmed = current.trim()
      if (!trimmed) return token
      return trimmed.endsWith('-') ? `${trimmed}${token}` : `${trimmed}-${token}`
    })
  }

  const cleanBase = normalizeDomain(baseDomain)
  const cleanPrefix = normalizePrefix(subdomainPrefix)
  const suffix = cleanBase ? (cleanPrefix ? `${cleanPrefix}.${cleanBase}` : cleanBase) : ''
  const selectedPresetValue = customTemplateMode
    ? CUSTOM_TEMPLATE_VALUE
    : (AUTO_SNI_TEMPLATE_PRESETS.some(item => item.value === template) ? template : CUSTOM_TEMPLATE_VALUE)
  const domainSelectValue = customDomainMode || (cleanBase && !zoneOptions.some(item => item.zoneName === cleanBase))
    ? CUSTOM_DOMAIN_VALUE
    : cleanBase
  const saveBlocked = saving || (enabled && !cleanBase) || Boolean(previewError)

  const save = async () => {
    if (saveBlocked) return
    setSaving(true)
    try {
      await client.request('/settings', {
        method: 'POST',
        body: JSON.stringify({
          auto_sni_enabled: enabled,
          auto_sni_base_domain: cleanBase,
          auto_sni_subdomain_prefix: cleanPrefix,
          auto_sni_template: template.trim() || '{region}-{server}',
          auto_sni_unique_per_inbound: uniquePerInbound,
        }),
      })
      await load()
      notify?.('自动 SNI 设置已保存', 'success')
      onSaved?.()
    } catch (error: any) {
      notify?.(formatError(error), 'error')
    } finally {
      setSaving(false)
    }
  }

  const formContent = (
    <div className="form settings-form auto-sni-form">
      <div className="switch-form-row">
        <span className="switch-form-label">
          启用自动 SNI
          <small className="auto-sni-switch-sub">仅影响新建的托管 TLS 入口，不改动已有入口。</small>
        </span>
        <Switch checked={enabled} onChange={handleToggleEnabled} ariaLabel="启用自动 SNI" />
      </div>

      <FormField
        label="基础域名"
        required={enabled}
        hint="可选已接入的 DNS 区域，或填手动导入证书对应的域名。"
      >
        {zoneOptions.length > 0 ? (
          <div className="auto-sni-domain-controls">
            <Select value={domainSelectValue} onChange={event => handleDomainSelect(event.target.value)} aria-label="基础域名">
              <option value="">选择基础域名</option>
              {zoneOptions.map(zone => (
                <option key={zone.zoneName} value={zone.zoneName}>
                  {zone.zoneName}{zone.credentialName ? ` · ${zone.credentialName}` : ''}
                </option>
              ))}
              <option value={CUSTOM_DOMAIN_VALUE}>手动输入域名…</option>
            </Select>
            {domainSelectValue === CUSTOM_DOMAIN_VALUE && (
              <input
                value={baseDomain}
                onChange={event => setBaseDomain(event.target.value)}
                placeholder="例如 example.com"
                aria-label="自定义基础域名"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
              />
            )}
          </div>
        ) : (
          <input
            value={baseDomain}
            onChange={event => setBaseDomain(event.target.value)}
            placeholder="例如 example.com"
            aria-label="基础域名"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
          />
        )}
      </FormField>

      <FormField
        label="次级域名前缀"
        hint={suffix ? `生成的 SNI 形如 xxx.${suffix}，可配泛域名 *.${suffix}。留空则用一级子域。` : '可选。如填 edge，结果形如 xxx.edge.example.com。'}
      >
        <div className="dns-domain-input">
          <input
            value={subdomainPrefix}
            onChange={event => setSubdomainPrefix(event.target.value)}
            placeholder="可选，如 edge"
            aria-label="次级域名前缀"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
          />
          <span className="dns-domain-suffix">{cleanBase ? `.${cleanBase}` : '.基础域名'}</span>
        </div>
      </FormField>

      <FormField
        label="命名规则"
        hint="模板不能含点号。中文服务器名回退为 s{ID}，未识别地区自动省略。"
      >
        <div className="auto-sni-template-controls">
          <Select value={selectedPresetValue} onChange={event => handleTemplatePresetChange(event.target.value)} aria-label="命名规则">
            {AUTO_SNI_TEMPLATE_PRESETS.map(preset => (
              <option key={preset.value} value={preset.value}>{preset.label}</option>
            ))}
            <option value={CUSTOM_TEMPLATE_VALUE}>自定义模板</option>
          </Select>
          {selectedPresetValue === CUSTOM_TEMPLATE_VALUE && (
            <>
              <input
                value={template}
                onChange={event => setTemplate(event.target.value)}
                placeholder="例如 node-{region}-{server}"
                aria-label="自定义 SNI 模板"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
              />
              <div className="auto-sni-token-chips" role="group" aria-label="插入变量">
                {TEMPLATE_TOKENS.map(item => (
                  <button key={item.token} type="button" className="ghost auto-sni-token-chip" onClick={() => appendTemplateToken(item.token)}>
                    <code>{item.token}</code>
                    <span>{item.label}</span>
                  </button>
                ))}
              </div>
            </>
          )}
        </div>
      </FormField>

      <div className="switch-form-row">
        <span className="switch-form-label">
          同服务器每入口独立 SNI
          <small className="auto-sni-switch-sub">关闭时，同服务器不含随机码的入口共用一个 SNI。</small>
        </span>
        <Switch checked={uniquePerInbound} onChange={setUniquePerInbound} ariaLabel="同服务器每入口独立 SNI" />
      </div>

      {(cleanBase || previewError) && (
        <div className="auto-sni-preview" aria-live="polite">
          <div className="auto-sni-preview-head">
            <span className="auto-sni-preview-title">结果预览</span>
            <div className="auto-sni-preview-controls">
              {servers.length > 0 && (
                <Select value={previewServerID} onChange={event => setPreviewServerID(Number(event.target.value) || 0)} aria-label="预览服务器">
                  {servers.map(server => (
                    <option key={server.id} value={server.id}>{server.name}</option>
                  ))}
                </Select>
              )}
              {preview?.template_has_random && (
                <button type="button" className="ghost" onClick={() => void fetchPreview(preview.domain)} disabled={previewLoading}>
                  <RefreshCw size={13} className={previewLoading ? 'spin' : ''} aria-hidden="true" />换一个
                </button>
              )}
            </div>
          </div>

          {previewError ? (
            <p className="auto-sni-preview-error" role="alert">{previewError}</p>
          ) : preview ? (
            <div className="auto-sni-preview-body">
              <div className="auto-sni-preview-domain">
                <code>{preview.domain}</code>
                {preview.sample_server && <span className="muted">示例</span>}
              </div>
              <div className="auto-sni-preview-meta">
                <span>不创建 A / AAAA 记录，仅用于 TLS 握手与 DNS-01 验证。</span>
                {preview.covered_by_certificate ? (
                  <span className="auto-sni-status ok">
                    <CheckCircle2 size={14} aria-hidden="true" />
                    <span>覆盖证书：{preview.covered_by_certificate.name}（{preview.covered_by_certificate.domains.join(', ')}）</span>
                  </span>
                ) : (
                  <span>
                    部署时自动签发：<code>{preview.issuance_domain}</code>
                    {preview.dns_credential ? `（${preview.dns_credential.name}）` : ''}
                  </span>
                )}
              </div>
              {preview.root_wildcard_not_covering && (
                <p className="auto-sni-preview-warn">
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>已有 <code>*.{cleanBase}</code> 不覆盖三级域名 <code>{preview.domain}</code>，部署时将签发 <code>{preview.issuance_domain}</code>。</span>
                </p>
              )}
              {!preview.covered_by_certificate && !preview.dns_credential && (
                <p className="auto-sni-preview-warn">
                  <AlertTriangle size={14} aria-hidden="true" />
                  <span>未找到管理 <code>{cleanBase}</code> 的 DNS 账号，请先在「域名解析」添加账号或手动导入证书。</span>
                </p>
              )}
              {preview.certificate_preference !== 'wildcard' && !preview.covered_by_certificate && (
                <p className="auto-sni-preview-tip">
                  将自动签发默认类型设为「泛域名」后，一张 <code>{preview.wildcard_domain}</code> 可覆盖所有自动生成的节点。
                </p>
              )}
            </div>
          ) : (
            <p className="muted">{previewLoading ? '正在生成预览…' : '填写基础域名后显示预览。'}</p>
          )}
        </div>
      )}
    </div>
  )

  if (embedded) {
    return (
      <>
        <div className="dialog-body">{formContent}</div>
        <footer className="dialog-actions">
          {onCancel && <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>}
          <button type="button" onClick={() => void save()} disabled={saveBlocked}>
            {saving ? '保存中…' : '保存设置'}
          </button>
        </footer>
      </>
    )
  }

  const summaryBadge = (
    <span className={`status-pill ${savedEnabled ? 'ok' : ''}`}>
      {savedEnabled ? (savedBaseDomain ? `*.${savedPrefix ? `${savedPrefix}.${savedBaseDomain}` : savedBaseDomain}` : '已启用') : '未启用'}
    </span>
  )

  return (
    <SettingsGroup
      collapsible
      defaultOpen={savedEnabled}
      title="自动 SNI"
      description="新建 TLS 入口时自动生成 SNI，不创建 DNS 记录。"
      actions={summaryBadge}
    >
      {formContent}
      <div className="settings-actions">
        <button type="button" onClick={() => void save()} disabled={saveBlocked}>
          {saving ? '保存中…' : '保存自动 SNI 设置'}
        </button>
      </div>
    </SettingsGroup>
  )
}
