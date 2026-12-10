import React, { useState } from 'react'
import {
  AlertTriangle,
  BadgeCheck,
  CalendarSync,
  Check,
  Copy,
  ExternalLink,
  FileText,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react'
import { MotionDialogPanel } from '../../ui/motion'
import { FormField } from '../../ui/form-field'
import { Select } from '../../ui/select'
import { Switch } from '../../ui/switch'
import { copyText } from '../../../shared/browser-utils'
import { formatTableTime } from '../../../shared/presentation'
import { AutoSNISettings } from '../AutoSNISettings'
import {
  ACME_CA_OPTIONS,
  CHALLENGE_OPTIONS,
  certificateCAName,
  certificateChallengeLabel,
  certificateDaysRemaining,
  certificatePrimaryDomain,
  certificateStatusMeta,
  defaultCertificateAccountEmail,
  formatCertificateDate,
  isAutomaticCertificate,
  type CertificateDNSCredential,
  type CertificateInbound,
  type CertificateRecord,
  type CertificateServer,
  type CertificateSettingsClient,
  type GoogleEABCredential,
} from './types'

export type CertificateCreateDraft = {
  name: string
  domains: string
  challenge_type: 'dns01' | 'dns01_manual' | 'http01'
  dns_credential_id: number
  issuance_server_id: number
  acme_ca: string
  account_email: string
  google_eab_credential_id: number
  eab_key_id: string
  eab_hmac_key: string
  auto_renew: boolean
}

export type CertificateImportDraft = {
  name: string
  certificate_pem: string
  fullchain_pem: string
  private_key_pem: string
}

export type EABDraft = {
  keyID: string
  hmacKey: string
  remark: string
  retain: boolean
}

export type EABTarget = 'manage' | 'draft' | 'auto' | CertificateRecord

function InlineCopyButton({ value, label = '复制' }: { value: string; label?: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const handleCopy = async () => {
    const ok = await copyText(value)
    setState(ok ? 'copied' : 'failed')
    window.setTimeout(() => setState('idle'), 1500)
  }
  return (
    <button
      type="button"
      className={`ghost cert-copy-btn${state === 'copied' ? ' is-copied' : ''}`}
      onClick={() => void handleCopy()}
      aria-label={`${label} ${value}`}
    >
      {state === 'copied' ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
      <span>{state === 'copied' ? '已复制' : state === 'failed' ? '失败' : label}</span>
    </button>
  )
}

export function CertificateCreateDialog({
  draft,
  setDraft,
  credentials,
  servers,
  eabCredentials,
  working,
  onOpenDraftEAB,
  onCancel,
  onSubmit,
  renderRelatedJumps,
}: {
  draft: CertificateCreateDraft
  setDraft: React.Dispatch<React.SetStateAction<CertificateCreateDraft>>
  credentials: CertificateDNSCredential[]
  servers: CertificateServer[]
  eabCredentials: GoogleEABCredential[]
  working: boolean
  onOpenDraftEAB: () => void
  onCancel: () => void
  onSubmit: () => void
  renderRelatedJumps?: (serverID?: number) => React.ReactNode
}) {
  const verifiedCredentials = credentials.filter(item => item.verified_at)
  const draftDirectEABConfigured = Boolean(draft.eab_key_id && draft.eab_hmac_key)
  const draftEABConfigured = Boolean(Number(draft.google_eab_credential_id || 0) > 0 || draftDirectEABConfigured)
  const draftEABSelection = Number(draft.google_eab_credential_id || 0) > 0
    ? String(draft.google_eab_credential_id)
    : draftDirectEABConfigured ? 'direct' : ''
  const googleHTTPUnsupported = draft.acme_ca === 'google' && draft.challenge_type === 'http01'
  const createBlocked = working
    || !draft.name.trim()
    || !draft.domains.trim()
    || (draft.challenge_type === 'dns01' && !Number(draft.dns_credential_id || 0))
    || (draft.challenge_type === 'http01' && !Number(draft.issuance_server_id || 0))
    || googleHTTPUnsupported
    || (draft.acme_ca === 'google' && !draftEABConfigured)

  const challengeMeta = CHALLENGE_OPTIONS.find(item => item.value === draft.challenge_type) || CHALLENGE_OPTIONS[0]

  return (
    <MotionDialogPanel onCancel={() => { if (!working) onCancel() }} className="cert-modal-dialog" ariaLabel="申请证书">
      <header className="dialog-head">
        <div>
          <h2>申请证书</h2>
          <p className="muted">提交后立即开始签发</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={working} aria-label="关闭" title="关闭">
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <form
        id="certificate-create-form"
        className="dialog-body cert-modal-form"
        onSubmit={event => {
          event.preventDefault()
          if (!createBlocked) onSubmit()
        }}
      >
        <div className="form server-dialog-form labeled-form">
          <FormField label="名称" required>
            <input
              required
              autoFocus
              value={draft.name}
              onChange={e => setDraft(current => ({ ...current, name: e.target.value }))}
              placeholder="例如：主站泛域名"
              aria-label="证书名称"
            />
          </FormField>

          <FormField label="域名" required hint="多个域名用逗号或空格分隔。">
            <input
              required
              value={draft.domains}
              onChange={e => {
                const domains = e.target.value
                setDraft(current => {
                  const previousDefault = defaultCertificateAccountEmail(current.domains)
                  return {
                    ...current,
                    domains,
                    account_email: !current.account_email || current.account_email === previousDefault
                      ? defaultCertificateAccountEmail(domains)
                      : current.account_email,
                  }
                })
              }}
              placeholder="example.com, *.example.com"
              aria-label="证书域名"
              autoCapitalize="none"
              spellCheck={false}
            />
          </FormField>

          <FormField label="验证方式" required>
            <Select
              required
              value={draft.challenge_type}
              onChange={e => setDraft(current => ({ ...current, challenge_type: e.target.value as CertificateCreateDraft['challenge_type'] }))}
              aria-label="验证方式"
            >
              {CHALLENGE_OPTIONS.map(option => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </Select>
          </FormField>
          <p className="cert-inline-note">{challengeMeta.note}</p>

          {draft.challenge_type === 'dns01' && (
            <FormField label="DNS 账号" required>
              <Select
                required
                value={draft.dns_credential_id}
                onChange={e => setDraft(current => ({ ...current, dns_credential_id: Number(e.target.value) }))}
                aria-label="DNS 账号"
              >
                <option value={0}>选择已验证的账号</option>
                {verifiedCredentials.map(item => (
                  <option key={item.id} value={item.id}>{item.name}</option>
                ))}
              </Select>
              {renderRelatedJumps?.()}
            </FormField>
          )}

          {draft.challenge_type === 'http01' && (
            <FormField label="签发服务器" required>
              <Select
                required
                value={draft.issuance_server_id}
                onChange={e => setDraft(current => ({ ...current, issuance_server_id: Number(e.target.value) }))}
                aria-label="签发服务器"
              >
                <option value={0}>选择服务器</option>
                {servers.map(server => (
                  <option key={server.id} value={server.id}>{server.name}</option>
                ))}
              </Select>
              {renderRelatedJumps?.(Number(draft.issuance_server_id || 0))}
            </FormField>
          )}

          <FormField label="签发机构" required>
            <Select
              required
              value={draft.acme_ca}
              onChange={e => {
                const acmeCA = e.target.value
                setDraft(current => ({
                  ...current,
                  acme_ca: acmeCA,
                  ...(acmeCA === 'google' ? {} : { google_eab_credential_id: 0, eab_key_id: '', eab_hmac_key: '' }),
                }))
              }}
              aria-label="签发机构"
            >
              {ACME_CA_OPTIONS.map(option => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </Select>
          </FormField>

          {draft.acme_ca === 'google' && (
            <div className="cert-eab-picker">
              <div className="cert-eab-picker-label">
                <KeyRound size={15} aria-hidden="true" />
                <div>
                  <strong>Google EAB</strong>
                  <span>{draftEABConfigured ? '已选择' : '必选，用于绑定 Google Public CA 账号'}</span>
                </div>
              </div>
              <div className="cert-eab-picker-controls">
                <Select
                  value={draftEABSelection}
                  onChange={event => {
                    const value = event.target.value
                    if (value === 'direct') {
                      setDraft(current => ({ ...current, google_eab_credential_id: 0 }))
                    } else if (Number(value) > 0) {
                      setDraft(current => ({ ...current, google_eab_credential_id: Number(value), eab_key_id: '', eab_hmac_key: '' }))
                    } else {
                      setDraft(current => ({ ...current, google_eab_credential_id: 0, eab_key_id: '', eab_hmac_key: '' }))
                    }
                  }}
                  aria-label="选择 Google EAB"
                >
                  <option value="">选择 EAB 凭据</option>
                  {draftDirectEABConfigured && <option value="direct">{draft.eab_key_id} · 仅本次使用</option>}
                  {eabCredentials.map(credential => (
                    <option key={credential.id} value={credential.id}>
                      {credential.key_id}{credential.remark ? ` · ${credential.remark}` : ''}
                    </option>
                  ))}
                </Select>
                <button type="button" className="ghost" onClick={onOpenDraftEAB}>
                  <Plus size={14} aria-hidden="true" />填写
                </button>
              </div>
            </div>
          )}

          {googleHTTPUnsupported && (
            <p className="cert-inline-warn" role="alert">
              <AlertTriangle size={14} aria-hidden="true" />
              Google Trust Services 不支持 HTTP-01，请改用 DNS-01。
            </p>
          )}

          <FormField label="账户邮箱" hint="留空时默认使用 admin@主域名。">
            <input
              type="email"
              value={draft.account_email}
              onChange={e => setDraft(current => ({ ...current, account_email: e.target.value }))}
              placeholder={defaultCertificateAccountEmail(draft.domains) || 'admin@example.com'}
              aria-label="账户邮箱"
            />
          </FormField>

          <div className="switch-form-row">
            <span className="switch-form-label">到期前自动续签</span>
            <Switch
              checked={draft.auto_renew}
              onChange={checked => setDraft(current => ({ ...current, auto_renew: checked }))}
              ariaLabel="到期前自动续签"
            />
          </div>
        </div>
      </form>
      <footer className="dialog-actions">
        <button type="button" className="ghost" onClick={onCancel} disabled={working}>取消</button>
        <button type="submit" form="certificate-create-form" disabled={createBlocked}>
          {working ? '提交中…' : '提交并签发'}
        </button>
      </footer>
    </MotionDialogPanel>
  )
}

export function CertificateImportDialog({
  draft,
  setDraft,
  working,
  onCancel,
  onSubmit,
}: {
  draft: CertificateImportDraft
  setDraft: React.Dispatch<React.SetStateAction<CertificateImportDraft>>
  working: boolean
  onCancel: () => void
  onSubmit: () => void
}) {
  const blocked = working || !draft.certificate_pem.trim() || !draft.private_key_pem.trim()

  return (
    <MotionDialogPanel onCancel={() => { if (!working) onCancel() }} className="cert-modal-dialog" ariaLabel="导入证书">
      <header className="dialog-head">
        <div>
          <h2>导入证书</h2>
          <p className="muted">私钥加密存储在主控，导入后不自动续签</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={working} aria-label="关闭" title="关闭">
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <form
        id="certificate-import-form"
        className="dialog-body cert-modal-form"
        onSubmit={event => {
          event.preventDefault()
          if (!blocked) onSubmit()
        }}
      >
        <div className="form server-dialog-form labeled-form">
          <FormField label="名称" hint="留空时使用证书内主域名。">
            <input
              value={draft.name}
              onChange={e => setDraft(current => ({ ...current, name: e.target.value }))}
              placeholder="可选"
              aria-label="导入证书名称"
              autoFocus
            />
          </FormField>
          <FormField label="证书 PEM" required>
            <textarea
              rows={4}
              className="cert-pem-textarea"
              value={draft.certificate_pem}
              onChange={e => setDraft(current => ({ ...current, certificate_pem: e.target.value }))}
              placeholder="-----BEGIN CERTIFICATE-----"
              aria-label="证书 PEM"
              spellCheck={false}
            />
          </FormField>
          <FormField label="完整链 PEM" hint="可选。未填时直接使用上方证书 PEM。">
            <textarea
              rows={4}
              className="cert-pem-textarea"
              value={draft.fullchain_pem}
              onChange={e => setDraft(current => ({ ...current, fullchain_pem: e.target.value }))}
              placeholder="-----BEGIN CERTIFICATE-----"
              aria-label="完整链 PEM"
              spellCheck={false}
            />
          </FormField>
          <FormField label="私钥 PEM" required>
            <textarea
              rows={4}
              className="cert-pem-textarea"
              value={draft.private_key_pem}
              onChange={e => setDraft(current => ({ ...current, private_key_pem: e.target.value }))}
              placeholder="-----BEGIN PRIVATE KEY-----"
              aria-label="私钥 PEM"
              spellCheck={false}
            />
          </FormField>
        </div>
      </form>
      <footer className="dialog-actions">
        <button type="button" className="ghost" onClick={onCancel} disabled={working}>取消</button>
        <button type="submit" form="certificate-import-form" disabled={blocked}>
          {working ? '导入中…' : '导入'}
        </button>
      </footer>
    </MotionDialogPanel>
  )
}

export function CertificateEABDialog({
  target,
  draft,
  configured,
  secretRequired,
  credentials,
  saving,
  deletingID,
  onChange,
  onSelectCredential,
  onDeleteCredential,
  onCancel,
  onSubmit,
}: {
  target: EABTarget
  draft: EABDraft
  configured: boolean
  secretRequired: boolean
  credentials: GoogleEABCredential[]
  saving: boolean
  deletingID: number
  onChange: (patch: Partial<EABDraft>) => void
  onSelectCredential: (credential: GoogleEABCredential) => void
  onDeleteCredential: (credential: GoogleEABCredential) => void
  onCancel: () => void
  onSubmit: () => void
}) {
  const isManageOnly = target === 'manage'
  const retainLocked = target === 'auto' || target === 'manage'
  const title = isManageOnly
    ? 'Google EAB 凭据'
    : typeof target === 'object'
      ? `配置 Google EAB · ${certificatePrimaryDomain(target)}`
      : '配置 Google EAB'
  const submitLabel = saving
    ? '保存中…'
    : isManageOnly
      ? '添加到凭据库'
      : draft.retain
        ? '保存并使用'
        : configured
          ? '更新 EAB'
          : '仅用于此证书'

  return (
    <MotionDialogPanel onCancel={() => { if (!saving) onCancel() }} className="cert-eab-dialog" ariaLabel="Google EAB 凭据">
      <header className="dialog-head">
        <div>
          <h2>{title}</h2>
          <p className="muted">HMAC Key 加密存储，保存后不再回显</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭" title="关闭">
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <div className="dialog-body cert-eab-body">
        <div className="cert-eab-banner">
          <KeyRound size={16} aria-hidden="true" />
          <span>从 Google Cloud Public CA 获取 Key ID 与 HMAC Key。</span>
          <a
            href="https://cloud.google.com/certificate-manager/docs/public-ca-tutorial?hl=zh-cn#request-key-hmac"
            target="_blank"
            rel="noreferrer noopener"
          >
            获取文档<ExternalLink size={13} aria-hidden="true" />
          </a>
        </div>

        <div className="form server-dialog-form labeled-form">
          <FormField label="Key ID" required>
            <input
              value={draft.keyID}
              onChange={event => onChange({ keyID: event.target.value })}
              placeholder="Google 返回的 keyId"
              aria-label="Key ID"
              autoComplete="off"
              spellCheck={false}
            />
          </FormField>
          <FormField
            label="HMAC Key"
            required={secretRequired}
            hint={configured && !secretRequired ? '已配置，留空保持当前值。' : undefined}
          >
            <input
              type="password"
              value={draft.hmacKey}
              onChange={event => onChange({ hmacKey: event.target.value })}
              placeholder={configured && !secretRequired ? '留空保持当前值' : 'Google 返回的 b64MacKey'}
              aria-label="HMAC Key"
              autoComplete="new-password"
              spellCheck={false}
            />
          </FormField>
          {!isManageOnly && (
            <div className="switch-form-row">
              <span className="switch-form-label">保存到凭据库以便复用</span>
              <Switch
                checked={draft.retain}
                disabled={retainLocked}
                onChange={checked => onChange({ retain: checked })}
                ariaLabel="保存到凭据库"
              />
            </div>
          )}
          {draft.retain && (
            <FormField label="备注">
              <input
                value={draft.remark}
                maxLength={120}
                onChange={event => onChange({ remark: event.target.value })}
                placeholder="可选，如生产账号"
                aria-label="EAB 备注"
              />
            </FormField>
          )}
        </div>

        <div className="cert-eab-saved">
          <div className="cert-eab-saved-head">
            <strong>已保存凭据</strong>
            <span>{credentials.length} 组</span>
          </div>
          {credentials.length > 0 ? (
            <div className="cert-eab-saved-list">
              {credentials.map(credential => {
                const inUse = credential.usage_count > 0
                return (
                  <div className="cert-eab-saved-row" key={credential.id}>
                    <div className="cert-eab-saved-info">
                      <code>{credential.key_id}</code>
                      <span>
                        {[
                          credential.remark || '无备注',
                          inUse ? `${credential.usage_count} 处引用` : '未引用',
                          formatCertificateDate(credential.created_at),
                        ].join(' · ')}
                      </span>
                    </div>
                    <div className="cert-eab-saved-actions">
                      {!isManageOnly && (
                        <button
                          type="button"
                          className="ghost"
                          onClick={() => onSelectCredential(credential)}
                          disabled={saving}
                        >
                          选用
                        </button>
                      )}
                      <button
                        type="button"
                        className="ghost icon-button danger-text"
                        onClick={() => onDeleteCredential(credential)}
                        disabled={deletingID === credential.id || inUse}
                        title={inUse ? '已被引用，需先更换关联证书或默认策略的 EAB' : '删除此 EAB'}
                        aria-label={`删除 EAB ${credential.key_id}`}
                      >
                        {deletingID === credential.id ? <Loader2 size={14} className="spin" aria-hidden="true" /> : <Trash2 size={14} aria-hidden="true" />}
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          ) : (
            <div className="cert-eab-saved-empty">暂无已保存的 EAB 凭据</div>
          )}
        </div>
      </div>
      <footer className="dialog-actions">
        <button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button>
        <button
          type="button"
          onClick={onSubmit}
          disabled={saving || !draft.keyID.trim() || (secretRequired && !draft.hmacKey.trim())}
        >
          {submitLabel}
        </button>
      </footer>
    </MotionDialogPanel>
  )
}

export function AutoSNIDrawer({
  data,
  client,
  load,
  notify,
  localizeError,
  initialEnabled,
  onClose,
}: {
  data: any
  client: CertificateSettingsClient
  load: (page?: string, options?: { background?: boolean }) => Promise<void>
  notify?: (message: string, tone?: any) => void
  localizeError?: (error: any) => string
  initialEnabled?: boolean
  onClose: () => void
}) {
  return (
    <MotionDialogPanel
      onCancel={onClose}
      placement="right"
      drawerSize="wide"
      className="cert-drawer"
      ariaLabel="自动 SNI 设置"
    >
      <header className="dialog-head">
        <div>
          <h2>自动 SNI</h2>
          <p className="muted">新建托管 TLS 入口时自动生成 SNI，不创建 DNS 记录</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onClose} aria-label="关闭" title="关闭">
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <AutoSNISettings
        embedded
        data={data}
        client={client}
        load={load}
        notify={notify}
        localizeError={localizeError}
        initialEnabled={initialEnabled}
        onSaved={onClose}
        onCancel={onClose}
      />
    </MotionDialogPanel>
  )
}

export function CertificateDetailDrawer({
  certificate,
  dnsCredentials,
  servers,
  eabCredentials,
  boundInbounds,
  working,
  deleting,
  onClose,
  onRefresh,
  onAction,
  onToggleAutoRenew,
  onOpenEAB,
  onDelete,
}: {
  certificate: CertificateRecord
  dnsCredentials: CertificateDNSCredential[]
  servers: CertificateServer[]
  eabCredentials: GoogleEABCredential[]
  boundInbounds: CertificateInbound[]
  working: string
  deleting: boolean
  onClose: () => void
  onRefresh: (certificate: CertificateRecord) => void
  onAction: (certificate: CertificateRecord, action: 'issue' | 'renew' | 'confirm-dns') => void
  onToggleAutoRenew: (certificate: CertificateRecord, enabled: boolean) => void
  onOpenEAB: (certificate: CertificateRecord) => void
  onDelete: (certificate: CertificateRecord) => void
}) {
  const status = certificateStatusMeta(certificate.status)
  const primary = certificatePrimaryDomain(certificate)
  const domains = certificate.domains?.length ? certificate.domains : [primary]
  const daysLeft = certificateDaysRemaining(certificate.not_after)
  const isImported = certificate.challenge_type === 'imported'
  const isReady = certificate.status === 'ready'
  const isAwaitingDNS = certificate.status === 'awaiting_dns'
  const issueAction: 'renew' | 'issue' = isReady ? 'renew' : 'issue'
  const issueBusy = working === `${issueAction}-${certificate.id}`
  const confirmBusy = working === `confirm-dns-${certificate.id}`
  const refreshBusy = working === `refresh-${certificate.id}`
  const autoRenewBusy = working === `auto-renew-${certificate.id}`

  const dnsCredentialName = certificate.dns_credential_id
    ? dnsCredentials.find(item => item.id === certificate.dns_credential_id)?.name || `账号 #${certificate.dns_credential_id}`
    : ''
  const issuanceServerName = certificate.issuance_server_id
    ? servers.find(item => item.id === certificate.issuance_server_id)?.name || `服务器 #${certificate.issuance_server_id}`
    : ''
  const savedEAB = certificate.google_eab_credential_id
    ? eabCredentials.find(item => item.id === certificate.google_eab_credential_id)
    : undefined
  const eabLabel = savedEAB
    ? `${savedEAB.key_id}${savedEAB.remark ? `（${savedEAB.remark}）` : ''}`
    : certificate.eab_key_id || (certificate.eab_configured ? '已配置' : '未配置')
  const serverNameByID = (id: number) => servers.find(server => server.id === id)?.name || `服务器 #${id}`
  const log = String(certificate.last_error || '').trim()

  return (
    <MotionDialogPanel
      onCancel={onClose}
      placement="right"
      drawerSize="wide"
      className="cert-drawer cert-detail-drawer"
      ariaLabel={`证书详情 ${primary}`}
    >
      <header className="dialog-head">
        <div className="cert-detail-head-copy">
          <div className="cert-detail-head-title">
            <h2>{primary}</h2>
            <span className={`status-pill cert-status-pill ${status.tone}`}>{status.label}</span>
          </div>
          <p className="muted">{certificate.name}</p>
        </div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onClose} aria-label="关闭" title="关闭">
          <X size={16} aria-hidden="true" />
        </button>
      </header>

      <div className="dialog-body cert-detail-body">
        {isAwaitingDNS && (certificate.validation_records || []).length > 0 && (
          <section className="cert-detail-section cert-detail-dns-box">
            <div className="cert-detail-section-head">
              <h3>待验证 TXT 记录</h3>
              <button
                type="button"
                onClick={() => onAction(certificate, 'confirm-dns')}
                disabled={confirmBusy}
              >
                {confirmBusy ? '提交中…' : '已解析，继续签发'}
              </button>
            </div>
            <div className="cert-txt-records">
              {(certificate.validation_records || []).map(record => (
                <div className="cert-txt-record" key={`${record.name}-${record.content}`}>
                  <div className="cert-txt-field">
                    <span>主机记录</span>
                    <code>{record.name}</code>
                    <InlineCopyButton value={record.name} label="复制主机" />
                  </div>
                  <div className="cert-txt-field">
                    <span>TXT 值</span>
                    <code>{record.content}</code>
                    <InlineCopyButton value={record.content} label="复制值" />
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="cert-detail-section">
          <h3>覆盖域名</h3>
          <div className="cert-detail-domains">
            {domains.map(domain => (
              <div className="cert-detail-domain-chip" key={domain}>
                <code>{domain}</code>
                <InlineCopyButton value={domain} label="复制" />
              </div>
            ))}
          </div>
        </section>

        <section className="cert-detail-section">
          <h3>证书信息</h3>
          <dl className="cert-detail-dl">
            <div>
              <dt>类型</dt>
              <dd>{certificate.wildcard ? '泛域名' : '单域名'} · {isImported ? '手动导入' : isAutomaticCertificate(certificate) ? '自动签发' : '手动申请'}</dd>
            </div>
            {!isImported && (
              <div>
                <dt>签发机构</dt>
                <dd>{certificateCAName(certificate.acme_ca)}</dd>
              </div>
            )}
            <div>
              <dt>验证方式</dt>
              <dd>{certificateChallengeLabel(certificate.challenge_type)}</dd>
            </div>
            {dnsCredentialName && (
              <div>
                <dt>DNS 账号</dt>
                <dd>{dnsCredentialName}</dd>
              </div>
            )}
            {issuanceServerName && (
              <div>
                <dt>签发服务器</dt>
                <dd>{issuanceServerName}</dd>
              </div>
            )}
            {certificate.account_email && !isImported && (
              <div>
                <dt>账户邮箱</dt>
                <dd>{certificate.account_email}</dd>
              </div>
            )}
            {certificate.acme_ca === 'google' && !isImported && (
              <div>
                <dt>Google EAB</dt>
                <dd className="cert-detail-inline-action">
                  <code>{eabLabel}</code>
                  <button type="button" className="ghost" onClick={() => onOpenEAB(certificate)}>更换</button>
                </dd>
              </div>
            )}
            {!isImported && (
              <div>
                <dt>到期自动续签</dt>
                <dd>
                  <Switch
                    checked={certificate.auto_renew}
                    disabled={autoRenewBusy}
                    onChange={checked => onToggleAutoRenew(certificate, checked)}
                    ariaLabel="到期自动续签"
                  />
                </dd>
              </div>
            )}
            <div>
              <dt>生效时间</dt>
              <dd>{certificate.not_before ? formatTableTime(certificate.not_before) : '—'}</dd>
            </div>
            <div>
              <dt>过期时间</dt>
              <dd>
                {certificate.not_after ? (
                  <>
                    {formatTableTime(certificate.not_after)}
                    {daysLeft !== null && (
                      <span className={`cert-days-tag ${daysLeft <= 0 ? 'danger' : daysLeft <= 14 ? 'warning' : ''}`}>
                        {daysLeft <= 0 ? '已过期' : `剩 ${daysLeft} 天`}
                      </span>
                    )}
                  </>
                ) : '—'}
              </dd>
            </div>
            {certificate.last_issued_at && (
              <div>
                <dt>最近签发</dt>
                <dd>{formatTableTime(certificate.last_issued_at)}</dd>
              </div>
            )}
            {certificate.last_renewal_attempt_at && (
              <div>
                <dt>最近尝试</dt>
                <dd>{formatTableTime(certificate.last_renewal_attempt_at)}</dd>
              </div>
            )}
          </dl>
        </section>

        <section className="cert-detail-section">
          <div className="cert-detail-section-head">
            <h3>关联入口</h3>
            <span className="muted">{boundInbounds.length} 个</span>
          </div>
          {boundInbounds.length > 0 ? (
            <ul className="cert-bound-list">
              {boundInbounds.map(inbound => (
                <li key={inbound.id}>
                  <strong>{serverNameByID(inbound.server_id)} · {inbound.name}</strong>
                  <span>
                    {[
                      inbound.protocol ? inbound.protocol.toUpperCase() : '',
                      inbound.port ? `:${inbound.port}` : '',
                      inbound.certificate_domain || '',
                    ].filter(Boolean).join(' · ')}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted cert-detail-empty-note">当前没有入口直接绑定此证书。</p>
          )}
        </section>

        <section className="cert-detail-section">
          <div className="cert-detail-section-head">
            <h3>签发日志</h3>
            {log && <InlineCopyButton value={log} label="复制日志" />}
          </div>
          {log ? (
            <pre className="cert-log-pre">{log}</pre>
          ) : (
            <div className="cert-log-none">
              <FileText size={16} aria-hidden="true" />
              <span>最近一次签发无错误记录。</span>
            </div>
          )}
        </section>
      </div>

      <footer className="dialog-actions cert-detail-footer">
        <button
          type="button"
          className="ghost danger-ghost"
          onClick={() => onDelete(certificate)}
          disabled={deleting}
        >
          {deleting ? <Loader2 size={14} className="spin" aria-hidden="true" /> : <Trash2 size={14} aria-hidden="true" />}
          {deleting ? '删除中…' : '删除'}
        </button>
        <div className="cert-detail-footer-right">
          <button
            type="button"
            className="ghost"
            onClick={() => onRefresh(certificate)}
            disabled={refreshBusy}
          >
            <RefreshCw size={14} className={refreshBusy ? 'spin' : ''} aria-hidden="true" />刷新
          </button>
          {!isImported && !isAwaitingDNS && (
            <button
              type="button"
              onClick={() => onAction(certificate, issueAction)}
              disabled={issueBusy || certificate.status === 'issuing'}
            >
              {isReady
                ? <CalendarSync size={14} className={issueBusy ? 'spin' : ''} aria-hidden="true" />
                : <BadgeCheck size={14} aria-hidden="true" />}
              {isReady ? '立即续签' : certificate.status === 'failed' ? '重新签发' : '开始签发'}
            </button>
          )}
        </div>
      </footer>
    </MotionDialogPanel>
  )
}
