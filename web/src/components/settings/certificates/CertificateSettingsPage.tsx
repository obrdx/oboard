import React, { useEffect, useMemo, useState } from 'react'
import { AnimatePresence } from 'motion/react'
import {
  AlertTriangle,
  BadgeCheck,
  CalendarSync,
  Check,
  Copy,
  FileText,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Trash2,
  Upload,
  X,
} from 'lucide-react'
import { useDialogs } from '../../ui/dialog-context'
import { Select } from '../../ui/select'
import { Switch } from '../../ui/switch'
import { OverflowMenu, type OverflowMenuGroup } from '../../ui/overflow-menu'
import { SignalEmptyState } from '../../ui/SignalEmptyState'
import { copyText } from '../../../shared/browser-utils'
import { useMutationCoordinator } from '../../../use-mutation-coordinator'
import { useRefreshResources } from '../../../page-refresh-context'
import { describeMutationOutcome } from '../../../mutation-coordinator'
import {
  AutoSNIDrawer,
  CertificateCreateDialog,
  CertificateDetailDrawer,
  CertificateEABDialog,
  CertificateImportDialog,
  type CertificateCreateDraft,
  type CertificateImportDraft,
  type EABDraft,
  type EABTarget,
} from './CertificateDialogs'
import {
  ACME_CA_OPTIONS,
  certificateCAName,
  certificateChallengeLabel,
  certificateCoversWildcardSuffix,
  certificateCustomLabel,
  certificateDaysRemaining,
  certificatePrimaryDomain,
  certificateStatusMeta,
  findCoveringDNSAccount,
  formatCertificateDate,
  isAutomaticCertificate,
  normalizeDomainValue,
  normalizePrefixValue,
  sortCertificates,
  type CertificateDNSCredential,
  type CertificateInbound,
  type CertificateRecord,
  type CertificateServer,
  type CertificateSettingsProps,
  type GoogleEABCredential,
} from './types'
import './certificates.css'

type FilterKey = 'all' | 'ready' | 'attention' | 'wildcard' | 'archived'

const asBool = (value: unknown, fallback = false) => {
  if (value === undefined || value === null || value === '') return fallback
  return value === true || value === 'true'
}

function emptyCreateDraft(): CertificateCreateDraft {
  return {
    name: '',
    domains: '',
    challenge_type: 'dns01',
    dns_credential_id: 0,
    issuance_server_id: 0,
    acme_ca: 'letsencrypt',
    account_email: '',
    google_eab_credential_id: 0,
    eab_key_id: '',
    eab_hmac_key: '',
    auto_renew: true,
  }
}

function emptyImportDraft(): CertificateImportDraft {
  return { name: '', certificate_pem: '', fullchain_pem: '', private_key_pem: '' }
}

function QuickCopyChip({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false)
  const handleClick = async (event: React.MouseEvent) => {
    event.stopPropagation()
    const ok = await copyText(value)
    if (ok) {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1400)
    }
  }
  return (
    <button type="button" className="cert-txt-inline-copy" onClick={event => void handleClick(event)} title={`复制${label}`}>
      <span className="cert-txt-inline-label">{label}</span>
      <code>{value}</code>
      {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
    </button>
  )
}

export function CertificateSettingsPage({
  data,
  client,
  load,
  notify,
  localizeError,
  renderRelatedJumps,
}: CertificateSettingsProps) {
  const mutations = useMutationCoordinator(useRefreshResources())
  const dialogs = useDialogs()

  const certificates: CertificateRecord[] = useMemo(
    () => (Array.isArray(data?.certificates) ? data.certificates : []),
    [data?.certificates],
  )
  const credentials: CertificateDNSCredential[] = useMemo(
    () => (Array.isArray(data?.dns_credentials) ? data.dns_credentials : []),
    [data?.dns_credentials],
  )
  const servers: CertificateServer[] = useMemo(
    () => (Array.isArray(data?.servers) ? data.servers : []),
    [data?.servers],
  )
  const inbounds: CertificateInbound[] = useMemo(
    () => (Array.isArray(data?.inbounds) ? data.inbounds : []),
    [data?.inbounds],
  )

  const formatError = (error: unknown) => {
    const raw = (error as any)?.message || error
    return localizeError ? localizeError(raw) : String(raw || '操作失败')
  }

  // Policy 1: 自动匹配与签发
  const savedAutoMatch = asBool(data?.settings?.certificate_auto_match_enabled, true)
  const savedPreference = data?.settings?.certificate_default_preference === 'wildcard' ? 'wildcard' : 'subdomain'
  const savedAutoIssueCA = String(data?.settings?.certificate_auto_issue_acme_ca || 'letsencrypt')
  const savedAutoIssueEABID = Number(data?.settings?.certificate_auto_issue_google_eab_credential_id || 0)

  const [autoMatch, setAutoMatch] = useState(savedAutoMatch)
  const [preference, setPreference] = useState<'subdomain' | 'wildcard'>(savedPreference)
  const [autoIssueCA, setAutoIssueCA] = useState(savedAutoIssueCA)
  const [autoIssueEABID, setAutoIssueEABID] = useState(savedAutoIssueEABID)
  const [eabCredentials, setEABCredentials] = useState<GoogleEABCredential[]>(
    () => (Array.isArray(data?.google_eab_credentials) ? data.google_eab_credentials : []),
  )

  useEffect(() => {
    setAutoMatch(savedAutoMatch)
    setPreference(savedPreference)
    setAutoIssueCA(savedAutoIssueCA)
    setAutoIssueEABID(savedAutoIssueEABID)
  }, [savedAutoMatch, savedPreference, savedAutoIssueCA, savedAutoIssueEABID])

  useEffect(() => {
    setEABCredentials(Array.isArray(data?.google_eab_credentials) ? data.google_eab_credentials : [])
  }, [data?.google_eab_credentials])

  const matchingDirty = autoMatch !== savedAutoMatch
    || preference !== savedPreference
    || autoIssueCA !== savedAutoIssueCA
    || (autoIssueCA === 'google' ? autoIssueEABID !== savedAutoIssueEABID : savedAutoIssueCA === 'google' && savedAutoIssueEABID !== 0)
  const matchingMissingEAB = autoIssueCA === 'google' && !autoIssueEABID

  // Policy 2: 自动 SNI summary state
  const autoSNIEnabled = asBool(data?.settings?.auto_sni_enabled, false)
  const autoSNIBaseDomain = normalizeDomainValue(String(data?.settings?.auto_sni_base_domain || ''))
  const autoSNIPrefix = normalizePrefixValue(String(data?.settings?.auto_sni_subdomain_prefix || ''))
  const autoSNITemplate = String(data?.settings?.auto_sni_template || '{region}-{server}').trim() || '{region}-{server}'
  const autoSNIUnique = asBool(data?.settings?.auto_sni_unique_per_inbound, false)
  const autoSNISuffix = autoSNIBaseDomain ? (autoSNIPrefix ? `${autoSNIPrefix}.${autoSNIBaseDomain}` : autoSNIBaseDomain) : ''

  const autoSNICoveringCert = useMemo(
    () => (autoSNISuffix ? certificates.find(item => certificateCoversWildcardSuffix(item, autoSNISuffix)) || null : null),
    [certificates, autoSNISuffix],
  )
  const autoSNICoveringDNS = useMemo(
    () => (autoSNIBaseDomain ? findCoveringDNSAccount(credentials, autoSNIBaseDomain) : null),
    [credentials, autoSNIBaseDomain],
  )

  // Workspace states
  const [working, setWorking] = useState('')
  const [deletingCertificateID, setDeletingCertificateID] = useState<number | null>(null)
  const [filter, setFilter] = useState<FilterKey>('all')
  const [searchQuery, setSearchQuery] = useState('')

  // Dialogs & Drawers
  const [autoSNIDrawerOpen, setAutoSNIDrawerOpen] = useState(false)
  const [autoSNIDrawerInitialEnabled, setAutoSNIDrawerInitialEnabled] = useState<boolean | undefined>(undefined)
  const [createDialogOpen, setCreateDialogOpen] = useState(false)
  const [importDialogOpen, setImportDialogOpen] = useState(false)
  const [detailCertificateID, setDetailCertificateID] = useState<number | null>(null)
  const [createDraft, setCreateDraft] = useState<CertificateCreateDraft>(emptyCreateDraft)
  const [importDraft, setImportDraft] = useState<CertificateImportDraft>(emptyImportDraft)
  const [eabTarget, setEABTarget] = useState<EABTarget | null>(null)
  const [eabDraft, setEABDraft] = useState<EABDraft>({ keyID: '', hmacKey: '', remark: '', retain: false })

  const inboundsByCertificateID = useMemo(() => {
    const map = new Map<number, CertificateInbound[]>()
    for (const inbound of inbounds) {
      const certID = Number(inbound.certificate_id || 0)
      if (!certID) continue
      const existing = map.get(certID)
      if (existing) existing.push(inbound)
      else map.set(certID, [inbound])
    }
    return map
  }, [inbounds])

  const detailCertificate = useMemo(
    () => (detailCertificateID ? certificates.find(item => item.id === detailCertificateID) || null : null),
    [certificates, detailCertificateID],
  )

  // Stats & filtered list
  const stats = useMemo(() => {
    let ready = 0
    let attention = 0
    let wildcard = 0
    let archived = 0
    for (const item of certificates) {
      if (item.status === 'ready') ready += 1
      if (item.status === 'failed' || item.status === 'awaiting_dns' || item.status === 'issuing' || item.status === 'pending') attention += 1
      if (item.wildcard && item.status !== 'archived') wildcard += 1
      if (item.status === 'archived') archived += 1
    }
    return { total: certificates.length, ready, attention, wildcard, archived }
  }, [certificates])

  const sortedCertificates = useMemo(() => sortCertificates(certificates), [certificates])

  const visibleCertificates = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return sortedCertificates.filter(item => {
      if (filter === 'ready' && item.status !== 'ready') return false
      if (filter === 'attention' && !['failed', 'awaiting_dns', 'issuing', 'pending'].includes(item.status)) return false
      if (filter === 'wildcard' && (!item.wildcard || item.status === 'archived')) return false
      if (filter === 'archived' && item.status !== 'archived') return false
      if (!q) return true
      const haystack = [
        item.name,
        item.primary_domain,
        ...(item.domains || []),
        certificateCAName(item.acme_ca),
        certificateChallengeLabel(item.challenge_type),
      ].join(' ').toLowerCase()
      return haystack.includes(q)
    })
  }, [sortedCertificates, filter, searchQuery])

  // Policy actions
  const resetMatching = () => {
    setAutoMatch(savedAutoMatch)
    setPreference(savedPreference)
    setAutoIssueCA(savedAutoIssueCA)
    setAutoIssueEABID(savedAutoIssueEABID)
  }

  const saveMatching = async () => {
    if (working || !matchingDirty || matchingMissingEAB) return
    setWorking('matching')
    try {
      await client.request('/settings', {
        method: 'POST',
        body: JSON.stringify({
          certificate_auto_match_enabled: autoMatch,
          certificate_default_preference: preference,
          certificate_auto_issue_acme_ca: autoIssueCA,
          certificate_auto_issue_google_eab_credential_id: autoIssueCA === 'google' ? autoIssueEABID : 0,
        }),
      })
      await load()
      notify?.('自动签发设置已保存', 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const toggleAutoSNIQuick = async (next: boolean) => {
    if (next && !autoSNIBaseDomain) {
      setAutoSNIDrawerInitialEnabled(true)
      setAutoSNIDrawerOpen(true)
      return
    }
    if (working) return
    setWorking('auto-sni-toggle')
    try {
      await client.request('/settings', {
        method: 'POST',
        body: JSON.stringify({
          auto_sni_enabled: next,
          auto_sni_base_domain: autoSNIBaseDomain,
          auto_sni_subdomain_prefix: autoSNIPrefix,
          auto_sni_template: autoSNITemplate,
          auto_sni_unique_per_inbound: autoSNIUnique,
        }),
      })
      await load()
      notify?.(next ? '自动 SNI 已开启' : '自动 SNI 已关闭', 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  // Certificate CRUD & Lifecycle
  const reloadList = async () => {
    if (working) return
    setWorking('reload')
    try {
      await load(undefined, { background: true })
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const createCertificate = async () => {
    const domains = String(createDraft.domains).split(/[\s,]+/).map(item => item.trim()).filter(Boolean)
    if (!createDraft.name.trim() || !domains.length) return
    const payload: Record<string, unknown> = {
      ...createDraft,
      domains,
      dns_credential_id: createDraft.challenge_type === 'dns01' ? Number(createDraft.dns_credential_id || 0) : undefined,
      issuance_server_id: createDraft.challenge_type === 'http01' ? Number(createDraft.issuance_server_id || 0) : undefined,
    }
    setWorking('create')
    try {
      const result = await client.request('/certificates', { method: 'POST', body: JSON.stringify(payload) })
      const certificate = result.certificate as CertificateRecord
      setCreateDraft(current => ({
        ...current,
        name: '',
        domains: '',
        account_email: '',
        google_eab_credential_id: 0,
        eab_key_id: '',
        eab_hmac_key: '',
      }))
      setCreateDialogOpen(false)
      let issueError: unknown = null
      try {
        await client.request(`/certificates/${certificate.id}/issue`, { method: 'POST', body: '{}' })
      } catch (error) {
        issueError = error
      }
      try {
        await load()
      } catch (error) {
        notify?.(`证书已创建，但页面刷新失败：${formatError(error)}`, 'error')
        return
      }
      if (issueError) {
        notify?.(`证书已创建，但签发启动失败：${formatError(issueError)}`, 'error')
      } else {
        notify?.('证书已创建，签发已开始', 'success')
      }
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const importCertificate = async () => {
    if (working || !importDraft.certificate_pem.trim() || !importDraft.private_key_pem.trim()) return
    setWorking('import')
    try {
      await client.request('/certificates/import', { method: 'POST', body: JSON.stringify(importDraft) })
      setImportDraft(emptyImportDraft())
      setImportDialogOpen(false)
      await load()
      notify?.('证书已导入', 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const certificateAction = async (certificate: CertificateRecord, action: 'issue' | 'renew' | 'confirm-dns') => {
    setWorking(`${action}-${certificate.id}`)
    try {
      await client.request(`/certificates/${certificate.id}/${action}`, { method: 'POST', body: '{}' })
      await load()
      notify?.(
        action === 'confirm-dns' ? '已继续 DNS 验证' : action === 'renew' ? '续签任务已提交' : '签发任务已提交',
        'success',
      )
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const refreshCertificateStatus = async (certificate: CertificateRecord) => {
    setWorking(`refresh-${certificate.id}`)
    try {
      await client.request(`/certificates/${certificate.id}`)
      await load(undefined, { background: true })
      notify?.(`${certificatePrimaryDomain(certificate)} 状态已刷新`, 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const toggleCertificateAutoRenew = async (certificate: CertificateRecord, next: boolean) => {
    setWorking(`auto-renew-${certificate.id}`)
    try {
      await client.request(`/certificates/${certificate.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ auto_renew: next }),
      })
      await load(undefined, { background: true })
      notify?.(next ? '已开启到期自动续签' : '已关闭到期自动续签', 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const deleteCertificate = async (certificate: CertificateRecord) => {
    if (deletingCertificateID !== null) return
    const boundCount = (inboundsByCertificateID.get(certificate.id) || []).length
    const ok = await dialogs.confirm({
      title: '删除证书',
      message: boundCount > 0
        ? `${certificatePrimaryDomain(certificate)} 当前仍被 ${boundCount} 个入口绑定，删除将被拦截；请先解除入口绑定。确认继续？`
        : `确认删除证书 ${certificatePrimaryDomain(certificate)}？`,
      confirmText: '删除',
      tone: 'danger',
    })
    if (!ok) return
    setDeletingCertificateID(certificate.id)
    try {
      const outcome = await mutations.submit({
        key: `certificate:${certificate.id}`,
        resources: ['certificates'],
        run: () => client.request(`/certificates/${certificate.id}`, { method: 'DELETE' }),
      })
      if (outcome.outcome === 'applied') {
        if (detailCertificateID === certificate.id) setDetailCertificateID(null)
        await load()
        notify?.('证书已删除', 'success')
        return
      }
      if (outcome.outcome === 'superseded') return
      await load()
      if (outcome.outcome === 'unknown') mutations.clearUnknown(outcome.id)
      notify?.(describeMutationOutcome(outcome, '删除证书'), outcome.outcome === 'unknown' ? 'warning' : 'error')
    } finally {
      setDeletingCertificateID(null)
    }
  }

  // Google EAB handlers
  const openManageEAB = () => {
    setEABDraft({ keyID: '', hmacKey: '', remark: '', retain: true })
    setEABTarget('manage')
  }

  const openDraftEAB = () => {
    setEABDraft({ keyID: String(createDraft.eab_key_id || ''), hmacKey: String(createDraft.eab_hmac_key || ''), remark: '', retain: false })
    setEABTarget('draft')
  }

  const openAutoIssueEAB = () => {
    setEABDraft({ keyID: '', hmacKey: '', remark: '', retain: true })
    setEABTarget('auto')
  }

  const openCertificateEAB = (certificate: CertificateRecord) => {
    setEABDraft({ keyID: certificate.google_eab_credential_id ? '' : certificate.eab_key_id || '', hmacKey: '', remark: '', retain: false })
    setEABTarget(certificate)
  }

  const closeEAB = () => {
    setEABTarget(null)
    setEABDraft({ keyID: '', hmacKey: '', remark: '', retain: false })
  }

  const certificateEABTarget = eabTarget && typeof eabTarget !== 'string' ? eabTarget : null
  const existingDirectEAB = Boolean(certificateEABTarget && !certificateEABTarget.google_eab_credential_id && certificateEABTarget.eab_configured)
  const eabSecretRequired = eabDraft.retain
    || eabTarget === 'draft'
    || eabTarget === 'auto'
    || eabTarget === 'manage'
    || Boolean(certificateEABTarget && (!existingDirectEAB || eabDraft.keyID !== (certificateEABTarget.eab_key_id || '')))

  const selectSavedEAB = async (credential: GoogleEABCredential) => {
    if (eabTarget === 'draft') {
      setCreateDraft(current => ({ ...current, google_eab_credential_id: credential.id, eab_key_id: '', eab_hmac_key: '' }))
      closeEAB()
      return
    }
    if (eabTarget === 'auto') {
      setAutoIssueEABID(credential.id)
      closeEAB()
      return
    }
    if (!certificateEABTarget) return
    setWorking(`eab-select-${certificateEABTarget.id}`)
    try {
      await client.request(`/certificates/${certificateEABTarget.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ google_eab_credential_id: credential.id }),
      })
      closeEAB()
      await load()
      notify?.(`已切换 EAB：${credential.key_id}`, 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const saveEAB = async () => {
    if (!eabDraft.keyID.trim() || (eabSecretRequired && !eabDraft.hmacKey.trim())) return
    setWorking(
      eabTarget === 'manage'
        ? 'eab-save-manage'
        : eabTarget === 'draft'
          ? 'eab-save-draft'
          : eabTarget === 'auto'
            ? 'eab-save-auto'
            : `eab-save-${certificateEABTarget?.id || 0}`,
    )
    try {
      let credentialID = 0
      if (eabDraft.retain || eabTarget === 'auto' || eabTarget === 'manage') {
        const result = await client.request('/google-eab-credentials', {
          method: 'POST',
          body: JSON.stringify({
            key_id: eabDraft.keyID.trim(),
            hmac_key: eabDraft.hmacKey.trim(),
            remark: eabDraft.remark.trim(),
          }),
        })
        const credential = result.google_eab_credential as GoogleEABCredential
        credentialID = credential.id
        setEABCredentials(current => [credential, ...current.filter(item => item.id !== credential.id)])
      }
      if (eabTarget === 'manage') {
        setEABDraft({ keyID: '', hmacKey: '', remark: '', retain: true })
        await load(undefined, { background: true })
        notify?.('Google EAB 已保存', 'success')
        return
      }
      if (eabTarget === 'draft') {
        setCreateDraft(current => credentialID
          ? { ...current, google_eab_credential_id: credentialID, eab_key_id: '', eab_hmac_key: '' }
          : { ...current, google_eab_credential_id: 0, eab_key_id: eabDraft.keyID.trim(), eab_hmac_key: eabDraft.hmacKey.trim() })
        closeEAB()
        if (credentialID) await load(undefined, { background: true })
        return
      }
      if (eabTarget === 'auto') {
        setAutoIssueEABID(credentialID)
        closeEAB()
        await load(undefined, { background: true })
        return
      }
      if (!certificateEABTarget) return
      const payload: Record<string, string | number> = credentialID
        ? { google_eab_credential_id: credentialID }
        : { google_eab_credential_id: 0, eab_key_id: eabDraft.keyID.trim() }
      if (!credentialID && eabDraft.hmacKey.trim()) payload.eab_hmac_key = eabDraft.hmacKey.trim()
      await client.request(`/certificates/${certificateEABTarget.id}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      })
      closeEAB()
      await load()
      notify?.(credentialID ? 'Google EAB 已保存并应用' : 'Google EAB 已更新', 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  const deleteSavedEAB = async (credential: GoogleEABCredential) => {
    const ok = await dialogs.confirm({
      title: '删除 Google EAB',
      message: `确认删除 ${credential.key_id}？删除后无法恢复 HMAC Key。`,
      confirmText: '删除',
      tone: 'danger',
    })
    if (!ok) return
    setWorking(`eab-delete-${credential.id}`)
    try {
      await client.request(`/google-eab-credentials/${credential.id}`, { method: 'DELETE' })
      setEABCredentials(current => current.filter(item => item.id !== credential.id))
      setCreateDraft(current => Number(current.google_eab_credential_id || 0) === credential.id ? { ...current, google_eab_credential_id: 0 } : current)
      setAutoIssueEABID(current => current === credential.id ? 0 : current)
      await load(undefined, { background: true })
      notify?.('Google EAB 已删除', 'success')
    } catch (error) {
      notify?.(formatError(error), 'error')
    } finally {
      setWorking('')
    }
  }

  // Filter tabs
  const filterTabs = useMemo<Array<{ key: FilterKey; label: string; count: number }>>(() => {
    const tabs: Array<{ key: FilterKey; label: string; count: number }> = [
      { key: 'all', label: '全部', count: stats.total },
      { key: 'ready', label: '就绪', count: stats.ready },
    ]
    if (stats.attention > 0) tabs.push({ key: 'attention', label: '待处理', count: stats.attention })
    if (stats.wildcard > 0) tabs.push({ key: 'wildcard', label: '泛域名', count: stats.wildcard })
    if (stats.archived > 0) tabs.push({ key: 'archived', label: '已归档', count: stats.archived })
    return tabs
  }, [stats])

  useEffect(() => {
    if (!filterTabs.some(tab => tab.key === filter)) setFilter('all')
  }, [filterTabs, filter])

  const buildRowOverflowGroups = (certificate: CertificateRecord): OverflowMenuGroup[] => {
    const isImported = certificate.challenge_type === 'imported'
    const isReady = certificate.status === 'ready'
    const isAwaitingDNS = certificate.status === 'awaiting_dns'
    const issueAction: 'renew' | 'issue' = isReady ? 'renew' : 'issue'
    const primary = certificatePrimaryDomain(certificate)

    const inspectItems = [
      {
        key: 'detail',
        label: '详情与日志',
        icon: FileText,
        onSelect: () => setDetailCertificateID(certificate.id),
      },
      {
        key: 'refresh',
        label: '刷新状态',
        icon: RefreshCw,
        disabled: working === `refresh-${certificate.id}`,
        onSelect: () => void refreshCertificateStatus(certificate),
      },
    ]

    const lifecycleItems = []
    if (isAwaitingDNS) {
      lifecycleItems.push({
        key: 'confirm-dns',
        label: '已解析，继续签发',
        icon: BadgeCheck,
        disabled: working === `confirm-dns-${certificate.id}`,
        onSelect: () => void certificateAction(certificate, 'confirm-dns'),
      })
    } else if (!isImported) {
      lifecycleItems.push({
        key: issueAction,
        label: isReady ? '立即续签' : certificate.status === 'failed' ? '重新签发' : '开始签发',
        icon: isReady ? CalendarSync : BadgeCheck,
        disabled: working === `${issueAction}-${certificate.id}` || certificate.status === 'issuing',
        onSelect: () => void certificateAction(certificate, issueAction),
      })
    }
    if (certificate.acme_ca === 'google' && !isImported) {
      lifecycleItems.push({
        key: 'eab',
        label: certificate.eab_configured ? '更换 Google EAB' : '配置 Google EAB',
        icon: KeyRound,
        onSelect: () => openCertificateEAB(certificate),
      })
    }

    const dangerItems = [
      {
        key: 'delete',
        label: `删除 ${primary}`,
        icon: Trash2,
        danger: true,
        disabled: deletingCertificateID !== null,
        onSelect: () => void deleteCertificate(certificate),
      },
    ]

    return [
      { key: 'inspect', items: inspectItems },
      ...(lifecycleItems.length ? [{ key: 'lifecycle', items: lifecycleItems }] : []),
      { key: 'danger', items: dangerItems },
    ]
  }

  return (
    <div className="cert-page" id="settings-panel-certificates">
      {/* Section 1: Always-visible policy deck */}
      <div className="cert-policy-deck">
        {/* Card 1: Auto Match & Issuance */}
        <section className="settings-card cert-policy-card" aria-labelledby="cert-auto-issue-heading">
          <div className="cert-policy-head">
            <div className="cert-policy-title-block">
              <div className="cert-policy-title-row">
                <h3 id="cert-auto-issue-heading">自动匹配与签发</h3>
                <span className={`status-pill cert-status-pill ${autoMatch ? 'ok' : 'muted'}`}>
                  {autoMatch ? '已开启' : '已关闭'}
                </span>
              </div>
              <p className="cert-policy-sub">TLS 入口自动匹配已有证书，未覆盖时按以下规则申请</p>
            </div>
            <Switch
              checked={autoMatch}
              onChange={setAutoMatch}
              ariaLabel="启用自动匹配"
            />
          </div>

          <div className="cert-policy-fields">
            <div className="cert-policy-row">
              <span className="cert-policy-label">默认证书</span>
              <div className="cert-policy-control">
                <Select
                  variant="segmented"
                  value={preference}
                  onChange={e => setPreference(e.target.value === 'wildcard' ? 'wildcard' : 'subdomain')}
                  aria-label="默认证书类型"
                >
                  <option value="subdomain">精确子域</option>
                  <option value="wildcard">泛域名</option>
                </Select>
              </div>
            </div>

            <div className="cert-policy-row">
              <span className="cert-policy-label">签发机构</span>
              <div className="cert-policy-control">
                <Select
                  value={autoIssueCA}
                  onChange={e => {
                    const nextCA = e.target.value
                    setAutoIssueCA(nextCA)
                    if (nextCA !== 'google') setAutoIssueEABID(0)
                  }}
                  aria-label="默认签发机构"
                >
                  {ACME_CA_OPTIONS.map(option => (
                    <option key={option.value} value={option.value}>{option.label}</option>
                  ))}
                </Select>
              </div>
            </div>

            {autoIssueCA === 'google' && (
              <div className="cert-policy-row">
                <span className="cert-policy-label">
                  Google EAB
                  {matchingMissingEAB && <em className="cert-policy-req">必选</em>}
                </span>
                <div className="cert-policy-control cert-policy-eab-control">
                  <Select
                    value={autoIssueEABID || 0}
                    onChange={event => setAutoIssueEABID(Number(event.target.value) || 0)}
                    aria-label="默认 Google EAB"
                  >
                    <option value={0}>选择已保存的 EAB</option>
                    {eabCredentials.map(credential => (
                      <option key={credential.id} value={credential.id}>
                        {credential.key_id}{credential.remark ? ` · ${credential.remark}` : ''}
                      </option>
                    ))}
                  </Select>
                  <button type="button" className="ghost" onClick={openAutoIssueEAB}>
                    <Plus size={14} aria-hidden="true" />新增
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="cert-policy-foot">
            <div className="cert-policy-foot-meta">
              {matchingMissingEAB ? (
                <span className="cert-foot-warn">请选择默认 EAB 后再保存</span>
              ) : matchingDirty ? (
                <button type="button" className="ghost cert-text-btn" onClick={resetMatching} disabled={working === 'matching'}>
                  还原
                </button>
              ) : null}
            </div>
            <button
              type="button"
              className={matchingDirty ? '' : 'ghost'}
              onClick={() => void saveMatching()}
              disabled={working === 'matching' || !matchingDirty || matchingMissingEAB}
            >
              {working === 'matching' ? '保存中…' : '保存设置'}
            </button>
          </div>
        </section>

        {/* Card 2: Auto SNI */}
        <section className="settings-card cert-policy-card" aria-labelledby="cert-auto-sni-heading">
          <div className="cert-policy-head">
            <div className="cert-policy-title-block">
              <div className="cert-policy-title-row">
                <h3 id="cert-auto-sni-heading">自动 SNI</h3>
                <span className={`status-pill cert-status-pill ${autoSNIEnabled ? 'ok' : 'muted'}`}>
                  {autoSNIEnabled ? '已启用' : '未启用'}
                </span>
              </div>
              <p className="cert-policy-sub">新建 TLS 入口自动分配 SNI，不创建 DNS 解析记录</p>
            </div>
            <Switch
              checked={autoSNIEnabled}
              disabled={working === 'auto-sni-toggle'}
              onChange={next => void toggleAutoSNIQuick(next)}
              ariaLabel="切换自动 SNI"
            />
          </div>

          <dl className="cert-sni-summary">
            <div>
              <dt>域名后缀</dt>
              <dd>
                {autoSNISuffix ? <code>*.{autoSNISuffix}</code> : <span className="muted">未配置</span>}
              </dd>
            </div>
            <div>
              <dt>命名规则</dt>
              <dd>
                <code>{autoSNITemplate}</code>
                <span className="cert-chip">{autoSNIUnique ? '每入口独立' : '同服共享'}</span>
              </dd>
            </div>
            <div>
              <dt>证书覆盖</dt>
              <dd>
                {!autoSNIBaseDomain ? (
                  <span className="muted">配置基础域名后生效</span>
                ) : autoSNICoveringCert ? (
                  <span className="cert-sni-ok">已有 *.{autoSNISuffix} 覆盖</span>
                ) : autoSNICoveringDNS ? (
                  <span>由 {autoSNICoveringDNS.name} 按需签发</span>
                ) : (
                  <span className="cert-sni-warn">缺少 {autoSNIBaseDomain} 的 DNS 账号</span>
                )}
              </dd>
            </div>
          </dl>

          <div className="cert-policy-foot">
            <div className="cert-policy-foot-meta">
              {autoSNIEnabled && preference === 'subdomain' && !autoSNICoveringCert && autoSNISuffix && (
                <span className="muted">当前默认单域名，可改为泛域名统一覆盖</span>
              )}
            </div>
            <button
              type="button"
              className="ghost"
              onClick={() => {
                setAutoSNIDrawerInitialEnabled(undefined)
                setAutoSNIDrawerOpen(true)
              }}
            >
              <SlidersHorizontal size={14} aria-hidden="true" />
              {autoSNIBaseDomain ? '配置规则' : '配置'}
            </button>
          </div>
        </section>
      </div>

      {/* Section 2: Certificate Inventory */}
      <section className="settings-card cert-inventory-card" aria-labelledby="cert-list-heading">
        <div className="cert-inventory-head">
          <div className="cert-inventory-title">
            <h3 id="cert-list-heading">证书列表</h3>
            <span className="cert-count-badge">{stats.total}</span>
            {stats.attention > 0 && (
              <button
                type="button"
                className="cert-attention-pill"
                onClick={() => setFilter('attention')}
              >
                <AlertTriangle size={12} aria-hidden="true" />
                {stats.attention} 项待处理
              </button>
            )}
          </div>
          <div className="cert-inventory-actions">
            <button type="button" className="ghost" onClick={openManageEAB}>
              <KeyRound size={14} aria-hidden="true" />
              Google EAB{eabCredentials.length > 0 ? ` · ${eabCredentials.length}` : ''}
            </button>
            <button
              type="button"
              className="ghost"
              onClick={() => {
                setImportDraft(emptyImportDraft())
                setImportDialogOpen(true)
              }}
            >
              <Upload size={14} aria-hidden="true" />导入
            </button>
            <button type="button" onClick={() => setCreateDialogOpen(true)}>
              <Plus size={14} aria-hidden="true" />申请证书
            </button>
            <button
              type="button"
              className="ghost icon-button"
              onClick={() => void reloadList()}
              disabled={working === 'reload'}
              title="刷新列表"
              aria-label="刷新证书列表"
            >
              <RefreshCw size={15} className={working === 'reload' ? 'spin' : ''} aria-hidden="true" />
            </button>
          </div>
        </div>

        {certificates.length > 0 && (
          <div className="cert-toolbar">
            <div className="cert-filter-tabs" role="tablist" aria-label="证书状态筛选">
              {filterTabs.map(tab => (
                <button
                  key={tab.key}
                  type="button"
                  role="tab"
                  aria-selected={filter === tab.key}
                  className={filter === tab.key ? 'active' : ''}
                  onClick={() => setFilter(tab.key)}
                >
                  <span>{tab.label}</span>
                  <span className="cert-tab-count">{tab.count}</span>
                </button>
              ))}
            </div>
            <label className="cert-search-box">
              <Search size={14} aria-hidden="true" />
              <input
                value={searchQuery}
                onChange={event => setSearchQuery(event.target.value)}
                placeholder="搜索域名、名称或签发机构"
                aria-label="搜索证书"
              />
              {searchQuery && (
                <button
                  type="button"
                  className="cert-search-clear"
                  onClick={() => setSearchQuery('')}
                  aria-label="清空搜索"
                >
                  <X size={13} aria-hidden="true" />
                </button>
              )}
            </label>
          </div>
        )}

        {certificates.length === 0 ? (
          <SignalEmptyState
            title="还没有证书"
            description="可手动申请、导入现有 PEM 证书，或开启上方自动签发。"
            action={
              <button type="button" onClick={() => setCreateDialogOpen(true)}>
                <Plus size={14} aria-hidden="true" />申请证书
              </button>
            }
          />
        ) : visibleCertificates.length === 0 ? (
          <div className="cert-empty-filter">
            <p>没有匹配的证书</p>
            <button
              type="button"
              className="ghost"
              onClick={() => {
                setFilter('all')
                setSearchQuery('')
              }}
            >
              清空筛选
            </button>
          </div>
        ) : (
          <div className="cert-list" role="list">
            {visibleCertificates.map(certificate => {
              const primary = certificatePrimaryDomain(certificate)
              const extraDomainCount = Math.max(0, (certificate.domains?.length || 1) - 1)
              const customLabel = certificateCustomLabel(certificate)
              const status = certificateStatusMeta(certificate.status)
              const daysLeft = certificateDaysRemaining(certificate.not_after)
              const boundCount = (inboundsByCertificateID.get(certificate.id) || []).length
              const isImported = certificate.challenge_type === 'imported'
              const isAuto = !isImported && isAutomaticCertificate(certificate)
              const isArchived = certificate.status === 'archived'
              const isDeleting = deletingCertificateID === certificate.id
              const isAwaitingDNS = certificate.status === 'awaiting_dns'
              const isFailed = certificate.status === 'failed'
              const isPending = certificate.status === 'pending'
              const isIssuing = certificate.status === 'issuing'

              const metaParts: string[] = []
              if (customLabel) metaParts.push(customLabel)
              if (!isImported) metaParts.push(certificateCAName(certificate.acme_ca, true))
              metaParts.push(certificateChallengeLabel(certificate.challenge_type))
              if (boundCount > 0) metaParts.push(`${boundCount} 个入口`)
              else if (!isArchived) metaParts.push('未绑定入口')
              if (!isImported && !certificate.auto_renew) metaParts.push('手动续签')

              return (
                <div
                  key={certificate.id}
                  role="listitem"
                  className={`cert-row${isArchived ? ' is-archived' : ''}${isDeleting ? ' is-pending-delete' : ''}`}
                >
                  <div className="cert-row-main">
                    <div className="cert-col-identity">
                      <div className="cert-domain-line">
                        <button
                          type="button"
                          className="cert-domain-link"
                          onClick={() => setDetailCertificateID(certificate.id)}
                        >
                          {primary}
                        </button>
                        {extraDomainCount > 0 && <span className="cert-chip">+{extraDomainCount}</span>}
                        {certificate.wildcard && <span className="cert-chip cert-chip-wild">泛域名</span>}
                        {isAuto && <span className="cert-chip">自动</span>}
                        {isImported && <span className="cert-chip">导入</span>}
                      </div>
                      <div className="cert-meta-line">{metaParts.join(' · ')}</div>
                      {isDeleting && <small className="cert-deleting-note" role="status">正在删除…</small>}
                    </div>

                    <div className="cert-col-validity">
                      {isFailed && certificate.last_error ? (
                        <button
                          type="button"
                          className="cert-error-snippet"
                          onClick={() => setDetailCertificateID(certificate.id)}
                          title={certificate.last_error}
                        >
                          {certificate.last_error}
                        </button>
                      ) : isAwaitingDNS ? (
                        <span className="cert-validity-warn">待添加 TXT 记录</span>
                      ) : isIssuing ? (
                        <span className="cert-validity-processing">
                          <Loader2 size={13} className="spin" aria-hidden="true" />签发中…
                        </span>
                      ) : isPending ? (
                        <span className="muted">等待签发</span>
                      ) : certificate.not_after ? (
                        <>
                          {!isArchived && daysLeft !== null && (
                            <strong className={`cert-days-value ${daysLeft <= 0 ? 'danger' : daysLeft <= 14 ? 'warning' : ''}`}>
                              {daysLeft <= 0 ? '已过期' : `剩 ${daysLeft} 天`}
                            </strong>
                          )}
                          <span className="cert-date-value">
                            {isArchived ? `有效至 ${formatCertificateDate(certificate.not_after)}` : `至 ${formatCertificateDate(certificate.not_after)}`}
                          </span>
                        </>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </div>

                    <div className="cert-col-status">
                      <span className={`status-pill cert-status-pill ${status.tone}`}>{status.label}</span>
                    </div>

                    <div className="cert-col-actions">
                      {isAwaitingDNS ? (
                        <button
                          type="button"
                          className="ghost"
                          onClick={() => void certificateAction(certificate, 'confirm-dns')}
                          disabled={working === `confirm-dns-${certificate.id}`}
                        >
                          {working === `confirm-dns-${certificate.id}` ? '提交中…' : '已解析'}
                        </button>
                      ) : isFailed ? (
                        <button
                          type="button"
                          className="ghost"
                          onClick={() => void certificateAction(certificate, 'issue')}
                          disabled={working === `issue-${certificate.id}`}
                        >
                          {working === `issue-${certificate.id}` ? '提交中…' : '重试'}
                        </button>
                      ) : isPending && !isImported ? (
                        <button
                          type="button"
                          className="ghost"
                          onClick={() => void certificateAction(certificate, 'issue')}
                          disabled={working === `issue-${certificate.id}`}
                        >
                          {working === `issue-${certificate.id}` ? '提交中…' : '签发'}
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="ghost"
                          onClick={() => setDetailCertificateID(certificate.id)}
                        >
                          详情
                        </button>
                      )}
                      <OverflowMenu
                        label={`更多操作 ${primary}`}
                        groups={buildRowOverflowGroups(certificate)}
                      />
                    </div>
                  </div>

                  {isAwaitingDNS && (certificate.validation_records || []).length > 0 && (
                    <div className="cert-row-dns-strip">
                      <span className="cert-row-dns-tag">TXT 验证</span>
                      <div className="cert-row-dns-items">
                        {(certificate.validation_records || []).map(record => (
                          <div className="cert-row-dns-pair" key={`${record.name}-${record.content}`}>
                            <QuickCopyChip label="主机" value={record.name} />
                            <QuickCopyChip label="记录值" value={record.content} />
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </section>

      <AnimatePresence>
        {autoSNIDrawerOpen && (
          <AutoSNIDrawer
            data={data}
            client={client}
            load={load}
            notify={notify}
            localizeError={localizeError}
            initialEnabled={autoSNIDrawerInitialEnabled}
            onClose={() => {
              setAutoSNIDrawerOpen(false)
              setAutoSNIDrawerInitialEnabled(undefined)
            }}
          />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {createDialogOpen && (
          <CertificateCreateDialog
            draft={createDraft}
            setDraft={setCreateDraft}
            credentials={credentials}
            servers={servers}
            eabCredentials={eabCredentials}
            working={working === 'create'}
            onOpenDraftEAB={openDraftEAB}
            onCancel={() => setCreateDialogOpen(false)}
            onSubmit={() => void createCertificate()}
            renderRelatedJumps={renderRelatedJumps}
          />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {importDialogOpen && (
          <CertificateImportDialog
            draft={importDraft}
            setDraft={setImportDraft}
            working={working === 'import'}
            onCancel={() => setImportDialogOpen(false)}
            onSubmit={() => void importCertificate()}
          />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {detailCertificate && (
          <CertificateDetailDrawer
            certificate={detailCertificate}
            dnsCredentials={credentials}
            servers={servers}
            eabCredentials={eabCredentials}
            boundInbounds={inboundsByCertificateID.get(detailCertificate.id) || []}
            working={working}
            deleting={deletingCertificateID === detailCertificate.id}
            onClose={() => setDetailCertificateID(null)}
            onRefresh={cert => void refreshCertificateStatus(cert)}
            onAction={(cert, action) => void certificateAction(cert, action)}
            onToggleAutoRenew={(cert, enabled) => void toggleCertificateAutoRenew(cert, enabled)}
            onOpenEAB={cert => openCertificateEAB(cert)}
            onDelete={cert => void deleteCertificate(cert)}
          />
        )}
      </AnimatePresence>

      <AnimatePresence>
        {eabTarget && (
          <CertificateEABDialog
            target={eabTarget}
            draft={eabDraft}
            configured={existingDirectEAB}
            secretRequired={eabSecretRequired}
            credentials={eabCredentials}
            saving={working.startsWith('eab-') && !working.startsWith('eab-delete-')}
            deletingID={working.startsWith('eab-delete-') ? Number(working.slice('eab-delete-'.length)) : 0}
            onChange={patch => setEABDraft(current => ({ ...current, ...patch }))}
            onSelectCredential={credential => void selectSavedEAB(credential)}
            onDeleteCredential={credential => void deleteSavedEAB(credential)}
            onCancel={closeEAB}
            onSubmit={() => void saveEAB()}
          />
        )}
      </AnimatePresence>
    </div>
  )
}
