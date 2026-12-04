import React, { useEffect, useState } from 'react'
import { CheckSquare, ExternalLink, Square } from 'lucide-react'
import { unwrapInterconnectOperation, type CFMeshStepPreflight } from '../interconnect/types'

export function EdgeMeshMenuItem({
  stepId,
  client,
  notify,
  onOpenServerSettings,
  onUpdated,
}: {
  stepId: number
  client: any
  notify?: (message: string, tone?: any) => void
  onOpenServerSettings?: (serverID: number) => void
  onUpdated?: () => Promise<void> | void
}) {
  const [preflight, setPreflight] = useState<CFMeshStepPreflight | null>(null)
  const [preflightError, setPreflightError] = useState('')
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    let active = true
    setLoading(true)
    setPreflight(null)
    setPreflightError('')
    void client.requestV2(`/interconnect/steps/${stepId}/preflight`)
      .then((res: CFMeshStepPreflight) => {
        if (active) setPreflight(res)
      })
      .catch((err: any) => {
        if (active) {
          setPreflight(null)
          setPreflightError(err?.message || '检查 CF Mesh 条件失败')
        }
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => { active = false }
  }, [client, stepId])

  const checked = Boolean(preflight?.enabled)
  const canToggle = !loading && !saving && (checked || Boolean(preflight?.eligible))

  const toggle = async () => {
    if (!canToggle || !preflight) return
    setSaving(true)
    try {
      const raw = await client.requestV2(`/interconnect/steps/${stepId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          enabled: !checked,
          network_id: preflight.network_id || 0,
          verify_before_switch: !checked,
        }),
      })
      const opResult = unwrapInterconnectOperation(raw)
      if (!checked) {
        if (opResult?.probe_operation) {
          notify?.('已勾选通过 CF Mesh 连接，正在验证目标端真实链式协议连接', 'success')
        } else if (opResult?.probe_error) {
          notify?.(`已勾选通过 CF Mesh 连接，但协议预验证未完成：${opResult.probe_error}`, 'warning')
        } else {
          notify?.('已勾选通过 CF Mesh 连接（将在部署后生效）', 'success')
        }
      } else {
        notify?.('已取消该连接段的 CF Mesh 连接', 'success')
      }
      await onUpdated?.()
    } catch (err: any) {
      notify?.(err?.message || '更新 CF Mesh 连接方式失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const actionServerIDs = preflight?.action_server_ids || []

  return (
    <div style={{ borderTop: '1px solid var(--border)', marginTop: 4, paddingTop: 4 }}>
      <div className="muted" style={{ fontSize: 11, padding: '2px 10px' }}>连接方式</div>
      <button
        type="button"
        role="menuitemcheckbox"
        aria-checked={checked}
        disabled={!canToggle}
        onClick={() => void toggle()}
        style={{ opacity: canToggle ? 1 : 0.55 }}
      >
        {checked ? <CheckSquare size={14} aria-hidden="true" /> : <Square size={14} aria-hidden="true" />}
        <span>{saving ? '处理中…' : '通过 CF Mesh 连接'}</span>
      </button>
      {!loading && preflightError && (
        <div style={{ padding: '4px 10px 6px', fontSize: 11, lineHeight: 1.45, maxWidth: 230, color: 'var(--danger)' }}>
          {preflightError}
        </div>
      )}
      {!loading && preflight && !preflight.eligible && preflight.reason && (
        <div style={{ padding: '4px 10px 6px', fontSize: 11, lineHeight: 1.45, maxWidth: 230 }}>
          <div className="muted">{preflight.reason}</div>
          {onOpenServerSettings && actionServerIDs.length > 0 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 10px', marginTop: 4 }}>
              {actionServerIDs.map((sid, idx) => {
                const label = actionServerIDs.length > 1
                  ? (sid === preflight.source_server_id ? '打开源服务器设置' : sid === preflight.target_server_id ? '打开目标服务器设置' : `打开服务器 #${sid}`)
                  : '打开服务器设置'
                return (
                  <button
                    key={`${sid}-${idx}`}
                    type="button"
                    className="link"
                    style={{ padding: 0, fontSize: 11, display: 'inline-flex', alignItems: 'center', gap: 4 }}
                    onClick={() => onOpenServerSettings(sid)}
                  >
                    <ExternalLink size={11} aria-hidden="true" />
                    {label}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
