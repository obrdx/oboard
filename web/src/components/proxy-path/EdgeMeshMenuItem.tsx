import React, { useEffect, useState } from 'react'
import { CheckSquare, ExternalLink, Square } from 'lucide-react'
import type { CFMeshStepPreflight } from '../interconnect/types'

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
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    let active = true
    setLoading(true)
    void client.requestV2(`/interconnect/steps/${stepId}/preflight`)
      .then((res: CFMeshStepPreflight) => {
        if (active) setPreflight(res)
      })
      .catch(() => {
        if (active) setPreflight(null)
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
      await client.requestV2(`/interconnect/steps/${stepId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          enabled: !checked,
          network_id: preflight.network_id || 0,
          verify_before_switch: !checked,
        }),
      })
      notify?.(!checked ? '已勾选通过 CF Mesh 连接，正在准备目标端并验证真实协议连接' : '已取消该连接段的 CF Mesh 连接', 'success')
      await onUpdated?.()
    } catch (err: any) {
      notify?.(err?.message || '更新 CF Mesh 连接方式失败', 'error')
    } finally {
      setSaving(false)
    }
  }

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
      {!loading && preflight && !preflight.eligible && preflight.reason && (
        <div style={{ padding: '4px 10px 6px', fontSize: 11, lineHeight: 1.45, maxWidth: 230 }}>
          <div className="muted">{preflight.reason}</div>
          {onOpenServerSettings && preflight.action_server_ids && preflight.action_server_ids.length > 0 && (
            <button
              type="button"
              className="link"
              style={{ padding: 0, marginTop: 4, fontSize: 11, display: 'inline-flex', alignItems: 'center', gap: 4 }}
              onClick={() => onOpenServerSettings(preflight.action_server_ids![0])}
            >
              <ExternalLink size={11} aria-hidden="true" />
              打开服务器设置
            </button>
          )}
        </div>
      )}
    </div>
  )
}
