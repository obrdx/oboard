import React from 'react'
import { Dialog } from '../ui/dialog'

export type TrafficCycleChangeConfirmDialogProps = {
  isOpen: boolean
  fromLabel: string
  toLabel: string
  busy?: boolean
  onCancel: () => void
  onRecalculate: () => void
  onReset: () => void
}

export function TrafficCycleChangeConfirmDialog({
  isOpen,
  fromLabel,
  toLabel,
  busy = false,
  onCancel,
  onRecalculate,
  onReset,
}: TrafficCycleChangeConfirmDialogProps) {
  return (
    <Dialog
      isOpen={isOpen}
      onClose={onCancel}
      title="是否重置当前周期流量？"
      size="sm"
      busy={busy}
      className="dialog-host dialog-host-compact"
      footer={
        <>
          <button type="button" className="ghost" onClick={onCancel} disabled={busy}>取消</button>
          <button type="button" className="ghost danger-text" onClick={onReset} disabled={busy}>重置为 0</button>
          <button type="button" onClick={onRecalculate} disabled={busy}>不重置，重新计算</button>
        </>
      }
    >
      <div className="stack" style={{ gap: 8 }}>
        <p>流量重置周期将从「{fromLabel}」变更为「{toLabel}」。</p>
        <p className="muted">选择「重置为 0」将清零当前周期的主机与代理流量并从 0 开始统计；选择「不重置，重新计算」将按新周期从历史记录重新计算当前周期流量。</p>
      </div>
    </Dialog>
  )
}
