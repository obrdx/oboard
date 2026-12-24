import * as React from "react"
import { createPortal } from "react-dom"
import { AnimatePresence } from "motion/react"
import { ModalSurface, type ModalPlacement, type DrawerSize } from "./modal-layer"
import type { SurfaceMotion } from "./surface-motion"

export interface DialogProps {
  isOpen: boolean
  onClose: () => void
  children: React.ReactNode
  title?: React.ReactNode
  subtitle?: React.ReactNode
  className?: string
  size?: "default" | "sm" | "lg" | "xl"
  footer?: React.ReactNode
  surfaceMotion?: SurfaceMotion
  placement?: ModalPlacement
  drawerSize?: DrawerSize
  busy?: boolean
}

export function Dialog({
  isOpen,
  onClose,
  children,
  title,
  subtitle,
  className = "",
  size = "default",
  footer,
  surfaceMotion,
  placement,
  drawerSize,
  busy = false,
}: DialogProps) {
  const titleID = React.useId()
  const sizeClasses = {
    sm: "max-w-sm",
    default: "max-w-lg",
    lg: "max-w-2xl",
    xl: "max-w-5xl",
  }
  const isCompact = size === "sm" || className.split(/\s+/).includes("dialog-host-compact")

  const content = (
    <AnimatePresence>
      {isOpen && (
        <ModalSurface
          key="dialog-surface"
          onClose={() => { if (!busy) onClose() }}
          rootClassName="dialog-root p-4"
          panelClassName={`dialog relative w-full bg-popover text-foreground border border-border shadow-lg flex flex-col max-h-[90vh] ${isCompact ? "p-4 gap-3" : "p-6"} ${sizeClasses[size]} ${className}`}
          ariaLabelledBy={title ? titleID : undefined}
          ariaLabel={title ? undefined : "对话框"}
          portal={false}
          surfaceMotion={surfaceMotion ?? (isCompact ? "compact" : "form")}
          placement={placement}
          drawerSize={drawerSize}
        >
          {title && (
            <div className={`dialog-chrome-head flex ${subtitle ? "items-start" : "items-center"} justify-between gap-3 ${isCompact ? "" : "border-b border-border pb-4 mb-4"}`}>
              <div className="dialog-chrome-head-copy min-w-0">
                <h3 id={titleID} className={`${isCompact ? "text-base" : "text-lg"} font-bold leading-snug tracking-tight text-foreground`}>
                  {title}
                </h3>
                {subtitle ? <p className="dialog-chrome-subtitle">{subtitle}</p> : null}
              </div>
              <button
                onClick={onClose}
                disabled={busy}
                className="ghost icon-button dialog-close"
                aria-label="关闭"
                type="button"
              >
                <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            </div>
          )}
          <div className="dialog-chrome-body overflow-x-hidden overflow-y-auto flex-1 min-h-0">
            {children}
          </div>
          {footer ? (
            <div className={`dialog-chrome-foot flex shrink-0 flex-wrap items-center justify-end gap-2 ${isCompact ? "" : "border-t border-border pt-4 mt-4"}`}>
              {footer}
            </div>
          ) : null}
        </ModalSurface>
      )}
    </AnimatePresence>
  )
  return typeof document === "undefined" ? content : createPortal(content, document.body)
}
