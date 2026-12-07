import * as React from 'react'
import { Calendar as CalendarIcon, Clock, ChevronLeft, ChevronRight, X, Check } from 'lucide-react'
import { m, AnimatePresence, useReducedMotion } from 'motion/react'
import { createPopoverPortal } from './modal-layer'

export interface DateTimePickerProps {
  value?: string // Formats: "YYYY-MM-DDTHH:mm" or "YYYY-MM-DD HH:mm:ss"
  onChange?: (value: string) => void
  placeholder?: string
  disabled?: boolean
  required?: boolean
  className?: string
  style?: React.CSSProperties
  'aria-label'?: string
  title?: string
}

function parseDateTimeString(val?: string): { year: number; month: number; day: number; hour: number; minute: number } | null {
  if (!val) return null
  const cleaned = val.replace(' ', 'T')
  const [datePart, timePart] = cleaned.split('T')
  if (!datePart) return null
  const [y, m, d] = datePart.split('-').map(Number)
  if (!y || !m || !d) return null
  let h = 0
  let min = 0
  if (timePart) {
    const [hStr, minStr] = timePart.split(':').map(Number)
    if (!isNaN(hStr)) h = hStr
    if (!isNaN(minStr)) min = minStr
  }
  return { year: y, month: m, day: d, hour: h, minute: min }
}

function formatToInputValue(year: number, month: number, day: number, hour: number, minute: number): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${year}-${pad(month)}-${pad(day)}T${pad(hour)}:${pad(minute)}`
}

function formatDisplayString(year: number, month: number, day: number, hour: number, minute: number): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${year}-${pad(month)}-${pad(day)} ${pad(hour)}:${pad(minute)}`
}

const WEEKDAYS = ['日', '一', '二', '三', '四', '五', '六']

export function DateTimePicker({
  value = '',
  onChange,
  placeholder = '年 / 月 / 日  --:--',
  disabled = false,
  required = false,
  className = '',
  style,
  'aria-label': ariaLabel,
  title,
}: DateTimePickerProps) {
  const shouldReduceMotion = useReducedMotion()
  const containerRef = React.useRef<HTMLDivElement>(null)
  const triggerRef = React.useRef<HTMLDivElement>(null)
  const popoverRef = React.useRef<HTMLDivElement>(null)
  const [isOpen, setIsOpen] = React.useState(false)
  const [popoverPos, setPopoverPos] = React.useState<{ top: number; left: number; width: number; maxHeight: number } | null>(null)

  const parsed = React.useMemo(() => parseDateTimeString(value), [value])

  const now = new Date()
  const [viewYear, setViewYear] = React.useState<number>(parsed?.year || now.getFullYear())
  const [viewMonth, setViewMonth] = React.useState<number>(parsed?.month || (now.getMonth() + 1))
  const [selectedHour, setSelectedHour] = React.useState<number>(parsed?.hour ?? 0)
  const [selectedMinute, setSelectedMinute] = React.useState<number>(parsed?.minute ?? 0)

  // Sync view when parsed value changes or popover opens
  React.useEffect(() => {
    if (parsed) {
      setViewYear(parsed.year)
      setViewMonth(parsed.month)
      setSelectedHour(parsed.hour)
      setSelectedMinute(parsed.minute)
    }
  }, [parsed])

  const updatePopoverPosition = React.useCallback(() => {
    const trigger = triggerRef.current
    if (!trigger) return
    const rect = trigger.getBoundingClientRect()
    const pad = 8
    const gutter = 6
    const width = Math.min(310, Math.max(240, window.innerWidth - pad * 2))
    const estimatedHeight = popoverRef.current?.offsetHeight || 400
    const below = window.innerHeight - rect.bottom - pad
    const above = rect.top - pad
    const openBelow = below >= Math.min(estimatedHeight, 340) || below >= above
    const maxHeight = Math.max(220, window.innerHeight - pad * 2)
    const left = Math.min(Math.max(pad, rect.left), Math.max(pad, window.innerWidth - pad - width))
    const top = openBelow
      ? Math.min(rect.bottom + gutter, Math.max(pad, window.innerHeight - pad - Math.min(estimatedHeight, maxHeight)))
      : Math.max(pad, rect.top - gutter - Math.min(estimatedHeight, maxHeight))
    setPopoverPos({ top, left, width, maxHeight })
  }, [])

  // Close on outside click or Escape, and keep portal positioned
  React.useEffect(() => {
    if (!isOpen) return
    updatePopoverPosition()
    const handleClickOutside = (event: MouseEvent) => {
      const target = event.target as Node
      if (!containerRef.current?.contains(target) && !popoverRef.current?.contains(target)) {
        setIsOpen(false)
      }
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.preventDefault()
      event.stopPropagation()
      setIsOpen(false)
      triggerRef.current?.focus()
    }
    const reposition = () => updatePopoverPosition()
    document.addEventListener('mousedown', handleClickOutside)
    document.addEventListener('keydown', handleKeyDown, true)
    window.addEventListener('resize', reposition)
    window.addEventListener('scroll', reposition, true)
    return () => {
      document.removeEventListener('mousedown', handleClickOutside)
      document.removeEventListener('keydown', handleKeyDown, true)
      window.removeEventListener('resize', reposition)
      window.removeEventListener('scroll', reposition, true)
    }
  }, [isOpen, updatePopoverPosition])

  // Month navigation
  const prevMonth = (e: React.MouseEvent) => {
    e.stopPropagation()
    if (viewMonth === 1) {
      setViewYear(y => y - 1)
      setViewMonth(12)
    } else {
      setViewMonth(m => m - 1)
    }
  }

  const nextMonth = (e: React.MouseEvent) => {
    e.stopPropagation()
    if (viewMonth === 12) {
      setViewYear(y => y + 1)
      setViewMonth(1)
    } else {
      setViewMonth(m => m + 1)
    }
  }

  // Days matrix for current view
  const daysMatrix = React.useMemo(() => {
    const firstDay = new Date(viewYear, viewMonth - 1, 1).getDay()
    const daysInMonth = new Date(viewYear, viewMonth, 0).getDate()
    const daysInPrevMonth = new Date(viewYear, viewMonth - 1, 0).getDate()

    const items: Array<{ year: number; month: number; day: number; isCurrentMonth: boolean }> = []

    // Prev month padding
    for (let i = firstDay - 1; i >= 0; i--) {
      const prevM = viewMonth === 1 ? 12 : viewMonth - 1
      const prevY = viewMonth === 1 ? viewYear - 1 : viewYear
      items.push({ year: prevY, month: prevM, day: daysInPrevMonth - i, isCurrentMonth: false })
    }

    // Current month days
    for (let d = 1; d <= daysInMonth; d++) {
      items.push({ year: viewYear, month: viewMonth, day: d, isCurrentMonth: true })
    }

    // Next month padding to fill 42 cells
    const remaining = 42 - items.length
    for (let d = 1; d <= remaining; d++) {
      const nextM = viewMonth === 12 ? 1 : viewMonth + 1
      const nextY = viewMonth === 12 ? viewYear + 1 : viewYear
      items.push({ year: nextY, month: nextM, day: d, isCurrentMonth: false })
    }

    return items
  }, [viewYear, viewMonth])

  const handleSelectDay = (dayItem: { year: number; month: number; day: number }) => {
    const formatted = formatToInputValue(dayItem.year, dayItem.month, dayItem.day, selectedHour, selectedMinute)
    onChange?.(formatted)
  }

  const handleTimeChange = (h: number, min: number) => {
    setSelectedHour(h)
    setSelectedMinute(min)
    if (parsed) {
      const formatted = formatToInputValue(parsed.year, parsed.month, parsed.day, h, min)
      onChange?.(formatted)
    }
  }

  const handleQuickPreset = (offsetDays: number) => {
    const target = new Date()
    target.setDate(target.getDate() + offsetDays)
    const y = target.getFullYear()
    const m = target.getMonth() + 1
    const d = target.getDate()
    setViewYear(y)
    setViewMonth(m)
    const formatted = formatToInputValue(y, m, d, offsetDays > 0 ? 23 : selectedHour, offsetDays > 0 ? 59 : selectedMinute)
    onChange?.(formatted)
  }

  const handleClear = (e: React.MouseEvent) => {
    e.stopPropagation()
    onChange?.('')
  }

  const displayVal = parsed ? formatDisplayString(parsed.year, parsed.month, parsed.day, parsed.hour, parsed.minute) : ''

  const isToday = (d: { year: number; month: number; day: number }) => {
    return d.year === now.getFullYear() && d.month === (now.getMonth() + 1) && d.day === now.getDate()
  }

  const isSelected = (d: { year: number; month: number; day: number }) => {
    return parsed && d.year === parsed.year && d.month === parsed.month && d.day === parsed.day
  }

  return (
    <div
      ref={containerRef}
      className={`ui-datetime-picker ${isOpen ? 'is-open' : ''} ${disabled ? 'is-disabled' : ''} ${className}`}
      style={style}
    >
      <div
        ref={triggerRef}
        role="button"
        tabIndex={disabled ? -1 : 0}
        aria-haspopup="dialog"
        aria-expanded={isOpen}
        aria-disabled={disabled || undefined}
        aria-required={required || undefined}
        aria-label={ariaLabel || placeholder}
        className="ui-datetime-input-wrap"
        onClick={() => !disabled && setIsOpen(open => !open)}
        onKeyDown={event => {
          if (disabled) return
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault()
            setIsOpen(open => !open)
          }
        }}
        title={title || ariaLabel}
      >
        <CalendarIcon className="ui-datetime-icon" size={15} />
        <span className={`ui-datetime-value ${!displayVal ? 'is-placeholder' : ''}`}>
          {displayVal || placeholder}
        </span>
        {displayVal && !disabled && (
          <button
            type="button"
            className="ui-datetime-clear"
            onClick={handleClear}
            aria-label="清除时间"
            title="清除时间"
          >
            <X size={13} />
          </button>
        )}
      </div>

      {typeof document !== 'undefined' && createPopoverPortal(
        <AnimatePresence>
          {isOpen && popoverPos && (
            <m.div
              ref={popoverRef}
              data-popover="true"
              role="dialog"
              aria-label={ariaLabel ? `${ariaLabel}选择器` : '选择日期时间'}
              className="ui-datetime-popover ui-datetime-popover-portal"
              style={{
                position: 'fixed',
                top: popoverPos.top,
                left: popoverPos.left,
                width: popoverPos.width,
                maxHeight: popoverPos.maxHeight,
              }}
              initial={shouldReduceMotion ? { opacity: 0 } : { opacity: 0, y: -3 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: shouldReduceMotion ? 0.01 : 0.14, ease: [0.16, 1, 0.3, 1] }}
            >
            {/* Header: Month & Year Controls */}
            <div className="ui-datetime-header">
              <button type="button" className="ghost icon-button" onClick={prevMonth} aria-label="上个月">
                <ChevronLeft size={16} />
              </button>
              <span className="ui-datetime-month-title">
                {viewYear}年 {String(viewMonth).padStart(2, '0')}月
              </span>
              <button type="button" className="ghost icon-button" onClick={nextMonth} aria-label="下个月">
                <ChevronRight size={16} />
              </button>
            </div>

            {/* Quick Presets */}
            <div className="ui-datetime-presets">
              <button type="button" className="sub-chip" onClick={() => handleQuickPreset(0)}>今天</button>
              <button type="button" className="sub-chip" onClick={() => handleQuickPreset(1)}>明天</button>
              <button type="button" className="sub-chip" onClick={() => handleQuickPreset(7)}>7天后</button>
              <button type="button" className="sub-chip" onClick={() => handleQuickPreset(30)}>30天后</button>
              <button type="button" className="sub-chip" onClick={() => handleQuickPreset(365)}>1年后</button>
            </div>

            {/* Weekdays Bar */}
            <div className="ui-datetime-weekdays">
              {WEEKDAYS.map(w => (
                <span key={w}>{w}</span>
              ))}
            </div>

            {/* Calendar Grid */}
            <div className="ui-datetime-days-grid">
              {daysMatrix.map((item, idx) => {
                const selected = isSelected(item)
                const today = isToday(item)
                return (
                  <button
                    key={`${item.year}-${item.month}-${item.day}-${idx}`}
                    type="button"
                    className={`ui-datetime-day-cell ${item.isCurrentMonth ? 'is-current-month' : 'is-other-month'} ${selected ? 'is-selected' : ''} ${today ? 'is-today' : ''}`}
                    onClick={() => handleSelectDay(item)}
                  >
                    {item.day}
                  </button>
                )
              })}
            </div>

            {/* Time Controls */}
            <div className="ui-datetime-time-section">
              <div className="ui-datetime-time-picker">
                <Clock size={14} className="muted" />
                <span>时间</span>
                <input
                  type="number"
                  min={0}
                  max={23}
                  value={String(selectedHour).padStart(2, '0')}
                  onChange={e => {
                    const h = Math.min(23, Math.max(0, Number(e.target.value) || 0))
                    handleTimeChange(h, selectedMinute)
                  }}
                  className="ui-datetime-time-input"
                  aria-label="小时"
                />
                <span>:</span>
                <input
                  type="number"
                  min={0}
                  max={59}
                  value={String(selectedMinute).padStart(2, '0')}
                  onChange={e => {
                    const min = Math.min(59, Math.max(0, Number(e.target.value) || 0))
                    handleTimeChange(selectedHour, min)
                  }}
                  className="ui-datetime-time-input"
                  aria-label="分钟"
                />
              </div>
              <div className="ui-datetime-time-presets">
                <button type="button" className="sub-chip" onClick={() => handleTimeChange(0, 0)}>00:00</button>
                <button type="button" className="sub-chip" onClick={() => handleTimeChange(12, 0)}>12:00</button>
                <button type="button" className="sub-chip" onClick={() => handleTimeChange(23, 59)}>23:59</button>
              </div>
            </div>

            {/* Footer */}
            <div className="ui-datetime-footer">
              {value && (
                <button type="button" className="ghost danger-text" onClick={handleClear}>
                  清除
                </button>
              )}
              <button
                type="button"
                className="ui-datetime-confirm-btn"
                onClick={() => setIsOpen(false)}
              >
                <Check size={14} /> 确认
              </button>
            </div>
            </m.div>
          )}
        </AnimatePresence>,
        document.body,
      )}
    </div>
  )
}
