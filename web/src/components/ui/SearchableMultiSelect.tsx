import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { Check, ChevronDown, Search } from 'lucide-react'
import { createPopoverPortal } from './modal-layer'

export type SearchableMultiSelectOption = {
  value: string
  label: string
  keywords?: string
}

type SearchableMultiSelectProps = {
  value: string[]
  onChange: (value: string[]) => void
  options: SearchableMultiSelectOption[]
  placeholder: string
  searchPlaceholder?: string
  ariaLabel?: string
  className?: string
  disabled?: boolean
}

type MenuPosition = {
  top: number
  left: number
  width: number
  maxHeight: number
}

export function SearchableMultiSelect({
  value,
  onChange,
  options,
  placeholder,
  searchPlaceholder = '搜索选项',
  ariaLabel,
  className = '',
  disabled = false,
}: SearchableMultiSelectProps) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [menuPosition, setMenuPosition] = useState<MenuPosition | null>(null)
  const rootRef = useRef<HTMLDivElement>(null)
  const triggerRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const searchRef = useRef<HTMLInputElement>(null)
  const listID = useId()
  const selected = useMemo(() => new Set(value), [value])
  const visibleOptions = useMemo(() => {
    const normalized = query.trim().toLocaleLowerCase()
    if (!normalized) return options
    return options.filter(option => `${option.label} ${option.keywords || ''}`.toLocaleLowerCase().includes(normalized))
  }, [options, query])
  const selectedLabels = options.filter(option => selected.has(option.value)).map(option => option.label)
  const displayValue = selectedLabels.length === 0
    ? placeholder
    : selectedLabels.length <= 2
      ? selectedLabels.join('、')
      : `已选 ${selectedLabels.length} 项`

  const updateMenuPosition = useCallback(() => {
    const trigger = triggerRef.current
    if (!trigger) return
    const rect = trigger.getBoundingClientRect()
    const viewportPadding = 10
    const gutter = 7
    const below = window.innerHeight - rect.bottom - viewportPadding
    const above = rect.top - viewportPadding
    const desiredHeight = 320
    const openBelow = below >= 200 || below >= above
    const maxHeight = Math.max(140, Math.min(desiredHeight, (openBelow ? below : above) - gutter))
    const width = Math.min(Math.max(rect.width, 240), window.innerWidth - viewportPadding * 2)
    const left = Math.min(Math.max(viewportPadding, rect.left), window.innerWidth - viewportPadding - width)
    const top = openBelow ? rect.bottom + gutter : Math.max(viewportPadding, rect.top - gutter - maxHeight)
    setMenuPosition({ top, left, width, maxHeight })
  }, [])

  useEffect(() => {
    if (!open) return
    const close = (event: MouseEvent) => {
      const target = event.target as Node
      if (!rootRef.current?.contains(target) && !menuRef.current?.contains(target)) setOpen(false)
    }
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.preventDefault()
      event.stopPropagation()
      setOpen(false)
      triggerRef.current?.focus()
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', closeOnEscape, true)
    const isCoarsePointer = typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse)').matches
    if (!isCoarsePointer) {
      window.requestAnimationFrame(() => searchRef.current?.focus())
    }
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', closeOnEscape, true)
    }
  }, [open])

  useEffect(() => {
    if (!open) return
    updateMenuPosition()
    const reposition = () => updateMenuPosition()
    window.addEventListener('resize', reposition)
    window.addEventListener('scroll', reposition, true)
    return () => {
      window.removeEventListener('resize', reposition)
      window.removeEventListener('scroll', reposition, true)
    }
  }, [open, updateMenuPosition])

  useEffect(() => {
    if (disabled && open) setOpen(false)
  }, [disabled, open])

  const toggle = (optionValue: string) => {
    if (disabled) return
    onChange(selected.has(optionValue) ? value.filter(item => item !== optionValue) : [...value, optionValue])
  }

  return <div ref={rootRef} className={`searchable-multi-select${open ? ' open' : ''}${disabled ? ' is-disabled' : ''}${className ? ` ${className}` : ''}`}>
    <button
      ref={triggerRef}
      type="button"
      className="searchable-multi-select-trigger"
      role="combobox"
      aria-label={ariaLabel || placeholder}
      aria-expanded={open}
      aria-controls={listID}
      disabled={disabled}
      onClick={() => { if (!disabled) setOpen(current => !current) }}
    >
      <span className={selectedLabels.length ? '' : 'placeholder'}>{displayValue}</span>
      <ChevronDown size={15} aria-hidden="true" />
    </button>
    {open && menuPosition && createPopoverPortal(
      <div
        ref={menuRef}
        id={listID}
        data-popover="true"
        className="searchable-multi-select-menu searchable-multi-select-menu-portal"
        role="listbox"
        aria-multiselectable="true"
        style={{ top: menuPosition.top, left: menuPosition.left, width: menuPosition.width, maxHeight: menuPosition.maxHeight }}
      >
        <label className="searchable-multi-select-search">
          <Search size={14} aria-hidden="true" />
          <input ref={searchRef} value={query} onChange={event => setQuery(event.target.value)} placeholder={searchPlaceholder} />
        </label>
        <div className="searchable-multi-select-options">
          {visibleOptions.length ? visibleOptions.map(option => {
            const isSelected = selected.has(option.value)
            return <button
              key={option.value}
              type="button"
              role="option"
              aria-selected={isSelected}
              className={isSelected ? 'selected' : ''}
              onClick={() => toggle(option.value)}
            >
              <span>{option.label}</span>
              <span className="searchable-multi-select-check" aria-hidden="true">{isSelected && <Check size={13} />}</span>
            </button>
          }) : <span className="searchable-multi-select-empty">没有匹配项</span>}
        </div>
        {value.length > 0 && <button type="button" className="searchable-multi-select-clear" disabled={disabled} onClick={() => { if (!disabled) onChange([]) }}>清除已选</button>}
      </div>,
      document.body,
    )}
  </div>
}
