import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { Check, ChevronDown } from 'lucide-react'
import { createPopoverPortal } from './modal-layer'

type SearchableComboboxProps = {
  value: string
  onChange: (value: string) => void
  options: string[]
  placeholder?: string
  ariaLabel: string
  required?: boolean
}

type MenuPosition = {
  top: number
  left: number
  width: number
  maxHeight: number
}

export function SearchableCombobox({ value, onChange, options, placeholder, ariaLabel, required = false }: SearchableComboboxProps) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [highlightedIndex, setHighlightedIndex] = useState(-1)
  const [menuPosition, setMenuPosition] = useState<MenuPosition | null>(null)
  const rootRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const listID = useId()
  const visibleOptions = useMemo(() => {
    const normalized = query.trim().toLocaleLowerCase()
    if (!normalized) return options
    return options.filter(option => option.toLocaleLowerCase().includes(normalized))
  }, [options, query])

  const updateMenuPosition = useCallback(() => {
    const anchor = rootRef.current
    if (!anchor) return
    const rect = anchor.getBoundingClientRect()
    const viewportPadding = 10
    const gutter = 6
    const below = window.innerHeight - rect.bottom - viewportPadding
    const above = rect.top - viewportPadding
    const desiredHeight = Math.min(280, Math.max(48, visibleOptions.length * 38 + 12))
    const openBelow = below >= Math.min(desiredHeight, 160) || below >= above
    const maxHeight = Math.max(96, Math.min(desiredHeight, (openBelow ? below : above) - gutter))
    const width = Math.min(Math.max(rect.width, 220), window.innerWidth - viewportPadding * 2)
    const left = Math.min(Math.max(viewportPadding, rect.left), window.innerWidth - viewportPadding - width)
    const top = openBelow ? rect.bottom + gutter : Math.max(viewportPadding, rect.top - gutter - maxHeight)
    setMenuPosition({ top, left, width, maxHeight })
  }, [visibleOptions.length])

  useEffect(() => {
    if (!open || visibleOptions.length === 0) {
      setHighlightedIndex(-1)
      return
    }
    const selectedIndex = visibleOptions.indexOf(value)
    setHighlightedIndex(selectedIndex >= 0 ? selectedIndex : 0)
  }, [open, value, visibleOptions])

  const showOptions = open && options.length > 0

  useEffect(() => {
    if (!showOptions) return
    const close = (event: MouseEvent) => {
      const target = event.target as Node
      if (!rootRef.current?.contains(target) && !menuRef.current?.contains(target)) setOpen(false)
    }
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.preventDefault()
      event.stopPropagation()
      setOpen(false)
      inputRef.current?.focus()
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', closeOnEscape, true)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', closeOnEscape, true)
    }
  }, [showOptions])

  useEffect(() => {
    if (!showOptions) return
    updateMenuPosition()
    const reposition = () => updateMenuPosition()
    window.addEventListener('resize', reposition)
    window.addEventListener('scroll', reposition, true)
    return () => {
      window.removeEventListener('resize', reposition)
      window.removeEventListener('scroll', reposition, true)
    }
  }, [showOptions, updateMenuPosition])

  return <div ref={rootRef} className={`searchable-combobox${showOptions ? ' open' : ''}`}>
    <input
      ref={inputRef}
      role="combobox"
      aria-label={ariaLabel}
      aria-autocomplete="list"
      aria-expanded={showOptions}
      aria-controls={showOptions ? listID : undefined}
      aria-activedescendant={showOptions && highlightedIndex >= 0 ? `${listID}-option-${highlightedIndex}` : undefined}
      required={required}
      value={value}
      placeholder={placeholder}
      onFocus={() => {
        setQuery('')
        if (options.length) setOpen(true)
      }}
      onChange={event => {
        onChange(event.target.value)
        setQuery(event.target.value)
        if (options.length) setOpen(true)
      }}
      onKeyDown={event => {
        if (!visibleOptions.length) return
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
          event.preventDefault()
          setOpen(true)
          const direction = event.key === 'ArrowDown' ? 1 : -1
          setHighlightedIndex(current => current < 0 ? 0 : (current + direction + visibleOptions.length) % visibleOptions.length)
        } else if (event.key === 'Enter' && showOptions && highlightedIndex >= 0) {
          event.preventDefault()
          onChange(visibleOptions[highlightedIndex])
          setQuery('')
          setOpen(false)
        }
      }}
    />
    <button
      type="button"
      aria-label="展开模型列表"
      aria-expanded={showOptions}
      disabled={!options.length}
      onClick={() => {
        setQuery('')
        setOpen(current => !current)
        inputRef.current?.focus()
      }}
    >
      <ChevronDown size={15} aria-hidden="true" />
    </button>
    {showOptions && menuPosition && createPopoverPortal(
      <div
        ref={menuRef}
        id={listID}
        data-popover="true"
        className="searchable-combobox-menu searchable-combobox-menu-portal"
        role="listbox"
        style={{ top: menuPosition.top, left: menuPosition.left, width: menuPosition.width, maxHeight: menuPosition.maxHeight }}
      >
        {visibleOptions.length ? visibleOptions.map((option, index) => <button
          key={option}
          id={`${listID}-option-${index}`}
          type="button"
          role="option"
          aria-selected={option === value}
          className={`${option === value ? 'selected' : ''}${index === highlightedIndex ? ' highlighted' : ''}`.trim()}
          onMouseDown={event => event.preventDefault()}
          onMouseEnter={() => setHighlightedIndex(index)}
          onClick={() => {
            onChange(option)
            setQuery('')
            setOpen(false)
            inputRef.current?.focus()
          }}
        >
          <span>{option}</span>
          {option === value && <Check size={14} aria-hidden="true" />}
        </button>) : <span className="searchable-combobox-empty">没有匹配的模型</span>}
      </div>,
      document.body,
    )}
  </div>
}
