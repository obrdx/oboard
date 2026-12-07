import * as React from 'react'
import { CustomSelect, type CustomSelectOption } from './CustomSelect'

type NativeSelectProps = Omit<
  React.SelectHTMLAttributes<HTMLSelectElement>,
  'children' | 'defaultValue' | 'multiple' | 'onChange' | 'ref' | 'size' | 'value'
>

export interface SelectProps extends NativeSelectProps {
  children: React.ReactNode
  value?: string | number
  onChange?: React.ChangeEventHandler<HTMLSelectElement>
  variant?: 'menu' | 'segmented'
  placeholder?: string
}

type ParsedOption = CustomSelectOption & { key: React.Key }

function parseOptions(children: React.ReactNode): ParsedOption[] {
  return React.Children.toArray(children).flatMap((child, index) => {
    if (!React.isValidElement<React.OptionHTMLAttributes<HTMLOptionElement>>(child) || child.type !== 'option') return []
    const fallbackValue = typeof child.props.children === 'string' || typeof child.props.children === 'number'
      ? String(child.props.children)
      : ''
    return [{
      key: child.key ?? index,
      value: String(child.props.value !== undefined ? child.props.value : fallbackValue),
      label: child.props.children,
      disabled: child.props.disabled,
    }]
  })
}

function syntheticSelectEvent(value: string, name?: string): React.ChangeEvent<HTMLSelectElement> {
  const target = { value, name: name || '' } as HTMLSelectElement
  return { target, currentTarget: target } as React.ChangeEvent<HTMLSelectElement>
}

export const Select = React.forwardRef<HTMLButtonElement, SelectProps>(({
  children,
  className = '',
  disabled = false,
  id,
  name,
  onChange,
  placeholder,
  required = false,
  style,
  value = '',
  variant = 'menu',
  ...ariaProps
}, ref) => {
  const options = parseOptions(children)
  const stringValue = String(value ?? '')
  const selectedIndex = Math.max(0, options.findIndex(option => option.value === stringValue))
  const emitChange = (nextValue: string) => onChange?.(syntheticSelectEvent(nextValue, name))
  const ariaLabel = ariaProps['aria-label']
  const ariaDescribedBy = ariaProps['aria-describedby']
  const ariaInvalid = ariaProps['aria-invalid']
  const groupRef = React.useRef<HTMLDivElement>(null)
  const optionRefs = React.useRef<Array<HTMLButtonElement | null>>([])
  const [indicatorRect, setIndicatorRect] = React.useState<{ left: number; top: number; width: number; height: number } | null>(null)
  const hasMeasuredRef = React.useRef(false)
  const optionsSignature = options.map(option => `${option.value}:${typeof option.label === 'string' || typeof option.label === 'number' ? option.label : ''}`).join('|')

  React.useLayoutEffect(() => {
    if (variant !== 'segmented') return
    const measure = () => {
      const activeButton = optionRefs.current[selectedIndex]
      if (!activeButton || activeButton.offsetWidth <= 0) {
        setIndicatorRect(null)
        return
      }
      const next = {
        left: activeButton.offsetLeft,
        top: activeButton.offsetTop,
        width: activeButton.offsetWidth,
        height: activeButton.offsetHeight,
      }
      setIndicatorRect(prev => (
        prev && prev.left === next.left && prev.top === next.top && prev.width === next.width && prev.height === next.height
          ? prev
          : next
      ))
      hasMeasuredRef.current = true
    }
    measure()
    if (typeof ResizeObserver !== 'function') return
    const observer = new ResizeObserver(measure)
    if (groupRef.current) observer.observe(groupRef.current)
    optionRefs.current.forEach(button => {
      if (button) observer.observe(button)
    })
    return () => observer.disconnect()
  }, [variant, selectedIndex, optionsSignature])

  if (variant === 'segmented') {
    const indicatorStyle: React.CSSProperties = indicatorRect
      ? {
          position: 'absolute',
          gridColumn: 'auto',
          gridRow: 'auto',
          top: `${indicatorRect.top}px`,
          left: 0,
          width: `${indicatorRect.width}px`,
          height: `${indicatorRect.height}px`,
          transform: `translateX(${indicatorRect.left}px)`,
          transition: hasMeasuredRef.current ? undefined : 'none',
        }
      : {
          gridColumn: selectedIndex + 1,
          gridRow: 1,
          transform: 'none',
        }
    return (
      <div
        ref={groupRef}
        className={`ui-segmented-select segments-${options.length}${disabled ? ' disabled' : ''}${className ? ` ${className}` : ''}`}
        style={{
          gridTemplateColumns: `repeat(${options.length}, minmax(min-content, 1fr))`,
          ...style,
        }}
        role="radiogroup"
        aria-label={ariaLabel}
        aria-required={required || undefined}
      >
        <span
          className="ui-segmented-indicator"
          style={indicatorStyle}
          aria-hidden="true"
        />
        {options.map((option, index) => {
          const selected = option.value === stringValue
          return (
            <button
              key={option.key}
              ref={node => {
                optionRefs.current[index] = node
                if (selected) {
                  if (typeof ref === 'function') ref(node)
                  else if (ref) (ref as React.MutableRefObject<HTMLButtonElement | null>).current = node
                }
              }}
              id={selected ? id : undefined}
              type="button"
              role="radio"
              aria-checked={selected}
              className={selected ? 'active' : ''}
              style={{ gridColumn: index + 1, gridRow: 1 }}
              disabled={disabled || option.disabled}
              onClick={() => emitChange(option.value)}
            >
              {option.label}
            </button>
          )
        })}
      </div>
    )
  }

  return (
    <CustomSelect
      value={stringValue}
      onChange={emitChange}
      options={options}
      className={className}
      style={style}
      disabled={disabled}
      placeholder={placeholder}
      id={id}
      ariaLabel={ariaLabel}
      ariaDescribedBy={ariaDescribedBy}
      ariaInvalid={ariaInvalid}
      required={required}
    />
  )
})
Select.displayName = 'Select'
