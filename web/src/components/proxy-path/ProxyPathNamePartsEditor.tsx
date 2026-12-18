import React, { useId } from 'react'
import {
  DndContext,
  KeyboardSensor,
  PointerSensor,
  closestCenter,
  useSensor,
  useSensors,
  type DragEndEvent,
} from '@dnd-kit/core'
import {
  SortableContext,
  arrayMove,
  sortableKeyboardCoordinates,
  useSortable,
  verticalListSortingStrategy,
} from '@dnd-kit/sortable'
import { CSS } from '@dnd-kit/utilities'
import { ArrowDown, ArrowUp, GripVertical, Plus, Trash2 } from 'lucide-react'
import { Select } from '../ui/select'
import type { ProxyPathNamePart } from './types'

export const DEFAULT_PROXY_PATH_SEPARATOR = '｜'

export const PROXY_PATH_SEPARATOR_PRESETS: Array<{ value: string; label: string }> = [
  { value: '｜', label: '｜' },
  { value: '|', label: '|' },
  { value: '-', label: '-' },
  { value: '·', label: '·' },
  { value: '→', label: '→' },
  { value: '/', label: '/' },
]

export type DraftProxyPathNamePart = {
  id: string
  part: ProxyPathNamePart
}

export type ProxyPathNameReferenceOption = {
  key: string
  label: string
  part: ProxyPathNamePart
}

function stopDragPropagation(event: React.SyntheticEvent) {
  event.stopPropagation()
}

function isDragExcludedTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false
  if (target.closest('.sortable-handle')) return false
  return Boolean(target.closest('input, textarea, select, button, a, [data-no-dnd="true"]'))
}

function partKindLabel(kind: ProxyPathNamePart['kind']): string {
  switch (kind) {
    case 'literal':
      return '文字'
    case 'separator':
      return '分隔符'
    default:
      return '动态'
  }
}

export function reorderDraftNameParts(
  items: DraftProxyPathNamePart[],
  activeID: string,
  overID: string,
): DraftProxyPathNamePart[] {
  if (!overID || activeID === overID) return items
  const oldIndex = items.findIndex(item => item.id === activeID)
  const newIndex = items.findIndex(item => item.id === overID)
  if (oldIndex < 0 || newIndex < 0) return items
  return arrayMove(items, oldIndex, newIndex)
}

export function ProxyPathNamePartsEditor({
  items,
  references,
  resolveReferenceLabel,
  onAddReference,
  onAddSeparator,
  onAddLiteral,
  onUpdateLiteral,
  onUpdateSeparator,
  onRemove,
  onMove,
  onReorder,
}: {
  items: DraftProxyPathNamePart[]
  references: ProxyPathNameReferenceOption[]
  resolveReferenceLabel: (part: ProxyPathNamePart) => string
  onAddReference: (key: string) => void
  onAddSeparator: () => void
  onAddLiteral: () => void
  onUpdateLiteral: (index: number, value: string) => void
  onUpdateSeparator: (index: number, value: string) => void
  onRemove: (index: number) => void
  onMove: (index: number, offset: number) => void
  onReorder: (activeID: string, overID: string) => void
}) {
  const listID = useId()
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 5 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  )

  const handleDragEnd = (event: DragEndEvent) => {
    const { active, over } = event
    if (!over || active.id === over.id) return
    onReorder(String(active.id), String(over.id))
  }

  return (
    <>
      <div className="proxy-path-name-insert">
        <Select value="" onChange={event => { if (event.target.value) onAddReference(event.target.value) }} aria-label="添加节点名">
          <option value="">添加节点名...</option>
          {references.map(reference => <option key={reference.key} value={reference.key}>{reference.label}</option>)}
        </Select>
        <div className="proxy-path-name-insert-buttons">
          <button type="button" className="ghost" onClick={onAddSeparator} aria-label="添加分隔符"><Plus size={14} />分隔符</button>
          <button type="button" className="ghost" onClick={onAddLiteral} aria-label="添加文字"><Plus size={14} />文字</button>
        </div>
      </div>
      <p className="muted proxy-path-name-hint">拖拽片段可调整顺序，也可点击右侧上下箭头微调。</p>
      <DndContext id={listID} sensors={sensors} collisionDetection={closestCenter} onDragEnd={handleDragEnd}>
        <SortableContext items={items.map(item => item.id)} strategy={verticalListSortingStrategy}>
          <div className="proxy-path-name-parts">
            {items.map((item, index) => (
              <SortableProxyPathNamePartRow
                key={item.id}
                item={item}
                index={index}
                total={items.length}
                resolveReferenceLabel={resolveReferenceLabel}
                onUpdateLiteral={value => onUpdateLiteral(index, value)}
                onUpdateSeparator={value => onUpdateSeparator(index, value)}
                onMove={offset => onMove(index, offset)}
                onRemove={() => onRemove(index)}
              />
            ))}
          </div>
        </SortableContext>
      </DndContext>
    </>
  )
}

function SortableProxyPathNamePartRow({
  item,
  index,
  total,
  resolveReferenceLabel,
  onUpdateLiteral,
  onUpdateSeparator,
  onMove,
  onRemove,
}: {
  item: DraftProxyPathNamePart
  index: number
  total: number
  resolveReferenceLabel: (part: ProxyPathNamePart) => string
  onUpdateLiteral: (value: string) => void
  onUpdateSeparator: (value: string) => void
  onMove: (offset: number) => void
  onRemove: () => void
}) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id: item.id })
  const { part } = item
  const activeSeparator = part.kind === 'separator' ? (part.value || DEFAULT_PROXY_PATH_SEPARATOR) : ''

  const handleRowPointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    if (isDragExcludedTarget(event.target)) return
    listeners?.onPointerDown?.(event)
  }

  return (
    <div
      ref={setNodeRef}
      className={`proxy-path-name-part${isDragging ? ' is-dragging' : ''}`}
      data-part-kind={part.kind}
      onPointerDown={handleRowPointerDown}
      style={{
        transform: CSS.Transform.toString(transform),
        transition,
      }}
    >
      <button
        type="button"
        className="sortable-handle"
        aria-label="拖拽排序"
        title="拖拽排序；也可使用上下箭头微调"
        {...attributes}
        {...listeners}
      >
        <GripVertical size={14} />
      </button>
      <span className={`proxy-path-name-part-kind ${part.kind}`}>{partKindLabel(part.kind)}</span>
      {part.kind === 'literal' ? (
        <input
          value={part.value}
          onPointerDown={stopDragPropagation}
          onChange={event => onUpdateLiteral(event.target.value)}
          placeholder="输入名称文字"
          autoFocus={total === 1}
        />
      ) : part.kind === 'separator' ? (
        <div className="proxy-path-name-separator-editor">
          <div className="proxy-path-name-separator-presets" role="group" aria-label="常用分隔符">
            {PROXY_PATH_SEPARATOR_PRESETS.map(preset => {
              const selected = activeSeparator === preset.value
              return (
                <button
                  key={preset.value}
                  type="button"
                  className={`ghost proxy-path-name-separator-preset${selected ? ' active' : ''}`}
                  onPointerDown={stopDragPropagation}
                  onClick={() => onUpdateSeparator(preset.value)}
                  aria-pressed={selected}
                  title={`使用分隔符 ${preset.label}`}
                >
                  {preset.label}
                </button>
              )
            })}
          </div>
          <input
            className="proxy-path-name-separator-input"
            value={part.value}
            maxLength={16}
            onPointerDown={stopDragPropagation}
            onChange={event => onUpdateSeparator(event.target.value)}
            placeholder={DEFAULT_PROXY_PATH_SEPARATOR}
            aria-label="自定义分隔符"
          />
        </div>
      ) : (
        <strong>{resolveReferenceLabel(part)}</strong>
      )}
      <div className="proxy-path-name-part-actions">
        <button type="button" className="ghost icon-button" onPointerDown={stopDragPropagation} onClick={() => onMove(-1)} disabled={index === 0} aria-label="向前移动" title="向前移动"><ArrowUp size={14} /></button>
        <button type="button" className="ghost icon-button" onPointerDown={stopDragPropagation} onClick={() => onMove(1)} disabled={index === total - 1} aria-label="向后移动" title="向后移动"><ArrowDown size={14} /></button>
        <button type="button" className="ghost icon-button danger-text" onPointerDown={stopDragPropagation} onClick={onRemove} aria-label="删除片段" title="删除片段"><Trash2 size={14} /></button>
      </div>
    </div>
  )
}
