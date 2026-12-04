import type { DemoTimeline } from './engine'
import { STAGE_HEIGHT, STAGE_WIDTH, type Point } from './scene'

export { STAGE_HEIGHT, STAGE_WIDTH }

export type SchematicSide = 'top' | 'right' | 'bottom' | 'left'

export type SchematicTone =
  | 'neutral'
  | 'entry'
  | 'chain'
  | 'direct'
  | 'wireguard'
  | 'forward'
  | 'success'
  | 'warning'
  | 'danger'

export type SchematicIcon =
  | 'controller'
  | 'server'
  | 'agent'
  | 'client'
  | 'globe'
  | 'lock'
  | 'plan'
  | 'users'
  | 'key'
  | 'relay'
  | 'dns'
  | 'cert'
  | 'probe'
  | 'backup'
  | 'audit'
  | 'mesh'
  | 'forward'
  | 'terminal'
  | 'sync'
  | 'shield'

export type SchematicZone = {
  id: string
  x: number
  y: number
  width: number
  height: number
  title: string
  subtitle?: string
  tone?: SchematicTone
  active?: boolean
}

export type SchematicNodeRow = {
  label: string
  value: string
  mono?: boolean
  tone?: SchematicTone
  region?: string
}

export type SchematicNode = {
  id: string
  x: number
  y: number
  width: number
  height: number
  icon: SchematicIcon
  title: string
  subtitle?: string
  tone?: SchematicTone
  badge?: { text: string; tone?: SchematicTone }
  rows?: SchematicNodeRow[]
  chips?: Array<{ text: string; tone?: SchematicTone }>
  code?: string
  region?: string
  emphasis?: boolean
  dimmed?: boolean
  offline?: boolean
}

export type SchematicLink = {
  id: string
  from: string
  to: string
  fromSide: SchematicSide
  toSide: SchematicSide
  fromOffset?: number
  toOffset?: number
  style?: 'solid' | 'dashed'
  tone?: SchematicTone
  flow?: 'none' | 'forward' | 'reverse' | 'bidirectional'
  label?: string
  labelOffsetY?: number
  crossed?: boolean
  dimmed?: boolean
}

export type SchematicCallout = {
  id: string
  x: number
  y: number
  width?: number
  title: string
  detail?: string
  tone?: SchematicTone
}

export type SchematicStatusPill = {
  text: string
  tone?: SchematicTone
  spinning?: boolean
}

export type SchematicScene = {
  headerTitle: string
  headerSubtitle?: string
  headerStatus?: SchematicStatusPill | null
  zones: SchematicZone[]
  nodes: SchematicNode[]
  links: SchematicLink[]
  callout?: SchematicCallout | null
}

export type CaptionPayload = {
  tag?: string
  text: string
}

export type SchematicRuntime = {
  timeline: DemoTimeline
  scene(): SchematicScene
  update(change: (scene: SchematicScene) => SchematicScene): void
  caption(text: string, tag?: string): void
}

export type SchematicChapter = {
  id: string
  title: string
  summary: string
  start: () => SchematicScene
  run: (runtime: SchematicRuntime) => Promise<void>
}

export function emptySchematicScene(headerTitle: string, headerSubtitle?: string): SchematicScene {
  return {
    headerTitle,
    headerSubtitle,
    headerStatus: null,
    zones: [],
    nodes: [],
    links: [],
    callout: null,
  }
}

export function anchorPoint(node: SchematicNode, side: SchematicSide, offset = 0): Point {
  switch (side) {
    case 'top':
      return { x: node.x + node.width / 2 + offset, y: node.y }
    case 'bottom':
      return { x: node.x + node.width / 2 + offset, y: node.y + node.height }
    case 'left':
      return { x: node.x, y: node.y + node.height / 2 + offset }
    case 'right':
      return { x: node.x + node.width, y: node.y + node.height / 2 + offset }
  }
}

function sideVector(side: SchematicSide): Point {
  switch (side) {
    case 'top': return { x: 0, y: -1 }
    case 'bottom': return { x: 0, y: 1 }
    case 'left': return { x: -1, y: 0 }
    case 'right': return { x: 1, y: 0 }
  }
}

export function schematicLinkGeometry(fromNode: SchematicNode, toNode: SchematicNode, link: SchematicLink): {
  d: string
  mid: Point
} {
  const start = anchorPoint(fromNode, link.fromSide, link.fromOffset || 0)
  const end = anchorPoint(toNode, link.toSide, link.toOffset || 0)
  const v1 = sideVector(link.fromSide)
  const v2 = sideVector(link.toSide)
  const dist = Math.hypot(end.x - start.x, end.y - start.y)
  const handle = Math.min(110, Math.max(36, dist * 0.34))
  const c1 = { x: start.x + v1.x * handle, y: start.y + v1.y * handle }
  const c2 = { x: end.x + v2.x * handle, y: end.y + v2.y * handle }
  const d = `M ${start.x} ${start.y} C ${c1.x} ${c1.y}, ${c2.x} ${c2.y}, ${end.x} ${end.y}`
  // Cubic bezier midpoint at t = 0.5.
  const mid = {
    x: 0.125 * start.x + 0.375 * c1.x + 0.375 * c2.x + 0.125 * end.x,
    y: 0.125 * start.y + 0.375 * c1.y + 0.375 * c2.y + 0.125 * end.y + (link.labelOffsetY || 0),
  }
  return { d, mid }
}

export async function schematicChapterDuration(chapter: SchematicChapter, timeline: DemoTimeline) {
  let scene = chapter.start()
  const runtime: SchematicRuntime = {
    timeline,
    scene: () => scene,
    update: change => { scene = change(scene) },
    caption: () => undefined,
  }
  await chapter.run(runtime)
  return timeline.elapsed()
}

export function patchScene(runtime: SchematicRuntime, change: Partial<SchematicScene>) {
  runtime.update(scene => ({ ...scene, ...change }))
}

export function upsertNode(runtime: SchematicRuntime, node: SchematicNode) {
  runtime.update(scene => {
    const exists = scene.nodes.some(item => item.id === node.id)
    return {
      ...scene,
      nodes: exists ? scene.nodes.map(item => item.id === node.id ? node : item) : [...scene.nodes, node],
    }
  })
}

export function patchNode(runtime: SchematicRuntime, id: string, change: Partial<SchematicNode>) {
  runtime.update(scene => ({
    ...scene,
    nodes: scene.nodes.map(item => item.id === id ? { ...item, ...change } : item),
  }))
}

export function focusNodes(runtime: SchematicRuntime, ids: string[] | null) {
  runtime.update(scene => ({
    ...scene,
    nodes: scene.nodes.map(item => ({
      ...item,
      emphasis: ids ? ids.includes(item.id) : false,
      dimmed: ids ? !ids.includes(item.id) : false,
    })),
  }))
}

export function upsertLink(runtime: SchematicRuntime, link: SchematicLink) {
  runtime.update(scene => {
    const exists = scene.links.some(item => item.id === link.id)
    return {
      ...scene,
      links: exists ? scene.links.map(item => item.id === link.id ? link : item) : [...scene.links, link],
    }
  })
}

export function removeLinks(runtime: SchematicRuntime, ids: string[]) {
  runtime.update(scene => ({
    ...scene,
    links: scene.links.filter(item => !ids.includes(item.id)),
  }))
}

export function patchLink(runtime: SchematicRuntime, id: string, change: Partial<SchematicLink>) {
  runtime.update(scene => ({
    ...scene,
    links: scene.links.map(item => item.id === id ? { ...item, ...change } : item),
  }))
}
