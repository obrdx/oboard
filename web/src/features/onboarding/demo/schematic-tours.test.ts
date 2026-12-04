import { describe, expect, it } from 'vitest'
import { DemoTimeline } from './engine'
import {
  STAGE_HEIGHT, STAGE_WIDTH, schematicChapterDuration, schematicLinkGeometry,
  type SchematicChapter, type SchematicNode, type SchematicRuntime, type SchematicScene,
} from './schematic-scene'
import { architectureChapters } from './tours/architecture-script'
import { accessSubscriptionChapters } from './tours/access-subscription-script'
import { networkOpsChapters } from './tours/network-ops-script'

const allTours: Array<[string, SchematicChapter[]]> = [
  ['architecture', architectureChapters],
  ['access_subscription', accessSubscriptionChapters],
  ['network_ops', networkOpsChapters],
]

function rectsOverlap(a: { x: number; y: number; width: number; height: number }, b: { x: number; y: number; width: number; height: number }) {
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y
}

// Conservative pixel-width estimate for an 11px bold link pill (CJK ~12px, ASCII ~7px, +20px horizontal padding).
function estimateLabelWidth(text: string, crossed?: boolean) {
  let width = 20 + (crossed ? 16 : 0)
  for (const ch of text) {
    width += /[\u3000-\u9fff\uff00-\uffef]/.test(ch) ? 12 : 7
  }
  return width
}

function assertSceneValid(scene: SchematicScene, label: string) {
  const byID = new Map<string, SchematicNode>()
  for (const node of scene.nodes) {
    expect(byID.has(node.id), `${label}: duplicate node ${node.id}`).toBe(false)
    byID.set(node.id, node)
    expect(node.x, `${label}:${node.id}.x`).toBeGreaterThanOrEqual(0)
    expect(node.y, `${label}:${node.id}.y`).toBeGreaterThanOrEqual(52)
    expect(node.x + node.width, `${label}:${node.id}.right`).toBeLessThanOrEqual(STAGE_WIDTH)
    expect(node.y + node.height, `${label}:${node.id}.bottom`).toBeLessThanOrEqual(STAGE_HEIGHT)
  }
  for (let i = 0; i < scene.nodes.length; i++) {
    for (let j = i + 1; j < scene.nodes.length; j++) {
      const a: SchematicNode = scene.nodes[i]
      const b: SchematicNode = scene.nodes[j]
      expect(rectsOverlap(a, b), `${label}: ${a.id} overlaps ${b.id}`).toBe(false)
    }
  }
  for (const link of scene.links) {
    const from = byID.get(link.from)
    const to = byID.get(link.to)
    expect(from, `${label}:${link.id}.from`).toBeDefined()
    expect(to, `${label}:${link.id}.to`).toBeDefined()
    if (from && to && (link.label || link.crossed)) {
      const { mid } = schematicLinkGeometry(from, to, link)
      const width = estimateLabelWidth(link.label || '', link.crossed)
      const height = 24
      const pillRect = { x: mid.x - width / 2, y: mid.y - height / 2, width, height }
      expect(pillRect.x, `${label}:${link.id}.pill.x`).toBeGreaterThanOrEqual(0)
      expect(pillRect.y, `${label}:${link.id}.pill.y`).toBeGreaterThanOrEqual(52)
      expect(pillRect.x + pillRect.width, `${label}:${link.id}.pill.right`).toBeLessThanOrEqual(STAGE_WIDTH)
      expect(pillRect.y + pillRect.height, `${label}:${link.id}.pill.bottom`).toBeLessThanOrEqual(STAGE_HEIGHT)
      for (const node of scene.nodes) {
        expect(rectsOverlap(pillRect, node), `${label}: link pill "${link.label}" overlaps node ${node.id}`).toBe(false)
      }
    }
  }
  if (scene.callout) {
    const width = scene.callout.width || 420
    expect(scene.callout.x, `${label}:callout.x`).toBeGreaterThanOrEqual(0)
    expect(scene.callout.y, `${label}:callout.y`).toBeGreaterThanOrEqual(52)
    expect(scene.callout.x + width, `${label}:callout.right`).toBeLessThanOrEqual(STAGE_WIDTH)
    expect(scene.callout.y + 72, `${label}:callout.bottom`).toBeLessThanOrEqual(STAGE_HEIGHT)
  }
}

async function dryRunChapter(chapter: SchematicChapter) {
  let scene = chapter.start()
  const snapshots: SchematicScene[] = [scene]
  const captions: string[] = []
  const runtime: SchematicRuntime = {
    timeline: new DemoTimeline({ dry: true }),
    scene: () => scene,
    update: change => {
      scene = change(scene)
      snapshots.push(scene)
    },
    caption: text => captions.push(text),
  }
  await chapter.run(runtime)
  return { scene, snapshots, captions }
}

describe('schematic onboarding tours', () => {
  for (const [tourName, chapters] of allTours) {
    describe(tourName, () => {
      it.each(chapters.map((chapter, index) => [chapter.id, index] as const))(
        'chapter %s stays within bounds without overlapping nodes and emits captions',
        async (id, index) => {
          const chapter = chapters[index]
          const { snapshots, captions } = await dryRunChapter(chapter)
          expect(captions.length).toBeGreaterThan(0)
          for (let step = 0; step < snapshots.length; step++) {
            assertSceneValid(snapshots[step], `${tourName}/${id}#${step}`)
          }
          const duration = await schematicChapterDuration(chapter, new DemoTimeline({ dry: true }))
          expect(duration).toBeGreaterThan(3000)
          expect(duration).toBeLessThan(25000)
        },
      )
    })
  }
})
