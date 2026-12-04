import React, { useLayoutEffect, useRef } from 'react'
import { AnimatePresence, m } from 'motion/react'
import {
  Activity, ArrowLeftRight, Check, Cpu, DatabaseBackup, FileBadge2, Globe, KeyRound, Layers, Lock,
  MonitorCog, Network, RefreshCw, Route, Server, Shield, ShieldCheck, Smartphone, Terminal, UsersRound, X,
} from 'lucide-react'
import { RegionFlag } from '../../../components/ui/RegionFlag'
import {
  STAGE_HEIGHT, STAGE_WIDTH, schematicLinkGeometry,
  type SchematicIcon, type SchematicLink, type SchematicNode, type SchematicScene,
} from './schematic-scene'

const popSpring = { type: 'spring' as const, stiffness: 460, damping: 34, mass: 0.72 }
const glideSpring = { type: 'spring' as const, stiffness: 260, damping: 30, mass: 0.85 }

const iconMap: Record<SchematicIcon, React.ComponentType<{ size?: number }>> = {
  controller: MonitorCog,
  server: Server,
  agent: Cpu,
  client: Smartphone,
  globe: Globe,
  lock: Lock,
  plan: Layers,
  users: UsersRound,
  key: KeyRound,
  relay: Route,
  dns: Globe,
  cert: FileBadge2,
  probe: Activity,
  backup: DatabaseBackup,
  audit: ShieldCheck,
  mesh: Network,
  forward: ArrowLeftRight,
  terminal: Terminal,
  sync: RefreshCw,
  shield: Shield,
}

export function SchematicStage({
  scene,
  paused,
  speed,
  reducedMotion,
}: {
  scene: SchematicScene
  paused: boolean
  speed: number
  reducedMotion: boolean
}) {
  const frameRef = useRef<HTMLDivElement>(null)

  useLayoutEffect(() => {
    const frame = frameRef.current
    if (!frame) return
    const apply = () => frame.style.setProperty('--pd-scale', String(frame.clientWidth / STAGE_WIDTH))
    apply()
    if (typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(apply)
    observer.observe(frame)
    return () => observer.disconnect()
  }, [])

  const nodeByID = new Map(scene.nodes.map(node => [node.id, node]))

  return (
    <div
      ref={frameRef}
      className={`pd-frame sc-frame${paused ? ' is-paused' : ''}${reducedMotion ? ' is-reduced' : ''}`}
      style={{ ['--pd-speed' as string]: String(speed) }}
      aria-hidden="true"
    >
      <div className="pd-stage sc-stage" style={{ width: STAGE_WIDTH, height: STAGE_HEIGHT }}>
        <div className="pd-grid sc-grid" />

        <div className="sc-chrome">
          <div className="sc-chrome-copy">
            <strong>{scene.headerTitle}</strong>
            {scene.headerSubtitle && <span>{scene.headerSubtitle}</span>}
          </div>
          <AnimatePresence mode="wait">
            {scene.headerStatus && (
              <m.div
                key={`${scene.headerStatus.text}-${scene.headerStatus.tone || 'neutral'}`}
                className={`sc-status-pill is-${scene.headerStatus.tone || 'neutral'}`}
                initial={reducedMotion ? { opacity: 0 } : { opacity: 0, y: -4, scale: 0.96 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: 4 }}
                transition={popSpring}
              >
                {scene.headerStatus.spinning
                  ? <span className="pd-spinner" />
                  : scene.headerStatus.tone === 'success' || scene.headerStatus.tone === 'direct'
                    ? <Check size={12} />
                    : <span className="sc-status-dot" />}
                <span>{scene.headerStatus.text}</span>
              </m.div>
            )}
          </AnimatePresence>
        </div>

        <div className="sc-world">
          <AnimatePresence>
            {scene.zones.map(zone => (
              <m.div
                key={zone.id}
                className={`sc-zone is-${zone.tone || 'neutral'}${zone.active ? ' is-active' : ''}`}
                style={{ left: zone.x, top: zone.y, width: zone.width, height: zone.height }}
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.24 }}
              >
                <div className="sc-zone-head">
                  <strong>{zone.title}</strong>
                  {zone.subtitle && <small>{zone.subtitle}</small>}
                </div>
              </m.div>
            ))}
          </AnimatePresence>

          <svg className="sc-links-svg" width={STAGE_WIDTH} height={STAGE_HEIGHT}>
            <AnimatePresence>
              {scene.links.map(link => {
                const from = nodeByID.get(link.from)
                const to = nodeByID.get(link.to)
                if (!from || !to) return null
                return <SchematicLinkPath key={link.id} link={link} from={from} to={to} reducedMotion={reducedMotion} />
              })}
            </AnimatePresence>
          </svg>

          <div className="sc-link-labels">
            <AnimatePresence>
              {scene.links.map(link => {
                const from = nodeByID.get(link.from)
                const to = nodeByID.get(link.to)
                if (!from || !to || (!link.label && !link.crossed)) return null
                const { mid } = schematicLinkGeometry(from, to, link)
                return (
                  <div key={link.id} className="sc-link-label-anchor" style={{ left: mid.x, top: mid.y }}>
                    <m.div
                      className={`sc-link-label is-${link.tone || 'neutral'}${link.crossed ? ' is-crossed' : ''}${link.dimmed ? ' is-dimmed' : ''}`}
                      initial={reducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.9 }}
                      animate={{ opacity: link.dimmed ? 0.35 : 1, scale: 1 }}
                      exit={{ opacity: 0, scale: 0.92 }}
                      transition={popSpring}
                    >
                      {link.crossed && <X size={12} />}
                      {link.label && <span>{link.label}</span>}
                    </m.div>
                  </div>
                )
              })}
            </AnimatePresence>
          </div>

          <AnimatePresence>
            {scene.nodes.map(node => (
              <SchematicNodeCard key={node.id} node={node} reducedMotion={reducedMotion} />
            ))}
          </AnimatePresence>

          <AnimatePresence>
            {scene.callout && (
              <m.div
                key={scene.callout.id}
                className={`sc-callout is-${scene.callout.tone || 'entry'}`}
                style={{ left: scene.callout.x, top: scene.callout.y, width: scene.callout.width || 420 }}
                initial={reducedMotion ? { opacity: 0 } : { opacity: 0, y: 10, scale: 0.96 }}
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={{ opacity: 0, y: 6, scale: 0.97 }}
                transition={popSpring}
              >
                <strong>{scene.callout.title}</strong>
                {scene.callout.detail && <span>{scene.callout.detail}</span>}
              </m.div>
            )}
          </AnimatePresence>
        </div>
      </div>
    </div>
  )
}

function SchematicLinkPath({
  link,
  from,
  to,
  reducedMotion,
}: {
  link: SchematicLink
  from: SchematicNode
  to: SchematicNode
  reducedMotion: boolean
}) {
  const { d } = schematicLinkGeometry(from, to, link)
  const tone = link.tone || 'chain'
  const dashed = link.style === 'dashed'
  const showFlow = !reducedMotion && !link.crossed && link.flow && link.flow !== 'none'
  const reverse = link.flow === 'reverse'
  const bidir = link.flow === 'bidirectional'

  return (
    <g className={`sc-link is-${tone}${dashed ? ' is-dashed' : ''}${link.crossed ? ' is-crossed' : ''}${link.dimmed ? ' is-dimmed' : ''}`}>
      {dashed
        ? <m.path className="sc-link-base" d={d} initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.3 }} />
        : <m.path className="sc-link-base" d={d} initial={reducedMotion ? { opacity: 0 } : { pathLength: 0, opacity: 0.4 }} animate={{ pathLength: 1, opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }} />}
      {showFlow && (
        <>
          <m.path className={`sc-link-flow is-halo${reverse ? ' is-reverse' : ''}`} d={d} pathLength={100} exit={{ opacity: 0, transition: { duration: 0.08 } }} />
          <m.path className={`sc-link-flow${reverse ? ' is-reverse' : ''}`} d={d} pathLength={100} exit={{ opacity: 0, transition: { duration: 0.08 } }} />
          {bidir && <m.path className="sc-link-flow is-reverse is-secondary" d={d} pathLength={100} exit={{ opacity: 0, transition: { duration: 0.08 } }} />}
        </>
      )}
    </g>
  )
}

function SchematicNodeCard({ node, reducedMotion }: { node: SchematicNode; reducedMotion: boolean }) {
  const Icon = iconMap[node.icon]
  const tone = node.tone || 'neutral'
  return (
    <m.div
      className={`sc-node is-${tone}${node.emphasis ? ' is-emphasis' : ''}${node.dimmed ? ' is-dimmed' : ''}${node.offline ? ' is-offline' : ''}`}
      style={{ width: node.width, height: node.height }}
      initial={reducedMotion ? { opacity: 0, x: node.x, y: node.y } : { opacity: 0, scale: 0.94, x: node.x, y: node.y + 8 }}
      animate={{ opacity: node.dimmed ? 0.42 : 1, scale: 1, x: node.x, y: node.y }}
      exit={{ opacity: 0, scale: reducedMotion ? 1 : 0.95, transition: { duration: 0.16 } }}
      transition={glideSpring}
    >
      <div className="sc-node-head">
        <span className="sc-node-icon"><Icon size={15} /></span>
        <div className="sc-node-heading">
          <strong>
            {node.region && <RegionFlag code={node.region} size={13} />}
            <span>{node.title}</span>
          </strong>
          {node.subtitle && <small>{node.subtitle}</small>}
        </div>
        {node.badge && (
          <AnimatePresence mode="wait">
            <m.span
              key={`${node.badge.text}-${node.badge.tone || tone}`}
              className={`sc-node-badge is-${node.badge.tone || tone}`}
              initial={reducedMotion ? false : { opacity: 0, scale: 0.88 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={{ opacity: 0, scale: 0.88 }}
              transition={{ duration: 0.16 }}
            >
              {node.badge.text}
            </m.span>
          </AnimatePresence>
        )}
      </div>
      {node.rows && node.rows.length > 0 && (
        <div className="sc-node-rows">
          {node.rows.map(row => (
            <div key={row.label} className="sc-node-row">
              <span>{row.label}</span>
              <strong className={`${row.mono ? 'is-mono' : ''} is-${row.tone || 'neutral'}`}>
                {row.region && <RegionFlag code={row.region} size={12} />}
                {row.value}
              </strong>
            </div>
          ))}
        </div>
      )}
      {node.code && <div className="sc-node-code"><code>{node.code}</code></div>}
      {node.chips && node.chips.length > 0 && (
        <div className="sc-node-chips">
          {node.chips.map(chip => (
            <span key={chip.text} className={`is-${chip.tone || 'neutral'}`}>{chip.text}</span>
          ))}
        </div>
      )}
    </m.div>
  )
}
