import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence, m, useMotionValue, useReducedMotion } from 'motion/react'
import { ArrowRight, Check, ChevronLeft, ChevronRight, Pause, Play, RotateCcw } from 'lucide-react'
import { Dialog } from '../../../components/ui/dialog'
import { onboardingTours, tourMetaByKey } from '../content'
import type { OnboardingTourKey } from '../types'
import { DemoAborted, DemoTimeline } from './engine'
import { ProxyPathDemo } from './ProxyPathDemoDialog'
import { proxyPathChapters } from './proxy-path-script'
import { SchematicStage } from './SchematicStage'
import {
  schematicChapterDuration,
  type CaptionPayload,
  type SchematicChapter,
  type SchematicRuntime,
  type SchematicScene,
} from './schematic-scene'
import { architectureChapters } from './tours/architecture-script'
import { accessSubscriptionChapters } from './tours/access-subscription-script'
import { networkOpsChapters } from './tours/network-ops-script'
import './demo.css'

const CHAPTER_GAP_MS = 1200
const SPEEDS = [0.75, 1, 1.5] as const

export const schematicTours: Record<Exclude<OnboardingTourKey, 'proxy_path'>, SchematicChapter[]> = {
  architecture: architectureChapters,
  access_subscription: accessSubscriptionChapters,
  network_ops: networkOpsChapters,
}

export function TutorialDialog({
  isOpen = true,
  tourKey,
  initialChapter,
  toursStatus,
  onSelectTour,
  onClose,
  onTry,
  onFinished,
}: {
  isOpen?: boolean
  tourKey: OnboardingTourKey
  initialChapter?: string
  toursStatus?: Record<string, 'started' | 'completed'>
  onSelectTour: (key: OnboardingTourKey) => void
  onClose: () => void
  onTry: (tab: string) => void
  onFinished?: (key: OnboardingTourKey) => void
}) {
  const meta = tourMetaByKey(tourKey)
  const currentIndex = onboardingTours.findIndex(item => item.key === tourKey)
  const nextTour = currentIndex >= 0 && currentIndex < onboardingTours.length - 1 ? onboardingTours[currentIndex + 1] : null

  return (
    <Dialog isOpen={isOpen} onClose={onClose} title={meta.title} size="xl" className="pd-dialog-host">
      <div className="pd-tour-bar" role="tablist" aria-label="切换交互教程">
        {onboardingTours.map((tour, index) => {
          const active = tour.key === tourKey
          const completed = toursStatus?.[tour.key] === 'completed'
          return (
            <button
              key={tour.key}
              type="button"
              role="tab"
              aria-selected={active}
              className={`pd-tour-pill${active ? ' is-active' : ''}${completed ? ' is-done' : ''}`}
              onClick={() => onSelectTour(tour.key)}
            >
              {active && <m.span className="pd-tour-pill-bg" initial={{ opacity: 0, scale: 0.97 }} animate={{ opacity: 1, scale: 1 }} transition={{ type: 'spring', stiffness: 500, damping: 36 }} />}
              <span className="pd-tour-pill-index">{completed ? <Check size={11} /> : index + 1}</span>
              <span className="pd-tour-pill-label">{tour.title}</span>
            </button>
          )
        })}
      </div>
      <div className="pd-host">
        {tourKey === 'proxy_path' ? (
          <ProxyPathDemo
            key={`proxy-${initialChapter || ''}`}
            chapters={proxyPathChapters}
            initialChapter={initialChapter}
            onFinished={() => onFinished?.('proxy_path')}
            onTry={() => { onClose(); onTry(meta.tryTab) }}
            onNextTour={nextTour ? () => onSelectTour(nextTour.key) : undefined}
            nextTourTitle={nextTour?.title}
          />
        ) : (
          <SchematicDemoPlayer
            key={`${tourKey}-${initialChapter || ''}`}
            tourKey={tourKey}
            chapters={schematicTours[tourKey]}
            initialChapter={initialChapter}
            tryLabel={meta.tryLabel}
            onTry={() => { onClose(); onTry(meta.tryTab) }}
            onFinished={() => onFinished?.(tourKey)}
            onNextTour={nextTour ? () => onSelectTour(nextTour.key) : undefined}
            nextTourTitle={nextTour?.title}
          />
        )}
      </div>
    </Dialog>
  )
}

function SchematicDemoPlayer({
  tourKey,
  chapters,
  initialChapter,
  tryLabel,
  onTry,
  onFinished,
  onNextTour,
  nextTourTitle,
}: {
  tourKey: Exclude<OnboardingTourKey, 'proxy_path'>
  chapters: SchematicChapter[]
  initialChapter?: string
  tryLabel: string
  onTry: () => void
  onFinished?: () => void
  onNextTour?: () => void
  nextTourTitle?: string
}) {
  const reducedMotion = Boolean(useReducedMotion())
  const startIndex = useMemo(() => {
    if (!initialChapter) return 0
    const idx = chapters.findIndex(item => item.id === initialChapter)
    return idx >= 0 ? idx : 0
  }, [chapters, initialChapter])

  const [chapter, setChapter] = useState(startIndex)
  const [run, setRun] = useState(0)
  const layerKey = `${tourKey}-${chapter}-${run}`
  const initialScene = useMemo(() => chapters[chapter].start(), [chapters, chapter, run])
  const [sceneState, setSceneState] = useState<{ key: string; value: SchematicScene }>(() => ({
    key: `${tourKey}-${startIndex}-0`,
    value: chapters[startIndex].start(),
  }))
  const scene = sceneState.key === layerKey ? sceneState.value : initialScene
  const [caption, setCaption] = useState<CaptionPayload>({ text: '' })
  const [playing, setPlaying] = useState(true)
  const [speed, setSpeed] = useState<number>(1)
  const [finished, setFinished] = useState(false)
  const [done, setDone] = useState<Set<number>>(() => new Set())
  const [durations, setDurations] = useState<number[]>([])
  const progress = useMotionValue(0)
  const timelineRef = useRef<DemoTimeline | null>(null)
  const playingRef = useRef(playing)
  const speedRef = useRef(speed)
  const hiddenPausedRef = useRef(false)
  const onFinishedRef = useRef(onFinished)
  onFinishedRef.current = onFinished
  playingRef.current = playing
  speedRef.current = speed

  useEffect(() => {
    let cancelled = false
    void Promise.all(chapters.map(item => schematicChapterDuration(item, new DemoTimeline({ dry: true })))).then(values => {
      if (!cancelled) setDurations(values)
    })
    return () => { cancelled = true }
  }, [chapters])

  useEffect(() => {
    const current = chapters[chapter]
    const timeline = new DemoTimeline({ instant: reducedMotion, speed: speedRef.current })
    timelineRef.current = timeline
    let sceneValue = initialScene
    setSceneState({ key: layerKey, value: sceneValue })
    setCaption({ text: '' })
    progress.set(0)
    if (!playingRef.current) timeline.pause()
    const runtime: SchematicRuntime = {
      timeline,
      scene: () => sceneValue,
      update: change => {
        sceneValue = change(sceneValue)
        setSceneState({ key: layerKey, value: sceneValue })
      },
      caption: (text, tag) => setCaption({ text, tag }),
    }
    current.run(runtime)
      .then(async () => {
        progress.set(1)
        setDone(previous => new Set(previous).add(chapter))
        await timeline.wait(CHAPTER_GAP_MS)
        if (chapter < chapters.length - 1) setChapter(chapter + 1)
        else {
          setFinished(true)
          onFinishedRef.current?.()
        }
      })
      .catch(error => {
        if (!(error instanceof DemoAborted)) throw error
      })
    return () => timeline.abort()
  }, [chapter, run, chapters, initialScene, layerKey, reducedMotion, progress])

  useEffect(() => {
    const total = durations[chapter]
    if (!total) return
    let frame = 0
    const tick = () => {
      const timeline = timelineRef.current
      if (timeline) progress.set(Math.min(1, timeline.elapsed() / total))
      frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [chapter, run, durations, progress])

  useEffect(() => {
    if (playing) timelineRef.current?.resume()
    else timelineRef.current?.pause()
  }, [playing])

  useEffect(() => { timelineRef.current?.setSpeed(speed) }, [speed])

  useEffect(() => {
    const onVisibility = () => {
      if (document.hidden && playingRef.current) {
        hiddenPausedRef.current = true
        setPlaying(false)
      } else if (!document.hidden && hiddenPausedRef.current) {
        hiddenPausedRef.current = false
        setPlaying(true)
      }
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => document.removeEventListener('visibilitychange', onVisibility)
  }, [])

  const goTo = useCallback((index: number) => {
    const next = Math.max(0, Math.min(chapters.length - 1, index))
    setFinished(false)
    setPlaying(true)
    if (next === chapter) setRun(value => value + 1)
    else setChapter(next)
  }, [chapter, chapters.length])

  const restart = () => {
    setDone(new Set())
    goTo(0)
  }

  const onKeyDown = (event: React.KeyboardEvent) => {
    const target = event.target as HTMLElement
    if (event.key === ' ' && target.tagName !== 'BUTTON') {
      event.preventDefault()
      setPlaying(value => !value)
    } else if (event.key === 'ArrowRight') {
      event.preventDefault()
      goTo(chapter + 1)
    } else if (event.key === 'ArrowLeft') {
      event.preventDefault()
      goTo(chapter - 1)
    } else if ((event.key === 'r' || event.key === 'R') && target.tagName !== 'INPUT') {
      event.preventDefault()
      goTo(chapter)
    }
  }

  const meta = tourMetaByKey(tourKey)
  const current = chapters[chapter]

  return (
    <div className="pd-player" tabIndex={-1} onKeyDown={onKeyDown}>
      <ol className="pd-chapters" aria-label="章节">
        {chapters.map((item, index) => (
          <li key={item.id}>
            <button
              type="button"
              className={`pd-chapter${index === chapter ? ' is-current' : ''}${done.has(index) ? ' is-done' : ''}`}
              aria-current={index === chapter ? 'step' : undefined}
              onClick={() => goTo(index)}
            >
              <span className="pd-chapter-index">{done.has(index) && index !== chapter ? <Check size={12} /> : index + 1}</span>
              <span className="pd-chapter-copy"><strong>{item.title}</strong><small>{item.summary}</small></span>
              {index === chapter && <m.span className="pd-chapter-progress" style={{ scaleX: progress }} />}
            </button>
          </li>
        ))}
      </ol>

      <div className="pd-main">
        <div className="pd-viewport">
          <AnimatePresence mode="wait" initial={false}>
            <m.div
              key={layerKey}
              className="pd-layer"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1, transition: { duration: reducedMotion ? 0.01 : 0.16 } }}
              exit={{ opacity: 0, transition: { duration: reducedMotion ? 0.01 : 0.1 } }}
            >
              <SchematicStage scene={scene} paused={!playing} speed={speed} reducedMotion={reducedMotion} />
            </m.div>
          </AnimatePresence>
          <AnimatePresence>
            {finished && (
              <m.div key="finished" className="pd-finished" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.2 }}>
                <m.div className="pd-finished-card" initial={reducedMotion ? false : { scale: 0.94, y: 8 }} animate={{ scale: 1, y: 0 }} transition={{ type: 'spring', stiffness: 420, damping: 30 }}>
                  <span className="pd-finished-mark">
                    <svg viewBox="0 0 24 24" aria-hidden="true">
                      <m.path d="M5 12.5l4.5 4.5L19 7.5" initial={reducedMotion ? false : { pathLength: 0 }} animate={{ pathLength: 1 }} transition={{ duration: 0.45, delay: 0.12 }} />
                    </svg>
                  </span>
                  <strong>本篇演示完成</strong>
                  <p>「{meta.title}」全部 {chapters.length} 个章节已演示完毕。</p>
                  <div className="pd-finished-actions">
                    <button type="button" className="ghost" onClick={restart}><RotateCcw size={15} />重新播放</button>
                    {onNextTour && nextTourTitle && <button type="button" className="ghost" onClick={onNextTour}>下一篇：{nextTourTitle}<ArrowRight size={14} /></button>}
                    <button type="button" onClick={onTry}>{tryLabel}</button>
                  </div>
                </m.div>
              </m.div>
            )}
          </AnimatePresence>
        </div>

        <div className="pd-caption" aria-live="polite">
          {caption.tag && <span className="pd-caption-tag">{caption.tag}</span>}
          <AnimatePresence mode="wait" initial={false}>
            <m.p key={caption.text || current.title} initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -3 }} transition={{ duration: 0.16 }}>
              {caption.text || current.summary}
            </m.p>
          </AnimatePresence>
        </div>

        <div className="pd-controls" role="toolbar" aria-label="播放控制">
          <button type="button" className="ghost icon-button" onClick={() => goTo(chapter - 1)} disabled={chapter === 0} aria-label="上一章" title="上一章 (←)"><ChevronLeft size={16} /></button>
          <button type="button" className="pd-play icon-button" onClick={() => finished ? restart() : setPlaying(value => !value)} aria-label={playing && !finished ? '暂停' : '播放'} title="播放 / 暂停 (空格)">
            {playing && !finished ? <Pause size={16} /> : <Play size={16} />}
          </button>
          <button type="button" className="ghost icon-button" onClick={() => goTo(chapter + 1)} disabled={chapter === chapters.length - 1} aria-label="下一章" title="下一章 (→)"><ChevronRight size={16} /></button>
          <button type="button" className="ghost icon-button" onClick={() => goTo(chapter)} aria-label="重播本章" title="重播本章 (R)"><RotateCcw size={15} /></button>
          <span className="pd-controls-spacer" />
          <span className="pd-chapter-label">{chapter + 1} / {chapters.length}</span>
          <div className="pd-speed" role="group" aria-label="播放速度">
            {SPEEDS.map(value => <button key={value} type="button" className={speed === value ? 'is-active' : ''} aria-pressed={speed === value} onClick={() => setSpeed(value)}>{value}×</button>)}
          </div>
          <button type="button" className="ghost pd-try" onClick={onTry}>{tryLabel}</button>
        </div>
      </div>
    </div>
  )
}
