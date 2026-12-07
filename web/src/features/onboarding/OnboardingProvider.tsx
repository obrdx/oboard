import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence, m, useReducedMotion } from 'motion/react'
import { ArrowRight, CirclePlay, ListChecks, X } from 'lucide-react'
import { SETTINGS_LOCATION_KEY, writeSessionValue } from '../../browser-storage'
import { actOnboarding, fetchOnboarding, recordTour } from './api'
import { firstOpenRequired, guideTracked, onboardingContent, requiredPhases, type OnboardingTarget } from './content'
import type { OnboardingAction, OnboardingClient, OnboardingItemKey, OnboardingTourKey, OnboardingView } from './types'
import './onboarding.css'

const WelcomeScreen = React.lazy(() => import('./WelcomeScreen').then(module => ({ default: module.WelcomeScreen })))
const SetupGuide = React.lazy(() => import('./SetupGuide').then(module => ({ default: module.SetupGuide })))
const TutorialDialog = React.lazy(() => import('./demo/TutorialDialog').then(module => ({ default: module.TutorialDialog })))

export type GuideSection = 'required' | 'recommended' | 'tutorials'

type OnboardingContextValue = {
  available: boolean
  view: OnboardingView | null
  openGuide: (section?: GuideSection, item?: OnboardingItemKey) => void
  openTour: (key?: OnboardingTourKey, chapter?: string) => void
  openDemo: () => void
}

const OnboardingContext = createContext<OnboardingContextValue>({
  available: false,
  view: null,
  openGuide: () => undefined,
  openTour: () => undefined,
  openDemo: () => undefined,
})

export function useOnboarding() {
  return useContext(OnboardingContext)
}

const RESUMED_KEY = 'oboard.onboarding.resumed'
const RESUME_HIDDEN_KEY = 'oboard.onboarding.resume-hidden'

function sessionFlag(key: string) {
  try { return sessionStorage.getItem(key) === '1' } catch { return false }
}

function setSessionFlag(key: string) {
  try { sessionStorage.setItem(key, '1') } catch { /* private mode */ }
}

// OnboardingProvider owns the initialization guide and interactive tutorials
// for administrators: it keeps the derived checklist live, opens the welcome
// screen on a fresh panel, resumes an unfinished guide once per session, and
// routes shortcuts to the real pages. Heavy views load lazily on first use.
export function OnboardingProvider({ client, isAdmin, navigate, notify, realtimeRevision, children }: {
  client: OnboardingClient
  isAdmin: boolean
  navigate: (tab: string) => void
  notify: (message: string, tone?: 'success' | 'error') => void
  realtimeRevision: number
  children: React.ReactNode
}) {
  const reduced = useReducedMotion()
  const [view, setView] = useState<OnboardingView | null>(null)
  const [welcomeOpen, setWelcomeOpen] = useState(false)
  const [guide, setGuide] = useState<{ section: GuideSection; item?: OnboardingItemKey } | null>(null)
  const [activeTour, setActiveTour] = useState<{ key: OnboardingTourKey; chapter?: string } | null>(null)
  const [resumeVisible, setResumeVisible] = useState(false)
  const loadedRef = useRef(false)

  const refresh = useCallback(async () => {
    if (!isAdmin) return
    try {
      const next = await fetchOnboarding(client)
      setView(next)
      return next
    } catch {
      return undefined
    }
  }, [client, isAdmin])

  useEffect(() => {
    if (!isAdmin) {
      setView(null)
      loadedRef.current = false
      return
    }
    let active = true
    void refresh().then(next => {
      if (!active || !next || loadedRef.current) return
      loadedRef.current = true
      if (next.show_welcome) {
        setWelcomeOpen(true)
      } else if (next.state.status === 'in_progress' && firstOpenRequired(next) && !sessionFlag(RESUMED_KEY)) {
        setSessionFlag(RESUMED_KEY)
        setGuide({ section: 'required' })
      }
      if (guideTracked(next) && !sessionFlag(RESUME_HIDDEN_KEY)) setResumeVisible(true)
    })
    return () => { active = false }
  }, [isAdmin, refresh])

  // Checklist items follow live data (a server coming online, an entry being
  // created), so re-read after realtime changes while the guide is tracked.
  useEffect(() => {
    if (!isAdmin || !loadedRef.current) return
    if (!guide && !guideTracked(view)) return
    const timer = window.setTimeout(() => { void refresh() }, 1200)
    return () => window.clearTimeout(timer)
  }, [realtimeRevision])

  const act = useCallback(async (action: OnboardingAction, item?: OnboardingItemKey) => {
    const next = await actOnboarding(client, action, item)
    setView(next)
    return next
  }, [client])

  const go = useCallback((target: OnboardingTarget) => {
    if ('category' in target) {
      writeSessionValue(SETTINGS_LOCATION_KEY, JSON.stringify({ category: target.category, sections: { [target.category]: target.section } }))
    }
    setGuide(null)
    if (guideTracked(view)) setResumeVisible(true)
    navigate(target.tab)
  }, [navigate, view])

  const openGuide = useCallback((section: GuideSection = 'required', item?: OnboardingItemKey) => {
    setWelcomeOpen(false)
    setActiveTour(null)
    setGuide({ section, item })
  }, [])

  const openTour = useCallback((key: OnboardingTourKey = 'architecture', chapter?: string) => {
    setWelcomeOpen(false)
    setGuide(null)
    setActiveTour({ key, chapter })
    void recordTour(client, key, 'started')
      .then(tours => setView(current => current ? { ...current, tours } : current))
      .catch(() => undefined)
  }, [client])

  const openDemo = useCallback(() => {
    openTour('proxy_path')
  }, [openTour])

  const finishTour = useCallback((key: OnboardingTourKey) => {
    void recordTour(client, key, 'completed')
      .then(tours => setView(current => current ? { ...current, tours } : current))
      .catch(() => undefined)
  }, [client])

  const value = useMemo<OnboardingContextValue>(
    () => ({ available: isAdmin && Boolean(view), view, openGuide, openTour, openDemo }),
    [isAdmin, view, openGuide, openTour, openDemo],
  )

  const resumeShown = resumeVisible && !guide && !welcomeOpen && !activeTour && guideTracked(view)
  const nextRequiredKey = firstOpenRequired(view)
  const nextRequiredTitle = nextRequiredKey ? onboardingContent[nextRequiredKey].shortTitle : '可完成初始化'

  return (
    <OnboardingContext.Provider value={value}>
      {children}
      <React.Suspense fallback={null}>
        {welcomeOpen && view && (
          <WelcomeScreen
            onStart={() => { void act('start').catch(() => undefined); openGuide('required') }}
            onTour={key => { setWelcomeOpen(false); void act('start').catch(() => undefined); openTour(key || 'architecture') }}
            onLater={() => { setWelcomeOpen(false); void act('dismiss').catch(() => undefined); setResumeVisible(true) }}
          />
        )}
        {guide && view && (
          <SetupGuide
            view={view}
            client={client}
            initialSection={guide.section}
            initialItem={guide.item}
            act={act}
            refresh={refresh}
            go={go}
            openTour={openTour}
            notify={notify}
            onClose={() => { setGuide(null); if (guideTracked(view)) setResumeVisible(true) }}
          />
        )}
        {activeTour && (
          <TutorialDialog
            tourKey={activeTour.key}
            initialChapter={activeTour.chapter}
            toursStatus={view?.tours}
            onSelectTour={key => openTour(key)}
            onClose={() => setActiveTour(null)}
            onFinished={finishTour}
            onTry={tab => navigate(tab)}
          />
        )}
      </React.Suspense>
      <AnimatePresence>
        {resumeShown && view && (
          <m.div
            key="resume"
            className="onboarding-resume"
            role="complementary"
            aria-label="初始化进度"
            initial={reduced ? { opacity: 0 } : { opacity: 0, y: 14, scale: 0.96 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={reduced ? { opacity: 0 } : { opacity: 0, y: 10, scale: 0.97 }}
            transition={{ type: 'spring', stiffness: 420, damping: 32 }}
          >
            <button type="button" className="onboarding-resume-main" onClick={() => openGuide('required', nextRequiredKey || undefined)}>
              <ListChecks size={16} />
              <span>
                <strong>初始化配置 · {view.required_done}/{view.required_total}</strong>
                <small>下一步：{nextRequiredTitle}</small>
              </span>
              <span className="onboarding-resume-bar" aria-hidden="true">
                <i style={{ transform: `scaleX(${view.required_total ? view.required_done / view.required_total : 0})` }} />
              </span>
            </button>
            <button
              type="button"
              className="ghost icon-button onboarding-resume-close"
              aria-label="本次会话不再显示"
              title="本次会话不再显示"
              onClick={() => { setResumeVisible(false); setSessionFlag(RESUME_HIDDEN_KEY) }}
            >
              <X size={14} />
            </button>
          </m.div>
        )}
      </AnimatePresence>
    </OnboardingContext.Provider>
  )
}

// OnboardingTopbarButton is the dashboard top-bar entry to the guide and tutorials.
export function OnboardingTopbarButton() {
  const { available, view, openGuide } = useOnboarding()
  if (!available) return null
  const pending = guideTracked(view) && (view?.required_done || 0) < (view?.required_total || 0)
  return (
    <button
      type="button"
      className="ghost icon-button onboarding-topbar-button"
      onClick={() => openGuide(guideTracked(view) ? 'required' : 'tutorials')}
      aria-label="初始化与教程"
      title="初始化与教程"
    >
      <ListChecks size={16} />
      {pending && <i className="onboarding-topbar-dot" aria-hidden="true" />}
    </button>
  )
}

// OnboardingDashboardCard summarises progress on the overview page until the
// guide is completed.
export function OnboardingDashboardCard() {
  const { available, view, openGuide } = useOnboarding()
  if (!available || !view || !guideTracked(view)) return null
  const ratio = view.required_total ? view.required_done / view.required_total : 0
  const nextKey = firstOpenRequired(view)
  const nextTitle = nextKey ? onboardingContent[nextKey].title : '所有必要配置已就绪，可完成初始化'
  const itemMap = new Map(view.items.map(item => [item.key, item]))

  return (
    <section className="onboarding-card" aria-label="初始化配置">
      <div className="onboarding-card-copy">
        <div className="onboarding-card-head">
          <strong>完成面板初始化配置</strong>
          <span className="onboarding-head-pill">{view.required_done} / {view.required_total}</span>
        </div>
        <span>下一步：{nextTitle}</span>
        <div className="onboarding-card-phases">
          {requiredPhases.map(phase => {
            const doneCount = phase.keys.filter(key => itemMap.get(key)?.status === 'done').length
            const allDone = doneCount === phase.keys.length
            return (
              <span key={phase.key} className={`onboarding-card-phase${allDone ? ' is-done' : ''}`}>
                {phase.index} {phase.title} · {doneCount}/{phase.keys.length}
              </span>
            )
          })}
        </div>
        <span className="onboarding-card-bar" aria-hidden="true">
          <i style={{ transform: `scaleX(${ratio})` }} />
        </span>
      </div>
      <div className="onboarding-card-actions">
        <button type="button" className="ghost" onClick={() => openGuide('tutorials')}>
          <CirclePlay size={14} />
          交互教程
        </button>
        <button type="button" onClick={() => openGuide('required', nextKey || undefined)}>
          继续配置
          <ArrowRight size={14} />
        </button>
      </div>
    </section>
  )
}
