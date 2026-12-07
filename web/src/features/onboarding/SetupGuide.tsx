import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence, m, useReducedMotion } from 'motion/react'
import {
  Activity, AlertTriangle, ArrowLeft, ArrowRight, Bell, Check, CheckCircle2, ChevronRight, CirclePlay,
  Database, DatabaseBackup, Globe, KeyRound, Layers, Lock, Minus, Network, RefreshCw, Route, Server,
  Shield, ShieldCheck, SlidersHorizontal, Smartphone, Sparkles, X,
} from 'lucide-react'
import { MotionDialogPanel } from '../../components/ui/motion'
import { Select } from '../../components/ui/select'
import { SettingsRow, SettingsSwitchRow } from '../../components/settings/SettingsLayout'
import { StealthTransportSettings, type StealthTransportConfig } from '../../components/settings/StealthTransportSettings'
import {
  bbrQdiscHints, bbrQdiscOptions, cakeBandwidthHint, cakeBandwidthMaxMbit, parseBBRQdisc, type BBRQdisc,
} from '../../components/server/bbr-options'
import {
  firstOpenRequired, itemLiveHint, itemsByLevel, onboardingContent, onboardingTours,
  recommendedGroups, requiredPhases, type OnboardingTarget, type OnboardingTourMeta,
} from './content'
import type { GuideSection } from './OnboardingProvider'
import type {
  OnboardingAction, OnboardingClient, OnboardingItem, OnboardingItemKey,
  OnboardingTourKey, OnboardingView, ReverseProxyDiagnostic,
} from './types'

type GuideProps = {
  view: OnboardingView
  client: OnboardingClient
  initialSection: GuideSection
  initialItem?: OnboardingItemKey
  act: (action: OnboardingAction, item?: OnboardingItemKey) => Promise<OnboardingView>
  refresh: () => Promise<OnboardingView | undefined>
  go: (target: OnboardingTarget) => void
  openTour: (key?: OnboardingTourKey, chapter?: string) => void
  notify: (message: string, tone?: 'success' | 'error') => void
  onClose: () => void
}

const sections: Array<{ key: GuideSection; label: string }> = [
  { key: 'required', label: '初始化流程' },
  { key: 'recommended', label: '安全与运维' },
  { key: 'tutorials', label: '使用教程' },
]

const statusLabel: Record<OnboardingItem['status'], string> = {
  done: '已完成',
  pending: '待完成',
  skipped: '已跳过',
}

const recommendedIcons: Partial<Record<OnboardingItemKey, React.ComponentType<{ size?: number }>>> = {
  two_factor: Lock,
  backup: DatabaseBackup,
  security: Shield,
  dns_credentials: Globe,
  notifications: Bell,
  updates: RefreshCw,
  audit: ShieldCheck,
  retention: Database,
}

export function SetupGuide({
  view,
  client,
  initialSection,
  initialItem,
  act,
  refresh,
  go,
  openTour,
  notify,
  onClose,
}: GuideProps) {
  const reduced = useReducedMotion()
  const [section, setSection] = useState<GuideSection>(initialSection)
  const required = useMemo(() => itemsByLevel(view, 'required'), [view])
  const recommended = useMemo(() => itemsByLevel(view, 'recommended'), [view])
  const [active, setActive] = useState<OnboardingItemKey>(
    () => initialItem || firstOpenRequired(view) || required[0]?.key || 'password',
  )
  const [direction, setDirection] = useState<1 | -1>(1)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [justCompleted, setJustCompleted] = useState(false)
  const tabsRef = useRef<HTMLDivElement>(null)
  const detailStageRef = useRef<HTMLDivElement>(null)
  const [tabPill, setTabPill] = useState<{ left: number; width: number } | null>(null)

  useEffect(() => {
    const stage = detailStageRef.current
    if (stage && typeof stage.scrollTo === 'function') stage.scrollTo({ top: 0 })
  }, [active])

  useLayoutEffect(() => {
    const container = tabsRef.current
    if (!container) return
    const update = () => {
      const activeEl = container.querySelector<HTMLButtonElement>('[aria-selected="true"]')
      if (activeEl && activeEl.offsetWidth > 0) {
        setTabPill({ left: activeEl.offsetLeft, width: activeEl.offsetWidth })
      }
    }
    update()
    if (typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(update)
    observer.observe(container)
    return () => observer.disconnect()
  }, [section, view.required_done, view.required_total])

  const completed = view.state.status === 'completed'
  const requiredRatio = view.required_total ? view.required_done / view.required_total : 0
  const recommendedTotal = view.recommended_total ?? recommended.length
  const recommendedDone = view.recommended_done ?? recommended.filter(item => item.status === 'done').length
  const watchedTours = onboardingTours.filter(tour => view.tours[tour.key] === 'completed').length

  const itemMap = useMemo(() => new Map(view.items.map(item => [item.key, item])), [view.items])
  const activeIndex = Math.max(0, required.findIndex(item => item.key === active))
  const activeItem = required[activeIndex] || required[0]

  const selectStep = (nextKey: OnboardingItemKey) => {
    const nextIdx = required.findIndex(item => item.key === nextKey)
    if (nextIdx >= 0 && nextIdx !== activeIndex) {
      setDirection(nextIdx > activeIndex ? 1 : -1)
    }
    setActive(nextKey)
    setError('')
    setJustCompleted(false)
  }

  const run = async (work: () => Promise<unknown>) => {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await work()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason))
    } finally {
      setBusy(false)
    }
  }

  const advance = (next: OnboardingView) => {
    const open = firstOpenRequired(next)
    if (open) {
      const nextIdx = required.findIndex(item => item.key === open)
      setDirection(nextIdx >= activeIndex ? 1 : -1)
      setActive(open)
    }
  }

  const completeGuide = async () => {
    await run(async () => {
      await act('complete')
      setJustCompleted(true)
    })
  }

  const ringCircumference = 2 * Math.PI * 16

  return (
    <MotionDialogPanel onCancel={onClose} className="onboarding-guide" ariaLabel="初始化与教程">
      <header className="dialog-head onboarding-guide-head">
        <div className="onboarding-head-copy">
          <div className="onboarding-head-title-row">
            <h2>初始化与教程</h2>
            <span className={`onboarding-head-pill${completed ? ' is-done' : ''}`}>
              {completed ? '已完成初始化' : `必要配置 ${view.required_done} / ${view.required_total}`}
            </span>
          </div>
          <p className="muted">
            {completed
              ? '基础初始化已完成。随时可查阅推荐安全配置或观看交互教程。'
              : '按阶段完成安全通信与节点上线；所有进度均由面板实时检测并自动保存。'}
          </p>
        </div>

        <div className="onboarding-head-right">
          <div className="onboarding-progress-ring" aria-hidden="true" title={`初始化进度 ${Math.round(requiredRatio * 100)}%`}>
            <svg viewBox="0 0 40 40">
              <circle className="onboarding-ring-track" cx="20" cy="20" r="16" />
              <m.circle
                className={`onboarding-ring-fill${completed ? ' is-done' : ''}`}
                cx="20"
                cy="20"
                r="16"
                strokeDasharray={ringCircumference}
                initial={false}
                animate={{ strokeDashoffset: ringCircumference * (1 - requiredRatio) }}
                transition={reduced ? { duration: 0.01 } : { type: 'spring', stiffness: 220, damping: 28 }}
              />
            </svg>
            <span>{Math.round(requiredRatio * 100)}%</span>
          </div>
          <button type="button" className="ghost dialog-close icon-button" onClick={onClose} aria-label="关闭" title="关闭"><X size={16} /></button>
        </div>
      </header>

      <div className="onboarding-tabs-bar">
        <div ref={tabsRef} className="onboarding-tabs" role="tablist" aria-label="初始化内容">
          {tabPill && (
            <m.span
              className="onboarding-tab-pill"
              aria-hidden="true"
              initial={false}
              animate={{ x: tabPill.left, width: tabPill.width }}
              transition={reduced ? { duration: 0.01 } : { type: 'spring', stiffness: 460, damping: 36 }}
            />
          )}
          {sections.map(item => {
            const isActive = section === item.key
            const badge = item.key === 'required'
              ? `${view.required_done}/${view.required_total}`
              : item.key === 'recommended'
                ? `${recommendedDone}/${recommendedTotal}`
                : `${watchedTours}/${onboardingTours.length}`
            return (
              <button
                key={item.key}
                type="button"
                role="tab"
                aria-selected={isActive}
                className={`${isActive ? 'is-active' : ''}${isActive && !tabPill ? ' is-fallback' : ''}`}
                onClick={() => { setSection(item.key); setJustCompleted(false) }}
              >
                <span className="onboarding-tab-text">{item.label}</span>
                <small>{badge}</small>
              </button>
            )
          })}
        </div>
      </div>

      <div className="onboarding-guide-body">
        <AnimatePresence mode="wait" initial={false}>
          {section === 'required' && justCompleted && (
            <m.div
              key="celebration"
              className="onboarding-celebration"
              initial={reduced ? { opacity: 0 } : { opacity: 0, scale: 0.96, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ type: 'spring', stiffness: 380, damping: 28 }}
            >
              <span className="onboarding-celebration-mark" aria-hidden="true">
                <svg viewBox="0 0 24 24">
                  <m.path
                    d="M5 12.5l4.5 4.5L19 7.5"
                    initial={reduced ? false : { pathLength: 0 }}
                    animate={{ pathLength: 1 }}
                    transition={{ duration: 0.5, delay: 0.12 }}
                  />
                </svg>
              </span>
              <h3>面板初始化已完成</h3>
              <p>基础通信与上线流程已全部处理完毕。建议继续完善「安全与运维」中的两步验证与定时备份，或观看进阶交互教程。</p>
              <div className="onboarding-celebration-actions">
                <button type="button" onClick={() => { setJustCompleted(false); setSection('recommended') }}>
                  查看安全与运维
                  <ChevronRight size={15} />
                </button>
                <button type="button" className="ghost" onClick={() => { setJustCompleted(false); setSection('tutorials') }}>
                  <CirclePlay size={15} />
                  浏览交互教程
                </button>
                <button type="button" className="ghost" onClick={onClose}>返回总览</button>
              </div>
            </m.div>
          )}

          {section === 'required' && !justCompleted && activeItem && (
            <m.div
              key="section-required"
              className="onboarding-required"
              initial={reduced ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? undefined : { opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            >
              <nav className="onboarding-rail" aria-label="必要配置步骤">
                {requiredPhases.map(phase => {
                  const phaseItems = phase.keys
                    .map(key => itemMap.get(key))
                    .filter((entry): entry is OnboardingItem => Boolean(entry))
                  const phaseDone = phaseItems.filter(entry => entry.status === 'done').length
                  return (
                    <div key={phase.key} className="onboarding-phase-group">
                      <div className="onboarding-phase-head">
                        <span className="onboarding-phase-index">{phase.index}</span>
                        <strong>{phase.title}</strong>
                        <small>{phaseDone}/{phaseItems.length}</small>
                      </div>
                      <ol className="onboarding-steps">
                        {phaseItems.map(item => {
                          const globalIndex = required.findIndex(entry => entry.key === item.key)
                          const isCurrent = active === item.key
                          const content = onboardingContent[item.key]
                          return (
                            <li key={item.key}>
                              <button
                                type="button"
                                className={`onboarding-step is-${item.status}${isCurrent ? ' is-active' : ''}`}
                                aria-current={isCurrent ? 'step' : undefined}
                                onClick={() => selectStep(item.key)}
                              >
                                {isCurrent && (
                                  <m.span
                                    className="onboarding-step-bg"
                                    initial={reduced ? false : { opacity: 0, scale: 0.98 }}
                                    animate={{ opacity: 1, scale: 1 }}
                                    transition={{ type: 'spring', stiffness: 500, damping: 36 }}
                                  />
                                )}
                                <span className="onboarding-step-index">
                                  {item.status === 'done'
                                    ? <Check size={12} />
                                    : item.status === 'skipped'
                                      ? <Minus size={12} />
                                      : globalIndex + 1}
                                </span>
                                <span className="onboarding-step-copy">
                                  <strong>{content.shortTitle}</strong>
                                  <small>{itemLiveHint(item, view)}</small>
                                </span>
                              </button>
                            </li>
                          )
                        })}
                      </ol>
                    </div>
                  )
                })}
              </nav>

              <div ref={detailStageRef} className="onboarding-detail-stage">
                <AnimatePresence mode="wait" initial={false}>
                  <StepDetail
                    key={activeItem.key}
                    item={activeItem}
                    stepIndex={activeIndex}
                    totalSteps={required.length}
                    direction={direction}
                    view={view}
                    itemMap={itemMap}
                    client={client}
                    busy={busy}
                    error={error}
                    run={run}
                    act={act}
                    refresh={refresh}
                    go={go}
                    openTour={openTour}
                    notify={notify}
                    onAdvance={advance}
                    onSelectStep={selectStep}
                    onPrev={activeIndex > 0 ? () => selectStep(required[activeIndex - 1].key) : undefined}
                    onNext={activeIndex < required.length - 1 ? () => selectStep(required[activeIndex + 1].key) : undefined}
                  />
                </AnimatePresence>
              </div>
            </m.div>
          )}

          {section === 'recommended' && (
            <m.div
              key="section-recommended"
              className="onboarding-recommended"
              initial={reduced ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? undefined : { opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            >
              <div className="onboarding-rec-summary">
                <div>
                  <strong>生产环境推荐加固项</strong>
                  <span>这些项目不会阻塞初始化完成，但对长期稳定运行与数据安全至关重要。</span>
                </div>
                <div className="onboarding-rec-meter">
                  <strong>{recommendedDone} / {recommendedTotal}</strong>
                  <span className="onboarding-card-bar" aria-hidden="true">
                    <i style={{ transform: `scaleX(${recommendedTotal ? recommendedDone / recommendedTotal : 0})` }} />
                  </span>
                </div>
              </div>

              {recommendedGroups.map(group => {
                const groupItems = group.keys
                  .map(key => itemMap.get(key))
                  .filter((entry): entry is OnboardingItem => Boolean(entry))
                return (
                  <section key={group.key} className="onboarding-rec-group">
                    <header className="onboarding-rec-group-head">
                      <h3>{group.title}</h3>
                      <p>{group.subtitle}</p>
                    </header>
                    <ul className="onboarding-checklist" aria-label={group.title}>
                      {groupItems.map(item => {
                        const content = onboardingContent[item.key]
                        const Icon = recommendedIcons[item.key] || Shield
                        return (
                          <li key={item.key} className={`is-${item.status}`}>
                            <span className="onboarding-check-mark" aria-hidden="true">
                              {item.status === 'done'
                                ? <Check size={13} />
                                : item.status === 'skipped'
                                  ? <Minus size={13} />
                                  : <Icon size={13} />}
                            </span>
                            <div className="onboarding-check-copy">
                              <div className="onboarding-check-title-row">
                                <strong>{content.title}</strong>
                                <span className={`onboarding-status is-${item.status}`}>{statusLabel[item.status]}</span>
                              </div>
                              <span className="onboarding-live-chip">{itemLiveHint(item, view)}</span>
                              <small>{content.description}</small>
                            </div>
                            <div className="onboarding-check-actions">
                              {content.target && (
                                <button type="button" className="ghost" onClick={() => go(content.target!)}>
                                  {content.targetLabel}
                                  <ChevronRight size={14} />
                                </button>
                              )}
                              {content.tour && (
                                <button type="button" className="ghost" onClick={() => openTour(content.tour!.key, content.tour!.chapter)}>
                                  <CirclePlay size={14} />
                                  {content.tour.label}
                                </button>
                              )}
                              {item.status === 'pending' && content.confirmLabel && (
                                <button type="button" className="ghost" disabled={busy} onClick={() => void run(() => act('confirm', item.key))}>
                                  {content.confirmLabel}
                                </button>
                              )}
                              {item.status === 'pending' && (
                                <button type="button" className="ghost" disabled={busy} onClick={() => void run(() => act('skip', item.key))}>
                                  暂不配置
                                </button>
                              )}
                              {item.status === 'skipped' && (
                                <button type="button" className="ghost" disabled={busy} onClick={() => void run(() => act('unskip', item.key))}>
                                  撤销跳过
                                </button>
                              )}
                            </div>
                          </li>
                        )
                      })}
                    </ul>
                  </section>
                )
              })}
            </m.div>
          )}

          {section === 'tutorials' && (
            <m.div
              key="section-tutorials"
              className="onboarding-tutorials-wrap"
              initial={reduced ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? undefined : { opacity: 0, y: -4 }}
              transition={{ duration: 0.18, ease: [0.22, 1, 0.36, 1] }}
            >
              <div className="onboarding-tutorials-head">
                <div>
                  <strong>交互式动画教程</strong>
                  <span>精选 4 篇核心可视化演示，覆盖系统架构、代理拓扑、套餐订阅与进阶运维选型。支持 0.75×–1.5× 倍速与快捷键控制。</span>
                </div>
                <span className="onboarding-head-pill">已完成 {watchedTours} / {onboardingTours.length}</span>
              </div>

              <div className="onboarding-tutorials-grid">
                {onboardingTours.map((tour, index) => {
                  const status = view.tours[tour.key]
                  return (
                    <m.article
                      key={tour.key}
                      className={`onboarding-tutorial-card is-${tour.accent}${status === 'completed' ? ' is-done' : ''}`}
                      initial={reduced ? false : { opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ delay: reduced ? 0 : index * 0.05, duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
                      whileHover={reduced ? undefined : { y: -2 }}
                    >
                      <TourPreviewGraphic tour={tour} index={index + 1} status={status} />
                      <div className="onboarding-tutorial-body">
                        <div className="onboarding-tutorial-meta">
                          <span>{tour.subtitle}</span>
                          <small>{tour.chaptersCount} 章 · {tour.duration}</small>
                        </div>
                        <h3>{tour.title}</h3>
                        <p>{tour.summary}</p>
                        <div className="onboarding-tutorial-topics">
                          {tour.topics.map(topic => <span key={topic}>{topic}</span>)}
                        </div>
                        <div className="onboarding-tutorial-foot">
                          <span className={`onboarding-status${status === 'completed' ? ' is-done' : ''}`}>
                            {status === 'completed' ? '已看完' : status === 'started' ? '未看完' : '未观看'}
                          </span>
                          <button type="button" onClick={() => openTour(tour.key)}>
                            <CirclePlay size={14} />
                            {status === 'completed' ? '重新观看' : status === 'started' ? '继续观看' : '开始观看'}
                          </button>
                        </div>
                      </div>
                    </m.article>
                  )
                })}
              </div>
            </m.div>
          )}
        </AnimatePresence>
      </div>

      <footer className="dialog-actions onboarding-guide-foot">
        {error && section !== 'required' && <span className="onboarding-error" role="alert">{error}</span>}
        <span className="muted">
          {completed
            ? `初始化完成于 ${formatDate(view.state.completed_at)}`
            : view.can_complete
              ? '全部必要配置均已处理，可以完成初始化。'
              : '完成或跳过全部必要配置后，即可完成初始化。'}
        </span>
        <div className="onboarding-guide-foot-actions">
          {completed && (
            <button type="button" className="ghost" disabled={busy} onClick={() => void run(async () => { await act('reopen'); setJustCompleted(false) })}>
              重新展开引导
            </button>
          )}
          {!completed && (
            <button type="button" disabled={!view.can_complete || busy} onClick={() => void completeGuide()}>
              <CheckCircle2 size={15} />
              完成初始化
            </button>
          )}
        </div>
      </footer>
    </MotionDialogPanel>
  )
}

function TourPreviewGraphic({ tour, index, status }: { tour: OnboardingTourMeta; index: number; status?: 'started' | 'completed' }) {
  return (
    <div className={`onboarding-tour-preview is-${tour.accent}`} aria-hidden="true">
      <span className="onboarding-tour-index">0{index}</span>
      {status === 'completed' && <span className="onboarding-tour-done"><Check size={12} /></span>}
      {tour.key === 'architecture' && (
        <svg viewBox="0 0 280 96" className="onboarding-tour-svg">
          <rect x="96" y="10" width="88" height="24" rx="6" className="svg-box-accent" />
          <line x1="140" y1="34" x2="140" y2="56" className="svg-dash" />
          <rect x="20" y="58" width="66" height="26" rx="6" className="svg-box" />
          <rect x="107" y="58" width="66" height="26" rx="6" className="svg-box-strong" />
          <rect x="194" y="58" width="66" height="26" rx="6" className="svg-box" />
          <line x1="86" y1="71" x2="107" y2="71" className="svg-solid" />
          <line x1="173" y1="71" x2="194" y2="71" className="svg-solid" />
        </svg>
      )}
      {tour.key === 'proxy_path' && (
        <svg viewBox="0 0 280 96" className="onboarding-tour-svg">
          <rect x="24" y="34" width="56" height="28" rx="6" className="svg-box-accent" />
          <rect x="108" y="14" width="64" height="26" rx="6" className="svg-box-strong" />
          <rect x="108" y="56" width="64" height="26" rx="6" className="svg-box" />
          <rect x="200" y="34" width="56" height="28" rx="6" className="svg-box-accent" />
          <path d="M80 48 C94 48 94 27 108 27" className="svg-solid" />
          <path d="M80 48 C94 48 94 69 108 69" className="svg-dash" />
          <path d="M172 27 C186 27 186 48 200 48" className="svg-solid" />
          <path d="M172 69 C186 69 186 48 200 48" className="svg-solid" />
        </svg>
      )}
      {tour.key === 'access_subscription' && (
        <svg viewBox="0 0 280 96" className="onboarding-tour-svg">
          <rect x="18" y="34" width="58" height="28" rx="6" className="svg-box" />
          <rect x="106" y="28" width="68" height="40" rx="8" className="svg-box-accent" />
          <rect x="204" y="16" width="58" height="24" rx="6" className="svg-box-strong" />
          <rect x="204" y="56" width="58" height="24" rx="6" className="svg-box-strong" />
          <line x1="76" y1="48" x2="106" y2="48" className="svg-solid" />
          <path d="M174 44 C188 44 188 28 204 28" className="svg-solid" />
          <path d="M174 52 C188 52 188 68 204 68" className="svg-solid" />
        </svg>
      )}
      {tour.key === 'network_ops' && (
        <svg viewBox="0 0 280 96" className="onboarding-tour-svg">
          <rect x="18" y="18" width="72" height="60" rx="8" className="svg-box" />
          <rect x="104" y="18" width="72" height="60" rx="8" className="svg-box-accent" />
          <rect x="190" y="18" width="72" height="60" rx="8" className="svg-box-strong" />
          <line x1="30" y1="36" x2="78" y2="36" className="svg-dash" />
          <line x1="116" y1="36" x2="164" y2="36" className="svg-solid" />
          <line x1="202" y1="36" x2="250" y2="36" className="svg-dash" />
          <circle cx="54" cy="58" r="8" className="svg-box" />
          <circle cx="140" cy="58" r="8" className="svg-box-accent" />
          <circle cx="226" cy="58" r="8" className="svg-box-strong" />
        </svg>
      )}
    </div>
  )
}

function formatDate(value?: string) {
  if (!value) return ''
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString('zh-CN', { hour12: false })
}

type DetailProps = {
  item: OnboardingItem
  stepIndex: number
  totalSteps: number
  direction: 1 | -1
  view: OnboardingView
  itemMap: Map<OnboardingItemKey, OnboardingItem>
  client: OnboardingClient
  busy: boolean
  error: string
  run: (work: () => Promise<unknown>) => Promise<void>
  act: GuideProps['act']
  refresh: GuideProps['refresh']
  go: GuideProps['go']
  openTour: GuideProps['openTour']
  notify: GuideProps['notify']
  onAdvance: (next: OnboardingView) => void
  onSelectStep: (key: OnboardingItemKey) => void
  onPrev?: () => void
  onNext?: () => void
}

function StepDetail(props: DetailProps) {
  const {
    item, stepIndex, totalSteps, direction, itemMap, busy, error,
    run, act, go, openTour, onAdvance, onSelectStep, onPrev, onNext,
  } = props
  const reduced = useReducedMotion()
  const content = onboardingContent[item.key]
  const skippable = content.skippable !== false
  const phase = requiredPhases.find(entry => entry.key === content.phase)
  const missingPrereqs = (content.prerequisites || []).filter(key => itemMap.get(key)?.status !== 'done')

  return (
    <m.section
      className="onboarding-detail"
      aria-labelledby={`onboarding-${item.key}`}
      initial={reduced ? false : { opacity: 0, x: direction * 12 }}
      animate={{ opacity: 1, x: 0 }}
      exit={reduced ? undefined : { opacity: 0, x: direction * -10, transition: { duration: 0.12 } }}
      transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
    >
      <div className="onboarding-detail-top">
        <span className="onboarding-detail-phase">
          {phase ? `阶段 ${phase.index} · ${phase.title}` : '初始化'} · 第 {stepIndex + 1} / {totalSteps} 步
        </span>
        <div className="onboarding-detail-nav">
          <button type="button" className="ghost icon-button" disabled={!onPrev} onClick={onPrev} aria-label="上一步" title="上一步"><ArrowLeft size={14} /></button>
          <button type="button" className="ghost icon-button" disabled={!onNext} onClick={onNext} aria-label="下一步" title="下一步"><ArrowRight size={14} /></button>
        </div>
      </div>

      <div className="onboarding-detail-head">
        <h3 id={`onboarding-${item.key}`}>{content.title}</h3>
        <span className={`onboarding-status is-${item.status}`}>{statusLabel[item.status]}</span>
      </div>

      <p className="onboarding-detail-text">{content.description}</p>
      {content.why && (
        <div className="onboarding-why">
          <Sparkles size={14} aria-hidden="true" />
          <span>{content.why}</span>
        </div>
      )}

      {missingPrereqs.length > 0 && (
        <div className="onboarding-warning" role="status">
          <AlertTriangle size={15} />
          <div className="onboarding-prereq-copy">
            <span>建议先完成前置步骤：</span>
            <div className="onboarding-prereq-chips">
              {missingPrereqs.map(key => (
                <button key={key} type="button" className="ghost onboarding-prereq-jump" onClick={() => onSelectStep(key)}>
                  {onboardingContent[key].shortTitle}
                  <ChevronRight size={12} />
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {item.key === 'password' && <PasswordStep {...props} />}
      {item.key === 'controller_url' && <ControllerURLStep {...props} />}
      {item.key === 'agent_link' && <AgentLinkStep {...props} />}
      {item.key === 'node_defaults' && <NodeDefaultsStep {...props} />}
      {item.key === 'server' && <ServerStep item={item} />}
      {item.key === 'entry' && <EntryStep item={item} />}
      {item.key === 'access' && <AccessStep item={item} />}
      {item.key === 'subscription' && <SubscriptionStep />}

      {error && <p className="onboarding-error" role="alert">{error}</p>}

      <div className="onboarding-detail-actions">
        {content.target && !['password', 'node_defaults', 'controller_url', 'agent_link'].includes(item.key) && (
          <button type="button" onClick={() => go(content.target!)}>
            {content.targetLabel}
            <ChevronRight size={14} />
          </button>
        )}
        {content.secondaryTarget && (
          <button type="button" className="ghost" onClick={() => go(content.secondaryTarget!)}>
            {content.secondaryTargetLabel}
            <ChevronRight size={14} />
          </button>
        )}
        {content.tour && (
          <button type="button" className="ghost" onClick={() => openTour(content.tour!.key, content.tour!.chapter)}>
            <CirclePlay size={14} />
            {content.tour.label}
          </button>
        )}
        {item.key === 'subscription' && item.status !== 'done' && (
          <button type="button" className="ghost" disabled={busy} onClick={() => void run(async () => onAdvance(await act('confirm', item.key)))}>
            <Check size={14} />
            {content.confirmLabel}
          </button>
        )}
        {skippable && item.status === 'pending' && (
          <button type="button" className="ghost onboarding-skip" disabled={busy} onClick={() => void run(async () => onAdvance(await act('skip', item.key)))}>
            跳过此项
          </button>
        )}
        {item.status === 'skipped' && (
          <button type="button" className="ghost onboarding-skip" disabled={busy} onClick={() => void run(() => act('unskip', item.key))}>
            撤销跳过
          </button>
        )}
      </div>
    </m.section>
  )
}

function PasswordStep({ item, view, client, busy, run }: DetailProps) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [changed, setChanged] = useState(false)
  if (changed) {
    return (
      <div className="onboarding-notice" role="status">
        <strong>密码已更新</strong>
        <span>当前会话已失效，请使用新密码重新登录。初始化进度已自动保存，登录后将继续。</span>
        <button type="button" onClick={() => window.location.reload()}>重新登录</button>
      </div>
    )
  }
  if (item.status === 'done') {
    return (
      <p className="onboarding-fact">
        {view.bootstrap_admin ? '初始密码已更换。' : '当前账号不是首个管理员账号，无需更换初始密码。'}
      </p>
    )
  }
  const lengthOk = next.length >= 8
  const matchOk = confirm !== '' && confirm === next
  const mismatch = confirm !== '' && confirm !== next
  const tooShort = next !== '' && next.length < 8
  const ready = current !== '' && lengthOk && matchOk
  return (
    <form
      className="onboarding-form"
      onSubmit={event => {
        event.preventDefault()
        if (ready) {
          void run(async () => {
            await client.request('/auth/password', {
              method: 'POST',
              body: JSON.stringify({ current_password: current, new_password: next }),
            })
            setChanged(true)
          })
        }
      }}
    >
      <label><span>当前密码</span><input type="password" autoComplete="current-password" value={current} onChange={event => setCurrent(event.target.value)} /></label>
      <label><span>新密码</span><input type="password" autoComplete="new-password" value={next} onChange={event => setNext(event.target.value)} aria-invalid={tooShort} /></label>
      <label><span>确认新密码</span><input type="password" autoComplete="new-password" value={confirm} onChange={event => setConfirm(event.target.value)} aria-invalid={mismatch} /></label>
      <div className="onboarding-password-rules">
        <span className={lengthOk ? 'is-ok' : ''}><Check size={12} />至少 8 个字符</span>
        <span className={matchOk ? 'is-ok' : ''}><Check size={12} />两次输入一致</span>
      </div>
      {(tooShort || mismatch) && <small className="onboarding-error">{tooShort ? '新密码至少需要 8 个字符。' : '两次输入的新密码不一致。'}</small>}
      <div><button type="submit" disabled={!ready || busy}>{busy ? '正在保存…' : '更新密码'}</button></div>
    </form>
  )
}

function suggestedControllerURL() {
  try {
    const baseHref = document.querySelector('base')?.getAttribute('href')
    const basePath = baseHref
      ? new URL(baseHref, window.location.origin).pathname.replace(/\/+$/, '')
      : ''
    return `${window.location.origin}${basePath}`
  } catch {
    return window.location.origin
  }
}

function isLocalHost(value: string) {
  try {
    const host = new URL(value).hostname
    return host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host.endsWith('.localhost')
  } catch {
    return false
  }
}

function ControllerURLStep({ item, client, busy, run, refresh, go, onAdvance }: DetailProps) {
  const saved = String(item.detail?.url || '')
  const rp = (item.detail?.reverse_proxy || null) as ReverseProxyDiagnostic | null
  const currentOrigin = suggestedControllerURL()
  const [value, setValue] = useState(saved || currentOrigin)
  const trimmed = value.trim()
  const insecure = trimmed.toLowerCase().startsWith('http://') && !isLocalHost(trimmed)

  const rpState = useMemo(() => {
    if (!rp) return null
    if (rp.direct_tls) return { label: '直连 HTTPS', tone: 'ok', hint: '当前连接直接通过 TLS 访问主控。' }
    if (rp.peer_trusted && rp.https) return { label: '反向代理已受信', tone: 'ok', hint: `上游 ${rp.peer_ip || '本机'} 已受信，客户端 IP ${rp.client_ip || '已识别'}。` }
    if (rp.peer_trusted) return { label: '缺少 HTTPS 转发头', tone: 'warning', hint: '反向代理已受信，但未检测到 X-Forwarded-Proto: https。' }
    if (rp.forwarded_for_present || rp.forwarded_real_ip_present || rp.forwarded_proto) {
      return {
        label: '上游代理未受信',
        tone: 'danger',
        hint: `检测到反向代理转发头（上游 ${rp.peer_ip || '未知'}），建议前往「访问设置」将该代理加入受信列表。`,
      }
    }
    return { label: '未检测到反向代理', tone: 'neutral', hint: '如生产环境套了 Nginx/Caddy/CF 反代，请确保反代正确传递 X-Forwarded-Proto。' }
  }, [rp])

  return (
    <form
      className="onboarding-form"
      onSubmit={event => {
        event.preventDefault()
        void run(async () => {
          await client.request('/settings', { method: 'POST', body: JSON.stringify({ controller_url: trimmed }) })
          const next = await refresh()
          if (next) onAdvance(next)
        })
      }}
    >
      <label>
        <span>面板公开地址</span>
        <div className="onboarding-input-row">
          <input
            type="url"
            inputMode="url"
            value={value}
            onChange={event => setValue(event.target.value)}
            placeholder="https://panel.example.com"
            spellCheck={false}
          />
          {trimmed !== currentOrigin && (
            <button type="button" className="ghost" onClick={() => setValue(currentOrigin)}>使用当前地址</button>
          )}
        </div>
      </label>

      {insecure && (
        <p className="onboarding-warning">
          <AlertTriangle size={15} />
          正式版本仅接受 HTTPS 地址。请先通过反向代理为面板启用 HTTPS，再填写对应的 https:// 地址。
        </p>
      )}

      {rpState && (
        <div className={`onboarding-diag-card is-${rpState.tone}`}>
          <div className="onboarding-diag-head">
            <strong>连接环境诊断</strong>
            <span className={`onboarding-status is-${rpState.tone === 'ok' ? 'done' : rpState.tone}`}>{rpState.label}</span>
          </div>
          <span>{rpState.hint}</span>
          {(rpState.tone === 'danger' || rpState.tone === 'warning') && (
            <div>
              <button type="button" className="ghost" onClick={() => go({ tab: 'settings', category: 'panel', section: 'access' })}>
                前往配置受信反向代理
                <ChevronRight size={14} />
              </button>
            </div>
          )}
        </div>
      )}

      {saved && <small className="muted">当前已保存：{saved}</small>}
      <div><button type="submit" disabled={!trimmed || busy || trimmed === saved}>{busy ? '正在保存…' : '保存地址'}</button></div>
    </form>
  )
}

function AgentLinkStep({ item, view, client, refresh, notify, onAdvance }: DetailProps) {
  const current = (item.detail || {}) as Partial<StealthTransportConfig> & { active?: boolean; error?: string; source?: string }
  const configured = Boolean(current.enabled || current.public_address)
  const panelURL = String(view.items.find(entry => entry.key === 'controller_url')?.detail?.url || '')
  let suggestedHost = ''
  try { suggestedHost = panelURL ? new URL(panelURL).host.replace(/:\d+$/, '') : '' } catch { suggestedHost = '' }
  const value = configured || !suggestedHost ? current : { ...current, enabled: true, public_address: `${suggestedHost}:24443`, source: undefined }
  return (
    <>
      <div className="onboarding-mini-flow" aria-hidden="true">
        <span><Server size={14} />主控 TCP :24443</span>
        <i>⇄</i>
        <span><ShieldCheck size={14} />SHA-256 证书指纹</span>
        <i>⇄</i>
        <span><Network size={14} />节点 Agent</span>
      </div>
      <div className="onboarding-embedded-settings">
        <StealthTransportSettings
          value={value}
          defaultOpen
          notify={notify}
          onSave={async config => {
            await client.request('/settings', { method: 'POST', body: JSON.stringify({ stealth_transport: config }) })
            const next = await refresh()
            if (next) onAdvance(next)
          }}
        />
      </div>
    </>
  )
}

function parseCakeBandwidthInput(value: unknown): string {
  const mbit = Number(value)
  return Number.isInteger(mbit) && mbit > 0 ? String(mbit) : ''
}

function NodeDefaultsStep({ item, client, busy, run, act, onAdvance }: DetailProps) {
  const reduced = useReducedMotion()
  const [settings, setSettings] = useState<Record<string, any> | null>(null)
  const [qdisc, setQdisc] = useState<BBRQdisc>('fq')
  const [cakeBandwidth, setCakeBandwidth] = useState('')
  const [tcpTuning, setTCPTuning] = useState(true)
  const [mtuMode, setMTUMode] = useState('detect')
  const [timeMode, setTimeMode] = useState('auto')

  useEffect(() => {
    let active = true
    void client.request('/settings').then((result: any) => {
      if (!active) return
      const values = result?.settings || {}
      setSettings(values)
      setQdisc(parseBBRQdisc(values.server_default_bbr_qdisc))
      setCakeBandwidth(parseCakeBandwidthInput(values.server_default_bbr_cake_bandwidth_mbit))
      setTCPTuning(String(values.server_default_tcp_tuning_enabled ?? 'true') === 'true')
      setMTUMode(String(values.server_default_mtu_mode || 'detect'))
      setTimeMode(String(values.server_default_time_correction_mode || 'auto'))
    }).catch(() => setSettings({}))
    return () => { active = false }
  }, [client])

  const cakeBandwidthValue = qdisc === 'cake' && cakeBandwidth.trim() !== '' ? Number(cakeBandwidth) : 0
  const cakeInvalid = qdisc === 'cake' && cakeBandwidth.trim() !== '' && (
    !Number.isInteger(cakeBandwidthValue) || cakeBandwidthValue < 0 || cakeBandwidthValue > cakeBandwidthMaxMbit
  )

  const changed = useMemo(() => {
    if (settings === null) return false
    const origQdisc = parseBBRQdisc(settings.server_default_bbr_qdisc)
    const origCake = origQdisc === 'cake' ? Number(settings.server_default_bbr_cake_bandwidth_mbit || 0) : 0
    return (
      origQdisc !== qdisc ||
      (qdisc === 'cake' && origCake !== cakeBandwidthValue) ||
      (String(settings.server_default_tcp_tuning_enabled ?? 'true') === 'true') !== tcpTuning ||
      String(settings.server_default_mtu_mode || 'detect') !== mtuMode ||
      String(settings.server_default_time_correction_mode || 'auto') !== timeMode
    )
  }, [settings, qdisc, cakeBandwidthValue, tcpTuning, mtuMode, timeMode])

  if (!settings) return <p className="onboarding-fact">正在读取当前节点默认参数…</p>

  const payload = {
    server_default_bbr_qdisc: qdisc,
    server_default_bbr_cake_bandwidth_mbit: qdisc === 'cake' ? cakeBandwidthValue : 0,
    server_default_tcp_tuning_enabled: tcpTuning,
    server_default_mtu_mode: mtuMode,
    server_default_time_correction_mode: timeMode,
  }

  return (
    <div className="onboarding-form">
      <div className="onboarding-defaults-group">
        <div className="onboarding-defaults-label">
          <SlidersHorizontal size={13} />
          <strong>首次安装写入内核（签发命令时锁定）</strong>
        </div>
        <SettingsRow label="拥塞控制" description={bbrQdiscHints[qdisc]}>
          <Select aria-label="拥塞控制" value={qdisc} onChange={event => setQdisc(parseBBRQdisc(event.target.value))}>
            {bbrQdiscOptions.map(option => (
              <option key={option.value} value={option.value}>
                {option.value === 'fq' ? `${option.label}（默认）` : option.label}
              </option>
            ))}
          </Select>
        </SettingsRow>
        <AnimatePresence initial={false}>
          {qdisc === 'cake' && (
            <m.div
              key="cake-bw"
              initial={reduced ? { opacity: 0 } : { opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={reduced ? { opacity: 0 } : { opacity: 0, height: 0 }}
              transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
              style={{ overflow: 'hidden' }}
            >
              <SettingsRow label="CAKE 出站带宽（Mbit/s）" description={cakeBandwidthHint}>
                <input
                  type="number"
                  min={0}
                  max={cakeBandwidthMaxMbit}
                  step={1}
                  placeholder="留空不限速"
                  aria-label="CAKE 出站带宽"
                  aria-invalid={cakeInvalid}
                  value={cakeBandwidth}
                  onChange={event => setCakeBandwidth(event.target.value)}
                />
              </SettingsRow>
              {cakeInvalid && <small className="onboarding-error">带宽需为 0 至 {cakeBandwidthMaxMbit} 的整数。</small>}
            </m.div>
          )}
        </AnimatePresence>
        <SettingsSwitchRow
          label="TCP 调优"
          description="写入固定的 TCP/UDP 缓冲区与转发参数，当前内核或容器不支持的项会自动跳过。"
          checked={tcpTuning}
          onChange={setTCPTuning}
          ariaLabel="TCP 调优"
        />
      </div>

      <div className="onboarding-defaults-group">
        <div className="onboarding-defaults-label">
          <Activity size={13} />
          <strong>Agent 运行期默认策略</strong>
        </div>
        <SettingsRow label="默认 MTU 模式" description="新服务器默认的路径 MTU 探测与应用策略。">
          <Select aria-label="默认 MTU 模式" variant="segmented" value={mtuMode} onChange={event => setMTUMode(event.target.value)}>
            <option value="disabled">已禁用</option>
            <option value="detect">仅检测</option>
            <option value="apply">检测并应用</option>
          </Select>
        </SettingsRow>
        <SettingsRow label="时间校准" description="Agent 运行期间检查与校准时间偏移的方式（Linux 宿主机安装时还会自动启用系统校时）。">
          <Select aria-label="时间校准" variant="segmented" value={timeMode} onChange={event => setTimeMode(event.target.value)}>
            <option value="off">关闭</option>
            <option value="auto">自动</option>
            <option value="ntp">逻辑校时</option>
          </Select>
        </SettingsRow>
      </div>

      {item.status !== 'done' && (
        <div>
          <button
            type="button"
            disabled={busy || cakeInvalid}
            onClick={() => void run(async () => {
              if (changed) await client.request('/settings', { method: 'POST', body: JSON.stringify(payload) })
              onAdvance(await act('confirm', 'node_defaults'))
            })}
          >
            {busy ? '正在保存…' : changed ? '保存并确认' : '确认使用当前值'}
          </button>
        </div>
      )}
      {item.status === 'done' && changed && (
        <div>
          <button
            type="button"
            disabled={busy || cakeInvalid}
            onClick={() => void run(async () => {
              await client.request('/settings', { method: 'POST', body: JSON.stringify(payload) })
              setSettings({
                ...settings,
                server_default_bbr_qdisc: qdisc,
                server_default_bbr_cake_bandwidth_mbit: payload.server_default_bbr_cake_bandwidth_mbit,
                server_default_tcp_tuning_enabled: String(tcpTuning),
                server_default_mtu_mode: mtuMode,
                server_default_time_correction_mode: timeMode,
              })
            })}
          >
            {busy ? '正在保存…' : '保存修改'}
          </button>
        </div>
      )}
    </div>
  )
}

function ServerStep({ item }: { item: OnboardingItem }) {
  const servers = Number(item.detail?.servers || 0)
  const online = Number(item.detail?.online || 0)
  return (
    <div className="onboarding-visual-block">
      <div className="onboarding-stats-row">
        <div className="onboarding-stat-tile"><span>已添加服务器</span><strong>{servers}</strong></div>
        <div className={`onboarding-stat-tile${online > 0 ? ' is-done' : ''}`}><span>在线服务器</span><strong>{online}</strong></div>
      </div>
      <div className="onboarding-mini-flow">
        <span>1. 添加服务器</span>
        <i>→</i>
        <span>2. 复制安装命令</span>
        <i>→</i>
        <span>3. root 执行</span>
        <i>→</i>
        <span>4. 自动上线</span>
      </div>
    </div>
  )
}

function EntryStep({ item }: { item: OnboardingItem }) {
  const inbounds = Number(item.detail?.inbounds || 0)
  const paths = Number(item.detail?.proxy_paths || 0)
  return (
    <div className="onboarding-visual-block">
      <div className="onboarding-stats-row">
        <div className={`onboarding-stat-tile${inbounds > 0 ? ' is-done' : ''}`}><span>已启用入口</span><strong>{inbounds}</strong></div>
        <div className="onboarding-stat-tile"><span>已启用代理路径</span><strong>{paths}</strong></div>
      </div>
      <div className="onboarding-compare-grid">
        <div className="onboarding-compare-card">
          <strong>新手快速起步（免域名 / 免证书）</strong>
          <span>推荐使用 <b>VLESS Reality</b>、Shadowsocks 或 Mieru，在画布右键「入口节点」即可立即启用。</span>
        </div>
        <div className="onboarding-compare-card">
          <strong>需要 TLS 证书的协议</strong>
          <span><b>AnyTLS</b>、<b>Hysteria2</b> 等需要绑定证书，可在添加 DNS 凭据后通过 DNS-01 自动签发。</span>
        </div>
      </div>
    </div>
  )
}

function AccessStep({ item }: { item: OnboardingItem }) {
  const plans = Number(item.detail?.plans || 0)
  const bindings = Number(item.detail?.bindings || 0)
  const users = Number(item.detail?.users || 0)
  return (
    <div className="onboarding-visual-block">
      <div className="onboarding-stats-row is-three">
        <div className={`onboarding-stat-tile${plans > 0 ? ' is-done' : ''}`}><span>含节点套餐</span><strong>{plans}</strong></div>
        <div className={`onboarding-stat-tile${bindings > 0 ? ' is-done' : ''}`}><span>有效用户分配</span><strong>{bindings}</strong></div>
        <div className="onboarding-stat-tile"><span>面板账号数</span><strong>{users}</strong></div>
      </div>
      <div className="onboarding-mini-flow">
        <span><Route size={13} />入口 / 路径</span>
        <i>→</i>
        <span><Layers size={13} />加入套餐</span>
        <i>→</i>
        <span><KeyRound size={13} />分配用户</span>
        <i>→</i>
        <span><Smartphone size={13} />生成独立凭据</span>
      </div>
    </div>
  )
}

function SubscriptionStep() {
  const formats = ['Mihomo / Clash', 'sing-box', 'Shadowrocket', 'Surge', 'Loon', 'V2Ray']
  return (
    <div className="onboarding-visual-block">
      <div className="onboarding-format-chips" aria-label="支持的订阅格式">
        {formats.map(name => <span key={name}>{name}</span>)}
      </div>
      <p className="onboarding-fact">
        进入「节点 → 订阅分发」选择对应客户端格式复制链接，导入客户端测试连接成功后，点击下方「已完成连通验证」即可。
      </p>
    </div>
  )
}
