import React from 'react'
import { m, useReducedMotion } from 'motion/react'
import { ArrowRight, CirclePlay, KeyRound, Layers, Server, Sparkles } from 'lucide-react'
import { MotionDialogPanel } from '../../components/ui/motion'
import logo from '../../assets/logo.png'
import type { OnboardingTourKey } from './types'

const stages = [
  {
    step: '01',
    icon: KeyRound,
    title: '安全与通信基座',
    detail: '修改初始密码，配置面板 HTTPS 地址与 AgentLink 专用传输通道。',
  },
  {
    step: '02',
    icon: Server,
    title: '节点接入与代理编排',
    detail: '确认网络默认参数，一键安装 Agent，并在代理拓扑画布创建入口与链路。',
  },
  {
    step: '03',
    icon: Layers,
    title: '套餐授权与订阅验证',
    detail: '将节点加入套餐并分配给用户，复制客户端订阅完成端到端连通测试。',
  },
]

export function WelcomeScreen({
  onStart,
  onTour,
  onLater,
}: {
  onStart: () => void
  onTour: (key?: OnboardingTourKey) => void
  onLater: () => void
}) {
  const reduced = useReducedMotion()
  return (
    <MotionDialogPanel onCancel={onLater} className="onboarding-welcome" ariaLabel="欢迎使用 OBoard">
      <div className="onboarding-welcome-body">
        <header className="onboarding-welcome-head">
          <div className="onboarding-welcome-brand">
            <m.span
              className="onboarding-welcome-mark"
              aria-hidden="true"
              initial={reduced ? false : { scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ type: 'spring', stiffness: 420, damping: 28 }}
            >
              <img src={logo} alt="" width={34} height={34} />
            </m.span>
            <span className="onboarding-welcome-kicker">
              <Sparkles size={12} aria-hidden="true" />
              首次部署引导
            </span>
          </div>
          <h2>欢迎使用 OBoard</h2>
          <p>按以下三个阶段完成基础配置，约 5 分钟即可跑通首条代理线路。进度实时自动保存，可随时中断后继续。</p>
        </header>

        <ol className="onboarding-stages" aria-label="初始化三阶段">
          {stages.map((stage, index) => {
            const Icon = stage.icon
            return (
              <m.li
                key={stage.step}
                initial={reduced ? false : { opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: reduced ? 0 : 0.06 + index * 0.07, duration: 0.3, ease: [0.22, 1, 0.36, 1] }}
              >
                <span className="onboarding-stage-icon" aria-hidden="true"><Icon size={16} /></span>
                <span className="onboarding-stage-copy">
                  <strong><small className="onboarding-stage-num">{stage.step}</small>{stage.title}</strong>
                  <span>{stage.detail}</span>
                </span>
              </m.li>
            )
          })}
        </ol>

        <div className="onboarding-welcome-banner">
          <div>
            <strong>先花 1 分钟看懂整体架构？</strong>
            <span>主控只负责配置编排与下发，用户代理流量直连节点服务器、绝不经过面板。</span>
          </div>
          <button type="button" className="ghost" onClick={() => onTour('architecture')}>
            <CirclePlay size={15} />
            系统全景演示
          </button>
        </div>

        <footer>
          <button type="button" onClick={onStart}>
            开始配置
            <ArrowRight size={15} />
          </button>
          <button type="button" className="ghost" onClick={() => onTour('proxy_path')}>
            <CirclePlay size={15} />
            代理拓扑演示
          </button>
          <button type="button" className="ghost onboarding-welcome-later" onClick={onLater}>稍后配置</button>
        </footer>
        <p className="onboarding-welcome-note">之后可在总览页通过顶栏的「初始化与教程」重新打开。</p>
      </div>
    </MotionDialogPanel>
  )
}
