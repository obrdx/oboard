import { bbrQdiscLabel } from '../../components/server/bbr-options'
import type { OnboardingItem, OnboardingItemKey, OnboardingTourKey, OnboardingView } from './types'

export type OnboardingTarget =
  | { tab: string }
  | { tab: 'settings'; category: string; section: string }

export type OnboardingRequiredPhase = 'foundation' | 'launch'
export type OnboardingRecommendedGroup = 'hardening' | 'operations'

export type OnboardingItemContent = {
  title: string
  shortTitle: string
  summary: string
  description: string
  why?: string
  phase?: OnboardingRequiredPhase
  recommendedGroup?: OnboardingRecommendedGroup
  skippable?: boolean
  prerequisites?: OnboardingItemKey[]
  target?: OnboardingTarget
  targetLabel?: string
  secondaryTarget?: OnboardingTarget
  secondaryTargetLabel?: string
  confirmLabel?: string
  tour?: { key: OnboardingTourKey; chapter?: string; label: string }
}

export const requiredPhases: ReadonlyArray<{
  key: OnboardingRequiredPhase
  index: string
  title: string
  subtitle: string
  keys: readonly OnboardingItemKey[]
}> = [
  {
    key: 'foundation',
    index: '01',
    title: '安全与通信基座',
    subtitle: '必做 · 保障控制面安全并打通 Agent 连接通道',
    keys: ['password', 'controller_url', 'agent_link'],
  },
  {
    key: 'launch',
    index: '02',
    title: '节点接入与业务打通',
    subtitle: '上线闭环 · 可先跳过稍后补齐',
    keys: ['node_defaults', 'server', 'entry', 'access', 'subscription'],
  },
]

export const recommendedGroups: ReadonlyArray<{
  key: OnboardingRecommendedGroup
  title: string
  subtitle: string
  keys: readonly OnboardingItemKey[]
}> = [
  {
    key: 'hardening',
    title: '安全与容灾',
    subtitle: '保护管理员账号、加密数据与证书签发能力。',
    keys: ['two_factor', 'backup', 'security', 'dns_credentials'],
  },
  {
    key: 'operations',
    title: '监控、更新与治理',
    subtitle: '掌握离线告警、升级节奏、审计边界与存储容量。',
    keys: ['notifications', 'updates', 'audit', 'retention'],
  },
]

export const onboardingContent: Record<OnboardingItemKey, OnboardingItemContent> = {
  password: {
    title: '修改初始管理员密码',
    shortTitle: '修改初始密码',
    phase: 'foundation',
    skippable: false,
    summary: '替换安装时随机生成的一次性密码。',
    description: '首个管理员账号的密码在安装时随机生成，并以明文记录在安装输出中。请立即替换为仅由您掌握的强密码。修改后当前会话会失效，使用新密码重新登录即可无缝继续当前进度。',
    why: '管理员权限可直接编排全部服务器与节点配置，更换初始密码是保护控制面的第一步。',
  },
  controller_url: {
    title: '设置面板公开地址',
    shortTitle: '面板公开地址',
    phase: 'foundation',
    skippable: false,
    summary: 'Agent 安装、注册、更新与订阅分发均依赖该地址。',
    description: '填写所有节点服务器与客户端都能访问到的面板地址。生产环境要求使用 HTTPS（HTTP 仅允许本机或开发版本）。若面板部署在 Nginx / Caddy / Cloudflare 等反向代理之后，请同时确认受信代理状态，确保客户端真实 IP 与 HTTPS 标记准确无误。',
    why: '安装脚本、订阅链接与证书验证都需要确定的公开入口地址。',
    target: { tab: 'settings', category: 'panel', section: 'access' },
    targetLabel: '打开访问与反向代理设置',
    tour: { key: 'architecture', chapter: 'control-data', label: '看控制面与数据面原理' },
  },
  agent_link: {
    title: '配置 AgentLink 专用传输',
    shortTitle: 'AgentLink 传输',
    phase: 'foundation',
    skippable: false,
    summary: 'Agent 通过独立 TCP 端口与证书指纹连接主控。',
    description: 'AgentLink 是主控与节点 Agent 之间的专用加密连接通道，使用独立的 TCP 端口（默认 24443）和 SHA-256 证书指纹校验，不经过普通 Web 反代。请填写服务器可达的「域名或 IP:端口」，并在防火墙放行该 TCP 端口；如主控位于 NAT 后方，请做好对应端口转发。',
    why: '未启用 AgentLink 前无法签发任何服务器安装命令；且用户代理流量完全不走此通道，不会消耗主控带宽。',
    target: { tab: 'settings', category: 'panel', section: 'access' },
    targetLabel: '打开访问设置',
    tour: { key: 'architecture', chapter: 'control-data', label: '理解 AgentLink 作用' },
  },
  node_defaults: {
    title: '确认节点默认网络参数',
    shortTitle: '节点默认参数',
    phase: 'launch',
    skippable: true,
    summary: '新服务器首次安装时的拥塞控制、TCP 调优与校时默认值。',
    description: '拥塞控制（BBR + 队列算法）与 TCP 调优仅在服务器首次执行安装命令时写入系统内核，不随常规更新重复执行；时间校准与 MTU 检测则在 Agent 运行期生效。建议在接入第一台服务器前确认全局默认值，后续也可在单台服务器设置中按需覆盖。',
    why: '首次签发安装命令时会锁定当前全局 BBR 方案；提前设好可避免装完后再逐台重跑安装脚本。',
    target: { tab: 'settings', category: 'nodes', section: 'general' },
    targetLabel: '打开节点通用设置',
    confirmLabel: '确认使用当前值',
  },
  server: {
    title: '接入第一台服务器',
    shortTitle: '接入服务器',
    phase: 'launch',
    skippable: true,
    prerequisites: ['controller_url', 'agent_link'],
    summary: '添加服务器记录并在目标主机运行一次性安装命令。',
    description: '在「服务器管理」中添加服务器，复制面板生成的一键安装命令，以 root 身份在目标 Linux 主机执行。脚本会自动配置宿主机时间同步、网络调优并注册 Agent；连接成功后服务器状态自动变为「在线」，本步骤随即自动完成。',
    why: '所有入口、中转与转发能力都运行在已接入的节点服务器上。',
    target: { tab: 'servers' },
    targetLabel: '前往服务器管理',
    tour: { key: 'architecture', chapter: 'enroll', label: '观看服务器接入演示' },
  },
  entry: {
    title: '创建入口与代理链路',
    shortTitle: '创建入口链路',
    phase: 'launch',
    skippable: true,
    prerequisites: ['server'],
    summary: '在代理拓扑中创建客户端入口，按需串联中转、出口与分流。',
    description: '前往「代理拓扑」，选择入口服务器后在画布空白处右键新建「入口节点」。新手推荐 VLESS Reality（免域名、免证书）；如需中转、更换 WARP/导入出口或配置规则分流，直接在画布拖拽连线即可，保存后配置会自动下发至相关服务器。',
    why: '入口决定客户端如何接入，链路决定流量经过哪些服务器以及最终从哪里出海。',
    target: { tab: 'proxy-paths' },
    targetLabel: '前往代理拓扑',
    tour: { key: 'proxy_path', label: '观看代理拓扑演示' },
  },
  access: {
    title: '配置套餐并分配用户',
    shortTitle: '套餐与用户授权',
    phase: 'launch',
    skippable: true,
    prerequisites: ['entry'],
    summary: '节点加入套餐并分配给用户后，才会出现在订阅中。',
    description: 'OBoard 通过「套餐」统一管理节点范围、限速与流量额度。请先在「套餐管理」创建套餐并勾选刚才的入口/路径节点，再前往「用户与分组」将其分配给目标用户（测试验证可直接分配给当前管理员账号）。套餐与分配均就绪后本项自动完成。',
    why: '节点默认不会直接暴露给任何账号；每名获授权用户都会自动获得独立的随机节点凭据。',
    target: { tab: 'plans' },
    targetLabel: '前往套餐管理',
    secondaryTarget: { tab: 'users' },
    secondaryTargetLabel: '前往用户与分组',
    tour: { key: 'access_subscription', chapter: 'pipeline', label: '观看授权与订阅原理' },
  },
  subscription: {
    title: '导入订阅并验证连通',
    shortTitle: '验证订阅连通',
    phase: 'launch',
    skippable: true,
    prerequisites: ['access'],
    summary: '复制对应客户端格式的订阅链接，实测访问确认可用。',
    description: '在「节点 → 订阅分发」中选择客户端格式（如 Mihomo / Clash、sing-box、Shadowrocket、Surge 等）并复制订阅链接，导入客户端后测试节点连通与出口 IP。客户端连通性无法由主控单方面判定，实测通过后点击下方确认即可。',
    why: '完整跑通「入口 → 链路 → 套餐 → 客户端」端到端闭环，确认首条线路真正可用。',
    target: { tab: 'nodes' },
    targetLabel: '前往节点与订阅分发',
    confirmLabel: '已完成连通验证',
    tour: { key: 'access_subscription', chapter: 'workspace', label: '了解订阅分发与安全' },
  },
  two_factor: {
    title: '启用管理员两步验证',
    shortTitle: '两步验证',
    recommendedGroup: 'hardening',
    summary: '绑定 TOTP 认证器或通行密钥（Passkey）。',
    description: '管理员账号拥有全部节点的配置编排权限。为当前账号启用 TOTP 或通行密钥后，即使密码意外泄露也无法直接登录主控。',
    target: { tab: 'account' },
    targetLabel: '前往我的账户',
  },
  backup: {
    title: '启用加密定时备份',
    shortTitle: '定时备份',
    recommendedGroup: 'hardening',
    summary: '自动打包 SQLite 快照与证书续期状态，支持本地/S3/WebDAV。',
    description: '设置恢复密码并开启定时备份。请务必将恢复密码与主控环境变量 OBOARD_SESSION_SECRET 分开妥善保管：缺少 OBOARD_SESSION_SECRET 时，恢复后的加密 DNS 凭据与证书私钥将无法解密。',
    target: { tab: 'settings', category: 'panel', section: 'maintenance' },
    targetLabel: '打开更新与维护',
    tour: { key: 'network_ops', chapter: 'ops-guardrails', label: '查看备份与安全要点' },
  },
  security: {
    title: '检查注册与远程终端入口',
    shortTitle: '注册与高危入口',
    recommendedGroup: 'hardening',
    summary: '确认开放注册开关、默认用户组与远程终端（WebSSH）权限。',
    description: '公开部署建议保持关闭开放注册或仅为新用户分配无管理权限的默认组；如无需要，建议保持远程终端等高权限入口处于关闭状态。',
    target: { tab: 'settings', category: 'panel', section: 'security' },
    targetLabel: '打开安全设置',
    confirmLabel: '已检查',
  },
  dns_credentials: {
    title: '添加 DNS 服务商凭据',
    shortTitle: 'DNS 凭据与证书',
    recommendedGroup: 'hardening',
    summary: '用于 DNS-01 自动签发证书、双栈入口解析与 DDNS。',
    description: '使用 AnyTLS、Hysteria2 等需要 TLS 证书的协议，或使用自动 DDNS 故障切换时，添加 DNS 服务商凭据即可由主控自动完成 DNS-01 验证。凭据始终加密保存在主控，不会下发给节点服务器。',
    target: { tab: 'dns-records' },
    targetLabel: '前往域名解析',
    tour: { key: 'network_ops', chapter: 'cert-dns', label: '观看证书与解析演示' },
  },
  notifications: {
    title: '配置通知提醒渠道',
    shortTitle: '通知渠道',
    recommendedGroup: 'operations',
    summary: '接收服务器离线、恢复、续费到期与异常事件提醒。',
    description: '添加 Telegram 或 Bark 等通知渠道，并按需调整离线防抖延迟与合并提醒策略，及时掌握节点在线状态与到期预警。',
    target: { tab: 'notifications' },
    targetLabel: '前往通知中心',
  },
  updates: {
    title: '检查更新与下载源策略',
    shortTitle: '更新与下载源',
    recommendedGroup: 'operations',
    summary: '配置主控/Agent 自动更新、维护窗口与国内下载源回退。',
    description: '按需决定是否开启主控和 Agent 自动滚动更新、维护时间窗口与最大并发数；若节点位于中国大陆，可确认资源下载源及自动回退主控中转策略。',
    target: { tab: 'settings', category: 'panel', section: 'maintenance' },
    targetLabel: '打开更新与维护',
    confirmLabel: '已检查',
  },
  audit: {
    title: '检查行为审计策略',
    shortTitle: '行为审计',
    recommendedGroup: 'operations',
    summary: '默认关闭；开启后仅告警，不采集访问目标地址。',
    description: '行为审计用于分析订阅与连接来源活动、发现异常共享模式，默认为关闭。当前判定模式始终为「仅告警」，只记录并通知管理员，不会因行为评分自动限制账号，且绝不采集连接目标地址或出口。开启会增加主控 CPU、内存与数据库 I/O，请按规模评估。',
    target: { tab: 'audit' },
    targetLabel: '前往审计中心',
    confirmLabel: '已检查',
    tour: { key: 'network_ops', chapter: 'ops-guardrails', label: '了解审计边界' },
  },
  retention: {
    title: '检查数据保留期限',
    shortTitle: '数据保留期限',
    recommendedGroup: 'operations',
    summary: '平衡监控明细、延迟历史与审计记录的磁盘占用。',
    description: '根据服务器数量与磁盘空间调整监控明细与连接审计的保留天数；保留越久越便于回溯排障，但 SQLite 体积与写入开销也会相应增加。',
    target: { tab: 'settings', category: 'database', section: 'retention' },
    targetLabel: '打开保留策略',
    confirmLabel: '已检查',
  },
}

export type OnboardingTourMeta = {
  key: OnboardingTourKey
  title: string
  subtitle: string
  summary: string
  duration: string
  chaptersCount: number
  topics: readonly string[]
  accent: 'entry' | 'chain' | 'direct' | 'wireguard'
  tryTab: string
  tryLabel: string
}

export const onboardingTours: readonly OnboardingTourMeta[] = [
  {
    key: 'architecture',
    title: '系统全景与工作流',
    subtitle: '控制面与数据面 · 推荐首看',
    summary: '一分钟看懂主控、AgentLink、节点服务器与客户端的分工：流量为何不经过面板、一键安装发生了什么、配置如何自动下发与离线容错。',
    duration: '约 1 分钟',
    chaptersCount: 4,
    topics: ['控制/数据分离', 'AgentLink 通道', '自动下发同步', '离线容错'],
    accent: 'entry',
    tryTab: 'servers',
    tryLabel: '前往服务器管理',
  },
  {
    key: 'proxy_path',
    title: '代理拓扑与链路编排',
    subtitle: '核心画布实操 · 全流程演示',
    summary: '跟随真实画布操作：从右键创建入口、添加中转服务器、选择传递方式，到挂载 WARP 出口、插入分流规则与查看自动同步。',
    duration: '约 2 分钟',
    chaptersCount: 7,
    topics: ['创建入口', '中转与传递方式', 'WARP 出口', '分流与下发'],
    accent: 'chain',
    tryTab: 'proxy-paths',
    tryLabel: '前往代理拓扑',
  },
  {
    key: 'access_subscription',
    title: '套餐、授权与订阅分发',
    subtitle: '从节点到客户端 · 避免空订阅',
    summary: '理清入口、套餐版本、用户分配与独立随机凭据之间的关系，以及多客户端订阅分发、用户组合节点、Mihomo Age 加密与订阅中继。',
    duration: '约 1.5 分钟',
    chaptersCount: 4,
    topics: ['套餐授权链路', '版本平滑生效', '多端分发', 'Age 加密/中继'],
    accent: 'direct',
    tryTab: 'plans',
    tryLabel: '前往套餐管理',
  },
  {
    key: 'network_ops',
    title: '互联转发、证书与排障',
    subtitle: '进阶能力选型 · 稳定运维',
    summary: '对比代理链路、流量转发与 CF Mesh 互联的适用场景，演示 DNS-01 自动证书与双栈解析、拨测与 DDNS 联动，以及同步排障与备份安全。',
    duration: '约 1.5 分钟',
    chaptersCount: 4,
    topics: ['转发/Mesh 选型', 'DNS-01 证书', '拨测与 DDNS', '排障与备份'],
    accent: 'wireguard',
    tryTab: 'traffic-forwarding',
    tryLabel: '前往流量转发',
  },
] as const

export function tourMetaByKey(key: OnboardingTourKey): OnboardingTourMeta {
  return onboardingTours.find(item => item.key === key) || onboardingTours[0]
}

export function itemsByLevel(view: OnboardingView | null, level: OnboardingItem['level']) {
  return (view?.items || []).filter(item => item.level === level)
}

export function firstOpenRequired(view: OnboardingView | null): OnboardingItemKey | null {
  return itemsByLevel(view, 'required').find(item => item.status === 'pending')?.key || null
}

// guideTracked decides whether the dashboard card and resume prompt appear.
// Established panels without guide state stay quiet until opened by hand.
export function guideTracked(view: OnboardingView | null) {
  if (!view) return false
  if (view.mode === 'established') return false
  return view.state.status !== 'completed'
}

const mtuLabels: Record<string, string> = {
  disabled: 'MTU 已禁用',
  detect: 'MTU 仅检测',
  apply: 'MTU 自动应用',
}

const timeLabels: Record<string, string> = {
  off: '校时关闭',
  auto: '自动校时',
  ntp: '逻辑校时',
}

export function itemLiveHint(item: OnboardingItem, view: OnboardingView): string {
  const detail = item.detail || {}
  switch (item.key) {
    case 'password':
      return item.status === 'done'
        ? (view.bootstrap_admin ? '已替换初始密码' : '无需替换')
        : '待更换初始密码'
    case 'controller_url':
      if (!detail.url) return '尚未保存地址'
      return detail.https ? 'HTTPS 地址已保存' : '当前为 HTTP 地址'
    case 'agent_link':
      if (detail.active) return `监听中 · ${detail.public_address || detail.listen_address || '已就绪'}`
      if (detail.enabled) return '已启用但未生效'
      return '尚未启用'
    case 'node_defaults': {
      const bbr = bbrQdiscLabel(detail.bbr_qdisc, detail.cake_bandwidth_mbit)
      const tcp = detail.tcp_tuning_enabled === false ? 'TCP 调优关' : 'TCP 调优开'
      return `${bbr} · ${tcp}`
    }
    case 'server': {
      const total = Number(detail.servers || 0)
      const online = Number(detail.online || 0)
      if (!total) return '尚未添加服务器'
      return `${online} 台在线 / 共 ${total} 台`
    }
    case 'entry': {
      const inbounds = Number(detail.inbounds || 0)
      const paths = Number(detail.proxy_paths || 0)
      if (!inbounds) return '尚未创建入口'
      return paths > 0 ? `${inbounds} 个入口 · ${paths} 条链路` : `${inbounds} 个已启用入口`
    }
    case 'access': {
      const plans = Number(detail.plans || 0)
      const bindings = Number(detail.bindings || 0)
      if (!plans && !bindings) return '尚未配置套餐'
      return `${plans} 个含节点套餐 · ${bindings} 个分配`
    }
    case 'subscription':
      return item.status === 'done' ? '已确认连通' : '等待实测确认'
    case 'two_factor':
      return detail.enabled ? '已绑定两步验证' : '尚未启用'
    case 'backup':
      return detail.enabled ? '定时备份已开启' : '尚未开启'
    case 'notifications': {
      const count = Number(detail.channels || 0)
      return count > 0 ? `已启用 ${count} 个渠道` : '尚未配置渠道'
    }
    case 'dns_credentials': {
      const count = Number(detail.credentials || 0)
      return count > 0 ? `已添加 ${count} 个凭据` : '尚未添加凭据'
    }
    case 'updates': {
      const autoCount = Number(Boolean(detail.controller_auto_update)) + Number(Boolean(detail.agent_auto_update))
      const source = detail.download_source === 'github' ? 'GitHub 优先' : '主控分发'
      return `${autoCount > 0 ? '自动更新已配置' : '手动更新'} · ${source}`
    }
    case 'audit':
      return detail.enabled ? '行为审计已开启（仅告警）' : '行为审计已关闭（仅告警）'
    case 'security': {
      const reg = detail.registration_enabled ? '注册已开放' : '注册已关闭'
      const term = detail.remote_terminal_enabled ? '远程终端开' : '远程终端关'
      return `${reg} · ${term}`
    }
    case 'retention':
      return `监控 ${Number(detail.monitoring_days || 7)} 天 · 审计 ${Number(detail.audit_days || 2)} 天`
    default:
      return ''
  }
}

export function nodeDefaultsSummary(detail?: Record<string, any>) {
  const bbr = bbrQdiscLabel(detail?.bbr_qdisc, detail?.cake_bandwidth_mbit)
  const tcp = detail?.tcp_tuning_enabled === false ? 'TCP 调优关' : 'TCP 调优开'
  const time = timeLabels[String(detail?.time_correction_mode || 'auto')] || '自动校时'
  const mtu = mtuLabels[String(detail?.mtu_mode || 'detect')] || 'MTU 仅检测'
  return `${bbr} · ${tcp} · ${mtu} · ${time}`
}
