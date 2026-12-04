import {
  emptySchematicScene, focusNodes, patchLink, patchNode, patchScene, upsertLink, upsertNode,
  type SchematicChapter,
} from '../schematic-scene'

export const networkOpsChapters: SchematicChapter[] = [
  {
    id: 'choose-mode',
    title: '三种转发与互联怎么选',
    summary: '一眼区分「代理拓扑」「流量转发」与「CF Mesh 互联」的适用场景。',
    start: () => ({
      ...emptySchematicScene('网络编排能力选型对比', '不同场景对应不同模块，选对工具事半功倍'),
      headerStatus: { text: '场景决策指南', tone: 'entry' },
      zones: [
        { id: 'z1', x: 36, y: 74, width: 304, height: 416, title: '方案 1 · 代理拓扑', subtitle: '面向用户代理订阅', tone: 'entry' },
        { id: 'z2', x: 368, y: 74, width: 304, height: 416, title: '方案 2 · 流量转发', subtitle: '独立端口转发与隧道', tone: 'forward' },
        { id: 'z3', x: 700, y: 74, width: 304, height: 416, title: '方案 3 · CF Mesh 互联', subtitle: 'Cloudflare 私网互联', tone: 'wireguard' },
      ],
      nodes: [
        {
          id: 'm-topo', x: 56, y: 132, width: 264, height: 334,
          icon: 'relay', title: '代理拓扑（多跳链）', subtitle: '入口 → 中转 → 出口 / 分流', tone: 'entry',
          badge: { text: '最常用', tone: 'entry' },
          rows: [
            { label: '适用场景', value: '给用户提供代理节点订阅' },
            { label: '核心能力', value: '协议入口、多跳链、分流' },
            { label: '可选出口', value: '服务器 / WARP / 导入节点' },
            { label: '传递方式', value: '出站链 / 端口转发 / 隧道' },
          ],
          chips: [{ text: '接入套餐订阅', tone: 'success' }, { text: '可视化拖拽', tone: 'entry' }],
        },
        {
          id: 'm-fwd', x: 388, y: 132, width: 264, height: 334,
          icon: 'forward', title: '流量转发', subtitle: '端口转发 / SSH / WG 隧道', tone: 'forward',
          badge: { text: '通用转发', tone: 'forward' },
          rows: [
            { label: '适用场景', value: '游戏/SSH/自建服务转发' },
            { label: '协议透明', value: '原样转发 TCP / UDP 流量' },
            { label: '服务器隧道', value: 'SSH 或 WireGuard 点对点' },
            { label: '是否入订阅', value: '独立管理，不生成代理节点' },
          ],
          chips: [{ text: '独立健康探测', tone: 'forward' }, { text: '流量统计', tone: 'neutral' }],
        },
        {
          id: 'm-mesh', x: 720, y: 132, width: 264, height: 334,
          icon: 'mesh', title: 'CF Mesh 互联网络', subtitle: '设置 → 节点 → 互联网络', tone: 'wireguard',
          badge: { text: '链路增强', tone: 'wireguard' },
          rows: [
            { label: '适用场景', value: '优化服务器间直连丢包/路由' },
            { label: '接入方式', value: '绑定 CF Zero Trust 账号' },
            { label: '如何启用', value: '拓扑右键连接段勾选开启' },
            { label: '生效条件', value: '仅适用于 sing-box 出站链' },
          ],
          chips: [{ text: '支持延迟测速', tone: 'wireguard' }, { text: '切换前预验证', tone: 'success' }],
        },
      ],
      links: [],
    }),
    async run(runtime) {
      focusNodes(runtime, ['m-topo'])
      runtime.caption('想给用户提供可订阅的代理节点、多跳中转或分流规则？优先在「代理拓扑」中画线编排。', '场景 1')
      await runtime.timeline.wait(2400)

      focusNodes(runtime, ['m-fwd'])
      runtime.caption('只想把某个 TCP/UDP 端口转发给外部服务，或建立不参与订阅的服务器间专用隧道？使用「流量转发」。', '场景 2')
      await runtime.timeline.wait(2400)

      focusNodes(runtime, ['m-mesh'])
      runtime.caption('若两台服务器直连质量差，可在「设置 → 节点 → 互联网络」配置 CF Mesh，再于代理拓扑的 sing-box 连接段上右键勾选启用。', '场景 3')
      await runtime.timeline.wait(2500)

      focusNodes(runtime, null)
      patchScene(runtime, {
        callout: {
          id: 'n1', x: 170, y: 522, width: 700, tone: 'entry',
          title: '一句话记忆',
          detail: '给用户出订阅用「代理拓扑」；纯端口/隧道用「流量转发」；优化拓扑中两台节点间的互联路径用「CF Mesh」。',
        },
      })
      runtime.caption('三者各司其职且能顺畅配合——不必混为一谈，按实际需求选用即可。', '选型总结')
      await runtime.timeline.wait(2200)
    },
  },
  {
    id: 'cert-dns',
    title: '自动证书与 DNS 解析策略',
    summary: '免证书协议 vs DNS-01 自动签发，以及单栈/双栈 Host 规则。',
    start: () => ({
      ...emptySchematicScene('证书签发与入口 DNS 解析', 'DNS 凭据留在主控 · 私钥加密保管按需分发'),
      headerStatus: { text: '证书与解析', tone: 'entry' },
      zones: [
        { id: 'z-top', x: 36, y: 72, width: 968, height: 214, title: 'TLS 证书签发流程（AnyTLS / Hysteria2 等需要证书的协议）', tone: 'entry' },
        { id: 'z-bot', x: 36, y: 312, width: 968, height: 184, title: '订阅 Host 解析规则（设置 → 节点 → 通用）', tone: 'direct' },
      ],
      nodes: [
        {
          id: 'dns-api', x: 64, y: 122, width: 248, height: 138,
          icon: 'dns', title: 'DNS 服务商凭据', subtitle: 'Cloudflare / 阿里 / DNSPod 等', tone: 'entry',
          badge: { text: '加密存主控', tone: 'success' },
          rows: [{ label: '安全边界', value: '凭据永不下发到节点' }],
        },
        {
          id: 'ctrl-acme', x: 396, y: 122, width: 248, height: 138,
          icon: 'cert', title: '主控 DNS-01 签发', subtitle: '自动申请与续期', tone: 'chain',
          badge: { text: '自动续期', tone: 'entry' },
          rows: [{ label: '私钥存储', value: 'SESSION_SECRET 加密' }],
        },
        {
          id: 'srv-tls', x: 728, y: 122, width: 248, height: 138,
          icon: 'server', title: '绑定入口的服务器', subtitle: '校验哈希后拉取', tone: 'direct', region: 'JP',
          badge: { text: '按需分发', tone: 'success' },
          rows: [{ label: 'TLS SNI', value: '始终使用证书域名', mono: true }],
        },
      ],
      links: [],
    }),
    async run(runtime) {
      runtime.caption('VLESS Reality 借用目标站点的 TLS 握手，无需域名与证书；而 AnyTLS、Hysteria2 等协议需要真实的 TLS 证书。', '协议差异')
      await runtime.timeline.wait(1600)

      upsertLink(runtime, {
        id: 'd-a', from: 'dns-api', to: 'ctrl-acme', fromSide: 'right', toSide: 'left',
        tone: 'entry', flow: 'forward', label: 'DNS-01 验证',
      })
      upsertLink(runtime, {
        id: 'a-s', from: 'ctrl-acme', to: 'srv-tls', fromSide: 'right', toSide: 'left',
        tone: 'direct', flow: 'forward', label: '仅下发绑定修订',
      })
      runtime.caption('在「域名解析」添加 DNS 服务商凭据后，主控直接通过 DNS-01 自动签发并续期证书，凭据与未绑定私钥绝不暴露给节点。', '安全签发')
      await runtime.timeline.wait(2300)

      upsertNode(runtime, {
        id: 'rule-single', x: 64, y: 362, width: 420, height: 112,
        icon: 'globe', title: '单栈入口（默认行为）', subtitle: '仅 IPv4 / 仅 IPv6 / 跟随服务器', tone: 'neutral',
        rows: [
          { label: '订阅 Host', value: '直接使用公网 IP（不留多余 DNS 记录）' },
          { label: '证书关系', value: 'DNS-01 证书无需域名解析到该 IP' },
        ],
      })
      upsertNode(runtime, {
        id: 'rule-dual', x: 556, y: 362, width: 420, height: 112,
        icon: 'mesh', title: '双栈入口 / 开启「始终解析」', subtitle: 'A + AAAA 同时生效', tone: 'direct',
        rows: [
          { label: '订阅 Host', value: '使用解析域名，由客户端择优连 v4/v6' },
          { label: 'DDNS 入口', value: '绑定 DDNS 记录时自动跟随记录域名' },
        ],
      })
      patchScene(runtime, {
        headerStatus: { text: '证书与解析解耦', tone: 'success' },
        callout: {
          id: 'n2', x: 180, y: 522, width: 680, tone: 'neutral',
          title: '关键区分：Host ≠ SNI',
          detail: '订阅里的连接地址（Host）默认单栈用 IP、双栈用域名；TLS 握手使用的 SNI 始终取自绑定的证书域名，互不冲突。',
        },
      })
      runtime.caption('因此即使没有为服务器配置 A 记录解析，也可以先通过 DNS-01 签发证书并直接使用 IP 接入。', '消除误区')
      await runtime.timeline.wait(2400)
    },
  },
  {
    id: 'probes-ddns',
    title: '拨测监控与 DDNS 联动',
    summary: '持续观测回程延迟、路由变化与 IP 质量，并支持 DDNS 自动维护。',
    start: () => ({
      ...emptySchematicScene('拨测任务与动态解析（DDNS）', '四维观测节点网络质量，提前发现绕路与异常'),
      headerStatus: { text: '实时拨测', tone: 'entry' },
      zones: [],
      nodes: [
        {
          id: 'srv-probe', x: 52, y: 204, width: 236, height: 184,
          icon: 'server', title: '节点服务器', subtitle: '东京-01 · 定时执行', tone: 'entry', region: 'JP',
          badge: { text: '探测中', tone: 'entry' },
          rows: [
            { label: '回程延迟', value: '42 ms · 0% 丢包', tone: 'success' },
            { label: 'IPv4 / IPv6', value: '状态正常' },
          ],
        },
        {
          id: 'p-latency', x: 388, y: 86, width: 280, height: 116,
          icon: 'probe', title: '回程与全球连通性', subtitle: 'TCP / ICMP 延迟与抖动趋势', tone: 'direct',
          rows: [{ label: '价值', value: '直观识别晚高峰丢包与 SLA' }],
        },
        {
          id: 'p-route', x: 388, y: 224, width: 280, height: 116,
          icon: 'relay', title: 'ASN 路由变化监控', subtitle: 'NextTrace 归属基线比对', tone: 'chain',
          rows: [{ label: '价值', value: '仅在 ASN 路径变化时记录告警' }],
        },
        {
          id: 'p-ip', x: 388, y: 362, width: 280, height: 116,
          icon: 'shield', title: 'IP 质量与送中检测', subtitle: '多数据源交叉投票 + Google 检测', tone: 'wireguard',
          rows: [{ label: '价值', value: '识别家宽/机房属性与流媒体风险' }],
        },
        {
          id: 'p-ddns', x: 744, y: 204, width: 244, height: 184,
          icon: 'dns', title: '自动 DDNS 记录', subtitle: '绑定至入口或服务器', tone: 'forward',
          badge: { text: '自动更新', tone: 'success' },
          rows: [
            { label: '动态 IP', value: '公网 IP 变更自动同步' },
            { label: '故障联动', value: '可配合多线路解析维护' },
          ],
        },
      ],
      links: [
        { id: 's-l', from: 'srv-probe', to: 'p-latency', fromSide: 'right', toSide: 'left', tone: 'direct', flow: 'forward' },
        { id: 's-r', from: 'srv-probe', to: 'p-route', fromSide: 'right', toSide: 'left', tone: 'chain', flow: 'forward' },
        { id: 's-i', from: 'srv-probe', to: 'p-ip', fromSide: 'right', toSide: 'left', tone: 'wireguard', flow: 'forward' },
      ],
    }),
    async run(runtime) {
      focusNodes(runtime, ['srv-probe', 'p-latency', 'p-route', 'p-ip'])
      runtime.caption('在「拨测任务」中可为服务器分配回程延迟、路由变化与 IP 质量检测，持续追踪线路质量而不是靠体感盲猜。', '多维观测')
      await runtime.timeline.wait(2400)

      upsertLink(runtime, {
        id: 'l-ddns', from: 'p-latency', to: 'p-ddns', fromSide: 'right', toSide: 'top',
        style: 'dashed', tone: 'forward', flow: 'forward', label: '健康联动',
      })
      focusNodes(runtime, ['p-ddns'])
      patchScene(runtime, {
        headerStatus: { text: '质量可观测 · 解析可联动', tone: 'success' },
        callout: {
          id: 'n3', x: 180, y: 520, width: 680, tone: 'entry',
          title: 'IP 数据源可在「设置 → 节点 → IP 与路由数据」微调',
          detail: 'IP 归属以 IPinfo 为主、多源交叉校验并支持离线库回退；所有拨测结果都会汇总至服务器卡片与延迟面板。',
        },
      })
      runtime.caption('对于动态公网 IP 的节点，可在拨测页的「DDNS」标签绑定域名记录，并在创建入口时直接引用该 DDNS 域名。', 'DDNS 集成')
      await runtime.timeline.wait(2500)
      focusNodes(runtime, null)
      await runtime.timeline.wait(500)
    },
  },
  {
    id: 'ops-guardrails',
    title: '排障、备份与行为审计边界',
    summary: '遇到同步异常如何定位，以及备份密钥与审计的正确认知。',
    start: () => ({
      ...emptySchematicScene('日常运维三大护栏', '快速排障 · 加密容灾 · 隐私友好的行为审计'),
      headerStatus: { text: '运维护栏', tone: 'neutral' },
      zones: [],
      nodes: [
        {
          id: 'g-sync', x: 48, y: 112, width: 296, height: 356,
          icon: 'sync', title: '1. 同步排障：「需要处理」', subtitle: '页面右上角状态入口', tone: 'warning',
          badge: { text: '一键定位', tone: 'warning' },
          rows: [
            { label: '常见问题', value: '端口占用 / 重复直出分支' },
            { label: '处理方式', value: '点开详情直接定位冲突入口' },
            { label: '修复之后', value: '保存自动重试，或手动重试' },
          ],
          chips: [{ text: '精准指出原因', tone: 'warning' }, { text: '任务页可查日志', tone: 'neutral' }],
        },
        {
          id: 'g-backup', x: 372, y: 112, width: 296, height: 356,
          icon: 'backup', title: '2. 加密备份与双密钥', subtitle: '设置 → 面板 → 更新与维护', tone: 'entry',
          badge: { text: '强烈推荐', tone: 'entry' },
          rows: [
            { label: '备份内容', value: 'SQLite 快照 + ACME 续期状态' },
            { label: '恢复密码', value: '用于解密备份压缩包本身' },
            { label: 'SESSION_SECRET', value: '解密库内 DNS 凭据与证书私钥' },
          ],
          chips: [{ text: '支持本地 / S3 / WebDAV', tone: 'entry' }, { text: '两者务必分开保存', tone: 'danger' }],
        },
        {
          id: 'g-audit', x: 696, y: 112, width: 296, height: 356,
          icon: 'audit', title: '3. 行为审计边界', subtitle: '审计中心 · 默认关闭', tone: 'direct',
          badge: { text: '仅告警模式', tone: 'success' },
          rows: [
            { label: '采集范围', value: '仅订阅与连接来源统计' },
            { label: '隐私边界', value: '绝不采集目标网站或出口', tone: 'success' },
            { label: '处置动作', value: '仅告警通知，不自动封号', tone: 'success' },
          ],
          chips: [{ text: '默认关闭省资源', tone: 'neutral' }, { text: '可按服务器开关', tone: 'direct' }],
        },
      ],
      links: [],
    }),
    async run(runtime) {
      focusNodes(runtime, ['g-sync'])
      patchScene(runtime, { headerStatus: { text: '需要处理 → 定位修复', tone: 'warning' } })
      runtime.caption('当顶栏出现「需要处理」时不要慌：点开弹窗会聚合真实根因，并提供一键跳转定位冲突入口或重试同步。', '护栏 1')
      await runtime.timeline.wait(2400)

      focusNodes(runtime, ['g-backup'])
      patchScene(runtime, { headerStatus: { text: '妥善保管双密钥', tone: 'entry' } })
      runtime.caption('开启定时备份时，请同时异地保管「备份恢复密码」和主控的 OBOARD_SESSION_SECRET，确保迁移或重装时能完整恢复证书与凭据。', '护栏 2')
      await runtime.timeline.wait(2500)

      focusNodes(runtime, ['g-audit'])
      patchScene(runtime, {
        headerStatus: { text: '已掌握核心运维护栏', tone: 'success' },
        callout: {
          id: 'n4', x: 180, y: 522, width: 680, tone: 'success',
          title: '全部 4 篇交互教程已覆盖 OBoard 核心工作流',
          detail: '后续可随时从首页（总览）顶栏的「初始化与教程」重温任意章节，或直接前往对应页面动手配置。',
        },
      })
      runtime.caption('行为审计默认关闭以节省主控开销；即使开启，也始终是仅告警模式且绝不采集用户的访问目标地址。', '护栏 3')
      await runtime.timeline.wait(2500)
      focusNodes(runtime, null)
      await runtime.timeline.wait(400)
    },
  },
]
