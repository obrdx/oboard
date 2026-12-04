import {
  emptySchematicScene, focusNodes, patchLink, patchNode, patchScene, removeLinks, upsertLink, upsertNode,
  type SchematicChapter,
} from '../schematic-scene'

export const architectureChapters: SchematicChapter[] = [
  {
    id: 'control-data',
    title: '控制面与数据面分离',
    summary: '主控只负责编排与下发，代理流量直连节点服务器。',
    start: () => ({
      ...emptySchematicScene('OBoard 系统全景', '控制面与数据面完全分离'),
      headerStatus: { text: '架构总览', tone: 'entry' },
      zones: [
        { id: 'ctrl', x: 36, y: 68, width: 968, height: 174, title: '控制面 · 主控面板', subtitle: '管理配置、证书、套餐与订阅分发', tone: 'entry' },
        { id: 'data', x: 36, y: 268, width: 968, height: 248, title: '数据面 · 节点与客户端', subtitle: '真实代理流量直接经过节点服务器，不经过主控', tone: 'direct' },
      ],
      nodes: [
        {
          id: 'controller', x: 360, y: 108, width: 320, height: 118,
          icon: 'controller', title: 'OBoard 主控面板', subtitle: 'Controller · SQLite', tone: 'entry',
          badge: { text: '控制中心', tone: 'entry' },
          rows: [
            { label: '管理与订阅', value: 'HTTPS (Web / API)', mono: true },
            { label: '节点专用通道', value: 'AgentLink :24443', mono: true, tone: 'entry' },
          ],
        },
      ],
      links: [],
    }),
    async run(runtime) {
      runtime.caption('OBoard 由「主控面板」和部署在各台机器上的「节点 Agent」组成。主控只负责编排配置与签发订阅。', '架构')
      await runtime.timeline.wait(1100)

      upsertNode(runtime, {
        id: 'server-jp', x: 400, y: 328, width: 240, height: 150,
        icon: 'server', title: '东京-01', subtitle: 'Agent + sing-box', tone: 'chain', region: 'JP',
        badge: { text: '在线', tone: 'success' },
        rows: [
          { label: '入口端口', value: 'VLESS :10443', mono: true },
          { label: '内核状态', value: '运行中', tone: 'success' },
        ],
      })
      await runtime.timeline.wait(360)
      upsertLink(runtime, {
        id: 'ctrl-agent', from: 'controller', to: 'server-jp', fromSide: 'bottom', toSide: 'top',
        style: 'dashed', tone: 'entry', flow: 'bidirectional', label: 'AgentLink · TCP 24443',
      })
      runtime.caption('节点服务器通过独立的 AgentLink 通道（默认 TCP 24443 + 证书指纹）与主控保持心跳并接收配置。', '控制面')
      await runtime.timeline.wait(2200)

      upsertNode(runtime, {
        id: 'client', x: 64, y: 340, width: 220, height: 126,
        icon: 'client', title: '用户客户端', subtitle: 'Mihomo / sing-box', tone: 'neutral',
        rows: [
          { label: '订阅来源', value: '主控 HTTPS', mono: true },
          { label: '连接目标', value: '203.0.113.11:10443', mono: true },
        ],
      })
      upsertNode(runtime, {
        id: 'target', x: 756, y: 340, width: 220, height: 126,
        icon: 'globe', title: '目标网站', subtitle: '互联网服务', tone: 'direct',
        rows: [
          { label: '可见出口 IP', value: '东京-01 / 出口', tone: 'direct' },
          { label: '主控负载', value: '0 流量开销', tone: 'success' },
        ],
      })
      await runtime.timeline.wait(380)
      upsertLink(runtime, {
        id: 'client-node', from: 'client', to: 'server-jp', fromSide: 'right', toSide: 'left',
        style: 'solid', tone: 'direct', flow: 'forward', label: '代理流量直连',
      })
      upsertLink(runtime, {
        id: 'node-target', from: 'server-jp', to: 'target', fromSide: 'right', toSide: 'left',
        style: 'solid', tone: 'direct', flow: 'forward', label: '直接访问目标',
      })
      focusNodes(runtime, ['client', 'server-jp', 'target'])
      runtime.caption('客户端导入订阅后，代理流量直接发往节点服务器并访问目标网站——完全不经过主控，主控只需极低配置即可运行。', '核心概念')
      await runtime.timeline.wait(2200)

      patchScene(runtime, {
        headerStatus: { text: '流量不经主控', tone: 'success' },
        callout: {
          id: 'c1', x: 200, y: 536, width: 640, tone: 'success',
          title: '记住这两个端口的分工',
          detail: 'HTTPS 公开地址用于登录面板、拉取订阅与安装脚本；AgentLink TCP 端口专供 Agent 与主控加密通信。',
        },
      })
      focusNodes(runtime, null)
      await runtime.timeline.wait(2400)
    },
  },
  {
    id: 'enroll',
    title: '接入服务器全过程',
    summary: '添加服务器、执行一键安装命令、自动调优并上线。',
    start: () => ({
      ...emptySchematicScene('接入第一台服务器', '安装命令由主控一次性签发，自动完成调优与注册'),
      headerStatus: { text: '等待添加', tone: 'neutral' },
      zones: [
        { id: 'steps', x: 36, y: 68, width: 968, height: 224, title: '三步接入流程', subtitle: '需先完成面板公开地址与 AgentLink 配置', tone: 'neutral' },
      ],
      nodes: [
        {
          id: 'step-add', x: 56, y: 112, width: 280, height: 158,
          icon: 'controller', title: '1. 添加服务器记录', subtitle: '服务器管理 → 添加服务器', tone: 'entry',
          badge: { text: '一次性令牌', tone: 'entry' },
          rows: [
            { label: '锁定 BBR', value: 'BBR + FQ（全局默认）' },
            { label: 'TCP 调优', value: '开启', tone: 'success' },
          ],
          code: 'curl -fsSL https://panel/... | sh',
        },
      ],
      links: [],
    }),
    async run(runtime) {
      runtime.caption('在「服务器管理」添加服务器后，面板会生成携带一次性注册令牌的安装命令，并锁定当前的 BBR / TCP 默认参数。', '步骤 1')
      await runtime.timeline.wait(1500)

      upsertNode(runtime, {
        id: 'step-run', x: 380, y: 112, width: 280, height: 158,
        icon: 'terminal', title: '2. 目标主机 root 执行', subtitle: '支持 Debian/Ubuntu/Alpine/RHEL/Arch', tone: 'forward',
        badge: { text: '执行中', tone: 'warning' },
        rows: [
          { label: '宿主机校时', value: '自动配置 chrony/timesyncd' },
          { label: '内核调优', value: '写入 0600 sysctl 并即时生效' },
        ],
        chips: [{ text: '不换内核', tone: 'neutral' }, { text: '无需重启', tone: 'success' }],
      })
      upsertLink(runtime, {
        id: 'l-1-2', from: 'step-add', to: 'step-run', fromSide: 'right', toSide: 'left',
        tone: 'entry', flow: 'forward', label: '复制执行',
      })
      patchScene(runtime, { headerStatus: { text: '正在安装 Agent…', tone: 'warning', spinning: true } })
      runtime.caption('在目标 Linux 主机以 root 运行命令：脚本会按现有内核启用 BBR、跳过不支持的容器参数，并自动配置时间同步。', '步骤 2')
      await runtime.timeline.wait(2100)

      patchNode(runtime, 'step-run', { badge: { text: '安装完成', tone: 'success' } })
      upsertNode(runtime, {
        id: 'step-online', x: 704, y: 112, width: 280, height: 158,
        icon: 'server', title: '3. 自动注册上线', subtitle: '东京-01 · Agent 已就绪', tone: 'success', region: 'JP',
        badge: { text: '在线', tone: 'success' },
        rows: [
          { label: '通信通道', value: 'AgentLink 指纹校验通过', tone: 'success' },
          { label: '实时指标', value: 'CPU / 内存 / 流量已上报' },
        ],
      })
      upsertLink(runtime, {
        id: 'l-2-3', from: 'step-run', to: 'step-online', fromSide: 'right', toSide: 'left',
        tone: 'direct', flow: 'forward', label: '注册并回连',
      })
      patchScene(runtime, { headerStatus: { text: '服务器已在线', tone: 'success' } })
      runtime.caption('Agent 启动后通过证书指纹直连 AgentLink 完成注册，无需手工配置文件，面板中的服务器状态随即变为「在线」。', '步骤 3')
      await runtime.timeline.wait(1900)

      upsertNode(runtime, {
        id: 'detail-install', x: 88, y: 326, width: 400, height: 154,
        icon: 'shield', title: '首次安装 vs 后续修改', subtitle: '理解参数生效边界', tone: 'neutral',
        rows: [
          { label: 'BBR / TCP 调优', value: '仅首次安装写入，改后需重跑命令' },
          { label: '宿主机时间同步', value: '容器环境自动跳过，不中断安装' },
          { label: '节点业务配置', value: '后续全部由主控自动下发', tone: 'success' },
        ],
      })
      upsertNode(runtime, {
        id: 'detail-update', x: 552, y: 326, width: 400, height: 154,
        icon: 'sync', title: '后续运维与更新', subtitle: '零手工登录服务器', tone: 'entry',
        rows: [
          { label: 'Agent / 内核更新', value: '支持面板一键或定时滚动更新' },
          { label: '资源下载源', value: '支持主控中转或 GitHub 镜像' },
          { label: '隔离边界', value: '主控不保存服务器 SSH 密码', tone: 'success' },
        ],
      })
      patchScene(runtime, {
        callout: {
          id: 'c2', x: 180, y: 520, width: 680, tone: 'entry',
          title: '小贴士：先确认「节点默认参数」再批量装机',
          detail: '安装命令签发时会把当前全局 BBR 方案固化到该服务器记录中，之后改全局默认值不会影响已签发的旧服务器。',
        },
      })
      runtime.caption('因此初始化流程会引导您先确认节点默认参数，再接入服务器——一次配置好，后续装机全自动沿用。', '最佳实践')
      await runtime.timeline.wait(2500)
    },
  },
  {
    id: 'sync',
    title: '配置自动编译与下发',
    summary: '无需手动点部署：每次保存自动计算影响范围并签名下发。',
    start: () => ({
      ...emptySchematicScene('配置自动同步机制', '保存即自动下发，无需全局手动部署'),
      headerStatus: { text: '等待变更', tone: 'neutral' },
      zones: [],
      nodes: [
        {
          id: 'ui-save', x: 48, y: 156, width: 256, height: 186,
          icon: 'controller', title: '1. 页面保存变更', subtitle: '代理拓扑 / 套餐 / 证书', tone: 'entry',
          badge: { text: '已保存', tone: 'entry' },
          rows: [
            { label: '操作示例', value: '修改香港中转出口' },
            { label: '配置修订号', value: 'rev #14 → #15', mono: true },
          ],
        },
        {
          id: 'compiler', x: 384, y: 156, width: 264, height: 186,
          icon: 'sync', title: '2. 计算受影响节点', subtitle: '增量编译 + 任务签名', tone: 'neutral',
          badge: { text: '待编译', tone: 'neutral' },
          rows: [
            { label: '受影响服务器', value: '东京-01, 香港-02' },
            { label: '无关服务器', value: '自动跳过不打扰', tone: 'success' },
          ],
        },
        {
          id: 'node-jp', x: 740, y: 92, width: 252, height: 140,
          icon: 'server', title: '东京-01', subtitle: '入口服务器', tone: 'neutral', region: 'JP',
          badge: { text: 'rev #14', tone: 'neutral' },
          rows: [{ label: 'sing-box', value: '运行中' }],
        },
        {
          id: 'node-hk', x: 740, y: 266, width: 252, height: 140,
          icon: 'server', title: '香港-02', subtitle: '中转服务器', tone: 'neutral', region: 'HK',
          badge: { text: 'rev #14', tone: 'neutral' },
          rows: [{ label: 'sing-box', value: '运行中' }],
        },
      ],
      links: [],
    }),
    async run(runtime) {
      runtime.caption('在 OBoard 中修改入口、链路或套餐后，不需要再寻找「手动下发」按钮——保存即自动触发同步。', '自动同步')
      patchScene(runtime, { headerStatus: { text: '正在保存…', tone: 'entry', spinning: true } })
      await runtime.timeline.wait(1000)

      upsertLink(runtime, {
        id: 'save-comp', from: 'ui-save', to: 'compiler', fromSide: 'right', toSide: 'left',
        tone: 'entry', flow: 'forward', label: '触发编排',
      })
      patchNode(runtime, 'compiler', { tone: 'entry', badge: { text: '签名下发中', tone: 'warning' }, emphasis: true })
      patchScene(runtime, { headerStatus: { text: '正在同步 2 台服务器', tone: 'entry', spinning: true } })
      runtime.caption('主控自动识别本次改动影响的服务器，生成对应的 sing-box 配置并通过签名任务推送给 Agent。', '精确下发')
      await runtime.timeline.wait(1400)

      upsertLink(runtime, {
        id: 'comp-jp', from: 'compiler', to: 'node-jp', fromSide: 'right', toSide: 'left',
        tone: 'chain', flow: 'forward', label: '签名任务',
      })
      upsertLink(runtime, {
        id: 'comp-hk', from: 'compiler', to: 'node-hk', fromSide: 'right', toSide: 'left',
        tone: 'chain', flow: 'forward', label: '签名任务',
      })
      patchNode(runtime, 'node-jp', { tone: 'warning', badge: { text: '校验并重载', tone: 'warning' } })
      patchNode(runtime, 'node-hk', { tone: 'warning', badge: { text: '校验并重载', tone: 'warning' } })
      await runtime.timeline.wait(1400)

      patchNode(runtime, 'compiler', { emphasis: false, tone: 'success', badge: { text: '全部同步', tone: 'success' } })
      patchNode(runtime, 'node-jp', { tone: 'success', badge: { text: 'rev #15 · 已生效', tone: 'success' } })
      patchNode(runtime, 'node-hk', { tone: 'success', badge: { text: 'rev #15 · 已生效', tone: 'success' } })
      patchLink(runtime, 'comp-jp', { tone: 'direct', label: '回执成功' })
      patchLink(runtime, 'comp-hk', { tone: 'direct', label: '回执成功' })
      patchScene(runtime, {
        headerStatus: { text: '配置已同步', tone: 'success' },
        callout: {
          id: 'c3', x: 190, y: 468, width: 660, tone: 'success',
          title: '以页面右上角状态为准',
          detail: '显示「配置已同步」代表新配置已在节点生效；若出现「需要处理」，点击即可查看具体冲突原因并一键定位。',
        },
      })
      runtime.caption('Agent 验证签名与配置合法性后原子切换并回传结果，顶栏变为「配置已同步」即表示已生效。', '生效确认')
      await runtime.timeline.wait(2500)
    },
  },
  {
    id: 'resilience',
    title: '主控重启与离线容错',
    summary: '主控升级或短暂离线期间，已部署节点继续稳定转发流量。',
    start: () => ({
      ...emptySchematicScene('控制面离线容错', '升级主控不影响正在运行的代理节点'),
      headerStatus: { text: '全部在线', tone: 'success' },
      zones: [
        { id: 'ctrl', x: 36, y: 68, width: 968, height: 170, title: '控制面 · 主控面板', tone: 'entry' },
        { id: 'data', x: 36, y: 268, width: 968, height: 226, title: '数据面 · 节点继续独立运行', tone: 'direct', active: true },
      ],
      nodes: [
        {
          id: 'controller', x: 360, y: 108, width: 320, height: 112,
          icon: 'controller', title: 'OBoard 主控面板', subtitle: '正常运行', tone: 'entry',
          badge: { text: '在线', tone: 'success' },
          rows: [{ label: 'AgentLink', value: '心跳正常', tone: 'success' }],
        },
        {
          id: 'client', x: 64, y: 330, width: 220, height: 122,
          icon: 'client', title: '用户客户端', subtitle: '正常访问中', tone: 'neutral',
          badge: { text: '连接稳定', tone: 'success' },
          rows: [{ label: '会话状态', value: '持续传输', tone: 'success' }],
        },
        {
          id: 'server-jp', x: 400, y: 324, width: 240, height: 134,
          icon: 'server', title: '东京-01', subtitle: '本地持有已生效配置', tone: 'direct', region: 'JP',
          badge: { text: '转发中', tone: 'success' },
          rows: [
            { label: 'sing-box', value: '独立运行', tone: 'success' },
            { label: '离线缓冲', value: '指标与流量暂存' },
          ],
        },
        {
          id: 'target', x: 756, y: 330, width: 220, height: 122,
          icon: 'globe', title: '目标网站', subtitle: '访问零中断', tone: 'direct',
          rows: [{ label: '吞吐状态', value: '不受主控影响', tone: 'success' }],
        },
      ],
      links: [
        { id: 'ctrl-agent', from: 'controller', to: 'server-jp', fromSide: 'bottom', toSide: 'top', style: 'dashed', tone: 'entry', flow: 'bidirectional', label: 'AgentLink 心跳' },
        { id: 'c-s', from: 'client', to: 'server-jp', fromSide: 'right', toSide: 'left', tone: 'direct', flow: 'forward', label: '用户流量' },
        { id: 's-t', from: 'server-jp', to: 'target', fromSide: 'right', toSide: 'left', tone: 'direct', flow: 'forward', label: '正常出海' },
      ],
    }),
    async run(runtime) {
      runtime.caption('许多新手会担心：如果更新或重启主控面板，在线用户会不会全部断线？', '常见疑问')
      await runtime.timeline.wait(1300)

      patchNode(runtime, 'controller', {
        tone: 'warning', subtitle: '正在更新并重启…', offline: true,
        badge: { text: '重启维护中', tone: 'warning' },
        rows: [{ label: 'AgentLink', value: '暂时断开', tone: 'warning' }],
      })
      patchLink(runtime, 'ctrl-agent', { flow: 'none', dimmed: true, tone: 'warning', label: '主控重启 · 暂缓心跳' })
      focusNodes(runtime, ['client', 'server-jp', 'target'])
      patchScene(runtime, {
        headerStatus: { text: '主控重启中 · 节点不受影响', tone: 'warning', spinning: true },
        callout: {
          id: 'c4', x: 200, y: 520, width: 640, tone: 'direct',
          title: '节点完全独立转发，客户端无感知',
          detail: 'Agent 在本地保存已验证的 sing-box 配置与授权快照，主控短暂离线期间代理连接不断开。',
        },
      })
      runtime.caption('答案是不会。主控重启期间，节点 Agent 会继续按本地配置稳定转发，客户端流量保持畅通。', '零中断')
      await runtime.timeline.wait(2500)

      patchNode(runtime, 'controller', {
        tone: 'entry', subtitle: '更新完成 · 已恢复', offline: false,
        badge: { text: '已恢复在线', tone: 'success' },
        rows: [{ label: 'AgentLink', value: '已自动重连', tone: 'success' }],
      })
      removeLinks(runtime, ['ctrl-agent'])
      upsertLink(runtime, {
        id: 'ctrl-agent', from: 'controller', to: 'server-jp', fromSide: 'bottom', toSide: 'top',
        style: 'dashed', tone: 'direct', flow: 'bidirectional', label: '自动重连 · 补报状态',
      })
      focusNodes(runtime, null)
      patchScene(runtime, { headerStatus: { text: '已自动重连并同步', tone: 'success' } })
      runtime.caption('主控恢复后，Agent 会带抖动地自动重连并同步期间的状态，无需人工干预。', '自动恢复')
      await runtime.timeline.wait(2100)
    },
  },
]
