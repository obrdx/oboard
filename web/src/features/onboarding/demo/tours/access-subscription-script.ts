import {
  emptySchematicScene, focusNodes, patchLink, patchNode, patchScene, removeLinks, upsertLink, upsertNode,
  type SchematicChapter,
} from '../schematic-scene'

export const accessSubscriptionChapters: SchematicChapter[] = [
  {
    id: 'pipeline',
    title: '为什么订阅一开始是空的',
    summary: '入口节点必须先加入套餐，再分配给用户才会生成订阅与凭据。',
    start: () => ({
      ...emptySchematicScene('授权与订阅流水线', '入口 → 套餐 → 用户 → 独立凭据'),
      headerStatus: { text: '授权检查', tone: 'neutral' },
      zones: [
        { id: 'z-main', x: 36, y: 74, width: 968, height: 248, title: '从入口到订阅的完整路径', subtitle: '节点默认不对外暴露，必须经过套餐授权', tone: 'neutral' },
      ],
      nodes: [
        {
          id: 'entry', x: 56, y: 124, width: 224, height: 170,
          icon: 'globe', title: '代理入口 / 路径', subtitle: '东京-01 · VLESS', tone: 'entry', region: 'JP',
          badge: { text: '已启用', tone: 'success' },
          rows: [
            { label: '协议端口', value: 'VLESS :10443', mono: true },
            { label: '当前可见', value: '0 名用户', tone: 'warning' },
          ],
        },
        {
          id: 'user', x: 756, y: 124, width: 228, height: 170,
          icon: 'users', title: '目标用户账号', subtitle: 'Alice / 管理员', tone: 'neutral',
          badge: { text: '订阅为空', tone: 'warning' },
          rows: [
            { label: '绑定套餐', value: '暂无', tone: 'warning' },
            { label: '可用节点', value: '0 个' },
          ],
        },
      ],
      links: [
        {
          id: 'blocked', from: 'entry', to: 'user', fromSide: 'right', toSide: 'left',
          style: 'dashed', tone: 'danger', crossed: true, label: '未加入套餐 · 不会直接下发',
        },
      ],
    }),
    async run(runtime) {
      runtime.caption('刚建好入口就去复制订阅，为什么节点列表是空的？因为 OBoard 不会把入口直接暴露给任何账号。', '核心规则')
      await runtime.timeline.wait(1700)

      removeLinks(runtime, ['blocked'])
      upsertNode(runtime, {
        id: 'plan', x: 392, y: 124, width: 256, height: 170,
        icon: 'plan', title: '订阅套餐', subtitle: '例如：标准线路套餐', tone: 'chain',
        badge: { text: 'v1', tone: 'entry' },
        rows: [
          { label: '包含节点', value: '东京 VLESS + 香港中转' },
          { label: '限速 / 流量', value: '200 Mbps · 500 GB/月' },
        ],
        chips: [{ text: '统一排序', tone: 'neutral' }, { text: '按版本生效', tone: 'entry' }],
      })
      upsertLink(runtime, {
        id: 'entry-plan', from: 'entry', to: 'plan', fromSide: 'right', toSide: 'left',
        tone: 'entry', flow: 'forward', label: '加入套餐',
      })
      runtime.caption('第一步：在「套餐管理」中创建套餐，勾选入口或代理路径，并设置流量配额、重置日与速率上限。', '步骤 1')
      await runtime.timeline.wait(1900)

      upsertLink(runtime, {
        id: 'plan-user', from: 'plan', to: 'user', fromSide: 'right', toSide: 'left',
        tone: 'direct', flow: 'forward', label: '分配套餐',
      })
      patchNode(runtime, 'entry', {
        rows: [
          { label: '协议端口', value: 'VLESS :10443', mono: true },
          { label: '当前授权', value: '已分配用户', tone: 'success' },
        ],
      })
      patchNode(runtime, 'user', {
        tone: 'direct',
        badge: { text: '已获授权', tone: 'success' },
        rows: [
          { label: '绑定套餐', value: '标准线路套餐', tone: 'success' },
          { label: '可用节点', value: '2 个节点', tone: 'success' },
        ],
      })
      patchScene(runtime, { headerStatus: { text: '授权链路已打通', tone: 'success' } })
      runtime.caption('第二步：在「用户与分组」中将套餐分配给用户（测试阶段可直接分配给自己），订阅随即生成可用节点。', '步骤 2')
      await runtime.timeline.wait(1900)

      upsertNode(runtime, {
        id: 'cred-a', x: 140, y: 360, width: 340, height: 136,
        icon: 'key', title: '每用户独立随机凭据', subtitle: '按用户 × 入口加密持久化', tone: 'success',
        rows: [
          { label: '用户 A', value: 'UUID #8f2a... (独立)', mono: true },
          { label: '用户 B', value: 'UUID #c41d... (独立)', mono: true },
        ],
      })
      upsertNode(runtime, {
        id: 'cred-b', x: 560, y: 360, width: 340, height: 136,
        icon: 'shield', title: '安全轮换与撤销', subtitle: '支持单独轮换，互不影响', tone: 'entry',
        rows: [
          { label: '订阅地址泄露', value: '仅轮换该用户订阅令牌' },
          { label: '节点密码泄露', value: '轮换该用户代理凭据' },
        ],
      })
      patchScene(runtime, {
        callout: {
          id: 'p1', x: 190, y: 530, width: 660, tone: 'success',
          title: '同一个入口可安全复用给多个用户',
          detail: '每位用户拥有独立的随机节点密码与订阅令牌；撤销或停用单个用户不会影响其他用户。',
        },
      })
      runtime.caption('系统会为每名用户自动分配加密保存的独立随机节点凭据，既避免共用密码风险，又支持随时单独轮换。', '安全隔离')
      await runtime.timeline.wait(2400)
    },
  },
  {
    id: 'revisions',
    title: '套餐版本与平滑生效',
    summary: '修改套餐节点或配额时先排队准备再切换，避免在线连接中断。',
    start: () => ({
      ...emptySchematicScene('套餐版本与平滑授权切换', '保存修订后由后台协调器分阶段下发，接口即时响应'),
      headerStatus: { text: '当前版本 v1', tone: 'neutral' },
      zones: [],
      nodes: [
        {
          id: 'rev-v1', x: 56, y: 126, width: 260, height: 170,
          icon: 'plan', title: '套餐修订 v1', subtitle: '当前生效版本', tone: 'neutral',
          badge: { text: '生效中', tone: 'success' },
          rows: [
            { label: '节点数', value: '2 个' },
            { label: '限速', value: '200 Mbps' },
          ],
        },
        {
          id: 'rev-v2', x: 390, y: 126, width: 260, height: 170,
          icon: 'plan', title: '套餐修订 v2', subtitle: '新增新加坡节点', tone: 'entry',
          badge: { text: '已保存排队', tone: 'entry' },
          rows: [
            { label: '节点数', value: '3 个 (+1)', tone: 'entry' },
            { label: '限速', value: '300 Mbps', tone: 'entry' },
          ],
        },
        {
          id: 'agents', x: 724, y: 126, width: 260, height: 170,
          icon: 'server', title: '节点授权快照', subtitle: 'Agent 签名验证', tone: 'neutral',
          badge: { text: '等待同步', tone: 'neutral' },
          rows: [
            { label: '阶段', value: 'Prepare → Activate' },
            { label: '有效期', value: '签名快照 ≤ 5 分钟' },
          ],
        },
      ],
      links: [
        { id: 'v1-v2', from: 'rev-v1', to: 'rev-v2', fromSide: 'right', toSide: 'left', tone: 'entry', flow: 'forward', label: '保存新修订' },
      ],
    }),
    async run(runtime) {
      runtime.caption('修改套餐里的节点或额度并点击保存时，面板先持久化新版本（如 v2）并立即返回，不会阻塞页面。', '版本化')
      await runtime.timeline.wait(1500)

      upsertLink(runtime, {
        id: 'v2-ag', from: 'rev-v2', to: 'agents', fromSide: 'right', toSide: 'left',
        tone: 'entry', flow: 'forward', label: '1. Prepare 预备新凭据',
      })
      patchNode(runtime, 'agents', { tone: 'warning', badge: { text: '准备中', tone: 'warning' }, emphasis: true })
      patchScene(runtime, { headerStatus: { text: '正在预备新授权…', tone: 'warning', spinning: true } })
      runtime.caption('后台协调器自动合并连续编辑，先向受影响节点预备新版本授权（Prepare），此时旧版本连接仍可正常使用。', '阶段一')
      await runtime.timeline.wait(1900)

      patchLink(runtime, 'v2-ag', { tone: 'direct', label: '2. Activate → Finalize 切换' })
      patchNode(runtime, 'rev-v1', { dimmed: true, badge: { text: '历史版本', tone: 'neutral' } })
      patchNode(runtime, 'rev-v2', { tone: 'success', badge: { text: 'v2 已生效', tone: 'success' }, emphasis: true })
      patchNode(runtime, 'agents', { tone: 'success', badge: { text: '已激活 v2', tone: 'success' }, emphasis: false })
      patchScene(runtime, {
        headerStatus: { text: 'v2 切换完成', tone: 'success' },
        callout: {
          id: 'p2', x: 180, y: 374, width: 680, tone: 'success',
          title: '分阶段切换：先准备、再激活、最后清理旧授权',
          detail: '用户在客户端刷新订阅即可拿到最新节点列表与顺序；整个过程无需手工干预或中断已有会话。',
        },
      })
      runtime.caption('全部目标节点就绪后才正式激活新版本并清理过期授权，大幅降低变更期间的闪断风险。', '平滑生效')
      await runtime.timeline.wait(2500)
    },
  },
  {
    id: 'workspace',
    title: '多客户端分发与组合订阅',
    summary: '在「节点」工作台完成批量调整、格式导出与个人组合订阅。',
    start: () => ({
      ...emptySchematicScene('节点工作台与订阅分发', '三种视图分工明确，满足管理员与终端用户需求'),
      headerStatus: { text: '节点工作台', tone: 'entry' },
      zones: [
        { id: 'z-ws', x: 36, y: 74, width: 968, height: 244, title: '「节点」页面的三大视图', tone: 'neutral' },
      ],
      nodes: [
        {
          id: 'tab-catalog', x: 56, y: 124, width: 288, height: 172,
          icon: 'plan', title: '节点目录', subtitle: '管理员视角 · 批量调整', tone: 'entry',
          badge: { text: '目录视图', tone: 'entry' },
          rows: [
            { label: '核心能力', value: '查看归属套餐与用户数' },
            { label: '快捷操作', value: '多选节点批量加入/移出套餐' },
          ],
        },
        {
          id: 'tab-dist', x: 376, y: 124, width: 288, height: 172,
          icon: 'client', title: '订阅分发', subtitle: '按客户端格式复制链接', tone: 'direct',
          badge: { text: '常用入口', tone: 'success' },
          chips: [
            { text: 'Mihomo / Clash', tone: 'entry' },
            { text: 'sing-box', tone: 'direct' },
            { text: 'Shadowrocket', tone: 'neutral' },
            { text: 'Surge / Loon', tone: 'neutral' },
            { text: 'V2Ray', tone: 'neutral' },
          ],
        },
        {
          id: 'tab-user', x: 696, y: 124, width: 288, height: 172,
          icon: 'users', title: '用户节点', subtitle: '第三方来源 + 节点组', tone: 'wireguard',
          badge: { text: '组合输出', tone: 'wireguard' },
          rows: [
            { label: '组合能力', value: '合并平台节点 + 自有节点' },
            { label: '自定义输出', value: '按需生成独立组合订阅' },
          ],
        },
      ],
      links: [],
    }),
    async run(runtime) {
      focusNodes(runtime, ['tab-catalog'])
      runtime.caption('「节点目录」集中列出所有已启用入口与路径，方便一眼看清每个节点属于哪些套餐，并支持批量调整。', '视图 1')
      await runtime.timeline.wait(2100)

      focusNodes(runtime, ['tab-dist'])
      runtime.caption('「订阅分发」是复制订阅链接的地方：按客户端选择对应格式（Mihomo、sing-box、Shadowrocket、Surge 等）一键复制。', '视图 2')
      await runtime.timeline.wait(2200)

      focusNodes(runtime, ['tab-user'])
      runtime.caption('「用户节点」允许用户（或管理员代管）导入外部订阅来源、编排自定义节点组，并输出融合后的个人订阅。', '视图 3')
      await runtime.timeline.wait(2200)

      focusNodes(runtime, null)
      upsertNode(runtime, {
        id: 'tpl', x: 220, y: 364, width: 600, height: 122,
        icon: 'controller', title: '统一订阅模板与节点排序', subtitle: '设置 → 订阅 / 套餐排序策略', tone: 'neutral',
        rows: [
          { label: '客户端模板', value: '可在「设置 → 订阅」自定义 Mihomo / sing-box 规则模板' },
          { label: '节点排序', value: '在套餐中支持按地区自动分组或拖拽自定义顺序' },
        ],
      })
      patchScene(runtime, {
        callout: {
          id: 'p3', x: 220, y: 520, width: 600, tone: 'entry',
          title: '验证提示：优先用「订阅分发」测通第一条线路',
          detail: '复制适合你客户端的格式并导入测试，确认连接正常后即可回到初始化向导点击「已完成连通验证」。',
        },
      })
      runtime.caption('面板还支持自定义客户端模板与套餐节点排序规则，保证不同客户端拿到的配置干净一致。', '进阶定制')
      await runtime.timeline.wait(2300)
    },
  },
  {
    id: 'security',
    title: '订阅安全：Age 加密与中继',
    summary: '可选 Mihomo Age 端到端加密与订阅中继，兼顾隐私与源站隐藏。',
    start: () => ({
      ...emptySchematicScene('订阅安全增强（按需启用）', '端到端加密保护订阅明文 · 中继代理隐藏主控源站'),
      headerStatus: { text: '安全增强', tone: 'wireguard' },
      zones: [
        { id: 'z-age', x: 36, y: 74, width: 968, height: 196, title: '能力 A · Mihomo Age 端到端加密', subtitle: '在「设置 → 订阅」设为可选或强制', tone: 'wireguard' },
        { id: 'z-relay', x: 36, y: 294, width: 968, height: 196, title: '能力 B · 订阅中继（oboard-subscription-relay）', subtitle: '隐藏主控真实地址，绝不缓存凭据', tone: 'entry' },
      ],
      nodes: [
        {
          id: 'age-panel', x: 64, y: 124, width: 276, height: 126,
          icon: 'lock', title: '主控用公钥加密', subtitle: '仅保存用户 Age 公钥', tone: 'wireguard',
          rows: [{ label: '响应内容', value: 'Age 密文（防中间人窥探）' }],
        },
        {
          id: 'age-client', x: 696, y: 124, width: 280, height: 126,
          icon: 'key', title: '客户端本地私钥解密', subtitle: '私钥永不离开用户设备', tone: 'success',
          rows: [{ label: '适用格式', value: 'Mihomo 客户端' }],
        },
        {
          id: 'r-client', x: 64, y: 346, width: 224, height: 122,
          icon: 'client', title: '订阅客户端', subtitle: '访问中继域名', tone: 'neutral',
          rows: [{ label: '地址', value: 'sub.example.com', mono: true }],
        },
        {
          id: 'r-relay', x: 392, y: 346, width: 256, height: 122,
          icon: 'relay', title: '订阅中继 Relay', subtitle: '无状态转发 · 零本地库', tone: 'entry',
          badge: { text: 'HMAC 鉴权', tone: 'entry' },
          rows: [{ label: '存储边界', value: '不存密码/节点/订阅缓存' }],
        },
        {
          id: 'r-ctrl', x: 752, y: 346, width: 224, height: 122,
          icon: 'controller', title: 'OBoard 主控', subtitle: '唯一鉴权与渲染源', tone: 'direct',
          rows: [{ label: '权限', value: '鉴权 + 审计 + 渲染' }],
        },
      ],
      links: [
        { id: 'l-age', from: 'age-panel', to: 'age-client', fromSide: 'right', toSide: 'left', tone: 'wireguard', flow: 'forward', label: 'Age 加密订阅流' },
      ],
    }),
    async run(runtime) {
      focusNodes(runtime, ['age-panel', 'age-client'])
      runtime.caption('如果你使用 Mihomo 客户端，可开启「Age 加密」：主控只保存用户公钥并输出密文，私钥始终留在本地客户端。', '端到端加密')
      await runtime.timeline.wait(2300)

      upsertLink(runtime, {
        id: 'l-r1', from: 'r-client', to: 'r-relay', fromSide: 'right', toSide: 'left',
        tone: 'entry', flow: 'forward', label: 'HTTPS GET',
      })
      upsertLink(runtime, {
        id: 'l-r2', from: 'r-relay', to: 'r-ctrl', fromSide: 'right', toSide: 'left',
        tone: 'direct', flow: 'bidirectional', label: 'HTTPS + HMAC + Nonce',
      })
      focusNodes(runtime, ['r-client', 'r-relay', 'r-ctrl'])
      runtime.caption('若不想向订阅用户暴露主控管理域名，可部署独立的「订阅中继」，仅暴露订阅 GET 路由并通过签名回源主控。', '隐藏源站')
      await runtime.timeline.wait(2400)

      focusNodes(runtime, null)
      patchScene(runtime, {
        headerStatus: { text: '按需开启，不影响基础使用', tone: 'success' },
        callout: {
          id: 'p4', x: 180, y: 520, width: 680, tone: 'neutral',
          title: '两项能力均为进阶可选项',
          detail: '初次上线可先使用标准 HTTPS 订阅验证连通；有更高隐私或隐藏管理入口需求时，随时在「设置 → 订阅」中开启。',
        },
      })
      runtime.caption('订阅中继不会缓存任何数据库、用户凭据或节点配置，主控始终是唯一的授权与审计权威。', '架构边界')
      await runtime.timeline.wait(2200)
    },
  },
]
