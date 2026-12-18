import React, { useEffect, useMemo, useState } from 'react'
import { ArrowLeftRight, Check, Eye, EyeOff, Shield, Workflow, X } from 'lucide-react'
import { MotionDialogPanel } from '../ui/motion'

export type TransportMode = 'singbox' | 'port_forward' | 'tunnel'
export type TunnelKind = 'ssh' | 'wireguard'
export type GeneratedChainProtocol = 'oproto' | 'shadowsocks' | 'vless' | 'mieru' | 'socks'
export type OProtoUDPMode = 'auto' | 'native' | 'uot' | 'off'
export type OProtoQuicMode = 'allow' | 'reject_on_uot' | 'reject'
export type OProtoPaddingMode = 'off' | 'random' | 'bucket'
export type BranchCopyMode = 'none' | 'all' | 'single'
export type AddressFamily = 'auto' | 'prefer_ipv4' | 'prefer_ipv6' | 'ipv4_only' | 'ipv6_only'

export const OPROTO_UDP_OPTIONS: Array<{ value: OProtoUDPMode; label: string; shortLabel: string }> = [
  { value: 'auto', label: '自动（原生 UDP，异常回退 UoT）', shortLabel: '自动' },
  { value: 'native', label: '仅原生 UDP', shortLabel: '仅原生 UDP' },
  { value: 'uot', label: '强制 UoT（TCP 承载）', shortLabel: 'UoT' },
  { value: 'off', label: '关闭 UDP', shortLabel: '关闭 UDP' },
]

export const OPROTO_QUIC_OPTIONS: Array<{ value: OProtoQuicMode; label: string; shortLabel: string }> = [
  { value: 'allow', label: '允许 QUIC（默认）', shortLabel: '允许 QUIC' },
  { value: 'reject_on_uot', label: '回退 UoT 时拒绝 QUIC', shortLabel: 'UoT 拒 QUIC' },
  { value: 'reject', label: '始终拒绝 QUIC', shortLabel: '拒绝 QUIC' },
]

export const OPROTO_PADDING_OPTIONS: Array<{ value: OProtoPaddingMode; label: string; shortLabel: string }> = [
  { value: 'off', label: '关闭（默认）', shortLabel: '关闭' },
  { value: 'random', label: '随机填充', shortLabel: '随机填充' },
  { value: 'bucket', label: '分桶对齐', shortLabel: '分桶对齐' },
]

export const ADDRESS_FAMILY_OPTIONS: Array<{ value: AddressFamily; label: string }> = [
  { value: 'auto', label: '默认（跟随服务器）' },
  { value: 'prefer_ipv4', label: '优先 IPv4' },
  { value: 'prefer_ipv6', label: '优先 IPv6' },
  { value: 'ipv4_only', label: '仅 IPv4' },
  { value: 'ipv6_only', label: '仅 IPv6' },
]

export type ProxyPathReuseSource = { inbound_id?: number; step_id?: number }

export type ProxyPathReuseRequest = {
  sources: ProxyPathReuseSource[]
  target_server_id: number
  target_kind: 'generated' | 'existing'
  target_inbound_id?: number
  chain_protocol?: GeneratedChainProtocol
  chain_method?: string
  reality_handshake_server?: string
  reality_handshake_port?: number
  oproto_udp?: OProtoUDPMode
  oproto_quic_mode?: OProtoQuicMode
  oproto_max_links?: number
  oproto_padding_mode?: OProtoPaddingMode
  transport_mode: TransportMode
  tunnel_type?: TunnelKind
  ssh_port?: number
  persistent_keepalive?: number
  mtu?: number
  address_family?: AddressFamily
  copy_mode: BranchCopyMode
  branch_path_id?: number
}

export type ProxyPathReuseTargetOption = {
  kind: 'generated' | 'existing'
  inbound_id?: number
  protocol: string
  label: string
  port?: number
  visibility: 'system_hidden' | 'existing_visible'
  active_reuse_count: number
  eligible: boolean
  reason?: string
  chain_method?: string
}

export type ProxyPathReuseBranchOption = {
  path_id: number
  name: string
  kind: 'chain' | 'direct'
  eligible: boolean
  reason?: string
  step_count: number
}

export type ProxyPathReusePreview = {
  target_options: ProxyPathReuseTargetOption[]
  branch_options: ProxyPathReuseBranchOption[]
  valid: boolean
  error?: string
  source_count?: number
  result_path_count?: number
  affected_server_ids?: number[]
}

export type TransportSelection = {
  transport_mode: TransportMode
  processing_role: false
  config_json: string
  target_kind?: 'generated' | 'existing'
  target_server_id?: number
  target_inbound_id?: number
  reuse_request?: ProxyPathReuseRequest
}

export type TransportDialogTarget = {
  sourceLabel: string
  targetLabel: string
  targetServerID?: number
  targetInboundID?: number
  sources?: ProxyPathReuseSource[]
  importedOnly?: boolean
  editing?: boolean
  staticTargetOptions?: ProxyPathReuseTargetOption[]
}

export type ChainMethodOption = { value: string; label: string }

const DEFAULT_CHAIN_METHOD = '2022-blake3-aes-128-gcm'
const DEFAULT_REALITY_SERVER = 'cdn.icloud-content.com'
const DEFAULT_REALITY_PORT = 443
const DEFAULT_KEEPALIVE = 25
const DEFAULT_WG_MTU = 1420
const MIN_WG_MTU = 1280
const MAX_WG_MTU = 9000

export function TransportDialog({
  target,
  current,
  currentMode,
  allowedModes,
  allowAddressFamily = true,
  inheritedAddressFamily,
  chainMethods,
  onPreview,
  onCancel,
  onSubmit,
}: {
  target: TransportDialogTarget
  current?: string
  currentMode?: TransportMode
  allowedModes?: TransportMode[]
  allowAddressFamily?: boolean
  inheritedAddressFamily?: AddressFamily
  chainMethods: ChainMethodOption[]
  onPreview?: (request: ProxyPathReuseRequest) => Promise<ProxyPathReusePreview>
  onCancel: () => void
  onSubmit: (selection: TransportSelection) => Promise<void> | void
}) {
  const existing = useMemo(() => parseConfig(current), [current])
  const reuseEnabled = Boolean(target.targetServerID && target.sources?.length && !target.importedOnly && !target.editing)
  const previewAvailable = Boolean(onPreview)
  const initialProtocol = generatedProtocol(existing.chain_protocol)
  const allowed = allowedModes?.length ? allowedModes : (['singbox', 'port_forward', 'tunnel'] as TransportMode[])
  const [mode, setMode] = useState<TransportMode>(() => {
    const preferred = target.importedOnly ? 'singbox' : currentMode || 'singbox'
    return allowed.includes(preferred) ? preferred : allowed[0]
  })
  const [targetKind, setTargetKind] = useState<'generated' | 'existing'>(() => target.targetInboundID ? 'existing' : 'generated')
  const [targetInboundID, setTargetInboundID] = useState<number>(() => target.targetInboundID || 0)
  const [chainProtocol, setChainProtocol] = useState<GeneratedChainProtocol>(initialProtocol)
  const [chainMethod, setChainMethod] = useState<string>(() => stringOr(existing.chain_method, DEFAULT_CHAIN_METHOD))
  const [realityServer, setRealityServer] = useState<string>(() => stringOr(existing.reality_handshake_server, DEFAULT_REALITY_SERVER))
  const [realityPort, setRealityPort] = useState<string>(() => String(numberOr(existing.reality_handshake_port, DEFAULT_REALITY_PORT)))
  const [oprotoUDP, setOProtoUDP] = useState<OProtoUDPMode>(() => oprotoUDPOr(existing.oproto_udp))
  const [oprotoQuicMode, setOProtoQuicMode] = useState<OProtoQuicMode>(() => oprotoQuicModeOr(existing.oproto_quic_mode))
  const [oprotoMaxLinks, setOProtoMaxLinks] = useState<string>(() => {
    const stored = numberOr(existing.oproto_max_links, 0)
    return stored > 0 ? String(stored) : ''
  })
  const [oprotoPaddingMode, setOProtoPaddingMode] = useState<OProtoPaddingMode>(() => oprotoPaddingModeOr(existing.oproto_padding_mode))
  const [tunnelKind, setTunnelKind] = useState<TunnelKind>(() => existing.type === 'wireguard' ? 'wireguard' : 'ssh')
  const [sshPort, setSSHPort] = useState<string>(() => {
    const stored = numberOr(existing.ssh_port, 0)
    return stored > 0 ? String(stored) : ''
  })
  const [keepalive, setKeepalive] = useState<string>(() => String(numberOr(existing.persistent_keepalive, DEFAULT_KEEPALIVE)))
  const [wgMTU, setWGMTU] = useState<string>(() => {
    const stored = numberOr(existing.mtu, 0)
    return stored > 0 ? String(stored) : ''
  })
  // The family is edited from the source node (后续连接地址族). Editing a
  // segment keeps its stored value; a new segment follows its source node.
  const addressFamily: AddressFamily = allowAddressFamily ? addressFamilyOr(current ? existing.address_family : inheritedAddressFamily) : 'auto'
  const [copyMode, setCopyMode] = useState<BranchCopyMode>('none')
  const [branchPathID, setBranchPathID] = useState(0)
  const [preview, setPreview] = useState<ProxyPathReusePreview | null>(null)
  const [previewLoading, setPreviewLoading] = useState(reuseEnabled)
  const [previewError, setPreviewError] = useState('')
  const [saving, setSaving] = useState(false)
  const savingRef = React.useRef(false)
  const [saveError, setSaveError] = useState('')
  const [previewKey, setPreviewKey] = useState('')
  const [retry, setRetry] = useState(0)
  const [requestFailed, setRequestFailed] = useState(false)
  const sourcesKey = JSON.stringify(target.sources?.map(source => ({ inbound_id: source.inbound_id, step_id: source.step_id })) || [])
  const sources = useMemo<ProxyPathReuseSource[]>(() => JSON.parse(sourcesKey), [sourcesKey])
  const previewHandlerRef = React.useRef(onPreview)
  previewHandlerRef.current = onPreview

  const sshPortValue = Number(sshPort)
  const keepaliveTrimmed = keepalive.trim()
  const keepaliveValue = keepaliveTrimmed === '' ? Number.NaN : Number(keepaliveTrimmed)
  const wgMTUTrimmed = wgMTU.trim()
  const wgMTUValue = wgMTUTrimmed === '' ? 0 : Number(wgMTUTrimmed)
  const realityPortValue = Number(realityPort)
  const oprotoMaxLinksTrimmed = oprotoMaxLinks.trim()
  const oprotoMaxLinksValue = oprotoMaxLinksTrimmed === '' ? 0 : Number(oprotoMaxLinksTrimmed)
  const needsSSHPort = mode === 'tunnel' && tunnelKind === 'ssh'
  const showRealitySettings = mode !== 'port_forward' && targetKind === 'generated' && chainProtocol === 'vless'
  const showOProtoSettings = mode !== 'port_forward' && targetKind === 'generated' && chainProtocol === 'oproto'
  const showTunnelSettings = mode === 'tunnel'
  const hasTwoSettingGroups = (showRealitySettings || showOProtoSettings) && showTunnelSettings && !target.importedOnly
  const sshPortInvalid = needsSSHPort && (!Number.isInteger(sshPortValue) || sshPortValue < 1 || sshPortValue > 65535)
  const keepaliveInvalid = mode === 'tunnel' && tunnelKind === 'wireguard' && (keepaliveTrimmed === '' || !Number.isInteger(keepaliveValue) || keepaliveValue < 0 || keepaliveValue > 65535)
  const wgMTUInvalid = mode === 'tunnel' && tunnelKind === 'wireguard' && wgMTUTrimmed !== '' && (!Number.isInteger(wgMTUValue) || wgMTUValue < MIN_WG_MTU || wgMTUValue > MAX_WG_MTU)
  const realityInvalid = showRealitySettings && (realityServer.trim() === '' || !Number.isInteger(realityPortValue) || realityPortValue < 1 || realityPortValue > 65535)
  const oprotoMaxLinksInvalid = showOProtoSettings && oprotoMaxLinksTrimmed !== '' && (!Number.isInteger(oprotoMaxLinksValue) || oprotoMaxLinksValue < 1 || oprotoMaxLinksValue > 32)
  const branchInvalid = targetKind === 'existing' && copyMode === 'single' && branchPathID <= 0

  const reuseRequest = useMemo<ProxyPathReuseRequest | null>(() => {
    if (!reuseEnabled || !target.targetServerID || !target.sources) return null
    return buildProxyPathReuseRequest({
      sources,
      targetServerID: target.targetServerID,
      targetKind,
      targetInboundID,
      chainProtocol,
      chainMethod,
      realityServer,
      realityPort: realityPortValue,
      oprotoUDP,
      oprotoQuicMode,
      oprotoMaxLinks: oprotoMaxLinksValue,
      oprotoPaddingMode,
      mode,
      tunnelKind,
      sshPort: sshPortValue,
      keepalive: keepaliveValue,
      wgMTU: wgMTUValue,
      addressFamily,
      copyMode: targetKind === 'existing' ? copyMode : 'none',
      branchPathID,
    })
  }, [reuseEnabled, target.targetServerID, sources, targetKind, targetInboundID, chainProtocol, chainMethod, realityServer, realityPortValue, oprotoUDP, oprotoQuicMode, oprotoMaxLinksValue, oprotoPaddingMode, mode, tunnelKind, sshPortValue, keepaliveValue, wgMTUValue, addressFamily, copyMode, branchPathID])

  const requestKey = JSON.stringify(reuseRequest)
  const currentPreview = previewKey === requestKey ? preview : null

  useEffect(() => {
    if (!reuseRequest || !previewAvailable || !previewHandlerRef.current || sshPortInvalid || keepaliveInvalid || wgMTUInvalid || realityInvalid || oprotoMaxLinksInvalid || branchInvalid) {
      setPreviewKey('')
      setPreviewLoading(false)
      setPreviewError('')
      setRequestFailed(false)
      return
    }
    let active = true
    const runPreview = previewHandlerRef.current
    setPreviewLoading(true)
    setPreviewError('')
    setRequestFailed(false)
    setPreviewKey('')
    const timer = window.setTimeout(() => {
      void Promise.resolve().then(() => runPreview(reuseRequest)).then(result => {
        if (!active) return
        setPreview(result)
        setPreviewKey(requestKey)
        setPreviewError(result.error || (result.valid ? '' : '拓扑检查未通过，请调整连接设置。'))
      }).catch(error => {
        if (!active) return
        setPreviewKey('')
        setRequestFailed(true)
        setPreviewError(String(error?.message || error) || '拓扑检查失败，请重试。')
      }).finally(() => {
        if (active) setPreviewLoading(false)
      })
    }, 120)
    return () => {
      active = false
      window.clearTimeout(timer)
    }
  }, [reuseRequest, requestKey, previewAvailable, sshPortInvalid, keepaliveInvalid, wgMTUInvalid, realityInvalid, oprotoMaxLinksInvalid, branchInvalid, retry])

  const targetOptions = preview?.target_options || target.staticTargetOptions || []
  const generatedOptions = targetOptions.filter(option => option.kind === 'generated')
  const existingOptions = targetOptions.filter(option => option.kind === 'existing')
  const branchOptions = preview?.branch_options || []
  const selectedTarget = targetOptions.find(option => targetOptionSelected(option, targetKind, targetInboundID, chainProtocol, chainMethod))
  const blocked = sshPortInvalid || keepaliveInvalid || wgMTUInvalid || realityInvalid || oprotoMaxLinksInvalid || branchInvalid || (reuseEnabled && (previewLoading || !currentPreview?.valid))

  const chooseTarget = (option: ProxyPathReuseTargetOption) => {
    if (!option.eligible) return
    if (option.kind === 'existing') {
      setTargetKind('existing')
      setTargetInboundID(option.inbound_id || 0)
      setCopyMode('none')
      setBranchPathID(0)
      return
    }
    setTargetKind('generated')
    setTargetInboundID(0)
    setChainProtocol(generatedProtocol(option.protocol))
    if (option.protocol === 'shadowsocks') setChainMethod(option.chain_method || DEFAULT_CHAIN_METHOD)
    setCopyMode('none')
    setBranchPathID(0)
  }

  const submit = async () => {
    if (blocked || savingRef.current) return
    savingRef.current = true
    setSaving(true)
    setSaveError('')
    try {
      const configJSON = buildTransportConfig({ targetKind, chainProtocol, chainMethod, realityServer, realityPort: realityPortValue, oprotoUDP, oprotoQuicMode, oprotoMaxLinks: oprotoMaxLinksValue, oprotoPaddingMode, mode, tunnelKind, sshPort: sshPortValue, keepalive: keepaliveValue, wgMTU: wgMTUValue, addressFamily, interconnect: mode === 'singbox' ? existing.interconnect : undefined })
      await onSubmit({
        transport_mode: mode,
        processing_role: false,
        config_json: configJSON,
        target_kind: targetKind,
        target_server_id: target.targetServerID,
        target_inbound_id: targetKind === 'existing' ? targetInboundID : undefined,
        reuse_request: reuseRequest || undefined,
      })
    } catch (error) {
      setSaveError(error instanceof Error ? error.message : String(error || '保存失败，请重试。'))
    } finally {
      savingRef.current = false
      setSaving(false)
    }
  }

  const modeOptions = (
    [
      { value: 'singbox' as const, label: 'sing-box 出站链', hint: '由当前服务器发起协议出站，连接所选系统服务或已有入口。', icon: <Workflow size={14} /> },
      { value: 'port_forward' as const, label: '透明端口转发', hint: target.importedOnly ? '导入节点不支持透明端口转发。' : '原样转发客户端密文至下一跳，仅可用于链路开头。', icon: <ArrowLeftRight size={14} />, disabled: target.importedOnly },
      { value: 'tunnel' as const, label: 'SSH / WireGuard 隧道', hint: target.importedOnly ? '导入节点不能作为隧道端点。' : '通过服务器间加密隧道连接所选入口。', icon: <Shield size={14} />, disabled: target.importedOnly },
    ] satisfies Array<{ value: TransportMode; label: string; hint: string; icon: React.ReactNode; disabled?: boolean }>
  ).filter(option => allowed.includes(option.value))

  return (
    <MotionDialogPanel onCancel={() => { if (!savingRef.current) onCancel() }} className="transport-dialog">
      <header className="dialog-head">
        <div><h2>{target.editing ? '编辑传递方式' : '选择传递方式'}</h2><p className="muted">{target.sourceLabel} → {target.targetLabel}</p></div>
        <button type="button" className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭" title="关闭"><X size={16} /></button>
      </header>
      <div className="dialog-body transport-dialog-body">
        <fieldset disabled={saving} className="transport-dialog-fields">
        <div className="transport-mode-options" role="radiogroup" aria-label="传递方式">
          {modeOptions.map(option => {
            const active = mode === option.value
            return <button key={option.value} type="button" role="radio" aria-checked={active} disabled={option.disabled} className={`transport-mode-option${active ? ' is-active' : ''}`} onClick={() => setMode(option.value)}>
              <span className="transport-mode-head">{option.icon}<strong>{option.label}</strong></span>
              <span className="transport-mode-hint">{option.hint}</span>
              <Check className="transport-mode-check" size={14} aria-hidden />
            </button>
          })}
        </div>
        {existing.interconnect && mode !== 'singbox' && (
          <div className="access-note warning" style={{ marginTop: 4, fontSize: 12 }}>
            当前连接段已启用 CF Mesh，切换为非 sing-box 出站链并保存后将自动取消该连接段的 CF Mesh 互联。
          </div>
        )}

        {!target.importedOnly && targetOptions.length > 0 && <div className="transport-target-groups">
          <TargetGroup title="系统生成入口" hint="按协议自动维护共享隐藏入站，同服务器多条路径共用端口" options={generatedOptions} selected={selectedTarget} onChoose={chooseTarget} />
          <TargetGroup title="已有入口" hint="直接复用目标服务器上已启用的多用户入站" options={existingOptions} selected={selectedTarget} onChoose={chooseTarget} />
        </div>}

        <div className={`transport-mode-settings${hasTwoSettingGroups ? ' has-two-rows' : ''}`}>
          {showTunnelSettings && <div className="transport-settings-row transport-tunnel-settings">
            {hasTwoSettingGroups && <span className="transport-settings-title">隧道设置</span>}
            <label className="transport-field"><span>隧道类型</span><select value={tunnelKind} onChange={event => setTunnelKind(event.target.value as TunnelKind)}><option value="ssh">SSH 隧道</option><option value="wireguard">WireGuard 隧道</option></select></label>
            {needsSSHPort && <label className="transport-field"><span>目标端隧道服务端口</span><input type="number" min={1} max={65535} value={sshPort} placeholder="1-65535" onChange={event => setSSHPort(event.target.value)} aria-invalid={sshPortInvalid} /><small className={sshPortInvalid ? 'transport-field-error' : 'muted'}>{sshPortInvalid ? '端口必须是 1 到 65535 的整数。' : 'OBoard 专用服务端口，不是服务器登录端口。'}</small></label>}
            {tunnelKind === 'wireguard' && <label className="transport-field"><span>保活间隔（秒）</span><input type="number" min={0} max={65535} value={keepalive} placeholder={`默认 ${DEFAULT_KEEPALIVE}`} onChange={event => setKeepalive(event.target.value)} aria-invalid={keepaliveInvalid} /><small className={keepaliveInvalid ? 'transport-field-error' : 'muted'}>{keepaliveInvalid ? '保活间隔必须是 0 到 65535 的整数。' : '0 表示不发送保活包。'}</small></label>}
            {tunnelKind === 'wireguard' && <label className="transport-field"><span>隧道 MTU</span><input type="number" min={MIN_WG_MTU} max={MAX_WG_MTU} value={wgMTU} placeholder={`默认 ${DEFAULT_WG_MTU}（${MIN_WG_MTU}-${MAX_WG_MTU}）`} onChange={event => setWGMTU(event.target.value)} aria-invalid={wgMTUInvalid} /><small className={wgMTUInvalid ? 'transport-field-error' : 'muted'}>{wgMTUInvalid ? `隧道 MTU 必须是 ${MIN_WG_MTU} 到 ${MAX_WG_MTU} 的整数，留空使用默认 ${DEFAULT_WG_MTU}。` : `显式写入两端 WireGuard 配置，不依赖网卡 Jumbo MTU；留空默认 ${DEFAULT_WG_MTU}。`}</small></label>}
            {tunnelKind === 'wireguard' && <small className="muted">密钥、隧道内网地址与目标端 UDP 监听端口由系统从目标服务器公网端口范围自动分配并同步；同对服务器复用同一条 WireGuard 隧道，不同链路需保持相同 MTU。</small>}
          </div>}
          {showOProtoSettings && <div className="transport-settings-row transport-oproto-settings">
            {hasTwoSettingGroups && <span className="transport-settings-title">OProto 链路参数</span>}
            <label className="transport-field">
              <span>UDP 承载</span>
              <select value={oprotoUDP} onChange={event => setOProtoUDP(event.target.value as OProtoUDPMode)}>
                {OPROTO_UDP_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
              </select>
            </label>
            <label className="transport-field">
              <span>QUIC 策略</span>
              <select value={oprotoQuicMode} disabled={oprotoUDP === 'off'} onChange={event => setOProtoQuicMode(event.target.value as OProtoQuicMode)}>
                {OPROTO_QUIC_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
              </select>
            </label>
            <label className="transport-field">
              <span>最大链路数</span>
              <input type="number" min={1} max={32} value={oprotoMaxLinks} placeholder="默认 8（1-32）" onChange={event => setOProtoMaxLinks(event.target.value)} aria-invalid={oprotoMaxLinksInvalid} />
            </label>
            <label className="transport-field">
              <span>流量整形填充</span>
              <select value={oprotoPaddingMode} onChange={event => setOProtoPaddingMode(event.target.value as OProtoPaddingMode)}>
                {OPROTO_PADDING_OPTIONS.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
              </select>
            </label>
            {oprotoMaxLinksInvalid
              ? <small className="transport-field-error">最大链路数留空表示默认 8，填写时必须是 1 到 32 的整数。</small>
              : <small className="muted">OProto 在节点间复用持久链路（默认最多 8 条）并支持 0-RTT 开流与 X25519 前向保密；原生 UDP 不通时自动回退 UoT。</small>}
          </div>}
          {showRealitySettings && <div className="transport-settings-row transport-reality-settings">
            {hasTwoSettingGroups && <span className="transport-settings-title">VLESS Reality 参数</span>}
            <label className="transport-field"><span>Reality 握手域名</span><input value={realityServer} onChange={event => setRealityServer(event.target.value)} aria-invalid={realityInvalid} /></label>
            <label className="transport-field"><span>握手端口</span><input type="number" min={1} max={65535} value={realityPort} onChange={event => setRealityPort(event.target.value)} aria-invalid={realityInvalid} /></label>
            {realityInvalid && <small className="transport-field-error">请输入有效域名和 1 到 65535 的端口。</small>}
          </div>}
        </div>

        {reuseEnabled && targetKind === 'existing' && <section className="transport-branch-copy">
          <div><strong>复制已有分支</strong><span className="muted">只复制启用分支，复制后独立保存。</span></div>
          <div className="transport-copy-modes" role="radiogroup" aria-label="复制已有分支" onKeyDown={event => {
            const modes: BranchCopyMode[] = ['none', 'all', 'single']
            const direction = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? 1 : event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? -1 : 0
            if (!direction || saving) return
            event.preventDefault()
            const next = (modes.indexOf(copyMode) + direction + modes.length) % modes.length
            setCopyMode(modes[next])
            setBranchPathID(0)
            event.currentTarget.querySelectorAll<HTMLButtonElement>('button')[next]?.focus()
          }}>
            <button type="button" role="radio" aria-checked={copyMode === 'none'} tabIndex={copyMode === 'none' ? 0 : -1} className={copyMode === 'none' ? 'is-active' : ''} onClick={() => { setCopyMode('none'); setBranchPathID(0) }}>不复制</button>
            <button type="button" role="radio" aria-checked={copyMode === 'all'} tabIndex={copyMode === 'all' ? 0 : -1} className={copyMode === 'all' ? 'is-active' : ''} onClick={() => { setCopyMode('all'); setBranchPathID(0) }}>全部分支</button>
            <button type="button" role="radio" aria-checked={copyMode === 'single'} tabIndex={copyMode === 'single' ? 0 : -1} className={copyMode === 'single' ? 'is-active' : ''} onClick={() => setCopyMode('single')}>单条分支</button>
          </div>
          {branchInvalid && <small role="alert" className="transport-field-error">请选择一条可复制的分支。</small>}
          {copyMode === 'single' && <div className="transport-branch-list" role="radiogroup" aria-label="选择分支">{branchOptions.map(branch => <label key={branch.path_id} className={!branch.eligible ? 'is-disabled' : ''}><input type="radio" name="branch-path" value={branch.path_id} checked={branchPathID === branch.path_id} disabled={!branch.eligible} onChange={() => setBranchPathID(branch.path_id)} /><span><strong>{branch.name}</strong><small>{branch.kind === 'direct' ? '直接出口' : `${branch.step_count} 个后续节点`}{branch.reason ? ` · ${branch.reason}` : ''}</small></span></label>)}</div>}
          {copyMode === 'all' && branchOptions.some(branch => !branch.eligible) && <div className="transport-invalid-branches">{branchOptions.filter(branch => !branch.eligible).map(branch => <span key={branch.path_id}><strong>{branch.name}</strong>{branch.reason || '无法复制'}</span>)}</div>}
        </section>}

        {addressFamily !== 'auto' && <small className="muted">连接地址族：{ADDRESS_FAMILY_OPTIONS.find(option => option.value === addressFamily)?.label}（在上一节点右键“后续连接地址族”中修改）</small>}
        <div className="transport-preview">
          <span>本次变更</span>
          <strong>{describeSelection(target, mode, selectedTarget, oprotoUDP, oprotoQuicMode, oprotoMaxLinksValue, oprotoPaddingMode, tunnelKind, sshPortValue, wgMTUValue, addressFamily, currentPreview)}</strong>
          {reuseEnabled && <div className="transport-preview-status" aria-live="polite">
            {previewLoading ? <small className="muted">正在检查拓扑...</small> : previewError ? <small className="transport-field-error">{previewError}</small> : currentPreview?.valid ? <small className="muted">拓扑检查通过</small> : null}
            {!previewAvailable && <small role="alert">暂时无法检查拓扑，请关闭后重试。</small>}
            {requestFailed && !previewLoading && <button type="button" onClick={() => setRetry(value => value + 1)}>重试检查</button>}
          </div>}
        </div>
        </fieldset>
      </div>
      {saveError && <p role="alert" className="transport-field-error transport-dialog-error">保存失败：{saveError}</p>}
      <footer className="dialog-actions"><button type="button" className="ghost" onClick={onCancel} disabled={saving}>取消</button><button type="button" onClick={() => void submit()} disabled={saving || blocked}>{saving ? '保存中...' : '确定'}</button></footer>
    </MotionDialogPanel>
  )
}

function TargetGroup({ title, hint, options, selected, onChoose }: { title: string; hint?: string; options: ProxyPathReuseTargetOption[]; selected?: ProxyPathReuseTargetOption; onChoose: (option: ProxyPathReuseTargetOption) => void }) {
  if (!options.length) return null
  return <section className="transport-target-group">
    <div className="transport-target-group-head">
      <h3>{title}</h3>
      {hint ? <small className="muted">{hint}</small> : null}
    </div>
    <div>{options.map(option => {
      const active = selected ? targetOptionKey(selected) === targetOptionKey(option) : false
      return <button key={targetOptionKey(option)} type="button" className={active ? 'is-active' : ''} disabled={!option.eligible} onClick={() => onChoose(option)} title={option.reason || option.label}>
        <span className="transport-target-main"><strong>{option.label}</strong>{option.port ? <code>:{option.port}</code> : null}</span>
        <span className="transport-target-meta">
          <span className="transport-target-vis">{option.visibility === 'system_hidden' ? <><EyeOff size={12} aria-hidden /><span>系统隐藏</span></> : <><Eye size={12} aria-hidden /><span>普通入口</span></>}</span>
          <small>复用 {option.active_reuse_count || 0}</small>
        </span>
      </button>
    })}</div>
  </section>
}

export function buildProxyPathReuseRequest(input: {
  sources: ProxyPathReuseSource[]; targetServerID: number; targetKind: 'generated' | 'existing'; targetInboundID: number
  chainProtocol: GeneratedChainProtocol; chainMethod: string; realityServer: string; realityPort: number
  oprotoUDP?: OProtoUDPMode; oprotoQuicMode?: OProtoQuicMode; oprotoMaxLinks?: number; oprotoPaddingMode?: OProtoPaddingMode
  mode: TransportMode; tunnelKind: TunnelKind; sshPort: number; keepalive: number; wgMTU?: number; addressFamily?: AddressFamily; copyMode: BranchCopyMode; branchPathID: number
}): ProxyPathReuseRequest {
  const request: ProxyPathReuseRequest = {
    sources: input.sources,
    target_server_id: input.targetServerID,
    target_kind: input.targetKind,
    transport_mode: input.mode,
    copy_mode: input.targetKind === 'existing' ? input.copyMode : 'none',
  }
  if (input.targetKind === 'existing') request.target_inbound_id = input.targetInboundID
  else {
    request.chain_protocol = input.chainProtocol
    if (input.chainProtocol === 'shadowsocks') request.chain_method = input.chainMethod
    if (input.chainProtocol === 'vless') {
      request.reality_handshake_server = input.realityServer.trim()
      request.reality_handshake_port = input.realityPort
    }
    if (input.chainProtocol === 'oproto') {
      if (input.oprotoUDP) request.oproto_udp = input.oprotoUDP
      if (input.oprotoQuicMode) request.oproto_quic_mode = input.oprotoQuicMode
      if (input.oprotoMaxLinks && input.oprotoMaxLinks > 0) request.oproto_max_links = input.oprotoMaxLinks
      if (input.oprotoPaddingMode && input.oprotoPaddingMode !== 'off') request.oproto_padding_mode = input.oprotoPaddingMode
    }
  }
  if (input.mode === 'tunnel') {
    request.tunnel_type = input.tunnelKind
    if (input.tunnelKind === 'ssh') request.ssh_port = input.sshPort
    else {
      request.persistent_keepalive = input.keepalive
      if (input.wgMTU && input.wgMTU > 0) request.mtu = input.wgMTU
    }
  }
  if (input.addressFamily && input.addressFamily !== 'auto') request.address_family = input.addressFamily
  if (request.copy_mode === 'single') request.branch_path_id = input.branchPathID
  return request
}

function buildTransportConfig(input: { targetKind: 'generated' | 'existing'; chainProtocol: GeneratedChainProtocol; chainMethod: string; realityServer: string; realityPort: number; oprotoUDP: OProtoUDPMode; oprotoQuicMode: OProtoQuicMode; oprotoMaxLinks: number; oprotoPaddingMode: OProtoPaddingMode; mode: TransportMode; tunnelKind: TunnelKind; sshPort: number; keepalive: number; wgMTU: number; addressFamily: AddressFamily; interconnect?: any }) {
  const config: Record<string, any> = {}
  if (input.addressFamily !== 'auto') config.address_family = input.addressFamily
  if (input.mode === 'port_forward') return JSON.stringify(config)
  if (input.mode === 'singbox' && input.interconnect && typeof input.interconnect === 'object' && input.interconnect.type === 'cloudflare_mesh' && Number(input.interconnect.network_id) > 0) {
    config.interconnect = { type: 'cloudflare_mesh', network_id: Number(input.interconnect.network_id) }
  }
  if (input.targetKind === 'generated') {
    config.chain_protocol = input.chainProtocol
    if (input.chainProtocol === 'shadowsocks') config.chain_method = input.chainMethod
    if (input.chainProtocol === 'vless') {
      config.reality_handshake_server = input.realityServer.trim()
      config.reality_handshake_port = input.realityPort
    }
    if (input.chainProtocol === 'oproto') {
      config.oproto_udp = input.oprotoUDP
      config.oproto_quic_mode = input.oprotoQuicMode
      if (input.oprotoMaxLinks > 0) config.oproto_max_links = input.oprotoMaxLinks
      config.oproto_padding_mode = input.oprotoPaddingMode
    }
  }
  if (input.mode === 'tunnel') {
    config.type = input.tunnelKind
    if (input.tunnelKind === 'ssh') config.ssh_port = input.sshPort
    else {
      config.persistent_keepalive = input.keepalive
      if (input.wgMTU > 0) config.mtu = input.wgMTU
    }
  }
  return JSON.stringify(config)
}

function describeSelection(target: TransportDialogTarget, mode: TransportMode, selected: ProxyPathReuseTargetOption | undefined, oprotoUDP: OProtoUDPMode, oprotoQuicMode: OProtoQuicMode, oprotoMaxLinks: number, oprotoPaddingMode: OProtoPaddingMode, tunnelKind: TunnelKind, sshPort: number, wgMTU: number, addressFamily: AddressFamily, preview: ProxyPathReusePreview | null) {
  let service = selected?.kind === 'existing' ? `复用 ${selected.label}` : selected?.label || '系统生成入口'
  if (mode !== 'port_forward' && selected?.kind === 'generated' && selected.protocol === 'oproto') {
    const extras: string[] = []
    if (oprotoUDP !== 'auto') extras.push(OPROTO_UDP_OPTIONS.find(option => option.value === oprotoUDP)?.shortLabel || oprotoUDP)
    if (oprotoUDP !== 'off' && oprotoQuicMode !== 'allow') extras.push(OPROTO_QUIC_OPTIONS.find(option => option.value === oprotoQuicMode)?.shortLabel || oprotoQuicMode)
    if (oprotoMaxLinks > 0) extras.push(`${oprotoMaxLinks} 链路`)
    if (oprotoPaddingMode !== 'off') extras.push(OPROTO_PADDING_OPTIONS.find(option => option.value === oprotoPaddingMode)?.shortLabel || oprotoPaddingMode)
    if (extras.length) service = `${service}（${extras.join(' / ')}）`
  }
  const transport = mode === 'port_forward' ? '透明端口转发' : mode === 'tunnel' ? `${tunnelKind === 'wireguard' ? `WireGuard${wgMTU > 0 ? ` MTU ${wgMTU}` : ''}` : `SSH${sshPort > 0 ? ` :${sshPort}` : ''}`} 隧道` : 'sing-box 出站链'
  const count = preview?.result_path_count ? ` · 生成 ${preview.result_path_count} 条路径` : ''
  const family = addressFamily === 'auto' ? '' : ` · ${ADDRESS_FAMILY_OPTIONS.find(option => option.value === addressFamily)?.label}`
  return `${target.sourceLabel} → ${target.targetLabel} · ${transport}${family} · ${service}${count}`
}

function targetOptionSelected(option: ProxyPathReuseTargetOption, kind: 'generated' | 'existing', inboundID: number, protocol: GeneratedChainProtocol, method: string) {
  if (option.kind !== kind) return false
  if (kind === 'existing') return option.inbound_id === inboundID
  if (option.protocol !== protocol) return false
  return protocol !== 'shadowsocks' || (option.chain_method || DEFAULT_CHAIN_METHOD) === method
}

function targetOptionKey(option: ProxyPathReuseTargetOption) {
  return option.kind === 'existing' ? `existing:${option.inbound_id}` : `generated:${option.protocol}:${option.chain_method || ''}`
}

function generatedProtocol(value: any): GeneratedChainProtocol {
  return value === 'shadowsocks' || value === 'vless' || value === 'mieru' || value === 'socks' ? value : 'oproto'
}

function oprotoUDPOr(value: any): OProtoUDPMode {
  return OPROTO_UDP_OPTIONS.some(option => option.value === value) ? value : 'auto'
}

function oprotoQuicModeOr(value: any): OProtoQuicMode {
  return OPROTO_QUIC_OPTIONS.some(option => option.value === value) ? value : 'allow'
}

function oprotoPaddingModeOr(value: any): OProtoPaddingMode {
  return OPROTO_PADDING_OPTIONS.some(option => option.value === value) ? value : 'off'
}

function parseConfig(raw?: string): Record<string, any> {
  if (!raw) return {}
  try {
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function addressFamilyOr(value: any): AddressFamily {
  return ADDRESS_FAMILY_OPTIONS.some(option => option.value === value) ? value : 'auto'
}

function stringOr(value: any, fallback: string) {
  const text = typeof value === 'string' ? value.trim() : ''
  return text === '' ? fallback : text
}

function numberOr(value: any, fallback: number) {
  if (value === null || value === undefined || typeof value === 'boolean') return fallback
  if (typeof value === 'string' && value.trim() === '') return fallback
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : fallback
}
