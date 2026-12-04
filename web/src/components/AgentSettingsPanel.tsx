import React, { useState, useEffect, useMemo } from 'react'
import { Select } from './ui/select'
import { SettingsDisclosure, SettingsGroup, SettingsRow, SettingsSwitchRow } from './settings/SettingsLayout'
import type { DialogApi } from './ui/dialog-context'
import { blockingDeploymentNotice } from '../config-health'
import { bbrQdiscHints, bbrQdiscOptions, cakeBandwidthHint, cakeBandwidthMaxMbit, parseBBRQdisc, type BBRQdisc } from './server/bbr-options'

export interface AgentSettingsPanelProps {
  data: any
  client: any
  load: (section?: string, options?: any) => Promise<void>
  notify: (message: string, tone?: 'success' | 'warning' | 'danger' | 'error' | 'info') => void
  confirm?: DialogApi['confirm']
}

type TimeCorrectionMode = 'off' | 'auto' | 'ntp'

const mtuModes = ['disabled', 'detect', 'apply']
const mtuLabels: Record<string, string> = {
  disabled: '已禁用',
  detect: '仅检测',
  apply: '检测并应用',
}

const trafficTimezones = [
  'Asia/Shanghai', 'UTC', 'Asia/Hong_Kong', 'Asia/Taipei', 'Asia/Tokyo', 'Asia/Seoul', 'Asia/Singapore', 'Asia/Bangkok', 'Asia/Jakarta', 'Asia/Kolkata', 'Asia/Dubai',
  'Australia/Sydney', 'Pacific/Auckland',
  'Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Europe/Moscow',
  'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/Toronto', 'America/Vancouver', 'America/Mexico_City', 'America/Sao_Paulo',
  'Africa/Johannesburg',
]

const trafficTimezoneNames: Record<string, string> = {
  UTC: '协调世界时',
  'Asia/Shanghai': '北京时间',
  'Asia/Hong_Kong': '香港时间',
  'Asia/Taipei': '台北时间',
  'Asia/Tokyo': '东京时间',
  'Asia/Seoul': '首尔时间',
  'Asia/Singapore': '新加坡时间',
  'Asia/Bangkok': '曼谷时间',
  'Asia/Jakarta': '雅加达时间',
  'Asia/Kolkata': '印度时间',
  'Asia/Dubai': '迪拜时间',
  'Australia/Sydney': '悉尼时间',
  'Pacific/Auckland': '奥克兰时间',
  'Europe/London': '伦敦时间',
  'Europe/Paris': '巴黎时间',
  'Europe/Berlin': '柏林时间',
  'Europe/Moscow': '莫斯科时间',
  'America/New_York': '美国东部时间',
  'America/Chicago': '美国中部时间',
  'America/Denver': '美国山地时间',
  'America/Los_Angeles': '美国西部时间',
  'America/Toronto': '多伦多时间',
  'America/Vancouver': '温哥华时间',
  'America/Mexico_City': '墨西哥城时间',
  'America/Sao_Paulo': '圣保罗时间',
  'Africa/Johannesburg': '约翰内斯堡时间',
}

function getTrafficTimezoneLabel(timezone: string) {
  try {
    const offset = new Intl.DateTimeFormat('zh-CN', { timeZone: timezone, timeZoneName: 'longOffset' as any })
      .formatToParts(new Date())
      .find(part => part.type === 'timeZoneName')?.value
      ?.replace('GMT', 'UTC')
    return [trafficTimezoneNames[timezone], timezone, offset].filter(Boolean).join(' · ')
  } catch {
    return timezone
  }
}

function parseCakeBandwidth(value: unknown): string {
  const mbit = Number(value)
  return Number.isInteger(mbit) && mbit > 0 ? String(mbit) : ''
}

const defaultTimeCheckNTPServers = ['time.cloudflare.com', 'time.google.com', 'ntp.aliyun.com']
const monitoringRetentionOptions = [1, 3, 7, 15, 30]

function parseNTPServers(value: unknown): string[] {
  if (!Array.isArray(value) || value.length !== 3) return [...defaultTimeCheckNTPServers]
  return value.map(item => String(item || ''))
}

export function AgentSettingsPanel({ data, client, load, notify, confirm }: AgentSettingsPanelProps) {
  const [serverDefaultMTUMode, setServerDefaultMTUMode] = useState<string>(String(data.settings?.server_default_mtu_mode || 'detect'))
  const [bbrQdisc, setBBRQdisc] = useState<BBRQdisc>(() => parseBBRQdisc(data.settings?.server_default_bbr_qdisc))
  const [cakeBandwidth, setCakeBandwidth] = useState<string>(() => parseCakeBandwidth(data.settings?.server_default_bbr_cake_bandwidth_mbit))
  const [serverDefaultTCPTuningEnabled, setServerDefaultTCPTuningEnabled] = useState<boolean>(String(data.settings?.server_default_tcp_tuning_enabled ?? 'true') === 'true')
  const [serverDefaultTimeCorrectionMode, setServerDefaultTimeCorrectionMode] = useState<TimeCorrectionMode>((data.settings?.server_default_time_correction_mode || 'auto') as TimeCorrectionMode)
  const [timeCheckNTPServers, setTimeCheckNTPServers] = useState<string[]>(() => parseNTPServers(data.settings?.time_check_ntp_servers))
  const [trafficTimezone, setTrafficTimezone] = useState<string>(data.settings?.traffic_timezone || 'Asia/Shanghai')
  const [monitoringRetentionDays, setMonitoringRetentionDays] = useState<number>(Number(data.settings?.server_monitoring_retention_days) || 7)

  const [savingKey, setSavingKey] = useState<string>('')

  useEffect(() => {
    setServerDefaultMTUMode(String(data.settings?.server_default_mtu_mode || 'detect'))
    setBBRQdisc(parseBBRQdisc(data.settings?.server_default_bbr_qdisc))
    setCakeBandwidth(parseCakeBandwidth(data.settings?.server_default_bbr_cake_bandwidth_mbit))
    setServerDefaultTCPTuningEnabled(String(data.settings?.server_default_tcp_tuning_enabled ?? 'true') === 'true')
    setServerDefaultTimeCorrectionMode((data.settings?.server_default_time_correction_mode || 'auto') as TimeCorrectionMode)
    setTimeCheckNTPServers(parseNTPServers(data.settings?.time_check_ntp_servers))
  }, [data.settings?.server_default_mtu_mode, data.settings?.server_default_bbr_qdisc, data.settings?.server_default_bbr_cake_bandwidth_mbit, data.settings?.server_default_tcp_tuning_enabled, data.settings?.server_default_time_correction_mode, data.settings?.time_check_ntp_servers])

  useEffect(() => {
    setTrafficTimezone(data.settings?.traffic_timezone || 'Asia/Shanghai')
    setMonitoringRetentionDays(Number(data.settings?.server_monitoring_retention_days) || 7)
  }, [data.settings?.traffic_timezone, data.settings?.server_monitoring_retention_days])

  const originalNTPServers = useMemo(() => parseNTPServers(data.settings?.time_check_ntp_servers), [data.settings?.time_check_ntp_servers])
  const isNTPDirty = useMemo(() => {
    return timeCheckNTPServers.some((val, idx) => val.trim() !== (originalNTPServers[idx] || '').trim())
  }, [timeCheckNTPServers, originalNTPServers])

  const savedCakeBandwidth = parseCakeBandwidth(data.settings?.server_default_bbr_cake_bandwidth_mbit)
  const cakeBandwidthValue = cakeBandwidth.trim() === '' ? 0 : Number(cakeBandwidth)
  const isCakeBandwidthValid = Number.isInteger(cakeBandwidthValue) && cakeBandwidthValue >= 0 && cakeBandwidthValue <= cakeBandwidthMaxMbit
  const isCakeBandwidthDirty = cakeBandwidth.trim() !== savedCakeBandwidth

  const autoSaveSetting = async (payload: Record<string, any>, successMessage: string, rollback?: () => void) => {
    if (savingKey) return
    setSavingKey('auto-save')
    notify('正在保存设置…', 'info')
    let persisted = false
    try {
      await client.request('/settings', { method: 'POST', body: JSON.stringify(payload) })
      persisted = true
      await load()
      notify(successMessage, 'success')
    } catch (error: any) {
      if (!persisted) rollback?.()
      notify(persisted ? '设置已保存，但刷新失败。请刷新页面确认。' : error?.message || String(error), 'error')
    } finally {
      setSavingKey('')
    }
  }

  const handleMTUChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value
    setServerDefaultMTUMode(val)
    void autoSaveSetting({ server_default_mtu_mode: val }, 'MTU 设置已保存', () => setServerDefaultMTUMode(serverDefaultMTUMode))
  }

  const handleBBRQdiscChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = parseBBRQdisc(e.target.value)
    setBBRQdisc(val)
    void autoSaveSetting({ server_default_bbr_qdisc: val }, '拥塞控制设置已保存', () => setBBRQdisc(bbrQdisc))
  }

  const saveCakeBandwidth = () => {
    if (!isCakeBandwidthValid) return
    void autoSaveSetting({ server_default_bbr_cake_bandwidth_mbit: cakeBandwidthValue }, cakeBandwidthValue ? `CAKE 带宽已设为 ${cakeBandwidthValue} Mbit/s` : 'CAKE 已设为不限速')
  }

  const handleTCPTuningChange = (checked: boolean) => {
    setServerDefaultTCPTuningEnabled(checked)
    void autoSaveSetting({ server_default_tcp_tuning_enabled: checked }, 'TCP 调优设置已保存', () => setServerDefaultTCPTuningEnabled(serverDefaultTCPTuningEnabled))
  }

  const handleTimeCorrectionChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value as TimeCorrectionMode
    setServerDefaultTimeCorrectionMode(val)
    void autoSaveSetting({ server_default_time_correction_mode: val }, '时间校准设置已保存', () => setServerDefaultTimeCorrectionMode(serverDefaultTimeCorrectionMode))
  }

  const handleTimezoneChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const val = e.target.value
    setTrafficTimezone(val)
    void autoSaveSetting({ traffic_timezone: val }, '统计时区已保存', () => setTrafficTimezone(trafficTimezone))
  }

  const handleMonitoringRetentionChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const days = Number(e.target.value) || 30
    setMonitoringRetentionDays(days)
    void autoSaveSetting({ server_monitoring_retention_days: days }, '监控数据保留时间已保存', () => setMonitoringRetentionDays(monitoringRetentionDays))
  }

  const refreshAllRuntime = async () => {
    if (savingKey) return
    setSavingKey('refresh-runtime')
    try {
      let healthNotice = ''
      try {
        const report = await client.request('/config-health')
        healthNotice = blockingDeploymentNotice(report?.report || null)
      } catch { healthNotice = '' }
      const ok = await confirm?.({
        title: '刷新全部节点配置？',
        message: '会重建每台已接入 Agent 的运行配置并重启内核，现有连接会短暂中断。授权凭证、运行时用户、延迟探测计划和流量策略都会提升版本号后重新下发。' + (healthNotice ? `\n\n${healthNotice}` : ''),
        confirmText: '刷新全部节点',
        tone: 'danger',
      })
      if (!ok) return
      const result = await client.request('/deployments/refresh-runtime', {
        method: 'POST',
        body: JSON.stringify({ confirm: true }),
      })
      const count = Number(result?.reissued_servers ?? result?.delivery_retried ?? 0)
      notify(`已向 ${count} 台已接入服务器重新下发全部配置、授权、用户与探测计划`, 'success')
      await load()
    } catch (error: any) {
      notify(error?.message || String(error), 'error')
    } finally {
      setSavingKey('')
    }
  }

  const saveNTPServers = async () => {
    if (savingKey) return
    setSavingKey('ntp-servers')
    try {
      await client.request('/settings', {
        method: 'POST',
        body: JSON.stringify({
          time_check_ntp_servers: timeCheckNTPServers.map(v => v.trim()),
        }),
      })
      await load()
      notify('NTP 时间源已保存', 'success')
    } catch (error: any) {
      notify(error?.message || String(error), 'error')
    } finally {
      setSavingKey('')
    }
  }

  return (
    <section className="settings-card agent-settings-card signal-settings" aria-busy={Boolean(savingKey)}>
      <SettingsGroup title="服务可用性">
        <SettingsSwitchRow label="主控失联后继续提供服务" description="默认关闭。开启后按最后收到的授权继续服务，恢复连接后同步流量；已知到期、封禁及本地套餐总额度仍生效。失联期间多节点用量可能超出套餐总额度。需更新 Agent 和内核，设置送达节点后生效。" checked={String(data.settings?.agent_continue_when_disconnected ?? 'false') === 'true'} onChange={checked => void autoSaveSetting({ agent_continue_when_disconnected: checked }, '主控失联服务设置已保存')} disabled={Boolean(savingKey)} ariaLabel="主控失联后继续提供服务" />
      </SettingsGroup>
      <SettingsGroup title="OProto 链路">
        <SettingsSwitchRow
          label="冷链路 0-RTT"
          description="默认关闭。开启后，主控托管的 OProto TCP 链路可以在首包开流。接收端通过后台租约与本地重放表就地核验代际并拦截重放。"
          checked={String(data.settings?.oproto_cold_0rtt_enabled ?? 'false') === 'true'}
          onChange={checked => void autoSaveSetting({ oproto_cold_0rtt_enabled: checked }, 'OProto 冷链路设置已保存')}
          disabled={Boolean(savingKey)}
          ariaLabel="OProto 冷链路 0-RTT"
        />
      </SettingsGroup>
      <SettingsGroup title="资源下载" description="选择服务器安装和更新时的下载来源。订阅中继固定从主控下载。">
        <SettingsSwitchRow label="优先从 GitHub 下载" description="开启后优先从 GitHub 下载，无法下载时改用主控。" checked={data.settings?.resource_download_source === 'github'} onChange={checked => void autoSaveSetting({ resource_download_source: checked ? 'github' : 'controller' }, '资源下载来源已保存')} disabled={Boolean(savingKey)} ariaLabel="优先从 GitHub 下载资源" />
        <SettingsSwitchRow label="中国大陆主控优先" description="开启后，中国大陆服务器优先从主控下载资源，其他服务器遵循上方下载来源设置。" checked={data.settings?.resource_download_cn_controller !== false && data.settings?.resource_download_cn_controller !== 'false'} onChange={checked => void autoSaveSetting({ resource_download_cn_controller: checked }, '中国大陆下载偏好已保存')} disabled={Boolean(savingKey)} ariaLabel="中国大陆主控优先" />
      </SettingsGroup>
      <SettingsGroup title="网络优化" description="统一作用于所有服务器，在首次安装 Agent 时执行；已安装的服务器需重新安装才会生效。">
        <SettingsRow label="拥塞控制" description={`${bbrQdiscHints[bbrQdisc]}只在安装 Agent 时生效，作为之后生成接入命令的服务器的默认值；已生成过接入命令的服务器保持当时的选择，可在服务器设置中单独修改。失败不影响安装。`}>
          <Select aria-label="拥塞控制" value={bbrQdisc} onChange={handleBBRQdiscChange} disabled={Boolean(savingKey)} className="agent-select-field">
            {bbrQdiscOptions.map(option => <option key={option.value} value={option.value}>{option.value === 'fq' ? `${option.label}（默认）` : option.label}</option>)}
          </Select>
        </SettingsRow>
        {bbrQdisc === 'cake' && (
          <SettingsRow label="CAKE 带宽" description={cakeBandwidthHint} htmlFor="cake-bandwidth-mbit">
            <div className="agent-cake-bandwidth">
              <input id="cake-bandwidth-mbit" type="number" inputMode="numeric" min={0} max={cakeBandwidthMaxMbit} step={1} placeholder="不限速" value={cakeBandwidth} disabled={Boolean(savingKey)} onChange={event => setCakeBandwidth(event.target.value)} onKeyDown={event => { if (event.key === 'Enter') saveCakeBandwidth() }} aria-label="CAKE 带宽（Mbit/s）" aria-invalid={!isCakeBandwidthValid} className="agent-input-field" />
              <span className="agent-cake-unit">Mbit/s</span>
              <button type="button" onClick={saveCakeBandwidth} disabled={!isCakeBandwidthDirty || !isCakeBandwidthValid || Boolean(savingKey)}>保存</button>
            </div>
          </SettingsRow>
        )}
        <SettingsSwitchRow label="TCP 调优" description="写入固定的 TCP/UDP 缓冲区与转发参数，当前系统不支持的项自动跳过。" checked={serverDefaultTCPTuningEnabled} onChange={handleTCPTuningChange} disabled={Boolean(savingKey)} ariaLabel="TCP 调优" />
      </SettingsGroup>
      <SettingsGroup title="新服务器默认值" description="创建服务器时自动带入，可在创建窗口中单独修改。">
        <SettingsRow label="MTU" description="根据节点网络环境检测 MTU，并决定是否自动应用检测结果。">
          <Select aria-label="MTU" variant="segmented" value={serverDefaultMTUMode} onChange={handleMTUChange} disabled={Boolean(savingKey)}>
            {mtuModes.map(mode => <option key={mode} value={mode}>{mtuLabels[mode] || mode}</option>)}
          </Select>
        </SettingsRow>
        <SettingsRow label="时间校准" description="选择服务器校准时间的方式。">
          <Select variant="segmented" value={serverDefaultTimeCorrectionMode} onChange={handleTimeCorrectionChange} disabled={Boolean(savingKey)} aria-label="时间校准模式">
            <option value="off">关闭</option><option value="auto">自动</option><option value="ntp">逻辑校时</option>
          </Select>
        </SettingsRow>
        <SettingsDisclosure title="NTP 时间源" description="用于检测和校准服务器时间，通常无需修改。" summary={isNTPDirty ? '有未保存修改' : '已配置 3 个时间源'}>
          <div className="agent-ntp-list">
            {timeCheckNTPServers.map((value, index) => <input key={index} disabled={Boolean(savingKey)} value={value} onChange={event => {
              const newVal = event.target.value
              setTimeCheckNTPServers(current => current.map((item, itemIndex) => itemIndex === index ? newVal : item))
            }} placeholder={defaultTimeCheckNTPServers[index]} aria-label={`NTP 时间源 ${index + 1}`} className="agent-input-field" />)}
          </div>
          <div className="agent-ntp-actions"><button type="button" onClick={() => void saveNTPServers()} disabled={!isNTPDirty || timeCheckNTPServers.some(value => !value.trim()) || Boolean(savingKey)}>{savingKey === 'ntp-servers' ? '保存中...' : '保存 NTP 时间源'}</button></div>
        </SettingsDisclosure>
      </SettingsGroup>
      <SettingsGroup title="流量统计" description="设置流量统计和重置所用的时区。">
        <SettingsRow label="统计时区" description="用于计算流量重置时间。">
          <Select value={trafficTimezone} onChange={handleTimezoneChange} disabled={Boolean(savingKey)} aria-label="统计时区" className="agent-select-field">
            {!trafficTimezones.includes(trafficTimezone) && <option value={trafficTimezone}>{getTrafficTimezoneLabel(trafficTimezone)}</option>}
            {trafficTimezones.map(timezone => <option key={timezone} value={timezone}>{getTrafficTimezoneLabel(timezone)}</option>)}
          </Select>
        </SettingsRow>
      </SettingsGroup>
      <SettingsGroup title="监控数据" description="统一管理负载、公网延迟和地区延迟的历史数据。">
        <SettingsRow label="保留时间" description="缩短后会自动清理过期数据，删除后无法恢复。" htmlFor="server-monitoring-retention-days">
          <Select id="server-monitoring-retention-days" value={monitoringRetentionDays} onChange={handleMonitoringRetentionChange} disabled={Boolean(savingKey)} aria-label="服务器监控数据保留时间" aria-describedby="server-monitoring-retention-help">
            {monitoringRetentionOptions.map(days => <option key={days} value={days}>{days} 天</option>)}
          </Select>
        </SettingsRow>
      </SettingsGroup>
      <SettingsGroup collapsible title="维护操作" description="节点异常时，可重新下发配置。">
        <SettingsRow label="刷新全部节点" description="全部配置提升版本号后重新下发，包括节点配置、授权、运行时用户与探测计划，现有连接会短暂中断。">
          <div className="settings-actions">
            <button type="button" className="danger-ghost" onClick={() => void refreshAllRuntime()} disabled={Boolean(savingKey) || !confirm}>
              {savingKey === 'refresh-runtime' ? '下发中...' : '刷新全部节点配置'}
            </button>
          </div>
        </SettingsRow>
      </SettingsGroup>
    </section>
  )
}
