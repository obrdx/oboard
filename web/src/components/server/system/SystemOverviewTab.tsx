import React from 'react'
import type { Server } from '../../proxy-path/types'
import { hostUptimeLabel } from '../fleet/fleet-format'

function formatBytes(v:number){
  if(!v) return '0 B'
  const units=['B','KB','MB','GB','TB']; let n=Number(v); let i=0; while(n>=1024 && i<units.length-1){n/=1024;i++}
  return `${n>=10||i===0 ? n.toFixed(0):n.toFixed(1)} ${units[i]}`
}
function formatTableTime(v:string){ const d=new Date(v); if(Number.isNaN(d.getTime())) return v; const pad=(n:number)=>String(n).padStart(2,'0'); return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}` }

export function SystemOverviewTab({ server }: { server: Server }) {
  const isOnline = server.agent_health ? server.agent_health.heartbeat_online : String(server.status || '').toLowerCase() === 'online'
  const coreStatus = !isOnline
    ? { tone: 'fail', label: '未知（节点离线）' }
    : server.agent_health
      ? (server.agent_health.config_applied
          ? { tone: 'ok', label: '配置已应用' }
          : { tone: 'fail', label: '配置未应用' })
      : { tone: '', label: '未上报' }
  return (
    <div className="server-system-overview">
      <section className="server-detail-section">
        <h3>系统</h3>
        <dl className="server-detail-grid">
          <div className="server-about-item"><dt className="server-about-label">系统</dt><dd className="server-about-value">{server.distro_name || server.os || '—'} {server.distro_version||''}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">Kernel</dt><dd className="server-about-value">{(server as any).kernel_version || '—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">架构</dt><dd className="server-about-value">{server.arch||'—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">运行时间</dt><dd className="server-about-value">{hostUptimeLabel(server) || '—'}</dd></div>
        </dl>
      </section>
      <section className="server-detail-section">
        <h3>资源</h3>
        <dl className="server-detail-grid">
          <div className="server-about-item"><dt className="server-about-label">CPU</dt><dd className="server-about-value">{Number.isFinite(server.cpu_usage_percent) ? `${Number(server.cpu_usage_percent).toFixed(1)}%` : '—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">内存</dt><dd className="server-about-value">{server.memory_total_bytes ? `${formatBytes(server.memory_used_bytes||0)} / ${formatBytes(server.memory_total_bytes)}` : '—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">Swap</dt><dd className="server-about-value">{server.swap_total_bytes ? `${formatBytes(server.swap_used_bytes||0)} / ${formatBytes(server.swap_total_bytes)}` : '未启用'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">磁盘</dt><dd className="server-about-value">{server.disk_total_bytes ? `${formatBytes(server.disk_bytes||0)} / ${formatBytes(server.disk_total_bytes)}` : formatBytes(server.disk_bytes||0) || '—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">连接数</dt><dd className="server-about-value">TCP {server.tcp_connection_count||0} · UDP {server.udp_connection_count||0}</dd></div>
        </dl>
      </section>
      <section className="server-detail-section">
        <h3>OBoard 服务</h3>
        <dl className="server-detail-grid">
          <div className="server-about-item"><dt className="server-about-label">oboard-agent</dt><dd className={`server-about-value ${isOnline?'ok':'fail'}`}>● {isOnline?'在线':'离线'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">oboard-sb</dt><dd className={`server-about-value ${coreStatus.tone}`.trim()}>● {coreStatus.label}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">Agent 版本</dt><dd className="server-about-value">{server.agent_version||'—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">Kernel 版本</dt><dd className="server-about-value">{server.sing_box_version||'—'}</dd></div>
          <div className="server-about-item"><dt className="server-about-label">最后心跳</dt><dd className="server-about-value">{server.telemetry_updated_at ? formatTableTime(server.telemetry_updated_at) : '—'}</dd></div>
        </dl>
      </section>
    </div>
  )
}
