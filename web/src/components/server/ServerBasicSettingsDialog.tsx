import React, { useState } from 'react'
import { Loader2 } from 'lucide-react'
import { MotionDialogPanel } from '../ui/motion'
import { Select } from '../ui/select'
import { applyBillingAnchorReset, applyServerExpiryExtension, serverExpiryExtensionLabel, serverExpiryInputValue, serverExpiryOutputValue, serverExpiryQuickExtensions, serverTrafficCycleChanged, serverTrafficCycleLabel } from '../../server-expiry'
import { BILLING_CURRENCIES, billingCurrencySymbol, billingPriceInputValue, billingTermInvalid, formatBillingPriceHint, normalizeBillingCurrencyCode, parseBillingPriceInput } from '../../billing'
import { TrafficCycleChangeConfirmDialog } from './TrafficCycleChangeConfirmDialog'
import { FormField } from '../ui/form-field'
import type { Server, RegionMode } from '../proxy-path/types'

function normalizeRegionCode(code?: string) {
  const v = String(code||'').trim().toUpperCase()
  return /^[A-Z]{2}$/.test(v) ? v : ''
}
function regionLabel(code?: string) {
  const v = normalizeRegionCode(code)
  if (!v) return '地区待检测'
  const overrides: Record<string,string> = { CN:'中国', HK:'香港', MO:'澳门', TW:'台湾' }
  if (overrides[v]) return overrides[v]
  try {
    const dn = new (Intl as any).DisplayNames(['zh-CN'], { type:'region' })
    const l = dn?.of(v)
    return l && l!==v ? l : v
  } catch { return v }
}
function RegionFlag({ code, size=20 }: { code?: string; size?: number }) {
  const v = normalizeRegionCode(code)
  if (!v) return <span style={{ width:size, height:size, display:'inline-grid', placeContent:'center', fontSize: size*0.7 }}>🌐</span>
  const flag = String.fromCodePoint(...Array.from(v).map(c=>127397+c.charCodeAt(0)))
  return <span style={{ fontSize: size*0.85 }}>{flag}</span>
}

const regionOptions = (() => {
  try {
    const iso = new Set('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CP CR CU CV CW CX CY CZ DE DG DJ DK DM DO DZ EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU IC ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PC PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM UN US UY UZ VA VC VE VG VI VN VU WF WS XK XX YE YT ZA ZM ZW'.split(' '))
    const dn = typeof (Intl as any).DisplayNames === 'function' ? new (Intl as any).DisplayNames(['zh-CN'], { type:'region' }) : null
    const overrides: Record<string,string> = { CN:'中国', HK:'香港', MO:'澳门', TW:'台湾' }
    const vals: {code:string,label:string}[]=[]
    for (let a=65;a<=90;a++) for(let b=65;b<=90;b++){
      const code=String.fromCharCode(a,b)
      const localized=dn?.of(code)
      if(iso.has(code) && ((localized && localized!==code) || overrides[code])) vals.push({code,label: overrides[code] || localized})
    }
    return vals.sort((x,y)=>x.label.localeCompare(y.label,'zh-CN'))
  } catch { return [] }
})()

function ServerRegionField({ draft, update, servers }: { draft:any; update:(p:any)=>void; servers?: Server[] }) {
  // simplify: use Select
  return (
    <>
      <FormField label="地区模式">
        <Select
          value={draft.region_mode || 'auto'}
          onChange={e => {
            const nextMode = e.target.value as RegionMode
            update({
              region_mode: nextMode,
              ...(nextMode === 'manual' && !normalizeRegionCode(draft.region_code)
                ? { region_code: normalizeRegionCode(draft.detected_region_code) || 'US' }
                : {}),
            })
          }}
        >
          <option value="auto">自动识别</option>
          <option value="manual">手动指定</option>
        </Select>
      </FormField>
      { (draft.region_mode||'auto')==='manual' ? (
        <FormField label="手动地区">
          <Select value={normalizeRegionCode(draft.region_code) || normalizeRegionCode(draft.detected_region_code) || 'US'} onChange={e=>update({ region_code: e.target.value })}>
            {regionOptions.map(o=> <option key={o.code} value={o.code}>{o.label} ({o.code})</option>)}
          </Select>
        </FormField>
      ) : (
        <div className="access-note"><strong>自动识别</strong><span>当前识别为 {regionLabel(draft.detected_region_code)} {draft.detected_region_code ? `(${normalizeRegionCode(draft.detected_region_code)})` : ''}</span></div>
      )}
    </>
  )
}

export function ServerBasicSettingsDialog({ server, onCancel, onSubmit }: { server: Server; onCancel: () => void; onSubmit: (server:any)=>Promise<void> }) {
  const [draft, setDraft] = useState<any>(()=> ({
    ...server,
    region_mode: (server.region_mode||'auto') as RegionMode,
    region_code: server.region_code||'',
    detected_region_code: server.detected_region_code||'',
    service_start_at: serverExpiryInputValue((server as any).service_start_at),
    expires_at: serverExpiryInputValue(server.expires_at),
    expiry_long_term: Boolean(server.expiry_long_term),
    renewal_cycle: (server as any).renewal_cycle||'monthly',
    auto_renew_enabled: Boolean(server.auto_renew_enabled),
    expiry_notify_enabled: server.expiry_notify_enabled!==false,
    billing_price: billingPriceInputValue(server.billing_price),
    billing_currency: normalizeBillingCurrencyCode(server.billing_currency),
    display_tags: Array.isArray(server.display_tags)? server.display_tags: [],
  }))
  const [saving, setSaving]=useState(false)
  const [cycleConfirmOpen, setCycleConfirmOpen]=useState(false)
  const update = (patch:any)=> setDraft((old:any)=> applyBillingAnchorReset(old, patch))
  const cycleChanged = serverTrafficCycleChanged(server, draft)
  const oneTimeRangeInvalid = billingTermInvalid(draft.renewal_cycle, draft.service_start_at, draft.expires_at)
  const executeSubmit = async(resetTrafficOnCycleChange?: boolean)=>{
    if(saving) return
    if(!String(draft.name||'').trim()) return
    setSaving(true)
    try{
      const manualRegionCode = draft.region_mode === 'manual'
        ? (normalizeRegionCode(draft.region_code) || normalizeRegionCode(draft.detected_region_code) || 'US')
        : draft.region_code
      const parsedPrice = parseBillingPriceInput(draft.billing_price)
      const payload: Record<string, any> = {
        ...draft,
        region_code: manualRegionCode,
        service_start_at: draft.service_start_at ? (serverExpiryOutputValue(draft.service_start_at) ?? null) : null,
        clear_service_start_at: !draft.service_start_at,
        expires_at: draft.expiry_long_term ? null : (draft.expires_at ? (serverExpiryOutputValue(draft.expires_at) ?? null) : null),
        clear_expires_at: Boolean(draft.expiry_long_term) || !draft.expires_at,
        expiry_long_term: Boolean(draft.expiry_long_term),
        auto_renew_enabled: draft.expiry_long_term || draft.renewal_cycle === 'one_time' ? false : Boolean(draft.auto_renew_enabled),
        billing_price: parsedPrice,
        clear_billing_price: parsedPrice === null,
        billing_currency: normalizeBillingCurrencyCode(draft.billing_currency),
      }
      if (resetTrafficOnCycleChange !== undefined) {
        payload.reset_traffic_on_cycle_change = resetTrafficOnCycleChange
      }
      await onSubmit(payload)
      setCycleConfirmOpen(false)
    } finally{ setSaving(false) }
  }
  const submit = async()=>{
    if(saving || oneTimeRangeInvalid) return
    if(!String(draft.name||'').trim()) return
    if (cycleChanged) {
      setCycleConfirmOpen(true)
      return
    }
    await executeSubmit()
  }
  const regionPreview = draft.region_mode==='manual' ? normalizeRegionCode(draft.region_code) : normalizeRegionCode(draft.detected_region_code)
  return (
    <MotionDialogPanel onCancel={saving ? () => undefined : onCancel} className="server-dialog server-basic-settings-dialog" placement="right">
      <header className="dialog-head">
        <div>
          <h2>基础设置 · {server.name || `服务器 #${server.id}`}</h2>
          <p className="muted">服务器名称、地区与生命周期</p>
        </div>
        <button className="ghost dialog-close icon-button" onClick={onCancel} disabled={saving} aria-label="关闭">×</button>
      </header>
      <div className="dialog-body">
        <div className="form server-dialog-form labeled-form">
          <div className="form-section-title">基本信息</div>
          <FormField label="服务器名称" required>
            <input value={draft.name||''} onChange={e=>update({name: e.target.value})} placeholder="例如：server-1" />
          </FormField>
          <ServerRegionField draft={draft} update={update} />
          {regionPreview ? <div className="access-note"><span>预览：<RegionFlag code={regionPreview} size={16}/> {regionLabel(regionPreview)} ({regionPreview})</span></div> : null}

          <div className="form-section-title">生命周期</div>
          <FormField label="计费开始日" hint="用于推导流量重置日，留空则按到期日">
            <input type="date" value={draft.service_start_at||''} onChange={e=>update({service_start_at: e.target.value})} />
          </FormField>
          <FormField label="到期日" hint={draft.expiry_long_term ? '长期有效，适用于弹性实例或按量计费服务器' : '留空表示不追踪到期'}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <input
                  type="checkbox"
                  checked={Boolean(draft.expiry_long_term)}
                  onChange={e => update(e.target.checked ? { expiry_long_term: true, expires_at: '', auto_renew_enabled: false } : { expiry_long_term: false })}
                />
                <span>长期（弹性 / 按量计费，无固定到期日）</span>
              </label>
              {!draft.expiry_long_term ? (
                <>
                  <input type="date" value={draft.expires_at||''} onChange={e=>update({expires_at: e.target.value, expiry_long_term: false})} />
                  <div className="server-expiry-quick-row">
                    <span>快速延长</span>
                    {serverExpiryQuickExtensions.map(extension=>{
                      const label = serverExpiryExtensionLabel(extension)
                      return <button key={label} type="button" className="ghost" onClick={()=>update({expires_at: applyServerExpiryExtension(draft.expires_at || '', extension), expiry_long_term: false})}>+{label}</button>
                    })}
                  </div>
                </>
              ) : null}
            </div>
          </FormField>
          {cycleChanged ? (
            <div className="access-note">
              <strong>流量重置周期将同步调整</strong>
              <span>将由「{serverTrafficCycleLabel(server.traffic_reset_mode, server.traffic_reset_day)}」变更为「{serverTrafficCycleLabel(draft.traffic_reset_mode, draft.traffic_reset_day)}」，保存时将询问是否重置当前周期流量。</span>
            </div>
          ) : null}
          <FormField label="计费周期" hint={draft.renewal_cycle === 'one_time' ? '一次性付费不自动续期；配置起止日期后按区间天数折算月度支出' : '用于自动续期顺延及实例月度支出折算'}>
            <Select
              value={draft.renewal_cycle || 'monthly'}
              onChange={e => {
                const nextCycle = e.target.value
                update(nextCycle === 'one_time' ? { renewal_cycle: nextCycle, auto_renew_enabled: false } : { renewal_cycle: nextCycle })
              }}
            >
              <option value="monthly">月付</option>
              <option value="quarterly">季付</option>
              <option value="semiannual">半年付</option>
              <option value="annual">年付</option>
              <option value="one_time">一次性</option>
            </Select>
          </FormField>
          <FormField label={draft.renewal_cycle === 'one_time' ? '一次性总价' : '实例价格'} hint={draft.renewal_cycle === 'one_time' ? '一次性付款总额；留空为未配置，填写 0 表示零费用实例。' : '周期费用；留空为未配置，填写 0 表示零费用实例。'}>
            <div style={{ display:'flex', gap:8, alignItems:'center' }}>
              <Select value={normalizeBillingCurrencyCode(draft.billing_currency)} onChange={e=>update({billing_currency: e.target.value})} aria-label="计费币种" style={{ width: 132, flexShrink: 0 }}>
                {BILLING_CURRENCIES.map(item => <option key={item.code} value={item.code}>{item.code} ({item.symbol})</option>)}
              </Select>
              <input
                type="number"
                min={0}
                max={10000000}
                step="0.01"
                value={draft.billing_price ?? ''}
                onChange={e=>update({billing_price: e.target.value})}
                placeholder={`输入金额，如 ${billingCurrencySymbol(draft.billing_currency)}29.90`}
                aria-label="实例价格"
              />
            </div>
            {oneTimeRangeInvalid ? (
              <p className="ss-error" role="alert">到期日期必须晚于计费开始日期。</p>
            ) : (
              <p className="muted" style={{ margin: '6px 0 0', fontSize: 12 }}>
                {formatBillingPriceHint(parseBillingPriceInput(draft.billing_price), draft.billing_currency, draft.renewal_cycle, draft.service_start_at, draft.expires_at)}
              </p>
            )}
          </FormField>
          <FormField label="自动续期" hint={draft.expiry_long_term ? '长期实例不适用自动续期' : draft.renewal_cycle === 'one_time' ? '一次性付费不适用自动续期' : '到期后保留 3 天宽限期，第 3 天自动顺延'}>
            <label style={{display:'inline-flex', alignItems:'center', gap:6}}>
              <input type="checkbox" disabled={Boolean(draft.expiry_long_term) || draft.renewal_cycle === 'one_time'} checked={draft.expiry_long_term || draft.renewal_cycle === 'one_time' ? false : Boolean(draft.auto_renew_enabled)} onChange={e=>update({auto_renew_enabled: e.target.checked})} />
              <span>开启自动续期</span>
            </label>
          </FormField>
          <FormField label="到期提醒">
            <label style={{display:'inline-flex', alignItems:'center', gap:6}}>
              <input type="checkbox" checked={draft.expiry_notify_enabled!==false} onChange={e=>update({expiry_notify_enabled: e.target.checked})} />
              <span>到期前按通知设置提醒</span>
            </label>
          </FormField>
        </div>
      </div>
      <footer className="dialog-actions">
        <button className="ghost" onClick={onCancel} disabled={saving}>取消</button>
        <button onClick={()=>void submit()} disabled={saving || oneTimeRangeInvalid || !String(draft.name||'').trim()} aria-busy={saving}>{saving && <Loader2 size={15} className="spin" aria-hidden="true" />}{saving? '保存中…':'保存修改'}</button>
      </footer>
      <TrafficCycleChangeConfirmDialog
        isOpen={cycleConfirmOpen}
        fromLabel={serverTrafficCycleLabel(server.traffic_reset_mode, server.traffic_reset_day)}
        toLabel={serverTrafficCycleLabel(draft.traffic_reset_mode, draft.traffic_reset_day)}
        busy={saving}
        onCancel={() => setCycleConfirmOpen(false)}
        onRecalculate={() => void executeSubmit(false)}
        onReset={() => void executeSubmit(true)}
      />
    </MotionDialogPanel>
  )
}
