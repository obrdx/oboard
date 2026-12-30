// @vitest-environment jsdom
import React, { act } from 'react'
import { createRoot } from 'react-dom/client'
import { expect, it, vi } from 'vitest'
import { SystemQGATab } from './SystemQGATab'

it('keeps evidence and actual mode distinct from an unconfirmed policy', async () => {
  ;(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true
  const host = document.createElement('div')
  const root = createRoot(host)
  const requestV2 = vi.fn(async (_path:string, _init?:RequestInit)=>({
    online:true, desired:{revision:7,policy:{mode:'recommended', monitor:true, medium:false, deny:[]}},
    status:{service:'running',journal:'partial',protection:'observe',revision:5,dropped:0},
    events:[{id:'abc',at:'2026-12-30T00:00:00Z',last:'2026-12-30T00:00:00Z',reason:'修改账户密码',rpc:'guest-set-user-password',risk:'high',result:'未知',count:1}],
  }))
  try {
    await act(async()=>root.render(<SystemQGATab serverID={7} client={{requestV2}}/>))
    expect(host.textContent).toContain('尚未确认')
    expect(host.textContent).toContain('高危 · 修改账户密码 · 未知')
    expect(host.textContent).toContain('QGA 安全事件')
    const button = Array.from(host.querySelectorAll('button')).find(b=>b.textContent==='应用策略')!
    expect(button.disabled).toBe(true)
    await act(async()=>host.querySelectorAll<HTMLInputElement>('input[type=checkbox]')[2].click())
    await act(async()=>button.click())
    const post = requestV2.mock.calls.find(([path])=>path==='/servers/7/qga')!
    expect(JSON.parse(post[1]!.body as string)).toMatchObject({revision:7,policy:{mode:'recommended',monitor:true}})
  } finally { act(()=>root.unmount()); (globalThis as any).IS_REACT_ACT_ENVIRONMENT=false }
})
