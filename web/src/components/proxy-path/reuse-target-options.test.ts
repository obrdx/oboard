import { describe, expect, it } from 'vitest'
import { proxyPathGeneratedReuseCountKey } from './reuse-target-options'

describe('proxyPathGeneratedReuseCountKey', () => {
  it('keeps explicit generated protocols in their own reuse buckets', () => {
    expect(proxyPathGeneratedReuseCountKey({ chain_protocol: 'socks' })).toBe('socks')
    expect(proxyPathGeneratedReuseCountKey({ chain_protocol: 'oproto' })).toBe('oproto')
    expect(proxyPathGeneratedReuseCountKey({ chain_protocol: 'shadowsocks' })).toBe('shadowsocks:2022-blake3-aes-128-gcm')
  })

  it('uses the default OProto profile when the protocol is omitted', () => {
    expect(proxyPathGeneratedReuseCountKey({})).toBe('oproto')
    expect(proxyPathGeneratedReuseCountKey({ chain_protocol: 'unknown' })).toBeNull()
  })
})
