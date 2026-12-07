import { describe, expect, it } from 'vitest'
import { parseCustomDNSCandidates, parseDNSCandidate } from './dns-candidate'

describe('dns-candidate parsing', () => {
  it('brackets bare IPv6 addresses with and without explicit scheme', () => {
    expect(parseDNSCandidate('2001:4860:4860::8888', 'udp', 'r1')).toMatchObject({
      transport: 'udp',
      server: '2001:4860:4860::8888',
      port: 53,
    })
    expect(parseDNSCandidate('udp://2001:4860:4860::8888', 'udp', 'r2')).toMatchObject({
      transport: 'udp',
      server: '2001:4860:4860::8888',
      port: 53,
    })
    expect(parseDNSCandidate('tls://2606:4700:4700::1111', 'doh', 'r3')).toMatchObject({
      transport: 'dot',
      server: '2606:4700:4700::1111',
      port: 853,
    })
    expect(parseDNSCandidate('[2001:4860:4860::8888]:5353', 'udp', 'r4')).toMatchObject({
      transport: 'udp',
      server: '2001:4860:4860::8888',
      port: 5353,
    })
  })

  it('normalizes empty DoH path to /dns-query while preserving custom paths', () => {
    expect(parseDNSCandidate('https://dns.google', 'doh', 'h1')).toMatchObject({
      transport: 'doh',
      server: 'dns.google',
      port: 443,
      path: '/dns-query',
    })
    expect(parseDNSCandidate('https://dns.google/', 'doh', 'h2')).toMatchObject({
      transport: 'doh',
      server: 'dns.google',
      port: 443,
      path: '/dns-query',
    })
    expect(parseDNSCandidate('dns.google', 'doh', 'h3')).toMatchObject({
      transport: 'doh',
      server: 'dns.google',
      port: 443,
      path: '/dns-query',
    })
    expect(parseDNSCandidate('https://dns.google/custom-path', 'doh', 'h4')).toMatchObject({
      transport: 'doh',
      server: 'dns.google',
      port: 443,
      path: '/custom-path',
    })
  })

  it('parses mixed multi-line candidate lists without dropping IPv6 entries', () => {
    const parsed = parseCustomDNSCandidates('2001:4860:4860::8888\n1.1.1.1', 'bootstrap')
    expect(parsed).toHaveLength(2)
    expect(parsed[0].server).toBe('2001:4860:4860::8888')
    expect(parsed[1].server).toBe('1.1.1.1')
  })
})
