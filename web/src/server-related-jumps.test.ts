// @vitest-environment node
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

const mainSource = readFileSync(path.resolve(__dirname, 'main.tsx'), 'utf8')
const certDialogsSource = readFileSync(path.resolve(__dirname, 'components/settings/certificates/CertificateDialogs.tsx'), 'utf8')

describe('Server related key-management jumps', () => {
  it('exposes jumps to the selected server DNS panel and domain accounts', () => {
    expect(mainSource).toMatch(/function openServerPanel\(/)
    expect(mainSource).toMatch(/function ServerRelatedJumps\(/)
    expect(mainSource).toMatch(/openServerPanel\(id, 'network', 'dns'\)/)
    expect(mainSource).toMatch(/goTab\('dns-records'\)/)
    expect(mainSource).toMatch(/<ServerRelatedJumps serverID=\{Number\(draft\.server_id/)
    expect(mainSource).toMatch(/renderRelatedJumps=\{serverID => <ServerRelatedJumps serverID=\{serverID\} \/>\}/)
    expect(certDialogsSource).toMatch(/renderRelatedJumps\?\.\(Number\(draft\.issuance_server_id/)
  })
})
