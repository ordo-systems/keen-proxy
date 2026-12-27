import assert from 'node:assert/strict'
import { test } from 'node:test'
import { draftReview, type DraftReviewTranslator } from '../src/domain/draftReview.ts'
import type { Config } from '../src/types.ts'

const translate: DraftReviewTranslator = (key: string, params?: Record<string, number>) => {
  if (params) return `${key}:${params.n}`
  return key
}

function baseConfig(): Config {
  return {
    api: { listen: ':8080', token_file: 'panel.token' },
    lan: { interface: 'br0', wan: 'eth0' },
    dns: { listen: ':5353', upstreams: ['tls://dns.example'], fallback: '' },
    intercept: { mode: 'redirect', tcp_port: 12345, udp_port: 12346, fwmark: 1, route_table: 100 },
    geoip: { databases: [] },
    filters: { sources: [], exceptions: [] },
    connections: [{ id: 'vpn1', name: 'Office VPN', type: 'singbox', outbound: { type: 'direct' } }],
    subscriptions: [],
    groups: [{ name: 'Work', target: 'vpn1', entries: ['example.com'] }],
    networks: [],
    clients: [],
  }
}

test('draftReview runs purely with an injected translator without Vue or i18n globals', () => {
  const saved = baseConfig()
  const draft = baseConfig()
  draft.groups![0]!.target = 'direct'
  draft.dns.udp_fallback = '198.51.100.53:53'

  const sections = draftReview(saved, draft, () => undefined, translate)
  assert.deepEqual(sections.map(s => s.section), ['groups', 'dns'])
  assert.deepEqual(sections[0]!.rows, [
    { change: 'changed', name: 'Work', details: ['review.fields.target: Office VPN → target.direct'] },
  ])
  assert.deepEqual(sections[1]!.rows, [
    { change: 'changed', name: '', details: ['review.fields.udp_fallback: review.off → review.on'] },
  ])
})

test('local DNS records are reviewed as names with their addresses', () => {
  const saved = baseConfig()
  const draft = baseConfig()
  draft.dns.records = [{ name: '*.home.arpa', ip: '192.0.2.10' }, { name: 'nas.home.arpa', ip: '' }]
  assert.deepEqual(draftReview(saved, draft, () => undefined, translate)[0]!.rows, [
    { change: 'changed', name: '', details: ['review.fields.records: — → *.home.arpa (192.0.2.10), nas.home.arpa (—)'] },
  ])
})

test('Keenetic NDMS local DNS records toggle appears in DNS draft review', () => {
  const saved = baseConfig()
  const draft = baseConfig()
  draft.dns.ndms_records = true
  assert.deepEqual(draftReview(saved, draft, () => undefined, translate), [{
    section: 'dns',
    added: 0,
    changed: 1,
    removed: 0,
    rows: [{ change: 'changed', name: '', details: ['review.fields.ndms_records: — → review.on'] }],
  }])

  saved.dns.ndms_records = true
  delete draft.dns.ndms_records
  assert.deepEqual(draftReview(saved, draft, () => undefined, translate), [{
    section: 'dns',
    added: 0,
    changed: 1,
    removed: 0,
    rows: [{ change: 'changed', name: '', details: ['review.fields.ndms_records: review.on → —'] }],
  }])
})
