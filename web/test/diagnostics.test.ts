import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  sameAppliedConnection,
  sameAppliedDNS,
  dnsCheckStatusText,
  runAppliedDNSCheck,
  safeDiagnosticsReport,
  diagnosticErrorKey,
} from '../src/domain/diagnostics.ts'
import type { Config, Connection, DNSCheck, DNSConfig, Status, DiagnosticReport } from '../src/types.ts'
test('edited profile cannot borrow results from old applied definition', () => {
  const c: Connection = {
    id: 'one',
    name: 'One',
    type: 'link',
    link: 'vless://example',
  }
  assert.equal(sameAppliedConnection(c, { ...c }), true)
  assert.equal(
    sameAppliedConnection({ ...c, link: 'vless://changed' }, c),
    false,
  )
  assert.equal(sameAppliedConnection(c, undefined), false)
})
test('safe report cannot export raw GeoIP errors or arbitrary check errors', () => {
  const status = {
    geoip: { loaded: false, error: 'https://example.test/file?token=PRIVATE' },
    firewall: true,
    mode: 'redirect',
  } as Status
  const checks: DiagnosticReport = {
    connection: 'one',
    results: [
      {
        kind: 'https',
        ok: false,
        checked: '2026-11-06T10:00:00Z',
        latency_ms: 100,
        error: 'password=PRIVATE',
      },
    ],
  }
  const result = JSON.stringify(
    safeDiagnosticsReport(status, checks, 'one', true, false),
  )
  assert.equal(result.includes('PRIVATE'), false)
  assert.equal(result.includes('token='), false)
  assert.equal(JSON.parse(result).checks[0].ok, false)
})
test('safe report represents unavailable status and successful applied checks', () => {
  const empty = safeDiagnosticsReport(null, null, '', false, true)
  assert.equal(empty.status, null)
  assert.deepEqual(empty.checks, [])
  const status = {
    mode: 'tproxy',
    firewall: true,
    geoip: { loaded: true },
    restored: 0,
  } as Status
  const report: DiagnosticReport = {
    connection: 'one',
    results: [
      {
        kind: 'http',
        ok: true,
        checked: '2026-11-06T10:00:00Z',
        latency_ms: 42,
      },
    ],
  }
  const safe = safeDiagnosticsReport(status, report, 'one', false, false)
  assert.equal(safe.checks[0]!.error, undefined)
  assert.equal(safe.status?.geoip_loaded, true)
})
test('diagnostics never claims DNS route verification', () => {
  assert.equal(
    safeDiagnosticsReport(null, null, 'one', false, false).dns_route_verified,
    false,
  )
})
test('a disabled profile check maps to a translation key instead of transport text', () => {
  assert.equal(diagnosticErrorKey(new Error('disabled')), 'conn.unavailable')
  assert.equal(diagnosticErrorKey(new Error('password=PRIVATE')), 'ui.unavailable')
})
test('edited DNS draft cannot borrow results from old applied DNS settings', () => {
  const dns: DNSConfig = {
    listen: '127.0.0.1:5353',
    upstreams: ['https://dns.google/dns-query'],
    route: 'direct',
  }
  assert.equal(sameAppliedDNS(dns, { ...dns, upstreams: [...dns.upstreams] }), true)
  assert.equal(
    sameAppliedDNS({ ...dns, route: 'connection', connection: 'one' }, dns),
    false,
  )
  assert.equal(sameAppliedDNS(dns, undefined), false)
})
test('safe report includes sanitized DNS check results without claiming leak protection', () => {
  const withoutDNS = safeDiagnosticsReport(null, null, 'one', false, false)
  assert.equal(withoutDNS.dns_check, null)
  assert.equal(withoutDNS.dns_route_verified, false)

  const okDNS: DNSCheck = {
    rcode: 0,
    latency_ms: 18,
    route: 'direct',
  }
  const withOkDNS = safeDiagnosticsReport(null, null, 'one', false, false, okDNS)
  assert.equal(withOkDNS.dns_route_verified, false)
  assert.deepEqual(withOkDNS.dns_check, {
    ok: true,
    rcode: 0,
    latency_ms: 18,
    error: undefined,
  })

  const failedDNS: DNSCheck = {
    rcode: 2,
    latency_ms: 45,
    route: 'secret-tunnel-name',
    error: 'token=PRIVATE',
  }
  const serialized = JSON.stringify(
    safeDiagnosticsReport(null, null, 'one', false, false, failedDNS),
  )
  assert.equal(serialized.includes('PRIVATE'), false)
  assert.equal(serialized.includes('secret-tunnel-name'), false)
  const parsed = JSON.parse(serialized)
  assert.equal(parsed.dns_route_verified, false)
  assert.deepEqual(parsed.dns_check, {
    ok: false,
    rcode: 2,
    latency_ms: 45,
    error: 'check_failed',
  })

  const demoDNS: DNSCheck = {
    demo: true,
    rcode: 0,
    latency_ms: 0,
    route: 'demo',
    error: 'Demo: network requests are disabled',
  }
  const demoReport = safeDiagnosticsReport(null, null, 'one', false, true, demoDNS)
  assert.equal(demoReport.demo, true)
  assert.equal(demoReport.dns_check, null)
})
test('DNS check status text never labels non-zero RCODE without error text as NOERROR', () => {
  assert.equal(dnsCheckStatusText({ rcode: 0, latency_ms: 10, route: 'direct' }), 'NOERROR')
  assert.equal(dnsCheckStatusText({ rcode: 3, latency_ms: 10, route: 'direct' }), 'RCODE 3')
  assert.equal(
    dnsCheckStatusText({ rcode: 2, latency_ms: 10, route: 'direct', error: 'SERVFAIL' }),
    'SERVFAIL',
  )
})
test('applied DNS check refreshes saved config and aborts when applied DNS drifted', async () => {
  const draftDNS: DNSConfig = {
    listen: '127.0.0.1:5353',
    upstreams: ['https://dns.google/dns-query'],
    route: 'direct',
  }
  const initialApplied = { dns: { ...draftDNS, upstreams: [...draftDNS.upstreams] } } as Config
  const refreshedApplied = {
    dns: { ...draftDNS, route: 'connection', connection: 'vpn' },
  } as Config
  let applied = initialApplied
  let saved = JSON.stringify(applied)
  let probed = false
  let dnsResult: DNSCheck | null = { rcode: 0, latency_ms: 12, route: 'direct' }
  let dnsError = ''

  const ran = await runAppliedDNSCheck({
    syncConfig: async () => {
      applied = refreshedApplied
      saved = JSON.stringify(applied)
    },
    getSaved: () => saved,
    getDraftDNS: () => draftDNS,
    getApplied: () => applied,
    probe: async () => {
      probed = true
      return { rcode: 0, latency_ms: 5, route: 'direct' }
    },
    clear: () => {
      dnsResult = null
      dnsError = ''
    },
    onResult: (value) => {
      dnsResult = value
    },
    onError: () => {
      dnsError = 'ui.unavailable'
    },
  })

  assert.equal(ran, false)
  assert.equal(probed, false)
  assert.equal(dnsResult, null)
  assert.equal(dnsError, '')
})
test('failed DNS retry clears previous success and ignores late rejection after config edit', async () => {
  const draftDNS: DNSConfig = {
    listen: '127.0.0.1:5353',
    upstreams: ['https://dns.google/dns-query'],
    route: 'direct',
  }
  const applied = { dns: { ...draftDNS, upstreams: [...draftDNS.upstreams] } } as Config
  const saved = JSON.stringify(applied)
  let dnsResult: DNSCheck | null = { rcode: 0, latency_ms: 15, route: 'direct' }
  let dnsError = ''

  const failedRetry = await runAppliedDNSCheck({
    syncConfig: async () => {},
    getSaved: () => saved,
    getDraftDNS: () => draftDNS,
    getApplied: () => applied,
    probe: async () => {
      throw new Error('network down')
    },
    clear: () => {
      dnsResult = null
      dnsError = ''
    },
    onResult: (value) => {
      dnsResult = value
    },
    onError: (cause) => {
      dnsError = diagnosticErrorKey(cause)
    },
  })

  assert.equal(failedRetry, false)
  assert.equal(dnsResult, null)
  assert.equal(dnsError, 'ui.unavailable')
  assert.equal(safeDiagnosticsReport(null, null, 'one', false, false, dnsResult).dns_check, null)

  let rejectProbe!: (err: Error) => void
  const inFlight = runAppliedDNSCheck({
    syncConfig: async () => {},
    getSaved: () => saved,
    getDraftDNS: () => draftDNS,
    getApplied: () => applied,
    probe: () =>
      new Promise<DNSCheck>((_resolve, reject) => {
        rejectProbe = reject
      }),
    clear: () => {
      dnsResult = null
      dnsError = ''
    },
    onResult: (value) => {
      dnsResult = value
    },
    onError: (cause) => {
      dnsError = diagnosticErrorKey(cause)
    },
  })

  await Promise.resolve()
  draftDNS.route = 'connection'
  dnsError = ''
  rejectProbe(new Error('late failure'))
  await inFlight

  assert.equal(dnsResult, null)
  assert.equal(dnsError, '')
})
