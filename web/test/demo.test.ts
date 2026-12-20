import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createDemo } from '../src/demo/model.ts'
import type { Group } from '../src/types.ts'

test('demo Apply owns copies, retains previous state and resets per instance', () => {
  const demo = createDemo()
  const draft = demo.config()
  draft.groups![0]!.name = 'Edited draft'
  assert.notEqual(demo.config().groups![0]!.name, 'Edited draft')
  const original = demo.config()
  demo.save(draft)
  draft.groups![0]!.name = 'Later mutation'
  assert.equal(demo.config().groups![0]!.name, 'Edited draft')
  assert.deepEqual(demo.previous(), original)
  assert.deepEqual(createDemo().config(), original)
})

test('demo rejects invalid configurations without changing saved state', () => {
  const demo = createDemo()
  const before = demo.config()
  const invalid = demo.config()
  invalid.groups![0]!.target = 'missing'
  assert.throws(() => demo.save(invalid), /target/i)
  assert.deepEqual(demo.config(), before)
  const numeric = demo.config()
  numeric.groups![0]!.entries = ['*.10']
  assert.throws(() => demo.save(numeric), /not a domain/i)
  assert.deepEqual(demo.config(), before)
  const duplicate = demo.config()
  duplicate.connections!.push(duplicate.connections![0]!)
  assert.throws(() => demo.validate(duplicate), /unique/i)
})

test('demo validates dedicated UDP groups, preserving saved state on invalid Apply', () => {
  const demo = createDemo()
  const before = demo.config()
  const udp: Group = { name: 'Voice', target: 'direct', entries: [], udp_ports: ['3478', '50000-50100'] }
  const invalidCases: [Partial<Group>, RegExp][] = [
    [{ udp_ports: ['3478', '52-54'] }, /udp_ports/],
    [{ udp_ports: [3478 as unknown as string] }, /udp_ports/],
    [{ entries: ['voice.example'] }, /cannot be combined/],
    [{ countries: ['US'] }, /cannot be combined/],
    [{ categories: ['GOOGLE'] }, /cannot be combined/],
    [{ except: true }, /cannot be combined/],
    [{ preset: { id: 'sample-work', version: 'demo', base: [], auto_update: false } }, /cannot be combined/],
    [{ target: 'block' }, /cannot target Block/],
    [{ target: 'missing' }, /Unknown group target/],
    [{ udp_ports: '3478' as unknown as string[] }, /list of strings/],
    [{ udp_ports: ['+3478'], disabled: true }, /udp_ports/],
  ]
  for (const [patch, error] of invalidCases) {
    const config = { ...before, groups: [...before.groups!, { ...udp, ...patch }] }
    assert.throws(() => demo.validate(config), error)
    assert.throws(() => demo.save(config), error)
    assert.deepEqual(demo.config(), before)
  }

  const config = { ...before, groups: [...before.groups!, udp] }
  const index = config.groups.length - 1
  assert.throws(() => demo.preview(config, 'sample-work', 'direct', index), /cannot replace/)
  const redirect = { ...config, intercept: { ...config.intercept, mode: 'redirect' as const } }
  assert.throws(() => demo.save(redirect), /requires TPROXY/)
  assert.deepEqual(demo.config(), before)

  const subscription = before.subscriptions![0]!.id
  config.groups[index] = { ...udp, target: subscription }
  demo.validate(config)
  assert.deepEqual(demo.config(), before)
  demo.save(config)
  assert.deepEqual(demo.config().groups?.[index], { ...udp, target: subscription })
  assert.deepEqual(demo.previous(), before)
  assert.deepEqual(demo.domains().records.map(record => record.name), createDemo().domains().records.map(record => record.name))

  const disabled = { ...udp, disabled: true }
  redirect.groups = [...before.groups!, disabled, { name: 'Plain', target: 'direct', entries: ['plain.test'], udp_ports: [] }]
  demo.save(redirect)
  assert.deepEqual(demo.config().groups?.[index], disabled)
  assert.deepEqual(demo.config().groups?.[index + 1], { name: 'Plain', target: 'direct', entries: ['plain.test'] })
})

test('demo keeps a file log level without a memory limit and rejects unknown levels', () => {
  const demo = createDemo()
  demo.save({ ...demo.config(), system: { log_level: 'silent' } })
  assert.throws(() => demo.save({ ...demo.config(), system: { log_level: 'verbose' as never } }), /log_level/)
  assert.deepEqual(demo.config().system, { log_level: 'silent' })
})

test('demo memory limit survives Apply, omits a clear, and rejects invalid values', () => {
  const demo = createDemo()
  assert.equal(demo.config().system, undefined)

  const positive = demo.config()
  positive.system = { memory_limit_mib: 400 }
  demo.save(positive)
  assert.equal(demo.config().system?.memory_limit_mib, 400)

  const before = demo.config()
  for (const value of [0, -1, 1.5, 8_796_093_022_208]) {
    const invalid = demo.config()
    invalid.system = { memory_limit_mib: value }
    assert.throws(() => demo.save(invalid))
    assert.deepEqual(demo.config(), before)
  }

  const smallest = demo.config()
  smallest.system = { memory_limit_mib: 1 }
  demo.save(smallest)
  assert.equal(demo.config().system?.memory_limit_mib, 1)

  const maxed = demo.config()
  maxed.system = { memory_limit_mib: 8_796_093_022_207 }
  demo.save(maxed)
  assert.equal(demo.config().system?.memory_limit_mib, 8_796_093_022_207)

  const cleared = demo.config()
  delete cleared.system
  demo.save(cleared)
  assert.equal(demo.config().system, undefined)
  assert.equal(Object.hasOwn(demo.config(), 'system'), false)

  const explicitNull = demo.config()
  explicitNull.system = { memory_limit_mib: null }
  demo.save(explicitNull)
  assert.equal(demo.config().system, undefined)
})

test('preset preview changes only a returned draft and rejects unknown presets', () => {
  const demo = createDemo()
  const before = demo.config()
  const preview = demo.preview(before, 'sample-work', 'nl')
  const group = preview.config.groups!.at(-1)!
  assert.equal(group.target, 'nl')
  assert.equal(group.preset!.auto_update, false)
  assert.deepEqual(preview.diff.added, ['192.0.2.20/32', 'meet.example.com', 'work.example.com'])
  assert.deepEqual(group.entries, preview.diff.added)
  assert.deepEqual(group.preset!.base, group.entries)
  assert.deepEqual(demo.config(), before)
  assert.deepEqual(before, demo.config())
  assert.throws(() => demo.preview(before, 'unknown', 'nl'), /preset/i)
})

test('all diagnostic and DNS data is explicitly simulated', () => {
  const demo = createDemo()
  assert.equal(demo.status().connections, 5)
  assert.equal(demo.status().groups, 7)
  assert.equal(demo.status().entries, 18)
  assert.equal(demo.status().health?.fi?.ok, true)
  assert.equal(demo.status().mode, 'tproxy')
  assert.ok(demo.status().geoip.built)
  assert.equal(demo.diagnostics('fi').demo, true)
  assert.deepEqual(demo.diagnostics('fi').results.map(r => r.kind), ['http', 'https', 'transfer'])
  assert.equal(demo.diagnostics('fi').results.at(-1)!.bytes, 65536)
  assert.ok(demo.diagnostics('fi').results.every(r => r.ok && Number.isFinite(r.latency_ms)))
  assert.throws(() => demo.diagnostics('missing'), /connection/i)
  assert.equal(demo.domains(['work.example.com']).demo, true)
  assert.equal(demo.domains(['bad.invalid']).records[0]!.error, 'Synthetic NXDOMAIN')
  assert.deepEqual(demo.domains(['example.com', 'example.com']).records.map(r => r.name), ['example.com'])
  assert.equal(demo.domains(['bad.invalid']).records[0]!.addresses.length, 0)
  const record = demo.domains(['example.com']).records[0]!
  assert.ok(Date.parse(record.addresses[0]!.expires_at) > Date.parse(record.checked_at))
})

test('empty optional collections still render status, history and a preset preview', () => {
  const demo = createDemo()
  const config = demo.config()
  config.connections = null
  config.groups = null
  config.clients = null
  demo.save(config)
  const status = demo.status()
  assert.equal(status.connections, 0)
  assert.equal(status.groups, 0)
  assert.equal(status.clients, 0)
  assert.equal(status.entries, 0)
  assert.equal(demo.domains().records.length, 0)
  assert.deepEqual(demo.stats().outbounds!.map(o => o.tag), ['direct'])
  assert.throws(() => demo.diagnostics('fi'), /connection/)
  assert.equal(demo.preview(config, 'sample-work', 'direct', 0).config.groups!.length, 1)
})

test('synthetic traffic and journal records stay consistent with configured profiles', () => {
  const demo = createDemo()
  const stats = demo.stats()
  assert.deepEqual(stats.outbounds!.map(o => o.tag), ['fi', 'nl', 'de', 'sub-demo-a1', 'sub-demo-b2', 'direct'])
  assert.equal(stats.outbounds![0]!.series!.length, 60)
  for (const kind of ['routes', 'audit', 'system'] as const) assert.ok(demo.journal(kind).entries.length > 0)
  assert.ok(demo.domains().records.length > 0)
  const config = demo.config()
  config.connections = []
  config.groups = []
  demo.save(config)
  assert.equal(demo.status().connections, 0)
  assert.deepEqual(demo.status().health, {})
})

test('the demo advances one coherent sample and route event per polling interval', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const first = demo.stats().outbounds![0]!
  const latest = demo.journal('routes').entries[0]!
  assert.equal(first.series!.at(-1)!.t, now)
  assert.deepEqual(demo.stats().outbounds![0], first)
  now += 3000
  const next = demo.stats().outbounds![0]!
  assert.deepEqual(next.series!.slice(0, -1), first.series!.slice(1))
  assert.equal(next.series!.at(-1)!.down, next.down)
  assert.equal(next.series!.at(-1)!.up, next.up)
  assert.equal(next.down, (next.down_total - first.down_total) * 8 / 3)
  assert.equal(next.up, (next.up_total - first.up_total) * 8 / 3)
  assert.notEqual(next.down, first.down)
  const route = demo.journal('routes').entries[0]!
  assert.ok(route.id > latest.id)
  assert.equal(Date.parse(route.time), next.series!.at(-1)!.t)
  assert.ok(demo.stats().outbounds!.find(o => o.tag === route.outbound)!.top!.some(h => h.host === route.host))
  now -= 3000
  assert.deepEqual(demo.stats().outbounds![0], next)
  assert.equal(demo.stats(false).outbounds![0]!.series, null)
})

test('simulated samples stay in range and counters grow across traffic peaks', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  for (let i = 0; i < 30; i++) {
    const before = demo.stats(false)
    now += 3000
    const after = demo.stats(false)
    assert.ok(after.system.cpu >= 0 && after.system.cpu <= 100)
    assert.ok(after.system.mem_pct > 0 && after.system.mem_pct < 100)
    const process = after.system.process
    assert.ok(process && process.cpu !== undefined && process.cpu >= 0 && process.cpu <= after.system.cpu)
    assert.ok(process.rss_bytes > 0 && process.rss_bytes <= after.system.mem_mb * 1024 ** 2)
    for (const [index, outbound] of after.outbounds!.entries()) {
      assert.ok(outbound.down > outbound.up && outbound.up > 0)
      assert.ok(outbound.peak_down >= outbound.down && outbound.peak_unique >= outbound.unique)
      assert.ok(outbound.active >= outbound.unique && outbound.unique > 0)
      assert.ok(outbound.down_total > before.outbounds![index]!.down_total)
      assert.ok(outbound.up_total > before.outbounds![index]!.up_total)
      assert.ok(outbound.top!.every(host => host.last_seen === now && host.requests > 0))
      assert.ok(outbound.top!.reduce((sum, host) => sum + host.down, 0) <= outbound.down_total)
    }
  }
})

test('demo journal filters, paginates and keeps prior routes after Apply', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const first = demo.journal('routes', { limit: 1 })
  assert.equal(first.entries.length, 1)
  assert.equal(first.has_more, true)
  assert.ok(demo.journal('routes', { before: first.entries[0]!.id }).entries.every(e => e.id < first.entries[0]!.id))
  assert.ok(demo.journal('routes', { q: 'missing.example' }).entries.length === 0)
  assert.ok(first.facets.outbound!.length > 1)
  const filtered = demo.journal('routes', { outbound: first.entries[0]!.outbound, q: 'EXAMPLE.COM' })
  assert.ok(filtered.entries.length > 0)
  assert.ok(filtered.entries.every(e => e.outbound === first.entries[0]!.outbound))
  assert.equal(demo.journal('routes', { limit: 12 }).has_more, false)
  const config = demo.config()
  config.clients!.find(c => c.mac === '02:00:00:00:00:10')!.name = 'New phone'
  assert.equal(demo.journal('routes', { q: 'New phone' }).entries.length, 0)
  config.connections = []
  config.groups = []
  demo.save(config)
  now += 3000
  const newest = demo.journal('routes').entries
  assert.equal(newest[0]!.client_name, 'New phone')
  assert.equal(newest[0]!.outbound, 'direct')
  assert.deepEqual(newest[1], first.entries[0])
  assert.equal(demo.journal('audit').entries[0]!.action, 'config.apply')
  const firstApply = demo.journal('audit').entries[0]!
  demo.save(config)
  assert.ok(demo.journal('audit').entries[0]!.id > firstApply.id)
  now += 24 * 60 * 60 * 1000
  const history = demo.journal('routes', { limit: 500 }).entries
  assert.equal(history.length, 120)
  assert.equal(Date.parse(history[0]!.time), now)
  assert.equal(Date.parse(history.at(-1)!.time), now - 119 * 3000)
})

test('preset updates report removed entries and retain their position', () => {
  const demo = createDemo()
  const config = demo.config()
  const old = config.groups![0]!.entries.slice()
  const result = demo.preview(config, 'sample-work', 'direct', 0)
  assert.equal(result.config.groups!.length, config.groups!.length)
  assert.equal(result.config.groups![0]!.preset!.id, 'sample-work')
  assert.deepEqual(result.diff.removed, old)
  const emptyId = demo.config()
  emptyId.connections![0]!.id = ''
  assert.throws(() => demo.validate(emptyId), /non-empty/i)
})

test('demo preset updates keep removed managed prefixes out and retain manual entries', () => {
  const demo = createDemo()
  const draft = demo.preview(demo.config(), 'sample-work', 'direct').config
  const index = draft.groups!.length - 1
  const group = draft.groups![index]!
  const removed = '192.0.2.20/32'
  const manual = '192.0.2.19/32'
  group.entries = group.entries.filter(entry => entry !== removed).concat(manual)
  group.preset!.auto_update = true
  const first = demo.preview(draft, 'sample-work', 'direct', index)
  const second = demo.preview(first.config, 'sample-work', 'direct', index)
  for (const preview of [first, second]) {
    assert.deepEqual(preview.diff, { added: [], removed: [] })
    assert.deepEqual(preview.config.groups![index]!.entries, [manual, 'meet.example.com', 'work.example.com'])
    assert.equal(preview.config.groups![index]!.preset!.auto_update, true)
  }
})

test('demo preview skips a newly bundled CIDR covered by a deleted or disabled prefix', () => {
  for (const disabled of [false, true]) {
    const demo = createDemo()
    const draft = demo.preview(demo.config(), 'sample-work', 'direct').config
    const index = draft.groups!.length - 1
    const group = draft.groups![index]!
    const oldPrefix = '192.0.2.0/24'
    group.preset!.base = group.preset!.base.map(entry => entry === '192.0.2.20/32' ? oldPrefix : entry)
    group.entries = group.entries.filter(entry => entry !== '192.0.2.20/32')
    if (disabled) {
      group.entries.push(oldPrefix)
      group.disabled_entries = [oldPrefix]
    }
    const preview = demo.preview(draft, 'sample-work', 'direct', index)
    assert.ok(!preview.config.groups![index]!.entries.includes('192.0.2.20/32'))
    assert.deepEqual(preview.diff.added, [])
  }
})

test('demo preset treats equivalent IP entries alike and does not resolve prefixes', () => {
  const demo = createDemo()
  const draft = demo.preview(demo.config(), 'sample-work', 'direct').config
  const index = draft.groups!.length - 1
  const group = draft.groups![index]!
  group.entries = group.entries.map(entry => entry === '192.0.2.20/32' ? '192.0.2.20' : entry)
  const preview = demo.preview(draft, 'sample-work', 'direct', index)
  assert.deepEqual(preview.diff, { added: [], removed: [] })
  demo.save(preview.config)
  const names = new Set(demo.domains().records.map(record => record.name))
  assert.ok(names.has('meet.example.com'))
  assert.ok(names.has('work.example.com'))
  assert.ok(!names.has('192.0.2.20/32'))
})

test('demo routing skips a disabled connection and entry and keeps preset switches', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const config = demo.config()
  config.connections![0]!.disabled = true
  config.groups![1]!.disabled_entries = ['chatgpt.com']
  demo.save(config)
  assert.equal(demo.status().health?.fi, undefined)
  assert.equal(demo.status().health?.nl?.ok, true)
  assert.equal(demo.status().failover?.fi?.active, 'nl')
  assert.throws(() => demo.diagnostics('fi'), /disabled/)
  assert.equal(demo.diagnostics('nl').demo, true)
  const idle = demo.stats(false).outbounds!.find((outbound) => outbound.tag === 'fi')!
  assert.equal(idle.active, 0)
  assert.equal(idle.down, 0)
  assert.ok(!demo.domains().records.some((record) => record.name === 'chatgpt.com'))
  assert.ok(demo.domains().records.some((record) => record.name === 'openai.com'))
  now += 3000
  assert.notEqual(demo.journal('routes').entries[0]!.outbound, 'fi')
  config.groups![0]!.disabled = true
  config.groups![0]!.disabled_entries = ['youtube.com', 'later.example']
  config.groups![0]!.preset = { id: 'sample-work', version: 'old', base: ['youtube.com'], auto_update: true }
  const preview = demo.preview(config, 'sample-work', 'nl', 0)
  assert.equal(preview.config.groups![0]!.disabled, true)
  assert.ok(preview.config.groups![0]!.disabled_entries!.includes('later.example'))
  assert.equal(preview.diff.removed.includes('later.example'), false)
})

test('audit demo presents both recovery triggers, failed verification and a true legacy record', () => {
  const now = Date.parse('2026-01-01T12:00:00Z')
  const demo = createDemo(() => now)
  const all = demo.journal('audit').entries
  const rows = all.filter(e => e.target === 'firewall')
  assert.equal(rows.length, 4)
  assert.equal(new Set(all.map(e => e.id)).size, all.length)
  assert.ok(rows.every(e => Date.parse(e.time) < now && Date.parse(e.time) > now - 5 * 60000))
  assert.ok(rows.every((e, i) => i === 0 || Date.parse(e.time) < Date.parse(rows[i - 1]!.time)))
  assert.equal(rows.filter(e => e.firewall == null).length, 1)
  assert.ok(rows.some(e => e.firewall?.trigger === 'netfilter_hook' && e.firewall.outcome === 'restored'))
  assert.ok(rows.some(e => e.firewall?.trigger === 'watchdog' && e.firewall.outcome === 'restored'))
  assert.ok(rows.some(e => e.firewall?.outcome === 'verify_failed' && e.firewall.after?.target === 'KEENPROXY_QUIC'))
  for (const e of rows) {
    const restored = !e.firewall || e.firewall.outcome === 'restored'
    assert.equal(e.action, restored ? 'Interception rules restored' : 'Interception rules not restored')
    assert.equal(e.result, restored ? 'warn' : 'error')
    assert.ok(e.details!.includes(`trigger: ${e.firewall?.trigger || 'not recorded'}`))
  }
  const first = demo.journal('audit', { limit: 2 }).entries
  const rest = demo.journal('audit', { before: first.at(-1)!.id }).entries
  assert.deepEqual([...first, ...rest].map(e => e.id), all.map(e => e.id))
})

test('simulated journal applies country and category switches without rewriting saved rules', () => {
  let now = Date.UTC(2026, 0, 1)
  const demo = createDemo(() => now)
  const config = demo.config()
  config.geoip.databases.push({ id: 'runetfreedom-services', enabled: true, kind: 'category' })
  config.groups = [{ name: 'selectors', target: 'block', entries: [], countries: ['US'], categories: ['GOOGLE'] }]
  demo.save(config)
  const routes = () => Array.from({ length: 12 }, () => {
    now += 3000
    return demo.journal('routes', { limit: 1 }).entries[0]!
  })
  const blocked = routes().filter(route => route.outbound === 'block')
  assert.ok(blocked.length > 0)
  assert.ok(blocked.every(route => demo.lookupGeo(route.ip!).country === 'US'))
  config.groups[0]!.disabled_countries = ['US']
  demo.save(config)
  assert.ok(routes().some(route => route.outbound === 'block'))
  config.groups[0]!.disabled_categories = ['GOOGLE']
  assert.ok(routes().some(route => route.outbound === 'block'), 'draft edits must not change applied routing')
  demo.save(config)
  assert.ok(routes().every(route => route.outbound !== 'block'))
  assert.deepEqual(demo.config().groups![0]!.countries, ['US'])
  assert.deepEqual(demo.config().groups![0]!.categories, ['GOOGLE'])
  config.groups = [{ name: 'address', target: 'block', entries: ['8.8.8.0/24'] }]
  demo.save(config)
  assert.ok(routes().some(route => route.outbound === 'block'))
  config.groups[0]!.disabled_entries = ['8.8.8.17/24']
  demo.save(config)
  assert.ok(routes().every(route => route.outbound !== 'block'))
})

test('GeoIP demo rejects invalid download routes without changing the applied route', () => {
  const demo = createDemo()
  const draft = demo.config()
  draft.connections!.push(
    { id: 'selector', name: 'Selector', type: 'singbox', outbound: { type: 'selector' } },
    { id: 'direct-outbound', name: 'Direct', type: 'singbox', outbound: { type: 'direct' } },
    { id: 'udp-only', name: 'UDP only', type: 'singbox', outbound: { type: 'socks', network: 'udp' } },
    { id: 'router-vpn', name: 'Router tunnel', type: 'singbox', outbound: { type: 'direct', bind_interface: 'nwg0' } },
  )
  draft.geoip.download_via = 'router-vpn'
  demo.save(draft)
  for (const id of ['block', 'missing', 'FI', 'failover-fi', 'sub-demo-a1', 'selector', 'direct-outbound', 'udp-only']) {
    draft.geoip.download_via = id
    assert.throws(() => demo.save(draft), /geoip\.download_via/)
    assert.equal(demo.config().geoip.download_via, 'router-vpn')
  }
  draft.geoip.download_via = 'sub-demo'
  assert.equal(demo.save(draft).geoip.download_via, 'sub-demo')
  draft.subscriptions = draft.subscriptions!.filter(s => s.id !== 'sub-demo')
  assert.throws(() => demo.save(draft), /geoip\.download_via/)
  draft.subscriptions = demo.config().subscriptions
  draft.geoip.download_via = 'router-vpn'
  draft.connections = draft.connections!.filter(c => c.id !== 'router-vpn')
  assert.throws(() => demo.save(draft), /geoip\.download_via/)
  draft.geoip.download_via = 'direct'
  assert.equal(demo.save(draft).geoip.download_via, 'direct')
  delete draft.geoip.download_via
  assert.equal(demo.save(draft).geoip.download_via, undefined)
})

test('GeoIP demo downloads through a subscription use its active exit without falling back to Direct', () => {
  const demo = createDemo()
  const draft = demo.config()
  const sub = draft.subscriptions!.find(s => s.id === 'sub-demo')!
  draft.geoip.download_via = sub.id
  draft.geoip.databases.push({ id: 'local', enabled: true, file: '/opt/etc/demo.mmdb' })

  assert.equal(demo.save(draft).geoip.download_via, sub.id)
  const activeRun = demo.updateGeo('runetfreedom-ru')
  assert.equal(activeRun.error, undefined)
  assert.equal(activeRun.databases.find(db => db.id === 'runetfreedom-ru')?.present, true)

  sub.disabled = true
  demo.save(draft)
  const disabledRun = demo.updateGeo('ip-location-db')
  assert.match(disabledRun.error ?? '', /"sub-demo": subscription is disabled/)
  assert.equal(disabledRun.databases.find(db => db.id === 'ip-location-db')?.present, false)
  assert.equal(demo.updateGeo('local').error, undefined)

  sub.disabled = false
  sub.mode = 'manual'
  sub.selection_required = true
  delete sub.selected
  demo.save(draft)
  const needsSelection = demo.updateGeo('ip-location-db')
  assert.match(needsSelection.error ?? '', /"sub-demo": subscription requires selecting a connection/)
  assert.equal(needsSelection.databases.find(db => db.id === 'ip-location-db')?.present, false)

  sub.selection_required = false
  sub.selected = 'sub-demo-a1'
  const memberA = draft.connections!.find(c => c.id === 'sub-demo-a1')!
  memberA.disabled = true
  demo.save(draft)
  const disabledSelected = demo.updateGeo('ip-location-db')
  assert.match(disabledSelected.error ?? '', /"sub-demo": subscription has no active exit/)
  assert.equal(disabledSelected.databases.find(db => db.id === 'ip-location-db')?.present, false)

  sub.selected = 'sub-demo-b2'
  demo.save(draft)
  const manualOk = demo.updateGeo('ip-location-db')
  assert.equal(manualOk.error, undefined)
  assert.equal(manualOk.databases.find(db => db.id === 'ip-location-db')?.present, true)

  sub.mode = 'auto'
  delete sub.selected
  for (const c of draft.connections!) {
    if (c.subscription === sub.id) c.disabled = true
  }
  demo.save(draft)
  const emptyAuto = demo.updateGeo('loyalsoldier')
  assert.match(emptyAuto.error ?? '', /"sub-demo": subscription has no active exit/)
  assert.equal(emptyAuto.databases.find(db => db.id === 'loyalsoldier')?.present, false)

  draft.connections!.push({
    id: 'sub-demo-udp',
    name: 'UDP only',
    type: 'singbox',
    subscription: sub.id,
    outbound: { type: 'socks', server: '192.0.2.10', server_port: 1080, network: 'udp' },
  })
  demo.save(draft)
  const udpOnly = demo.updateGeo('loyalsoldier')
  assert.match(udpOnly.error ?? '', /"sub-demo": active exit is not a TCP-capable tunnel/)
  assert.equal(udpOnly.databases.find(db => db.id === 'loyalsoldier')?.present, false)
})

test('GeoIP demo downloads use the applied choice without a disabled connection fallback', () => {
  const demo = createDemo()
  const draft = demo.config()
  const connection = draft.connections!.find(c => c.id === 'fi')!
  connection.disabled = true
  assert.ok(connection.fallback)
  draft.geoip.download_via = connection.id
  draft.geoip.databases.push({ id: 'local', enabled: true, file: '/opt/etc/demo.mmdb' })
  assert.equal(demo.updateGeo('dbip').error, undefined)
  assert.equal(demo.save(draft).geoip.download_via, connection.id)
  const failed = demo.updateGeo('runetfreedom-ru')
  assert.match(failed.error ?? '', /"fi": connection is disabled/)
  assert.equal(failed.databases.find(db => db.id === 'runetfreedom-ru')?.present, false)
  assert.equal(demo.updateGeo('local').error, undefined)
  draft.geoip.download_via = 'direct'
  assert.match(demo.updateGeo('runetfreedom-ru').error ?? '', /"fi": connection is disabled/)
  demo.save(draft)
  const updated = demo.updateGeo('runetfreedom-ru')
  assert.equal(updated.error, undefined)
  assert.equal(updated.databases.find(db => db.id === 'runetfreedom-ru')?.present, true)
})

test('GeoIP demo keeps cached and local data but cannot fetch new data through a disabled carrier', () => {
  const demo = createDemo()
  const draft = demo.config()
  const carrier = {
    id: 'carrier', name: 'Router tunnel', type: 'singbox' as const, disabled: true,
    outbound: { type: 'direct', bind_interface: 'tun0' },
  }
  draft.connections!.push(
    { id: 'edge', name: 'Edge', type: 'singbox', detour: carrier.id, fallback: 'direct',
      outbound: { type: 'trojan', server: '10.77.0.7', server_port: 443, password: 'example-password' } },
    carrier,
  )
  draft.geoip.download_via = 'edge'
  draft.geoip.databases.push(
    { id: 'remote', enabled: true, url: 'https://geo.example/db.mmdb' },
    { id: 'local', enabled: false, file: '/opt/etc/demo.mmdb' },
  )
  demo.save(draft)

  const blocked = demo.updateGeo()
  assert.equal(blocked.demo, true)
  assert.match(blocked.error ?? '', /"edge": detour carrier is unavailable/)
  assert.equal(blocked.databases.find(db => db.id === 'remote')?.present, false)
  assert.equal(blocked.databases.find(db => db.id === 'remote')?.loaded, false)
  assert.match(demo.lookupGeo('77.88.8.8', 'remote').results[0]!.error ?? '', /not downloaded/i)
  assert.equal(blocked.databases.find(db => db.id === 'dbip')?.present, true)

  const updatedLocal = demo.updateGeo('local')
  assert.equal(updatedLocal.error, undefined)
  const local = updatedLocal.databases.find(db => db.id === 'local')
  assert.equal(local?.present, true)
  assert.equal(local?.updated, undefined)
  assert.equal(demo.lookupGeo('77.88.8.8', 'local').country, 'RU')

  carrier.disabled = false
  demo.save(draft)
  assert.equal(demo.geoip().databases.find(db => db.id === 'remote')?.loaded, true)
})

test('demo rejects WireGuard peers and DNS ports the router rejects without changing saved state', () => {
  const demo = createDemo()
  const before = demo.config()
  const index = before.connections!.findIndex(c => c.type === 'wireguard')
  assert.ok(index >= 0, 'the demo needs a WireGuard connection')
  const withPeer = (change: (peer: Record<string, unknown>, wg: Record<string, unknown>) => void, disabled = false) => {
    const config = demo.config()
    const connection = config.connections![index]!
    connection.disabled = disabled
    change(connection.wireguard!.peer as unknown as Record<string, unknown>, connection.wireguard as unknown as Record<string, unknown>)
    return config
  }
  const invalid: [ReturnType<typeof demo.config>, RegExp][] = [
    [withPeer(peer => { peer.endpoint = '203.0.113.10:0' }), /peer\.endpoint/],
    [withPeer(peer => { peer.endpoint = '203.0.113.10:65536' }), /peer\.endpoint/],
    [withPeer(peer => { peer.endpoint = ':51820' }), /peer\.endpoint/],
    [withPeer((_, wg) => { wg.private_key = 'c2hvcnQ=' }), /private_key/],
    [withPeer(peer => { peer.public_key = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }), /peer\.public_key/],
    [withPeer(peer => { peer.preshared_key = 'c2hvcnQ=' }), /peer\.preshared_key/],
    [withPeer(peer => { peer.allowed_ips = ['0.0.0.0'] }), /peer\.allowed_ips\[0\]/],
  ]
  const zeroPort = demo.config()
  zeroPort.dns.upstreams = [...zeroPort.dns.upstreams, 'udp://192.0.2.53:0']
  invalid.push([zeroPort, /dns\.upstreams\[\d+\]: port/])
  for (const [config, error] of invalid) {
    assert.throws(() => demo.save(config), error)
    assert.deepEqual(demo.config(), before)
  }
  const valid = [
    withPeer(peer => { peer.endpoint = '[2001:db8::1]:51820'; delete peer.preshared_key; peer.allowed_ips = ['0.0.0.0/0', '::/0'] }),
    withPeer(peer => { peer.endpoint = '203.0.113.10:0' }, true),
  ]
  const defaultPort = demo.config()
  defaultPort.dns.upstreams = [...defaultPort.dns.upstreams, 'udp://192.0.2.53']
  valid.push(defaultPort)
  for (const config of valid) demo.validate(config)
})
