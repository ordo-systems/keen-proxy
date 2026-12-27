import { test } from 'node:test'
import assert from 'node:assert/strict'
import { appendJournalPage, clientFilterLabel, clientIP, groupRoutes, journalKindFromQuery, lowerJournalText, matchesJournalText } from '../src/domain/journal.ts'
import type { JournalEntry } from '../src/types.ts'
const entry = (
  id: number,
  extra: Partial<JournalEntry> = {},
): JournalEntry => ({
  id,
  time: '2026-11-06T10:24:01Z',
  client: '192.168.7.4:5000',
  host: 'example.test',
  network: 'tcp',
  destination_port: 443,
  outbound: 'one',
  rule: 'Steam',
  ...extra,
})

test('routes and blocked DNS keep the original client identity across address reuse', () => {
  for (const network of ['tcp', 'dns']) {
    const first = entry(1, { network, client_name: 'Desk phone' })
    const second = entry(2, { network, client_name: 'Tablet' })
    const historical = entry(3, { network })
    assert.equal(matchesJournalText(first, 'desk phone'), true)
    assert.equal(matchesJournalText(first, '192.168.7.4'), true)
    assert.equal(matchesJournalText(historical, 'tablet'), false)
    assert.equal(groupRoutes([first, second, historical]).length, 3)
  }
})

test('journal text search includes log content but excludes time and network metadata', () => {
  const row = entry(1, { message: 'Proxy ready', source: 'sing-box' })
  assert.equal(matchesJournalText(row, 'proxy ready'), true)
  assert.equal(matchesJournalText(row, '2026-11-06'), false)
  assert.equal(matchesJournalText(row, 'tcp'), false)
})

test('journal search uses Go simple lowercase in both messages and queries', () => {
  for (const [message, query, found] of [
    ['\u0130stanbul', 'istanbul', true],
    ['istanbul', '\u0130STANBUL', true],
    ['\u039F\u03A3', '\u03BF\u03C3', true],
    ['i\u0307stanbul', 'istanbul', false],
  ] as const) {
    assert.equal(matchesJournalText(entry(1, { message }), lowerJournalText(query)), found)
  }
})

test('live search matches the single-line message by its displayed or original fragment', () => {
  // The server delivers "before<TAB>after" as "before\uFFFDafter", in history and live.
  const row = entry(7, { message: 'Before\uFFFDafter id=x', count: 2 })
  for (const query of ['before\uFFFDafter', 'Before\tafter', ' before\u2028after ', 'before\u2029AFTER']) {
    assert.equal(matchesJournalText(row, lowerJournalText(query.trim())), true, query)
  }
  assert.equal(matchesJournalText(row, lowerJournalText('before after')), false)
})

test('live search keeps literal line breaks in fields shown unchanged', () => {
  for (const sep of ['\n', '\t']) {
    const audit = entry(8, { action: 'Firewall recovery', details: `iptables: line one${sep}line two` })
    const other = entry(9, { action: 'Firewall recovery', details: 'line one line two' })
    const query = lowerJournalText(`One${sep}line`)
    assert.equal(matchesJournalText(audit, query), true, JSON.stringify(sep))
    assert.equal(matchesJournalText(other, query), false, JSON.stringify(sep))
  }
})

test('older journal pages preserve live rows and do not overwrite their repeat counts', () => {
  const live = [entry(1), entry(2, { count: 2 }), entry(6), entry(5), entry(4), entry(3)]
  const merged = appendJournalPage(live, [entry(2), entry(1)])
  assert.deepEqual(merged.map(e => e.id), [6, 5, 4, 3, 2, 1])
  assert.equal(merged.at(-2)?.count, 2)
})
test('same route in fixed window merges ephemeral ports without mutating input', () => {
  const a = entry(1),
    b = entry(2, { client: '192.168.7.4:6000', time: '2026-11-06T10:24:20Z' })
  const r = groupRoutes([b, a])
  assert.equal(r.length, 1)
  assert.equal(r[0]!.members.length, 2)
  assert.equal(r[0]!.firstTime, a.time)
  assert.equal(r[0]!.lastTime, b.time)
  assert.equal(a.count, undefined)
})
test('different devices paths reasons transport and destination ports stay separate', () => {
  const rows = [
    entry(1),
    entry(2, { client: '192.168.7.5:5000' }),
    entry(3, { outbound: 'two' }),
    entry(4, { rule: 'Other' }),
    entry(5, { network: 'udp' }),
    entry(6, { destination_port: 80 }),
    entry(7, { time: '2026-11-06T10:24:30Z' }),
  ]
  assert.equal(groupRoutes(rows).length, 7)
})
test('IPv6 source normalization never truncates an unbracketed address', () => {
  assert.equal(clientIP('[2001:db8::1]:443'), '2001:db8::1')
  assert.equal(clientIP('2001:db8::1'), '2001:db8::1')
  assert.equal(clientIP('192.0.2.1:123'), '192.0.2.1')
  assert.equal(clientIP('[2001:db8::1]'), '2001:db8::1')
})
test('ambiguous legacy records without port or rule identity stay separate', () => {
  assert.equal(
    groupRoutes([
      entry(1, { destination_port: undefined }),
      entry(2, { destination_port: undefined }),
    ]).length,
    2,
  )
  assert.equal(
    groupRoutes([
      entry(1, { rule: undefined, rule_raw: undefined }),
      entry(2, { rule: undefined, rule_raw: undefined }),
    ]).length,
    2,
  )
})
test('unadorned source addresses and absent source values are preserved', () => {
  assert.equal(clientIP('192.0.2.1'), '192.0.2.1')
  assert.equal(clientIP(), '')
})
test('destinations are part of identity and a single route has count one', () => {
  assert.equal(groupRoutes([entry(1)])[0]!.count, 1)
  assert.equal(
    groupRoutes([
      entry(1, { host: 'one.test' }),
      entry(2, { host: 'two.test' }),
    ]).length,
    2,
  )
  assert.equal(
    groupRoutes([
      entry(1, { host: undefined, ip: '203.0.113.1' }),
      entry(2, { host: undefined, ip: '203.0.113.2' }),
    ]).length,
    2,
  )
})

test('journal tab query accepts only known journals', () => {
  for (const [tab, want] of [
    ['routes', 'routes'],
    ['audit', 'audit'],
    ['system', 'system'],
    ['../config', 'routes'],
    ['audit/../../config', 'routes'],
    ['AUDIT', 'routes'],
    ['', 'routes'],
    [undefined, 'routes'],
    [null, 'routes'],
    [['audit'], 'routes'],
  ] as const) {
    assert.equal(journalKindFromQuery(tab), want, String(tab))
  }
})

test('device filter labels an address with its names and keeps unnamed addresses bare', () => {
  assert.equal(clientFilterLabel('192.168.7.4'), '192.168.7.4')
  assert.equal(clientFilterLabel('192.168.7.4', ['Tablet', 'Desk phone']), '\u2068Tablet\u2069, \u2068Desk phone\u2069 · 192.168.7.4')
})

test('device filter label drops direction controls carried inside a name', () => {
  assert.equal(clientFilterLabel('192.168.7.4', ['a\u2069\u202Eb']), '\u2068ab\u2069 · 192.168.7.4')
})
