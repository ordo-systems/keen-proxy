import assert from 'node:assert/strict'
import { register } from 'node:module'
import { beforeEach, test } from 'node:test'
import 'naive-ui'
import { computed, effectScope } from 'vue'
import berlinStatus from '../../test/timezone/berlin-december-status.json' with { type: 'json' }
import cetStatus from '../../test/timezone/cet-status.json' with { type: 'json' }
import { ApiError, api, setUnauthorizedHandler } from '../src/api.ts'
import { resetClientOverride } from '../src/domain/clientRouting.ts'
import { importConnections, suggestedConnectionName } from '../src/domain/connectionDraft.ts'
import { createDemo } from '../src/demo/model.ts'
import { snapshotBundledPreset, stageBundledPreset } from '../src/domain/presetDraft.ts'
import { moveGroup, udpPortsFromText } from '../src/domain/groups.ts'
import { addNativeRuleSet, removeNativeRuleSet, replaceNativeRuleSet, setNativeRuleSetGroups } from '../src/domain/nativeRuleSets.ts'
import { addBackup, moveBackup, selectMember, setMode } from '../src/domain/subscriptionOrder.ts'
import { interfaceRoleRequest, revokeLANConfirmation, setInterfaceRole, stageLANConfirmation } from '../src/domain/interfaceRoles.ts'
import { discoveredLANs, setDiscoveredLANMode } from '../src/domain/lanDiscovery.ts'
import { useOpenWrtScopeDiscovery } from '../src/composables/useOpenWrtScopeDiscovery.ts'
import type { Client, Config, Device, RouterDST, RouterInterface, Session, Status } from '../src/types.ts'

register('./local-ts-resolver.mjs', import.meta.url)
// The store's startup imports need both the resolver and the document in place.
Object.defineProperty(globalThis, 'document', { configurable: true, value: { documentElement: {} } })
const { authed, store, isEditorOnlyClient, markEditorOnlyClient } = await import('../src/composables/store.ts').finally(() => {
  Reflect.deleteProperty(globalThis, 'document')
})

function config(): Config {
  return {
    api: { listen: ':8080', token_file: 'panel.token' },
    lan: { interface: 'br0', wan: 'eth0' },
    dns: { listen: ':5353', upstreams: ['tls://dns.example'], fallback: '' },
    intercept: { mode: 'redirect', tcp_port: 12345, udp_port: 12346, fwmark: 1, route_table: 100 },
    geoip: { databases: [] },
    filters: { sources: [], exceptions: [] },
    connections: [], subscriptions: [], groups: [], networks: [], clients: [],
  }
}

test('restoring the saved preset server clears the dirty draft', async () => {
  const { setPresetServer } = await import('../src/domain/groups.ts')
  store.state.config!.groups = [{ name: 'Video', target: 'feed', subscription_member: 'a', entries: ['example.test'],
    preset: { id: 'video', version: 'v1', base: [], auto_update: false } }]
  store.state.saved = JSON.stringify(store.state.config)
  const group = store.state.config!.groups[0]!
  setPresetServer(group, '')
  assert.equal(store.dirty.value, true)
  setPresetServer(group, 'a')
  assert.equal(store.dirty.value, false)
})

function scopedConfig(): Config {
  const c = config()
  c.intercept.mode = 'tproxy'
  c.connections = [
    { id: 'work', name: 'Work VPN', type: 'singbox', outbound: { type: 'direct', bind_interface: 'tun0' } },
  ]
  c.groups = [{ name: 'Work', target: 'work', entries: ['example.com', '10.20.0.0/16'] }]
  c.openwrt_scope = {
    ingress: 'br0', group: 'Work', dns_listen: '192.168.1.5:15354',
    dns_upstream: 'udp://10.77.0.53', tcp_port: 18082, reply_mark: 12,
  }
  return c
}

function status(started: string): Status {
  return {
    started, mode: 'redirect', dns: ':5353', firewall: true, restored: 0,
    sources: 0, connections: 0, groups: 0, entries: 0, clients: 0, online_devices: 0,
    geoip: { loaded: false }, conn_countries: null,
  }
}

beforeEach(() => {
  store.resetDraft()
  store.setDraft(config())
  store.state.saved = JSON.stringify(store.state.config)
  store.state.status = null
  store.state.statusError = ''
  store.state.devices = []
})

test('router timezone refresh updates existing chart clock labels without changing their instants', async (t) => {
  const originalTZ = process.env.TZ
  t.after(() => {
    if (originalTZ === undefined) delete process.env.TZ
    else process.env.TZ = originalTZ
  })
  process.env.TZ = 'America/Los_Angeles'
  const { hhmm } = await import('../src/composables/useFormat.ts')
  const instant = Date.parse('2026-12-18T19:00:00+11:00')
  const label = computed(() => hhmm(instant))
  const response = status('2026-12-18T08:00:00Z')
  const browserClock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(instant)
  let routerZone: Pick<Status, 'router_timezone' | 'router_utc_offset_minutes'> = {}
  t.mock.method(api, 'status', async () => ({ ...response, ...routerZone }))

  await store.refreshStatus()
  assert.equal(browserClock, '00:00')
  assert.equal(label.value, browserClock)
  routerZone = { router_utc_offset_minutes: 600 }
  await store.refreshStatus()
  assert.equal(label.value, '18:00')
  routerZone = { router_timezone: 'Invalid/Zone', router_utc_offset_minutes: 0 }
  await store.refreshStatus()
  assert.equal(label.value, '08:00')
  routerZone = { router_timezone: 'Invalid/Zone', router_utc_offset_minutes: 1440 }
  await store.refreshStatus()
  assert.equal(label.value, browserClock)
  routerZone = { router_timezone: 'Invalid/Zone' }
  await store.refreshStatus()
  assert.equal(label.value, browserClock)
  routerZone = {}
  await store.refreshStatus()
  assert.equal(label.value, browserClock)
})

test('router timezone uses historical daylight saving and preserves localized event formats', async (t) => {
  const { journalTime, routerTimestamp } = await import('../src/composables/useRouterTimestamp.ts')
  const { hhmm } = await import('../src/composables/useFormat.ts')
  const winter = '2026-01-18T08:13:52Z'
  const summer = '2026-07-18T08:13:52Z'
  let routerZone: Pick<Status, 'router_timezone' | 'router_utc_offset_minutes'> = { router_timezone: 'Australia/Sydney', router_utc_offset_minutes: 600 }
  t.mock.method(api, 'status', async () => ({ ...status(winter), ...routerZone }))

  await store.refreshStatus()
  assert.equal(hhmm(Date.parse(winter)), '19:13')
  assert.equal(hhmm(Date.parse(summer)), '18:13')
  assert.equal(journalTime(winter, 'ru'), '19:13:52')
  assert.equal(routerTimestamp(winter, 'datetime', 'ru'), new Date('2026-01-18T19:13:52Z').toLocaleString('ru', { timeZone: 'UTC' }))

  routerZone = { router_timezone: 'Australia/Sydney' }
  await store.refreshStatus()
  assert.equal(hhmm(Date.parse(winter)), '19:13')
  assert.equal(hhmm(Date.parse(summer)), '18:13')

  routerZone = { router_timezone: 'Invalid/Zone', router_utc_offset_minutes: -210 }
  await store.refreshStatus()
  const expiry = Date.parse('2026-01-18T02:00:00Z')
  assert.equal(routerTimestamp(expiry, 'date', 'en-GB'), '17/01/2026')
  assert.equal(hhmm(expiry), '22:30')
})

test('router timezone uses bounded TZif offsets for Journal events and reacts to status refresh', async (t) => {
  const { journalTime } = await import('../src/composables/useRouterTimestamp.ts')
  const december = '2026-12-18T12:00:00Z'
  const july = '2026-07-18T12:00:00Z'
  const event = Object.freeze({ time: '2026-07-18T07:00:00-05:00' })
  const rowTime = computed(() => journalTime(event.time, 'en-GB'))
  const baseline = { ...status(december), router_utc_offset_minutes: berlinStatus.router_utc_offset_minutes }
  let response: Status = { ...baseline, ...berlinStatus }
  t.mock.method(api, 'status', async () => response)

  await store.refreshStatus()
  assert.equal(journalTime(july, 'en-GB'), '14:00:00')
  assert.equal(journalTime(december, 'en-GB'), '13:00:00')
  assert.equal(rowTime.value, '14:00:00')
  assert.equal(event.time, '2026-07-18T07:00:00-05:00')
  assert.equal(journalTime('2026-03-29T00:59:59.999Z', 'en-GB'), '01:59:59')
  assert.equal(journalTime('2026-03-29T01:00:00Z', 'en-GB'), '03:00:00')
  assert.equal(journalTime('2026-10-25T00:59:59.999Z', 'en-GB'), '02:59:59')
  assert.equal(journalTime('2026-10-25T01:00:00Z', 'en-GB'), '02:00:00')
  assert.equal(journalTime('2024-07-18T12:00:00Z', 'en-GB'), '13:00:00')
  assert.equal(journalTime('2028-07-18T12:00:00Z', 'en-GB'), '13:00:00')

  response = { ...baseline, ...berlinStatus, router_timezone: 'UTC' }
  await store.refreshStatus()
  assert.equal(rowTime.value, '12:00:00')

  response = baseline
  await store.refreshStatus()
  assert.equal(rowTime.value, '13:00:00')

  response = {
    ...baseline,
    router_utc_offset_minutes: 120,
    router_offset_intervals: [{ from: Date.parse('2026-10-25T01:00:00Z') / 1000, until: Date.parse('2027-01-01T00:00:00Z') / 1000, minutes: 60 }],
  }
  await store.refreshStatus()
  assert.equal(rowTime.value, '14:00:00')
  assert.equal(journalTime(december, 'en-GB'), '13:00:00')

  const dst = { ...cetStatus.router_dst, standard_minutes: 180, daylight_minutes: 240 } as RouterDST
  for (const offset of [undefined, 1440]) {
    response = { ...baseline, ...berlinStatus, router_utc_offset_minutes: offset, router_dst: dst }
    await store.refreshStatus()
    assert.equal(rowTime.value, '16:00:00')
  }
})

test('router timezone ignores malformed TZif offset intervals', async (t) => {
  const { journalTime } = await import('../src/composables/useRouterTimestamp.ts')
  const july = '2026-07-18T12:00:00Z'
  const julySeconds = Date.parse(july) / 1000
  const covered = berlinStatus.router_offset_intervals[1]
  let response: Omit<Status, 'router_offset_intervals'> & { router_offset_intervals: unknown } = { ...status(july), ...berlinStatus }
  t.mock.method(api, 'status', async () => response)
  for (const intervals of [
    [{ ...covered, minutes: '120' }],
    [{ ...covered, from: covered.from + 0.5 }],
    [{ ...covered, from: covered.until }],
    [covered, { ...covered, minutes: 180 }],
    Array.from({ length: 33 }, (_, i) => ({ from: julySeconds + i, until: julySeconds + i + 1, minutes: 120 })),
  ]) {
    response = { ...response, router_offset_intervals: intervals }
    await store.refreshStatus()
    assert.equal(journalTime(july, 'en-GB'), '13:00:00')
  }
})

test('router timezone uses POSIX rules for events on both sides of the same DST transition', async (t) => {
  const { routerTimestamp } = await import('../src/composables/useRouterTimestamp.ts')
  const response = { ...status('2026-03-29T01:00:00Z'), ...cetStatus }
  let routerTimezone = 'Invalid/Zone'
  t.mock.method(api, 'status', async () => ({ ...response, router_timezone: routerTimezone }))
  const clock = (iso: string) => routerTimestamp(iso, 'time', 'en-GB')

  await store.refreshStatus()
  assert.equal(clock('2026-03-29T00:59:59Z'), '01:59:59')
  assert.equal(clock('2026-03-29T01:00:00Z'), '03:00:00')
  assert.equal(clock('2026-10-25T00:59:59Z'), '02:59:59')
  assert.equal(clock('2026-10-25T01:00:00Z'), '02:00:00')

  routerTimezone = 'UTC'
  await store.refreshStatus()
  assert.equal(clock('2026-03-29T01:00:00Z'), '01:00:00')
})

test('router timezone handles southern POSIX seasons, leap days, and year-crossing rules', async (t) => {
  const { routerTimestamp } = await import('../src/composables/useRouterTimestamp.ts')
  let routerDST: RouterDST = {
    standard_minutes: 600, daylight_minutes: 660,
    start: { kind: 'J', day: 274, month: 0, week: 0, weekday: 0, seconds: 7200 },
    end: { kind: 'N', day: 0, month: 0, week: 0, weekday: 0, seconds: -3600 },
  }
  t.mock.method(api, 'status', async () => ({ ...status('2028-10-01T00:00:00Z'), router_dst: routerDST }))
  const clock = (iso: string) => routerTimestamp(iso, 'time', 'en-GB')

  await store.refreshStatus()
  // J274 skips Feb 29, and the October 1 transition is on September 30 in UTC.
  assert.equal(clock('2028-09-30T15:59:59Z'), '01:59:59')
  assert.equal(clock('2028-09-30T16:00:00Z'), '03:00:00')
  assert.equal(clock('2028-12-01T00:00:00Z'), '11:00:00')
  // The next year's N0 transition is at 23:00 on December 31 in pre-transition local time.
  assert.equal(clock('2028-12-31T11:59:59Z'), '22:59:59')
  assert.equal(clock('2028-12-31T12:00:00Z'), '22:00:00')

  routerDST = { ...routerDST, end: { ...routerDST.end, day: 59, seconds: 0 } }
  await store.refreshStatus()
  // N59 includes Feb 29, and the previous October's daylight offset is still in effect before it.
  assert.equal(clock('2028-02-28T12:59:59Z'), '23:59:59')
  assert.equal(clock('2028-02-28T13:00:00Z'), '23:00:00')
})

test('router timezone rejects malformed POSIX rules and keeps the configured fallback', async (t) => {
  const { routerTimestamp } = await import('../src/composables/useRouterTimestamp.ts')
  const iso = '2026-03-29T00:59:59Z'
  const response = {
    ...status(iso),
    router_dst: {
      standard_minutes: 60, daylight_minutes: 120,
      start: { kind: 'M', day: 0, month: 3, week: 5, weekday: 7, seconds: 7200 },
      end: { kind: 'M', day: 0, month: 10, week: 5, weekday: 0, seconds: 10800 },
    },
  }
  let offset: number | undefined = 600
  t.mock.method(api, 'status', async () => ({ ...response, router_utc_offset_minutes: offset }))

  await store.refreshStatus()
  assert.equal(routerTimestamp(iso, 'time', 'en-GB'), '10:59:59')
  offset = undefined
  await store.refreshStatus()
  assert.equal(routerTimestamp(iso, 'time', 'en-GB'), new Date(iso).toLocaleTimeString('en-GB'))
})

test('router timezone prefers standard time at simultaneous POSIX transitions', async (t) => {
  const { routerTimestamp } = await import('../src/composables/useRouterTimestamp.ts')
  let routerDST: RouterDST = {
    standard_minutes: 0, daylight_minutes: 60,
    start: { kind: 'N', day: 0, month: 0, week: 0, weekday: 0, seconds: 7200 },
    end: { kind: 'N', day: 0, month: 0, week: 0, weekday: 0, seconds: 10800 },
  }
  const instant = '2026-01-01T02:00:00Z'
  t.mock.method(api, 'status', async () => ({ ...status(instant), router_dst: routerDST }))

  await store.refreshStatus()
  assert.equal(routerTimestamp(instant, 'time', 'en-GB'), '02:00:00')

  // Day 365 of non-leap 2025 coincides with day 0 of 2026.
  routerDST = { ...routerDST, start: { ...routerDST.start, day: 365 } }
  await store.refreshStatus()
  assert.equal(routerTimestamp(instant, 'time', 'en-GB'), '02:00:00')
})

test('browser demo reviews multiple screens locally and clears them on Apply', async (t) => {
  const demo = createDemo()
  store.setDraft(demo.config())
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  draft.groups!.find(g => g.name === 'AI services')!.target = 'direct'
  draft.dns.bypass_sources = []
  const fetch = t.mock.method(globalThis, 'fetch', () => assert.fail('review must run offline'))
  assert.deepEqual(store.review.value.map(s => s.section), ['groups', 'dns'])
  assert.equal(fetch.mock.callCount(), 0)
  t.mock.method(api, 'saveConfig', async (c: Config) => demo.save(c))
  t.mock.method(api, 'status', async () => status('2026-11-30T21:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  await store.apply()
  assert.deepEqual(store.review.value, [])
  assert.equal(store.dirty.value, false)
})

test('review reports per-feed User-Agent override and reset without exposing values', async () => {
  const { t } = await import('../src/i18n.ts')
  const saved = config()
  saved.subscriptions = [
    { id: 'one', name: 'Primary feed', url: 'https://one.example/feed', mode: 'auto', auto_update: true },
    { id: 'two', name: 'Secondary feed', url: 'https://two.example/feed', mode: 'auto', auto_update: true },
  ]
  store.setDraft(saved)
  store.state.saved = JSON.stringify(store.state.config)
  const first = store.state.config!.subscriptions![0]!
  const rows = () => store.review.value.find(s => s.section === 'subscriptions')?.rows
  first.user_agent = 'ProviderApp/1.0'
  assert.deepEqual(rows(), [{ change: 'changed', name: 'Primary feed', details: [
    `User-Agent: ${t('review.userAgentDefault')} → ${t('review.userAgentCustom')}`,
  ] }])
  store.state.saved = JSON.stringify(store.state.config)
  first.user_agent = 'ProviderApp/2.0'
  assert.deepEqual(rows()![0]!.details, [`User-Agent: ${t('review.userAgentChanged')}`])
  delete first.user_agent
  assert.deepEqual(rows()![0]!.details, [`User-Agent: ${t('review.userAgentCustom')} → ${t('review.userAgentDefault')}`])
})

test('UDP DNS opt-in blocks blank Apply and never restores the old address on policy changes', async (t) => {
  const { changeDNSFailure, editDNSResolver, setDNSUDPOptIn } = await import('../src/domain/dnsSettings.ts')
  const draft = config()
  Object.assign(draft.dns, { route: 'connection', connection: 'work', failure: 'direct', udp_fallback: '' })
  store.setDraft(draft)
  store.state.saved = JSON.stringify(store.state.config)
  assert.equal(store.state.config!.dns.udp_fallback, undefined, 'an empty imported value is off')
  const dns = store.state.config!.dns
  const save = t.mock.method(api, 'saveConfig', async (c: Config) => c)
  t.mock.method(api, 'status', async () => status('2026-11-30T21:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  setDNSUDPOptIn(dns, true)
  assert.equal(store.dirty.value, true)
  await assert.rejects(store.apply())
  dns.udp_fallback = 'dns.example:53'
  await assert.rejects(store.apply())
  assert.equal(save.mock.callCount(), 0)

  dns.udp_fallback = '[fd00::53]:53'
  changeDNSFailure(dns, 'strict')
  changeDNSFailure(dns, 'direct')
  assert.equal(dns.udp_fallback, undefined)
  dns.udp_fallback = '192.168.1.53:53'
  editDNSResolver(dns, { route: 'direct' })
  editDNSResolver(dns, { route: 'connection' })
  assert.equal(dns.udp_fallback, undefined)

  setDNSUDPOptIn(dns, true)
  dns.udp_fallback = '[fd00::53]:53'
  await store.apply()
  assert.equal(store.applied.value!.dns.udp_fallback, '[fd00::53]:53')
  setDNSUDPOptIn(store.state.config!.dns, false)
  await store.apply()
  assert.equal(Object.hasOwn(store.applied.value!.dns, 'udp_fallback'), false)
})

test('UDP DNS changes in a staged backup are identified without revealing the address', async () => {
  const { t } = await import('../src/i18n.ts')
  const saved = config()
  Object.assign(saved.dns, { route: 'connection', connection: 'work', failure: 'direct' })
  store.setDraft(saved)
  store.state.saved = JSON.stringify(store.state.config)
  const title = t('review.fields.udp_fallback')
  const before = '192.168.7.53:53'
  const after = '[fd00::53]:53'
  const stage = (value: string) => store.setDraft({ ...saved, dns: { ...saved.dns, udp_fallback: value } })
  const details = () => {
    const text = store.review.value.find(row => row.section === 'dns')?.rows[0]?.details ?? []
    assert.ok(!JSON.stringify(text).includes(before) && !JSON.stringify(text).includes(after))
    return text
  }
  stage(before)
  assert.deepEqual(details(), [`${title}: ${t('review.off')} → ${t('review.on')}`])
  store.state.saved = JSON.stringify(store.state.config)
  stage(after)
  assert.deepEqual(details(), [`${title}: ${t('review.endpointChanged')}`])
  stage('')
  assert.deepEqual(details(), [`${title}: ${t('review.on')} → ${t('review.off')}`])
})

test('review compares the saved snapshot by identity without discovery, revision or sort noise', () => {
  const c = scopedConfig()
  c.groups!.push({ name: 'Books', target: 'direct', entries: ['books.example'] })
  c.clients = ['01', '02'].map(mac => ({ mac, name: mac }))
  store.setDraft(c)
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  draft.clients!.reverse()
  draft.revision = 'old'
  assert.deepEqual(store.review.value, [])
  draft.firewall = { backend: 'nftables' }
  draft.openwrt_scope!.ingress = 'br-test'
  draft.groups!.reverse()
  draft.groups![0]!.target = 'work'
  const snapshot = JSON.stringify(draft)
  const review = store.review.value
  assert.equal(review.find(s => s.section === 'groups')?.changed, 2)
  const text = JSON.stringify(review)
  for (const value of ['Books', 'Direct', 'Work VPN', '1 → 2', '2 → 1', 'br0 → br-test', 'nftables']) {
    assert.ok(text.includes(value), value)
  }
  assert.equal(JSON.stringify(draft), snapshot)
  store.renameGroup(draft.groups![0]!, 'Reading')
  assert.match(JSON.stringify(store.review.value), /Books → Reading/)
  draft.clients!.push({ name: 'First', mac: '' }, { name: 'Second', mac: '' })
  assert.equal(store.review.value.find(s => s.section === 'clients')?.added, 2)
  store.discard()
  assert.deepEqual(store.review.value, [])
})

test('review reports GeoIP and overlapping network order without changing the PUT', async (t) => {
  const c = config()
  c.revision = 'baseline'
  c.geoip.databases = ['a', 'b'].map(id => ({ id, enabled: true }))
  c.networks = [
    { name: 'Wide', cidr: '192.0.2.0/24', mode: 'off' },
    { name: 'Narrow', cidr: '192.0.2.0/25', mode: 'split' },
  ]
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const reordered = JSON.parse(store.state.saved) as Config
  reordered.networks!.reverse()
  reordered.geoip.databases.reverse()
  store.setDraft(reordered)
  const expected = JSON.stringify(reordered)
  for (const section of ['networks', 'databases']) {
    const summary = store.review.value.find(s => s.section === section)
    assert.equal(summary?.changed, 2)
    assert.match(summary!.rows[0]!.details.join(), /1 → 2/)
    assert.match(summary!.rows[1]!.details.join(), /2 → 1/)
  }
  const sent: Sent[] = []
  t.mock.method(api, 'status', async () => status('2026-11-30T21:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(init.method, 'PUT')
    record(sent, url, init)
    return new Response(init.body as string)
  })
  await store.apply()
  assert.deepEqual(sent.map(s => s.body), [expected])
  assert.deepEqual(store.review.value, [])
})

test('a bundled preset preview preserves the original identity of a renamed group', () => {
  store.setDraft(scopedConfig())
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  store.renameGroup(draft.groups![0]!, 'Office')
  const snapshot = snapshotBundledPreset(draft, 'new')
  const updated = JSON.parse(snapshot.contents) as Config
  updated.groups!.push({ name: 'New', target: 'direct', entries: [],
    preset: { id: 'new', version: '1', base: [], auto_update: false } })
  const result = { config: updated, diff: { added: [], removed: [] } }
  const next = stageBundledPreset({ snapshot, result }, draft, false)!
  store.setDraft(next, { preserveUndo: true })
  const groups = store.review.value.find(s => s.section === 'groups')!
  assert.deepEqual([groups.added, groups.changed, groups.removed], [1, 1, 0])
  assert.match(JSON.stringify(groups), /Work → Office/)
  store.renameGroup(store.state.config!.groups![0]!, 'Work')
  assert.equal(store.review.value.find(s => s.section === 'groups')?.changed, 0)
})

for (const newName of ['Work', 'Other']) {
  test(`review reserves the renamed group's original name when a new group becomes ${newName}`, () => {
    const c = scopedConfig()
    delete c.openwrt_scope
    store.setDraft(c)
    store.state.saved = JSON.stringify(c)
    const draft = store.state.config!
    const groups = draft.groups!
    const office = groups[0]!
    store.renameGroup(office, 'Office')
    groups.push({ name: 'Work', target: 'direct', entries: ['new.example'] })
    const added = groups[1]!
    assert.equal(moveGroup(groups, added, office), true)
    if (newName !== 'Work') store.renameGroup(added, newName)

    const review = store.review.value.find(s => s.section === 'groups')!
    assert.deepEqual(review.rows.map(({ change, name }) => [change, name]), [
      ['changed', 'Office'], ['added', newName],
    ])
    assert.deepEqual(review.rows[0]!.details, ['Name: Work → Office', 'Priority in tier: 1 → 2'])
  })
}

test('review reports only an addition after renaming an appended same-name group', () => {
  const c = scopedConfig()
  delete c.openwrt_scope
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const groups = store.state.config!.groups!
  groups.push({ name: 'Work', target: 'direct', entries: ['new.example'] })
  store.renameGroup(groups[1]!, 'Other')

  const review = store.review.value.find(s => s.section === 'groups')!
  assert.deepEqual(review.rows.map(({ change, name }) => [change, name]), [['added', 'Other']])
  assert.ok(review.rows[0]!.details.includes('Route: — → Direct'))
})

for (const index of [0, 1]) {
  test(`review pairs saved same-name occurrences when renaming occurrence ${index + 1}`, () => {
    const c = scopedConfig()
    delete c.openwrt_scope
    c.groups!.push({ name: 'Work', target: 'direct', entries: ['second.example'] })
    store.setDraft(c)
    store.state.saved = JSON.stringify(c)
    store.renameGroup(store.state.config!.groups![index]!, 'Office')

    assert.deepEqual(store.review.value.find(s => s.section === 'groups')?.rows, [
      { change: 'changed', name: 'Office', details: ['Name: Work → Office'] },
    ])
  })
}

test('review keeps a group rename after a background DNS refresh without rebasing the draft', async (t) => {
  const c = { ...scopedConfig(), revision: 'original' }
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  store.renameGroup(draft.groups![0]!, 'Office')
  const renamed = store.review.value.find(s => s.section === 'groups')!

  const refreshed = { ...scopedConfig(), revision: 'background' }
  refreshed.dns.upstreams = ['tls://background.example']
  t.mock.method(api, 'config', async () => refreshed)
  await store.syncConfig()

  assert.deepEqual(store.review.value.find(s => s.section === 'groups'), renamed)
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.revision, 'original')
  assert.deepEqual(draft.dns.upstreams, ['tls://dns.example'])
  assert.equal(store.applied.value?.revision, 'background')
  assert.deepEqual(store.applied.value?.dns.upstreams, ['tls://background.example'])

  store.discard()
  assert.deepEqual(store.review.value, [])
  assert.equal(store.state.config!.revision, 'background')
  store.renameGroup(store.state.config!.groups![0]!, 'Library')
  assert.match(JSON.stringify(store.review.value), /Work → Library/)
})

test('review drops a stale original when a background snapshot already contains the renamed group', async (t) => {
  const c = { ...scopedConfig(), revision: 'original' }
  delete c.openwrt_scope
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  store.renameGroup(draft.groups![0]!, 'Office')
  const refreshed = { ...scopedConfig(), revision: 'background' }
  delete refreshed.openwrt_scope
  refreshed.groups![0]!.name = 'Office'
  t.mock.method(api, 'config', async () => refreshed)
  await store.syncConfig()

  assert.deepEqual(store.review.value, [])
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.revision, 'original')
  assert.equal(store.applied.value?.revision, 'background')
  assert.equal(store.dirty.value, true)
})

test('review clears a reused original after background groups converge with the dirty draft', async (t) => {
  const c = { ...scopedConfig(), revision: 'original' }
  delete c.openwrt_scope
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  const groups = draft.groups!
  const office = groups[0]!
  store.renameGroup(office, 'Office')
  const work = { name: 'Work', target: 'direct', entries: ['new.example'] }
  groups.push(work)
  const added = groups[1]!
  assert.equal(moveGroup(groups, added, office), true)

  const refreshed = { ...scopedConfig(), revision: 'background' }
  delete refreshed.openwrt_scope
  refreshed.groups![0]!.name = 'Office'
  refreshed.groups!.unshift({ ...work, entries: ['new.example'] })
  t.mock.method(api, 'config', async () => refreshed)
  await store.syncConfig()

  assert.deepEqual(store.review.value, [])
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.revision, 'original')
  assert.equal(store.applied.value?.revision, 'background')
  assert.equal(store.dirty.value, true)
  draft.dns.bypass_sources = []
  assert.deepEqual(store.review.value.map(s => s.section), ['dns'])
  store.renameGroup(added, 'Other')
  assert.deepEqual(store.review.value.find(s => s.section === 'groups')?.rows, [
    { change: 'changed', name: 'Other', details: ['Name: Work → Other'] },
  ])
})

test('review resets group renames after Apply even when later edits keep the draft', async (t) => {
  const c = scopedConfig()
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  store.renameGroup(draft.groups![0]!, 'Office')
  const reply = Promise.withResolvers<void>()
  t.mock.method(api, 'saveConfig', async (snapshot: Config) => {
    await reply.promise
    return { ...snapshot, revision: 'applied' }
  })
  t.mock.method(api, 'status', async () => status('applied'))
  const apply = store.apply()
  draft.dns.bypass_sources = []
  reply.resolve()
  await apply

  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(store.review.value.map(s => s.section), ['dns'])
  store.renameGroup(draft.groups![0]!, 'Library')
  assert.match(JSON.stringify(store.review.value), /Office → Library/)
})

test('review distinguishes unnamed and ambiguous route references across both snapshots', () => {
  for (const name of ['', '   ', 'Office']) {
    const c = scopedConfig()
    c.connections!.push({ id: 'east', name, type: 'link' })
    c.groups![0]!.target = 'east'
    c.connections![0]!.fallback = 'east'
    c.dns.connection = 'east'
    store.setDraft(c)
    store.state.saved = JSON.stringify(c)
    const draft = store.state.config!
    // Neither side alone contains duplicate names.
    draft.connections!.pop()
    draft.subscriptions = [{ id: 'west', name: name.trim(), mode: 'auto', url: 'https://SECRET-feed', auto_update: false }]
    draft.groups![0]!.target = 'west'
    draft.connections![0]!.fallback = 'west'
    draft.dns.connection = 'west'
    const snapshot = JSON.stringify(draft)
    for (const section of ['groups', 'connections', 'dns']) {
      const details = store.review.value.find(s => s.section === section)!.rows[0]!.details
      assert.match(details.join(), /east → west/)
    }
    assert.equal(JSON.stringify(draft), snapshot)
    assert.doesNotMatch(JSON.stringify(store.review.value), /SECRET/)
  }
})

test('review disambiguates names shared within a draft but never displays unsafe fallback IDs', () => {
  const c = scopedConfig()
  c.connections!.push({ id: 'east', name: 'Office', type: 'link' }, { id: 'west', name: ' Office ', type: 'link' })
  c.groups![0]!.target = 'east'
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  draft.groups![0]!.target = 'west'
  assert.match(JSON.stringify(store.review.value), /east → west/)
  draft.connections![2]!.id = 'PresharedKey = SECRET-id'
  draft.connections![2]!.name = ''
  draft.groups![0]!.target = draft.connections![2]!.id
  draft.dns.connection = 'ss://SECRET-unknown'
  assert.doesNotMatch(JSON.stringify(store.review.value), /SECRET/)
})

test('review conceals secret assignments in imported names, route labels and short lists', () => {
  const c = scopedConfig()
  const profiles = importConnections(JSON.stringify({ type: 'socks', tag: 'PresharedKey = SYNTHETIC' }), 'profile.json')
  const name = suggestedConnectionName(profiles, null)
  assert.equal(name, 'PresharedKey = SYNTHETIC')
  c.connections!.push({ ...profiles[0]!, id: 'removed', name })
  c.groups![0]!.target = 'removed'
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  draft.connections![0]!.name = 'password: SYNTHETIC-edit'
  draft.connections![1] = { ...profiles[0]!, id: 'added', name: 'token=SYNTHETIC-add' }
  draft.groups![0]!.target = 'added'
  draft.groups![0]!.entries = ['safe.example', 'pre_shared_key = SYNTHETIC-list']
  const rendered = JSON.stringify(store.review.value)
  assert.match(rendered, /safe\.example/)
  assert.doesNotMatch(rendered, /SYNTHETIC/)
})

test('review never includes private values, even on insertion and deletion', () => {
  const c = scopedConfig()
  c.connections![0]!.outbound = { password: 'SECRET-old' }
  c.connections!.push({ id: 'gone', name: 'Gone', type: 'link', link: 'ss://SECRET-link' })
  store.setDraft(c)
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  draft.connections![0]!.outbound = { password: 'SECRET-new' }
  draft.connections![1] = { id: 'new', name: 'New', type: 'amneziawg', amneziawg: 'SECRET-key' }
  draft.subscriptions = [{ id: 'sub', name: 'Feed', mode: 'auto', url: 'https://SECRET-feed', auto_update: true }]
  draft.api.token_file = 'SECRET-file'
  draft.dns.upstreams = ['https://SECRET-dns']
  draft.groups![0]!.entries = Array.from({ length: 10000 }, (_, i) => `${i}.example`)
  const review = store.review.value
  const profiles = review.find(s => s.section === 'connections')!
  assert.deepEqual([profiles.added, profiles.changed, profiles.removed], [1, 1, 1])
  const text = JSON.stringify(review)
  assert.doesNotMatch(text, /SECRET|9999\.example/)
  assert.match(text, /10000/)
  draft.api.token_file = 'panel.token'
  assert.ok(!store.review.value.some(s => s.section === 'api'))
})

test('the shared draft treats empty and omitted additional ingress interfaces alike', () => {
  const draft = config()
  draft.lan.additional_interfaces = []
  store.setDraft(draft)
  assert.equal(store.dirty.value, false)
  assert.equal(Object.hasOwn(store.state.config!.lan, 'additional_interfaces'), false)

  const withAdditional = config()
  withAdditional.lan.additional_interfaces = ['br-guest', 'wg0']
  store.setDraft(withAdditional)
  assert.equal(store.dirty.value, true)
  assert.deepEqual(store.state.config!.lan.additional_interfaces, ['br-guest', 'wg0'])
  store.discard()
  assert.equal(store.dirty.value, false)
})

test('the shared draft preserves optional firewall backend through Apply', async (t) => {
  const saved = config()
  saved.firewall = { backend: 'nftables' }
  store.setDraft(saved)
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  draft.firewall!.backend = 'iptables'
  assert.equal(store.dirty.value, true)

  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('now'))
  await store.apply()

  assert.equal(save.mock.calls.length, 1)
  assert.deepEqual(save.mock.calls[0].arguments[0].firewall, { backend: 'iptables' })
  assert.deepEqual(store.applied.value?.firewall, { backend: 'iptables' })
  assert.equal(store.dirty.value, false)
})

test('Direct source edits share Apply and Discard with the rest of the draft', async (t) => {
  const initial = config()
  initial.networks = [{ name: 'Home', cidr: '198.51.100.0/24', mode: 'split' }]
  initial.clients = [{ name: 'Phone', mac: '02:00:00:00:00:10', mode: 'off' }]
  store.setDraft(initial)
  store.state.saved = JSON.stringify(store.state.config)
  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('applied'))
  const draft = store.state.config!
  draft.networks![0].direct_source_ipv4 = '192.0.2.78'
  draft.clients![0].direct_source_ipv4 = 'system'
  assert.equal(store.dirty.value, true)
  assert.equal(store.applied.value?.networks?.[0].direct_source_ipv4, undefined)
  assert.equal(save.mock.callCount(), 0)
  await store.apply()
  assert.equal(save.mock.calls[0]!.arguments[0].networks![0].direct_source_ipv4, '192.0.2.78')
  assert.equal(save.mock.calls[0]!.arguments[0].clients![0].direct_source_ipv4, 'system')
  assert.equal(save.mock.calls[0]!.arguments[0].clients![0].mode, 'off')
  delete store.state.config!.clients![0].direct_source_ipv4
  store.discard()
  assert.equal(store.state.config!.clients![0].direct_source_ipv4, 'system')
  assert.equal(store.dirty.value, false)
})

test('subscription backup order and primary selection share the Apply draft', async (t) => {
  const draft = store.state.config!
  draft.subscriptions = [{ id: 'feed', name: 'Feed', url: 'https://feed.example', mode: 'manual', selected: 'a', auto_update: true }]
  draft.connections = ['a', 'b', 'c'].map(id => ({
    id, name: id, type: 'link' as const, link: `trojan://pw@${id}.example:443`, subscription: 'feed',
  }))
  store.state.saved = JSON.stringify(draft)
  const subscription = draft.subscriptions[0]!
  const members = draft.connections
  addBackup(subscription, 'b')
  addBackup(subscription, 'c')
  moveBackup(subscription, 2, -1)
  assert.deepEqual(subscription.manual_backups, ['c', 'b'])
  assert.equal(store.dirty.value, true)
  assert.deepEqual(store.applied.value?.subscriptions?.[0]?.manual_backups, undefined)

  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('applied'))
  await store.apply()
  assert.deepEqual(save.mock.calls[0]!.arguments[0].subscriptions?.[0]?.manual_backups, ['c', 'b'])
  assert.deepEqual(store.applied.value?.subscriptions?.[0]?.manual_backups, ['c', 'b'])
  assert.equal(store.dirty.value, false)

  const current = store.state.config!.subscriptions![0]!
  selectMember(current, 'c')
  assert.equal(current.selected, 'c')
  assert.deepEqual(current.manual_backups, ['b'])
  selectMember(current, 'b')
  assert.equal(current.selected, 'b')
  assert.equal(current.manual_backups, undefined)
  addBackup(current, 'c')
  setMode(current, 'auto', members)
  assert.equal(current.selected, undefined)
  assert.equal(current.manual_backups, undefined)
})

test('Apply leaves invalid LAN sources in the editable draft without sending a PUT', async (t) => {
  const baseline = store.state.saved
  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('now'))
  const draft = config()
  draft.networks = [{ name: 'Home', cidr: '2001:db8::/32', mode: 'off' }]
  draft.clients = [{ name: 'Phone', mac: '02:00:00:00:00:10', ip: 'fe80::1%eth0' }]
  store.setDraft(draft)
  const editable = store.state.config!
  await assert.rejects(store.apply(), /networks\[0\]\.cidr/)
  editable.networks![0].cidr = '192.168.7.0/24'
  await assert.rejects(store.apply(), /clients\[0\]\.ip/)
  assert.equal(save.mock.calls.length, 0)
  assert.equal(store.state.saved, baseline)
  assert.equal(editable.clients![0].ip, 'fe80::1%eth0')
  assert.equal(store.dirty.value, true)

  editable.clients![0].ip = '192.168.7.10'
  await store.apply()
  assert.equal(store.applied.value?.clients?.[0].ip, '192.168.7.10')
  assert.equal(store.dirty.value, false)
})

test('one validated rule set is shared by ordinary draft groups and takes effect only on Apply', async (t) => {
  const initial = config()
  initial.intercept.mode = 'tproxy'
  initial.connections = [{ id: 'vpn', name: 'VPN', type: 'singbox', outbound: { type: 'direct', bind_interface: 'tun0' } }]
  initial.groups = [
    { name: 'Direct', target: 'direct', entries: ['example.test'] },
    { name: 'Via VPN', target: 'vpn', entries: [] },
    { name: 'Blocked', target: 'block', entries: ['blocked.test'] },
    { name: 'GeoIP', target: 'direct', entries: [], categories: ['CATEGORY'] },
    { name: 'No geo selectors', target: 'direct', entries: [], countries: [], categories: [] },
    { name: 'Voice', target: 'direct', entries: [], udp_ports: ['3478'] },
  ]
  store.setDraft(initial)
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  const [direct, vpn] = draft.groups!
  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('applied'))
  const source = addNativeRuleSet(draft, {
    name: 'Shared', digest: 'c'.repeat(64), url: 'https://downloads.example/rules.srs',
  }, new Set(draft.groups))

  assert.match(source.id, /^[a-z0-9][a-z0-9-]{0,39}$/)
  assert.equal(store.dirty.value, true)
  assert.equal(store.applied.value?.native_rule_sets, undefined)
  assert.equal(save.mock.callCount(), 0)
  assert.deepEqual(draft.groups!.map(group => group.native_rule_sets), [[source.id], [source.id], undefined, undefined, [source.id], undefined])
  assert.deepEqual(direct!.entries, ['example.test'])

  setNativeRuleSetGroups(draft, source.id, new Set([vpn!]))
  await store.apply()
  const sent = save.mock.calls[0]!.arguments[0]
  assert.deepEqual(sent.native_rule_sets, [source])
  assert.deepEqual(sent.groups!.map(group => group.native_rule_sets), [undefined, [source.id], undefined, undefined, undefined, undefined])
  assert.equal(store.dirty.value, false)

  removeNativeRuleSet(store.state.config!, source.id)
  assert.equal(store.state.config!.native_rule_sets, undefined)
  assert.equal(store.state.config!.groups![1]!.native_rule_sets, undefined)
  assert.equal(store.applied.value?.groups?.[1]?.native_rule_sets?.[0], source.id)
  store.discard()
  assert.deepEqual(store.state.config!.native_rule_sets, [source])
  assert.deepEqual(store.state.config!.groups![1]!.native_rule_sets, [source.id])
})

test('a scope reservation excludes the named group from native references before Apply', () => {
  store.setDraft(scopedConfig())
  const draft = store.state.config!
  const source = addNativeRuleSet(draft, { name: 'Standalone file', digest: 'd'.repeat(64) }, new Set(draft.groups))
  assert.equal(draft.groups![0]!.native_rule_sets, undefined)
  assert.equal(Object.hasOwn(source, 'url'), false)
})

test('replacing a native SRS file keeps its ID and group routing until Apply', async (t) => {
  const saved = config()
  const original = { id: 'media', name: 'Media', digest: 'c'.repeat(64), url: 'https://downloads.example/rules.srs' }
  const replacement = { name: 'Media', digest: 'd'.repeat(64) }
  saved.native_rule_sets = [original]
  saved.groups = [{ name: 'Media group', target: 'direct', entries: ['example.test'], native_rule_sets: [original.id] }]
  store.setDraft(saved)
  store.state.saved = JSON.stringify(saved)
  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('applied'))
  const draft = store.state.config!
  const source = draft.native_rule_sets![0]!
  assert.equal(replaceNativeRuleSet(draft, source, replacement), true)
  assert.deepEqual(store.applied.value?.native_rule_sets, [original])
  assert.equal(save.mock.callCount(), 0)
  store.discard()
  const restored = store.state.config!
  assert.equal(replaceNativeRuleSet(restored, source, replacement), false)
  assert.deepEqual(restored.native_rule_sets, [original])
  assert.equal(replaceNativeRuleSet(restored, restored.native_rule_sets![0]!, replacement), true)
  await store.apply()
  const sent = save.mock.calls[0]!.arguments[0]
  assert.deepEqual(sent.native_rule_sets, [{ id: original.id, ...replacement }])
  assert.deepEqual(sent.groups, saved.groups)
})

test('a manual SRS URL check never writes while edits are pending, even on a token retry', async (t) => {
  const saved = config()
  saved.revision = 'applied:a'
  saved.native_rule_sets = [{ id: 'remote', name: 'Remote', digest: 'c'.repeat(64), url: 'https://downloads.example/rules.srs' }]
  store.setDraft(saved)
  store.state.saved = JSON.stringify(saved)
  const refresh = t.mock.method(api, 'refreshNativeRuleSet', async () => {
    throw new ApiError(403, 'Panel token required', 'panel_token_required')
  })

  await assert.rejects(store.refreshNativeRuleSet('remote'), { code: 'panel_token_required' })
  store.state.config!.groups!.push({ name: 'Work', target: 'direct', entries: ['example.test'] })
  assert.equal(await store.refreshNativeRuleSet('remote', 'secret'), false)
  assert.equal(await store.refreshNativeRuleSet('remote'), false)
  assert.equal(refresh.mock.callCount(), 1)

  const apply = t.mock.method(api, 'saveConfig', async (snapshot: Config) => snapshot)
  t.mock.method(api, 'status', async () => status('applied'))
  await store.apply()
  const sent = apply.mock.calls[0]!.arguments[0]
  assert.equal(sent.revision, 'applied:a')
  assert.deepEqual(sent.groups, [{ name: 'Work', target: 'direct', entries: ['example.test'] }])
})

test('a successful manual SRS URL check adopts its new revision after an overlapping poll', async (t) => {
  const base = config()
  base.revision = 'applied:a'
  const source = { id: 'remote', name: 'Remote', digest: 'c'.repeat(64), url: 'https://downloads.example/rules.srs' }
  base.native_rule_sets = [source]
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  const updated = { ...base, revision: 'refreshed:b', native_rule_sets: [{ ...source, digest: 'd'.repeat(64) }] }
  const old = Promise.withResolvers<Config>()
  let reading = 0
  t.mock.method(api, 'config', async () => reading++ === 0 ? old.promise : updated)
  t.mock.method(api, 'refreshNativeRuleSet', async () => {})

  const poll = store.syncConfig()
  const refresh = store.refreshNativeRuleSet(source.id)
  await Promise.resolve()
  old.resolve(base)
  await poll
  assert.equal(await refresh, true)
  assert.equal(store.state.config?.revision, updated.revision)
  assert.deepEqual(store.state.config?.native_rule_sets, updated.native_rule_sets)
  assert.equal(store.dirty.value, false)
})

test('ordinary DNS actions stay excluded while either the draft or applied config reserves a group', () => {
  const draft = scopedConfig()
  const scoped = draft.openwrt_scope!
  store.setDraft(draft)
  assert.equal(store.scopeGroupState('Work'), 'draft')
  store.state.saved = JSON.stringify(draft)
  assert.equal(store.scopeGroupState('Work'), 'applied')
  store.removeOpenWrtScope()
  assert.equal(store.scopeGroupState('Work'), 'appliedOnly')
  store.state.config!.openwrt_scope = { ...scoped, group: 'Other' }
  assert.equal(store.scopeGroupState('Other'), 'draft')
  assert.equal(store.scopeGroupState('Work'), 'appliedOnly')
  assert.equal(store.scopeGroupState('Ordinary'), undefined)
})

test('Undo restores edited scope fields and follows its draft group rename', () => {
  store.setDraft(scopedConfig())
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  const group = draft.groups![0]!
  draft.openwrt_scope!.tcp_port = 18083
  store.removeOpenWrtScope()
  store.renameGroup(group, 'Work VPN')
  draft.lan.wan = 'eth1'
  assert.equal(store.scopeGroupState('Work'), 'appliedOnly')
  assert.equal(store.scopeGroupState('Work VPN'), 'appliedOnly')
  store.undoOpenWrtScopeRemoval()
  assert.equal(draft.openwrt_scope?.group, 'Work VPN')
  assert.equal(draft.openwrt_scope?.tcp_port, 18083)
  assert.equal(store.scopeGroupState('Work VPN'), 'applied')
  assert.equal(draft.lan.wan, 'eth1')
  assert.equal(group.name, 'Work VPN')
  assert.equal(store.applied.value?.openwrt_scope?.group, 'Work')
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, false)
})

test('a fresh scope replaces an Undo-only draft instead of resurrecting its settings', () => {
  store.setDraft(scopedConfig())
  store.removeOpenWrtScope()
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, true)
  store.configureOpenWrtScope()
  assert.deepEqual(store.state.config!.openwrt_scope, {
    ingress: '', group: '', dns_listen: '', dns_upstream: '', tcp_port: 0, reply_mark: 0,
  })
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, false)
  store.removeOpenWrtScope()
  store.undoOpenWrtScopeRemoval()
  assert.equal(store.state.config!.openwrt_scope?.group, '')
})

test('preset staging keeps scope Undo, but Discard and draft replacement clear it', () => {
  store.setDraft(scopedConfig())
  store.state.saved = JSON.stringify(store.state.config)
  store.removeOpenWrtScope()
  store.setDraft(JSON.parse(JSON.stringify(store.state.config)), { preserveUndo: true })
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, true)
  store.undoOpenWrtScopeRemoval()
  assert.equal(store.dirty.value, false)

  store.removeOpenWrtScope()
  store.discard()
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, false)
  assert.equal(store.state.config!.openwrt_scope?.group, 'Work')
  store.removeOpenWrtScope()
  store.setDraft(config())
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, false)
  store.undoOpenWrtScopeRemoval()
  assert.equal(store.state.config!.openwrt_scope, undefined)
})

test('successful Apply commits scope removal and consumes Undo even when newer edits stay in draft', async (t) => {
  const cfg = scopedConfig()
  store.setDraft(cfg)
  store.state.saved = JSON.stringify(cfg)
  store.removeOpenWrtScope()
  const reply = Promise.withResolvers<Config>()
  const save = t.mock.method(api, 'saveConfig', (_cfg: Config) => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-12-03T10:00:00Z'))
  const pending = store.apply()
  const snapshot = save.mock.calls[0]!.arguments[0]
  assert.equal(Object.hasOwn(snapshot, 'openwrt_scope'), false)
  store.state.config!.lan.wan = 'eth1'
  reply.resolve(snapshot)
  await pending
  store.undoOpenWrtScopeRemoval()
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, false)
  assert.equal(store.state.config!.openwrt_scope, undefined)
  assert.equal(store.state.config!.lan.wan, 'eth1')
  assert.equal(store.applied.value?.lan.wan, 'eth0')
})

test('a pending Apply locks scope group renames without losing other draft edits', async (t) => {
  store.setDraft(scopedConfig())
  store.state.saved = JSON.stringify(store.state.config)
  const draft = store.state.config!
  const group = draft.groups![0]!
  store.renameGroup(group, 'Work tunnel')

  const reply = Promise.withResolvers<Config>()
  const save = t.mock.method(api, 'saveConfig', (_cfg: Config) => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-12-03T10:00:00Z'))
  const pending = store.apply()
  store.renameGroup(group, 'Office tunnel')
  draft.lan.wan = 'eth1'
  reply.resolve(save.mock.calls[0]!.arguments[0])
  await pending

  assert.equal(group.name, 'Work tunnel')
  assert.equal(store.applied.value?.openwrt_scope?.group, group.name)
  assert.equal(store.state.config!.lan.wan, 'eth1')
  store.removeOpenWrtScope()
  assert.equal(store.scopeGroupState(group.name), 'appliedOnly')
  store.renameGroup(group, 'Office tunnel')
  assert.equal(group.name, 'Office tunnel')
  assert.equal(store.scopeGroupState(group.name), 'appliedOnly')
})

test('the scope group in a pending or refused Apply stays reserved when the draft selection changes', async (t) => {
  store.setDraft(scopedConfig())
  const draft = store.state.config!
  const group = draft.groups![0]!
  draft.groups!.push({ ...group, name: 'Other' })
  const reply = Promise.withResolvers<Config>()
  t.mock.method(api, 'saveConfig', () => reply.promise)
  const pending = assert.rejects(store.apply(), { code: 'panel_token_required' })

  draft.openwrt_scope!.group = 'Other'
  assert.equal(store.scopeGroupState('Work'), 'draft')
  assert.equal(store.scopeGroupState('Other'), 'draft')
  reply.reject(new ApiError(403, 'panel token required', 'panel_token_required'))
  await pending

  store.renameGroup(group, 'Office tunnel')
  assert.equal(group.name, 'Work')
  assert.equal(store.scopeGroupState('Work'), 'draft')
  store.cancelTokenPrompt()
  assert.equal(store.scopeGroupState('Work'), undefined)
  assert.equal(store.scopeGroupState('Other'), 'draft')
})

test('entry validation projects out only an unfinished scope, not the ordinary draft or final Apply', async (t) => {
  const draft = scopedConfig()
  draft.openwrt_scope!.dns_upstream = ''
  draft.groups![0]!.entries = ['example.com']
  store.setDraft(draft)
  const edited = structuredClone(draft)
  edited.groups![0]!.entries.push('10.20.0.0/16')
  const validate = t.mock.method(api, 'validateConfig', async (_cfg: Config) => ({ ok: true }))
  const save = t.mock.method(api, 'saveConfig', async (cfg: Config) => cfg)
  await store.validateDraftEdit(edited)
  const body = validate.mock.calls[0]!.arguments[0]
  assert.equal(body.openwrt_scope, undefined)
  assert.deepEqual(body.groups, edited.groups)
  assert.deepEqual(body.dns, edited.dns)
  assert.equal(draft.openwrt_scope?.dns_upstream, '')
  assert.deepEqual(draft.groups![0]!.entries, ['example.com'])

  validate.mock.mockImplementationOnce(async () => { throw new Error('ordinary config rejected') })
  await assert.rejects(() => store.validateDraftEdit(edited), { message: 'ordinary config rejected' })
  assert.equal(store.invalidOpenWrtScope.value, true)
  await assert.rejects(store.apply())
  assert.equal(save.mock.callCount(), 0)

  edited.openwrt_scope!.dns_upstream = 'udp://10.77.0.53'
  await store.validateDraftEdit(edited)
  assert.strictEqual(validate.mock.calls[2]!.arguments[0], edited)
  store.setDraft(scopedConfig())
  edited.groups![0]!.entries = ['example.com']
  await store.validateDraftEdit(edited)
  assert.strictEqual(validate.mock.calls[3]!.arguments[0], edited)
})

test('a new scope can be staged tunnel first and applied with its completed group', async (t) => {
  const expected = scopedConfig()
  const draft = store.state.config!
  const tunnel = expected.connections![0]!
  draft.intercept.mode = 'tproxy'
  store.configureOpenWrtScope()
  const validate = t.mock.method(api, 'validateConfig', async (_cfg: Config) => ({ ok: true }))
  const save = t.mock.method(api, 'saveConfig', async (cfg: Config) => cfg)
  t.mock.method(api, 'status', async () => status('2026-12-03T10:00:00Z'))

  await store.validateDraftEdit({ ...draft, connections: [tunnel] })
  const candidate = validate.mock.calls[0]!.arguments[0]
  assert.equal(candidate.openwrt_scope, undefined)
  assert.deepEqual(candidate.connections, [tunnel])
  draft.connections!.push(tunnel)
  await assert.rejects(store.apply())
  assert.equal(save.mock.callCount(), 0)

  draft.groups = expected.groups
  draft.openwrt_scope = expected.openwrt_scope
  await store.apply()
  assert.equal(save.mock.callCount(), 1)
  assert.deepEqual(save.mock.calls[0]!.arguments[0], expected)
  assert.deepEqual(store.applied.value, expected)
})

test('Apply sends one snapshot and preserves edits made before the canonical reply', async (t) => {
  const reply = Promise.withResolvers<Response>()
  const put = t.mock.method(globalThis, 'fetch', (_url: RequestInfo | URL, _init?: RequestInit) => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-27T09:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  const draft = store.state.config!
  draft.lan.interface = 'br1'
  const sent = JSON.stringify(draft)
  const apply = store.apply()
  draft.dns.upstreams.push('tls://second.example')

  assert.strictEqual(store.apply(), apply)
  assert.equal(put.mock.callCount(), 1)
  const [path, init] = put.mock.calls[0].arguments
  assert.equal(path, '/api/config')
  assert.equal(init?.method, 'PUT')
  assert.equal(init?.body, sent)

  const canonical = config()
  canonical.lan.interface = 'br-canonical'
  reply.resolve(Response.json(canonical))
  await apply

  assert.deepEqual(store.applied.value, canonical)
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.lan.interface, 'br-canonical')
  assert.deepEqual(draft.dns.upstreams, ['tls://dns.example', 'tls://second.example'])
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.applying, false)
  store.discard()
  assert.deepEqual(store.state.config, canonical)
  assert.equal(store.dirty.value, false)
})

test('UDP ports and explicit rule order travel together only through the shared Apply', async (t) => {
  const put = t.mock.method(globalThis, 'fetch', async (_url: RequestInfo | URL, init?: RequestInit) =>
    Response.json(JSON.parse(String(init?.body))),
  )
  t.mock.method(api, 'status', async () => status('2026-11-27T09:00:00Z'))
  const draft = store.state.config!
  draft.intercept.mode = 'tproxy'
  draft.groups!.push(
    { name: 'Web', target: 'direct', entries: ['example.test'] },
    { name: 'Voice', target: 'direct', entries: [], udp_ports: udpPortsFromText('3478\n50000-50100')! },
  )
  assert.equal(moveGroup(draft.groups!, draft.groups![1]!, draft.groups![0]!), true)
  assert.equal(store.dirty.value, true)
  assert.deepEqual(store.applied.value?.groups, [])
  assert.equal(put.mock.callCount(), 0)

  await store.apply()
  assert.equal(put.mock.callCount(), 1)
  const [path, init] = put.mock.calls[0]!.arguments
  assert.equal(path, '/api/config')
  assert.equal(init?.method, 'PUT')
  const sent = JSON.parse(String(init?.body)) as Config
  assert.equal(sent.intercept.mode, 'tproxy')
  assert.deepEqual(sent.groups, [
    { name: 'Voice', target: 'direct', entries: [], udp_ports: ['3478', '50000-50100'] },
    { name: 'Web', target: 'direct', entries: ['example.test'] },
  ])

  store.state.config!.groups![0]!.udp_ports = ['5355']
  store.discard()
  assert.deepEqual(store.state.config?.groups, sent.groups)
  assert.equal(store.dirty.value, false)
})

test('a status failure after PUT keeps the canonical save and the last status', async (t) => {
  const last = status('2026-11-27T08:00:00Z')
  const fresh = status('2026-11-27T10:00:00Z')
  const olderReply = Promise.withResolvers<Status>()
  const postSaveReply = Promise.withResolvers<Status>()
  const statuses = [Promise.resolve(last), olderReply.promise, postSaveReply.promise, Promise.resolve(fresh)]
  const readStatus = t.mock.method(api, 'status', () => statuses.shift()!)
  await store.refreshStatus()
  const olderPoll = store.refreshStatus()

  store.state.config!.lan.interface = 'br1'
  const canonical = config()
  canonical.lan.interface = 'br-canonical'
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'devices', async () => [])
  await store.apply()
  assert.equal(readStatus.mock.callCount(), 3)
  assert.equal(store.state.applying, false)

  postSaveReply.reject(new Error('status temporarily unavailable'))
  olderReply.resolve(status('2026-11-27T08:30:00Z'))
  await olderPoll

  assert.deepEqual(store.state.config, canonical)
  assert.deepEqual(store.applied.value, canonical)
  assert.equal(store.dirty.value, false)
  assert.equal(store.state.error, '')
  assert.deepEqual(store.state.status, last)
  assert.equal(store.state.statusError, 'status temporarily unavailable')
  await store.refreshStatus()
  assert.deepEqual(store.state.status, fresh)
  assert.equal(store.state.statusError, '')
})

test('renewing an expired session after Apply preserves subsequent draft edits', async (t) => {
  const reply = Promise.withResolvers<Response>()
  const unauthorized = Promise.withResolvers<void>()
  let signedIn = false
  setUnauthorizedHandler(() => {
    authed.value = false
    unauthorized.resolve()
  })
  t.after(() => setUnauthorizedHandler(() => {}))
  const canonical = config()
  canonical.lan.interface = 'br1'
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(api, 'session', async () => ({ trusted: false, ip: '192.0.2.1' }) as Session)
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    if (url === '/api/config' && init?.method === 'PUT') return reply.promise
    if (url === '/api/config' && signedIn) return Response.json(canonical)
    if (url === '/api/status') {
      return signedIn ? Response.json(status('2026-11-27T10:00:00Z')) : new Response(null, { status: 401 })
    }
    throw new Error(`Unexpected request ${init?.method} ${url}`)
  })
  const draft = store.state.config!
  draft.lan.interface = 'br1'
  const apply = store.apply()
  draft.lan.wan = 'eth1'
  reply.resolve(Response.json(canonical))
  await apply
  await unauthorized.promise
  assert.equal(authed.value, false)
  signedIn = true
  await store.loadSession(true)
  await store.load()
  assert.equal(authed.value, true)
  assert.equal(store.applied.value?.lan.wan, 'eth0')
  assert.equal(store.state.config?.lan.wan, 'eth1')
  assert.equal(store.dirty.value, true)
})

test('explicit logout discards edits and ignores a pending save reply after login', async (t) => {
  const reply = Promise.withResolvers<Response>()
  const fresh = config()
  fresh.lan.interface = 'br-other'
  t.mock.method(api, 'config', async () => fresh)
  t.mock.method(api, 'status', async () => status('2026-11-27T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  store.state.config!.lan.interface = 'br1'
  const apply = store.apply()
  store.state.config!.lan.wan = 'eth1'

  store.resetDraft()
  await store.load()
  const saved = config()
  saved.lan.interface = 'br1'
  reply.resolve(Response.json(saved))
  await apply

  assert.deepEqual(store.applied.value, fresh)
  assert.deepEqual(store.state.config, fresh)
  assert.equal(store.dirty.value, false)
})

test('a rejected PUT preserves both the saved baseline and unsaved changes', async (t) => {
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  const devices = t.mock.method(api, 'devices', async () => [])
  const draft = store.state.config!
  draft.lan.interface = 'br1'
  const apply = store.apply()
  draft.lan.wan = 'eth1'
  reply.resolve(Response.json({ error: 'reload failed' }, { status: 503 }))

  await assert.rejects(apply, { message: 'reload failed' })
  assert.deepEqual(store.applied.value, config())
  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(draft.lan, { interface: 'br1', wan: 'eth1' })
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.error, 'reload failed')
  assert.equal(store.state.applying, false)
  assert.equal(devices.mock.callCount(), 0)
})

test('resetting an editor-only override restores the saved draft byte for byte', () => {
  const before = JSON.stringify(store.state.config)
  const drafted: Client = { name: '', mac: 'aa:bb:cc:dd:ee:10', target: 'direct' }
  const clients = store.state.config!.clients!
  clients.push(drafted)
  markEditorOnlyClient(drafted)
  assert.equal(store.dirty.value, true)

  const draftedRow = clients[clients.length - 1]!
  resetClientOverride(clients, draftedRow, isEditorOnlyClient(draftedRow))
  assert.equal(JSON.stringify(store.state.config), before)
  assert.equal(store.dirty.value, false)
})

test('a successful Apply refreshes devices when the saved ingress changed', async (t) => {
  const canonical = config()
  canonical.lan.additional_interfaces = ['br-guest']
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const listed: Device[] = [
    { mac: '02:00:00:00:00:10', ip: '192.168.50.10', address_conflict: true },
    { mac: '02:00:00:00:00:20', ip: '192.168.50.10', address_conflict: true },
  ]
  const devices = t.mock.method(api, 'devices', async () => listed)

  store.state.config!.lan.additional_interfaces = ['br-guest']
  await store.apply()
  await Promise.resolve()

  assert.equal(devices.mock.callCount(), 1)
  assert.deepEqual(store.state.devices, listed)
  assert.deepEqual(store.applied.value, canonical)
})

test('Apply without an ingress change does not refresh devices', async (t) => {
  const canonical = config()
  canonical.dns.upstreams = ['tls://changed.example']
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => [])

  store.state.config!.dns.upstreams = ['tls://changed.example']
  await store.apply()

  assert.equal(devices.mock.callCount(), 0)
})

test('a WAN change refreshes devices and keeps edits made after send', async (t) => {
  const canonical = config()
  canonical.lan.wan = 'eth1'
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const listed: Device[] = [{ mac: '02:00:00:00:00:10', ip: '192.168.50.10', address_conflict: true }]
  const devices = t.mock.method(api, 'devices', async () => listed)

  store.state.config!.lan.wan = 'eth1'
  const apply = store.apply()
  store.state.config!.lan.wan = 'eth2'
  reply.resolve(Response.json(canonical))
  await apply
  await Promise.resolve()

  assert.equal(devices.mock.callCount(), 1)
  assert.deepEqual(store.state.devices, listed)
  assert.equal(store.state.config!.lan.wan, 'eth2')
  assert.equal(store.applied.value?.lan.wan, 'eth1')
})

test('additional WANs go through shared Apply, are reviewable, and refresh devices', async (t) => {
  const saved = t.mock.method(api, 'saveConfig', async (draft: Config) => draft)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => [])
  store.state.config!.lan.additional_wans = ['backup0', 'secondary0']
  assert.ok(store.review.value.some(section => section.section === 'lan'))
  assert.equal(store.applied.value?.lan.additional_wans, undefined)
  assert.equal(saved.mock.callCount(), 0)
  await store.apply()
  assert.equal(saved.mock.callCount(), 1)
  assert.deepEqual(store.applied.value?.lan, { interface: 'br0', wan: 'eth0', additional_wans: ['backup0', 'secondary0'] })
  assert.equal(devices.mock.callCount(), 1)
  assert.equal(store.dirty.value, false)
})

test('Clients discovery and backup WAN drafts share the legacy-primary warning without another fetch', async (t) => {
  const evidence = 'a'.repeat(64)
  const interfaces: RouterInterface[] = [
    { name: 'br0', up: true, role: 'wan', ingress: 'active', ipv4_subnets: ['192.0.2.0/24'], lan_confirmation_candidate: evidence },
    { name: 'br2', up: true, role: 'lan', ingress: 'unselected', ipv4_subnets: ['198.51.100.0/24'] },
  ]
  const read = t.mock.method(api, 'interfaces', async () => interfaces)
  assert.equal(store.legacyIngressWarning.value, undefined)
  assert.equal(setInterfaceRole(store.state.config!.lan, 'eth9', 'wan'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'unknown', name: 'br0', transition: 'add' })
  assert.equal(read.mock.callCount(), 0)
  store.discard()
  assert.equal(store.legacyIngressWarning.value, undefined)

  const inventory = await store.readInterfaceInventory()
  const [discovered] = discoveredLANs(inventory)
  setDiscoveredLANMode(store.state.config!, discovered!, 'Guests', 'split', { inventory })
  assert.deepEqual(store.state.config!.lan.additional_interfaces, ['br2'])
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'reported', name: 'br0', transition: 'add' })
  assert.equal(setInterfaceRole(store.state.config!.lan, 'eth9', 'wan'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'reported', name: 'br0', transition: 'add' })
  assert.equal(stageLANConfirmation(store.state.config!.lan, 'br0', evidence, interfaces[0]), true)
  assert.equal(store.legacyIngressWarning.value, undefined)
  assert.equal(read.mock.callCount(), 1)
})

test('available inventory from an earlier applied config cannot suppress the conditional warning', async (t) => {
  const late = Promise.withResolvers<RouterInterface[]>()
  t.mock.method(api, 'interfaces', () => late.promise)
  const read = store.readInterfaceInventory()
  store.state.saved = JSON.stringify({ ...store.state.config, revision: 'later' })
  late.resolve([{ name: 'br0', up: true, ingress: 'active' }])
  await read
  assert.equal(setInterfaceRole(store.state.config!.lan, 'eth9', 'wan'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'unknown', name: 'br0', transition: 'add' })
})

test('shared Apply warns when adding another interface would end legacy ingress that cannot be confirmed', async (t) => {
  const active: RouterInterface = { name: 'br0', up: true, ingress: 'active', legacy_ingress_exception: true }
  const read = t.mock.method(api, 'interfaces', async () => [active])
  await store.readInterfaceInventory()
  assert.equal(store.legacyIngressWarning.value, undefined)
  assert.equal(setInterfaceRole(store.state.config!.lan, 'standby0', 'wan'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'notConfirmable', name: 'br0', transition: 'add' })
  assert.equal(read.mock.callCount(), 1)

  store.discard()
  assert.equal(setInterfaceRole(store.state.config!.lan, 'br2', 'lan', { name: 'br2', up: true, ingress: 'unselected' }), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'notConfirmable', name: 'br0', transition: 'add' })
  assert.equal(read.mock.callCount(), 1)
})

test('strict primary removal has its own warning in shared Apply without extra inventory reads', async (t) => {
  const confirmed = 'a'.repeat(64)
  const saved = config()
  saved.lan = { ...saved.lan, strict_ingress: true, additional_wans: ['standby0'] }
  store.setDraft(saved)
  store.state.saved = JSON.stringify(store.state.config)
  const candidate: RouterInterface = { name: 'br0', up: true, role: 'wan', ingress: 'skipped', lan_confirmation_candidate: confirmed }
  const read = t.mock.method(api, 'interfaces', async () => [candidate])

  assert.equal(store.legacyIngressWarning.value, undefined)
  assert.equal(setInterfaceRole(store.state.config!.lan, 'standby0', 'auto'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'unknown', name: 'br0', transition: 'remove' })
  await store.readInterfaceInventory()
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'reported', name: 'br0', transition: 'remove' })
  assert.equal(stageLANConfirmation(store.state.config!.lan, 'br0', confirmed, candidate), true)
  assert.equal(store.legacyIngressWarning.value, undefined)
  assert.equal(read.mock.callCount(), 1)
})

test('an unrelated standby and confirmation of the active legacy primary share one authenticated Apply', async (t) => {
  const evidence = 'a'.repeat(64)
  const br0: RouterInterface = { name: 'br0', up: true, role: 'wan', ingress: 'active', lan_confirmation_candidate: evidence }
  t.mock.method(api, 'interfaces', async () => [br0])
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  let authenticated = false
  const writes: Config[] = []
  t.mock.method(globalThis, 'fetch', async (path: string, init?: RequestInit) => {
    if (path === '/api/login') {
      assert.deepEqual(JSON.parse(init?.body as string), { token: 'fixture-token' })
      authenticated = true
      return Response.json({ ok: true })
    }
    assert.equal(path, '/api/config')
    assert.equal(init?.method, 'PUT')
    assert.equal(init?.credentials, 'same-origin')
    assert.equal(authenticated, true)
    const submitted = JSON.parse(init?.body as string) as Config
    writes.push(submitted)
    return Response.json({ ...submitted, lan: { ...submitted.lan, strict_ingress: true } })
  })
  await api.login('fixture-token')
  await store.readInterfaceInventory()
  const before = store.applied.value!.lan
  assert.equal(setInterfaceRole(store.state.config!.lan, 'standby0', 'wan'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'reported', name: 'br0', transition: 'add' })
  assert.equal(stageLANConfirmation(store.state.config!.lan, 'br0', evidence, br0), true)
  assert.equal(store.legacyIngressWarning.value, undefined)
  assert.deepEqual(store.applied.value!.lan, before)
  assert.equal(writes.length, 0)
  await store.apply()
  assert.equal(writes.length, 1)
  assert.deepEqual(writes[0]?.lan, { ...before, additional_wans: ['standby0'], confirmed_lans: { br0: evidence } })
  assert.deepEqual(store.applied.value?.lan, { ...writes[0]!.lan, strict_ingress: true })
})

test('resetDraft invalidates both cached and pending primary inventory', async (t) => {
  const prior: RouterInterface = { name: 'br0', up: true, ingress: 'active', lan_confirmation_candidate: 'a'.repeat(64) }
  const reply = Promise.withResolvers<RouterInterface[]>()
  const read = t.mock.method(api, 'interfaces', async () => [prior])
  await store.readInterfaceInventory()
  assert.equal(setInterfaceRole(store.state.config!.lan, 'standby0', 'wan'), true)
  assert.equal(store.legacyIngressWarning.value?.risk, 'reported')
  read.mock.mockImplementationOnce(() => reply.promise)
  const pending = store.readInterfaceInventory()
  store.resetDraft()
  store.setDraft(config())
  store.state.saved = JSON.stringify(store.state.config)
  reply.resolve([prior])
  await pending
  assert.equal(setInterfaceRole(store.state.config!.lan, 'standby0', 'wan'), true)
  assert.deepEqual(store.legacyIngressWarning.value, { risk: 'unknown', name: 'br0', transition: 'add' })
})

test('a numbered secondary LAN can be requested while an ambiguous primary remains skipped', async (t) => {
  const reason = 'ambiguous default route in table 4096'
  const br0: RouterInterface = { name: 'br0', up: true, ingress: 'skipped', ingress_reason: reason }
  const br2: RouterInterface = { name: 'br2', up: true, ingress: 'unselected', ipv4_subnets: ['192.0.2.0/24'] }
  const before = [br0, br2]
  const after: RouterInterface[] = [br0, { ...br2, ingress: 'active' }]
  const readAfterApply = Promise.withResolvers<RouterInterface[]>()
  const interfaces = t.mock.fn(() => readAfterApply.promise)
  interfaces.mock.mockImplementationOnce(async () => before)
  const scope = effectScope()
  t.after(() => scope.stop())
  const discovery = scope.run(() => useOpenWrtScopeDiscovery(() => true, {
    interfaces,
    features: async () => ({ dns: { route: '', checked: '', fallbacks: 0, blocked: 0 }, filters: [] }),
  }, () => store.applied.value))!
  const write = t.mock.method(api, 'saveConfig', async (draft: Config) => draft)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  await Promise.resolve()
  assert.deepEqual(discovery.interfaces.value, before)

  const draft = store.state.config!.lan
  assert.equal(interfaceRoleRequest(draft, 'br2'), 'auto')
  assert.equal(setInterfaceRole(draft, 'br2', 'lan', br2), true)
  assert.equal(interfaceRoleRequest(draft, 'br2'), 'lan')
  assert.equal(write.mock.callCount(), 0)
  assert.equal(store.applied.value?.lan.additional_interfaces, undefined)
  assert.deepEqual(discovery.interfaces.value, before)

  await store.apply()
  assert.equal(write.mock.callCount(), 1)
  assert.deepEqual(write.mock.calls[0]?.arguments[0].lan, { interface: 'br0', wan: 'eth0', additional_interfaces: ['br2'] })
  assert.equal(discovery.interfaces.value, undefined)
  readAfterApply.resolve(after)
  await readAfterApply.promise
  assert.deepEqual(discovery.interfaces.value, after)
})

test('expert confirmation uses shared draft, review, token-protected Apply and Discard', async (t) => {
  const digest = 'a'.repeat(64)
  const candidate: RouterInterface = { name: 'br0', up: true, role: 'wan', lan_confirmation_candidate: digest }
  const br2: RouterInterface = { name: 'br2', up: true, ingress: 'unselected', ipv4_subnets: ['192.0.2.0/24'] }
  const write = t.mock.method(api, 'saveConfig', async (draft: Config, token?: string) => {
    if (draft.lan.confirmed_lans && !token) throw new ApiError(403, 'Panel token required', 'panel_token_required')
    return { ...draft, lan: { ...draft.lan, strict_ingress: true } }
  })
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  assert.equal(stageLANConfirmation(store.state.config!.lan, 'br0', digest, candidate), true)
  assert.equal(write.mock.callCount(), 0)
  assert.equal(store.applied.value?.lan.confirmed_lans, undefined)
  assert.match(JSON.stringify(store.review.value), /br0/)
  assert.doesNotMatch(JSON.stringify(store.review.value), new RegExp(digest))
  store.discard()
  assert.equal(store.state.config!.lan.confirmed_lans, undefined)
  assert.equal(store.dirty.value, false)

  assert.equal(setInterfaceRole(store.state.config!.lan, 'br2', 'lan', br2), true)
  assert.equal(stageLANConfirmation(store.state.config!.lan, 'br0', digest, candidate), true)
  await assert.rejects(store.apply(), { code: 'panel_token_required' })
  assert.equal(store.state.tokenRequired, true)
  assert.equal(store.applied.value?.lan.confirmed_lans, undefined)
  await store.applyWithToken('fixture-token')
  const [submitted, token] = write.mock.calls[1]!.arguments
  assert.equal(token, 'fixture-token')
  assert.deepEqual(submitted.lan, { interface: 'br0', wan: 'eth0', confirmed_lans: { br0: digest }, additional_interfaces: ['br2'] })
  assert.equal(store.applied.value?.lan.strict_ingress, true)
  assert.equal(revokeLANConfirmation(store.state.config!.lan, 'br0'), true)
  store.discard()
  assert.deepEqual(store.state.config!.lan.confirmed_lans, { br0: digest })
  assert.equal(revokeLANConfirmation(store.state.config!.lan, 'br0'), true)
  await store.apply()
  assert.equal(store.applied.value?.lan.confirmed_lans, undefined)
  assert.equal(store.applied.value?.lan.strict_ingress, true)
})

test('Apply compares ingress with the saved baseline, not later draft edits', async (t) => {
  const canonical = config()
  canonical.dns.upstreams = ['tls://changed.example']
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => [])

  store.state.config!.dns.upstreams = ['tls://changed.example']
  const apply = store.apply()
  store.state.config!.lan.wan = 'eth1'
  reply.resolve(Response.json(canonical))
  await apply

  assert.equal(devices.mock.callCount(), 0)
  assert.equal(store.state.config!.lan.wan, 'eth1')
  assert.equal(store.applied.value?.lan.wan, 'eth0')
})

test('a devices failure after a successful Apply does not fail the save', async (t) => {
  const canonical = config()
  canonical.lan.interface = 'br1'
  t.mock.method(globalThis, 'fetch', async () => Response.json(canonical))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const devices = t.mock.method(api, 'devices', async () => { throw new Error('devices unavailable') })

  store.state.config!.lan.interface = 'br1'
  await store.apply()

  assert.equal(devices.mock.callCount(), 1)
  assert.equal(store.state.error, '')
  assert.deepEqual(store.applied.value, canonical)
  assert.equal(store.state.applying, false)
})

test('a stale device response cannot overwrite a newer snapshot', async (t) => {
  const older = Promise.withResolvers<Device[]>()
  const newer = Promise.withResolvers<Device[]>()
  const replies = [older.promise, newer.promise]
  t.mock.method(api, 'devices', () => replies.shift()!)
  store.state.devices = []

  const first = store.refreshDevices()
  const second = store.refreshDevices()
  const latest: Device[] = [{ mac: '02:00:00:00:00:20', ip: '192.168.50.20' }]
  newer.resolve(latest)
  await second
  assert.deepEqual(store.state.devices, latest)

  older.resolve([{ mac: '02:00:00:00:00:10', ip: '192.168.50.10' }])
  await first
  assert.deepEqual(store.state.devices, latest)
})

test('a stale draft save is a conflict that keeps the edits for review', async (t) => {
  const raw = config()
  raw.revision = 'base:z'
  raw.lan.interface = 'br-edited'
  store.setDraft(raw)
  const draft = store.state.config!
  store.state.saved = JSON.stringify({ ...config(), revision: 'base:z' })
  const put = t.mock.method(globalThis, 'fetch', async (_url: RequestInfo | URL, _init?: RequestInit) => Response.json(
    { error: 'configuration revision is stale: reload the panel and reapply your edits' },
    { status: 409 },
  ))
  await assert.rejects(store.apply())
  assert.equal(JSON.parse(put.mock.calls[0].arguments[1]!.body as string).revision, 'base:z')
  // The raw server text is replaced by a localized explanation.
  assert.notEqual(store.state.error, '')
  assert.doesNotMatch(store.state.error, /reload the panel/)
  assert.strictEqual(store.state.config, draft)
  assert.equal(store.state.config!.lan.interface, 'br-edited')
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.applying, false)
})

test('a successful Apply rebases newer edits onto the canonical revision', async (t) => {
  const raw = config()
  raw.revision = 'base:z'
  store.setDraft(raw)
  const draft = store.state.config!
  store.state.saved = JSON.stringify(raw)
  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  const apply = store.apply()
  draft.lan.interface = 'br-newer'
  const canonical = config()
  canonical.revision = 'save:a'
  reply.resolve(Response.json(canonical))
  await apply
  assert.strictEqual(store.state.config, draft)
  assert.equal(draft.lan.interface, 'br-newer')
  assert.equal(draft.revision, 'save:a')
})

test('a second Apply preserves later DNS edits without restoring the previous source members', async (t) => {
  const draft = store.state.config!
  draft.revision = 'base:z'
  draft.subscriptions = [{ id: 'feed', name: 'Feed', url: 'https://a.example', mode: 'auto', auto_update: true }]
  draft.connections = [{ id: 'member-a', name: 'Old member', type: 'link', subscription: 'feed' }]
  store.state.saved = JSON.stringify(draft)
  draft.subscriptions[0]!.url = 'https://b.example'

  const firstReply = Promise.withResolvers<Config>()
  const replies = [firstReply.promise]
  const put = t.mock.method(api, 'saveConfig', async (snapshot: Config) => replies.shift() ?? { ...snapshot, revision: 'second:c' })
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  const firstApply = store.apply()
  draft.dns.upstreams.push('tls://later.example')
  const sent = put.mock.calls[0].arguments[0]
  firstReply.resolve({ ...sent, connections: [], revision: 'source-b:a' })
  await firstApply
  await store.apply()

  const second = put.mock.calls[1].arguments[0]
  assert.deepEqual(second.dns.upstreams, ['tls://dns.example', 'tls://later.example'])
  assert.deepEqual(second.connections, [])
  assert.equal(second.subscriptions![0]!.url, 'https://b.example')
  assert.equal(second.revision, 'source-b:a')
  assert.equal(store.dirty.value, false)
})

test('incompatible edits to a canonicalized field keep the draft and its stale token', async (t) => {
  const draft = store.state.config!
  draft.revision = 'base:z'
  store.state.saved = JSON.stringify(draft)
  const reply = Promise.withResolvers<Config>()
  const replies = [reply.promise]
  const put = t.mock.method(api, 'saveConfig', async (snapshot: Config) => {
    const pending = replies.shift()
    if (pending) return pending
    throw new Error(`Rejected revision ${snapshot.revision}`)
  })
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  draft.lan.interface = 'br-sent'
  const apply = store.apply()
  draft.lan.wan = 'eth-later'
  draft.dns.upstreams.push('tls://later.example')
  const canonical = config()
  canonical.lan.interface = 'br-canonical'
  canonical.revision = 'save:a'
  reply.resolve(canonical)
  await apply

  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(draft.lan, { interface: 'br-sent', wan: 'eth-later' })
  assert.deepEqual(draft.dns.upstreams, ['tls://dns.example', 'tls://later.example'])
  assert.equal(store.applied.value?.revision, 'save:a')
  assert.equal(store.dirty.value, true)
  await assert.rejects(store.apply(), { message: 'Rejected revision base:z' })
  assert.equal(put.mock.calls[1].arguments[0].revision, 'base:z')
})

test('loading advances the saved baseline without rebasing a dirty draft', async (t) => {
  const draft = config()
  draft.revision = 'base:z'
  draft.lan.interface = 'br-edited'
  store.setDraft(draft)
  store.state.saved = JSON.stringify({ ...config(), revision: 'base:z' })
  const rotated = config()
  rotated.revision = 'rotation:a'
  t.mock.method(api, 'config', async () => rotated)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  await store.load()
  assert.equal(store.state.config!.lan.interface, 'br-edited')
  assert.equal(store.applied.value?.revision, 'rotation:a')
  assert.match(JSON.stringify(store.review.value), /br0 → br-edited/)
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.dirty.value, true)
})

test('polling syncConfig adopts a committed change into a clean draft', async (t) => {
  const base = config()
  base.revision = 'base:z'
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  const materialized = config()
  materialized.revision = 'rotation:a'
  materialized.connections = [{ id: 'feed-aaa', name: 'A', type: 'link', link: 'trojan://pw@a.example:443#A', subscription: 'feed' }]
  t.mock.method(api, 'config', async () => materialized)
  await store.syncConfig()
  assert.equal(store.state.config!.revision, 'rotation:a')
  assert.equal(store.state.config!.connections!.length, 1)
  assert.equal(store.dirty.value, false)
})

test('background revisions keep Undo for a draft-only removal unless a scope is actually applied', async (t) => {
  const saved = scopedConfig()
  const pending = saved.openwrt_scope!
  delete saved.openwrt_scope
  saved.revision = 'old'
  store.setDraft(saved)
  store.state.saved = JSON.stringify(saved)
  store.state.config!.openwrt_scope = pending
  store.removeOpenWrtScope()
  assert.equal(store.dirty.value, false)

  const refreshed = { ...saved, revision: 'background', lan: { ...saved.lan, wan: 'eth1' } }
  const actual = { ...scopedConfig(), revision: 'new-scope' }
  actual.openwrt_scope!.group = 'Other'
  actual.groups![0]!.name = 'Other'
  const read = t.mock.method(api, 'config', async () => actual)
  read.mock.mockImplementationOnce(async () => refreshed)
  await store.syncConfig()
  assert.equal(store.dirty.value, false)
  assert.equal(store.state.config!.revision, 'background')
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, true)
  store.undoOpenWrtScopeRemoval()
  assert.deepEqual(store.state.config!.openwrt_scope, pending)
  assert.equal(store.state.config!.lan.wan, 'eth1')
  assert.equal(store.applied.value?.openwrt_scope, undefined)

  store.removeOpenWrtScope()
  await store.syncConfig()
  assert.equal(store.dirty.value, false)
  assert.equal(store.canUndoOpenWrtScopeRemoval.value, false)
  store.undoOpenWrtScopeRemoval()
  assert.deepEqual(store.state.config!.openwrt_scope, actual.openwrt_scope)
  assert.deepEqual(store.applied.value?.openwrt_scope, actual.openwrt_scope)
})

test('polling syncConfig keeps a dirty draft and its base revision', async (t) => {
  const base = config()
  base.revision = 'base:z'
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  store.state.config!.lan.interface = 'br-edited'
  const rotated = config()
  rotated.revision = 'rotation:a'
  t.mock.method(api, 'config', async () => rotated)
  await store.syncConfig()
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.config!.lan.interface, 'br-edited')
  assert.equal(store.applied.value?.revision, 'rotation:a')
  assert.equal(store.dirty.value, true)
})

test('staging a previous configuration cannot drop the dirty draft base revision', async (t) => {
  const base = { ...config(), revision: 'base:z' }
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  store.state.config!.lan.interface = 'br-edited'
  t.mock.method(api, 'config', async () => ({ ...config(), revision: 'rotation:a' }))
  await store.syncConfig()

  const backup = config()
  backup.lan.interface = 'br-backup'
  store.setDraft(backup)
  assert.equal(store.state.config!.revision, 'base:z')
  assert.equal(store.state.config!.lan.interface, 'br-backup')
  assert.equal(store.applied.value?.revision, 'rotation:a')
  assert.equal(store.dirty.value, true)
})

test('a stale Previous preview cannot restore LAN consent revoked in the draft or on the daemon', async (t) => {
  const digest = 'a'.repeat(64)
  const granted = { ...config(), revision: 'granted' }
  granted.lan = { ...granted.lan, confirmed_lans: { br0: digest }, strict_ingress: true }
  const preview = structuredClone(granted)
  t.mock.method(api, 'config', async () => structuredClone(granted))
  const save = t.mock.method(api, 'saveConfig', async (draft: Config) => ({ ...draft, revision: 'revoked' }))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  await store.load()

  assert.equal(revokeLANConfirmation(store.state.config!.lan, 'br0'), true)
  store.setDraft(preview)
  assert.equal(store.state.config!.lan.confirmed_lans, undefined)
  assert.deepEqual(store.applied.value?.lan.confirmed_lans, { br0: digest })
  await store.apply()
  assert.equal(save.mock.calls[0]?.arguments[0].lan.confirmed_lans, undefined)
  assert.equal(store.applied.value?.lan.strict_ingress, true)

  store.setDraft(preview)
  assert.equal(store.state.config!.revision, 'revoked')
  assert.deepEqual(store.state.config!.lan, { interface: 'br0', wan: 'eth0', strict_ingress: true })
  assert.equal(store.dirty.value, false)
  assert.deepEqual(preview, granted)
})

test('backup staging keeps identical current consent but not incompatible or draft-only grants', async (t) => {
  const keep = 'a'.repeat(64), pending = 'b'.repeat(64), old = 'c'.repeat(64)
  const current = config()
  current.lan = { ...current.lan, additional_interfaces: ['br2', 'br3'], confirmed_lans: { br0: keep, br3: keep }, strict_ingress: true }
  t.mock.method(api, 'config', async () => structuredClone(current))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  await store.load()
  store.state.config!.lan.confirmed_lans = { ...current.lan.confirmed_lans, br2: pending }
  const priorDraft = store.state.config!
  const preview = structuredClone(current)
  preview.lan.confirmed_lans = { br0: keep, br2: pending, br3: old }
  delete preview.lan.strict_ingress

  store.setDraft(preview)
  assert.deepEqual(store.state.config!.lan.confirmed_lans, { br0: keep })
  assert.equal(store.state.config!.lan.strict_ingress, true)
  assert.deepEqual(priorDraft.lan.confirmed_lans, { br0: keep, br2: pending, br3: keep })
  assert.deepEqual(store.applied.value?.lan, current.lan)
  assert.deepEqual(preview.lan.confirmed_lans, { br0: keep, br2: pending, br3: old })
})

test('a preset preview remains part of the current draft and preserves its new LAN confirmation', () => {
  const digest = 'a'.repeat(64)
  const candidate: RouterInterface = { name: 'br0', up: true, lan_confirmation_candidate: digest }
  assert.equal(stageLANConfirmation(store.state.config!.lan, 'br0', digest, candidate), true)
  const preset = JSON.parse(JSON.stringify(store.state.config)) as Config
  store.setDraft(preset, { preserveUndo: true })
  assert.deepEqual(store.state.config!.lan.confirmed_lans, { br0: digest })
  assert.equal(store.applied.value?.lan.confirmed_lans, undefined)
})

test('concurrent polls share one read and an explicit load reads after it', async (t) => {
  const first = Promise.withResolvers<Config>()
  const second = Promise.withResolvers<Config>()
  const replies = [first.promise, second.promise]
  const read = t.mock.method(api, 'config', () => replies.shift()!)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  const poll = store.syncConfig()
  const overlappingPoll = store.syncConfig()
  const load = store.load()
  assert.equal(read.mock.callCount(), 1)
  first.resolve({ ...config(), revision: 'poll:z' })
  await Promise.all([poll, overlappingPoll])
  assert.equal(read.mock.callCount(), 2)
  assert.equal(store.applied.value?.revision, 'poll:z')

  second.resolve({ ...config(), revision: 'load:a' })
  await load
  assert.equal(store.applied.value?.revision, 'load:a')
  assert.equal(store.state.config!.revision, 'load:a')
  assert.equal(store.dirty.value, false)
})

test('refreshAppliedConfig waits for an in-flight poll and performs a fresh read', async (t) => {
  const first = Promise.withResolvers<Config>()
  const second = Promise.withResolvers<Config>()
  const replies = [first.promise, second.promise]
  const read = t.mock.method(api, 'config', () => replies.shift()!)

  const poll = store.syncConfig()
  const fresh = store.refreshAppliedConfig()
  assert.equal(read.mock.callCount(), 1)
  first.resolve({ ...config(), revision: 'poll:stale' })
  await poll
  await Promise.resolve()
  assert.equal(read.mock.callCount(), 2)
  assert.equal(store.applied.value?.revision, 'poll:stale')

  second.resolve({ ...config(), revision: 'fresh:live' })
  await fresh
  assert.equal(store.applied.value?.revision, 'fresh:live')
})

test('a pre-Apply poll cannot overwrite the save or a subsequent fresh load', async (t) => {
  const beforeApply = Promise.withResolvers<Config>()
  const afterApply = Promise.withResolvers<Config>()
  const write = Promise.withResolvers<Config>()
  const replies = [beforeApply.promise, afterApply.promise]
  const read = t.mock.method(api, 'config', () => replies.shift()!)
  t.mock.method(api, 'saveConfig', () => write.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  store.state.config!.lan.interface = 'br-saved'

  const stalePoll = store.syncConfig()
  const apply = store.apply()
  const load = store.load()
  assert.equal(read.mock.callCount(), 1)

  const canonical = { ...config(), revision: 'saved:y' }
  canonical.lan.interface = 'br-saved'
  write.resolve(canonical)
  await apply
  assert.equal(store.applied.value?.revision, 'saved:y')

  const rotated = { ...canonical, revision: 'rotation:a' }
  afterApply.resolve(rotated)
  await load
  assert.equal(read.mock.callCount(), 2)
  beforeApply.resolve({ ...config(), revision: 'stale:z' })
  await stalePoll

  assert.deepEqual(store.applied.value, rotated)
  assert.deepEqual(store.state.config, rotated)
  assert.equal(store.dirty.value, false)
})

test('logout prevents a pending poll from restoring the draft', async (t) => {
  const reply = Promise.withResolvers<Config>()
  t.mock.method(api, 'config', () => reply.promise)
  const poll = store.syncConfig()
  store.resetDraft()
  reply.resolve({ ...config(), revision: 'old-session:z' })
  await poll
  assert.equal(store.applied.value, null)
  assert.equal(store.state.config, null)
  assert.equal(store.dirty.value, false)
})

test('logout clears snapshots and drops late device and status replies', async (t) => {
  const devices = Promise.withResolvers<Device[]>()
  const health = Promise.withResolvers<Status>()
  t.mock.method(api, 'devices', () => devices.promise)
  t.mock.method(api, 'status', () => health.promise)
  store.state.status = status('previous')
  const oldDevice = { name: 'private device', ip: '192.0.2.4' } as Device
  store.state.devices = [oldDevice]
  const poll = Promise.all([store.refreshDevices(), store.refreshStatus()])
  store.resetDraft()
  devices.resolve([oldDevice])
  health.resolve(status('late'))
  await poll
  assert.deepEqual(store.state.devices, [])
  assert.equal(store.state.status, null)
})

test('an old Apply cannot unlock or replace a new session’s pending Apply', async (t) => {
  const oldReply = Promise.withResolvers<Config>()
  const newReply = Promise.withResolvers<Config>()
  const replies = [oldReply.promise, newReply.promise]
  const write = t.mock.method(api, 'saveConfig', () => replies.shift()!)
  t.mock.method(api, 'config', async () => ({ ...config(), revision: 'login:z' }))
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  t.mock.method(api, 'devices', async () => [])

  const oldApply = store.apply()
  store.resetDraft()
  await store.load()
  store.state.config!.lan.interface = 'br-new-session'
  const newApply = store.apply()
  assert.equal(write.mock.callCount(), 2)

  oldReply.resolve({ ...config(), revision: 'old-session:a' })
  await oldApply
  assert.equal(store.applied.value?.revision, 'login:z')
  assert.equal(store.state.config!.lan.interface, 'br-new-session')
  assert.equal(store.state.applying, true)
  assert.strictEqual(store.apply(), newApply)

  const canonical = { ...config(), revision: 'new-session:a' }
  canonical.lan.interface = 'br-new-session'
  newReply.resolve(canonical)
  await newApply
  assert.equal(store.state.applying, false)
  assert.deepEqual(store.applied.value, canonical)
  assert.equal(store.dirty.value, false)
})

test('a successful Apply turns only the sent editor-only client into a configured row', async (t) => {
  const sentClient: Client = { name: '', mac: 'aa:bb:cc:dd:ee:01', mode: 'full' }
  const laterClient: Client = { name: '', mac: 'aa:bb:cc:dd:ee:02', mode: 'split' }
  store.state.config!.clients!.push(sentClient)
  markEditorOnlyClient(sentClient)

  const reply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', () => reply.promise)
  t.mock.method(api, 'status', async () => status('2026-11-29T10:00:00Z'))
  const apply = store.apply()
  store.state.config!.clients!.push(laterClient)
  markEditorOnlyClient(laterClient)
  reply.resolve(Response.json({ ...config(), clients: [sentClient] }))

  await apply
  assert.equal(isEditorOnlyClient(sentClient), false)
  assert.equal(isEditorOnlyClient(laterClient), true)
  assert.equal(isEditorOnlyClient(store.state.config!.clients![1]!), true)

  const appliedRow = store.state.config!.clients![0]!
  resetClientOverride(store.state.config!.clients!, appliedRow, isEditorOnlyClient(appliedRow))
  // An unnamed, address-less row only held the override; dropping it keeps
  // the device eligible for an NDMS policy.
  assert.equal(store.state.config!.clients!.length, 1)
  assert.equal(appliedRow.mode, undefined)
})

// Changing api settings without the token is refused when the daemon commits.
const tokenRefusal = () => Response.json(
  { error: 'panel token required to change panel access settings', code: 'panel_token_required' }, { status: 403 })

function panelAccessDraft(): Config {
  const draft = store.state.config!
  draft.api.no_token_from = ['192.168.7.0/24']
  return draft
}

type Sent = { url: string; authorization?: string; credentials?: RequestCredentials; body?: string }

function record(sent: Sent[], url: string, init?: RequestInit) {
  const authorization = new Headers(init?.headers).get('Authorization') ?? undefined
  sent.push({ url, authorization, credentials: init?.credentials, body: init?.body as string | undefined })
}

test('a panel access refusal asks for the token and cancelling keeps the draft', async (t) => {
  const requests = t.mock.method(globalThis, 'fetch', async () => tokenRefusal())
  const draft = panelAccessDraft()
  await assert.rejects(store.apply(), { status: 403 })
  assert.equal(store.state.tokenRequired, true)
  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(store.applied.value, config())
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.applying, false)

  store.cancelTokenPrompt()
  assert.equal(store.state.tokenRequired, false)
  assert.strictEqual(store.state.config, draft)
  assert.deepEqual(draft.api.no_token_from, ['192.168.7.0/24'])
  assert.equal(store.dirty.value, true)
  assert.equal(requests.mock.callCount(), 1)
})

test('the token authorizes one retry of the same draft and is not remembered', async (t) => {
  const sent: Sent[] = []
  t.mock.method(api, 'status', async () => status('2026-11-30T21:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    if (new Headers(init?.headers).get('Authorization') !== 'Bearer secret') return tokenRefusal()
    return new Response(init!.body as string, { headers: { 'Content-Type': 'application/json' } })
  })
  panelAccessDraft()
  await assert.rejects(store.apply())
  await store.applyWithToken('  secret ')
  assert.deepEqual(sent.map(s => s.url), ['/api/config', '/api/config'])
  assert.equal(sent[1].body, sent[0].body)
  assert.equal(sent[1].authorization, 'Bearer secret')
  assert.equal(sent[1].credentials, 'omit')
  assert.equal(store.state.tokenRequired, false)
  assert.deepEqual(store.applied.value?.api.no_token_from, ['192.168.7.0/24'])
  assert.equal(store.dirty.value, false)

  // No session was created: the next panel access change asks again.
  store.state.config!.api.no_token_from = ['192.168.8.0/24']
  await assert.rejects(store.apply(), { status: 403 })
  assert.equal(sent[2].authorization, undefined)
  assert.equal(store.state.tokenRequired, true)
})

test('a clean SRS recovery Apply can be confirmed without sending later edits', async (t) => {
  const base = config()
  base.revision = 'saved:a'
  base.native_rule_sets = [{ id: 'backup', name: 'Backup', digest: 'b'.repeat(64) }]
  store.setDraft(base)
  store.state.saved = JSON.stringify(base)
  const sent: Sent[] = []
  t.mock.method(api, 'status', async () => status('applied'))
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    if (sent.length === 1) return tokenRefusal()
    return Response.json({ ...JSON.parse(init!.body as string), revision: 'recovered:b' })
  })

  assert.equal(store.dirty.value, false)
  await assert.rejects(store.apply(), { code: 'panel_token_required' })
  assert.equal(store.state.tokenRequired, true)
  assert.equal(store.dirty.value, false)

  store.state.config!.lan.wan = 'eth1'
  await store.applyWithToken('secret')
  assert.equal(sent[1]!.body, sent[0]!.body)
  assert.equal(sent[1]!.authorization, 'Bearer secret')
  assert.equal(store.state.tokenRequired, false)
  assert.equal(store.applied.value?.lan.wan, 'eth0')
  assert.equal(store.state.config!.lan.wan, 'eth1')
  assert.equal(store.state.config!.revision, 'recovered:b')
})

test('a rejected token keeps the prompt and the draft, and the next Apply asks again', async (t) => {
  const sent: Sent[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    return tokenRefusal()
  })
  const draft = panelAccessDraft()
  await assert.rejects(store.apply())
  await assert.rejects(store.applyWithToken('wrong'), { code: 'panel_token_required' })
  assert.equal(store.state.tokenRequired, true)
  assert.strictEqual(store.state.config, draft)
  assert.equal(store.dirty.value, true)

  store.cancelTokenPrompt()
  await assert.rejects(store.apply())
  assert.deepEqual(sent.map(s => s.authorization), [undefined, 'Bearer wrong', undefined])
  assert.equal(store.state.tokenRequired, true)
})

test('a failed token retry keeps the prompt and the draft without sending again', async (t) => {
  const sent: Sent[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    if (sent.length === 1) return tokenRefusal()
    throw new TypeError('Failed to fetch')
  })
  const draft = panelAccessDraft()
  await assert.rejects(store.apply())
  await assert.rejects(store.applyWithToken('secret'), { message: 'Failed to fetch' })
  assert.equal(sent.length, 2)
  assert.equal(store.state.tokenRequired, true)
  assert.strictEqual(store.state.config, draft)
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.applying, false)
})

test('other Apply failures, including other 403 responses, do not ask for the token', async (t) => {
  const replies = [
    new Response('access restricted to local networks\n', { status: 403 }),
    Response.json({ error: 'invalid configuration' }, { status: 422 }),
  ]
  t.mock.method(globalThis, 'fetch', async () => replies.shift()!)
  panelAccessDraft()
  await assert.rejects(store.apply(), { status: 403, message: 'HTTP 403' })
  assert.equal(store.state.tokenRequired, false)
  assert.equal(store.state.error, 'HTTP 403')
  await assert.rejects(store.apply(), { message: 'invalid configuration' })
  assert.equal(store.state.tokenRequired, false)
})

test('the token retry sends the refused snapshot and keeps later edits dirty', async (t) => {
  const sent: Sent[] = []
  const firstReply = Promise.withResolvers<Response>()
  t.mock.method(api, 'status', async () => status('2026-11-30T21:00:00Z'))
  t.mock.method(api, 'devices', async () => [])
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    if (sent.length === 1) return firstReply.promise
    return new Response(init!.body as string, { headers: { 'Content-Type': 'application/json' } })
  })
  const draft = panelAccessDraft()
  const apply = store.apply()
  // An edit made while the refused PUT is in flight was not part of that Apply.
  draft.api.no_token_from = ['0.0.0.0/0']
  firstReply.resolve(tokenRefusal())
  await assert.rejects(apply)
  assert.match(JSON.stringify(store.review.value), /0\.0\.0\.0\/0/)
  assert.equal(store.state.tokenRequired, true)
  await store.applyWithToken('secret')
  assert.equal(sent.length, 2)
  assert.equal(sent[1].body, sent[0].body)
  assert.deepEqual(store.applied.value?.api.no_token_from, ['192.168.7.0/24'])
  assert.deepEqual(store.state.config?.api.no_token_from, ['0.0.0.0/0'])
  assert.equal(store.dirty.value, true)
})

test('token retry failures never expose the token in the shared error', async (t) => {
  const credential = 's3cret-synthetic-token'
  let calls = 0
  t.mock.method(globalThis, 'fetch', async () => {
    if (calls++ === 0) return tokenRefusal()
    return Response.json({ error: `proxy rejected Authorization: Bearer ${credential}` }, { status: 502 })
  })
  panelAccessDraft()
  await assert.rejects(store.apply())
  const failure = await store.applyWithToken(credential).then(() => undefined, (e: Error) => e)
  assert.ok(failure)
  assert.doesNotMatch(failure.message, new RegExp(credential))
  assert.match(failure.message, /\[redacted\]/)
  assert.equal((failure as ApiError).status, 502)
  assert.doesNotMatch(store.state.error, new RegExp(credential))
  store.cancelTokenPrompt()
  assert.doesNotMatch(store.state.error, new RegExp(credential))
})

test('a refusal for a draft already restored to its saved state asks for nothing', async (t) => {
  const sent: Sent[] = []
  const firstReply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    return firstReply.promise
  })
  const draft = store.state.config!
  draft.api.listen = ':9090'
  const apply = store.apply()
  // The user restores the saved listener before the refusal arrives.
  draft.api.listen = ':8080'
  assert.equal(store.dirty.value, false)
  firstReply.resolve(tokenRefusal())
  await assert.rejects(apply)
  assert.equal(store.state.tokenRequired, false)

  // A later unrelated edit cannot resurrect the hidden confirmation.
  draft.lan.wan = 'eth9'
  assert.equal(store.dirty.value, true)
  assert.equal(store.state.tokenRequired, false)
  await assert.rejects(store.applyWithToken('secret'))
  assert.equal(sent.length, 1)
})

test('restoring the saved draft while a confirmation is pending drops it', async (t) => {
  const sent: Sent[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    return tokenRefusal()
  })
  const draft = panelAccessDraft()
  await assert.rejects(store.apply())
  assert.equal(store.state.tokenRequired, true)
  delete draft.api.no_token_from
  assert.equal(store.dirty.value, false)
  assert.equal(store.state.tokenRequired, false)

  draft.lan.wan = 'eth9'
  assert.equal(store.state.tokenRequired, false)
  await assert.rejects(store.applyWithToken('secret'))
  assert.equal(sent.length, 1)
})

test('a refusal is not queued when the draft was restored during that Apply', async (t) => {
  const sent: Sent[] = []
  const firstReply = Promise.withResolvers<Response>()
  t.mock.method(globalThis, 'fetch', async (url: string, init?: RequestInit) => {
    record(sent, url, init)
    return firstReply.promise
  })
  const draft = store.state.config!
  draft.api.listen = ':9090'
  const apply = store.apply()
  // Restore the saved listener, then make an unrelated edit, before the refusal.
  draft.api.listen = ':8080'
  draft.lan.wan = 'eth9'
  firstReply.resolve(tokenRefusal())
  await assert.rejects(apply)
  assert.equal(store.state.tokenRequired, false)
  await assert.rejects(store.applyWithToken('secret'))
  assert.equal(sent.length, 1)
  assert.equal(store.state.config!.lan.wan, 'eth9')
  assert.equal(store.dirty.value, true)
})

test('Apply holds back invalid local DNS records without sending the draft', async (t) => {
  const c = scopedConfig()
  store.setDraft(c)
  store.state.saved = JSON.stringify(c)
  const draft = store.state.config!
  const save = t.mock.method(api, 'saveConfig', async (snapshot: Config) => ({ ...snapshot, revision: 'applied' }))
  t.mock.method(api, 'status', async () => status('applied'))
  draft.dns.records = [{ name: 'nas.home.arpa', ip: '' }]
  await assert.rejects(store.apply())
  assert.equal(save.mock.callCount(), 0)
  draft.dns.records[0]!.ip = '198.18.0.2'
  draft.intercept.mode = 'tproxy'
  draft.groups = [{ name: 'Work', target: 'direct', entries: ['work.example'], fake_ip: true }]
  draft.dns.listen = '0.0.0.0:5354'
  delete draft.openwrt_scope
  assert.deepEqual(store.invalidDNSRecords.value, [{ index: 0, field: 'ip', reason: 'pool' }])
  await assert.rejects(store.apply())
  assert.equal(save.mock.callCount(), 0)
  draft.dns.records[0]!.ip = '192.168.1.10'
  await store.apply()
  assert.deepEqual(save.mock.calls[0]!.arguments[0].dns.records, [{ name: 'nas.home.arpa', ip: '192.168.1.10' }])
})
