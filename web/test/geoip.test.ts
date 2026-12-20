import { test } from 'node:test'
import assert from 'node:assert/strict'
import { customGeo, geoDownloadConnections, geoDownloadSubscriptions, geoName, isGeoDownloadSubscription, move } from '../src/domain/geoip.ts'
import type { Connection, Subscription } from '../src/types.ts'

test('custom databases accept HTTPS URLs and absolute files only', () => {
  const url = customGeo('', 'https://geo.example/db-{month}.mmdb.gz', [])
  assert.equal(url.url, 'https://geo.example/db-{month}.mmdb.gz')
  assert.equal(url.name, 'geo.example')
  assert.match(url.id, /^custom-[0-9a-f]{12}$/)
  assert.equal(url.enabled, true)
  const file = customGeo('Mine', '/opt/etc/geo.mmdb', [])
  assert.deepEqual([file.file, file.url, file.name], ['/opt/etc/geo.mmdb', undefined, 'Mine'])
  for (const bad of ['http://geo.example/db.mmdb', 'https://u:p@geo.example/db.mmdb', 'geo.mmdb', ''])
    assert.throws(() => customGeo('', bad, []), /geoip.badSource/)
  assert.throws(() => customGeo('x'.repeat(65), '/a.mmdb', []), /geoip.longName/)
})

test('names come from the catalog for built-ins', () => {
  const builtins = [{ id: 'dbip', name: 'DB-IP', homepage: '', license: '', updates: 'monthly', enabled: true, origin: '' }]
  assert.equal(geoName({ id: 'dbip', enabled: true }, builtins), 'DB-IP')
  assert.equal(geoName({ id: 'custom-1', name: 'Own', enabled: true }, builtins), 'Own')
  assert.equal(geoName({ id: 'custom-2', enabled: true }, builtins), 'custom-2')
})

test('move reorders priority within bounds', () => {
  const list = ['a', 'b', 'c']
  move(list, 2, -1)
  assert.deepEqual(list, ['a', 'c', 'b'])
  move(list, 0, -1)
  move(list, 2, 1)
  assert.deepEqual(list, ['a', 'c', 'b'])
})

test('category databases and options', async () => {
  const { categoryOptions, hasCategoryDatabase, isCategoryDB } = await import('../src/domain/geoip.ts')
  const builtins = [{ id: 'rf', name: 'RF', kind: 'category' as const, categories: ['RU-BLOCKED', 'RE-FILTER'], homepage: '', license: '', updates: '6h', enabled: false, origin: '' }]
  assert.equal(isCategoryDB({ id: 'rf', enabled: true }, builtins), true)
  assert.equal(isCategoryDB({ id: 'c1', kind: 'category', enabled: true }, builtins), true)
  assert.equal(isCategoryDB({ id: 'dbip', enabled: true }, builtins), false)
  assert.equal(hasCategoryDatabase([{ id: 'rf', enabled: false }], builtins), false)
  assert.equal(hasCategoryDatabase([{ id: 'rf', enabled: true }], builtins), true)
  const opts = categoryOptions(builtins, [{ name: 'g', target: 'direct', entries: [], categories: ['TELEGRAM', 'RU-BLOCKED'] }])
  assert.deepEqual(opts.map((o) => o.value), ['RE-FILTER', 'RU-BLOCKED', 'TELEGRAM'])
})

test('GeoIP download choices only offer supported standalone connections and retain the selected disabled one', () => {
  const raw = (id: string, outbound: Record<string, unknown>): Connection => ({ id, name: id, type: 'singbox', outbound })
  const connections: Connection[] = [
    { id: 'wg', name: 'WG', type: 'wireguard' },
    { id: 'awg', name: 'AWG', type: 'amneziawg' },
    { id: 'link', name: 'Link', type: 'link', fallback: 'direct' },
    raw('proxy', { type: 'socks' }),
    raw('masque-tcp', { type: 'masque', network_list: ['tcp', 'udp'] }),
    raw('interface', { type: 'direct', bind_interface: 'nwg0' }),
    { id: 'endpoint', name: 'Raw WG', type: 'singbox', endpoint: { type: 'wireguard' } },
    { id: 'tailscale', name: 'Tailscale', type: 'singbox', endpoint: { type: 'tailscale' } },
    { ...raw('disabled', { type: 'http' }), disabled: true },
    { ...raw('other-disabled', { type: 'vless' }), disabled: true },
    { ...raw('member', { type: 'socks' }), subscription: 'feed' },
    raw('selector', { type: 'selector' }),
    raw('udp-string', { type: 'socks', network: 'udp' }),
    raw('udp-list', { type: 'vless', network: ['udp'] }),
    raw('masque-udp', { type: 'masque', network_list: ['udp'] }),
    raw('invalid-network-string', { type: 'socks', network: 'tcp,udp' }),
    raw('invalid-network-list', { type: 'masque', network_list: ['invalid'] }),
    raw('raw-direct', { type: 'direct' }),
    raw('empty-interface', { type: 'direct', bind_interface: ' ' }),
    raw('custom-direct', { type: 'direct', bind_interface: 'nwg0', detour: 'wg' }),
    raw('block', { type: 'socks' }),
  ]
  const eligible = ['wg', 'awg', 'link', 'proxy', 'masque-tcp', 'interface', 'endpoint']
  assert.deepEqual(geoDownloadConnections(connections, 'direct').map(c => c.id), eligible)
  assert.deepEqual(geoDownloadConnections(connections, 'disabled').map(c => c.id), [...eligible, 'disabled'])
  assert.deepEqual(geoDownloadConnections(connections, 'member').map(c => c.id), eligible)
})

test('GeoIP download subscription choices accept valid subscriptions and retain the selected disabled one', () => {
  const sub = (id: string, disabled = false): Subscription => ({
    id, name: id, url: 'https://provider.example/sub', mode: 'auto', auto_update: false, disabled,
  })
  const subscriptions: Subscription[] = [
    sub('feed-a'),
    sub('feed-b'),
    sub('disabled-feed', true),
    sub('other-disabled', true),
    sub(''),
    sub('direct'),
    sub('block'),
  ]
  assert.equal(isGeoDownloadSubscription(sub('feed-a')), true)
  assert.equal(isGeoDownloadSubscription(sub('disabled-feed', true)), true)
  assert.equal(isGeoDownloadSubscription(sub('')), false)
  assert.equal(isGeoDownloadSubscription(sub('direct')), false)
  assert.equal(isGeoDownloadSubscription(sub('block')), false)

  assert.deepEqual(geoDownloadSubscriptions(subscriptions, 'direct').map(s => s.id), ['feed-a', 'feed-b'])
  assert.deepEqual(geoDownloadSubscriptions(subscriptions, 'disabled-feed').map(s => s.id), ['feed-a', 'feed-b', 'disabled-feed'])
  assert.deepEqual(geoDownloadSubscriptions(subscriptions, 'block').map(s => s.id), ['feed-a', 'feed-b'])
})
