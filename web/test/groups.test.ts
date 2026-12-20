import { test } from 'node:test'
import assert from 'node:assert/strict'
import { appliedPinBlocked, groupKey, changeGroupTargets, groupDNSMode, groupPriority, moveGroup, isUdpPortGroup, udpPortsFromText, validUdpPort } from '../src/domain/groups.ts'
import { ruleActive, ruleTotal, showGroupRuleCount, simulatedRoute } from '../src/domain/activation.ts'
import type { Config, Group } from '../src/types.ts'

test('unpinning restores the manual feed exit without falling back from unavailable servers', () => {
  const group: Group = { name: 'Video', entries: ['example.test'], target: 'feed', subscription_member: 'a',
    preset: { id: 'video', version: 'v1', base: [], auto_update: false } }
  const feed = { id: 'feed', mode: 'manual' as const, selected: 'b', disabled: false }
  const a = { id: 'a', name: 'A', subscription: 'feed', type: 'link' as const, disabled: false }
  const b = { ...a, id: 'b', name: 'B' }
  const config = { groups: [group], subscriptions: [feed], connections: [a, b] } as Config
  const exit = () => simulatedRoute(config, 'example.test')?.outbound
  assert.equal(exit(), 'a')
  a.disabled = true
  assert.equal(exit(), 'block')
  a.disabled = false
  feed.disabled = true
  assert.equal(exit(), 'block')
  feed.disabled = false
  assert.equal(exit(), 'a')
  delete group.subscription_member
  assert.equal(exit(), 'b')
  feed.disabled = true
  assert.equal(exit(), 'block')
  feed.disabled = false
  b.disabled = true
  assert.equal(exit(), 'block')
  config.connections = [a]
  assert.equal(exit(), 'block')
})

test('a draft repair leaves the applied pin warning until Apply', () => {
  const group: Group = { name: 'Video', entries: ['example.test'], target: 'feed', subscription_member: 'gone',
    preset: { id: 'video', version: 'v1', base: [], auto_update: false } }
  const applied = { groups: [group], subscriptions: [{ id: 'feed' }], connections: [] } as Config
  const draft = { ...group, subscription_member: undefined }
  assert.equal(appliedPinBlocked(applied, draft), true)
  assert.equal(appliedPinBlocked({ ...applied, groups: [draft] }, group), false)
  group.disabled = true
  assert.equal(appliedPinBlocked(applied, group), false)
})

test('a pinned preset never follows another feed and retargeting clears the pin', () => {
  const group: Group = { name: 'Video', entries: ['example.test'], target: 'feed', subscription_member: 'node',
    preset: { id: 'video', version: 'v1', base: [], auto_update: false } }
  const member = { id: 'node', name: 'Server', subscription: 'feed', type: 'link' as const }
  const config = { groups: [group], subscriptions: [{ id: 'feed' }], connections: [member] } as Config
  assert.equal(simulatedRoute(config, 'example.test')?.outbound, 'node')
  member.subscription = 'other'
  assert.equal(simulatedRoute(config, 'example.test')?.outbound, 'block')
  changeGroupTargets([group], new Set([groupKey(group)]), 'direct', ['direct'])
  assert.equal(group.subscription_member, undefined)
  assert.equal(simulatedRoute(config, 'example.test')?.outbound, 'direct')
})

test('switching a domain group to Block replaces DNS results and refresh with the Block explanation', () => {
  const group: Group = { name: 'Domains', target: 'direct', entries: ['example.test'] }
  const selected = new Set([groupKey(group)])
  const allowed = ['direct', 'block', 'vpn']
  assert.equal(groupDNSMode(group, false), 'regular')
  assert.equal(groupDNSMode(group, true), 'scoped')

  changeGroupTargets([group], selected, 'block', allowed)
  assert.equal(groupDNSMode(group, false), 'block')
  assert.equal(groupDNSMode(group, true), 'block')
  assert.deepEqual(group.entries, ['example.test'])

  changeGroupTargets([group], selected, 'vpn', allowed)
  assert.equal(groupDNSMode(group, false), 'regular')
})
test('selection follows identity after deletion, including hidden and disabled groups', () => {
  const first: Group = { name: 'first', target: 'old', entries: [] }
  const hidden: Group = {
    name: 'hidden',
    target: 'old',
    entries: [],
    disabled: true,
  }
  const country: Group = {
    name: 'country',
    target: 'old',
    entries: [],
    countries: ['RU'],
    except: true,
  }
  const groups = [first, hidden, country],
    selected = new Set([groupKey(hidden), groupKey(country)])
  groups.shift()
  changeGroupTargets(groups, selected, 'new', ['old', 'new'])
  assert.equal(hidden.target, 'new')
  assert.equal(country.target, 'new')
  assert.equal(hidden.disabled, true)
  assert.equal(first.target, 'old')
  assert.equal(groupKey(hidden), [...selected][0])
})
test('invalid target cannot partially change selected groups', () => {
  const g: Group = { name: 'x', target: 'old', entries: [] }
  assert.throws(() =>
    changeGroupTargets([g], new Set([groupKey(g)]), 'missing', ['old']),
  )
  assert.equal(g.target, 'old')
})

test('changing selected groups to Block leaves all targets unchanged until SRS references are detached', () => {
  const plain: Group = { name: 'Ordinary', target: 'direct', entries: ['example.test'] }
  const attached: Group = { name: 'Mixed', target: 'direct', entries: [], native_rule_sets: ['list-1'] }
  const groups = [plain, attached]
  const selected = new Set(groups.map(groupKey))
  assert.throws(() => changeGroupTargets(groups, selected, 'block', ['direct', 'block']), /Detach native rule sets/)
  assert.deepEqual(groups.map(group => group.target), ['direct', 'direct'])
  delete attached.native_rule_sets
  changeGroupTargets(groups, selected, 'block', ['direct', 'block'])
  assert.deepEqual(groups.map(group => group.target), ['block', 'block'])
})

test('identical groups have distinct stable selection identities', () => {
  const a: Group = { name: 'same', target: 'old', entries: [] },
    b: Group = { ...a }
  assert.equal(typeof groupKey(a), 'string')
  assert.notEqual(groupKey(a), groupKey(b))
  changeGroupTargets([a, b], new Set([groupKey(a)]), 'new', ['old', 'new'])
  assert.equal(a.target, 'new')
  assert.equal(b.target, 'old')
})

test('moving a group changes only the order within its routing tier', () => {
  const broad: Group = { name: 'Russia', target: 'direct', entries: ['ru'] }
  const geo: Group = { name: 'Countries', target: 'direct', entries: [], countries: ['RU'] }
  const block: Group = { name: 'Blocked', target: 'block', entries: ['ads.example'] }
  const first: Group = { name: 'VPN1', target: 'vpn1', entries: ['example.ru'], disabled: true }
  const work: Group = { name: 'Work', target: 'vpn2', entries: ['work.example.ru'] }
  const groups = [broad, geo, first, block, work]
  const key = groupKey(work)

  assert.equal(moveGroup(groups, work, geo), false)
  assert.equal(moveGroup(groups, work, block), false)
  assert.equal(moveGroup(groups, work, broad), true)
  assert.deepEqual(groups, [work, geo, broad, block, first])
  assert.equal(groupKey(groups[0]!), key)
  assert.equal(moveGroup(groups, work, first), true)
  assert.deepEqual(groups, [broad, geo, first, block, work])
  assert.equal(moveGroup(groups, work, { ...work }), false)
})

test('an empty GeoIP selector does not put a draft group into the GeoIP tier', () => {
  assert.equal(groupPriority({ name: 'Empty', target: 'direct', entries: [], countries: [] }), 2)
  assert.equal(groupPriority({ name: 'Geo block', target: 'block', entries: [], categories: ['LIST'] }), 1)
})

test('UDP groups can trade priority with explicit split groups without crossing tiers', () => {
  const domain: Group = { name: 'Domain', target: 'vpn', entries: ['example.test'] }
  const blocked: Group = { name: 'Block', target: 'block', entries: ['blocked.test'] }
  const geo: Group = { name: 'Geo', target: 'direct', entries: [], countries: ['US'] }
  const udp: Group = { name: 'Voice', target: 'direct', entries: [], udp_ports: ['3478', '50000-50100'] }
  const groups = [domain, blocked, geo, udp]
  const key = groupKey(udp)
  assert.equal(moveGroup(groups, udp, blocked), false)
  assert.equal(moveGroup(groups, udp, geo), false)
  assert.equal(moveGroup(groups, udp, domain), true)
  assert.deepEqual(groups, [udp, blocked, geo, domain])
  assert.equal(groupKey(groups[0]!), key)
  assert.equal(ruleTotal(udp), 2)
  assert.equal(ruleActive(udp), 2)
  udp.disabled = true
  assert.equal(ruleActive(udp), 0)
  assert.equal(ruleTotal(udp), 2)
  assert.equal(isUdpPortGroup({ ...domain, udp_ports: [] }), false)
})

test('mixed bulk selection cannot assign Block but still accepts a valid route', () => {
  const domain: Group = { name: 'Domain', target: 'direct', entries: ['example.test'] }
  const udp: Group = { name: 'Hidden voice', target: 'direct', entries: [], udp_ports: ['3478'], disabled: true }
  const groups = [domain, udp]
  const selection = new Set([groupKey(domain), groupKey(udp)])
  assert.throws(() => changeGroupTargets(groups, selection, 'block', ['block', 'vpn']), /Invalid target/)
  assert.deepEqual(groups.map(group => group.target), ['direct', 'direct'])
  changeGroupTargets(groups, selection, 'vpn', ['block', 'vpn'])
  assert.deepEqual(groups.map(group => group.target), ['vpn', 'vpn'])
})

test('UDP port editor requires a nonempty wholly valid list without changing input order', () => {
  assert.deepEqual(udpPortsFromText(' 3478 \r\n\r\n50000 - 50100\n 65535 \n01-1\n'), [
    '3478', '50000 - 50100', '65535', '01-1',
  ])
  for (const text of ['', '\n\t \r\n', '3478\n+8000', '3478\n54-53', '3478\n442-444', '3478\n52-54', '53', '443']) {
    assert.equal(udpPortsFromText(text), null, JSON.stringify(text))
  }
})

test('UDP port tokens use ASCII decimal bounds and reserve both endpoints as well as range interiors', () => {
  for (const raw of ['1', '65535', '0003478', '\u0085 52 \t- \u200352', '54-442', '444-65535', '50000\n-\t50100']) {
    assert.equal(validUdpPort(raw), true, JSON.stringify(raw))
  }
  for (const raw of [3478, null, '', '0', '65536', '52-53', '53-54', '442-443', '443-444', '-3478', '3.0', '3e3',
    '3 478', '0x10', '3478,3479', '3478-3479-3480', '50000\u201350100', '\uff13\uff14\uff17\uff18', '\ufeff3478']) {
    assert.equal(validUdpPort(raw), false, JSON.stringify(raw))
  }
})

test('only groups with SRS attachments and no editable rules omit the editable rule count', () => {
  const empty: Group = { name: 'empty', target: 'direct', entries: [] }
  const srs = { ...empty, native_rule_sets: ['list-1'] }
  assert.equal(showGroupRuleCount(empty), true)
  assert.equal(showGroupRuleCount(srs), false)
  assert.equal(showGroupRuleCount({ ...srs, entries: ['example.com'], disabled: true }), true)
})
