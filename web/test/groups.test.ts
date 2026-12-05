import { test } from 'node:test'
import assert from 'node:assert/strict'
import { groupKey, changeGroupTargets, groupPriority, moveGroup } from '../src/groups.ts'
import type { Group } from '../src/types.ts'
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
