import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fakeIPDraftReview } from '../src/domain/fakeIP.ts'
import { changeGroupTargets, groupKey } from '../src/domain/groups.ts'
import demoConfig from '../src/demo/config.json' with { type: 'json' }
import type { Config, Group } from '../src/types.ts'

function config(): Config & { groups: [Group] } {
  const draft = structuredClone(demoConfig) as Config
  draft.intercept.mode = 'tproxy'
  return { ...draft, groups: [{ name: 'Work', target: 'direct', entries: ['work.example'], fake_ip: true }] }
}

test('FakeIP draft review reports the named groups requiring correction before Apply', () => {
  const applied = config()
  const draft = structuredClone(applied)
  const [group] = draft.groups
  const review = () => fakeIPDraftReview(applied, draft)
  assert.deepEqual(review().problems, [])

  changeGroupTargets(draft.groups, new Set([groupKey(group)]), 'block', ['block'])
  assert.deepEqual(review().problems, [{ name: 'Work', problem: 'group' }])
  assert.equal(group.fake_ip, true)
  group.target = 'direct'

  // The chooser rejects this combination; an imported draft can still contain it.
  group.native_rule_sets = ['sample']
  assert.deepEqual(review().problems, [{ name: 'Work', problem: 'group' }])
  group.disabled = true
  assert.deepEqual(review().problems, [])
  delete group.disabled
  delete group.native_rule_sets

  group.entries.push('*.inactive.example')
  group.disabled_entries = ['inactive.example']
  assert.deepEqual(review().problems, [])
  delete group.disabled_entries
  assert.deepEqual(review().problems, [{ name: 'Work', problem: 'pattern' }])
  group.entries.pop()

  draft.intercept.mode = 'redirect'
  assert.deepEqual(review().problems, [{ name: 'Work', problem: 'platform' }])
  assert.equal(review().warnCache, false, 'an invalid draft cannot be applied')
})

test('FakeIP draft warns only when the last active exact name is removed', () => {
  const applied = config()
  const draft: Config = structuredClone(applied)
  const [group] = draft.groups!
  const review = () => fakeIPDraftReview(applied, draft)
  group!.name = 'Renamed'
  group!.entries = ['WORK.EXAMPLE.', '192.0.2.0/24']
  assert.equal(review().warnCache, false)
  group!.disabled_entries = ['work.example']
  assert.equal(review().warnCache, true)
  draft.groups!.push({ ...group!, name: 'Replacement', disabled_entries: undefined })
  assert.equal(review().warnCache, false)
  draft.groups = []
  assert.equal(review().warnCache, true)
  assert.equal(fakeIPDraftReview(draft, draft).warnCache, false)
})
