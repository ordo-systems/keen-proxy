import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ndmsNotices, ndmsPanelVisible, ndmsPolicyName, ndmsSelectable } from '../src/ndmsPolicy.ts'
import type { NdmsPolicyStatus } from '../src/types.ts'

const ready: NdmsPolicyStatus = {
  state: 'ready',
  policies: [{ id: 'policy-vpn', name: 'With VPN' }, { id: 'policy-direct', name: 'Without VPN' }],
}

test('a ready catalog offers a choice by display name', () => {
  assert.equal(ndmsSelectable(ready), true)
  assert.equal(ndmsPanelVisible(ready, undefined), true)
  assert.deepEqual(ndmsNotices(ready, undefined), [])
  assert.deepEqual(ndmsNotices(ready, 'policy-vpn'), [])
  assert.equal(ndmsPolicyName(ready, 'policy-vpn'), 'With VPN')
  assert.equal(ndmsPolicyName(ready, 'unknown'), undefined)
  assert.equal(ndmsPolicyName(ready, ''), undefined)
})

test('an empty catalog is distinct from an unreadable one', () => {
  const empty: NdmsPolicyStatus = { state: 'ready', policies: [] }
  assert.deepEqual(ndmsNotices(empty, undefined), ['empty'])
  assert.equal(ndmsSelectable(empty), false)
  // A retained selection stays visible and removable even without a catalog.
  assert.equal(ndmsPanelVisible(empty, 'policy-vpn'), true)
  assert.deepEqual(ndmsNotices(empty, 'policy-vpn'), ['empty', 'policy_missing'])
})

test('stale data keeps cached choices and reports both staleness and a missing policy', () => {
  const stale: NdmsPolicyStatus = { ...ready, state: 'stale' }
  assert.equal(ndmsSelectable(stale), true)
  assert.deepEqual(ndmsNotices(stale, 'policy-vpn'), ['stale'])
  const removed: NdmsPolicyStatus = { state: 'stale', policies: ready.policies.filter(p => p.id !== 'policy-vpn') }
  // A valid catalog without an accepted overlay keeps the selector enabled so
  // the user can replace the missing policy.
  assert.equal(ndmsSelectable(removed), true)
  assert.equal(ndmsPanelVisible(removed, 'policy-vpn'), true)
  assert.deepEqual(ndmsNotices(removed, 'policy-vpn'), ['stale', 'policy_missing'])
})

test('unavailable reasons are surfaced and never fall back to a silent empty choice', () => {
  for (const reason of ['api', 'access', 'format', 'read'] as const) {
    const unavailable: NdmsPolicyStatus = { state: 'unavailable', policies: [], reason }
    assert.equal(ndmsSelectable(unavailable), false)
    assert.equal(ndmsPanelVisible(unavailable, undefined), true)
    assert.deepEqual(ndmsNotices(unavailable, undefined), [reason])
    assert.equal(ndmsPanelVisible(unavailable, 'policy-vpn'), true)
  }
  const unexplained: NdmsPolicyStatus = { state: 'unavailable', policies: [] }
  assert.deepEqual(ndmsNotices(unexplained, undefined), ['read'])
})

test('unsupported platforms hide the section unless a saved selection must be removable', () => {
  const unsupported: NdmsPolicyStatus = { state: 'unsupported', policies: [], reason: 'platform' }
  assert.equal(ndmsPanelVisible(unsupported, undefined), false)
  assert.equal(ndmsPanelVisible(unsupported, ''), false)
  assert.equal(ndmsPanelVisible(unsupported, 'policy-vpn'), true)
  assert.equal(ndmsSelectable(unsupported), false)
  assert.deepEqual(ndmsNotices(unsupported, 'policy-vpn'), ['platform'])
  assert.deepEqual(ndmsNotices(unsupported, undefined), [])
  assert.equal(ndmsPanelVisible(undefined, 'policy-vpn'), false)
})