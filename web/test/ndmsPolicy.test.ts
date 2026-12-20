import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ndmsNotices, ndmsPanelVisible, ndmsPolicyMissing, ndmsProfileParticipates, ndmsRoutingProfiles,
  ndmsSelectable, removeNdmsProfile, setNdmsProfileGroups, setNdmsProfileScope,
} from '../src/domain/ndmsPolicy.ts'
import type { Config, Group, NdmsPolicyStatus } from '../src/types.ts'

const ready: NdmsPolicyStatus = {
  state: 'ready',
  policies: [{ id: 'policy-vpn', name: 'With VPN' }, { id: 'policy-direct', name: 'Without VPN' }],
}

test('a ready catalog offers choices and identifies missing profiles individually', () => {
  assert.equal(ndmsSelectable(ready), true)
  assert.equal(ndmsPanelVisible(ready, false), true)
  assert.deepEqual(ndmsNotices(ready, true), [])
  assert.equal(ndmsPolicyMissing(ready, 'policy-vpn'), false)
  assert.equal(ndmsPolicyMissing(ready, 'unknown'), true)
})

test('an empty catalog is distinct from an unreadable one', () => {
  const empty: NdmsPolicyStatus = { state: 'ready', policies: [] }
  assert.deepEqual(ndmsNotices(empty, false), ['empty'])
  assert.equal(ndmsSelectable(empty), false)
  assert.equal(ndmsPanelVisible(empty, true), true)
  assert.equal(ndmsPolicyMissing(empty, 'policy-vpn'), true)
})

test('stale data keeps cached choices and reports both staleness and a missing policy', () => {
  const stale: NdmsPolicyStatus = { ...ready, state: 'stale' }
  assert.equal(ndmsSelectable(stale), true)
  assert.deepEqual(ndmsNotices(stale, true), ['stale'])
  assert.equal(ndmsPolicyMissing(stale, 'policy-vpn'), false)
  const removed: NdmsPolicyStatus = { state: 'stale', policies: ready.policies.filter(p => p.id !== 'policy-vpn') }
  assert.equal(ndmsSelectable(removed), true)
  assert.equal(ndmsPanelVisible(removed, true), true)
  assert.equal(ndmsPolicyMissing(removed, 'policy-vpn'), true)
  assert.equal(ndmsPolicyMissing(removed, 'policy-direct'), false)
})

test('unavailable reasons are surfaced and never fall back to a silent empty choice', () => {
  for (const reason of ['api', 'access', 'format', 'read'] as const) {
    const unavailable: NdmsPolicyStatus = { state: 'unavailable', policies: [], reason }
    assert.equal(ndmsSelectable(unavailable), false)
    assert.equal(ndmsPanelVisible(unavailable, false), true)
    assert.deepEqual(ndmsNotices(unavailable, false), [reason])
    assert.equal(ndmsPanelVisible(unavailable, true), true)
    assert.equal(ndmsPolicyMissing(unavailable, 'policy-vpn'), false)
  }
  const unexplained: NdmsPolicyStatus = { state: 'unavailable', policies: [] }
  assert.deepEqual(ndmsNotices(unexplained, false), ['read'])
})

test('unsupported platforms hide the section unless a saved selection must be removable', () => {
  const unsupported: NdmsPolicyStatus = { state: 'unsupported', policies: [], reason: 'platform' }
  assert.equal(ndmsPanelVisible(unsupported, false), false)
  assert.equal(ndmsPanelVisible(unsupported, true), true)
  assert.equal(ndmsSelectable(unsupported), false)
  assert.deepEqual(ndmsNotices(unsupported, true), ['platform'])
  assert.deepEqual(ndmsNotices(unsupported, false), [])
  assert.equal(ndmsPanelVisible(undefined, true), true)
  assert.equal(ndmsPanelVisible(undefined, false), false)
  assert.deepEqual(ndmsNotices(undefined, true), ['checking'])
})

function draft(groups: Group[]): Config {
  return {
    api: { listen: ':8080', token_file: 'panel.token' },
    lan: { interface: 'br0', wan: 'eth0' },
    dns: { listen: ':5353', upstreams: [], fallback: '' },
    intercept: { mode: 'redirect', tcp_port: 12345, udp_port: 12346, fwmark: 1, route_table: 100 },
    geoip: { databases: [] },
    connections: [], groups, networks: [], clients: [],
  }
}

test('legacy sync stays untouched until a mapping is edited; the new profile starts with all groups', () => {
  const config = draft([])
  config.ndms_policy = 'policy-vpn'
  assert.deepEqual(ndmsRoutingProfiles(config), [{ id: 'policy-vpn', all_groups: true }])
  assert.equal(ndmsProfileParticipates(config, ndmsRoutingProfiles(config)[0]!), true)
  assert.equal(config.ndms_policy, 'policy-vpn')
  assert.equal(config.ndms_profiles, undefined)

  setNdmsProfileScope(config, 'policy-direct', true)
  assert.equal(config.ndms_policy, undefined)
  assert.deepEqual(config.ndms_profiles, [
    { id: 'policy-vpn', all_groups: true },
    { id: 'policy-direct', all_groups: true },
  ])
})

test('profile refs follow groups through rename, reorder, disable and scope changes', () => {
  const tunnel: Group = { name: 'Same name', target: 'tunnel', entries: [] }
  const direct: Group = { ...tunnel, target: 'direct' }
  const block: Group = { ...tunnel, target: 'block' }
  const groups = [tunnel, direct, block]
  const config = draft(groups)
  const profile = { id: 'policy-vpn' }
  setNdmsProfileScope(config, profile.id, false)
  setNdmsProfileScope(config, 'policy-direct', false)
  config.ndms_inherit_unassigned = true
  assert.equal(ndmsProfileParticipates(config, profile), false)
  setNdmsProfileGroups(config, profile.id, new Set([tunnel, block]))
  setNdmsProfileGroups(config, 'policy-direct', new Set([direct, tunnel]))
  assert.equal(block.ndms_profiles, undefined)

  tunnel.name = 'Renamed'
  tunnel.disabled = true
  groups.reverse()
  setNdmsProfileScope(config, profile.id, true)
  setNdmsProfileScope(config, profile.id, false)
  assert.deepEqual(tunnel.ndms_profiles, [profile.id, 'policy-direct'])
  assert.deepEqual(direct.ndms_profiles, ['policy-direct'])
  assert.equal(ndmsProfileParticipates(config, profile), true)

  tunnel.target = 'block'
  assert.equal(ndmsProfileParticipates(config, profile), false)
  removeNdmsProfile(config, profile.id)
  assert.deepEqual(tunnel.ndms_profiles, ['policy-direct'])
  assert.deepEqual(ndmsRoutingProfiles(config), [{ id: 'policy-direct' }])
  assert.equal(config.ndms_inherit_unassigned, true)
  removeNdmsProfile(config, 'policy-direct')
  assert.equal(tunnel.ndms_profiles, undefined)
  assert.equal(direct.ndms_profiles, undefined)
  assert.equal(config.ndms_profiles, undefined)
  assert.deepEqual(ndmsRoutingProfiles(config), [])
  assert.equal(config.ndms_inherit_unassigned, undefined)
  setNdmsProfileScope(config, profile.id, false)
  assert.equal(config.ndms_inherit_unassigned, undefined)
})