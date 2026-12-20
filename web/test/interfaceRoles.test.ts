import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canRequestLAN, interfaceRoleRequest, lanConfirmationCandidate, lanRequestProblem, legacyPrimaryRisk, revokeLANConfirmation, sameInterfaceRoles, setInterfaceRole, setPrimaryInterface, stageLANConfirmation, strictPrimaryRemovalRisk } from '../src/domain/interfaceRoles.ts'
import type { Config, RouterInterface } from '../src/types.ts'

const guest: RouterInterface = { name: 'br-guest', up: true, role: 'lan', ingress: 'unselected', ipv4_subnets: ['192.0.2.0/24'] }
const uplink: RouterInterface = { ...guest, name: 'eth9', role: 'wan' }

test('legacy risk distinguishes an active ambiguous primary from missing or superseded evidence', () => {
  const saved = { interface: 'br0', wan: '' }
  const draft: Config['lan'] = { ...saved, additional_wans: ['backup0'] }
  const digest = 'a'.repeat(64)
  const active: RouterInterface = { ...uplink, name: 'br0', ingress: 'active', lan_confirmation_candidate: digest }
  assert.equal(legacyPrimaryRisk(saved, draft), 'unknown')
  assert.equal(legacyPrimaryRisk(saved, draft, { ...active, lan_confirmation_unavailable: true }), 'unknown')
  assert.equal(legacyPrimaryRisk(saved, draft, active), 'reported')
  assert.equal(legacyPrimaryRisk(saved, draft, { ...active, ingress: 'skipped' }), undefined)
  assert.equal(legacyPrimaryRisk(saved, draft, { ...active, lan_confirmation_candidate: undefined }), undefined)
  assert.equal(legacyPrimaryRisk({ ...saved, strict_ingress: true }, draft, active), undefined)
  assert.equal(legacyPrimaryRisk(saved, { ...draft, interface: 'br1' }, active), undefined)
  draft.confirmed_lans = { br0: 'b'.repeat(64) }
  assert.equal(legacyPrimaryRisk(saved, draft, active), 'reported')
  assert.equal(legacyPrimaryRisk(saved, draft, { ...active, lan_confirmation_candidate: 'b'.repeat(64) }), undefined)
})

test('active legacy ingress can require a warning even when the router offers no confirmation', () => {
  const saved = { interface: 'br0', wan: '' }
  const draft: Config['lan'] = { ...saved, additional_wans: ['backup0'] }
  const discoveryOnly: RouterInterface = {
    name: 'br0', kind: 'bridge', up: true, role: 'wan', ingress: 'active', discovery_warning: 'carries a default route',
  }
  const legacy: RouterInterface = { ...discoveryOnly, legacy_ingress_exception: true }
  const digest = 'a'.repeat(64)
  assert.equal(legacyPrimaryRisk(saved, draft, discoveryOnly), undefined)
  assert.equal(legacyPrimaryRisk(saved, draft, legacy), 'notConfirmable')
  assert.equal(lanConfirmationCandidate(draft, 'br0', legacy), undefined)
  assert.equal(stageLANConfirmation(draft, 'br0', digest, legacy), false)
  assert.equal(legacyPrimaryRisk(saved, draft, { ...legacy, lan_confirmation_unavailable: true }), 'unknown')
  const eligible: RouterInterface = { ...legacy, lan_confirmation_candidate: digest }
  assert.equal(legacyPrimaryRisk(saved, draft, eligible), 'reported')
  assert.equal(stageLANConfirmation(draft, 'br0', digest, eligible), true)
  assert.equal(legacyPrimaryRisk(saved, draft, eligible), undefined)
})

test('removing the last standby does not mask an unconfirmed strict primary but leaves ordinary and confirmed LANs alone', () => {
  const saved = { interface: 'br0', wan: '', strict_ingress: true, additional_wans: ['backup0'] }
  const draft: Config['lan'] = { interface: 'br0', wan: '', strict_ingress: true }
  const digest = 'a'.repeat(64)
  const skipped: RouterInterface = { ...uplink, name: 'br0', ingress: 'skipped', lan_confirmation_candidate: digest }
  const noCandidate = { ...skipped, lan_confirmation_candidate: undefined }
  assert.equal(strictPrimaryRemovalRisk(saved, draft), 'unknown')
  assert.equal(strictPrimaryRemovalRisk(saved, draft, skipped), 'reported')
  assert.equal(strictPrimaryRemovalRisk(saved, draft, noCandidate), 'notConfirmable')
  assert.equal(strictPrimaryRemovalRisk(saved, draft, { ...noCandidate, lan_confirmation_unavailable: true }), 'unknown')
  assert.equal(strictPrimaryRemovalRisk(saved, { ...draft, additional_interfaces: [guest.name] }, skipped), undefined)
  assert.equal(strictPrimaryRemovalRisk(saved, { ...draft, confirmed_lans: { br0: digest } }, skipped), undefined)
  assert.equal(strictPrimaryRemovalRisk(saved, draft, { ...skipped, role: 'lan', ingress: 'active', lan_confirmation_candidate: undefined }), undefined)
  assert.equal(strictPrimaryRemovalRisk({ ...saved, strict_ingress: false }, draft, skipped), undefined)
})

test('expert confirmation is limited to the exact selected LAN and evidence reviewed', () => {
  const digest = 'a'.repeat(64)
  const candidate: RouterInterface = { ...uplink, name: 'br0', lan_confirmation_candidate: digest }
  const lan: Config['lan'] = { interface: 'br0', wan: '', additional_interfaces: [guest.name] }

  assert.equal(canRequestLAN(candidate), false)
  assert.equal(lanConfirmationCandidate(lan, 'br0', candidate), digest)
  assert.equal(stageLANConfirmation(lan, guest.name, digest, candidate), false)
  assert.equal(stageLANConfirmation(lan, 'br0', digest, { ...candidate, lan_confirmation_unavailable: true }), false)
  assert.equal(stageLANConfirmation(lan, 'br0', digest, { ...candidate, lan_confirmation_candidate: 'b'.repeat(64) }), false)
  assert.equal(stageLANConfirmation(lan, 'br0', digest.toUpperCase(), { ...candidate, lan_confirmation_candidate: digest.toUpperCase() }), false)
  assert.equal(stageLANConfirmation({ ...lan, wan: 'br0' }, 'br0', digest, candidate), false)
  assert.equal(stageLANConfirmation({ ...lan, interface: 'br2' }, 'br0', digest, candidate), false)
  assert.equal(lan.confirmed_lans, undefined)
  assert.equal(stageLANConfirmation(lan, 'br0', digest, candidate), true)
  assert.deepEqual(lan.confirmed_lans, { br0: digest })
  assert.equal(revokeLANConfirmation(lan, 'br0'), true)
  assert.equal(lan.confirmed_lans, undefined)
})

test('deselecting, changing role or replacing primary does not carry a confirmation forward', () => {
  const evidence = 'a'.repeat(64)
  for (const role of ['auto', 'wan'] as const) {
    const lan = { interface: 'br0', wan: '', additional_interfaces: [guest.name], confirmed_lans: { br0: evidence, [guest.name]: evidence } }
    assert.equal(setInterfaceRole(lan, guest.name, role), true)
    assert.deepEqual(lan.confirmed_lans, { br0: evidence })
  }
  const lan: Config['lan'] = { interface: 'br0', wan: '', additional_interfaces: [guest.name], confirmed_lans: { br0: evidence, [guest.name]: evidence } }
  assert.equal(setPrimaryInterface(lan, guest.name, guest), true)
  assert.deepEqual(lan, { interface: guest.name, wan: '' })
})

test('Auto does not select inferred LANs and keeps the mandatory primary', () => {
  const lan = { interface: 'br0', wan: '' }
  assert.equal(interfaceRoleRequest(lan, guest.name), 'auto')
  assert.equal(setInterfaceRole(lan, 'br0', 'wan'), false)
  assert.equal(setInterfaceRole(lan, 'br0', 'auto'), false)
  assert.deepEqual(lan, { interface: 'br0', wan: '' })
})

test('adding or removing WANs never promotes entries into the legacy field', () => {
  const lan: Config['lan'] = { interface: 'br0', wan: 'old0', additional_wans: ['backup0'] }
  assert.equal(setInterfaceRole(lan, 'old0', 'auto'), true)
  assert.equal(setInterfaceRole(lan, 'future0', 'wan'), true)
  assert.equal(setInterfaceRole(lan, uplink.name, 'wan', uplink), true)
  assert.deepEqual(lan, { interface: 'br0', wan: '', additional_wans: ['backup0', 'future0', 'eth9'] })
  assert.equal(setInterfaceRole(lan, 'future0', 'auto'), true)
  assert.deepEqual(lan.additional_wans, ['backup0', 'eth9'])
})

test('LAN selection rejects known uplinks and unverified links; stale entries remain removable', () => {
  const lan: Config['lan'] = { interface: 'br0', wan: '', additional_interfaces: ['missing0'] }
  for (const device of [
    undefined, uplink, { ...guest, ingress: 'unknown' } as const, { ...guest, ingress: 'skipped' } as const,
    { ...guest, discovery_warning: 'ambiguous default route in table 4096' },
  ]) {
    assert.equal(setInterfaceRole(lan, device?.name ?? 'gone', 'lan', device), false)
  }
  assert.deepEqual(lan.additional_interfaces, ['missing0'])
  assert.equal(setInterfaceRole(lan, 'missing0', 'auto'), true)
  assert.equal(setInterfaceRole(lan, guest.name, 'lan', { ...guest, role: undefined }), true)
  assert.deepEqual(lan.additional_interfaces, [guest.name])
  assert.equal(setPrimaryInterface(lan, uplink.name, uplink), false)
  assert.equal(setPrimaryInterface(lan, guest.name, guest), true)
  assert.deepEqual(lan, { interface: guest.name, wan: '' })
})

test('a point-to-point link without subnet suggestions can be explicitly requested through either input', () => {
  const peer: RouterInterface = { name: 'ppp-clients', up: true, ingress: 'unselected' }
  for (const typed of [false, true]) {
    const lan: Config['lan'] = { interface: 'br0', wan: '' }
    assert.equal(interfaceRoleRequest(lan, peer.name), 'auto')
    assert.equal(lanRequestProblem(peer), 'pending')
    assert.equal(canRequestLAN(peer, typed), true)
    assert.equal(setInterfaceRole(lan, peer.name, 'lan', peer, typed), true)
    assert.deepEqual(lan, { interface: 'br0', wan: '', additional_interfaces: [peer.name] })
    assert.equal(peer.ingress, 'unselected')
    for (const blocked of [
      { ...peer, role: 'wan' } as const,
      { ...peer, discovery_warning: 'carries a default route' },
      { ...peer, ingress: 'skipped', ingress_reason: 'no IPv4 address' } as const,
      { ...peer, ingress: 'unknown' } as const,
    ]) {
      assert.equal(canRequestLAN(blocked, typed), false)
      assert.equal(setInterfaceRole({ interface: 'br0', wan: '' }, peer.name, 'lan', blocked, typed), false)
    }
  }
})

test('an active point-to-point LAN can become primary without subnet suggestions', () => {
  const peer: RouterInterface = { name: 'ppp-clients', up: true, ingress: 'active' }
  const lan = { interface: 'br0', wan: '', additional_interfaces: [peer.name, 'br-guest'] }
  assert.equal(setPrimaryInterface(lan, peer.name, { ...peer, discovery_warning: 'carries a default route' }), false)
  assert.equal(setPrimaryInterface(lan, peer.name, peer), true)
  assert.deepEqual(lan, { interface: peer.name, wan: '', additional_interfaces: ['br-guest'] })
})

test('Auto can clear an opaque or loopback legacy scalar without changing other WANs', () => {
  for (const name of ['lo', 'external link!']) {
    const lan = { interface: 'br0', wan: name, additional_wans: ['backup0'] }
    assert.equal(interfaceRoleRequest(lan, name), 'wan')
    assert.equal(setInterfaceRole(lan, name, 'auto'), true)
    assert.deepEqual(lan, { interface: 'br0', wan: '', additional_wans: ['backup0'] })
  }
})

test('WAN accepts literal Linux alternative names up to 127 bytes without extending LAN names', () => {
  const name = 'x'.repeat(127)
  const lan = { interface: 'br0', wan: '' }
  assert.equal(setInterfaceRole(lan, name, 'lan', undefined, true), false)
  assert.equal(setPrimaryInterface(lan, name, undefined, true), false)
  assert.equal(setInterfaceRole(lan, name, 'wan'), true)
  for (const invalid of [name + 'x', 'abc/alias', 'abc*alias', 'abc alias', 'lo']) {
    assert.equal(setInterfaceRole(lan, invalid, 'wan'), false)
  }
  assert.deepEqual(lan, { interface: 'br0', wan: '', additional_wans: [name] })
})

test('typing a missing LAN is an explicit request; typed known WAN and unsafe aliases are rejected', () => {
  const lan: Config['lan'] = { interface: 'br0', wan: 'external' }
  assert.equal(setInterfaceRole(lan, 'offline0', 'lan', undefined, true), true)
  assert.deepEqual(lan.additional_interfaces, ['offline0'])
  assert.equal(setInterfaceRole(lan, uplink.name, 'lan', uplink, true), false)
  assert.equal(setInterfaceRole(lan, 'external', 'lan', undefined, true), false)
  assert.equal(setPrimaryInterface(lan, 'external', undefined, true), false)
  assert.equal(setPrimaryInterface(lan, 'not a name', undefined, true), false)
  assert.equal(setPrimaryInterface(lan, 'offline1', undefined, true), true)
  assert.deepEqual(lan, { interface: 'offline1', wan: 'external', additional_interfaces: ['offline0'] })
})

test('applied and requested roles compare all WANs independently of list order', () => {
  const lan = { interface: 'br0', wan: 'first', additional_wans: ['second', 'third'] }
  assert.equal(sameInterfaceRoles(lan, { ...lan, additional_wans: ['third', 'second'] }), true)
  assert.equal(sameInterfaceRoles(lan, { ...lan, additional_wans: ['third'] }), false)
})
