import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api } from '../src/api.ts'
import { clientRouting, resetClientOverride } from '../src/domain/clientRouting.ts'
import { directSourceField } from '../src/domain/directSources.ts'
import type { Client, Network } from '../src/types.ts'

const addresses = [
  { address: '192.0.2.78', interface: 'eth3' },
  { address: '2001:db8::78', interface: 'eth3' },
]
const network: Network = {
  name: 'Home', cidr: '198.51.100.0/24', mode: 'split',
  direct_source_ipv4: '192.0.2.78', direct_source_ipv6: '2001:0DB8:0:0:0:0:0:78',
}

test('Direct source inherits independently by family; explicit system wins', () => {
  const client: Client = { name: '', mac: '02:00:00:00:00:10', direct_source_ipv4: 'system', direct_source_ipv6: '' }
  const v4 = directSourceField('direct_source_ipv4', client, network, addresses)
  const v6 = directSourceField('direct_source_ipv6', client, network, addresses)
  assert.equal(v4.selected, 'system')
  assert.equal(v4.effective, 'system')
  assert.equal(v4.inherited, false)
  assert.equal(v6.selected, '')
  assert.equal(v6.effective, network.direct_source_ipv6)
  assert.equal(v6.inherited, true)
  assert.equal(v6.status, 'available')
  assert.deepEqual(v6.options, [addresses[1]])
  assert.equal(v6.interface, 'eth3')
  assert.equal(directSourceField('direct_source_ipv4', {}).effective, 'system')
})

test('Direct source distinguishes missing, invalid, and unknown inventory', () => {
  const field = 'direct_source_ipv4'
  assert.equal(directSourceField(field, { [field]: '192.0.2.99' }, undefined, addresses).status, 'missing')
  assert.equal(directSourceField(field, { [field]: '192.0.2.99' }).status, 'unknown')
  for (const address of ['2001:db8::2', '127.0.0.1', '169.254.1.1', '0.0.0.0', '240.0.0.1/32']) {
    assert.equal(directSourceField(field, { [field]: address }, undefined, addresses).status, 'invalid', address)
  }
  for (const address of ['::ffff:192.0.2.78', 'fe80::1%eth3', 'fe80::1', '::', '::1', 'ff02::1']) {
    assert.equal(directSourceField('direct_source_ipv6', { direct_source_ipv6: address }, undefined, addresses).status, 'invalid', address)
  }
})

test('resetting routing keeps the separate Direct source setting on a discovered client', () => {
  const originalMac = '02:00:00:00:00:10'
  const client: Client = { name: '', mac: originalMac, mode: 'full', target: 'direct', direct_source_ipv4: 'system' }
  const clients = [client]
  resetClientOverride(clients, client, true)
  assert.deepEqual(clients, [{ name: '', mac: originalMac, direct_source_ipv4: 'system' }])
  assert.equal(clientRouting(client, network).mode, 'split')
})

test('Direct source discovery uses the authenticated read-only API', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async (_input: RequestInfo | URL, _init?: RequestInit) => Response.json(addresses))
  assert.deepEqual(await api.directSources(), addresses)
  assert.equal(fetch.mock.calls[0]!.arguments[0], '/api/direct-sources')
  assert.equal(fetch.mock.calls[0]!.arguments[1]?.method, 'GET')
  assert.equal(fetch.mock.calls[0]!.arguments[1]?.credentials, 'same-origin')
})
