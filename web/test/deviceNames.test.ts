import assert from 'node:assert/strict'
import { test } from 'node:test'
import { clientOrder, deviceDisplayName, deviceMatches, orderClients, type ClientOrder } from '../src/domain/deviceNames.ts'
import { clientRouting, displayedClientTarget } from '../src/domain/clientRouting.ts'

test('MAC octets are hexadecimal and an off client keeps its planned connection', () => {
  const rows = [
    { ip: '', mac: '02:00:00:00:00:0a', target: 'Alpha' },
    { ip: '', mac: '02:00:00:00:00:02', target: 'Bravo' },
  ]
  const connection = (row: typeof rows[number]) => {
    const policy = clientRouting({ ...row, name: '', mode: 'off' })
    return displayedClientTarget(policy) ?? 'Direct'
  }
  assert.deepEqual(orderClients(rows, 'mac', 'en', () => '', connection, () => false), [rows[1], rows[0]])
  assert.deepEqual(orderClients(rows, 'connection', 'en', () => '', connection, () => false), rows)
})

test('one network mixes configured and discovered rows without touching the draft', () => {
  const rows = [
    { ip: '', mac: '03', name: 'Zulu', connection: 'B', online: false },
    { ip: '192.0.2.10', mac: '02', name: 'Ada', connection: 'A', online: true },
    { ip: '192.0.2.2', mac: '01', name: 'Ada', connection: 'C', online: true },
  ]
  const draft = structuredClone(rows)
  const sorted = (order: ClientOrder) => orderClients(rows, order, 'en', r => r.name, r => r.connection, r => r.online).map(r => r.mac)
  assert.deepEqual(sorted('ip'), ['01', '02', '03'])
  assert.deepEqual(sorted('-ip'), ['02', '01', '03'])
  assert.deepEqual(sorted('name'), ['01', '02', '03'])
  assert.deepEqual(sorted('-name'), ['03', '01', '02'])
  assert.deepEqual(sorted('connection'), ['02', '03', '01'])
  assert.deepEqual(sorted('-online'), ['01', '02', '03'])
  assert.deepEqual(sorted('mac'), ['01', '02', '03'])
  assert.deepEqual(sorted(clientOrder('invalid')), ['03', '02', '01'])
  assert.deepEqual(rows, draft)
})

test('router label wins over DHCP but both remain searchable', () => {
  const d = { mac: '02:00:00:00:00:01', ip: '192.0.2.2', hostname: 'phone', router_label: 'Café desk' }
  assert.equal(deviceDisplayName(undefined, d, d.ip, d.mac), 'Café desk')
  assert.equal(deviceDisplayName({ name: 'Manual' }, d, d.ip, d.mac), 'Manual')
  for (const q of ['café', 'phone', 'manual']) assert.ok(deviceMatches(q, { name: 'Manual' }, d, d.ip, d.mac))
})

test('configured name wins without replacing the discovered hostname', () => {
  const device = { mac: 'aa:bb:cc:dd:ee:01', ip: '192.0.2.10', hostname: 'Printer.local', hostname_source: 'dhcp' as const }
  assert.equal(deviceDisplayName({ name: 'Office' }, device, device.ip, device.mac), 'Office')
  assert.equal(deviceDisplayName(undefined, device, device.ip, device.mac), 'Printer.local')
  assert.equal(deviceDisplayName({ name: '' }, device, device.ip, device.mac), 'Printer.local')
  assert.ok(deviceMatches(' PRINTER ', { name: 'Office' }, device, device.ip, device.mac))
  assert.ok(deviceMatches('office', { name: 'Office' }, device, device.ip, device.mac))
  assert.ok(deviceMatches('192.0.2', undefined, device, device.ip, device.mac))
  assert.ok(deviceMatches('AA:BB', undefined, device, device.ip, device.mac))
  assert.equal(deviceMatches('missing', undefined, device, device.ip, device.mac), false)
})

test('unnamed devices fall back to their address and never mutate configuration', () => {
  const client = { name: '' }
  assert.equal(deviceDisplayName(client, undefined, '192.0.2.10', 'mac'), '192.0.2.10')
  assert.equal(deviceDisplayName(undefined, undefined, '', 'mac'), 'mac')
  assert.equal(client.name, '')
  assert.equal(deviceMatches('missing', undefined, undefined, '192.0.2.10', 'mac'), false)
})
