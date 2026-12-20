import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deviceIndex, deviceOnline, observedDevices } from '../src/domain/deviceIndex.ts'
import { normalizeMAC } from '../src/utils/mac.ts'
import type { Device } from '../src/types.ts'

const discovered: Device = { mac: '02:00:00:00:00:01', ip: '192.0.2.10', online: true }
const legacy: Device = { mac: '02:00:00:00:00:02', ip: '192.0.2.11' }
const synthesized: Device = {
  mac: '02:00:00:00:00:03', ip: '192.0.2.12', online: false, mode: 'off', routing_source: 'ndms',
}

test('a synthesized offline record keeps its policy but is not a discovery result', () => {
  assert.equal(deviceOnline(undefined), false)
  assert.equal(deviceOnline(legacy), true)
  assert.equal(deviceOnline(discovered), true)
  assert.equal(deviceOnline(synthesized), false)

  // A record without the field came from an older daemon and stays discoverable.
  assert.deepEqual(observedDevices([discovered, legacy, synthesized]), [discovered, legacy])

  // The configured row still resolves its policy from the synthesized record.
  const index = deviceIndex([discovered, synthesized])
  assert.equal(index.get('02:00:00:00:00:03'), synthesized)
})

test('an offline NDMS projection joins a configured hyphen MAC', () => {
  // A pinned client covered by the accepted overlay but absent from ARP: the
  // daemon returns the canonical colon form with online false.
  const projection: Device = {
    mac: '02:00:00:00:00:40', ip: '', online: false, mode: 'split', routing_source: 'ndms',
  }
  const configured = { name: 'NAS', mac: '02-00-00-00-00-40', ip: '192.168.7.40' }
  const index = deviceIndex([projection])
  assert.equal(normalizeMAC(configured.mac), normalizeMAC(projection.mac))
  assert.strictEqual(index.get(normalizeMAC(configured.mac)), projection)
  assert.deepEqual(observedDevices([projection]), [])
})
