import assert from 'node:assert/strict'
import { test } from 'node:test'
import { normalizeMAC } from '../src/utils/mac.ts'

test('every Go-accepted MAC form maps to the backend colon spelling', () => {
  for (const mac of ['02:00:00:00:00:40', '02-00-00-00-00-40', '0200.0000.0040']) {
    assert.equal(normalizeMAC(mac), '02:00:00:00:00:40')
  }
  assert.equal(normalizeMAC('AA:BB:CC:DD:EE:FF'), 'aa:bb:cc:dd:ee:ff')
  assert.equal(normalizeMAC('02:00:00:00:00:00:00:40'), '02:00:00:00:00:00:00:40')
  assert.equal(normalizeMAC('0200.0000.0000.0040'), '02:00:00:00:00:00:00:40')
  assert.equal(
    normalizeMAC('02:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:40'),
    '02:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:40',
  )
})

test('malformed MACs keep their own key instead of collapsing into a valid form', () => {
  for (const mac of ['02-00-00:00-00-40', '0200-0000.0040', '2:00:00:00:00:40', '']) {
    assert.notEqual(normalizeMAC(mac), '02:00:00:00:00:40')
    assert.equal(normalizeMAC(mac), mac.toLowerCase())
  }
})
