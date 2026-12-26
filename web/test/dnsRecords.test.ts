import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dnsRecordErrors, localDNSMatcher } from '../src/domain/dnsRecords.ts'

const ip = '192.168.1.10'
const invalidName = [{ index: 0, field: 'name', reason: 'name' }]

test('record names accept exact, wildcard, single-label and internationalized names', () => {
  for (const name of ['nas.home.arpa', 'NAS.Home.Arpa.', '*.home.arpa', '*.lan', 'printer', 'xn--d1aqf', '\u0434\u043e\u043c', '1.home.arpa']) {
    assert.deepEqual(dnsRecordErrors([{ name, ip }]), [], name)
  }
  for (const name of ['', '.', '*', '*.', '*nas.home.arpa', 'nas.*.home.arpa', '*.*.home.arpa', '.home.arpa', '*..home.arpa',
    'nas..home.arpa', '-nas.home.arpa', 'nas_1.home.arpa', 'nas home.arpa', ' nas.home.arpa', 'nas.home.arpa..',
    'nas.home.arpa # comment', 'https://nas.home.arpa', '192.168.1.1', 'nas.1', '*.1', '::1', 'ab--cd.home.arpa',
    `${'a'.repeat(64)}.home.arpa`, `${'a23456789.'.repeat(25)}abcd`]) {
    assert.deepEqual(dnsRecordErrors([{ name, ip }]), invalidName, name)
  }
})

test('duplicates use normalized names while a wildcard and its suffix stay distinct', () => {
  assert.deepEqual(dnsRecordErrors([
    { name: 'home.arpa', ip }, { name: '*.home.arpa', ip }, { name: 'HOME.arpa.', ip: 'nas' },
  ]), [
    { index: 2, field: 'ip', reason: 'ip' },
    { index: 2, field: 'name', reason: 'duplicate', first: 0 },
  ])
  assert.deepEqual(dnsRecordErrors(undefined), [])
})

test('active FakeIP reserves its address pool', () => {
  for (const pool of ['198.18.0.0', '198.18.0.2', '198.19.255.255']) {
    assert.deepEqual(dnsRecordErrors([{ name: 'nas.home.arpa', ip: pool }]), [], pool)
    assert.deepEqual(dnsRecordErrors([{ name: 'nas.home.arpa', ip: pool }], true), [{ index: 0, field: 'ip', reason: 'pool' }], pool)
  }
  for (const outside of ['198.17.255.255', '198.20.0.0', '198.180.0.1']) {
    assert.deepEqual(dnsRecordErrors([{ name: 'nas.home.arpa', ip: outside }], true), [], outside)
  }
})

test('local name matching covers exact names and any depth below a wildcard', () => {
  const local = localDNSMatcher([{ name: 'NAS.example.com.', ip }, { name: '*.lab.example.com', ip }])
  for (const name of ['nas.example.com', 'NAS.example.com.', 'a.lab.example.com', 'a.b.lab.example.com']) assert.equal(local(name), true, name)
  for (const name of ['example.com', 'x.nas.example.com', 'lab.example.com', 'evillab.example.com']) assert.equal(local(name), false, name)
  assert.equal(localDNSMatcher(undefined)('nas.example.com'), false)
})
