import assert from 'node:assert/strict'
import { test } from 'node:test'
import { dnsTunnelChoices, dnsTunnelError, dnsUDPProfileEndpoint, dnsVPNInterfaces, dnsUpstreamsIncomplete, editDNSResolver, eligibleDoHResolver, selectDNSResolver } from '../src/domain/dnsSettings.ts'
import type { Connection, DNSConfig, RouterInterface } from '../src/types'

const primary = 'https://one.example/dns-query'
const secondary = 'tls://two.example:853'
const extra = '192.0.2.53'

test('verified policy-only VPN remains a DNS choice until explicitly assigned a LAN or WAN role', () => {
  const inventory: RouterInterface[] = [{ name: 'wg0', up: true, dns_vpn: true, role: 'wan', discovery_warning: 'ambiguous default route in table 4096' }]
  const lan = { interface: 'br0', wan: '' }
  const connections: Connection[] = [{ id: 'wg', name: 'WG', type: 'singbox', outbound: { type: 'direct', bind_interface: 'wg0' } }]
  const choices = [{ value: 'wg' }]
  const verified = dnsVPNInterfaces(inventory, lan)
  assert.deepEqual(dnsTunnelChoices(choices, connections, 'direct', [], verified, lan), choices)
  for (const assigned of [{ ...lan, additional_wans: ['wg0'] }, { ...lan, additional_interfaces: ['wg0'] }]) {
    assert.deepEqual([...dnsVPNInterfaces(inventory, assigned)], [])
    assert.deepEqual(dnsTunnelChoices(choices, connections, 'direct', [], verified, assigned), [])
    assert.match(dnsTunnelError(connections, 'wg', 'direct', [], verified, assigned)!, /configured as LAN or WAN/)
  }
})

test('UDP provider addresses become explicit port 53 endpoints only for usable literals', () => {
  assert.equal(dnsUDPProfileEndpoint('76.76.2.2'), '76.76.2.2:53')
  assert.equal(dnsUDPProfileEndpoint('2001:db8::53'), '[2001:db8::53]:53')
  for (const address of ['', undefined, 'dns.example', 'https://192.0.2.53/dns-query',
    '192.0.2.53:5353', '127.0.0.1', '224.0.0.1', 'fe80::53%eth0', '::ffff:192.0.2.53']) {
    assert.equal(dnsUDPProfileEndpoint(address), undefined, address)
  }
})

test('an unchanged legacy list does not block an unrelated edit', () => {
  assert.equal(dnsUpstreamsIncomplete([], []), false)
  assert.equal(dnsUpstreamsIncomplete([primary], [primary]), false)
})

test('a changed list accepts one upstream and rejects a missing or duplicate priority server', () => {
  assert.equal(dnsUpstreamsIncomplete([extra], [primary, secondary]), false)
  assert.equal(dnsUpstreamsIncomplete([], [primary]), true)
  assert.equal(dnsUpstreamsIncomplete(['', secondary], []), true)
  assert.equal(dnsUpstreamsIncomplete([primary, ' '], []), true)
  assert.equal(dnsUpstreamsIncomplete([primary, primary], []), true)
  assert.equal(dnsUpstreamsIncomplete([primary, secondary], []), false)
})

test('editing a resolver preserves the other slots, route, and bootstrap entries', () => {
  const dns: DNSConfig = {
    listen: '127.0.0.1:5353', fallback: '127.0.0.1:53', upstreams: [primary, '192.0.2.54', extra],
    bootstrap: { 'one.example': '192.0.2.1' },
  }
  selectDNSResolver(dns, 1, secondary, '192.0.2.2')
  assert.deepEqual(dns.upstreams, [primary, secondary, extra])
  assert.deepEqual(dns.bootstrap, { 'one.example': '192.0.2.1', 'two.example': '192.0.2.2' })
  selectDNSResolver(dns, 0, primary, '192.0.2.99')
  assert.equal(dns.bootstrap?.['one.example'], '192.0.2.1')
  assert.equal(dns.route, undefined)
  assert.equal(dns.fallback, '127.0.0.1:53')
})

test('selecting the secondary first leaves an explicit empty primary slot', () => {
  const dns: DNSConfig = { listen: '127.0.0.1:5353', fallback: '', upstreams: [] }
  selectDNSResolver(dns, 1, extra)
  assert.deepEqual(dns.upstreams, ['', extra])
  selectDNSResolver(dns, 0, primary)
  assert.deepEqual(dns.upstreams, [primary, extra])
  assert.equal(dns.bootstrap, undefined)
})

test('client IP forwarding requires an explicit direct route and a sole DoH URL with an unscoped unicast address', () => {
  const url = 'https://Remote.example:8443/dns-query'
  const literal = 'https://[0:0:0:0:0:0:0:1]/dns-query'
  const dns: DNSConfig = {
    listen: '127.0.0.1:5353', fallback: '', route: 'direct', upstreams: [url],
    bootstrap: { 'Remote.example': '192.0.2.42' },
  }
  assert.deepEqual(eligibleDoHResolver(dns), { url, address: '192.0.2.42' })
  assert.equal(eligibleDoHResolver({ ...dns, upstreams: ['https://127.0.0.1'] })?.address, '127.0.0.1')
  assert.equal(eligibleDoHResolver({ ...dns, upstreams: ['https://127.0.0.1/local/dns[1]'] })?.address, '127.0.0.1')
  assert.deepEqual(eligibleDoHResolver({ ...dns, upstreams: [literal] }), { url: literal, address: '0:0:0:0:0:0:0:1' })
  assert.equal(eligibleDoHResolver({ ...dns, upstreams: [literal], bootstrap: { '0:0:0:0:0:0:0:1': '192.0.2.1' } })?.address, '192.0.2.1')
  for (const address of ['192.168.1.1', '8.8.8.8', '::ffff:127.0.0.1', '::ffff:192.0.2.1', 'fd00::1', '2001:db8::42']) {
    const authority = address.includes(':') ? `[${address}]` : address
    assert.equal(eligibleDoHResolver({ ...dns, upstreams: [`https://${authority}/dns-query`] })?.address, address)
    assert.equal(eligibleDoHResolver({ ...dns, bootstrap: { 'Remote.example': address } })?.address, address)
  }
  assert.equal(eligibleDoHResolver({ ...dns, bootstrap: { 'remote.example': '192.0.2.42' } }), undefined)
  assert.equal(eligibleDoHResolver({ ...dns, upstreams: [url, literal] }), undefined)
  assert.equal(eligibleDoHResolver({ ...dns, route: '' }), undefined)
  assert.equal(eligibleDoHResolver({
    ...dns, upstreams: ['https://[fe80::53%25eth0]/dns-query'],
    bootstrap: { 'fe80::53%eth0': '2001:db8::53' },
  }), undefined)
  for (const address of [
    '0.0.0.0', '255.255.255.255', '169.254.1.1', '224.0.0.1', '239.0.0.1',
    '::', 'ff02::1', 'fe80::1', 'febf::1', '::ffff:169.254.1.1', '::ffff:e000:1', 'fe80::1%25eth0',
  ]) {
    const authority = address.includes(':') ? `[${address}]` : address
    assert.equal(eligibleDoHResolver({ ...dns, upstreams: [`https://${authority}/dns-query`] }), undefined, address)
    assert.equal(eligibleDoHResolver({ ...dns, bootstrap: { 'Remote.example': address } }), undefined, address)
  }
  for (const upstream of [
    'https://127.1/dns-query', 'https://127.0.0.1:0/dns-query', 'tls://127.0.0.1',
    'https://[::1%25lo]/dns-query', 'https://localhost/dns-query',
    'https://@127.0.0.1/dns-query', `${url}?`, `${url}#`, `${url}%zz`,
    'https://[127.0.0.1]/dns-query', `${url}%3Fother`, 'https://127.0.0.1/local%2Fdns-query',
  ]) {
    assert.equal(eligibleDoHResolver({ ...dns, upstreams: [upstream] }), undefined, upstream)
  }
})

test('eligible public presets never grant consent and resolver edits revoke it', () => {
  const url = 'https://remote.example/dns-query'
  const next = 'https://remote.example/other-query'
  const dns: DNSConfig = {
    listen: '127.0.0.1:5353', fallback: '', route: 'direct', upstreams: [url],
    bootstrap: { 'remote.example': '192.0.2.1' }, client_ip_upstream: url,
  }
  selectDNSResolver(dns, 0, url)
  editDNSResolver(dns, { bootstrap: { ...dns.bootstrap, 'other.example': '192.0.2.1' } })
  assert.equal(dns.client_ip_upstream, url)
  selectDNSResolver(dns, 0, next)
  assert.equal(eligibleDoHResolver(dns)?.url, next)
  assert.equal(dns.client_ip_upstream, undefined)
  selectDNSResolver(dns, 0, url)
  assert.equal(dns.client_ip_upstream, undefined)

  dns.client_ip_upstream = url
  editDNSResolver(dns, { route: 'connection' })
  editDNSResolver(dns, { route: 'direct' })
  assert.equal(dns.client_ip_upstream, undefined)
  dns.client_ip_upstream = url
  editDNSResolver(dns, { bootstrap: { 'remote.example': '192.0.2.2' } })
  assert.ok(eligibleDoHResolver(dns))
  assert.equal(dns.client_ip_upstream, undefined)
  dns.client_ip_upstream = url
  selectDNSResolver(dns, 1, next)
  assert.equal(dns.client_ip_upstream, undefined)

  editDNSResolver(dns, { upstreams: [] })
  const publicPreset = 'https://dns.google/dns-query'
  selectDNSResolver(dns, 0, publicPreset, '8.8.8.8')
  assert.deepEqual(eligibleDoHResolver(dns), { url: publicPreset, address: '8.8.8.8' })
  assert.equal(dns.client_ip_upstream, undefined)
})

test('DNS tunnel choices omit direct interfaces and tunnels that fall back to one', () => {
  const bound: Connection = { id: 'lan', name: 'LAN', type: 'singbox', outbound: { type: 'direct', bind_interface: 'eth0' } }
  const tunnel: Connection = { id: 'wg', name: 'WG', type: 'singbox', endpoint: { type: 'wireguard' } }
  const choices = [{ value: 'lan', label: 'LAN' }, { value: 'wg', label: 'WG' }]
  assert.deepEqual(dnsTunnelChoices(choices, [bound, tunnel]), [choices[1]])
  assert.deepEqual(dnsTunnelChoices(choices.slice(0, 1), [bound]), [])
  assert.deepEqual(dnsTunnelChoices(choices, [bound, { ...tunnel, fallback: bound.id }]), [])
})

test('DNS tunnel choices reject unsupported raw types but leave the Direct failure policy selectable', () => {
  const selector: Connection = { id: 'selector', name: 'Selector', type: 'singbox', outbound: { type: 'selector', outbounds: ['direct'] } }
  const unsupportedEndpoint: Connection = { id: 'endpoint', name: 'Endpoint', type: 'singbox', outbound: { type: 'socks' }, endpoint: { type: 'tailscale' } }
  const tunnel: Connection = { id: 'wg', name: 'WG', type: 'singbox', endpoint: { type: 'wireguard' }, fallback: 'direct' }
  const connections = [selector, unsupportedEndpoint, tunnel]
  const choices = connections.map(connection => ({ value: connection.id }))
  assert.deepEqual(dnsTunnelChoices(choices, connections), [{ value: 'wg' }])
  assert.deepEqual(dnsTunnelChoices(choices, [selector, unsupportedEndpoint, { ...tunnel, fallback: selector.id }]), [])
})

test('strict DNS defaults skip Direct fallbacks without removing them from the manual picker', () => {
  const viaDirect: Connection = { id: 'reserve', name: 'Reserve', type: 'wireguard', fallback: 'direct' }
  const strict: Connection = { id: 'strict', name: 'Strict', type: 'wireguard' }
  const choices = [viaDirect, strict].map(connection => ({ value: connection.id }))
  assert.deepEqual(dnsTunnelChoices(choices, [viaDirect, strict], 'strict'), [{ value: 'strict' }])
  assert.deepEqual(dnsTunnelChoices(choices.slice(0, 1), [viaDirect], 'strict'), [])
  assert.deepEqual(dnsTunnelChoices(choices, [viaDirect, strict]), choices)
})

test('verified interface-bound profiles carry DNS while unverified ones fail closed', () => {
  const bound: Connection = {
    id: 'router-wg', name: 'Router WG', type: 'singbox',
    outbound: { type: 'direct', bind_interface: 'wg0' },
  }
  const choices = [{ value: bound.id }]
  const verified = new Set(['wg0'])
  assert.deepEqual(dnsTunnelChoices(choices, [bound]), [])
  assert.match(dnsTunnelError([bound], bound.id, 'direct') ?? '', /interface "wg0" is not a verified outbound VPN/)
  assert.deepEqual(dnsTunnelChoices(choices, [bound], 'direct', [], verified), choices)
  assert.deepEqual(dnsTunnelChoices(choices, [bound], 'strict', [], verified), choices)

  // Only the exact canonical outbound may claim an interface; extra keys,
  // other raw types, and carrier-ineligible connections use the raw-type rule.
  for (const outbound of [
    { type: 'direct', bind_interface: 'wg0', routing_mark: 7 },
    { type: 'shadowtls', bind_interface: 'wg0' },
    { type: 'direct', bind_interface: 'nwg0' },
  ]) {
    assert.deepEqual(dnsTunnelChoices(choices, [{ ...bound, outbound }], 'direct', [], verified), [], JSON.stringify(outbound))
  }
  for (const ineligible of [
    { detour: 'carrier' },
    { subscription: 'feed' },
    { outbound: { type: 'direct', bind_interface: 'wg12345678901234' } },
    { outbound: { type: 'direct', bind_interface: '\u044f'.repeat(8) } },
    { outbound: { type: 'direct', bind_interface: 'wg0\0wg1' } },
  ]) {
    const devices = new Set([...verified, String(ineligible.outbound?.bind_interface ?? '')])
    assert.deepEqual(dnsTunnelChoices(choices, [{ ...bound, ...ineligible }], 'direct', [], devices), [], JSON.stringify(ineligible))
  }
  const longest = 'wg1234567890123'
  assert.deepEqual(dnsTunnelChoices(choices, [{ ...bound, outbound: { type: 'direct', bind_interface: longest } }],
    'direct', [], new Set([longest])), choices)

  // Verification applies to enabled members, including an unused fallback.
  const server: Connection = {
    id: 'router-server', name: 'Router server', type: 'singbox',
    outbound: { type: 'direct', bind_interface: 'nwg0' },
  }
  const primary = { ...bound, fallback: server.id }
  assert.deepEqual(dnsTunnelChoices(choices, [primary, server], 'direct', [], verified), [])
  const disabled = { ...server, disabled: true }
  assert.deepEqual(dnsTunnelChoices(choices, [primary, disabled], 'direct', [], verified), choices)
  assert.match(dnsTunnelError([primary, disabled], primary.id, 'direct', [], verified,
    { interface: 'br0', wan: 'nwg0' }) ?? '', /configured as LAN or WAN/)
  assert.match(dnsTunnelError([primary, { ...disabled, outbound: { type: 'direct' } }],
    primary.id, 'direct', [], verified) ?? '', /raw type "direct"/)
})

test('DNS VPN eligibility excludes the draft LAN, WAN, and additional ingress', () => {
  const devices: RouterInterface[] = [
    { name: 'wg0', up: true, dns_vpn: true },
    { name: 'wg1', up: true, dns_vpn: false },
    { name: 'nwg0', up: true, role: 'vpn-server' },
    { name: 'br0', up: true, dns_vpn: true },
    { name: 'eth3', up: true, dns_vpn: true },
    { name: 'br-guest', up: true, dns_vpn: true },
  ]
  assert.deepEqual([...dnsVPNInterfaces(devices, {
    interface: 'br0', wan: 'eth3', additional_interfaces: ['br-guest'],
  })], ['wg0'])
  assert.deepEqual([...dnsVPNInterfaces(devices)], ['wg0', 'eth3', 'br-guest'])
  assert.deepEqual([...dnsVPNInterfaces(devices, { interface: '', wan: '' })], ['wg0', 'eth3', 'br-guest'])
})
