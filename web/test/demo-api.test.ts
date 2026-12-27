import assert from 'node:assert/strict'
import { resolveObjectURL } from 'node:buffer'
import { test } from 'node:test'
import { api, setUnauthorizedHandler } from '../src/demo/api.ts'
import release from '../src/demo/release.json' with { type: 'json' }
import { createDemoUpdates, demoRevision, demoVersion } from '../src/demo/updates.ts'
import { manualConnection } from '../src/domain/connectionDraft.ts'
import { dnsUDPProfileEndpoint, setDNSUDPOptIn } from '../src/domain/dnsSettings.ts'
import { ndmsSelectable } from '../src/domain/ndmsPolicy.ts'
import { routerInterfaceName } from '../src/domain/routerInterface.ts'
import { snapshotBundledPreset, stageBundledPreset } from '../src/domain/presetDraft.ts'
import type { Config, Connection } from '../src/types.ts'
import { isRemoteQUICCancel } from '../src/domain/journal.ts'

test('demo status exposes its synthetic router timezone', async () => {
  const status = await api.status()
  assert.equal(status.router_timezone, 'UTC')
  assert.equal(status.router_utc_offset_minutes, 0)
})

test('demo accepts loopback redirect and rejects loopback TPROXY', async () => {
  const draft = structuredClone(await api.config())
  draft.lan.interface = 'lo'
  draft.intercept.mode = 'redirect'
  assert.equal((await api.validateConfig(draft)).ok, true)
  draft.intercept.mode = 'tproxy'
  await assert.rejects(api.validateConfig(draft), /lan\.interface:.*intercept\.mode tproxy/)
})

test('demo validates and applies Direct sources for each family without changing routing policy', async () => {
  const saved = await api.config()
  const draft = structuredClone(saved)
  const network = draft.networks![0]!
  const client = draft.clients![0]!
  const options = await api.directSources()
  const ipv4 = options.find(source => !source.address.includes(':'))!
  const ipv6 = options.find(source => source.address.includes(':'))!
  assert.ok(ipv4.interface && ipv6.interface)
  network.direct_source_ipv4 = ipv4.address
  network.direct_source_ipv6 = ipv6.address
  client.direct_source_ipv4 = 'system'
  client.direct_source_ipv6 = ''
  assert.equal((await api.validateConfig(draft)).ok, true)
  client.direct_source_ipv6 = ipv4.address
  await assert.rejects(api.saveConfig(draft), /clients\[0\]\.direct_source_ipv6/)
  client.direct_source_ipv6 = ''
  network.direct_source_ipv4 = '192.0.2.222'
  await assert.rejects(api.saveConfig(draft), /networks\[0\]\.direct_source_ipv4/)
  assert.deepEqual(await api.config(), saved)
  network.direct_source_ipv4 = ipv4.address
  try {
    const applied = await api.saveConfig(draft)
    assert.deepEqual(applied.networks![0], network)
    assert.deepEqual(applied.clients![0], { ...saved.clients![0], direct_source_ipv4: 'system' })

    // Both configured addresses and explicit system resets are private in support exports.
    client.direct_source_ipv6 = ipv6.address
    await api.saveConfig(draft)
    const backup = await readConfigExport()
    assert.equal(backup.networks[0].direct_source_ipv4, ipv4.address)
    assert.equal(backup.networks[0].direct_source_ipv6, ipv6.address)
    assert.equal(backup.clients[0].direct_source_ipv4, 'system')
    assert.equal(backup.clients[0].direct_source_ipv6, ipv6.address)
    const support = await readConfigExport(true)
    for (const row of [support.networks[0], support.clients[0]]) {
      assert.equal(Object.hasOwn(row, 'direct_source_ipv4'), false)
      assert.equal(Object.hasOwn(row, 'direct_source_ipv6'), false)
    }
    assert.deepEqual(await readConfigExport(), backup)
  } finally {
    await api.saveConfig(saved)
  }
})

test('FakeIP is opt-in by group and demo Apply requires a single ordinary TPROXY LAN for active names', async () => {
  const saved = await api.config()
  assert.ok(saved.groups?.every(group => !group.fake_ip))
  const legacy = { ...saved, dns: { ...saved.dns, fake_ip: true } }
  await assert.rejects(api.validateConfig(legacy), /dns\.fake_ip/)
  const draft = structuredClone(saved)
  const group = draft.groups![0]!
  group.fake_ip = true
  group.entries = ['work.example.com', '192.0.2.0/24']
  draft.intercept.mode = 'redirect'
  await assert.rejects(api.saveConfig(draft), /fake_ip/)
  delete group.fake_ip
  assert.equal((await api.validateConfig(draft)).ok, true)
  group.fake_ip = true
  group.disabled = true
  assert.equal((await api.validateConfig(draft)).ok, true)
  delete group.disabled
  group.disabled_entries = ['WORK.EXAMPLE.COM.']
  assert.equal((await api.validateConfig(draft)).ok, true)
  delete group.disabled_entries
  group.entries = ['192.0.2.0/24']
  assert.equal((await api.validateConfig(draft)).ok, true)
  group.entries.unshift('work.example.com')
  draft.intercept.mode = 'tproxy'
  draft.lan.additional_interfaces = ['br-guest']
  await assert.rejects(api.saveConfig(draft), /fake_ip/)
  delete draft.lan.additional_interfaces
  draft.openwrt_scope = {
    ingress: draft.lan.interface, group: 'Work', dns_listen: '192.0.2.1:15354',
    dns_upstream: 'udp://192.0.2.53', tcp_port: 18082, reply_mark: 12,
  }
  await assert.rejects(api.saveConfig(draft), /fake_ip/)
  delete draft.openwrt_scope
  draft.dns.listen = '127.0.0.1:5354'
  await assert.rejects(api.saveConfig(draft), /fake_ip/)
  draft.dns.listen = saved.dns.listen
  assert.deepEqual(await api.config(), saved)

  try {
    await api.saveConfig(draft)
    const applied = await api.config()
    assert.equal(applied.groups![0]!.fake_ip, true)
    assert.ok(!Object.hasOwn(applied.dns, 'fake_ip'))
  } finally {
    await api.saveConfig(saved)
  }
})

test('demo rejects active FakeIP patterns and unsupported group types', async () => {
  const draft = await api.config()
  draft.intercept.mode = 'tproxy'
  const group = draft.groups![0]!
  group.fake_ip = true
  group.entries = ['work.example.com']
  for (const patch of [
    { target: 'block' },
    { preset: { id: 'sample-work', version: 'test', base: group.entries, auto_update: false } },
    { countries: ['US'] },
    { categories: ['GOOGLE'] },
    { native_rule_sets: ['sample'] },
    { entries: [], udp_ports: ['3478'] },
  ]) {
    await assert.rejects(api.validateConfig({ ...draft, groups: [{ ...group, ...patch }] }), /fake_ip/)
  }
  for (const [raw, disabled] of [
    [' *.pattern.example # comment', 'PATTERN.EXAMPLE.'],
    ['.pattern.example', 'PATTERN.EXAMPLE.'],
    ['-invalid.example', '-invalid.example'],
  ] as const) {
    group.entries.push(raw)
    await assert.rejects(api.validateConfig(draft), /fake_ip/)
    group.disabled_entries = [disabled]
    assert.equal((await api.validateConfig(draft)).ok, true)
    group.entries.pop()
    delete group.disabled_entries
  }
})

test('the system journal hides only exact remote QUIC cancellations before pagination', async () => {
  const cancel = 'connection: connection upload closed: stream 276 canceled by remote with error code 0'
  const entry = { id: 1, time: '2026-01-01T00:00:00Z', level: 'ERROR', source: 'sing-box', message: cancel }
  assert.equal(isRemoteQUICCancel(entry), true)
  assert.equal(isRemoteQUICCancel({ ...entry, message: cancel.replace('upload', 'download') }), true)
  assert.equal(isRemoteQUICCancel({ ...entry, message: cancel.replace('remote', 'local') }), false)
  assert.equal(isRemoteQUICCancel({ ...entry, message: cancel.replace(/0$/, '1') }), false)
  assert.equal(isRemoteQUICCancel({ ...entry, message: `${cancel}\n` }), false)
  assert.equal(isRemoteQUICCancel({ ...entry, source: 'keenproxy' }), false)
  const filtered = await api.journal('system', { hide_quic_cancel: '1', level: 'ERROR', limit: 1 })
  assert.deepEqual(filtered.entries.map(e => e.message), ['connection: connection upload closed: i/o timeout'])
  assert.equal(filtered.has_more, false)
  const all = await api.journal('system', { level: 'ERROR' })
  assert.ok(all.entries.some(e => e.message === cancel && e.level === 'ERROR'))
})

async function readConfigExport(redacted = false) {
  const url = api.configExportURL(redacted)
  try {
    const blob = resolveObjectURL(url)!
    const contents = await blob.text()
    if (!redacted) return JSON.parse(contents)
    const heading = '# SUPPORT ONLY — secrets removed; not a restorable backup\n'
    assert.equal(blob.type, 'application/yaml')
    assert.ok(contents.startsWith(heading))
    return JSON.parse(contents.slice(heading.length))
  } finally {
    URL.revokeObjectURL(url)
  }
}

test('demo keeps a User-Agent per subscription, omits reset values, and hides overrides in support exports', async (t) => {
  const before = await api.config()
  t.after(() => api.saveConfig(before))
  const draft = structuredClone(before)
  draft.subscriptions![0]!.user_agent = '  ProviderApp/1.0  '
  draft.subscriptions!.push(
    { id: 'two', name: 'Two', url: 'https://two.example/feed', mode: 'auto', auto_update: true, user_agent: '   ' },
  )
  const saved = await api.saveConfig(draft)
  assert.equal(saved.subscriptions![0]!.user_agent, 'ProviderApp/1.0')
  assert.equal(Object.hasOwn(saved.subscriptions![1]!, 'user_agent'), false)
  assert.equal((await readConfigExport()).subscriptions[0].user_agent, 'ProviderApp/1.0')
  assert.equal(Object.hasOwn((await readConfigExport(true)).subscriptions[0], 'user_agent'), false)
  draft.subscriptions[0]!.user_agent = 'App\r\nInjected'
  await assert.rejects(api.saveConfig(draft), /user_agent.*control characters/)
  assert.deepEqual((await api.config()).subscriptions, saved.subscriptions)
  const maxBytes = '\u00e9'.repeat(256)
  draft.subscriptions[0]!.user_agent = ` ${maxBytes} `
  assert.equal((await api.saveConfig(draft)).subscriptions![0]!.user_agent, maxBytes)
  draft.subscriptions[0]!.user_agent = `${maxBytes}a`
  await assert.rejects(api.saveConfig(draft), /user_agent.*512 bytes/)
  assert.equal((await api.config()).subscriptions![0]!.user_agent, maxBytes)
  delete draft.subscriptions[0]!.user_agent
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).subscriptions![0]!, 'user_agent'), false)
})

test('demo API drives the UI without HTTP or EventSource operations', async () => {
  const original = globalThis.fetch
  globalThis.fetch = async () => { throw new Error('Unexpected network request') }
  try {
    setUnauthorizedHandler(() => assert.fail('Demo must not request login'))
    assert.equal((await api.session()).authed, true)
    assert.equal((await api.login('synthetic')).ok, true)
    assert.equal((await api.logout()).ok, true)
    assert.equal((await api.catalog()).presets[0]!.id, 'sample-work')
    assert.equal((await api.features()).demo, true)
    assert.equal((await api.refreshFilters()).demo, true)
    assert.equal((await api.updates()).demo, true)
    const config = await api.config()
    assert.equal((await api.checkDNS(config)).demo, true)
    assert.equal((await api.validateConfig(config)).ok, true)
    const devices = await api.devices()
    assert.equal(devices.length, 5)
    const status = await api.status()
    assert.equal(status.online_devices, devices.length)
    assert.equal(status.connections, 5)
    assert.equal(status.build?.version, demoVersion())
    assert.equal(status.build?.version, (await api.updates()).current)
    assert.equal(status.build?.revision, demoRevision(status.build?.version ?? ''))
    assert.doesNotMatch(status.build?.revision ?? '', /^[a-f0-9]{7}$/)
    await assert.rejects(api.importAmnezia('vpn://secret'), /amnezia_demo_unavailable/)
    assert.ok((await api.stats()).outbounds!.length)
    assert.equal((await api.hosts('fi', 'nonexistent')).total, 0)
    assert.equal((await api.hosts('fi', 'video', 1)).hosts.length, 1)
    assert.equal((await api.hosts('unknown')).total, 0)
    assert.equal((await api.diagnosticCheck('fi')).demo, true)
    assert.deepEqual(await api.tproxyReadiness(), { state: 'ready' })
    await assert.rejects(api.retryTProxy(), /router only/)
    assert.equal((await api.domains()).demo, true)
    assert.equal((await api.resolveDomains(['example.com'])).records.length, 1)
    assert.ok((await api.journal('routes', {})).entries.length > 1)
    const stream = api.journalStream('routes')
    assert.equal(stream.onmessage, null)
    stream.close()
    const snapshot = snapshotBundledPreset(config, 'sample-work')
    const pending = api.previewPreset(config, 'sample-work', 'nl')
    config.local_presets = [{ id: 'custom-pending', name: 'Added while previewing', entries: ['new.test'] }]
    const result = await pending
    const plan = { snapshot, result }
    assert.equal(stageBundledPreset(plan, config, false), undefined)
    assert.equal(config.local_presets[0]!.entries[0], 'new.test')
    delete config.local_presets
    assert.equal(stageBundledPreset(plan, config, true), undefined)
    assert.equal(stageBundledPreset(plan, structuredClone(config), false), undefined)
    const staged = stageBundledPreset(plan, config, false)
    assert.ok(staged)
    await api.saveConfig(staged)
    assert.deepEqual(await api.previousConfig(), config)
    assert.equal((await api.config()).groups!.length, config.groups!.length + 1)
    await api.saveConfig(config)
    await assert.rejects(api.importYAML('synthetic'), /browser demo/)
    const link = await api.parseLink('vless://example@vpn.example.com:8443?security=tls#Example')
    assert.equal(link.server, 'vpn.example.com')
    assert.equal(link.name, 'Example')
    assert.equal(link.protocol, 'vless')
    assert.equal(link.type, 'link')
    assert.equal(link.port, 8443)
    assert.equal(link.tls, true)
    const trustTunnel = await api.parseLink('tt://?EXPORTED_TLV')
    assert.equal(trustTunnel.type, 'link')
    assert.equal(trustTunnel.protocol, 'trusttunnel')
    assert.equal(trustTunnel.tls, true)
    assert.equal((await api.parseLink('vless://example@vpn.example.com:443?security=none')).tls, false)
    assert.equal((await api.parseLink('vless://vpn.example.com')).name, 'Demo connection')
    assert.equal((await api.parseLink('vless://vpn.example.com')).port, 443)
    for (const url of [api.configExportURL(), api.configExportURL(true), api.journalExportURL('system', '')]) {
      assert.ok(url.startsWith('blob:'))
      URL.revokeObjectURL(url)
    }
  } finally { globalThis.fetch = original }
})

test('demo validates then applies an interface profile without altering raw profiles', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request') })
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const devices = await api.interfaces()
  assert.equal(devices.find(device => device.name === original.lan.interface)?.ingress, 'unknown')
  assert.ok(devices.filter(device => device.name !== original.lan.interface).every(device => device.ingress === 'unselected'))
  assert.deepEqual(devices.map(({ ingress, ingress_reason, discovery_warning, ...device }) => device), [
    { name: 'br0', label: 'LAN', up: true, kind: 'bridge', role: 'lan', ipv4_subnets: ['192.168.7.0/24'] },
    { name: 'br-guest', label: 'Guest', up: true, kind: 'bridge', role: 'lan', ipv4_subnets: ['192.168.50.0/24'] },
    { name: 'eth3', label: 'Internet', up: true, kind: 'ether', role: 'wan', ipv4_subnets: ['198.51.100.0/24'] },
    { name: 'nwg0', label: 'Home WireGuard', up: true, kind: 'wireguard', role: 'vpn-server', ipv4_subnets: ['10.20.0.0/24'] },
    { name: 'wg0', up: false, kind: 'wireguard', role: 'vpn-candidate', dns_vpn: true },
  ])
  const labeled = devices.find(device => device.name === 'nwg0')!
  assert.equal(routerInterfaceName(labeled), 'Home WireGuard')
  const candidate = devices.find(device => device.name === 'wg0')!
  assert.equal(routerInterfaceName(candidate), 'wg0')

  const draft = structuredClone(original)
  const connection = manualConnection({
    protocol: 'router-interface', id: 'router-wg', name: routerInterfaceName(candidate), routerDevice: candidate.name,
  })
  const raw = {
    id: 'raw-options', name: 'Raw direct', type: 'singbox' as const,
    outbound: { type: 'direct', bind_interface: original.lan.wan, routing_mark: 7 },
  }
  draft.connections = [...(draft.connections ?? []), raw, connection]
  assert.equal((await api.validateConfig(draft)).ok, true)
  assert.deepEqual(await api.config(), original)
  await api.saveConfig(draft)
  assert.deepEqual((await api.config()).connections, draft.connections)
  assert.equal((await api.diagnosticCheck(connection.id)).demo, true)
})

test('demo DNS routing admits only the verified interface-bound VPN fixture', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request') })
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const bound = (id: string, device: string): Connection => ({
    id, name: id, type: 'singbox', outbound: { type: 'direct', bind_interface: device },
  })
  const tunnel = bound('router-wg', 'wg0')
  draft.connections = [...(draft.connections ?? []), tunnel, bound('router-server', 'nwg0')]
  draft.dns.route = 'connection'
  draft.dns.connection = tunnel.id
  draft.dns.failure = 'strict'
  draft.dns.upstreams = ['https://Draft-Resolver.example/dns-query']
  draft.dns.bootstrap = { 'Draft-Resolver.example': '192.0.2.53' }
  assert.equal((await api.validateConfig(draft)).ok, true)
  await api.saveConfig(draft)
  assert.equal((await api.checkDNS(draft)).route, `simulated: ${tunnel.id}`)

  draft.lan.additional_interfaces = ['wg0']
  draft.dns.listen = '0.0.0.0:53'
  await assert.rejects(api.validateConfig(draft), /interface "wg0" is configured as LAN or WAN/)
  draft.lan.additional_interfaces = []

  draft.dns.connection = 'router-server'
  await assert.rejects(api.validateConfig(draft), /interface "nwg0" is not a verified outbound VPN/)

  draft.dns.connection = tunnel.id
  draft.connections![draft.connections!.length - 2] = { ...tunnel, fallback: 'router-server' }
  await assert.rejects(api.validateConfig(draft), /interface "nwg0" is not a verified outbound VPN/)
})

test('demo validates, applies and exports additional ingress interfaces in order', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const names = ['wg0', 'offline._lan-2', 'eth0+aux']
  draft.lan.additional_interfaces = names
  assert.equal((await api.validateConfig(draft)).ok, true)
  draft.dns.listen = '127.0.0.1:5353'
  await assert.rejects(api.validateConfig(draft), /dns\.listen:.*IPv4 wildcard/)
  for (const listen of [':5353', '[::]:5353', '[::ffff:0.0.0.0]:5353', '0.0.0.0:65536', '0.0.0.0:5353\n']) {
    draft.dns.listen = listen
    await assert.rejects(api.validateConfig(draft), /dns\.listen/, listen)
  }
  draft.dns.listen = '0.0.0.0:5353'
  for (const name of ['', '.', '..', '-br1', 'br+', 'br0 br1', 'br0\n', 'br/1', '\u0431\u04401', 'br*', 'br?', 'br[1]', 'abcdefghijklmnop']) {
    draft.lan.additional_interfaces = [...names, name]
    await assert.rejects(api.validateConfig(draft), /lan\.additional_interfaces\[3\]: expected one interface name/, name)
  }
  for (const name of ['lo', draft.lan.wan, draft.lan.interface, names[0]!]) {
    draft.lan.additional_interfaces = [...names, name]
    await assert.rejects(api.saveConfig(draft), /lan\.additional_interfaces\[3\]: (cannot use|duplicate)/, name)
  }
  assert.deepEqual(await api.config(), original)
  draft.lan.interface = 'lo'
  await assert.rejects(api.validateConfig(draft), /lan\.interface: cannot use loopback/)
  draft.lan.interface = original.lan.interface

  draft.lan.additional_interfaces = names
  assert.equal((await api.validateConfig(draft)).ok, true)
  assert.equal((await api.status()).dns, original.dns.listen)
  assert.deepEqual((await api.saveConfig(draft)).lan, draft.lan)
  assert.equal((await api.status()).dns, draft.dns.listen)
  assert.deepEqual(await api.previousConfig(), original)
  assert.deepEqual((await readConfigExport()).lan, draft.lan)
  assert.deepEqual((await readConfigExport(true)).lan, {
    interface: 'interface:1', wan: 'interface:2', additional_interfaces: ['interface:3', 'interface:4', 'interface:5'],
  })
  assert.deepEqual((await api.config()).lan, draft.lan)

  draft.lan.wan = ''
  await api.saveConfig(draft)
  assert.deepEqual((await readConfigExport(true)).lan, {
    interface: 'interface:1', wan: '', additional_interfaces: ['interface:2', 'interface:3', 'interface:4'],
  })

  draft.lan.additional_interfaces = []
  draft.dns.listen = original.dns.listen
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).lan, 'additional_interfaces'), false)
  assert.deepEqual((await api.previousConfig()).lan.additional_interfaces, names)
})

test('demo round-trips multiple manual WANs and distinguishes saved requests from runtime ingress', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  draft.lan.wan = ''
  draft.lan.additional_wans = ['wg0', 'future-wan0', 'future-wan-alternative-name']
  draft.lan.additional_interfaces = ['future-lan0']
  await api.validateConfig(draft)
  assert.equal((await api.interfaces()).some(row => row.name === 'future-wan0'), false)
  assert.deepEqual((await api.saveConfig(draft)).lan, draft.lan)
  const rows = new Map((await api.interfaces()).map(row => [row.name, row]))
  assert.equal(rows.get('wg0')?.dns_vpn, undefined)
  assert.equal(rows.get('wg0')?.role, 'wan')
  assert.equal(rows.get('wg0')?.discovery_warning, 'configured WAN interface')
  assert.equal(rows.get('wg0')?.ingress_reason, 'Not configured for interception.')
  assert.equal(rows.get('future-wan0')?.ingress, 'unselected')
  assert.equal(rows.get('future-wan0')?.missing, true)
  assert.equal(rows.get('future-lan0')?.ingress, 'unknown')
  assert.equal(rows.get('future-lan0')?.missing, true)
  assert.deepEqual((await readConfigExport(true)).lan.additional_wans, ['interface:3', 'interface:4', 'interface:5'])
  for (const name of ['', 'lo', 'wg0', 'future-lan0', 'x'.repeat(128)]) {
    draft.lan.additional_wans = ['wg0', name]
    await assert.rejects(api.validateConfig(draft), /lan\.(additional_wans|additional_interfaces)/, name)
  }
  draft.lan.additional_wans = []
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).lan, 'additional_wans'), false)
  for (const wan of ['lo', 'external link!']) {
    draft.lan.wan = wan
    assert.equal((await api.saveConfig(draft)).lan.wan, wan)
  }
})

test('demo backup and support omit LAN confirmation evidence and retain strict ingress', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  const name = 'private-lan'
  const evidence = 'a'.repeat(64)
  draft.lan.additional_interfaces = [name]
  draft.lan.confirmed_lans = { [name]: evidence }
  draft.lan.strict_ingress = true
  await api.saveConfig(draft)
  assert.deepEqual((await api.config()).lan.confirmed_lans, { [name]: evidence })
  for (const redacted of [false, true]) {
    const exported = await readConfigExport(redacted)
    assert.equal(exported.lan.confirmed_lans, undefined)
    assert.equal(exported.lan.strict_ingress, true)
    assert.doesNotMatch(JSON.stringify(exported), new RegExp(evidence))
    if (redacted) assert.doesNotMatch(JSON.stringify(exported), /private-lan/)
  }
})

test('demo rejects incomplete bypass rules even when disabled and saves valid LAN scopes', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  draft.lan.interface = ''
  draft.lan.additional_interfaces = ['br-guest']
  const rule = {
    name: 'Example bypass', enabled: false, interface: 'br0',
    sources: ['192.0.2.0/28'], destinations: ['198.51.100.27'], protocols: ['udp', 'tcp'],
  } satisfies NonNullable<Config['interception_bypass']>[number]
  for (const [field, value] of [
    ['name', ' \t'], ['name', undefined],
    ['enabled', 'false'],
    ['sources', []], ['sources', ['192.0.2.1', ' ']],
    ['destinations', []], ['destinations', ['\t']],
    ['protocols', []], ['protocols', ['TCP']], ['protocols', ['tcp', 'tcp']],
    ['interface', 'br-missing'], ['interface', ' '],
  ] as const) {
    draft.interception_bypass = [{ ...rule, [field]: value }]
    await assert.rejects(api.saveConfig(draft), new RegExp(`interception_bypass\\[0\\]\\.${field}:`), `${field}: ${JSON.stringify(value)}`)
    assert.deepEqual(await api.config(), original)
  }
  const rules = [rule, { ...rule, enabled: true, interface: 'br-guest' }, { ...rule, interface: '' }]
  draft.interception_bypass = rules
  const applied = await api.saveConfig(draft)
  assert.equal(applied.lan.interface, 'br0')
  assert.deepEqual(applied.interception_bypass, rules)
  assert.deepEqual((await api.config()).interception_bypass, rules)
})

test('demo omits bypass rules from support YAML without changing the full backup', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  const iface = 'br-private'
  const name = 'Private bypass'
  const source = '192.0.2.0/28'
  const destination = '198.51.100.27'
  draft.lan.additional_interfaces = [iface]
  draft.interception_bypass = [{ name, enabled: true, interface: iface, sources: [source], destinations: [destination], protocols: ['tcp'] }]
  const applied = await api.saveConfig(draft)
  const backup = await readConfigExport()
  assert.deepEqual(backup.interception_bypass, draft.interception_bypass)
  const support = await readConfigExport(true)
  assert.equal(Object.hasOwn(support, 'interception_bypass'), false)
  for (const privateValue of [iface, name, source, destination]) {
    assert.ok(!JSON.stringify(support).includes(privateValue), `support export leaked ${privateValue}`)
  }
  assert.deepEqual(await readConfigExport(), backup)
  assert.deepEqual(await api.config(), applied)
})

test('demo validates IPv4 LAN sources without restricting IPv6 destinations or upstreams', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  draft.networks = [{ name: 'Home', cidr: '192.168.7.10/24', mode: 'split' }]
  draft.clients = [
    { name: 'Static device', mac: '02:00:00:00:00:10', ip: '192.168.7.10' },
    { name: 'Discovered device', mac: '02:00:00:00:00:11' },
  ]
  draft.groups = [{ name: 'IPv6 destination', target: 'direct', entries: ['2001:db8::/32'] }]
  draft.dns.upstreams = ['2001:db8::53']
  for (const cidr of ['2001:db8::/32', 'fe80::%eth0/64', '::ffff:192.168.7.0/120',
    '', '192.168.7.0', '192.168.7.0/33', '192.168.7.0/024', '192.168.7.0/+24', '192.168.7.0/-0']) {
    const invalid = { ...draft, networks: [{ ...draft.networks[0], cidr }] }
    const error = /networks\[0\]\.cidr: expected an IPv4 CIDR/
    await assert.rejects(api.validateConfig(invalid), error, cidr)
    await assert.rejects(api.saveConfig(invalid), error, cidr)
  }
  for (const ip of ['2001:db8::1', 'fe80::1%eth0', '::ffff:192.168.7.10',
    '192.168.7.10/32', '192.168.7.010', '192.168.7.10 ']) {
    const invalid = { ...draft, clients: [{ ...draft.clients[0], ip }] }
    const error = /clients\[0\]\.ip: expected an IPv4 address/
    await assert.rejects(api.validateConfig(invalid), error, ip)
    await assert.rejects(api.saveConfig(invalid), error, ip)
  }
  assert.deepEqual(await api.config(), original)
  assert.deepEqual(await api.validateConfig(draft), { ok: true })
  const saved = await api.saveConfig(draft)
  assert.deepEqual(saved.networks, draft.networks)
  assert.deepEqual(saved.clients, draft.clients)
})

test('demo rejects conflicting pinned Direct sources and applies equivalent sources', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  draft.networks = [
    { name: 'First match', cidr: '192.168.7.0/24', mode: 'split', direct_source_ipv4: '192.168.7.1' },
    { name: 'Later match', cidr: '192.168.7.0/24', mode: 'split', direct_source_ipv4: '198.51.100.78' },
  ]
  draft.clients = [
    { name: 'First', mac: '02:00:00:00:00:21', ip: '192.168.7.21', direct_source_ipv6: '2001:0db8:0:0::90' },
    { name: 'Second', mac: '02:00:00:00:00:22', ip: '192.168.7.21', direct_source_ipv6: '2001:db8::90' },
  ]
  assert.equal((await api.validateConfig(draft)).ok, true)
  const applied = await api.saveConfig(draft)
  assert.equal(applied.clients![1]!.direct_source_ipv6, '2001:db8::90')

  draft.clients[1]!.direct_source_ipv4 = '198.51.100.78'
  await assert.rejects(api.validateConfig(draft), /clients\[1\]\.ip: shares a pinned IPv4/)
  await assert.rejects(api.saveConfig(draft), /clients\[1\]\.ip: shares a pinned IPv4/)
  assert.deepEqual(await api.config(), applied)

  draft.clients[0]!.direct_source_ipv6 = 'system'
  draft.clients[1]!.direct_source_ipv6 = ''
  delete draft.clients[1]!.direct_source_ipv4
  assert.equal((await api.validateConfig(draft)).ok, true)
  assert.equal((await api.saveConfig(draft)).clients![0]!.direct_source_ipv6, 'system')
  assert.equal((await api.config()).clients![1]!.direct_source_ipv6, undefined)
})

test('demo DNS Check previews draft DNS but only uses applied connection profiles', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request') })
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  draft.dns.upstreams = ['https://Draft-Resolver.example/dns-query']
  draft.dns.route = 'connection'
  draft.dns.connection = 'fi'
  draft.dns.failure = 'strict'
  const local = { ...draft, dns: { ...draft.dns, route: 'direct' as const, connection: undefined, failure: undefined, upstreams: ['udp://[fe80::53%25br0]:53'] } }
  assert.equal((await api.checkDNS(local)).route, 'simulated: direct')
  local.dns.upstreams = ['udp://[fe80::53%25br%ZZ]:53']
  await assert.rejects(api.checkDNS(local), /expected a DNS server address/)
  await assert.rejects(api.checkDNS(draft), /dns\.bootstrap: IP required for Draft-Resolver\.example/)
  draft.dns.bootstrap = { 'Draft-Resolver.example': '192.0.2.53' }
  draft.dns.upstreams = ['192.0.2.53']
  await assert.rejects(api.checkDNS(draft), /requires DoH or DoT/)
  draft.dns.upstreams = ['https://Draft-Resolver.example/dns-query']
  const wg = draft.connections!.find(connection => connection.id === 'fi')!.wireguard!
  const { endpoint, ...otherPeerFields } = wg.peer
  wg.peer = { ...otherPeerFields, endpoint }
  wg.mtu = 0
  assert.equal((await api.checkDNS(draft)).route, 'simulated: fi')
  assert.equal(wg.peer.allowed_ips, undefined)
  wg.peer.allowed_ips = []
  assert.equal((await api.checkDNS(draft)).route, 'simulated: fi')
  const internationalHost = 'dns.\u0440\u0444'
  draft.dns.upstreams = [`https://${internationalHost}/dns-query`]
  draft.dns.bootstrap = { [internationalHost]: '192.0.2.53' }
  assert.equal((await api.checkDNS(draft)).route, 'simulated: fi')

  const applyFirst = /^Error: Apply connection changes first$/
  draft.connections!.reverse()
  await assert.rejects(api.checkDNS(draft), applyFirst)
  draft.connections!.reverse()
  const otherTunnel = draft.connections!.find(connection => connection.id === 'de')!
  const savedLink = otherTunnel.link
  otherTunnel.link = otherTunnel.link!.replace('#DE', '#edited')
  await assert.rejects(api.checkDNS(draft), applyFirst)
  otherTunnel.link = savedLink
  for (const connection of draft.connections!) connection.disabled = true
  await assert.rejects(api.checkDNS(draft), applyFirst)
  draft.dns.route = 'direct'
  assert.equal((await api.checkDNS(draft)).route, 'simulated: direct')
  assert.deepEqual(await api.config(), original)

  await api.saveConfig({ ...draft, dns: original.dns })
  draft.dns.route = 'connection'
  assert.equal((await api.checkDNS(draft)).rcode, 2)
  draft.dns.failure = 'direct'
  assert.equal((await api.checkDNS(draft)).route, 'simulated: direct')
  assert.deepEqual((await api.config()).dns, original.dns)
})

test('demo validates client IP forwarding, keeps DNS Check read-only and redacts the opt-in URL', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request') })
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const url = 'https://Remote.example:8443/dns-query'
  const draft = { ...original, dns: {
    ...original.dns, route: 'direct' as const, upstreams: [url],
    bootstrap: { 'Remote.example': '192.0.2.53' }, client_ip_upstream: url,
  } }
  const error = /dns\.client_ip_upstream/
  for (const dns of [
    { ...draft.dns, route: '' as const },
    { ...draft.dns, upstreams: ['https://Remote.example:8443/other-query'] },
    { ...draft.dns, upstreams: [url, 'https://127.0.0.1/dns-query'] },
    { ...draft.dns, bootstrap: { 'remote.example': '192.0.2.53' } },
    { ...draft.dns, bootstrap: { 'Remote.example': '169.254.1.1' } },
  ]) {
    await assert.rejects(api.checkDNS({ ...draft, dns }), error)
    await assert.rejects(api.saveConfig({ ...draft, dns }), error)
  }
  assert.equal((await api.checkDNS(draft)).route, 'simulated: direct')
  assert.deepEqual(await api.config(), original)
  assert.equal((await api.saveConfig(draft)).dns.client_ip_upstream, url)
  assert.equal((await readConfigExport()).dns.client_ip_upstream, url)
  assert.equal(Object.hasOwn((await readConfigExport(true)).dns, 'client_ip_upstream'), false)
  draft.dns.client_ip_upstream = ''
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).dns, 'client_ip_upstream'), false)
})

test('demo detour validation, Apply and DNS checks reflect the typed hop and VLESS fallback', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const vless = draft.connections!.find(c => c.id === 'nl')!
  vless.detour = 'demo-awg'
  await assert.rejects(api.validateConfig(draft), /connection_detour_carrier/)
  await assert.rejects(api.saveConfig(draft), /connection_detour_carrier/)
  assert.deepEqual(await api.config(), original)

  const carrier: Connection = {
    id: 'demo-awg', name: 'Demo AWG', type: 'amneziawg', disabled: true, fallback: 'direct',
    amneziawg: [
      '[Interface]',
      'PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      'Address = 10.13.77.2/32',
      'Jc = 0',
      '[Peer]',
      'PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=',
      'Endpoint = 192.0.2.7:51820',
    ].join('\n'),
  }
  draft.connections!.push(carrier)
  const invalidLink = { ...vless, link: 'vless://192.0.2.44' }
  await assert.rejects(api.saveConfig({
    ...draft, connections: draft.connections!.map(connection => connection.id === vless.id ? invalidLink : connection),
  }), /connection_detour_source/)
  const outbound = { type: 'vless', server: '192.0.2.44', server_port: 443, uuid: '11111111-2222-3333-4444-555555555555' }
  const raw: Connection = { id: vless.id, name: vless.name, type: 'singbox' }
  const rawDraft = { ...draft, connections: draft.connections!.map(c => c.id === raw.id ? raw : c) }
  for (const extra of [
    { bind_interface: 'eth0' },
    { domain_resolver: 'wan-dns' },
    { tls: { enabled: true, ECH: { Enabled: true } } },
    { tls: { enabled: true, KERNEL_TX: false } },
    { tls: { enabled: true, engine: 'openssl' } },
  ]) {
    raw.detour = vless.detour
    raw.outbound = { ...outbound, ...extra }
    await assert.rejects(api.validateConfig(rawDraft), /connection_detour_config/)
    await assert.rejects(api.saveConfig(rawDraft), /connection_detour_config/)
    delete raw.detour
    await api.validateConfig(rawDraft)
  }
  raw.detour = vless.detour
  raw.outbound = { ...outbound, tls: { enabled: true, server_name: 'edge.example', ech: { enabled: false } } }
  await api.validateConfig(rawDraft)
  assert.deepEqual(await api.config(), original)

  draft.dns.route = 'connection'
  draft.dns.connection = vless.id
  draft.dns.failure = 'strict'
  delete vless.fallback
  const applied = await api.saveConfig(draft)
  assert.equal(applied.connections!.find(c => c.id === 'nl')!.detour, 'demo-awg')
  assert.equal(applied.connections!.find(c => c.id === 'demo-awg')!.disabled, true)
  assert.equal((await readConfigExport(true)).connections.find((c: Connection) => c.id === 'nl').detour, 'demo-awg')
  const blocked = await api.checkDNS(applied)
  assert.equal(blocked.rcode, 2)
  assert.equal(blocked.route, 'simulated: block')
  draft.dns.failure = 'direct'
  assert.equal((await api.checkDNS(draft)).route, 'simulated: direct')

  draft.dns.failure = 'strict'
  vless.fallback = 'de'
  const backup = await api.checkDNS(await api.saveConfig(draft))
  assert.equal(backup.rcode, 0)
  assert.equal(backup.route, 'simulated: de')
  const status = await api.status()
  assert.equal(status.failover?.[vless.id]?.active, 'de')
  assert.equal(status.health?.[vless.id]?.ok, false)
  await assert.rejects(api.diagnosticCheck(vless.id), /detour carrier is unavailable/)
  const traffic = (await api.stats()).outbounds!.find(outbound => outbound.tag === vless.id)!
  assert.equal(traffic.down, 0)
  assert.equal(traffic.up, 0)
  assert.equal(traffic.active, 0)

  delete carrier.disabled
  const primary = await api.checkDNS(await api.saveConfig(draft))
  assert.equal(primary.rcode, 0)
  assert.equal(primary.route, 'simulated: nl')
  assert.equal((await api.status()).failover?.[vless.id]?.active, vless.id)
  assert.equal((await api.diagnosticCheck(vless.id)).results.every(result => result.ok), true)
})

test('static demo applies AWG through native WireGuard but rejects a second typed edge', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const outer = draft.connections!.find(c => c.id === 'fi')!
  const awg: Connection = {
    id: 'nested-awg', name: 'Nested AWG', type: 'amneziawg', detour: outer.id,
    amneziawg: '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.1.0.2/32\nJc = 0\n' +
      '[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = 192.0.2.7:51820',
  }
  draft.connections!.push(awg)
  await api.validateConfig(draft)
  assert.equal((await api.saveConfig(draft)).connections!.find(c => c.id === awg.id)?.detour, outer.id)
  const vless = draft.connections!.find(c => c.id === 'nl')!
  vless.detour = awg.id
  vless.disabled = true
  await assert.rejects(api.validateConfig(draft), /connection_detour_chain/)
  await assert.rejects(api.saveConfig(draft), /connection_detour_chain/)
})

test('static demo applies a router-interface carrier without inheriting its backup', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const router = {
    ...manualConnection({ protocol: 'router-interface', id: 'router', name: 'Router VPN', routerDevice: 'wg0' }),
    fallback: 'direct',
  }
  const proxy: Connection = {
    id: 'proxy', name: 'Trojan', type: 'link', detour: router.id,
    link: 'trojan://demo-pass@192.0.2.44:443?security=tls&sni=proxy.example',
  }
  draft.connections!.push(router, proxy)
  draft.dns.route = 'connection'
  draft.dns.connection = proxy.id
  draft.dns.failure = 'strict'
  const nested = { ...proxy, detour: 'fi' }
  await assert.rejects(api.validateConfig({
    ...draft, connections: draft.connections!.map(c => c.id === proxy.id ? nested : c),
  }), /connection_detour_source/)
  const incompatible: Connection = {
    ...proxy, type: 'singbox', link: undefined,
    outbound: { type: 'trojan', server: '192.0.2.44', server_port: 443, password: 'demo-pass', routing_mark: 42, tls: { enabled: true } },
  }
  const invalid = { ...draft, connections: draft.connections!.map(c => c.id === proxy.id ? incompatible : c) }
  await assert.rejects(api.validateConfig(invalid), /connection_detour_config/)
  await assert.rejects(api.saveConfig(invalid), /connection_detour_config/)
  assert.deepEqual(await api.config(), original)
  await api.validateConfig(draft)
  assert.equal((await api.checkDNS(await api.saveConfig(draft))).route, 'simulated: proxy')

  const disabled = { ...draft, connections: draft.connections!.map(c => c.id === router.id ? { ...c, disabled: true } : c) }
  assert.equal((await api.checkDNS(await api.saveConfig(disabled))).route, 'simulated: block')
  await assert.rejects(api.diagnosticCheck(proxy.id), /detour carrier is unavailable/)
  proxy.fallback = 'de'
  assert.equal((await api.checkDNS(await api.saveConfig(disabled))).route, 'simulated: de')
})

test('demo rejects Apply when a DNS tunnel gains an unverified interface fallback', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const config = await api.config()
  config.dns.route = 'connection'
  config.dns.connection = 'fi'
  const saved = await api.saveConfig(config)
  const draft = await api.config()
  const connections = draft.connections!
  connections.find(connection => connection.id === 'fi')!.fallback = 'nl'
  connections.find(connection => connection.id === 'nl')!.fallback = 'home-wg'
  connections.push(manualConnection({
    protocol: 'router-interface', id: 'home-wg', name: 'Home WireGuard', routerDevice: 'nwg0',
  }))
  const error = /dns\.connection: interface "nwg0" is not a verified outbound VPN/
  await assert.rejects(api.checkDNS(draft), error)
  await assert.rejects(api.validateConfig(draft), error)
  await assert.rejects(api.saveConfig(draft), error)
  assert.deepEqual(await api.config(), saved)
  connections.find(connection => connection.id === 'home-wg')!.disabled = true
  await api.validateConfig(draft)
  const withoutFallback = await api.saveConfig(draft)
  assert.equal((await api.checkDNS(withoutFallback)).route, 'simulated: fi')
  const wan = { ...withoutFallback, lan: { ...withoutFallback.lan, wan: 'nwg0' } }
  await assert.rejects(api.saveConfig(wan), /configured as LAN or WAN/)
})

test('demo rejects raw selectors in DNS chains and allows built-in Direct only with direct failure policy', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  draft.dns.route = 'connection'
  draft.dns.connection = 'fi'
  const tunnel = draft.connections!.find(connection => connection.id === 'fi')!
  draft.connections!.push({
    id: 'selector', name: 'Selector', type: 'singbox',
    outbound: { type: 'selector', outbounds: ['direct'] },
  })
  tunnel.fallback = 'selector'
  draft.dns.failure = 'direct'
  const rawError = /dns\.connection: raw type "selector" does not guarantee a tunnel/
  await assert.rejects(api.checkDNS(draft), rawError)
  await assert.rejects(api.validateConfig(draft), rawError)
  await assert.rejects(api.saveConfig(draft), rawError)

  tunnel.fallback = 'direct'
  for (const failure of [undefined, 'strict'] as const) {
    draft.dns.failure = failure
    const strictError = /dns: strict forbids direct in the connection chain/
    await assert.rejects(api.checkDNS(draft), strictError)
    await assert.rejects(api.validateConfig(draft), strictError)
    await assert.rejects(api.saveConfig(draft), strictError)
  }
  draft.dns.connection = undefined
  const missingError = /dns\.connection: unknown connection ""/
  await assert.rejects(api.checkDNS(draft), missingError)
  await assert.rejects(api.saveConfig(draft), missingError)
  draft.dns.connection = 'fi'
  assert.deepEqual(await api.config(), original)

  draft.dns.failure = 'direct'
  await assert.rejects(api.checkDNS(draft), /Apply connection changes first/)
  assert.equal((await api.validateConfig(draft)).ok, true)
  await api.saveConfig(draft)
  assert.equal((await api.checkDNS(draft)).rcode, 0)
  assert.equal((await api.config()).dns.failure, 'direct')
})

test('demo validates, stages and exports only an explicit unicast UDP DNS fallback', async (t) => {
  t.mock.method(globalThis, 'fetch', () => assert.fail('demo must not send DNS traffic'))
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  Object.assign(draft.dns, { route: 'connection', connection: 'fi', failure: 'direct', udp_fallback: '' })
  assert.equal((await api.validateConfig(draft)).ok, true)
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).dns, 'udp_fallback'), false)

  for (const invalid of ['resolver.test:53', 'udp://192.168.7.53:53', '192.168.7.53', '192.168.7.53:0',
    '192.168.7.53:65536', '192.168.7.053:53', '192.168.7.53:53\n', '0.0.0.0:53', '127.1.2.3:53',
    '224.0.0.1:53', '169.254.1.2:53', '255.255.255.255:53', 'fd00::53:53', '[::]:53', '[::1]:53',
    '[FF02::1]:53', '[fe90::53]:53', '[fd00::53%eth0]:53', '[::FFFF:192.168.7.53]:53', '[::FFFF:c000:235]:53']) {
    draft.dns.udp_fallback = invalid
    await assert.rejects(api.saveConfig(draft), /dns\.udp_fallback/, invalid)
    assert.equal((await api.config()).dns.udp_fallback, undefined)
  }

  for (const endpoint of ['192.168.7.53:53', '[::ffff:0:c000:235]:53', '[fd00::53]:5353']) {
    draft.dns.udp_fallback = endpoint
    assert.equal((await api.validateConfig(draft)).ok, true)
    assert.notEqual((await api.config()).dns.udp_fallback, endpoint)
    assert.equal((await api.saveConfig(draft)).dns.udp_fallback, endpoint)
    assert.equal((await readConfigExport()).dns.udp_fallback, endpoint)
    assert.equal((await readConfigExport(true)).dns.udp_fallback, undefined)
    assert.equal((await api.checkDNS(draft)).route, 'simulated: fi')
  }

  draft.dns.failure = 'strict'
  await assert.rejects(api.checkDNS(draft), /dns\.udp_fallback/)
  draft.dns.route = 'direct'
  await assert.rejects(api.saveConfig(draft), /dns\.udp_fallback/)
  assert.equal((await api.config()).dns.udp_fallback, '[fd00::53]:5353')
})

test('the demo saves a UDP provider endpoint without changing the encrypted servers or their pins', async (t) => {
  const saved = await api.config()
  t.after(async () => { await api.saveConfig(saved) })
  const draft = structuredClone(saved)
  Object.assign(draft.dns, { route: 'connection', connection: 'fi', failure: 'direct' })
  setDNSUDPOptIn(draft.dns, true)
  assert.equal(draft.dns.udp_fallback, '')
  const profile = (await api.catalog()).dns.find(({ id }) => id === 'controld-ads')!
  const endpoint = dnsUDPProfileEndpoint(profile.ip)
  assert.equal(endpoint, '76.76.2.2:53')
  assert.notEqual(endpoint, `${profile.bootstrap_ip}:53`)
  draft.dns.udp_fallback = endpoint
  assert.deepEqual(await api.config(), saved)
  assert.equal((await api.checkDNS(draft)).rcode, 0)
  assert.deepEqual(await api.config(), saved)
  await api.saveConfig(draft)
  assert.deepEqual((await api.config()).dns, draft.dns)
  setDNSUDPOptIn(draft.dns, false)
  await api.saveConfig(draft)
  assert.equal((await api.config()).dns.udp_fallback, undefined)
})

test('UDP DNS demo Apply and Check reject exact ordinary and scoped listener collisions', async (t) => {
  const saved = await api.config()
  t.after(async () => { await api.saveConfig(saved) })
  const draft = structuredClone(saved)
  Object.assign(draft.dns, { route: 'connection', connection: 'fi', failure: 'direct' })
  const collision = /dns\.udp_fallback: must not target a configured DNS listener/
  for (const [listen, fallback] of [
    ['[FD00:0:0:0:0:0:0:53%eth0]:5354', '[fd00::53]:05354'],
    ['[::ffff:c000:235]:5354', '192.0.2.53:5354'],
  ] as const) {
    draft.dns.listen = listen
    draft.dns.udp_fallback = fallback
    await assert.rejects(api.checkDNS(draft), collision)
    await assert.rejects(api.saveConfig(draft), collision)
    assert.deepEqual(await api.config(), saved)
  }

  draft.dns.listen = '0.0.0.0:5354'
  draft.openwrt_scope = {
    ingress: draft.lan.interface, group: draft.groups![0]!.name, dns_listen: '192.0.2.53:5354',
    dns_upstream: 'udp://192.0.2.54:53', tcp_port: 18082, reply_mark: 12,
  }
  await assert.rejects(api.checkDNS(draft), collision)
  await assert.rejects(api.saveConfig(draft), collision)
  assert.deepEqual(await api.config(), saved)

  // The static demo must not invent router interfaces or treat a wildcard
  // listener alone as a collision, and ignores the same IP at a different port.
  draft.openwrt_scope.dns_listen = '192.0.2.53:5355'
  assert.equal((await api.checkDNS(draft)).rcode, 0)
  assert.equal((await api.saveConfig(draft)).dns.udp_fallback, '192.0.2.53:5354')
})

test('demo Apply validates explicit DNS source bypasses without changing the saved config on failure', async (t) => {
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request') })
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const sources = ['192.168.7.40', '192.0.2.53', '169.254.1.2']
  draft.dns.bypass_sources = sources
  assert.deepEqual(await api.config(), original)
  assert.deepEqual((await api.saveConfig(draft)).dns.bypass_sources, sources)
  assert.deepEqual(await api.previousConfig(), original)
  for (const redacted of [false, true]) {
    const exported = await readConfigExport(redacted)
    assert.deepEqual(exported.dns.bypass_sources, redacted ? undefined : sources)
  }

  for (const invalid of ['', 'resolver.local', '192.0.2.53/32', '::ffff:192.0.2.53',
    '192.0.2.053', '192.0.2.256', ' 192.0.2.53', '0.0.0.0', '127.0.0.1', '224.0.0.1', '255.255.255.255']) {
    const error = /dns\.bypass_sources\[3\]: expected a unicast IPv4 address/
    draft.dns.bypass_sources = [...sources, invalid]
    await assert.rejects(api.validateConfig(draft), error, invalid)
    await assert.rejects(api.saveConfig(draft), error, invalid)
    assert.deepEqual((await api.config()).dns.bypass_sources, sources)
    assert.deepEqual(await api.previousConfig(), original)
  }

  draft.dns.bypass_sources = []
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).dns, 'bypass_sources'), false)
  assert.equal(Object.hasOwn((await api.config()).dns, 'bypass_sources'), false)
  assert.deepEqual((await api.previousConfig()).dns.bypass_sources, sources)
})

test('demo Apply validates local DNS records and keeps them out of support exports', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const records = [{ name: 'nas.home.arpa', ip: '192.168.7.50' }, { name: '*.home.arpa', ip: '192.168.7.51' }]
  draft.dns.records = records
  assert.deepEqual((await api.saveConfig(draft)).dns.records, records)
  for (const redacted of [false, true]) {
    assert.deepEqual((await readConfigExport(redacted)).dns.records, redacted ? undefined : records)
  }
  for (const [record, error] of [
    [{ name: '*', ip: '192.168.7.52' }, /dns\.records\[2\]\.name: expected a DNS name or \*\.suffix/],
    [{ name: 'tv.home.arpa', ip: '127.0.0.1' }, /dns\.records\[2\]\.ip: expected a unicast IPv4 address/],
    [{ name: 'NAS.home.arpa.', ip: '192.168.7.52' }, /dns\.records\[2\]\.name: duplicates dns\.records\[0\]/],
  ] as const) {
    draft.dns.records = [...records, record]
    await assert.rejects(api.saveConfig(draft), error)
    assert.deepEqual((await api.config()).dns.records, records)
  }
  draft.dns.records = []
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).dns, 'records'), false)
})

test('demo domain lookups skip names with local DNS records', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  draft.groups = [{ name: 'Work', target: 'direct', entries: ['example.com', 'app.lab.example.com', 'remote.test'] }]
  draft.dns.records = [{ name: 'example.com', ip: '192.168.7.50' }, { name: '*.lab.example.com', ip: '192.168.7.51' }]
  await api.saveConfig(draft)
  assert.deepEqual((await api.domains()).records.map(record => record.name), ['remote.test'])
  assert.deepEqual((await api.resolveDomains(['example.com', 'app.lab.example.com', 'www.example.com'])).records.map(record => record.name), ['www.example.com'])
})

test('demo Apply rejects local DNS records inside the active FakeIP pool', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  draft.intercept.mode = 'tproxy'
  draft.groups = [{ name: 'Work', target: 'direct', entries: ['work.example'] }]
  draft.dns.records = [{ name: 'nas.home.arpa', ip: '198.18.0.2' }]
  await api.saveConfig(draft)
  draft.groups[0]!.fake_ip = true
  await assert.rejects(api.saveConfig(draft), /dns\.records\[0\]\.ip: reserved FakeIP range/)
  draft.dns.records[0]!.ip = '192.168.7.50'
  await api.saveConfig(draft)
})

test('demo exposes NDMS local DNS records, combines them with manual records when enabled, and rejects OpenWrt scope', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const preview = await api.ndmsDNS()
  assert.equal(preview.state, 'ready')
  assert.deepEqual(preview.records, [
    { name: 'router.home.arpa', ip: '192.168.1.1' },
    { name: 'printer.home.arpa', ip: '192.168.1.50' },
  ])

  const draft = await api.config()
  draft.groups = [{ name: 'Work', target: 'direct', entries: ['router.home.arpa', 'printer.home.arpa', 'nas.home.arpa', 'remote.test'] }]
  draft.dns.records = [{ name: 'nas.home.arpa', ip: '192.168.7.50' }]
  await api.saveConfig(draft)
  assert.deepEqual((await api.domains()).records.map(record => record.name), ['router.home.arpa', 'printer.home.arpa', 'remote.test'])

  draft.dns.ndms_records = true
  draft.openwrt_scope = {
    ingress: draft.lan.interface, group: 'Work', dns_listen: '192.0.2.1:15354',
    dns_upstream: 'udp://192.0.2.53', tcp_port: 18082, reply_mark: 12,
  }
  await assert.rejects(api.validateConfig(draft), /openwrt_scope cannot be combined with Keenetic NDMS/)
  await assert.rejects(api.saveConfig(draft), /openwrt_scope cannot be combined with Keenetic NDMS/)
  delete draft.openwrt_scope

  const applied = await api.saveConfig(draft)
  assert.equal(applied.dns.ndms_records, true)
  assert.deepEqual((await api.domains()).records.map(record => record.name), ['remote.test'])
  assert.equal((await readConfigExport(true)).dns.ndms_records, true)

  draft.dns.ndms_records = false
  assert.equal(Object.hasOwn((await api.saveConfig(draft)).dns, 'ndms_records'), false)
  assert.deepEqual((await api.domains()).records.map(record => record.name), ['router.home.arpa', 'printer.home.arpa', 'remote.test'])
})

test('demo applies local presets without creating routes or exposing them in support exports', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  draft.local_presets = [{ id: 'private-list', name: 'Internal list', entries: ['lab.example'], disabled_entries: ['lab.example'] }]
  assert.deepEqual(await api.config(), original)
  const applied = await api.saveConfig(draft)
  assert.deepEqual(applied.local_presets, draft.local_presets)
  assert.deepEqual(applied.groups, original.groups)
  for (const redacted of [false, true]) {
    const contents = await readConfigExport(redacted)
    assert.deepEqual(contents.local_presets, redacted ? undefined : draft.local_presets)
  }
})

test('demo support YAML removes protocol payloads and other sensitive fields without altering the backup', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const profiles = [
    { id: 'awg-fixture', name: 'AWG fixture', type: 'amneziawg', disabled: true, fallback: 'fi',
      amneziawg: '[Interface]\nPrivateKey = synthetic-awg-private\nHeaderProtectionKey = synthetic-awg-header\n[Peer]\nPresharedKey = synthetic-awg-peer\n' },
    { id: 'wg-fixture', name: 'WG fixture', type: 'wireguard', wireguard: {
      private_key: 'ERERERERERERERERERERERERERERERERERERERERERE=', address: ['192.0.2.2/32'],
      peer: { endpoint: 'wg-fixture.example:51820', public_key: 'IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=', preshared_key: 'MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=' },
    } },
    { id: 'link-fixture', name: 'Link fixture', type: 'link', link: 'trojan://synthetic-link-password@link-fixture.example:443' },
    { id: 'outbound-fixture', name: 'Outbound fixture', type: 'singbox',
      outbound: { type: 'socks', password: 'synthetic-outbound-password', extra: { secret: 'synthetic-outbound-nested' } } },
    { id: 'endpoint-fixture', name: 'Endpoint fixture', type: 'singbox',
      endpoint: { type: 'wireguard', private_key: 'synthetic-endpoint-private' } },
    { id: 'legacy-fixture', name: 'Legacy fixture', type: 'link', link: 'tt://?synthetic-link-token',
      trusttunnel: { link: 'tt://?synthetic-legacy-token' } },
  ] satisfies (Connection & { trusttunnel?: { link: string } })[]
  draft.connections!.push(...profiles)
  const cert = '/synthetic-panel/cert.pem'
  const key = '/synthetic-panel/key.pem'
  draft.api.tls_cert_file = cert
  await assert.rejects(api.saveConfig(draft), /tls_cert_file and api.tls_key_file must be set together/)
  draft.api.tls_key_file = key
  draft.dns.upstreams = ['https://resolver.example/synthetic-dns-token']
  draft.dns.bootstrap = { 'resolver.example': '192.0.2.53' }
  draft.dns.bypass_sources = ['192.0.2.54']
  draft.geoip.url = 'https://geo.example/synthetic-legacy-geo-token'
  draft.geoip.databases.push({ id: 'geo-fixture', url: 'https://geo.example/synthetic-geo-token', enabled: true })
  draft.failover = { url: 'https://health.example/synthetic-health-token', interval: 15, down_after: 60, up_after: 120 }
  draft.filters!.sources.push({ id: 'filter-fixture', name: 'Filter fixture',
    url: 'https://filter.example/synthetic-filter-token', enabled: true, auto_update: false })
  draft.groups![0]!.disabled_entries = ['private-disabled.example']
  draft.local_presets = [{ id: 'secret-preset', name: 'Private list', entries: ['private-preset.example'] }]
  const applied = await api.saveConfig(draft)

  const support = await readConfigExport(true)
  assert.equal(support.redacted, true)
  assert.equal(Object.hasOwn(support.api, 'tls_cert_file'), false)
  assert.equal(Object.hasOwn(support.api, 'tls_key_file'), false)
  assert.deepEqual(support.connections, applied.connections!.map(({ id, name, type, disabled, fallback, subscription }) => ({
    id, name, type, link: 'REDACTED',
    ...(disabled === undefined ? {} : { disabled }),
    ...(fallback === undefined ? {} : { fallback }),
    ...(subscription === undefined ? {} : { subscription }),
  })))
  assert.deepEqual(support.subscriptions, applied.subscriptions!.map(s => ({ ...s, url: 'REDACTED' })))
  assert.deepEqual(support.dns.upstreams, ['REDACTED'])
  assert.equal(Object.hasOwn(support.dns, 'bypass_sources'), false)
  assert.equal(support.geoip.url, 'REDACTED')
  assert.deepEqual(support.geoip.databases, applied.geoip.databases.map(db => db.url ? { ...db, url: 'REDACTED' } : db))
  assert.deepEqual(support.failover, { ...applied.failover, url: 'REDACTED' })
  assert.deepEqual(support.filters.sources, [
    { ...applied.filters!.sources[0], url: 'REDACTED' },
  ])
  assert.equal(Object.hasOwn(support.groups[0], 'disabled_entries'), false)
  assert.deepEqual(support.groups[0].entries, applied.groups![0]!.entries)
  assert.equal(Object.hasOwn(support, 'local_presets'), false)
  assert.equal(applied.api.tls_cert_file, cert)
  assert.equal(applied.api.tls_key_file, key)
  assert.deepEqual(await readConfigExport(), applied)
  assert.deepEqual(await api.config(), applied)
})

test('demo redacted YAML aliases network names while ordinary backup keeps them', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  draft.networks = [{ name: 'br-wan', cidr: '192.0.2.0/24', mode: 'split' }]
  await api.saveConfig(draft)

  const redacted = await readConfigExport(true)
  assert.equal(redacted.networks.length, 1)
  assert.match(redacted.networks[0].name, /^network:/)
  assert.equal(redacted.networks[0].name.includes('br-wan'), false)

  const backup = await readConfigExport()
  assert.equal(backup.networks[0].name, 'br-wan')
})

test('demo updates, rolls back, and saves a schedule without fetching', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2026-11-07T02:00:00Z') })
  t.mock.method(globalThis, 'fetch', async () => { throw new Error('Unexpected network request') })
  const before = await api.checkUpdates()
  assert.equal(before.available, true)
  assert.equal(before.demo, true)
  assert.equal(before.latest, undefined)
  assert.equal(before.current, `v${release.version}`)
  assert.ok(before.previous)
  assert.notEqual(before.previous, before.current)
  assert.equal(before.prefs.enabled, false)
  assert.equal((await api.status()).build?.version, before.current)
  assert.equal((await api.status()).build?.revision, demoRevision(before.current))
  await assert.rejects(api.saveUpdatePreferences({ enabled: true, time: '25:00' }))
  await assert.rejects(api.installUpdate({ rollback: false, target: before.current }))
  await assert.rejects(api.installUpdate({ rollback: true, target: 'v99.0.0' }))
  assert.equal((await api.installUpdate({ rollback: true, target: before.previous })).job?.state, 'running')
  await assert.rejects(api.installUpdate({ rollback: false, target: before.current }))
  t.mock.timers.tick(3000)
  const rolledBack = await api.updates()
  assert.equal(rolledBack.current, before.previous)
  assert.equal(rolledBack.previous, before.current)
  assert.equal(rolledBack.latest, before.current)
  assert.equal(rolledBack.job?.state, 'success')
  assert.equal(rolledBack.prefs.enabled, false)
  assert.equal((await api.status()).build?.version, rolledBack.current)
  assert.equal((await api.status()).build?.revision, demoRevision(rolledBack.current))
  assert.notEqual((await api.status()).build?.revision, demoRevision(before.current))
  assert.equal(rolledBack.package_migration_available, true)
  const optOut = await api.saveUpdatePreferences({ ...rolledBack.prefs, migrate_to_package: false })
  assert.equal(optOut.prefs.enabled, false)
  assert.equal((await api.installUpdate({ rollback: false, target: rolledBack.latest! })).job?.state, 'running')
  t.mock.timers.tick(3000)
  const upgraded = await api.updates()
  assert.equal(upgraded.current, before.current)
  assert.equal(upgraded.latest, undefined)
  assert.equal(upgraded.package_managed, false)
  assert.equal(upgraded.prefs.migrate_to_package, false)
  assert.equal((await api.status()).build?.version, upgraded.current)
  await api.installUpdate({ rollback: true, target: before.previous })
  t.mock.timers.tick(3000)
  const scheduled = await api.saveUpdatePreferences({ enabled: true, time: new Date(Date.now()).toISOString().slice(11, 16) })
  assert.equal(scheduled.prefs.migrate_to_package, false, 'a schedule-only save preserves opt-out')
  assert.equal((await api.updates()).job?.state, 'running')
  t.mock.timers.tick(3000)
  assert.equal((await api.updates()).current, before.current)
  assert.equal((await api.updates()).package_managed, false)
  await api.installUpdate({ rollback: true, target: before.previous })
  t.mock.timers.tick(3000)
  const reenabling = await api.saveUpdatePreferences({ ...(await api.updates()).prefs, migrate_to_package: true })
  assert.equal(reenabling.prefs.enabled, false)
  assert.equal(reenabling.prefs.migrate_to_package, true)
  const pending = await api.installUpdate({ rollback: false, target: before.current, migrate_to_package: true })
  assert.equal(pending.package_transaction_pending, true)
  assert.equal(pending.job?.state, 'running')
  await assert.rejects(api.saveUpdatePreferences({ enabled: true, time: '04:30' }))
  t.mock.timers.tick(3000)
  const managed = await api.checkUpdates()
  assert.equal(managed.available, true)
  assert.equal(managed.package_managed, true)
  assert.equal(managed.package_transaction_pending, false)
  assert.equal(managed.previous, undefined)
  assert.equal(managed.current, before.current)
  await assert.rejects(api.installUpdate({ rollback: true, target: before.previous }))
  assert.equal((await api.saveUpdatePreferences({ enabled: true, time: '04:30' })).prefs.enabled, true)
})

test('a scheduled demo update uses the historical migration default without a manual check', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2026-11-07T02:00:00Z') })
  const updates = createDemoUpdates()
  const initial = updates.status()
  assert.equal(initial.prefs.migrate_to_package, undefined)
  assert.equal(initial.prefs.enabled, false)
  updates.install({ target: initial.previous!, rollback: true })
  t.mock.timers.tick(3000)
  updates.save({ enabled: true, time: '02:01' })
  t.mock.timers.tick(57000)
  const pending = updates.status()
  assert.equal(pending.package_transaction_pending, true)
  assert.equal(pending.job?.target, initial.current)
  t.mock.timers.tick(3000)
  const managed = updates.status()
  assert.equal(managed.package_managed, true)
  assert.equal(managed.prefs.enabled, true)
  assert.equal(managed.prefs.time, '02:01')
  assert.equal(managed.prefs.migrate_to_package, undefined, 'managed status omits inapplicable migration preference')
})

test('demo rejects unchecked, failed and ineligible package migration without falling back', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2026-11-07T02:00:00Z') })
  for (const options of [{ checkFails: true }, { packageAvailable: false }]) {
    const updates = createDemoUpdates(options)
    const initial = updates.status()
    updates.install({ target: initial.previous!, rollback: true })
    t.mock.timers.tick(3000)
    const selection = { target: initial.current!, rollback: false }
    assert.equal(updates.status().checked_at, undefined)
    assert.throws(() => updates.install({ ...selection, migrate_to_package: true }), { status: 409 })
    const checked = updates.check()
    assert.ok(checked.checked_at)
    assert.equal(checked.check_failed, !!options.checkFails)
    assert.equal(checked.package_migration_available, false)
    assert.throws(() => updates.install(selection), { status: 409 }, 'saved default must not fall back to raw')
    assert.throws(() => updates.install({ ...selection, migrate_to_package: true }), { status: 409 })
    assert.equal(updates.status().current, initial.previous)
    assert.equal(updates.status().job?.state, 'success', 'the rejected attempts did not start an update')
    updates.save({ enabled: true, time: new Date(Date.now()).toISOString().slice(11, 16) })
    assert.equal(updates.status().job?.state, 'success', 'the schedule cannot fall back either')
    if (!options.checkFails) {
      assert.equal(updates.install({ ...selection, migrate_to_package: false }).job?.state, 'running')
    }
  }
})

test('demo NDMS policy projects Split and Off without overriding configured rows', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  assert.deepEqual(await api.ndmsPolicy(), {
    state: 'ready',
    policies: [{ id: 'ndms-policy-vpn', name: 'With VPN' }, { id: 'ndms-policy-direct', name: 'Without VPN' }],
  })
  const unconfigured = async () => (await api.devices()).find(device => device.mac === '02:00:00:00:00:40')!
  assert.equal((await unconfigured()).routing_source, 'network')
  assert.equal((await api.devices()).find(device => device.mac === 'aa:bb:cc:dd:ee:01')!.routing_source, 'manual')

  const draft = structuredClone(original)
  draft.ndms_policy = 'ndms-policy-vpn'
  await api.saveConfig(draft)
  assert.equal((await unconfigured()).routing_source, 'ndms')
  assert.equal((await unconfigured()).mode, 'split')

  // A known device in another policy is not included.
  draft.ndms_policy = 'ndms-policy-direct'
  await api.saveConfig(draft)
  assert.equal((await unconfigured()).mode, 'off')
  assert.equal((await api.devices()).find(device => device.mac === 'aa:bb:cc:dd:ee:01')!.mode, 'split')

  // An imported but unknown ID is reported, never treated as Off, and the
  // valid catalog stays selectable even though no overlay was accepted.
  draft.ndms_policy = 'imported-policy'
  await api.saveConfig(draft)
  const unknown = await api.ndmsPolicy()
  assert.equal(unknown.state, 'stale')
  assert.equal(unknown.reason, 'policy_missing')
  assert.equal(ndmsSelectable(unknown), true)
  assert.deepEqual(unknown.policies.map(policy => policy.id), ['ndms-policy-vpn', 'ndms-policy-direct'])
  assert.equal((await unconfigured()).routing_source, 'network')
})

test('demo projects two NDMS profile mappings independently and rejects incomplete membership evidence', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = structuredClone(original)
  draft.ndms_profiles = [
    { id: 'ndms-policy-vpn' },
    { id: 'ndms-policy-direct', all_groups: true },
  ]
  draft.groups = [{ name: 'Scoped', target: 'direct', entries: ['example.org'], disabled: true, ndms_profiles: ['ndms-policy-vpn'] }]
  draft.clients = (draft.clients ?? []).filter(client => client.mac !== 'aa:bb:cc:dd:ee:02')
  const macs = ['02:00:00:00:00:40', '02:00:00:00:00:50', 'aa:bb:cc:dd:ee:01', 'aa:bb:cc:dd:ee:02']
  const routing = async () => {
    const devices = await api.devices()
    return macs.map(mac => {
      const device = devices.find(item => item.mac === mac)!
      return [device.routing_source, device.mode]
    })
  }
  assert.deepEqual(await api.validateConfig(draft), { ok: true })
  const noOverlay = [['network', undefined], ['network', undefined], ['manual', 'split'], ['network', undefined]]
  assert.deepEqual(await routing(), [['network', undefined], ['network', undefined], ['manual', 'split'], ['manual', 'off']])
  await api.saveConfig(draft)
  assert.deepEqual(await routing(), [['ndms', 'split'], ['ndms', 'split'], ['manual', 'split'], ['network', undefined]])

  delete draft.groups[0].ndms_profiles
  await api.saveConfig(draft)
  assert.deepEqual(await routing(), [['ndms', 'off'], ['ndms', 'split'], ['manual', 'split'], ['network', undefined]])

  draft.ndms_profiles[1].id = 'missing-policy'
  await api.saveConfig(draft)
  assert.deepEqual(await routing(), noOverlay)
  assert.deepEqual(await api.ndmsPolicy(), {
    state: 'stale',
    reason: 'policy_missing',
    policies: [{ id: 'ndms-policy-vpn', name: 'With VPN' }, { id: 'ndms-policy-direct', name: 'Without VPN' }],
  })

  delete draft.ndms_profiles
  await api.saveConfig(draft)
  assert.deepEqual(await routing(), noOverlay)
  assert.equal((await api.ndmsPolicy()).state, 'ready')
})

test('updating a bundled preset preserves its NDMS profile participation', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const { config: draft } = await api.previewPreset(original, 'sample-work', 'nl')
  const index = draft.groups!.length - 1
  draft.ndms_profiles = [{ id: 'ndms-policy-vpn' }]
  draft.groups![index]!.ndms_profiles = ['ndms-policy-vpn']
  await api.saveConfig(draft)

  const { config: updated } = await api.previewPreset(await api.config(), 'sample-work', 'nl', index)
  await api.saveConfig(updated)
  const nas = (await api.devices()).find(device => device.mac === '02:00:00:00:00:40')
  assert.equal(nas?.routing_source, 'ndms')
  assert.equal(nas?.mode, 'split')
})

test('demo rejects invalid NDMS mappings without replacing the saved configuration', async () => {
  const saved = await api.config()
  const draft = structuredClone(saved)
  draft.ndms_profiles = [{ id: 'ndms-policy-vpn' }]
  draft.ndms_policy = 'ndms-policy-direct'
  await assert.rejects(api.saveConfig(draft), /cannot be used together/)
  delete draft.ndms_policy
  draft.ndms_profiles.push({ id: 'ndms-policy-vpn' })
  await assert.rejects(api.saveConfig(draft), /must be non-empty and unique/)
  draft.ndms_profiles.pop()
  draft.groups![0]!.ndms_profiles = ['missing-profile']
  await assert.rejects(api.saveConfig(draft), /must reference existing NDMS profiles/)
  assert.deepEqual(await api.config(), saved)
})

test('demo NDMS keeps metadata-only rows under the overlay but lets overrides win', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const nas = async () => (await api.devices()).find(device => device.mac === '02:00:00:00:00:40')!
  const draft = structuredClone(original)
  draft.ndms_policy = 'ndms-policy-vpn'
  draft.clients = [
    ...(draft.clients ?? []).filter(client => client.mac !== '02:00:00:00:00:40'),
    { name: 'NAS', mac: '02:00:00:00:00:40', ip: '192.168.7.40' },
  ]
  await api.saveConfig(draft)
  assert.equal((await nas()).client, 'NAS')
  assert.equal((await nas()).routing_source, 'ndms')
  assert.equal((await nas()).mode, 'split')

  // An explicit mode overrides NDMS; an empty mode would not.
  draft.clients = [
    ...draft.clients.filter(client => client.mac !== '02:00:00:00:00:40'),
    { name: 'NAS', mac: '02:00:00:00:00:40', mode: '' },
  ]
  await api.saveConfig(draft)
  assert.equal((await nas()).routing_source, 'ndms')
  draft.clients = [
    ...draft.clients.filter(client => client.mac !== '02:00:00:00:00:40'),
    { name: 'NAS', mac: '02:00:00:00:00:40', mode: 'off' },
  ]
  await api.saveConfig(draft)
  assert.equal((await nas()).routing_source, 'manual')
  assert.equal((await nas()).mode, 'off')
})

test('demo joins configured hyphen and dotted MACs to the discovered row', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const nas = async () => (await api.devices()).find(device => device.mac === '02:00:00:00:00:40')!
  for (const mac of ['02-00-00-00-00-40', '0200.0000.0040']) {
    const draft = structuredClone(original)
    draft.ndms_policy = 'ndms-policy-vpn'
    draft.clients = [...(draft.clients ?? []), { name: 'NAS', mac, ip: '192.168.7.40' }]
    await api.saveConfig(draft)
    assert.equal((await nas()).client, 'NAS')
    assert.equal((await nas()).routing_source, 'ndms')
    assert.equal((await nas()).mode, 'split')
  }
})

test('demo journal streams new records and stops after close', async (t) => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: Date.now() })
  const { entries: [previous], generation } = await api.journal('routes', {})
  assert.ok(generation)
  const stream = api.journalStream('routes')
  t.after(() => stream.close())
  const seen: number[] = []
  stream.onmessage = (event) => {
    assert.equal(event.lastEventId, generation)
    const entry = JSON.parse(event.data)
    assert.equal(entry.generation, generation)
    seen.push(entry.id)
  }
  t.mock.timers.tick(3000)
  assert.equal(seen.length, 1)
  assert.ok(seen[0]! > previous!.id)
  stream.close()
  t.mock.timers.tick(6000)
  assert.equal(seen.length, 1)
})

test('demo support YAML aliases the NDMS policy while the backup keeps it', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const draft = await api.config()
  const policy = 'ndms-policy-regression-unique-9f3c'
  draft.ndms_policy = policy
  const applied = await api.saveConfig(draft)

  const support = await readConfigExport(true)
  assert.equal(support.redacted, true)
  assert.match(support.ndms_policy, /^ndms-policy:\d+$/)
  assert.equal(JSON.stringify(support).includes(policy), false)

  assert.equal((await readConfigExport()).ndms_policy, policy)
  assert.equal((await api.config()).ndms_policy, policy)
  assert.equal(applied.ndms_policy, policy)
})

test('demo support YAML aliases profile mappings and group references together', async (t) => {
  const original = await api.config()
  t.after(async () => { await api.saveConfig(original) })
  const scope = 'private-demo-scope-40'
  const all = 'private-demo-all-50'
  const draft = {
    ...original,
    ndms_profiles: [{ id: scope }, { id: all, all_groups: true }],
    groups: [{ name: 'Scoped', target: 'direct', entries: ['example.org'], ndms_profiles: [scope] }],
  }
  await api.saveConfig(draft)
  const support = await readConfigExport(true)
  assert.equal(support.redacted, true)
  assert.equal(JSON.stringify(support).includes('private-demo-'), false)
  const [scopeAlias, allAlias] = support.ndms_profiles
  assert.match(scopeAlias.id, /^ndms-policy:\d+$/)
  assert.match(allAlias.id, /^ndms-policy:\d+$/)
  assert.notEqual(scopeAlias.id, allAlias.id)
  assert.equal(allAlias.all_groups, true)
  assert.deepEqual(support.groups[0].ndms_profiles, [scopeAlias.id])

  for (const full of [await api.config(), await readConfigExport()]) {
    assert.deepEqual(full.ndms_profiles, draft.ndms_profiles)
    assert.deepEqual(full.groups[0].ndms_profiles, [scope])
  }
})
