import assert from 'node:assert/strict'
import { test } from 'node:test'
import { effectScope, ref } from 'vue'
import { openWrtScopeIssueDetails, openWrtScopeIssues, scopeGroupChoice, scopeGroupEligible, scopeIngressOptions } from '../src/domain/openwrtScope.ts'
import { useOpenWrtScopeDiscovery } from '../src/composables/useOpenWrtScopeDiscovery.ts'
import type { Config, Connection, FeatureStatus, Group, RouterInterface } from '../src/types.ts'

function base(): Config {
  return {
    api: { listen: '0.0.0.0:8080', token_file: '/etc/keenproxy/token' },
    lan: { interface: 'br-lan', wan: 'wan' },
    dns: { listen: '0.0.0.0:5354', upstreams: ['https://dns.example/dns-query'], fallback: '' },
    intercept: { mode: 'tproxy', tcp_port: 15001, udp_port: 15002, fwmark: 100, route_table: 100 },
    geoip: { databases: [] },
    connections: [
      { id: 'work-vpn', name: 'Work VPN', type: 'singbox', outbound: { type: 'direct', bind_interface: 'tun0' } },
    ],
    groups: [
      { name: 'Work', target: 'work-vpn', entries: ['example.com', '10.20.0.0/16'] },
    ],
    networks: null,
    clients: null,
    openwrt_scope: {
      ingress: 'br-lan',
      group: 'Work',
      dns_listen: '192.168.1.5:15354',
      dns_upstream: 'udp://10.77.0.53',
      tcp_port: 18082,
      reply_mark: 12,
    },
  }
}

function withGroup(patch: Partial<Group>): Config {
  const config = base()
  Object.assign(config.groups![0]!, patch)
  return config
}

function issuesWith(patch: (config: Config) => void): string[] {
  const config = base()
  patch(config)
  return openWrtScopeIssues(config)
}

test('absent and valid scoped inlets do not block Apply', () => {
  assert.deepEqual(openWrtScopeIssues({ ...base(), openwrt_scope: undefined }), [])
  const config = base()
  assert.deepEqual(openWrtScopeIssues(config), [])
  assert.deepEqual(openWrtScopeIssueDetails(config), [])
})

test('additional WAN names cannot be used for OpenWrt scope ingress or carriers', () => {
  const config = base()
  config.lan.additional_wans = ['tun0', 'br-lan']
  assert.equal(scopeGroupEligible(config, config.groups![0]!), false)
  assert.ok(openWrtScopeIssueDetails(config).some(issue => issue.field === 'ingress'))
})

test('a group with native rule sets cannot be reserved for scoped ingress', () => {
  const config = withGroup({ native_rule_sets: ['list-1'] })
  assert.equal(scopeGroupChoice(config, config.groups![0]!), undefined)
  assert.deepEqual(openWrtScopeIssues(config), ['openwrtScope.issues.groupNativeRuleSets'])
})

test('OpenWrt scope rejects Keenetic NDMS local DNS records', () => {
  assert.deepEqual(issuesWith(config => { config.dns.ndms_records = true }), ['openwrtScope.issues.ndmsUnsupported'])
})

test('group eligibility follows the daemon group and target requirements', () => {
  const config = base()
  assert.equal(scopeGroupEligible(config, config.groups![0]!), true)

  assert.equal(scopeGroupEligible(withGroup({ disabled: true }), withGroup({ disabled: true }).groups![0]!), false)
  assert.equal(scopeGroupEligible(withGroup({ countries: ['RU'] }), withGroup({ countries: ['RU'] }).groups![0]!), false)
  assert.equal(scopeGroupEligible(withGroup({ target: 'block' }), withGroup({ target: 'block' }).groups![0]!), false)
  assert.equal(scopeGroupEligible(withGroup({ entries: ['10.20.0.0/16'] }), withGroup({ entries: ['10.20.0.0/16'] }).groups![0]!), false)
  assert.equal(scopeGroupEligible(withGroup({ entries: ['example.com'] }), withGroup({ entries: ['example.com'] }).groups![0]!), false)
  assert.equal(scopeGroupEligible(
    withGroup({ entries: ['example.com', '203.0.113.0/24'] }),
    withGroup({ entries: ['example.com', '203.0.113.0/24'] }).groups![0]!,
  ), false)
  assert.equal(scopeGroupEligible(
    withGroup({ entries: ['example.com', '10.20.0.0/16', '10.20.0.0/8'] }),
    withGroup({ entries: ['example.com', '10.20.0.0/16', '10.20.0.0/8'] }).groups![0]!,
  ), true)

  const commented = withGroup({ entries: ['example.com # primary', '10.20.0.0/16 # destinations'] })
  assert.equal(scopeGroupEligible(commented, commented.groups![0]!), true)
})

test('a group with a compatible target can be selected before entering private rules', () => {
  const config = withGroup({ entries: [] })
  const group = config.groups![0]!
  assert.equal(scopeGroupChoice(config, group), 'needsRules')
  assert.equal(scopeGroupEligible(config, group), false)
  group.entries = ['10.20.0.0/16', 'example.com']
  assert.equal(scopeGroupChoice(config, group), 'eligible')
  group.target = 'block'
  assert.equal(scopeGroupChoice(config, group), undefined)
})

test('UDP ports groups cannot be reserved for OpenWrt dedicated ingress', () => {
  const config = withGroup({ entries: [], udp_ports: ['3478'] })
  assert.equal(scopeGroupChoice(config, config.groups![0]!), undefined)
  assert.ok(openWrtScopeIssueDetails(config).some(issue => issue.key === 'openwrtScope.issues.groupUDP'))
})

test('group eligibility ignores disabled entries and requires unique names', () => {
  const disabled = withGroup({ disabled_entries: ['10.20.0.0/16'] })
  assert.equal(scopeGroupEligible(disabled, disabled.groups![0]!), false)

  const duplicate = base()
  duplicate.groups!.push({ name: 'Work', target: 'work-vpn', entries: ['other.example', '10.30.0.0/16'] })
  assert.equal(scopeGroupEligible(duplicate, duplicate.groups![0]!), false)
})

test('group eligibility rejects targets the compiler cannot bind to a separate device', () => {
  const targets: Partial<Connection>[] = [
    { disabled: true },
    { subscription: 'feed' },
    { fallback: 'direct' },
    { type: 'wireguard' },
    { outbound: { type: 'direct', bind_interface: 'br-lan' } },
    { outbound: { type: 'direct', bind_interface: 'wan' } },
    { outbound: { type: 'direct', bind_interface: 'lo' } },
    { outbound: { type: 'direct', bind_interface: 'tun0', extra: true } },
    { outbound: { type: 'socks', bind_interface: 'tun0' } },
  ]
  for (const patch of targets) {
    const config = base()
    Object.assign(config.connections![0]!, patch)
    assert.equal(scopeGroupEligible(config, config.groups![0]!), false, JSON.stringify(patch))
  }

  const missing = base()
  missing.connections = []
  assert.equal(scopeGroupEligible(missing, missing.groups![0]!), false)

  const additionalLAN = base()
  additionalLAN.lan.additional_interfaces = ['tun1']
  additionalLAN.connections![0]!.outbound = { type: 'direct', bind_interface: 'tun1' }
  assert.equal(scopeGroupEligible(additionalLAN, additionalLAN.groups![0]!), false)
})

test('prerequisites and ingress use the configured TPROXY LAN set', () => {
  assert.ok(issuesWith((config) => { config.intercept.mode = 'redirect' }).includes('openwrtScope.issues.tproxyRequired'))
  assert.ok(issuesWith((config) => { config.ndms_policy = 'private' }).includes('openwrtScope.issues.ndmsUnsupported'))
  assert.ok(issuesWith((config) => { config.ndms_profiles = [{ id: 'private' }] }).includes('openwrtScope.issues.ndmsUnsupported'))

  for (const ingress of ['lo', 'wan', 'eth9', '', 'br-lan-with-a-very-long-name']) {
    assert.ok(issuesWith((config) => { config.openwrt_scope!.ingress = ingress }).includes('openwrtScope.issues.ingress'), ingress)
  }
  assert.ok(!issuesWith((config) => {
    config.lan.additional_interfaces = ['br-work']
    config.openwrt_scope!.ingress = 'br-work'
  }).includes('openwrtScope.issues.ingress'))
})

test('empty primary ingress and listeners use the Go defaults without mutating the draft', () => {
  const config = base()
  config.lan.interface = ''
  config.openwrt_scope!.ingress = 'br0'
  config.dns.listen = ''
  config.api.listen = ''
  config.intercept.tcp_port = 0
  config.intercept.udp_port = 0
  config.intercept.fwmark = 0
  assert.deepEqual(openWrtScopeIssues(config), [])
  assert.equal(config.lan.interface, '')
  assert.equal(config.dns.listen, '')
  assert.equal(config.intercept.tcp_port, 0)

  for (const port of [5354, 8086, 7901, 7902]) {
    config.openwrt_scope!.tcp_port = port
    config.openwrt_scope!.dns_listen = `192.168.1.5:${port}`
    assert.deepEqual(
      openWrtScopeIssueDetails(config).filter((entry) => entry.key === 'openwrtScope.issues.portConflict')
        .map(({ field, params }) => [field, params]),
      [['dnsListen', { port }], ['tcpPort', { port }]],
    )
  }

  config.connections![0]!.outbound!.bind_interface = 'br0'
  assert.equal(scopeGroupEligible(config, config.groups![0]!), false)
})

test('ingress labels distinguish a missing device from an unavailable inventory', () => {
  const config = base()
  config.lan = { interface: '', wan: 'wan', additional_interfaces: ['br-work', 'lo', 'wan'] }
  config.openwrt_scope!.ingress = 'br-retained'
  const options = (interfaces?: RouterInterface[]) =>
    scopeIngressOptions(config, interfaces).map(({ value, label, state }) => [value, label, state])
  assert.deepEqual(options(), [
    ['br0', 'br0', undefined], ['br-work', 'br-work', undefined], ['br-retained', 'br-retained', undefined],
  ])
  assert.deepEqual(options([]), [
    ['br0', 'br0', 'missing'], ['br-work', 'br-work', 'missing'], ['br-retained', 'br-retained', 'missing'],
  ])
  assert.deepEqual(options([{ name: 'br0', label: ' Home ', up: true }, { name: 'br-work', up: false }]), [
    ['br0', 'Home (br0)', undefined], ['br-work', 'br-work', 'down'], ['br-retained', 'br-retained', 'missing'],
  ])
})

test('scoped DNS listen needs a unicast IPv4 endpoint outside port 53', () => {
  for (const listen of ['192.168.1.5', '192.168.1.5:0', '0.0.0.0:15354', '127.0.0.1:15354', '224.0.0.1:15354', '192.168.1.5:65536']) {
    assert.ok(issuesWith((config) => { config.openwrt_scope!.dns_listen = listen }).includes('openwrtScope.issues.dnsListen'), listen)
  }
  assert.ok(issuesWith((config) => { config.openwrt_scope!.dns_listen = '192.168.1.5:53' }).includes('openwrtScope.issues.dnsListenPort53'))
  assert.ok(!issuesWith((config) => { config.openwrt_scope!.dns_listen = '10.0.0.5:15354' }).includes('openwrtScope.issues.dnsListen'))
  assert.deepEqual(issuesWith((config) => { config.openwrt_scope!.dns_listen = '240.0.0.5:015354' }), [])
})

test('private resolver requires udp:// and an RFC 1918 address', () => {
  for (const upstream of ['10.77.0.53', 'udp://203.0.113.53', 'udp://10.77.0.53:0', 'udp://10.77.0.53:abc', 'tcp://10.77.0.53']) {
    assert.ok(issuesWith((config) => { config.openwrt_scope!.dns_upstream = upstream }).includes('openwrtScope.issues.dnsUpstream'), upstream)
  }
  for (const upstream of ['udp://10.77.0.53', 'udp://172.16.0.1', 'udp://192.168.1.53:05353']) {
    assert.ok(!issuesWith((config) => { config.openwrt_scope!.dns_upstream = upstream }).includes('openwrtScope.issues.dnsUpstream'), upstream)
  }
})

test('listener ports stay distinct and outside ordinary listeners', () => {
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 0 }).includes('openwrtScope.issues.tcpPort'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 53 }).includes('openwrtScope.issues.tcpPort53'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 15354 }).includes('openwrtScope.issues.tcpPort'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 15001 }).includes('openwrtScope.issues.portConflict'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 15002 }).includes('openwrtScope.issues.portConflict'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 8080 }).includes('openwrtScope.issues.portConflict'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.tcp_port = 5354 }).includes('openwrtScope.issues.portConflict'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.dns_listen = '192.168.1.5:5354' }).includes('openwrtScope.issues.portConflict'))
  assert.ok(issuesWith((config) => {
    config.api.listen = '[fe80::1%br-lan]:8080'
    config.openwrt_scope!.tcp_port = 8080
  }).includes('openwrtScope.issues.portConflict'))
  assert.ok(!issuesWith((config) => { config.openwrt_scope!.tcp_port = 18083 }).includes('openwrtScope.issues.tcpPort'))
})

test('OpenWrt scope excludes DNS port 53 from the ordinary TCP redirect range', () => {
  const config = base()
  for (const port of [22, 40, 53]) {
    config.intercept.tcp_port = port
    assert.deepEqual(openWrtScopeIssues(config), ['openwrtScope.issues.redirectRange53'])
    assert.deepEqual(openWrtScopeIssues({ ...config, openwrt_scope: undefined }), [])
  }
  for (const port of [21, 54]) {
    config.intercept.tcp_port = port
    assert.deepEqual(openWrtScopeIssues(config), [])
  }
})

test('scoped TCP ports reserve the configured TCP redirect range', () => {
  const defaultRange = base()
  defaultRange.intercept.tcp_port = 0
  for (const port of [7901, 7917, 7932]) {
    defaultRange.openwrt_scope!.tcp_port = port
    assert.ok(openWrtScopeIssueDetails(defaultRange).some((entry) =>
      entry.field === 'tcpPort' && entry.key === 'openwrtScope.issues.portConflict' && entry.params?.port === port,
    ), `expected default redirect port ${port} to conflict`)
  }
  defaultRange.openwrt_scope!.tcp_port = 7933
  assert.ok(!openWrtScopeIssues(defaultRange).includes('openwrtScope.issues.portConflict'))

  const customRange = base()
  customRange.intercept.tcp_port = 16000
  for (const port of [16000, 16031]) {
    customRange.openwrt_scope!.tcp_port = port
    assert.ok(openWrtScopeIssueDetails(customRange).some((entry) =>
      entry.field === 'tcpPort' && entry.key === 'openwrtScope.issues.portConflict' && entry.params?.port === port,
    ), `expected custom redirect port ${port} to conflict`)
  }
  customRange.openwrt_scope!.tcp_port = 16032
  assert.ok(!openWrtScopeIssues(customRange).includes('openwrtScope.issues.portConflict'))

  const cappedRange = base()
  cappedRange.intercept.tcp_port = 65530
  cappedRange.openwrt_scope!.tcp_port = 65535
  assert.ok(openWrtScopeIssues(cappedRange).includes('openwrtScope.issues.portConflict'))
})

test('reply mark uses unsigned arithmetic and the low conntrack zone bits', () => {
  assert.ok(issuesWith((config) => { config.openwrt_scope!.reply_mark = 0 }).includes('openwrtScope.issues.replyMark'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.reply_mark = 65536 }).includes('openwrtScope.issues.replyMark'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.reply_mark = 0xffffffff }).includes('openwrtScope.issues.replyMarkConflict'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.reply_mark = 0x80000064 }).includes('openwrtScope.issues.replyMarkConflict'))
  assert.ok(!issuesWith((config) => { config.openwrt_scope!.reply_mark = 0x8000000c }).includes('openwrtScope.issues.replyMark'))
  assert.ok(!issuesWith((config) => { config.openwrt_scope!.reply_mark = 0x8000000c }).includes('openwrtScope.issues.replyMarkConflict'))

  const config = base()
  config.intercept.fwmark = 0
  assert.deepEqual(openWrtScopeIssues(config), [])
  config.openwrt_scope!.reply_mark = 0x2001
  assert.ok(openWrtScopeIssues(config).includes('openwrtScope.issues.replyMarkConflict'))
})

test('the selected group must exist once, stay enabled, and carry domains and private prefixes', () => {
  assert.ok(issuesWith((config) => { config.openwrt_scope!.group = '' }).includes('openwrtScope.issues.group'))
  assert.ok(issuesWith((config) => { config.openwrt_scope!.group = 'Missing' }).includes('openwrtScope.issues.group'))

  assert.ok(issuesWith((config) => { config.groups!.push({ ...config.groups![0]! }) }).includes('openwrtScope.issues.groupDuplicate'))
  assert.ok(issuesWith((config) => { config.groups![0]!.disabled = true }).includes('openwrtScope.issues.groupDisabled'))
  assert.ok(issuesWith((config) => { config.groups![0]!.countries = ['RU'] }).includes('openwrtScope.issues.groupGeo'))
  assert.ok(issuesWith((config) => { config.groups![0]!.target = 'block' }).includes('openwrtScope.issues.groupTargetBlock'))
  assert.ok(issuesWith((config) => { config.groups![0]!.entries = ['10.20.0.0/16'] }).includes('openwrtScope.issues.groupDomain'))
  assert.ok(issuesWith((config) => { config.groups![0]!.entries = ['example.com'] }).includes('openwrtScope.issues.groupPrefix'))
  assert.ok(issuesWith((config) => {
    config.groups![0]!.entries = ['example.com', '203.0.113.0/24']
  }).includes('openwrtScope.issues.groupPrefixPrivate'))
  assert.ok(issuesWith((config) => {
    config.groups![0]!.entries = ['example.com', '10.20.0.0/33']
  }).includes('openwrtScope.issues.groupPrefixPrivate'))
  assert.ok(issuesWith((config) => { config.connections![0]!.fallback = 'direct' }).includes('openwrtScope.issues.groupTarget'))
})

test('the scoped listener address cannot overlap a scoped destination prefix', () => {
  const overlap = issuesWith((config) => { config.openwrt_scope!.dns_listen = '10.20.0.5:15354' })
  assert.ok(overlap.includes('openwrtScope.issues.dnsListenOverlap'))
  assert.ok(!issuesWith((config) => { config.openwrt_scope!.dns_listen = '10.21.0.5:15354' }).includes('openwrtScope.issues.dnsListenOverlap'))
  const detail = openWrtScopeIssueDetails((() => {
    const config = base()
    config.openwrt_scope!.dns_listen = '10.20.0.5:15354'
    return config
  })()).find((entry) => entry.key === 'openwrtScope.issues.dnsListenOverlap')
  assert.deepEqual(detail?.params, { prefix: '10.20.0.0/16' })
})

test('issue keys stay unique even when several listeners collide', () => {
  const config = base()
  config.api.listen = '0.0.0.0:18082'
  config.intercept.tcp_port = 18082
  const keys = openWrtScopeIssues(config)
  assert.equal(keys.filter((key) => key === 'openwrtScope.issues.portConflict').length, 1)
  assert.equal(new Set(keys).size, keys.length)
})

const featureStatus: FeatureStatus = { dns: { route: '', checked: '', fallbacks: 0, blocked: 0 }, filters: [] }

test('Network re-entry requests a fresh inventory and ignores previous responses', async (t) => {
  const scope = effectScope()
  t.after(() => scope.stop())
  const visible = ref(false)
  const older = Promise.withResolvers<RouterInterface[]>()
  const newer = Promise.withResolvers<RouterInterface[]>()
  const olderProbe = Promise.withResolvers<FeatureStatus>()
  const newerProbe = Promise.withResolvers<FeatureStatus>()
  const interfaces = t.mock.fn(() => newer.promise)
  interfaces.mock.mockImplementationOnce(() => older.promise)
  const features = t.mock.fn((_probe: boolean) => newerProbe.promise)
  features.mock.mockImplementationOnce(() => olderProbe.promise)
  const discovery = scope.run(() => useOpenWrtScopeDiscovery(() => visible.value, { interfaces, features }))!

  assert.equal(interfaces.mock.callCount(), 0)
  visible.value = true
  visible.value = false
  visible.value = true
  assert.equal(interfaces.mock.callCount(), 2)
  assert.deepEqual(features.mock.calls.map(({ arguments: args }) => args), [[true], [true]])

  const expected = [{ name: 'br0', up: true }]
  newer.resolve(expected)
  newerProbe.resolve({ ...featureStatus, openwrt_scope_available: true })
  await Promise.all([newer.promise, newerProbe.promise])
  older.resolve([{ name: 'br0', up: false }])
  olderProbe.resolve(featureStatus)
  await Promise.all([older.promise, olderProbe.promise])
  assert.deepEqual(discovery.interfaces.value, expected)
  assert.equal(discovery.capability.value, 'available')
})

test('a new applied config invalidates in-flight ingress reports without repeating the scope probe', async (t) => {
  const scope = effectScope()
  t.after(() => scope.stop())
  const revision = ref('old')
  const prior = Promise.withResolvers<RouterInterface[]>()
  const current: RouterInterface[] = [{ name: 'br0', up: true, ingress: 'skipped', ingress_reason: 'no IPv4 address' }]
  const interfaces = t.mock.fn(async () => current)
  interfaces.mock.mockImplementationOnce(() => prior.promise)
  const features = t.mock.fn(async () => featureStatus)
  const discovery = scope.run(() => useOpenWrtScopeDiscovery(() => true, { interfaces, features }, () => revision.value))!
  revision.value = 'new'
  assert.equal(discovery.interfaces.value, undefined)
  await Promise.resolve()
  prior.resolve([{ name: 'br0', up: true, ingress: 'active' }])
  await prior.promise
  assert.deepEqual(discovery.interfaces.value, current)
  assert.equal(features.mock.callCount(), 1)
})

test('Network capability can retry transport and native probe failures, not unsupported or demo responses', async (t) => {
  const scope = effectScope()
  t.after(() => scope.stop())
  const visible = ref(true)
  const features = t.mock.fn(async (_probe: boolean): Promise<FeatureStatus> => ({ ...featureStatus, demo: true }))
  features.mock.mockImplementationOnce(async () => { throw new Error('offline') }, 0)
  features.mock.mockImplementationOnce(async () => ({ ...featureStatus, openwrt_scope_probe_failed: true }), 1)
  features.mock.mockImplementationOnce(async () => featureStatus, 2)
  const discovery = scope.run(() => useOpenWrtScopeDiscovery(() => visible.value, { interfaces: async () => [], features }))!
  await Promise.resolve()
  assert.equal(discovery.capability.value, 'failed')
  discovery.retry()
  await Promise.resolve()
  assert.equal(discovery.capability.value, 'failed')
  discovery.retry()
  await Promise.resolve()
  assert.equal(discovery.capability.value, 'unsupported')
  discovery.retry()
  assert.equal(features.mock.callCount(), 3)
  visible.value = false
  visible.value = true
  await Promise.resolve()
  assert.equal(discovery.capability.value, 'demo')
  discovery.retry()
  assert.equal(features.mock.callCount(), 4)
})
