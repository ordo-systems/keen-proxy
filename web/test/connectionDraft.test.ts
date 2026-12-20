import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  manualConnection,
  importConnections,
  classifyConnectionImport,
  canFallback,
  connectionChain,
  copyConnection,
  editedConnection,
  connectionDetourError,
  connectionErrorKey,
  createTokenValidationGate,
  detourChoices,
  detourSourceError,
  hasDetourDependents,
  isPanelTokenRefusal,
  parseEditedRawProfile,
  removeConnection,
  stageConnectionEdit,
} from '../src/domain/connectionDraft.ts'
import { ApiError } from '../src/apiError.ts'
import { boundRouterInterface, editRouterInterface, routerInterfaceID, routerInterfaceName } from '../src/domain/routerInterface.ts'
import type { Config, Connection } from '../src/types.ts'
import { wireGuardToConf } from '../src/utils/wgconf.ts'
const base = {
  protocol: 'vless',
  name: 'Example',
  id: 'example',
  server: 'vpn.example.test',
  port: '443',
  uuid: '00000000-0000-4000-8000-000000000000',
  security: 'reality',
  sni: 'cover.example.test',
  publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
  shortId: 'ab12',
  flow: 'xtls-rprx-vision',
  fingerprint: 'chrome',
}
test('manual REALITY produces editable sing-box outbound and rejects invalid port', () => {
  const c = manualConnection(base)
  assert.equal(c.outbound?.type, 'vless')
  assert.equal((c.outbound?.tls as any).reality.public_key, base.publicKey)
  assert.throws(() => manualConnection({ ...base, port: '443x' }))
  assert.throws(() => manualConnection({ ...base, uuid: 'invalid' }))
})
test('manual protocols have specific fields and no accidental credentials', () => {
  for (const protocol of ['shadowsocks', 'trojan', 'hysteria2', 'socks']) {
    const c = manualConnection({
      ...base,
      protocol,
      password: 'example-password',
      cipher: 'aes-128-gcm',
      version: '5',
    })
    assert.equal(c.outbound?.type, protocol)
    assert.equal(c.outbound?.uuid, undefined)
  }
  const c = manualConnection({
    ...base,
    protocol: 'wireguard',
    privateKey: 'a',
    peerKey: 'b',
    address: '10.1.0.2/32',
    endpoint: 'vpn.example.test:51820',
  })
  assert.equal(c.wireguard?.peer.endpoint, 'vpn.example.test:51820')
})

test('router interface outbound persists the kernel device, not its label or state', () => {
  const device = { name: 'nwg0', label: '\u042A\u044C', up: false }
  const name = routerInterfaceName(device)
  const fields = { protocol: 'router-interface', id: routerInterfaceID(name, device.name, []), name, routerDevice: device.name }
  const profile = manualConnection(fields)
  assert.deepEqual(JSON.parse(JSON.stringify(profile)), {
    type: 'singbox',
    id: 'nwg0',
    name: device.label,
    outbound: { type: 'direct', bind_interface: 'nwg0' },
  })
  assert.equal(boundRouterInterface(profile), 'nwg0')
  assert.equal(routerInterfaceID(name, device.name, [profile]), 'nwg0-2')
  assert.equal(routerInterfaceID('Direct', device.name, []), 'direct-2')
  assert.throws(() => manualConnection({ ...fields, routerDevice: '' }), /routerDevice/)
})

test('router interface IDs stay outside the failover selector namespace', () => {
  const home: Connection = { id: 'home', name: 'Home', type: 'link', fallback: 'direct' }
  const id = routerInterfaceID('Failover Home', 'nwg0', [home])
  assert.equal(id, 'router-failover-home')
  assert.equal(routerInterfaceID('Failover Home', 'nwg0', [home, { ...home, id }]), `${id}-2`)
  assert.equal(routerInterfaceID('Failover', 'nwg0', [
    { ...home, id: 'failover' }, { ...home, id: '2' },
  ]), 'router-failover')
})

test('router interface names fall back to the kernel name without a firmware label', () => {
  const device = { name: 'wg0', up: true }
  assert.equal(routerInterfaceName(device), 'wg0')
  assert.equal(routerInterfaceName({ ...device, label: '  ' }), 'wg0')
  assert.equal(routerInterfaceName({ ...device, label: ' Home VPN ' }), 'Home VPN')
})

test('only exact bind-interface direct profiles use the simple editor', () => {
  const direct = { type: 'direct', bind_interface: 'wg0' }
  const profile: Connection = { id: 'raw', name: 'Raw', type: 'singbox', outbound: direct }
  assert.equal(boundRouterInterface(profile), 'wg0')
  assert.equal(boundRouterInterface({ ...profile, outbound: { ...direct, routing_mark: 7 } }), undefined)
  assert.equal(boundRouterInterface({ ...profile, outbound: { type: 'direct' } }), undefined)
  assert.equal(boundRouterInterface({ ...profile, outbound: { ...direct, type: 'socks' } }), undefined)
  assert.equal(boundRouterInterface({ ...profile, outbound: undefined, endpoint: direct }), undefined)
})

test('editing a router-interface connection keeps legacy routing references intact', () => {
  const profile: Connection = {
    id: ' WG.EU ', name: 'Office', type: 'singbox', fallback: 'backup', disabled: true,
    outbound: { type: 'direct', bind_interface: 'nwg0' },
  }
  const edited = editRouterInterface(profile, 'Office VPN', 'wg0')
  assert.deepEqual(edited, { ...profile, name: 'Office VPN', outbound: { type: 'direct', bind_interface: 'wg0' } })
  assert.equal(profile.outbound?.bind_interface, 'nwg0')
})

test('file import selects outbounds without importing global routing', () => {
  const profiles = importConnections(
    JSON.stringify({
      outbounds: [
        {
          type: 'vless',
          tag: 'one',
          server: 'vpn.example.test',
          uuid: 'example',
        },
        { type: 'trojan', tag: 'two', password: 'example' },
      ],
      route: { final: 'two' },
      inbounds: [{}],
    }),
    'config.json',
  )
  assert.equal(profiles.length, 2)
  assert.equal(profiles[0]!.name, 'one')
  assert.equal(profiles[0]!.outbound?.tag, undefined)
  assert.equal((profiles[0] as any).route, undefined)
  assert.throws(() =>
    importConnections('{"outbounds":[{"type":"direct"}]}', 'x.json'),
  )
  assert.throws(() =>
    importConnections('x'.repeat(2 * 1024 * 1024 + 1), 'x.txt'),
  )
  assert.throws(() => importConnections('[]', 'x.json'))
})

test('imports a standalone router interface outbound and uses its tag as the display name', () => {
  const { outbound } = manualConnection({
    protocol: 'router-interface', id: 'office', name: 'Office VPN', routerDevice: 'nwg0',
  })
  const tagged = { ...outbound, tag: 'Office VPN' }
  for (const input of [tagged, { outbound: tagged }]) {
    assert.deepEqual(importConnections(JSON.stringify(input), 'profile.json'), [
      { id: '', name: 'Office VPN', type: 'singbox', outbound },
    ])
  }
})

test('mixed JSON imports keep canonical router interface outbounds but not other direct profiles', () => {
  const direct = { type: 'direct', bind_interface: 'wg0' }
  const profiles = importConnections(JSON.stringify({
    outbounds: [
      { type: 'direct', tag: 'plain' },
      { ...direct, tag: 'marked', routing_mark: 7 },
      { ...direct, tag: 'blank', bind_interface: ' ' },
      { ...direct, tag: 'Home VPN' },
      { type: 'socks', tag: 'Proxy', server: 'proxy.example.test' },
    ],
    endpoints: [
      { ...direct, tag: 'not an endpoint' },
      { type: 'wireguard', tag: 'WireGuard' },
    ],
  }), 'config.json')
  assert.deepEqual(profiles, [
    { id: '', name: 'Home VPN', type: 'singbox', outbound: direct },
    { id: '', name: 'Proxy', type: 'singbox', outbound: { type: 'socks', server: 'proxy.example.test' } },
    { id: '', name: 'WireGuard', type: 'singbox', endpoint: { type: 'wireguard' } },
  ])
})

test('WireGuard import rejects commands, unknown options and multiple peers', () => {
  const conf =
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  assert.equal(
    importConnections(conf, 'x.conf')[0]!.wireguard?.address[0],
    '10.1.0.2/32',
  )
  assert.throws(() => importConnections(conf + '\nPostUp=echo bad', 'x.conf'))
  assert.throws(() =>
    importConnections(conf + '\n[Peer]\nPublicKey=c', 'x.conf'),
  )
})

test('ordinary WireGuard accepts DNS metadata and omits it from the tunnel', () => {
  const plain =
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nDNS=1.1.1.1,8.8.8.8\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  const plainWG = importConnections(plain, 'profile.conf')[0]!
  assert.equal(plainWG.type, 'wireguard')
  assert.equal(plainWG.amneziawg, undefined)
  assert.deepEqual(Object.keys(plainWG).sort(), ['id', 'name', 'type', 'wireguard'])
  assert.deepEqual(plainWG.wireguard, {
    private_key: 'a',
    address: ['10.1.0.2/32'],
    peer: { endpoint: 'vpn.example.test:51820', public_key: 'b' },
  })
  const plainRaw = JSON.stringify(plainWG)
  assert.equal(plainRaw.includes('1.1.1.1'), false)
  assert.equal(plainRaw.includes('8.8.8.8'), false)

  const repeated = importConnections(
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nDNS=1.1.1.1\nDNS=9.9.9.9\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820',
    'profile.conf',
  )[0]!
  assert.equal(repeated.wireguard?.peer.endpoint, 'vpn.example.test:51820')
  assert.equal(JSON.stringify(repeated).includes('9.9.9.9'), false)

  const mixed =
    '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nDNS = 1.1.1.1, 2001:DB8::53, ::ffff:192.0.2.1, resolver.example., corp.lan\nMTU=1280\n[Peer]\nPublicKey=b\nPresharedKey=c\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25'
  const connection = importConnections(mixed, 'profile.conf')[0]!
  assert.deepEqual(connection.wireguard, {
    private_key: 'a',
    address: ['10.1.0.2/32'],
    mtu: 1280,
    peer: {
      endpoint: 'vpn.example.test:51820',
      public_key: 'b',
      preshared_key: 'c',
      allowed_ips: ['0.0.0.0/0', '::/0'],
      keepalive: 25,
    },
  })
  const raw = JSON.stringify(connection)
  for (const token of ['1.1.1.1', '2001:DB8::53', '192.0.2.1', 'resolver.example', 'corp.lan'])
    assert.equal(raw.includes(token), false, token)
})

test('WireGuard .conf import defaults bare host prefixes and does not pin the client port', () => {
  const iface = '[Interface]\nPrivateKey=a\nAddress=10.1.0.2, 2001:db8::2, 10.2.0.3/24, 2001:db8:1::2/64\n'
  const peer = '\n[Peer]\nPublicKey=b\nPresharedKey=c\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0'
  for (const port of ['0', '51821', '65535']) {
    const [profile] = importConnections(iface + 'ListenPort=' + port + '\nDNS=1.1.1.1' + peer, 'profile.conf')
    assert.deepEqual(profile?.wireguard, {
      private_key: 'a',
      address: ['10.1.0.2/32', '2001:db8::2/128', '10.2.0.3/24', '2001:db8:1::2/64'],
      peer: { endpoint: 'vpn.example.test:51820', public_key: 'b', preshared_key: 'c', allowed_ips: ['0.0.0.0/0'] },
    })
  }
  for (const port of ['', '-1', '1.5', '65536']) {
    assert.throws(() => importConnections(iface + 'ListenPort=' + port + peer, 'profile.conf'), {
      message: 'Invalid WireGuard ListenPort',
    })
  }
  assert.throws(() => importConnections(iface + peer + '\nListenPort=51821', 'profile.conf'), {
    message: 'Unsupported WireGuard setting: listenport',
  })
})

test('the file wizard recognizes a Windows WireGuard export with a bare address and ListenPort', () => {
  const file = [
    '\uFEFF[Interface]', 'PrivateKey=a', 'Address=192.0.2.10', 'ListenPort=51821',
    '[Peer]', 'PublicKey=b', 'Endpoint=vpn.example.test:51820',
  ].join('\r\n')
  const result = classifyConnectionImport(file, 'client.CONF', 'wireguard')
  assert.equal(result.kind, 'profiles')
  assert.equal(result.profiles.length, 1)
  const [profile] = result.profiles
  assert.equal(profile?.type, 'wireguard')
  assert.deepEqual(profile?.wireguard?.address, ['192.0.2.10/32'])
  assert.equal(profile?.wireguard?.peer.endpoint, 'vpn.example.test:51820')
})

test('ordinary WireGuard rejects invalid DNS metadata, hooks and extra peers', () => {
  const iface = '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n'
  const peer = '[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  for (const dns of [
    'https://resolver.example',
    '999.1.1.1',
    'fe80::1%eth0',
    '1.1.1.1,',
    '1.1.1.1,,8.8.8.8',
    '',
    '192.168.001.1',
    '[2001:db8::1]',
    '2001:\tdb8::53',
    '::ffff:192.168.001.1',
    '2001:db8:::53',
    'b\u00fccher.example',
    '-bad.example',
    'bad-.example',
    'bad..example',
    'a'.repeat(64) + '.example',
  ])
    assert.throws(() => importConnections(iface + 'DNS = ' + dns + '\n' + peer, 'profile.conf'), {
      message: 'invalid DNS metadata',
    })
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nDNS=https://bad.example\n' + peer, 'profile.conf'),
    { message: 'invalid DNS metadata' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nPostUp=echo bad\n' + peer, 'profile.conf'),
    { message: 'Unsupported WireGuard setting: postup' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nPreUp=echo bad\n' + peer, 'profile.conf'),
    { message: 'Unsupported WireGuard setting: preup' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\nTable=off\n' + peer, 'profile.conf'),
    { message: 'Unsupported WireGuard setting: table' },
  )
  assert.throws(
    () => importConnections(iface + 'DNS=1.1.1.1\n' + peer + '\n[Peer]\nPublicKey=c', 'profile.conf'),
    { message: 'Unsupported WireGuard section' },
  )
  assert.throws(() => importConnections(iface + peer + '\nDNS=1.1.1.1', 'profile.conf'), {
    message: 'Unsupported WireGuard setting: dns',
  })
})

const awgProfile = '\uFEFF# keep this profile intact\r\n[Interface]\r\nPrivateKey = private-secret\r\nAddress = 10.1.0.2/32\r\nDNS = 1.1.1.1\r\nJc = 4\r\nJmin = 40\r\nJmax = 70\r\nS1 = 0\r\nS2 = 0\r\nS3 = 12\r\nS4 = 16\r\nH1 = 100-200\r\nH2 = 201-300\r\nH3 = 301-400\r\nH4 = 401-500\r\nI1 = <b 0xc0ffee><r 32><t><c>\r\n[Peer]\r\nPublicKey = peer-key\r\nPresharedKey = psk-secret\r\nEndpoint = vpn.example.test:51820\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\n'

test('AWG imports preserve the complete profile including ranges and CPS data', () => {
  for (const filename of ['profile.conf', 'profile.CONF', 'profile.txt']) {
    const connection = importConnections(awgProfile, filename)[0]!
    assert.equal(connection.type, 'amneziawg')
    assert.equal(connection.amneziawg, awgProfile)
    assert.equal(connection.wireguard, undefined)
  }
  for (const key of ['Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4', 'I1', 'I2', 'I3', 'I4', 'I5', 'HeaderProtectionKey', 'ContentPaddingAddition', 'RandomTrailers', 'DisableCookies', 'RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts']) {
    const profile = `[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n${key.toLowerCase()}=1\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820`
    assert.equal(importConnections(profile, 'x.conf')[0]!.amneziawg, profile)
  }
})

test('editing a serialized AWG draft retains the complete raw profile', () => {
  const imported = importConnections(awgProfile, 'profile.conf')[0]!
  const restored = JSON.parse(JSON.stringify({ ...imported, id: 'awg', name: 'AWG' })) as Connection
  const local = copyConnection(restored)
  const editedText = local.amneziawg!.replace('H1 = 100-200', 'H1 = 500-600')
  const edited = manualConnection({
    protocol: 'amneziawg',
    id: local.id,
    name: 'Edited AWG',
    amneziawg: editedText,
  })
  assert.equal(edited.type, 'amneziawg')
  assert.equal(JSON.parse(JSON.stringify(edited)).amneziawg, editedText)
  assert.equal(restored.amneziawg, awgProfile)
  assert.equal(edited.wireguard, undefined)
})

test('ordinary WireGuard imports remain structured WireGuard profiles', () => {
  const profile = '[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\n[Peer]\nPublicKey=b\nEndpoint=vpn.example.test:51820'
  const connection = importConnections(profile, 'profile.conf')[0]!
  assert.equal(connection.type, 'wireguard')
  assert.equal(connection.amneziawg, undefined)
  assert.equal(connection.wireguard?.peer.endpoint, 'vpn.example.test:51820')
  assert.throws(() => manualConnection({ protocol: 'amneziawg', id: 'awg', name: 'AWG', amneziawg: ' ' }))
})
test('fallback rejects cycles and returns inherited chain without mutations', () => {
  const list: Connection[] = [
    { id: 'a', name: 'A', type: 'link', fallback: 'b' },
    { id: 'b', name: 'B', type: 'link', fallback: 'c' },
    { id: 'c', name: 'C', type: 'link' },
  ]
  assert.equal(canFallback(list, 'c', 'a'), false)
  assert.equal(canFallback(list, 'a', 'a'), false)
  assert.equal(canFallback(list, 'a', 'missing'), false)
  assert.equal(canFallback(list, 'c', 'direct'), true)
  assert.deepEqual(connectionChain(list, 'a'), ['a', 'b', 'c'])
  assert.equal(list[0]!.fallback, 'b')
})
test('import preserves source tag as display name but removes reserved tag from profile', () => {
  const c = importConnections(
    '{"type":"trojan","tag":"My server","server":"vpn.example.test","server_port":443,"password":"example"}',
    'x.json',
  )[0]!
  assert.equal(c.name, 'My server')
  assert.equal(c.outbound?.tag, undefined)
})
test('imported reactive profiles can be copied for validation and saving', async () => {
  const { reactive } = await import('vue')
  const { copyConnection } = await import('../src/domain/connectionDraft.ts')
  const profile = reactive(
    importConnections(
      '{"type":"trojan","server":"vpn.example.test","server_port":443,"password":"example"}',
      'profile.json',
    )[0]!,
  )
  const copy = copyConnection(profile)
  assert.equal(copy.outbound?.password, 'example')
  copy.name = 'Changed'
  assert.notEqual(profile.name, copy.name)
})

test('manual TLS and unencrypted VLESS preserve explicit security choices', () => {
  const plain = manualConnection({ ...base, security: 'none', flow: '' })
  assert.equal(plain.outbound?.tls, undefined)
  assert.equal(plain.outbound?.flow, undefined)
  const tls = manualConnection({
    ...base,
    security: 'tls',
    sni: '',
    fingerprint: '',
  })
  assert.equal(
    (tls.outbound?.tls as { server_name: string }).server_name,
    base.server,
  )
  assert.equal((tls.outbound?.tls as { reality?: unknown }).reality, undefined)
  assert.throws(() => manualConnection({ ...base, publicKey: '' }), /publicKey/)
  assert.throws(
    () => manualConnection({ ...base, publicKey: 'bad' }),
    /publicKey/,
  )
  assert.throws(() => manualConnection({ ...base, shortId: 'abc' }), /shortId/)
  assert.throws(() => manualConnection({ ...base, port: '65536' }), /port/)
  assert.throws(
    () => manualConnection({ ...base, protocol: 'unknown' }),
    /protocol/,
  )
})
test('WireGuard optional values and SOCKS credentials survive manual entry', () => {
  const wg = manualConnection({
    ...base,
    protocol: 'wireguard',
    privateKey: 'a',
    peerKey: 'b',
    address: '10.1.0.2/32, 2001:db8::1/128',
    endpoint: 'vpn.example.test:51820',
    psk: 'c',
    mtu: '1400',
    keepalive: '25',
  }).wireguard!
  assert.equal(wg.mtu, 1400)
  assert.equal(wg.peer.keepalive, 25)
  assert.equal(wg.peer.preshared_key, 'c')
  assert.equal(wg.address.length, 2)
  const socks = manualConnection({
    ...base,
    protocol: 'socks',
    username: 'test',
    password: ' example ',
    version: '',
  }).outbound!
  assert.equal(socks.password, ' example ')
  assert.equal(socks.version, '5')
})
test('manual WireGuard entry defaults bare host prefixes and keeps explicit ones', () => {
  const fields = {
    ...base,
    protocol: 'wireguard',
    privateKey: 'a',
    peerKey: 'b',
    endpoint: 'vpn.example.test:51820',
  }
  const wg = manualConnection({
    ...fields,
    address: '10.1.0.2, 2001:db8::2, 10.2.0.3/24, 2001:db8:1::2/64',
  }).wireguard!
  assert.deepEqual(wg.address, ['10.1.0.2/32', '2001:db8::2/128', '10.2.0.3/24', '2001:db8:1::2/64'])
  assert.equal(wg.peer.endpoint, 'vpn.example.test:51820')
  assert.throws(() => manualConnection({ ...fields, address: '  ' }), /address/)
})
test('imports single-line link names with Unicode and unescaped spaces or tabs', () => {
  const uri = 'vless://11111111-2222-4333-8444-555555555555@example.test:443?security=tls'
  for (const fragment of ['#\u{1F1E9}\u{1F1EA}', '#\u{1F1E9}\u{1F1EA} \u0413\u0435\u0440\u043C\u0430\u043D\u0438\u044F', '#Berlin\tDE', '#Berlin%20DE']) {
    const link = uri + fragment
    assert.equal(importConnections(link, 'profile.txt')[0]!.link, link)
  }
  for (const link of [
    'vless://user@exam ple.test:443#Berlin',
    uri + ' &sni=example.test#Berlin',
    uri + '\n#Berlin',
    ...['\v', '\f', '\u0085', '\u2028', '\u2029'].map(separator =>
      uri + '#Berlin' + separator + uri + '#Second link'),
    uri + '#Berlin\n' + uri + '#Second link',
    'vless://#Berlin',
  ]) {
    assert.throws(() => importConnections(link, 'profile.txt'), /Invalid connection link/)
  }
})

test('imports links and endpoint wrappers while rejecting malformed containers', () => {
  assert.equal(importConnections('vless://example', 'x.txt')[0]!.type, 'link')
  assert.deepEqual(
    importConnections('tt://?example', 'x.txt')[0],
    { id: '', name: '', type: 'link', link: 'tt://?example' },
  )
  assert.equal(
    importConnections(
      '{"endpoint":{"type":"wireguard","tag":"one"}}',
      'x.json',
    )[0]!.endpoint?.type,
    'wireguard',
  )
  assert.equal(
    importConnections('{"type":"wireguard"}', 'x.json')[0]!.endpoint?.type,
    'wireguard',
  )
  for (const text of [
    '',
    '{"outbounds":{}}',
    '{"outbound":{}}',
    '{"endpoints":{}}',
    '{"type":2}',
    '{',
  ])
    assert.throws(() => importConnections(text, 'x.json'))
})
test('WireGuard file parsing preserves supported optional fields and rejects invalid input', () => {
  const file =
    '\uFEFF# test\n[Interface]\nPrivateKey=a\nAddress=10.1.0.2/32\nMTU=1400\n\n[Peer]\nPublicKey=b\nPresharedKey=c\nEndpoint=vpn.example.test:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25'
  const wg = importConnections(file, 'x.CONF')[0]!.wireguard!
  assert.equal(wg.mtu, 1400)
  assert.equal(wg.peer.keepalive, 25)
  assert.equal(wg.peer.allowed_ips?.length, 2)
  assert.equal(wg.peer.preshared_key, 'c')
  for (const bad of [
    file.replace('MTU=1400', 'MTU=invalid'),
    file.replace('PersistentKeepalive=25', 'PersistentKeepalive=invalid'),
    file.replace('[Peer]', '[Unknown]'),
    '[Interface]\nInvalid line',
    '[Interface]\nAddress=10.1.0.2/32',
  ])
    assert.throws(() => importConnections(bad, 'x.conf'))
})

test('WireGuard import accumulates repeated addresses and allowed IPs in export order', () => {
  const file = `
[Interface]
PrivateKey = a
Address = 10.1.0.2/32, fd00::2/128
Address = 10.2.0.2/32
[Peer]
PublicKey = b
Endpoint = vpn.example.test:51820
AllowedIPs = 192.0.2.0/24
AllowedIPs = 2001:db8::/32, 198.51.100.0/24
`
  const wg = importConnections(file, 'profile.conf')[0]!.wireguard!
  assert.deepEqual(wg.address, ['10.1.0.2/32', 'fd00::2/128', '10.2.0.2/32'])
  assert.deepEqual(wg.peer.allowed_ips, ['192.0.2.0/24', '2001:db8::/32', '198.51.100.0/24'])
  assert.deepEqual(importConnections(wireGuardToConf(wg), 'export.conf')[0]!.wireguard, wg)
})
test('port bounds, TLS activation and REALITY options are preserved exactly', () => {
  for (const port of ['1', '65535'])
    assert.equal(
      manualConnection({ ...base, port }).outbound?.server_port,
      Number(port),
    )
  assert.throws(() => manualConnection({ ...base, port: '0' }), /port/)
  const c = manualConnection({ ...base, fingerprint: 'firefox' }).outbound!
    .tls as {
    enabled: boolean
    utls: { enabled: boolean; fingerprint: string }
    reality: { enabled: boolean; short_id: string }
  }
  assert.equal(c.enabled, true)
  assert.equal(c.utls.enabled, true)
  assert.equal(c.utls.fingerprint, 'firefox')
  assert.equal(c.reality.enabled, true)
  assert.equal(c.reality.short_id, 'ab12')
  const empty = manualConnection({ ...base, shortId: '' }).outbound!.tls as {
    reality: { short_id: string }
  }
  assert.equal(empty.reality.short_id, '')
  const { sni, ...withoutSni } = base
  assert.equal(
    (
      manualConnection({ ...withoutSni, security: 'tls' }).outbound!.tls as {
        server_name: string
      }
    ).server_name,
    base.server,
  )
})
test('WireGuard rejects each missing required field independently', () => {
  const lines = [
    '[Interface]',
    'PrivateKey=a',
    'Address=10.1.0.2/32',
    '[Peer]',
    'PublicKey=b',
    'Endpoint=vpn.example.test:51820',
  ]
  for (const index of [1, 2, 4, 5])
    assert.throws(() =>
      importConnections(
        lines.filter((_, i) => i !== index).join('\n'),
        'x.conf',
      ),
    )
})
test('file size boundary and valid fallback termination remain usable', () => {
  const link = 'vless://example'
  assert.equal(
    importConnections(link + ' '.repeat(2 * 1024 * 1024 - link.length), 'x.txt')
      .length,
    1,
  )
  const list: Connection[] = [
    { id: 'a', name: 'A', type: 'link' },
    { id: 'b', name: 'B', type: 'link' },
  ]
  assert.equal(canFallback(list, 'a', ''), true)
  assert.equal(canFallback(list, 'a', 'b'), true)
  assert.deepEqual(connectionChain(list, 'missing'), ['missing'])
})
test('fallback follows the selected profile rather than a different list entry', () => {
  const list: Connection[] = [
    { id: 'a', name: 'A', type: 'link' },
    { id: 'b', name: 'B', type: 'link', fallback: 'c' },
    { id: 'c', name: 'C', type: 'link', fallback: 'b' },
  ]
  assert.equal(canFallback(list, 'a', 'b'), false)
})
test('deleting a standalone profile mutates the canonical draft, not a filtered display copy', () => {
  const canonical: Connection[] = [
    { id: 'plain', name: 'Plain', type: 'link' },
    { id: 'feed-a', name: 'A', type: 'link', subscription: 'feed' },
    { id: 'other', name: 'Other', type: 'link' },
  ]
  // The Connections view displays a filtered copy without subscription members.
  const display = canonical.filter((c) => !c.subscription)
  removeConnection(canonical, display[0]!.id)
  assert.deepEqual(canonical.map((c) => c.id), ['feed-a', 'other'])
  // Unknown IDs leave the draft untouched.
  removeConnection(canonical, 'missing')
  assert.equal(canonical.length, 2)
})

test('reimporting a profile keeps its disabled state and fallback', () => {
  const previous: Connection = {
    id: 'fi',
    name: 'Finland',
    type: 'link',
    link: 'vless://old',
    disabled: true,
    fallback: 'nl',
  }
  const rebuilt: Connection = { id: 'fi', name: 'Finland', type: 'link', link: 'vless://new' }
  const saved = editedConnection(previous, rebuilt)
  assert.equal(saved.disabled, true)
  assert.equal(saved.fallback, 'nl')
  assert.equal(saved.link, 'vless://new')
  assert.equal(editedConnection(null, rebuilt), rebuilt)
})

const detouredVLESS: Connection = {
  id: 'vless', name: 'VLESS', type: 'link',
  link: `vless://${base.uuid}@192.0.2.3:443`,
  detour: 'awg',
}

function carrier(id: string, host = '203.0.113.1'): Connection {
  return { id, name: id, type: 'amneziawg', amneziawg: awgProfile.replace('vpn.example.test', host) }
}

function wireGuardTunnel(id: string, endpoint = '198.51.100.1:51820'): Connection {
  return {
    id, name: id, type: 'wireguard',
    wireguard: { private_key: 'private-key', address: ['10.2.0.2/32'], peer: { public_key: 'peer-key', endpoint } },
  }
}

function routerCarrier(id: string): Connection {
  const [profile] = importConnections('{"type":"direct","bind_interface":"wg0","tag":"Router VPN"}', 'profile.json')
  return { ...profile!, id }
}

const trojanLink: Connection = {
  id: 'trojan', name: 'Trojan', type: 'link',
  link: 'trojan://secret@192.0.2.8:443?security=tls&sni=proxy.example#Example proxy',
}

function detourConfig(...connections: Connection[]): Config {
  return {
    api: { listen: ':8080', token_file: 'panel.token' },
    lan: { interface: 'br0', wan: 'eth0' },
    dns: { listen: ':5353', upstreams: ['tls://dns.example'], fallback: '' },
    intercept: { mode: 'redirect', tcp_port: 12345, udp_port: 12346, fwmark: 1, route_table: 100 },
    geoip: { databases: [] },
    connections, groups: [], networks: [], clients: [],
  }
}

test('the detour picker requires standalone IP-addressed VLESS without its own raw detour', () => {
  assert.equal(detourSourceError(detouredVLESS), undefined)
  assert.equal(detourSourceError({ ...detouredVLESS, link: `VLESS://${base.uuid}@[2001:db8::1]:443` }), undefined)
  assert.equal(detourSourceError({ ...detouredVLESS, link: `vless://${base.uuid}@server.example:443` }), 'connection_detour_source')
  assert.equal(detourSourceError({ ...detouredVLESS, link: `vless://${base.uuid}@192.0.2.3` }), 'connection_detour_source')
  assert.equal(detourSourceError({ ...detouredVLESS, link: 'vless://192.0.2.3:443' }), 'connection_detour_source')
  assert.equal(detourSourceError({ ...detouredVLESS, link: `trojan://password@192.0.2.3:443` }), 'connection_detour_source')
  assert.equal(detourSourceError({ ...detouredVLESS, subscription: 'feed' }), 'connection_detour_source')

  const raw = manualConnection({ ...base, server: '2001:db8::1' })
  assert.equal(detourSourceError(raw), undefined)
  assert.equal(detourSourceError({ ...raw, outbound: { ...raw.outbound, server: '[2001:db8::1]' } }), 'connection_detour_source')
  assert.equal(detourSourceError({ ...raw, outbound: { ...raw.outbound, server: 'fe80::1%eth0' } }), 'connection_detour_source')
  assert.equal(detourSourceError({ ...raw, endpoint: raw.outbound, outbound: undefined }), 'connection_detour_source')
  for (const [key, value] of [['detour', 'awg'], ['DETOUR', ''], ['DeTour', null]]) {
    assert.equal(
      detourSourceError({ ...raw, outbound: { ...raw.outbound, [key as string]: value } }),
      'connection_detour_raw',
    )
  }
  assert.equal(connectionErrorKey(new Error('connection "vless": detour: incompatible TLS options')), 'dialog.errDetourConfig')
})

test('raw editors and imports reject a detour outside the profile without changing legacy inner detours', () => {
  const outbound = { type: 'vless', server: '192.0.2.3', DeToUr: 'legacy' }
  const endpoint = { type: 'wireguard', detour: 'legacy' }
  for (const { wrapper, raw } of [{ wrapper: { outbound }, raw: outbound }, { wrapper: { endpoint }, raw: endpoint }]) {
    assert.deepEqual(parseEditedRawProfile(JSON.stringify(wrapper)), wrapper)
    assert.deepEqual(parseEditedRawProfile(JSON.stringify(raw)), wrapper)
    assert.deepEqual(importConnections(JSON.stringify(wrapper), 'profile.json')[0], {
      id: '', name: '', type: 'singbox', ...wrapper,
    })
    for (const parse of [parseEditedRawProfile, (input: string) => importConnections(input, 'profile.json')]) {
      assert.throws(() => parse(JSON.stringify({ ...wrapper, DeToUr: '' })), (error) => {
        assert.equal(connectionErrorKey(error), 'dialog.errDetourWrapper')
        return true
      })
    }
  }
})

test('carrier choices only offer native IP tunnels and retain the selected disabled carrier', () => {
  const retained = { ...carrier('awg'), disabled: true, fallback: 'direct' }
  const list = [
    retained, carrier('ipv6', '[2001:db8::1]'), carrier('self'), carrier('direct'),
    wireGuardTunnel('wg'), wireGuardTunnel('wg-domain', 'peer.example.test:51820'),
    wireGuardTunnel('wg-scoped', '[fe80::1%eth0]:51820'), wireGuardTunnel('wg-port', '198.51.100.1:65536'),
    carrier('hostname', 'vpn.example.test'), carrier('unbracketed', '2001:db8::1'), carrier('scoped', '[fe80::1%eth0]'),
    { ...carrier('disabled'), disabled: true }, { ...carrier('member'), subscription: 'feed' },
    { ...carrier('chained'), detour: 'ipv6' }, detouredVLESS,
  ]
  assert.deepEqual(detourChoices(list, 'self', retained.id).map((c) => c.id), ['awg', 'ipv6', 'wg'])
  assert.deepEqual(detourChoices(list, 'self').map((c) => c.id), ['ipv6', 'wg'])
  assert.equal(connectionDetourError(list, detouredVLESS), undefined)
  assert.equal(connectionDetourError(list, { ...detouredVLESS, detour: 'hostname' }), 'connection_detour_carrier')
})

test('router-interface carrier choices depend on both the source and the exact carrier shape', () => {
  const router = routerCarrier('router')
  const native = carrier('awg')
  const retained = { ...routerCarrier('retained'), disabled: true, fallback: 'direct' }
  const list = [
    native, router, retained, routerCarrier('direct'), routerCarrier(trojanLink.id),
    { ...routerCarrier('subscription'), subscription: 'feed' },
    { ...routerCarrier('chained'), detour: native.id },
    { ...routerCarrier('endpoint'), endpoint: { type: 'wireguard' } },
    { ...routerCarrier('extra'), outbound: { ...router.outbound, udp_fragment: true } },
    { ...routerCarrier('empty'), outbound: { ...router.outbound, bind_interface: ' ' } },
    { ...routerCarrier('long'), outbound: { ...router.outbound, bind_interface: 'vpn1234567890123' } },
    { ...routerCarrier('nul'), outbound: { ...router.outbound, bind_interface: 'wg0\0wg1' } },
  ]
  const ids = (source: Connection, keep?: string) => detourChoices(list, source.id, keep, source).map(c => c.id)
  assert.deepEqual(ids(trojanLink), [router.id])
  assert.deepEqual(ids(trojanLink, retained.id), [router.id, retained.id])
  assert.deepEqual(ids(detouredVLESS), [native.id, router.id, trojanLink.id])
  assert.deepEqual(ids({ ...trojanLink, subscription: 'feed' }), [])
  assert.equal(connectionDetourError(list, { ...trojanLink, detour: native.id }), 'connection_detour_source')
  assert.equal(connectionDetourError(list, { ...trojanLink, detour: router.id }), undefined)
  assert.equal(connectionDetourError(list, { ...trojanLink, detour: 'extra' }), 'connection_detour_carrier')
})

test('router-interface sources support native WG/AWG and recognized client formats without admitting arbitrary raw endpoints', () => {
  const router = routerCarrier('router')
  const raw: Connection = {
    id: 'raw', name: 'Raw Trojan', type: 'singbox',
    outbound: {
      type: 'trojan', server: '2001:db8::8', server_port: 443, password: 'secret',
      tls: { enabled: true, server_name: 'proxy.example' }, connect_timeout: '5s', udp_fragment: true,
    },
  }
  const socks = { ...raw, outbound: { type: 'socks', server: '10.0.0.5', server_port: 1080 } }
  const vmess = btoa(JSON.stringify({ add: '192.0.2.8', port: 443, id: base.uuid }))
  const ss = btoa('aes-128-gcm:secret@192.0.2.8:8388')
  for (const source of [
    wireGuardTunnel('wg'), carrier('awg'), detouredVLESS, raw, trojanLink,
    { ...raw, outbound: { ...raw.outbound, server: '0ff0::2' } },
    ...[{ version: '4a' }, { udp_over_tcp: true }, { udp_over_tcp: { enabled: true } }].map(options => ({
      ...socks, outbound: { ...socks.outbound, ...options },
    })),
    ...[
      `vmess://${vmess}`, `ss://${ss}`, 'hy2://secret@[2001:db8::8]:443,2000-3000',
      `tuic://${base.uuid}:secret@192.0.2.8:443`, 'anytls://secret@192.0.2.8:443',
      'hysteria2://secret@192.0.2.8',
    ].map(link => ({ ...trojanLink, link })),
  ]) {
    assert.deepEqual(detourChoices([router], source.id, undefined, source), [router])
    assert.equal(connectionDetourError([router], { ...source, detour: router.id }), undefined)
  }
  // The real API, not the picker, decodes the opaque TrustTunnel payload.
  const opaque = { ...trojanLink, link: 'tt://?EXPORTED_TLV' }
  assert.deepEqual(detourChoices([router], opaque.id, undefined, opaque), [router])
  for (const source of [
    wireGuardTunnel('wg', 'vpn.example:51820'),
    wireGuardTunnel('wg', '[::ffff:127.0.0.1]:51820'),
    { ...trojanLink, link: 'trojan://secret@proxy.example:443' },
    { ...trojanLink, link: 'foo://secret@192.0.2.8:443' },
    { ...trojanLink, link: 'socks5://192.0.2.8:1080' },
    { ...raw, outbound: { ...raw.outbound, server: 'proxy.example' } },
    ...['127.0.0.1', '::', '0:0:0:0:0:0:0:1', '::ffff:224.0.0.1', 'ff02::2', 'fe80::1%wg0'].map(server => ({
      ...raw, outbound: { ...raw.outbound, server },
    })),
    { ...raw, outbound: { ...raw.outbound, type: 'ssh' } },
    { ...raw, outbound: undefined, endpoint: { type: 'wireguard' } },
  ]) {
    assert.deepEqual(detourChoices([router], source.id, undefined, source), [])
    assert.equal(connectionDetourError([router], { ...source, detour: router.id }), 'connection_detour_source')
  }
  assert.equal(connectionDetourError([router], { ...raw, detour: router.id, outbound: { ...raw.outbound, dEtOuR: '' } }), 'connection_detour_raw')
  for (const extra of [{ bind_interface: 'wan' }, { Domain_Resolver: 'wan-dns' }, { tls: { ech: { enabled: true } } }]) {
    assert.equal(connectionDetourError([router], { ...raw, detour: router.id, outbound: { ...raw.outbound, ...extra } }), 'connection_detour_config')
  }
  for (const options of [{}, { network: 'tcp' }, { udp_over_tcp: { enabled: false } }, {
    udp_over_tcp: { enabled: true, Enabled: false },
  }]) {
    assert.equal(connectionDetourError([router], {
      ...socks, detour: router.id, outbound: { ...socks.outbound, ...options },
    }), 'connection_detour_config')
  }
})

test('all supported source and native tunnel carrier pairs allow one typed edge', () => {
  for (const outer of [carrier('awg'), wireGuardTunnel('wg')]) {
    const sources = [
      carrier('inner-awg', '[2001:db8::1]'), wireGuardTunnel('inner-wg'),
      detouredVLESS, manualConnection({ ...base, server: '2001:db8::1' }),
    ].map((source) => ({ ...source, detour: outer.id }))
    const list = [outer, ...sources]
    for (const source of sources) assert.equal(connectionDetourError(list, source), undefined)
  }
  assert.equal(detourSourceError(carrier('hostname', 'peer.example.test')), 'connection_detour_source')
  assert.equal(detourSourceError(wireGuardTunnel('scoped', '[fe80::1%eth0]:51820')), 'connection_detour_source')
  const bracketedIPv4 = wireGuardTunnel('bracketed', '[198.51.100.20]:51820')
  assert.equal(detourSourceError(bracketedIPv4), 'connection_detour_source')
  assert.deepEqual(detourChoices([bracketedIPv4], 'other'), [])
  assert.equal(connectionDetourError([bracketedIPv4], { ...detouredVLESS, detour: bracketedIPv4.id }), 'connection_detour_carrier')
  const inner = carrier('inner')
  const router = routerCarrier('router')
  for (const port of [0, 5000]) {
    const awg = { ...inner, amneziawg: inner.amneziawg!.replace('[Interface]', `[Interface]\r\nListenPort = ${port} # fixed port`) }
    assert.equal(detourSourceError(awg), port ? 'connection_detour_config' : undefined)
    assert.deepEqual(detourChoices([awg], 'other'), [awg])
    assert.deepEqual(detourChoices([router], awg.id, undefined, awg), [router])
    assert.equal(connectionDetourError([router], { ...awg, detour: router.id }), undefined)
  }
})

test('staging rejects a second edge in either direction, including when renaming a disabled carrier', async () => {
  const outer = wireGuardTunnel('outer')
  const middle = { ...carrier('middle'), disabled: true }
  const child = { ...detouredVLESS, detour: middle.id, disabled: true }
  const config = detourConfig(child, middle, outer)
  const validate = async () => assert.fail('Invalid chain reached server validation')
  assert.deepEqual(detourChoices(config.connections!, middle.id), [])
  await assert.rejects(stageConnectionEdit(config, middle, { ...middle, id: 'renamed', detour: outer.id }, validate, () => true), {
    message: 'connection_detour_chain',
  })
  assert.deepEqual(config.connections, [child, middle, outer])
  const chained = { ...middle, disabled: false, detour: outer.id }
  const standalone = { ...child, detour: undefined }
  const reverse = detourConfig(outer, chained, standalone)
  assert.deepEqual(detourChoices(reverse.connections!, standalone.id), [outer])
  await assert.rejects(stageConnectionEdit(reverse, standalone, child, validate, () => true), {
    message: 'connection_detour_chain',
  })
  assert.deepEqual(reverse.connections, [outer, chained, standalone])
})

test('staging retains a configured disabled WireGuard carrier but forbids selecting it for a new edge', async () => {
  const outer = { ...wireGuardTunnel('outer'), disabled: true, fallback: 'direct' }
  const source = { ...detouredVLESS, detour: outer.id }
  const config = detourConfig(outer, source)
  await stageConnectionEdit(config, source, { ...source, name: 'Renamed' }, async (candidate) => {
    assert.equal(candidate.connections![1]!.detour, outer.id)
  }, () => true)
  await assert.rejects(stageConnectionEdit(config, null, { ...source, id: 'new' }, async () => {
    assert.fail('New disabled carrier reached server validation')
  }, () => true), { message: 'connection_detour_carrier' })
})

test('reimport preserves the hop and fallback or requires an explicit clear', async () => {
  const previous = { ...detouredVLESS, fallback: 'spare', disabled: true }
  const outer = carrier(previous.detour!)
  const config = detourConfig(outer, previous)
  const raw = manualConnection({ ...base, id: previous.id, server: '192.0.2.9' })
  assert.deepEqual(editedConnection(previous, raw), {
    ...raw, disabled: true, fallback: 'spare', detour: 'awg',
  })
  const incompatible = { ...raw, outbound: { ...raw.outbound, dEtOuR: '' } }
  const validate = async () => assert.fail('Invalid reimport reached server validation')
  await assert.rejects(stageConnectionEdit(config, previous, editedConnection(previous, incompatible), validate, () => true), {
    message: 'connection_detour_raw',
  })
  const hostname = { ...raw, outbound: { ...raw.outbound, server: 'example.test' } }
  await assert.rejects(stageConnectionEdit(config, previous, editedConnection(previous, hostname), validate, () => true), {
    message: 'connection_detour_source',
  })
  const cleared = editedConnection(previous, incompatible, '')
  assert.equal(Object.hasOwn(cleared, 'detour'), false)
  assert.equal(cleared.fallback, 'spare')
  assert.deepEqual(cleared.outbound, incompatible.outbound)
  assert.equal(previous.detour, 'awg')
})

test('carrier rename rewrites only typed references in the validated copy and shared draft', async () => {
  const awg = carrier('awg')
  const source = { ...detouredVLESS, fallback: 'awg', disabled: true }
  const raw: Connection = { id: 'raw', name: 'Raw', type: 'singbox', outbound: { type: 'socks', detour: 'awg' } }
  const config = detourConfig(awg, source, raw)
  config.dns.connection = 'awg'
  config.geoip.download_via = 'awg'
  config.groups!.push({ name: 'Rules', entries: [], target: 'awg' })
  config.networks!.push({ name: 'LAN', cidr: '192.0.2.0/24', mode: 'split', target: 'awg' })
  config.clients!.push({ name: 'Client', mac: '02:00:00:00:00:02', target: 'awg' })
  const check = (draft: Config) => {
    assert.equal(draft.connections![0]!.id, 'new-awg')
    assert.equal(draft.connections![1]!.detour, 'new-awg')
    assert.equal(draft.connections![1]!.fallback, 'new-awg')
    assert.equal(draft.connections![2]!.outbound?.detour, 'awg')
    assert.equal(draft.dns.connection, 'new-awg')
    assert.equal(draft.geoip.download_via, 'new-awg')
    assert.equal(draft.groups![0]!.target, 'new-awg')
    assert.equal(draft.networks![0]!.target, 'new-awg')
    assert.equal(draft.clients![0]!.target, 'new-awg')
  }
  await stageConnectionEdit(config, awg, { ...awg, id: 'new-awg' }, async (candidate) => {
    check(candidate)
    assert.equal(config.connections![0], awg)
    assert.equal(source.detour, 'awg')
  }, () => true)
  check(config)
})

test('editing the GeoIP download connection validates the replacement before changing the draft', async () => {
  const source: Connection = { id: 'proxy', name: 'Proxy', type: 'link', link: 'socks5://203.0.113.1:1080' }
  const config = detourConfig(source)
  config.geoip.download_via = source.id
  const next: Connection = { id: 'renamed', name: 'Proxy', type: 'singbox', outbound: { type: 'direct' } }
  const rejected = new Error('geoip.download_via: unsupported connection')
  await assert.rejects(stageConnectionEdit(config, source, next, async candidate => {
    assert.equal(candidate.geoip.download_via, next.id)
    assert.deepEqual(candidate.connections, [next])
    throw rejected
  }, () => true), rejected)
  assert.equal(connectionErrorKey(rejected), 'dialog.errGeoIPDownloadVia')
  assert.equal(config.geoip.download_via, source.id)
  assert.deepEqual(config.connections, [source])
})

test('detour validation cannot stage an edit after its form or in-place draft changes', async () => {
  for (const firstChange of ['form', 'draft'] as const) {
    const awg = carrier('awg')
    const { detour, ...source } = detouredVLESS
    const config = detourConfig(awg, source)
    const response = Promise.withResolvers<void>()
    let current = true
    const pending = stageConnectionEdit(config, source, { ...source, detour }, () => response.promise, () => current)
    assert.equal(config.connections![1], source)
    if (firstChange === 'form') current = false
    else awg.disabled = true
    response.resolve()
    await assert.rejects(pending, { message: 'draft_changed' })
    assert.equal(config.connections![1], source)
    assert.equal(config.connections![1]!.detour, undefined)
  }
})

test('carrier deletion rechecks typed dependents until the disabled VLESS draft explicitly clears the hop', async () => {
  const awg = carrier('awg')
  const raw: Connection = { id: 'raw', name: 'Raw', type: 'singbox', outbound: { type: 'socks', detour: 'awg' } }
  const config = detourConfig(awg, raw)
  const list = config.connections!
  assert.equal(hasDetourDependents(list, awg.id), false)
  const source = { ...detouredVLESS, disabled: true }
  list.push(source)
  assert.equal(removeConnection(list, awg.id), false)
  assert.equal(list[0], awg)
  await assert.rejects(
    stageConnectionEdit(config, awg, carrier('awg', 'vpn.example.test'), async () => assert.fail('Invalid carrier reached validation'), () => true),
    { message: 'connection_detour_carrier' },
  )
  await stageConnectionEdit(config, source, editedConnection(source, source, ''), async (candidate) => {
    assert.equal(Object.hasOwn(candidate.connections![2]!, 'detour'), false)
  }, () => true)
  const cleared = list[2]!
  assert.equal(cleared.disabled, true)
  assert.equal(Object.hasOwn(cleared, 'detour'), false)
  assert.equal(removeConnection(list, awg.id), true)
  assert.deepEqual(list, [raw, cleared])
})

test('router-interface edges use copied validation, retain a disabled carrier, and follow its ID', async () => {
  const router = routerCarrier('router')
  const config = detourConfig(router, trojanLink)
  const source = editedConnection(trojanLink, trojanLink, router.id)
  const rejected = new Error('connection "trojan": detour: unsupported profile option')
  await assert.rejects(stageConnectionEdit(config, trojanLink, source, async (candidate) => {
    assert.deepEqual(candidate.connections, [router, source])
    assert.equal(config.connections![1], trojanLink)
    throw rejected
  }, () => true), rejected)
  assert.equal(config.connections![1], trojanLink)
  await stageConnectionEdit(config, trojanLink, source, async (candidate) => {
    assert.equal(candidate.connections![1]!.detour, router.id)
    assert.equal(config.connections![1], trojanLink)
  }, () => true)
  const renamed = { ...router, id: 'router-vpn', disabled: true }
  await stageConnectionEdit(config, router, renamed, async (candidate) => {
    assert.equal(candidate.connections![1]!.detour, renamed.id)
    assert.equal(source.detour, router.id)
  }, () => true)
  assert.equal(source.detour, renamed.id)
  assert.equal(removeConnection(config.connections!, renamed.id), false)
  const edit = editedConnection(source, { ...source, name: 'Renamed Trojan' })
  await stageConnectionEdit(config, source, edit, async (candidate) => {
    assert.equal(candidate.connections![1]!.detour, renamed.id)
  }, () => true)
  await assert.rejects(stageConnectionEdit(config, null, { ...source, id: 'new' }, async () => {
    assert.fail('New disabled carrier reached server validation')
  }, () => true), { message: 'connection_detour_carrier' })
  await stageConnectionEdit(config, edit, editedConnection(edit, edit, ''), async () => {}, () => true)
  assert.equal(removeConnection(config.connections!, renamed.id), true)
  assert.equal(config.connections![0]!.detour, undefined)
})

test('WireGuard field errors from Add and Edit identify the field and leave the draft unchanged', async () => {
  const messages: [string, string][] = [
    ['invalid configuration:\n  connection "wg": peer.endpoint: port must be a number from 1 to 65535', 'dialog.errWGEndpoint'],
    ['connection "wg": wireguard peer.endpoint: missing host; correct the connection and apply', 'dialog.errWGEndpoint'],
    ['invalid configuration:\n  connection "wg": private_key: must be a 32-byte key in standard base64', 'dialog.errWGPrivateKey'],
    ['invalid configuration:\n  connection "wg": peer.public_key: must be a 32-byte key in standard base64', 'dialog.errWGPublicKey'],
    ['connection "wg": wireguard peer.preshared_key: must be a 32-byte key in standard base64; correct the connection and apply', 'dialog.errWGPresharedKey'],
    ['invalid configuration:\n  connection "wg": peer.allowed_ips[1]: must be a CIDR prefix', 'dialog.errWGAllowedIPs'],
  ]
  for (const [message, key] of messages) assert.equal(connectionErrorKey(new Error(message)), key)

  const existing = wireGuardTunnel('wg')
  const config = detourConfig(existing)
  const before = structuredClone(config)
  const badPort = { ...existing, wireguard: { ...existing.wireguard!, peer: { ...existing.wireguard!.peer, endpoint: '198.51.100.1:0' } } }
  const shortPSK = 'c2hvcnQ='
  const added = { ...existing, id: 'new-wg', wireguard: { ...existing.wireguard!, peer: { ...existing.wireguard!.peer, preshared_key: shortPSK } } }
  const cases: [Connection | null, Connection, string, string][] = [
    [existing, badPort, messages[0]![0], 'dialog.errWGEndpoint'],
    [null, added, 'invalid configuration:\n  connection "new-wg": peer.preshared_key: must be a 32-byte key in standard base64', 'dialog.errWGPresharedKey'],
  ]
  for (const [previous, edited, message, key] of cases) {
    await assert.rejects(stageConnectionEdit(config, previous, edited, async () => { throw new Error(message) }, () => true), (error) => {
      assert.equal(connectionErrorKey(error), key)
      assert.ok(!(error as Error).message.includes(shortPSK))
      return true
    })
    assert.deepEqual(config, before)
  }
})

test('a draft check refused for the panel token says that the token is needed', () => {
  const refusal = new ApiError(403, 'panel token required for protected settings', 'panel_token_required')
  assert.equal(isPanelTokenRefusal(refusal), true)
  assert.equal(connectionErrorKey(refusal), 'dialog.errTokenRequired')
  assert.equal(isPanelTokenRefusal(new ApiError(403, 'access restricted to local networks')), false)
  assert.equal(connectionErrorKey(new ApiError(403, 'access restricted to local networks')), 'ui.invalid')
})

test('cancelling in-place token verification leaves the shared draft unchanged', async () => {
  const router = routerCarrier('router')
  const config = detourConfig(router)
  const candidate: Connection = {
    id: 'raw-tls',
    name: 'Raw TLS',
    type: 'singbox',
    ...parseEditedRawProfile('{"outbound":{"type":"trojan","server":"192.0.2.1","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/ssl/ca.pem"}}}'),
    detour: router.id,
  }
  const gate = createTokenValidationGate<void>()
  const validate = async (_draft: Config, oneShotToken?: string) => {
    if (!oneShotToken) throw new ApiError(403, 'panel token required for protected settings', 'panel_token_required')
  }

  const first = await gate.run((token) => stageConnectionEdit(config, null, candidate, validate, () => true, token))
  assert.deepEqual(first, { status: 'token_required', rejected: false })
  assert.equal(gate.isOpen(), true)
  assert.equal(gate.isRejected(), false)
  assert.deepEqual(config.connections, [router])

  gate.cancel()
  assert.equal(gate.isOpen(), false)
  assert.equal(gate.isRejected(), false)
  assert.deepEqual(await gate.retry('secret'), { status: 'idle' })
  assert.deepEqual(config.connections, [router])
})

test('retrying after in-place token verification saves into the shared draft without applying', async () => {
  const router = routerCarrier('router')
  const config = detourConfig(router)
  const candidate: Connection = {
    id: 'raw-tls',
    name: 'Raw TLS',
    type: 'singbox',
    outbound: {
      type: 'trojan',
      server: '192.0.2.1',
      server_port: 443,
      password: 'p',
      tls: { enabled: true, certificate_path: '/etc/ssl/ca.pem' },
    },
    detour: router.id,
  }
  const seenTokens: (string | undefined)[] = []
  const validate = async (draft: Config, oneShotToken?: string) => {
    seenTokens.push(oneShotToken)
    assert.equal(draft.connections!.length, 2)
    if (oneShotToken !== 'valid-panel-token') {
      throw new ApiError(403, 'panel token required for protected settings', 'panel_token_required')
    }
  }
  const gate = createTokenValidationGate<void>()

  const initial = await gate.run((token) => stageConnectionEdit(config, null, candidate, validate, () => true, token))
  assert.deepEqual(initial, { status: 'token_required', rejected: false })
  assert.deepEqual(config.connections, [router])

  const wrong = await gate.retry(' wrong-token ')
  assert.deepEqual(wrong, { status: 'token_required', rejected: true })
  assert.equal(gate.isOpen(), true)
  assert.equal(gate.isRejected(), true)
  assert.deepEqual(config.connections, [router])

  const ok = await gate.retry('  valid-panel-token  ')
  assert.deepEqual(ok, { status: 'ok', value: undefined })
  assert.equal(gate.isOpen(), false)
  assert.equal(gate.isRejected(), false)
  assert.deepEqual(seenTokens, [undefined, 'wrong-token', 'valid-panel-token'])
  assert.deepEqual(config.connections, [router, candidate])
})

test('unexpected retry failure closes the token gate and redacts the submitted credential', async () => {
  const gate = createTokenValidationGate<void>()
  const secret = 'one-shot-secret-value'
  const initial = await gate.run(async (token) => {
    if (!token) throw new ApiError(403, 'panel token required', 'panel_token_required')
    throw new Error(`validation failed for ${token}`)
  })
  assert.equal(initial.status, 'token_required')
  await assert.rejects(gate.retry(secret), (error: Error) => {
    assert.equal(error.message.includes(secret), false)
    assert.equal(error.message.includes('[redacted]'), true)
    return true
  })
  assert.equal(gate.isOpen(), false)
})

test('editing a standalone raw sing-box profile without detour runs server validation and retries with a one-shot token', async () => {
  const original: Connection = {
    id: 'raw-standalone',
    name: 'Standalone Raw',
    type: 'singbox',
    outbound: {
      type: 'trojan',
      server: '192.0.2.1',
      server_port: 443,
      password: 'p',
      tls: { enabled: true, server_name: 'example.com' },
    },
  }
  const config = detourConfig(original)
  const form = {
    open: true,
    sbText: '{"outbound":{"type":"trojan","server":"192.0.2.1","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"example.com","certificate_path":"/etc/ssl/ca.pem"}}}',
  }
  const edited: Connection = {
    id: original.id,
    name: original.name,
    type: 'singbox',
    ...parseEditedRawProfile(form.sbText),
  }
  assert.equal(edited.detour, undefined)

  const seenTokens: (string | undefined)[] = []
  const validate = async (candidate: Config, oneShotToken?: string) => {
    seenTokens.push(oneShotToken)
    assert.equal(candidate.connections![0]!.outbound?.tls && (candidate.connections![0]!.outbound.tls as Record<string, unknown>).certificate_path, '/etc/ssl/ca.pem')
    if (oneShotToken !== 'valid-panel-token') {
      throw new ApiError(403, 'panel token required for protected settings', 'panel_token_required')
    }
  }
  const gate = createTokenValidationGate<void>()

  // First attempt requires token; cancelling preserves form state and leaves draft unchanged.
  const first = await gate.run((token) => stageConnectionEdit(config, original, edited, validate, () => form.open, token))
  assert.deepEqual(first, { status: 'token_required', rejected: false })
  gate.cancel()
  assert.equal(form.open, true)
  assert.deepEqual(config.connections, [original])

  // Second attempt followed by valid one-shot token stages into the shared draft without applying.
  const second = await gate.run((token) => stageConnectionEdit(config, original, edited, validate, () => form.open, token))
  assert.deepEqual(second, { status: 'token_required', rejected: false })
  const retried = await gate.retry('valid-panel-token')
  assert.deepEqual(retried, { status: 'ok', value: undefined })
  assert.deepEqual(seenTokens, [undefined, undefined, 'valid-panel-token'])
  assert.deepEqual(config.connections, [edited])
})

test('renaming an existing sing-box profile skips server validation until its payload changes', async () => {
  const router = routerCarrier('router')
  const original: Connection = {
    id: 'raw-tls',
    name: 'Raw TLS',
    type: 'singbox',
    outbound: {
      type: 'trojan',
      server: '192.0.2.1',
      server_port: 443,
      password: 'p',
      tls: { enabled: true, certificate_path: '/etc/ssl/ca.pem' },
    },
    detour: router.id,
  }
  const config = detourConfig(router, original)
  const refuse = async () => assert.fail('A plain rename reached server validation')

  await stageConnectionEdit(config, original, { ...original, name: 'Renamed TLS' }, refuse, () => true)
  assert.equal(config.connections![1]!.name, 'Renamed TLS')
  assert.equal(config.connections![1]!.detour, router.id)

  const edited = { ...original, name: 'Renamed TLS', outbound: { ...original.outbound!, tls: { enabled: true, certificate_path: '/etc/ssl/other.pem' } } }
  let calls = 0
  await stageConnectionEdit(config, config.connections![1], edited, async () => { calls++ }, () => true)
  assert.equal(calls, 1)
  assert.deepEqual(config.connections![1], edited)
})

test('cancelling a form while validation is in flight ignores a late 403 panel_token_required', async () => {
  const config = detourConfig()
  config.groups = [{ name: 'Rules', entries: ['example.com'], target: 'direct' }]
  const deferred = Promise.withResolvers<void>()
  const gate = createTokenValidationGate<void>()

  const pending = gate.run(async () => {
    await deferred.promise
    config.groups![0]!.entries = ['example.com', 'added.example']
  })
  // User cancels/closes the dialog before the server responds.
  gate.cancel()
  deferred.reject(new ApiError(403, 'panel token required for protected settings', 'panel_token_required'))

  const result = await pending
  assert.deepEqual(result, { status: 'stale' })
  assert.equal(gate.isOpen(), false)
  assert.deepEqual(config.groups![0]!.entries, ['example.com'])
})

test('an async import candidate retries validation with the one-shot token', async () => {
  const config = detourConfig()
  const candidate: Connection = { id: 'awg-vpn', name: 'AWG VPN', type: 'amneziawg', amneziawg: awgProfile }
  const seenTokens: (string | undefined)[] = []
  const validate = async (_draft: Config, oneShotToken?: string) => {
    seenTokens.push(oneShotToken)
    if (oneShotToken !== 'valid-panel-token') {
      throw new ApiError(403, 'panel token required for protected settings', 'panel_token_required')
    }
  }
  const gate = createTokenValidationGate<Connection>()

  const first = await gate.run(async (oneShotToken) => {
    await validate({ ...config, connections: [...(config.connections ?? []), candidate] }, oneShotToken)
    return candidate
  })
  assert.deepEqual(first, { status: 'token_required', rejected: false })
  const retried = await gate.retry('valid-panel-token')
  assert.deepEqual(retried, { status: 'ok', value: candidate })
  assert.deepEqual(seenTokens, [undefined, 'valid-panel-token'])
})
