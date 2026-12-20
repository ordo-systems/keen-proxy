import { ApiError } from '../apiError.ts'
import { boundRouterInterface } from './routerInterface.ts'
import type { Config, Connection, WireGuard } from '../types'

// Bound UTF-8 import payloads and file reads to 2 MiB.
export const MAX_CONNECTION_FILE = 2 * 1024 * 1024
// Raw wizard input; protocol builders parse and validate individual fields.
export type ManualFields = Record<string, string>
type Profile = Record<string, unknown>
type Candidate = { value: unknown; kind?: 'outbound' | 'endpoint' }
const endpointTypes = new Set([
  'wireguard',
  'tailscale',
  'openvpn',
  'openconnect',
])
const forbiddenTypes = new Set([
  'block',
  'dns',
  'selector',
  'urltest',
])
const object = (value: unknown): value is Profile =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

function required(fields: ManualFields, key: string): string {
  const value = fields[key] ?? ''
  if (!value.trim()) throw new Error(key)
  return value
}
function unsigned(value: string, key: string): number {
  if (!/^\d+$/.test(value)) throw new Error(key)
  return Number(value)
}
function serverFields(f: ManualFields): Profile {
  const port = unsigned(required(f, 'port'), 'port')
  if (port < 1 || port > 65535) throw new Error('port')
  return {
    type: f.protocol,
    server: required(f, 'server').trim(),
    server_port: port,
  }
}
function tlsFields(f: ManualFields): Profile {
  return { enabled: true, server_name: f.sni?.trim() || f.server!.trim() }
}
function realityFields(f: ManualFields): Profile {
  required(f, 'sni')
  const key = required(f, 'publicKey')
  if (!/^[\w-]{43}$/.test(key)) throw new Error('publicKey')
  if (f.shortId && !/^(?:[a-f\d]{2}){1,8}$/i.test(f.shortId))
    throw new Error('shortId')
  return { enabled: true, public_key: key, short_id: f.shortId || '' }
}
function vlessTLS(f: ManualFields): Profile {
  const tls = tlsFields(f)
  if (f.security === 'reality') tls.reality = realityFields(f)
  tls.utls = { enabled: true, fingerprint: f.fingerprint || 'chrome' }
  return tls
}
function vlessProfile(f: ManualFields): Profile {
  const uuid = required(f, 'uuid').trim()
  if (!/^[a-f\d]{8}(-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(uuid))
    throw new Error('uuid')
  const out = { ...serverFields(f), uuid } as Profile
  if (f.flow) out.flow = f.flow
  if (f.security !== 'none') out.tls = vlessTLS(f)
  return out
}
function shadowsocksProfile(f: ManualFields): Profile {
  return {
    ...serverFields(f),
    method: required(f, 'cipher'),
    password: required(f, 'password'),
  }
}
function passwordTLSProfile(f: ManualFields): Profile {
  return {
    ...serverFields(f),
    password: required(f, 'password'),
    tls: tlsFields(f),
  }
}
function socksProfile(f: ManualFields): Profile {
  const out = { ...serverFields(f), version: f.version || '5' } as Profile
  if (f.username) {
    out.username = f.username
    out.password = f.password || ''
  }
  return out
}
// wg-quick treats a bare address as a host route; explicit prefixes stay untouched.
function hostPrefix(address: string): string {
  if (ipv4(address)) return `${address}/32`
  if (ipv6(address)) return `${address}/128`
  return address
}
function manualWG(f: ManualFields): WireGuard {
  const wg: WireGuard = {
    private_key: required(f, 'privateKey').trim(),
    address: required(f, 'address')
      .split(/[,\s]+/)
      .filter(Boolean)
      .map(hostPrefix),
    peer: {
      public_key: required(f, 'peerKey').trim(),
      endpoint: required(f, 'endpoint').trim(),
    },
  }
  if (f.psk) wg.peer.preshared_key = f.psk.trim()
  if (f.mtu) wg.mtu = unsigned(f.mtu, 'mtu')
  if (f.keepalive) wg.peer.keepalive = unsigned(f.keepalive, 'keepalive')
  return wg
}
const protocolBuilders: Record<string, (fields: ManualFields) => Profile> = {
  vless: vlessProfile,
  shadowsocks: shadowsocksProfile,
  trojan: passwordTLSProfile,
  hysteria2: passwordTLSProfile,
  socks: socksProfile,
  'router-interface': (f) => ({ type: 'direct', bind_interface: required(f, 'routerDevice') }),
}
// Build one draft profile from manual inputs; engine validation is separate.
export function manualConnection(f: ManualFields): Connection {
  const base = {
    id: required(f, 'id').trim(),
    name: required(f, 'name').trim(),
  }
  if (f.protocol === 'wireguard')
    return { ...base, type: 'wireguard', wireguard: manualWG(f) }
  if (f.protocol === 'amneziawg') {
    const profile = required(f, 'amneziawg')
    boundedImport(profile)
    return { ...base, type: 'amneziawg', amneziawg: profile }
  }
  const build = protocolBuilders[f.protocol!]
  if (!build) throw new Error('protocol')
  return { ...base, type: 'singbox', outbound: build(f) }
}

const commaList = (value: string) =>
  value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
type WGSetter = (wg: WireGuard, value: string) => void
const wgFields: Record<string, Record<string, WGSetter>> = {
  interface: {
    privatekey: (wg, value) => {
      wg.private_key = value
    },
    address: (wg, value) => {
      for (const address of commaList(value)) wg.address.push(hostPrefix(address))
    },
    mtu: (wg, value) => {
      wg.mtu = unsigned(value, 'MTU')
    },
    // Validate the client port, but leave socket allocation to the embedded engine.
    listenport: (_, value) => {
      if (unsigned(value, 'Invalid WireGuard ListenPort') > 65535)
        throw new Error('Invalid WireGuard ListenPort')
    },
  },
  peer: {
    publickey: (wg, value) => {
      wg.peer.public_key = value
    },
    presharedkey: (wg, value) => {
      wg.peer.preshared_key = value
    },
    endpoint: (wg, value) => {
      wg.peer.endpoint = value
    },
    allowedips: (wg, value) => {
      const allowedIPs = (wg.peer.allowed_ips ??= [])
      for (const ip of commaList(value)) allowedIPs.push(ip)
    },
    persistentkeepalive: (wg, value) => {
      wg.peer.keepalive = unsigned(value, 'Keepalive')
    },
  },
}
interface WGParseState {
  section: string
  peers: number
}
function wgSection(state: WGParseState, name: string): void {
  state.section = name.toLowerCase()
  if (!wgFields[state.section]) throw new Error('Unsupported WireGuard section')
  if (state.section === 'peer' && ++state.peers > 1)
    throw new Error('Unsupported WireGuard section')
}
// wg-quick DNS is metadata: each comma-separated item is a zoneless IP or a search domain.
// Empty items are rejected. The value is not stored and cannot replace KeenProxy DNS.
function dnsMetadata(value: string): void {
  for (const raw of value.split(',')) {
    const item = raw.trim()
    if (!ipv4(item) && !ipv6(item) && !hostname(item))
      throw new Error('invalid DNS metadata')
  }
}

function ipv4(value: string): boolean {
  const parts = value.split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255) return false
  }
  return true
}

function ipv6(value: string): boolean {
  // URL parses IPv6 without network access. Restrict its input first because
  // URL normalization would otherwise discard embedded tabs or line breaks.
  if (!/^[\da-f:.]+$/i.test(value)) return false
  try {
    new URL(`http://[${value}]/`)
    return true
  } catch {
    return false
  }
}

function hostname(value: string): boolean {
  if (value === '' || value.length > 253) return false
  if (value.endsWith('.')) value = value.slice(0, -1)
  if (/^[\d.]+$/.test(value)) return false
  return value.split('.').every((label) =>
    /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(label),
  )
}

function wgAssignment(wg: WireGuard, section: string, line: string): void {
  const eq = line.indexOf('=')
  if (eq < 0) throw new Error('Invalid WireGuard line')
  const key = line.slice(0, eq).trim().toLowerCase()
  const value = line.slice(eq + 1).trim()
  if (section === 'interface' && key === 'dns') {
    dnsMetadata(value)
    return
  }
  const assign = wgFields[section]?.[key]
  if (!assign) throw new Error('Unsupported WireGuard setting: ' + key)
  assign(wg, value)
}
// Reject unsupported sections, fields, and multiple peers. DNS and ListenPort are not applied.
function parseWG(text: string): WireGuard {
  const wg: WireGuard = {
    private_key: '',
    address: [],
    peer: { endpoint: '', public_key: '' },
  }
  const state: WGParseState = { section: '', peers: 0 }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, '').trim()
    if (!line) continue
    const match = line.match(/^\[(\w+)\]$/)
    if (match) wgSection(state, match[1]!)
    else wgAssignment(wg, state.section, line)
  }
  if (
    !wg.private_key ||
    !wg.address.length ||
    !wg.peer.endpoint ||
    !wg.peer.public_key
  )
    throw new Error('Incomplete WireGuard profile')
  return wg
}

const DETOUR_WRAPPER = 'connection_detour_wrapper'

function rejectWrappedDetour(obj: Profile): void {
  if (Object.keys(obj).some((key) => key.toLowerCase() === 'detour')) throw new Error(DETOUR_WRAPPER)
}

// The editor replaces only the payload. Preserve raw fields as entered.
export function parseEditedRawProfile(raw: string): Pick<Connection, 'outbound' | 'endpoint'> {
  const obj: unknown = JSON.parse(raw || '{}')
  if (!object(obj)) throw new Error('Expected JSON object')
  if (Object.hasOwn(obj, 'outbound') || Object.hasOwn(obj, 'endpoint')) rejectWrappedDetour(obj)
  if (obj.outbound) return { outbound: obj.outbound as Profile }
  if (obj.endpoint) return { endpoint: obj.endpoint as Profile }
  return endpointTypes.has(obj.type as string) ? { endpoint: obj } : { outbound: obj }
}

// Extract connection profiles only; global routing and DNS settings are not imported.
function jsonCandidates(obj: Profile): Candidate[] {
  const candidates: Candidate[] = []
  for (const [plural, kind] of [
    ['outbounds', 'outbound'],
    ['endpoints', 'endpoint'],
  ] as const) {
    if (obj[plural] !== undefined) {
      if (!Array.isArray(obj[plural])) throw new Error(plural)
      for (const value of obj[plural]) candidates.push({ value, kind })
    }
    if (obj[kind] !== undefined) candidates.push({ value: obj[kind], kind })
  }
  if (candidates.length) rejectWrappedDetour(obj)
  if (!candidates.length && obj.type) candidates.push({ value: obj })
  return candidates
}
// Move the tag to the display name; only canonical interface-bound direct outbounds are importable.
function rawProfile({ value, kind }: Candidate): Connection[] {
  if (!object(value) || typeof value.type !== 'string')
    throw new Error('Missing connection type')
  if (forbiddenTypes.has(value.type)) return []
  const key = kind ?? (endpointTypes.has(value.type) ? 'endpoint' : 'outbound')
  const { tag, ...profile } = value
  const connection: Connection = {
    id: '',
    name: typeof tag === 'string' ? tag : '',
    type: 'singbox',
    [key]: profile,
  }
  if (value.type === 'direct' && !boundRouterInterface(connection)) return []
  return [connection]
}
function jsonProfiles(raw: string): Connection[] {
  const obj: unknown = JSON.parse(raw)
  if (!object(obj)) throw new Error('Expected JSON object')
  const result = jsonCandidates(obj).flatMap(rawProfile)
  if (!result.length) throw new Error('No importable connections')
  return result
}
const connectionLinkPattern = /^(vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls|socks5?|tt):\/\/(\S+)$/i

function linkProfile(raw: string): Connection {
  // The fragment is a display name, not part of the server address or options.
  if (/[\r\n\v\f\u0085\u2028\u2029]/.test(raw) || !connectionLinkPattern.test(raw.split('#', 1)[0]!))
    throw new Error('Invalid connection link')
  return { id: '', name: '', type: 'link', link: raw }
}

// Detect AWG-only settings before any structured WireGuard parser can discard them.
function isAmneziaWGConf(text: string): boolean {
  return /^\s*(?:Jc|Jmin|Jmax|S[1-4]|H[1-4]|I[1-5]|HeaderProtectionKey|ContentPaddingAddition|RandomTrailers|DisableCookies|RekeyAfterTime|RekeyTimeout|RejectAfterTime|KeepaliveTimeout|MaxHandshakeAttempts)\s*=/im.test(text)
}
// Decode bounded wg-quick, JSON, or link input into unassigned draft candidates.
export function importConnections(
  text: string,
  filename: string,
): Connection[] {
  if (new TextEncoder().encode(text).byteLength > MAX_CONNECTION_FILE)
    throw new Error('File exceeds 2 MiB')
  const raw = text.replace(/^\uFEFF/, '').trim()
  if (!raw) throw new Error('Empty file')
  if (filename.toLowerCase().endsWith('.conf') || /^\[Interface\]/im.test(raw)) {
    if (isAmneziaWGConf(raw))
      return [{ id: '', name: '', type: 'amneziawg', amneziawg: text }]
    return [{ id: '', name: '', type: 'wireguard', wireguard: parseWG(raw) }]
  }
  return raw.startsWith('{') ? jsonProfiles(raw) : [linkProfile(raw)]
}

const DETOUR_SOURCE = 'connection_detour_source'
const DETOUR_RAW = 'connection_detour_raw'
const DETOUR_CARRIER = 'connection_detour_carrier'
const DETOUR_CHAIN = 'connection_detour_chain'
const DETOUR_CONFIG = 'connection_detour_config'

// Keep the typed subset aligned with internal/domain/model.validateDetourOutbound.
const detourOutboundFields = {
  type: true, server: true, server_port: true, uuid: true, flow: true, encryption: true,
  network: true, packet_encoding: true, multiplex: true, tls: true, transport: true,
}
const unsupportedDetourTLS = { spoof: true, spoof_method: true, kernel_tx: true, kernel_rx: true }

// Keep the picker on the managed client kinds, not arbitrary sing-box profiles.
const routerDetourProtocols = {
  vless: true, vmess: true, trojan: true, shadowsocks: true, hysteria2: true,
  tuic: true, anytls: true, socks: true, trusttunnel: true,
}
const conflictingRouterDialFields = {
  bind_interface: true, inet4_bind_address: true, inet6_bind_address: true,
  protect_path: true, routing_mark: true, netns: true, tcp_multi_path: true,
  domain_resolver: true, domain_strategy: true, network_strategy: true,
  network_type: true, fallback_network_type: true, fallback_delay: true,
  realm: true, plugin: true, plugin_opts: true,
}

type DetourCarrierKind = 'native' | 'router'

function validDetourTLS(tls: unknown): boolean {
  if (tls == null) return true
  if (!object(tls)) return false
  for (const [field, value] of Object.entries(tls)) {
    const key = field.toLowerCase()
    if (Object.hasOwn(unsupportedDetourTLS, key)) return false
    if (key === 'engine' && value != null && value !== '' && value !== 'go') return false
    if (key === 'ech' && value != null && (!object(value) ||
        Object.entries(value).some(([name, v]) => name.toLowerCase() === 'enabled' && v != null && v !== false))) {
      return false
    }
  }
  return true
}

function literalIP(value: unknown): value is string {
  return typeof value === 'string' && !/\s/.test(value) && (ipv4(value) || ipv6(value))
}

// Match the pinned dialer's virtual-address exception for router-bound peers.
function routerPeerIP(value: unknown): boolean {
  if (!literalIP(value)) return false
  let first: number
  if (value.includes(':')) {
    const host = new URL(`http://[${value}]`).hostname.slice(1, -1)
    if (!host.startsWith('::ffff:')) {
      const firstGroup = Number.parseInt(host, 16) || 0
      return host !== '::' && host !== '::1' && firstGroup < 0xff00
    }
    if (host === '::ffff:0:0') return false
    first = Number.parseInt(host.slice(7), 16) >>> 8
  } else {
    if (value === '0.0.0.0') return false
    first = Number(value.slice(0, value.indexOf('.')))
  }
  return first !== 127 && (first < 224 || first > 239)
}

function literalEndpointHost(host: string, kind: DetourCarrierKind = 'native'): boolean {
  const address = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host
  return kind === 'router' ? routerPeerIP(address) : literalIP(address)
}

function nativeTunnelIP(connection: Connection, kind: DetourCarrierKind = 'native'): boolean {
  const endpoint = connection.type === 'wireguard'
    ? connection.wireguard?.peer?.endpoint
    : connection.type === 'amneziawg'
      ? connection.amneziawg?.match(/^[^\S\r\n]*Endpoint[^\S\r\n]*=[^\S\r\n]*([^#\r\n]+)/im)?.[1]?.trim()
      : undefined
  if (!endpoint) return false
  const match = endpoint.match(/^(\[[^\]]+\]|[^:]+):(\d+)$/)
  if (!match) return false
  const [, host, port] = match as [string, string, string]
  if (connection.type === 'wireguard' && host.startsWith('[') && !ipv6(host.slice(1, -1))) return false
  return literalEndpointHost(host, kind) && Number(port) > 0 && Number(port) <= 65535
}

// Check visible server addresses without interpreting client settings or changing the link.
// TrustTunnel embeds its addresses in a binary envelope; the daemon validates that format.
function routerDetourLink(link: string): boolean {
  const bare = link.split('#', 1)[0]!
  const match = connectionLinkPattern.exec(bare)
  if (!match) return false
  const scheme = match[1]!.toLowerCase()
  const body = match[2]!
  if (scheme === 'tt') return /^tt:\/\/\?[A-Za-z0-9_-]+=*$/.test(bare)
  // SOCKS links enable native UDP, which can dial a server-supplied relay address.
  if (scheme === 'socks' || scheme === 'socks5') return false
  let authority = scheme === 'vmess' ? body : body.split(scheme === 'ss' ? '?' : /[/?]/, 1)[0]!
  if (scheme === 'vmess' || (scheme === 'ss' && !authority.includes('@'))) {
    try {
      authority = atob(authority.replaceAll('-', '+').replaceAll('_', '/'))
      if (scheme === 'vmess') return routerPeerIP(JSON.parse(authority)?.add)
    } catch {
      return false
    }
  }
  const at = authority.lastIndexOf('@')
  if (['vless', 'trojan', 'tuic', 'ss'].includes(scheme) && at <= 0) return false
  const peer = /^(\[[^\]]+\]|[^:]+)(?::([\d,-]+))?$/.exec(authority.slice(at + 1))
  if (!peer || !literalEndpointHost(peer[1]!, 'router')) return false
  const port = peer[2]
  if ((scheme === 'hysteria2' || scheme === 'hy2') && (!port || /[-,]/.test(port))) return true
  return Number(port) > 0 && Number(port) <= 65535
}

export function detourSourceError(connection: Connection, kind: DetourCarrierKind = 'native'): string | undefined {
  if (connection.subscription) return DETOUR_SOURCE
  if (connection.type === 'wireguard' || connection.type === 'amneziawg') {
    if (!nativeTunnelIP(connection, kind)) return DETOUR_SOURCE
    if (kind === 'native' && connection.type === 'amneziawg' &&
        Number(connection.amneziawg?.match(/^[^\S\r\n]*ListenPort[^\S\r\n]*=[^\S\r\n]*(\d+)[^\S\r\n]*(?:#.*)?\r?$/im)?.[1] ?? 0) > 0) {
      return DETOUR_CONFIG
    }
    return
  }
  const outbound = connection.outbound
  if (connection.type === 'singbox' && !connection.endpoint && object(outbound) &&
      (kind === 'router' ? typeof outbound.type === 'string' && Object.hasOwn(routerDetourProtocols, outbound.type) : outbound.type === 'vless')) {
    const fields = Object.keys(outbound)
    // The engine's JSON decoder also accepts differently cased field names.
    if (fields.some((key) => key.toLowerCase() === 'detour')) return DETOUR_RAW
    if (!(kind === 'router' ? routerPeerIP(outbound.server) : literalIP(outbound.server))) return DETOUR_SOURCE
    if (kind === 'router' && outbound.type === 'socks' && outbound.version !== '4' && outbound.version !== '4a') {
      const uot = outbound.udp_over_tcp
      if (uot !== true && !(object(uot) && uot.enabled === true &&
        Object.keys(uot).every(key => key === 'enabled' || key === 'version'))) return DETOUR_CONFIG
    }
    if (!validDetourTLS(outbound.tls) || (kind === 'router'
      ? fields.some((key) => /[^a-z0-9_]/.test(key) || Object.hasOwn(conflictingRouterDialFields, key))
      : fields.some((key) => !Object.hasOwn(detourOutboundFields, key)))) return DETOUR_CONFIG
    return
  }
  const link = connection.type === 'link' ? connection.link?.trim() ?? '' : ''
  if (kind === 'router') return routerDetourLink(link) ? undefined : DETOUR_SOURCE
  if (/^vless:\/\//i.test(link)) {
    try {
      const endpoint = new URL(link)
      if (decodeURIComponent(endpoint.username) && Number(endpoint.port) > 0 && literalEndpointHost(endpoint.hostname)) return
    } catch {
      // A malformed link is not eligible for a typed detour.
    }
  }
  return DETOUR_SOURCE
}

function detourCarrierKind(connection: Connection): DetourCarrierKind | undefined {
  if (connection.subscription || connection.detour || connection.id === 'direct' || connection.id === 'block') return
  const device = boundRouterInterface(connection)
  // The kernel can truncate long or NUL-terminated SO_BINDTODEVICE names.
  if (device && !device.includes('\0') && new TextEncoder().encode(device).length <= 15) return 'router'
  if (nativeTunnelIP(connection)) return 'native'
}

// Only compatible carriers are offered. A disabled one can be kept, but not newly selected.
export function detourChoices(connections: readonly Connection[], self: string, retained?: string, source?: Connection): Connection[] {
  if (hasDetourDependents(connections, self)) return []
  const nativeEligible = !source || !detourSourceError(source, 'native')
  const routerEligible = !source || !detourSourceError(source, 'router')
  return connections.filter((c) => {
    if (c.id === self || (c.disabled && c.id !== retained)) return false
    const kind = detourCarrierKind(c)
    return kind === 'native' ? nativeEligible : kind === 'router' && routerEligible
  })
}

// Validate typed edges even when either profile is disabled.
export function connectionDetourError(connections: readonly Connection[], connection: Connection): string | undefined {
  if (!connection.detour) return
  if (connection.detour === connection.id) return DETOUR_CARRIER
  const carrier = connections.find((c) => c.id === connection.detour)
  if (carrier?.detour || hasDetourDependents(connections, connection.id)) return DETOUR_CHAIN
  const kind = carrier && detourCarrierKind(carrier)
  return kind ? detourSourceError(connection, kind) : DETOUR_CARRIER
}

export function hasDetourDependents(connections: readonly Connection[], id: string): boolean {
  return connections.some((c) => c.detour === id)
}

// Allow explicit direct fallback; reject cycles and missing connection references.
export function canFallback(
  list: Connection[],
  self: string,
  target: string,
): boolean {
  if (!target) return true
  if (target === 'direct') return true
  const seen = new Set([self])
  let current: string | undefined = target
  while (current && current !== 'direct') {
    if (seen.has(current)) return false
    seen.add(current)
    const c = list.find((c) => c.id === current)
    if (!c) return false
    current = c.fallback
  }
  return true
}
// Follow fallback IDs for display, stopping at a missing entry or repeated ID.
export function connectionChain(list: Connection[], id: string): string[] {
  const chain: string[] = [],
    seen = new Set<string>()
  let current: string | undefined = id
  while (current && !seen.has(current)) {
    chain.push(current)
    seen.add(current)
    current = list.find((c) => c.id === current)?.fallback
  }
  return chain
}

// Copy JSON profile data, including values held in Vue reactive proxies.
export function copyConnection(connection: Connection): Connection {
  return JSON.parse(JSON.stringify(connection)) as Connection
}

// Reimport changes the payload. With no explicit selection, retain the previous hop.
export function editedConnection(
  previous: Connection | null | undefined,
  next: Connection,
  detour = previous?.detour ?? next.detour,
): Connection {
  if (!previous && detour === next.detour) return next
  const edited: Connection = { ...next }
  if (previous) {
    if (previous.disabled) edited.disabled = true
    else delete edited.disabled
    if (previous.fallback) edited.fallback = previous.fallback
    else delete edited.fallback
  }
  if (detour) edited.detour = detour
  else delete edited.detour
  return edited
}

function putConnection(cfg: Config, index: number, c: Connection, from?: string): void {
  const list = cfg.connections ??= []
  if (index < 0) list.push(c)
  else list.splice(index, 1, c)
  if (from === undefined || from === c.id) return

  for (const g of cfg.groups ?? []) if (g.target === from) g.target = c.id
  for (const n of cfg.networks ?? []) if (n.target === from) n.target = c.id
  for (const client of cfg.clients ?? []) if (client.target === from) client.target = c.id
  for (const connection of list) {
    if (connection.fallback === from) connection.fallback = c.id
    if (connection.detour === from) connection.detour = c.id
  }
  if (cfg.dns.connection === from) cfg.dns.connection = c.id
  if (cfg.geoip?.download_via === from) cfg.geoip.download_via = c.id
}

// A raw sing-box payload is parsed by the engine. A rename that keeps the JSON, state,
// and hop cannot parse differently, so it needs no server round trip.
function unchangedRawProfile(previous: Connection | null | undefined, next: Connection): boolean {
  return previous?.type === 'singbox' && next.type === 'singbox' &&
    !(previous.disabled === true && next.disabled !== true) &&
    previous.detour === next.detour &&
    JSON.stringify(previous.outbound) === JSON.stringify(next.outbound) &&
    JSON.stringify(previous.endpoint) === JSON.stringify(next.endpoint)
}

// Validate a copy and stage the same change only if the form and draft still match.
export async function stageConnectionEdit(
  config: Config,
  previous: Connection | null | undefined,
  next: Connection,
  validate: (cfg: Config, oneShotToken?: string) => Promise<unknown>,
  isCurrent: () => boolean,
  oneShotToken?: string,
): Promise<void> {
  const list = config.connections ?? []
  const index = previous ? list.indexOf(previous) : -1
  if (!isCurrent() || (previous && index < 0)) throw new Error(DRAFT_CHANGED)
  const from = previous?.id
  if (next.detour && next.detour !== previous?.detour && list.some((c) => c.id === next.detour && c.disabled)) {
    throw new Error(DETOUR_CARRIER)
  }
  const unchangedRaw = unchangedRawProfile(previous, next)
  if ((next.type === 'singbox' && !unchangedRaw) || next.type === 'amneziawg' || next.type === 'wireguard' ||
      (previous && boundRouterInterface(previous) && !unchangedRaw) ||
      ((next.detour || previous?.detour) && !unchangedRaw) ||
      (from !== undefined && (config.geoip?.download_via === from || hasDetourDependents(list, from)))) {
    const snapshot = JSON.stringify(config)
    const candidate = JSON.parse(snapshot) as Config
    putConnection(candidate, index, copyConnection(next), from)
    const profiles = candidate.connections!
    for (const c of profiles) {
      const error = connectionDetourError(profiles, c)
      if (error) throw new Error(error)
    }
    try {
      await validate(candidate, oneShotToken)
    } finally {
      if (!isCurrent() || (previous && config.connections?.[index] !== previous) ||
          JSON.stringify(config) !== snapshot) throw new Error(DRAFT_CHANGED)
    }
  }
  putConnection(config, index, next, from)
}

// Delete by ID from the canonical draft array. Display lists may be filtered
// copies (subscription members are hidden), and splicing those loses the edit.
export function removeConnection(connections: Connection[], id: string): boolean {
  if (hasDetourDependents(connections, id)) return false
  const index = connections.findIndex((c) => c.id === id)
  if (index < 0) return false
  connections.splice(index, 1)
  return true
}

// Multiple exported tunnels require an explicit choice; never import the first silently.
export function selectAmneziaProfile(profiles: Connection[], chosen: number | null): Connection {
  const index = chosen === null && profiles.length === 1 ? 0 : chosen
  if (index === null || !Number.isInteger(index) || index < 0 || index >= profiles.length)
    throw new Error('amnezia_choose_profile')
  return copyConnection(profiles[index]!)
}

export const STALE_IMPORT = 'import_stale'
export const DRAFT_CHANGED = 'draft_changed'

function boundedImport(text: string): void {
  if (new TextEncoder().encode(text).byteLength > MAX_CONNECTION_FILE)
    throw new Error('File exceeds 2 MiB')
}

export type ClassifiedImport =
  | { kind: 'vpn'; uri: string }
  | { kind: 'profiles'; profiles: Connection[] }

// Classify wizard input without decoding vpn://. The backend owns that envelope.
export function classifyConnectionImport(text: string, filename: string, protocol: string): ClassifiedImport {
  boundedImport(text)
  const raw = text.replace(/^\uFEFF/, '').trim()
  if (!raw) throw new Error('Empty file')
  if (raw.startsWith('vpn://')) return { kind: 'vpn', uri: raw }
  if (protocol === 'amneziawg')
    return { kind: 'profiles', profiles: [{ id: '', name: '', type: 'amneziawg', amneziawg: text }] }
  return { kind: 'profiles', profiles: importConnections(text, filename) }
}

// Name a selected profile. An unselected multi-export must not inherit the first profile's name.
export function suggestedConnectionName(profiles: Connection[], chosen: number | null, filename = ''): string {
  const index = chosen === null && profiles.length === 1 ? 0 : chosen
  const selected = index !== null && Number.isInteger(index) ? profiles[index] : undefined
  if (selected?.name) return selected.name
  return filename.replace(/\.[^.]+$/, '')
}

const connectionErrors: Record<string, string> = {
  amnezia_invalid_profile: 'ui.amneziaInvalid',
  amnezia_service_profile: 'ui.amneziaService',
  amnezia_admin_profile: 'ui.amneziaAdmin',
  amnezia_unsupported_profile: 'ui.amneziaUnsupported',
  amnezia_format_version: 'ui.amneziaVersion',
  amnezia_choose_profile: 'ui.pickProfile',
  amnezia_demo_unavailable: 'ui.amneziaDemo',
  'File exceeds 2 MiB': 'ui.largeFile',
  'Empty file': 'ui.fileError',
  file: 'ui.fileError',
  routerDevice: 'ui.routerPickDevice',
  'Unsupported WireGuard section': 'ui.unsupportedWG',
  'Incomplete WireGuard profile': 'ui.invalid',
  'Invalid WireGuard line': 'ui.invalid',
  'invalid DNS metadata': 'ui.invalid',
  'Invalid connection link': 'ui.invalid',
  [DRAFT_CHANGED]: 'ui.configChanged',
  [DETOUR_SOURCE]: 'dialog.errDetourSource',
  [DETOUR_RAW]: 'dialog.errDetourRaw',
  [DETOUR_CARRIER]: 'dialog.errDetourCarrier',
  [DETOUR_CHAIN]: 'dialog.errDetourChain',
  [DETOUR_CONFIG]: 'dialog.errDetourConfig',
  [DETOUR_WRAPPER]: 'dialog.errDetourWrapper',
}

// Server WireGuard errors name the field, never the submitted value.
const wireGuardFieldErrors: [RegExp, string][] = [
  [/\bpeer\.endpoint\b/, 'dialog.errWGEndpoint'],
  [/\bpeer\.preshared_key\b/, 'dialog.errWGPresharedKey'],
  [/\bpeer\.public_key\b/, 'dialog.errWGPublicKey'],
  [/(?:^|[\s:])private_key\b/, 'dialog.errWGPrivateKey'],
  [/\bpeer\.allowed_ips\b/, 'dialog.errWGAllowedIPs'],
]

export function isPanelTokenRefusal(cause: unknown): boolean {
  return cause instanceof ApiError && cause.status === 403 && cause.code === 'panel_token_required'
}

function redactTokenError(cause: unknown, credential: string): unknown {
  if (!credential || !(cause instanceof Error) || !cause.message.includes(credential)) return cause
  const safe = cause.message.replaceAll(credential, '[redacted]')
  if (cause instanceof ApiError) return new ApiError(cause.status, safe, cause.code)
  return new Error(safe)
}

export type TokenValidationResult<T> =
  | { status: 'ok'; value: T }
  | { status: 'token_required'; rejected: boolean }
  | { status: 'stale' }

// Coordinate one-shot panel token verification for draft validation without
// closing the form, discarding input, re-arming after cancel, or creating a session.
export function createTokenValidationGate<T>() {
  let pending: ((oneShotToken?: string) => Promise<T>) | undefined
  let rejected = false
  let generation = 0

  return {
    isOpen: () => pending !== undefined,
    isRejected: () => rejected,
    cancel() {
      generation++
      pending = undefined
      rejected = false
    },
    async run(action: (oneShotToken?: string) => Promise<T>): Promise<TokenValidationResult<T>> {
      const attempt = ++generation
      pending = undefined
      rejected = false
      try {
        const value = await action(undefined)
        if (attempt !== generation) return { status: 'stale' }
        return { status: 'ok', value }
      } catch (cause) {
        if (attempt !== generation) return { status: 'stale' }
        if (isPanelTokenRefusal(cause)) {
          pending = action
          rejected = false
          return { status: 'token_required', rejected: false }
        }
        throw cause
      }
    },
    async retry(token: string): Promise<TokenValidationResult<T> | { status: 'idle' }> {
      const credential = token.trim()
      const action = pending
      if (!credential || !action) return { status: 'idle' }
      const attempt = ++generation
      try {
        const value = await action(credential)
        if (attempt !== generation) return { status: 'stale' }
        pending = undefined
        rejected = false
        return { status: 'ok', value }
      } catch (cause) {
        if (attempt !== generation) return { status: 'stale' }
        if (isPanelTokenRefusal(cause)) {
          // Keep the pending validation so the administrator can retry the same draft.
          pending = action
          rejected = true
          return { status: 'token_required', rejected: true }
        }
        pending = undefined
        rejected = false
        throw redactTokenError(cause, credential)
      }
    },
  }
}

// Map stable import failures to translation keys. Never echo parser text; it can contain secrets.
export function connectionErrorKey(cause: unknown, fallback = 'ui.invalid'): string {
  // A token-exempt draft check cannot construct raw profiles outside the allowlist.
  if (isPanelTokenRefusal(cause)) return 'dialog.errTokenRequired'
  const code = cause instanceof Error ? cause.message : ''
  if (code.startsWith('Unsupported WireGuard setting')) return 'ui.unsupportedWG'
  if (code.includes(': detour:')) return 'dialog.errDetourConfig'
  if (code.includes('geoip.download_via:')) return 'dialog.errGeoIPDownloadVia'
  const wireGuard = wireGuardFieldErrors.find(([pattern]) => pattern.test(code))
  if (wireGuard) return wireGuard[1]
  return connectionErrors[code] ?? fallback
}
