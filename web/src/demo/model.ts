import dnsProfiles from '../../../internal/domain/catalog/dns.json' with { type: 'json' }
import initial from './config.json' with { type: 'json' }
import { createTelemetry } from './telemetry.ts'
import { canonicalEntry, connectionAvailable, disabledEntryKeys, entryIdentity, entryMatches, isGeo, retainPresetActivation, simulatedExit, simulatedSubscription } from '../domain/activation.ts'
import { connectionChain, connectionDetourError } from '../domain/connectionDraft.ts'
import { dnsRecordErrors, isUnicastIPv4, localDNSMatcher } from '../domain/dnsRecords.ts'
import { dnsTunnelError, dnsUDPListenerConflict, dnsUDPOptInAvailable, dnsVPNInterfaces, eligibleDoHResolver, parseResolverURL, validDNSUDPEndpoint } from '../domain/dnsSettings.ts'
import { fakeIPActive, inspectFakeIPGroup } from '../domain/fakeIP.ts'
import { isGeoDownloadConnection, isGeoDownloadExit, isGeoDownloadSubscription } from '../domain/geoip.ts'
import { groupAllowsTarget, isUdpPortGroup, validUdpPort } from '../domain/groups.ts'
import { inNet, isLANClientIP, isLANNetworkCIDR } from '../domain/lanDiscovery.ts'
import { validInterfaceName, validWANName } from '../domain/interfaceRoles.ts'
import { directSourceIP, directSourceKeys } from '../domain/directSources.ts'
import { validGeoSiteCatalogURL } from '../domain/nativeRuleSets.ts'
import { normalizeSubscriptionUserAgent, parseSubscriptionUserAgent, subscriptionUserAgentMaxBytes } from '../domain/subscriptionUserAgent.ts'
import { logLevels, maxMemoryLimitMiB, type Catalog, type Config, type Connection, type DiagnosticReport, type DirectSourceAddress, type DirectSourceSettings, type DNSRecord, type DomainStatus, type GeoIPDatabase, type GeoLookup, type GeoStatus, type JournalKind, type Status } from '../types.ts'

const demoNDMSRecords: readonly DNSRecord[] = [
  { name: 'router.home.arpa', ip: '192.168.1.1' },
  { name: 'printer.home.arpa', ip: '192.168.1.50' },
]

// Synthetic Keenetic static IPv4 DNS records, filtered against the active FakeIP pool.
export function demoNDMSDNSRecords(fakeIP = false): DNSRecord[] {
  return demoNDMSRecords
    .filter(record => !(fakeIP && /^198\.1[89]\./.test(record.ip)))
    .map(record => ({ ...record }))
}

export const demoDirectSources: readonly DirectSourceAddress[] = [
  { address: '192.168.7.1', interface: 'br0' },
  { address: '192.168.50.1', interface: 'br-guest' },
  { address: '198.51.100.78', interface: 'eth3' },
  { address: '198.51.100.90', interface: 'eth3' },
  { address: '2001:db8::90', interface: 'eth3' },
]

function validateDirectSources(settings: DirectSourceSettings, path: string) {
  for (const key of directSourceKeys) {
    const source = settings[key]
    if (source === undefined || source === '' || source === 'system') continue
    const ip = directSourceIP(key, source)
    if (!ip) throw new Error(`${path}.${key}: invalid source address`)
    if (!demoDirectSources.some(option => option.address === ip)) throw new Error(`${path}.${key}: source address is not local`)
  }
}

// Only synthetic examples are bundled; the demo never imports runtime configuration.
export const catalog: Catalog = {
  presets: [
    { id: 'sample-work', name: 'Example work sites', category: 'Other', domains: ['work.example.com', 'meet.example.com'], prefixes: ['192.0.2.20/32'], description: 'Synthetic domains and an IP prefix for exploring the preset preview.' },
  ],
  dns: dnsProfiles,
  filters: [{ id: 'sample-ads', name: 'Example advertising list', category: 'Other', url: 'https://lists.example.com/ads.txt', enabled: true, auto_update: false, source: 'Synthetic demo data', license: 'GPL-3.0-only' }],
  // Public metadata of the router's built-in sources (internal/domain/geoip/sources.go); the demo downloads nothing.
  geoip: [
    { id: 'dbip', name: 'DB-IP IP to Country Lite', kind: 'country', homepage: 'https://db-ip.com/db/download/ip-to-country-lite', license: 'CC BY 4.0', attribution: 'IP Geolocation by DB-IP', attribution_url: 'https://db-ip.com/', updates: 'monthly', enabled: true, origin: 'download.db-ip.com' },
    { id: 'ip-location-db', name: 'ip-location-db user-country', kind: 'country', homepage: 'https://github.com/sapics/ip-location-db', license: 'PDDL 1.0', updates: 'daily', enabled: false, origin: 'GitHub release sapics/ip-location-db · user-country.mmdb' },
    { id: 'ip2location-lite', name: 'IP2Location LITE DB1', kind: 'country', homepage: 'https://lite.ip2location.com', license: 'CC BY-SA 4.0', attribution: 'KeenProxy uses the IP2Location LITE database for IP geolocation', attribution_url: 'https://www.ip2location.com', updates: 'twice monthly', enabled: false, origin: 'download.ip2location.com · IP2LOCATION-LITE-DB1.MMDB.ZIP' },
    { id: 'loyalsoldier', name: 'Loyalsoldier GeoIP (GeoLite2-based)', kind: 'country', homepage: 'https://github.com/Loyalsoldier/geoip', license: 'GeoLite2 data, MaxMind terms', attribution: 'Includes GeoLite2 data created by MaxMind', attribution_url: 'https://www.maxmind.com', updates: 'weekly', enabled: false, origin: 'GitHub latest release Loyalsoldier/geoip · Country-without-asn.mmdb' },
    { id: 'runetfreedom-ru', name: 'runetfreedom: blocked in Russia', kind: 'category', categories: ['RU-BLOCKED', 'RU-BLOCKED-COMMUNITY', 'RE-FILTER', 'RU-WHITELIST', 'PRIVATE'], homepage: 'https://github.com/runetfreedom/russia-blocked-geoip', license: 'GPL-3.0 repository; data from antifilter.download and re:filter', updates: '6h', enabled: false, origin: 'GitHub latest release runetfreedom/russia-blocked-geoip · Country-ru-only.mmdb' },
    { id: 'runetfreedom-services', name: 'runetfreedom: service networks', kind: 'category', categories: ['CLOUDFLARE', 'CLOUDFRONT', 'DDOS-GUARD', 'FACEBOOK', 'FASTLY', 'GOOGLE', 'NETFLIX', 'TELEGRAM', 'TWITTER', 'YANDEX'], homepage: 'https://github.com/runetfreedom/russia-blocked-geoip', license: 'GPL-3.0 repository', updates: '6h', enabled: false, origin: 'GitHub latest release runetfreedom/russia-blocked-geoip · Country-asn.mmdb' },
  ],
}

// Synthetic verified outbound-VPN interface published by the demo /api/interfaces.
// The Home WireGuard nwg0 is a VPN server, not an outbound VPN, and is excluded.
export const demoDNSVPNDevices: Readonly<Record<string, true>> = { wg0: true }
const demoDNSVPNInterfaces = Object.keys(demoDNSVPNDevices).map(name => ({ name, up: false, dns_vpn: true }))

// Synthetic country answers shared by every demo database (documentation and well-known ranges).
const demoGeo: [string, number, string][] = [['77.88.0.0', 16, 'RU'], ['8.8.8.0', 24, 'US'], ['1.1.1.0', 24, 'AU'], ['185.199.108.0', 22, 'NL']]
// Synthetic labels of the same ranges for category databases.
const demoCategories: [string, number, string][] = [['77.88.0.0', 16, 'RU-WHITELIST'], ['8.8.8.0', 24, 'GOOGLE'], ['1.1.1.0', 24, 'CLOUDFLARE'], ['185.199.108.0', 22, 'RU-BLOCKED']]

function ipv4(ip: string): number | undefined {
  const m = ip.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!m || m.slice(1).some(o => Number(o) > 255)) return undefined
  return m.slice(1).reduce((n, o) => n * 256 + Number(o), 0)
}

function demoCountry(ip: number, table = demoGeo): string {
  for (const [net, bits, cc] of table) {
    const size = 2 ** (32 - bits)
    if (Math.floor(ip / size) === Math.floor(ipv4(net)! / size)) return cc
  }
  return ''
}

// JSON copies accept Vue proxies and isolate saved state from editable drafts.
function copy<T>(value: T): T { return JSON.parse(JSON.stringify(value)) }

function isResolverIP(value: unknown): boolean {
  return typeof value === 'string' && !/[\s/#]/.test(value) && canonicalEntry(value).type === 'ip_cidr'
}

// The router requires encrypted upstreams for tunnel DNS and IP pins for names.
function validateDNSUpstreams(dns: Config['dns'], scopedDNSListen?: string) {
  const { upstreams, bootstrap, route, client_ip_upstream, udp_fallback, listen } = dns
  if (udp_fallback != null && udp_fallback !== '') {
    if (!dnsUDPOptInAvailable(dns)) throw new Error('dns.udp_fallback: requires route=connection and failure=direct')
    if (!validDNSUDPEndpoint(udp_fallback)) throw new Error('dns.udp_fallback: expected a unicast IP address and nonzero port')
    if (dnsUDPListenerConflict(udp_fallback, listen, scopedDNSListen)) {
      throw new Error('dns.udp_fallback: must not target a configured DNS listener')
    }
  }
  if (client_ip_upstream != null && client_ip_upstream !== '') {
    if (route !== 'direct' || upstreams?.length !== 1 || upstreams[0] !== client_ip_upstream) {
      throw new Error('dns.client_ip_upstream: must match the sole upstream with route=direct')
    }
    if (!eligibleDoHResolver(dns)) {
      throw new Error('dns.client_ip_upstream: requires an HTTPS URL with a unicast IP or bootstrap pin, a plain path, and no credentials, query, or fragment')
    }
  }
  for (const [host, address] of Object.entries(bootstrap ?? {})) {
    if (!isResolverIP(address)) throw new Error(`dns.bootstrap[${host}]: invalid IP`)
  }
  if (route && !upstreams?.length) throw new Error('dns.upstreams: at least one server is required')
  for (const [index, raw] of upstreams?.entries() ?? []) {
    const bareIP = isResolverIP(raw)
    const endpoint = bareIP ? undefined : parseResolverURL(raw)
    const protocol = bareIP ? 'udp' : endpoint?.protocol
    if (!protocol) {
      throw new Error('dns.upstreams: expected a DNS server address')
    }
    if (endpoint?.port === '0') throw new Error(`dns.upstreams[${index}]: port must be a number from 1 to 65535`)
    if (route === 'connection' && protocol === 'udp') throw new Error('dns: routing through a connection requires DoH or DoT')
    const host = endpoint?.host
    if (route && host && !isResolverIP(host) && !isResolverIP(bootstrap?.[host])) {
      throw new Error(`dns.bootstrap: IP required for ${host}`)
    }
  }
}

function validateIngress({ lan, dns, networks, clients, intercept }: Config) {
  const primary = lan.interface == null || lan.interface === '' ? 'br0' : lan.interface
  const listen = dns.listen == null || dns.listen === '' ? '0.0.0.0:5354' : dns.listen
  const additional = lan.additional_interfaces ?? []
  if (!Array.isArray(additional)) throw new Error('lan.additional_interfaces: expected a list of interface names')
  const additionalWANs = lan.additional_wans ?? []
  if (!Array.isArray(additionalWANs)) throw new Error('lan.additional_wans: expected a list of interface names')
  const wan = new Set<string>()
  function checkWAN(field: string, name: string) {
    if (typeof name !== 'string' || !validWANName(name)) {
      throw new Error(`${field}: expected one non-loopback interface name`)
    }
    if (wan.has(name)) throw new Error(`${field}: duplicate interface ${JSON.stringify(name)}`)
    wan.add(name)
  }
  // The legacy scalar remains an opaque exact-match exclusion.
  if (lan.wan != null && typeof lan.wan !== 'string') throw new Error('lan.wan: expected a string')
  if (lan.wan) wan.add(lan.wan)
  additionalWANs.forEach((name, index) => checkWAN(`lan.additional_wans[${index}]`, name))

  const seen = new Set<string>()
  function check(field: string, name: string) {
    if (typeof name !== 'string' || !validInterfaceName(name)) {
      throw new Error(`${field}: expected one interface name (use lan.additional_interfaces for more)`)
    }
    if ((name === 'lo' && additional.length) || wan.has(name)) throw new Error(`${field}: cannot use loopback or the configured WAN interface`)
    if (seen.has(name)) throw new Error(`${field}: duplicate interface ${JSON.stringify(name)}`)
    seen.add(name)
  }
  check('lan.interface', primary)
  additional.forEach((name, index) => check(`lan.additional_interfaces[${index}]`, name))
  if (primary === 'lo' && intercept.mode === 'tproxy') {
    throw new Error('lan.interface: loopback cannot be used with intercept.mode tproxy')
  }

  if (additional.length) {
    // Match the server's conservative budget for interface-scoped rules.
    const perInterface = 6 + 3 * ((dns.bypass_sources?.length ?? 0) + (networks?.length ?? 0) + (clients?.length ?? 0))
    if ((additional.length + 1) * perInterface > 16_384) {
      throw new Error('lan.additional_interfaces: exceeds the multi-interface firewall rule budget; reduce interfaces, source policies or DNS bypass addresses')
    }
    const [host, port, extra] = typeof listen === 'string' ? listen.split(':') : []
    if (host !== '0.0.0.0' || !port || /\D/.test(port) || Number(port) > 65535 || extra !== undefined) {
      throw new Error('dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0) and a valid port')
    }
  }
  return { primary, listen, interfaces: seen }
}

// Check the editable rule fields, leaving prefix and firewall semantics to the router.
function validateInterceptionBypass(rules: Config['interception_bypass'], interfaces: ReadonlySet<string>) {
  if (rules != null && !Array.isArray(rules)) throw new Error('interception_bypass: expected a list of rules')
  for (const [index, rule] of rules?.entries() ?? []) {
    const path = `interception_bypass[${index}]`
    if (typeof rule?.name !== 'string' || !rule.name.trim()) throw new Error(`${path}.name: required`)
    const { enabled, interface: name, protocols } = rule
    if (enabled != null && typeof enabled !== 'boolean') throw new Error(`${path}.enabled: expected a boolean`)
    if (name != null && name !== '' && !interfaces.has(name)) throw new Error(`${path}.interface: must be a configured LAN interface`)
    for (const field of ['sources', 'destinations'] as const) {
      const entries = rule[field]
      if (!Array.isArray(entries) || !entries.length || entries.some(value => typeof value !== 'string' || !value.trim())) {
        throw new Error(`${path}.${field}: expected at least one address or network, with no blank entries`)
      }
    }
    if (!Array.isArray(protocols) || !protocols.length || protocols.some(value => value !== 'tcp' && value !== 'udp') ||
      new Set(protocols).size !== protocols.length) {
      throw new Error(`${path}.protocols: expected tcp, udp or both without duplicates`)
    }
  }
}

const wireGuardKey = /^[A-Za-z0-9+/]{43}=$/
const ipv4Address = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/

function isPrefix(raw: string) {
  const [addr, bits, extra] = raw.split('/')
  if (extra !== undefined || !addr || !bits || !/^(?:0|[1-9]\d*)$/.test(bits)) return false
  if (ipv4Address.test(addr)) return Number(bits) <= 32
  if (!addr.includes(':') || addr.includes('%')) return false
  try {
    new URL(`http://[${addr}]/`)
  } catch {
    return false
  }
  return Number(bits) <= 128
}

// Mirrors model.WireGuardProblems for enabled connections; no peer is contacted.
function wireGuardError({ id, type, disabled, wireguard: wg }: Connection): string | undefined {
  if (type !== 'wireguard' || !wg || disabled) return undefined
  const endpoint = /^(?:\[([^\]]*)\]|([^:[\]]*)):(\d+)$/.exec(wg.peer.endpoint)
  const port = Number(endpoint?.[3])
  if (!endpoint || !(endpoint[1] || endpoint[2]) || port < 1 || port > 65535) {
    return `connection "${id}": peer.endpoint: expected a host and a port from 1 to 65535`
  }
  for (const [field, key] of [['private_key', wg.private_key], ['peer.public_key', wg.peer.public_key], ['peer.preshared_key', wg.peer.preshared_key]] as const) {
    if (field === 'peer.preshared_key' && !key) continue
    if (!wireGuardKey.test(key ?? '')) return `connection "${id}": ${field}: must be a 32-byte key in standard base64`
  }
  const index = wg.peer.allowed_ips?.findIndex(prefix => !isPrefix(prefix)) ?? -1
  if (index >= 0) return `connection "${id}": peer.allowed_ips[${index}]: must be a CIDR prefix`
  return undefined
}

// This small validation subset protects the demo state; the real daemon is authoritative.
function validate(config: Config) {
  if (Boolean(config.api.tls_cert_file) !== Boolean(config.api.tls_key_file)) {
    throw new Error('api.tls_cert_file and api.tls_key_file must be set together')
  }
  if (Object.hasOwn(config.dns, 'fake_ip')) {
    throw new Error('dns.fake_ip is no longer supported; enable FakeIP in a group')
  }
  const geoSiteURL = config.geosite_url
  if (geoSiteURL != null && (typeof geoSiteURL !== 'string' || (geoSiteURL !== '' && !validGeoSiteCatalogURL(geoSiteURL)))) {
    throw new Error('geosite_url: expected an HTTPS URL with a host and valid port, without credentials')
  }
  for (const [index, source] of config.native_rule_sets?.entries() ?? []) {
    if (source.geosite_tags && (!geoSiteURL || source.url !== geoSiteURL)) {
      throw new Error(`native_rule_sets[${index}].url: GeoSite source URL must match geosite_url`)
    }
  }
  const ingress = validateIngress(config)
  validateInterceptionBypass(config.interception_bypass, ingress.interfaces)
  for (const [index, network] of config.networks?.entries() ?? []) {
    if (!isLANNetworkCIDR(network.cidr)) throw new Error(`networks[${index}].cidr: expected an IPv4 CIDR`)
    validateDirectSources(network, `networks[${index}]`)
  }
  for (const [index, client] of config.clients?.entries() ?? []) {
    if (!isLANClientIP(client.ip)) throw new Error(`clients[${index}].ip: expected an IPv4 address`)
    validateDirectSources(client, `clients[${index}]`)
  }
  const pinnedClients = new Map<string, number>()
  for (const [index, client] of config.clients?.entries() ?? []) {
    if (!client.ip) continue
    const first = pinnedClients.get(client.ip)
    if (first === undefined) {
      pinnedClients.set(client.ip, index)
      continue
    }
    const firstClient = config.clients![first]!
    const network = config.networks?.find(item => inNet(client.ip!, item.cidr))
    const effective = (entry: DirectSourceSettings) => directSourceKeys.map(key => {
      const value = entry[key] || network?.[key] || 'system'
      return directSourceIP(key, value) ?? value
    })
    if (JSON.stringify(effective(firstClient)) !== JSON.stringify(effective(client))) {
      throw new Error(`clients[${index}].ip: shares a pinned IPv4 with clients[${first}] but has a different effective Direct source`)
    }
  }
  const connections = config.connections ?? []
  const ids = connections.map(c => c.id)
  if (new Set(ids).size !== ids.length || ids.some(id => !id)) throw new Error('Connection IDs must be non-empty and unique')
  for (const c of connections) {
    const error = connectionDetourError(connections, c) ?? wireGuardError(c)
    if (error) throw new Error(error)
  }
  const subscriptions = config.subscriptions ?? []
  const subIds = subscriptions.map(s => s.id)
  if (new Set(subIds).size !== subIds.length || subIds.some(id => !id || ids.includes(id))) throw new Error('Subscription IDs must be unique and distinct from connections')
  for (const [index, sub] of subscriptions.entries()) {
    const { error } = parseSubscriptionUserAgent(sub.user_agent ?? '')
    if (error) {
      const reason = error === 'length' ? `User-Agent cannot exceed ${subscriptionUserAgentMaxBytes} bytes` : 'User-Agent cannot contain control characters'
      throw new Error(`subscriptions[${index}].user_agent: ${reason}`)
    }
  }
  const targets = new Set([...ids, ...subIds, 'direct', 'block'])
  const via = config.geoip?.download_via
  if (
    via != null &&
    via !== '' &&
    via !== 'direct' &&
    !connections.some(c => c.id === via && isGeoDownloadConnection(c)) &&
    !subscriptions.some(s => s.id === via && isGeoDownloadSubscription(s))
  ) {
    throw new Error('geoip.download_via: choose Direct, a standalone connection that supports HTTP downloads, or a subscription')
  }
  const profiles = config.ndms_profiles ?? []
  if (config.ndms_policy && profiles.length) throw new Error('ndms_policy and ndms_profiles cannot be used together')
  const profileIds = new Set<string>()
  for (const { id } of profiles) {
    if (!id.trim() || profileIds.has(id)) throw new Error('NDMS profile IDs must be non-empty and unique')
    profileIds.add(id)
  }
  for (const group of config.groups ?? []) {
    if (!targets.has(group.target)) throw new Error('Unknown group target')
    if (group.subscription_member && (!group.preset || !subIds.includes(group.target))) {
      throw new Error('subscription_member requires a preset with a subscription target')
    }
    if (group.fake_ip != null && typeof group.fake_ip !== 'boolean') throw new Error('fake_ip: expected a boolean')
    if (group.fake_ip) {
      const { problem } = inspectFakeIPGroup(group, config)
      const reasons = {
        group: 'only manual domain/address routes support FakeIP',
        pattern: 'use exact domain names without *. or a leading dot',
        platform: 'requires one ordinary TPROXY LAN and an IPv4 wildcard DNS listen address (0.0.0.0)',
      }
      if (problem) throw new Error(`group ${JSON.stringify(group.name)} fake_ip: ${reasons[problem]}`)
    }
    const ports = group.udp_ports
    if (ports != null && !Array.isArray(ports)) throw new Error('udp_ports must be a list of strings')
    if (isUdpPortGroup(group)) {
      if (!group.udp_ports.every(validUdpPort)) throw new Error('udp_ports must be ports or ordered ranges in 1–65535 excluding 53 and 443')
      if (group.entries?.length || group.countries?.length || group.categories?.length || group.except || group.preset) {
        throw new Error('udp_ports cannot be combined with entries, GeoIP, or presets')
      }
      if (group.native_rule_sets?.length) throw new Error('udp_ports cannot be combined with native SRS rule sets')
      if (!groupAllowsTarget(group, group.target)) throw new Error('udp_ports cannot target Block')
      if (!group.disabled && config.intercept.mode !== 'tproxy') throw new Error('udp_ports requires TPROXY for enabled groups')
    }
    if (group.ndms_profiles?.some((id, i, refs) => !profileIds.has(id) || refs.indexOf(id) !== i)) {
      throw new Error('Group must reference existing NDMS profiles without duplicates')
    }
    for (const entry of group.entries ?? []) {
      if (canonicalEntry(entry).type === 'invalid') throw new Error(`Not a domain, IP, or subnet: ${entry}`)
    }
  }
  const level = config.system?.log_level
  if (level != null && !logLevels.includes(level)) throw new Error('Invalid system.log_level')
  const limit = config.system?.memory_limit_mib
  if (limit != null && (typeof limit !== 'number' || !Number.isInteger(limit) || limit < 1 || limit > maxMemoryLimitMiB)) {
    throw new Error('memory limit must be a positive integer number of MiB')
  }
  const { route, connection, failure } = config.dns
  if (route === 'connection') {
    const error = dnsTunnelError(config.connections ?? [], connection ?? '', failure, config.subscriptions ?? [],
      dnsVPNInterfaces(demoDNSVPNInterfaces, config.lan), config.lan)
    if (error) throw new Error(error)
  }
  validateDNSUpstreams(config.dns, config.openwrt_scope?.dns_listen)
  const sources = config.dns.bypass_sources
  if (sources != null && !Array.isArray(sources)) throw new Error('dns.bypass_sources: expected a list of unicast IPv4 addresses')
  for (const [index, source] of sources?.entries() ?? []) {
    if (!isUnicastIPv4(source)) throw new Error(`dns.bypass_sources[${index}]: expected a unicast IPv4 address`)
  }
  const { records, ndms_records } = config.dns
  if (ndms_records != null && typeof ndms_records !== 'boolean') throw new Error('dns.ndms_records: expected a boolean')
  if (config.openwrt_scope && ndms_records) throw new Error('openwrt_scope cannot be combined with Keenetic NDMS')
  if (records != null && !Array.isArray(records)) throw new Error('dns.records: expected a list of names and IPv4 addresses')
  const [invalid] = dnsRecordErrors(records, fakeIPActive(config))
  if (invalid) {
    const reason = { ip: 'expected a unicast IPv4 address', pool: 'reserved FakeIP range overlaps a protected destination', name: 'expected a DNS name or *.suffix', duplicate: `duplicates dns.records[${invalid.first}]` }
    throw new Error(`dns.records[${invalid.index}].${invalid.field}: ${reason[invalid.reason]}`)
  }
  return ingress
}

// JSON object member order is immaterial. Profile and nested array order are not.
function sameJSON(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (Array.isArray(a)) {
    return Array.isArray(b) && a.length === b.length && a.every((item, i) => sameJSON(item, b[i]))
  }
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(b)) return false
  const left = a as Record<string, unknown>
  const right = b as Record<string, unknown>
  return Object.keys(left).every(key => sameJSON(left[key], Object.hasOwn(right, key) ? right[key] : undefined)) &&
    Object.keys(right).every(key => Object.hasOwn(left, key) || right[key] === undefined)
}

// Omitted optional fields and their Go zero values represent the same profile.
function comparableConnection(connection: Connection): Connection {
  const wg = connection.wireguard
  return {
    ...connection,
    disabled: connection.disabled ?? false,
    detour: connection.detour ?? '',
    fallback: connection.fallback ?? '',
    link: connection.link ?? '',
    amneziawg: connection.amneziawg ?? '',
    outbound: connection.outbound ?? undefined,
    endpoint: connection.endpoint ?? undefined,
    wireguard: wg ? {
      ...wg,
      mtu: wg.mtu ?? 0,
      peer: {
        ...wg.peer,
        preshared_key: wg.peer.preshared_key ?? '',
        keepalive: wg.peer.keepalive ?? 0,
        allowed_ips: wg.peer.allowed_ips?.length ? wg.peer.allowed_ips : undefined,
      },
    } : undefined,
  }
}

// Configuration-only simulation; no resolver or transport is contacted.
function dnsExit(config: Config): string {
  if (config.dns.route !== 'connection') return 'direct'
  const exit = simulatedExit(config, config.dns.connection ?? '')
  if (config.dns.failure !== 'direct') return exit === 'direct' ? 'block' : exit
  return exit === 'block' ? 'direct' : exit
}

// Local files are always synthetic fixtures; remote data must be staged in the demo.
function demoGeoPresent(db: GeoIPDatabase, fetched: ReadonlySet<string>): boolean {
  return !!db.file || fetched.has(db.id)
}

// Owns one browser session's synthetic applied state and previous configuration.
export function createDemo(now: () => number = () => Date.now()) {
  let saved = copy(initial as Config)
  let previous = copy(saved)
  const telemetry = createTelemetry(now, lookupGeo)

  function save(config: Config) {
    const { primary, listen } = validate(config)
    for (const source of config.native_rule_sets ?? []) {
      const prior = saved.native_rule_sets?.find(item => item.id === source.id)
      if (prior?.geosite_tags && (!source.geosite_tags || source.url !== prior.url)) {
        throw new Error('converting or retargeting GeoSite selections requires recreating them with new IDs')
      }
    }
    telemetry.sync(saved)
    previous = copy(saved)
    saved = copy(config)
    for (const sub of saved.subscriptions ?? []) {
      const userAgent = normalizeSubscriptionUserAgent(sub.user_agent ?? '')
      if (userAgent) sub.user_agent = userAgent
      else delete sub.user_agent
    }
    for (const list of [saved.networks, saved.clients]) {
      for (const entry of list ?? []) {
        for (const key of directSourceKeys) {
          if (entry[key] === '') delete entry[key]
        }
      }
    }
    if (!saved.api.tls_cert_file) {
      delete saved.api.tls_cert_file
      delete saved.api.tls_key_file
    }
    saved.lan.interface = primary
    saved.lan.wan ??= ''
    saved.dns.listen = listen
    if (!saved.lan.additional_interfaces?.length) delete saved.lan.additional_interfaces
    if (!saved.lan.additional_wans?.length) delete saved.lan.additional_wans
    if (!saved.geosite_url) delete saved.geosite_url
    for (const group of saved.groups ?? []) {
      if (!group.udp_ports?.length) delete group.udp_ports
      if (!group.fake_ip) delete group.fake_ip
    }
    if (!saved.dns.bypass_sources?.length) delete saved.dns.bypass_sources
    if (!saved.dns.records?.length) delete saved.dns.records
    if (!saved.dns.ndms_records) delete saved.dns.ndms_records
    if (!saved.dns.client_ip_upstream) delete saved.dns.client_ip_upstream
    if (!saved.dns.udp_fallback) delete saved.dns.udp_fallback
    // Null is inherit. Persist omission, never zero.
    if (saved.system == null || saved.system.memory_limit_mib == null) {
      if (saved.system) delete saved.system.memory_limit_mib
      if (!saved.system || Object.keys(saved.system).length === 0) delete saved.system
    }
    syncGeo()
    telemetry.applied()
    return copy(saved)
  }

  function checkDNS(config: Config) {
    validate(config)
    if (config.dns.route !== 'connection') return dnsExit(config)

    // Like the server, compare the entire ordered list, not just the selected tunnel.
    const draft = config.connections
    const applied = saved.connections
    if (!draft || !applied || draft.length !== applied.length ||
      !draft.every((connection, i) => sameJSON(comparableConnection(connection), comparableConnection(applied[i]!)))) {
      throw new Error('Apply connection changes first')
    }
    return dnsExit({ ...saved, dns: config.dns })
  }

  // Remote databases made available by the synthetic updater in this session.
  const fetched = new Set<string>()
  const kind = (id: string, own?: string) => (catalog.geoip.find(b => b.id === id)?.kind ?? (own === 'category' ? 'category' : 'country'))
  function geoip(): GeoStatus {
    return { demo: true, databases: saved.geoip.databases.map(db => {
      const present = demoGeoPresent(db, fetched)
      const remote = present && !db.file
      return { id: db.id, name: catalog.geoip.find(b => b.id === db.id)?.name ?? (db.name || db.id), builtin: catalog.geoip.some(b => b.id === db.id), kind: kind(db.id, db.kind), enabled: db.enabled, local: !!db.file,
        loaded: db.enabled && present, present, built: present ? telemetry.started.slice(0, 10) : undefined, type: present ? 'Synthetic demo' : undefined,
        checked: remote ? telemetry.started : undefined, updated: remote ? telemetry.started : undefined }
    }) }
  }
  function geoRouteError(via: string): string | undefined {
    const connections = saved.connections ?? []
    const sub = saved.subscriptions?.find(s => s.id === via)
    if (sub) {
      if (sub.disabled) return `GeoIP download via "${via}": subscription is disabled`
      if (sub.selection_required) return `GeoIP download via "${via}": subscription requires selecting a connection`
      const active = simulatedSubscription(saved, sub).active
      const member = active !== 'block' ? connections.find(c => c.id === active) : undefined
      if (!member || !connectionAvailable(connections, member)) {
        return `GeoIP download via "${via}": subscription has no active exit`
      }
      if (!isGeoDownloadExit(member)) {
        return `GeoIP download via "${via}": active exit is not a TCP-capable tunnel`
      }
      return undefined
    }
    const connection = connections.find(c => c.id === via)
    if (!connection || !connectionAvailable(connections, connection)) {
      const issue = !connection ? 'connection is unavailable' : connection.disabled ? 'connection is disabled' : 'detour carrier is unavailable'
      return `GeoIP download via "${via}": ${issue}`
    }
    return undefined
  }
  // Simulate availability on the applied route without reading files or making requests.
  function syncGeo(id = ''): string | undefined {
    const via = saved.geoip.download_via
    let checkRoute = !!via && via !== 'direct'
    for (const db of saved.geoip.databases) {
      if (id ? db.id !== id : !db.enabled) continue
      if (!db.file) {
        if (checkRoute) {
          const error = geoRouteError(via!)
          if (error) return error
          checkRoute = false
        }
        fetched.add(db.id)
      }
      if (id) return
    }
    if (id) throw new Error('Unknown database')
  }
  function updateGeo(id = ''): GeoStatus {
    const error = syncGeo(id)
    const status = geoip()
    if (error) status.error = error
    return status
  }
  function lookupGeo(ip: string, id = ''): GeoLookup {
    const n = ipv4(ip)
    if (n === undefined) throw new Error('The demo checks IPv4 addresses only')
    const results = saved.geoip.databases.filter(db => (id ? db.id === id : db.enabled)).map(db => {
      const ready = demoGeoPresent(db, fetched)
      const k = kind(db.id, db.kind)
      const answer = demoCountry(n, k === 'category' ? demoCategories : demoGeo)
      return { id: db.id, name: catalog.geoip.find(b => b.id === db.id)?.name ?? (db.name || db.id), enabled: db.enabled, kind: k, country: ready ? answer || undefined : undefined, error: ready ? undefined : 'Not downloaded yet' }
    })
    if (id && !results.length) throw new Error('Unknown database')
    const hit = results.find(r => r.country && r.kind === 'country')
    const categories = [...new Set(results.filter(r => r.country && r.kind === 'category').map(r => r.country!))]
    return { ip: ip.trim(), country: hit?.country, database: hit?.id, categories, results }
  }

  syncGeo()
  telemetry.sync(saved)


  return {
    geoip, updateGeo, lookupGeo,
    config: () => copy(saved), previous: () => copy(previous), save, validate, preview,
    dnsExit: () => dnsExit(saved), checkDNS,
    diagnostics: (connection: string) => diagnostics(saved, connection),
    domains: (names?: string[]) => domains(saved, names), status: () => status(saved, telemetry.started, fetched),
    stats(series = true) {
      telemetry.sync(saved)
      return telemetry.stats(saved, series)
    },
    journal(kind: JournalKind, params: Record<string, string | number | undefined> = {}) {
      telemetry.sync(saved)
      return telemetry.journal(kind, params)
    },
  }
}

// Preview updates a copy and leaves the session unchanged.
function preview(config: Config, id: string, target: string, index?: number) {
  const preset = catalog.presets.find(p => p.id === id)
  if (!preset) throw new Error('Unknown demo preset')
  const draft = copy(config)
  draft.groups ??= []
  const previous = index === undefined ? undefined : draft.groups[index]
  if (previous && isUdpPortGroup(previous)) throw new Error('Presets cannot replace a UDP ports group')
  const old = previous?.entries ?? []
  const managed = previous?.preset?.id === id ? previous.preset : undefined
  const base = new Map((managed?.base ?? []).map(entry => [entryIdentity(entry), entry]))
  const current = new Set(old.map(entryIdentity))
  const off = previous ? disabledEntryKeys(previous) : new Set<string>()
  const excluded = new Set([...base.keys()].filter(key => !current.has(key) && !off.has(key)))
  const excludedPrefixes = [...excluded, ...off].filter(key => key.startsWith('ip_cidr:')).map(key => key.slice('ip_cidr:'.length))
  const entries = new Map<string, string>()
  const nextBase = new Map<string, string>()
  for (const entry of [...preset.domains, ...(preset.prefixes ?? [])]) {
    const parsed = canonicalEntry(entry)
    const key = entryIdentity(parsed)
    if (parsed.type === 'ip_cidr' && !current.has(key) && !base.has(key) && !off.has(key) &&
      excludedPrefixes.some(prefix => entryMatches(prefix, entry) || entryMatches(entry, prefix))) continue
    if (!excluded.has(key)) entries.set(key, entry)
    if (!current.has(key) || base.has(key) || !managed) nextBase.set(key, entry)
  }
  if (managed) {
    for (const entry of old) if (!base.has(entryIdentity(entry))) entries.set(entryIdentity(entry), entry)
    for (const [key, entry] of base) if (excluded.has(key)) nextBase.set(key, entry)
  }
  const group = retainPresetActivation(previous, {
    name: preset.name,
    target: previous?.target ?? target,
    subscription_member: previous?.subscription_member,
    entries: [...entries.values()].sort(),
    preset: { id, version: 'demo', base: [...nextBase.values()].sort(), auto_update: managed?.auto_update ?? false },
  })
  if (previous?.ndms_profiles) group.ndms_profiles = previous.ndms_profiles
  if (index === undefined) draft.groups.push(group)
  else draft.groups[index] = group
  validate(draft)
  return { config: draft, diff: {
    added: group.entries.filter(entry => !current.has(entryIdentity(entry))),
    removed: old.filter(entry => !entries.has(entryIdentity(entry))),
  } }
}

// Do not invent a successful network measurement for an unavailable profile.
function diagnostics(saved: Config, connection: string): DiagnosticReport {
  const connections = saved.connections ?? []
  const profile = connections.find(c => c.id === connection)
  if (!profile) throw new Error('Unknown connection')
  if (!connectionAvailable(connections, profile)) throw new Error(profile.disabled ? 'disabled' : 'detour carrier is unavailable')
  return { connection, demo: true, results: (['http', 'https', 'transfer'] as const).map((kind, i) => ({ kind, ok: true, checked: new Date().toISOString(), latency_ms: 42 + i * 17, bytes: kind === 'transfer' ? 65536 : undefined })) }
}

function routingNames(saved: Config): string[] {
  return (saved.groups ?? []).flatMap(group => {
    if (group.disabled || isGeo(group)) return []
    const off = disabledEntryKeys(group)
    return group.entries.flatMap(entry => {
      const parsed = canonicalEntry(entry)
      return parsed.type === 'domain_suffix' && !off.has(entryIdentity(parsed)) ? [parsed.value] : []
    })
  })
}

function effectiveLocalDNSRecords(saved: Config): DNSRecord[] {
  const manual = saved.dns.records ?? []
  if (!saved.dns.ndms_records) return manual
  const imported = demoNDMSDNSRecords(fakeIPActive(saved))
  const manualNames = new Set(manual.map(r => r.name.trim().toLowerCase().replace(/\.$/, '')))
  return [...manual, ...imported.filter(r => !manualNames.has(r.name.trim().toLowerCase().replace(/\.$/, '')))]
}

// Reserved example IPs represent every synthetic DNS answer.
function domains(saved: Config, names = routingNames(saved)): DomainStatus {
  const now = new Date().toISOString()
  const local = localDNSMatcher(effectiveLocalDNSRecords(saved))
  names = names.filter(name => !local(name))
  return { demo: true, limited: false, conflicts: {}, written_at: now, application: 'synthetic', records: [...new Set(names)].map(name => ({ name, source: 'demo', checked_at: now, attempted_at: now, had_addresses: name.endsWith('.invalid') ? undefined : true, addresses: name.endsWith('.invalid') ? [] : [{ ip: '192.0.2.10', expires_at: new Date(Date.now() + 300000).toISOString() }], error: name.endsWith('.invalid') ? 'Synthetic NXDOMAIN' : undefined })) }
}

// Summarize available and enabled demo databases with their license credits.
function geoSummary(saved: Config, started: string, fetched: ReadonlySet<string>): Status['geoip'] {
  const enabled = saved.geoip.databases.filter(db => db.enabled && demoGeoPresent(db, fetched))
  const isCat = (id: string) => catalog.geoip.find(b => b.id === id)?.kind === 'category'
  const countries = enabled.filter(db => !isCat(db.id) && db.kind !== 'category')
  const attributions = enabled.flatMap(db => {
    const b = catalog.geoip.find(x => x.id === db.id)
    return b?.attribution ? [{ text: b.attribution, url: b.attribution_url ?? '' }] : []
  })
  return { loaded: countries.length > 0, type: 'Synthetic demo', built: started.slice(0, 10), active: countries.length, categories: enabled.length - countries.length, attributions, error: countries.length ? undefined : 'No country databases are available' }
}

function failover(saved: Config): Status['failover'] {
  const connections = saved.connections ?? []
  const rows = connections.filter(connection => connection.fallback).map(connection => [connection.id, {
    active: simulatedExit(saved, connection.id),
    chain: connectionChain(connections, connection.id),
  }] as const)
  return rows.length ? Object.fromEntries(rows) : undefined
}

// Derive summary counts and health from the synthetic applied configuration.
function status(saved: Config, started: string, fetched: ReadonlySet<string>): Omit<Status, 'online_devices'> {
  const connections = saved.connections ?? []
  const subscriptions = Object.fromEntries((saved.subscriptions ?? []).map(s => {
    return [s.id, {
      ...simulatedSubscription(saved, s),
      last_check: started, last_updated: started, pending: false,
      next_check: s.auto_update && !s.disabled ? new Date(Date.now() + (s.refresh_interval ?? 600) * 1000).toISOString() : undefined,
      userinfo: { upload: 12 * 2 ** 30, download: 47 * 2 ** 30, total: 200 * 2 ** 30, expire: Math.floor(Date.now() / 1000) + 30 * 86400 },
    }]
  }))
  return {
    started, mode: saved.intercept.mode, sources: 2, connections: saved.connections?.length ?? 0,
    router_timezone: 'UTC', router_utc_offset_minutes: 0,
    groups: saved.groups?.length ?? 0, entries: (saved.groups ?? []).reduce((n, g) => n + g.entries.length, 0),
    clients: saved.clients?.length ?? 0, dns: saved.dns.listen, firewall: true, restored: 0,
    geoip: geoSummary(saved, started, fetched), conn_countries: { fi: 'FI', nl: 'NL', de: 'DE' },
    failover: failover(saved),
    health: Object.fromEntries(connections.filter(connection => !connection.disabled).map(connection => {
      const ok = connectionAvailable(connections, connection)
      return [connection.id, { ok, checked: new Date().toISOString(), since: started, latency_ms: ok ? 42 : 0,
        error: ok ? undefined : 'detour carrier is unavailable' }]
    })),
    subscriptions,
  }
}
