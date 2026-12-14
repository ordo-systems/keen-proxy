import { canonicalEntry, entryIdentity } from './activation.ts'
import { isUdpPortGroup } from './groups.ts'
import type { Config, Connection, Group, RouterInterface } from './types.ts'

// Mirrors internal/model/openwrt_scope.go for the panel's Apply guard.
export type OpenWrtScopeField =
  | 'tproxy'
  | 'redirectRange'
  | 'ndms'
  | 'ingress'
  | 'dnsListen'
  | 'dnsUpstream'
  | 'tcpPort'
  | 'replyMark'
  | 'group'

export interface OpenWrtScopeIssue {
  field: OpenWrtScopeField
  key: string
  params?: Record<string, string | number>
}

const forbiddenInterfaceChars = '!"\',/:#\\*?[]'

// The daemon accepts a Linux interface name up to IFNAMSIZ - 1 printable bytes.
function validInterfaceName(name: string): boolean {
  if (!name || name.length > 15 || name === '.' || name === '..' ||
      name.startsWith('-') || name.endsWith('+')) return false
  for (const ch of name) {
    if (ch < '!' || ch > '~' || forbiddenInterfaceChars.includes(ch)) return false
  }
  return true
}

export function primaryIngress(lan: Config['lan']): string {
  return lan.interface || 'br0' // model.Config.Defaults
}

function configuredIngress(config: Config): string[] {
  return [primaryIngress(config.lan), ...(config.lan.additional_interfaces ?? [])]
}

export function scopeIngressOptions(config: Config, interfaces: RouterInterface[] | undefined) {
  const names = new Set(configuredIngress(config).filter(name => name && name !== config.lan.wan && name !== 'lo'))
  // Keep the selected value visible even if it is no longer in the LAN set.
  const selected = config.openwrt_scope?.ingress
  if (selected) names.add(selected)
  return [...names].map((name) => {
    const device = interfaces?.find(item => item.name === name)
    const label = device?.label?.trim()
    const state = !interfaces ? undefined : !device ? 'missing' : !device.up ? 'down' : undefined
    return { value: name, label: label && label !== name ? `${label} (${name})` : name, state }
  })
}

function ipv4Octets(value: string): number[] | null {
  const parts = value.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    // netip.ParseAddr rejects zero-padded octets; keep the draft honest here.
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null
    const octet = Number(part)
    if (octet > 255) return null
    octets.push(octet)
  }
  return octets
}

// netip.Addr.IsGlobalUnicast without loopback, link-local, multicast and unspecified.
function isUnicastIPv4(octets: number[]): boolean {
  const [first, second, third, fourth] = octets as [number, number, number, number]
  const unspecified = first === 0 && second === 0 && third === 0 && fourth === 0
  const broadcast = first === 255 && second === 255 && third === 255 && fourth === 255
  const multicast = first >= 224 && first <= 239
  return !unspecified && !broadcast && !multicast && first !== 127 && !(first === 169 && second === 254)
}

function isPrivateIPv4(octets: number[]): boolean {
  const [first, second] = octets as [number, number, number, number]
  return first === 10 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168)
}

function ipv4Int(octets: number[]): number {
  return (((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0)
}

function privateIPv4Prefix(value: string): boolean {
  const slash = value.lastIndexOf('/')
  if (slash < 0) return false
  const octets = ipv4Octets(value.slice(0, slash))
  const bits = Number(value.slice(slash + 1))
  if (!octets || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  if (octets[0] === 10) return bits >= 8
  if (octets[0] === 172 && octets[1]! >= 16 && octets[1]! <= 31) return bits >= 12
  if (octets[0] === 192 && octets[1] === 168) return bits >= 16
  return false
}

function prefixContains(prefix: string, address: number[]): boolean {
  const slash = prefix.lastIndexOf('/')
  if (slash < 0) return false
  const octets = ipv4Octets(prefix.slice(0, slash))
  const bits = Number(prefix.slice(slash + 1))
  if (!octets || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  if (bits === 0) return true
  const mask = (0xffffffff << (32 - bits)) >>> 0
  return (ipv4Int(octets) & mask) === (ipv4Int(address) & mask)
}

// Match netip.ParseAddrPort, including decimal ports written with leading zeroes.
export function parseScopePort(value: string): number | null {
  if (!/^[0-9]+$/.test(value)) return null
  const port = Number(value)
  return port > 0 && port <= 65535 ? port : null
}

// netip.ParseAddrPort for an IPv4 listen endpoint.
function parseScopedListen(value: string): { address: number[]; port: number } | null {
  const colon = value.indexOf(':')
  if (colon < 0 || value.indexOf(':', colon + 1) >= 0) return null
  const address = ipv4Octets(value.slice(0, colon))
  const port = parseScopePort(value.slice(colon + 1))
  if (!address || !port || !isUnicastIPv4(address)) return null
  return { address, port }
}

function privateResolver(value: string): boolean {
  const prefix = 'udp://'
  if (!value.startsWith(prefix)) return false
  const rest = value.slice(prefix.length)
  if (!rest || rest.includes('@')) return false
  const colon = rest.indexOf(':')
  let host = rest
  if (colon >= 0) {
    if (rest.indexOf(':', colon + 1) >= 0) return false
    host = rest.slice(0, colon)
    if (parseScopePort(rest.slice(colon + 1)) === null) return false
  }
  const octets = ipv4Octets(host)
  return !!octets && isPrivateIPv4(octets)
}

function uint16(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 65535 ? value : null
}

function uint32(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 0xffffffff ? value : null
}

// The daemon ignores an unparsable legacy listener, so only a real endpoint reserves a port.
function listenerPort(value: string): number | null {
  if (typeof value !== 'string') return null
  const colon = value.lastIndexOf(':')
  if (colon <= 0) return null
  const host = value.slice(0, colon)
  if (host.startsWith('[') && host.endsWith(']')) {
    // WHATWG URL parses IPv6 but not the optional netip zone.
    const literal = host.slice(1, -1)
    const zone = literal.indexOf('%')
    if (zone === literal.length - 1) return null
    try {
      new URL(`http://[${zone < 0 ? literal : literal.slice(0, zone)}]/`)
    } catch {
      return null
    }
  } else if (!ipv4Octets(host)) return null
  return parseScopePort(value.slice(colon + 1))
}

function groupIsGeo(group: Group): boolean {
  return (group.countries?.length ?? 0) > 0 || (group.categories?.length ?? 0) > 0
}

interface ScopeEntries {
  hasDomain: boolean
  hasPrefix: boolean
  privatePrefixes: string[]
  nonPrivatePrefixes: string[]
}

function scopeEntries(group: Group): ScopeEntries {
  const disabled = new Set((group.disabled_entries ?? []).map(entryIdentity))
  const result: ScopeEntries = { hasDomain: false, hasPrefix: false, privatePrefixes: [], nonPrivatePrefixes: [] }
  for (const raw of group.entries ?? []) {
    const entry = canonicalEntry(raw)
    if (disabled.has(entryIdentity(entry))) continue
    if (entry.type === 'domain_suffix') {
      result.hasDomain = true
    } else if (entry.type === 'ip_cidr' && privateIPv4Prefix(entry.value)) {
      result.hasPrefix = true
      result.privatePrefixes.push(entry.value)
    } else {
      result.nonPrivatePrefixes.push(entry.value)
    }
  }
  return result
}

function scopeConnectionEligible(config: Config, connection: Connection | undefined): boolean {
  if (!connection || connection.type !== 'singbox' || connection.disabled ||
      connection.subscription || connection.fallback) return false
  const outbound = connection.outbound
  if (!outbound || outbound.type !== 'direct' || Object.keys(outbound).length !== 2) return false
  const device = outbound.bind_interface
  if (typeof device !== 'string' || !validInterfaceName(device)) return false
  return device !== 'lo' && device !== config.lan.wan && !configuredIngress(config).includes(device)
}

// Select a suitable group before entering private rules. That draft reservation
// disables ordinary DNS refresh while the operator finishes the group.
export function scopeGroupChoice(config: Config, group: Group): 'eligible' | 'needsRules' | undefined {
  if (!group.name || group.disabled || groupIsGeo(group) || isUdpPortGroup(group) ||
      group.target === 'block' || group.native_rule_sets?.length) return
  if ((config.groups ?? []).filter((item) => item.name === group.name).length !== 1) return
  if (!scopeConnectionEligible(config, (config.connections ?? []).find((item) => item.id === group.target))) return
  const entries = scopeEntries(group)
  return entries.hasDomain && entries.hasPrefix && !entries.nonPrivatePrefixes.length ? 'eligible' : 'needsRules'
}

export function scopeGroupEligible(config: Config, group: Group): boolean {
  return scopeGroupChoice(config, group) === 'eligible'
}

function issue(
  field: OpenWrtScopeField,
  key: string,
  params?: Record<string, string | number>,
): OpenWrtScopeIssue {
  return params ? { field, key, params } : { field, key }
}

// Field-level issues in the order the form presents them.
export function openWrtScopeIssueDetails(config: Config): OpenWrtScopeIssue[] {
  const scope = config.openwrt_scope
  if (!scope) return []
  const issues: OpenWrtScopeIssue[] = []

  if (config.intercept.mode !== 'tproxy') {
    issues.push(issue('tproxy', 'openwrtScope.issues.tproxyRequired'))
  }
  if (config.ndms_policy || (config.ndms_profiles?.length ?? 0) > 0) {
    issues.push(issue('ndms', 'openwrtScope.issues.ndmsUnsupported'))
  }

  const ingress = configuredIngress(config)
  if (!validInterfaceName(scope.ingress) || scope.ingress === 'lo' || scope.ingress === config.lan.wan ||
      !ingress.includes(scope.ingress)) {
    issues.push(issue('ingress', 'openwrtScope.issues.ingress'))
  }

  const listen = parseScopedListen(scope.dns_listen)
  if (!listen) {
    issues.push(issue('dnsListen', 'openwrtScope.issues.dnsListen'))
  } else if (listen.port === 53) {
    issues.push(issue('dnsListen', 'openwrtScope.issues.dnsListenPort53'))
  }

  if (!privateResolver(scope.dns_upstream)) {
    issues.push(issue('dnsUpstream', 'openwrtScope.issues.dnsUpstream'))
  }

  const tcpPort = uint16(scope.tcp_port)
  if (tcpPort === 53) {
    issues.push(issue('tcpPort', 'openwrtScope.issues.tcpPort53'))
  } else if (tcpPort === null || tcpPort === 0 || (listen !== null && tcpPort === listen.port)) {
    issues.push(issue('tcpPort', 'openwrtScope.issues.tcpPort'))
  }

  const mark = uint32(scope.reply_mark)
  const fwmark = uint32(config.intercept.fwmark) || 0x2000 // model.Config.Defaults
  if (mark === null || (mark & 0xffff) === 0) {
    issues.push(issue('replyMark', 'openwrtScope.issues.replyMark'))
  } else if (((mark & fwmark) >>> 0) === fwmark) {
    issues.push(issue('replyMark', 'openwrtScope.issues.replyMarkConflict', { mark: fwmark }))
  }

  // Ordinary listeners get their defaults before Go validates the scoped ports.
  const redirectBase = uint16(config.intercept.tcp_port || 7901)
  const redirectPorts = redirectBase === null ? [] : Array.from(
    { length: Math.min(31, 65535 - redirectBase) + 1 },
    (_, offset) => redirectBase + offset,
  )
  if (redirectPorts.includes(53)) {
    issues.push(issue('redirectRange', 'openwrtScope.issues.redirectRange53'))
  }
  const reserved = new Set([
    listenerPort(config.dns.listen || '0.0.0.0:5354'),
    listenerPort(config.api.listen || '0.0.0.0:8086'),
    ...redirectPorts,
    uint16(config.intercept.udp_port || 7902),
  ])
  for (const port of reserved) {
    if (!port) continue
    if (listen && port === listen.port) {
      issues.push(issue('dnsListen', 'openwrtScope.issues.portConflict', { port }))
    }
    if (tcpPort === port) {
      issues.push(issue('tcpPort', 'openwrtScope.issues.portConflict', { port }))
    }
  }

  const groups = config.groups ?? []
  const matches = groups.filter((group) => group.name === scope.group)
  if (!scope.group || matches.length === 0) {
    issues.push(issue('group', 'openwrtScope.issues.group'))
  } else if (matches.length > 1) {
    issues.push(issue('group', 'openwrtScope.issues.groupDuplicate'))
  } else {
    const group = matches[0]!
    if (group.disabled) {
      issues.push(issue('group', 'openwrtScope.issues.groupDisabled'))
    } else if (isUdpPortGroup(group)) {
      issues.push(issue('group', 'openwrtScope.issues.groupUDP'))
    } else if (groupIsGeo(group)) {
      issues.push(issue('group', 'openwrtScope.issues.groupGeo'))
    } else if (group.target === 'block') {
      issues.push(issue('group', 'openwrtScope.issues.groupTargetBlock'))
    } else if (group.native_rule_sets?.length) {
      issues.push(issue('group', 'openwrtScope.issues.groupNativeRuleSets'))
    } else {
      const entries = scopeEntries(group)
      if (!entries.hasDomain) issues.push(issue('group', 'openwrtScope.issues.groupDomain'))
      if (!entries.hasPrefix) issues.push(issue('group', 'openwrtScope.issues.groupPrefix'))
      for (const prefix of entries.nonPrivatePrefixes) {
        issues.push(issue('group', 'openwrtScope.issues.groupPrefixPrivate', { prefix }))
      }
      if (listen) {
        for (const prefix of entries.privatePrefixes) {
          if (prefixContains(prefix, listen.address)) {
            issues.push(issue('dnsListen', 'openwrtScope.issues.dnsListenOverlap', { prefix }))
          }
        }
      }
      if (!scopeConnectionEligible(config, (config.connections ?? []).find((item) => item.id === group.target))) {
        issues.push(issue('group', 'openwrtScope.issues.groupTarget'))
      }
    }
  }

  return issues
}

// Stable keys for the shared Apply guard; absent configuration is valid.
export function openWrtScopeIssues(config: Config): string[] {
  const seen = new Set<string>()
  const keys: string[] = []
  for (const { key } of openWrtScopeIssueDetails(config)) {
    if (seen.has(key)) continue
    seen.add(key)
    keys.push(key)
  }
  return keys
}
