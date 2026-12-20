import { connectionChain } from './connectionDraft.ts'
import { canonicalEntry } from './activation.ts'
import { requestedLANs, requestedWANs } from './interfaceRoles.ts'
import type { Config, Connection, DNSConfig, RouterInterface, Subscription } from '../types'

// Keep in sync with raw tunnel types accepted by internal/domain/model/features.go.
const rawDNSTunnelTypes = [
  'wireguard', 'socks', 'http', 'shadowsocks', 'vmess', 'vless', 'trojan', 'tuic',
  'hysteria', 'hysteria2', 'ssh', 'naive', 'anytls',
]

// Verification is opt-in: an unknown daemon or a failed interface read must not
// admit any interface-bound outbound into a DNS chain.
const noDNSVPNInterfaces: ReadonlySet<string> = new Set<string>()

// Mirror model.Connection.RouterCarrierInterface: only the exact standalone
// direct profile can bind a DNS socket, and the device name must be usable by
// SO_BINDTODEVICE. Disabled profiles still describe a carrier, but not a dial.
function dnsCarrierDevice(connection: Connection): string | undefined {
  if (connection.type !== 'singbox' || connection.endpoint || connection.detour || connection.subscription) return
  const { outbound } = connection
  if (!outbound || Object.keys(outbound).length !== 2 || outbound.type !== 'direct') return
  const device = outbound.bind_interface
  if (typeof device !== 'string' || !device.trim() || device.includes('\0') || new TextEncoder().encode(device).length > 15) return
  return device
}

// A named raw outbound must be a tunnel even when built-in Direct is allowed.
// Subscription targets expand to their member connections. An interface-bound
// profile carries DNS only when the daemon verified its device as an outbound VPN.
export function dnsTunnelError(connections: Connection[], id: string, failure: DNSConfig['failure'], subscriptions: Subscription[] = [], verifiedInterfaces: ReadonlySet<string> = noDNSVPNInterfaces, lan?: Config['lan']): string | undefined {
  const sub = subscriptions.find(s => s.id === id)
  const chain = sub ? connections.filter(c => c.subscription === id).map(c => c.id) : connectionChain(connections, id)
  const excluded = dnsLANWAN(lan)
  for (const member of chain) {
    const connection = connections.find(c => c.id === member)
    if (connection?.type !== 'singbox') continue
    const device = dnsCarrierDevice(connection)
    if (device) {
      if (excluded.has(device)) {
        return `dns.connection: interface ${JSON.stringify(device)} is configured as LAN or WAN`
      }
      if (!connection.disabled && !verifiedInterfaces.has(device)) {
        return `dns.connection: interface ${JSON.stringify(device)} is not a verified outbound VPN`
      }
      continue
    }
    const rawType = (connection.endpoint ?? connection.outbound)?.type
    const type = typeof rawType === 'string' ? rawType : ''
    if (!rawDNSTunnelTypes.includes(type)) {
      return `dns.connection: raw type ${JSON.stringify(type)} does not guarantee a tunnel`
    }
  }
  if (!connections.some(connection => connection.id === id) && !sub) {
    return `dns.connection: unknown connection ${JSON.stringify(id)}`
  }
  if (!sub && failure !== 'direct' && chain.includes('direct')) {
    return 'dns: strict forbids direct in the connection chain'
  }
}

// The picker permits explicit Direct fallback; automatic defaults can require a stricter policy.
export function dnsTunnelChoices<T extends { value: string }>(choices: T[], connections: Connection[], failure: DNSConfig['failure'] = 'direct', subscriptions: Subscription[] = [], verifiedInterfaces: ReadonlySet<string> = noDNSVPNInterfaces, lan?: Config['lan']): T[] {
  return choices.filter(choice => !dnsTunnelError(connections, choice.value, failure, subscriptions, verifiedInterfaces, lan))
}

function dnsLANWAN(lan?: Config['lan']) {
  // The daemon defaults a cleared primary ingress to br0 before validating it.
  return new Set(lan ? [...requestedLANs(lan), ...requestedWANs(lan)] : ['br0'])
}

// Trust the daemon's DNS verification, not its separate ingress warning: a
// policy uplink can still carry DNS. Also exclude explicit draft LAN/WAN names.
export function dnsVPNInterfaces(interfaces: readonly RouterInterface[], lan?: Config['lan']): ReadonlySet<string> {
  const draftIngress = dnsLANWAN(lan)
  return new Set(interfaces.filter(device => !device.missing && device.dns_vpn === true && !draftIngress.has(device.name)).map(device => device.name))
}

// Keep existing resolver lists usable until the operator changes their order or contents.
export function dnsUpstreamsIncomplete(current: string[], saved: string[]): boolean {
  if (JSON.stringify(current) === JSON.stringify(saved)) return false
  const primary = current[0]?.trim()
  const secondary = current[1]?.trim()
  return !primary || (current.length > 1 && (!secondary || primary === secondary))
}

// Plain DNS is an optional third leg, never a primary or strict-mode resolver.
export function dnsUDPOptInAvailable(dns: DNSConfig): boolean {
  return dns.route === 'connection' && dns.failure === 'direct'
}

// Only an explicit check can create an empty endpoint in the local draft.
// Apply rejects that incomplete draft; imported/saved empty values mean off.
export function setDNSUDPOptIn(dns: DNSConfig, enabled: boolean) {
  if (enabled && dnsUDPOptInAvailable(dns)) dns.udp_fallback ??= ''
  else delete dns.udp_fallback
}

export function changeDNSFailure(dns: DNSConfig, failure: DNSConfig['failure']) {
  dns.failure = failure
  if (!dnsUDPOptInAvailable(dns)) delete dns.udp_fallback
}

// canonicalEntry spells mapped addresses with a dotted IPv4 tail.
const mappedIPv4Prefix = /^::ffff:(?=\d+\.)/

function literalDNSAddrPort(raw: unknown) {
  if (typeof raw !== 'string') return
  const endpoint = /^(?:([\d.]+)|\[([\da-f:.]+)(%[\s\S]+)?\]):(\d+)$/i.exec(raw)
  if (!endpoint || endpoint[0] !== raw) return
  const [, v4, v6, zone, portText] = endpoint
  const port = Number(portText)
  if (port > 65535 || (v6 !== undefined && !v6.includes(':'))) return
  const ip = canonicalEntry(v4 ?? v6!)
  if (ip.type !== 'ip_cidr') return
  return { host: ip.value.split('/', 1)[0]!, port, zone }
}

// Match the server's literal unicast endpoint checks, while allowing private IPs.
export function validDNSUDPEndpoint(raw: unknown): boolean {
  const endpoint = literalDNSAddrPort(raw)
  if (!endpoint || !endpoint.port || endpoint.zone) return false
  const { host } = endpoint
  if (!host.includes(':')) {
    const first = Number(host.split('.', 1)[0])
    return first !== 127 && !(first >= 224 && first <= 239) &&
      !host.startsWith('169.254.') && host !== '0.0.0.0' && host !== '255.255.255.255'
  }
  return host !== '::' && host !== '::1' && !/^(?:fe[89ab][\da-f]:|ff[\da-f]{2}:)/i.test(host) &&
    !mappedIPv4Prefix.test(host)
}

// Catalog UDP addresses are bare literals; encrypted bootstrap addresses are not UDP choices.
export function dnsUDPProfileEndpoint(ip?: string): string | undefined {
  if (!ip) return
  const endpoint = ip.includes(':') ? `[${ip}]:53` : `${ip}:53`
  if (validDNSUDPEndpoint(endpoint)) return endpoint
}

// The static check compares concrete addresses only; detecting wildcard/self
// collisions needs the real router's interface and listener inventory.
export function dnsUDPListenerConflict(fallback: string, ...listenAddresses: (string | undefined)[]): boolean {
  const endpoint = literalDNSAddrPort(fallback)
  return !!endpoint && listenAddresses.some(raw => {
    const listen = literalDNSAddrPort(raw)
    return listen?.port === endpoint.port && listen.host.replace(mappedIPv4Prefix, '') === endpoint.host
  })
}

// Opaque URLs preserve host names for exact bootstrap lookups, unlike HTTPS URL normalization.
export function parseResolverURL(raw: string): { protocol: string; host: string; port: string } | undefined {
  const scheme = /^(https|tls|udp):\/\//i.exec(raw)?.[1]
  if (!scheme) return undefined
  try {
    const rawAuthority = raw.slice(scheme.length + 3).split(/[/?#]/, 1)[0]!
    const bracketHost = /^(?:.*@)?\[([^\]]+)\]/.exec(rawAuthority)?.[1]
    // WHATWG rejects IPv6 zones; parse the URL without the zone and keep the raw literal.
    const authority = raw.slice(scheme.length).replace(/^(:\/\/(?:[^/?#]*@)?\[[a-f\d:.]+)%25(?:%[\da-f]{2}|[^\]%/?#])+\]/i, '$1]')
    const { hostname, port } = new URL(`resolver${authority}`)
    // Go accepts UTF-8 host escapes, but not escaped ASCII except percent.
    if (hostname && !/%(?!25)[0-7][\da-f]/i.test(hostname)) {
      return { protocol: scheme.toLowerCase(), host: decodeURIComponent(bracketHost ?? hostname), port }
    }
  } catch { /* Invalid upstream URL. */ }
}

// Eligibility alone does not grant consent. Require a single explicitly direct DoH endpoint.
export function eligibleDoHResolver({ route, upstreams, bootstrap }: DNSConfig) {
  if (route !== 'direct' || upstreams?.length !== 1) return
  const url = upstreams[0]
  if (typeof url !== 'string' || /[?#\x00-\x1f\x7f]|%(?![\da-f]{2})/i.test(url) || /^https:\/\/[^/]*@/i.test(url)) return
  const pathStart = url.indexOf('/', 'https://'.length)
  if (pathStart !== -1 && !/^\/[A-Za-z0-9._~!$&'()*+,;=:@/\[\]-]*$/.test(url.slice(pathStart))) return
  const endpoint = parseResolverURL(url)
  if (endpoint?.protocol !== 'https' || endpoint.port === '0') return

  const { host } = endpoint
  if (host.includes('%')) return
  const address = bootstrap && Object.hasOwn(bootstrap, host) ? bootstrap[host] : host
  if (typeof address !== 'string' || /[\s/%#]/.test(address)) return
  const ip = canonicalEntry(address)
  if (ip.type !== 'ip_cidr') return

  // Match netip.Unmap followed by IsLoopback or IsGlobalUnicast.
  const hostIP = ip.value.slice(0, ip.value.indexOf('/')).replace(/^::ffff:(?=\d+\.)/, '')
  if (hostIP.includes('.')) {
    const first = Number(hostIP.split('.', 1)[0])
    if ((first >= 224 && first <= 239) || hostIP.startsWith('169.254.') ||
        hostIP === '0.0.0.0' || hostIP === '255.255.255.255') return
  } else if (hostIP === '::' || /^(?:fe[89ab][\da-f]|ff[\da-f]{2}):/.test(hostIP)) {
    return
  }
  return { url, address }
}

// Resolver edits may revoke existing consent but never copy it to a new recipient.
export function editDNSResolver(dns: DNSConfig, changes: Partial<Pick<DNSConfig, 'upstreams' | 'route' | 'bootstrap'>>) {
  const prior = dns.client_ip_upstream ? eligibleDoHResolver(dns) : undefined
  Object.assign(dns, changes)
  if (Object.hasOwn(changes, 'route') && !dnsUDPOptInAvailable(dns)) delete dns.udp_fallback
  if (!dns.client_ip_upstream) return
  const current = eligibleDoHResolver(dns)
  if (!current || current.url !== dns.client_ip_upstream || current.url !== prior?.url || current.address !== prior.address) {
    delete dns.client_ip_upstream
  }
}

// Replace one priority slot while preserving the route, extra servers, and manual pins.
export function selectDNSResolver(dns: DNSConfig, slot: 0 | 1, endpoint: string, bootstrapIP?: string) {
  const upstreams = [...dns.upstreams]
  if (!upstreams.length && slot === 1) upstreams.push('')
  upstreams[slot] = endpoint
  if (bootstrapIP) {
    const host = new URL(endpoint).hostname
    editDNSResolver(dns, { upstreams, bootstrap: { [host]: bootstrapIP, ...dns.bootstrap } })
  } else {
    editDNSResolver(dns, { upstreams })
  }
}
