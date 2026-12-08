import { connectionChain } from './connectionDraft.ts'
import { canonicalEntry } from './activation.ts'
import type { Config, Connection, DNSConfig, Subscription } from './types'

// FakeIP requires the ordinary interception path to capture connections to the synthetic pool.
export function supportsFakeIP({ intercept, lan, dns, openwrt_scope }: Config): boolean {
  const listen = dns.listen || '0.0.0.0:5354'
  const port = /^0\.0\.0\.0:(\d+)$/.exec(listen)?.[1]
  return intercept.mode === 'tproxy' && !lan.additional_interfaces?.length && !openwrt_scope && port !== undefined && Number(port) <= 65535
}

// Keep in sync with raw tunnel types accepted by internal/model/features.go.
const rawDNSTunnelTypes = [
  'wireguard', 'socks', 'http', 'shadowsocks', 'vmess', 'vless', 'trojan', 'tuic',
  'hysteria', 'hysteria2', 'ssh', 'naive', 'anytls',
]

// A named raw outbound must be a tunnel even when built-in Direct is allowed.
// Subscription targets expand to their member connections.
export function dnsTunnelError(connections: Connection[], id: string, failure: DNSConfig['failure'], subscriptions: Subscription[] = []): string | undefined {
  const sub = subscriptions.find(s => s.id === id)
  const chain = sub ? connections.filter(c => c.subscription === id).map(c => c.id) : connectionChain(connections, id)
  for (const member of chain) {
    const connection = connections.find(c => c.id === member)
    if (connection?.type !== 'singbox') continue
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
export function dnsTunnelChoices<T extends { value: string }>(choices: T[], connections: Connection[], failure: DNSConfig['failure'] = 'direct', subscriptions: Subscription[] = []): T[] {
  return choices.filter(choice => !dnsTunnelError(connections, choice.value, failure, subscriptions))
}

// Keep existing resolver lists usable until the operator changes their order or contents.
export function dnsUpstreamsIncomplete(current: string[], saved: string[]): boolean {
  if (JSON.stringify(current) === JSON.stringify(saved)) return false
  const primary = current[0]?.trim()
  const secondary = current[1]?.trim()
  return !primary || (current.length > 1 && (!secondary || primary === secondary))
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
