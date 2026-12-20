import { isLANClientIP } from './lanDiscovery.ts'
import type { DirectSourceAddress, DirectSourceSettings } from '../types'

export const directSourceKeys = ['direct_source_ipv4', 'direct_source_ipv6'] as const
export type DirectSourceKey = (typeof directSourceKeys)[number]

// Match netip family and global-unicast rules. The live address inventory, not
// this parser, determines whether a syntactically valid source is local.
export function directSourceIP(key: DirectSourceKey, value: unknown): string | undefined {
  if (typeof value !== 'string' || !value) return
  if (key === 'direct_source_ipv4') {
    if (!isLANClientIP(value)) return
    const [a, b] = value.split('.').map(Number)
    if (value === '0.0.0.0' || value === '255.255.255.255' || a === 127 || (a === 169 && b === 254) || (a >= 224 && a <= 239)) return
    return value
  }
  if (!value.includes(':') || /[^a-f0-9:.]/i.test(value)) return
  let hostname: string
  try { hostname = new URL(`http://[${value}]`).hostname.slice(1, -1) } catch { return }
  if (hostname === '::' || hostname === '::1' || hostname.startsWith('::ffff:') || /^(fe[89ab][\da-f]|ff[\da-f]{2}):/.test(hostname)) return
  return hostname
}

export function hasDirectSource(settings?: DirectSourceSettings): boolean {
  return directSourceKeys.some(key => Boolean(settings?.[key]))
}

// Return the draft selection and effective value separately: a client can
// inherit one family and explicitly reset the other to system selection.
export function directSourceField(
  key: DirectSourceKey,
  settings?: DirectSourceSettings,
  network?: DirectSourceSettings,
  inventory?: readonly DirectSourceAddress[],
) {
  const options = new Map<string, DirectSourceAddress>()
  for (const source of inventory ?? []) {
    const ip = directSourceIP(key, source.address)
    if (!ip) continue
    const seen = options.get(ip)
    options.set(ip, seen ? { ...seen, interface: `${seen.interface}, ${source.interface}` } : source)
  }
  const configured = settings?.[key] ?? ''
  const inherited = !configured && !!network
  const effective = configured || network?.[key] || 'system'
  const ip = directSourceIP(key, effective)
  const match = ip ? options.get(ip) : undefined
  const status = effective === 'system' ? 'system' : !ip ? 'invalid' :
    match ? 'available' : inventory ? 'missing' : 'unknown'
  return {
    selected: configured && match ? match.address : configured,
    effective,
    inherited,
    status,
    interface: match?.interface,
    options: [...options.values()],
  } as const
}
