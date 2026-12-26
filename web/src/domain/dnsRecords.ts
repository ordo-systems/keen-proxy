import { canonicalEntry } from './activation.ts'
import type { DNSRecord } from '../types'

// Match Go's IPv4 ParseAddr and global-or-link-local unicast checks.
export function isUnicastIPv4(value: unknown): boolean {
  if (typeof value !== 'string') return false
  const octets = value.split('.')
  if (octets.length !== 4 || octets.some(octet => !/^(?:0|[1-9]\d{0,2})$/.test(octet) || Number(octet) > 255)) return false
  const first = Number(octets[0])
  return first !== 127 && (first < 224 || first >= 240) && value !== '0.0.0.0' && value !== '255.255.255.255'
}

// Mirror parseDNSRecordName in internal/domain/model/dns_records.go. The result
// keeps the "*." prefix, so exact and wildcard records have distinct identities.
function recordName(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return
  const prefix = raw.startsWith('*.') ? '*.' : ''
  const rest = raw.slice(prefix.length)
  // canonicalEntry also accepts comments, padding and wildcards of group entries.
  if (/^[*.]|[\s#]/.test(rest)) return
  const entry = canonicalEntry(rest)
  if (entry.type !== 'domain_suffix') return
  const name = prefix + entry.value
  const labels = entry.value.split('.')
  const valid = name.length <= 253 && !/^\d+$/.test(labels.at(-1)!) &&
    labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label) && !/^(?!xn).{2}--/.test(label))
  return valid ? name : undefined
}

export interface DNSRecordError { index: number; field: 'name' | 'ip'; reason: 'name' | 'ip' | 'pool' | 'duplicate'; first?: number }

// Report address, name, then duplicate errors per row. Active FakeIP reserves
// 198.18.0.0/15, so a record cannot point there.
export function dnsRecordErrors(records: readonly DNSRecord[] | null | undefined, fakeIP = false): DNSRecordError[] {
  const errors: DNSRecordError[] = []
  const seen = new Map<string, number>()
  for (const [index, record] of (records ?? []).entries()) {
    if (!isUnicastIPv4(record?.ip)) errors.push({ index, field: 'ip', reason: 'ip' })
    else if (fakeIP && /^198\.1[89]\./.test(record.ip)) errors.push({ index, field: 'ip', reason: 'pool' })
    const name = recordName(record?.name)
    const first = name === undefined ? undefined : seen.get(name)
    if (name === undefined) errors.push({ index, field: 'name', reason: 'name' })
    else if (first !== undefined) errors.push({ index, field: 'name', reason: 'duplicate', first })
    else seen.set(name, index)
  }
  return errors
}

// Mirror LocalDNS.Lookup: exact names, or any depth below a wildcard suffix.
export function localDNSMatcher(records: readonly DNSRecord[] | null | undefined): (name: string) => boolean {
  const names = (records ?? []).flatMap(record => recordName(record.name) ?? [])
  const exact = new Set(names)
  const suffixes = names.filter(name => name.startsWith('*.')).map(name => name.slice(1))
  return raw => {
    const name = canonicalEntry(raw).value
    return exact.has(name) || suffixes.some(suffix => name.endsWith(suffix))
  }
}
