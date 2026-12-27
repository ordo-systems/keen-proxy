import { canonicalEntry, disabledEntryKeys, entryIdentity } from './activation.ts'
import type { Config, Group } from '../types'

// Only manual domain/address routes can opt in; IP entries in a mixed group do not participate.
export function acceptsFakeIP(group: Group): boolean {
  return group.target !== 'block' && !group.preset && !group.native_rule_sets?.length &&
    !group.udp_ports?.length && !group.countries?.length && !group.categories?.length
}

const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
type FakeIPProblem = 'group' | 'pattern' | 'platform'
type FakeIPGroup = { names: string[]; problem?: FakeIPProblem }

// Disabled groups and groups without active names do not need a compatible interception setup.
export function inspectFakeIPGroup(group: Group, { intercept, lan, dns, openwrt_scope }: Config): FakeIPGroup {
  const names: string[] = []
  if (group.disabled) return { names }
  if (!acceptsFakeIP(group)) return { names, problem: 'group' }
  const off = disabledEntryKeys(group)
  for (const raw of group.entries ?? []) {
    const entry = canonicalEntry(raw)
    if (entry.type !== 'domain_suffix' || off.has(entryIdentity(entry))) continue
    const value = raw.split('#', 1)[0]!.trim()
    if (value.startsWith('.') || value.includes('*') ||
        entry.value.length > 253 || !entry.value.split('.').every(label => dnsLabel.test(label))) {
      return { names: [], problem: 'pattern' }
    }
    names.push(entry.value)
  }
  const port = /^0\.0\.0\.0:(\d+)$/.exec(dns.listen || '0.0.0.0:5354')?.[1]
  if (names.length && (intercept.mode !== 'tproxy' || lan.additional_interfaces?.length || openwrt_scope ||
      port === undefined || Number(port) > 65535)) return { names: [], problem: 'platform' }
  return { names }
}

// FakeIP is active, and its address pool reserved, once any enabled group selects a name.
export function fakeIPActive(config: Config): boolean {
  return !!config.groups?.some(group => group.fake_ip && inspectFakeIPGroup(group, config).names.length > 0)
}

// The cache caveat concerns turning synthesis off altogether, not removing or renaming a group.
export function fakeIPDraftReview(applied: Config | null, draft: Config | null) {
  const problems: { name: string; problem: FakeIPProblem }[] = []
  if (!draft) return { problems, warnCache: false }
  let hasNames = false
  for (const group of draft.groups ?? []) {
    if (!group.fake_ip) continue
    const { names, problem } = inspectFakeIPGroup(group, draft)
    if (problem) problems.push({ name: group.name, problem })
    if (names.length) hasNames = true
  }
  const warnCache = !problems.length && !hasNames && !!applied && fakeIPActive(applied)
  return { problems, warnCache }
}
