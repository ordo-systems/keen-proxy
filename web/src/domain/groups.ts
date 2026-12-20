import type { Config, Group } from '../types'

// Keep a stale pin visible, but never resolve it outside its original feed.
export function pinnedMember(config: Config | null, group: Group) {
  if (!group.subscription_member || !config?.subscriptions?.some(s => s.id === group.target && !s.disabled)) return
  return config.connections?.find(c => c.subscription === group.target && c.id === group.subscription_member && !c.disabled)
}

// A draft repair does not restore traffic until Apply succeeds.
export function appliedPinBlocked(applied: Config | null, group: Group): boolean {
  if (!group.preset || !applied) return false
  const matches = applied.groups?.filter(g => g.preset?.id === group.preset?.id) ?? []
  const saved = matches.length === 1 ? matches[0] : matches.find(g => g.name === group.name)
  return !!saved?.subscription_member && !saved.disabled && !pinnedMember(applied, saved)
}

// Preserve the saved key order when undoing an unpin: dirty compares serialized drafts.
export function setPresetServer(group: Group, id: string) {
  group.subscription_member = id || undefined
}

export function setGroupTarget(group: Group, target: string) {
  if (group.target !== target && group.subscription_member) setPresetServer(group, '')
  group.target = target
}

// Session identity deliberately stays out of the persisted configuration.
const keys = new WeakMap<Group, string>()
let nextKey = 0
// Keep selection stable across renames without persisting UI identity.
export function groupKey(group: Group): string {
  let key = keys.get(group)
  if (!key) {
    key = `group-${++nextKey}`
    keys.set(group, key)
  }
  return key
}

export function isUdpPortGroup(group: Group): group is Group & { udp_ports: [string, ...string[]] } {
  return !!group.udp_ports?.length
}

// Keep DNS actions and address details on the same presentation policy.
export function groupDNSMode(group: Group, scoped: boolean): 'regular' | 'scoped' | 'block' {
  if (group.target === 'block') return 'block'
  return scoped ? 'scoped' : 'regular'
}

// Match the backend's ASCII decimal bounds and Unicode whitespace handling.
export function validUdpPort(value: unknown): boolean {
  if (typeof value !== 'string') return false
  const match = /^\p{White_Space}*([0-9]+)(?:\p{White_Space}*-\p{White_Space}*([0-9]+))?\p{White_Space}*$/u.exec(value)
  if (!match) return false
  const first = Number(match[1])
  const last = Number(match[2] ?? match[1])
  return first >= 1 && first <= last && last <= 65535 &&
    !(first <= 53 && last >= 53) && !(first <= 443 && last >= 443)
}

// Blank lines separate values, but saving an empty list would change the group type.
export function udpPortsFromText(text: string): string[] | null {
  const ports = text.split(/\r\n?|\n/).map(line => line.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '')).filter(Boolean)
  return ports.length && ports.every(validUdpPort) ? ports : null
}

export function groupAllowsTarget(group: Group, target: string): boolean {
  return target !== 'block' || (!isUdpPortGroup(group) && !group.native_rule_sets?.length)
}

// Validate the destination once, then update selected groups including hidden ones.
export function changeGroupTargets(
  groups: Group[],
  selected: Set<string>,
  target: string,
  allowed: string[],
): void {
  const changed = groups.filter(group => selected.has(groupKey(group)))
  if (!allowed.includes(target)) throw new Error('Invalid target for selected groups')
  if (target === 'block' && changed.some(group => group.native_rule_sets?.length)) {
    throw new Error('Detach native rule sets before changing a group to Block')
  }
  if (changed.some(group => !groupAllowsTarget(group, target))) {
    throw new Error('Invalid target for selected groups')
  }
  for (const group of changed) setGroupTarget(group, target)
}

// Match the compiler's tiers, including its length-based GeoIP check.
export function groupPriority(group: Group): number {
  if (isUdpPortGroup(group)) return 2
  return (group.target === 'block' ? 0 : 2) + Number(!!(group.countries?.length || group.categories?.length))
}

// Move within a tier, preserving other tiers' slots and all group identities.
export function moveGroup(groups: Group[], group: Group, target: Group): boolean {
  if (group === target || groupPriority(group) !== groupPriority(target)) return false
  const from = groups.indexOf(group)
  const to = groups.indexOf(target)
  if (from < 0 || to < 0) return false
  const direction = from < to ? 1 : -1
  const priority = groupPriority(group)
  let slot = from
  for (let i = from + direction; i !== to + direction; i += direction) {
    const candidate = groups[i]!
    if (groupPriority(candidate) !== priority) continue
    groups[slot] = candidate
    slot = i
  }
  groups[to] = group
  return true
}
