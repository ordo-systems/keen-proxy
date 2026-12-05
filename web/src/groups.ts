import type { Group } from './types'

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

// Validate the destination once, then update selected groups including hidden ones.
export function changeGroupTargets(
  groups: Group[],
  selected: Set<string>,
  target: string,
  allowed: string[],
): void {
  if (!allowed.includes(target)) throw new Error('Unknown target')
  if (target === 'block' && groups.some(group => group.native_rule_sets?.length && selected.has(groupKey(group)))) {
    throw new Error('Detach native rule sets before changing a group to Block')
  }
  for (const group of groups)
    if (selected.has(groupKey(group))) group.target = target
}

// Match the compiler's tiers, including its length-based GeoIP check.
export function groupPriority(group: Group): number {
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
