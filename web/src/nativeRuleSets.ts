import { isUdpPortGroup } from './groups.ts'
import type { Config, Group, NativeRuleSet } from './types'

export const maxNativeRuleSets = 16

export function acceptsNativeRuleSets(group: Group, scopeGroup?: string): boolean {
  return group.name !== scopeGroup && group.target !== 'block' && !group.countries?.length && !group.categories?.length && !isUdpPortGroup(group)
}

// Change membership without rewriting any editable entries or other attachments.
export function setNativeRuleSetGroups(draft: Config, id: string, selected?: ReadonlySet<Group>) {
  const scopeGroup = draft.openwrt_scope?.group
  for (const group of draft.groups ?? []) {
    const refs = group.native_rule_sets
    if (selected?.has(group) && acceptsNativeRuleSets(group, scopeGroup)) {
      if (!refs) group.native_rule_sets = [id]
      else if (!refs.includes(id)) refs.push(id)
    } else if (refs?.includes(id)) {
      const remaining = refs.filter(ref => ref !== id)
      if (remaining.length) group.native_rule_sets = remaining
      else delete group.native_rule_sets
    }
  }
}

export function addNativeRuleSet(draft: Config, source: Omit<NativeRuleSet, 'id'>, selected: ReadonlySet<Group>): NativeRuleSet {
  // Router panels over LAN HTTP have getRandomValues, but not randomUUID.
  const id = crypto.randomUUID?.() ?? Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('')
  const item = { id, ...source }
  if (draft.native_rule_sets) draft.native_rule_sets.push(item)
  else draft.native_rule_sets = [item]
  setNativeRuleSetGroups(draft, id, selected)
  return item
}

// Replace the source payload without changing its ID or group attachments.
export function replaceNativeRuleSet(draft: Config, previous: NativeRuleSet, source: Omit<NativeRuleSet, 'id'>): boolean {
  const sets = draft.native_rule_sets
  const index = sets?.indexOf(previous) ?? -1
  if (!sets || index < 0) return false
  sets[index] = { id: previous.id, ...source }
  return true
}

export function removeNativeRuleSet(draft: Config, id: string) {
  setNativeRuleSetGroups(draft, id)
  const remaining = draft.native_rule_sets?.filter(source => source.id !== id)
  if (remaining?.length) draft.native_rule_sets = remaining
  else delete draft.native_rule_sets
}
