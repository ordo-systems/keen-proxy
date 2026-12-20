import { computed, isReactive, type ComputedRef } from 'vue'
import {
  countActiveEntries,
  disabledEntryKeys,
  entryIdentity,
  isGeo,
  ruleActive as pureRuleActive,
  type CanonicalEntry,
} from '../domain/activation.ts'
import { isUdpPortGroup } from '../domain/groups.ts'
import type { Group } from '../types'

type EntryActivation = { disabled: ComputedRef<ReadonlySet<string>>; active: ComputedRef<number> }
const entryActivation = new WeakMap<Group, EntryActivation>()

// Cache canonical disabled-entry keys and active counts per reactive draft group.
function reactiveEntryActivation(group: Group): EntryActivation | undefined {
  if (!isReactive(group)) return
  let cached = entryActivation.get(group)
  if (!cached) {
    const disabled = computed(() => disabledEntryKeys(group))
    cached = { disabled, active: computed(() => countActiveEntries(group, disabled.value)) }
    entryActivation.set(group, cached)
  }
  return cached
}

export function groupDisabledEntryKeys(group: Group): ReadonlySet<string> {
  return reactiveEntryActivation(group)?.disabled.value ?? disabledEntryKeys(group)
}

export function entryOff(group: Group, entry: string | CanonicalEntry): boolean {
  const off = groupDisabledEntryKeys(group)
  return off.size !== 0 && off.has(entryIdentity(entry))
}

export function ruleActive(group: Group): number {
  if (group.disabled || isUdpPortGroup(group) || isGeo(group)) return pureRuleActive(group)
  return reactiveEntryActivation(group)?.active.value ?? countActiveEntries(group, disabledEntryKeys(group))
}
