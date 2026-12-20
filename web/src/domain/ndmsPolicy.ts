import { TARGET_BLOCK, type Config, type Group, type NdmsPolicyStatus, type NdmsProfile } from '../types.ts'

// Reading legacy settings does not change the draft.
export function ndmsRoutingProfiles(config: Config): NdmsProfile[] {
  if (config.ndms_profiles?.length) return config.ndms_profiles
  return config.ndms_policy ? [{ id: config.ndms_policy, all_groups: true }] : []
}

export function ndmsGroupSelectable(group: Group): boolean {
  return group.target !== TARGET_BLOCK
}

export function ndmsProfileParticipates(config: Config, profile: NdmsProfile): boolean {
  return !!profile.all_groups || !!config.groups?.some(group =>
    ndmsGroupSelectable(group) && group.ndms_profiles?.includes(profile.id),
  )
}

function writeProfiles(config: Config, profiles: NdmsProfile[]) {
  delete config.ndms_policy
  if (profiles.length) config.ndms_profiles = profiles
  else delete config.ndms_profiles
}

// Add or edit a mapping; switching scope does not discard its group selections.
export function setNdmsProfileScope(config: Config, id: string, allGroups: boolean) {
  const profiles = [...ndmsRoutingProfiles(config)]
  const index = profiles.findIndex(profile => profile.id === id)
  const profile: NdmsProfile = allGroups ? { id, all_groups: true } : { id }
  if (index === -1) profiles.push(profile)
  else profiles[index] = profile
  writeProfiles(config, profiles)
}

function setGroupProfile(group: Group, id: string, selected: boolean) {
  const ids = group.ndms_profiles ?? []
  if (ids.includes(id) === selected) return
  const next = selected ? [...ids, id] : ids.filter(other => other !== id)
  if (next.length) group.ndms_profiles = next
  else delete group.ndms_profiles
}

export function setNdmsProfileGroups(config: Config, id: string, selected: ReadonlySet<Group>) {
  for (const group of config.groups ?? []) {
    if (ndmsGroupSelectable(group)) setGroupProfile(group, id, selected.has(group))
  }
}

export function removeNdmsProfile(config: Config, id: string) {
  for (const group of config.groups ?? []) setGroupProfile(group, id, false)
  const remaining = ndmsRoutingProfiles(config).filter(profile => profile.id !== id)
  writeProfiles(config, remaining)
  if (!remaining.length) delete config.ndms_inherit_unassigned
}

// A catalog that was never read cannot prove a policy is missing.
export function ndmsPolicyMissing(status: NdmsPolicyStatus | undefined, id: string): boolean {
  return (status?.state === 'ready' || status?.state === 'stale') &&
    !status.policies.some(policy => policy.id === id)
}

export function ndmsNotices(status: NdmsPolicyStatus | undefined, hasProfiles: boolean): string[] {
  if (!status) return ['checking']
  if (status.state === 'unsupported') return hasProfiles ? [status.reason ?? 'platform'] : []
  if (status.state === 'stale') return ['stale']
  if (status.state === 'unavailable') return [status.reason ?? 'read']
  return status.policies.length ? [] : ['empty']
}

// Only a live or retained catalog can offer choices.
export function ndmsSelectable(status: NdmsPolicyStatus | undefined): boolean {
  return (status?.state === 'ready' || status?.state === 'stale') && status.policies.length > 0
}

// Retained mappings remain visible and removable even without a catalog.
export function ndmsPanelVisible(status: NdmsPolicyStatus | undefined, hasProfiles: boolean): boolean {
  return hasProfiles || (status !== undefined && status.state !== 'unsupported')
}