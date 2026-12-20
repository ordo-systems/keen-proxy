import { isUdpPortGroup } from './groups.ts'
import type { Config, Group, NativeRuleSet } from '../types'

export const maxNativeRuleSets = 16

export function acceptsNativeRuleSets(group: Group, scopeGroup?: string): boolean {
  return group.name !== scopeGroup && group.target !== 'block' && !group.fake_ip &&
    !group.countries?.length && !group.categories?.length && !isUdpPortGroup(group)
}

// Change membership without rewriting any editable entries or other attachments.
export function setNativeRuleSetGroups(draft: Config, id: string, selected?: ReadonlySet<Group>) {
  const scopeGroup = draft.openwrt_scope?.group
  for (const group of draft.groups ?? []) {
    const refs = group.native_rule_sets
    // Editing the visible choices must not erase hidden legacy memberships.
    if (selected && !acceptsNativeRuleSets(group, scopeGroup)) continue
    if (selected?.has(group)) {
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

export function validGeoSiteCatalogURL(value: string) {
  const authority = /^https:\/\/([^/?#]+)/i.exec(value)?.[1]
  if (!authority || authority.includes('@') || /[\s\\]/.test(value)) return false
  try {
    const url = new URL(value)
    return !!url.hostname && url.port !== '0'
  } catch {
    return false
  }
}

function referencedNativeRuleSetIDs(config: Config) {
  return new Set(config.groups?.flatMap(group => group.native_rule_sets ?? []))
}

export function geoSiteCatalogInUse(config: Config) {
  if (!config.native_rule_sets?.length) return false
  const used = referencedNativeRuleSetIDs(config)
  return config.native_rule_sets.some(source => !!source.geosite_tags && used.has(source.id))
}

// The registered catalog is independent of its derived sources.
export function setGeoSiteCatalogURL(draft: Config, url: string) {
  if (url === (draft.geosite_url ?? '')) return true
  if (geoSiteCatalogInUse(draft) || (url && !validGeoSiteCatalogURL(url))) return false
  pruneUnusedGeoSite(draft)
  if (url) draft.geosite_url = url
  else delete draft.geosite_url
  return true
}

export function geoSiteTagsKey(tags: string[]) {
  return [...tags].sort().join(',')
}

export function matchingGeoSiteSource(config: Config, url: string, tags: string) {
  return config.native_rule_sets?.find(item =>
    item.url === url && item.geosite_tags && geoSiteTagsKey(item.geosite_tags.split(',')) === tags,
  )
}

export function geoSiteSelectionForGroup(config: Config | null, groupName: string) {
  const groups = config?.groups?.filter(group => group.name === groupName)
  // Names are editable and not unique; never attribute another group's warning.
  const refs = groups?.length === 1 ? groups[0]?.native_rule_sets : undefined
  return config?.native_rule_sets?.find(item => item.geosite_tags && refs?.includes(item.id))
}

export class GeoSiteRequestStale extends Error {}

// Only consume a router result while its initiating draft and URL still match.
export async function withCurrentGeoSiteRequest<T>(current: () => boolean, request: () => Promise<T>, consume: (result: T) => void) {
  if (!current()) throw new GeoSiteRequestStale()
  let result: T
  try {
    result = await request()
  } catch (error) {
    if (!current()) throw new GeoSiteRequestStale()
    throw error
  }
  if (!current()) throw new GeoSiteRequestStale()
  consume(result)
}

// Derive one local SRS per selection without rewriting sets other groups use.
export function setGeoSiteSelection(draft: Config, group: Group, source?: Omit<NativeRuleSet, 'id'>) {
  if (source && (!source.geosite_tags || !source.url || source.url !== draft.geosite_url ||
      !acceptsNativeRuleSets(group, draft.openwrt_scope?.group))) return false
  const ordinary = group.native_rule_sets?.filter(id =>
    !draft.native_rule_sets?.some(item => item.id === id && item.geosite_tags),
  ) ?? []
  if (ordinary.length) group.native_rule_sets = ordinary
  else delete group.native_rule_sets
  if (source?.url && source.geosite_tags) {
    const tags = geoSiteTagsKey(source.geosite_tags.split(','))
    const shared = matchingGeoSiteSource(draft, source.url, tags)
    if (shared) group.native_rule_sets = [...ordinary, shared.id]
    else addNativeRuleSet(draft, { ...source, geosite_tags: tags }, new Set([group]))
  }
  pruneUnusedGeoSite(draft)
  return true
}

export function pruneUnusedGeoSite(draft: Config) {
  const used = referencedNativeRuleSetIDs(draft)
  const sets = draft.native_rule_sets?.filter(source => !source.geosite_tags || used.has(source.id))
  if (sets?.length) draft.native_rule_sets = sets
  else delete draft.native_rule_sets
}

export function removeNativeRuleSet(draft: Config, id: string) {
  setNativeRuleSetGroups(draft, id)
  const remaining = draft.native_rule_sets?.filter(source => source.id !== id)
  if (remaining?.length) draft.native_rule_sets = remaining
  else delete draft.native_rule_sets
}
