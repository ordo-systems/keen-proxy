import { groupPriority } from './groups.ts'
import type { Messages } from '../locales/ru'
import { normalizeMAC } from '../utils/mac.ts'
import type { Config, Group } from '../types'

export type DraftReviewTranslator = {
  (key: string): string
  (key: string, params: Record<string, number>): string
}

type Change = 'added' | 'changed' | 'removed'
export interface ReviewSection extends Record<Change, number> {
  section: Section
  rows: { change: Change; name: string; details: string[] }[]
}

// Only these fields may contribute values. Compare everything else (including
// future fields) as opaque data, never walking into profile or credential payloads.
const visible = {
  connections: ['name', 'type', 'disabled', 'detour', 'fallback', 'subscription'],
  subscriptions: ['name', 'mode', 'disabled', 'selected', 'send_hwid', 'auto_update', 'refresh_interval', 'selection_required'],
  groups: ['name', 'target', 'priority', 'disabled', 'fake_ip', 'except', 'entries', 'countries', 'categories',
    'udp_ports', 'disabled_entries', 'disabled_countries', 'disabled_categories', 'native_rule_sets', 'ndms_profiles'],
  networks: ['name', 'cidr', 'position', 'mode', 'target', 'direct_source_ipv4', 'direct_source_ipv6'],
  clients: ['name', 'mac', 'ip', 'mode', 'target', 'direct_source_ipv4', 'direct_source_ipv6'],
  local_presets: ['name', 'entries', 'disabled_entries'],
  native_rule_sets: ['name'],
  sources: ['name', 'enabled', 'auto_update'],
  databases: ['name', 'position', 'enabled', 'kind'],
  ndms_profiles: ['all_groups'],
  api: ['listen', 'no_token_from'],
  lan: ['interface', 'wan', 'additional_interfaces', 'additional_wans', 'confirmed_lans'],
  intercept: ['mode', 'tcp_port', 'udp_port', 'fwmark', 'route_table'],
  dns: ['listen', 'route', 'connection', 'failure', 'block_encrypted', 'firefox_canary', 'bypass_sources', 'records', 'ndms_records'],
  filters: ['exceptions'],
  firewall: ['backend'],
  openwrt_scope: ['ingress', 'group', 'dns_listen', 'tcp_port', 'reply_mark'],
  system: ['memory_limit_mib'],
  failover: ['interval', 'down_after', 'up_after'],
  geoip: ['download_via'],
  other: ['ndms_inherit_unassigned'],
} satisfies Record<keyof Messages['review']['sections'], (keyof Messages['review']['fields'])[]>
type Section = keyof typeof visible

// Imported tags can contain whole assignments. Reject their syntax regardless
// of the key name, including in route references and short list entries.
function label(value: unknown): string {
  if (typeof value !== 'string' || /:\/\/|[=<>{}\n\r@]|-----BEGIN|:\s|(?:key|token|password|secret)["']?\s*:/i.test(value)) return '…'
  return value
}

// An old connection and its replacement subscription can share a name even
// when each snapshot alone has unique names. Compare the labels users see.
function routeLabels(saved: Config, draft: Config, translate: DraftReviewTranslator) {
  const owners = new Map<string, string | null>()
  function reserve(name: string, id: string) {
    owners.set(name, owners.has(name) && owners.get(name) !== id ? null : id)
  }
  function snapshot(config: Config) {
    const names = new Map([['direct', translate('target.direct')], ['block', translate('target.block')]])
    for (const { id, name } of [...(config.connections ?? []), ...(config.subscriptions ?? [])]) {
      const text = label(name).trim().replace(/\s+/g, ' ')
      names.set(id, !text || text === '…' ? label(id) : text)
    }
    for (const [id, name] of names) {
      reserve(name, id)
      // Disambiguating another name must not create a new collision.
      reserve(label(id), id)
    }
    return names
  }
  const before = snapshot(saved)
  const after = snapshot(draft)
  for (const names of [before, after]) {
    for (const [id, name] of names) {
      if (owners.get(name) === null) names.set(id, label(id))
    }
  }
  return { before, after }
}

function display(routes: Map<string, string>, field: string, value: unknown, translate: DraftReviewTranslator): string {
  if (value == null || value === '') return '—'
  if (field === 'confirmed_lans' && typeof value === 'object') {
    // Review the interfaces, not the opaque device evidence.
    const names = Object.keys(value)
    return names.length > 4 ? translate('review.items', { n: names.length }) : names.map(label).join(', ') || '—'
  }
  if (field === 'records' && Array.isArray(value)) {
    return display(routes, '', value.map(record => `${record?.name || '—'} (${record?.ip || '—'})`), translate)
  }
  if (typeof value === 'boolean') return translate(value ? 'review.on' : 'review.off')
  if (typeof value === 'number') return String(value)
  if (Array.isArray(value)) return value.length > 4 ? translate('review.items', { n: value.length }) : value.map(label).join(', ') || '—'
  if (field === 'mode' && (value === 'split' || value === 'full' || value === 'off')) return translate(`mode.${value}`)
  if (typeof value === 'string' && ['target', 'connection', 'fallback', 'detour', 'subscription', 'selected', 'download_via'].includes(field)) {
    return routes.get(value) ?? label(value)
  }
  return label(value)
}

// GeoIP sources and overlapping networks are evaluated in configuration order.
function positioned(items: object[] | null) {
  return (items ?? []).map((item, index) => ({ ...item, position: index + 1 }))
}

// Match the positions shown in GroupPriority, not the interleaved file order.
function ranked(groups: Iterable<readonly [string, Group]>) {
  const positions = [0, 0, 0, 0]
  return Array.from(groups, ([identity, group]) => ({ ...group, identity, priority: ++positions[groupPriority(group)] }))
}

// Incomplete drafts can contain several clients without a MAC or two groups
// with the same name. Preserve each occurrence until validation resolves it.
function index<T extends object>(items: T[], key?: string) {
  const rows = new Map<string, T>()
  const occurrences = new Map<string, number>()
  for (const item of items) {
    const raw = key ? Reflect.get(item, key) : ''
    const value = typeof raw === 'string' ? raw : ''
    const id = key === 'mac' ? normalizeMAC(value) : value
    const count = occurrences.get(id) ?? 0
    occurrences.set(id, count + 1)
    rows.set(`${count}:${id}`, item)
  }
  return rows
}

// Reserve still-saved occurrences for explicit renames, then pair the
// remaining rows by name and occurrence in each snapshot's order.
export function matchGroups(saved: Group[], draft: Group[], renamedFrom: (group: Group) => string | undefined) {
  const remaining = index(saved, 'name')
  const matches = new Map<Group, string>()
  for (const group of draft) {
    const original = renamedFrom(group)
    if (original !== undefined && remaining.delete(original)) matches.set(group, original)
  }
  const available = index([...remaining].map(([key, { name }]) => ({ key, name })), 'name')
  for (const [occurrence, group] of index(draft.filter(group => !matches.has(group)), 'name')) {
    const match = available.get(occurrence)
    if (match) matches.set(group, match.key)
  }
  return matches
}

// The view receives only display strings and counts. Neither config nor any
// serialized comparison value is retained in the result.
export function draftReview(
  saved: Config | null,
  draft: Config | null,
  renamedFrom: (group: Group) => string | undefined,
  translate: DraftReviewTranslator,
): ReviewSection[] {
  if (!saved || !draft) return []
  const sections: ReviewSection[] = []
  const routes = routeLabels(saved, draft, translate)

  function compare(section: Section, before: object[], after: object[], key?: string) {
    const old = index(before, key)
    const next = index(after, key)
    const summary: ReviewSection = { section, added: 0, changed: 0, removed: 0, rows: [] }
    for (const id of new Set([...old.keys(), ...next.keys()])) {
      const a = old.get(id)
      const b = next.get(id)
      const change = !a ? 'added' : !b ? 'removed' : 'changed'
      const details: string[] = []
      let hidden = false
      for (const field of new Set([...Object.keys(a ?? {}), ...Object.keys(b ?? {})])) {
        const from = a && Reflect.get(a, field)
        const to = b && Reflect.get(b, field)
        if (JSON.stringify(from) === JSON.stringify(to)) continue
        if (field === key || (field === 'name' && change !== 'changed')) continue
        if (section === 'subscriptions' && field === 'user_agent') {
          // Identify the change without echoing arbitrary provider-facing text.
          const wasCustom = !!from
          const isCustom = !!to
          if (wasCustom || isCustom) {
            const text = wasCustom === isCustom ? translate('review.userAgentChanged')
              : `${translate(wasCustom ? 'review.userAgentCustom' : 'review.userAgentDefault')} → ${translate(isCustom ? 'review.userAgentCustom' : 'review.userAgentDefault')}`
            details.push(`User-Agent: ${text}`)
          }
          continue
        }
        if (section === 'dns' && field === 'udp_fallback') {
          // Explain opting in without sending either private endpoint to the view.
          const wasEnabled = !!from
          const isEnabled = !!to
          if (wasEnabled || isEnabled) {
            const text = wasEnabled === isEnabled ? translate('review.endpointChanged')
              : `${translate(wasEnabled ? 'review.on' : 'review.off')} → ${translate(isEnabled ? 'review.on' : 'review.off')}`
            details.push(`${translate('review.fields.udp_fallback')}: ${text}`)
          }
          continue
        }
        const fields: readonly string[] = visible[section]
        if (!fields.includes(field)) {
          hidden = true
          continue
        }
        const left = display(routes.before, field, from, translate)
        const right = display(routes.after, field, to, translate)
        const text = left === right ? `${right} (${translate('review.changed')})` : `${left} → ${right}`
        details.push(`${translate(`review.fields.${field}`)}: ${text}`)
      }
      if (hidden) details.push(translate('review.hidden'))
      if (!details.length && change === 'changed') continue
      const item = b ?? a!
      let name = section === 'groups' ? label(Reflect.get(item, 'name'))
        : key ? label(Reflect.get(item, 'name') || Reflect.get(item, key)) : ''
      if (section === 'connections' || section === 'subscriptions') {
        name = (b ? routes.after : routes.before).get(Reflect.get(item, 'id')) ?? name
      }
      if ((key === 'mac' || key === 'cidr') && Reflect.get(item, 'name') && Reflect.get(item, key)) {
        name += ` (${label(Reflect.get(item, key))})`
      }
      summary.rows.push({ change, name, details })
      summary[change]++
    }
    if (summary.rows.length) sections.push(summary)
  }

  for (const key of ['connections', 'subscriptions', 'local_presets', 'native_rule_sets', 'ndms_profiles'] as const) {
    compare(key, saved[key] ?? [], draft[key] ?? [], 'id')
  }
  const savedGroups = saved.groups ?? []
  const draftGroups = draft.groups ?? []
  const matched = matchGroups(savedGroups, draftGroups, renamedFrom)
  const draftKeys = draftGroups.map(group => [matched.get(group) ?? `new:${group.name}`, group] as const)
  compare('groups', ranked(index(savedGroups, 'name')), ranked(draftKeys), 'identity')
  compare('networks', positioned(saved.networks), positioned(draft.networks), 'cidr')
  compare('clients', saved.clients ?? [], draft.clients ?? [], 'mac')
  compare('sources', saved.filters?.sources ?? [], draft.filters?.sources ?? [], 'id')
  compare('databases', positioned(saved.geoip.databases), positioned(draft.geoip.databases), 'id')
  function settings(config: Config) {
    const { revision, connections, subscriptions, local_presets, native_rule_sets, ndms_profiles,
      groups, networks, clients, filters, geoip, api, lan, intercept, dns, firewall, openwrt_scope, system, failover, ...other } = config
    const { sources, ...filterSettings } = filters ?? {}
    const { databases, ...geoSettings } = geoip
    return { api, lan, intercept, dns, firewall, openwrt_scope, system, failover, filters: filterSettings, geoip: geoSettings, other }
  }
  const previous = settings(saved)
  const current = settings(draft)
  for (const key of Object.keys(previous) as (keyof typeof previous)[]) {
    const a = previous[key]
    const b = current[key]
    compare(key, a ? [a] : [], b ? [b] : [])
  }
  return sections
}
