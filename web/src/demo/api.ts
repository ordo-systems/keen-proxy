import { catalog, createDemo, demoDirectSources, demoDNSVPNDevices, demoNDMSDNSRecords } from './model.ts'
import { directSourceKeys } from '../domain/directSources.ts'
import { fakeIPActive } from '../domain/fakeIP.ts'
import { requestedLANs, requestedWANs } from '../domain/interfaceRoles.ts'
import { normalizeMAC } from '../utils/mac.ts'
import { ndmsProfileParticipates, ndmsRoutingProfiles } from '../domain/ndmsPolicy.ts'
import { DEMO_JOURNAL_LIMIT, DEMO_TICK_MS } from './telemetry.ts'
import { createDemoUpdates, demoRevision } from './updates.ts'
import type { Config, Connection, Device, JournalKind, JournalStream, LinkPreview, NDMSDNSStatus, NdmsPolicyStatus, Status, SubscriptionPreview, TProxyReadiness, UpdatePreferences, UpdateSelection } from '../types'
import type { EntwarePackageDiagnostics, FeatureStatus, KernelFeature, KernelModuleDiagnostics, RouterInterface } from '../types'
import type { NativeRuleSetStatus } from '../types'
import type { ResourceExport, ResourceFormat, ResourceList, ResourcePreview } from '../domain/resourceExchange'

const demo = createDemo()
const updates = createDemoUpdates()
const resourceFileUnavailable = 'Resource file conversion requires the Go backend.'
const nativeRuleSetsUnavailable = 'Native SRS rule sets require a router.'

// Synthetic NDMS catalog. The NAS and printer are discovered-only devices in
// distinct profiles, so both can show the overlay taking effect after Apply.
const ndmsPolicies = [
  { id: 'ndms-policy-vpn', name: 'With VPN' },
  { id: 'ndms-policy-direct', name: 'Without VPN' },
]
const ndmsMembers: Record<string, string | undefined> = {
  '02:00:00:00:00:40': 'ndms-policy-vpn',
  '02:00:00:00:00:50': 'ndms-policy-direct',
}
// Discovered neighbors only. Configured identity and routing are derived from
// the demo configuration so metadata-only rows keep the NDMS overlay.
const demoDevices = [
  { mac: '02:00:00:00:00:10', ip: '192.168.7.10', router_label: 'Office phone', hostname: 'phone.local', hostname_source: 'dhcp' as const },
  { mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.7.20' },
  { mac: 'aa:bb:cc:dd:ee:02', ip: '192.168.7.30' },
  { mac: '02:00:00:00:00:40', ip: '192.168.7.40', hostname: 'nas.local', hostname_source: 'dns' as const },
  { mac: '02:00:00:00:00:50', ip: '192.168.7.50', hostname: 'printer.local', hostname_source: 'dhcp' as const },
]

// The demo accepts only metadata previews; it never connects to the supplied endpoint.
function parseLink(link: string): LinkPreview {
  const url = new URL(link)
  return { type: 'link', name: decodeURIComponent(url.hash.slice(1)) || 'Demo connection', protocol: url.protocol === 'tt:' ? 'trusttunnel' : url.protocol.slice(0, -1), server: url.hostname, port: Number(url.port) || 443, tls: url.protocol === 'tt:' || url.searchParams.get('security') !== 'none' }
}

function download(data: unknown, type: string) {
  return URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type }))
}

function redactIdentifiers(config: Config) {
  const { lan, networks } = config
  const aliases = new Map<string, string>()
  function alias(kind: string, name: string) {
    if (!name) return name
    const key = `${kind}\0${name}`
    let value = aliases.get(key)
    if (!value) {
      value = `${kind}:${aliases.size + 1}`
      aliases.set(key, value)
    }
    return value
  }
  lan.interface = alias('interface', lan.interface)
  lan.wan = alias('interface', lan.wan)
  if (lan.additional_interfaces) lan.additional_interfaces = lan.additional_interfaces.map(name => alias('interface', name))
  if (lan.additional_wans) lan.additional_wans = lan.additional_wans.map(name => alias('interface', name))
  // A detected kernel name can be stored as a network label. Alias every
  // network name in the support-only export; ordinary backups keep originals.
  for (const network of networks ?? []) network.name = alias('network', network.name)
  // The NDMS policy ID is opaque host data; internal/api/yaml.go aliases it too.
  if (config.ndms_policy) config.ndms_policy = alias('ndms-policy', config.ndms_policy)
  for (const profile of config.ndms_profiles ?? []) profile.id = alias('ndms-policy', profile.id)
  for (const group of config.groups ?? []) {
    if (group.ndms_profiles) group.ndms_profiles = group.ndms_profiles.map(id => alias('ndms-policy', id))
  }
}

// Poll the local journal and deliver only records added after subscription.
function journalStream(kind: JournalKind): JournalStream {
  let cursor = demo.journal(kind, { limit: 1 }).entries[0]?.id ?? 0
  let readyState = 0
  const stream = {
    CLOSED: 2 as const,
    get readyState() { return readyState },
    onopen: null as ((event: Event) => void) | null,
    onmessage: null as ((event: MessageEvent) => void) | null,
    onerror: null as ((event: Event) => void) | null,
    close() {
      readyState = stream.CLOSED
      clearInterval(timer)
      stream.onopen = null
      stream.onmessage = null
      stream.onerror = null
    },
  }
  const timer = setInterval(() => {
    const { entries, generation } = demo.journal(kind, { limit: DEMO_JOURNAL_LIMIT })
    for (const entry of entries.reverse()) {
      if (entry.id <= cursor) continue
      cursor = entry.id
      stream.onmessage?.(new MessageEvent('message', { data: JSON.stringify({ ...entry, generation }), lastEventId: generation }))
    }
  }, DEMO_TICK_MS)
  queueMicrotask(() => {
    if (readyState === stream.CLOSED) return
    readyState = 1
    stream.onopen?.(new Event('open'))
  })
  return stream
}

// Identical caller contract to the router API; all effects stay in this module's memory.
export const api = {
  diagnosticCheck: async (connection: string) => demo.diagnostics(connection),
  diagnosticBundle: async (): Promise<Blob> => { throw new Error('Diagnostics archives are available on the router only') },
  kernelModules: async (): Promise<KernelModuleDiagnostics> => ({
    guard: { state: 'unknown' }, tproxy: { state: 'unknown' }, token_required: true,
  }),
  loadKernelModule: async (_feature: KernelFeature, _oneShotToken?: string): Promise<KernelModuleDiagnostics> => {
    throw new Error('Firmware module loading is available on the router only')
  },
  setKernelModuleAutoload: async (_feature: KernelFeature, _enabled: boolean, _oneShotToken?: string): Promise<KernelModuleDiagnostics> => {
    throw new Error('Firmware module startup settings are available on the router only')
  },
  entwarePackages: async (): Promise<EntwarePackageDiagnostics> => ({
    applicable: false,
    ready: false,
    can_install: false,
    opkg_available: false,
    packages: [],
    config_issues: [],
    token_required: true,
  }),
  installEntwarePackages: async (_oneShotToken?: string): Promise<EntwarePackageDiagnostics> => {
    throw new Error('Entware package installation is available on the router only')
  },
  tproxyReadiness: async (): Promise<TProxyReadiness> => ({ state: 'ready' }),
  retryTProxy: async (): Promise<void> => { throw new Error('TPROXY startup recovery is available on the router only') },
  catalog: async () => structuredClone(catalog),
  // The static demo does not simulate native firewall isolation.
  features: async (_openWrtScope = false): Promise<FeatureStatus> => ({ demo: true, dns: { route: demo.dnsExit(), checked: new Date().toISOString(), fallbacks: 0, blocked: 18 }, filters: [] }),
  previewPreset: async (config: Config, id: string, target: string, index?: number) => demo.preview(config, id, target, index),
  resourceExchangeAvailable: false,
  previewResources: async (_format: ResourceFormat, _file: Blob): Promise<ResourcePreview> => { throw new Error(resourceFileUnavailable) },
  exportResources: async (_format: ResourceFormat, _list: ResourceList): Promise<ResourceExport> => { throw new Error(resourceFileUnavailable) },
  nativeRuleSetsAvailable: false,
  stageNativeRuleSet: async (_source: Blob | { url: string }, _oneShotToken?: string): Promise<{ digest: string }> => { throw new Error(nativeRuleSetsUnavailable) },
  geoSiteTags: async (_url: string, _token?: string): Promise<{ tags: string[] }> => { throw new Error(nativeRuleSetsUnavailable) },
  stageGeoSite: async (_url: string, _tags: string[], _token?: string): Promise<{ digest: string }> => { throw new Error(nativeRuleSetsUnavailable) },
  nativeRuleSetStatuses: async (): Promise<NativeRuleSetStatus[]> => [],
  refreshNativeRuleSet: async (_id: string, _oneShotToken?: string): Promise<void> => { throw new Error(nativeRuleSetsUnavailable) },
  nativeRuleSetBlob: async (_digest: string, _oneShotToken?: string): Promise<Blob> => { throw new Error(nativeRuleSetsUnavailable) },
  refreshFilters: async () => ({ demo: true }),
  checkDNS: async (config: Config, _oneShotToken?: string) => {
    const route = demo.checkDNS(config)
    return { demo: true, rcode: route === 'block' ? 2 : 0, latency_ms: 0, route: `simulated: ${route}`, error: route === 'block' ? 'Configured DNS path is unavailable' : undefined }
  },
  geoip: async () => demo.geoip(),
  updateGeo: async (id = '') => demo.updateGeo(id),
  lookupGeo: async (ip: string, id = '') => demo.lookupGeo(ip, id),
  previousConfig: async () => demo.previous(),
  importYAML: async (_yaml: string | Blob): Promise<Config> => { throw new Error('YAML import is available in the router application. This browser demo does not parse credentials or configuration files.') },
  domains: async () => demo.domains(),
  resolveDomains: async (names: string[], _preview = false) => demo.domains(names),
  login: async (_token: string) => ({ ok: true }),
  logout: async () => ({ ok: true }),
  session: async (_open = false) => ({ authed: true, trusted: false, ip: '192.0.2.100' }),
  status: async (): Promise<Status> => {
    const { current: version } = updates.status()
    return {
      ...demo.status(),
      online_devices: demoDevices.length,
      build: { version, variant: 'lite', arch: 'arm64', revision: version ? demoRevision(version) : undefined },
    }
  },
  updates: async () => updates.status(),
  updateLog: () => Promise.resolve(updates.log()),
  checkUpdates: async () => updates.check(),
  saveUpdatePreferences: async (prefs: UpdatePreferences) => updates.save(prefs),
  installUpdate: async (selection: UpdateSelection) => updates.install(selection),
  config: async () => demo.config(),
  saveConfig: async (config: Config, _oneShotToken?: string) => demo.save(config),
  validateConfig: async (config: Config) => { demo.validate(config); return { ok: true } },
  directSources: async () => demoDirectSources.map(source => ({ ...source })),
  // An imported but unknown ID keeps its configuration while the valid catalog
  // stays selectable, like a policy removed from NDMS without an accepted overlay.
  ndmsPolicy: async (): Promise<NdmsPolicyStatus> => {
    const known = ndmsRoutingProfiles(demo.config()).every(profile => ndmsPolicies.some(entry => entry.id === profile.id))
    return known
      ? { state: 'ready', policies: ndmsPolicies }
      : { state: 'stale', policies: ndmsPolicies, reason: 'policy_missing' }
  },
  ndmsDNS: async (): Promise<NDMSDNSStatus> => ({
    state: 'ready',
    records: demoNDMSDNSRecords(fakeIPActive(demo.config())),
  }),
  devices: async (): Promise<Device[]> => {
    const config = demo.config()
    const profiles = ndmsRoutingProfiles(config)
    const active = profiles.length > 0 && profiles.every(profile => ndmsPolicies.some(entry => entry.id === profile.id))
    const configured = new Map((config.clients ?? []).map(client => [normalizeMAC(client.mac), client]))
    return demoDevices.map((device) => {
      const mac = normalizeMAC(device.mac)
      const row = configured.get(mac)
      const identity = { client: row?.name || undefined }
      // Only an explicit mode or target is a manual override. A row that only
      // names or pins the device keeps the NDMS overlay, like the daemon.
      if (row && (row.mode || row.target)) {
        return { ...device, ...identity, routing_source: 'manual' as const, mode: row.mode || undefined }
      }
      // Unrecognized evidence never projects Off; the device keeps its network.
      const membership = ndmsMembers[mac]
      if (!active || !membership) return { ...device, ...identity, routing_source: 'network' as const }
      const profile = profiles.find(profile => profile.id === membership)
      return {
        ...device,
        ...identity,
        routing_source: 'ndms' as const,
        mode: profile && ndmsProfileParticipates(config, profile) ? 'split' as const : 'off' as const,
      }
    })
  },
  interfaces: async (): Promise<RouterInterface[]> => {
    const { lan } = demo.config()
    const ingress = new Set(requestedLANs(lan))
    const wan = new Set(requestedWANs(lan))
    const rows: RouterInterface[] = [
      { name: 'br0', label: 'LAN', up: true, kind: 'bridge', role: 'lan', ipv4_subnets: ['192.168.7.0/24'] },
      { name: 'br-guest', label: 'Guest', up: true, kind: 'bridge', role: 'lan', ipv4_subnets: ['192.168.50.0/24'] },
      { name: 'eth3', label: 'Internet', up: true, kind: 'ether', role: 'wan', ipv4_subnets: ['198.51.100.0/24'] },
      { name: 'nwg0', label: 'Home WireGuard', up: true, kind: 'wireguard', role: 'vpn-server', ipv4_subnets: ['10.20.0.0/24'] },
      { name: 'wg0', up: false, kind: 'wireguard', role: 'vpn-candidate' },
    ]
    for (const name of new Set([...ingress, ...wan])) {
      if (!rows.some(row => row.name === name)) rows.push({ name, up: false, missing: true })
    }
    for (const row of rows) {
      const selected = ingress.has(row.name)
      row.ingress = selected ? 'unknown' : 'unselected'
      row.ingress_reason = selected
        ? row.missing ? 'Interface is missing; installed ingress state is unknown.' : 'Installed ingress state is unknown.'
        : row.missing ? 'Interface is missing and is not configured for interception.' : 'Not configured for interception.'
      if (wan.has(row.name)) row.role = 'wan'
      if (row.role === 'wan') {
        row.discovery_warning = wan.has(row.name) ? 'configured WAN interface' : 'interface discovery reports uplink evidence'
      } else if (!selected && Object.hasOwn(demoDNSVPNDevices, row.name)) {
        row.dns_vpn = true
      }
    }
    return rows
  },
  parseLink: async (link: string) => parseLink(link),
  subscriptionPreview: async (_url: string, _sendHWID: boolean, _userAgent?: string): Promise<SubscriptionPreview> => { throw new Error('Subscription preview requires the router backend.') },
  subscriptionRefresh: async (_id: string, _force = false) => ({ ok: true }),
  // The demo never stages feed updates, so there is nothing to force-apply.
  subscriptionApply: async (_id: string, _configRevision: string, _pendingRevision: string): Promise<{ ok: boolean }> => { throw new Error('No pending subscription update.') },
  importAmnezia: async (_uri: string): Promise<{ profiles: Connection[] }> => { throw new Error('amnezia_demo_unavailable') },
  stats: async (series = false) => demo.stats(series),
  hosts: async (tag: string, q = '', limit = 200) => {
    const hosts = (demo.stats(false).outbounds?.find(o => o.tag === tag)?.top ?? []).filter(h => h.host.toLowerCase().includes(q.toLowerCase()))
    return { hosts: hosts.slice(0, limit), total: hosts.length }
  },
  journal: async (kind: JournalKind, params: Record<string, string | number | undefined>) => demo.journal(kind, params),
  journalStream,
  journalExportURL: (kind: JournalKind, _since: string) => download(demo.journal(kind, { limit: DEMO_JOURNAL_LIMIT }).entries.map(({ client_name, ...entry }) => entry), 'application/json'),
  configExportURL: (redacted = false) => {
    const config = demo.config()
    // Interface evidence is local to this router and never part of a backup.
    delete config.lan.confirmed_lans
    if (!redacted) return download(config, 'application/json')

    // Match the support-only field policy in internal/api/yaml.go. Copy only
    // connection metadata so new protocol payloads cannot leak by default.
    delete config.local_presets
    delete config.geosite_url
    delete config.native_rule_sets
    redactIdentifiers(config)
    for (const list of [config.networks, config.clients]) {
      for (const entry of list ?? []) {
        for (const key of directSourceKeys) delete entry[key]
      }
    }
    delete config.api.tls_cert_file
    delete config.api.tls_key_file
    config.dns.upstreams = ['REDACTED']
    delete config.dns.client_ip_upstream
    delete config.dns.udp_fallback
    delete config.dns.bypass_sources
    delete config.dns.records
    delete config.openwrt_scope
    delete config.interception_bypass
    // Browser saves do not migrate the legacy single-database URL.
    if (config.geoip.url) config.geoip.url = 'REDACTED'
    for (const db of config.geoip.databases) if (db.url) db.url = 'REDACTED'
    if (config.failover) config.failover.url = 'REDACTED'
    for (const source of config.filters?.sources ?? []) source.url = 'REDACTED'
    for (const sub of config.subscriptions ?? []) {
      sub.url = 'REDACTED'
      delete sub.user_agent
    }
    for (const group of config.groups ?? []) {
      delete group.disabled_entries
      delete group.native_rule_sets
    }
    config.connections = config.connections?.map(({ id, name, type, disabled, detour, fallback, subscription }) => ({
      id, name, type, disabled, detour, fallback, subscription, link: 'REDACTED',
    })) ?? null

    // A JSON object is a YAML flow mapping.
    return URL.createObjectURL(new Blob([
      '# SUPPORT ONLY — secrets removed; not a restorable backup\n',
      JSON.stringify({ ...config, redacted: true }, null, 2),
    ], { type: 'application/yaml' }))
  },
} satisfies typeof import('../api').api

// Demo sessions are always local and never request authentication.
export function setUnauthorizedHandler(_fn: () => void) {}
