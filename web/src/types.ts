// Wire types mirror the backend JSON models in internal/domain/model.

// Routing policy; an empty value inherits the enclosing/default policy.
export type Mode = '' | 'split' | 'full' | 'off'
// Kernel interception mechanism selected by the backend.
export type InterceptMode = 'redirect' | 'tproxy'
// Selects which protocol-specific connection payload is populated.
export type ConnType = 'wireguard' | 'amneziawg' | 'link' | 'singbox'

// Single WireGuard peer, including optional route and keepalive settings.
export interface WGPeer {
  endpoint: string
  public_key: string
  preshared_key?: string
  allowed_ips?: string[]
  keepalive?: number
}

// WireGuard interface credentials and its single peer.
export interface WireGuard {
  private_key: string
  address: string[]
  mtu?: number
  peer: WGPeer
}

// Named routing target with protocol payload and optional fallback.
export interface Connection {
  id: string
  name: string
  type: ConnType
  // Administrative state; saved profiles and fallback references are retained.
  disabled?: boolean
  wireguard?: WireGuard
  // Complete single-peer AWG .conf; contains secrets and is parsed server-side.
  amneziawg?: string
  link?: string
  outbound?: Record<string, unknown>
  endpoint?: Record<string, unknown>
  // Standalone native tunnel or router-interface connection ID used to reach this server, not a fallback.
  detour?: string
  // Immediate fallback: another connection ID or direct.
  fallback?: string
  // Owner subscription ID; member connections are managed on the Subscriptions screen.
  subscription?: string
}

// Subscription selection mode: best-latency automatic or a fixed manual server.
export type SubscriptionMode = 'auto' | 'manual'

// Remote server feed materialized into connections carrying Connection.subscription.
export interface Subscription {
  id: string
  name: string
  url: string
  // Optional override of KeenProxy's User-Agent when downloading this feed.
  user_agent?: string
  send_hwid?: boolean
  disabled?: boolean
  mode: SubscriptionMode
  // Member connection ID used in manual mode.
  selected?: string
  // Additional allowed members, in failover order after the selected primary.
  manual_backups?: string[]
  // Manual selection was lost; no member is selected until the operator picks one.
  selection_required?: boolean
  auto_update: boolean
  // Periodic refresh cadence in seconds; the backend defaults unset values.
  refresh_interval?: number
}

// Traffic accounting published by the provider in subscription-userinfo.
export interface SubscriptionUserinfo {
  upload: number
  download: number
  total: number
  expire: number
}

// Runtime feed state and selection reported by /api/status.
export interface SubscriptionInfo {
  active: string
  members: string[]
  last_check?: string
  last_updated?: string
  error?: string
  userinfo?: SubscriptionUserinfo | null
  pending: boolean
  pending_since?: string
  pending_reason?: string
  // Opaque identity of the staged list; Apply now must carry it back.
  pending_revision?: string
  next_check?: string
}

// One server of a subscription preview, before it enters the draft.
export interface SubscriptionPreviewServer {
  name: string
  type: ConnType
  protocol: string
  server: string
  port?: number
}

export interface SubscriptionPreview {
  servers: SubscriptionPreviewServer[]
  userinfo?: SubscriptionUserinfo | null
}

// Route group with one selector family: domain/address rules (including native rule sets), GeoIP, or UDP ports.
export interface Group {
 disabled?: boolean
 preset?: { id:string; version:string; base:string[]; auto_update:boolean }
  name: string
  target: string
  subscription_member?: string
  ndms_profiles?: string[]
  entries: string[]
  fake_ip?: boolean
  native_rule_sets?: string[]
  udp_ports?: string[]
  countries?: string[]
  // Labels from category databases, such as RU-BLOCKED; combined with countries.
  categories?: string[]
  except?: boolean
  // Value-based exclusions preserve entries, selector order and preset membership.
  disabled_entries?: string[]
  disabled_countries?: string[]
  disabled_categories?: string[]
}

// Binary rule-set metadata in the shared configuration. File sources omit url.
export interface NativeRuleSet {
  geosite_tags?: string
  id: string
  name: string
  digest: string
  url?: string
}

// Applied runtime evidence, separate from the metadata in the draft.
export interface NativeRuleSetStatus {
  id: string
  active_digest?: string
  active_rule_count?: number
  pending_digest?: string
  recovery_required?: boolean
  checked_at?: number
  active_at?: number
  error?: string
}

// A user-owned list that has no routing effect until copied into a group.
export interface LocalPreset {
  id: string
  name: string
  entries: string[]
  disabled_entries?: string[]
}

// Optional outbound bindings. An empty value inherits for clients and uses
// the system source for networks; "system" always selects the system source.
export interface DirectSourceSettings {
  direct_source_ipv4?: string
  direct_source_ipv6?: string
}

export interface DirectSourceAddress {
  address: string
  interface: string
}

// Subnet-level default routing policy for matching devices.
export interface Network extends DirectSourceSettings {
  name: string
  cidr: string
  mode: Mode
  target?: string
}

// MAC-based routing override, optionally tied to a configured IP.
export interface Client extends DirectSourceSettings {
  name: string
  mac: string
  ip?: string
  mode?: Mode
  target?: string
}

// NDMS policy capability reported by the daemon. "unsupported" means the
// platform has no NDMS; "unavailable" means NDMS exists but its data could not
// be read for the given reason.
export type NdmsPolicyState = 'unsupported' | 'unavailable' | 'ready' | 'stale'
export type NdmsPolicyReason = 'platform' | 'api' | 'access' | 'format' | 'read' | 'policy_missing'

// One NDMS routing policy offered for synchronization, identified by an opaque ID.
export interface NdmsPolicyInfo {
  id: string
  name: string
}

// Without all_groups, only rule groups that reference id are used.
export interface NdmsProfile {
  id: string
  all_groups?: boolean
}

export interface NdmsPolicyStatus {
  state: NdmsPolicyState
  policies: NdmsPolicyInfo[]
  reason?: NdmsPolicyReason
}

// Source of a discovered device's effective routing. "ndms" is a projected
// Split/Off policy from the accepted NDMS overlay; an explicit device mode or
// target is "manual" and wins over the overlay, while a name or pinned address
// alone does not.
export type RoutingSource = 'ndms' | 'manual' | 'network'

// Largest MiB value whose byte size still fits in a signed 64-bit integer.
export const maxMemoryLimitMiB = 8_796_093_022_207
export const logLevels = ['silent', 'error', 'warning', 'info', 'debug'] as const
export type LogLevel = typeof logLevels[number]

// Whole configuration exchanged with the API and edited as one shared draft.
export interface Config {
 schema_version?: number
 filters?: {sources: FilterSource[]; exceptions:string[]}
 firewall?: { backend?: 'iptables' | 'nftables' }
  api: {
    listen: string
    token_file: string
    tls_cert_file?: string
    tls_key_file?: string
    no_token_from?: string[]
  }
  lan: {
    interface: string
    wan: string
    additional_interfaces?: string[]
    additional_wans?: string[]
    // Opaque per-interface topology evidence obtained from the router.
    confirmed_lans?: Record<string, string>
    strict_ingress?: boolean
  }
  dns: DNSConfig
  intercept: { mode: InterceptMode; tcp_port: number; udp_port: number; fwmark: number; route_table: number }
  interception_bypass?: {
    name: string
    enabled: boolean
    interface?: string
    sources: string[]
    destinations: string[]
    protocols: ('tcp' | 'udp')[]
  }[]
  openwrt_scope?: {
    ingress: string
    group: string
    dns_listen: string
    dns_upstream: string
    tcp_port: number
    reply_mark: number
  }
  geoip: GeoIPConfig
  failover?: { url: string; interval: number; down_after: number; up_after: number }
  connections: Connection[] | null
  subscriptions?: Subscription[] | null
  groups: Group[] | null
  geosite_url?: string
  native_rule_sets?: NativeRuleSet[]
  local_presets?: LocalPreset[]
  networks: Network[] | null
  clients: Client[] | null
  // Legacy single NDMS profile using all rule groups.
  ndms_policy?: string
  ndms_profiles?: NdmsProfile[]
  ndms_inherit_unassigned?: boolean
  // Omitted or null uses the startup Go limit, or the daemon's 768 MiB default.
  system?: { memory_limit_mib?: number | null; log_level?: LogLevel } | null
  // Opaque token stamped by the daemon; PUT carries the draft's base token.
  revision?: string
}

// Authentication and trusted-network policy for the requesting address.
export interface Session {
  authed: boolean
  trusted: boolean // Address matches api.no_token_from; no token required.
  network?: string
  ip: string
}

export interface UpdatePreferences {
  enabled: boolean
  time: string
  // Absent means migration is enabled; false persists an explicit raw-only choice.
  migrate_to_package?: boolean
}

export interface UpdateSelection {
  rollback: boolean
  target: string
  migrate_to_package?: boolean
}

export interface UpdateInstallerLog {
  available: boolean
  content: string
  truncated?: boolean
}

export interface UpdateStatus {
  available: boolean
  package_managed?: boolean
  package_migration_available?: boolean
  package_migration_unsupported?: boolean
  package_transaction_pending?: boolean
  migration_preference_error?: boolean
  demo?: boolean
  current?: string
  previous?: string
  latest?: string
  checked_at?: string
  check_failed?: boolean
  prefs: UpdatePreferences
  job?: { state: 'running' | 'success' | 'failed'; target: string }
  router_time?: string
}

// Public identity of the executable serving the panel.
export interface BuildIdentity {
  version?: string
  variant: 'full' | 'lite'
  arch: string
  revision?: string
  dirty?: boolean
}

// Applied daemon state, runtime capabilities, and connection observations.
// Latest HTTP probe through each connection; does not verify HTTPS or DNS.
export interface ConnHealth {
  ok: boolean
  unknown?: boolean
  checked: string
  since: string
  latency_ms: number
  error?: string
  probe_error?: string
  probe_checked?: string
}

// A rollback error makes the reported exit unconfirmed.
export interface FailoverInfo {
  active: string
  chain: string[]
  error?: string
}

// POSIX transition date and signed seconds relative to local midnight before the switch.
export interface RouterDSTRule {
  kind: 'M' | 'J' | 'N'
  day: number
  month: number
  week: number
  weekday: number
  seconds: number
}

// Recurring DST rules for routers without an IANA zone; offsets are minutes east of UTC.
export interface RouterDST {
  standard_minutes: number
  daylight_minutes: number
  start: RouterDSTRule
  end: RouterDSTRule
}

// Offset differing from the current fallback for a half-open range of Unix seconds.
export interface RouterOffsetInterval {
  from: number
  until: number
  minutes: number
}

export interface Status {
  build?: BuildIdentity
  started: string
  // Prefer IANA, then bounded TZif offsets or recurring POSIX rules, then the current offset.
  router_timezone?: string
  router_offset_intervals?: RouterOffsetInterval[]
  router_dst?: RouterDST
  router_utc_offset_minutes?: number
  mode: string
  sources: number
  connections: number
  groups: number
  entries: number
  clients: number
  online_devices: number
  dns: string
  firewall: boolean
  openwrt_scope?: 'active' | 'guarded' | 'unavailable'
  restored: number
  // Primary database build and type; active counts databases answering lookups.
  geoip: { loaded: boolean; built?: string; type?: string; error?: string; active?: number; categories?: number; attributions?: GeoAttribution[] | null }
  conn_countries: Record<string, string> | null
  // Maps a connection ID to its applied chain and reported exit.
  failover?: Record<string, FailoverInfo> | null
  // Latest HTTP probe through each connection; does not verify HTTPS or DNS.
  health?: Record<string, ConnHealth> | null
  // Feed state and runtime selection per subscription ID.
  subscriptions?: Record<string, SubscriptionInfo> | null
  config_revision?: string
  // A live configuration whose YAML write failed is being retried; a restart
  // before it succeeds would restore older state.
  save_pending?: boolean
  save_durability_uncertain?: boolean
  config_migration_pending?: boolean
}

// Discovered LAN device and its resolved client/routing identity.
export interface Device {
  mac: string
  // Discovered address; empty for a binding_unresolved MAC.
  ip: string
  client?: string
  mode?: Mode
  hostname?: string
  router_label?: string
  hostname_source?: 'dhcp' | 'dns'
  // Different MACs were observed at this address in multi-LAN mode, so the
  // compiler ignores a positive learned-MAC policy here.
  address_conflict?: boolean
  // This MAC was observed at more than one IPv4 address in multi-LAN mode.
  // The row has no single address; the compiler ignores a positive learned-MAC
  // policy, while a static IP or Off policy stays active.
  binding_unresolved?: boolean
  // Source of the effective routing above; omitted by older daemons.
  routing_source?: RoutingSource
  // False for a record synthesized for a configured MAC without a neighbor
  // entry: it resolves the applied policy but is not a discovery result.
  // Absent means the row came from discovery.
  online?: boolean
}

// Kernel device with an optional firmware description. Up is administrative state, not reachability.
export interface RouterInterface {
  name: string
  label?: string
  up: boolean
  kind?: string
  role?: 'lan' | 'wan' | 'vpn-candidate' | 'vpn-server'
  // Applied ingress is separate from the inventory role and the local draft.
  ingress?: 'active' | 'skipped' | 'unselected' | 'unknown'
  ingress_reason?: string
  discovery_warning?: string
  lan_confirmation_candidate?: string
  lan_confirmation_unavailable?: boolean
  // The installed ingress was admitted by single-LAN compatibility.
  legacy_ingress_exception?: true
  missing?: boolean
  ipv4_subnets?: string[]
  // The daemon verified this device as a router-managed outbound VPN that can
  // carry DNS. Absent or false means unverified and ineligible.
  dns_vpn?: boolean
}

// Display metadata returned by the server-side connection-link parser.
export interface LinkPreview {
  type: ConnType
  name: string
  protocol: string
  server: string
  port?: number
  tls?: boolean
  addresses?: string[]
}

export const TARGET_DIRECT = 'direct'
export const TARGET_BLOCK = 'block'

// One traffic-history sample; t is an epoch timestamp in milliseconds.
export interface StatPoint {
  t: number
  unique: number
  down: number
  up: number
}

// Per-host traffic totals and last activity reported by the backend.
export interface HostStat {
  host: string
  down: number
  up: number
  requests: number
  last_seen: number
}

// Current rates, cumulative traffic, and optional history for one outbound tag.
export interface OutboundStats {
  tag: string
  active: number
  unique: number
  down: number
  up: number
  down_total: number
  up_total: number
  peak_down: number
  peak_unique: number
  series: StatPoint[] | null
  top: HostStat[] | null
}

// Outbound traffic and process resource usage captured by the daemon.
export interface StatsSnapshot {
  outbounds: OutboundStats[] | null
  system: { cpu: number; mem_pct: number; mem_mb: number; process?: { cpu?: number; rss_bytes: number } }
}

// Selects one of the independent route, audit, or system journals.
export type JournalKind = 'routes' | 'audit' | 'system'

// The journal transport contract shared by the browser and the static demo.
export type JournalStream = Pick<EventSource, 'onopen' | 'onmessage' | 'onerror' | 'readyState' | 'CLOSED' | 'close'>

// Failed entry-jump probe. A nonzero exit alone does not identify its cause.
export interface FirewallCheckFailure {
  table: string
  chain: string
  target: string
  exit_code: number
  reason: string
  error?: string
}

// Evidence for one watchdog repair. A restored outcome includes verification.
export interface FirewallEvent {
  trigger?: 'netfilter_hook' | 'fw4_event' | 'watchdog'
  // Time spent checking and repairing; absent in historical entries.
  duration_ms?: number
  before: FirewallCheckFailure | null
  after?: FirewallCheckFailure
  outcome: 'restored' | 'apply_failed' | 'verify_failed'
  apply_error?: string
}

// Sparse journal wire record; available fields depend on journal kind.
export interface JournalEntry {
  destination_port?: number
  id: number
  time: string
  host?: string
  ip?: string
  client?: string
  client_name?: string
  network?: string
  outbound?: string
  rule?: string
  rule_raw?: string
  actor?: string
  action?: string
  target?: string
  result?: string
  details?: string
  firewall?: FirewallEvent
  level?: string
  source?: string
  message?: string
  count?: number
}

// Server-filtered entries with pagination state and column-filter choices.
export interface JournalPage {
  generation: string
  entries: JournalEntry[]
  has_more: boolean
  facets: Record<string, string[]>
  // Event-time device names for the client facet, newest first.
  client_names?: Record<string, string[]>
}

// Resolved IP address with its expiration time.
export interface DomainAddress { ip: string; expires_at: string }
// Cached DNS answers and the outcome of the latest resolution attempt.
export interface DomainRecord { name: string; addresses: DomainAddress[]; had_addresses?: boolean; checked_at: string; attempted_at: string; error?: string; source: string; limited?: boolean }
// DNS cache, routing conflicts, and application status for live or preview data.
export interface DomainStatus { records: DomainRecord[]; conflicts: Record<string, string[]>; limited: boolean; error?: string; written_at: string; application: string; demo?: boolean }

// Client-facing name (exact or "*.suffix") answered locally with one IPv4 address.
export interface DNSRecord { name: string; ip: string }
// Keenetic NDMS static DNS host table status reported by GET /api/ndms-dns.
export interface NDMSDNSStatus {
  state: 'unsupported' | 'unavailable' | 'stale' | 'ready'
  records: DNSRecord[]
  reason?: string
}
// Resolver endpoints, routing and interception policy, bootstrap addresses, and blocking options.
export interface DNSConfig {listen:string;upstreams:string[];records?:DNSRecord[];ndms_records?:boolean;fallback:string;route?:''|'direct'|'connection';connection?:string;failure?:''|'strict'|'direct';udp_fallback?:string;bootstrap?:Record<string,string>;client_ip_upstream?:string;block_encrypted?:boolean;firefox_canary?:boolean;bypass_sources?:string[]}
// Versioned catalog entry used to preview and maintain a routing group.
export interface Preset {id:string;name:string;category:string;domains:string[];prefixes:string[] | null;description:string}
// Catalog resolver endpoints and bootstrap IP for a selectable DNS provider.
export interface DNSProfile {id:string;name:string;filtering:string;doh:string;dot:string;ip:string;bootstrap_ip?:string;source:string}
// Configured downloadable blocklist and its update policy.
export interface FilterSource {id:string;name:string;url:string;enabled:boolean;auto_update:boolean}
// Available blocklist with provenance and license metadata.
export interface FilterCatalog extends FilterSource {category:string;source:string;license:string}
// Bundled choices for routing presets, DNS resolvers, and blocklists.
export interface Catalog {presets:Preset[];dns:DNSProfile[];filters:FilterCatalog[];geoip:GeoBuiltin[]}
// Applied blocklist counts, version, and latest refresh outcome.
export interface FilterState {id:string;rules:number;skipped:number;bytes:number;updated:string;error?:string;version?:string;enabled:boolean}
// Runtime DNS and filter observations and optional native OpenWrt capability.
// The opt-in capability probe reports a failure separately from unsupported hosts.
export interface FeatureStatus {demo?:boolean;openwrt_scope_available?:boolean;openwrt_scope_probe_failed?:boolean;dns:{route:string;checked:string;fallbacks:number;blocked:number};filters:FilterState[]}
// One DNS probe outcome; success alone does not verify the entire DNS path.
export interface DNSCheck {rcode:number;latency_ms:number;route:string;error?:string;demo?:boolean}

// Independent HTTP, verified HTTPS, or transfer test through an applied profile.
export interface DiagnosticResult {kind:'http'|'https'|'transfer';ok:boolean;checked:string;latency_ms:number;bytes?:number;error?:string}
// Connectivity results for a selected profile, separate from failover health.
export interface DiagnosticReport {connection:string;results:DiagnosticResult[];demo?:boolean}

// Preliminary interception capability, not proof that Apply or traffic will succeed.
export interface TProxyReadiness {
  state: 'ready' | 'unavailable' | 'unknown'
  reason?: 'target_not_registered' | 'module_not_loaded' | 'mangle_unavailable' | 'probe_failed'
  // The saved settings have not started routing because of the initial TPROXY check.
  startup_blocked?: boolean
}

export type KernelFeature = 'guard' | 'tproxy'
export interface KernelModuleStatus {
  state: 'registered' | 'unloaded' | 'not_found' | 'loaded_unregistered' | 'unknown'
  can_load?: boolean
  autoload?: boolean
  can_autoload?: boolean
  firmware_present?: boolean
}
type GuardFamilyStatus = 'registered' | 'unregistered' | 'unknown' | 'not_required'
export interface KernelModuleDiagnostics {
  guard: KernelModuleStatus & { ipv4?: GuardFamilyStatus; ipv6?: GuardFamilyStatus }
  tproxy: KernelModuleStatus
  token_required: boolean
}

export interface EntwarePackageStatus {
  name: string
  installed: boolean
}
export interface EntwarePackageDiagnostics {
  applicable: boolean
  ready: boolean
  can_install: boolean
  opkg_available: boolean
  config_unreadable?: boolean
  packages: EntwarePackageStatus[]
  config_issues: string[]
  token_required: boolean
}

// Country database entry: a built-in referenced by ID, or a custom HTTPS URL or local MMDB.
// List order is lookup priority; the first enabled database that knows an address wins.
// kind 'category' marks a custom database of labels used by group categories.
export interface GeoIPDatabase { id: string; name?: string; url?: string; file?: string; kind?: 'category'; enabled: boolean }
// Country databases; url and file are legacy single-database fields migrated by the backend.
// download_via selects a standalone connection or subscription ID; omission and "direct" keep direct downloads.
export interface GeoIPConfig { databases: GeoIPDatabase[]; download_via?: string; url?: string; file?: string }
// License credit shown while a database is in use.
export interface GeoAttribution { text: string; url: string }
// Bundled country database source with provenance and license metadata.
export interface GeoBuiltin { id: string; name: string; kind: 'country' | 'category'; categories?: string[]; homepage: string; license: string; attribution?: string; attribution_url?: string; updates: 'daily' | 'weekly' | 'monthly' | string; enabled: boolean; origin: string }
// Runtime state of one applied database; next is the next automatic check.
export interface GeoDatabaseInfo {
  id: string
  name: string
  builtin: boolean
  kind: 'country' | 'category'
  enabled: boolean
  local: boolean
  loaded: boolean
  present: boolean
  built?: string
  type?: string
  version?: string
  checked?: string
  updated?: string
  next?: string
  failures?: number
  error?: string
}
// Applied database states; error carries the latest manual download failure.
export interface GeoStatus { demo?: boolean; databases: GeoDatabaseInfo[]; error?: string }
// Per-database answers of a test lookup and the effective (first known) country.
// Categories are the address labels across category databases; country comes only from country databases.
export interface GeoLookup { ip: string; country?: string; database?: string; categories?: string[]; results: { id: string; name: string; enabled: boolean; kind: 'country' | 'category'; country?: string; error?: string }[] }
