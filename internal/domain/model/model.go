// Package model defines the canonical keenProxy configuration. internal/runtime/compile
// derives sing-box configuration and firewall rules from this model.
package model

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Built-in route targets may be used instead of a connection ID.
const (
	TargetDirect = "direct"
	TargetBlock  = "block"
)

// Mode controls whether a source uses split routing, a full tunnel, or bypass.
type Mode string

const (
	ModeInherit Mode = ""      // client inherits its network mode
	ModeSplit   Mode = "split" // only matching groups use tunnels
	ModeFull    Mode = "full"  // all traffic uses the selected connection
	ModeOff     Mode = "off"   // kernel routing bypasses keenProxy
)

// InterceptMode selects kernel interception mechanisms for TCP and UDP.
type InterceptMode string

const (
	// InterceptRedirect intercepts TCP with REDIRECT and rejects QUIC.
	InterceptRedirect InterceptMode = "redirect"
	// InterceptTProxy uses REDIRECT for TCP and TPROXY for UDP.
	InterceptTProxy InterceptMode = "tproxy"
)

// Config is the persisted schema shared by the compiler, daemon, and API.
type Config struct {
	SchemaVersion int            `yaml:"schema_version" json:"schema_version"`
	System        System         `yaml:"system,omitempty" json:"system,omitempty"`
	Filters       Filters        `yaml:"filters,omitempty" json:"filters"`
	API           API            `yaml:"api" json:"api"`
	LAN           LAN            `yaml:"lan" json:"lan"`
	DNS           DNS            `yaml:"dns" json:"dns"`
	Intercept     Intercept      `yaml:"intercept" json:"intercept"`
	Firewall      Firewall       `yaml:"firewall,omitempty" json:"firewall,omitzero"`
	OpenWrtScope  *OpenWrtScope  `yaml:"openwrt_scope,omitempty" json:"openwrt_scope,omitempty"`
	GeoIP         GeoIP          `yaml:"geoip" json:"geoip"`
	Failover      Failover       `yaml:"failover" json:"failover"`
	Connections   []Connection   `yaml:"connections" json:"connections"`
	Subscriptions []Subscription `yaml:"subscriptions,omitempty" json:"subscriptions,omitempty"`
	Groups        []Group        `yaml:"groups" json:"groups"`
	Networks      []Network      `yaml:"networks" json:"networks"`
	Clients       []Client       `yaml:"clients" json:"clients"`
	// InterceptionBypass is independent of the client and network policies.
	InterceptionBypass []InterceptionBypass `yaml:"interception_bypass,omitempty" json:"interception_bypass,omitempty"`
	// NDMSPolicy is the legacy single policy, which uses all rule groups.
	NDMSPolicy string `yaml:"ndms_policy,omitempty" json:"ndms_policy,omitempty"`
	// NDMSProfiles opts into routing by router policy, including profiles with no assigned groups.
	NDMSProfiles []NDMSProfile `yaml:"ndms_profiles,omitempty" json:"ndms_profiles,omitempty"`
	// NDMSInheritUnassigned leaves hosts without an explicit router policy to normal subnet routing.
	NDMSInheritUnassigned bool `yaml:"ndms_inherit_unassigned,omitempty" json:"ndms_inherit_unassigned,omitempty"`

	LocalPresets []LocalPreset `yaml:"local_presets,omitempty" json:"local_presets,omitempty"`

	// GeoSiteURL is the optional shared catalog; selections keep their own compiled SRS digest.
	GeoSiteURL     string          `yaml:"geosite_url,omitempty" json:"geosite_url,omitempty"`
	NativeRuleSets []NativeRuleSet `yaml:"native_rule_sets,omitempty" json:"native_rule_sets,omitempty"`

	// Revision is an opaque runtime token, never persisted. A PUT may omit
	// it for an unconditional write; panel drafts carry the token from GET.
	Revision string `yaml:"-" json:"revision,omitempty"`
}

// maxMemoryLimitMiB is the largest MiB count whose byte size fits in int64.
const maxMemoryLimitMiB MemoryLimitMiB = 8796093022207

// MemoryLimitMiB is an integer-only MiB scalar; YAML floats must not be truncated.
type MemoryLimitMiB int64

// UnmarshalYAML preserves the same integer contract as JSON without bypassing known-field checks.
func (m *MemoryLimitMiB) UnmarshalYAML(node *yaml.Node) error {
	if node.Tag != "!!int" {
		return fmt.Errorf("system.memory_limit_mib: expected an integer number of MiB")
	}
	var value int64
	if err := node.Decode(&value); err != nil {
		return err
	}
	*m = MemoryLimitMiB(value)
	return nil
}

// System holds process settings that are not compiled into sing-box.
type System struct {
	LogLevel string `yaml:"log_level,omitempty" json:"log_level,omitempty"`
	// MemoryLimitMiB is an optional soft memory recommendation in mebibytes.
	// Nil uses the daemon default, which honors startup limits before its built-in budget.
	// Zero and negative values are rejected and are never forwarded to the runtime.
	MemoryLimitMiB *MemoryLimitMiB `yaml:"memory_limit_mib,omitempty" json:"memory_limit_mib,omitempty"`
}

// EffectiveLogLevel returns the file threshold, defaulting an omitted level to info.
func (s System) EffectiveLogLevel() string {
	if s.LogLevel == "" {
		return "info"
	}
	return s.LogLevel
}

// MemoryLimitBytes converts an optional MiB recommendation to a process byte limit.
// A nil config or recommendation returns baseline. ok is false when the value must not be applied.
func MemoryLimitBytes(cfg *Config, baseline int64) (int64, bool) {
	if cfg == nil || cfg.System.MemoryLimitMiB == nil {
		return baseline, true
	}
	mib := int64(*cfg.System.MemoryLimitMiB)
	if mib < 1 || mib > int64(maxMemoryLimitMiB) {
		return 0, false
	}
	return mib * 1024 * 1024, true
}

// API configures the web interface and HTTP API.
type API struct {
	Listen    string `yaml:"listen" json:"listen"`         // 0.0.0.0:8086
	TokenFile string `yaml:"token_file" json:"token_file"` // login token created on first startup
	// Set both PEM file paths to serve the panel over TLS.
	TLSCertFile string `yaml:"tls_cert_file,omitempty" json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `yaml:"tls_key_file,omitempty" json:"tls_key_file,omitempty"`
	// NoTokenFrom permits dashboard access without a token from these CIDR ranges.
	NoTokenFrom []string `yaml:"no_token_from,omitempty" json:"no_token_from,omitempty"`
}

// NoTokenPrefixes parses API.NoTokenFrom, skipping invalid ranges that Validate rejects.
func (a API) NoTokenPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range a.NoTokenFrom {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// DNS configures local interception, upstream transport, and failure policy.
type DNS struct {
	// Route is empty for legacy system fallback, or explicitly direct/connection.
	Route      string `yaml:"route,omitempty" json:"route,omitempty"`
	Connection string `yaml:"connection,omitempty" json:"connection,omitempty"`
	Failure    string `yaml:"failure,omitempty" json:"failure,omitempty"`
	// UDPFallback opts into a literal UDP resolver after direct encrypted fallback fails.
	UDPFallback string `yaml:"udp_fallback,omitempty" json:"udp_fallback,omitempty"`
	// BypassSources exempts listed LAN source addresses from IPv4 port 53 interception.
	BypassSources []string `yaml:"bypass_sources,omitempty" json:"bypass_sources,omitempty"`
	// Records answers client names locally, before blocking and upstream DNS.
	Records []DNSRecord `yaml:"records,omitempty" json:"records,omitempty"`
	// NDMSRecords imports static "ip host" IPv4 records from Keenetic NDMS RCI
	// alongside manual Records. Manual Records take precedence on name collisions.
	NDMSRecords bool `yaml:"ndms_records,omitempty" json:"ndms_records,omitempty"`
	// ClientIPUpstream opts the exact, sole trusted DoH URL into receiving client identity.
	ClientIPUpstream string `yaml:"client_ip_upstream,omitempty" json:"client_ip_upstream,omitempty"`
	// Bootstrap pins upstream hostnames to IPs without an initial DNS lookup.
	Bootstrap      map[string]string `yaml:"bootstrap,omitempty" json:"bootstrap,omitempty"`
	BlockEncrypted bool              `yaml:"block_encrypted,omitempty" json:"block_encrypted,omitempty"`
	FirefoxCanary  bool              `yaml:"firefox_canary,omitempty" json:"firefox_canary,omitempty"`
	Listen         string            `yaml:"listen" json:"listen"`       // frontend address receiving LAN port 53 DNAT
	Upstreams      []string          `yaml:"upstreams" json:"upstreams"` // https://…, tls://…, udp://… in priority order
	// Fallback is the system resolver (Keenetic ndnproxy) used when all upstreams fail.
	Fallback string `yaml:"fallback" json:"fallback"`
}

// GeoIP configures the country databases used by country groups and connection flags.
type GeoIP struct {
	// DownloadVia selects direct downloads, a standalone connection ID, or a subscription ID.
	DownloadVia string `yaml:"download_via,omitempty" json:"download_via,omitempty"`
	// Databases lists country databases in lookup priority order: the first
	// enabled database that knows an address decides its country. Defaults
	// adds missing built-ins, which can be reordered and disabled but not removed.
	Databases []GeoIPDatabase `yaml:"databases" json:"databases"`
	// URL and File are the single-database settings of earlier versions.
	// Defaults migrates them into Databases.
	URL  string `yaml:"url,omitempty" json:"url,omitempty"`
	File string `yaml:"file,omitempty" json:"file,omitempty"`
}

// GeoIPDatabase references a built-in source by ID, or defines a custom
// database with either an HTTPS URL or a local MMDB file.
type GeoIPDatabase struct {
	ID   string `yaml:"id" json:"id"`
	Name string `yaml:"name,omitempty" json:"name,omitempty"` // custom databases only
	// URL is downloaded daily; {month} expands to YYYY-MM with a fallback to
	// the previous month. gzip, tar.gz and ZIP archives are unpacked.
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// File is a local MMDB with country.iso_code that is never downloaded.
	File string `yaml:"file,omitempty" json:"file,omitempty"`
	// Kind is empty for a country database or "category" for a database of
	// labels used by Group.Categories. Built-ins take their kind from the catalog.
	Kind    string `yaml:"kind,omitempty" json:"kind,omitempty"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
}

// Failover configures health probes for connections with Connection.Fallback.
type Failover struct {
	// URL is requested through each connection; any HTTP response counts as success.
	URL string `yaml:"url" json:"url"`
	// Interval is the probe interval in seconds.
	Interval int `yaml:"interval" json:"interval"`
	// DownAfter is the continuous failure duration in seconds before switching to a fallback.
	DownAfter int `yaml:"down_after" json:"down_after"`
	// UpAfter is the continuous success duration in seconds before returning
	// to a higher-priority connection.
	UpAfter int `yaml:"up_after" json:"up_after"`
}

// ParseProbeURL validates the configured HTTP probe authority without exposing the URL in errors.
func ParseProbeURL(raw string) (*url.URL, uint16, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, 0, fmt.Errorf("expected an http:// or https:// URL with a host")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, 0, fmt.Errorf("port must be between 1 and 65535")
		}
		return u, uint16(n), nil
	}
	if u.Scheme == "https" {
		return u, 443, nil
	}
	return u, 80, nil
}

// Intercept assigns listener ports and policy-routing identifiers for interception.
type Intercept struct {
	Mode       InterceptMode `yaml:"mode" json:"mode"`
	TCPPort    uint16        `yaml:"tcp_port" json:"tcp_port"`
	UDPPort    uint16        `yaml:"udp_port" json:"udp_port"`
	FWMark     uint32        `yaml:"fwmark" json:"fwmark"`
	RouteTable int           `yaml:"route_table" json:"route_table"`
}

// Network applies a routing policy to an IPv4 subnet unless a client overrides it.
type Network struct {
	Name   string `yaml:"name" json:"name"`
	CIDR   string `yaml:"cidr" json:"cidr"`
	Mode   Mode   `yaml:"mode" json:"mode"`
	Target string `yaml:"target,omitempty" json:"target,omitempty"` // connection for full mode and inherited client targets
	// Empty and "system" both use the system source for the respective family.
	DirectSourceIPv4 string `yaml:"direct_source_ipv4,omitempty" json:"direct_source_ipv4,omitempty"`
	DirectSourceIPv6 string `yaml:"direct_source_ipv6,omitempty" json:"direct_source_ipv6,omitempty"`
}

// Client identifies a device by MAC and optionally overrides its network policy.
type Client struct {
	Name   string `yaml:"name" json:"name"`
	MAC    string `yaml:"mac" json:"mac"`
	IP     string `yaml:"ip,omitempty" json:"ip,omitempty"` // static IPv4 address; otherwise resolved from ARP/DHCP
	Mode   Mode   `yaml:"mode,omitempty" json:"mode,omitempty"`
	Target string `yaml:"target,omitempty" json:"target,omitempty"`
	// Empty inherits the network's setting; "system" explicitly clears it.
	DirectSourceIPv4 string `yaml:"direct_source_ipv4,omitempty" json:"direct_source_ipv4,omitempty"`
	DirectSourceIPv6 string `yaml:"direct_source_ipv6,omitempty" json:"direct_source_ipv6,omitempty"`
}

// Defaults fills unset fields and normalizes country codes before validation.
func (c *Config) Defaults() {
	setDefaultIfZero(&c.SchemaVersion, 1)
	c.GeoIP.defaults()
	for i := range c.Groups {
		g := &c.Groups[i]
		for _, labels := range [...][]string{g.Countries, g.Categories, g.DisabledCountries, g.DisabledCategories} {
			for j, label := range labels {
				labels[j] = strings.ToUpper(strings.TrimSpace(label))
			}
		}
	}
	setDefaultIfZero(&c.API.Listen, "0.0.0.0:8086")
	setDefaultIfZero(&c.API.TokenFile, "/opt/etc/keenproxy/token")
	setDefaultIfZero(&c.LAN.Interface, "br0")
	setDefaultIfZero(&c.DNS.Listen, "0.0.0.0:5354")
	setDefaultIfZero(&c.DNS.Fallback, "127.0.0.1:53")
	// Plain HTTP avoids requiring root certificates that may be absent
	// on the router.
	setDefaultIfZero(&c.Failover.URL, "http://cp.cloudflare.com/generate_204")
	setDefaultIfZero(&c.Failover.Interval, 15)
	setDefaultIfZero(&c.Failover.DownAfter, 60)
	setDefaultIfZero(&c.Failover.UpAfter, 120)
	setDefaultIfZero(&c.Intercept.Mode, InterceptRedirect)
	setDefaultIfZero(&c.Intercept.TCPPort, 7901)
	setDefaultIfZero(&c.Intercept.UDPPort, 7902)
	setDefaultIfZero(&c.Intercept.FWMark, 0x2000)
	setDefaultIfZero(&c.Intercept.RouteTable, 120)
	c.defaultsSubscriptions()
	c.normalizeConnections()
}

// setDefaultIfZero fills an omitted scalar without changing explicit values.
func setDefaultIfZero[T comparable](field *T, fallback T) {
	var zero T
	if *field == zero {
		*field = fallback
	}
}

// normalizeConnections rewrites legacy TrustTunnel connections to canonical
// link connections. A malformed mix of the old section and a current payload
// is reported and left unchanged.
func (c *Config) normalizeConnections() []string {
	var errs []string
	for i := range c.Connections {
		if err := normalizeConnection(&c.Connections[i]); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

// normalizeConnection migrates legacy TrustTunnel payloads without discarding conflicting data.
func normalizeConnection(cn *Connection) error {
	if cn.Type == ConnTrustTunnel {
		return migrateLegacyTrustTunnel(cn)
	}
	if cn.TrustTunnel == nil {
		return nil
	}
	return reconcileLegacyTrustTunnel(cn)
}

// migrateLegacyTrustTunnel changes the declared type only after checking all legacy conflicts.
func migrateLegacyTrustTunnel(cn *Connection) error {
	where := fmt.Sprintf("connection %q", cn.ID)
	if cn.WireGuard != nil || cn.AmneziaWG != "" || cn.Outbound != nil || cn.Endpoint != nil {
		return fmt.Errorf("%s: legacy trusttunnel connection also has another protocol section; refusing to drop it", where)
	}
	var link string
	if cn.TrustTunnel != nil {
		link = strings.TrimSpace(cn.TrustTunnel.Link)
	}
	if link == "" {
		return fmt.Errorf("%s: legacy trusttunnel connection requires trusttunnel.link", where)
	}
	if cn.Link != "" && strings.TrimSpace(cn.Link) != link {
		return fmt.Errorf("%s: link conflicts with trusttunnel.link; refusing to drop either", where)
	}
	cn.Type = ConnLink
	cn.Link = link
	cn.TrustTunnel = nil
	return nil
}

// reconcileLegacyTrustTunnel drops a redundant legacy section without rewriting the current link.
func reconcileLegacyTrustTunnel(cn *Connection) error {
	where := fmt.Sprintf("connection %q", cn.ID)
	link := strings.TrimSpace(cn.TrustTunnel.Link)
	current := strings.TrimSpace(cn.Link)
	switch {
	case link != "" && current != "" && current != link:
		return fmt.Errorf("%s: trusttunnel.link conflicts with link; refusing to drop either", where)
	case cn.Type == ConnLink:
		if link != "" && current == "" {
			return fmt.Errorf("%s: type link is missing link and also has trusttunnel.link; refusing to choose one", where)
		}
		cn.TrustTunnel = nil
		return nil
	case link != "":
		return fmt.Errorf("%s: trusttunnel.link conflicts with type %q; refusing to drop it", where, cn.Type)
	default:
		return fmt.Errorf("%s: trusttunnel section conflicts with type %q; refusing to drop it", where, cn.Type)
	}
}

// ErrIncompletePanelTLS identifies a mismatched TLS file pair without exposing either path.
var ErrIncompletePanelTLS = errors.New("api.tls_cert_file and api.tls_key_file must be set together")

// Validate checks a saved configuration and aggregates errors. Earlier
// releases accepted some links that still load but cannot be activated.
func (c *Config) Validate() error {
	return c.validate(func(*Connection) bool { return true })
}

// ValidateImport checks a portable configuration before staging it. A backup
// must not carry device-bound confirmations or rejected legacy links.
func (c *Config) ValidateImport() error {
	if len(c.LAN.ConfirmedLANs) != 0 {
		return errors.New("lan.confirmed_lans: portable backups cannot include device-bound confirmations")
	}
	return c.validate(nil)
}

func (c *Config) validate(allowRejectedLink func(*Connection) bool) error {
	// Normalize before any checks and keep diagnostics in validation order.
	errs := c.normalizeConnections()
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	c.validateFeatures(add)
	c.GeoIP.validate(add)
	if _, err := c.GeoIPDownloadRoute(); err != nil {
		add("%v", err)
	}
	c.validateLocalPresets(add)
	c.validateNativeRuleSets(add)
	c.LAN.validate(add)
	c.validateOpenWrtScope(add)
	c.validateFirewallBackend(add)
	c.System.validate(add)
	c.validateInterception(add)
	c.validateAPIAccess(add)
	c.DNS.validateUpstreams(add)

	conns := c.validateConnections(allowRejectedLink, add)
	c.Failover.validate(add)
	profiles := c.validateNDMSProfiles(add)
	c.validateGroups(conns, profiles, add)
	c.validateNetworks(conns, add)
	c.validateClients(conns, add)

	if (c.API.TLSCertFile == "") != (c.API.TLSKeyFile == "") {
		if len(errs) == 0 {
			return ErrIncompletePanelTLS
		}
		return fmt.Errorf("invalid configuration:\n  %s\n  %w", strings.Join(errs, "\n  "), ErrIncompletePanelTLS)
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid configuration:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// validateFirewallBackend checks backend selection and its platform constraints.
func (c *Config) validateFirewallBackend(add func(string, ...any)) {
	switch backend := c.Firewall.EffectiveBackend(); backend {
	case FirewallBackendIPTables:
	case FirewallBackendNFTables:
		if c.OpenWrtScope != nil {
			add("openwrt_scope: cannot be combined with firewall.backend nftables")
		}
	default:
		add("firewall.backend: unknown backend %q", backend)
	}
}

// validate checks optional process settings without supplying defaults.
func (s System) validate(add func(string, ...any)) {
	switch s.LogLevel {
	case "", "debug", "info", "warning", "error", "silent":
	default:
		add("system.log_level: expected debug, info, warning, error or silent")
	}
	if mib := s.MemoryLimitMiB; mib != nil && (*mib < 1 || *mib > maxMemoryLimitMiB) {
		add("system.memory_limit_mib: must be a positive integer no greater than %d", maxMemoryLimitMiB)
	}
}

// validateInterception checks the firewall plan and the DNS inlet it redirects to.
func (c *Config) validateInterception(add func(string, ...any)) {
	c.validateInterceptSettings(add)
	fakeIP := len(c.fakeIPNames(add)) != 0
	matches, err := c.BypassMatches(fakeIP)
	if err != nil {
		add("interception_bypass: %v", err)
	}
	c.boundMultiLANRules(matches, add)
	if fakeIP {
		c.validateFakeIPInterception(add)
		c.DNS.validateRecordsOutsideFakeIP(add)
	}
	c.validateDNSListener(fakeIP, add)
}

// validateInterceptSettings reports basic policy errors before inspecting the firewall plan.
func (c *Config) validateInterceptSettings(add func(string, ...any)) {
	switch c.Intercept.Mode {
	case InterceptRedirect, InterceptTProxy:
	default:
		add("intercept.mode: unknown mode %q", c.Intercept.Mode)
	}
	if c.DNS.BlockEncrypted && c.Intercept.usesTCPRedirectPort(853) {
		add("intercept.tcp_port: choose a TCP redirect range that excludes port 853 while dns.block_encrypted is enabled")
	}
	if c.Intercept.RouteTable < 1 || c.Intercept.RouteTable > 252 {
		// Keenetic BusyBox ip accepts table IDs up to 255; 253–255 are reserved.
		add("intercept.route_table: %d outside range 1–252", c.Intercept.RouteTable)
	}
}

// validateFakeIPInterception checks the backend and ingress when FakeIP is active.
func (c *Config) validateFakeIPInterception(add func(string, ...any)) {
	if c.Firewall.Backend == FirewallBackendNFTables {
		add("fake_ip: cannot be combined with firewall.backend nftables")
	}
	if c.Intercept.Mode != InterceptTProxy || len(c.LAN.AdditionalInterfaces) != 0 || c.OpenWrtScope != nil {
		add("fake_ip: requires TPROXY and a single ordinary LAN ingress")
	}
}

// validateDNSListener reports the first applicable listener error.
func (c *Config) validateDNSListener(fakeIP bool, add func(string, ...any)) {
	listen, err := netip.ParseAddrPort(c.DNS.Listen)
	switch {
	case err != nil:
		add("dns.listen: %v", err)
	case c.Firewall.Backend == FirewallBackendNFTables && listen.Port() == 0:
		add("dns.listen: firewall.backend nftables requires a fixed nonzero port")
	case fakeIP && listen.Addr() != netip.IPv4Unspecified():
		add("fake_ip: requires the IPv4 wildcard DNS listen address (0.0.0.0)")
	case len(c.LAN.AdditionalInterfaces) != 0 && listen.Addr() != netip.IPv4Unspecified():
		add("dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0)")
	case c.Intercept.conflictsWithTCPRedirect(listen):
		add("dns.listen: port %d is reserved for TCP interception", listen.Port())
	}
}

// validateAPIAccess checks the panel listener and its token-free sources.
func (c *Config) validateAPIAccess(add func(string, ...any)) {
	if listen, err := netip.ParseAddrPort(c.API.Listen); err != nil {
		add("api.listen: %v", err)
	} else if c.Intercept.conflictsWithTCPRedirect(listen) {
		add("api.listen: port %d is reserved for TCP interception", listen.Port())
	}
	for i, s := range c.API.NoTokenFrom {
		if _, err := netip.ParsePrefix(strings.TrimSpace(s)); err != nil {
			add("api.no_token_from[%d]: %q requires a network such as 192.168.1.0/24", i, s)
		}
	}
}

// validateUpstreams checks syntax independently of the DNS routing policy.
func (d DNS) validateUpstreams(add func(string, ...any)) {
	for i, u := range d.Upstreams {
		if _, err := ParseUpstream(u); err != nil {
			add("dns.upstreams[%d]: %v", i, err)
		}
	}
}

// validate checks the probe destination and minimum failure/recovery windows.
func (f Failover) validate(add func(string, ...any)) {
	if _, _, err := ParseProbeURL(f.URL); err != nil {
		add("failover.url: %v", err)
	}
	if f.Interval < 1 || f.DownAfter < f.Interval || f.UpAfter < f.Interval {
		add("failover: interval must be at least 1 s; down_after and up_after must be at least interval")
	}
}

// validateTarget checks the shared connection/subscription namespace for policies.
func (c *Config) validateTarget(conns map[string]*Connection, where, t string, allowEmpty bool, add func(string, ...any)) {
	if t == "" && allowEmpty {
		return
	}
	cn := conns[t]
	if cn != nil && cn.Subscription != "" {
		add("%s: subscription member %q is managed by its feed; target the subscription instead", where, t)
		return
	}
	if t != TargetDirect && t != TargetBlock && cn == nil && !c.subscriptionTarget(t) {
		add("%s: unknown target %q", where, t)
	}
}

// validateNDMSProfiles collects the policy IDs that routing groups may reference.
func (c *Config) validateNDMSProfiles(add func(string, ...any)) map[string]bool {
	if c.NDMSPolicy != "" && len(c.NDMSProfiles) != 0 {
		add("ndms_policy and ndms_profiles cannot be used together")
	}
	profiles := make(map[string]bool, len(c.NDMSProfiles))
	for i, p := range c.NDMSProfiles {
		switch {
		case strings.TrimSpace(p.ID) == "":
			add("ndms_profiles[%d]: policy ID is required", i)
		case profiles[p.ID]:
			add("ndms_profiles[%d]: duplicate policy ID", i)
		default:
			profiles[p.ID] = true
		}
	}
	return profiles
}

// validateGroups checks routing-group links before validating their selectors.
func (c *Config) validateGroups(conns map[string]*Connection, profiles map[string]bool, add func(string, ...any)) {
	for i, g := range c.Groups {
		where := fmt.Sprintf("groups[%d] %q", i, g.Name)
		c.validateTarget(conns, where, g.Target, false, add)
		if g.SubscriptionMember != "" && (g.Preset == nil || !c.subscriptionTarget(g.Target)) {
			add("%s: subscription_member requires a preset with a subscription target", where)
		}
		for j, id := range g.NDMSProfiles {
			if !profiles[id] {
				add("%s ndms_profiles[%d]: unknown policy ID", where, j)
			} else if slices.Contains(g.NDMSProfiles[:j], id) {
				add("%s ndms_profiles[%d]: duplicate policy ID", where, j)
			}
		}
		if len(g.UDPPorts) != 0 {
			g.validateUDPPorts(where, c.Intercept.Mode, add)
		}
		g.validateEntries(where, c.GeoIP, add)
	}
}

// validateUDPPorts checks the restrictions unique to UDP selector groups.
func (g Group) validateUDPPorts(where string, mode InterceptMode, add func(string, ...any)) {
	if g.IsGeo() || len(g.Entries) != 0 || g.Preset != nil {
		add("%s: udp_ports must be in a separate group without entries, countries, categories, or a preset", where)
	}
	if g.Target == TargetBlock {
		add("%s: udp_ports cannot be used in a global blocking group", where)
	}
	if !g.Disabled && mode != InterceptTProxy {
		add("%s: udp_ports requires TPROXY interception", where)
	}
	for j, raw := range g.UDPPorts {
		if _, _, err := ParseUDPPortRange(raw); err != nil {
			add("%s udp_ports[%d]: %v", where, j, err)
		}
	}
}

// validateEntries checks ordinary and GeoIP selector syntax, even when disabled.
func (g Group) validateEntries(where string, geoIP GeoIP, add func(string, ...any)) {
	if g.IsGeo() {
		if len(g.Entries) > 0 {
			add("%s: entries and countries or categories must be in separate groups", where)
		}
	} else if g.Except {
		add("%s: except requires at least one country or category", where)
	}
	g.validateCategorySelectors(where, geoIP, add)
	for j, cc := range g.Countries {
		if !validCountrySelector(cc) {
			add("%s countries[%d]: %q requires an uppercase two-letter ISO code, such as RU", where, j, cc)
		}
	}
	for j, e := range g.Entries {
		if _, err := ParseEntry(e); err != nil {
			add("%s entries[%d]: %v", where, j, err)
		}
	}
}

// validateCategorySelectors checks syntax for every label, but requires a
// category database only when at least one selector is active.
func (g Group) validateCategorySelectors(where string, geoIP GeoIP, add func(string, ...any)) {
	for j, cat := range g.Categories {
		if !geoCategory.MatchString(cat) {
			add("%s categories[%d]: %q requires a label of Latin letters, digits and hyphens, such as RU-BLOCKED", where, j, cat)
		}
	}
	for range g.ActiveCategories() {
		if !geoIP.hasCategories() {
			add("%s: categories require an enabled category database in geoip.databases", where)
		}
		break
	}
}

// validCountrySelector checks the ASCII code shape, not database membership.
func validCountrySelector(code string) bool {
	if len(code) != 2 {
		return false
	}
	return code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// validateNetworks checks network match criteria and permissible routing modes.
func (c *Config) validateNetworks(conns map[string]*Connection, add func(string, ...any)) {
	for i, n := range c.Networks {
		where := fmt.Sprintf("networks[%d] %q", i, n.Name)
		validateDirectSources(fmt.Sprintf("networks[%d]", i), n.DirectSourceIPv4, n.DirectSourceIPv6, add)
		if cidr, err := netip.ParsePrefix(n.CIDR); err != nil || !cidr.Addr().Is4() {
			add("networks[%d].cidr: expected an IPv4 CIDR", i)
		}
		validateMode(where, n.Mode, false, add)
		c.validateTarget(conns, where, n.Target, n.Mode != ModeFull, add)
		if n.Target == TargetBlock {
			add("%s: a whole network cannot target block; disable it with mode: off", where)
		}
	}
}

// validateClients checks device identity and compatible pins before their routing.
func (c *Config) validateClients(conns map[string]*Connection, add func(string, ...any)) {
	macs := map[string]bool{}
	pinnedIPs := map[netip.Addr]int{}
	for i, cl := range c.Clients {
		where := fmt.Sprintf("clients[%d] %q", i, cl.Name)
		validateDirectSources(fmt.Sprintf("clients[%d]", i), cl.DirectSourceIPv4, cl.DirectSourceIPv6, add)
		mac, err := net.ParseMAC(cl.MAC)
		switch {
		case err != nil:
			add("%s: mac: %v", where, err)
		case macs[mac.String()]:
			add("%s: duplicate mac %s", where, mac)
		default:
			macs[mac.String()] = true
		}
		c.validateClientPin(i, cl, pinnedIPs, add)
		validateMode(where, cl.Mode, true, add)
		c.validateTarget(conns, where, cl.Target, true, add)
		if cl.Target == TargetBlock {
			add("%s: target block is not supported for devices", where)
		}
	}
}

// validateClientPin keeps the first client on each valid IPv4 as the source
// comparison point for every later client pinned to the same address.
func (c *Config) validateClientPin(i int, cl Client, pinnedIPs map[netip.Addr]int, add func(string, ...any)) {
	if cl.IP == "" {
		return
	}
	ip, err := netip.ParseAddr(cl.IP)
	if err != nil || !ip.Is4() {
		add("clients[%d].ip: expected an IPv4 address", i)
		return
	}
	if first, ok := pinnedIPs[ip]; !ok {
		pinnedIPs[ip] = i
	} else if c.pinnedDirectSourcesConflict(ip, c.Clients[first], cl) {
		add("clients[%d].ip: shares a pinned IPv4 with clients[%d] but has a different effective Direct source", i, first)
	}
}

func validateMode(where string, m Mode, allowInherit bool, add func(string, ...any)) {
	switch m {
	case ModeSplit, ModeFull, ModeOff:
	case ModeInherit:
		if !allowInherit {
			add("%s: missing mode", where)
		}
	default:
		add("%s: unknown mode %q", where, m)
	}
}

// WireGuardProblems lists peer settings the engine cannot use: an endpoint
// without a host or with a port outside 1–65535, keys that are not 32 bytes
// in standard base64, and allowed IPs that are not CIDR prefixes. Earlier
// releases saved such values, so Load accepts them; ValidateDraft and the
// compiler reject them for enabled connections. Messages name the field and
// constraint only, never the submitted key or address.
func WireGuardProblems(wg *WireGuard) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	if _, _, err := ParseHostPort(wg.Peer.Endpoint); err != nil {
		add("peer.endpoint: %v", err)
	}
	for _, key := range []struct{ field, value string }{
		{"private_key", wg.PrivateKey}, {"peer.public_key", wg.Peer.PublicKey}, {"peer.preshared_key", wg.Peer.PresharedKey},
	} {
		if key.value == "" && key.field == "peer.preshared_key" {
			continue
		}
		if raw, err := base64.StdEncoding.DecodeString(key.value); err != nil || len(raw) != 32 {
			add("%s: must be a 32-byte key in standard base64", key.field)
		}
	}
	for i, a := range wg.Peer.AllowedIPs {
		if _, err := netip.ParsePrefix(a); err != nil {
			add("peer.allowed_ips[%d]: must be a CIDR prefix", i)
		}
	}
	return problems
}

// ParseHostPort splits host:port and requires a non-empty host and a numeric
// port in 1–65535. Errors do not repeat the input, which may be private.
func ParseHostPort(s string) (string, uint16, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, errors.New("expected host:port")
	}
	if host == "" {
		return "", 0, errors.New("missing host")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, errors.New("port must be a number from 1 to 65535")
	}
	return host, uint16(n), nil
}

// ValidateDraft applies draft rules without any saved link to retain.
func (c *Config) ValidateDraft() error {
	return c.ValidateDraftAgainst(nil)
}

// ValidateDraftAgainst allows a rejected legacy link only if its saved
// link and identity are unchanged and the draft keeps it inactive. The
// current snapshot is read lazily because ordinary drafts do not need it.
func (c *Config) ValidateDraftAgainst(current func() *Config) error {
	if err := c.validate(c.draftRejectedLinkPolicy(current)); err != nil {
		return err
	}
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	// Releases through v1.2.2 could save this combination. Validate also runs on
	// load, so rejecting it there would keep an upgraded daemon from starting.
	if c.LAN.Interface == "lo" && c.Intercept.Mode == InterceptTProxy {
		add("lan.interface: loopback cannot be used with intercept.mode tproxy")
	}
	for i, raw := range c.DNS.Upstreams {
		if u, err := ParseUpstream(raw); err == nil && u.Port == 0 {
			add("dns.upstreams[%d]: port must be a number from 1 to 65535", i)
		}
	}
	c.validateDraftWireGuard(add)
	if len(errs) > 0 {
		return fmt.Errorf("invalid configuration:\n  %s", strings.Join(errs, "\n  "))
	}
	return nil
}

// draftRejectedLinkPolicy reads at most one saved snapshot for this validation.
func (c *Config) draftRejectedLinkPolicy(current func() *Config) func(*Connection) bool {
	var saved *Config
	return func(cn *Connection) bool {
		if !c.connectionInactive(cn) {
			return false
		}
		if current != nil {
			saved, current = current(), nil
		}
		return saved != nil && slices.ContainsFunc(saved.Connections, func(prior Connection) bool {
			return prior.ID == cn.ID && prior.Type == cn.Type && prior.Subscription == cn.Subscription && prior.Link == cn.Link
		})
	}
}

// validateDraftWireGuard checks engine usability only for active peers.
func (c *Config) validateDraftWireGuard(add func(string, ...any)) {
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Type != ConnWireGuard || cn.WireGuard == nil || c.connectionInactive(cn) {
			continue
		}
		for _, problem := range WireGuardProblems(cn.WireGuard) {
			add("connection %q: %s", cn.ID, problem)
		}
	}
}

// Load reads, defaults, and validates a YAML configuration file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Parse accepts exactly one YAML document, then applies defaults and validation.
func Parse(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse configuration: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("expected exactly one YAML document")
	}
	c.Defaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Marshal serializes configuration as YAML for persistence.
func (c *Config) Marshal() ([]byte, error) {
	return yaml.Marshal(c)
}

// Clone deep-copies the small configuration through YAML, including nested
// raw sing-box objects.
func (c *Config) Clone() *Config {
	raw, err := c.Marshal()
	if err != nil {
		panic(err)
	}
	var out Config
	if err := yaml.Unmarshal(raw, &out); err != nil {
		panic(err)
	}
	return &out
}
