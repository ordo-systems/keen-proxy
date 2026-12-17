// Package model defines the canonical keenProxy configuration. internal/compile
// derives sing-box configuration and firewall rules from this model.
package model

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	N "github.com/sagernet/sing/common/network"
	"gopkg.in/yaml.v3"

	"github.com/ordo-systems/keen-proxy/internal/awg"
	"github.com/ordo-systems/keen-proxy/internal/links"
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

// LAN identifies the client-facing and provider network interfaces.
type LAN struct {
	Interface            string            `yaml:"interface" json:"interface"` // primary ingress and panel URL
	WAN                  string            `yaml:"wan" json:"wan"`             // optional primary manual exclusion
	AdditionalInterfaces lanInterfaceNames `yaml:"additional_interfaces,omitempty" json:"additional_interfaces,omitempty"`
	// AdditionalWANs adds manual exclusions without selecting an egress route.
	AdditionalWANs wanInterfaceNames `yaml:"additional_wans,omitempty" json:"additional_wans,omitempty"`
	// ConfirmedLANs binds an expert confirmation to the selected ingress and its observed topology.
	ConfirmedLANs map[string]string `yaml:"confirmed_lans,omitempty" json:"confirmed_lans,omitempty"`
	// StrictIngress records that the daemon must not use legacy single-ingress compatibility.
	StrictIngress bool `yaml:"strict_ingress,omitempty" json:"strict_ingress,omitempty"`
}

type lanInterfaceNames []string

func (names *lanInterfaceNames) UnmarshalYAML(node *yaml.Node) error {
	return decodeInterfaceNames(node, "lan.additional_interfaces", (*[]string)(names))
}

type wanInterfaceNames []string

func (names *wanInterfaceNames) UnmarshalYAML(node *yaml.Node) error {
	return decodeInterfaceNames(node, "lan.additional_wans", (*[]string)(names))
}

// decodeInterfaceNames stops YAML from coercing numbers or skipping null members.
func decodeInterfaceNames(node *yaml.Node, field string, names *[]string) error {
	if node.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: expected a list of interface names", field)
	}
	out := make([]string, len(node.Content))
	for i, entry := range node.Content {
		if entry.Kind == yaml.AliasNode {
			entry = entry.Alias
		}
		if entry == nil || entry.Kind != yaml.ScalarNode || entry.ShortTag() != "!!str" {
			return fmt.Errorf("%s[%d]: expected an interface name string", field, i)
		}
		out[i] = entry.Value
	}
	*names = out
	return nil
}

// IngressInterfaces returns the configured client interfaces, primary first.
func (l LAN) IngressInterfaces() []string {
	return slices.Concat([]string{l.Interface}, l.AdditionalInterfaces)
}

// WANInterfaces returns the manual interception exclusions, with the primary
// WAN first when set and without aliasing the configuration slice.
func (l LAN) WANInterfaces() []string {
	if l.WAN == "" {
		return slices.Clone(l.AdditionalWANs)
	}
	return slices.Concat([]string{l.WAN}, l.AdditionalWANs)
}

// IsWAN reports whether name is a configured manual WAN exclusion.
func (l LAN) IsWAN(name string) bool {
	return name != "" && (name == l.WAN || slices.Contains(l.AdditionalWANs, name))
}

func (l LAN) validate(add func(string, ...any)) {
	wans := l.validateWANExclusions(add)
	validateLANIngressName("lan.interface", l.Interface, add)
	// Keep historical single-ingress loopback setups loadable unless excluded
	// as WAN; multi-LAN interception requires real client-facing links.
	if wans[l.Interface] || (l.Interface == "lo" && len(l.AdditionalInterfaces) != 0) {
		add("lan.interface: cannot use loopback or the configured WAN interface")
	}
	if len(l.AdditionalInterfaces) == 0 && len(l.ConfirmedLANs) == 0 {
		return
	}
	ingress := l.validateAdditionalIngress(wans, add)
	l.validateConfirmedLANs(ingress, wans, add)
}

// validateWANExclusions reports invalid or repeated list members but still
// collects them as exact exclusions for later checks.
func (l LAN) validateWANExclusions(add func(string, ...any)) map[string]bool {
	wans := make(map[string]bool)
	if l.WAN != "" {
		// The legacy scalar is an opaque exact-match exclusion, not a rule operand.
		wans[l.WAN] = true
	}
	for i, name := range l.AdditionalWANs {
		field := fmt.Sprintf("lan.additional_wans[%d]", i)
		// Exclusions can match Linux alternate names (128 bytes including NUL).
		if name == "lo" || !validLiteralInterfaceName(name, 127) {
			add("%s: expected one non-loopback interface name", field)
		}
		if wans[name] {
			add("%s: duplicate interface %q", field, name)
		}
		wans[name] = true
	}
	return wans
}

// validateAdditionalIngress checks list members and collects all selected
// names, including the primary, for confirmation validation.
func (l LAN) validateAdditionalIngress(wans map[string]bool, add func(string, ...any)) map[string]bool {
	seen := make(map[string]bool, len(l.AdditionalInterfaces))
	seen[l.Interface] = true
	for i, name := range l.AdditionalInterfaces {
		field := fmt.Sprintf("lan.additional_interfaces[%d]", i)
		validateLANIngressName(field, name, add)
		if name == "lo" || wans[name] {
			add("%s: cannot use loopback or the configured WAN interface", field)
		}
		if seen[name] {
			add("%s: duplicate interface %q", field, name)
		}
		seen[name] = true
	}
	return seen
}

// validateLANIngressName checks literal syntax, not the presence of a link.
func validateLANIngressName(field, name string, add func(string, ...any)) {
	if !validIngressName(name) {
		add("%s: expected one interface name (use lan.additional_interfaces for more)", field)
	}
}

func (l LAN) validateConfirmedLANs(ingress, wans map[string]bool, add func(string, ...any)) {
	for _, name := range slices.Sorted(maps.Keys(l.ConfirmedLANs)) {
		field := fmt.Sprintf("lan.confirmed_lans[%q]", name)
		switch {
		case name == "lo" || !validIngressName(name):
			add("%s: expected one non-loopback interface name", field)
		case wans[name]:
			add("%s: cannot confirm a configured WAN interface", field)
		case !ingress[name]:
			add("%s: expected a selected ingress interface", field)
		}
		digest := l.ConfirmedLANs[name]
		if len(digest) != 2*sha256.Size || strings.Trim(digest, "0123456789abcdef") != "" {
			add("%s: expected a SHA-256 digest of 64 lowercase hex characters", field)
		}
	}
}

// Restrict names to literal Linux interface tokens safe for iptables-restore.
func validIngressName(name string) bool {
	return validLiteralInterfaceName(name, 15)
}

func validLiteralInterfaceName(name string, maxBytes int) bool {
	if len(name) == 0 || len(name) > maxBytes || name == "." || name == ".." || name[0] == '-' || name[len(name)-1] == '+' {
		return false
	}
	for _, ch := range name {
		if ch < '!' || ch > '~' || strings.ContainsRune(`!"',/:#\*?[]`, ch) {
			return false
		}
	}
	return true
}

// MaxFirewallRules bounds the interface-scoped iptables rules a multi-interface
// plan may install. Validation estimates the expanded count before neighbor
// addresses are known; Compile rechecks the resolved plan against this limit.
const MaxFirewallRules = 16_384

// boundMultiLANRules caps interface-scoped rules before compilation, including
// client policies whose ARP addresses may appear after Apply.
func (c *Config) boundMultiLANRules(matches []BypassMatch, add func(string, ...any)) {
	if len(c.LAN.AdditionalInterfaces) == 0 {
		return
	}
	// Two DNS redirects, up to four guard rules, and at most three rules per
	// bypass address or participating source (TCP, UDP and QUIC).
	perInterface := 6 + 3*(len(c.DNS.BypassSources)+len(c.Networks)+len(c.Clients))
	remaining := MaxFirewallRules - ScopedBypassCount(matches, c.Intercept.Mode)
	if len(c.LAN.AdditionalInterfaces)+1 > remaining/perInterface {
		add("lan.additional_interfaces: exceeds the multi-interface firewall rule budget; reduce interfaces, source policies or bypass rules")
	}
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
	// DownloadVia selects direct downloads or the exact standalone connection ID.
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
	// the previous month. gzip and tar.gz archives are unpacked.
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

// Connection types select exactly one protocol description.
const (
	ConnWireGuard   = "wireguard"   // WireGuard through sing-box
	ConnAmneziaWG   = "amneziawg"   // AmneziaWG .conf through sing-box-lx
	ConnLink        = "link"        // vless://, vmess://, trojan://, ss://, hysteria2://, tuic://, anytls://, socks5://, tt:// link
	ConnSingBox     = "singbox"     // raw sing-box outbound or endpoint
	ConnTrustTunnel = "trusttunnel" // legacy input type; normalized to link before validation
)

// Connection defines one outbound protocol and its optional detour and fallback.
type Connection struct {
	ID   string `yaml:"id" json:"id"`
	Name string `yaml:"name" json:"name"`
	Type string `yaml:"type" json:"type"`
	// Disabled retains the profile and incoming references while excluding the
	// tunnel from runtime use. Configured fallbacks remain available.
	Disabled  bool       `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	WireGuard *WireGuard `yaml:"wireguard,omitempty" json:"wireguard,omitempty"`
	AmneziaWG string     `yaml:"amneziawg,omitempty" json:"amneziawg,omitempty"`
	Link      string     `yaml:"link,omitempty" json:"link,omitempty"`
	// Outbound or Endpoint contains a sing-box object with its tag derived from ID.
	// A singbox connection must set exactly one of these fields.
	Outbound    map[string]any `yaml:"outbound,omitempty" json:"outbound,omitempty"`
	Endpoint    map[string]any `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`
	TrustTunnel *TrustTunnel   `yaml:"trusttunnel,omitempty" json:"trusttunnel,omitempty"`
	// Detour names the standalone native tunnel or router interface that carries
	// the dial to this connection's peer. Only one typed edge is allowed per
	// path. The carrier's fallback does not redirect that dial.
	Detour string `yaml:"detour,omitempty" json:"detour,omitempty"`
	// Fallback names another connection or direct. After Failover.DownAfter of
	// failure, traffic follows this chain to the next available member.
	Fallback string `yaml:"fallback,omitempty" json:"fallback,omitempty"`
	// Subscription marks a connection materialized from a subscription feed.
	// Refresh replaces only connections owned by that subscription; members
	// cannot carry their own fallback.
	Subscription string `yaml:"subscription,omitempty" json:"subscription,omitempty"`
}

// RouterCarrierInterface identifies the exact standalone direct profile that
// can provide a socket binding. Unlike native carriers it is not a dialer
// dependency. Disabled profiles still describe a carrier, but cannot carry dials.
func (cn *Connection) RouterCarrierInterface() string {
	if cn == nil || cn.Type != ConnSingBox || cn.Endpoint != nil || cn.Detour != "" || cn.Subscription != "" ||
		len(cn.Outbound) != 2 || cn.Outbound["type"] != "direct" {
		return ""
	}
	name, _ := cn.Outbound["bind_interface"].(string)
	// Linux SO_BINDTODEVICE can truncate long or NUL-terminated names.
	if len(name) > 15 || strings.TrimSpace(name) == "" || strings.IndexByte(name, 0) >= 0 {
		return ""
	}
	return name
}

// Chain returns a connection and its fallbacks in priority order, or just the
// connection if none are configured. Validate rejects cyclic chains.
func (c *Config) Chain(id string) []string {
	chain, _ := c.fallbackChain(id)
	return chain
}

// fallbackChain stops before a repeated ID and returns it for validation.
// As in Chain, the first connection with each ID supplies its fallback.
func (c *Config) fallbackChain(id string) ([]string, string) {
	chain := []string{id}
	for cur := id; ; {
		var next string
		for _, cn := range c.Connections {
			if cn.ID == cur {
				next = cn.Fallback
				break
			}
		}
		if next == "" || slices.Contains(chain, next) {
			return chain, next
		}
		chain = append(chain, next)
		cur = next
	}
}

// TrustTunnel is the legacy external-client section. It is accepted when a
// file or API body is loaded and cleared by normalization, so a saved
// configuration does not keep binary or socks_port.
type TrustTunnel struct {
	Link      string `yaml:"link" json:"link"`                                 // tt://?…
	Binary    string `yaml:"binary,omitempty" json:"binary,omitempty"`         // obsolete external client path
	SocksPort uint16 `yaml:"socks_port,omitempty" json:"socks_port,omitempty"` // obsolete local SOCKS5 port
}

// WireGuard configures a userspace tunnel and its single peer.
type WireGuard struct {
	PrivateKey string   `yaml:"private_key" json:"private_key"`
	Address    []string `yaml:"address" json:"address"`
	MTU        uint32   `yaml:"mtu,omitempty" json:"mtu,omitempty"` // bytes; zero uses the engine default
	Peer       WGPeer   `yaml:"peer" json:"peer"`
}

// WGPeer supplies the remote endpoint, keys, and allowed tunnel destinations.
type WGPeer struct {
	Endpoint     string   `yaml:"endpoint" json:"endpoint"` // host:port
	PublicKey    string   `yaml:"public_key" json:"public_key"`
	PresharedKey string   `yaml:"preshared_key,omitempty" json:"preshared_key,omitempty"`
	AllowedIPs   []string `yaml:"allowed_ips,omitempty" json:"allowed_ips,omitempty"`
	Keepalive    uint16   `yaml:"keepalive,omitempty" json:"keepalive,omitempty"` // seconds; zero omits persistent keepalive
}

// NDMSProfile selects a router policy by opaque ID. Without AllGroups, only
// groups that reference the profile are used.
type NDMSProfile struct {
	ID        string `yaml:"id" json:"id"`
	AllGroups bool   `yaml:"all_groups,omitempty" json:"all_groups,omitempty"`
}

// NDMSRoutingProfiles presents both the current and legacy config formats.
func (c *Config) NDMSRoutingProfiles() iter.Seq[NDMSProfile] {
	if c.NDMSPolicy != "" && len(c.NDMSProfiles) == 0 {
		return func(yield func(NDMSProfile) bool) {
			yield(NDMSProfile{ID: c.NDMSPolicy, AllGroups: true})
		}
	}
	return slices.Values(c.NDMSProfiles)
}

// NDMSProfileParticipates checks assigned groups even when they are disabled:
// disabling a group does not remove a client's participation setting.
func (c *Config) NDMSProfileParticipates(p NDMSProfile) bool {
	return p.AllGroups || slices.ContainsFunc(c.Groups, func(g Group) bool {
		return g.MatchesNDMSProfile(p)
	})
}

// Group routes domain/address entries and native rule sets, or IP-database
// selectors, to one target. Countries come from country databases and
// Categories from category databases; Except negates their union.
type Group struct {
	Disabled bool    `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	Preset   *Preset `yaml:"preset,omitempty" json:"preset,omitempty"`
	Name     string  `yaml:"name" json:"name"`
	Target   string  `yaml:"target" json:"target"` // connection or subscription ID, direct, or block
	// SubscriptionMember pins this preset to an exact member of Target across refreshes.
	SubscriptionMember string   `yaml:"subscription_member,omitempty" json:"subscription_member,omitempty"`
	Entries            []string `yaml:"entries,omitempty" json:"entries"`
	// FakeIP opts active plain domains into exact DNS question name synthesis.
	FakeIP     bool     `yaml:"fake_ip,omitempty" json:"fake_ip,omitempty"`
	UDPPorts   []string `yaml:"udp_ports,omitempty" json:"udp_ports,omitempty"`   // Exclusive destination-port selector.
	Countries  []string `yaml:"countries,omitempty" json:"countries,omitempty"`   // uppercase ISO country codes
	Categories []string `yaml:"categories,omitempty" json:"categories,omitempty"` // uppercase category labels
	Except     bool     `yaml:"except,omitempty" json:"except,omitempty"`
	// NDMSProfiles limits which scoped profiles use this group. It has no
	// effect on global blocks or on ordinary client and network split routing.
	NDMSProfiles []string `yaml:"ndms_profiles,omitempty" json:"ndms_profiles,omitempty"`

	// NativeRuleSets references reusable binary sources by ID for Split routing.
	NativeRuleSets []string `yaml:"native_rule_sets,omitempty" json:"native_rule_sets,omitempty"`

	// Disabled selectors retain their configured values and preset membership.
	// Sets are value-based, so reordering rules cannot change activation state.
	DisabledEntries    []string `yaml:"disabled_entries,omitempty" json:"disabled_entries,omitempty"`
	DisabledCountries  []string `yaml:"disabled_countries,omitempty" json:"disabled_countries,omitempty"`
	DisabledCategories []string `yaml:"disabled_categories,omitempty" json:"disabled_categories,omitempty"`
}

// IsGeo reports whether the group matches IP-database selectors rather than entries.
func (g Group) IsGeo() bool { return len(g.Countries) > 0 || len(g.Categories) > 0 }

// MatchesNDMSProfile reports whether a non-block group applies to the profile.
func (g Group) MatchesNDMSProfile(p NDMSProfile) bool {
	return g.Target != TargetBlock && (p.AllGroups || slices.Contains(g.NDMSProfiles, p.ID))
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
	if _, err := c.GeoIPDownloadConnection(); err != nil {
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
	if listen, err := netip.ParseAddrPort(c.DNS.Listen); err != nil {
		add("dns.listen: %v", err)
	} else if c.Firewall.Backend == FirewallBackendNFTables && listen.Port() == 0 {
		add("dns.listen: firewall.backend nftables requires a fixed nonzero port")
	} else if fakeIP && listen.Addr() != netip.IPv4Unspecified() {
		add("fake_ip: requires the IPv4 wildcard DNS listen address (0.0.0.0)")
	} else if len(c.LAN.AdditionalInterfaces) != 0 && listen.Addr() != netip.IPv4Unspecified() {
		add("dns.listen: multiple LAN interfaces require the IPv4 wildcard address (0.0.0.0)")
	} else if c.Intercept.conflictsWithTCPRedirect(listen) {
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

// validateConnections checks IDs before subscription and per-connection checks.
// The returned index keeps the last connection with each ID.
func (c *Config) validateConnections(allowRejectedLink func(*Connection) bool, add func(string, ...any)) map[string]*Connection {
	conns, detourTargets := c.indexConnections(add)
	c.validateSubscriptions(add, conns)
	for i := range c.Connections {
		cn := &c.Connections[i]
		carrier := conns[cn.Detour]
		routerCarrier := cn.Detour != "" && carrier.RouterCarrierInterface() != ""
		validateConnection(cn, detourTargets[cn.ID], routerCarrier, allowRejectedLink, add)
		where := fmt.Sprintf("connections[%d] %q", i, cn.ID)
		if cn.Fallback != "" || cn.Disabled || c.FeedDisabled(cn.Subscription) {
			if tag := "failover-" + cn.ID; conns[tag] != nil {
				add("%s: failover selector tag %q collides with a connection id", where, tag)
			}
		}
		validateDetourReference(where, cn, carrier, routerCarrier, add)
		c.validateFallbackReference(where, cn, conns, add)
	}
	return conns
}

// indexConnections records every definition and the requested detour targets,
// even when a definition has an invalid or duplicate ID.
func (c *Config) indexConnections(add func(string, ...any)) (map[string]*Connection, map[string]bool) {
	conns := make(map[string]*Connection, len(c.Connections))
	var detourTargets map[string]bool
	for i := range c.Connections {
		cn := &c.Connections[i]
		switch {
		case cn.ID == "":
			add("connections[%d]: empty id", i)
		case cn.ID == TargetDirect || cn.ID == TargetBlock:
			add("connections[%d]: id %q is reserved", i, cn.ID)
		case conns[cn.ID] != nil:
			add("connections[%d]: duplicate id %q", i, cn.ID)
		}
		conns[cn.ID] = cn
		if cn.Detour != "" {
			if detourTargets == nil {
				detourTargets = make(map[string]bool)
			}
			detourTargets[cn.Detour] = true
		}
	}
	return conns, detourTargets
}

// validateDetourReference reports the first violation of the typed carrier contract.
func validateDetourReference(where string, cn, carrier *Connection, routerCarrier bool, add func(string, ...any)) {
	switch {
	case cn.Detour == "":
	case cn.Detour == cn.ID:
		add("%s: detour: cannot target the connection itself", where)
	case cn.Detour == TargetDirect || cn.Detour == TargetBlock:
		add("%s: detour: cannot target %q; use a standalone WireGuard, AmneziaWG, or router-interface connection", where, cn.Detour)
	case carrier == nil:
		add("%s: detour: unknown connection %q", where, cn.Detour)
	case carrier.Subscription != "":
		add("%s: detour: %q must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection", where, cn.Detour)
	case carrier.Detour != "":
		// One typed edge per path. Checked even while the carrier is
		// disabled, so enabling it cannot silently create A via B via C.
		add("%s: detour: %q must not have a detour of its own; only one typed detour per path is supported", where, cn.Detour)
	case carrier.Type != ConnWireGuard && carrier.Type != ConnAmneziaWG && !routerCarrier:
		add("%s: detour: %q must be a standalone WireGuard or AmneziaWG connection or a standalone router-interface connection", where, cn.Detour)
	}
}

// validateFallbackReference checks the named edge before looking for a cycle.
func (c *Config) validateFallbackReference(where string, cn *Connection, conns map[string]*Connection, add func(string, ...any)) {
	switch {
	case cn.Fallback == "" || cn.Fallback == TargetDirect:
	case cn.Fallback == cn.ID:
		add("%s: fallback cannot be the connection itself", where)
	case cn.Fallback == TargetBlock:
		add("%s: fallback must be a connection or direct, not block", where)
	case conns[cn.Fallback] == nil:
		add("%s: unknown fallback %q", where, cn.Fallback)
	default:
		if chain, repeat := c.fallbackChain(cn.ID); repeat != "" {
			add("%s: fallback cycle: %s → %s", where, strings.Join(chain, " → "), repeat)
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
		if strings.TrimSpace(p.ID) == "" {
			add("ndms_profiles[%d]: policy ID is required", i)
		} else if profiles[p.ID] {
			add("ndms_profiles[%d]: duplicate policy ID", i)
		} else {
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
		if err != nil {
			add("%s: mac: %v", where, err)
		} else if macs[mac.String()] {
			add("%s: duplicate mac %s", where, mac)
		} else {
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

// MalformedLinkQueryReason is shared by draft and startup rejection; it does
// not expose the unparseable query, which may contain credentials.
const MalformedLinkQueryReason = "link has a malformed query; correct the link and apply"

// validateConnection checks that the selected protocol has exactly one valid description.
func validateConnection(cn *Connection, detourTarget, routerCarrier bool, allowRejectedLink func(*Connection) bool, add func(string, ...any)) {
	where := fmt.Sprintf("connection %q", cn.ID)
	set := 0
	for _, has := range []bool{cn.WireGuard != nil, cn.AmneziaWG != "", cn.Link != "", cn.Outbound != nil, cn.Endpoint != nil, cn.TrustTunnel != nil} {
		if has {
			set++
		}
	}
	if set > 1 {
		add("%s: multiple connection definitions; expected one", where)
	}

	var outbound, awgEndpoint map[string]any
	switch cn.Type {
	case ConnWireGuard:
		if cn.WireGuard == nil {
			add("%s: missing wireguard section", where)
			return
		}
		validateWireGuard(cn.ID, cn.WireGuard, add)
	case ConnAmneziaWG:
		awgEndpoint = validateConnectionAWG(where, cn.AmneziaWG, add)
	case ConnLink:
		outbound = validateConnectionLink(where, cn, allowRejectedLink, add)
	case ConnSingBox:
		outbound = cn.Outbound
		obj := outbound
		if obj == nil {
			obj = cn.Endpoint
		}
		if obj == nil {
			add("%s: outbound or endpoint is required", where)
			return
		}
		validateRawSingBoxObject(where, obj, add)
	case ConnTrustTunnel:
		// normalizeConnections already reported why this legacy type was not rewritten.
	default:
		add("%s: unknown type %q (wireguard, amneziawg, link, singbox)", where, cn.Type)
	}
	if cn.Detour != "" {
		validateDetourSource(cn, outbound, awgEndpoint, routerCarrier, add)
	} else if detourTarget {
		validateDetourCarrier(cn, awgEndpoint, add)
	}
}

// validateConnectionAWG returns a parsed endpoint only when the profile is usable for detour checks.
func validateConnectionAWG(where, profile string, add func(string, ...any)) map[string]any {
	if profile == "" {
		add("%s: missing amneziawg profile", where)
		return nil
	}
	endpoint, err := awg.Parse(profile)
	if err != nil {
		add("%s: amneziawg: %v", where, err)
		return nil
	}
	return endpoint
}

// validateConnectionLink leaves saved, unparseable legacy links inactive and redacts malformed queries.
func validateConnectionLink(where string, cn *Connection, allowRejectedLink func(*Connection) bool, add func(string, ...any)) map[string]any {
	if cn.Link == "" {
		add("%s: missing link", where)
		return nil
	}
	outbound, err := links.Parse(cn.Link)
	if err == nil {
		return outbound
	}
	malformedQuery := errors.Is(err, links.ErrMalformedQuery)
	if (malformedQuery || errors.Is(err, links.ErrLegacyTLSDisabled)) && allowRejectedLink != nil && allowRejectedLink(cn) {
		return nil
	}
	if malformedQuery {
		add("%s: %s", where, MalformedLinkQueryReason)
	} else {
		add("%s: link: %v", where, err)
	}
	return nil
}

// validateRawSingBoxObject checks the type and reserves the derived tag for compilation.
func validateRawSingBoxObject(where string, obj map[string]any, add func(string, ...any)) {
	if t, _ := obj["type"].(string); t == "" {
		add("%s: sing-box object is missing type", where)
	}
	if _, ok := obj["tag"]; ok {
		add("%s: tag must not be set; it is derived from id", where)
	}
}

// detourSourceKinds is the accepted source whitelist: native WireGuard and
// native AmneziaWG pairs with either native carrier, while VLESS keeps the
// original link/raw restriction set.
const detourSourceKinds = "only standalone WireGuard, AmneziaWG, VLESS links or raw VLESS outbounds are supported"

// validateDetourSource checks that the peer dial stays on the selected carrier.
// The core permits a fixed AmneziaWG ListenPort with interface binding, but
// rejects it when a native carrier owns the dial.
func validateDetourSource(cn *Connection, outbound map[string]any, awgEndpoint map[string]any, routerCarrier bool, add func(string, ...any)) {
	where := fmt.Sprintf("connection %q", cn.ID)
	if cn.Subscription != "" {
		add("%s: detour: %s", where, detourSourceKindMessage(routerCarrier))
		return
	}
	switch cn.Type {
	case ConnWireGuard:
		if wg := cn.WireGuard; wg != nil && !validDetourWGEndpoint(wg.Peer.Endpoint, routerCarrier) {
			add("%s: detour: WireGuard peer Endpoint must be %s with a port from 1 to 65535", where, detourPeerLiteral(routerCarrier))
		}
	case ConnAmneziaWG:
		validateDetourSourceAWG(where, awgEndpoint, routerCarrier, add)
	case ConnLink:
		if outbound == nil {
			// The parser rejected the link. Detour fields are checked again
			// once it is corrected; compilation cannot activate it before then.
			return
		}
		fallthrough
	case ConnSingBox:
		validateDetourSourceOutbound(where, outbound, routerCarrier, add)
	default:
		add("%s: detour: %s", where, detourSourceKindMessage(routerCarrier))
	}
}

func detourSourceKindMessage(routerCarrier bool) string {
	if routerCarrier {
		return "use a standalone WireGuard or AmneziaWG connection, or a supported client link or outbound"
	}
	return detourSourceKinds
}

func detourPeerLiteral(routerCarrier bool) string {
	if routerCarrier {
		return "a non-virtual IP literal"
	}
	return "an IP literal"
}

// validateDetourSourceAWG checks the dial address and ownership of the listen socket.
func validateDetourSourceAWG(where string, endpoint map[string]any, routerCarrier bool, add func(string, ...any)) {
	peer := awgPeer(endpoint)
	if peer == nil {
		return // the profile parser already reported the failure
	}
	if !detourIP(peer["address"], routerCarrier) {
		add("%s: detour: AmneziaWG peer Endpoint must be %s", where, detourPeerLiteral(routerCarrier))
	}
	if port, _ := endpoint["listen_port"].(uint64); !routerCarrier && port != 0 {
		add("%s: detour: AmneziaWG ListenPort must be zero for a detoured tunnel", where)
	}
}

// validateDetourSourceOutbound applies the carrier's protocol and dial rules before shared TLS checks.
func validateDetourSourceOutbound(where string, outbound map[string]any, routerCarrier bool, add func(string, ...any)) {
	allowed := []string{"vless"}
	validateDial := validateDetourOutbound
	if routerCarrier {
		allowed = []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls", "socks", "trusttunnel"}
		validateDial = validateRouterCarrierOutbound
	}
	kind, _ := outbound["type"].(string)
	if !slices.Contains(allowed, kind) {
		add("%s: detour: %s", where, detourSourceKindMessage(routerCarrier))
		return
	}
	validateDial(where, outbound, add)
	validateDetourTLS(where, outbound["tls"], add)
}

// validateDetourCarrier requires literal peers on native carriers; a router
// interface carrier has no peer of its own.
func validateDetourCarrier(cn *Connection, awgEndpoint map[string]any, add func(string, ...any)) {
	where := fmt.Sprintf("connection %q", cn.ID)
	switch cn.Type {
	case ConnWireGuard:
		if cn.WireGuard != nil && !validDetourWGEndpoint(cn.WireGuard.Peer.Endpoint, false) {
			add("%s: detour: carrier peer Endpoint must be an IP literal with a port from 1 to 65535", where)
		}
	case ConnAmneziaWG:
		if peer := awgPeer(awgEndpoint); peer != nil && !detourIP(peer["address"], false) {
			add("%s: detour: carrier peer Endpoint must be an IP literal", where)
		}
	}
}

// awgPeer returns the single parsed AmneziaWG peer, or nil when parsing failed.
func awgPeer(endpoint map[string]any) map[string]any {
	peers, _ := endpoint["peers"].([]map[string]any)
	if len(peers) == 0 {
		return nil
	}
	return peers[0]
}

func validDetourWGEndpoint(endpoint string, routerCarrier bool) bool {
	peer, err := netip.ParseAddrPort(endpoint)
	return err == nil && peer.Port() != 0 && validDetourAddr(peer.Addr(), routerCarrier)
}

func detourIP(host any, routerCarrier bool) bool {
	s, _ := host.(string)
	addr, _ := netip.ParseAddr(s)
	return validDetourAddr(addr, routerCarrier)
}

func validDetourAddr(addr netip.Addr, routerCarrier bool) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if routerCarrier {
		// The pinned sing control code skips bind_interface on virtual
		// addresses. Do not let a literal use that unbound path.
		addr = addr.Unmap()
		return !addr.IsUnspecified() && !N.IsVirtual(addr)
	}
	return true
}

func validateDetourOutbound(where string, outbound map[string]any, add func(string, ...any)) {
	if !detourIP(outbound["server"], false) {
		add("%s: detour: VLESS server must be an IP literal", where)
	}
	// Only VLESS protocol fields apply when a native carrier owns the dial, not
	// socket or DNS options. Keep raw detour settings untouched unless opting in.
	for field := range outbound {
		switch field {
		case "type", "server", "server_port", "uuid", "flow", "encryption",
			"network", "packet_encoding", "multiplex", "tls", "transport":
		default:
			if strings.EqualFold(field, "detour") {
				add("%s: detour: conflicts with outbound.detour", where)
			} else {
				add("%s: detour: outbound field %q is not supported", where, field)
			}
		}
	}
}

func validateRouterCarrierOutbound(where string, outbound map[string]any, add func(string, ...any)) {
	if !detourIP(outbound["server"], true) {
		add("%s: detour: server must be a non-virtual IP literal", where)
	}
	if outbound["type"] == "socks" && !routerCarrierSOCKS(outbound) {
		add("%s: detour: SOCKS5 requires udp_over_tcp with a router interface carrier", where)
	}
	for field := range outbound {
		// The core folds JSON field names. Disallow aliases that could change
		// the validated server or sneak in a conflicting dialer option.
		if strings.Trim(field, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			add("%s: detour: outbound field %q must use its canonical name", where, field)
			continue
		}
		switch field {
		case "detour":
			add("%s: detour: conflicts with outbound.detour", where)
		case "bind_interface", "inet4_bind_address", "inet6_bind_address",
			"protect_path", "routing_mark", "netns", "tcp_multi_path",
			"domain_resolver", "domain_strategy", "network_strategy", "network_type",
			"fallback_network_type", "fallback_delay",
			"realm", "plugin", "plugin_opts":
			add("%s: detour: outbound field %q is not supported with a router interface carrier", where, field)
		}
	}
}

// SOCKS4 cannot open a UDP relay. SOCKS5 must use UoT so it cannot dial a
// server-selected relay address where the core could skip the interface bind.
// The network field is only advertised capability; a detour can still dial UDP.
func routerCarrierSOCKS(outbound map[string]any) bool {
	if version := outbound["version"]; version == "4" || version == "4a" {
		return true
	}
	switch uot := outbound["udp_over_tcp"].(type) {
	case bool:
		return uot
	case map[string]any:
		if uot["enabled"] != true {
			return false
		}
		for field := range uot {
			if field != "enabled" && strings.EqualFold(field, "enabled") {
				return false
			}
		}
		return true
	}
	return false
}

func validateDetourTLS(where string, value any, add func(string, ...any)) {
	tls, ok := value.(map[string]any)
	if !ok && value != nil {
		add("%s: detour: outbound.tls must be an object", where)
	}
	for field, value := range tls {
		switch {
		case strings.EqualFold(field, "ech") && detourECHEnabled(value):
			// ECH without a static configuration performs a separate DNS lookup.
			add("%s: detour: enabled outbound.tls.ech is not supported", where)
		case strings.EqualFold(field, "spoof"), strings.EqualFold(field, "spoof_method"),
			strings.EqualFold(field, "kernel_tx"), strings.EqualFold(field, "kernel_rx"):
			add("%s: detour: outbound.tls.%s is not supported", where, field)
		case strings.EqualFold(field, "engine") && !slices.Contains([]any{nil, "", "go"}, value):
			add("%s: detour: outbound.tls.engine must use Go TLS", where)
		}
	}
}

func detourECHEnabled(value any) bool {
	ech, ok := value.(map[string]any)
	if !ok {
		return value != nil
	}
	for field, value := range ech {
		if strings.EqualFold(field, "enabled") && value != nil && value != false {
			return true
		}
	}
	return false
}

// validateWireGuard checks tunnel addresses, endpoint syntax, and required key
// fields. Saved configurations must keep loading with these rules; stricter
// peer checks live in WireGuardProblems.
func validateWireGuard(id string, wg *WireGuard, add func(string, ...any)) {
	if wg.PrivateKey == "" {
		add("connection %q: empty private_key", id)
	}
	if len(wg.Address) == 0 {
		add("connection %q: missing address", id)
	}
	for _, a := range wg.Address {
		if _, err := netip.ParsePrefix(a); err != nil {
			add("connection %q: address %q: %v", id, a, err)
		}
	}
	if _, _, err := net.SplitHostPort(wg.Peer.Endpoint); err != nil {
		add("connection %q: peer.endpoint: %v", id, err)
	}
	if wg.Peer.PublicKey == "" {
		add("connection %q: empty peer.public_key", id)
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
		if !c.draftConnectionInactive(cn) {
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

// draftConnectionInactive gates draft-only rules on both connection and feed state.
func (c *Config) draftConnectionInactive(cn *Connection) bool {
	return cn.Disabled || c.FeedDisabled(cn.Subscription)
}

// validateDraftWireGuard checks engine usability only for active peers.
func (c *Config) validateDraftWireGuard(add func(string, ...any)) {
	for i := range c.Connections {
		cn := &c.Connections[i]
		if cn.Type != ConnWireGuard || cn.WireGuard == nil || c.draftConnectionInactive(cn) {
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
	if err := dec.Decode(&extra); err != io.EOF {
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
