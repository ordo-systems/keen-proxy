package model

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Preset records catalog provenance; Base preserves the installed entries for
// three-way updates that retain local edits.
type Preset struct {
	ID         string   `yaml:"id" json:"id"`
	Version    string   `yaml:"version" json:"version"`
	Base       []string `yaml:"base" json:"base"`
	AutoUpdate bool     `yaml:"auto_update,omitempty" json:"auto_update"`
}

// Filters selects downloadable DNS blocklists and local domain exceptions.
type Filters struct {
	Sources    []FilterSource `yaml:"sources,omitempty" json:"sources"`
	Exceptions []string       `yaml:"exceptions,omitempty" json:"exceptions"`
}

// FilterSource identifies one HTTPS blocklist and its refresh policy.
type FilterSource struct {
	ID         string `yaml:"id" json:"id"`
	Name       string `yaml:"name" json:"name"`
	URL        string `yaml:"url" json:"url"`
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	AutoUpdate bool   `yaml:"auto_update,omitempty" json:"auto_update"`
}

// Check the effective dial address, including pins for IP-literal hosts.
func (d DNS) validClientIPUpstream() bool {
	raw := d.ClientIPUpstream
	u, err := ParseUpstream(raw)
	if err != nil || u.Kind != UpstreamHTTPS || u.Port == 0 {
		return false
	}
	return validClientIPDoHURL(raw, u.Host) && d.validClientIPDialHost(u.Host)
}

// validClientIPDoHURL restricts the URL to a plain path without credentials.
func validClientIPDoHURL(raw, host string) bool {
	if strings.ContainsAny(raw, "?#") {
		return false
	}
	endpoint, err := url.Parse(raw)
	if err != nil || endpoint.User != nil {
		return false
	}
	// The DoH transport uses Path; an encoded path must not select a different handler.
	return endpoint.EscapedPath() == endpoint.Path &&
		(!strings.HasPrefix(endpoint.Host, "[") || strings.Contains(host, ":"))
}

// validClientIPDialHost checks the address after applying any host-specific pin.
func (d DNS) validClientIPDialHost(host string) bool {
	// A bootstrap pin changes the socket address, not the host in the HTTPS URL.
	if strings.Contains(host, "%") {
		return false
	}
	if pin := d.Bootstrap[host]; pin != "" {
		host = pin
	}
	addr, err := netip.ParseAddr(host)
	ip := addr.Unmap()
	return err == nil && addr.Zone() == "" && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

// validateDNSUDPFallback checks static policy and literal listener addresses.
// The runtime must also check interface addresses, including wildcard listeners.
func (c *Config) validateDNSUDPFallback(add func(string, ...any)) {
	d := c.DNS
	if d.UDPFallback == "" {
		return
	}
	if d.Route != "connection" || d.Failure != "direct" {
		add("dns.udp_fallback: requires route=connection and failure=direct")
		return
	}
	endpoint, ok := parseDNSUDPFallbackEndpoint(d.UDPFallback)
	if !ok {
		add("dns.udp_fallback: expected a literal unicast IP and port 1–65535 (bracket IPv6)")
		return
	}
	if dnsUDPFallbackTargetsListener(d.Listen, endpoint) ||
		c.OpenWrtScope != nil && dnsUDPFallbackTargetsListener(c.OpenWrtScope.DNSListen, endpoint) {
		add("dns.udp_fallback: must not target a configured DNS listener")
	}
}

// parseDNSUDPFallbackEndpoint requires a literal unicast destination without a zone or IPv4 mapping.
func parseDNSUDPFallbackEndpoint(raw string) (netip.AddrPort, bool) {
	endpoint, err := netip.ParseAddrPort(raw)
	ip := endpoint.Addr()
	return endpoint, err == nil && endpoint.Port() != 0 && ip.IsGlobalUnicast() && ip.Zone() == "" && !ip.Is4In6()
}

// dnsUDPFallbackTargetsListener compares literal socket addresses after normalizing the listener.
func dnsUDPFallbackTargetsListener(raw string, endpoint netip.AddrPort) bool {
	listen, _ := netip.ParseAddrPort(raw)
	return listen.Port() == endpoint.Port() && listen.Addr().Unmap().WithZone("") == endpoint.Addr()
}

// validateFeatures checks schema, DNS route safety, filter sources, and preset metadata.
func (c *Config) validateFeatures(add func(string, ...any)) {
	if c.SchemaVersion != 1 {
		add("schema_version: version 1 is supported, got %d", c.SchemaVersion)
	}
	d := c.DNS
	d.validateBypassSources(add)
	d.validateClientIPUpstream(add)
	d.validateRoute(add)
	c.validateDNSUDPFallback(add)
	d.validateRoutedUpstreams(add)
	d.validateBootstrap(add)
	c.validateDNSConnection(add)
	c.Filters.validateSources(add)
	c.Filters.validateExceptions(add)
	c.validatePresetMetadata(add)
}

// validateBypassSources accepts only literal addresses the IPv4 bypass can match.
func (d DNS) validateBypassSources(add func(string, ...any)) {
	for i, source := range d.BypassSources {
		ip, err := netip.ParseAddr(source)
		if err != nil || !ip.Is4() || !(ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast()) {
			add("dns.bypass_sources[%d]: expected a unicast IPv4 address", i)
		}
	}
}

// validateClientIPUpstream requires a single direct endpoint for client-address routing.
func (d DNS) validateClientIPUpstream(add func(string, ...any)) {
	if d.ClientIPUpstream == "" {
		return
	}
	if d.Route != "direct" || len(d.Upstreams) != 1 || d.Upstreams[0] != d.ClientIPUpstream {
		add("dns.client_ip_upstream: must match the sole upstream with route=direct")
	} else if !d.validClientIPUpstream() {
		add("dns.client_ip_upstream: requires an HTTPS URL with a unicast IP or bootstrap pin, a plain path, and no credentials, query, or fragment")
	}
}

// validateRoute keeps legacy fallback separate from explicit routing policies.
func (d DNS) validateRoute(add func(string, ...any)) {
	if !slices.Contains([]string{"", "direct", "connection"}, d.Route) {
		add("dns.route: expected direct or connection")
	}
	if !slices.Contains([]string{"", "strict", "direct"}, d.Failure) {
		add("dns.failure: expected strict or direct")
	}
	if d.Route != "" {
		return
	}
	if d.Connection != "" || d.Failure != "" {
		add("dns.route: select a route explicitly")
	}
	if d.Fallback != "" {
		if _, err := ParseDNSFallback(d.Fallback); err != nil {
			add("dns.fallback: %v", err)
		}
	}
}

// validateRoutedUpstreams requires explicit routes to resolve without system DNS.
func (d DNS) validateRoutedUpstreams(add func(string, ...any)) {
	if d.Route == "" {
		return
	}
	if len(d.Upstreams) == 0 {
		add("dns.upstreams: at least one server is required")
	}
	for _, raw := range d.Upstreams {
		u, err := ParseUpstream(raw)
		if err != nil {
			continue // Ordinary upstream validation reports malformed endpoints.
		}
		if d.Route == "connection" && u.Kind == UpstreamUDP {
			add("dns: routing through a connection requires DoH or DoT")
		}
		if _, err := netip.ParseAddr(u.Host); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(d.Bootstrap[u.Host]); err != nil {
			add("dns.bootstrap: IP required for %s", u.Host)
		}
	}
}

// validateBootstrap checks pinned addresses, including unused pins.
func (d DNS) validateBootstrap(add func(string, ...any)) {
	for host, ip := range d.Bootstrap {
		if _, err := netip.ParseAddr(ip); err != nil {
			add("dns.bootstrap[%s]: invalid IP", host)
		}
	}
}

// validateDNSConnection reports carrier, target, then strict failover errors.
func (c *Config) validateDNSConnection(add func(string, ...any)) {
	d := c.DNS
	if d.Route != "connection" {
		if d.Connection != "" {
			add("dns.connection: only allowed with route=connection")
		}
		return
	}

	chain := c.dnsChainIDs(d.Connection)
	for _, id := range chain {
		for _, cn := range c.Connections {
			if cn.ID == id && cn.Type == ConnSingBox {
				cn.validateDNSCarrier(c.LAN, add)
			}
		}
	}
	c.validateDNSTarget(d.Connection, add)
	if d.Failure != "direct" {
		for _, id := range chain {
			if id == TargetDirect {
				add("dns: strict forbids direct in the connection chain")
			}
		}
	}
}

// validateDNSCarrier rejects raw exits whose tunnel cannot be verified.
func (cn Connection) validateDNSCarrier(lan LAN, add func(string, ...any)) {
	if device := cn.RouterCarrierInterface(); device != "" {
		if device == lan.Interface || lan.IsWAN(device) || slices.Contains(lan.AdditionalInterfaces, device) {
			add("dns.connection: interface %q is configured as LAN or WAN", device)
		}
		return // The daemon verifies the device before admitting or dialing it.
	}
	// Routing containers may hide a direct exit under a non-reserved tag.
	typ, _ := cn.Outbound["type"].(string)
	if cn.Endpoint != nil {
		typ, _ = cn.Endpoint["type"].(string)
	}
	switch typ {
	case "wireguard", "socks", "http", "shadowsocks", "vmess", "vless", "trojan", "tuic", "hysteria", "hysteria2", "ssh", "naive", "anytls":
	default:
		add("dns.connection: raw type %q does not guarantee a tunnel", typ)
	}
}

// validateDNSTarget keeps subscription selection under the feed, not a member.
func (c *Config) validateDNSTarget(id string, add func(string, ...any)) {
	found := c.subscriptionTarget(id)
	for _, cn := range c.Connections {
		if cn.ID == id {
			found = true
			if cn.Subscription != "" {
				add("dns.connection: subscription member %q is managed by its feed; target the subscription instead", id)
			}
		}
	}
	if !found {
		add("dns.connection: unknown connection %q", id)
	}
}

// validateSources bounds the set of independently managed HTTPS downloads.
func (f Filters) validateSources(add func(string, ...any)) {
	if len(f.Sources) > 8 {
		add("filters: at most 8 sources")
	}
	seen := map[string]bool{}
	for _, s := range f.Sources {
		if s.ID == "" || seen[s.ID] {
			add("filters: empty or duplicate id %q", s.ID)
		}
		seen[s.ID] = true
		if !validHTTPSDownloadURL(s.URL) {
			add("filters[%s]: HTTPS URL without a password is required", s.ID)
		}
	}
}

// validHTTPSDownloadURL checks URL form without resolving or contacting the host.
func validHTTPSDownloadURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// validateExceptions restricts the exception list to dotted domain suffixes.
func (f Filters) validateExceptions(add func(string, ...any)) {
	for _, s := range f.Exceptions {
		e, err := ParseEntry(s)
		if err != nil || e.Kind != EntryDomain || !strings.Contains(e.Domain, ".") {
			add("filters.exceptions: domain required: %s", s)
		}
	}
}

// validatePresetMetadata checks the provenance and stored merge base for every group.
func (c *Config) validatePresetMetadata(add func(string, ...any)) {
	for _, g := range c.Groups {
		if p := g.Preset; p != nil {
			if p.ID == "" || p.Version == "" {
				add("preset: id/version required")
			}
			for _, s := range p.Base {
				if _, err := ParseEntry(s); err != nil {
					add("preset.base: %v", err)
				}
			}
		}
	}
}
