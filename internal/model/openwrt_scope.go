package model

import (
	"net/netip"
	"slices"
	"strings"
)

// OpenWrtScope opts into a dedicated IPv4 DNS and TCP inlet for one group.
// OpenWrt owns the marked reply routes and the firewall's input policy.
type OpenWrtScope struct {
	Ingress     string `yaml:"ingress" json:"ingress"`
	Group       string `yaml:"group" json:"group"`
	DNSListen   string `yaml:"dns_listen" json:"dns_listen"`
	DNSUpstream string `yaml:"dns_upstream" json:"dns_upstream"`
	TCPPort     uint16 `yaml:"tcp_port" json:"tcp_port"`
	ReplyMark   uint32 `yaml:"reply_mark" json:"reply_mark"`
}

// OpenWrtGroup returns the group reserved for the dedicated inlet.
func (c *Config) OpenWrtGroup() *Group {
	if c.OpenWrtScope != nil {
		for i := range c.Groups {
			if c.Groups[i].Name == c.OpenWrtScope.Group {
				return &c.Groups[i]
			}
		}
	}
	return nil
}

func (c *Config) validateOpenWrtScope(add func(string, ...any)) {
	s := c.OpenWrtScope
	if s == nil {
		return
	}
	if c.Intercept.Mode != InterceptTProxy {
		add("openwrt_scope: requires tproxy interception")
	}
	if c.Intercept.usesTCPRedirectPort(53) {
		add("intercept.tcp_port: choose a TCP redirect range that excludes port 53 while openwrt_scope is enabled")
	}
	if c.NDMSPolicy != "" || len(c.NDMSProfiles) != 0 {
		add("openwrt_scope: cannot be combined with Keenetic NDMS policies or profiles")
	}
	ingress := c.LAN.IngressInterfaces()
	if !slices.Contains(ingress, s.Ingress) || !validIngressName(s.Ingress) || s.Ingress == "lo" || c.LAN.IsWAN(s.Ingress) {
		add("openwrt_scope.ingress: expected a configured client interface other than loopback or WAN")
	}
	if uint16(s.ReplyMark) == 0 || s.ReplyMark&c.Intercept.FWMark == c.Intercept.FWMark {
		add("openwrt_scope.reply_mark: expected nonzero low 16 bits for the conntrack zone and a mark outside the TPROXY route")
	}
	listen, err := netip.ParseAddrPort(s.DNSListen)
	if err != nil || !listen.Addr().Is4() || !listen.Addr().IsGlobalUnicast() || listen.Addr().IsLoopback() || listen.Port() == 0 {
		add("openwrt_scope.dns_listen: expected a nonzero unicast IPv4 address and port on the ingress")
	}
	if listen.Port() == 53 {
		add("openwrt_scope.dns_listen: port 53 is reserved for intercepted DNS")
	}
	legacy, _ := netip.ParseAddrPort(c.DNS.Listen)
	api, _ := netip.ParseAddrPort(c.API.Listen)
	if s.TCPPort == 53 {
		add("openwrt_scope.tcp_port: port 53 is reserved for intercepted DNS")
	} else if s.TCPPort == 0 || s.TCPPort == listen.Port() {
		add("openwrt_scope.tcp_port: expected a nonzero port distinct from scoped DNS")
	}
	for _, port := range []uint16{s.TCPPort, listen.Port()} {
		if port != 0 && (c.Intercept.usesTCPRedirectPort(port) || port == c.Intercept.UDPPort ||
			port == legacy.Port() || port == api.Port()) {
			add("openwrt_scope: listener port %d is already used", port)
		}
	}
	upstream, hasScheme := strings.CutPrefix(s.DNSUpstream, "udp://")
	ip, addrErr := netip.ParseAddr(upstream)
	if addrErr != nil {
		ap, err := netip.ParseAddrPort(upstream)
		if err == nil && ap.Port() != 0 {
			ip = ap.Addr()
		}
	}
	if !hasScheme || !ip.Is4() || !ip.IsPrivate() {
		add("openwrt_scope.dns_upstream: expected udp:// with a private IPv4 resolver address")
	}
	matches := 0
	for _, g := range c.Groups {
		if g.Name == s.Group {
			matches++
		}
	}
	g := c.OpenWrtGroup()
	if s.Group == "" || matches != 1 || g == nil || g.Disabled || g.IsGeo() || g.Target == TargetBlock {
		add("openwrt_scope.group: expected one enabled domain and private-prefix routing group by name")
		return
	}
	hasDomain, hasPrefix := false, false
	for v := range g.ActiveEntries() {
		e, err := ParseEntry(v)
		if err != nil {
			continue // normal group validation reports malformed entries
		}
		switch {
		case e.Kind == EntryDomain:
			hasDomain = true
		case privateIPv4ScopePrefix(e.Prefix):
			hasPrefix = true
			if e.Prefix.Contains(listen.Addr()) {
				add("openwrt_scope.group: destination %s overlaps the scoped DNS listener address", e.Prefix)
			}
		default:
			add("openwrt_scope.group: destination prefixes must be wholly within a private IPv4 range")
		}
	}
	if !hasDomain || !hasPrefix {
		add("openwrt_scope.group: requires an active domain and private IPv4 prefix")
	}
	for _, cn := range c.Connections {
		if cn.ID != g.Target {
			continue
		}
		kind, _ := cn.Outbound["type"].(string)
		device, _ := cn.Outbound["bind_interface"].(string)
		if cn.Type == ConnSingBox && !cn.Disabled && cn.Subscription == "" && cn.Fallback == "" && kind == "direct" &&
			len(cn.Outbound) == 2 && validIngressName(device) && device != "lo" &&
			!c.LAN.IsWAN(device) && !slices.Contains(ingress, device) {
			return
		}
	}
	add("openwrt_scope.group: target must be an enabled standalone direct outbound bound to a separate tunnel interface, without fallback")
}

func privateIPv4ScopePrefix(p netip.Prefix) bool {
	if !p.Addr().Is4() {
		return false
	}
	for _, n := range [...]netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10}), 8), netip.PrefixFrom(netip.AddrFrom4([4]byte{172, 16}), 12), netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168}), 16)} {
		if p.Bits() >= n.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
