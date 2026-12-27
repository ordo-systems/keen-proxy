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

// validateOpenWrtScope checks the dedicated inlet before its routing group.
func (c *Config) validateOpenWrtScope(add func(string, ...any)) {
	s := c.OpenWrtScope
	if s == nil {
		return
	}
	ingress := c.LAN.IngressInterfaces()
	c.validateOpenWrtInlet(s, ingress, add)
	listen, _ := netip.ParseAddrPort(s.DNSListen)
	if !listen.Addr().Is4() || !listen.Addr().IsGlobalUnicast() || listen.Port() == 0 {
		add("openwrt_scope.dns_listen: expected a nonzero unicast IPv4 address and port on the ingress")
	}
	c.validateOpenWrtPorts(s.TCPPort, listen.Port(), add)
	if !validOpenWrtResolver(s.DNSUpstream) {
		add("openwrt_scope.dns_upstream: expected udp:// with a private IPv4 resolver address")
	}
	c.validateOpenWrtGroup(s.Group, listen.Addr(), ingress, add)
}

// validateOpenWrtInlet checks the platform and packet-marking prerequisites.
func (c *Config) validateOpenWrtInlet(s *OpenWrtScope, ingress []string, add func(string, ...any)) {
	if c.Intercept.Mode != InterceptTProxy {
		add("openwrt_scope: requires tproxy interception")
	}
	if c.Intercept.usesTCPRedirectPort(53) {
		add("intercept.tcp_port: choose a TCP redirect range that excludes port 53 while openwrt_scope is enabled")
	}
	if c.NDMSPolicy != "" || len(c.NDMSProfiles) != 0 || c.DNS.NDMSRecords {
		add("openwrt_scope: cannot be combined with Keenetic NDMS policies, profiles, or DNS records")
	}
	if !slices.Contains(ingress, s.Ingress) || !c.LAN.validOpenWrtInterface(s.Ingress) {
		add("openwrt_scope.ingress: expected a configured client interface other than loopback or WAN")
	}
	if uint16(s.ReplyMark) == 0 || s.ReplyMark&c.Intercept.FWMark == c.Intercept.FWMark {
		add("openwrt_scope.reply_mark: expected nonzero low 16 bits for the conntrack zone and a mark outside the TPROXY route")
	}
}

// validOpenWrtInterface excludes loopback and WAN from both sides of the route.
func (l LAN) validOpenWrtInterface(name string) bool {
	return validIngressName(name) && name != "lo" && !l.IsWAN(name)
}

// validateOpenWrtPorts reserves port 53 and checks both scoped listener ports.
func (c *Config) validateOpenWrtPorts(tcp, dns uint16, add func(string, ...any)) {
	if dns == 53 {
		add("openwrt_scope.dns_listen: port 53 is reserved for intercepted DNS")
	}
	switch tcp {
	case 53:
		add("openwrt_scope.tcp_port: port 53 is reserved for intercepted DNS")
	case 0, dns:
		add("openwrt_scope.tcp_port: expected a nonzero port distinct from scoped DNS")
	}
	legacy, _ := netip.ParseAddrPort(c.DNS.Listen)
	api, _ := netip.ParseAddrPort(c.API.Listen)
	used := []uint16{c.Intercept.UDPPort, legacy.Port(), api.Port()}
	for _, port := range []uint16{tcp, dns} {
		if port != 0 && (c.Intercept.usesTCPRedirectPort(port) || slices.Contains(used, port)) {
			add("openwrt_scope: listener port %d is already used", port)
		}
	}
}

// validOpenWrtResolver accepts a private UDP resolver with an optional port.
func validOpenWrtResolver(raw string) bool {
	upstream, ok := strings.CutPrefix(raw, "udp://")
	if !ok {
		return false
	}
	ip, addrErr := netip.ParseAddr(upstream)
	if addrErr != nil {
		ap, _ := netip.ParseAddrPort(upstream)
		if ap.Port() == 0 {
			return false
		}
		ip = ap.Addr()
	}
	return ip.Is4() && ip.IsPrivate()
}

// validateOpenWrtGroup reserves exactly one ordinary group for the dedicated inlet.
func (c *Config) validateOpenWrtGroup(name string, listen netip.Addr, ingress []string, add func(string, ...any)) {
	matches := func(g Group) bool { return g.Name == name }
	i := slices.IndexFunc(c.Groups, matches)
	if name != "" && i >= 0 && !slices.ContainsFunc(c.Groups[i+1:], matches) {
		g := c.Groups[i]
		if !g.Disabled && !g.IsGeo() && g.Target != TargetBlock {
			g.validateOpenWrtEntries(listen, add)
			c.validateOpenWrtTarget(g.Target, ingress, add)
			return
		}
	}
	add("openwrt_scope.group: expected one enabled domain and private-prefix routing group by name")
}

// validateOpenWrtEntries requires active selectors and excludes listener overlap.
func (g Group) validateOpenWrtEntries(listen netip.Addr, add func(string, ...any)) {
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
			if e.Prefix.Contains(listen) {
				add("openwrt_scope.group: destination %s overlaps the scoped DNS listener address", e.Prefix)
			}
		default:
			add("openwrt_scope.group: destination prefixes must be wholly within a private IPv4 range")
		}
	}
	if !hasDomain || !hasPrefix {
		add("openwrt_scope.group: requires an active domain and private IPv4 prefix")
	}
}

// validateOpenWrtTarget requires a standalone Direct outbound on a separate interface.
func (c *Config) validateOpenWrtTarget(target string, ingress []string, add func(string, ...any)) {
	for _, cn := range c.Connections {
		kind, _ := cn.Outbound["type"].(string)
		device, _ := cn.Outbound["bind_interface"].(string)
		if cn.ID == target && cn.Type == ConnSingBox && !cn.Disabled && cn.Subscription == "" && cn.Fallback == "" &&
			kind == "direct" && len(cn.Outbound) == 2 && c.LAN.validOpenWrtInterface(device) && !slices.Contains(ingress, device) {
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
