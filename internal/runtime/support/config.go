package support

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

type configFields = map[string]any

// Config exports an explicit policy projection for diagnostic archives.
// User-controlled strings can only leave this boundary as per-archive aliases or fixed enum values.
func Config(c *model.Config, alias Alias) map[string]any {
	if alias == nil {
		alias = NewArchiveAliases()
	}
	p := configProjection(alias)
	out := configFields{
		"restorable": false, "schema_version": c.SchemaVersion,
		"api": configFields{
			"listen_port":             listenPort(c.API.Listen),
			"tokenless_network_count": len(c.API.NoTokenFrom),
		},
		"lan": configFields{
			"interface": p("interface", c.LAN.Interface), "wan": p("interface", c.LAN.WAN),
			"additional_interfaces": projectList(c.LAN.AdditionalInterfaces, func(name string) string {
				return p("interface", name)
			}),
			"additional_wans": projectList(c.LAN.AdditionalWANs, func(name string) string {
				return p("interface", name)
			}),
			"confirmed_lan_count": len(c.LAN.ConfirmedLANs),
			"strict_ingress":      c.LAN.StrictIngress,
		},
		"dns": p.dns(c.DNS),
		"intercept": configFields{
			"mode":     configEnum(string(c.Intercept.Mode), string(model.InterceptRedirect), string(model.InterceptTProxy)),
			"tcp_port": c.Intercept.TCPPort, "udp_port": c.Intercept.UDPPort,
			"fwmark": c.Intercept.FWMark, "route_table": c.Intercept.RouteTable,
		},
		"interception_bypass": configFields{
			"rule_count": len(c.InterceptionBypass),
			"rules":      projectList(c.InterceptionBypass, p.interceptionBypass),
		},
		"failover": configFields{
			"interval": c.Failover.Interval, "down_after": c.Failover.DownAfter, "up_after": c.Failover.UpAfter,
		},
		"connections": projectList(c.Connections, p.connection),
		"groups": projectList(c.Groups, func(g model.Group) configFields {
			return p.group(c, g)
		}),
		"networks":             projectList(c.Networks, p.network),
		"clients":              projectList(c.Clients, p.client),
		"ndms_policy_selected": c.NDMSPolicy != "" || len(c.NDMSProfiles) != 0,
		"geoip":                configFields{"databases": projectList(c.GeoIP.Databases, p.geoDatabase)},
		"filters": configFields{
			"sources": projectList(c.Filters.Sources, p.filterSource), "exception_count": len(c.Filters.Exceptions),
		},
	}
	if len(c.NDMSProfiles) != 0 {
		out["ndms_profiles"] = projectList(c.NDMSProfiles, func(profile model.NDMSProfile) configFields {
			return configFields{"id": p("ndms-policy", profile.ID), "all_groups": profile.AllGroups}
		})
	}
	if len(c.NativeRuleSets) != 0 {
		out["native_rule_sets"] = projectList(c.NativeRuleSets, func(source model.NativeRuleSet) configFields {
			kind := "file"
			if source.URL != "" {
				kind = "https"
			}
			return configFields{"id": p("native-rule-set", source.ID), "kind": kind}
		})
	}
	return out
}

// configProjection shares the archive's alias namespaces across config sections.
type configProjection func(kind, value string) string

func projectList[T, U any](items []T, project func(T) U) []U {
	out := make([]U, 0, len(items))
	for _, item := range items {
		out = append(out, project(item))
	}
	return out
}

func configEnum(value string, allowed ...string) string {
	if recognized := known(value, allowed...); recognized != "" {
		return recognized
	}
	if value == "" && slices.Contains(allowed, "") {
		return ""
	}
	return "unknown"
}

func listenPort(value string) uint16 {
	address, _ := netip.ParseAddrPort(value)
	return address.Port()
}

func (p configProjection) target(value string) string {
	switch value {
	case "", model.TargetDirect, model.TargetBlock:
		return value
	default:
		return p("connection", value)
	}
}

// interceptionBypass summarizes configured rules without exporting selectors or labels.
func (p configProjection) interceptionBypass(r model.InterceptionBypass) configFields {
	protocols := []string{}
	for _, protocol := range r.Protocols {
		if protocol == "tcp" || protocol == "udp" {
			protocols = append(protocols, protocol)
		}
	}
	return configFields{"enabled": r.Enabled, "interface": p("interface", r.Interface), "protocols": protocols}
}

func (p configProjection) dns(d model.DNS) configFields {
	return configFields{
		"route": configEnum(d.Route, "", "direct", "connection"), "connection": p.target(d.Connection),
		"failure": configEnum(d.Failure, "", "direct", "strict"), "listen_port": listenPort(d.Listen),
		"block_encrypted": d.BlockEncrypted, "firefox_canary": d.FirefoxCanary,
		"system_fallback_configured": d.Fallback != "", "bootstrap_count": len(d.Bootstrap),
		"local_record_count":   len(d.Records),
		"client_ip_forwarding": d.ClientIPUpstream != "",
		"upstreams":            projectList(d.Upstreams, p.upstream),
	}
}

func (p configProjection) upstream(raw string) configFields {
	u, err := model.ParseUpstream(raw)
	if err != nil {
		return configFields{"transport": "unknown"}
	}
	return configFields{"transport": u.Kind, "address": p.address(u.Host), "port": u.Port}
}

func (p configProjection) address(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil {
		return p("ip", addr.Unmap().String())
	}
	return p("host", strings.ToLower(strings.TrimSuffix(host, ".")))
}

func (p configProjection) connection(c model.Connection) configFields {
	kind := configEnum(c.Type, model.ConnWireGuard, model.ConnAmneziaWG, model.ConnLink, model.ConnSingBox)
	return configFields{
		"id": p.target(c.ID), "type": kind, "fallback": p.target(c.Fallback), "disabled": c.Disabled,
		"protocol": connectionProtocol(c, kind),
	}
}

func connectionProtocol(c model.Connection, kind string) string {
	switch kind {
	case model.ConnWireGuard, model.ConnAmneziaWG:
		return kind
	case model.ConnLink:
		scheme, _, _ := strings.Cut(c.Link, "://")
		scheme = strings.ToLower(scheme)
		if scheme == "tt" {
			return "trusttunnel"
		}
		return configEnum(scheme, "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "anytls", "socks", "socks5")
	case model.ConnSingBox:
		object := c.Outbound
		if c.Endpoint != nil {
			object = c.Endpoint
		}
		value, _ := object["type"].(string)
		return configEnum(value, "wireguard", "socks", "http", "shadowsocks", "vmess", "vless", "trojan",
			"tuic", "hysteria", "hysteria2", "ssh", "naive", "anytls")
	default:
		return "unknown"
	}
}

func (p configProjection) group(c *model.Config, g model.Group) configFields {
	out := configFields{
		"id": p("group", g.Name), "target": p.target(g.Target),
		"disabled": g.Disabled, "except": g.Except,
		"entries":       projectList(g.Entries, p.entry),
		"country_count": len(g.Countries), "category_count": len(g.Categories),
		"disabled_entry_count":   len(g.DisabledEntries),
		"disabled_country_count": len(g.DisabledCountries), "disabled_category_count": len(g.DisabledCategories),
	}
	if g.FakeIP {
		out["fake_ip"] = true
	}
	if len(g.UDPPorts) != 0 {
		out["udp_port_selector_count"] = len(g.UDPPorts)
	}
	if len(g.NDMSProfiles) != 0 {
		out["ndms_profiles"] = projectList(g.NDMSProfiles, func(id string) string { return p("ndms-policy", id) })
	}
	if len(g.NativeRuleSets) != 0 {
		out["native_rule_sets"] = projectList(g.NativeRuleSets, func(id string) string { return p("native-rule-set", id) })
	}
	if g.Preset != nil {
		out["preset"] = configFields{"id": p("preset", g.Preset.ID), "auto_update": g.Preset.AutoUpdate}
	}
	if g.SubscriptionMember != "" {
		out["pinned"] = true
		out["pin_blocked"] = !g.Disabled && c.GroupTarget(&g) == model.TargetBlock
	}
	return out
}

func (p configProjection) entry(raw string) configFields {
	e, err := model.ParseEntry(raw)
	if err != nil {
		return configFields{"kind": "unknown"}
	}
	if e.Kind == model.EntryDomain {
		return configFields{"host": p("host", e.Domain)}
	}
	return p.prefix(e.Prefix)
}

func (p configProjection) prefix(prefix netip.Prefix) configFields {
	if !prefix.IsValid() {
		return configFields{"kind": "unknown"}
	}
	if prefix.IsSingleIP() {
		return configFields{"ip": p("ip", prefix.Addr().Unmap().String())}
	}
	return configFields{"prefix": p("prefix", prefix.Masked().String()), "bits": prefix.Bits(), "ipv6": prefix.Addr().Is6()}
}

func (p configProjection) network(n model.Network) configFields {
	prefix, _ := netip.ParsePrefix(n.CIDR)
	return configFields{
		"id": p("network", n.Name), "range": p.prefix(prefix),
		"mode": clientMode(n.Mode), "target": p.target(n.Target),
	}
}

func (p configProjection) client(c model.Client) configFields {
	ip := ""
	if addr, err := netip.ParseAddr(c.IP); err == nil {
		ip = p("ip", addr.Unmap().String())
	}
	return configFields{
		"id": p("client", strings.ToLower(c.MAC)), "static_ip": ip,
		"mode": clientMode(c.Mode), "target": p.target(c.Target),
	}
}

func clientMode(mode model.Mode) string {
	return configEnum(string(mode), string(model.ModeInherit), string(model.ModeSplit), string(model.ModeFull), string(model.ModeOff))
}

func (p configProjection) geoDatabase(d model.GeoIPDatabase) configFields {
	return configFields{
		"id": p("geo-database", d.ID), "enabled": d.Enabled,
		"builtin": d.IsBuiltin(), "category": d.IsCategory(), "local_file": d.File != "",
	}
}

func (p configProjection) filterSource(s model.FilterSource) configFields {
	return configFields{"id": p("filter", s.ID), "enabled": s.Enabled, "auto_update": s.AutoUpdate}
}
