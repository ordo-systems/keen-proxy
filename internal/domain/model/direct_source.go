package model

import "net/netip"

// DirectSource is the effective Direct socket binding. An empty field uses system source selection.
type DirectSource struct {
	IPv4 string
	IPv6 string
}

// DirectSource resolves the network's configured source addresses.
func (n Network) DirectSource() DirectSource {
	return DirectSource{
		IPv4: resolveDirectSource(n.DirectSourceIPv4, ""),
		IPv6: resolveDirectSource(n.DirectSourceIPv6, ""),
	}
}

// DirectSource resolves client overrides independently for each family.
func (c Client) DirectSource(network Network) DirectSource {
	return DirectSource{
		IPv4: resolveDirectSource(c.DirectSourceIPv4, network.DirectSourceIPv4),
		IPv6: resolveDirectSource(c.DirectSourceIPv6, network.DirectSourceIPv6),
	}
}

// pinnedDirectSourcesConflict uses the same first matching network as routing.
// The engine cannot distinguish pinned clients that match the same source IP.
func (c *Config) pinnedDirectSourcesConflict(ip netip.Addr, a, b Client) bool {
	var network Network
	for _, n := range c.Networks {
		if prefix, err := netip.ParsePrefix(n.CIDR); err == nil && prefix.Contains(ip) {
			network = n
			break
		}
	}
	return a.DirectSource(network) != b.DirectSource(network)
}

func resolveDirectSource(value, inherited string) string {
	if value == "" {
		value = inherited
	}
	if value == "" || value == "system" {
		return ""
	}
	// Callers validate first; canonical spelling lets them deduplicate equivalent addresses.
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.String()
	}
	return value
}

// IsDirectSourceAddress reports whether an address is usable as an unscoped unicast source.
// Runtime validation separately checks that the address belongs to the router.
func IsDirectSourceAddress(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && ip.Zone() == ""
}

func validateDirectSources(where, ipv4, ipv6 string, add func(string, ...any)) {
	for i, value := range [2]string{ipv4, ipv6} {
		if value == "" || value == "system" {
			continue
		}
		ip, err := netip.ParseAddr(value)
		if err != nil || !IsDirectSourceAddress(ip) || ip.Is4() != (i == 0) {
			family := [...]int{4, 6}[i]
			add("%s.direct_source_ipv%d: expected a global unicast IPv%d address or system", where, family, family)
		}
	}
}
