package topology

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// confirmableDefaultRoutes shortlists an exact, single route on a standalone
// bridge. Its family and route vetoes are still in place until authorization.
func confirmableDefaultRoutes(links []netlink.Link, routes []netlink.Route, direct, manual, firmware map[int]string) map[int]netlink.Route {
	candidates := make(map[int]netlink.Route)
	count := make(map[int]int)
	tables := make(map[int]int)
	for _, route := range routes {
		if !IsDefaultRoute(route) || terminalDefault(route) {
			continue
		}
		if route.LinkIndex > 0 {
			count[route.LinkIndex]++
		}
		if IsIPv4Default(route) {
			tables[route.Table]++
			if route.Scope == netlink.SCOPE_LINK && directCustomDefault(route) {
				candidates[route.LinkIndex] = route
			}
		}
		for _, hop := range route.MultiPath {
			if hop != nil && hop.LinkIndex > 0 {
				count[hop.LinkIndex]++
			}
		}
	}
	for _, link := range links {
		a := link.Attrs()
		if route, ok := candidates[a.Index]; ok {
			if count[a.Index] != 1 || tables[route.Table] != 1 || !standaloneBridge(link) ||
				manual[a.Index] != "" || firmware[a.Index] != "" {
				delete(candidates, a.Index)
			}
		}
		if a.MasterIndex > 0 && direct[a.Index] != "" {
			delete(candidates, a.MasterIndex)
		}
	}
	return candidates
}

func directCustomDefault(route netlink.Route) bool {
	// Linux's reserved tables include the ordinary and fallback defaults.
	return route.Type == unix.RTN_UNICAST && route.LinkIndex > 0 &&
		route.Table > unix.RT_TABLE_UNSPEC && (route.Table < unix.RT_TABLE_COMPAT || route.Table > unix.RT_TABLE_LOCAL) &&
		route.ILinkIndex == 0 && route.Tos == 0 && route.Flags == 0 &&
		len(route.Gw) == 0 && len(route.MultiPath) == 0 &&
		route.Via == nil && route.Encap == nil && route.NewDst == nil && route.MPLSDst == nil
}

// These routes terminate a lookup without a forwarding path. Other route
// types are not evidence that a table's default is exclusively on-link.
func terminalDefault(route netlink.Route) bool {
	switch route.Type {
	case unix.RTN_UNREACHABLE, unix.RTN_BLACKHOLE, unix.RTN_PROHIBIT:
		return true
	default:
		return false
	}
}

func standaloneBridge(link netlink.Link) bool {
	return link.Type() == "bridge" && link.Attrs().MasterIndex == 0 && link.Attrs().ParentIndex == 0
}

// legacyOnLinkDefaults permits extra direct custom defaults on the same
// bridge only alongside its original IPv4 on-link shape. No other default
// may compete in a selected family's table or reach the bridge's ports.
func legacyOnLinkDefaults(links []netlink.Link, routes []netlink.Route, bridge int, direct map[int]string) bool {
	for _, link := range links {
		a := link.Attrs()
		if a.MasterIndex == bridge && direct[a.Index] != "" {
			return false
		}
	}
	type table struct {
		id   int
		ipv4 bool
	}
	count := make(map[table]int)
	var onLink []table
	hasIPv4 := false
	for _, route := range routes {
		if !IsDefaultRoute(route) || terminalDefault(route) {
			continue
		}
		key := table{route.Table, IsIPv4Default(route)}
		count[key]++
		if route.LinkIndex != bridge {
			if route.ILinkIndex == bridge || slices.ContainsFunc(route.MultiPath, func(hop *netlink.NexthopInfo) bool {
				return hop != nil && hop.LinkIndex == bridge
			}) {
				return false
			}
			continue
		}
		if !directCustomDefault(route) ||
			(route.Scope != netlink.SCOPE_LINK && (key.ipv4 || route.Scope != netlink.SCOPE_UNIVERSE)) {
			return false
		}
		onLink = append(onLink, key)
		hasIPv4 = hasIPv4 || key.ipv4
	}
	return hasIPv4 && !slices.ContainsFunc(onLink, func(key table) bool { return count[key] != 1 })
}

// LinkIdentity captures the durable link attributes hashed into a LAN
// confirmation fingerprint. It deliberately omits transient flags and address
// lifetimes; the payload version separates this identity contract from future
// schema changes.
type LinkIdentity struct {
	Name, Type, MAC       string
	Index, Parent, Master int
	AltNames, Addresses   []string
}

func lanConfirmationCandidates(links []netlink.Link, addrs map[int][]netlink.Addr, addrErr map[int]error,
	routes map[int]netlink.Route, lan model.LAN, scope *model.OpenWrtScope) map[string]string {
	if len(routes) == 0 {
		return nil
	}
	var out map[string]string
	names := lan.IngressInterfaces()
	for _, link := range links {
		a := link.Attrs()
		route, ok := routes[a.Index]
		if !ok || !slices.Contains(names, a.Name) || (scope != nil && a.Name == scope.Ingress) {
			continue
		}
		if fingerprint := lanConfirmationFingerprint(links, link, route, addrs, addrErr); fingerprint != "" {
			if out == nil {
				out = make(map[string]string)
			}
			out[a.Name] = fingerprint
		}
	}
	return out
}

// lanConfirmationFingerprint returns nothing if the bridge or any of its
// members cannot be identified, or the topology is more complex than one tier
// of ports. A token never follows an interface merely because its name did.
func lanConfirmationFingerprint(links []netlink.Link, bridge netlink.Link, route netlink.Route,
	addrs map[int][]netlink.Addr, addrErr map[int]error) string {
	identity, members, ok := knownBridgeIdentity(links, bridge, addrs, addrErr)
	if !ok {
		return ""
	}
	slices.SortFunc(members, func(a, b LinkIdentity) int { return a.Index - b.Index })
	payload, err := json.Marshal(struct {
		Version                          int
		Bridge                           LinkIdentity
		Members                          []LinkIdentity
		Table, Priority, Protocol, Scope int
		PreferredSource                  string
	}{1, identity, members, route.Table, route.Priority, int(route.Protocol), int(route.Scope), route.Src.String()})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// knownBridgeIdentity shares the bridge/address safety prerequisites without
// coupling the legacy route decision to an expert confirmation token.
func knownBridgeIdentity(links []netlink.Link, bridge netlink.Link,
	addrs map[int][]netlink.Addr, addrErr map[int]error) (LinkIdentity, []LinkIdentity, bool) {
	identity, numbered := ConfirmationLinkIdentity(bridge, addrs, addrErr)
	if identity.Index == 0 || !numbered {
		return LinkIdentity{}, nil, false
	}
	members := make([]LinkIdentity, 0)
	memberIndexes := make(map[int]bool)
	for _, link := range links {
		if link.Attrs().MasterIndex == identity.Index {
			member, _ := ConfirmationLinkIdentity(link, addrs, addrErr)
			if member.Index == 0 || member.Index == identity.Index || memberIndexes[member.Index] {
				return LinkIdentity{}, nil, false
			}
			memberIndexes[member.Index] = true
			members = append(members, member)
		}
	}
	for _, link := range links {
		if memberIndexes[link.Attrs().MasterIndex] {
			return LinkIdentity{}, nil, false
		}
	}
	return identity, members, true
}

// ConfirmationLinkIdentity extracts the normalized identity for one link and
// reports whether it carries a global unicast IPv4 address.
func ConfirmationLinkIdentity(link netlink.Link, addrs map[int][]netlink.Addr, addrErr map[int]error) (LinkIdentity, bool) {
	a := link.Attrs()
	mac := a.HardwareAddr
	if a.Name == "" || a.Index <= 0 || a.Flags&net.FlagLoopback != 0 || addrErr[a.Index] != nil ||
		len(mac) != 6 || mac[0]&1 != 0 || !slices.ContainsFunc(mac, func(b byte) bool { return b != 0 }) {
		return LinkIdentity{}, false
	}
	id := LinkIdentity{Name: a.Name, Type: link.Type(), MAC: mac.String(), Index: a.Index,
		Master: a.MasterIndex, Parent: a.ParentIndex, AltNames: slices.Sorted(slices.Values(a.AltNames))}
	numbered := false
	for _, addr := range addrs[a.Index] {
		if addr.IPNet == nil || addr.Peer != nil {
			return LinkIdentity{}, false
		}
		ip, ok := netip.AddrFromSlice(addr.IP)
		ones, bits := addr.Mask.Size()
		if bits == 32 {
			ip = ip.Unmap()
		}
		if !ok || bits != ip.BitLen() {
			return LinkIdentity{}, false
		}
		id.Addresses = append(id.Addresses, fmt.Sprintf("%s@%d", netip.PrefixFrom(ip, ones), addr.Scope))
		numbered = numbered || (ip.Is4() && ip.IsGlobalUnicast())
	}
	slices.Sort(id.Addresses)
	return id, numbered
}
