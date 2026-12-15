package netfilter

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

	"github.com/ordo-systems/keen-proxy/internal/model"
)

// confirmableDefaultRoutes shortlists an exact, single route on a standalone
// bridge. Its family and route vetoes are still in place until authorization.
func confirmableDefaultRoutes(links []netlink.Link, routes []netlink.Route, direct, manual, firmware map[int]string) map[int]netlink.Route {
	candidates := make(map[int]netlink.Route)
	count := make(map[int]int)
	tables := make(map[int]int)
	for _, route := range routes {
		if !isDefaultRoute(route) {
			continue
		}
		if isIPv4Default(route) {
			tables[route.Table]++
		}
		if route.LinkIndex > 0 {
			count[route.LinkIndex]++
			if confirmableDefault(route) {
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
			if count[a.Index] != 1 || tables[route.Table] != 1 || link.Type() != "bridge" ||
				a.MasterIndex != 0 || a.ParentIndex != 0 || manual[a.Index] != "" || firmware[a.Index] != "" {
				delete(candidates, a.Index)
			}
		}
		if a.MasterIndex > 0 && direct[a.Index] != "" {
			delete(candidates, a.MasterIndex)
		}
	}
	return candidates
}

func confirmableDefault(route netlink.Route) bool {
	// Linux's reserved tables include the ordinary and fallback defaults.
	// Only a custom table's direct, nonselective IPv4 FIB entry is eligible.
	return route.Type == unix.RTN_UNICAST && isIPv4Default(route) && route.Scope == netlink.SCOPE_LINK &&
		route.Table > unix.RT_TABLE_UNSPEC && (route.Table < unix.RT_TABLE_COMPAT || route.Table > unix.RT_TABLE_LOCAL) &&
		route.ILinkIndex == 0 && route.Tos == 0 && route.Flags == 0 &&
		len(route.Gw) == 0 && len(route.MultiPath) == 0 &&
		route.Via == nil && route.Encap == nil && route.NewDst == nil && route.MPLSDst == nil
}

// LAN fingerprints deliberately omit transient flags and address lifetimes.
// The version separates this identity contract from future schema changes.
type lanLinkIdentity struct {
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
	identity, numbered := confirmationLinkIdentity(bridge, addrs, addrErr)
	if identity.Index == 0 || !numbered {
		return ""
	}
	members := make([]lanLinkIdentity, 0)
	memberIndexes := make(map[int]bool)
	for _, link := range links {
		if link.Attrs().MasterIndex == identity.Index {
			member, _ := confirmationLinkIdentity(link, addrs, addrErr)
			if member.Index == 0 || member.Index == identity.Index || memberIndexes[member.Index] {
				return ""
			}
			memberIndexes[member.Index] = true
			members = append(members, member)
		}
	}
	for _, link := range links {
		if memberIndexes[link.Attrs().MasterIndex] {
			return ""
		}
	}
	slices.SortFunc(members, func(a, b lanLinkIdentity) int { return a.Index - b.Index })
	payload, err := json.Marshal(struct {
		Version                          int
		Bridge                           lanLinkIdentity
		Members                          []lanLinkIdentity
		Table, Priority, Protocol, Scope int
		PreferredSource                  string
	}{1, identity, members, route.Table, route.Priority, int(route.Protocol), int(route.Scope), route.Src.String()})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func confirmationLinkIdentity(link netlink.Link, addrs map[int][]netlink.Addr, addrErr map[int]error) (lanLinkIdentity, bool) {
	a := link.Attrs()
	mac := a.HardwareAddr
	if a.Name == "" || a.Index <= 0 || a.Flags&net.FlagLoopback != 0 || addrErr[a.Index] != nil ||
		len(mac) != 6 || mac[0]&1 != 0 || !slices.ContainsFunc(mac, func(b byte) bool { return b != 0 }) {
		return lanLinkIdentity{}, false
	}
	id := lanLinkIdentity{Name: a.Name, Type: link.Type(), MAC: mac.String(), Index: a.Index,
		Master: a.MasterIndex, Parent: a.ParentIndex, AltNames: slices.Sorted(slices.Values(a.AltNames))}
	numbered := false
	for _, addr := range addrs[a.Index] {
		if addr.IPNet == nil || addr.Peer != nil {
			return lanLinkIdentity{}, false
		}
		ip, ok := netip.AddrFromSlice(addr.IP)
		ones, bits := addr.Mask.Size()
		if bits == 32 {
			ip = ip.Unmap()
		}
		if !ok || bits != ip.BitLen() {
			return lanLinkIdentity{}, false
		}
		id.Addresses = append(id.Addresses, fmt.Sprintf("%s@%d", netip.PrefixFrom(ip, ones), addr.Scope))
		numbered = numbered || (ip.Is4() && ip.IsGlobalUnicast())
	}
	slices.Sort(id.Addresses)
	return id, numbered
}
