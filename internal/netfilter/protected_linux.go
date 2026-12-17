package netfilter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"go4.org/netipx"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/wanroles"
)

// ReadTopology resolves eligible ingress against a fresh link and route view.
// Policy defaults protect ingress but do not grant destination exceptions.
func ReadTopology(lan model.LAN) (Topology, error) {
	return readTopology(lan, nil, false, true, "")
}

// ReadScopedTopology verifies the dedicated DNS address on the eligible ingress,
// even on installations with only one configured LAN interface.
func ReadScopedTopology(lan model.LAN, scope *model.OpenWrtScope) (Topology, error) {
	return readTopology(lan, scope, false, false, "")
}

func readScopedConfigTopology(cfg *model.Config) (Topology, error) {
	return readTopology(cfg.LAN, cfg.OpenWrtScope, false, false, scopedDirectCarrier(cfg))
}

func readFakeIPTopology(lan model.LAN) (Topology, error) {
	return readTopology(lan, nil, true, true, "")
}

func readNativeTopology(lan model.LAN) (Topology, error) {
	return readTopology(lan, nil, false, false, "")
}

func readTopology(lan model.LAN, scope *model.OpenWrtScope, trackPrimary, legacy bool, scopeCarrier string) (Topology, error) {
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return Topology{}, err
	}
	defer h.Close()
	if err := h.SetSocketTimeout(time.Second); err != nil {
		return Topology{}, err
	}
	links, err := h.LinkList()
	if err != nil {
		return Topology{}, err
	}
	names := lan.IngressInterfaces()
	interfaces := make([]net.Interface, 0, len(links))
	addrs := make(map[int][]netlink.Addr, len(names))
	for _, link := range links {
		a := link.Attrs()
		interfaces = append(interfaces, net.Interface{Index: a.Index, Name: a.Name, Flags: a.Flags, HardwareAddr: a.HardwareAddr, MTU: a.MTU})
	}
	addresses, err := h.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return Topology{}, err
	}
	for _, addr := range addresses {
		addrs[addr.LinkIndex] = append(addrs[addr.LinkIndex], addr)
	}
	roles := wanroles.Read(context.Background(), interfaces)
	singleIngress := scope == nil && len(lan.AdditionalInterfaces) == 0
	routes, err := readTopologyRoutes(h.RouteListFilteredIter, singleIngress)
	if err != nil {
		return Topology{}, err
	}
	return topologyFromSnapshot(links, routes, addrs, nil, roles, lan, scope, trackPrimary, legacy, scopeCarrier)
}

// Keep IPv4 destination routes, but include unicast defaults in both families
// as ingress exclusion signals. An unsupported IPv6 family has no such routes.
func readTopologyRoutes(list func(int, *netlink.Route, uint64, func(netlink.Route) bool) error, singleIngress bool) ([]netlink.Route, error) {
	filter := netlink.Route{Table: unix.RT_TABLE_UNSPEC}
	var routes []netlink.Route
	err := list(netlink.FAMILY_V4, &filter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if route.Table == unix.RT_TABLE_LOCAL || !singleIngress && route.Table == unix.RT_TABLE_MAIN || isDefaultRoute(route) {
			routes = append(routes, route)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	err = list(netlink.FAMILY_V6, &filter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if isDefaultRoute(route) {
			route.Family = netlink.FAMILY_V6
			routes = append(routes, route)
		}
		return true
	})
	if err != nil && !errors.Is(err, unix.EAFNOSUPPORT) && !errors.Is(err, unix.EPROTONOSUPPORT) && !errors.Is(err, unix.EOPNOTSUPP) {
		return nil, fmt.Errorf("read IPv6 default routes: %w", err)
	}
	return routes, nil
}

func topologyFromSnapshot(links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, addrErr map[int]error, roles wanroles.View, lan model.LAN, scope *model.OpenWrtScope, trackPrimary, legacy bool, scopeCarrier string) (Topology, error) {
	manual := manualUplinks(links, lan)
	carrierReason := manualCarrierConflict(links, manual, scopeCarrier)
	protectLinkFamilies(links, manual)
	singleIngress := scope == nil && len(lan.AdditionalInterfaces) == 0
	var prefixes []netip.Prefix
	var err error
	if singleIngress {
		// Single LANs protect only router-owned hosts for native DNAT, not
		// adjacent destinations or the entire LAN subnet.
		prefixes, err = localHostPrefixes(routes)
	} else {
		// Firmware role evidence can veto ingress, not remove destination
		// exclusions for connected LANs.
		prefixes, err = protectedPrefixes(links, routes, lan, manual)
	}
	if err != nil {
		return Topology{}, err
	}
	var legacyBridge netlink.Link
	legacyIndex := 0
	if legacy && singleIngress && !lan.StrictIngress && len(lan.ConfirmedLANs) == 0 && len(lan.AdditionalWANs) == 0 {
		for _, link := range links {
			if link.Attrs().Name == lan.Interface && standaloneBridge(link) {
				legacyBridge, legacyIndex = link, link.Attrs().Index
				break
			}
		}
	}
	protected, confirmable, legacyOnLink := ingressProtection(links, routes, manual, roles.Protected, legacyIndex)
	candidates := lanConfirmationCandidates(links, addrs, addrErr, confirmable, lan, scope)
	for name, fingerprint := range candidates {
		if lan.ConfirmedLANs[name] == fingerprint {
			delete(protected, name)
		} else if lan.ConfirmedLANs[name] != "" {
			protected[name] += "; LAN confirmation no longer matches this topology"
		}
	}
	if legacyOnLink {
		if _, _, known := knownBridgeIdentity(links, legacyBridge, addrs, addrErr); known {
			// Only the bridge loses its route veto; the default protection
			// already propagated to its ports remains in force.
			delete(protected, lan.Interface)
		} else {
			legacyOnLink = false
		}
	}
	ingress := ingressSelection(links, addrs, addrErr, lan, protected, legacy && singleIngress)
	if legacyOnLink && slices.Contains(ingress.Interfaces, lan.Interface) {
		ingress.LegacyInterface = lan.Interface
	}
	topology := Topology{
		ProtectedPrefixes:         prefixes,
		ProtectedInterfaces:       protected,
		LANConfirmationCandidates: candidates,
		Ingress:                   ingress,
	}
	if trackPrimary && slices.Contains(ingress.Interfaces, lan.Interface) {
		for _, link := range links {
			if a := link.Attrs(); a.Name == lan.Interface {
				topology.PrimaryIfIndex = a.Index
				break
			}
		}
	}
	setScopedTopology(&topology, links, addrs, scope, carrierReason)
	return topology, nil
}

// Scope availability is separate from ordinary ingress and reports a carrier
// conflict before checking the scope's own interface and address.
func setScopedTopology(topology *Topology, links []netlink.Link, addrs map[int][]netlink.Addr, scope *model.OpenWrtScope, carrierReason string) {
	if carrierReason != "" {
		topology.ScopeCarrierConflict = true
		topology.ScopeUnavailable = carrierReason
		return
	}
	if scope == nil || !slices.Contains(topology.Ingress.Interfaces, scope.Ingress) {
		return
	}
	listen, _ := netip.ParseAddrPort(scope.DNSListen)
	for _, link := range links {
		attr := link.Attrs()
		if attr.Name != scope.Ingress {
			continue
		}
		for _, addr := range addrs[attr.Index] {
			if ip, ok := netip.AddrFromSlice(addr.IP); ok && ip.Unmap() == listen.Addr() {
				topology.ScopeIfIndex = attr.Index
				return
			}
		}
		break
	}
	topology.ScopeUnavailable = fmt.Sprintf("scoped DNS listen address %s is not assigned to ingress %q", listen.Addr(), scope.Ingress)
}

func localHostPrefixes(routes []netlink.Route) ([]netip.Prefix, error) {
	var local netipx.IPSetBuilder
	for _, route := range routes {
		if p := ipv4RoutePrefix(route); route.Table == unix.RT_TABLE_LOCAL && route.Type == unix.RTN_LOCAL && p.Bits() == 32 {
			local.AddPrefix(p)
		}
	}
	set, err := local.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

func isDefaultRoute(route netlink.Route) bool {
	if route.Dst == nil {
		return true
	}
	ones, bits := route.Dst.Mask.Size()
	return ones == 0 && (bits == 32 || bits == 128)
}

func isIPv4Default(route netlink.Route) bool {
	if route.Family == netlink.FAMILY_V6 {
		return false
	}
	if route.Dst == nil {
		return true
	}
	ones, bits := route.Dst.Mask.Size()
	return ones == 0 && bits == 32
}

// defaultEgress records a representative routing table for each default-route
// egress. Prefer main, then the lowest table number, for stable diagnostics.
// Destination protection keeps its historical IPv4, TOS=0 view.
func defaultEgress(routes []netlink.Route, forIngress bool) (map[int]int, error) {
	egress := make(map[int]int)
	var incomplete int
	bad := false
	for _, route := range routes {
		if route.Type != unix.RTN_UNICAST || !isDefaultRoute(route) ||
			(!forIngress && (route.Tos != 0 || !isIPv4Default(route))) {
			continue
		}
		add := func(index int) {
			if table, ok := egress[index]; !ok || route.Table == unix.RT_TABLE_MAIN || table != unix.RT_TABLE_MAIN && route.Table < table {
				egress[index] = route.Table
			}
		}
		identified := len(route.MultiPath) > 0
		if route.LinkIndex > 0 {
			add(route.LinkIndex)
			identified = true
		}
		for _, hop := range route.MultiPath {
			if hop == nil || hop.LinkIndex <= 0 {
				identified = false
				continue
			}
			add(hop.LinkIndex)
		}
		if !identified && (!bad || route.Table < incomplete) {
			bad, incomplete = true, route.Table
		}
	}
	if bad {
		return egress, fmt.Errorf("incomplete default route egress in table %d", incomplete)
	}
	return egress, nil
}

// manualUplinks matches literal Linux names and kernel alternative names,
// never mutable interface descriptions. All matches of a collision are kept.
func manualUplinks(links []netlink.Link, lan model.LAN) map[int]string {
	manual := make(map[int]string)
	for _, name := range lan.WANInterfaces() {
		var matches []int
		for _, link := range links {
			a := link.Attrs()
			if linkHasName(a, name) {
				matches = append(matches, a.Index)
			}
		}
		reason := "configured WAN interface"
		if len(matches) > 1 {
			reason = fmt.Sprintf("ambiguous configured WAN identity %q", name)
		}
		for _, index := range matches {
			manual[index] = reason
		}
	}
	return manual
}

func linkHasName(link *netlink.LinkAttrs, name string) bool {
	return name == link.Name || slices.Contains(link.AltNames, name)
}

// Only an explicit WAN match on this very link disqualifies a scope carrier.
// Port/master propagation, default routes and firmware role hints are not
// direct manual exclusions of the carrier.
func manualCarrierConflict(links []netlink.Link, manual map[int]string, carrier string) string {
	if carrier == "" || len(manual) == 0 {
		return ""
	}
	for _, link := range links {
		a := link.Attrs()
		if manual[a.Index] != "" && linkHasName(a, carrier) {
			return fmt.Sprintf("scoped direct carrier %q uses explicitly configured WAN link %q", carrier, a.Name)
		}
	}
	return ""
}

// protectLinkFamilies follows master/port edges in both directions. A port,
// its master, and sibling ports can all carry the same provider traffic.
// VLAN parent links are deliberately not master edges: a trunk can have LAN
// and WAN VLANs with distinct ingress identities.
func protectLinkFamilies(links []netlink.Link, protected map[int]string) {
	if len(protected) == 0 {
		return
	}
	neighbors := make(map[int][]int)
	names := make(map[int]string, len(links))
	for _, link := range links {
		a := link.Attrs()
		names[a.Index] = a.Name
		if a.MasterIndex > 0 {
			neighbors[a.Index] = append(neighbors[a.Index], a.MasterIndex)
			neighbors[a.MasterIndex] = append(neighbors[a.MasterIndex], a.Index)
		}
	}
	for _, origin := range slices.Sorted(maps.Keys(protected)) {
		if len(neighbors[origin]) == 0 {
			continue
		}
		reason := fmt.Sprintf("shares a master or port with %q: %s", names[origin], protected[origin])
		queue := []int{origin}
		for len(queue) != 0 {
			index := queue[0]
			queue = queue[1:]
			for _, neighbor := range neighbors[index] {
				if protected[neighbor] == "" {
					protected[neighbor] = reason
					queue = append(queue, neighbor)
				}
			}
		}
	}
}

func ingressProtection(links []netlink.Link, routes []netlink.Route, manual map[int]string, detected map[string]string, legacyIndex int) (map[string]string, map[int]netlink.Route, bool) {
	egress, incomplete := defaultEgress(routes, true)
	byRoute := make(map[int]string, len(egress))
	for _, link := range links {
		a := link.Attrs()
		table, ok := egress[a.Index]
		if !ok {
			continue
		}
		delete(egress, a.Index)
		if table == unix.RT_TABLE_MAIN {
			byRoute[a.Index] = "carries the default route"
		} else {
			byRoute[a.Index] = fmt.Sprintf("ambiguous default route in table %d", table)
		}
	}
	if incomplete == nil && len(egress) != 0 {
		table := slices.Min(slices.Collect(maps.Values(egress)))
		incomplete = fmt.Errorf("default route egress is missing from link snapshot (table %d)", table)
	}
	byFirmware := make(map[int]string, len(detected))
	if len(detected) != 0 {
		for _, link := range links {
			a := link.Attrs()
			if reason := detected[a.Name]; reason != "" {
				byFirmware[a.Index] = reason
			}
		}
		protectLinkFamilies(links, byFirmware)
	}
	var confirmable map[int]netlink.Route
	legacyOnLink := false
	if incomplete == nil {
		confirmable = confirmableDefaultRoutes(links, routes, byRoute, manual, byFirmware)
		legacyOnLink = legacyIndex > 0 && byRoute[legacyIndex] != "" && manual[legacyIndex] == "" && byFirmware[legacyIndex] == "" &&
			legacyOnLinkDefaults(links, routes, legacyIndex, byRoute)
	}
	protectLinkFamilies(links, byRoute)
	protected := make(map[string]string, len(manual)+len(byRoute)+len(byFirmware))
	for _, link := range links {
		a := link.Attrs()
		reason := cmp.Or(manual[a.Index], byFirmware[a.Index], byRoute[a.Index])
		if reason == "" {
			if incomplete == nil {
				continue
			}
			// The unseen nexthop could be this link; fail closed for both
			// interception and scoped/FakeIP socket authorization.
			reason = incomplete.Error()
		}
		protected[a.Name] = reason
	}
	return protected, confirmable, legacyOnLink
}

// Select the configured ingress and identify other LAN destinations by actual
// Ethernet-facing bridges, never by names or by a default route's absence alone.
func protectedLinks(links []netlink.Link, routes []netlink.Route, lan model.LAN, manual map[int]string) (map[int]bool, error) {
	egress, err := defaultEgress(routes, false)
	if err != nil {
		return nil, err
	}
	wiredBridges := make(map[int]bool)
	uplinkBridges := make(map[int]bool)
	for _, link := range links {
		a := link.Attrs()
		if a.MasterIndex <= 0 {
			continue
		}
		if _, ok := egress[a.Index]; ok {
			uplinkBridges[a.MasterIndex] = true
		}
		switch link.Type() {
		case "device", "veth", "vlan", "bond":
			wiredBridges[a.MasterIndex] = true
		}
	}
	protected := make(map[int]bool)
	for _, link := range links {
		a := link.Attrs()
		if a.Flags&net.FlagLoopback != 0 || manual[a.Index] != "" {
			continue
		}
		configured := a.Name == lan.Interface || slices.Contains(lan.AdditionalInterfaces, a.Name)
		_, hasDefault := egress[a.Index]
		autoLAN := link.Type() == "bridge" && a.MasterIndex == 0 && wiredBridges[a.Index] &&
			!hasDefault && !uplinkBridges[a.Index]
		if configured || autoLAN {
			protected[a.Index] = true
		}
	}
	return protected, nil
}

// ingressSelection keeps configured order and omits interfaces that cannot
// receive REDIRECT/TPROXY rules or would expose a provider link to them.
func ingressSelection(links []netlink.Link, addrs map[int][]netlink.Addr, addrErr map[int]error, lan model.LAN, protected map[string]string, allowLoopback bool) IngressSelection {
	names := lan.IngressInterfaces()
	// Keep the eligible names in the same buffer, in configured order.
	out := IngressSelection{Interfaces: names[:0]}
	skip := func(name, reason string) {
		out.Skipped = append(out.Skipped, IngressSkip{Interface: name, Reason: reason})
	}
	byName := make(map[string]netlink.Link, len(links))
	for _, link := range links {
		byName[link.Attrs().Name] = link
	}
	for _, name := range names {
		if reason := protected[name]; reason != "" {
			skip(name, reason)
			continue
		}
		link, ok := byName[name]
		if !ok {
			skip(name, "interface is missing")
			continue
		}
		a := link.Attrs()
		// Historically a single legacy ingress can explicitly be "lo".
		if a.Flags&net.FlagLoopback != 0 && !(allowLoopback && name == "lo") {
			skip(name, "loopback interface")
			continue
		}
		if err := addrErr[a.Index]; err != nil {
			skip(name, "IPv4 address unavailable: "+err.Error())
			continue
		}
		numbered := false
		for _, addr := range addrs[a.Index] {
			if addr.IPNet == nil {
				continue
			}
			ip, ok := netip.AddrFromSlice(addr.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() {
				numbered = true
				break
			}
		}
		if !numbered {
			skip(name, "no IPv4 address")
			continue
		}
		out.Interfaces = append(out.Interfaces, name)
	}
	return out
}

func ipv4RoutePrefix(route netlink.Route) netip.Prefix {
	if route.Dst == nil {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	ones, bits := route.Dst.Mask.Size()
	ip, _ := netip.AddrFromSlice(route.Dst.IP)
	ip = ip.Unmap()
	if bits != 32 || !ip.Is4() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(ip, ones).Masked()
}

// protectionVerdict classifies one route. Multipath nexthops at the same
// metric must agree; otherwise the FIB may pick either side and no static
// destination exception is safe.
func protectionVerdict(route netlink.Route, p netip.Prefix, links map[int]bool) (bool, error) {
	switch route.Type {
	case unix.RTN_LOCAL, unix.RTN_BROADCAST:
		return p.Bits() > 0, nil
	case unix.RTN_UNICAST:
		if p.Bits() == 0 {
			return false, nil
		}
		connectedLAN := func(protected bool, gw net.IP, via netlink.Destination, encap netlink.Encap) bool {
			return protected && len(gw) == 0 && via == nil && encap == nil
		}
		if len(route.MultiPath) == 0 {
			return connectedLAN(links[route.LinkIndex], route.Gw, route.Via, route.Encap), nil
		}
		var lan, provider bool
		for _, hop := range route.MultiPath {
			if connectedLAN(links[hop.LinkIndex], hop.Gw, hop.Via, hop.Encap) {
				lan = true
			} else {
				provider = true
			}
		}
		if lan && provider {
			return false, fmt.Errorf("multipath nexthops disagree on LAN protection")
		}
		return lan, nil
	default:
		// A native routing failure does not identify an attached LAN.
		return false, nil
	}
}

// Only the best metric participates in the FIB decision. Equal best routes
// must agree on protection or the snapshot is ambiguous.
func bestMetricProtection(prefix netip.Prefix, candidates []netlink.Route, links map[int]bool) (bool, error) {
	metric := candidates[0].Priority
	for _, route := range candidates[1:] {
		metric = min(metric, route.Priority)
	}
	var protect bool
	decided := false
	for _, route := range candidates {
		if route.Priority != metric {
			continue
		}
		verdict, err := protectionVerdict(route, prefix, links)
		if err != nil {
			return false, fmt.Errorf("route %s at metric %d: %w", prefix, metric, err)
		}
		if decided && verdict != protect {
			return false, fmt.Errorf("route %s has equal-metric best routes that disagree on LAN protection", prefix)
		}
		protect, decided = verdict, true
	}
	return protect, nil
}

func protectedPrefixes(links []netlink.Link, routes []netlink.Route, lan model.LAN, known map[int]string) ([]netip.Prefix, error) {
	protected, err := protectedLinks(links, routes, lan, known)
	if err != nil {
		return nil, err
	}
	main := make(map[netip.Prefix][]netlink.Route)
	var local []netip.Prefix
	for _, route := range routes {
		if route.Family == netlink.FAMILY_V6 {
			continue
		}
		p := ipv4RoutePrefix(route)
		if !p.IsValid() {
			continue
		}
		switch route.Table {
		case unix.RT_TABLE_LOCAL:
			protect, err := protectionVerdict(route, p, nil)
			if err != nil {
				return nil, fmt.Errorf("local route %s: %w", p, err)
			}
			if protect {
				local = append(local, p)
			}
		case unix.RT_TABLE_MAIN:
			// A selective route cannot make a global exception or carve-out.
			if route.Tos != 0 || route.Type != unix.RTN_UNICAST {
				continue
			}
			main[p] = append(main[p], route)
		}
	}

	// Layer from least to most specific. An overlapping unprotected route
	// carves a hole in the bypass, so a more-specific WAN route still proxies.
	var layers [33]struct{ add, remove []netip.Prefix }
	for prefix, candidates := range main {
		protect, err := bestMetricProtection(prefix, candidates, protected)
		if err != nil {
			return nil, err
		}
		layer := &layers[prefix.Bits()]
		if protect {
			layer.add = append(layer.add, prefix)
		} else {
			layer.remove = append(layer.remove, prefix)
		}
	}
	var builder netipx.IPSetBuilder
	protectedAny := false
	for _, layer := range layers {
		for _, prefix := range layer.add {
			builder.AddPrefix(prefix)
			protectedAny = true
		}
		if protectedAny {
			for _, prefix := range layer.remove {
				builder.RemovePrefix(prefix)
			}
		}
	}
	for _, prefix := range local {
		builder.AddPrefix(prefix)
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}
