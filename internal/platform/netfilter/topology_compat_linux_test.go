package netfilter

import (
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

// Test-only forwarding helpers for Linux regression tests that remain in
// package netfilter until their own follow-up migration.
type lanLinkIdentity = topology.LinkIdentity

func topologyFromSnapshot(links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, addrErr map[int]error, roles wanroles.View, lan model.LAN, scope *model.OpenWrtScope, trackPrimary, legacy bool, scopeCarrier string) (Topology, error) {
	return topology.FromSnapshot(links, routes, addrs, addrErr, roles, lan, scope, trackPrimary, legacy, scopeCarrier)
}

func snapshotProtectedPrefixes(links []netlink.Link, routes []netlink.Route, lan model.LAN) ([]netip.Prefix, error) {
	return topology.SnapshotProtectedPrefixes(links, routes, lan)
}

func snapshotIngress(links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, lan model.LAN) IngressSelection {
	return topology.SnapshotIngress(links, routes, addrs, lan)
}

func ingressSelection(links []netlink.Link, addrs map[int][]netlink.Addr, addrErr map[int]error, lan model.LAN, protected map[string]string, allowLoopback bool) IngressSelection {
	return topology.SelectIngress(links, addrs, addrErr, lan, protected, allowLoopback)
}

func localHostPrefixes(routes []netlink.Route) ([]netip.Prefix, error) {
	return topology.LocalHostPrefixes(routes)
}

func readTopologyRoutes(list func(int, *netlink.Route, uint64, func(netlink.Route) bool) error, singleIngress bool) ([]netlink.Route, error) {
	return topology.ReadTopologyRoutes(list, singleIngress)
}

func isDefaultRoute(route netlink.Route) bool {
	return topology.IsDefaultRoute(route)
}

func isIPv4Default(route netlink.Route) bool {
	return topology.IsIPv4Default(route)
}

func confirmationLinkIdentity(link netlink.Link, addrs map[int][]netlink.Addr, addrErr map[int]error) (lanLinkIdentity, bool) {
	return topology.ConfirmationLinkIdentity(link, addrs, addrErr)
}

func testLink(kind string, index int, name string, master int) netlink.Link {
	attrs := netlink.LinkAttrs{Name: name, Index: index, MasterIndex: master}
	switch kind {
	case "bridge":
		return &netlink.Bridge{LinkAttrs: attrs}
	case "veth":
		return &netlink.Veth{LinkAttrs: attrs}
	default:
		return &netlink.Device{LinkAttrs: attrs}
	}
}

func testIPv4(prefix string) netlink.Addr {
	ip, network, err := net.ParseCIDR(prefix)
	if err != nil {
		panic(err)
	}
	return netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: network.Mask}}
}
