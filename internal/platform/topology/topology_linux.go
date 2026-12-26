package topology

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

// ReadTopology resolves eligible ingress against a fresh link and route view.
// Policy defaults protect ingress but do not grant destination exceptions.
func ReadTopology(lan model.LAN) (Topology, error) {
	return readLegacyTopology(lan, false)
}

func readLegacyTopology(lan model.LAN, tproxy bool) (Topology, error) {
	return readTopology(lan, nil, false, true, tproxy, "")
}

// ReadScopedTopology verifies the dedicated DNS address on the eligible ingress,
// even on installations with only one configured LAN interface.
func ReadScopedTopology(lan model.LAN, scope *model.OpenWrtScope) (Topology, error) {
	return readTopology(lan, scope, false, false, false, "")
}

func readScopedConfigTopology(cfg *model.Config) (Topology, error) {
	return readTopology(cfg.LAN, cfg.OpenWrtScope, false, false, cfg.Intercept.Mode == model.InterceptTProxy, scopedDirectCarrier(cfg))
}

func readFakeIPTopology(lan model.LAN) (Topology, error) {
	return readTopology(lan, nil, true, true, true, "") // FakeIP requires TPROXY.
}

func readNativeTopology(lan model.LAN) (Topology, error) {
	return readTopology(lan, nil, false, false, false, "")
}

func readTopology(lan model.LAN, scope *model.OpenWrtScope, trackPrimary, legacy, tproxy bool, scopeCarrier string) (Topology, error) {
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
	routes, err := ReadTopologyRoutes(h.RouteListFilteredIter, singleIngress)
	if err != nil {
		return Topology{}, err
	}
	return FromSnapshot(links, routes, addrs, nil, roles, lan, scope, trackPrimary, legacy, tproxy, scopeCarrier)
}

// ReadTopologyRoutes keeps IPv4 destination routes and includes unicast
// defaults in both families as ingress exclusion signals. An unsupported IPv6
// family has no such routes.
func ReadTopologyRoutes(list func(int, *netlink.Route, uint64, func(netlink.Route) bool) error, singleIngress bool) ([]netlink.Route, error) {
	filter := netlink.Route{Table: unix.RT_TABLE_UNSPEC}
	var routes []netlink.Route
	err := list(netlink.FAMILY_V4, &filter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if route.Table == unix.RT_TABLE_LOCAL || !singleIngress && route.Table == unix.RT_TABLE_MAIN || IsDefaultRoute(route) {
			routes = append(routes, route)
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	err = list(netlink.FAMILY_V6, &filter, netlink.RT_FILTER_TABLE, func(route netlink.Route) bool {
		if IsDefaultRoute(route) {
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
