package api

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestRouterInterfaceKernelKinds(t *testing.T) {
	for _, tc := range []struct {
		link netlink.Link
		kind string
	}{
		{&netlink.Bridge{}, "bridge"},
		{&netlink.Wireguard{}, "wireguard"},
		{&netlink.Tuntap{Mode: netlink.TUNTAP_MODE_TUN}, "tun"},
		{&netlink.Tuntap{Mode: netlink.TUNTAP_MODE_TAP}, "tap"},
		{&netlink.Tuntap{}, "tuntap"},
		{&netlink.Veth{}, "veth"},
		{&netlink.Device{LinkAttrs: netlink.LinkAttrs{EncapType: "ether"}}, "ether"},
		{&netlink.Device{LinkAttrs: netlink.LinkAttrs{EncapType: "ppp"}}, "ppp"},
		{&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "nwg0", EncapType: "none"}}, ""},
	} {
		assert.Equal(t, tc.kind, kernelLinkKind(tc.link), "kernelLinkKind(%T)", tc.link)
	}
}

func TestRouterInterfaceDefaultNexthops(t *testing.T) {
	defaults := make(map[int]bool)
	require.True(t, collectDefaultInterfaces(defaults, netlink.Route{LinkIndex: 1}), "default routes with known nexthops were not recognized")
	require.True(t, collectDefaultInterfaces(defaults, netlink.Route{
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 3}},
	}), "default routes with known nexthops were not recognized")
	require.False(t, collectDefaultInterfaces(defaults, netlink.Route{}), "a default route with unknown nexthops was treated as complete")
	require.False(t, collectDefaultInterfaces(defaults, netlink.Route{
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 4}, {}},
	}), "a default route with unknown nexthops was treated as complete")
	require.Equal(t, map[int]bool{1: true, 2: true, 3: true, 4: true}, defaults, "default-route interfaces")
}

func TestRouterInterfacePolicyDefaultRoutes(t *testing.T) {
	var families []int
	defaults, complete := readDefaultInterfaces(func(family int, filter *netlink.Route, mask uint64, visit func(netlink.Route) bool) error {
		families = append(families, family)
		wantMask := netlink.RT_FILTER_TABLE | netlink.RT_FILTER_TYPE | netlink.RT_FILTER_DST
		require.Equal(t, wantMask, mask, "route dump excludes policy table defaults: filter=%+v", filter)
		require.Equal(t, unix.RT_TABLE_UNSPEC, filter.Table, "route dump excludes policy table defaults: filter=%+v", filter)
		require.Equal(t, unix.RTN_UNICAST, filter.Type, "route dump excludes policy table defaults: filter=%+v", filter)
		visit(netlink.Route{Table: 500, LinkIndex: family})
		return nil
	})
	require.True(t, complete, "policy default routes = %v from families %v", defaults, families)
	require.Equal(t, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}, families, "policy default routes families")
	require.Equal(t, map[int]bool{netlink.FAMILY_V4: true, netlink.FAMILY_V6: true}, defaults, "policy default routes")
}

func TestRouterInterfaceKernelAddressScope(t *testing.T) {
	local := &net.IPNet{IP: net.ParseIP("192.0.2.2"), Mask: net.CIDRMask(24, 32)}
	peer := &net.IPNet{IP: net.ParseIP("198.51.100.1"), Mask: net.CIDRMask(24, 32)}
	for _, tc := range []struct {
		name string
		addr netlink.Addr
		want bool
	}{
		{"direct local subnet", netlink.Addr{IPNet: local, Scope: unix.RT_SCOPE_UNIVERSE}, true},
		{"host scope", netlink.Addr{IPNet: local, Scope: unix.RT_SCOPE_HOST}, false},
		{"peer", netlink.Addr{IPNet: local, Peer: peer, Scope: unix.RT_SCOPE_UNIVERSE}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := kernelInterfaceAddress(tc.addr)
			require.Equal(t, tc.want, got.usableSubnet, "interface address = %+v", got)
			require.Equal(t, "192.0.2.2/24", got.prefix.String(), "interface address = %+v", got)
		})
	}
}

func TestRouterInterfaceIncompleteDefaultRoutes(t *testing.T) {
	for _, name := range []string{"unknown nexthop", "family dump error"} {
		t.Run(name, func(t *testing.T) {
			defaults, complete := readDefaultInterfaces(func(family int, _ *netlink.Route, _ uint64, visit func(netlink.Route) bool) error {
				switch family {
				case netlink.FAMILY_V4:
					if name == "unknown nexthop" && !visit(netlink.Route{}) {
						return nil
					}
					visit(netlink.Route{LinkIndex: 11})
					if name == "family dump error" {
						return errors.New("synthetic route dump interrupted")
					}
				case netlink.FAMILY_V6:
					visit(netlink.Route{LinkIndex: 22})
				default:
					require.Failf(t, "unexpected address family", "family: %d", family)
				}
				return nil
			})
			want := map[int]bool{11: true, 22: true}
			require.False(t, complete, "default routes = %v, want incomplete", defaults)
			require.Equal(t, want, defaults, "default routes")
		})
	}
}
