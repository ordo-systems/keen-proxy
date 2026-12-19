package netfilter

import (
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestIngressDefaultEgressDiagnosticsIgnoreRouteOrder(t *testing.T) {
	const home, uplink = "br-home", "uplink"
	links := []netlink.Link{testLink("bridge", 2, home, 0), testLink("device", 3, uplink, 0)}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")},
		3: {testIPv4("198.51.100.1/24")},
	}
	lan := model.LAN{Interface: home, AdditionalInterfaces: []string{uplink}}

	check := func(t *testing.T, routes []netlink.Route, wantIngress []string, wantHome, wantUplink string) {
		t.Helper()
		for order := range 2 {
			got := snapshotIngress(links, routes, addrs, lan)
			if !slices.Equal(got.Interfaces, wantIngress) ||
				got.Reason(home) != wantHome || got.Reason(uplink) != wantUplink {
				t.Fatalf("order %d: want ingress %v and reasons %q / %q, got %+v",
					order, wantIngress, wantHome, wantUplink, got)
			}
			slices.Reverse(routes)
		}
	}

	t.Run("smallest_incomplete_table", func(t *testing.T) {
		check(t, []netlink.Route{
			{Type: unix.RTN_UNICAST, Table: 701},
			{Type: unix.RTN_UNICAST, Table: 700, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}, nil}},
		}, nil, "incomplete default route egress in table 700", "ambiguous default route in table 700")
	})
	t.Run("main_before_lower_table", func(t *testing.T) {
		check(t, []netlink.Route{
			{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 3},
			{Type: unix.RTN_UNICAST, Table: 100, LinkIndex: 3},
		}, []string{home}, "", "carries the default route")
	})
}
