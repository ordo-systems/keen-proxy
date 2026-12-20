package topology

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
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
			got := SnapshotIngress(links, routes, addrs, lan)
			if len(wantIngress) == 0 {
				require.Empty(t, got.Interfaces, "order %d: got %+v", order, got)
			} else {
				require.Equal(t, wantIngress, got.Interfaces, "order %d: got %+v", order, got)
			}
			require.Equal(t, wantHome, got.Reason(home), "order %d: got %+v", order, got)
			require.Equal(t, wantUplink, got.Reason(uplink), "order %d: got %+v", order, got)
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
