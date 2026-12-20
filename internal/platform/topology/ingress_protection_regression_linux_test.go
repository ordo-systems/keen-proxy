package topology

import (
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologyIngressProtectionReasonPrecedence(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0),
		testLink("device", 3, "wan-manual", 0),
		testLink("device", 4, "wan-firmware", 0),
		testLink("device", 5, "wan-route", 0),
	}
	lan := model.LAN{
		Interface: "br-home", WAN: "wan-manual",
		AdditionalInterfaces: []string{"wan-manual", "wan-firmware", "wan-route"},
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
		4: {testIPv4("198.51.100.2/24")}, 5: {testIPv4("198.51.100.3/24")},
	}
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 3},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 4},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 5},
	}
	roles := wanroles.View{Protected: map[string]string{
		"wan-manual": "additional firmware evidence", "wan-firmware": "firmware provider role",
	}}
	want := map[string]string{
		"wan-manual":   "configured WAN interface",
		"wan-firmware": "firmware provider role",
		"wan-route":    "carries the default route",
	}
	check := func(t *testing.T, links []netlink.Link, routes []netlink.Route, wantReasons map[string]string, wantIngress []string) {
		t.Helper()
		got, err := FromSnapshot(links, routes, addrs, nil, roles, lan, nil, false, false, "")
		require.NoError(t, err)
		require.Equal(t, wantReasons, got.ProtectedInterfaces, "got %+v", got)
		if len(wantIngress) == 0 {
			require.Empty(t, got.Ingress.Interfaces, "got %+v", got)
		} else {
			require.Equal(t, wantIngress, got.Ingress.Interfaces, "got %+v", got)
		}
		for name, reason := range wantReasons {
			assert.Equal(t, reason, got.Ingress.Reason(name), "ingress reason for %s", name)
		}
	}
	t.Run("complete snapshot", func(t *testing.T) {
		check(t, links, routes, want, []string{"br-home"})
	})
	unseen := netlink.Route{Type: unix.RTN_UNICAST, Table: 701, LinkIndex: 99}
	incompleteRoutes := append(slices.Clone(routes), unseen)
	const fallback = "default route egress is missing from link snapshot (table 701)"
	incomplete := maps.Clone(want)
	incomplete["br-home"] = fallback
	t.Run("egress missing from link snapshot", func(t *testing.T) {
		check(t, links, incompleteRoutes, incomplete, nil)
	})
	t.Run("incomplete IPv6 dump with unseen egress", func(t *testing.T) {
		routes := append(slices.Clone(incompleteRoutes), netlink.Route{Family: netlink.FAMILY_V6, Type: unix.RTN_UNICAST, Table: 702})
		reasons := maps.Clone(incomplete)
		reasons["br-home"] = "incomplete default route egress in table 702"
		check(t, links, routes, reasons, nil)
	})
	t.Run("repeated link name", func(t *testing.T) {
		repeated := append(slices.Clone(links), testLink("device", 6, "wan-route", 0))
		check(t, repeated, routes, want, []string{"br-home"})
		repeatedReasons := maps.Clone(incomplete)
		repeatedReasons["wan-route"] = fallback
		check(t, repeated, incompleteRoutes, repeatedReasons, nil)
	})
}
