package topology

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestReadTopologyRoutesCollectsOrderedSnapshot(t *testing.T) {
	local := netlink.Route{Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL, LinkIndex: 2, Dst: testIPv4("192.0.2.1/32").IPNet}
	main := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Dst: testIPv4("192.0.2.0/24").IPNet}
	policySpecific := netlink.Route{Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 3, Dst: testIPv4("198.51.100.0/24").IPNet}
	policyDefault := netlink.Route{Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 3}
	terminal := netlink.Route{Table: 700, Type: unix.RTN_UNREACHABLE, Priority: 1000}
	ipv6Specific := netlink.Route{
		Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2,
		Dst: &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(64, 128)},
	}
	ipv6Default := netlink.Route{
		Table: 701, Type: unix.RTN_UNICAST, LinkIndex: 4,
		Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
	markedIPv6 := ipv6Default
	markedIPv6.Family = netlink.FAMILY_V6
	dumps := map[int][]netlink.Route{
		netlink.FAMILY_V4: {main, policySpecific, local, policyDefault, terminal},
		netlink.FAMILY_V6: {ipv6Specific, ipv6Default},
	}

	for _, tt := range []struct {
		name          string
		singleIngress bool
		want          []netlink.Route
	}{
		{"single ingress", true, []netlink.Route{local, policyDefault, terminal, markedIPv6}},
		{"multiple ingress", false, []netlink.Route{main, local, policyDefault, terminal, markedIPv6}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var families []int
			list := func(family int, filter *netlink.Route, mask uint64, emit func(netlink.Route) bool) error {
				families = append(families, family)
				require.NotNil(t, filter, "want an all-table dump request, got filter %v mask %d", filter, mask)
				require.Equal(t, unix.RT_TABLE_UNSPEC, filter.Table, "want an all-table dump request, got filter %v mask %d", filter, mask)
				require.Equal(t, netlink.RT_FILTER_TABLE, mask, "want an all-table dump request, got filter %v mask %d", filter, mask)
				for _, route := range dumps[family] {
					if !emit(route) {
						break
					}
				}
				return nil
			}
			got, err := ReadTopologyRoutes(list, tt.singleIngress)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got, "route snapshot")
			assert.Equal(t, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}, families, "dump family order")
		})
	}

	t.Run("IPv4 failure discards partial dump", func(t *testing.T) {
		wantErr := errors.New("synthetic IPv4 dump failure")
		var families []int
		list := func(family int, _ *netlink.Route, _ uint64, emit func(netlink.Route) bool) error {
			families = append(families, family)
			emit(local)
			return wantErr
		}
		got, err := ReadTopologyRoutes(list, false)
		assert.Nil(t, got, "want no partial snapshot")
		assert.Same(t, wantErr, err, "want original IPv4 error")
		assert.Equal(t, []int{netlink.FAMILY_V4}, families, "want no IPv6 query")
	})

	t.Run("IPv6 failure discards partial dump", func(t *testing.T) {
		var families []int
		list := func(family int, _ *netlink.Route, _ uint64, emit func(netlink.Route) bool) error {
			families = append(families, family)
			if family == netlink.FAMILY_V4 {
				emit(local)
				return nil
			}
			emit(ipv6Default)
			return unix.EIO
		}
		got, err := ReadTopologyRoutes(list, false)
		assert.Nil(t, got, "want no partial snapshot")
		require.ErrorIs(t, err, unix.EIO, "want wrapped IPv6 error")
		assert.ErrorContains(t, err, "read IPv6 default routes")
		assert.Equal(t, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}, families)
	})
}
