package netfilter

import (
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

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
				if filter == nil || filter.Table != unix.RT_TABLE_UNSPEC || mask != netlink.RT_FILTER_TABLE {
					t.Fatalf("want an all-table dump request, got filter %v mask %d", filter, mask)
				}
				for _, route := range dumps[family] {
					if !emit(route) {
						break
					}
				}
				return nil
			}
			got, err := readTopologyRoutes(list, tt.singleIngress)
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("route snapshot = %v (%v), want %v", got, err, tt.want)
			}
			if !slices.Equal(families, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}) {
				t.Fatalf("dump family order = %v, want IPv4 then IPv6", families)
			}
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
		got, err := readTopologyRoutes(list, false)
		if got != nil || err != wantErr || !slices.Equal(families, []int{netlink.FAMILY_V4}) {
			t.Fatalf("want original IPv4 error and no partial snapshot or IPv6 query, got %v (%v), families %v", got, err, families)
		}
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
		got, err := readTopologyRoutes(list, false)
		if got != nil || !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), "read IPv6 default routes") ||
			!slices.Equal(families, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}) {
			t.Fatalf("want no partial snapshot and a wrapped IPv6 error, got %v (%v), families %v", got, err, families)
		}
	})
}
