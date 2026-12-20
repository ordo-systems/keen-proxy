//go:build linux

package netfilter

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func TestLocalDefaultMatchFieldEquality(t *testing.T) {
	want := netlink.Route{
		Dst:       &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		Priority:  10,
		Tos:       16,
		Type:      unix.RTN_LOCAL,
		Scope:     netlink.SCOPE_HOST,
		LinkIndex: 2,
	}
	for _, tt := range []struct {
		name      string
		edit      func(*netlink.Route)
		wantIndex int
	}{
		{"same_default", nil, 0},
		{"specific_destination", func(rt *netlink.Route) {
			rt.Dst = &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
		}, -1},
		{"different_metric", func(rt *netlink.Route) { rt.Priority++ }, -1},
		{"different_tos", func(rt *netlink.Route) { rt.Tos++ }, -1},
		{"different_scope", func(rt *netlink.Route) { rt.Scope = netlink.SCOPE_LINK }, -1},
		{"different_link", func(rt *netlink.Route) { rt.LinkIndex++ }, -1},
		{"gateway", func(rt *netlink.Route) { rt.Gw = net.IPv4(192, 0, 2, 1).To4() }, -1},
		{"multipath", func(rt *netlink.Route) {
			rt.MultiPath = []*netlink.NexthopInfo{{LinkIndex: rt.LinkIndex}}
		}, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := want
			if tt.edit != nil {
				tt.edit(&route)
			}
			if got, _ := topology.FindLocalDefault([]netlink.Route{route}, &want); got != tt.wantIndex {
				t.Errorf("local default index = %d, want %d", got, tt.wantIndex)
			}
		})
	}
}
