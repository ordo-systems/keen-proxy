//go:build linux

package netfilter

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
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
		name  string
		edit  func(*netlink.Route)
		match bool
	}{
		{"same_default", nil, true},
		{"specific_destination", func(rt *netlink.Route) {
			rt.Dst = &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
		}, false},
		{"different_metric", func(rt *netlink.Route) { rt.Priority++ }, false},
		{"different_tos", func(rt *netlink.Route) { rt.Tos++ }, false},
		{"different_scope", func(rt *netlink.Route) { rt.Scope = netlink.SCOPE_LINK }, false},
		{"different_link", func(rt *netlink.Route) { rt.LinkIndex++ }, false},
		{"gateway", func(rt *netlink.Route) { rt.Gw = net.IPv4(192, 0, 2, 1).To4() }, false},
		{"multipath", func(rt *netlink.Route) {
			rt.MultiPath = []*netlink.NexthopInfo{{LinkIndex: rt.LinkIndex}}
		}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := want
			if tt.edit != nil {
				tt.edit(&route)
			}
			if got := localDefaultMatches(route, &want); got != tt.match {
				t.Errorf("local default match = %t, want %t", got, tt.match)
			}
		})
	}
}
