//go:build linux

package netfilter

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestRouteDefaultClassification(t *testing.T) {
	v4Default := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	v6Default := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	v4Specific := &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
	for _, tt := range []struct {
		name                string
		route               netlink.Route
		isDefault, ipv4Only bool
	}{
		{"explicit_ipv4_default", netlink.Route{Dst: v4Default}, true, true},
		{"explicit_ipv6_default_without_family", netlink.Route{Dst: v6Default}, true, false},
		{"implicit_ipv6_default", netlink.Route{Family: netlink.FAMILY_V6}, true, false},
		{"specific_ipv4_destination", netlink.Route{Dst: v4Specific}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := isDefaultRoute(tt.route); got != tt.isDefault {
				t.Errorf("default route = %t, want %t", got, tt.isDefault)
			}
			if got := isIPv4Default(tt.route); got != tt.ipv4Only {
				t.Errorf("IPv4 default route = %t, want %t", got, tt.ipv4Only)
			}
		})
	}
}
