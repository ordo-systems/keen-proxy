package topology

import (
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestProtectedPrefixesRequiresDirectLANForSingleAndMultipath(t *testing.T) {
	links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0)}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
	const dst = "203.0.113.0/24"
	for _, shape := range []struct {
		name      string
		multipath bool
	}{{"single", false}, {"agreeing multipath", true}} {
		for _, tt := range []struct {
			name  string
			gw    net.IP
			via   netlink.Destination
			encap netlink.Encap
			want  []netip.Prefix
		}{
			{name: "connected", want: []netip.Prefix{netip.MustParsePrefix(dst)}},
			{name: "gateway", gw: net.IPv4(192, 0, 2, 1)},
			{name: "via another family", via: &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: net.ParseIP("2001:db8::1")}},
			{name: "encapsulation", encap: &netlink.MPLSEncap{Labels: []int{100}}},
		} {
			t.Run(shape.name+"/"+tt.name, func(t *testing.T) {
				route := netlink.Route{Dst: testIPv4(dst).IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST}
				if shape.multipath {
					route.MultiPath = []*netlink.NexthopInfo{
						{LinkIndex: 2, Gw: tt.gw, Via: tt.via, Encap: tt.encap},
						{LinkIndex: 3, Gw: tt.gw, Via: tt.via, Encap: tt.encap},
					}
				} else {
					route.LinkIndex = 2
					route.Gw, route.Via, route.Encap = tt.gw, tt.via, tt.encap
				}
				got, err := SnapshotProtectedPrefixes(links, []netlink.Route{route}, lan)
				require.NoError(t, err)
				if len(tt.want) == 0 {
					assert.Empty(t, got, "protected prefixes")
				} else {
					assert.Equal(t, tt.want, got, "protected prefixes")
				}
			})
		}
	}
}
