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

func TestProtectedPrefixesExplicitOrNonUplinkWiredBridge(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-peer", 0),
		testLink("bridge", 4, "br-wired", 0), testLink("veth", 5, "wired-port", 4),
	}
	for _, tt := range []struct {
		name       string
		hasDefault bool
		configured bool
		wantWired  bool
	}{
		{name: "unconfigured wired bridge without default", wantWired: true},
		{name: "unconfigured wired bridge with its own default", hasDefault: true},
		{name: "configured wired bridge with its own default", hasDefault: true, configured: true, wantWired: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-peer"}}
			if tt.configured {
				lan.AdditionalInterfaces = append(lan.AdditionalInterfaces, "br-wired")
			}
			routes := []netlink.Route{
				{Dst: testIPv4("192.0.2.0/24").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
				{Dst: testIPv4("198.51.100.0/24").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Scope: netlink.SCOPE_LINK},
			}
			if tt.hasDefault {
				routes = append(routes, netlink.Route{
					Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Gw: net.IPv4(198, 51, 100, 1),
				})
			}
			want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			if tt.wantWired {
				want = append(want, netip.MustParsePrefix("198.51.100.0/24"))
			}
			got, err := SnapshotProtectedPrefixes(links, routes, lan)
			require.NoError(t, err)
			assert.Equal(t, want, got, "protected prefixes")
		})
	}
}
