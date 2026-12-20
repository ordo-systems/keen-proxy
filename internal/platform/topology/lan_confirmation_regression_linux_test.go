package topology

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestLANConfirmationCountsTableAndLinkDefaultsSeparately(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, testLink("device", 3, "uplink", 0)}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	lan := model.LAN{Interface: "br-home", StrictIngress: true}

	for _, tt := range []struct {
		name        string
		other       netlink.Route
		confirmable bool
	}{
		{
			name:        "IPv6 default in the same table on another link",
			other:       netlink.Route{Family: netlink.FAMILY_V6, Table: 700, LinkIndex: 3, Gw: net.ParseIP("2001:db8::1")},
			confirmable: true,
		},
		{
			name:  "IPv4 default in the same table on another link",
			other: netlink.Route{Family: netlink.FAMILY_V4, Table: 700, LinkIndex: 3, Gw: net.IPv4(198, 51, 100, 1)},
		},
		{
			name:  "IPv6 default in another table on the bridge",
			other: netlink.Route{Family: netlink.FAMILY_V6, Table: 711, LinkIndex: 2, Gw: net.ParseIP("2001:db8::1")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.other.Type = unix.RTN_UNICAST
			routes := []netlink.Route{
				{Family: netlink.FAMILY_V4, Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
				tt.other,
			}
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, "")
			require.NoError(t, err)
			require.Empty(t, got.Ingress.Interfaces, "the bridge must retain its route veto before confirmation: %+v", got)
			require.Contains(t, got.Ingress.Reason("br-home"), "700", "the bridge must retain its route veto before confirmation: %+v", got)
			candidates := got.LANConfirmationCandidates
			if tt.confirmable {
				assert.Len(t, candidates, 1, "confirmable=%v, got candidates %v", tt.confirmable, candidates)
				assert.NotEmpty(t, candidates["br-home"], "confirmable=%v, got candidates %v", tt.confirmable, candidates)
			} else {
				assert.Empty(t, candidates, "confirmable=%v, got candidates %v", tt.confirmable, candidates)
			}
		})
	}
}
