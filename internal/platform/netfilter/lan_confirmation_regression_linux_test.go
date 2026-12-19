package netfilter

import (
	"net"
	"strings"
	"testing"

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
			got, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Ingress.Interfaces) != 0 || !strings.Contains(got.Ingress.Reason("br-home"), "700") {
				t.Fatalf("the bridge must retain its route veto before confirmation: %+v", got)
			}
			candidates := got.LANConfirmationCandidates
			if tt.confirmable && (len(candidates) != 1 || candidates["br-home"] == "") ||
				!tt.confirmable && len(candidates) != 0 {
				t.Fatalf("confirmable=%v, got candidates %v", tt.confirmable, candidates)
			}
		})
	}
}
