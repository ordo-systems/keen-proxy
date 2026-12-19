package netfilter

import (
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologyBridgeIdentityRejectsNestedMembership(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
	}
	for _, tt := range []struct {
		name        string
		portMaster  int
		wantAllowed bool
	}{
		{name: "both members directly on the bridge", portMaster: 2, wantAllowed: true},
		{name: "ethernet port below the bond member", portMaster: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bridge := testLink("bridge", 2, "br-home", 0)
			bond := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "lan-bond", Index: 3, MasterIndex: 2}}
			port := testLink("device", 4, "lan-port", tt.portMaster)
			links := []netlink.Link{port, bridge, bond}
			for _, link := range links {
				a := link.Attrs()
				a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
			}
			got, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantAllowed {
				if got.LANConfirmationCandidates["br-home"] == "" || got.Ingress.LegacyInterface != "br-home" ||
					got.PrimaryIfIndex != 2 || !slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) {
					t.Fatalf("known flat membership should allow a candidate and the legacy bridge exception: %+v", got)
				}
				return
			}
			const reason = "ambiguous default route in table 700"
			if len(got.LANConfirmationCandidates) != 0 || got.Ingress.LegacyInterface != "" ||
				got.PrimaryIfIndex != 0 || len(got.Ingress.Interfaces) != 0 || got.Ingress.Reason("br-home") != reason {
				t.Fatalf("nested membership should keep the bridge veto without a confirmation candidate: %+v", got)
			}
		})
	}
}
