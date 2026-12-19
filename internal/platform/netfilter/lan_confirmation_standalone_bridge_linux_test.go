package netfilter

import (
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologyLANDefaultRequiresStandaloneBridge(t *testing.T) {
	const name = "br-home"
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{{
		Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK,
	}}
	lan := model.LAN{Interface: name}
	for _, tt := range []struct {
		name           string
		kind           string
		master, parent int
		wantAllowed    bool
	}{
		{name: "standalone", kind: "bridge", wantAllowed: true},
		{name: "not_a_bridge", kind: "device"},
		{name: "has_master", kind: "bridge", master: 3},
		{name: "has_parent", kind: "bridge", parent: 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := testLink(tt.kind, 2, name, tt.master)
			link.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
			link.Attrs().ParentIndex = tt.parent
			links := []netlink.Link{link, testLink("bridge", 3, "br-master", 0), testLink("device", 4, "carrier", 0)}
			got, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantAllowed {
				if got.LANConfirmationCandidates[name] == "" || got.Ingress.LegacyInterface != name ||
					!slices.Equal(got.Ingress.Interfaces, []string{name}) || got.PrimaryIfIndex != 2 {
					t.Fatalf("want expert eligibility and legacy ingress for the standalone bridge, got %+v", got)
				}
			} else if len(got.LANConfirmationCandidates) != 0 || got.Ingress.LegacyInterface != "" ||
				len(got.Ingress.Interfaces) != 0 || got.PrimaryIfIndex != 0 || !strings.Contains(got.Ingress.Reason(name), "table 700") {
				t.Fatalf("non-standalone link lost its route veto or became confirmable: %+v", got)
			}
		})
	}
}
