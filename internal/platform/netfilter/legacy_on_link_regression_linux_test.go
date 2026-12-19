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

func TestTopologyLegacyCountsUnrelatedMultipathByTableAndFamily(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, testLink("device", 3, "wan-a", 0), testLink("device", 4, "wan-b", 0)}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	lan := model.LAN{Interface: "br-home"}
	direct := netlink.Route{
		Family: netlink.FAMILY_V4, Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK,
	}

	for _, tt := range []struct {
		name          string
		family        int
		table         int
		wantLegacy    bool
		wantCandidate bool
	}{
		{"same IPv4 table", netlink.FAMILY_V4, 700, false, false},
		{"another IPv4 table", netlink.FAMILY_V4, 711, true, true},
		{"same table number for IPv6", netlink.FAMILY_V6, 700, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			other := netlink.Route{
				Family: tt.family, Table: tt.table, Type: unix.RTN_UNICAST,
				MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}, {LinkIndex: 4}},
			}
			got, err := topologyFromSnapshot(links, []netlink.Route{direct, other}, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			if err != nil {
				t.Fatal(err)
			}
			if hasCandidate := got.LANConfirmationCandidates["br-home"] != ""; hasCandidate != tt.wantCandidate {
				t.Errorf("expert candidate present = %t, want %t; got %v", hasCandidate, tt.wantCandidate, got.LANConfirmationCandidates)
			}
			if tt.wantLegacy {
				if got.Ingress.LegacyInterface != "br-home" || got.PrimaryIfIndex != 2 ||
					!slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) {
					t.Fatalf("unrelated multipath should leave the legacy bridge eligible: %+v", got)
				}
			} else if got.Ingress.LegacyInterface != "" || got.PrimaryIfIndex != 0 ||
				len(got.Ingress.Interfaces) != 0 || !strings.Contains(got.Ingress.Reason("br-home"), "700") {
				t.Fatalf("competing default in the same family/table should retain the bridge veto: %+v", got)
			}
			for _, name := range []string{"wan-a", "wan-b"} {
				if got.ProtectedInterfaces[name] == "" {
					t.Errorf("missing route protection for %s: %+v", name, got)
				}
			}
		})
	}
}
