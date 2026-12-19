package netfilter

import (
	"fmt"
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologyDirectCustomDefaultTableAndTOS(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge}
	lan := model.LAN{Interface: "br-home"}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}

	for _, tt := range []struct {
		name        string
		table, tos  int
		wantAllowed bool
	}{
		{name: "last custom table below reserved", table: unix.RT_TABLE_COMPAT - 1, wantAllowed: true},
		{name: "first reserved table", table: unix.RT_TABLE_COMPAT},
		{name: "first custom table above reserved", table: unix.RT_TABLE_LOCAL + 1, wantAllowed: true},
		{name: "selective default in custom table", table: unix.RT_TABLE_LOCAL + 1, tos: 16},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := netlink.Route{
				Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK,
				LinkIndex: 2, Table: tt.table, Tos: tt.tos,
			}
			got, err := topologyFromSnapshot(links, []netlink.Route{route}, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantAllowed {
				if got.LANConfirmationCandidates["br-home"] == "" || got.Ingress.LegacyInterface != "br-home" ||
					got.PrimaryIfIndex != 2 || !slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) ||
					got.ProtectedInterfaces["br-home"] != "" {
					t.Fatalf("direct custom default should allow the bridge-only legacy exception: %+v", got)
				}
				return
			}
			wantReason := fmt.Sprintf("ambiguous default route in table %d", tt.table)
			if len(got.LANConfirmationCandidates) != 0 || got.Ingress.LegacyInterface != "" ||
				got.PrimaryIfIndex != 0 || len(got.Ingress.Interfaces) != 0 ||
				got.ProtectedInterfaces["br-home"] != wantReason || got.Ingress.Reason("br-home") != wantReason {
				t.Fatalf("reserved or selective default should keep the route veto: %+v", got)
			}
		})
	}
}
