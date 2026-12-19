package netfilter

import (
	"errors"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologySnapshotPrimaryAddressError(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0),
		testLink("bridge", 3, "br-work", 0),
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")},
		3: {testIPv4("198.51.100.1/24")},
	}
	addrErr := map[int]error{2: errors.New("synthetic IPv4 read failure")}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}

	got, err := topologyFromSnapshot(links, nil, addrs, addrErr, wanroles.View{}, lan, nil, true, false, "")
	wantSkipped := []IngressSkip{{Interface: "br-home", Reason: "IPv4 address unavailable: synthetic IPv4 read failure"}}
	if err != nil || got.PrimaryIfIndex != 0 ||
		!slices.Equal(got.Ingress.Interfaces, []string{"br-work"}) || !slices.Equal(got.Ingress.Skipped, wantSkipped) {
		t.Fatalf("want primary skipped with its address error, zero primary index, and work ingress retained; got %+v (%v)", got, err)
	}
}

func TestTopologySnapshotCarrierConflictPrecedesMissingScopedAddress(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0),
		testLink("bridge", 3, "br-work", 0),
		testLink("device", 4, "provider", 0),
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")},
		3: {testIPv4("198.51.100.1/24")},
	}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}, WAN: "provider"}
	scope := &model.OpenWrtScope{Ingress: "br-work", DNSListen: "198.51.100.5:15354"}

	for _, tt := range []struct {
		name     string
		carrier  string
		conflict bool
		reason   string
	}{
		{"missing address alone", "", false, `scoped DNS listen address 198.51.100.5 is not assigned to ingress "br-work"`},
		{"both failures", "provider", true, `scoped direct carrier "provider" uses explicitly configured WAN link "provider"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := topologyFromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, tt.carrier)
			if err != nil || got.ScopeIfIndex != 0 || got.ScopeCarrierConflict != tt.conflict ||
				got.ScopeUnavailable != tt.reason || !slices.Equal(got.Ingress.Interfaces, []string{"br-home", "br-work"}) {
				t.Fatalf("want unavailable scope (carrier conflict %t, reason %q) and unchanged ordinary ingress; got %+v (%v)",
					tt.conflict, tt.reason, got, err)
			}
		})
	}
}
