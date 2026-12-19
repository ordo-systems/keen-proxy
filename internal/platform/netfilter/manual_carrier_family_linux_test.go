package netfilter

import (
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestScopedDirectCarrierNeedsExplicitWANConflict(t *testing.T) {
	carrier := testLink("bridge", 3, "provider-br", 0)
	carrier.Attrs().AltNames = []string{"provider-alt"}
	links := []netlink.Link{
		testLink("bridge", 2, "br-work", 0),
		carrier,
		testLink("device", 4, "provider-port", 3),
	}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	scope := &model.OpenWrtScope{Ingress: "br-work", DNSListen: "192.0.2.1:15354"}
	lan := model.LAN{Interface: "br-work", WAN: "provider-port"}
	read := func() Topology {
		t.Helper()
		got, err := topologyFromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "provider-alt")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	const familyReason = `shares a master or port with "provider-port": configured WAN interface`
	if got := read(); got.ScopeCarrierConflict || got.ScopeIfIndex != 2 || got.ScopeUnavailable != "" ||
		got.ProtectedInterfaces["provider-br"] != familyReason {
		t.Fatalf("family protection must not block the scoped carrier: %+v", got)
	}
	lan.AdditionalWANs = []string{"provider-br"}
	const directReason = `scoped direct carrier "provider-alt" uses explicitly configured WAN link "provider-br"`
	if got := read(); !got.ScopeCarrierConflict || got.ScopeIfIndex != 0 || got.ScopeUnavailable != directReason {
		t.Fatalf("explicit WAN match must block the scoped carrier: %+v", got)
	}
}
