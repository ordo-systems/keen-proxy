package netfilter

import (
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologySnapshotReturnsPrefixError(t *testing.T) {
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0),
		testLink("device", 4, "uplink", 0),
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
	}
	dst := testIPv4("192.0.2.0/24").IPNet
	routes := []netlink.Route{
		{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Priority: 10},
		{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Priority: 10},
	}

	got, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, false, "")
	if err == nil || !strings.Contains(err.Error(), "192.0.2.0/24") || !strings.Contains(err.Error(), "equal-metric") {
		t.Fatalf("want the conflicting prefix error, got %v", err)
	}
	if !reflect.DeepEqual(got, Topology{}) {
		t.Fatalf("prefix failure published partial topology: %+v", got)
	}
}

func TestTopologyLegacyRequiresKnownBridgeIdentity(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	bridge := testLink("bridge", 2, "br-home", 0)
	port := testLink("veth", 3, "home-port", 2)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, port}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{
		{Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
	}
	read := func() Topology {
		t.Helper()
		got, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	got := read()
	if len(got.Ingress.Interfaces) != 0 || got.Ingress.LegacyInterface != "" || got.PrimaryIfIndex != 0 ||
		!strings.Contains(got.Ingress.Reason("br-home"), "700") {
		t.Fatalf("bridge with an unidentified member lost its route veto: %+v", got)
	}

	port.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 3}
	got = read()
	if !slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) || got.Ingress.LegacyInterface != "br-home" ||
		got.PrimaryIfIndex != 2 || got.ProtectedInterfaces["home-port"] == "" {
		t.Fatalf("known bridge should receive the bridge-only legacy exception: %+v", got)
	}
}

func TestProtectedPrefixesRestoresMoreSpecificLAN(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("device", 3, "uplink", 0)}
	routes := []netlink.Route{
		{Dst: testIPv4("192.0.2.192/26").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2},
		{Dst: testIPv4("192.0.2.0/24").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2},
		{Dst: testIPv4("192.0.2.128/25").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 3},
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.192/26")}
	got, err := snapshotProtectedPrefixes(links, routes, lan)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("protected prefixes = %v (%v), want %v", got, err, want)
	}
}
