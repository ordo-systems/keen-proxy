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

	got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, false, "")
	require.ErrorContains(t, err, "192.0.2.0/24", "want the conflicting prefix error")
	require.ErrorContains(t, err, "equal-metric", "want the conflicting prefix error")
	assert.Equal(t, Topology{}, got, "prefix failure published partial topology")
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
		got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
		require.NoError(t, err)
		return got
	}

	got := read()
	require.Empty(t, got.Ingress.Interfaces, "bridge with an unidentified member lost its route veto: %+v", got)
	require.Empty(t, got.Ingress.LegacyInterface, "bridge with an unidentified member lost its route veto: %+v", got)
	require.Equal(t, 0, got.PrimaryIfIndex, "bridge with an unidentified member lost its route veto: %+v", got)
	require.Contains(t, got.Ingress.Reason("br-home"), "700", "bridge with an unidentified member lost its route veto: %+v", got)

	port.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 3}
	got = read()
	assert.Equal(t, []string{"br-home"}, got.Ingress.Interfaces, "known bridge should receive the bridge-only legacy exception: %+v", got)
	assert.Equal(t, "br-home", got.Ingress.LegacyInterface)
	assert.Equal(t, 2, got.PrimaryIfIndex)
	assert.NotEmpty(t, got.ProtectedInterfaces["home-port"])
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
	got, err := SnapshotProtectedPrefixes(links, routes, lan)
	require.NoError(t, err)
	assert.Equal(t, want, got, "protected prefixes")
}
