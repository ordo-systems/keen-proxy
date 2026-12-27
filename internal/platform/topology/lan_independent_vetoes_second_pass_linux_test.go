package topology

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

const lanVetoHome = "br-home"

func TestTopologyLegacyRejectsBridgeAsDefaultInput(t *testing.T) {
	bridge := testLink("bridge", 2, lanVetoHome, 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, testLink("device", 3, "wan", 0)}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	direct := netlink.Route{
		Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, LinkIndex: 2, Table: 700, Scope: netlink.SCOPE_LINK,
	}

	for _, tt := range []struct {
		name        string
		input       int
		wantAllowed bool
	}{
		{"unrelated_input", 3, true},
		{"bridge_input", 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			other := netlink.Route{
				Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, LinkIndex: 3, ILinkIndex: tt.input, Table: 711,
			}
			got := readLANVetoSnapshot(t, links, []netlink.Route{direct, other}, addrs, nil)
			checkLANVetoLegacy(t, got, tt.wantAllowed)
		})
	}
}

func TestTopologyLANVetoesUnreliableBridgeMembers(t *testing.T) {
	bridge := testLink("bridge", 2, lanVetoHome, 0)
	portA := testLink("device", 3, "port-a", 2)
	portB := testLink("device", 4, "port-b", 2)
	links := []netlink.Link{bridge, portA, portB}
	for _, link := range links {
		a := link.Attrs()
		a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
	}
	duplicate := &netlink.Device{LinkAttrs: *portB.Attrs()}
	duplicate.Attrs().Index = 3
	routes := []netlink.Route{{
		Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, LinkIndex: 2, Table: 700, Scope: netlink.SCOPE_LINK,
	}}
	homeAddr := testIPv4("192.0.2.1/24")
	addrs := map[int][]netlink.Addr{2: {homeAddr}, 3: {testIPv4("192.0.2.2/24")}}
	malformedAddrs := map[int][]netlink.Addr{2: {homeAddr}, 3: {{
		IPNet: &net.IPNet{IP: net.IPv4(192, 0, 2, 2).To4(), Mask: net.CIDRMask(24, 128)},
	}}}

	for _, tt := range []struct {
		name        string
		links       []netlink.Link
		addrs       map[int][]netlink.Addr
		addrErr     map[int]error
		wantAllowed bool
	}{
		{"known_members", links, addrs, nil, true},
		{"member_address_family_mismatch", links, malformedAddrs, nil, false},
		{"member_address_dump_failed", links, addrs, map[int]error{3: errors.New("fixture address dump failed")}, false},
		{"duplicate_member_ifindex", []netlink.Link{bridge, portA, duplicate}, addrs, nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := readLANVetoSnapshot(t, tt.links, routes, tt.addrs, tt.addrErr)
			checkLANVetoDecision(t, got, tt.wantAllowed)
		})
	}
}

func TestTopologyLANDefaultRejectsIndirectRouteShape(t *testing.T) {
	bridge := testLink("bridge", 2, lanVetoHome, 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}

	for _, tt := range []struct {
		name        string
		via         netlink.Destination
		encap       netlink.Encap
		wantAllowed bool
	}{
		{name: "plain_on_link", wantAllowed: true},
		{name: "cross_family_next_hop", via: &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: net.ParseIP("2001:db8::1")}},
		{name: "encapsulated_default", encap: &netlink.MPLSEncap{Labels: []int{100}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			routes := []netlink.Route{{
				Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, LinkIndex: 2, Table: 700, Scope: netlink.SCOPE_LINK,
				Via: tt.via, Encap: tt.encap,
			}}
			got := readLANVetoSnapshot(t, links, routes, addrs, nil)
			checkLANVetoDecision(t, got, tt.wantAllowed)
		})
	}
}

func readLANVetoSnapshot(t *testing.T, links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, addrErr map[int]error) Topology {
	t.Helper()
	got, err := FromSnapshot(links, routes, addrs, addrErr, wanroles.View{}, model.LAN{Interface: lanVetoHome}, nil, true, true, false, "")
	require.NoError(t, err)
	return got
}

func checkLANVetoDecision(t *testing.T, got Topology, wantAllowed bool) {
	t.Helper()
	candidates := got.LANConfirmationCandidates
	if wantAllowed {
		assert.Len(t, candidates, 1, "expert candidate eligibility for %s: %v", lanVetoHome, candidates)
		assert.NotEmpty(t, candidates[lanVetoHome], "expert candidate eligibility for %s: %v", lanVetoHome, candidates)
	} else {
		assert.Empty(t, candidates, "expert candidate eligibility for %s: %v", lanVetoHome, candidates)
	}
	checkLANVetoLegacy(t, got, wantAllowed)
}

func checkLANVetoLegacy(t *testing.T, got Topology, wantAllowed bool) {
	t.Helper()
	if wantAllowed {
		assert.Equal(t, lanVetoHome, got.Ingress.LegacyInterface, "expected legacy ingress on the bridge, got %+v", got)
		assert.Equal(t, 2, got.PrimaryIfIndex, "expected legacy ingress on the bridge, got %+v", got)
		assert.Equal(t, []string{lanVetoHome}, got.Ingress.Interfaces, "expected legacy ingress on the bridge, got %+v", got)
		return
	}
	assert.Empty(t, got.Ingress.LegacyInterface, "expected no legacy ingress and the bridge route veto, got %+v", got)
	assert.Equal(t, 0, got.PrimaryIfIndex, "expected no legacy ingress and the bridge route veto, got %+v", got)
	assert.Empty(t, got.Ingress.Interfaces, "expected no legacy ingress and the bridge route veto, got %+v", got)
	assert.Equal(t, "ambiguous default route in table 700", got.Ingress.Reason(lanVetoHome), "expected no legacy ingress and the bridge route veto, got %+v", got)
}
