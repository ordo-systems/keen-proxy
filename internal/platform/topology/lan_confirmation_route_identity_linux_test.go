package topology

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestLANConfirmationBindsEligibleRouteIdentity(t *testing.T) {
	const name = "br-home"
	bridge := testLink("bridge", 2, name, 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24"), testIPv4("192.0.2.2/24")}}
	route := netlink.Route{
		Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, LinkIndex: 2,
		Table: 700, Protocol: unix.RTPROT_STATIC, Scope: netlink.SCOPE_LINK,
		Src: net.IPv4(192, 0, 2, 1),
	}
	lan := model.LAN{Interface: name, StrictIngress: true}
	read := func(t *testing.T, route netlink.Route) Topology {
		t.Helper()
		got, err := FromSnapshot(links, []netlink.Route{route}, addrs, nil, wanroles.View{}, lan, nil, true, false, false, "")
		require.NoError(t, err)
		return got
	}

	unconfirmed := read(t, route)
	token := unconfirmed.LANConfirmationCandidates[name]
	require.NotEmpty(t, token, "want an eligible route pending confirmation, got %+v", unconfirmed)
	require.Empty(t, unconfirmed.Ingress.Interfaces, "want an eligible route pending confirmation, got %+v", unconfirmed)
	lan.ConfirmedLANs = map[string]string{name: token}
	got := read(t, route)
	require.Equal(t, []string{name}, got.Ingress.Interfaces, "matching confirmation did not admit the unchanged route: %+v", got)
	require.Equal(t, 2, got.PrimaryIfIndex, "matching confirmation did not admit the unchanged route: %+v", got)

	for _, tt := range []struct {
		name   string
		change func(*netlink.Route)
	}{
		{"table", func(r *netlink.Route) { r.Table = 701 }},
		{"protocol", func(r *netlink.Route) { r.Protocol = unix.RTPROT_BOOT }},
		{"preferred_source", func(r *netlink.Route) { r.Src = net.IPv4(192, 0, 2, 2) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := route
			tt.change(&changed)
			got := read(t, changed)
			candidate := got.LANConfirmationCandidates[name]
			assert.NotEmpty(t, candidate, "want a new candidate and the stale route veto, got %+v", got)
			assert.NotEqual(t, token, candidate, "want a new candidate and the stale route veto, got %+v", got)
			assert.Empty(t, got.Ingress.Interfaces)
			assert.Equal(t, 0, got.PrimaryIfIndex)
			assert.Contains(t, got.Ingress.Reason(name), "confirmation no longer matches")
		})
	}
}
