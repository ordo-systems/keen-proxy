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

func TestLANConfirmationOffersIndependentCandidates(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 4, "br-extra", 0),
		testLink("bridge", 3, "br-work", 0),
		testLink("bridge", 2, "br-home", 0),
	}
	for _, link := range links {
		a := link.Attrs()
		a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")},
		3: {testIPv4("198.51.100.1/24")},
		4: {testIPv4("203.0.113.1/24")},
	}
	routes := []netlink.Route{
		{Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
		{Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Table: 701, LinkIndex: 3, Scope: netlink.SCOPE_LINK},
		{Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Table: 702, LinkIndex: 4, Scope: netlink.SCOPE_LINK},
	}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}, StrictIngress: true}
	candidates := func(scope *model.OpenWrtScope) map[string]string {
		t.Helper()
		got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, scope, false, false, false, "")
		require.NoError(t, err)
		return got.LANConfirmationCandidates
	}
	ordinary := candidates(nil)
	home, work := ordinary["br-home"], ordinary["br-work"]
	require.Len(t, ordinary, 2, "want two distinct candidates for the selected bridges only, got %v", ordinary)
	require.NotEmpty(t, home, "want two distinct candidates for the selected bridges only, got %v", ordinary)
	require.NotEmpty(t, work, "want two distinct candidates for the selected bridges only, got %v", ordinary)
	require.NotEqual(t, home, work, "want two distinct candidates for the selected bridges only, got %v", ordinary)
	scoped := candidates(&model.OpenWrtScope{Ingress: "br-work", DNSListen: "198.51.100.1:15354"})
	assert.Equal(t, map[string]string{"br-home": home}, scoped, "want the unchanged home candidate only with work scoped")
}
