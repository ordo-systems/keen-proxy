package topology

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		got, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, false, "provider-alt")
		require.NoError(t, err)
		return got
	}
	const familyReason = `shares a master or port with "provider-port": configured WAN interface`
	got := read()
	require.False(t, got.ScopeCarrierConflict, "family protection must not block the scoped carrier: %+v", got)
	require.Equal(t, 2, got.ScopeIfIndex, "family protection must not block the scoped carrier: %+v", got)
	require.Empty(t, got.ScopeUnavailable, "family protection must not block the scoped carrier: %+v", got)
	require.Equal(t, familyReason, got.ProtectedInterfaces["provider-br"], "family protection must not block the scoped carrier: %+v", got)
	lan.AdditionalWANs = []string{"provider-br"}
	const directReason = `scoped direct carrier "provider-alt" uses explicitly configured WAN link "provider-br"`
	got = read()
	assert.True(t, got.ScopeCarrierConflict, "explicit WAN match must block the scoped carrier: %+v", got)
	assert.Equal(t, 0, got.ScopeIfIndex)
	assert.Equal(t, directReason, got.ScopeUnavailable)
}
