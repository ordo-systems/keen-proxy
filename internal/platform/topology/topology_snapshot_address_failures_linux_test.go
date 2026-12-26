package topology

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	got, err := FromSnapshot(links, nil, addrs, addrErr, wanroles.View{}, lan, nil, true, false, false, "")
	require.NoError(t, err)
	wantSkipped := []IngressSkip{{Interface: "br-home", Reason: "IPv4 address unavailable: synthetic IPv4 read failure"}}
	assert.Equal(t, 0, got.PrimaryIfIndex, "want zero primary index; got %+v", got)
	assert.Equal(t, []string{"br-work"}, got.Ingress.Interfaces, "want work ingress retained; got %+v", got)
	assert.Equal(t, wantSkipped, got.Ingress.Skipped, "want primary skipped with its address error; got %+v", got)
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
			got, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, false, tt.carrier)
			require.NoError(t, err)
			assert.Equal(t, 0, got.ScopeIfIndex, "got %+v", got)
			assert.Equal(t, tt.conflict, got.ScopeCarrierConflict, "got %+v", got)
			assert.Equal(t, tt.reason, got.ScopeUnavailable, "got %+v", got)
			assert.Equal(t, []string{"br-home", "br-work"}, got.Ingress.Interfaces, "want unchanged ordinary ingress; got %+v", got)
		})
	}
}
