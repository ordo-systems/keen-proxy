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

func TestTopologyBridgeIdentityRejectsNestedMembership(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
	}
	for _, tt := range []struct {
		name        string
		portMaster  int
		wantAllowed bool
	}{
		{name: "both members directly on the bridge", portMaster: 2, wantAllowed: true},
		{name: "ethernet port below the bond member", portMaster: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bridge := testLink("bridge", 2, "br-home", 0)
			bond := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "lan-bond", Index: 3, MasterIndex: 2}}
			port := testLink("device", 4, "lan-port", tt.portMaster)
			links := []netlink.Link{port, bridge, bond}
			for _, link := range links {
				a := link.Attrs()
				a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
			}
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			require.NoError(t, err)
			if tt.wantAllowed {
				assert.NotEmpty(t, got.LANConfirmationCandidates["br-home"], "known flat membership should allow a candidate: %+v", got)
				assert.Equal(t, "br-home", got.Ingress.LegacyInterface, "known flat membership should allow the legacy bridge exception: %+v", got)
				assert.Equal(t, 2, got.PrimaryIfIndex)
				assert.Equal(t, []string{"br-home"}, got.Ingress.Interfaces)
				return
			}
			const reason = "ambiguous default route in table 700"
			assert.Empty(t, got.LANConfirmationCandidates, "nested membership should keep the bridge veto without a confirmation candidate: %+v", got)
			assert.Empty(t, got.Ingress.LegacyInterface)
			assert.Equal(t, 0, got.PrimaryIfIndex)
			assert.Empty(t, got.Ingress.Interfaces)
			assert.Equal(t, reason, got.Ingress.Reason("br-home"))
		})
	}
}
