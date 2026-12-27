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

func TestTopologyLANDefaultRequiresStandaloneBridge(t *testing.T) {
	const name = "br-home"
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{{
		Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK,
	}}
	lan := model.LAN{Interface: name}
	for _, tt := range []struct {
		name           string
		kind           string
		master, parent int
		wantAllowed    bool
	}{
		{name: "standalone", kind: "bridge", wantAllowed: true},
		{name: "not_a_bridge", kind: "device"},
		{name: "has_master", kind: "bridge", master: 3},
		{name: "has_parent", kind: "bridge", parent: 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := testLink(tt.kind, 2, name, tt.master)
			link.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
			link.Attrs().ParentIndex = tt.parent
			links := []netlink.Link{link, testLink("bridge", 3, "br-master", 0), testLink("device", 4, "carrier", 0)}
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, false, "")
			require.NoError(t, err)
			if tt.wantAllowed {
				assert.NotEmpty(t, got.LANConfirmationCandidates[name], "want expert eligibility and legacy ingress for the standalone bridge, got %+v", got)
				assert.Equal(t, name, got.Ingress.LegacyInterface)
				assert.Equal(t, []string{name}, got.Ingress.Interfaces)
				assert.Equal(t, 2, got.PrimaryIfIndex)
			} else {
				assert.Empty(t, got.LANConfirmationCandidates, "non-standalone link lost its route veto or became confirmable: %+v", got)
				assert.Empty(t, got.Ingress.LegacyInterface)
				assert.Empty(t, got.Ingress.Interfaces)
				assert.Equal(t, 0, got.PrimaryIfIndex)
				assert.Contains(t, got.Ingress.Reason(name), "table 700")
			}
		})
	}
}
