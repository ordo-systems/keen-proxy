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

func TestTopologyLegacyCountsUnrelatedMultipathByTableAndFamily(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, testLink("device", 3, "wan-a", 0), testLink("device", 4, "wan-b", 0)}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	lan := model.LAN{Interface: "br-home"}
	direct := netlink.Route{
		Family: netlink.FAMILY_V4, Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK,
	}

	for _, tt := range []struct {
		name          string
		family        int
		table         int
		wantLegacy    bool
		wantCandidate bool
	}{
		{"same IPv4 table", netlink.FAMILY_V4, 700, false, false},
		{"another IPv4 table", netlink.FAMILY_V4, 711, true, true},
		{"same table number for IPv6", netlink.FAMILY_V6, 700, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			other := netlink.Route{
				Family: tt.family, Table: tt.table, Type: unix.RTN_UNICAST,
				MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}, {LinkIndex: 4}},
			}
			got, err := FromSnapshot(links, []netlink.Route{direct, other}, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			require.NoError(t, err)
			hasCandidate := got.LANConfirmationCandidates["br-home"] != ""
			assert.Equal(t, tt.wantCandidate, hasCandidate, "expert candidate present; got %v", got.LANConfirmationCandidates)
			if tt.wantLegacy {
				require.Equal(t, "br-home", got.Ingress.LegacyInterface, "unrelated multipath should leave the legacy bridge eligible: %+v", got)
				require.Equal(t, 2, got.PrimaryIfIndex, "unrelated multipath should leave the legacy bridge eligible: %+v", got)
				require.Equal(t, []string{"br-home"}, got.Ingress.Interfaces, "unrelated multipath should leave the legacy bridge eligible: %+v", got)
			} else {
				require.Empty(t, got.Ingress.LegacyInterface, "competing default in the same family/table should retain the bridge veto: %+v", got)
				require.Equal(t, 0, got.PrimaryIfIndex, "competing default in the same family/table should retain the bridge veto: %+v", got)
				require.Empty(t, got.Ingress.Interfaces, "competing default in the same family/table should retain the bridge veto: %+v", got)
				require.Contains(t, got.Ingress.Reason("br-home"), "700", "competing default in the same family/table should retain the bridge veto: %+v", got)
			}
			for _, name := range []string{"wan-a", "wan-b"} {
				assert.NotEmpty(t, got.ProtectedInterfaces[name], "missing route protection for %s: %+v", name, got)
			}
		})
	}
}
