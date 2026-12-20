package topology

import (
	"fmt"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestTopologyDirectCustomDefaultTableAndTOS(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge}
	lan := model.LAN{Interface: "br-home"}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}

	for _, tt := range []struct {
		name        string
		table, tos  int
		wantAllowed bool
	}{
		{name: "last custom table below reserved", table: unix.RT_TABLE_COMPAT - 1, wantAllowed: true},
		{name: "first reserved table", table: unix.RT_TABLE_COMPAT},
		{name: "first custom table above reserved", table: unix.RT_TABLE_LOCAL + 1, wantAllowed: true},
		{name: "selective default in custom table", table: unix.RT_TABLE_LOCAL + 1, tos: 16},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := netlink.Route{
				Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK,
				LinkIndex: 2, Table: tt.table, Tos: tt.tos,
			}
			got, err := FromSnapshot(links, []netlink.Route{route}, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			require.NoError(t, err)
			if tt.wantAllowed {
				assert.NotEmpty(t, got.LANConfirmationCandidates["br-home"], "direct custom default should allow the bridge-only legacy exception: %+v", got)
				assert.Equal(t, "br-home", got.Ingress.LegacyInterface)
				assert.Equal(t, 2, got.PrimaryIfIndex)
				assert.Equal(t, []string{"br-home"}, got.Ingress.Interfaces)
				assert.Empty(t, got.ProtectedInterfaces["br-home"])
				return
			}
			wantReason := fmt.Sprintf("ambiguous default route in table %d", tt.table)
			assert.Empty(t, got.LANConfirmationCandidates, "reserved or selective default should keep the route veto: %+v", got)
			assert.Empty(t, got.Ingress.LegacyInterface)
			assert.Equal(t, 0, got.PrimaryIfIndex)
			assert.Empty(t, got.Ingress.Interfaces)
			assert.Equal(t, wantReason, got.ProtectedInterfaces["br-home"])
			assert.Equal(t, wantReason, got.Ingress.Reason("br-home"))
		})
	}
}
