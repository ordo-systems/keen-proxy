package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSRouterVPNExcludesManualWANViaAltName(t *testing.T) {
	lan := model.LAN{Interface: "br-lan", WAN: "wan-provider", AdditionalWANs: []string{"wan-backup"}}
	for _, tc := range []struct {
		name     string
		aliases  []string
		excluded bool
	}{
		{name: "br-lan", excluded: true},
		{name: "wan-backup", excluded: true},
		{name: "wg-primary", aliases: []string{"internal-label", "wan-provider"}, excluded: true},
		{name: "wg-backup", aliases: []string{"wan-backup"}, excluded: true},
		{name: "wg-company", aliases: []string{"vpn-company"}},
	} {
		assert.Equal(t, tc.excluded, dnsVPNExcluded(lan, tc.name, tc.aliases), "%s aliases %v", tc.name, tc.aliases)
	}
}

func TestDNSRouterVPNPolicyChangesWhenWANExclusionsChange(t *testing.T) {
	cfg := &model.Config{
		Connections: []model.Connection{{
			ID: "router-vpn", Type: model.ConnSingBox,
			Outbound: map[string]any{"type": "direct", "bind_interface": "wg-primary"},
		}},
		DNS: model.DNS{Route: "connection", Connection: "router-vpn"},
	}
	draft := cfg.Clone()
	draft.LAN.AdditionalWANs = []string{"wan-backup"}
	require.True(t, dnsRouterVPNPolicyChanged(cfg, draft), "an existing DNS listener would retain its previous WAN exclusions")
	require.False(t, dnsRouterVPNPolicyChanged(draft, draft.Clone()), "unchanged DNS policy should not rebuild the listener")
}
