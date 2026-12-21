package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

func TestDialDNSRouterVPNRejectsUnsupportedAddress(t *testing.T) {
	const device = "vpn-test"
	const want = `DNS interface "vpn-test" is not a verified outbound VPN`
	for _, tc := range []struct {
		name, address string
	}{
		{name: "absent"},
		{name: "broadcast", address: "255.255.255.255:853"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A non-network label keeps regressions from attempting an actual dial.
			conn, err := dialDNSRouterVPN(t.Context(), "", tc.address, device, model.LAN{})
			require.True(t, conn == nil, "dialDNSRouterVPN(%q) conn: %T", tc.address, conn)
			require.EqualError(t, err, want, "dialDNSRouterVPN(%q)", tc.address)
		})
	}
}

func TestDNSVPNLinkSyntheticEligibility(t *testing.T) {
	const device = "wg-fixture"
	const wan = "wan-fixture"
	lan := model.LAN{AdditionalWANs: []string{wan}}
	// Link values are data fixtures only; this calls the pure predicate, not a handle.
	for _, tt := range []struct {
		name string
		link netlink.Link
		want bool
	}{
		{"standalone_wireguard", &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: device}}, true},
		{"same_name_wrong_kind", &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: device}}, false},
		{"enslaved_wireguard", &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: device, MasterIndex: 7}}, false},
		{"different_canonical_name", &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg-other"}}, false},
		{"wan_altname", &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: device, AltNames: []string{wan}}}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, dnsVPNLink(tt.link, device, lan), "link eligible")
		})
	}
}
