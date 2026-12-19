package daemon

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/vishvananda/netlink"
)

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
			if got := dnsVPNLink(tt.link, device, lan); got != tt.want {
				t.Errorf("link eligible = %t, want %t", got, tt.want)
			}
		})
	}
}
