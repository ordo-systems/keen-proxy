package api

import (
	"net"
	"reflect"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

func TestDescribeInterfacesRegression(t *testing.T) {
	const (
		unselected = "Not configured for interception."
		missing    = "Interface is missing and is not configured for interception."
		unknown    = "Interface is missing; installed ingress state is unknown."
		active     = "Interception is installed on this interface."
		manual     = "configured WAN interface"
	)
	t.Run("discovery and installed evidence", func(t *testing.T) {
		rows := []routerInterface{
			{Name: "wg-policy", Label: "stale firmware label", Kind: "wireguard", Role: "vpn-candidate"},
			{Name: "wan0", Label: "old label", Up: true, Kind: "wireguard", Role: "lan"},
			{Name: "wg-manual", Kind: "wireguard", Role: "vpn-candidate"},
			{Name: "lan-skipped", Kind: "wireguard", Role: "lan"},
			{Name: "lan-active", Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.0.2.0/24"}},
			{Name: "lan-ordinary", Kind: "bridge", Role: "lan"},
			{Name: "ghost-shown", Label: "old ghost", Kind: "wireguard", Missing: true},
			{Name: "wg-rejected", Kind: "wireguard", Role: "wan", DNSVPN: true},
			{Name: "plain", Label: "old plain", Kind: "ether", Role: "lan", LegacyIngressException: true, DiscoveryWarning: "stale"},
		}
		lan := model.LAN{
			Interface:            "ghost-lan",
			AdditionalInterfaces: []string{"lan-active", "lo", "ghost-lan", "lan-skipped", "lan-ordinary"},
			AdditionalWANs:       []string{"wan0", "alias-only", "kernel-only", "ghost-wan"},
		}
		links := []net.Interface{
			{Index: 1, Name: "lo", Flags: net.FlagLoopback},
			{Index: 2, Name: "wan0"},
			{Index: 3, Name: "alias-device"},
			{Index: 4, Name: "wg-manual"},
			{Index: 5, Name: "kernel-only"},
		}
		topology := interfaceTopology{
			links: map[int]kernelInterface{
				2: {name: "wan0"},
				3: {name: "alias-device", aliases: []string{"alias-only"}},
				4: {name: "wg-manual", master: 3},
			},
		}
		roles := wanroles.View{
			Labels: map[string]string{
				"wan0": "WAN label", "plain": "Firmware label", "ghost-shown": "ignore me",
			},
			Protected: map[string]string{
				"wg-policy": "policy egress", "wan0": "detected WAN", "wg-manual": "lower-priority evidence",
				"lan-skipped": "uplink discovery", "ghost-shown": "ignore me", "ghost-wan": "unseen firmware",
				"ghost-lan": "unseen firmware",
			},
		}
		applied := netfilter.IngressSelection{
			Interfaces:      []string{"lan-active", "lan-ordinary", "lan-skipped", "ghost-lan", "plain"},
			Skipped:         []netfilter.IngressSkip{{Interface: "lan-skipped", Reason: "snapshot skip"}},
			LegacyInterface: "lan-active",
		}
		var verified []string
		got := describeInterfaces(rows, links, topology, lan, roles, applied, true, func(name string) bool {
			verified = append(verified, name)
			return name == "wg-policy"
		})
		want := []routerInterface{
			{Name: "wg-policy", Kind: "wireguard", Role: "wan", DNSVPN: true,
				Ingress: "unselected", IngressReason: unselected, DiscoveryWarning: "policy egress"},
			{Name: "wan0", Label: "WAN label", Up: true, Kind: "wireguard", Role: "wan",
				Ingress: "unselected", IngressReason: unselected, DiscoveryWarning: manual},
			{Name: "wg-manual", Kind: "wireguard", Role: "wan", Ingress: "unselected", IngressReason: unselected,
				DiscoveryWarning: `shares a master or port with "alias-device": matches configured WAN alternative name "alias-only"`},
			{Name: "lan-skipped", Kind: "wireguard", Role: "wan", Ingress: "skipped", IngressReason: "snapshot skip",
				DiscoveryWarning: "uplink discovery"},
			{Name: "lan-active", Kind: "bridge", Role: "lan", IPv4Subnets: []string{"192.0.2.0/24"},
				Ingress: "active", IngressReason: active, LegacyIngressException: true},
			{Name: "lan-ordinary", Kind: "bridge", Role: "lan", Ingress: "active", IngressReason: active},
			{Name: "ghost-shown", Label: "old ghost", Kind: "wireguard", Missing: true,
				Ingress: "unselected", IngressReason: missing},
			{Name: "wg-rejected", Kind: "wireguard", Role: "wan", Ingress: "unselected", IngressReason: unselected,
				DiscoveryWarning: "interface discovery reports uplink evidence"},
			{Name: "plain", Label: "Firmware label", Kind: "ether", Role: "lan", Ingress: "unselected", IngressReason: unselected},
			{Name: "ghost-lan", Missing: true, Ingress: "unknown", IngressReason: unknown},
			{Name: "ghost-wan", Role: "wan", Missing: true, Ingress: "unselected", IngressReason: missing, DiscoveryWarning: manual},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("described rows:\n got: %+v\nwant: %+v", got, want)
		}
		if !slices.Equal(verified, []string{"wg-policy", "wg-rejected"}) {
			t.Errorf("DNS VPN callback order/eligibility: %v", verified)
		}
		if !slices.Equal(lan.AdditionalWANs, []string{"wan0", "alias-only", "kernel-only", "ghost-wan"}) {
			t.Errorf("alias filtering modified configured WANs: %v", lan.AdditionalWANs)
		}
		if roles.Protected["wg-manual"] != "lower-priority evidence" || roles.Protected["wan0"] != "detected WAN" {
			t.Errorf("manual evidence modified firmware metadata: %v", roles.Protected)
		}
	})

	t.Run("append order and row backing storage", func(t *testing.T) {
		lan := model.LAN{
			Interface:            "z-lan",
			AdditionalInterfaces: []string{"", "a-lan", "z-lan"},
			WAN:                  "z-wan",
			AdditionalWANs:       []string{"a-wan"},
		}
		original := routerInterface{Name: "present", Role: "lan"}
		wantPresent := routerInterface{Name: "present", Role: "lan", Ingress: "unselected", IngressReason: unselected}
		for _, tc := range []struct {
			name       string
			capacity   int
			wantSource routerInterface
		}{
			{name: "spare capacity", capacity: 5, wantSource: wantPresent},
			{name: "full capacity", capacity: 1, wantSource: original},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rows := make([]routerInterface, 1, tc.capacity)
				rows[0] = original
				got := describeInterfaces(rows, nil, interfaceTopology{}, lan, wanroles.View{}, netfilter.IngressSelection{}, false, func(name string) bool {
					t.Errorf("unexpected DNS VPN verification of %q", name)
					return false
				})
				want := []routerInterface{
					wantPresent,
					{Name: "z-lan", Missing: true, Ingress: "unknown", IngressReason: unknown},
					{Name: "a-lan", Missing: true, Ingress: "unknown", IngressReason: unknown},
					{Name: "z-wan", Role: "wan", Missing: true, Ingress: "unselected", IngressReason: missing, DiscoveryWarning: manual},
					{Name: "a-wan", Role: "wan", Missing: true, Ingress: "unselected", IngressReason: missing, DiscoveryWarning: manual},
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("rows and placeholders:\n got: %+v\nwant: %+v", got, want)
				}
				if !reflect.DeepEqual(rows[0], tc.wantSource) {
					t.Errorf("input row = %+v, want %+v", rows[0], tc.wantSource)
				}
			})
		}
	})
}
