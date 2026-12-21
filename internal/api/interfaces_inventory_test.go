package api

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClassifyInterfaceRegression(t *testing.T) {
	const name = "test-link"
	primary := model.LAN{Interface: name}
	additional := model.LAN{AdditionalInterfaces: []string{"other-link", name}}
	for _, tc := range []struct {
		label                   string
		kernelKind              string
		master                  int
		ndm                     ndmInterface
		lan                     model.LAN
		routes, route, blockLAN bool
		wantKind, wantRole      string
	}{
		{label: "configured WAN wins over inferred server", ndm: ndmInterface{wireguard: true, vpnServer: true}, lan: model.LAN{WAN: name}, wantKind: "wireguard", wantRole: "wan"},
		{label: "additional WAN selects even unknown kinds", kernelKind: "ppp", lan: model.LAN{AdditionalWANs: []string{"other-link", name}}, wantKind: "ppp", wantRole: "wan"},
		{label: "manual WAN requires a name match", kernelKind: "ppp", lan: model.LAN{WAN: "other-link"}, wantKind: "ppp"},
		{label: "server uses inferred kind and outranks enrollment and routes", ndm: ndmInterface{wireguard: true, vpnServer: true, defaultGW: true}, lan: primary, route: true, blockLAN: true, wantKind: "wireguard", wantRole: "vpn-server"},
		{label: "kernel WireGuard needs no firmware kind hint when server is known", kernelKind: "wireguard", ndm: ndmInterface{vpnServer: true}, wantKind: "wireguard", wantRole: "vpn-server"},
		{label: "enslaved server does not fall back", kernelKind: "wireguard", master: 42, ndm: ndmInterface{vpnServer: true}, wantKind: "wireguard"},
		{label: "server hint on another tunnel suppresses candidate fallback", kernelKind: "tun", ndm: ndmInterface{wireguard: true, vpnServer: true}, wantKind: "tun"},
		{label: "server hint on bridge suppresses routed fallback", kernelKind: "bridge", ndm: ndmInterface{vpnServer: true, defaultGW: true}, routes: true, wantKind: "bridge"},
		{label: "firmware infers unknown tunnel kind", ndm: ndmInterface{wireguard: true}, wantKind: "wireguard", wantRole: "vpn-candidate"},
		{label: "default route and LAN veto do not turn a tunnel into an uplink", kernelKind: "wireguard", route: true, blockLAN: true, wantKind: "wireguard", wantRole: "vpn-candidate"},
		{label: "tun with firmware default gateway is still a tunnel", kernelKind: "tun", ndm: ndmInterface{defaultGW: true}, wantKind: "tun", wantRole: "vpn-candidate"},
		{label: "tap is a tunnel", kernelKind: "tap", wantKind: "tap", wantRole: "vpn-candidate"},
		{label: "tuntap is a tunnel", kernelKind: "tuntap", wantKind: "tuntap", wantRole: "vpn-candidate"},
		{label: "enslaved tunnel is not a candidate", kernelKind: "tap", master: 42, wantKind: "tap"},
		{label: "primary ingress tunnel is not a candidate", kernelKind: "tun", lan: primary, wantKind: "tun"},
		{label: "additional ingress tunnel is not a candidate", kernelKind: "wireguard", lan: additional, wantKind: "wireguard"},
		{label: "firmware WireGuard cannot replace a known conflicting kind or infer LAN", kernelKind: "bridge", ndm: ndmInterface{wireguard: true}, routes: true, wantKind: "bridge"},
		{label: "firmware WireGuard conflict suppresses uplink too", kernelKind: "ether", ndm: ndmInterface{wireguard: true, defaultGW: true}, route: true, wantKind: "ether"},
		{label: "kernel default route wins over inferred LAN", kernelKind: "bridge", routes: true, route: true, wantKind: "bridge", wantRole: "wan"},
		{label: "firmware gateway wins over inferred LAN", kernelKind: "vlan", ndm: ndmInterface{defaultGW: true}, lan: primary, routes: true, wantKind: "vlan", wantRole: "wan"},
		{label: "default route does not require full route knowledge or standalone link", kernelKind: "ether", master: 42, route: true, blockLAN: true, wantKind: "ether", wantRole: "wan"},
		{label: "bridge needs no explicit enrollment", kernelKind: "bridge", routes: true, wantKind: "bridge", wantRole: "lan"},
		{label: "primary ether can be inferred as LAN", kernelKind: "ether", lan: primary, routes: true, wantKind: "ether", wantRole: "lan"},
		{label: "primary VLAN can be inferred as LAN", kernelKind: "vlan", lan: primary, routes: true, wantKind: "vlan", wantRole: "lan"},
		{label: "primary bond can be inferred as LAN", kernelKind: "bond", lan: primary, routes: true, wantKind: "bond", wantRole: "lan"},
		{label: "additional enrollment alone is not LAN evidence", kernelKind: "ether", lan: additional, routes: true, wantKind: "ether"},
		{label: "unknown routes prevent LAN inference", kernelKind: "bridge", wantKind: "bridge"},
		{label: "LAN veto prevents inference", kernelKind: "bridge", routes: true, blockLAN: true, wantKind: "bridge"},
		{label: "enslaved bridge is not inferred as LAN", kernelKind: "bridge", master: 42, routes: true, wantKind: "bridge"},
		{label: "unrecognized kind ignores even positive route and primary evidence", kernelKind: "veth", lan: primary, routes: true, route: true, wantKind: "veth"},
		{label: "missing kind without firmware evidence remains missing"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			row := routerInterface{Name: name, Label: "Synthetic label", Up: true, Kind: "stale"}
			classifyInterface(&row, kernelInterface{kind: tc.kernelKind, master: tc.master}, tc.ndm, tc.lan, tc.routes, tc.route, tc.blockLAN)
			require.Equal(t, tc.wantKind, row.Kind)
			require.Equal(t, tc.wantRole, row.Role)
			require.Equal(t, name, row.Name, "classification changed inventory identity")
			require.Equal(t, "Synthetic label", row.Label, "classification changed inventory identity")
			require.True(t, row.Up, "classification changed inventory identity")
		})
	}
}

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
		ifaceTopo := interfaceTopology{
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
		applied := topology.IngressSelection{
			Interfaces:      []string{"lan-active", "lan-ordinary", "lan-skipped", "ghost-lan", "plain"},
			Skipped:         []topology.IngressSkip{{Interface: "lan-skipped", Reason: "snapshot skip"}},
			LegacyInterface: "lan-active",
		}
		var verified []string
		got := describeInterfaces(rows, links, ifaceTopo, lan, roles, applied, true, func(name string) bool {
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
		assert.Equal(t, want, got, "described rows")
		assert.Equal(t, []string{"wg-policy", "wg-rejected"}, verified, "DNS VPN callback order/eligibility")
		assert.Equal(t, []string{"wan0", "alias-only", "kernel-only", "ghost-wan"}, []string(lan.AdditionalWANs), "alias filtering modified configured WANs")
		assert.Equal(t, "lower-priority evidence", roles.Protected["wg-manual"], "manual evidence modified firmware metadata: %v", roles.Protected)
		assert.Equal(t, "detected WAN", roles.Protected["wan0"], "manual evidence modified firmware metadata: %v", roles.Protected)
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
				got := describeInterfaces(rows, nil, interfaceTopology{}, lan, wanroles.View{}, topology.IngressSelection{}, false, func(name string) bool {
					assert.Failf(t, "unexpected DNS VPN verification", "name=%q", name)
					return false
				})
				want := []routerInterface{
					wantPresent,
					{Name: "z-lan", Missing: true, Ingress: "unknown", IngressReason: unknown},
					{Name: "a-lan", Missing: true, Ingress: "unknown", IngressReason: unknown},
					{Name: "z-wan", Role: "wan", Missing: true, Ingress: "unselected", IngressReason: missing, DiscoveryWarning: manual},
					{Name: "a-wan", Role: "wan", Missing: true, Ingress: "unselected", IngressReason: missing, DiscoveryWarning: manual},
				}
				assert.Equal(t, want, got, "rows and placeholders")
				assert.Equal(t, tc.wantSource, rows[0], "input row")
			})
		}
	})
}

func TestRouterInterfaceInventoryAddressSources(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "z-replacement", Flags: net.FlagUp},
		{Index: 2, Name: "empty"},
		{Index: 3, Name: "lo", Flags: net.FlagLoopback},
		{Index: 4, Name: "a-bridge"},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "gone", kind: "bridge"},
			2: {name: "empty", kind: "bridge"},
			4: {name: "a-bridge", kind: "bridge"},
		},
		ipv4Addrs: map[int][]interfaceAddress{
			1: {{prefix: netip.MustParsePrefix("192.0.2.8/24"), usableSubnet: true}},
			4: {
				{prefix: netip.MustParsePrefix("198.51.100.6/25"), usableSubnet: true},
				{prefix: netip.MustParsePrefix("198.51.100.65/26"), usableSubnet: true},
				{prefix: netip.MustParsePrefix("198.51.100.44/24"), usableSubnet: true},
				{prefix: netip.MustParsePrefix("198.51.100.22/24"), usableSubnet: true},
			},
		},
		defaults:    map[int]bool{1: true},
		routesKnown: true,
	}
	ndm := map[netip.Addr]ndmInterface{
		netip.MustParseAddr("192.0.2.8"):     {record: 1, label: "Not an interface prefix", wireguard: true},
		netip.MustParseAddr("192.0.2.9"):     {record: 2, label: "Replacement"},
		netip.MustParseAddr("198.51.100.65"): {record: 3, systemName: "a-bridge", label: "Firmware uplink", defaultGW: true},
	}
	var calls []string
	fallback := func(link *net.Interface) ([]net.Addr, error) {
		calls = append(calls, link.Name)
		if link.Name == "z-replacement" {
			return []net.Addr{
				&net.IPAddr{IP: net.IPv4(192, 0, 2, 8)},
				&net.IPNet{IP: net.IPv4(192, 0, 2, 9), Mask: net.CIDRMask(32, 32)},
			}, nil
		}
		return nil, nil
	}
	want := []routerInterface{
		{Name: "a-bridge", Kind: "bridge", Role: "wan", IPv4Subnets: []string{"198.51.100.0/24", "198.51.100.0/25", "198.51.100.64/26"}},
		{Name: "empty", Kind: "bridge", Role: "lan"},
		{Name: "z-replacement", Up: true, Label: "Replacement"},
	}
	assert.Equal(t, want, interfaceInventory(links, topology, ndm, model.LAN{}, fallback), "inventory")
	assert.Equal(t, []string{"z-replacement", "lo"}, calls, "fallback calls")

	calls = nil
	want[0].Role = "lan"
	want[2].Label = ""
	assert.Equal(t, want, interfaceInventory(links, topology, map[netip.Addr]ndmInterface{}, model.LAN{}, fallback), "inventory without NDM")
	assert.Empty(t, calls, "fallback called without NDM")
}

func TestRouterInterfaceInventoryIncompleteAddresses(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "lookup-error"},
		{Index: 2, Name: "label-only"},
		{Index: 3, Name: "wan-hint"},
		{Index: 4, Name: "wg-hint"},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "lookup-error", kind: "bridge"},
			2: {name: "label-only", kind: "bridge"},
			3: {name: "wan-hint", kind: "bridge"},
			4: {name: "wg-hint", kind: "bridge"},
		},
		routesKnown: true,
	}
	ndm := map[netip.Addr]ndmInterface{
		netip.MustParseAddr("192.0.2.1"): {record: 1, defaultGW: true},
		netip.MustParseAddr("192.0.2.2"): {record: 2, label: "Requires a complete lookup"},
		netip.MustParseAddr("192.0.2.3"): {record: 3, systemName: "wan-hint", defaultGW: true},
		netip.MustParseAddr("192.0.2.4"): {record: 4, wireguard: true},
	}
	var calls []string
	fallback := func(link *net.Interface) ([]net.Addr, error) {
		calls = append(calls, link.Name)
		addrs := []net.Addr{&net.IPNet{IP: net.IPv4(192, 0, 2, byte(link.Index)), Mask: net.CIDRMask(24, 32)}}
		if link.Name == "lookup-error" {
			return addrs, errors.New("incomplete address lookup")
		}
		return addrs, nil
	}
	want := []routerInterface{
		{Name: "label-only", Kind: "bridge", Role: "lan"},
		{Name: "lookup-error", Kind: "bridge", Role: "lan"},
		{Name: "wan-hint", Kind: "bridge"},
		{Name: "wg-hint", Kind: "bridge"},
	}
	assert.Equal(t, want, interfaceInventory(links, topology, ndm, model.LAN{}, fallback), "inventory")
	assert.Equal(t, []string{"lookup-error", "label-only", "wan-hint", "wg-hint"}, calls, "fallback calls")
}

func TestRouterInterfaceInventoryAmbiguity(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "labels"},
		{Index: 2, Name: "first"},
		{Index: 3, Name: "lo", Flags: net.FlagLoopback},
		{Index: 4, Name: "last"},
		{Index: 5, Name: "repeated"},
	}
	p1 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.1/32")}
	p2 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.2/32")}
	p3 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.3/32")}
	p4 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.4/32")}
	p5 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.5/32")}
	p6 := interfaceAddress{prefix: netip.MustParsePrefix("192.0.2.6/32")}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "labels", kind: "bridge"}, 2: {name: "first"}, 3: {name: "lo"},
			4: {name: "last"}, 5: {name: "repeated"},
		},
		ipv4Addrs:   map[int][]interfaceAddress{1: {p1, p2, p3}, 2: {p4, p5}, 3: {p4, p5}, 4: {p5}, 5: {p6, p6}},
		routesKnown: true,
	}
	ndm := map[netip.Addr]ndmInterface{
		p1.prefix.Addr(): {record: 1, label: "One", defaultGW: true},
		p2.prefix.Addr(): {record: 2, label: "Two"},
		p3.prefix.Addr(): {record: 3, label: "Three"},
		p4.prefix.Addr(): {record: 4, label: "Also owned by loopback"},
		p5.prefix.Addr(): {record: 5, label: "Owned by three links"},
		p6.prefix.Addr(): {record: 6, label: "Repeated on one link"},
	}
	want := []routerInterface{
		{Name: "first"},
		{Name: "labels", Kind: "bridge"},
		{Name: "last"},
		{Name: "repeated", Label: "Repeated on one link"},
	}
	require.Equal(t, want, interfaceInventory(links, topology, ndm, model.LAN{}, nil), "inventory")
}

func TestRouterInterfaceInventoryEmpty(t *testing.T) {
	for _, links := range [][]net.Interface{nil, {{Name: "lo", Flags: net.FlagLoopback}}} {
		got := interfaceInventory(links, interfaceTopology{}, nil, model.LAN{}, nil)
		assert.NotNil(t, got, "inventory for links %v, want a non-nil empty slice", links)
		assert.Empty(t, got, "inventory for links %v, want a non-nil empty slice", links)
	}
}

func TestInterfaceUplinkWarningProjection(t *testing.T) {
	links := []net.Interface{
		{Index: 1, Name: "wan-main"},
		{Index: 2, Name: "port-glue"},
		{Index: 3, Name: "port-leaf"},
		{Index: 4, Name: "wan-other"},
		{Index: 10, Name: "hub"},
		{Index: 11, Name: "z-firmware"},
		{Index: 12, Name: "m-route"},
		{Index: 13, Name: "a-firmware"},
		{Index: 14, Name: "rebased-index"},
		{Index: 15, Name: "route-leaf"},
		{Index: 16, Name: "solo-vpn"},
		{Index: 18, Name: "stale-master-port"},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1:  {name: "wan-main", aliases: []string{"wan-alt", "wan-alt-later"}},
			2:  {name: "port-glue", master: 1},
			3:  {name: "port-leaf", master: 2},
			4:  {name: "wan-other", aliases: []string{"backup-new", "backup-old", "not-selected"}},
			10: {name: "hub"},
			11: {name: "z-firmware", master: 10},
			12: {name: "m-route", master: 10},
			13: {name: "a-firmware", master: 10},
			14: {name: "old-port", master: 10, aliases: []string{"rebased-alt"}},
			15: {name: "route-leaf", master: 10},
			16: {name: "solo-vpn", kind: "wireguard"},
			18: {name: "stale-master-port", master: 14},
		},
		defaults: map[int]bool{2: true, 11: true, 12: true, 14: true, 16: true, 18: true},
	}
	lan := model.LAN{
		WAN:            "wan-main",
		AdditionalWANs: []string{"wan-alt-later", "backup-old", "wan-alt", "backup-new", "rebased-alt"},
	}
	detected := map[string]string{
		"port-glue":  "firmware reason for manual port",
		"z-firmware": "z uplink evidence",
		"a-firmware": "a uplink evidence",
	}
	originalDetected := maps.Clone(detected)
	warnings, manual, aliases := interfaceUplinkWarnings(links, topology, lan, detected)

	const manualFamily = `shares a master or port with "wan-main": configured WAN interface`
	const firmwareFamily = `shares a master or port with "a-firmware": a uplink evidence`
	wantManual := map[string]string{
		"wan-main":  "configured WAN interface",
		"port-glue": manualFamily,
		"port-leaf": manualFamily,
		"wan-other": `matches configured WAN alternative name "backup-old"`,
	}
	wantWarnings := map[string]string{
		"wan-main":   "configured WAN interface",
		"port-glue":  manualFamily,
		"port-leaf":  manualFamily,
		"wan-other":  `matches configured WAN alternative name "backup-old"`,
		"a-firmware": "a uplink evidence",
		"z-firmware": "z uplink evidence",
		"hub":        firmwareFamily,
		"m-route":    "carries a default route",
		"route-leaf": firmwareFamily,
	}
	wantAliases := map[string]bool{"wan-alt": true, "wan-alt-later": true, "backup-old": true, "backup-new": true}
	assert.Equal(t, wantWarnings, warnings, "warnings")
	assert.Equal(t, wantManual, manual, "manual WAN warnings")
	assert.Equal(t, wantAliases, aliases, "WAN aliases")
	// Clearing the caller's warning snapshot must not affect firmware input
	// or the separate manual exclusions that govern DNS tunnel eligibility.
	clear(warnings)
	assert.Equal(t, originalDetected, detected, "clearing warnings changed firmware input")
	assert.Equal(t, wantManual, manual, "clearing warnings changed manual exclusions")
}

const ndmWireGuardInterfacesFixture = `Interface, name = Wireguard6
               id: Wireguard6
             type: Wireguard
      description: Home tunnel
          address: 172.16.6.1
`

// KeeneticOS 5.0 CLI Guide KN-3610 §3.173.128, with test-safe endpoint values.
const ndmWireGuardServerFixture = `               id: Wireguard6
            index: 6
   interface-name: Wireguard6
             type: Wireguard
          address: 172.16.6.1
             mask: 255.255.255.0
        wireguard:
                       server-owned:
                               peer:
              remote-endpoint-address: 203.0.113.77
`

func TestRouterInterfaceVPNServerEvidence(t *testing.T) {
	const interfaces = ndmWireGuardInterfacesFixture
	const report = ndmWireGuardServerFixture
	const secondaryAddress = "          address: 172.16.6.9\n"
	const second = `Interface, name = Wireguard7
               id: Wireguard7
             type: Wireguard
          address: 172.16.6.1
`
	otherSecondary := strings.Replace(second, "172.16.6.1", "172.16.6.9", 1)
	for _, tc := range []struct {
		name, inventory, report, want string
		otherIP                       string
		additional, wan, pointToPoint bool
	}{
		{name: "reported server", inventory: interfaces, report: report, want: "vpn-server"},
		{name: "headed server record", inventory: interfaces, report: "Interface, name = Wireguard6\n" + report, want: "vpn-server"},
		{name: "server already enrolled", inventory: interfaces, report: report, want: "vpn-server", additional: true},
		{name: "server without direct prefix", inventory: interfaces, report: report, want: "vpn-server", pointToPoint: true},
		{name: "unsupported firmware", inventory: interfaces, report: "Command not found: wireguard-server", want: "vpn-candidate"},
		{name: "complete-looking reply followed by an error", inventory: interfaces, report: report + "Configurator error[852002]: argument parse error.\n", want: "vpn-candidate"},
		{name: "no server-owned marker", inventory: interfaces, report: strings.Replace(report, "                       server-owned:\n", "", 1), want: "vpn-candidate"},
		{name: "unavailable firmware", want: "vpn-candidate"},
		{name: "not in the interface snapshot", report: report, want: "vpn-candidate"},
		{name: "wrong id", inventory: interfaces, report: strings.ReplaceAll(report, "Wireguard6", "Wireguard7"), want: "vpn-candidate"},
		{name: "wrong type", inventory: interfaces, report: strings.Replace(report, "type: Wireguard", "type: Ethernet", 1), want: "vpn-candidate"},
		{name: "nested address is not the interface address", inventory: interfaces, report: strings.Replace(report, "          address: 172.16.6.1\n", "", 1) + "                              address: 172.16.6.1\n", want: "vpn-candidate"},
		{name: "shared address in NDM", inventory: interfaces + second, report: report, want: "vpn-candidate"},
		{name: "reused NDM id", inventory: interfaces + strings.NewReplacer("Wireguard7", "Wireguard6", "172.16.6.1", "172.16.6.9").Replace(second), report: report, want: "vpn-candidate"},
		{name: "reused NDM id hidden by shared address", inventory: interfaces + otherSecondary + strings.ReplaceAll(otherSecondary, "Wireguard7", "Wireguard6"), report: report, want: "vpn-candidate"},
		{name: "shared address in kernel", inventory: interfaces, report: report, otherIP: "172.16.6.1/27", want: "vpn-candidate"},
		{name: "one NDM record points at two links", inventory: interfaces + secondaryAddress, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address points at other link", inventory: interfaces + secondaryAddress + otherSecondary, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address in reversed order", inventory: otherSecondary + interfaces + secondaryAddress, report: report, otherIP: "172.16.6.9/27", want: "vpn-candidate"},
		{name: "shared secondary NDM address absent from kernel", inventory: interfaces + secondaryAddress + otherSecondary, report: report, want: "vpn-server"},
		{name: "configured WAN takes precedence", inventory: interfaces, report: report, want: "wan", wan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const name = "kernel-tunnel"
			links := []net.Interface{{Name: name, Index: 1, Flags: net.FlagUp}}
			topology := interfaceTopology{
				links:     map[int]kernelInterface{1: {name: name, kind: "wireguard"}},
				ipv4Addrs: map[int][]interfaceAddress{1: {{prefix: netip.MustParsePrefix("172.16.6.1/27"), usableSubnet: !tc.pointToPoint}}},
			}
			if tc.otherIP != "" {
				links = append(links, net.Interface{Name: "other", Index: 2})
				topology.links[2] = kernelInterface{name: "other", kind: "wireguard"}
				topology.ipv4Addrs[2] = []interfaceAddress{{prefix: netip.MustParsePrefix(tc.otherIP), usableSubnet: true}}
			}
			var lan model.LAN
			if tc.additional {
				lan.AdditionalInterfaces = []string{name}
			}
			if tc.wan {
				lan.WAN = name
			}
			ndm := ndmInterfaces([]byte(tc.inventory))
			markNDMWireGuardServer(ndm, []byte(tc.report))
			got := interfaceInventory(links, topology, ndm, lan, nil)
			wantPrefixes := []string{"172.16.6.0/27"}
			if tc.pointToPoint {
				wantPrefixes = nil
			}
			require.NotEmpty(t, got)
			require.Equal(t, name, got[0].Name, "inventory = %+v", got)
			require.Equal(t, tc.want, got[0].Role, "inventory = %+v", got)
			require.Equal(t, wantPrefixes, got[0].IPv4Subnets, "inventory = %+v, want only the kernel prefixes", got)
			if len(got) > 1 {
				require.NotEqual(t, "vpn-server", got[1].Role, "unexpected server on second link: %+v", got)
			}
		})
	}
}

func TestNDMInterfacesCLIStatus(t *testing.T) {
	for _, mode := range []string{"ok", "exit", "stderr", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			if mode == "deadline" {
				deadline, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				ctx = deadline
			}
			var commands []string
			var sharedDeadline time.Time
			ndm, _ := ndmInterfacesFromCLI(ctx, nil, func(ctx context.Context, program string, args ...string) *exec.Cmd {
				require.Equal(t, "/bin/ndmc", program, "unexpected command: %q %v", program, args)
				require.Len(t, args, 2, "unexpected command: %q %v", program, args)
				require.Equal(t, "-c", args[0], "unexpected command: %q %v", program, args)
				deadline, ok := ctx.Deadline()
				require.True(t, ok, "NDM commands do not share one deadline")
				if !sharedDeadline.IsZero() {
					require.True(t, sharedDeadline.Equal(deadline), "NDM commands do not share one deadline")
				}
				sharedDeadline = deadline
				commands = append(commands, args[1])
				return ndmFixtureCommand(ctx, args[1], mode)
			})
			require.Equal(t, []string{ndmShowInterfaces, ndmShowWireGuardServer}, commands, "commands")
			found := ndm[netip.MustParseAddr("172.16.6.1")]
			require.Equal(t, "Home tunnel", found.label, "metadata after %s server command = %+v", mode, found)
			require.Equal(t, mode == "ok", found.vpnServer, "metadata after %s server command = %+v", mode, found)
			if mode == "deadline" {
				require.True(t, ctx.Err() == context.DeadlineExceeded, "server command did not use the request deadline: %v", ctx.Err())
			}
		})
	}
}

// ndmFixtureCommand stands in for /bin/ndmc without querying a router. A
// small shell process keeps startup well inside the production NDM deadline,
// including under the race detector, where re-running the test binary is slow.
func ndmFixtureCommand(ctx context.Context, command, mode string) *exec.Cmd {
	script := `printf '%s' "$1"`
	output := ndmWireGuardInterfacesFixture
	switch command {
	case ndmShowInterfaces:
	case ndmShowWireGuardServer:
		output = ndmWireGuardServerFixture
		switch mode {
		case "exit":
			script += "; exit 1"
		case "stderr":
			script += "; echo 'Configurator error[852002]: argument parse error.' >&2"
		case "deadline":
			script += "; exec sleep 3"
		}
	default:
		script = "exit 1"
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", script, "ndm-fixture", output)
}
