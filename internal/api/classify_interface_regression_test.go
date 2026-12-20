package api

import (
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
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
