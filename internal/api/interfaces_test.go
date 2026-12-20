package api

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouterInterfaceInventory(t *testing.T) {
	// Field alignment and record headers follow the captured NDM CLI format.
	const ndm = `Interface, name = Wireguard0
               id: Wireguard0
            index: 0
   interface-name: Wireguard0
             type: Wireguard
      description: Home WireGuard: remote
             link: up
   security-level: private
      listen-port: 51820
         vpn-role: server
          address: 192.0.2.7/24
        wireguard:
               status:
                 peer:
                    id: NestedPeer
                     description: Not the interface name
                     type: Ethernet
                         address: 192.0.2.8

Interface, name = Wireguard1
               id: Wireguard1
             type: Wireguard
      description: Ambiguous source
          address: 192.0.2.9
Interface, name = Bridge0
                id: Bridge0
       description:
           address: 192.0.2.9
Interface, name = Wireguard2
               id: Wireguard2
             type: Wireguard
      description: Ambiguous kernel
          address: 192.0.2.10
Interface, name = Wireguard3
               id: Wireguard3
      description: Not present locally
          address: 192.0.2.11
`
	links := []net.Interface{
		{Name: "wg0", Flags: net.FlagUp}, {Name: "nwg3"}, {Name: "nwg2"},
		{Name: "nwg1"}, {Name: "nwg0", Flags: net.FlagUp | net.FlagPointToPoint}, {Name: "lo", Flags: net.FlagLoopback | net.FlagUp},
	}
	ips := map[string]string{"nwg0": "192.0.2.7", "wg0": "192.0.2.8", "nwg1": "192.0.2.9", "nwg2": "192.0.2.10", "nwg3": "192.0.2.10"}
	addresses := func(link *net.Interface) ([]net.Addr, error) {
		if ip := net.ParseIP(ips[link.Name]); ip != nil {
			return []net.Addr{&net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)}}, nil
		}
		return nil, nil
	}
	wantPlain := []routerInterface{
		{Name: "nwg0", Up: true}, {Name: "nwg1"}, {Name: "nwg2"}, {Name: "nwg3"}, {Name: "wg0", Up: true},
	}
	for _, tc := range []struct {
		name, raw string
		addrs     func(*net.Interface) ([]net.Addr, error)
		label     string
		kind      string
		role      string
	}{
		{"Keenetic", ndm, addresses, "Home WireGuard: remote", "wireguard", "vpn-candidate"},
		{"OpenWrt", "", addresses, "", "", ""},
		{"incomplete lookup", ndm, func(link *net.Interface) ([]net.Addr, error) {
			if link.Name == "lo" {
				return nil, errors.New("interface removed")
			}
			return addresses(link)
		}, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := append([]routerInterface(nil), wantPlain...)
			want[0].Label = tc.label
			want[0].Kind, want[0].Role = tc.kind, tc.role
			got := interfaceInventory(links, interfaceTopology{}, ndmInterfaces([]byte(tc.raw)), model.LAN{}, tc.addrs)
			require.Equal(t, want, got, "inventory")
		})
	}
}

func TestRouterInterfaceRoles(t *testing.T) {
	const ndm = `Interface, name = GigabitEthernet1
               id: GigabitEthernet1
             type: GigabitEthernet
      description: Broadband connection
          address: 10.40.0.1
        defaultgw: yes
Interface, name = Bridge12
             id: Bridge12
           type: Bridge
        address: 10.40.0.2
          peer:
                 type: Wireguard
            defaultgw: yes
`
	for _, tc := range []struct {
		name, kind, want, ip string
		lan                  model.LAN
		routes, def          bool
	}{
		{name: "guest", kind: "bridge", want: "lan", routes: true},
		{name: "primary-vlan", kind: "vlan", want: "lan", routes: true, lan: model.LAN{Interface: "primary-vlan"}},
		{name: "bridge-uplink", kind: "bridge", want: "wan", def: true},
		{name: "physical-uplink", kind: "ether", want: "wan", def: true},
		{name: "firmware-uplink", kind: "ether", want: "wan", ip: "10.40.0.1"},
		{name: "nested-is-not-uplink", kind: "bridge", want: "lan", routes: true, ip: "10.40.0.2"},
		{name: "eth3", want: "wan", lan: model.LAN{WAN: "eth3"}},
		{name: "configured-wan-wins", kind: "wireguard", want: "wan", lan: model.LAN{WAN: "configured-wan-wins"}},
		{name: "backup-wan", kind: "wireguard", want: "wan", lan: model.LAN{AdditionalWANs: []string{"backup-wan"}}},
		{name: "native", kind: "wireguard", want: "vpn-candidate", def: true},
		{name: "tunnel", kind: "tun", want: "vpn-candidate", ip: "10.40.0.1"},
		{name: "userspace", kind: "tap", want: "vpn-candidate"},
		{name: "ingress", kind: "wireguard", lan: model.LAN{AdditionalInterfaces: []string{"ingress"}}},
		{name: "nwg0", routes: true},
		{name: "br0", routes: true, lan: model.LAN{Interface: "br0"}},
		{name: "ppp", kind: "ppp", def: true},
		{name: "veth", kind: "veth", routes: true, lan: model.LAN{Interface: "veth"}},
		{name: "gre", kind: "gre", routes: true},
		{name: "rfc1918", kind: "ether", routes: true, ip: "10.40.0.3"},
		{name: "routes-unavailable", kind: "bridge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			links := []net.Interface{{Name: tc.name, Index: 1}}
			topology := interfaceTopology{
				links:       map[int]kernelInterface{1: {name: tc.name, kind: tc.kind}},
				defaults:    map[int]bool{1: tc.def},
				routesKnown: tc.routes,
			}
			rows := interfaceInventory(links, topology, ndmInterfaces([]byte(ndm)), tc.lan, func(*net.Interface) ([]net.Addr, error) {
				if tc.ip == "" {
					return nil, nil
				}
				return []net.Addr{&net.IPNet{IP: net.ParseIP(tc.ip), Mask: net.CIDRMask(24, 32)}}, nil
			})
			require.Len(t, rows, 1, "inventory = %+v", rows)
			require.Equal(t, tc.name, rows[0].Name, "inventory = %+v", rows)
			require.Equal(t, tc.kind, rows[0].Kind, "inventory = %+v", rows)
			require.Equal(t, tc.want, rows[0].Role, "inventory = %+v", rows)
		})
	}
}

func TestRouterInterfaceStaleTopologyAndWANBridge(t *testing.T) {
	links := []net.Interface{{Name: "br-wan", Index: 1}, {Name: "wan", Index: 2}, {Name: "nwg0", Index: 3}}
	ifaceTopo := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "br-wan", kind: "bridge"},
			2: {name: "wan", kind: "ether", master: 1},
			3: {name: "replaced", kind: "wireguard"},
		},
		routesKnown: true,
	}
	config := model.LAN{WAN: "wan"}
	raw := interfaceInventory(links, ifaceTopo, nil, config, nil)
	got := describeInterfaces(raw, links, ifaceTopo, config, wanroles.View{}, topology.IngressSelection{}, false, func(string) bool { return false })
	require.Len(t, got, 3, "expected WAN port and master without stale tunnel attribution: %+v", got)
	require.Equal(t, "br-wan", got[0].Name, "got = %+v", got)
	require.Equal(t, "wan", got[0].Role, "got = %+v", got)
	require.Equal(t, "nwg0", got[1].Name, "got = %+v", got)
	require.Empty(t, got[1].Kind, "got = %+v", got)
	require.Empty(t, got[1].Role, "got = %+v", got)
	require.Equal(t, "wan", got[2].Name, "got = %+v", got)
	require.Equal(t, "wan", got[2].Role, "got = %+v", got)
}

func TestRouterInterfaceDefaultRouteMember(t *testing.T) {
	links := []net.Interface{
		{Name: "br-isp", Index: 1}, {Name: "eth-isp", Index: 2},
		{Name: "br-home", Index: 3}, {Name: "eth-home", Index: 4},
	}
	ifaceTopo := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "br-isp", kind: "bridge"},
			2: {name: "eth-isp", kind: "ether", master: 1},
			3: {name: "br-home", kind: "bridge"},
			4: {name: "eth-home", kind: "ether", master: 3},
		},
		defaults:    map[int]bool{2: true},
		routesKnown: true,
	}
	raw := interfaceInventory(links, ifaceTopo, nil, model.LAN{}, nil)
	got := describeInterfaces(raw, links, ifaceTopo, model.LAN{}, wanroles.View{}, topology.IngressSelection{}, false, func(string) bool { return false })
	// protectedLinks treats a bridge with a default-route member as an uplink,
	// so the inventory must not offer it as a discovered LAN.
	require.Len(t, got, 4, "expected WAN role for the default-route port and its master only: %+v", got)
	require.Equal(t, "br-home", got[0].Name, "got = %+v", got)
	require.Equal(t, "lan", got[0].Role, "got = %+v", got)
	require.Equal(t, "br-isp", got[1].Name, "got = %+v", got)
	require.Equal(t, "wan", got[1].Role, "got = %+v", got)
	require.Equal(t, "eth-home", got[2].Name, "got = %+v", got)
	require.Empty(t, got[2].Role, "got = %+v", got)
	require.Equal(t, "eth-isp", got[3].Name, "got = %+v", got)
	require.Equal(t, "wan", got[3].Role, "got = %+v", got)
}

func TestRouterInterfaceWANFamilyWarnings(t *testing.T) {
	config := model.LAN{AdditionalWANs: []string{"manual-alt", "carrier-alt"}}
	links := []net.Interface{
		{Name: "manual-port", Index: 1}, {Name: "manual-bridge", Index: 2}, {Name: "manual-sibling", Index: 3},
		{Name: "fw-port", Index: 4}, {Name: "fw-bridge", Index: 5}, {Name: "fw-sibling", Index: 6},
		{Name: "wg-stale", Index: 7}, {Name: "wg-independent", Index: 8}, {Name: "manual-carrier", Index: 9},
	}
	ifaceTopo := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "manual-port", kind: "ether", master: 2, aliases: []string{"manual-alt"}},
			2: {name: "manual-bridge", kind: "bridge"},
			3: {name: "manual-sibling", kind: "wireguard", master: 2},
			4: {name: "fw-port", kind: "ether", master: 5},
			5: {name: "fw-bridge", kind: "bridge"},
			6: {name: "fw-sibling", kind: "wireguard", master: 5},
			7: {name: "replaced-name", kind: "wireguard", master: 5},
			8: {name: "wg-independent", kind: "wireguard"},
			9: {name: "manual-carrier", kind: "wireguard", aliases: []string{"carrier-alt"}},
		},
		defaults:    map[int]bool{8: true, 9: true},
		routesKnown: true,
	}
	roles := wanroles.View{Protected: map[string]string{
		"fw-port":        "firmware uplink evidence",
		"manual-sibling": "Keenetic policy egress",
		"wg-independent": "Keenetic policy egress",
	}}
	raw := interfaceInventory(links, ifaceTopo, nil, config, nil)
	verify := func(name string) bool { return name != "fw-sibling" } // The daemon does not verify enslaved WireGuard.
	got := describeInterfaces(raw, links, ifaceTopo, config, roles, topology.IngressSelection{}, false, verify)
	require.Len(t, got, len(links), "a present alternative WAN name must not create a missing row: %+v", got)
	for _, row := range got {
		protected := strings.HasPrefix(row.Name, "manual-") || strings.HasPrefix(row.Name, "fw-") || row.Name == "wg-independent"
		assert.Equal(t, "unselected", row.Ingress, "unexpected discovery or DNS status: %+v", row)
		assert.Equal(t, protected, row.Role == "wan", "unexpected discovery or DNS status: %+v", row)
		assert.Equal(t, row.Name == "wg-independent", row.DNSVPN, "unexpected discovery or DNS status: %+v", row)
		assert.Equal(t, protected, row.DiscoveryWarning != "", "unexpected discovery or DNS status: %+v", row)
	}
}

func TestRouterInterfaceTunnelOnlyBridge(t *testing.T) {
	links := []net.Interface{{Name: "tunnel-bridge", Index: 1}, {Name: "port1", Index: 2},
		{Name: "mixed-bridge", Index: 3}, {Name: "port2", Index: 4}, {Name: "port3", Index: 5}}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "tunnel-bridge", kind: "bridge"},
			2: {name: "port1", kind: "tap", master: 1},
			3: {name: "mixed-bridge", kind: "bridge"},
			4: {name: "port2", kind: "tuntap", master: 1},
			5: {name: "port3", kind: "tap", master: 3},
			6: {name: "port4", kind: "ether", master: 3},
		},
		routesKnown: true,
	}
	got := interfaceInventory(links, topology, nil, model.LAN{}, nil)
	want := []routerInterface{{Name: "mixed-bridge", Kind: "bridge", Role: "lan"},
		{Name: "port1", Kind: "tap"}, {Name: "port2", Kind: "tuntap"}, {Name: "port3", Kind: "tap"},
		{Name: "tunnel-bridge", Kind: "bridge"}}
	require.Equal(t, want, got, "inventory")
}

func TestRouterInterfaceConflictedNDMHints(t *testing.T) {
	const ndm = `Interface, name = ISP
               id: ISP
      description: Same label
          address: 192.0.2.1
        defaultgw: yes
Interface, name = Bridge0
               id: Bridge0
      description: Same label
          address: 192.0.2.2
          address: 192.0.2.3
Interface, name = Wireguard0
               id: Wireguard0
             type: Wireguard
      description: Same label
          address: 192.0.2.3
          address: 192.0.2.4
`
	for _, tc := range []struct {
		name string
		ips  []string
		want string
	}{
		{name: "different records with WAN", ips: []string{"192.0.2.1/24", "192.0.2.2/24"}, want: "Same label"},
		{name: "different records with tunnel", ips: []string{"192.0.2.2/24", "192.0.2.4/24"}, want: "Same label"},
		{name: "identical address in two NDM records", ips: []string{"192.0.2.3/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var addresses []interfaceAddress
			for _, ip := range tc.ips {
				addresses = append(addresses, interfaceAddress{prefix: netip.MustParsePrefix(ip), usableSubnet: true})
			}
			topology := interfaceTopology{
				links:       map[int]kernelInterface{1: {name: "br0", kind: "bridge"}},
				ipv4Addrs:   map[int][]interfaceAddress{1: addresses},
				routesKnown: true,
			}
			got := interfaceInventory([]net.Interface{{Index: 1, Name: "br0"}}, topology, ndmInterfaces([]byte(ndm)), model.LAN{}, nil)
			want := []routerInterface{{Name: "br0", Kind: "bridge", Label: tc.want, IPv4Subnets: []string{"192.0.2.0/24"}}}
			require.Equal(t, want, got, "inventory")
		})
	}
}

func TestRouterInterfaceNDMSystemNamePreventsAddressMisattribution(t *testing.T) {
	raw := []byte(`Interface, name = Broadband
               id: Broadband
      system-name: eth-isp
      description: Broadband
           address: 192.0.2.1
         defaultgw: yes
`)
	links := []net.Interface{{Name: "br0", Index: 1}}
	topology := interfaceTopology{
		links:       map[int]kernelInterface{1: {name: "br0", kind: "bridge"}},
		ipv4Addrs:   map[int][]interfaceAddress{1: {{prefix: netip.MustParsePrefix("192.0.2.1/24"), usableSubnet: true}}},
		routesKnown: true,
	}
	got := interfaceInventory(links, topology, ndmInterfaces(raw), model.LAN{}, nil)
	require.Len(t, got, 1, "the NDM record identifies eth-isp, not br0: %+v", got)
	require.Equal(t, "br0", got[0].Name, "the NDM record identifies eth-isp, not br0: %+v", got)
	require.Empty(t, got[0].Label, "the NDM record identifies eth-isp, not br0: %+v", got)
	require.Equal(t, "lan", got[0].Role, "the NDM record identifies eth-isp, not br0: %+v", got)
}

func TestRouterInterfaceIngressUsesInstalledSnapshot(t *testing.T) {
	config := model.LAN{
		Interface: "br0", AdditionalInterfaces: []string{"firmware-wan", "missing-lan"},
		AdditionalWANs: []string{"manual-wan", "missing-wan"},
	}
	fixtures := []routerInterface{
		{Name: "br0", Kind: "bridge"},
		{Name: "firmware-wan", Kind: "wireguard"},
		{Name: "manual-wan", Kind: "wireguard"},
		{Name: "wg0", Kind: "wireguard"},
	}
	roles := wanroles.View{
		Protected: map[string]string{"firmware-wan": "firmware identifies a provider uplink"},
		Labels:    map[string]string{"firmware-wan": "Provider connection"},
	}
	selection := topology.IngressSelection{
		Interfaces: []string{"br0", "wg0"},
		Skipped:    []topology.IngressSkip{{Interface: "firmware-wan", Reason: "carries the default route"}},
	}
	for _, known := range []bool{false, true} {
		rows := describeInterfaces(append([]routerInterface(nil), fixtures...), nil, interfaceTopology{}, config, roles, selection, known, func(string) bool { return true })
		want := map[string]string{
			"br0": "unknown", "firmware-wan": "unknown", "manual-wan": "unselected",
			"wg0": "unselected", "missing-lan": "unknown", "missing-wan": "unselected",
		}
		if known {
			want["br0"], want["firmware-wan"] = "active", "skipped"
		}
		for _, row := range rows {
			assert.Equal(t, want[row.Name], row.Ingress, "known=%v: unexpected ingress %+v", known, row)
			assert.NotEmpty(t, row.IngressReason, "known=%v: unexpected ingress %+v", known, row)
			delete(want, row.Name)
			assert.Equal(t, row.Name == "wg0", row.DNSVPN, "unexpected DNS VPN availability: %+v", row)
			assert.Equal(t, strings.HasPrefix(row.Name, "missing-"), row.Missing, "unexpected presence: %+v", row)
			if row.Name == "firmware-wan" {
				assert.Equal(t, "wan", row.Role, "installed skip and discovery warning must be distinct: %+v", row)
				assert.Equal(t, "Provider connection", row.Label, "installed skip and discovery warning must be distinct: %+v", row)
				assert.Equal(t, "firmware identifies a provider uplink", row.DiscoveryWarning, "installed skip and discovery warning must be distinct: %+v", row)
				assert.NotContains(t, row.IngressReason, row.DiscoveryWarning, "installed skip and discovery warning must be distinct: %+v", row)
				assert.Equal(t, known, strings.Contains(row.IngressReason, "carries the default route"), "installed skip and discovery warning must be distinct: %+v", row)
			}
		}
		assert.Empty(t, want, "known=%v: omitted configured names", known)
	}
}

func TestRouterInterfaceLegacyIngressException(t *testing.T) {
	config := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1", "br-skipped", "br-missing"}}
	rows := []routerInterface{
		{Name: "br0", Kind: "bridge"},
		{Name: "br1", Kind: "bridge"},
		{Name: "br-skipped", Kind: "bridge"},
		{Name: "br-unselected", Kind: "bridge"},
	}
	roles := wanroles.View{Protected: map[string]string{"br1": "ambiguous IPv4 default route"}}
	for _, tc := range []struct {
		name, legacy, marked string
		known                bool
	}{
		{name: "active without a confirmation candidate", legacy: "br0", marked: "br0", known: true},
		{name: "ordinary", known: true},
		{name: "unknown", legacy: "br0"},
		{name: "skipped", legacy: "br-skipped", known: true},
		{name: "missing", legacy: "br-missing", known: true},
		{name: "unselected", legacy: "br-unselected", known: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selection := topology.IngressSelection{
				Interfaces:      []string{"br0", "br1", "br-missing", "br-unselected"},
				Skipped:         []topology.IngressSkip{{Interface: "br-skipped", Reason: "ineligible"}},
				LegacyInterface: tc.legacy,
			}
			got := describeInterfaces(append([]routerInterface(nil), rows...), nil, interfaceTopology{}, config, roles, selection, tc.known, nil)
			raw, err := json.Marshal(got)
			require.NoError(t, err)
			var wire []map[string]any
			require.NoError(t, json.Unmarshal(raw, &wire), "unexpected inventory: %s", raw)
			require.Len(t, wire, len(rows)+1, "unexpected inventory: %s", raw)
			for _, row := range wire {
				value, flagged := row["legacy_ingress_exception"]
				_, candidate := row["lan_confirmation_candidate"]
				if row["name"] == tc.marked {
					assert.Equal(t, true, value, "expected active legacy exception without a candidate: %v", row)
					assert.Equal(t, "active", row["ingress"], "expected active legacy exception without a candidate: %v", row)
					assert.False(t, candidate, "expected active legacy exception without a candidate: %v", row)
				} else {
					assert.False(t, flagged, "unexpected legacy exception flag: %v", row)
				}
			}
		})
	}
}

func TestRouterInterfacePrefixes(t *testing.T) {
	cidrs := []string{
		"198.51.100.7/32", "10.20.0.2/24", "10.2.0.7/24", "100.64.0.1/10", "198.51.100.8/24",
		"10.2.0.8/24", "192.0.2.5/0", "0.0.0.0/32", "127.0.0.1/8", "126.0.0.1/7",
		"169.254.3.1/16", "169.252.3.1/14", "224.1.2.3/24", "192.0.2.5/2", "255.255.255.255/32", "2001:db8::1/64",
	}
	var addresses []interfaceAddress
	for _, cidr := range cidrs {
		addresses = append(addresses, interfaceAddress{prefix: netip.MustParsePrefix(cidr), usableSubnet: true})
	}
	addresses = append(addresses, interfaceAddress{prefix: netip.MustParsePrefix("198.18.1.5/24")})
	links := []net.Interface{{Index: 1, Name: "wg-not-evidence", Flags: net.FlagUp}}
	topology := interfaceTopology{
		links:     map[int]kernelInterface{1: {name: "wg-not-evidence"}},
		ipv4Addrs: map[int][]interfaceAddress{1: addresses},
	}
	got := interfaceInventory(links, topology, nil, model.LAN{}, nil)
	want := []routerInterface{{Name: "wg-not-evidence", Up: true, IPv4Subnets: []string{
		"10.2.0.0/24", "10.20.0.0/24", "100.64.0.0/10", "198.51.100.0/24", "198.51.100.7/32",
	}}}
	require.Equal(t, want, got, "inventory")
}

// Exercise the production handler against the actual kernel inventory, including
// when this test binary is run in the disposable OpenWrt userspace.
func TestRouterInterfacesProduction(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "GET", "/api/interfaces", "", "secret", lan)
	var got []routerInterface
	require.Equal(t, http.StatusOK, w.Code, "unexpected kernel inventory: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "unexpected kernel inventory: %s", w.Body)
	require.NotNil(t, got, "unexpected kernel inventory: %s", w.Body)
	ndmReady := ndms.PlatformReady()
	expected := os.Getenv("KEENPROXY_TEST_ROUTER_INTERFACE")
	seen := make(map[string]routerInterface, len(got))
	for _, link := range got {
		_, duplicate := seen[link.Name]
		require.NotEmpty(t, link.Name, "unselectable kernel interface exposed: %+v", link)
		require.NotEqual(t, "lo", link.Name, "unselectable kernel interface exposed: %+v", link)
		require.NotEqual(t, "lo0", link.Name, "unselectable kernel interface exposed: %+v", link)
		require.False(t, duplicate, "duplicate kernel interface exposed: %+v", link)
		seen[link.Name] = link
		if !ndmReady {
			require.Empty(t, link.Label, "unexpected firmware description without NDM: %+v", link)
		}
	}
	if expected != "" {
		got, found := seen[expected]
		require.True(t, found, "expected an enabled, unlabeled kernel interface %q", expected)
		require.True(t, got.Up, "expected an enabled, unlabeled kernel interface %q, got %+v", expected, got)
		require.Empty(t, got.Label, "expected an enabled, unlabeled kernel interface %q, got %+v", expected, got)
	}
}

type installedIngressDaemon struct {
	*fakeDaemon
	snapshotLAN model.LAN
	snapshot    topology.IngressSelection
	known       bool
}

func (d installedIngressDaemon) AppliedIngress() (model.LAN, topology.IngressSelection, bool, string) {
	return d.snapshotLAN, d.snapshot, d.known, ""
}

func TestRouterInterfacesAppliedSnapshot(t *testing.T) {
	s, d := newServer()
	const missingName = "kp-test-absent"
	const staleName = "kp-test-stale"
	d.cfg.LAN.Interface = staleName
	for _, tc := range []struct {
		known bool
		want  string
	}{{true, "skipped"}, {false, "unknown"}} {
		s.D = installedIngressDaemon{
			fakeDaemon:  d,
			snapshotLAN: model.LAN{Interface: missingName},
			snapshot:    topology.IngressSelection{Skipped: []topology.IngressSkip{{Interface: missingName, Reason: "interface is missing"}}},
			known:       tc.known,
		}
		w := do(t, s.Handler(), "GET", "/api/interfaces", "", "secret", lan)
		var rows []routerInterface
		require.Equal(t, http.StatusOK, w.Code, "unexpected inventory: %s", w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rows), "unexpected inventory: %s", w.Body)
		var got routerInterface
		for _, row := range rows {
			if row.Name == missingName {
				got = row
			}
			if row.Name == staleName {
				assert.False(t, row.Missing, "inventory used Config() instead of the atomic snapshot: %+v", row)
			}
		}
		assert.True(t, got.Missing, "known=%v: wanted missing %q row, got %+v", tc.known, tc.want, got)
		assert.Equal(t, tc.want, got.Ingress, "known=%v: wanted missing %q row, got %+v", tc.known, tc.want, got)
		assert.Contains(t, strings.ToLower(got.IngressReason), "missing", "known=%v: wanted missing %q row, got %+v", tc.known, tc.want, got)
	}
}

func TestRouterInterfaceLANConfirmationCandidates(t *testing.T) {
	const fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const warning = "ambiguous IPv4 default route in table 4096"
	const lowLevelError = "private topology read details"
	configured := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br1", "br2", "br3", "br4", "br-scope", "br-gone"}}
	rows := []routerInterface{
		{Name: "br0", Role: "wan", Ingress: "skipped", DiscoveryWarning: warning},
		{Name: "br1", Label: "marketing-name"},
		{Name: "br2"},
		{Name: "br3"},
		{Name: "br4"},
		{Name: "br-scope"},
		{Name: "br-gone", Missing: true},
		{Name: "br-other"},
	}
	candidates := map[string]string{
		"br0":            fingerprint,
		"marketing-name": fingerprint,
		"br2":            strings.Repeat("x", 64),
		"br3":            fingerprint[:63],
		"br4":            strings.ToUpper(fingerprint),
		"br-scope":       fingerprint,
		"br-gone":        fingerprint,
		"br-other":       fingerprint,
	}
	for _, readErr := range []error{nil, errors.New(lowLevelError)} {
		got := append([]routerInterface(nil), rows...)
		addLANConfirmationCandidates(got, configured, "br-scope", func(lan model.LAN) (topology.Topology, error) {
			require.Equal(t, "br0", lan.Interface, "unexpected topology request: %+v", lan)
			require.Equal(t, configured.AdditionalInterfaces, lan.AdditionalInterfaces, "unexpected topology request: %+v", lan)
			return topology.Topology{LANConfirmationCandidates: candidates}, readErr
		})
		raw, err := json.Marshal(got)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), lowLevelError, "inventory leaked low-level topology error")
		var wire []map[string]any
		require.NoError(t, json.Unmarshal(raw, &wire))
		for _, row := range wire {
			token, present := row["lan_confirmation_candidate"]
			unavailable, flagged := row["lan_confirmation_unavailable"]
			switch row["name"] {
			case "br-scope", "br-gone", "br-other":
				assert.False(t, flagged, "unavailable flag on non-candidate row: %v", row)
			default:
				if readErr != nil {
					assert.Equal(t, true, unavailable, "unexpected availability flag (read error %v): %v", readErr, row)
				} else {
					assert.False(t, flagged, "unexpected availability flag (read error %v): %v", readErr, row)
				}
			}
			if row["name"] == "br0" && readErr == nil {
				assert.Equal(t, fingerprint, token, "eligible row did not retain its warning and state: %v", row)
				assert.Equal(t, "skipped", row["ingress"], "eligible row did not retain its warning and state: %v", row)
				assert.Equal(t, "wan", row["role"], "eligible row did not retain its warning and state: %v", row)
				assert.Equal(t, warning, row["discovery_warning"], "eligible row did not retain its warning and state: %v", row)
			} else {
				assert.False(t, present, "unexpected candidate (read error %v): %v", readErr, row)
			}
		}
	}
}

func TestLANConfirmationConfigRoundTrip(t *testing.T) {
	s, d := newServer()
	s.D = demo.New(d.cfg)
	h := s.Handler()
	const fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, step := range []struct {
		method, body, confirmation string
		strict                     bool
	}{
		{http.MethodGet, "", "", false},
		{http.MethodPut, `{"lan":{"interface":"br0","strict_ingress":true,"confirmed_lans":{"br0":"` + fingerprint + `"}}}`, fingerprint, true},
		{http.MethodGet, "", fingerprint, true},
		{http.MethodPut, `{"lan":{"interface":"br0","strict_ingress":true}}`, "", true},
		{http.MethodGet, "", "", true},
	} {
		w := do(t, h, step.method, "/api/config", step.body, "secret", lan)
		var got struct {
			LAN struct {
				StrictIngress bool              `json:"strict_ingress"`
				ConfirmedLANs map[string]string `json:"confirmed_lans"`
			} `json:"lan"`
		}
		require.Equal(t, http.StatusOK, w.Code, "%s /api/config: %s", step.method, w.Body)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "%s /api/config: %s", step.method, w.Body)
		assert.Equal(t, step.strict, got.LAN.StrictIngress, "%s /api/config: inconsistent LAN confirmation state: %+v", step.method, got.LAN)
		assert.Equal(t, step.confirmation, got.LAN.ConfirmedLANs["br0"], "%s /api/config: inconsistent LAN confirmation state: %+v", step.method, got.LAN)
		if step.confirmation == "" {
			assert.Empty(t, got.LAN.ConfirmedLANs, "%s /api/config: inconsistent LAN confirmation state: %+v", step.method, got.LAN)
		}
	}
}

func TestRouterInterfacesAPI(t *testing.T) {
	s, d := newServer()
	s.D = demo.New(d.cfg)
	for _, req := range []struct {
		token, remote string
		status        int
	}{{"", lan, http.StatusUnauthorized}, {"secret", "203.0.113.10:4567", http.StatusForbidden}, {"secret", lan, http.StatusOK}} {
		w := do(t, s.Handler(), "GET", "/api/interfaces", "", req.token, req.remote)
		require.Equal(t, req.status, w.Code, "body: %s", w.Body)
		if w.Code == http.StatusOK {
			var got []map[string]any
			want := []map[string]any{
				{"name": "br0", "label": "LAN", "up": true, "kind": "bridge", "role": "lan", "ipv4_subnets": []any{"192.168.7.0/24"}},
				{"name": "br-guest", "label": "Guest", "up": true, "kind": "bridge", "role": "lan", "ipv4_subnets": []any{"192.168.50.0/24"}},
				{"name": "eth3", "label": "Internet", "up": true, "kind": "ether", "role": "wan", "ipv4_subnets": []any{"198.51.100.0/24"}},
				{"name": "nwg0", "label": "Home WireGuard", "up": true, "kind": "wireguard", "role": "vpn-server", "ipv4_subnets": []any{"10.20.0.0/24"}},
				{"name": "wg0", "up": false, "kind": "wireguard", "role": "vpn-candidate", "dns_vpn": true},
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got), "unexpected interface response: %s", w.Body)
			for _, row := range got {
				status := "unselected"
				if row["name"] == d.cfg.LAN.Interface {
					status = "unknown" // The offline demo installs no firewall.
				}
				reason, _ := row["ingress_reason"].(string)
				assert.Equal(t, status, row["ingress"], "expected %q ingress with a reason: %v", status, row)
				assert.NotEmpty(t, reason, "expected %q ingress with a reason: %v", status, row)
				delete(row, "ingress")
				delete(row, "ingress_reason")
				warning, _ := row["discovery_warning"].(string)
				assert.Equal(t, row["name"] == "eth3", warning != "", "unexpected discovery warning: %v", row)
				delete(row, "discovery_warning")
			}
			require.Equal(t, want, got, "unexpected interface response: %s", w.Body)
		}
	}
}

func TestRouterInterfacesAPIMissingAndManualWAN(t *testing.T) {
	s, d := newServer()
	d.cfg.LAN.AdditionalInterfaces = []string{"missing-guest"}
	d.cfg.LAN.AdditionalWANs = []string{"wg0", "missing-isp"}
	s.D = demo.New(d.cfg)
	w := do(t, s.Handler(), "GET", "/api/interfaces", "", "secret", lan)
	var rows []routerInterface
	require.Equal(t, http.StatusOK, w.Code, "unexpected demo inventory: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rows), "unexpected demo inventory: %s", w.Body)
	byName := make(map[string]routerInterface, len(rows))
	for _, row := range rows {
		byName[row.Name] = row
	}
	row := byName["missing-guest"]
	assert.True(t, row.Missing, "unexpected missing ingress row: %+v", row)
	assert.False(t, row.Up, "unexpected missing ingress row: %+v", row)
	assert.Equal(t, "unknown", row.Ingress, "unexpected missing ingress row: %+v", row)

	row = byName["missing-isp"]
	assert.True(t, row.Missing, "unexpected missing provider row: %+v", row)
	assert.False(t, row.Up, "unexpected missing provider row: %+v", row)
	assert.Equal(t, "unselected", row.Ingress, "unexpected missing provider row: %+v", row)
	assert.Equal(t, "wan", row.Role, "unexpected missing provider row: %+v", row)

	row = byName["wg0"]
	assert.False(t, row.Missing, "a verified VPN also configured as WAN cannot be picked for DNS: %+v", row)
	assert.Equal(t, "wan", row.Role, "a verified VPN also configured as WAN cannot be picked for DNS: %+v", row)
	assert.False(t, row.DNSVPN, "a verified VPN also configured as WAN cannot be picked for DNS: %+v", row)
}

func TestRouterInterfaceProfileValidateAndApply(t *testing.T) {
	s, d := newServer()
	cfg := *d.cfg
	out := map[string]any{"type": "direct", "bind_interface": "wg0"}
	cfg.Connections = []model.Connection{{ID: "native", Name: "Router tunnel", Type: model.ConnSingBox, Outbound: out}}
	raw, err := json.Marshal(&cfg)
	require.NoError(t, err)
	w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "validation did not accept profile without saving: %s", w.Body)
	require.Empty(t, d.cfg.Connections, "validation did not accept profile without saving")
	w = do(t, s.Handler(), "PUT", "/api/config", string(raw), "secret", lan)
	require.Equal(t, http.StatusOK, w.Code, "the kernel binding did not survive Apply: %s", w.Body)
	require.Len(t, d.cfg.Connections, 1, "the kernel binding did not survive Apply")
	require.Equal(t, out, d.cfg.Connections[0].Outbound, "the kernel binding did not survive Apply")
}

func TestDNSRouterInterfaceValidation(t *testing.T) {
	s, d := newServer()
	s.D = demo.New(d.cfg)
	for _, tc := range []struct {
		name string
		out  map[string]any
		code int
		wan  string
	}{
		{"verified", map[string]any{"type": "direct", "bind_interface": "wg0"}, http.StatusOK, ""},
		{"server", map[string]any{"type": "direct", "bind_interface": "nwg0"}, http.StatusUnprocessableEntity, ""},
		{"LAN", map[string]any{"type": "direct", "bind_interface": "br0"}, http.StatusUnprocessableEntity, ""},
		{"WAN", map[string]any{"type": "direct", "bind_interface": "eth3"}, http.StatusUnprocessableEntity, ""},
		{"verified but configured as WAN", map[string]any{"type": "direct", "bind_interface": "wg0"}, http.StatusUnprocessableEntity, "wg0"},
		{"unknown", map[string]any{"type": "direct", "bind_interface": "wg-missing"}, http.StatusUnprocessableEntity, ""},
		{"unbound direct", map[string]any{"type": "direct"}, http.StatusUnprocessableEntity, ""},
		{"direct with extra options", map[string]any{"type": "direct", "bind_interface": "wg0", "routing_mark": 1}, http.StatusUnprocessableEntity, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := d.cfg.Clone()
			if tc.wan != "" {
				cfg.LAN.AdditionalWANs = []string{tc.wan}
			}
			cfg.DNS.Route, cfg.DNS.Connection, cfg.DNS.Failure = "connection", "native", "strict"
			cfg.DNS.Upstreams = []string{"https://192.0.2.53/dns-query"}
			cfg.Connections = []model.Connection{{ID: "native", Name: "Router tunnel", Type: model.ConnSingBox, Outbound: tc.out}}
			raw, err := json.Marshal(cfg)
			require.NoError(t, err)
			for _, request := range [][2]string{{"POST", "/api/config/validate"}, {"PUT", "/api/config"}} {
				w := do(t, s.Handler(), request[0], request[1], string(raw), "secret", lan)
				require.Equal(t, tc.code, w.Code, "%s %s: %s", request[0], request[1], w.Body)
			}
		})
	}
}
