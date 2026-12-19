package api

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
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
			if got := interfaceInventory(links, interfaceTopology{}, ndmInterfaces([]byte(tc.raw)), model.LAN{}, tc.addrs); !reflect.DeepEqual(want, got) {
				t.Fatalf("inventory = %+v, want %+v", got, want)
			}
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
			if len(rows) != 1 || rows[0].Name != tc.name || rows[0].Kind != tc.kind || rows[0].Role != tc.want {
				t.Fatalf("inventory = %+v, want %q (%q), role %q", rows, tc.name, tc.kind, tc.want)
			}
		})
	}
}

func TestRouterInterfaceStaleTopologyAndWANBridge(t *testing.T) {
	links := []net.Interface{{Name: "br-wan", Index: 1}, {Name: "wan", Index: 2}, {Name: "nwg0", Index: 3}}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "br-wan", kind: "bridge"},
			2: {name: "wan", kind: "ether", master: 1},
			3: {name: "replaced", kind: "wireguard"},
		},
		routesKnown: true,
	}
	config := model.LAN{WAN: "wan"}
	raw := interfaceInventory(links, topology, nil, config, nil)
	got := describeInterfaces(raw, links, topology, config, wanroles.View{}, netfilter.IngressSelection{}, false, func(string) bool { return false })
	if len(got) != 3 || got[0].Name != "br-wan" || got[0].Role != "wan" ||
		got[1].Name != "nwg0" || got[1].Kind != "" || got[1].Role != "" ||
		got[2].Name != "wan" || got[2].Role != "wan" {
		t.Fatalf("expected WAN port and master without stale tunnel attribution: %+v", got)
	}
}

func TestRouterInterfaceDefaultRouteMember(t *testing.T) {
	links := []net.Interface{
		{Name: "br-isp", Index: 1}, {Name: "eth-isp", Index: 2},
		{Name: "br-home", Index: 3}, {Name: "eth-home", Index: 4},
	}
	topology := interfaceTopology{
		links: map[int]kernelInterface{
			1: {name: "br-isp", kind: "bridge"},
			2: {name: "eth-isp", kind: "ether", master: 1},
			3: {name: "br-home", kind: "bridge"},
			4: {name: "eth-home", kind: "ether", master: 3},
		},
		defaults:    map[int]bool{2: true},
		routesKnown: true,
	}
	raw := interfaceInventory(links, topology, nil, model.LAN{}, nil)
	got := describeInterfaces(raw, links, topology, model.LAN{}, wanroles.View{}, netfilter.IngressSelection{}, false, func(string) bool { return false })
	// protectedLinks treats a bridge with a default-route member as an uplink,
	// so the inventory must not offer it as a discovered LAN.
	if len(got) != 4 || got[0].Name != "br-home" || got[0].Role != "lan" ||
		got[1].Name != "br-isp" || got[1].Role != "wan" ||
		got[2].Name != "eth-home" || got[2].Role != "" ||
		got[3].Name != "eth-isp" || got[3].Role != "wan" {
		t.Fatalf("expected WAN role for the default-route port and its master only: %+v", got)
	}
}

func TestRouterInterfaceWANFamilyWarnings(t *testing.T) {
	config := model.LAN{AdditionalWANs: []string{"manual-alt", "carrier-alt"}}
	links := []net.Interface{
		{Name: "manual-port", Index: 1}, {Name: "manual-bridge", Index: 2}, {Name: "manual-sibling", Index: 3},
		{Name: "fw-port", Index: 4}, {Name: "fw-bridge", Index: 5}, {Name: "fw-sibling", Index: 6},
		{Name: "wg-stale", Index: 7}, {Name: "wg-independent", Index: 8}, {Name: "manual-carrier", Index: 9},
	}
	topology := interfaceTopology{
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
	raw := interfaceInventory(links, topology, nil, config, nil)
	verify := func(name string) bool { return name != "fw-sibling" } // The daemon does not verify enslaved WireGuard.
	got := describeInterfaces(raw, links, topology, config, roles, netfilter.IngressSelection{}, false, verify)
	if len(got) != len(links) {
		t.Fatalf("a present alternative WAN name must not create a missing row: %+v", got)
	}
	for _, row := range got {
		protected := strings.HasPrefix(row.Name, "manual-") || strings.HasPrefix(row.Name, "fw-") || row.Name == "wg-independent"
		if row.Ingress != "unselected" || (row.Role == "wan") != protected || row.DNSVPN != (row.Name == "wg-independent") ||
			(row.DiscoveryWarning != "") != protected {
			t.Errorf("unexpected discovery or DNS status: %+v", row)
		}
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
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory = %+v, want %+v", got, want)
	}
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
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("inventory = %+v, want %+v", got, want)
			}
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
	if len(got) != 1 || got[0].Name != "br0" || got[0].Label != "" || got[0].Role != "lan" {
		t.Fatalf("the NDM record identifies eth-isp, not br0: %+v", got)
	}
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
	selection := netfilter.IngressSelection{
		Interfaces: []string{"br0", "wg0"},
		Skipped:    []netfilter.IngressSkip{{Interface: "firmware-wan", Reason: "carries the default route"}},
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
			if row.Ingress != want[row.Name] || row.IngressReason == "" {
				t.Errorf("known=%v: unexpected ingress %+v", known, row)
			}
			delete(want, row.Name)
			if row.DNSVPN != (row.Name == "wg0") {
				t.Errorf("unexpected DNS VPN availability: %+v", row)
			}
			if row.Missing != strings.HasPrefix(row.Name, "missing-") {
				t.Errorf("unexpected presence: %+v", row)
			}
			if row.Name == "firmware-wan" {
				if row.Role != "wan" || row.Label != "Provider connection" ||
					row.DiscoveryWarning != "firmware identifies a provider uplink" ||
					strings.Contains(row.IngressReason, row.DiscoveryWarning) ||
					strings.Contains(row.IngressReason, "carries the default route") != known {
					t.Errorf("installed skip and discovery warning must be distinct: %+v", row)
				}
			}
		}
		if len(want) != 0 {
			t.Errorf("known=%v: omitted configured names: %v", known, want)
		}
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
			selection := netfilter.IngressSelection{
				Interfaces:      []string{"br0", "br1", "br-missing", "br-unselected"},
				Skipped:         []netfilter.IngressSkip{{Interface: "br-skipped", Reason: "ineligible"}},
				LegacyInterface: tc.legacy,
			}
			got := describeInterfaces(append([]routerInterface(nil), rows...), nil, interfaceTopology{}, config, roles, selection, tc.known, nil)
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var wire []map[string]any
			if err := json.Unmarshal(raw, &wire); err != nil || len(wire) != len(rows)+1 {
				t.Fatalf("unexpected inventory: %s (%v)", raw, err)
			}
			for _, row := range wire {
				value, flagged := row["legacy_ingress_exception"]
				_, candidate := row["lan_confirmation_candidate"]
				if row["name"] == tc.marked {
					if value != true || row["ingress"] != "active" || candidate {
						t.Errorf("expected active legacy exception without a candidate: %v", row)
					}
				} else if flagged {
					t.Errorf("unexpected legacy exception flag: %v", row)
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
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("inventory = %+v, want %+v", got, want)
	}
}

// Exercise the production handler against the actual kernel inventory, including
// when this test binary is run in the disposable OpenWrt userspace.
func TestRouterInterfacesProduction(t *testing.T) {
	s, _ := newServer()
	w := do(t, s.Handler(), "GET", "/api/interfaces", "", "secret", lan)
	var got []routerInterface
	if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil || got == nil {
		t.Fatalf("unexpected kernel inventory: %d %s (%v)", w.Code, w.Body, err)
	}
	ndmReady := ndms.PlatformReady()
	expected := os.Getenv("KEENPROXY_TEST_ROUTER_INTERFACE")
	seen := make(map[string]routerInterface, len(got))
	for _, link := range got {
		if _, duplicate := seen[link.Name]; link.Name == "" || link.Name == "lo" || link.Name == "lo0" || duplicate {
			t.Fatalf("unselectable or duplicate kernel interface exposed: %+v", link)
		}
		seen[link.Name] = link
		if !ndmReady && link.Label != "" {
			t.Fatalf("unexpected firmware description without NDM: %+v", link)
		}
	}
	if expected != "" {
		got, found := seen[expected]
		if !found || !got.Up || got.Label != "" {
			t.Fatalf("expected an enabled, unlabeled kernel interface %q, got %+v", expected, got)
		}
	}
}

type installedIngressDaemon struct {
	*fakeDaemon
	snapshotLAN model.LAN
	snapshot    netfilter.IngressSelection
	known       bool
}

func (d installedIngressDaemon) AppliedIngress() (model.LAN, netfilter.IngressSelection, bool, string) {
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
			snapshot:    netfilter.IngressSelection{Skipped: []netfilter.IngressSkip{{Interface: missingName, Reason: "interface is missing"}}},
			known:       tc.known,
		}
		w := do(t, s.Handler(), "GET", "/api/interfaces", "", "secret", lan)
		var rows []routerInterface
		if err := json.Unmarshal(w.Body.Bytes(), &rows); w.Code != http.StatusOK || err != nil {
			t.Fatalf("unexpected inventory: %d %s (%v)", w.Code, w.Body, err)
		}
		var got routerInterface
		for _, row := range rows {
			if row.Name == missingName {
				got = row
			}
			if row.Name == staleName && row.Missing {
				t.Errorf("inventory used Config() instead of the atomic snapshot: %+v", row)
			}
		}
		if !got.Missing || got.Ingress != tc.want || !strings.Contains(strings.ToLower(got.IngressReason), "missing") {
			t.Errorf("known=%v: wanted missing %q row, got %+v", tc.known, tc.want, got)
		}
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
		addLANConfirmationCandidates(got, configured, "br-scope", func(lan model.LAN) (netfilter.Topology, error) {
			if lan.Interface != "br0" || !reflect.DeepEqual(lan.AdditionalInterfaces, configured.AdditionalInterfaces) {
				t.Fatalf("unexpected topology request: %+v", lan)
			}
			return netfilter.Topology{LANConfirmationCandidates: candidates}, readErr
		})
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), lowLevelError) {
			t.Errorf("inventory leaked low-level topology error: %s", raw)
		}
		var wire []map[string]any
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		for _, row := range wire {
			token, present := row["lan_confirmation_candidate"]
			unavailable, flagged := row["lan_confirmation_unavailable"]
			switch row["name"] {
			case "br-scope", "br-gone", "br-other":
				if flagged {
					t.Errorf("unavailable flag on non-candidate row: %v", row)
				}
			default:
				if readErr != nil && unavailable != true || readErr == nil && flagged {
					t.Errorf("unexpected availability flag (read error %v): %v", readErr, row)
				}
			}
			if row["name"] == "br0" && readErr == nil {
				if token != fingerprint || row["ingress"] != "skipped" || row["role"] != "wan" || row["discovery_warning"] != warning {
					t.Errorf("eligible row did not retain its warning and state: %v", row)
				}
			} else if present {
				t.Errorf("unexpected candidate (read error %v): %v", readErr, row)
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
		if err := json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || err != nil {
			t.Fatalf("%s /api/config: %d %s (%v)", step.method, w.Code, w.Body, err)
		}
		if got.LAN.StrictIngress != step.strict || got.LAN.ConfirmedLANs["br0"] != step.confirmation ||
			step.confirmation == "" && len(got.LAN.ConfirmedLANs) != 0 {
			t.Errorf("%s /api/config: inconsistent LAN confirmation state: %+v", step.method, got.LAN)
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
		if w.Code != req.status {
			t.Fatalf("status = %d, want %d: %s", w.Code, req.status, w.Body)
		}
		if w.Code == http.StatusOK {
			var got []map[string]any
			want := []map[string]any{
				{"name": "br0", "label": "LAN", "up": true, "kind": "bridge", "role": "lan", "ipv4_subnets": []any{"192.168.7.0/24"}},
				{"name": "br-guest", "label": "Guest", "up": true, "kind": "bridge", "role": "lan", "ipv4_subnets": []any{"192.168.50.0/24"}},
				{"name": "eth3", "label": "Internet", "up": true, "kind": "ether", "role": "wan", "ipv4_subnets": []any{"198.51.100.0/24"}},
				{"name": "nwg0", "label": "Home WireGuard", "up": true, "kind": "wireguard", "role": "vpn-server", "ipv4_subnets": []any{"10.20.0.0/24"}},
				{"name": "wg0", "up": false, "kind": "wireguard", "role": "vpn-candidate", "dns_vpn": true},
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("unexpected interface response: %s (%v)", w.Body, err)
			}
			for _, row := range got {
				status := "unselected"
				if row["name"] == d.cfg.LAN.Interface {
					status = "unknown" // The offline demo installs no firewall.
				}
				if reason, _ := row["ingress_reason"].(string); row["ingress"] != status || reason == "" {
					t.Errorf("expected %q ingress with a reason: %v", status, row)
				}
				delete(row, "ingress")
				delete(row, "ingress_reason")
				if warning, _ := row["discovery_warning"].(string); (warning != "") != (row["name"] == "eth3") {
					t.Errorf("unexpected discovery warning: %v", row)
				}
				delete(row, "discovery_warning")
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("unexpected interface response: %s", w.Body)
			}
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
	if err := json.Unmarshal(w.Body.Bytes(), &rows); w.Code != http.StatusOK || err != nil {
		t.Fatalf("unexpected demo inventory: %d %s (%v)", w.Code, w.Body, err)
	}
	byName := make(map[string]routerInterface, len(rows))
	for _, row := range rows {
		byName[row.Name] = row
	}
	if row := byName["missing-guest"]; !row.Missing || row.Up || row.Ingress != "unknown" {
		t.Errorf("unexpected missing ingress row: %+v", row)
	}
	if row := byName["missing-isp"]; !row.Missing || row.Up || row.Ingress != "unselected" || row.Role != "wan" {
		t.Errorf("unexpected missing provider row: %+v", row)
	}
	if row := byName["wg0"]; row.Missing || row.Role != "wan" || row.DNSVPN {
		t.Errorf("a verified VPN also configured as WAN cannot be picked for DNS: %+v", row)
	}
}

func TestRouterInterfaceProfileValidateAndApply(t *testing.T) {
	s, d := newServer()
	cfg := *d.cfg
	out := map[string]any{"type": "direct", "bind_interface": "wg0"}
	cfg.Connections = []model.Connection{{ID: "native", Name: "Router tunnel", Type: model.ConnSingBox, Outbound: out}}
	raw, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := do(t, s.Handler(), "POST", "/api/config/validate", string(raw), "secret", lan)
	if w.Code != http.StatusOK || len(d.cfg.Connections) != 0 {
		t.Fatalf("validation did not accept profile without saving: %d %s", w.Code, w.Body)
	}
	w = do(t, s.Handler(), "PUT", "/api/config", string(raw), "secret", lan)
	if w.Code != http.StatusOK || len(d.cfg.Connections) != 1 || !reflect.DeepEqual(d.cfg.Connections[0].Outbound, out) {
		t.Fatalf("the kernel binding did not survive Apply: %d %s", w.Code, w.Body)
	}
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
			if err != nil {
				t.Fatal(err)
			}
			for _, request := range [][2]string{{"POST", "/api/config/validate"}, {"PUT", "/api/config"}} {
				w := do(t, s.Handler(), request[0], request[1], string(raw), "secret", lan)
				if w.Code != tc.code {
					t.Fatalf("%s %s: got %d, want %d: %s", request[0], request[1], w.Code, tc.code, w.Body)
				}
			}
		})
	}
}
