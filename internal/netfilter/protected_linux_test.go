package netfilter

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/wanroles"
)

func TestProtectedIPv4Routes(t *testing.T) {
	links := []netlink.Link{
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", Index: 2}},
		&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: "wg-home", Index: 3}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-guest", Index: 4}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "guest-port", Index: 5, MasterIndex: 4}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-isp", Index: 6}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "isp-port", Index: 7, MasterIndex: 6}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-other-isp", Index: 8}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "other-isp-port", Index: 9, MasterIndex: 8}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-overlay", Index: 10}},
		&netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "tap0", Index: 11, MasterIndex: 10}},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"wg-home"}, WAN: "isp-port"}
	route := func(cidr string, link, kind int) netlink.Route {
		ip, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		dst.IP = ip // the snapshot must canonicalize the prefix
		return netlink.Route{Dst: dst, Type: kind, LinkIndex: link, Table: unix.RT_TABLE_MAIN}
	}
	policyOnly := route("198.20.0.0/24", 3, unix.RTN_UNICAST)
	policyOnly.Table = 1078
	local := route("192.0.2.131/32", 6, unix.RTN_LOCAL)
	local.Table = unix.RT_TABLE_LOCAL
	lowerPriority := route("192.0.2.128/25", 2, unix.RTN_UNICAST)
	lowerPriority.Priority = 10
	tosWAN := route("192.0.2.64/26", 6, unix.RTN_UNICAST)
	tosWAN.Tos = 16
	routes := []netlink.Route{
		route("192.0.2.17/24", 2, unix.RTN_UNICAST),
		route("192.0.2.128/25", 6, unix.RTN_UNICAST), // more-specific explicit WAN master
		lowerPriority,
		route("192.0.2.224/27", 0, unix.RTN_BLACKHOLE), // terminal wins inside the WAN hole
		route("192.0.2.32/28", 0, unix.RTN_THROW),
		route("198.18.0.0/24", 3, unix.RTN_UNICAST), // selected bare tunnel in main
		route("198.19.0.0/24", 4, unix.RTN_UNICAST), // positively LAN, not selected as ingress
		route("198.21.0.0/24", 8, unix.RTN_UNICAST),
		route("198.22.0.0/24", 10, unix.RTN_UNICAST), // tunnel-only bridge
		route("203.0.113.80/32", 0, unix.RTN_UNREACHABLE),
		route("203.0.113.81/32", 0, unix.RTN_PROHIBIT),
		route("2001:db8::/64", 2, unix.RTN_UNICAST),
		{Type: unix.RTN_UNICAST, LinkIndex: 9, Table: 1079}, // policy-table default via a bridge port
		{Type: unix.RTN_LOCAL, LinkIndex: 1, Table: 100},    // the TPROXY local default
		{Type: unix.RTN_UNICAST, LinkIndex: 2, Table: 1080}, // selected LAN remains protected
		// A selective default is not general uplink evidence.
		{Type: unix.RTN_UNICAST, LinkIndex: 4, Table: 1081, Tos: 16},
		tosWAN,
		policyOnly, local,
	}
	got, err := snapshotProtectedPrefixes(links, routes, lan)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"192.0.2.10", true}, {"192.0.2.33", true}, {"192.0.2.65", true}, {"192.0.2.130", false},
		{"192.0.2.131", true}, {"192.0.2.225", false},
		{"198.18.0.10", true}, {"198.19.0.10", true}, {"198.20.0.10", false},
		{"198.21.0.10", false}, {"198.22.0.10", false},
		{"203.0.113.80", false}, {"203.0.113.81", false}, {"8.8.8.8", false},
	} {
		addr := netip.MustParseAddr(tc.ip)
		if contains := slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(addr) }); contains != tc.want {
			t.Errorf("protection for %s = %t, want %t; prefixes = %v", addr, contains, tc.want, got)
		}
	}
	slices.Reverse(links)
	slices.Reverse(routes)
	reordered, err := snapshotProtectedPrefixes(links, routes, lan)
	if err != nil || !slices.Equal(got, reordered) {
		t.Fatalf("dump reordering changed protection: %v → %v (%v)", got, reordered, err)
	}
	if _, err := snapshotProtectedPrefixes(links, append(routes, netlink.Route{Type: unix.RTN_UNICAST, Table: 1090}), lan); err == nil {
		t.Fatal("accepted a route snapshot with unknown default-route egress")
	}
}

func snapshotProtectedPrefixes(links []netlink.Link, routes []netlink.Route, lan model.LAN) ([]netip.Prefix, error) {
	manual := manualUplinks(links, lan)
	protectLinkFamilies(links, manual)
	return protectedPrefixes(links, routes, lan, manual)
}

func snapshotIngress(links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, lan model.LAN) IngressSelection {
	manual := manualUplinks(links, lan)
	protectLinkFamilies(links, manual)
	protected := ingressProtection(links, routes, manual, nil)
	return ingressSelection(links, addrs, nil, lan, protected, false)
}

func testLink(kind string, index int, name string, master int) netlink.Link {
	attrs := netlink.LinkAttrs{Name: name, Index: index, MasterIndex: master}
	switch kind {
	case "bridge":
		return &netlink.Bridge{LinkAttrs: attrs}
	case "veth":
		return &netlink.Veth{LinkAttrs: attrs}
	default:
		return &netlink.Device{LinkAttrs: attrs}
	}
}

func testIPv4(prefix string) netlink.Addr {
	ip, network, err := net.ParseCIDR(prefix)
	if err != nil {
		panic(err)
	}
	return netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: network.Mask}}
}

func TestIngressSelectionSkipsUnnumberedAndProviderLinks(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan78", 0),
		testLink("veth", 4, "lan76", 0),
		testLink("veth", 5, "veth-w", 6),
		testLink("bridge", 6, "br-wan", 0),
		testLink("device", 7, "eth3", 8),
		testLink("bridge", 8, "br-isp", 0),
		testLink("veth", 9, "wanport", 8),
		testLink("veth", 10, "lan79", 0),
	}
	routes := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 5, Table: unix.RT_TABLE_MAIN}}
	addrs := map[int][]netlink.Addr{
		2:  {testIPv4("192.168.77.1/24")},
		3:  {testIPv4("192.168.78.1/24")},
		5:  {testIPv4("198.51.100.1/24")},
		6:  {testIPv4("198.51.100.2/24")},
		7:  {testIPv4("198.51.100.3/24")},
		8:  {testIPv4("198.51.100.4/24")},
		9:  {testIPv4("198.51.100.5/24")},
		10: {testIPv4("192.168.79.1/24")},
	}
	lan := model.LAN{
		Interface: "br0",
		WAN:       "eth3",
		AdditionalInterfaces: []string{
			"lan78", "lan76", "veth-w", "br-wan", "missing0", "eth3", "wanport", "br-isp", "lan79",
		},
	}
	got := snapshotIngress(links, routes, addrs, lan)
	if want := []string{"br0", "lan78", "lan79"}; !slices.Equal(got.Interfaces, want) {
		t.Fatalf("eligible ingress = %v, want %v (skipped: %+v)", got.Interfaces, want, got.Skipped)
	}
	for name, reason := range map[string]string{
		"lan76":    "no IPv4 address",
		"veth-w":   "carries the default route",
		"br-wan":   "veth-w",
		"missing0": "missing",
		"eth3":     "configured WAN",
		"wanport":  "configured WAN",
		"br-isp":   "eth3",
	} {
		if value := got.Reason(name); !strings.Contains(value, reason) {
			t.Errorf("reason for %s = %q, want %q", name, value, reason)
		}
	}
	slices.Reverse(links)
	slices.Reverse(routes)
	if again := snapshotIngress(links, routes, addrs, lan); !slices.Equal(again.Interfaces, got.Interfaces) {
		t.Fatalf("link dump ordering changed eligibility: %v", again.Interfaces)
	}
}

func TestIngressSelectionNeverFallsBackToPrimary(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan76", 0),
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan76"}}
	got := snapshotIngress(links, nil, nil, lan)
	if len(got.Interfaces) != 0 {
		t.Fatalf("unnumbered ingress must stay empty, got %v", got.Interfaces)
	}
	if len(got.Skipped) != 2 {
		t.Fatalf("expected a reason for every configured interface: %+v", got.Skipped)
	}
}

func TestIngressSelectionRejectsIncompleteUplinkSnapshot(t *testing.T) {
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan78", 0),
	}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.168.77.1/24")}, 3: {testIPv4("192.168.78.1/24")}}
	for _, route := range []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: 4242},
		{Type: unix.RTN_UNICAST, Table: 4242, LinkIndex: 98},
		{Type: unix.RTN_UNICAST, Table: 4242, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}, {}}},
	} {
		got := snapshotIngress(links, []netlink.Route{route}, addrs, lan)
		if got.Interfaces == nil || len(got.Interfaces) != 0 || !strings.Contains(got.Reason("br0"), "4242") {
			t.Fatalf("incomplete default-route evidence must install nothing, got %+v for route %v", got, route)
		}
	}
}

func TestIngressSelectionTreatsTOSDefaultRouteAsUplink(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "veth-w", 4),
		testLink("bridge", 4, "br-wan", 0),
		testLink("veth", 5, "wanport", 4),
	}
	routes := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 3, Table: 4242, Tos: 16}}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.168.77.1/24")},
		3: {testIPv4("198.51.100.1/24")},
		4: {testIPv4("198.51.100.2/24")},
		5: {testIPv4("198.51.100.3/24")},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"veth-w", "br-wan", "wanport"}}
	got := snapshotIngress(links, routes, addrs, lan)
	if want := []string{"br0"}; !slices.Equal(got.Interfaces, want) {
		t.Fatalf("TOS default-route uplink entered ingress %v (skipped: %+v)", got.Interfaces, got.Skipped)
	}
	for _, name := range []string{"veth-w", "br-wan", "wanport"} {
		if reason := got.Reason(name); !strings.Contains(reason, "default") {
			t.Errorf("reason for %s = %q, want default-route evidence", name, reason)
		}
	}
}

func TestIngressSelectionExplainsSecondaryTableDefault(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0),
		testLink("bridge", 3, "br-secondary", 0),
	}
	routes := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 3, Table: 4242, Priority: 200}}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.168.77.1/24")},
		3: {testIPv4("192.168.78.1/24")},
	}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-secondary"}}
	got := snapshotIngress(links, routes, addrs, lan)
	if !slices.Equal(got.Interfaces, []string{"br-home"}) {
		t.Fatalf("secondary default granted ingress: %+v", got)
	}
	if reason := got.Reason("br-secondary"); !strings.Contains(reason, "ambiguous") || !strings.Contains(reason, "4242") {
		t.Fatalf("secondary default reason = %q, want ambiguity and table ID", reason)
	}
}

// TestTopologyIssue264 covers the observed FIB, not a claim about what owns
// table 4096. Its on-link default does not establish that br0 is a WAN or a LAN.
func TestTopologyIssue264(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0), testLink("bridge", 3, "br2", 0),
		testLink("device", 4, "eth3", 0), testLink("device", 5, "eth4", 0),
		testLink("device", 6, "policy-uplink", 0),
	}
	links[3].Attrs().AltNames = []string{"backup-admin"}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
		4: {testIPv4("203.0.113.2/24")}, 5: {testIPv4("198.18.1.2/24")},
		6: {testIPv4("198.18.2.2/24")},
	}
	home, homeHost := testIPv4("192.0.2.0/24"), testIPv4("192.0.2.1/32")
	ordinary := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 4, Gw: net.IPv4(203, 0, 113, 1)},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 2, Dst: home.IPNet, Scope: netlink.SCOPE_LINK},
		{Type: unix.RTN_LOCAL, Table: unix.RT_TABLE_LOCAL, LinkIndex: 2, Dst: homeHost.IPNet},
	}
	reported := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: 4096, LinkIndex: 2, Scope: netlink.SCOPE_LINK, Priority: 1000},
		{Type: unix.RTN_UNICAST, Table: 4096, LinkIndex: 2, Dst: home.IPNet, Scope: netlink.SCOPE_LINK},
	}
	policyUplink := netlink.Route{
		Type: unix.RTN_UNICAST, Table: 4097, LinkIndex: 6, Gw: net.IPv4(198, 18, 2, 1),
	}
	read := func(t *testing.T, lan model.LAN, more ...netlink.Route) Topology {
		t.Helper()
		got, err := topologyFromSnapshot(links, slices.Concat(ordinary, more), addrs, nil, wanroles.View{}, lan, nil, true, true, "")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	check := func(t *testing.T, got Topology, index int, want ...string) {
		t.Helper()
		if got.Ingress.Interfaces == nil || !slices.Equal(got.Ingress.Interfaces, want) || got.PrimaryIfIndex != index {
			t.Fatalf("want ingress %v and FakeIP index %d, got %+v", want, index, got)
		}
	}
	ambiguous := func(t *testing.T, got Topology) {
		t.Helper()
		reason := got.Ingress.Reason("br0")
		if !strings.Contains(reason, "ambiguous") || !strings.Contains(reason, "4096") ||
			reason != got.ProtectedInterfaces["br0"] {
			t.Fatalf("br0 needs the unresolved table 4096 explanation, not a confirmed-WAN label: %+v", got)
		}
	}
	single := model.LAN{Interface: "br0"}
	t.Run("single br0", func(t *testing.T) {
		control := read(t, single)
		check(t, control, 2, "br0")
		got := read(t, single, reported...)
		check(t, got, 0)
		ambiguous(t, got)
		if !slices.Equal(got.ProtectedPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}) {
			t.Fatalf("single-ingress DNAT destination protection changed: %v", got.ProtectedPrefixes)
		}
	})
	t.Run("br0 and br2", func(t *testing.T) {
		multi := single
		multi.AdditionalInterfaces = []string{"br2"}
		control := read(t, multi)
		check(t, control, 2, "br0", "br2")
		got := read(t, multi, reported...)
		check(t, got, 0, "br2")
		ambiguous(t, got)
		if !slices.Equal(got.ProtectedPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
			t.Fatalf("ambiguous ingress changed connected LAN destination protection: %v", got.ProtectedPrefixes)
		}
		multi.WAN = "eth3"
		multi.AdditionalWANs = []string{"backup-admin"}
		multi.AdditionalInterfaces = append(multi.AdditionalInterfaces, "eth4", "policy-uplink")
		check(t, read(t, multi), 2, "br0", "br2", "policy-uplink")
		got = read(t, multi, append(slices.Clone(reported), policyUplink)...)
		check(t, got, 0, "br2")
		ambiguous(t, got)
		for name, want := range map[string]string{"eth4": "configured WAN", "policy-uplink": "4097"} {
			if reason := got.Ingress.Reason(name); !strings.Contains(reason, want) {
				t.Errorf("%s reason = %q, want %q", name, reason, want)
			}
		}
	})
}

func TestTopologyWANRoleAndAliasIdentity(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0),
		testLink("device", 3, "port-b", 4),
		testLink("bridge", 4, "br-b", 0),
		testLink("veth", 5, "peer-b", 4),
		testLink("device", 6, "role-wan", 7),
		testLink("bridge", 7, "role-master", 0),
		testLink("device", 8, "backup-alt", 0),
	}
	links[0].Attrs().Alias = "role-wan" // A label sharing a WAN's name has no authority.
	links[1].Attrs().AltNames = []string{"backup-alt"}
	lan := model.LAN{Interface: "br-home", WAN: "backup-alt", AdditionalInterfaces: []string{
		"port-b", "br-b", "peer-b", "role-wan", "role-master", "backup-alt",
	}}
	addrs := make(map[int][]netlink.Addr)
	for _, link := range links {
		addrs[link.Attrs().Index] = []netlink.Addr{testIPv4("192.0.2.1/24")}
	}
	roles := wanroles.View{
		Protected: map[string]string{"role-wan": "firmware provider role"},
		Labels:    map[string]string{"br-home": "backup-alt"},
	}
	got, err := topologyFromSnapshot(links, nil, addrs, nil, roles, lan, nil, false, false, "")
	if err != nil || !slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) {
		t.Fatalf("manual altname collision and detected provider protection: %+v (%v)", got, err)
	}
	for name, want := range map[string]string{
		"port-b": "ambiguous", "backup-alt": "ambiguous", "br-b": "port-b", "peer-b": "port-b",
		"role-wan": "firmware provider role", "role-master": "firmware provider role",
	} {
		if got.Ingress.Reason(name) != got.ProtectedInterfaces[name] || !strings.Contains(got.ProtectedInterfaces[name], want) {
			t.Errorf("missing protection for %s (%s): %+v", name, want, got)
		}
	}
	// Keeping the same display labels cannot keep a previous authorization or
	// exclusion after the next structured role snapshot changes.
	roles.Protected = map[string]string{"br-home": "firmware provider role"}
	got, err = topologyFromSnapshot(links, nil, addrs, nil, roles, lan, nil, false, false, "")
	if err != nil || !slices.Equal(got.Ingress.Interfaces, []string{"role-wan", "role-master"}) ||
		got.ProtectedInterfaces["br-home"] == "" || got.ProtectedInterfaces["role-wan"] != "" {
		t.Fatalf("fresh role snapshot did not replace previous evidence: %+v (%v)", got, err)
	}
}

func TestTopologyFirmwareProtectionKeepsConnectedDestinations(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0), testLink("bridge", 3, "br2", 0),
		testLink("veth", 4, "br0-port", 2), testLink("device", 5, "eth3", 0),
	}
	links[0].Attrs().AltNames = []string{"home-bridge"}
	addr := testIPv4("198.51.100.1/24")
	addrs := map[int][]netlink.Addr{2: {addr}, 3: {testIPv4("192.0.2.1/24")}}
	subnet := testIPv4("198.51.100.0/24")
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 2, Dst: subnet.IPNet, Scope: netlink.SCOPE_LINK},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 5},
		{Type: unix.RTN_UNICAST, Table: 4096, LinkIndex: 2, Scope: netlink.SCOPE_LINK, Priority: 1000},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"br2"}}
	want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	for _, roles := range []wanroles.View{
		{}, {Protected: map[string]string{"br0": "conflicting Keenetic interface identity"}},
		{Protected: map[string]string{"br0-port": "Keenetic policy egress"}},
	} {
		top, err := topologyFromSnapshot(links, routes, addrs, nil, roles, lan, nil, false, false, "")
		if err != nil || !slices.Equal(top.Ingress.Interfaces, []string{"br2"}) ||
			!slices.Equal(top.ProtectedPrefixes, want) {
			t.Fatalf("firmware ingress evidence changed connected destination protection: %+v (%v)", top, err)
		}
	}
	lan.AdditionalWANs = []string{"home-bridge"}
	top, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, "")
	if err != nil || len(top.ProtectedPrefixes) != 0 || !slices.Equal(top.Ingress.Interfaces, []string{"br2"}) {
		t.Fatalf("explicit WAN must still remove its connected prefix exception: %+v (%v)", top, err)
	}
}

func TestTopologySinglePrimaryDisappearanceAndReturn(t *testing.T) {
	lan := model.LAN{Interface: "br0"}
	for _, legacy := range []bool{false, true} {
		check := func(links []netlink.Link, addrs map[int][]netlink.Addr, wantIndex int, reason string) {
			t.Helper()
			got, err := topologyFromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, nil, true, legacy, "")
			if err != nil || got.PrimaryIfIndex != wantIndex || got.Ingress.Interfaces == nil ||
				slices.Contains(got.Ingress.Interfaces, "br0") != (wantIndex != 0) || got.Ingress.Reason("br0") != reason {
				t.Fatalf("legacy=%v, want primary=%d reason=%q, got %+v (%v)", legacy, wantIndex, reason, got, err)
			}
		}
		check([]netlink.Link{testLink("bridge", 2, "br0", 0)}, map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}, 2, "")
		check(nil, nil, 0, "interface is missing")
		check([]netlink.Link{testLink("bridge", 7, "br0", 0)}, nil, 0, "no IPv4 address")
		check([]netlink.Link{testLink("bridge", 7, "br0", 0)}, map[int][]netlink.Addr{7: {testIPv4("192.0.2.1/24")}}, 7, "")
	}
}

func TestIngressDefaultsProtectBackupsAndEveryNexthop(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0), testLink("device", 3, "main-a", 0),
		testLink("device", 4, "main-b", 0), testLink("bridge", 5, "policy-a", 0),
		testLink("device", 6, "policy-b", 7), testLink("bridge", 7, "policy-master", 0),
	}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"main-a", "main-b", "policy-a", "policy-b", "policy-master"}}
	addrs := make(map[int][]netlink.Addr)
	for _, link := range links {
		addrs[link.Attrs().Index] = []netlink.Addr{testIPv4("192.0.2.1/24")}
	}
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 3, Priority: 10},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 4, Priority: 90},
		{Type: unix.RTN_UNICAST, Table: 4242, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 5}, {LinkIndex: 6}}},
		{Type: unix.RTN_LOCAL, Table: 100, LinkIndex: 2}, // A TPROXY local default does not prove egress.
	}
	for range 2 {
		got := snapshotIngress(links, routes, addrs, lan)
		if !slices.Equal(got.Interfaces, []string{"br-home"}) || len(got.Skipped) != 5 {
			t.Fatalf("an alternate default egress entered ingress: %+v", got)
		}
		for _, name := range []string{"policy-a", "policy-b", "policy-master"} {
			if !strings.Contains(got.Reason(name), "4242") {
				t.Fatalf("missing policy route reason for %s: %+v", name, got)
			}
		}
		// Still protect both main egresses after the primary/backup metric switch.
		routes[0].Priority, routes[1].Priority = routes[1].Priority, routes[0].Priority
		slices.Reverse(links)
	}
}

func TestTopologyIPv6DefaultsProtectIngressOnly(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-out", 0),
		testLink("device", 4, "out-port", 3),
	}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"out-port"}}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}, 4: {testIPv4("198.51.100.1/24")}}
	dst4 := testIPv4("198.51.100.0/24")
	_, dst6, _ := net.ParseCIDR("::/0")
	for _, tt := range []struct {
		name string
		err6 error
		want []string
	}{
		{"dual stack", nil, []string{"br-home"}},
		{"IPv4-only kernel", unix.EAFNOSUPPORT, []string{"br-home", "out-port"}},
		{"failed IPv6 dump", unix.EIO, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listRoutes := func(family int, _ *netlink.Route, _ uint64, emit func(netlink.Route) bool) error {
				if family == netlink.FAMILY_V4 {
					emit(netlink.Route{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 3, Dst: dst4.IPNet})
					return nil
				}
				if tt.err6 == nil {
					emit(netlink.Route{Type: unix.RTN_UNICAST, Table: 6060, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}}, Dst: dst6})
				}
				return tt.err6
			}
			routes, err := readTopologyRoutes(listRoutes, false)
			if tt.err6 == unix.EIO {
				if !errors.Is(err, tt.err6) {
					t.Fatalf("unreadable IPv6 routes must not allow stale ingress: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, "")
			if err != nil || !slices.Equal(got.Ingress.Interfaces, tt.want) ||
				!slices.Equal(got.ProtectedPrefixes, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
				t.Fatalf("want IPv4 destination protection and ingress %v, got %+v (%v)", tt.want, got, err)
			}
			if tt.err6 == nil && !strings.Contains(got.Ingress.Reason("out-port"), "6060") {
				t.Fatalf("missing IPv6 default route evidence: %+v", got)
			}
		})
	}
}

func TestProtectedPrefixesRejectsAmbiguousEqualMetricRoutes(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 4, "veth-w", 0),
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	_, dst, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	route := func(link, priority int) netlink.Route {
		return netlink.Route{
			Dst: dst, Type: unix.RTN_UNICAST, LinkIndex: link,
			Table: unix.RT_TABLE_MAIN, Priority: priority,
		}
	}
	for _, tc := range []struct {
		name   string
		routes []netlink.Route
		want   bool
	}{
		{name: "LAN then WAN", routes: []netlink.Route{route(2, 10), route(4, 10)}},
		{name: "WAN then LAN", routes: []netlink.Route{route(4, 10), route(2, 10)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := snapshotProtectedPrefixes(links, tc.routes, lan)
			if err == nil || !strings.Contains(err.Error(), "203.0.113.0/24") || !strings.Contains(err.Error(), "equal-metric") {
				t.Fatalf("ambiguous equal-metric routes must be rejected, got %v", err)
			}
		})
	}
	// A better unambiguous route decides the FIB even if a worse route mixes.
	got, err := snapshotProtectedPrefixes(links, []netlink.Route{route(2, 10), route(4, 20)}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("best LAN route must stay protected: %v, %v", got, err)
	}
	got, err = snapshotProtectedPrefixes(links, []netlink.Route{route(4, 10), route(2, 20)}, lan)
	if err != nil || slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("best WAN route must stay unprotected: %v, %v", got, err)
	}
	// Equal best routes that agree are still unambiguous.
	got, err = snapshotProtectedPrefixes(links, []netlink.Route{route(2, 10), route(2, 10)}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("agreeing equal-metric routes must stay protected: %v, %v", got, err)
	}
}

func TestProtectedPrefixesRejectsMixedMultipathNexthops(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 4, "veth-w", 0),
	}
	_, dst, err := net.ParseCIDR("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	mixed := netlink.Route{
		Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 10,
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 4}},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	_, err = snapshotProtectedPrefixes(links, []netlink.Route{mixed}, lan)
	if err == nil || !strings.Contains(err.Error(), "multipath") {
		t.Fatalf("mixed multipath nexthops must be rejected, got %v", err)
	}
	// A better single route makes a worse mixed multipath irrelevant.
	better := netlink.Route{Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 5, LinkIndex: 2}
	mixed.Priority = 20
	got, err := snapshotProtectedPrefixes(links, []netlink.Route{better, mixed}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("worse mixed route must not poison a better single route: %v, %v", got, err)
	}
}

func TestScopedDNSAddressLossKeepsOrdinaryIngress(t *testing.T) {
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
	scope := &model.OpenWrtScope{Ingress: "br-work", DNSListen: "192.168.7.5:15354"}
	links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0)}
	dnsAddress := testIPv4("192.168.7.5/24")
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.168.6.1/24")},
		3: {testIPv4("192.168.7.1/24"), dnsAddress},
	}
	start, err := topologyFromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || start.ScopeIfIndex != 3 || start.ScopeUnavailable != "" {
		t.Fatalf("scope address on its ingress should be ready: %+v (%v)", start, err)
	}
	addrs[3] = addrs[3][:1]
	addrs[2] = append(addrs[2], dnsAddress) // The address on a different link cannot satisfy scope.
	got, err := topologyFromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || got.ScopeIfIndex != 0 || !strings.Contains(got.ScopeUnavailable, "192.168.7.5") {
		t.Fatalf("lost scoped IPv4 should block scoped sockets: %+v (%v)", got, err)
	}
	if !slices.Equal(got.Ingress.Interfaces, []string{"br-home", "br-work"}) || got.Ingress.Reason("br-work") != "" {
		t.Fatalf("losing only the DNS address removed ordinary ingress: %+v", got.Ingress)
	}
	addrs[3] = append(addrs[3], dnsAddress)
	uplink := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 3, Table: 4242}}
	got, err = topologyFromSnapshot(links, uplink, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || got.ScopeIfIndex != 0 || !strings.Contains(got.ProtectedInterfaces["br-work"], "4242") ||
		!slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) {
		t.Fatalf("valid scoped address authorized a secondary default route: %+v (%v)", got, err)
	}
	got, err = topologyFromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || got.ScopeIfIndex != 3 || !slices.Equal(got.Ingress.Interfaces, []string{"br-home", "br-work"}) {
		t.Fatalf("scope did not recover when the conflicting route left: %+v (%v)", got, err)
	}
}

func TestScopedDirectCarrierConflictsWithManualWANAltName(t *testing.T) {
	for _, tt := range []struct {
		name        string
		manual      string
		carrier     string
		altOnManual bool
	}{
		{"manual altname and canonical carrier", "wan-alt", "wg-vpn", true},
		{"canonical manual and carrier altname", "eth3", "vpn-alt", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ingress := testLink("bridge", 2, "br-work", 0)
			physical := testLink("device", 3, "eth3", 0)
			tunnel := testLink("device", 4, "wg-vpn", 0)
			from, to, alt := tunnel, physical, tt.carrier
			if tt.altOnManual {
				from, to, alt = physical, tunnel, tt.manual
			}
			from.Attrs().AltNames = []string{alt}
			links := []netlink.Link{ingress, physical, tunnel}
			addrs := map[int][]netlink.Addr{2: {testIPv4("192.168.7.5/24")}}
			routes := []netlink.Route{{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 4}}
			cfg := &model.Config{
				LAN:          model.LAN{Interface: "br-work", AdditionalWANs: []string{tt.manual}},
				OpenWrtScope: &model.OpenWrtScope{Ingress: "br-work", Group: "scoped", DNSListen: "192.168.7.5:15354"},
				Groups:       []model.Group{{Name: "other", Target: "other-direct"}, {Name: "scoped", Target: "scoped-direct"}},
				Connections: []model.Connection{
					{ID: "other-direct", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "eth3"}},
					{ID: "scoped-direct", Type: model.ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": tt.carrier}},
				},
			}
			snapshot := func() Topology {
				t.Helper()
				top, err := topologyFromSnapshot(links, routes, addrs, nil, wanroles.View{}, cfg.LAN,
					cfg.OpenWrtScope, false, false, scopedDirectCarrier(cfg))
				if err != nil || !slices.Equal(top.Ingress.Interfaces, []string{"br-work"}) {
					t.Fatalf("scope carrier changed ordinary ingress: %+v (%v)", top, err)
				}
				return top
			}
			checkReady := func() {
				t.Helper()
				top := snapshot()
				if top.ScopeCarrierConflict || top.ScopeIfIndex != 2 || top.ScopeUnavailable != "" ||
					top.ProtectedInterfaces["wg-vpn"] == "" {
					t.Fatalf("legitimate VPN default was treated as a manual-WAN conflict: %+v", top)
				}
			}
			checkReady()
			from.Attrs().AltNames = nil
			to.Attrs().AltNames = []string{alt}
			if top := snapshot(); !top.ScopeCarrierConflict || top.ScopeIfIndex != 0 ||
				!strings.Contains(top.ScopeUnavailable, tt.carrier) ||
				!strings.Contains(top.ScopeUnavailable, to.Attrs().Name) ||
				!strings.Contains(top.ScopeUnavailable, "WAN") {
				t.Fatalf("refresh accepted scope carrier on the same link as a manual WAN: %+v", top)
			}
			to.Attrs().AltNames = nil
			from.Attrs().AltNames = []string{alt}
			checkReady()
		})
	}
}
