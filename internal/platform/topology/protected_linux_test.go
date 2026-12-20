package topology

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
)

// SnapshotProtectedPrefixes is a test-only helper that computes protected IPv4
// destination prefixes from a netlink snapshot and LAN configuration.
func SnapshotProtectedPrefixes(links []netlink.Link, routes []netlink.Route, lan model.LAN) ([]netip.Prefix, error) {
	manual := manualUplinks(links, lan)
	protectLinkFamilies(links, manual)
	return protectedPrefixes(links, routes, lan, manual)
}

// SnapshotIngress is a test-only helper that resolves eligible ingress
// interfaces from a netlink snapshot without firmware role hints or legacy
// exceptions.
func SnapshotIngress(links []netlink.Link, routes []netlink.Route, addrs map[int][]netlink.Addr, lan model.LAN) IngressSelection {
	manual := manualUplinks(links, lan)
	protectLinkFamilies(links, manual)
	protected, _, _ := ingressProtection(links, routes, manual, nil, 0)
	return SelectIngress(links, addrs, nil, lan, protected, false)
}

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
	got, err := SnapshotProtectedPrefixes(links, routes, lan)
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
	reordered, err := SnapshotProtectedPrefixes(links, routes, lan)
	if err != nil || !slices.Equal(got, reordered) {
		t.Fatalf("dump reordering changed protection: %v → %v (%v)", got, reordered, err)
	}
	if _, err := SnapshotProtectedPrefixes(links, append(routes, netlink.Route{Type: unix.RTN_UNICAST, Table: 1090}), lan); err == nil {
		t.Fatal("accepted a route snapshot with unknown default-route egress")
	}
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
	got := SnapshotIngress(links, routes, addrs, lan)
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
	if again := SnapshotIngress(links, routes, addrs, lan); !slices.Equal(again.Interfaces, got.Interfaces) {
		t.Fatalf("link dump ordering changed eligibility: %v", again.Interfaces)
	}
}

func TestIngressSelectionNeverFallsBackToPrimary(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan76", 0),
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan76"}}
	got := SnapshotIngress(links, nil, nil, lan)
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
		got := SnapshotIngress(links, []netlink.Route{route}, addrs, lan)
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
	got := SnapshotIngress(links, routes, addrs, lan)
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
	got := SnapshotIngress(links, routes, addrs, lan)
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
		testLink("device", 6, "policy-uplink", 0), testLink("veth", 7, "client-port", 2),
	}
	links[0].Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links[3].Attrs().AltNames = []string{"backup-admin"}
	links[5].Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 7}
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
	readWith := func(t *testing.T, lan model.LAN, roles wanroles.View, scope *model.OpenWrtScope, more ...netlink.Route) Topology {
		t.Helper()
		got, err := FromSnapshot(links, slices.Concat(ordinary, more), addrs, nil, roles, lan, scope, true, true, "")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	read := func(t *testing.T, lan model.LAN, more ...netlink.Route) Topology {
		t.Helper()
		return readWith(t, lan, wanroles.View{}, nil, more...)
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
	candidate := func(t *testing.T, got Topology) string {
		t.Helper()
		fingerprint := got.LANConfirmationCandidates["br0"]
		decoded, err := hex.DecodeString(fingerprint)
		if err != nil || len(decoded) != 32 || fingerprint != strings.ToLower(fingerprint) ||
			len(got.LANConfirmationCandidates) != 1 {
			t.Fatalf("want exactly one SHA-256 LAN confirmation candidate for br0, got %+v", got.LANConfirmationCandidates)
		}
		return fingerprint
	}
	single := model.LAN{Interface: "br0"}
	t.Run("legacy single br0 with FakeIP binding", func(t *testing.T) {
		control := read(t, single)
		check(t, control, 2, "br0")
		if control.Ingress.LegacyInterface != "" {
			t.Fatalf("ordinary LAN was labeled as a legacy exception: %+v", control)
		}
		got := read(t, single, reported...)
		check(t, got, 2, "br0")
		candidate(t, got)
		if got.Ingress.LegacyInterface != "br0" || got.ProtectedInterfaces["client-port"] == "" || got.ProtectedInterfaces["eth3"] == "" {
			t.Fatalf("legacy exception removed an unrelated veto: %+v", got)
		}
		if !slices.Equal(got.ProtectedPrefixes, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}) {
			t.Fatalf("single-ingress DNAT destination protection changed: %v", got.ProtectedPrefixes)
		}
	})
	t.Run("legacy direct defaults versus strict confirmation", func(t *testing.T) {
		strict := single
		strict.StrictIngress = true
		token := candidate(t, read(t, strict, reported...))
		unreachableMetric := uint32(4278198272)
		for _, tt := range []struct {
			name     string
			extra    netlink.Route
			terminal bool
		}{
			{"unreachable", netlink.Route{Type: unix.RTN_UNREACHABLE, Table: 4096, Priority: int(unreachableMetric)}, true},
			{"blackhole", netlink.Route{Type: unix.RTN_BLACKHOLE, Table: 4096}, true},
			{"prohibit", netlink.Route{Type: unix.RTN_PROHIBIT, Table: 4096}, true},
			{"IPv6 custom default", netlink.Route{Type: unix.RTN_UNICAST, Family: netlink.FAMILY_V6, Table: 4096, LinkIndex: 2, Scope: netlink.SCOPE_UNIVERSE}, false},
			{"second direct IPv4 custom default", netlink.Route{Type: unix.RTN_UNICAST, Table: 4097, LinkIndex: 2, Scope: netlink.SCOPE_LINK}, false},
		} {
			t.Run(tt.name, func(t *testing.T) {
				routes := slices.Concat(reported, []netlink.Route{tt.extra})
				got := read(t, single, routes...)
				check(t, got, 2, "br0")
				if got.Ingress.LegacyInterface != "br0" || got.ProtectedInterfaces["client-port"] == "" ||
					got.ProtectedInterfaces["eth3"] == "" {
					t.Fatalf("expected a bridge-only legacy exception: %+v", got)
				}
				got = read(t, strict, routes...)
				check(t, got, 0)
				ambiguous(t, got)
				if got.Ingress.LegacyInterface != "" {
					t.Fatalf("strict mode admitted a legacy exception: %+v", got)
				}
				confirmed := strict
				confirmed.ConfirmedLANs = map[string]string{"br0": token}
				got = read(t, confirmed, routes...)
				if tt.terminal {
					check(t, got, 2, "br0")
					if candidate(t, got) != token || got.Ingress.LegacyInterface != "" {
						t.Fatalf("terminal default changed valid expert consent: %+v", got)
					}
				} else {
					check(t, got, 0)
					if len(got.LANConfirmationCandidates) != 0 || got.Ingress.LegacyInterface != "" {
						t.Fatalf("additional forwarding default became confirmable: %+v", got)
					}
				}
			})
		}
	})
	t.Run("legacy never clears independent vetoes", func(t *testing.T) {
		// Run the vetoes with both additional direct-default shapes present.
		routes := slices.Concat(reported, []netlink.Route{
			{Type: unix.RTN_UNICAST, Family: netlink.FAMILY_V6, Table: 4096, LinkIndex: 2},
			{Type: unix.RTN_UNICAST, Table: 4097, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
		})
		reject := func(t *testing.T, got Topology) {
			t.Helper()
			check(t, got, 0)
			if got.Ingress.LegacyInterface != "" || got.ProtectedInterfaces["br0"] == "" || got.ScopeIfIndex != 0 {
				t.Fatalf("legacy cleared an independent veto: %+v", got)
			}
		}
		for _, tt := range []struct {
			name  string
			route netlink.Route
		}{
			{"reserve in main", netlink.Route{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 2, Priority: 200}},
			{"system fallback", netlink.Route{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_DEFAULT, LinkIndex: 2, Scope: netlink.SCOPE_LINK}},
			{"IPv6 gateway", netlink.Route{Type: unix.RTN_UNICAST, Family: netlink.FAMILY_V6, Table: 4098, LinkIndex: 2, Gw: net.ParseIP("fe80::1")}},
			{"gateway elsewhere in same table", policyUplink},
			{"unexpected route type in same table", netlink.Route{Type: unix.RTN_THROW, Table: 4096}},
			{"multipath", netlink.Route{Type: unix.RTN_UNICAST, Table: 4098, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 6}}}},
			{"port route", netlink.Route{Type: unix.RTN_UNICAST, Table: 4098, LinkIndex: 7, Scope: netlink.SCOPE_LINK}},
			{"incomplete", netlink.Route{Type: unix.RTN_UNICAST, Table: 4098, LinkIndex: 99}},
		} {
			t.Run(tt.name, func(t *testing.T) { reject(t, read(t, single, slices.Concat(routes, []netlink.Route{tt.route})...)) })
		}
		manual := single
		manual.WAN = "client-port"
		reject(t, read(t, manual, routes...))
		reject(t, readWith(t, single, wanroles.View{Protected: map[string]string{"client-port": "Keenetic egress"}}, nil, routes...))
		reject(t, readWith(t, single, wanroles.View{}, &model.OpenWrtScope{Ingress: "br0", DNSListen: "192.0.2.1:15354"}, routes...))
		links[0].Attrs().MasterIndex = 3
		reject(t, read(t, single, routes...))
		links[0].Attrs().MasterIndex = 0
		reject(t, read(t, single, netlink.Route{Type: unix.RTN_UNICAST, Family: netlink.FAMILY_V6, Table: 4096, LinkIndex: 2}))
	})
	t.Run("legacy disable conditions", func(t *testing.T) {
		for _, lan := range []model.LAN{
			{Interface: "br0", StrictIngress: true},
			{Interface: "br0", AdditionalWANs: []string{"eth4"}},
			{Interface: "br0", ConfirmedLANs: map[string]string{"br0": strings.Repeat("0", 64)}},
		} {
			top := read(t, lan, reported...)
			check(t, top, 0)
			ambiguous(t, top)
			candidate(t, top)
			if top.Ingress.LegacyInterface != "" {
				t.Fatalf("explicit ingress settings enabled legacy compatibility: %+v", top)
			}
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
		fingerprint := candidate(t, got)
		if fromSingle := candidate(t, read(t, single, reported...)); fromSingle != fingerprint {
			t.Fatalf("choosing another LAN changed the fingerprint: %q, %q", fingerprint, fromSingle)
		}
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
		multi.ConfirmedLANs = map[string]string{"br0": fingerprint}
		multi.AdditionalInterfaces = append(multi.AdditionalInterfaces, "client-port")
		confirmed := read(t, multi, append(slices.Clone(reported), policyUplink)...)
		check(t, confirmed, 2, "br0", "br2")
		for _, name := range []string{"eth3", "eth4", "policy-uplink", "client-port"} {
			if confirmed.ProtectedInterfaces[name] == "" {
				t.Fatalf("br0 confirmation leaked to %s: %+v", name, confirmed)
			}
		}
		unchanged := links[5].Attrs().HardwareAddr
		links[5].Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 1, 7}
		changed := read(t, multi, reported...)
		links[5].Attrs().HardwareAddr = unchanged
		ambiguous(t, changed)
		if candidate(t, changed) == fingerprint || !strings.Contains(changed.Ingress.Reason("br0"), "no longer matches") {
			t.Fatalf("existing confirmation survived a replaced member: %+v", changed)
		}
		newMetric := slices.Clone(reported)
		newMetric[0].Priority++
		changed = read(t, multi, newMetric...)
		ambiguous(t, changed)
		if candidate(t, changed) == fingerprint {
			t.Fatalf("existing confirmation survived a changed policy default: %+v", changed)
		}
		slices.Reverse(links)
		reordered := read(t, multi, reported[1], reported[0])
		slices.Reverse(links)
		if candidate(t, reordered) != fingerprint || !slices.Equal(reordered.Ingress.Interfaces, []string{"br0", "br2", "policy-uplink"}) {
			t.Fatalf("dump order changed confirmation: %+v", reordered)
		}
	})
}

func TestLANConfirmationRetainsIndependentVetoes(t *testing.T) {
	makeLinks := func() []netlink.Link {
		links := []netlink.Link{testLink("bridge", 2, "br0", 0), testLink("device", 3, "port", 2), testLink("device", 4, "wan", 0)}
		for _, link := range links {
			a := link.Attrs()
			a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
		}
		links[1].Attrs().AltNames = []string{"port-alt"}
		return links
	}
	direct := netlink.Route{Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK}
	addresses := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	topology := func(t *testing.T, links []netlink.Link, routes []netlink.Route, lan model.LAN, roles wanroles.View, scope *model.OpenWrtScope) Topology {
		t.Helper()
		got, err := FromSnapshot(links, routes, addresses, nil, roles, lan, scope, true, true, "")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	lan := model.LAN{Interface: "br0", StrictIngress: true}
	control := topology(t, makeLinks(), []netlink.Route{direct}, lan, wanroles.View{}, nil)
	token := control.LANConfirmationCandidates["br0"]
	if token == "" || len(control.Ingress.Interfaces) != 0 {
		t.Fatalf("strict control must require confirmation: %+v", control)
	}
	lan.ConfirmedLANs = map[string]string{"br0": token}
	type fixture struct {
		links []netlink.Link
		route []netlink.Route
		lan   model.LAN
		roles wanroles.View
		scope *model.OpenWrtScope
	}
	// Each row changes exactly one source of hard protection, using the
	// same valid token from the unmodified snapshot.
	for name, change := range map[string]func(*fixture){
		"main backup": func(f *fixture) {
			f.route = append(f.route, netlink.Route{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 2, Priority: 900})
		},
		"IPv6": func(f *fixture) {
			f.route = append(f.route, netlink.Route{Type: unix.RTN_UNICAST, Table: 711, Family: netlink.FAMILY_V6, LinkIndex: 2})
		},
		"gateway": func(f *fixture) { f.route[0].Gw = net.IPv4(192, 0, 2, 2) },
		"second policy default": func(f *fixture) {
			second := f.route[0]
			second.Table++
			f.route = append(f.route, second)
		},
		"competing gateway in same table": func(f *fixture) {
			f.route = append(f.route, netlink.Route{Type: unix.RTN_UNICAST, Table: direct.Table, LinkIndex: 4, Gw: net.IPv4(192, 0, 2, 2)})
		},
		"multipath": func(f *fixture) {
			f.route = append(f.route, netlink.Route{Type: unix.RTN_UNICAST, Table: 711,
				MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 4}}})
		},
		"port default": func(f *fixture) {
			f.route = append(f.route, netlink.Route{Type: unix.RTN_UNICAST, Table: 711, LinkIndex: 3})
		},
		"firmware port policy": func(f *fixture) { f.roles.Protected = map[string]string{"port": "Keenetic policy egress"} },
		"manual port altname":  func(f *fixture) { f.lan.WAN = "port-alt" },
		"missing firmware-independent route identity": func(f *fixture) {
			f.route = append(f.route, netlink.Route{Type: unix.RTN_UNICAST, Table: 711, LinkIndex: 99})
		},
		"no member MAC": func(f *fixture) { f.links[1].Attrs().HardwareAddr = nil },
		"scoped ingress": func(f *fixture) {
			f.scope = &model.OpenWrtScope{Ingress: "br0", DNSListen: "192.0.2.1:15354"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := fixture{links: makeLinks(), route: []netlink.Route{direct}, lan: lan}
			change(&f)
			got := topology(t, f.links, f.route, f.lan, f.roles, f.scope)
			if len(got.Ingress.Interfaces) != 0 || got.PrimaryIfIndex != 0 || got.ScopeIfIndex != 0 ||
				len(got.LANConfirmationCandidates) != 0 || got.ProtectedInterfaces["br0"] == "" {
				t.Fatalf("LAN confirmation overrode independent evidence: %+v", got)
			}
		})
	}
}

func TestLANConfirmationBindsBridgeIdentity(t *testing.T) {
	type fixture struct {
		links []netlink.Link
		addrs map[int][]netlink.Addr
		route netlink.Route
	}
	makeFixture := func() fixture {
		links := []netlink.Link{testLink("bridge", 2, "br0", 0), testLink("device", 3, "port-a", 2), testLink("device", 4, "port-b", 2)}
		for _, link := range links {
			a := link.Attrs()
			a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
		}
		return fixture{links, map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24"), testIPv4("198.51.100.1/24")}},
			netlink.Route{Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK}}
	}
	lan := model.LAN{Interface: "br0", StrictIngress: true}
	read := func(t *testing.T, f fixture) Topology {
		t.Helper()
		got, err := FromSnapshot(f.links, []netlink.Route{f.route}, f.addrs, nil, wanroles.View{}, lan, nil, true, true, "")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	token := read(t, makeFixture()).LANConfirmationCandidates["br0"]
	if token == "" {
		t.Fatal("baseline bridge was not confirmable")
	}
	lan.ConfirmedLANs = map[string]string{"br0": token}
	for _, tt := range []struct {
		name   string
		change func(*fixture)
		stable bool
	}{
		{"reordered dump", func(f *fixture) {
			slices.Reverse(f.links)
			slices.Reverse(f.addrs[2])
		}, true},
		{"same name with replacement ifindex", func(f *fixture) {
			f.links[0].Attrs().Index, f.route.LinkIndex = 22, 22
			for _, port := range f.links[1:] {
				port.Attrs().MasterIndex = 22
			}
			f.addrs[22] = f.addrs[2]
			delete(f.addrs, 2)
		}, false},
		{"changed bridge MAC", func(f *fixture) { f.links[0].Attrs().HardwareAddr[5] = 22 }, false},
		{"changed bridge address", func(f *fixture) { f.addrs[2][0] = testIPv4("192.0.2.3/24") }, false},
		{"changed port membership", func(f *fixture) { f.links[2].Attrs().MasterIndex = 0 }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := makeFixture()
			tt.change(&f)
			got := read(t, f)
			digest := got.LANConfirmationCandidates["br0"]
			if tt.stable {
				if digest != token || !slices.Equal(got.Ingress.Interfaces, []string{"br0"}) || got.PrimaryIfIndex != 2 {
					t.Fatalf("reorder invalidated the same confirmed bridge: %+v", got)
				}
			} else if digest == "" || digest == token || len(got.Ingress.Interfaces) != 0 ||
				got.PrimaryIfIndex != 0 || !strings.Contains(got.Ingress.Reason("br0"), "confirmation no longer matches") {
				t.Fatalf("stale confirmation authorized a new topology: %+v", got)
			}
		})
	}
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
	got, err := FromSnapshot(links, nil, addrs, nil, roles, lan, nil, false, false, "")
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
	got, err = FromSnapshot(links, nil, addrs, nil, roles, lan, nil, false, false, "")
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
		top, err := FromSnapshot(links, routes, addrs, nil, roles, lan, nil, false, false, "")
		if err != nil || !slices.Equal(top.Ingress.Interfaces, []string{"br2"}) ||
			!slices.Equal(top.ProtectedPrefixes, want) {
			t.Fatalf("firmware ingress evidence changed connected destination protection: %+v (%v)", top, err)
		}
	}
	lan.AdditionalWANs = []string{"home-bridge"}
	top, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, "")
	if err != nil || len(top.ProtectedPrefixes) != 0 || !slices.Equal(top.Ingress.Interfaces, []string{"br2"}) {
		t.Fatalf("explicit WAN must still remove its connected prefix exception: %+v (%v)", top, err)
	}
}

func TestTopologySinglePrimaryDisappearanceAndReturn(t *testing.T) {
	lan := model.LAN{Interface: "br0"}
	for _, legacy := range []bool{false, true} {
		check := func(links []netlink.Link, addrs map[int][]netlink.Addr, wantIndex int, reason string) {
			t.Helper()
			got, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, nil, true, legacy, "")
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
		got := SnapshotIngress(links, routes, addrs, lan)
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
		{"IPv6 protocol unsupported", unix.EPROTONOSUPPORT, []string{"br-home", "out-port"}},
		{"IPv6 operation unsupported", unix.EOPNOTSUPP, []string{"br-home", "out-port"}},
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
			routes, err := ReadTopologyRoutes(listRoutes, false)
			if tt.err6 == unix.EIO {
				if !errors.Is(err, tt.err6) {
					t.Fatalf("unreadable IPv6 routes must not allow stale ingress: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, "")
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
			_, err := SnapshotProtectedPrefixes(links, tc.routes, lan)
			if err == nil || !strings.Contains(err.Error(), "203.0.113.0/24") || !strings.Contains(err.Error(), "equal-metric") {
				t.Fatalf("ambiguous equal-metric routes must be rejected, got %v", err)
			}
		})
	}
	// A better unambiguous route decides the FIB even if a worse route mixes.
	got, err := SnapshotProtectedPrefixes(links, []netlink.Route{route(2, 10), route(4, 20)}, lan)
	if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("best LAN route must stay protected: %v, %v", got, err)
	}
	got, err = SnapshotProtectedPrefixes(links, []netlink.Route{route(4, 10), route(2, 20)}, lan)
	if err != nil || slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
		t.Fatalf("best WAN route must stay unprotected: %v, %v", got, err)
	}
	// Equal best routes that agree are still unambiguous.
	got, err = SnapshotProtectedPrefixes(links, []netlink.Route{route(2, 10), route(2, 10)}, lan)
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
	_, err = SnapshotProtectedPrefixes(links, []netlink.Route{mixed}, lan)
	if err == nil || !strings.Contains(err.Error(), "multipath") {
		t.Fatalf("mixed multipath nexthops must be rejected, got %v", err)
	}
	// A better single route makes a worse mixed multipath irrelevant in either dump order.
	better := netlink.Route{Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 5, LinkIndex: 2}
	mixed.Priority = 20
	for i, routes := range [][]netlink.Route{{better, mixed}, {mixed, better}} {
		got, err := SnapshotProtectedPrefixes(links, routes, lan)
		if err != nil || !slices.Contains(got, netip.MustParsePrefix("203.0.113.0/24")) {
			t.Fatalf("dump order %d: worse mixed route must not poison a better single route: %v, %v", i, got, err)
		}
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
	start, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || start.ScopeIfIndex != 3 || start.ScopeUnavailable != "" {
		t.Fatalf("scope address on its ingress should be ready: %+v (%v)", start, err)
	}
	addrs[3] = addrs[3][:1]
	addrs[2] = append(addrs[2], dnsAddress) // The address on a different link cannot satisfy scope.
	got, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || got.ScopeIfIndex != 0 || !strings.Contains(got.ScopeUnavailable, "192.168.7.5") {
		t.Fatalf("lost scoped IPv4 should block scoped sockets: %+v (%v)", got, err)
	}
	if !slices.Equal(got.Ingress.Interfaces, []string{"br-home", "br-work"}) || got.Ingress.Reason("br-work") != "" {
		t.Fatalf("losing only the DNS address removed ordinary ingress: %+v", got.Ingress)
	}
	addrs[3] = append(addrs[3], dnsAddress)
	uplink := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 3, Table: 4242}}
	got, err = FromSnapshot(links, uplink, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
	if err != nil || got.ScopeIfIndex != 0 || !strings.Contains(got.ProtectedInterfaces["br-work"], "4242") ||
		!slices.Equal(got.Ingress.Interfaces, []string{"br-home"}) {
		t.Fatalf("valid scoped address authorized a secondary default route: %+v (%v)", got, err)
	}
	got, err = FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, "")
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
				top, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, cfg.LAN,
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
