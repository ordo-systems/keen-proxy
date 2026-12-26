package topology

import (
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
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
		require.NoError(t, err)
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
	require.NoError(t, err)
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
		contains := slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(addr) })
		assert.Equal(t, tc.want, contains, "protection for %s; prefixes = %v", addr, got)
	}
	slices.Reverse(links)
	slices.Reverse(routes)
	reordered, err := SnapshotProtectedPrefixes(links, routes, lan)
	require.NoError(t, err)
	require.Equal(t, got, reordered, "dump reordering changed protection")
	_, err = SnapshotProtectedPrefixes(links, append(routes, netlink.Route{Type: unix.RTN_UNICAST, Table: 1090}), lan)
	assert.Error(t, err, "accepted a route snapshot with unknown default-route egress")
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
	require.Equal(t, []string{"br0", "lan78", "lan79"}, got.Interfaces, "eligible ingress (skipped: %+v)", got.Skipped)
	for name, reason := range map[string]string{
		"lan76":    "no IPv4 address",
		"veth-w":   "carries the default route",
		"br-wan":   "veth-w",
		"missing0": "missing",
		"eth3":     "configured WAN",
		"wanport":  "configured WAN",
		"br-isp":   "eth3",
	} {
		assert.Contains(t, got.Reason(name), reason, "reason for %s", name)
	}
	slices.Reverse(links)
	slices.Reverse(routes)
	again := SnapshotIngress(links, routes, addrs, lan)
	assert.Equal(t, got.Interfaces, again.Interfaces, "link dump ordering changed eligibility")
}

func TestIngressSelectionNeverFallsBackToPrimary(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 3, "lan76", 0),
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan76"}}
	got := SnapshotIngress(links, nil, nil, lan)
	require.Empty(t, got.Interfaces, "unnumbered ingress must stay empty")
	assert.Len(t, got.Skipped, 2, "expected a reason for every configured interface: %+v", got.Skipped)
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
		require.NotNil(t, got.Interfaces, "incomplete default-route evidence must install nothing, got %+v for route %v", got, route)
		require.Empty(t, got.Interfaces, "incomplete default-route evidence must install nothing, got %+v for route %v", got, route)
		require.Contains(t, got.Reason("br0"), "4242", "incomplete default-route evidence must install nothing, got %+v for route %v", got, route)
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
	require.Equal(t, []string{"br0"}, got.Interfaces, "TOS default-route uplink entered ingress (skipped: %+v)", got.Skipped)
	for _, name := range []string{"veth-w", "br-wan", "wanport"} {
		assert.Contains(t, got.Reason(name), "default", "reason for %s, want default-route evidence", name)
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
	require.Equal(t, []string{"br-home"}, got.Interfaces, "secondary default granted ingress: %+v", got)
	reason := got.Reason("br-secondary")
	assert.Contains(t, reason, "ambiguous", "secondary default reason, want ambiguity and table ID")
	assert.Contains(t, reason, "4242", "secondary default reason, want ambiguity and table ID")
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
		got, err := FromSnapshot(links, slices.Concat(ordinary, more), addrs, nil, roles, lan, scope, true, true, false, "")
		require.NoError(t, err)
		return got
	}
	read := func(t *testing.T, lan model.LAN, more ...netlink.Route) Topology {
		t.Helper()
		return readWith(t, lan, wanroles.View{}, nil, more...)
	}
	check := func(t *testing.T, got Topology, index int, want ...string) {
		t.Helper()
		require.NotNil(t, got.Ingress.Interfaces, "want ingress %v and FakeIP index %d, got %+v", want, index, got)
		if len(want) == 0 {
			require.Empty(t, got.Ingress.Interfaces, "want ingress %v and FakeIP index %d, got %+v", want, index, got)
		} else {
			require.Equal(t, want, got.Ingress.Interfaces, "want ingress %v and FakeIP index %d, got %+v", want, index, got)
		}
		require.Equal(t, index, got.PrimaryIfIndex, "want ingress %v and FakeIP index %d, got %+v", want, index, got)
	}
	ambiguous := func(t *testing.T, got Topology) {
		t.Helper()
		reason := got.Ingress.Reason("br0")
		require.Contains(t, reason, "ambiguous", "br0 needs the unresolved table 4096 explanation, not a confirmed-WAN label: %+v", got)
		require.Contains(t, reason, "4096", "br0 needs the unresolved table 4096 explanation, not a confirmed-WAN label: %+v", got)
		require.Equal(t, got.ProtectedInterfaces["br0"], reason, "br0 needs the unresolved table 4096 explanation, not a confirmed-WAN label: %+v", got)
	}
	candidate := func(t *testing.T, got Topology) string {
		t.Helper()
		fingerprint := got.LANConfirmationCandidates["br0"]
		decoded, err := hex.DecodeString(fingerprint)
		require.NoError(t, err, "want exactly one SHA-256 LAN confirmation candidate for br0, got %+v", got.LANConfirmationCandidates)
		require.Len(t, decoded, 32, "want exactly one SHA-256 LAN confirmation candidate for br0, got %+v", got.LANConfirmationCandidates)
		require.Equal(t, strings.ToLower(fingerprint), fingerprint, "want exactly one SHA-256 LAN confirmation candidate for br0, got %+v", got.LANConfirmationCandidates)
		require.Len(t, got.LANConfirmationCandidates, 1, "want exactly one SHA-256 LAN confirmation candidate for br0, got %+v", got.LANConfirmationCandidates)
		return fingerprint
	}
	single := model.LAN{Interface: "br0"}
	t.Run("legacy single br0 with FakeIP binding", func(t *testing.T) {
		control := read(t, single)
		check(t, control, 2, "br0")
		require.Empty(t, control.Ingress.LegacyInterface, "ordinary LAN was labeled as a legacy exception: %+v", control)
		got := read(t, single, reported...)
		check(t, got, 2, "br0")
		candidate(t, got)
		require.Equal(t, "br0", got.Ingress.LegacyInterface, "legacy exception removed an unrelated veto: %+v", got)
		require.NotEmpty(t, got.ProtectedInterfaces["client-port"], "legacy exception removed an unrelated veto: %+v", got)
		require.NotEmpty(t, got.ProtectedInterfaces["eth3"], "legacy exception removed an unrelated veto: %+v", got)
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, got.ProtectedPrefixes, "single-ingress DNAT destination protection changed")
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
				require.Equal(t, "br0", got.Ingress.LegacyInterface, "expected a bridge-only legacy exception: %+v", got)
				require.NotEmpty(t, got.ProtectedInterfaces["client-port"], "expected a bridge-only legacy exception: %+v", got)
				require.NotEmpty(t, got.ProtectedInterfaces["eth3"], "expected a bridge-only legacy exception: %+v", got)
				got = read(t, strict, routes...)
				check(t, got, 0)
				ambiguous(t, got)
				require.Empty(t, got.Ingress.LegacyInterface, "strict mode admitted a legacy exception: %+v", got)
				confirmed := strict
				confirmed.ConfirmedLANs = map[string]string{"br0": token}
				got = read(t, confirmed, routes...)
				if tt.terminal {
					check(t, got, 2, "br0")
					assert.Equal(t, token, candidate(t, got), "terminal default changed valid expert consent: %+v", got)
					assert.Empty(t, got.Ingress.LegacyInterface, "terminal default changed valid expert consent: %+v", got)
				} else {
					check(t, got, 0)
					assert.Empty(t, got.LANConfirmationCandidates, "additional forwarding default became confirmable: %+v", got)
					assert.Empty(t, got.Ingress.LegacyInterface, "additional forwarding default became confirmable: %+v", got)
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
			require.Empty(t, got.Ingress.LegacyInterface, "legacy cleared an independent veto: %+v", got)
			require.NotEmpty(t, got.ProtectedInterfaces["br0"], "legacy cleared an independent veto: %+v", got)
			require.Equal(t, 0, got.ScopeIfIndex, "legacy cleared an independent veto: %+v", got)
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
			require.Empty(t, top.Ingress.LegacyInterface, "explicit ingress settings enabled legacy compatibility: %+v", top)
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
		require.Equal(t, fingerprint, candidate(t, read(t, single, reported...)), "choosing another LAN changed the fingerprint")
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, got.ProtectedPrefixes, "ambiguous ingress changed connected LAN destination protection")
		multi.WAN = "eth3"
		multi.AdditionalWANs = []string{"backup-admin"}
		multi.AdditionalInterfaces = append(multi.AdditionalInterfaces, "eth4", "policy-uplink")
		check(t, read(t, multi), 2, "br0", "br2", "policy-uplink")
		got = read(t, multi, append(slices.Clone(reported), policyUplink)...)
		check(t, got, 0, "br2")
		ambiguous(t, got)
		for name, want := range map[string]string{"eth4": "configured WAN", "policy-uplink": "4097"} {
			assert.Contains(t, got.Ingress.Reason(name), want, "%s reason", name)
		}
		multi.ConfirmedLANs = map[string]string{"br0": fingerprint}
		multi.AdditionalInterfaces = append(multi.AdditionalInterfaces, "client-port")
		confirmed := read(t, multi, append(slices.Clone(reported), policyUplink)...)
		check(t, confirmed, 2, "br0", "br2")
		for _, name := range []string{"eth3", "eth4", "policy-uplink", "client-port"} {
			require.NotEmpty(t, confirmed.ProtectedInterfaces[name], "br0 confirmation leaked to %s: %+v", name, confirmed)
		}
		unchanged := links[5].Attrs().HardwareAddr
		links[5].Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 1, 7}
		changed := read(t, multi, reported...)
		links[5].Attrs().HardwareAddr = unchanged
		ambiguous(t, changed)
		require.NotEqual(t, fingerprint, candidate(t, changed), "existing confirmation survived a replaced member: %+v", changed)
		require.Contains(t, changed.Ingress.Reason("br0"), "no longer matches", "existing confirmation survived a replaced member: %+v", changed)
		newMetric := slices.Clone(reported)
		newMetric[0].Priority++
		changed = read(t, multi, newMetric...)
		ambiguous(t, changed)
		require.NotEqual(t, fingerprint, candidate(t, changed), "existing confirmation survived a changed policy default: %+v", changed)
		slices.Reverse(links)
		reordered := read(t, multi, reported[1], reported[0])
		slices.Reverse(links)
		assert.Equal(t, fingerprint, candidate(t, reordered), "dump order changed confirmation: %+v", reordered)
		assert.Equal(t, []string{"br0", "br2", "policy-uplink"}, reordered.Ingress.Interfaces, "dump order changed confirmation: %+v", reordered)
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
		got, err := FromSnapshot(links, routes, addresses, nil, roles, lan, scope, true, true, false, "")
		require.NoError(t, err)
		return got
	}
	lan := model.LAN{Interface: "br0", StrictIngress: true}
	control := topology(t, makeLinks(), []netlink.Route{direct}, lan, wanroles.View{}, nil)
	token := control.LANConfirmationCandidates["br0"]
	require.NotEmpty(t, token, "strict control must require confirmation: %+v", control)
	require.Empty(t, control.Ingress.Interfaces, "strict control must require confirmation: %+v", control)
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
			assert.Empty(t, got.Ingress.Interfaces, "LAN confirmation overrode independent evidence: %+v", got)
			assert.Equal(t, 0, got.PrimaryIfIndex)
			assert.Equal(t, 0, got.ScopeIfIndex)
			assert.Empty(t, got.LANConfirmationCandidates)
			assert.NotEmpty(t, got.ProtectedInterfaces["br0"])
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
		got, err := FromSnapshot(f.links, []netlink.Route{f.route}, f.addrs, nil, wanroles.View{}, lan, nil, true, true, false, "")
		require.NoError(t, err)
		return got
	}
	token := read(t, makeFixture()).LANConfirmationCandidates["br0"]
	require.NotEmpty(t, token, "baseline bridge was not confirmable")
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
				assert.Equal(t, token, digest, "reorder invalidated the same confirmed bridge: %+v", got)
				assert.Equal(t, []string{"br0"}, got.Ingress.Interfaces)
				assert.Equal(t, 2, got.PrimaryIfIndex)
			} else {
				assert.NotEmpty(t, digest, "stale confirmation authorized a new topology: %+v", got)
				assert.NotEqual(t, token, digest, "stale confirmation authorized a new topology: %+v", got)
				assert.Empty(t, got.Ingress.Interfaces)
				assert.Equal(t, 0, got.PrimaryIfIndex)
				assert.Contains(t, got.Ingress.Reason("br0"), "confirmation no longer matches")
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
	got, err := FromSnapshot(links, nil, addrs, nil, roles, lan, nil, false, false, false, "")
	require.NoError(t, err)
	require.Equal(t, []string{"br-home"}, got.Ingress.Interfaces, "manual altname collision and detected provider protection: %+v", got)
	for name, want := range map[string]string{
		"port-b": "ambiguous", "backup-alt": "ambiguous", "br-b": "port-b", "peer-b": "port-b",
		"role-wan": "firmware provider role", "role-master": "firmware provider role",
	} {
		assert.Equal(t, got.ProtectedInterfaces[name], got.Ingress.Reason(name), "missing protection for %s (%s): %+v", name, want, got)
		assert.Contains(t, got.ProtectedInterfaces[name], want, "missing protection for %s (%s): %+v", name, want, got)
	}
	// Keeping the same display labels cannot keep a previous authorization or
	// exclusion after the next structured role snapshot changes.
	roles.Protected = map[string]string{"br-home": "firmware provider role"}
	got, err = FromSnapshot(links, nil, addrs, nil, roles, lan, nil, false, false, false, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"role-wan", "role-master"}, got.Ingress.Interfaces, "fresh role snapshot did not replace previous evidence: %+v", got)
	assert.NotEmpty(t, got.ProtectedInterfaces["br-home"], "fresh role snapshot did not replace previous evidence: %+v", got)
	assert.Empty(t, got.ProtectedInterfaces["role-wan"], "fresh role snapshot did not replace previous evidence: %+v", got)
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
		top, err := FromSnapshot(links, routes, addrs, nil, roles, lan, nil, false, false, false, "")
		require.NoError(t, err)
		require.Equal(t, []string{"br2"}, top.Ingress.Interfaces, "firmware ingress evidence changed connected destination protection: %+v", top)
		require.Equal(t, want, top.ProtectedPrefixes, "firmware ingress evidence changed connected destination protection: %+v", top)
	}
	lan.AdditionalWANs = []string{"home-bridge"}
	top, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, false, "")
	require.NoError(t, err)
	assert.Empty(t, top.ProtectedPrefixes, "explicit WAN must still remove its connected prefix exception: %+v", top)
	assert.Equal(t, []string{"br2"}, top.Ingress.Interfaces, "explicit WAN must still remove its connected prefix exception: %+v", top)
}

func TestTopologySinglePrimaryDisappearanceAndReturn(t *testing.T) {
	lan := model.LAN{Interface: "br0"}
	for _, legacy := range []bool{false, true} {
		check := func(links []netlink.Link, addrs map[int][]netlink.Addr, wantIndex int, reason string) {
			t.Helper()
			got, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, nil, true, legacy, false, "")
			require.NoError(t, err, "legacy=%v, want primary=%d reason=%q", legacy, wantIndex, reason)
			require.Equal(t, wantIndex, got.PrimaryIfIndex, "legacy=%v, want primary=%d reason=%q, got %+v", legacy, wantIndex, reason, got)
			require.NotNil(t, got.Ingress.Interfaces, "legacy=%v, want primary=%d reason=%q, got %+v", legacy, wantIndex, reason, got)
			require.Equal(t, wantIndex != 0, slices.Contains(got.Ingress.Interfaces, "br0"), "legacy=%v, want primary=%d reason=%q, got %+v", legacy, wantIndex, reason, got)
			require.Equal(t, reason, got.Ingress.Reason("br0"), "legacy=%v, want primary=%d reason=%q, got %+v", legacy, wantIndex, reason, got)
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
		require.Equal(t, []string{"br-home"}, got.Interfaces, "an alternate default egress entered ingress: %+v", got)
		require.Len(t, got.Skipped, 5, "an alternate default egress entered ingress: %+v", got)
		for _, name := range []string{"policy-a", "policy-b", "policy-master"} {
			require.Contains(t, got.Reason(name), "4242", "missing policy route reason for %s: %+v", name, got)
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
			if errors.Is(tt.err6, unix.EIO) {
				require.ErrorIs(t, err, tt.err6, "unreadable IPv6 routes must not allow stale ingress")
				return
			}
			require.NoError(t, err)
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, false, "")
			require.NoError(t, err)
			require.Equal(t, tt.want, got.Ingress.Interfaces, "want IPv4 destination protection and ingress %v, got %+v", tt.want, got)
			require.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, got.ProtectedPrefixes, "want IPv4 destination protection and ingress %v, got %+v", tt.want, got)
			if tt.err6 == nil {
				assert.Contains(t, got.Ingress.Reason("out-port"), "6060", "missing IPv6 default route evidence: %+v", got)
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
	require.NoError(t, err)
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
			require.ErrorContains(t, err, "203.0.113.0/24", "ambiguous equal-metric routes must be rejected")
			require.ErrorContains(t, err, "equal-metric", "ambiguous equal-metric routes must be rejected")
		})
	}
	// A better unambiguous route decides the FIB even if a worse route mixes.
	got, err := SnapshotProtectedPrefixes(links, []netlink.Route{route(2, 10), route(4, 20)}, lan)
	require.NoError(t, err)
	require.Contains(t, got, netip.MustParsePrefix("203.0.113.0/24"), "best LAN route must stay protected")
	got, err = SnapshotProtectedPrefixes(links, []netlink.Route{route(4, 10), route(2, 20)}, lan)
	require.NoError(t, err)
	require.NotContains(t, got, netip.MustParsePrefix("203.0.113.0/24"), "best WAN route must stay unprotected")
	// Equal best routes that agree are still unambiguous.
	got, err = SnapshotProtectedPrefixes(links, []netlink.Route{route(2, 10), route(2, 10)}, lan)
	require.NoError(t, err)
	assert.Contains(t, got, netip.MustParsePrefix("203.0.113.0/24"), "agreeing equal-metric routes must stay protected")
}

func TestProtectedPrefixesRejectsMixedMultipathNexthops(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br0", 0),
		testLink("veth", 4, "veth-w", 0),
	}
	_, dst, err := net.ParseCIDR("203.0.113.0/24")
	require.NoError(t, err)
	mixed := netlink.Route{
		Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 10,
		MultiPath: []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 4}},
	}
	lan := model.LAN{Interface: "br0", AdditionalInterfaces: []string{"lan78"}}
	_, err = SnapshotProtectedPrefixes(links, []netlink.Route{mixed}, lan)
	require.ErrorContains(t, err, "multipath", "mixed multipath nexthops must be rejected")
	// A better single route makes a worse mixed multipath irrelevant in either dump order.
	better := netlink.Route{Dst: dst, Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Priority: 5, LinkIndex: 2}
	mixed.Priority = 20
	for i, routes := range [][]netlink.Route{{better, mixed}, {mixed, better}} {
		got, err := SnapshotProtectedPrefixes(links, routes, lan)
		require.NoError(t, err, "dump order %d: worse mixed route must not poison a better single route", i)
		require.Contains(t, got, netip.MustParsePrefix("203.0.113.0/24"), "dump order %d: worse mixed route must not poison a better single route", i)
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
	start, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, false, "")
	require.NoError(t, err)
	require.Equal(t, 3, start.ScopeIfIndex, "scope address on its ingress should be ready: %+v", start)
	require.Empty(t, start.ScopeUnavailable, "scope address on its ingress should be ready: %+v", start)
	addrs[3] = addrs[3][:1]
	addrs[2] = append(addrs[2], dnsAddress) // The address on a different link cannot satisfy scope.
	got, err := FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, false, "")
	require.NoError(t, err)
	require.Equal(t, 0, got.ScopeIfIndex, "lost scoped IPv4 should block scoped sockets: %+v", got)
	require.Contains(t, got.ScopeUnavailable, "192.168.7.5", "lost scoped IPv4 should block scoped sockets: %+v", got)
	require.Equal(t, []string{"br-home", "br-work"}, got.Ingress.Interfaces, "losing only the DNS address removed ordinary ingress: %+v", got.Ingress)
	require.Empty(t, got.Ingress.Reason("br-work"), "losing only the DNS address removed ordinary ingress: %+v", got.Ingress)
	addrs[3] = append(addrs[3], dnsAddress)
	uplink := []netlink.Route{{Type: unix.RTN_UNICAST, LinkIndex: 3, Table: 4242}}
	got, err = FromSnapshot(links, uplink, addrs, nil, wanroles.View{}, lan, scope, false, false, false, "")
	require.NoError(t, err)
	require.Equal(t, 0, got.ScopeIfIndex, "valid scoped address authorized a secondary default route: %+v", got)
	require.Contains(t, got.ProtectedInterfaces["br-work"], "4242", "valid scoped address authorized a secondary default route: %+v", got)
	require.Equal(t, []string{"br-home"}, got.Ingress.Interfaces, "valid scoped address authorized a secondary default route: %+v", got)
	got, err = FromSnapshot(links, nil, addrs, nil, wanroles.View{}, lan, scope, false, false, false, "")
	require.NoError(t, err)
	assert.Equal(t, 3, got.ScopeIfIndex, "scope did not recover when the conflicting route left: %+v", got)
	assert.Equal(t, []string{"br-home", "br-work"}, got.Ingress.Interfaces, "scope did not recover when the conflicting route left: %+v", got)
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
					cfg.OpenWrtScope, false, false, false, scopedDirectCarrier(cfg))
				require.NoError(t, err)
				require.Equal(t, []string{"br-work"}, top.Ingress.Interfaces, "scope carrier changed ordinary ingress: %+v", top)
				return top
			}
			checkReady := func() {
				t.Helper()
				top := snapshot()
				require.False(t, top.ScopeCarrierConflict, "legitimate VPN default was treated as a manual-WAN conflict: %+v", top)
				require.Equal(t, 2, top.ScopeIfIndex, "legitimate VPN default was treated as a manual-WAN conflict: %+v", top)
				require.Empty(t, top.ScopeUnavailable, "legitimate VPN default was treated as a manual-WAN conflict: %+v", top)
				require.NotEmpty(t, top.ProtectedInterfaces["wg-vpn"], "legitimate VPN default was treated as a manual-WAN conflict: %+v", top)
			}
			checkReady()
			from.Attrs().AltNames = nil
			to.Attrs().AltNames = []string{alt}
			top := snapshot()
			require.True(t, top.ScopeCarrierConflict, "refresh accepted scope carrier on the same link as a manual WAN: %+v", top)
			require.Equal(t, 0, top.ScopeIfIndex, "refresh accepted scope carrier on the same link as a manual WAN: %+v", top)
			require.Contains(t, top.ScopeUnavailable, tt.carrier, "refresh accepted scope carrier on the same link as a manual WAN: %+v", top)
			require.Contains(t, top.ScopeUnavailable, to.Attrs().Name, "refresh accepted scope carrier on the same link as a manual WAN: %+v", top)
			require.Contains(t, top.ScopeUnavailable, "WAN", "refresh accepted scope carrier on the same link as a manual WAN: %+v", top)
			to.Attrs().AltNames = nil
			from.Attrs().AltNames = []string{alt}
			checkReady()
		})
	}
}

func TestTopologyBridgeIdentityRejectsNestedMembership(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: 700, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
	}
	for _, tt := range []struct {
		name        string
		portMaster  int
		wantAllowed bool
	}{
		{name: "both members directly on the bridge", portMaster: 2, wantAllowed: true},
		{name: "ethernet port below the bond member", portMaster: 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bridge := testLink("bridge", 2, "br-home", 0)
			bond := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{Name: "lan-bond", Index: 3, MasterIndex: 2}}
			port := testLink("device", 4, "lan-port", tt.portMaster)
			links := []netlink.Link{port, bridge, bond}
			for _, link := range links {
				a := link.Attrs()
				a.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, byte(a.Index)}
			}
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, false, "")
			require.NoError(t, err)
			if tt.wantAllowed {
				assert.NotEmpty(t, got.LANConfirmationCandidates["br-home"], "known flat membership should allow a candidate: %+v", got)
				assert.Equal(t, "br-home", got.Ingress.LegacyInterface, "known flat membership should allow the legacy bridge exception: %+v", got)
				assert.Equal(t, 2, got.PrimaryIfIndex)
				assert.Equal(t, []string{"br-home"}, got.Ingress.Interfaces)
				return
			}
			const reason = "ambiguous default route in table 700"
			assert.Empty(t, got.LANConfirmationCandidates, "nested membership should keep the bridge veto without a confirmation candidate: %+v", got)
			assert.Empty(t, got.Ingress.LegacyInterface)
			assert.Equal(t, 0, got.PrimaryIfIndex)
			assert.Empty(t, got.Ingress.Interfaces)
			assert.Equal(t, reason, got.Ingress.Reason("br-home"))
		})
	}
}

func TestConfirmationLinkIdentityHardwareAddresses(t *testing.T) {
	const index = 7
	addrs := map[int][]netlink.Addr{index: {testIPv4("192.0.2.7/24")}}
	wantIdentity := LinkIdentity{
		Name: "fixture-port", Type: "device", MAC: "02:00:00:00:00:07",
		Index: index, Addresses: []string{"192.0.2.7/24@0"},
	}
	for _, tt := range []struct {
		name string
		mac  net.HardwareAddr
		want LinkIdentity
	}{
		{"missing hardware address", nil, LinkIdentity{}},
		{"zero hardware placeholder", net.HardwareAddr{0, 0, 0, 0, 0, 0}, LinkIdentity{}},
		{"group hardware address", net.HardwareAddr{3, 0, 0, 0, 0, 7}, LinkIdentity{}},
		{"local unicast hardware address", net.HardwareAddr{2, 0, 0, 0, 0, 7}, wantIdentity},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := testLink("device", index, "fixture-port", 0)
			link.Attrs().HardwareAddr = tt.mac
			got, numbered := ConfirmationLinkIdentity(link, addrs, nil)
			wantNumbered := tt.want.Index != 0
			assert.Equal(t, wantNumbered, numbered, "numbered")
			assert.Equal(t, tt.want, got, "identity")
		})
	}
}

func TestTopologyIngressProtectionReasonPrecedence(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0),
		testLink("device", 3, "wan-manual", 0),
		testLink("device", 4, "wan-firmware", 0),
		testLink("device", 5, "wan-route", 0),
	}
	lan := model.LAN{
		Interface: "br-home", WAN: "wan-manual",
		AdditionalInterfaces: []string{"wan-manual", "wan-firmware", "wan-route"},
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
		4: {testIPv4("198.51.100.2/24")}, 5: {testIPv4("198.51.100.3/24")},
	}
	routes := []netlink.Route{
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 3},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 4},
		{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, LinkIndex: 5},
	}
	roles := wanroles.View{Protected: map[string]string{
		"wan-manual": "additional firmware evidence", "wan-firmware": "firmware provider role",
	}}
	want := map[string]string{
		"wan-manual":   "configured WAN interface",
		"wan-firmware": "firmware provider role",
		"wan-route":    "carries the default route",
	}
	check := func(t *testing.T, links []netlink.Link, routes []netlink.Route, wantReasons map[string]string, wantIngress []string) {
		t.Helper()
		got, err := FromSnapshot(links, routes, addrs, nil, roles, lan, nil, false, false, false, "")
		require.NoError(t, err)
		require.Equal(t, wantReasons, got.ProtectedInterfaces, "got %+v", got)
		if len(wantIngress) == 0 {
			require.Empty(t, got.Ingress.Interfaces, "got %+v", got)
		} else {
			require.Equal(t, wantIngress, got.Ingress.Interfaces, "got %+v", got)
		}
		for name, reason := range wantReasons {
			assert.Equal(t, reason, got.Ingress.Reason(name), "ingress reason for %s", name)
		}
	}
	t.Run("complete snapshot", func(t *testing.T) {
		check(t, links, routes, want, []string{"br-home"})
	})
	unseen := netlink.Route{Type: unix.RTN_UNICAST, Table: 701, LinkIndex: 99}
	incompleteRoutes := append(slices.Clone(routes), unseen)
	const fallback = "default route egress is missing from link snapshot (table 701)"
	incomplete := maps.Clone(want)
	incomplete["br-home"] = fallback
	t.Run("egress missing from link snapshot", func(t *testing.T) {
		check(t, links, incompleteRoutes, incomplete, nil)
	})
	t.Run("incomplete IPv6 dump with unseen egress", func(t *testing.T) {
		routes := append(slices.Clone(incompleteRoutes), netlink.Route{Family: netlink.FAMILY_V6, Type: unix.RTN_UNICAST, Table: 702})
		reasons := maps.Clone(incomplete)
		reasons["br-home"] = "incomplete default route egress in table 702"
		check(t, links, routes, reasons, nil)
	})
	t.Run("repeated link name", func(t *testing.T) {
		repeated := append(slices.Clone(links), testLink("device", 6, "wan-route", 0))
		check(t, repeated, routes, want, []string{"br-home"})
		repeatedReasons := maps.Clone(incomplete)
		repeatedReasons["wan-route"] = fallback
		check(t, repeated, incompleteRoutes, repeatedReasons, nil)
	})
}

func TestIngressSelectionRetainsOrderedDecisions(t *testing.T) {
	addrUnavailable := errors.New("synthetic address read failure")
	check := func(t *testing.T, got IngressSelection, interfaces []string, skipped []IngressSkip) {
		t.Helper()
		require.NotNil(t, got.Interfaces, "ingress = %+v", got)
		if len(interfaces) == 0 {
			require.Empty(t, got.Interfaces, "ingress = %+v", got)
		} else {
			require.Equal(t, interfaces, got.Interfaces, "ingress = %+v", got)
		}
		if len(skipped) == 0 {
			require.Empty(t, got.Skipped, "ingress = %+v", got)
		} else {
			require.Equal(t, skipped, got.Skipped, "ingress = %+v", got)
		}
	}

	t.Run("configured order and first skip reason", func(t *testing.T) {
		links := []netlink.Link{
			testLink("bridge", 5, "br-work", 0), testLink("device", 3, "provider", 0),
			testLink("bridge", 4, "br-read", 0), testLink("bridge", 2, "br-home", 0),
		}
		lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"provider", "br-read", "missing", "br-work"}}
		addrs := map[int][]netlink.Addr{
			2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
			4: {testIPv4("203.0.113.1/24")}, 5: {testIPv4("192.0.2.2/24")},
		}
		addrErr := map[int]error{3: addrUnavailable, 4: addrUnavailable}
		protected := map[string]string{"provider": "configured WAN interface"}
		got := SelectIngress(links, addrs, addrErr, lan, protected, false)
		check(t, got, []string{"br-home", "br-work"}, []IngressSkip{
			{Interface: "provider", Reason: "configured WAN interface"},
			{Interface: "br-read", Reason: "IPv4 address unavailable: synthetic address read failure"},
			{Interface: "missing", Reason: "interface is missing"},
		})
		got.Interfaces[1] = "changed"
		assert.Equal(t, []string{"provider", "br-read", "missing", "br-work"}, []string(lan.AdditionalInterfaces), "selection aliases LAN configuration")
	})

	t.Run("first rejection wins even with legacy loopback enabled", func(t *testing.T) {
		loop := testLink("device", 7, "loop-other", 0)
		loop.Attrs().Flags = net.FlagLoopback
		links := []netlink.Link{loop, testLink("bridge", 8, "read-failed", 0)}
		lan := model.LAN{Interface: "missing-protected", AdditionalInterfaces: []string{"read-failed", "loop-other"}}
		addrs := map[int][]netlink.Addr{7: {testIPv4("127.0.0.1/8")}}
		protected := map[string]string{"missing-protected": "provider veto"}
		check(t, SelectIngress(links, addrs, map[int]error{8: addrUnavailable}, lan, protected, true), nil, []IngressSkip{
			{Interface: "missing-protected", Reason: "provider veto"},
			{Interface: "read-failed", Reason: "IPv4 address unavailable: synthetic address read failure"},
			{Interface: "loop-other", Reason: "loopback interface"},
		})
	})

	t.Run("legacy loopback and address read order", func(t *testing.T) {
		loop := testLink("device", 1, "lo", 0)
		loop.Attrs().Flags = net.FlagLoopback
		links := []netlink.Link{loop}
		lan := model.LAN{Interface: "lo"}
		addrs := map[int][]netlink.Addr{1: {testIPv4("127.0.0.1/8")}}
		addrErr := map[int]error{1: addrUnavailable}
		check(t, SelectIngress(links, addrs, addrErr, lan, nil, false), nil,
			[]IngressSkip{{Interface: "lo", Reason: "loopback interface"}})
		check(t, SelectIngress(links, addrs, addrErr, lan, nil, true), nil,
			[]IngressSkip{{Interface: "lo", Reason: "IPv4 address unavailable: synthetic address read failure"}})
		check(t, SelectIngress(links, addrs, nil, lan, nil, true), []string{"lo"}, nil)
	})

	t.Run("unusable addresses do not hide usable IPv4", func(t *testing.T) {
		links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0)}
		lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
		unusable := []netlink.Addr{
			{}, {IPNet: &net.IPNet{IP: net.IP{1, 2, 3}}},
			testIPv4("2001:db8::1/64"), testIPv4("0.0.0.0/32"), testIPv4("224.0.0.1/32"),
		}
		addrs := map[int][]netlink.Addr{
			2: unusable,
			3: append(slices.Clone(unusable), testIPv4("198.51.100.1/24")),
		}
		check(t, SelectIngress(links, addrs, nil, lan, nil, false), []string{"br-work"},
			[]IngressSkip{{Interface: "br-home", Reason: "no IPv4 address"}})
	})

	t.Run("last attributes win for repeated name", func(t *testing.T) {
		loop := testLink("device", 7, "br-home", 0)
		loop.Attrs().Flags = net.FlagLoopback
		numbered := testLink("bridge", 8, "br-home", 0)
		addrs := map[int][]netlink.Addr{8: {testIPv4("192.0.2.1/24")}}
		lan := model.LAN{Interface: "br-home"}
		check(t, SelectIngress([]netlink.Link{loop, numbered}, addrs, nil, lan, nil, false), []string{"br-home"}, nil)
		check(t, SelectIngress([]netlink.Link{numbered, loop}, addrs, nil, lan, nil, false), nil,
			[]IngressSkip{{Interface: "br-home", Reason: "loopback interface"}})
	})
}

func TestFromSnapshotExcludesLoopbackOnlyForTProxy(t *testing.T) {
	loop := testLink("device", 1, "lo", 0)
	loop.Attrs().Flags = net.FlagLoopback
	addrs := map[int][]netlink.Addr{1: {testIPv4("127.0.0.1/8")}}
	read := func(tproxy bool) IngressSelection {
		t.Helper()
		got, err := FromSnapshot([]netlink.Link{loop}, nil, addrs, nil, wanroles.View{}, model.LAN{Interface: "lo"}, nil, false, true, tproxy, "")
		require.NoError(t, err)
		return got.Ingress
	}
	redirect := read(false)
	require.Equal(t, []string{"lo"}, redirect.Interfaces, "legacy single-ingress redirect")
	require.Empty(t, redirect.Skipped)
	tproxy := read(true)
	// A nil list would make the daemon fall back to every configured interface.
	require.NotNil(t, tproxy.Interfaces)
	require.Empty(t, tproxy.Interfaces)
	require.Equal(t, []IngressSkip{{Interface: "lo", Reason: "loopback interface"}}, tproxy.Skipped)
}

func TestLANConfirmationCountsTableAndLinkDefaultsSeparately(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, testLink("device", 3, "uplink", 0)}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	lan := model.LAN{Interface: "br-home", StrictIngress: true}

	for _, tt := range []struct {
		name        string
		other       netlink.Route
		confirmable bool
	}{
		{
			name:        "IPv6 default in the same table on another link",
			other:       netlink.Route{Family: netlink.FAMILY_V6, Table: 700, LinkIndex: 3, Gw: net.ParseIP("2001:db8::1")},
			confirmable: true,
		},
		{
			name:  "IPv4 default in the same table on another link",
			other: netlink.Route{Family: netlink.FAMILY_V4, Table: 700, LinkIndex: 3, Gw: net.IPv4(198, 51, 100, 1)},
		},
		{
			name:  "IPv6 default in another table on the bridge",
			other: netlink.Route{Family: netlink.FAMILY_V6, Table: 711, LinkIndex: 2, Gw: net.ParseIP("2001:db8::1")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.other.Type = unix.RTN_UNICAST
			routes := []netlink.Route{
				{Family: netlink.FAMILY_V4, Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
				tt.other,
			}
			got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, false, false, false, "")
			require.NoError(t, err)
			require.Empty(t, got.Ingress.Interfaces, "the bridge must retain its route veto before confirmation: %+v", got)
			require.Contains(t, got.Ingress.Reason("br-home"), "700", "the bridge must retain its route veto before confirmation: %+v", got)
			candidates := got.LANConfirmationCandidates
			if tt.confirmable {
				assert.Len(t, candidates, 1, "confirmable=%v, got candidates %v", tt.confirmable, candidates)
				assert.NotEmpty(t, candidates["br-home"], "confirmable=%v, got candidates %v", tt.confirmable, candidates)
			} else {
				assert.Empty(t, candidates, "confirmable=%v, got candidates %v", tt.confirmable, candidates)
			}
		})
	}
}

func TestProtectedPrefixesExplicitOrNonUplinkWiredBridge(t *testing.T) {
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-peer", 0),
		testLink("bridge", 4, "br-wired", 0), testLink("veth", 5, "wired-port", 4),
	}
	for _, tt := range []struct {
		name       string
		hasDefault bool
		configured bool
		wantWired  bool
	}{
		{name: "unconfigured wired bridge without default", wantWired: true},
		{name: "unconfigured wired bridge with its own default", hasDefault: true},
		{name: "configured wired bridge with its own default", hasDefault: true, configured: true, wantWired: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-peer"}}
			if tt.configured {
				lan.AdditionalInterfaces = append(lan.AdditionalInterfaces, "br-wired")
			}
			routes := []netlink.Route{
				{Dst: testIPv4("192.0.2.0/24").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
				{Dst: testIPv4("198.51.100.0/24").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Scope: netlink.SCOPE_LINK},
			}
			if tt.hasDefault {
				routes = append(routes, netlink.Route{
					Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Gw: net.IPv4(198, 51, 100, 1),
				})
			}
			want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			if tt.wantWired {
				want = append(want, netip.MustParsePrefix("198.51.100.0/24"))
			}
			got, err := SnapshotProtectedPrefixes(links, routes, lan)
			require.NoError(t, err)
			assert.Equal(t, want, got, "protected prefixes")
		})
	}
}

func TestTopologySnapshotReturnsPrefixError(t *testing.T) {
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
	links := []netlink.Link{
		testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0),
		testLink("device", 4, "uplink", 0),
	}
	addrs := map[int][]netlink.Addr{
		2: {testIPv4("192.0.2.1/24")}, 3: {testIPv4("198.51.100.1/24")},
	}
	dst := testIPv4("192.0.2.0/24").IPNet
	routes := []netlink.Route{
		{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Priority: 10},
		{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 4, Priority: 10},
	}

	got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, false, false, "")
	require.ErrorContains(t, err, "192.0.2.0/24", "want the conflicting prefix error")
	require.ErrorContains(t, err, "equal-metric", "want the conflicting prefix error")
	assert.Equal(t, Topology{}, got, "prefix failure published partial topology")
}

func TestTopologyLegacyRequiresKnownBridgeIdentity(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	bridge := testLink("bridge", 2, "br-home", 0)
	port := testLink("veth", 3, "home-port", 2)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, port}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	routes := []netlink.Route{
		{Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK},
	}
	read := func() Topology {
		t.Helper()
		got, err := FromSnapshot(links, routes, addrs, nil, wanroles.View{}, lan, nil, true, true, false, "")
		require.NoError(t, err)
		return got
	}

	got := read()
	require.Empty(t, got.Ingress.Interfaces, "bridge with an unidentified member lost its route veto: %+v", got)
	require.Empty(t, got.Ingress.LegacyInterface, "bridge with an unidentified member lost its route veto: %+v", got)
	require.Equal(t, 0, got.PrimaryIfIndex, "bridge with an unidentified member lost its route veto: %+v", got)
	require.Contains(t, got.Ingress.Reason("br-home"), "700", "bridge with an unidentified member lost its route veto: %+v", got)

	port.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 3}
	got = read()
	assert.Equal(t, []string{"br-home"}, got.Ingress.Interfaces, "known bridge should receive the bridge-only legacy exception: %+v", got)
	assert.Equal(t, "br-home", got.Ingress.LegacyInterface)
	assert.Equal(t, 2, got.PrimaryIfIndex)
	assert.NotEmpty(t, got.ProtectedInterfaces["home-port"])
}

func TestProtectedPrefixesRestoresMoreSpecificLAN(t *testing.T) {
	lan := model.LAN{Interface: "br-home"}
	links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("device", 3, "uplink", 0)}
	routes := []netlink.Route{
		{Dst: testIPv4("192.0.2.192/26").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2},
		{Dst: testIPv4("192.0.2.0/24").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2},
		{Dst: testIPv4("192.0.2.128/25").IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 3},
	}
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.192/26")}
	got, err := SnapshotProtectedPrefixes(links, routes, lan)
	require.NoError(t, err)
	assert.Equal(t, want, got, "protected prefixes")
}

func TestProtectedPrefixesRequiresDirectLANForSingleAndMultipath(t *testing.T) {
	links := []netlink.Link{testLink("bridge", 2, "br-home", 0), testLink("bridge", 3, "br-work", 0)}
	lan := model.LAN{Interface: "br-home", AdditionalInterfaces: []string{"br-work"}}
	const dst = "203.0.113.0/24"
	for _, shape := range []struct {
		name      string
		multipath bool
	}{{"single", false}, {"agreeing multipath", true}} {
		for _, tt := range []struct {
			name  string
			gw    net.IP
			via   netlink.Destination
			encap netlink.Encap
			want  []netip.Prefix
		}{
			{name: "connected", want: []netip.Prefix{netip.MustParsePrefix(dst)}},
			{name: "gateway", gw: net.IPv4(192, 0, 2, 1)},
			{name: "via another family", via: &netlink.Via{AddrFamily: netlink.FAMILY_V6, Addr: net.ParseIP("2001:db8::1")}},
			{name: "encapsulation", encap: &netlink.MPLSEncap{Labels: []int{100}}},
		} {
			t.Run(shape.name+"/"+tt.name, func(t *testing.T) {
				route := netlink.Route{Dst: testIPv4(dst).IPNet, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST}
				if shape.multipath {
					route.MultiPath = []*netlink.NexthopInfo{
						{LinkIndex: 2, Gw: tt.gw, Via: tt.via, Encap: tt.encap},
						{LinkIndex: 3, Gw: tt.gw, Via: tt.via, Encap: tt.encap},
					}
				} else {
					route.LinkIndex = 2
					route.Gw, route.Via, route.Encap = tt.gw, tt.via, tt.encap
				}
				got, err := SnapshotProtectedPrefixes(links, []netlink.Route{route}, lan)
				require.NoError(t, err)
				if len(tt.want) == 0 {
					assert.Empty(t, got, "protected prefixes")
				} else {
					assert.Equal(t, tt.want, got, "protected prefixes")
				}
			})
		}
	}
}
