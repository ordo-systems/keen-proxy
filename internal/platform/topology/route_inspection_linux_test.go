//go:build linux

package topology

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/wanroles"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type stubRouteOps struct {
	rules       [][]byte
	routes      []netlink.Route
	links       map[int]netlink.Link
	ruleDumpErr error
	routeErr    error
	linkErr     error
}

func (s *stubRouteOps) DumpIPv4Rules(visit func([]byte) bool) error {
	for _, raw := range s.rules {
		if !visit(raw) {
			break
		}
	}
	return s.ruleDumpErr
}

func (s *stubRouteOps) RouteListFiltered(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if s.routeErr != nil {
		return nil, s.routeErr
	}
	var out []netlink.Route
	for _, rt := range s.routes {
		if filter == nil || filter.Table == 0 || rt.Table == filter.Table {
			out = append(out, rt)
		}
	}
	return out, nil
}

func (s *stubRouteOps) LinkByIndex(index int) (netlink.Link, error) {
	if s.linkErr != nil {
		return nil, s.linkErr
	}
	link, ok := s.links[index]
	if !ok {
		return nil, errors.New("link not found")
	}
	return link, nil
}

func testPolicyRuleMessage(action uint8, table, mark, mask, priority uint32, extra ...*nl.RtAttr) []byte {
	hdr := nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Type: action}}
	if table < 256 {
		hdr.Table = uint8(table)
	}
	data := hdr.Serialize()
	for _, attr := range []*nl.RtAttr{
		nl.NewRtAttr(unix.FRA_TABLE, nl.Uint32Attr(table)),
		nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(priority)),
		nl.NewRtAttr(unix.FRA_FWMARK, nl.Uint32Attr(mark)),
		nl.NewRtAttr(unix.FRA_FWMASK, nl.Uint32Attr(mask)),
	} {
		data = append(data, attr.Serialize()...)
	}
	for _, attr := range extra {
		data = append(data, attr.Serialize()...)
	}
	return data
}

func TestRouteInspectionProjectsRetiringRoute(t *testing.T) {
	owned := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 1}
	extra := owned
	extra.Priority = 10
	other := owned
	other.Table = 102
	ops := &stubRouteOps{routes: []netlink.Route{extra, owned, other}}
	view := RouteInspection{Ops: ops, RetireRoute: &owned}

	got, err := view.Routes(101)
	require.NoError(t, err)
	require.Equal(t, []netlink.Route{extra}, got, "Routes(101)")
	found, occupied, err := view.LocalDefault(&owned)
	require.NoError(t, err)
	assert.False(t, found, "LocalDefault after retirement")
	assert.False(t, occupied, "LocalDefault after retirement")
}

func TestRouteInspectionMatchesAndRejectsPolicyRules(t *testing.T) {
	const mark, table, priority = 0x400, 101, 10100
	mask := uint32(mark)
	want := &netlink.Rule{
		Family:   unix.AF_INET,
		Type:     unix.FR_ACT_TO_TBL,
		Mark:     mark,
		Mask:     &mask,
		Table:    table,
		Priority: priority,
	}
	exact := testPolicyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mask, priority)
	shadow := testPolicyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mask, priority-1)

	view := RouteInspection{Ops: &stubRouteOps{rules: [][]byte{exact}}}
	found, err := view.ExistingPolicyRule(want)
	require.NoError(t, err)
	require.True(t, found, "ExistingPolicyRule(exact)")

	view = RouteInspection{Ops: &stubRouteOps{rules: [][]byte{exact}}, RetireRule: want}
	found, err = view.ExistingPolicyRule(want)
	require.NoError(t, err)
	require.False(t, found, "ExistingPolicyRule(retired)")
	require.Nil(t, view.RetireRule, "ExistingPolicyRule(retired)")

	view = RouteInspection{Ops: &stubRouteOps{rules: [][]byte{shadow, exact}}}
	found, err = view.ExistingPolicyRule(want)
	require.Error(t, err, "ExistingPolicyRule(shadowed) want shadow error")
	require.False(t, found, "ExistingPolicyRule(shadowed)")

	matched, err := view.MatchingPolicyRule(exact[:unix.SizeofRtMsg-1], want)
	require.ErrorIs(t, err, ErrInvalidPolicyRule, "MatchingPolicyRule(short)")
	assert.False(t, matched, "MatchingPolicyRule(short)")
}

func TestFindLocalDefaultMatchesCompatibleSlot(t *testing.T) {
	want := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 1}
	conflict := netlink.Route{
		Table: 101, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_UNIVERSE,
		LinkIndex: 2, Gw: net.IPv4(192, 0, 2, 1),
	}
	idx, occupied := FindLocalDefault([]netlink.Route{conflict}, &want)
	assert.Equal(t, -1, idx, "FindLocalDefault(conflict)")
	assert.True(t, occupied, "FindLocalDefault(conflict)")

	idx, occupied = FindLocalDefault([]netlink.Route{conflict, want}, &want)
	assert.Equal(t, 1, idx, "FindLocalDefault(match)")
	assert.True(t, occupied, "FindLocalDefault(match)")
}

func TestRouteDefaultClassification(t *testing.T) {
	v4Default := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	v6Default := &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
	v4Specific := &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
	for _, tt := range []struct {
		name                string
		route               netlink.Route
		isDefault, ipv4Only bool
	}{
		{"explicit_ipv4_default", netlink.Route{Dst: v4Default}, true, true},
		{"explicit_ipv6_default_without_family", netlink.Route{Dst: v6Default}, true, false},
		{"implicit_ipv6_default", netlink.Route{Family: netlink.FAMILY_V6}, true, false},
		{"specific_ipv4_destination", netlink.Route{Dst: v4Specific}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.isDefault, IsDefaultRoute(tt.route), "default route")
			assert.Equal(t, tt.ipv4Only, IsIPv4Default(tt.route), "IPv4 default route")
		})
	}
}

func TestReadTopologyRoutesCollectsOrderedSnapshot(t *testing.T) {
	local := netlink.Route{Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL, LinkIndex: 2, Dst: testIPv4("192.0.2.1/32").IPNet}
	main := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2, Dst: testIPv4("192.0.2.0/24").IPNet}
	policySpecific := netlink.Route{Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 3, Dst: testIPv4("198.51.100.0/24").IPNet}
	policyDefault := netlink.Route{Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 3}
	terminal := netlink.Route{Table: 700, Type: unix.RTN_UNREACHABLE, Priority: 1000}
	ipv6Specific := netlink.Route{
		Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, LinkIndex: 2,
		Dst: &net.IPNet{IP: net.ParseIP("2001:db8::"), Mask: net.CIDRMask(64, 128)},
	}
	ipv6Default := netlink.Route{
		Table: 701, Type: unix.RTN_UNICAST, LinkIndex: 4,
		Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
	markedIPv6 := ipv6Default
	markedIPv6.Family = netlink.FAMILY_V6
	dumps := map[int][]netlink.Route{
		netlink.FAMILY_V4: {main, policySpecific, local, policyDefault, terminal},
		netlink.FAMILY_V6: {ipv6Specific, ipv6Default},
	}

	for _, tt := range []struct {
		name          string
		singleIngress bool
		want          []netlink.Route
	}{
		{"single ingress", true, []netlink.Route{local, policyDefault, terminal, markedIPv6}},
		{"multiple ingress", false, []netlink.Route{main, local, policyDefault, terminal, markedIPv6}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var families []int
			list := func(family int, filter *netlink.Route, mask uint64, emit func(netlink.Route) bool) error {
				families = append(families, family)
				require.NotNil(t, filter, "want an all-table dump request, got filter %v mask %d", filter, mask)
				require.Equal(t, unix.RT_TABLE_UNSPEC, filter.Table, "want an all-table dump request, got filter %v mask %d", filter, mask)
				require.Equal(t, netlink.RT_FILTER_TABLE, mask, "want an all-table dump request, got filter %v mask %d", filter, mask)
				for _, route := range dumps[family] {
					if !emit(route) {
						break
					}
				}
				return nil
			}
			got, err := ReadTopologyRoutes(list, tt.singleIngress)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got, "route snapshot")
			assert.Equal(t, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}, families, "dump family order")
		})
	}

	t.Run("IPv4 failure discards partial dump", func(t *testing.T) {
		wantErr := errors.New("synthetic IPv4 dump failure")
		var families []int
		list := func(family int, _ *netlink.Route, _ uint64, emit func(netlink.Route) bool) error {
			families = append(families, family)
			emit(local)
			return wantErr
		}
		got, err := ReadTopologyRoutes(list, false)
		assert.Nil(t, got, "want no partial snapshot")
		assert.Same(t, wantErr, err, "want original IPv4 error")
		assert.Equal(t, []int{netlink.FAMILY_V4}, families, "want no IPv6 query")
	})

	t.Run("IPv6 failure discards partial dump", func(t *testing.T) {
		var families []int
		list := func(family int, _ *netlink.Route, _ uint64, emit func(netlink.Route) bool) error {
			families = append(families, family)
			if family == netlink.FAMILY_V4 {
				emit(local)
				return nil
			}
			emit(ipv6Default)
			return unix.EIO
		}
		got, err := ReadTopologyRoutes(list, false)
		assert.Nil(t, got, "want no partial snapshot")
		require.ErrorIs(t, err, unix.EIO, "want wrapped IPv6 error")
		assert.ErrorContains(t, err, "read IPv6 default routes")
		assert.Equal(t, []int{netlink.FAMILY_V4, netlink.FAMILY_V6}, families)
	})
}

func TestTopologyDirectCustomDefaultTableAndTOS(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge}
	lan := model.LAN{Interface: "br-home"}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}

	for _, tt := range []struct {
		name        string
		table, tos  int
		wantAllowed bool
	}{
		{name: "last custom table below reserved", table: unix.RT_TABLE_COMPAT - 1, wantAllowed: true},
		{name: "first reserved table", table: unix.RT_TABLE_COMPAT},
		{name: "first custom table above reserved", table: unix.RT_TABLE_LOCAL + 1, wantAllowed: true},
		{name: "selective default in custom table", table: unix.RT_TABLE_LOCAL + 1, tos: 16},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := netlink.Route{
				Family: netlink.FAMILY_V4, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK,
				LinkIndex: 2, Table: tt.table, Tos: tt.tos,
			}
			got, err := FromSnapshot(links, []netlink.Route{route}, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			require.NoError(t, err)
			if tt.wantAllowed {
				assert.NotEmpty(t, got.LANConfirmationCandidates["br-home"], "direct custom default should allow the bridge-only legacy exception: %+v", got)
				assert.Equal(t, "br-home", got.Ingress.LegacyInterface)
				assert.Equal(t, 2, got.PrimaryIfIndex)
				assert.Equal(t, []string{"br-home"}, got.Ingress.Interfaces)
				assert.Empty(t, got.ProtectedInterfaces["br-home"])
				return
			}
			wantReason := fmt.Sprintf("ambiguous default route in table %d", tt.table)
			assert.Empty(t, got.LANConfirmationCandidates, "reserved or selective default should keep the route veto: %+v", got)
			assert.Empty(t, got.Ingress.LegacyInterface)
			assert.Equal(t, 0, got.PrimaryIfIndex)
			assert.Empty(t, got.Ingress.Interfaces)
			assert.Equal(t, wantReason, got.ProtectedInterfaces["br-home"])
			assert.Equal(t, wantReason, got.Ingress.Reason("br-home"))
		})
	}
}

func TestTopologyLegacyCountsUnrelatedMultipathByTableAndFamily(t *testing.T) {
	bridge := testLink("bridge", 2, "br-home", 0)
	bridge.Attrs().HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	links := []netlink.Link{bridge, testLink("device", 3, "wan-a", 0), testLink("device", 4, "wan-b", 0)}
	addrs := map[int][]netlink.Addr{2: {testIPv4("192.0.2.1/24")}}
	lan := model.LAN{Interface: "br-home"}
	direct := netlink.Route{
		Family: netlink.FAMILY_V4, Table: 700, Type: unix.RTN_UNICAST, LinkIndex: 2, Scope: netlink.SCOPE_LINK,
	}

	for _, tt := range []struct {
		name          string
		family        int
		table         int
		wantLegacy    bool
		wantCandidate bool
	}{
		{"same IPv4 table", netlink.FAMILY_V4, 700, false, false},
		{"another IPv4 table", netlink.FAMILY_V4, 711, true, true},
		{"same table number for IPv6", netlink.FAMILY_V6, 700, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			other := netlink.Route{
				Family: tt.family, Table: tt.table, Type: unix.RTN_UNICAST,
				MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}, {LinkIndex: 4}},
			}
			got, err := FromSnapshot(links, []netlink.Route{direct, other}, addrs, nil, wanroles.View{}, lan, nil, true, true, "")
			require.NoError(t, err)
			hasCandidate := got.LANConfirmationCandidates["br-home"] != ""
			assert.Equal(t, tt.wantCandidate, hasCandidate, "expert candidate present; got %v", got.LANConfirmationCandidates)
			if tt.wantLegacy {
				require.Equal(t, "br-home", got.Ingress.LegacyInterface, "unrelated multipath should leave the legacy bridge eligible: %+v", got)
				require.Equal(t, 2, got.PrimaryIfIndex, "unrelated multipath should leave the legacy bridge eligible: %+v", got)
				require.Equal(t, []string{"br-home"}, got.Ingress.Interfaces, "unrelated multipath should leave the legacy bridge eligible: %+v", got)
			} else {
				require.Empty(t, got.Ingress.LegacyInterface, "competing default in the same family/table should retain the bridge veto: %+v", got)
				require.Equal(t, 0, got.PrimaryIfIndex, "competing default in the same family/table should retain the bridge veto: %+v", got)
				require.Empty(t, got.Ingress.Interfaces, "competing default in the same family/table should retain the bridge veto: %+v", got)
				require.Contains(t, got.Ingress.Reason("br-home"), "700", "competing default in the same family/table should retain the bridge veto: %+v", got)
			}
			for _, name := range []string{"wan-a", "wan-b"} {
				assert.NotEmpty(t, got.ProtectedInterfaces[name], "missing route protection for %s: %+v", name, got)
			}
		})
	}
}
