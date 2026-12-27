//go:build linux

package netfilter

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type routingFixture struct {
	rules                   [][]byte
	ruleDumpErr             error
	routes                  []netlink.Route
	routeListErr            error
	links                   map[int]netlink.Link
	addRouteErr, addRuleErr error
	delRouteErr, delRuleErr error
	calls                   []string
}

func (f *routingFixture) dumpIPv4Rules(visit func([]byte) bool) error {
	for _, rule := range f.rules {
		if !visit(rule) {
			break
		}
	}
	return f.ruleDumpErr
}

func (f *routingFixture) RouteListFiltered(_ int, filter *netlink.Route, _ uint64) ([]netlink.Route, error) {
	if f.routeListErr != nil {
		return nil, f.routeListErr
	}
	var routes []netlink.Route
	for _, route := range f.routes {
		if route.Table == filter.Table {
			routes = append(routes, route)
		}
	}
	return routes, nil
}

func (f *routingFixture) LinkByIndex(index int) (netlink.Link, error) {
	if link := f.links[index]; link != nil {
		return link, nil
	}
	return nil, unix.ENODEV
}

func (f *routingFixture) RuleAdd(*netlink.Rule) error {
	f.calls = append(f.calls, "add rule")
	return f.addRuleErr
}

func (f *routingFixture) RouteAdd(*netlink.Route) error {
	f.calls = append(f.calls, "add route")
	return f.addRouteErr
}

func (f *routingFixture) RouteReplace(*netlink.Route) error {
	f.calls = append(f.calls, "replace route")
	return nil
}

func (f *routingFixture) RuleDel(*netlink.Rule) error {
	f.calls = append(f.calls, "delete rule")
	return f.delRuleErr
}

func (f *routingFixture) RouteDel(*netlink.Route) error {
	f.calls = append(f.calls, "delete route")
	return f.delRouteErr
}

// ingressAttr scopes a synthetic rule message to one interface.
func ingressAttr(name string) *nl.RtAttr {
	return nl.NewRtAttr(unix.FRA_IIFNAME, []byte(name+"\x00"))
}

func policyRuleMessage(action uint8, table, mark, mask, priority uint32, extra ...*nl.RtAttr) []byte {
	hdr := nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Type: action}}
	if table < 256 {
		hdr.Table = uint8(table)
	}
	data := hdr.Serialize()
	for _, attr := range append([]*nl.RtAttr{
		nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(priority)),
		nl.NewRtAttr(unix.FRA_TABLE, nl.Uint32Attr(table)),
		nl.NewRtAttr(unix.FRA_FWMARK, nl.Uint32Attr(mark)),
		nl.NewRtAttr(unix.FRA_FWMASK, nl.Uint32Attr(mask)),
		nl.NewRtAttr(unix.FRA_PROTOCOL, nl.Uint8Attr(unix.RTPROT_BOOT)),
	}, extra...) {
		data = append(data, attr.Serialize()...)
	}
	return data
}

func TestTProxyRouteAcquisitionOnlyReleasesOwnedObjects(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101, Interfaces: []string{"br0"}}
	ruleMessage := func(action uint8, mark, priority uint32) []byte {
		return policyRuleMessage(action, uint32(p.Table), mark, p.Mark, priority, ingressAttr("br0"),
			nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(^uint32(0))))
	}
	rule := ruleMessage(unix.FR_ACT_TO_TBL, p.Mark, RulePriority)
	terminal := ruleMessage(unix.FR_ACT_UNREACHABLE, p.Mark, RulePriority)
	disjoint := ruleMessage(unix.FR_ACT_UNREACHABLE, 0, RulePriority)
	shadow := ruleMessage(unix.FR_ACT_UNREACHABLE, p.Mark, 10000)
	ambiguous := append(slices.Clone(rule), nl.NewRtAttr(unix.FRA_OIFNAME, []byte("wan0\x00")).Serialize()...)
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	route := netlink.Route{Dst: def, Table: p.Table, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	listed := route
	listed.Dst = nil // Linux omits the default route's destination in dumps.
	conflicting := listed
	conflicting.Type = unix.RTN_UNICAST
	t.Run("readiness never modifies routing", func(t *testing.T) {
		f := &routingFixture{rules: [][]byte{rule}, routes: []netlink.Route{listed}}
		check := func(want, wantErr bool) {
			t.Helper()
			got, err := p.ready(f, &route)
			require.Equal(t, want, got)
			if wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Empty(t, f.calls)
		}
		check(true, false)
		f.rules = [][]byte{shadow, rule}
		check(false, true)
		f.rules = [][]byte{ruleMessage(unix.FR_ACT_BLACKHOLE, 0, 10000), rule}
		check(true, false)
		f.rules = [][]byte{rule, ruleMessage(unix.FR_ACT_PROHIBIT, p.Mark, 10200)}
		check(true, false)
		f.rules = nil
		check(false, false)
		f.rules = [][]byte{rule}
		f.routes = []netlink.Route{conflicting}
		check(false, false)
		f.ruleDumpErr = nl.ErrDumpInterrupted
		check(false, true)
	})
	for _, tc := range []struct {
		name    string
		fixture routingFixture
		fail    bool
		want    []string
	}{
		{"new objects", routingFixture{}, false, []string{"add route", "add rule", "delete rule", "delete route"}},
		{"borrow both", routingFixture{rules: [][]byte{rule}, routes: []netlink.Route{listed}, addRouteErr: unix.EEXIST}, false, []string{"add route"}},
		{"borrow the rule only", routingFixture{rules: [][]byte{rule}}, false, []string{"add route", "delete route"}},
		{"borrow the route only", routingFixture{routes: []netlink.Route{listed}, addRouteErr: unix.EEXIST}, false, []string{"add route", "add rule", "delete rule"}},
		{"different default route", routingFixture{routes: []netlink.Route{conflicting}, addRouteErr: unix.EEXIST}, true, []string{"add route"}},
		{"ambiguous rule deletion", routingFixture{rules: [][]byte{ambiguous}}, true, nil},
		{"terminal rule is not a lookup", routingFixture{rules: [][]byte{terminal}}, true, nil},
		{"earlier terminal shadows lookup", routingFixture{rules: [][]byte{shadow, rule}}, true, nil},
		{"terminal rule after an equal lookup still conflicts", routingFixture{rules: [][]byte{rule, terminal}}, true, nil},
		{"disjoint terminal rule", routingFixture{rules: [][]byte{disjoint}}, false, []string{"add route", "add rule", "delete rule", "delete route"}},
		{"interrupted rule dump", routingFixture{rules: [][]byte{rule}, ruleDumpErr: nl.ErrDumpInterrupted}, true, nil},
		{"rule add fails after route add", routingFixture{addRuleErr: unix.EPERM}, true, []string{"add route", "add rule", "delete route"}},
		{"rule add fails with borrowed route", routingFixture{routes: []netlink.Route{listed}, addRouteErr: unix.EEXIST, addRuleErr: unix.EPERM}, true, []string{"add route", "add rule"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release, err := p.acquire(&tc.fixture, &route)
			if tc.fail {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NoError(t, release.Release())
			}
			require.Equal(t, tc.want, tc.fixture.calls, "routing changes")
		})
	}
}

func TestTProxyRouteLeaseReleaseRetainsFailedObjects(t *testing.T) {
	ruleErr := errors.New("synthetic rule release failure")
	routeErr := errors.New("synthetic route release failure")
	f := &routingFixture{delRuleErr: ruleErr, delRouteErr: routeErr}
	lease := &TProxyRouteLease{ops: f, rules: []*netlink.Rule{{Mark: 0x400, IifName: "br0"}}, route: &netlink.Route{Table: 101}}
	const ruleMessage = "remove ip rule fwmark 0x400 iif br0: synthetic rule release failure"
	check := func(step, wantDiagnostic string, wantCalls []string, causes ...error) {
		t.Helper()
		f.calls = nil
		err := lease.Release()
		if wantDiagnostic == "" {
			require.NoError(t, err, step)
		} else {
			require.EqualError(t, err, wantDiagnostic, step)
		}
		for _, cause := range causes {
			assert.ErrorIs(t, err, cause, step)
		}
		assert.Equal(t, wantCalls, f.calls, "%s: release operations", step)
	}

	both := []string{"delete rule", "delete route"}
	check("both failures", ruleMessage+"\nremove local default route in table 101: synthetic route release failure",
		both, ruleErr, routeErr)
	f.delRouteErr = unix.ESRCH
	check("route already absent", ruleMessage, both, ruleErr)
	f.delRuleErr = unix.ENOENT // Linux reports a missing rule differently from a missing route.
	check("rule already absent", "", []string{"delete rule"})
	check("ownership cleared", "", nil)
}

func TestTProxyRouteAcquireFailureResults(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101, Interfaces: []string{"br0"}}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	route := netlink.Route{Dst: def, Table: p.Table, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	addErr := errors.New("synthetic route add failure")
	listErr := errors.New("synthetic route inspection failure")
	ruleErr := errors.New("synthetic rule add failure")
	cleanupErr := errors.New("synthetic route cleanup failure")
	for _, tt := range []struct {
		name, diagnostic string
		fixture          routingFixture
		causes           []error
		calls            []string
		residual         bool
	}{
		{
			name: "route_add_failed", diagnostic: "local default route in table 101: synthetic route add failure",
			fixture: routingFixture{addRouteErr: addErr},
			causes:  []error{addErr}, calls: []string{"add route"},
		},
		{
			name: "existing_route_inspection_failed", diagnostic: "inspect local default route in table 101: synthetic route inspection failure",
			fixture: routingFixture{addRouteErr: unix.EEXIST, routeListErr: listErr},
			causes:  []error{listErr}, calls: []string{"add route"},
		},
		{
			name: "rule_add_and_cleanup_failed",
			diagnostic: "ip rule fwmark 0x400 iif br0: synthetic rule add failure\n" +
				"remove local default route in table 101: synthetic route cleanup failure",
			fixture: routingFixture{addRuleErr: ruleErr, delRouteErr: cleanupErr},
			causes:  []error{ruleErr, cleanupErr}, calls: []string{"add route", "add rule", "delete route"},
			residual: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lease, err := p.acquire(&tt.fixture, &route)
			require.Equal(t, tt.residual, lease != nil, "a lease is returned only for objects left behind")
			require.EqualError(t, err, tt.diagnostic)
			for _, cause := range tt.causes {
				assert.ErrorIs(t, err, cause)
			}
			assert.Equal(t, tt.calls, tt.fixture.calls, "route and rule operations")
		})
	}
}

func TestTProxyRouteEarlierLookup(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101, Interfaces: []string{"br0"}}
	ours := policyRuleMessage(unix.FR_ACT_TO_TBL, 101, 0x400, 0x400, 10100, ingressAttr("br0"))
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	_, loopback, _ := net.ParseCIDR("127.0.0.0/8")
	_, scoped, _ := net.ParseCIDR("192.0.2.0/24")
	route := netlink.Route{Dst: def, Table: 101, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	local := policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_LOCAL, 0, 0, 0)
	localRoute := netlink.Route{Dst: loopback, Table: unix.RT_TABLE_LOCAL, LinkIndex: 1, Type: unix.RTN_LOCAL}
	main := policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_MAIN, 0x400, 0x400, 10000)
	unicast := netlink.Route{Table: unix.RT_TABLE_MAIN, LinkIndex: 2, Type: unix.RTN_UNICAST, Priority: 20}
	scopedUnicast := unicast
	scopedUnicast.Dst = scoped
	throw := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_THROW, Priority: 10}
	blackhole := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_BLACKHOLE, Priority: 15}
	unreachable := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNREACHABLE, Priority: 15}
	prohibit := netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_PROHIBIT, Priority: 15}
	suppressPrefix := policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_MAIN, 0x400, 0x400, 10000,
		nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(0)))
	suppressGroup := func(group uint32) []byte {
		return policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_MAIN, 0x400, 0x400, 10000,
			nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(group)))
	}
	inverted := func(mark uint32) []byte {
		data := policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_MAIN, mark, 0x600, 10000)
		nl.DeserializeRtMsg(data).Flags |= unix.FIB_RULE_INVERT
		return data
	}
	for _, tc := range []struct {
		name   string
		rule   []byte
		routes []netlink.Route
		shadow bool
	}{
		{"usable default", main, []netlink.Route{unicast}, true},
		{"ordinary local lookup", local, []netlink.Route{localRoute, unicast}, false},
		{"empty table", main, nil, false},
		{"destination-specific route is not a default", main, []netlink.Route{scopedUnicast}, false},
		{"throw default", main, []netlink.Route{throw}, false},
		{"preferred throw over later unicast", main, []netlink.Route{unicast, throw}, false},
		{"preferred throw over later blackhole", main, []netlink.Route{blackhole, throw}, false},
		{"selected blackhole default", main, []netlink.Route{blackhole}, true},
		{"selected unreachable default", main, []netlink.Route{unreachable}, true},
		{"selected prohibit default", main, []netlink.Route{prohibit}, true},
		{"prefix suppression cannot skip blackhole default", suppressPrefix, []netlink.Route{unicast, blackhole}, true},
		{"prefix suppression cannot skip unreachable default", suppressPrefix, []netlink.Route{unreachable}, true},
		{"prefix suppression cannot skip prohibit default", suppressPrefix, []netlink.Route{prohibit}, true},
		{"default suppressed by prefix length", suppressPrefix, []netlink.Route{unicast}, false},
		{"default suppressed by interface group", suppressGroup(3), []netlink.Route{unicast}, false},
		{"default not suppressed by another group", suppressGroup(4), []netlink.Route{unicast}, true},
		{"disjoint mark", policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_MAIN, 0, 0x400, 10000),
			[]netlink.Route{unicast}, false},
		{"inverted mark matches", inverted(0x200), []netlink.Route{unicast}, true},
		{"inverted mark does not match", inverted(0x400), []netlink.Route{unicast}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &routingFixture{
				rules: [][]byte{tc.rule, ours}, routes: append([]netlink.Route{route}, tc.routes...),
				links:       map[int]netlink.Link{2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 2, Group: 3}}},
				addRouteErr: unix.EEXIST,
			}
			t.Run("ready", func(t *testing.T) {
				got, err := p.ready(f, &route)
				require.Equal(t, !tc.shadow, got)
				if tc.shadow {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
				require.Empty(t, f.calls)
			})
			t.Run("acquire", func(t *testing.T) {
				release, err := p.acquire(f, &route)
				if tc.shadow {
					require.Error(t, err)
					require.Nil(t, release)
					require.Empty(t, f.calls)
					return
				}
				require.NoError(t, err)
				require.NoError(t, release.Release())
				require.Equal(t, []string{"add route"}, f.calls, "borrowed objects changed")
			})
		})
	}
}

func TestTProxyRouteCandidatePreflight(t *testing.T) {
	p := TProxyRoute{Mark: 0x8000, Table: 121, Interfaces: []string{"br0"}}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	local := netlink.Route{Dst: def, Table: 121, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	foreign := netlink.Route{Table: 121, Type: unix.RTN_BLACKHOLE}
	higherMetric := foreign
	higherMetric.Priority = 10
	compatibleRule := policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x8000, 0x8000, 10100, ingressAttr("br0"))
	for _, tc := range []struct {
		name  string
		rules [][]byte
		rts   []netlink.Route
		fail  bool
	}{
		{"both objects absent", nil, nil, false},
		{"matching rule with no route yet", [][]byte{compatibleRule}, nil, false},
		{"matching route with no rule yet", nil, []netlink.Route{local}, false},
		{"both objects compatible", [][]byte{compatibleRule}, []netlink.Route{local}, false},
		{"incompatible default occupies slot", nil, []netlink.Route{foreign}, true},
		{"higher metric occupies a different slot", nil, []netlink.Route{higherMetric}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &routingFixture{rules: tc.rules, routes: tc.rts}
			err := p.preflight(f, &local, nil)
			if tc.fail {
				require.ErrorIs(t, err, unix.EEXIST)
			} else {
				require.NoError(t, err)
			}
			require.Empty(t, f.calls)
		})
	}
}

func TestTProxyRouteCandidatePreflightProjectsOnlyOwnedObjects(t *testing.T) {
	old := TProxyRoute{Mark: 0x4000, Table: 121, Interfaces: []string{"br0"}}
	next := TProxyRoute{Mark: 0x8000, Table: 121, Interfaces: []string{"br0"}}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	local := netlink.Route{Dst: def, Table: 121, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	oldRule := policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x4000, 0x4000, 10100, ingressAttr("br0"))
	for _, tc := range []struct {
		name        string
		borrowRoute bool
		borrowRule  bool
		duplicates  bool
		fail        bool
	}{
		{name: "owned rule and route allow changing the mark"},
		{name: "owned rule and borrowed route allow changing the mark", borrowRoute: true},
		{name: "borrowed rule remains a conflict", borrowRule: true, fail: true},
		{name: "one release cannot remove two matching rules", duplicates: true, fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &routingFixture{}
			if tc.borrowRoute {
				f.routes, f.addRouteErr = []netlink.Route{local}, unix.EEXIST
			}
			if tc.borrowRule {
				f.rules = [][]byte{oldRule}
			}
			retiring, err := old.acquire(f, &local)
			require.NoError(t, err)
			f.routes = []netlink.Route{local}
			f.rules = [][]byte{oldRule}
			if tc.duplicates {
				f.rules = append(f.rules, oldRule)
			}
			f.calls = nil
			require.Error(t, next.preflight(f, &local, nil), "preflight without a lease ignored the old mark")
			err = next.preflight(f, &local, retiring)
			if tc.fail {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Empty(t, f.calls)
		})
	}
	for _, tc := range []struct {
		name     string
		borrowed bool
	}{
		{name: "retiring a default can expose an earlier shadow"},
		{name: "borrowing a default leaves the earlier lookup unchanged", borrowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			earlier := policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x8000, 0x8000, 10000)
			foreign := netlink.Route{Table: 121, LinkIndex: 2, Type: unix.RTN_UNICAST, Priority: 10}
			f := &routingFixture{routes: []netlink.Route{foreign}}
			if tc.borrowed {
				f.routes = append(f.routes, local)
				f.addRouteErr = unix.EEXIST
			}
			retiring, err := old.acquire(f, &local)
			require.NoError(t, err)
			f.calls = nil
			f.routes = []netlink.Route{foreign, local}
			f.rules = [][]byte{oldRule, earlier}
			next, candidate := next, local
			next.Table, candidate.Table = 122, 122
			err = next.preflight(f, &candidate, retiring)
			if tc.borrowed {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			require.Empty(t, f.calls)
		})
	}
	t.Run("a partially released lease cannot exempt a rule it already removed", func(t *testing.T) {
		f := &routingFixture{delRouteErr: unix.EPERM}
		retiring, err := old.acquire(f, &local)
		require.NoError(t, err)
		require.ErrorIs(t, retiring.Release(), unix.EPERM, "want pending route cleanup")
		// The rule was recreated independently after Release removed it.
		f.rules, f.routes, f.calls = [][]byte{oldRule}, []netlink.Route{local}, nil
		require.Error(t, next.preflight(f, &local, retiring), "want foreign rule conflict")
		require.Empty(t, f.calls)
		f.delRouteErr = nil
		require.NoError(t, retiring.Release())
		require.Equal(t, []string{"delete route"}, f.calls, "want only route cleanup")
	})
}

func TestDefaultShadowsTProxyRegression(t *testing.T) {
	const table = unix.RT_TABLE_MAIN
	unicast := netlink.Route{Table: table, Type: unix.RTN_UNICAST, Priority: 10, LinkIndex: 1}
	throw := netlink.Route{Table: table, Type: unix.RTN_THROW, Priority: 10}
	dead := unicast
	dead.Flags = unix.RTNH_F_DEAD
	withTOS := unicast
	withTOS.Tos = 0x10
	terminal := unicast
	terminal.Type = unix.RTN_PROHIBIT
	multipath := unicast
	multipath.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 2}, {LinkIndex: 3}}
	noFirstIndex := multipath
	noFirstIndex.MultiPath = []*netlink.NexthopInfo{{}, {LinkIndex: 2}}

	for _, tc := range []struct {
		name            string
		routes          []netlink.Route
		suppressDefault bool
		suppressGroup   int32
		shadows         bool
	}{
		{name: "dead and TOS defaults leave no generic candidate", routes: []netlink.Route{dead, withTOS}, suppressGroup: -1},
		{name: "first throw wins a metric tie", routes: []netlink.Route{throw, unicast}, suppressGroup: -1},
		{name: "first unicast wins a metric tie", routes: []netlink.Route{unicast, throw}, suppressGroup: -1, shadows: true},
		{name: "terminal route bypasses both suppressors", routes: []netlink.Route{terminal}, suppressDefault: true, suppressGroup: 3, shadows: true},
		{name: "prefix suppression does not require the link", routes: []netlink.Route{unicast}, suppressDefault: true, suppressGroup: 3},
		{name: "interface suppression uses first nexthop group", routes: []netlink.Route{multipath}, suppressGroup: 3},
		{name: "zero first nexthop index does not fall back", routes: []netlink.Route{noFirstIndex}, suppressGroup: 3, shadows: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Only the first usable multipath link exists in this in-memory inventory.
			f := &routingFixture{routes: tc.routes, links: map[int]netlink.Link{
				2: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 2, Group: 3}},
			}}
			view := (&routeInspection{ops: f}).view()
			shadows, err := view.DefaultShadowsTProxy(table, tc.suppressDefault, tc.suppressGroup)
			require.NoError(t, err)
			require.Equal(t, tc.shadows, shadows)
		})
	}

	t.Run("missing selected link keeps its rule and table context", func(t *testing.T) {
		want := (TProxyRoute{Mark: 0x400, Table: 101}).legacyUnscopedRule()
		view := (&routeInspection{ops: &routingFixture{routes: []netlink.Route{unicast}}}).view()
		data := policyRuleMessage(unix.FR_ACT_TO_TBL, table, 0x400, 0x400, 10099,
			nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(3)))

		matched, err := view.MatchingPolicyRule(data, want)
		wantDiagnostic := "inspect table 254 for policy rule at priority 10099: " + unix.ENODEV.Error()
		require.False(t, matched)
		require.ErrorIs(t, err, unix.ENODEV)
		require.EqualError(t, err, wantDiagnostic)
	})
}

func TestLocalDefaultReportsSlotState(t *testing.T) {
	want := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 2}
	specific, otherMetric, otherTOS, incompatible := want, want, want, want
	specific.Dst = &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
	otherMetric.Priority = 10
	otherTOS.Tos = 16
	incompatible.Scope = netlink.SCOPE_LINK
	listErr := errors.New("synthetic route list failure")
	for _, tt := range []struct {
		name            string
		fixture         routingFixture
		found, occupied bool
		err             error
	}{
		{"other_slots_only", routingFixture{routes: []netlink.Route{specific, otherMetric, otherTOS}}, false, false, nil},
		{"compatible_after_incompatible", routingFixture{routes: []netlink.Route{incompatible, want}}, true, true, nil},
		{"incompatible_then_other_metric", routingFixture{routes: []netlink.Route{incompatible, otherMetric}}, false, true, nil},
		{"list_failed", routingFixture{routeListErr: listErr}, false, false, listErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			view := routeInspection{ops: &tt.fixture}
			found, occupied, err := view.localDefault(&want)
			require.Equal(t, tt.found, found)
			require.Equal(t, tt.occupied, occupied)
			if tt.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.err)
			}
			assert.Empty(t, tt.fixture.calls, "inspection changed objects")
		})
	}
}

func TestLocalDefaultMatchFieldEquality(t *testing.T) {
	want := netlink.Route{
		Dst:       &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		Priority:  10,
		Tos:       16,
		Type:      unix.RTN_LOCAL,
		Scope:     netlink.SCOPE_HOST,
		LinkIndex: 2,
	}
	for _, tt := range []struct {
		name      string
		edit      func(*netlink.Route)
		wantIndex int
	}{
		{"same_default", nil, 0},
		{"specific_destination", func(rt *netlink.Route) {
			rt.Dst = &net.IPNet{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}
		}, -1},
		{"different_metric", func(rt *netlink.Route) { rt.Priority++ }, -1},
		{"different_tos", func(rt *netlink.Route) { rt.Tos++ }, -1},
		{"different_scope", func(rt *netlink.Route) { rt.Scope = netlink.SCOPE_LINK }, -1},
		{"different_link", func(rt *netlink.Route) { rt.LinkIndex++ }, -1},
		{"gateway", func(rt *netlink.Route) { rt.Gw = net.IPv4(192, 0, 2, 1).To4() }, -1},
		{"multipath", func(rt *netlink.Route) {
			rt.MultiPath = []*netlink.NexthopInfo{{LinkIndex: rt.LinkIndex}}
		}, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			route := want
			if tt.edit != nil {
				tt.edit(&route)
			}
			got, _ := topology.FindLocalDefault([]netlink.Route{route}, &want)
			assert.Equal(t, tt.wantIndex, got, "local default index")
		})
	}
}

func TestMatchingPolicyRuleRegressionClassification(t *testing.T) {
	const mark, table, priority = 0x400, 1001, 10100
	want := (TProxyRoute{Mark: mark, Table: table}).legacyUnscopedRule()

	lookup := func(extra ...*nl.RtAttr) []byte {
		return policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority, extra...)
	}
	permanent := lookup(
		nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(^uint32(0))),
		nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(^uint32(0))),
		nl.NewRtAttr(unix.FRA_PAD, nil),
	)
	nl.DeserializeRtMsg(permanent).Flags = unix.FIB_RULE_PERMANENT
	ipv6 := lookup()
	nl.DeserializeRtMsg(ipv6).Family = unix.AF_INET6
	withTOS := lookup()
	nl.DeserializeRtMsg(withTOS).Tos = 0x10
	invertedLookup := lookup()
	nl.DeserializeRtMsg(invertedLookup).Flags = unix.FIB_RULE_INVERT
	unknownFlag := lookup()
	nl.DeserializeRtMsg(unknownFlag).Flags = 1 << 31
	inverted := func(at uint32) []byte {
		data := policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, at)
		nl.DeserializeRtMsg(data).Flags = unix.FIB_RULE_INVERT
		return data
	}
	iif := nl.NewRtAttr(unix.FRA_IIFNAME, []byte("lan0\x00"))

	const conflict = "conflicting policy rule"
	for _, tc := range []struct {
		name    string
		data    []byte
		matches bool
		err     string
	}{
		{name: "extended table comes from the attribute", data: lookup(), matches: true},
		{name: "permanent rule with disabled suppressors and padding", data: permanent, matches: true},
		{name: "different address family", data: ipv6},
		{name: "different family ignores malformed attributes", data: slices.Concat(ipv6, []byte{0})},
		{name: "later terminal rule is ignored", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority+1)},
		{name: "earlier matching terminal rule shadows", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority-1), err: "terminal policy rule at priority 10099"},
		{name: "earlier lookup with unspecified table does not shadow", data: policyRuleMessage(unix.FR_ACT_TO_TBL, unix.RT_TABLE_UNSPEC, mark, mark, priority-1)},
		{name: "earlier inverted matching mark does not shadow", data: inverted(priority - 1)},
		{name: "earlier terminal with interface selector is ignored", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority-1, iif)},
		{name: "equal priority inverted rule still conflicts", data: inverted(priority), err: conflict},
		{name: "otherwise identical inverted lookup conflicts", data: invertedLookup, err: conflict},
		{name: "otherwise identical lookup with unknown flag conflicts", data: unknownFlag, err: conflict},
		{name: "equal priority disjoint mark does not conflict", data: policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, 0, mark, priority)},
		{name: "equal priority different marks overlap under shared mask bits", data: policyRuleMessage(unix.FR_ACT_TO_TBL, table, 0x600, 0x600, priority), err: conflict},
		{name: "equal priority TOS selector conflicts", data: withTOS, err: conflict},
		{name: "equal priority interface selector conflicts", data: lookup(iif), err: conflict},
		{name: "equal priority active prefix suppressor conflicts", data: lookup(nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(0))), err: conflict},
		{name: "equal priority active interface group suppressor conflicts", data: lookup(nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(0))), err: conflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// These cases require no route lookup; no route operations are supplied.
			view := (&routeInspection{}).view()
			matched, err := view.MatchingPolicyRule(tc.data, want)
			checkPolicyRuleRegressionOutcome(t, matched, err, tc.matches, tc.err)
		})
	}
}

func TestMatchingPolicyRuleRegressionLegacyEncoding(t *testing.T) {
	const mark, table = 0x400, 101
	want := (TProxyRoute{Mark: mark, Table: table}).legacyUnscopedRule()
	hdr := nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_INET, Table: table, Type: unix.FR_ACT_TO_TBL}}
	// Older dumps may omit both the extended table attribute and the mark mask.
	data := append(hdr.Serialize(), nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(10100)).Serialize()...)
	data = append(data, nl.NewRtAttr(unix.FRA_FWMARK, nl.Uint32Attr(mark)).Serialize()...)

	allBits := ^uint32(0)
	view := (&routeInspection{}).view()
	matched, err := view.MatchingPolicyRule(data, want)
	checkPolicyRuleRegressionOutcome(t, matched, err, false, "conflicting policy rule")
	want.Mask = &allBits
	matched, err = view.MatchingPolicyRule(data, want)
	checkPolicyRuleRegressionOutcome(t, matched, err, true, "")
}

func TestMatchingPolicyRuleRegressionDumpOrder(t *testing.T) {
	const mark, table, priority = 0x400, 101, 10100
	want := (TProxyRoute{Mark: mark, Table: table}).legacyUnscopedRule()
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority)
	terminal := policyRuleMessage(unix.FR_ACT_BLACKHOLE, 0, mark, mark, priority)
	earlier := policyRuleMessage(unix.FR_ACT_UNREACHABLE, 0, mark, mark, priority-2)
	next := policyRuleMessage(unix.FR_ACT_PROHIBIT, 0, mark, mark, priority-1)

	for _, tc := range []struct {
		name    string
		rules   [][]byte
		retired bool
		matches bool
		err     string
	}{
		{name: "only matching rule is retired", rules: [][]byte{exact}, retired: true},
		{name: "retirement leaves one compatible duplicate", rules: [][]byte{exact, exact}, retired: true, matches: true},
		{name: "compatible rule does not hide a later entry at the same priority", rules: [][]byte{exact, terminal}, err: "conflicting policy rule"},
		{name: "first shadow wins in dump order", rules: [][]byte{next, earlier, exact}, err: "terminal policy rule at priority 10099"},
		{name: "first shadow wins in reversed dump order", rules: [][]byte{earlier, next, exact}, err: "terminal policy rule at priority 10098"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := routeInspection{ops: &routingFixture{rules: tc.rules}}
			if tc.retired {
				view.retireRules = []*netlink.Rule{want}
			}
			matched, err := view.existingPolicyRule(want)
			checkPolicyRuleRegressionOutcome(t, matched, err, tc.matches, tc.err)
		})
	}
}

func TestMatchingPolicyRuleRegressionIncompleteDump(t *testing.T) {
	const mark, table, priority = 0x400, 101, 10100
	want := (TProxyRoute{Mark: mark, Table: table}).legacyUnscopedRule()
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority)
	later := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, priority+1)
	attr := nl.NewRtAttr(unix.FRA_PRIORITY, nl.Uint32Attr(priority)).Serialize()

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"short rule header", exact[:unix.SizeofRtMsg-1]},
		{"short attribute header", slices.Concat(exact, attr[:unix.SizeofRtAttr-1])},
		{"later rule with short attribute header", slices.Concat(later, attr[:unix.SizeofRtAttr-1])},
		{"short attribute value", slices.Concat(exact, attr[:len(attr)-1])},
		{"missing numeric value", slices.Concat(exact, nl.NewRtAttr(unix.FRA_FWMASK, nil).Serialize())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A compatible entry must not hide a decoding error later in the dump.
			view := routeInspection{ops: &routingFixture{rules: [][]byte{exact, tc.data}}}
			matched, err := view.existingPolicyRule(want)
			require.False(t, matched)
			require.ErrorIs(t, err, topology.ErrInvalidPolicyRule)
		})
	}
}

func checkPolicyRuleRegressionOutcome(t *testing.T, matched bool, err error, wantMatch bool, wantErr string) {
	t.Helper()
	assert.Equal(t, wantMatch, matched, "matched (error: %v)", err)
	if wantErr == "" {
		assert.NoError(t, err)
	} else {
		assert.ErrorContains(t, err, wantErr)
	}
}

func TestTProxyRoutePreflightReportsListFailure(t *testing.T) {
	listErr := errors.New("synthetic route list failure")
	f := &routingFixture{routeListErr: listErr}
	p := TProxyRoute{Mark: 0x400, Table: 101, Interfaces: []string{"br0"}}
	rt := netlink.Route{Table: p.Table, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 2}
	const want = "inspect local default route in table 101: synthetic route list failure"
	err := p.preflight(f, &rt, nil)
	assert.ErrorIs(t, err, listErr)
	assert.EqualError(t, err, want)
	assert.Empty(t, f.calls, "failed preflight changed objects")
}

func TestRouteInspectionProjectsOrderedRoutes(t *testing.T) {
	owned := netlink.Route{Table: 101, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 2}
	first, duplicate, last, otherTable := owned, owned, owned, owned
	first.Priority, last.Priority = 10, 20
	duplicate.Dst = &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	otherTable.Table = 102
	f := &routingFixture{routes: []netlink.Route{first, owned, duplicate, last, otherTable}}
	view := (&routeInspection{ops: f, retireRoute: &owned}).view()
	for _, tt := range []struct {
		name  string
		table int
		want  []netlink.Route
	}{
		{"owned_table", 101, []netlink.Route{first, duplicate, last}},
		{"other_table", 102, []netlink.Route{otherTable}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := view.Routes(tt.table)
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got, "projected routes")
			assert.Empty(t, f.calls, "route inspection changed objects")
		})
	}
}

func TestExistingPolicyRuleDiscardsInterruptedMatch(t *testing.T) {
	const mark, table = 0x400, 101
	want := (TProxyRoute{Mark: mark, Table: table}).legacyUnscopedRule()
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, RulePriority)
	dumpErr := errors.New("synthetic interrupted rule dump")
	f := &routingFixture{rules: [][]byte{exact}, ruleDumpErr: dumpErr}
	view := routeInspection{ops: f}
	found, err := view.existingPolicyRule(want)
	assert.False(t, found)
	assert.ErrorIs(t, err, dumpErr)
	assert.Empty(t, f.calls, "rule inspection changed objects")
}
