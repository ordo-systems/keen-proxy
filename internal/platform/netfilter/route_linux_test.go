//go:build linux

package netfilter

import (
	"errors"
	"net"
	"slices"
	"testing"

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

func (f *routingFixture) RuleDel(*netlink.Rule) error {
	f.calls = append(f.calls, "delete rule")
	return f.delRuleErr
}

func (f *routingFixture) RouteDel(*netlink.Route) error {
	f.calls = append(f.calls, "delete route")
	return f.delRouteErr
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
	p := TProxyRoute{Mark: 0x400, Table: 101}
	ruleMessage := func(action uint8, mark, priority uint32) []byte {
		return policyRuleMessage(action, uint32(p.Table), mark, p.Mark, priority,
			nl.NewRtAttr(unix.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(^uint32(0))))
	}
	rule := ruleMessage(unix.FR_ACT_TO_TBL, p.Mark, RulePriority)
	terminal := ruleMessage(unix.FR_ACT_UNREACHABLE, p.Mark, RulePriority)
	disjoint := ruleMessage(unix.FR_ACT_UNREACHABLE, 0, RulePriority)
	shadow := ruleMessage(unix.FR_ACT_UNREACHABLE, p.Mark, 10000)
	scoped := append(slices.Clone(rule), nl.NewRtAttr(unix.FRA_IIFNAME, []byte("br-lan\x00")).Serialize()...)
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
			if got != want || (err != nil) != wantErr || len(f.calls) != 0 {
				t.Fatalf("ready = %t, error = %v, changes = %v", got, err, f.calls)
			}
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
		{"ambiguous rule deletion", routingFixture{rules: [][]byte{scoped}}, true, nil},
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
			if (err != nil) != tc.fail {
				t.Fatalf("acquire error = %v, want failure = %t", err, tc.fail)
			}
			if !tc.fail {
				if err := release.Release(); err != nil {
					t.Fatal(err)
				}
			}
			if calls := tc.fixture.calls; !slices.Equal(calls, tc.want) {
				t.Fatalf("routing changes = %v, want %v", calls, tc.want)
			}
		})
	}
}

func TestTProxyRouteLeaseReleaseRetainsFailedObjects(t *testing.T) {
	ruleErr := errors.New("synthetic rule release failure")
	routeErr := errors.New("synthetic route release failure")
	f := &routingFixture{delRuleErr: ruleErr, delRouteErr: routeErr}
	lease := &TProxyRouteLease{ops: f, rule: &netlink.Rule{Mark: 0x400}, route: &netlink.Route{Table: 101}}
	const ruleMessage = "remove ip rule fwmark 0x400: synthetic rule release failure"
	check := func(step, wantDiagnostic string, wantCalls []string, causes ...error) {
		t.Helper()
		f.calls = nil
		err := lease.Release()
		if (err == nil) != (wantDiagnostic == "") || (err != nil && err.Error() != wantDiagnostic) {
			t.Fatalf("%s: release error = %v, want %q", step, err, wantDiagnostic)
		}
		for _, cause := range causes {
			if !errors.Is(err, cause) {
				t.Errorf("%s: release error %v does not wrap %v", step, err, cause)
			}
		}
		if !slices.Equal(f.calls, wantCalls) {
			t.Errorf("%s: release operations = %v, want %v", step, f.calls, wantCalls)
		}
	}

	both := []string{"delete rule", "delete route"}
	check("both failures", ruleMessage+"\nremove local default route in table 101: synthetic route release failure",
		both, ruleErr, routeErr)
	f.delRouteErr = unix.ESRCH
	check("route already absent", ruleMessage, both, ruleErr)
	f.delRuleErr = unix.ESRCH
	check("rule already absent", "", []string{"delete rule"})
	check("ownership cleared", "", nil)
}

func TestTProxyRouteAcquireFailureResults(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101}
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
			diagnostic: "ip rule fwmark 0x400: synthetic rule add failure\n" +
				"remove local default route in table 101: synthetic route cleanup failure",
			fixture: routingFixture{addRuleErr: ruleErr, delRouteErr: cleanupErr},
			causes:  []error{ruleErr, cleanupErr}, calls: []string{"add route", "add rule", "delete route"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lease, err := p.acquire(&tt.fixture, &route)
			if lease != nil || err == nil || err.Error() != tt.diagnostic {
				t.Fatalf("acquire = lease %v, error %v; want nil lease and %q", lease, err, tt.diagnostic)
			}
			for _, cause := range tt.causes {
				if !errors.Is(err, cause) {
					t.Errorf("error %v does not wrap %v", err, cause)
				}
			}
			if !slices.Equal(tt.fixture.calls, tt.calls) {
				t.Errorf("route and rule operations = %v, want %v", tt.fixture.calls, tt.calls)
			}
		})
	}
}

func TestTProxyRouteEarlierLookup(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101}
	ours := policyRuleMessage(unix.FR_ACT_TO_TBL, 101, 0x400, 0x400, 10100)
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
				if got == tc.shadow || (err != nil) != tc.shadow || len(f.calls) != 0 {
					t.Fatalf("ready = %t, error = %v, changes = %v", got, err, f.calls)
				}
			})
			t.Run("acquire", func(t *testing.T) {
				release, err := p.acquire(f, &route)
				if tc.shadow {
					if err == nil || release != nil || len(f.calls) != 0 {
						t.Fatalf("shadowed acquire: error = %v, release = %t, changes = %v", err, release != nil, f.calls)
					}
					return
				}
				if err != nil {
					t.Fatalf("acquire: %v", err)
				}
				if err := release.Release(); err != nil {
					t.Fatalf("release: %v", err)
				}
				if !slices.Equal(f.calls, []string{"add route"}) {
					t.Fatalf("borrowed objects changed: %v", f.calls)
				}
			})
		})
	}
}

func TestTProxyRouteCandidatePreflight(t *testing.T) {
	p := TProxyRoute{Mark: 0x8000, Table: 121}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	local := netlink.Route{Dst: def, Table: 121, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	foreign := netlink.Route{Table: 121, Type: unix.RTN_BLACKHOLE}
	higherMetric := foreign
	higherMetric.Priority = 10
	compatibleRule := policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x8000, 0x8000, 10100)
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
			if (tc.fail && !errors.Is(err, unix.EEXIST)) || (!tc.fail && err != nil) || len(f.calls) != 0 {
				t.Fatalf("preflight error=%v, changes=%v, want conflict=%t", err, f.calls, tc.fail)
			}
		})
	}
}

func TestTProxyRouteCandidatePreflightProjectsOnlyOwnedObjects(t *testing.T) {
	old := TProxyRoute{Mark: 0x4000, Table: 121}
	next := TProxyRoute{Mark: 0x8000, Table: 121}
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	local := netlink.Route{Dst: def, Table: 121, LinkIndex: 1, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	oldRule := policyRuleMessage(unix.FR_ACT_TO_TBL, 121, 0x4000, 0x4000, 10100)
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
			if err != nil {
				t.Fatal(err)
			}
			f.routes = []netlink.Route{local}
			f.rules = [][]byte{oldRule}
			if tc.duplicates {
				f.rules = append(f.rules, oldRule)
			}
			f.calls = nil
			if err := next.preflight(f, &local, nil); err == nil {
				t.Fatal("preflight without a lease ignored the old mark")
			}
			err = next.preflight(f, &local, retiring)
			if (err != nil) != tc.fail || len(f.calls) != 0 {
				t.Fatalf("replacement preflight error=%v, changes=%v, want conflict=%t", err, f.calls, tc.fail)
			}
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
			if err != nil {
				t.Fatal(err)
			}
			f.calls = nil
			f.routes = []netlink.Route{foreign, local}
			f.rules = [][]byte{oldRule, earlier}
			next, candidate := next, local
			next.Table, candidate.Table = 122, 122
			err = next.preflight(f, &candidate, retiring)
			if (err != nil) == tc.borrowed || len(f.calls) != 0 {
				t.Fatalf("preflight error=%v, changes=%v; want exposed shadow=%t", err, f.calls, !tc.borrowed)
			}
		})
	}
	t.Run("a partially released lease cannot exempt a rule it already removed", func(t *testing.T) {
		f := &routingFixture{delRouteErr: unix.EPERM}
		retiring, err := old.acquire(f, &local)
		if err != nil {
			t.Fatal(err)
		}
		if err := retiring.Release(); !errors.Is(err, unix.EPERM) {
			t.Fatalf("release error=%v, want pending route cleanup", err)
		}
		// The rule was recreated independently after Release removed it.
		f.rules, f.routes, f.calls = [][]byte{oldRule}, []netlink.Route{local}, nil
		err = next.preflight(f, &local, retiring)
		if err == nil || len(f.calls) != 0 {
			t.Fatalf("preflight error=%v, changes=%v; want foreign rule conflict", err, f.calls)
		}
		f.delRouteErr = nil
		if err := retiring.Release(); err != nil || !slices.Equal(f.calls, []string{"delete route"}) {
			t.Fatalf("retry release error=%v, changes=%v; want only route cleanup", err, f.calls)
		}
	})
}
