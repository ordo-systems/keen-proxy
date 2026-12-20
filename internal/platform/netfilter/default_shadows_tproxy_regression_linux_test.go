//go:build linux

package netfilter

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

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
			if shadows != tc.shadows || err != nil {
				t.Fatalf("defaultShadowsTProxy = (%t, %v), want (%t, nil)", shadows, err, tc.shadows)
			}
		})
	}

	t.Run("missing selected link keeps its rule and table context", func(t *testing.T) {
		want := (TProxyRoute{Mark: 0x400, Table: 101}).rule()
		view := (&routeInspection{ops: &routingFixture{routes: []netlink.Route{unicast}}}).view()
		data := policyRuleMessage(unix.FR_ACT_TO_TBL, table, 0x400, 0x400, 10099,
			nl.NewRtAttr(unix.FRA_SUPPRESS_IFGROUP, nl.Uint32Attr(3)))

		matched, err := view.MatchingPolicyRule(data, want)
		wantDiagnostic := "inspect table 254 for policy rule at priority 10099: " + unix.ENODEV.Error()
		if matched || !errors.Is(err, unix.ENODEV) || err.Error() != wantDiagnostic {
			t.Fatalf("matchingPolicyRule = (%t, %v), want (false, %q) wrapping ENODEV", matched, err, wantDiagnostic)
		}
	})
}
