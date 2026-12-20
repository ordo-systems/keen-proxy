//go:build linux

package netfilter

import (
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestTProxyRoutePreflightReportsListFailure(t *testing.T) {
	listErr := errors.New("synthetic route list failure")
	f := &routingFixture{routeListErr: listErr}
	p := TProxyRoute{Mark: 0x400, Table: 101}
	rt := netlink.Route{Table: p.Table, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST, LinkIndex: 2}
	const want = "inspect local default route in table 101: synthetic route list failure"
	if err := p.preflight(f, &rt, nil); !errors.Is(err, listErr) || err.Error() != want {
		t.Errorf("preflight error = %v, want %q wrapping the list error", err, want)
	}
	if len(f.calls) != 0 {
		t.Errorf("failed preflight changed objects: %v", f.calls)
	}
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
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("projected routes = %v, error %v; want %v", got, err, tt.want)
			}
			if len(f.calls) != 0 {
				t.Errorf("route inspection changed objects: %v", f.calls)
			}
		})
	}
}

func TestExistingPolicyRuleDiscardsInterruptedMatch(t *testing.T) {
	const mark, table = 0x400, 101
	want := (TProxyRoute{Mark: mark, Table: table}).rule()
	want.Type = unix.FR_ACT_TO_TBL
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, RulePriority)
	dumpErr := errors.New("synthetic interrupted rule dump")
	f := &routingFixture{rules: [][]byte{exact}, ruleDumpErr: dumpErr}
	view := routeInspection{ops: f}
	if found, err := view.existingPolicyRule(want); found || !errors.Is(err, dumpErr) {
		t.Errorf("existing rule = (%t, %v), want no match and the dump error", found, err)
	}
	if len(f.calls) != 0 {
		t.Errorf("rule inspection changed objects: %v", f.calls)
	}
}
