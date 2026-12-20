//go:build linux

package netfilter

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestTProxyRoutePreflightReportsListFailure(t *testing.T) {
	listErr := errors.New("synthetic route list failure")
	f := &routingFixture{routeListErr: listErr}
	p := TProxyRoute{Mark: 0x400, Table: 101}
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
	want := (TProxyRoute{Mark: mark, Table: table}).rule()
	want.Type = unix.FR_ACT_TO_TBL
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, table, mark, mark, RulePriority)
	dumpErr := errors.New("synthetic interrupted rule dump")
	f := &routingFixture{rules: [][]byte{exact}, ruleDumpErr: dumpErr}
	view := routeInspection{ops: f}
	found, err := view.existingPolicyRule(want)
	assert.False(t, found)
	assert.ErrorIs(t, err, dumpErr)
	assert.Empty(t, f.calls, "rule inspection changed objects")
}
