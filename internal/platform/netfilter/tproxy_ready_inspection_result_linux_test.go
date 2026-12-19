//go:build linux

package netfilter

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestTProxyRouteReadinessReportsRouteListFailure(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101}
	rt := netlink.Route{Table: p.Table, LinkIndex: 2, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	listErr := errors.New("synthetic readiness route list failure")
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, 101, 0x400, 0x400, RulePriority)
	f := &routingFixture{rules: [][]byte{exact}, routeListErr: listErr}

	if ready, err := p.ready(f, &rt); ready || !errors.Is(err, listErr) {
		t.Errorf("readiness with matching rule = (%t, %v), want not ready and the list error", ready, err)
	}
	f.rules = nil
	if ready, err := p.ready(f, &rt); ready || err != nil {
		t.Errorf("readiness without matching rule = (%t, %v), want not ready and no error", ready, err)
	}
	if len(f.calls) != 0 {
		t.Errorf("readiness changed synthetic routing: %v", f.calls)
	}
}
