//go:build linux

package netfilter

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestTProxyRouteReadinessReportsRouteListFailure(t *testing.T) {
	p := TProxyRoute{Mark: 0x400, Table: 101, Interfaces: []string{"br0"}}
	rt := netlink.Route{Table: p.Table, LinkIndex: 2, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	listErr := errors.New("synthetic readiness route list failure")
	exact := policyRuleMessage(unix.FR_ACT_TO_TBL, 101, 0x400, 0x400, RulePriority, ingressAttr("br0"))
	f := &routingFixture{rules: [][]byte{exact}, routeListErr: listErr}

	ready, err := p.ready(f, &rt)
	assert.False(t, ready, "readiness with matching rule")
	assert.ErrorIs(t, err, listErr, "readiness with matching rule")
	f.rules = nil
	ready, err = p.ready(f, &rt)
	assert.False(t, ready, "readiness without matching rule")
	assert.NoError(t, err, "readiness without matching rule")
	assert.Empty(t, f.calls, "readiness changed synthetic routing")
}
