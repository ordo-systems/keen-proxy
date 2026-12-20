//go:build linux

package netfilter

import (
	"github.com/vishvananda/netlink"

	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

var errInvalidPolicyRule = topology.ErrInvalidPolicyRule

type routeOpsAdapter struct{ routeOps }

func (a routeOpsAdapter) DumpIPv4Rules(visit func([]byte) bool) error {
	return a.routeOps.dumpIPv4Rules(visit)
}

// routeInspection adapts netfilter's unexported routeOps to topology.RouteInspection.
type routeInspection struct {
	ops         routeOps
	retireRule  *netlink.Rule
	retireRoute *netlink.Route
}

func (v *routeInspection) view() topology.RouteInspection {
	var ops topology.RouteOps
	if v.ops != nil {
		ops = routeOpsAdapter{v.ops}
	}
	return topology.RouteInspection{
		Ops:         ops,
		RetireRule:  v.retireRule,
		RetireRoute: v.retireRoute,
	}
}

func (v *routeInspection) routes(table int) ([]netlink.Route, error) {
	tv := v.view()
	return tv.Routes(table)
}

func (v *routeInspection) existingPolicyRule(want *netlink.Rule) (bool, error) {
	tv := v.view()
	found, err := tv.ExistingPolicyRule(want)
	v.retireRule = tv.RetireRule
	return found, err
}

func (v *routeInspection) matchingPolicyRule(data []byte, want *netlink.Rule) (bool, error) {
	tv := v.view()
	matched, err := tv.MatchingPolicyRule(data, want)
	v.retireRule = tv.RetireRule
	return matched, err
}

func (v *routeInspection) defaultShadowsTProxy(table int, suppressDefault bool, suppressIfgroup int32) (bool, error) {
	tv := v.view()
	return tv.DefaultShadowsTProxy(table, suppressDefault, suppressIfgroup)
}

func (v *routeInspection) localDefault(want *netlink.Route) (found, occupied bool, err error) {
	tv := v.view()
	return tv.LocalDefault(want)
}

func findLocalDefault(routes []netlink.Route, want *netlink.Route) (index int, occupied bool) {
	return topology.FindLocalDefault(routes, want)
}
