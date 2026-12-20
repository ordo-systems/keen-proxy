//go:build linux

package netfilter

import (
	"github.com/vishvananda/netlink"

	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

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

func (v *routeInspection) existingPolicyRule(want *netlink.Rule) (bool, error) {
	tv := v.view()
	found, err := tv.ExistingPolicyRule(want)
	v.retireRule = tv.RetireRule
	return found, err
}

func (v *routeInspection) localDefault(want *netlink.Route) (found, occupied bool, err error) {
	tv := v.view()
	return tv.LocalDefault(want)
}
