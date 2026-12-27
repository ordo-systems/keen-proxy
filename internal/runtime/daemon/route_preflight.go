package daemon

import (
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// tproxyRouteFor scopes policy routing to the eligible ingress interfaces, not
// all configured ones: an interface protected as WAN must not keep a rule.
func tproxyRouteFor(cfg *model.Config, ingress []string) netfilter.TProxyRoute {
	return netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable, Interfaces: ingress}
}

// activeTProxyInterfacesLocked returns all ingress interfaces that may still
// need TPROXY policy routing while the previous firewall is active. Including
// previousPlan.Interfaces preserves union protection even if a prior failed
// reconcile cleared d.route.Interfaces.
func (d *Daemon) activeTProxyInterfacesLocked(previousPlan netfilter.Plan) []string {
	var active []string
	if len(d.route.Interfaces) > 0 {
		active = append(active, d.route.Interfaces...)
	}
	if previousPlan.Mode == model.InterceptTProxy && len(previousPlan.Interfaces) > 0 {
		active = append(active, previousPlan.Interfaces...)
	}
	return active
}

// unionTProxyRoute combines active ingress interfaces with next.Interfaces into
// a route with next's Mark and Table, and reports whether active contains any
// interface absent from next (meaning a post-commit prune to next is required).
func unionTProxyRoute(active []string, next netfilter.TProxyRoute) (netfilter.TProxyRoute, bool) {
	nextSet := make(map[string]bool, len(next.Interfaces))
	union := make([]string, 0, len(active)+len(next.Interfaces))
	seen := make(map[string]bool, len(active)+len(next.Interfaces))
	for _, iface := range next.Interfaces {
		if iface = strings.TrimSpace(iface); iface != "" && !seen[iface] {
			nextSet[iface] = true
			seen[iface] = true
			union = append(union, iface)
		}
	}
	hasDropped := false
	for _, iface := range active {
		if iface = strings.TrimSpace(iface); iface != "" {
			if !nextSet[iface] {
				hasDropped = true
			}
			if !seen[iface] {
				seen[iface] = true
				union = append(union, iface)
			}
		}
	}
	next.Interfaces = union
	return next, hasDropped
}

func (d *Daemon) acquireRouteLease(route netfilter.TProxyRoute) (func() error, error) {
	lease, err := route.AcquireLease()
	return d.recordRouteLease(route, lease, err)
}

// recordRouteLease keeps ownership of objects left behind by a failed
// acquisition, so that later reconciliation or shutdown retries their release.
func (d *Daemon) recordRouteLease(route netfilter.TProxyRoute, lease *netfilter.TProxyRouteLease, err error) (func() error, error) {
	if lease == nil {
		return nil, err
	}
	d.routeLease = lease
	if err != nil {
		d.route, d.routeRelease, d.routeReleasePending = route, lease.Release, true
		return nil, err
	}
	return lease.Release, nil
}

// acquireRouteLocked takes a new lease; the previous one must be released first.
func (d *Daemon) acquireRouteLocked(route netfilter.TProxyRoute) error {
	release, err := d.acquireTProxyRoute(route)
	if err != nil {
		return err // recordRouteLease keeps any residual ownership.
	}
	d.route, d.routeRelease = route, release
	return nil
}

// canReconcileRouteLocked reports whether the current lease can move to route
// by changing only its ingress rules, keeping unaffected interfaces routed.
func (d *Daemon) canReconcileRouteLocked(route netfilter.TProxyRoute) bool {
	return len(route.Interfaces) != 0 && d.routeLease != nil && d.routeRelease != nil && !d.routeReleasePending &&
		d.route.Mark == route.Mark && d.route.Table == route.Table
}

func (d *Daemon) reconcileRouteLocked(route netfilter.TProxyRoute) error {
	if err := d.reconcileTProxyRoute(d.routeLease, route); err != nil {
		// The lease may own rules outside both ingress sets. An empty set
		// matches no wanted route, so even a rollback reconciles it again.
		d.route.Interfaces = nil
		return err
	}
	d.route = route
	return nil
}

// inspectCandidateRoute projects cleanup only if Apply will release the
// current lease, and never exempts objects only borrowed by that lease.
func (d *Daemon) inspectCandidateRoute(route netfilter.TProxyRoute) error {
	if len(route.Interfaces) == 0 {
		// Activation without ingress releases the whole lease before retiring
		// a legacy rule, even if a failed reconciliation cleared d.route.
		var retiring *netfilter.TProxyRouteLease
		if d.routeRelease != nil {
			retiring = d.routeLease
		}
		return route.PreflightLegacyRetirement(retiring)
	}
	var retiring *netfilter.TProxyRouteLease
	if d.routeRelease != nil && ((!route.Equal(d.route) && !d.canReconcileRouteLocked(route)) || (d.apply.isStartupBlockedLocked() && d.routeReleasePending)) {
		retiring = d.routeLease
	}
	return route.Preflight(retiring)
}
