package daemon

import (
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// tproxyRouteFor scopes policy routing to the eligible ingress interfaces, not
// all configured ones: an interface protected as WAN must not keep a rule.
func tproxyRouteFor(cfg *model.Config, ingress []string) netfilter.TProxyRoute {
	return netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable, Interfaces: ingress}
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
