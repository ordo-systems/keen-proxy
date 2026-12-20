package daemon

import "github.com/ordo-systems/keen-proxy/internal/platform/netfilter"

func (d *Daemon) acquireRouteLease(route netfilter.TProxyRoute) (func() error, error) {
	lease, err := route.AcquireLease()
	if err != nil {
		return nil, err
	}
	d.routeLease = lease
	return lease.Release, nil
}

// inspectCandidateRoute projects cleanup only if Apply will release the
// current lease, and never exempts objects only borrowed by that lease.
func (d *Daemon) inspectCandidateRoute(route netfilter.TProxyRoute) error {
	var retiring *netfilter.TProxyRouteLease
	if d.routeRelease != nil && (route != d.route || (d.apply.isStartupBlockedLocked() && d.routeReleasePending)) {
		retiring = d.routeLease
	}
	return route.Preflight(retiring)
}
