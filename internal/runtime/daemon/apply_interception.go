package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// errPostCommitRouteCleanup marks policy-route prune/release failures that
// happen after the replacement firewall has already been installed and verified.
var errPostCommitRouteCleanup = errors.New("post-commit TPROXY policy route cleanup")

// commitProtectedInterceptionLocked changes the route and firewall only after
// the candidate core and DNS dependencies are ready.
func (d *Daemon) commitProtectedInterceptionLocked(ctx context.Context, cfg *model.Config, topo topology.Topology, plan netfilter.Plan, timing startupTiming) error {
	newRoute := tproxyRouteFor(cfg, plan.Interfaces)
	tproxy := cfg.Intercept.Mode == model.InterceptTProxy
	wantRoute := tproxy && len(plan.Interfaces) != 0
	oldNFT, newNFT := isNativeNFT(d.plan), isNativeNFT(plan)
	detached := d.protectedFirewallNeedsDetachLocked(plan, newRoute, wantRoute)
	if err := d.detachPreviousProtectedFirewallLocked(ctx, plan, newRoute, wantRoute); err != nil {
		return err
	}
	previousPlan := d.plan
	if detached {
		previousPlan = netfilter.Plan{}
	}
	releaseAfterCommit := !wantRoute && !detached && (d.plan.Mode == model.InterceptTProxy || (oldNFT && newNFT))
	preRoute, pruneAfterCommit, err := d.prepareProtectedPolicyRouteLocked(previousPlan, newRoute, wantRoute, releaseAfterCommit, timing)
	if err != nil {
		return err
	}
	if tproxy && !wantRoute && !releaseAfterCommit {
		if err := d.retireLegacyTProxyRoute(newRoute); err != nil {
			return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
		}
	}

	d.plan = plan
	d.topology = topo
	d.scopeBoundIfIndex = topo.ScopeIfIndex
	d.apply.clearRollbackLocked() // The plan and dependencies are ready; firewall-only retries are safe.
	phase := timing.begin("firewall")
	err = d.installFirewallWithOptions(ctx, firewallInstallOptions{
		preRoute:        preRoute,
		deferRouteClear: releaseAfterCommit,
	})
	timing.end("firewall", phase, err == nil)
	if err != nil {
		return d.failedProtectedFirewallInstallLocked(err, newNFT)
	}
	if releaseAfterCommit {
		if err := d.releasePreviousProtectedRouteLocked(); err != nil {
			return fmt.Errorf("%w: %w", errPostCommitRouteCleanup, err)
		}
		if tproxy && !wantRoute {
			if err := d.retireLegacyTProxyRoute(newRoute); err != nil {
				d.planPending = true
				d.firewallRun.failed("route_cleanup_failed")
				return fmt.Errorf("%w: %w", errPostCommitRouteCleanup, atConfigStage(err, "retire previous TPROXY policy route"))
			}
		}
		return nil
	}
	if pruneAfterCommit {
		phase := timing.begin("TPROXY policy route")
		err := d.reconcileRouteLocked(newRoute)
		timing.end("TPROXY policy route", phase, err == nil)
		if err != nil {
			d.firewallRun.failed("route_cleanup_failed")
			return fmt.Errorf("%w: %w", errPostCommitRouteCleanup, atConfigStage(err, "prune previous TPROXY policy route"))
		}
	}
	return nil
}

// prepareProtectedPolicyRouteLocked reuses a matching lease, updates its ingress,
// or replaces it before publishing the candidate plan. Transitions that keep old
// TPROXY hooks installed retain their lease until the replacement firewall has
// been verified. When a reconcilable lease drops ingress interfaces, it reconciles
// to the union of active and new interfaces first and asks the caller to prune
// the dropped interfaces only after firewall install succeeds.
func (d *Daemon) prepareProtectedPolicyRouteLocked(previousPlan netfilter.Plan, route netfilter.TProxyRoute, wantRoute, releaseAfterCommit bool, timing startupTiming) (netfilter.TProxyRoute, bool, error) {
	if releaseAfterCommit || (wantRoute && d.routeRelease != nil && d.route.Equal(route)) {
		return netfilter.TProxyRoute{}, false, nil
	}
	target := route
	pruneAfterCommit := false
	update := d.reconcileRouteLocked
	if !wantRoute || !d.canReconcileRouteLocked(route) {
		if err := d.releasePreviousProtectedRouteLocked(); err != nil || !wantRoute {
			return netfilter.TProxyRoute{}, false, err
		}
		update = d.acquireRouteLocked
	} else if union, hasDropped := unionTProxyRoute(d.activeTProxyInterfacesLocked(previousPlan), route); hasDropped {
		target = union
		pruneAfterCommit = true
	}
	phase := timing.begin("TPROXY policy route")
	err := update(target)
	timing.end("TPROXY policy route", phase, err == nil)
	if err != nil {
		return netfilter.TProxyRoute{}, false, fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
	}
	if pruneAfterCommit {
		return target, true, nil
	}
	return netfilter.TProxyRoute{}, false, nil
}

// detachPreviousProtectedFirewallLocked leaves the old native table installed
// until its atomic replacement commits, unless the policy route must change first.
func (d *Daemon) detachPreviousProtectedFirewallLocked(ctx context.Context, plan netfilter.Plan, newRoute netfilter.TProxyRoute, wantRoute bool) error {
	oldNFT, newNFT := isNativeNFT(d.plan), isNativeNFT(plan)
	if d.protectedFirewallNeedsDetachLocked(plan, newRoute, wantRoute) {
		if err := d.removePlanFirewall(); err != nil {
			return atConfigStage(fmt.Errorf("remove previous interception: %w", err), "remove previous interception")
		}
	}
	if newNFT && !oldNFT && !d.apply.startingInterceptionLocked() {
		// Check compatibility jumps only once the old backend's active hooks
		// have been detached; before then they are expected to be present.
		return atConfigStage(d.detachResidualLegacyLocked(ctx), "detach residual legacy interception rules")
	}
	return nil
}

// protectedFirewallNeedsDetachLocked preserves atomic native updates unless
// they must retire the old hooks before replacing a live policy route. An
// ingress-only change keeps the shared route, so the hooks can stay.
func (d *Daemon) protectedFirewallNeedsDetachLocked(plan netfilter.Plan, route netfilter.TProxyRoute, wantRoute bool) bool {
	if d.plan.Mode == "" {
		return false
	}
	switch {
	case isNativeNFT(d.plan) != isNativeNFT(plan):
		return true // A backend switch cannot have both sets of hooks installed.
	case isNativeNFT(plan):
		return wantRoute && d.routeRelease != nil && !route.Equal(d.route) && !d.canReconcileRouteLocked(route)
	default:
		return d.plan.Mode != plan.Mode
	}
}

// releasePreviousProtectedRouteLocked reports failed cleanup without losing the lease.
func (d *Daemon) releasePreviousProtectedRouteLocked() error {
	if err := d.removeRouteLocked(); err != nil {
		d.firewallRun.failed("route_cleanup_failed")
		return atConfigStage(err, "release previous TPROXY policy route")
	}
	return nil
}

// failedProtectedFirewallInstallLocked keeps a safe prior atomic installation
// intact while fencing or removing rules that cannot safely be left in place.
func (d *Daemon) failedProtectedFirewallInstallLocked(err error, newNFT bool) error {
	if errors.Is(err, engine.ErrFakeIPStore) {
		d.dependenciesPending = true
		return atConfigStage(err, "provision FakeIP address book")
	}
	if d.fakeIPWithoutIngress() {
		// A failed empty plan must not leave the prior LAN redirects active
		// or reopen forwarding of previously issued synthetic addresses.
		if cleanupErr := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("detach failed interception: %w", cleanupErr))
		}
	} else if !newNFT && !d.apply.isStartupBlockedLocked() && d.plan.OpenWrtScope == nil && !d.scopeMayExist {
		if cleanupErr := d.removeFirewall(); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove failed interception: %w", cleanupErr))
		}
	}
	d.planPending = true
	return fmt.Errorf("%w: %w", errInstallInterception, err)
}
