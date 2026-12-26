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

// commitProtectedInterceptionLocked changes the route and firewall only after
// the candidate core and DNS dependencies are ready.
func (d *Daemon) commitProtectedInterceptionLocked(ctx context.Context, cfg *model.Config, topo topology.Topology, plan netfilter.Plan, timing startupTiming) error {
	newRoute := tproxyRouteFor(cfg, plan.Interfaces)
	tproxy := cfg.Intercept.Mode == model.InterceptTProxy
	wantRoute := tproxy && len(plan.Interfaces) != 0
	oldNFT, newNFT := isNativeNFT(d.plan), isNativeNFT(plan)
	if err := d.detachPreviousProtectedFirewallLocked(ctx, plan, newRoute, wantRoute); err != nil {
		return err
	}
	releaseAfterCommit := oldNFT && newNFT && !tproxy
	if err := d.prepareProtectedPolicyRouteLocked(newRoute, wantRoute, releaseAfterCommit, timing); err != nil {
		return err
	}
	if tproxy && !wantRoute {
		if err := d.retireLegacyTProxyRoute(newRoute); err != nil {
			return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
		}
	}

	d.plan = plan
	d.topology = topo
	d.scopeBoundIfIndex = topo.ScopeIfIndex
	d.apply.clearRollbackLocked() // The plan and dependencies are ready; firewall-only retries are safe.
	phase := timing.begin("firewall")
	err := d.installFirewall(ctx)
	timing.end("firewall", phase, err == nil)
	if err != nil {
		return d.failedProtectedFirewallInstallLocked(err, newNFT)
	}
	if releaseAfterCommit {
		return d.releasePreviousProtectedRouteLocked()
	}
	return nil
}

// prepareProtectedPolicyRouteLocked reuses a matching lease, updates its ingress,
// or replaces it before publishing the candidate plan. An atomic native downgrade keeps its
// old lease until the replacement firewall has been verified.
func (d *Daemon) prepareProtectedPolicyRouteLocked(route netfilter.TProxyRoute, wantRoute, releaseAfterCommit bool, timing startupTiming) error {
	if releaseAfterCommit || (wantRoute && d.routeRelease != nil && d.route.Equal(route)) {
		return nil
	}
	update := d.reconcileRouteLocked
	if !wantRoute || !d.canReconcileRouteLocked(route) {
		if err := d.releasePreviousProtectedRouteLocked(); err != nil || !wantRoute {
			return err
		}
		update = d.acquireRouteLocked
	}
	phase := timing.begin("TPROXY policy route")
	err := update(route)
	timing.end("TPROXY policy route", phase, err == nil)
	if err != nil {
		return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
	}
	return nil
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
