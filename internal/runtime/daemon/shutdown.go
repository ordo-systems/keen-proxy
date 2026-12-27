package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// shutdownRuntime removes interception before stopping the services it depends on
// and restores the process memory limit captured at initialization.
func (d *Daemon) shutdownRuntime() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.cancelGeoUpdateLocked(context.Canceled)
	if g := d.domainGeneration.Load(); g != nil {
		g.cancel()
	}
	err := d.stopInterceptionLocked()
	d.geo.set.Close()
	d.geo.cats.Close()
	d.geo.set, d.geo.cats = nil, nil
	d.apply.restoreBaselineMemoryLimitLocked()
	return err
}

// stopInterceptionLocked detaches firewall and routing state before closing listeners.
func (d *Daemon) stopInterceptionLocked() error {
	d.dnsAdmission.Suspend()
	d.dnsResumeAfterFirewall = false
	var firewallErr, routeErr error
	if d.planOn || d.planPending || d.planDetachPending || d.apply.rollbackPendingLocked() != nil || d.scopeMayExist {
		if err := d.removeFirewall(); err != nil {
			d.log.Warn("remove rules", "reason", configFailureReason(atConfigStage(err, "firewall cleanup")))
			firewallErr = fmt.Errorf("remove rules: %w", err)
		}
	}
	if err := d.removeRouteLocked(); err != nil {
		d.log.Warn("remove TPROXY route", "reason", configFailureReason(atConfigStage(err, "policy route cleanup")))
		routeErr = fmt.Errorf("remove TPROXY route: %w", err)
	}
	d.closeDNSLocked()
	d.eng.Close()
	d.clearBoundClientFenceLocked()
	d.scopeBoundIfIndex = 0
	return errors.Join(firewallErr, routeErr)
}

func (d *Daemon) removeRouteLocked() error {
	if d.routeRelease == nil {
		return nil
	}
	if err := d.routeRelease(); err != nil {
		d.routeReleasePending = true
		return err
	}
	d.routeRelease = nil
	d.routeReleasePending = false
	return nil
}

// restoreInactiveLocked tears down a failed first activation without activating
// the saved configuration that was intentionally skipped at startup.
func (d *Daemon) restoreInactiveLocked(cfg *model.Config) {
	_ = d.stopInterceptionLocked()
	d.apply.restoreActiveMemoryLimitLocked()
	if !d.planDetachPending {
		d.plan = netfilter.Plan{}
	}
	d.ndms.accepted = ndmsRouting{}
	if !slices.Equal(d.cfg.GeoIP.Databases, cfg.GeoIP.Databases) {
		d.reloadGeoLocked(cfg)
	}
	d.cfg = cfg
	d.rebuildLocalDNSLocked()
	d.failover.setChainsLocked(nil)
	d.subscriptions.setChainsLocked(nil)
	d.apply.setServerHostsLocked(nil)
	_ = d.reselectLocked()
	d.filters.Configure(cfg.Filters)
	d.resetDomainGeneration()
}
