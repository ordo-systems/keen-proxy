package daemon

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

// applyProtectedLocked prepares dependencies before committing interception.
// The caller holds d.mu, owns rollback, and decides when to resume DNS admission.
func (d *Daemon) applyProtectedLocked(ctx context.Context, cfg *model.Config, topo topology.Topology, routing ndmsRouting, preflight bool) error {
	return d.applyProtectedWithNDMSDNSLocked(ctx, cfg, topo, routing, preflight, ndmsDNSPoll{})
}

func (d *Daemon) applyProtectedWithNDMSDNSLocked(ctx context.Context, cfg *model.Config, topo topology.Topology, routing ndmsRouting, preflight bool, dnsPoll ndmsDNSPoll) error {
	prev := d.cfg
	var timing startupTiming
	if d.apply.startingInterceptionLocked() {
		timing.log = d.log
	}
	phase := timing.begin("compile configuration")
	out, err := d.compileConfigLocked(cfg, topo, routing)
	timing.end("compile configuration", phase, err == nil)
	if err != nil {
		return atConfigStage(err, "compile configuration")
	}
	if err := d.prepareProtectedFirewallLocked(ctx, cfg, out.Plan, preflight); err != nil {
		return err
	}

	rebindScope := d.scopeDeviceChanged(topo)
	var restoreMemory bool
	defer func() {
		if restoreMemory {
			d.apply.restoreActiveMemoryLimitLocked()
		}
	}()
	restarted, err := d.applyProtectedCoreWithNDMSDNSLocked(ctx, prev, cfg, out, rebindScope, timing, &restoreMemory, dnsPoll)
	if err != nil {
		return err
	}
	if err := d.reconcileProtectedDNSLocked(cfg, topo.PrimaryIfIndex, out.Plan, rebindScope, restarted, timing); err != nil {
		return err
	}
	if err := d.commitProtectedInterceptionLocked(ctx, cfg, topo, out.Plan, timing); err != nil {
		return err
	}
	if !d.apply.isStartupBlockedLocked() {
		d.commitMemoryLimit(cfg)
	}
	d.ndms.accepted = routing
	restoreMemory = false
	return nil
}

// prepareProtectedFirewallLocked validates migrations before retiring residual hooks.
func (d *Daemon) prepareProtectedFirewallLocked(ctx context.Context, cfg *model.Config, plan netfilter.Plan, preflight bool) error {
	if preflight && isNativeNFT(plan) {
		if err := d.preflightNFTLocked(ctx, plan); err != nil {
			return err
		}
		if d.apply.startingInterceptionLocked() {
			if err := d.detachResidualLegacyLocked(ctx); err != nil {
				return fmt.Errorf("%w: %w", errInstallInterception, err)
			}
		}
	}
	if !d.switchingToIPTablesLocked(cfg) {
		return nil
	}
	return d.prepareProtectedIPTablesMigrationLocked(ctx, plan, preflight)
}

func (d *Daemon) prepareProtectedIPTablesMigrationLocked(ctx context.Context, plan netfilter.Plan, preflight bool) error {
	if preflight {
		// Validate the full candidate while native rules, listeners and
		// policy routing are still in place.
		if err := d.preflightIPTablesMigrationLocked(ctx, plan); err != nil {
			return err
		}
	}
	if d.apply.isStartupBlockedLocked() {
		return d.retryInactiveFirewallCleanupLocked(ctx)
	}
	if d.planDetachPending {
		return atConfigStage(d.detachFirewallLocked(ctx, firewallDetachTimeout), "detach residual native interception rules")
	}
	return nil
}

// applyProtectedCoreLocked publishes dependencies only after the restart gate.
// restoreMemory is armed after staging so the caller can restore the process limit on failure.
func (d *Daemon) applyProtectedCoreLocked(ctx context.Context, prev, cfg *model.Config, out compile.Output, rebindScope bool, timing startupTiming, restoreMemory *bool) (bool, error) {
	return d.applyProtectedCoreWithNDMSDNSLocked(ctx, prev, cfg, out, rebindScope, timing, restoreMemory, ndmsDNSPoll{})
}

func (d *Daemon) applyProtectedCoreWithNDMSDNSLocked(ctx context.Context, prev, cfg *model.Config, out compile.Output, rebindScope bool, timing startupTiming, restoreMemory *bool, dnsPoll ndmsDNSPoll) (bool, error) {
	var coreStarted time.Time
	prepare := func() error {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return err
		}
		*restoreMemory = true
		err := d.publishProtectedDependenciesLocked(ctx, prev, cfg, out, rebindScope, timing, dnsPoll)
		if err == nil {
			// The engine reads the freshly published rule sets after prepare returns.
			coreStarted = timing.begin(engineApplyStage)
		}
		return err
	}
	coreCtx := engine.WithPostStartHook(ctx, d.reselectBeforeAdmission)
	if rebindScope {
		coreCtx = engine.WithForcedRestart(coreCtx)
	}
	restarted, err := d.eng.ApplyPrepared(coreCtx, out.SingBox, prepare)
	if !coreStarted.IsZero() {
		timing.end(engineApplyStage, coreStarted, err == nil)
	}
	if err != nil {
		if *restoreMemory {
			d.dependenciesPending = true
		}
		var staged *configStageError
		if errors.As(err, &staged) {
			return false, err
		}
		return false, atConfigStage(err, engineApplyStage)
	}
	return d.publishProtectedCorePolicyLocked(prev, cfg, restarted)
}

// publishProtectedCorePolicyLocked accepts prepared policy only after the
// engine call has released its lock and any unchanged-core reselection succeeds.
func (d *Daemon) publishProtectedCorePolicyLocked(prev, cfg *model.Config, restarted bool) (bool, error) {
	if restarted && prev != nil && !d.apply.isStartupBlockedLocked() {
		d.apply.setCoreRestartedLocked(true)
		d.log.Info("sing-box core restarted with new configuration")
	} else if !restarted {
		// A manual pick may change even when the compiled bytes do not.
		if err := d.reselectLocked(); err != nil {
			return false, atConfigStage(err, engineApplyStage)
		}
		d.publishRouteMetadataLocked()
	}
	d.dependenciesPending = false
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	d.filters.Configure(cfg.Filters)
	return restarted, nil
}

// publishProtectedDependenciesLocked runs inside the engine's prepare callback;
// it must not call back into the engine while the engine mutex is held.
func (d *Daemon) publishProtectedDependenciesLocked(ctx context.Context, prev, cfg *model.Config, out compile.Output, rebindScope bool, timing startupTiming, dnsPoll ndmsDNSPoll) error {
	d.dnsAdmission.Suspend()
	d.invalidateFakeIP()
	d.dnsResumeAfterFirewall = false
	if rebindScope {
		// Fence only the scope. Leave the ordinary entry jumps in place across
		// the shared-core restart so other clients cannot fall through to direct.
		guardCtx, cancel := context.WithTimeout(ctx, firewallDetachTimeout)
		err := d.opt.Firewall.GuardOpenWrtScope(guardCtx, d.installedScope)
		cancel()
		if err != nil {
			return atConfigStage(fmt.Errorf("guard scope before rebinding listeners: %w", err), "guard scope before rebinding listeners")
		}
	}
	// Publishing can change the old plan's dependencies before iptables.
	d.planPending = false
	d.resetDomainGeneration()
	if prev != nil && (d.apply.isStartupBlockedLocked() || d.apply.rollbackPendingLocked() != nil || d.geo.countryErr != nil || d.geo.categoryErr != nil || !slices.Equal(prev.GeoIP.Databases, cfg.GeoIP.Databases)) {
		d.reloadGeoLocked(cfg)
	}
	if dnsPoll.polled && d.ndmsDNS.generation == dnsPoll.generation {
		d.ndmsDNS.observe(dnsPoll.hosts, dnsPoll.reason)
	} else if !cfg.DNS.NDMSRecords {
		if d.ndmsDNS.loaded || d.ndmsDNS.reason != "" || (prev != nil && prev.DNS.NDMSRecords) {
			d.ndmsDNS.clear()
		}
	} else if prev != nil && prev.DNS.NDMSRecords != cfg.DNS.NDMSRecords {
		d.ndmsDNS.generation++
	}
	d.cfg = cfg
	d.rebuildLocalDNSLocked()
	d.apply.setCoreRestartedLocked(false)
	phase := timing.begin("publish rule sets")
	err := d.publishCompiledLocked(out)
	timing.end("publish rule sets", phase, err == nil)
	return atConfigStage(err, "publish rule sets")
}

// reconcileProtectedDNSLocked readies the listeners without opening admission.
func (d *Daemon) reconcileProtectedDNSLocked(cfg *model.Config, primaryIfIndex int, plan netfilter.Plan, rebindScope, restarted bool, timing startupTiming) error {
	if plan.FakeIP && len(plan.Interfaces) == 0 {
		d.closeDNSLocked() // never expose a FakeIP listener on an excluded device
		return nil
	}
	if !d.protectedDNSNeedsRestartLocked(cfg, primaryIfIndex, plan.FakeIP, rebindScope, restarted) {
		return nil
	}
	d.closeDNSLocked()
	phase := timing.begin("DNS listener")
	err := d.startDNS(primaryIfIndex)
	timing.end("DNS listener", phase, err == nil)
	if err != nil {
		return atConfigStage(fmt.Errorf("DNS: %w", err), "DNS listener")
	}
	return nil
}

// protectedDNSNeedsRestartLocked checks runtime readiness before reading the
// retained listener policy, which is absent when there is no listener.
func (d *Daemon) protectedDNSNeedsRestartLocked(cfg *model.Config, primaryIfIndex int, fakeIP, rebindScope, restarted bool) bool {
	if d.dns == nil || d.apply.rollbackPendingLocked() != nil || rebindScope ||
		(restarted && cfg.DNS.Route == "connection") ||
		(cfg.OpenWrtScope != nil && d.dnsScoped == nil) {
		return true
	}
	prev := d.dnsPolicy
	return d.protectedDNSBindingChangedLocked(prev, cfg, primaryIfIndex, fakeIP) || protectedDNSPolicyChanged(prev, cfg)
}

// protectedDNSBindingChangedLocked compares the address family, scope and
// physical interface needed by the bound inlets.
func (d *Daemon) protectedDNSBindingChangedLocked(prev, cfg *model.Config, primaryIfIndex int, fakeIP bool) bool {
	return !reflect.DeepEqual(prev.OpenWrtScope, cfg.OpenWrtScope) ||
		(len(prev.LAN.AdditionalInterfaces) != 0) != (len(cfg.LAN.AdditionalInterfaces) != 0) ||
		(fakeIP && (prev.LAN.Interface != cfg.LAN.Interface || d.dnsBoundIfIndex != primaryIfIndex))
}

// protectedDNSPolicyChanged checks the policy captured when the listener started.
func protectedDNSPolicyChanged(prev, cfg *model.Config) bool {
	return dnsFrontendChanged(prev.DNS, cfg.DNS) || dnsGroupsChanged(prev.Groups, cfg.Groups) ||
		dnsRouterVPNPolicyChanged(prev, cfg) ||
		(cfg.DNS.Route == "connection" && dnsOutboundPrefix(prev, cfg.DNS.Connection) != dnsOutboundPrefix(cfg, cfg.DNS.Connection))
}
