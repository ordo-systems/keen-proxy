package daemon

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/ndms"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

// watch refreshes topology and neighbor addresses and restores missing interception rules.
func (d *Daemon) watch(ctx context.Context) {
	snapshot, reason := d.pollNDMS(ctx)
	d.mu.Lock()
	pollDNS := d.cfg != nil && d.cfg.DNS.NDMSRecords
	dnsGen := d.ndmsDNS.generation
	d.mu.Unlock()
	var (
		dnsHosts  []ndms.DNSHost
		dnsReason string
	)
	if pollDNS {
		dnsHosts, dnsReason = d.pollNDMSDNS(ctx)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	defer func() { d.publishClientsLocked(time.Now()) }()
	if ctx.Err() != nil {
		return
	}
	d.ndms.observe(snapshot, reason)
	if pollDNS && d.cfg != nil && d.cfg.DNS.NDMSRecords && d.ndmsDNS.generation == dnsGen {
		d.ndmsDNS.observe(dnsHosts, dnsReason)
		if d.rebuildLocalDNSLocked() {
			d.resetDomainGeneration()
			if !d.apply.isStartupBlockedLocked() {
				d.writeDNSLocked()
			}
			d.wakeDomains()
		}
	}
	if d.apply.isStartupBlockedLocked() {
		_ = d.retryInactiveFirewallCleanupLocked(ctx)
		return // discovery is still useful in management-only mode
	}
	if prev, rollbackIngress := d.apply.rollbackLocked(); prev != nil {
		// Restore the previous snapshot before allowing neighbor refresh
		// or firewall-only repair to update the plan.
		retryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		// Rollback may stay pending while the previous ingress is unavailable.
		// Keep its detached guard alive without depending on an fw4 event.
		d.ensureDetachedScopeGuard(retryCtx)
		if err := d.restoreConfigurationLocked(retryCtx, prev, rollbackIngress, nil); err != nil {
			d.log.Error("retry previous configuration", "reason", configFailureReason(err))
		}
		return
	}
	if d.plan.Mode != model.InterceptTProxy && d.routeReleasePending {
		if err := d.removeRouteLocked(); err != nil {
			d.log.Warn("retry residual TPROXY route cleanup", "err", err)
		}
	}
	topo, ok := d.refreshTopologyLocked(ctx)
	if !ok {
		return
	}
	d.refreshWatchdogNeighborsLocked(ctx, topo)
}

// refreshWatchdogNeighborsLocked builds a candidate only when routing inputs
// changed or an earlier compile needs retry. Otherwise repair the accepted plan.
func (d *Daemon) refreshWatchdogNeighborsLocked(ctx context.Context, topo topology.Topology) {
	n := d.readNeighbors(topo.Ingress.Interfaces, len(d.cfg.LAN.AdditionalInterfaces) != 0)
	uniqueChanged := !maps.Equal(n.Unique, d.neighbors.Unique)
	routing, ndmsChanged := d.runtimeNDMSCandidateLocked(d.cfg)
	if !ndmsChanged {
		// Raw host IDs may change without changing the installed projection.
		d.ndms.accepted = routing
	}
	changed := ndmsChanged || d.neighborUpdatePending || uniqueChanged ||
		!maps.EqualFunc(n.Multiple, d.neighbors.Multiple, slices.Equal) ||
		!maps.EqualFunc(n.Aliases, d.neighbors.Aliases, slices.Equal)
	if !changed {
		d.checkFirewall(ctx, "watchdog")
		return
	}
	previous := d.neighbors
	d.neighbors = n
	out, err := d.compileRuntimeConfigLocked(d.cfg, topo, routing, d.currentScopeGuard())
	if err != nil {
		d.neighbors = previous
		d.rejectWatchdogNeighborCompileLocked(ctx, err)
		return
	}
	d.neighborUpdatePending = false
	if !d.applyWatchdogNeighborCoreLocked(ctx, out, previous, ndmsChanged) {
		return
	}
	d.commitWatchdogNeighborPlanLocked(ctx, out.Plan, previous, routing, ndmsChanged, uniqueChanged)
}

// rejectWatchdogNeighborCompileLocked marks ARP for retry. A budget rejection
// can fence retired sources, but the last accepted firewall can still be repaired.
func (d *Daemon) rejectWatchdogNeighborCompileLocked(ctx context.Context, err error) {
	d.neighborUpdatePending = true
	d.log.Error("recompile", "err", err)
	if errors.Is(err, compile.ErrIngressRuleBudget) {
		var rejected *compile.IngressRuleBudgetMembership
		if errors.As(err, &rejected) {
			d.quarantineStaleBoundSourcesLocked(rejected.Members)
		}
		d.checkFirewall(ctx, "watchdog")
	}
}

// applyWatchdogNeighborCoreLocked publishes before replacing the core. An
// ordinary file-backed update may still proceed when core replacement fails.
func (d *Daemon) applyWatchdogNeighborCoreLocked(ctx context.Context, out compile.Output, previous devices.Neighbors, ndmsChanged bool) bool {
	if out.InlineClientRules {
		d.quarantineStaleBoundSourcesLocked(out.BoundClientMembers)
	}
	// Keep DNS from answering through the old policy after rule-set
	// publication or a core restart changes that policy's dependencies.
	d.fenceFakeIPRecoveryLocked()
	previousChains := d.failover.chainsLocked()
	if err := d.publishCompiledLocked(out); err != nil {
		d.neighbors = previous
		d.dependenciesPending = true
		d.log.Error("publish address update", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return false
	}
	previousCore := d.eng.Generation()
	// Ordinary addresses reload through watched files. With Direct
	// source binding the entire class snapshot swaps with the core.
	restarted, err := d.applyCoreLocked(ctx, out.SingBox)
	if err == nil {
		if restarted {
			d.log.Warn("sing-box configuration changed after address updates, core restarted")
		}
		return true
	}
	d.log.Error("restart sing-box", "err", err)
	if out.InlineClientRules {
		d.neighbors = previous
		d.failover.setChainsLocked(previousChains)
		d.dependenciesPending = true
		// Keep interception for the accepted plan until retry. It
		// cannot cover a newly learned IP outside that plan.
		d.repairQuarantinedInterceptionLocked(ctx, previousCore)
		return false
	}
	if ndmsChanged || out.Plan.OpenWrtScope != nil || out.Plan.FakeIP {
		d.neighbors = previous
		d.dependenciesPending = true
		d.discardUnsafePlanLocked(ctx)
		return false
	}
	return true
}

// commitWatchdogNeighborPlanLocked admits a changed NDMS projection only after
// installation. Ordinary address changes can leave the plan for firewall retry.
func (d *Daemon) commitWatchdogNeighborPlanLocked(ctx context.Context, plan netfilter.Plan, previous devices.Neighbors, routing ndmsRouting, ndmsChanged, uniqueChanged bool) {
	currentUnique := d.neighbors.Unique
	previousPlan := d.plan
	d.plan = plan
	if ndmsChanged {
		// A firewall-only retry must never promote a rejected overlay.
		// Rebuild the last accepted dependencies before admitting traffic.
		if err := d.installFirewallWithPrevious(ctx, previousPlan); err != nil {
			if errors.Is(err, errPostCommitRouteCleanup) {
				if ctx.Err() == nil {
					d.log.Warn("post-commit TPROXY policy route cleanup failed; keeping verified firewall for watchdog retry", "err", err)
				}
			} else {
				d.neighbors, d.plan = previous, previousPlan
				d.dependenciesPending = true
				d.log.Error("NDMS routing update could not be installed")
				d.discardUnsafePlanLocked(ctx)
				return
			}
		}
		d.ndms.accepted = routing
	}
	if uniqueChanged {
		if details := neighborsChange(previous.Unique, currentUnique); details != "" {
			d.audit("watchdog", "Device addresses updated", "clients", "info", details)
		}
	}
	if d.planPending {
		d.checkFirewall(ctx, "watchdog")
		return
	}
	if !ndmsChanged {
		if err := d.installFirewallWithPrevious(ctx, previousPlan); err != nil {
			if errors.Is(err, errPostCommitRouteCleanup) {
				if ctx.Err() == nil {
					d.log.Warn("post-commit TPROXY policy route cleanup failed; keeping verified firewall for watchdog retry", "err", err)
				}
			} else {
				if ctx.Err() == nil {
					d.log.Error("rule update", "err", err)
				}
				return
			}
		}
	}
	d.clearBoundClientFenceLocked()
	// A FakeIP install includes verification; other pending DNS
	// recovery still belongs to the existing firewall checks.
	if d.recoveringFakeIPDNS() {
		d.resumeDNSAfterFirewallLocked()
	}
}

// discardUnsafePlanLocked confirms removal of entry jumps after a failed
// topology-driven update. Rules built from the previous snapshot may still
// intercept traffic that is no longer eligible.
func (d *Daemon) discardUnsafePlanLocked(ctx context.Context) {
	d.planPending = true
	d.fenceFakeIPRecoveryLocked()
	if !d.planOn && !d.planDetachPending {
		if d.recoveringFakeIPDNS() {
			d.keepFakeIPPoolGuard(ctx)
		}
		return
	}
	if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
		d.log.Warn("detach stale interception", "err", err)
	}
}
