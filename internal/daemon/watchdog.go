package daemon

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
)

// watch refreshes topology and neighbor addresses and restores missing interception rules.
func (d *Daemon) watch(ctx context.Context) {
	snapshot, reason := d.pollNDMS(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	defer func() { d.publishClientsLocked(time.Now()) }()
	if ctx.Err() != nil {
		return
	}
	d.ndms.observe(snapshot, reason)
	if d.startupBlocked != nil {
		_ = d.retryInactiveFirewallCleanupLocked(ctx)
		return // discovery is still useful in management-only mode
	}
	if prev := d.rollbackPending; prev != nil {
		// Restore the previous snapshot before allowing neighbor refresh
		// or firewall-only repair to update the plan.
		retryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		// Rollback may stay pending while the previous ingress is unavailable.
		// Keep its detached guard alive without depending on an fw4 event.
		d.ensureDetachedScopeGuard(retryCtx)
		if err := d.restoreConfigurationLocked(retryCtx, prev, d.rollbackIngress, nil); err != nil {
			d.log.Error("retry previous configuration", "reason", configFailureReason(err))
		}
		return
	}
	topology, ok := d.refreshTopologyLocked(ctx)
	if !ok {
		return
	}
	n := d.readNeighbors(topology.Ingress.Interfaces, len(d.cfg.LAN.AdditionalInterfaces) != 0)
	uniqueChanged := !maps.Equal(n.Unique, d.neighbors.Unique)
	routing, ndmsChanged := d.runtimeNDMSCandidateLocked(d.cfg)
	if !ndmsChanged {
		// Raw host IDs may change without changing the installed projection.
		d.ndms.accepted = routing
	}
	if ndmsChanged || d.neighborUpdatePending || uniqueChanged ||
		!maps.EqualFunc(n.Multiple, d.neighbors.Multiple, slices.Equal) ||
		!maps.EqualFunc(n.Aliases, d.neighbors.Aliases, slices.Equal) {
		previous := d.neighbors
		d.neighbors = n
		// Compile and publish separately: a rejected compile leaves the
		// accepted artifacts untouched, while a partial publication must stay
		// detached until every rule-set is rewritten.
		out, err := d.compileRuntimeConfigLocked(d.cfg, topology, routing, d.currentScopeGuard())
		if err != nil {
			d.neighbors = previous
			d.neighborUpdatePending = true
			d.log.Error("recompile", "err", err)
			if errors.Is(err, compile.ErrIngressRuleBudget) {
				var rejected *compile.IngressRuleBudgetMembership
				if errors.As(err, &rejected) {
					d.quarantineStaleBoundSourcesLocked(rejected.Members)
				}
				// No files changed; the last accepted plan can still be repaired.
				d.checkFirewall(ctx, "watchdog")
			}
			return
		}
		d.neighborUpdatePending = false
		if out.InlineClientRules {
			d.quarantineStaleBoundSourcesLocked(out.BoundClientMembers)
		}
		// Keep DNS from answering through the old policy after rule-set
		// publication or a core restart changes that policy's dependencies.
		d.fenceFakeIPRecoveryLocked()
		previousChains := d.chains
		if err := d.publishCompiledLocked(out); err != nil {
			d.neighbors = previous
			d.dependenciesPending = true
			d.log.Error("publish address update", "err", err)
			d.discardUnsafePlanLocked(ctx)
			return
		}
		previousPlan := d.plan
		previousCore := d.eng.Generation()
		// Ordinary addresses reload through watched files. With Direct
		// source binding the entire class snapshot swaps with the core.
		if restarted, err := d.applyCoreLocked(ctx, out.SingBox); err != nil {
			d.log.Error("restart sing-box", "err", err)
			if out.InlineClientRules {
				d.neighbors = previous
				d.chains = previousChains
				d.dependenciesPending = true
				// Keep interception for the accepted plan until retry. It
				// cannot cover a newly learned IP outside that plan.
				d.repairQuarantinedInterceptionLocked(ctx, previousCore)
				return
			}
			if ndmsChanged || out.Plan.OpenWrtScope != nil || out.Plan.FakeIP {
				d.neighbors = previous
				d.dependenciesPending = true
				d.discardUnsafePlanLocked(ctx)
				return
			}
		} else if restarted {
			d.log.Warn("sing-box configuration changed after address updates, core restarted")
		}
		d.plan = out.Plan
		if ndmsChanged {
			// A firewall-only retry must never promote a rejected overlay.
			// Rebuild the last accepted dependencies before admitting traffic.
			if err := d.installFirewall(ctx); err != nil {
				d.neighbors, d.plan = previous, previousPlan
				d.dependenciesPending = true
				d.log.Error("NDMS routing update could not be installed")
				d.discardUnsafePlanLocked(ctx)
				return
			}
			d.ndms.accepted = routing
		}
		if uniqueChanged {
			if details := neighborsChange(previous.Unique, n.Unique); details != "" {
				d.audit("watchdog", "Device addresses updated", "clients", "info", details)
			}
		}
		if !ndmsChanged && !d.planPending {
			if err := d.installFirewall(ctx); err != nil {
				if ctx.Err() == nil {
					d.log.Error("rule update", "err", err)
				}
				return
			}
		}
		if !d.planPending {
			d.clearBoundClientFenceLocked()
			// A FakeIP install includes verification; other pending DNS
			// recovery still belongs to the existing firewall checks.
			if d.recoveringFakeIPDNS() {
				d.resumeDNSAfterFirewallLocked()
			}
			return
		}
	}
	d.checkFirewall(ctx, "watchdog")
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
