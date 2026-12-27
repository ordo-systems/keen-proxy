package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
	"github.com/sagernet/sing-box/common/redir"
	"github.com/sagernet/sing/common/control"
)

// prepareTopologyLocked reads one runtime snapshot before replacing the active
// or pending plan. A failed snapshot must not be papered over with a stale view.
func (d *Daemon) prepareTopologyLocked(ctx context.Context, cfg *model.Config, confirmed *topology.Topology) (topology.Topology, error) {
	if err := ctx.Err(); err != nil {
		return topology.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	// A reverse migration must validate tools and rules before attempting
	// any pending native detach. applyProtectedLocked will detach after validation.
	if d.planDetachPending && !d.switchingToIPTablesLocked(cfg) {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			return topology.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
		}
	}
	var topo topology.Topology
	if confirmed != nil {
		topo = *confirmed
		d.logIngress(topo.Ingress)
	} else if startupTopo, ok := d.apply.takeStartupTopologyLocked(); ok {
		topo = startupTopo
	} else {
		var err error
		topo, err = d.readApplyTopology(ctx, cfg)
		if err != nil {
			return topology.Topology{}, err
		}
		d.logIngress(topo.Ingress)
	}
	return validateApplyTopology(cfg, topo)
}

// validateApplyTopology checks the selected snapshot, including confirmed and
// startup snapshots. Scope unavailability takes precedence over FakeIP binding.
func validateApplyTopology(cfg *model.Config, topo topology.Topology) (topology.Topology, error) {
	if topo.ScopeUnavailable != "" {
		return topology.Topology{}, fmt.Errorf("%w: %s", compile.ErrOpenWrtScopeTopology, topo.ScopeUnavailable)
	}
	if topo.PrimaryIfIndex == 0 && len(cfg.FakeIPNames()) != 0 && len(topo.Ingress.Interfaces) != 0 {
		return topology.Topology{}, fmt.Errorf("%w: FakeIP primary LAN interface %q is missing", errProtectionPreflight, cfg.LAN.Interface)
	}
	return topo, nil
}

// readApplyTopology gathers eligibility without changing the installed plan.
func (d *Daemon) readApplyTopology(ctx context.Context, cfg *model.Config) (topology.Topology, error) {
	topo, err := d.readTopologySnapshot(ctx, cfg)
	if err != nil {
		return topology.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	d.normalizeTopology(&topo, cfg.LAN)
	return topo, nil
}

// readTopologySnapshot prefers discovery errors over cancellation during a
// read. Otherwise a canceled caller must not accept even a successful read.
func (d *Daemon) readTopologySnapshot(ctx context.Context, cfg *model.Config) (topology.Topology, error) {
	topo, err := d.readTopology(cfg)
	if err == nil {
		err = ctx.Err()
	}
	return topo, err
}

// normalizeTopology keeps compile-only stubs on the configured interface list
// while preserving an explicitly empty eligible set from the real snapshot.
func (d *Daemon) normalizeTopology(topo *topology.Topology, lan model.LAN) {
	if topo.Ingress.Interfaces == nil {
		topo.Ingress.Interfaces = lan.IngressInterfaces()
	}
}

// logIngress reports why configured interfaces are not intercepted and warns
// when no eligible interface remains. Repeated snapshots stay quiet.
func (d *Daemon) logIngress(selection topology.IngressSelection) {
	var skipped []string
	for _, item := range selection.Skipped {
		skipped = append(skipped, item.Interface+": "+item.Reason)
	}
	notice := strings.Join(skipped, "; ")
	if notice == d.ingressNotice {
		return
	}
	d.ingressNotice = notice
	if notice != "" {
		d.log.Warn("configured LAN ingress not intercepted", "skipped", notice)
	}
	if len(selection.Interfaces) == 0 {
		d.log.Warn("no eligible LAN ingress; interception rules will not match traffic")
	}
}

func (d *Daemon) scopeDeviceChanged(topo topology.Topology) bool {
	return d.scopeBoundIfIndex != 0 && topo.ScopeIfIndex != 0 && d.scopeBoundIfIndex != topo.ScopeIfIndex
}

// refreshTopologyLocked reads one runtime snapshot and reconciles protected
// destinations, eligible ingress interfaces, and pending detaches. An ingress
// change recompiles rules even when no source policy or protected prefix moved,
// because DNS interception is enabled independently of source count.
func (d *Daemon) refreshTopologyLocked(ctx context.Context) (topology.Topology, bool) {
	if ctx.Err() != nil || !d.prepareTopologyRefreshLocked(ctx) {
		return topology.Topology{}, false
	}
	if d.apply.rollbackPendingLocked() != nil || d.cfg == nil || (!d.planOn && !d.planPending && !d.dependenciesPending) {
		return topology.Topology{}, false
	}
	topo, err := d.readTopologySnapshot(ctx, d.cfg)
	if err != nil {
		d.log.Warn("refresh LAN topology", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return topology.Topology{}, false
	}
	return d.reconcileTopologyLocked(ctx, topo, probeScopedTCP, func() error {
		return d.startScopedDNS(d.dnsListenerConfig())
	})
}

// prepareTopologyRefreshLocked repairs stale detaches and their scope guard
// even when rollback or an inactive plan prevents a fresh topology read.
func (d *Daemon) prepareTopologyRefreshLocked(ctx context.Context) bool {
	if d.planDetachPending {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			d.log.Warn("retry stale interception detach", "err", err)
			return false
		}
	}
	return d.ensureDetachedScopeGuard(ctx)
}

// reconcileTopologyLocked prepares listeners and installs dependencies using
// the same normalized snapshot throughout. The caller owns d.mu.
func (d *Daemon) reconcileTopologyLocked(ctx context.Context, topo topology.Topology, probeTCP scopeTCPProbe, startScopedDNS func() error) (topology.Topology, bool) {
	d.normalizeTopology(&topo, d.cfg.LAN)
	d.logIngress(topo.Ingress)
	fakeIPRebound, ok := d.prepareTopologyFakeIPLocked(ctx, topo)
	if !ok {
		return topology.Topology{}, false
	}
	protectedChanged := !slices.Equal(topo.ProtectedPrefixes, d.plan.ProtectedPrefixes)
	scope, err := d.prepareScopeRefreshLocked(ctx, topo, protectedChanged, probeTCP, startScopedDNS)
	if err != nil {
		d.log.Warn("guard OpenWrt scope", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return topology.Topology{}, false
	}
	if topo.ScopeUnavailable != "" && topo.ScopeUnavailable != d.topology.ScopeUnavailable {
		d.log.Warn("OpenWrt scope unavailable", "reason", topo.ScopeUnavailable)
	}
	topologyChanged := d.topologyPlanChanged(topo.Ingress.Interfaces, scope, protectedChanged)
	if !d.dependenciesPending && !d.boundClientFencePending && !topologyChanged {
		d.topology = topo
		return topo, true
	}
	return d.rebuildTopologyPlanLocked(ctx, topo, scope, topologyChanged, fakeIPRebound)
}

// prepareTopologyFakeIPLocked fences stale DNS and keeps the pool guard in
// place before binding any replacement sockets. It never resumes admission.
func (d *Daemon) prepareTopologyFakeIPLocked(ctx context.Context, topo topology.Topology) (rebound, ready bool) {
	if !d.plan.FakeIP {
		return false, true
	}
	inactive := len(topo.Ingress.Interfaces) == 0
	ifIndex := topo.PrimaryIfIndex
	rebind := d.fenceStaleFakeIPDNSLocked(inactive, ifIndex)
	// Firmware can remove the fence again, including after both sockets are
	// rebound but before the full interception plan passes verification.
	if d.recoveringFakeIPDNS() && !d.keepFakeIPPoolGuard(ctx) {
		if inactive {
			d.discardUnsafePlanLocked(ctx)
		}
		return false, false
	}
	if !rebind {
		return false, true
	}
	if ifIndex == 0 {
		return false, false
	}
	if err := d.startDNS(ifIndex); err != nil {
		d.log.Warn("rebind ordinary FakeIP DNS", "err", err)
		return false, false
	}
	return true, true
}

// fenceStaleFakeIPDNSLocked retires obsolete listeners and reports whether
// eligible ingress needs a replacement before the plan can be rebuilt.
func (d *Daemon) fenceStaleFakeIPDNSLocked(inactive bool, ifIndex int) bool {
	switch {
	case inactive:
		if d.dns == nil {
			return false
		}
	case d.dns != nil && d.dnsBoundIfIndex == ifIndex:
		return false
	case ifIndex == 0 && !d.recoveringFakeIPDNS():
		d.log.Warn("primary LAN interface missing; FakeIP DNS fenced", "interface", d.cfg.LAN.Interface)
	}
	d.fenceFakeIPRecoveryLocked()
	d.closeDNSLocked()
	d.dependenciesPending = true
	d.planPending = true
	return !inactive
}

// topologyPlanChanged includes scoped DNS reopening: listeners can change
// readiness even when ingress and destination rules do not change.
func (d *Daemon) topologyPlanChanged(ingress []string, scope scopeRefresh, protectedChanged bool) bool {
	return protectedChanged || !slices.Equal(ingress, d.plan.Interfaces) || scope.dnsReopened ||
		scope.guard != d.currentScopeGuard()
}

// rebuildTopologyPlanLocked restores the accepted neighbor view on a failed
// dependency update. Only membership-only failures may repair accepted rules.
func (d *Daemon) rebuildTopologyPlanLocked(ctx context.Context, topo topology.Topology, scope scopeRefresh, topologyChanged, fakeIPRebound bool) (topology.Topology, bool) {
	previousNeighbors := d.neighbors
	d.neighbors = d.readNeighbors(topo.Ingress.Interfaces, len(d.cfg.LAN.AdditionalInterfaces) != 0)
	routing, useNDMSCandidate, ndmsChanged := d.topologyRoutingLocked()
	out, err := d.compileRuntimeConfigLocked(d.cfg, topo, routing, scope.guard)
	if err != nil {
		d.neighbors = previousNeighbors
		d.rejectTopologyCompileLocked(ctx, err, !topologyChanged && !fakeIPRebound)
		return topology.Topology{}, false
	}
	if out.InlineClientRules {
		d.quarantineStaleBoundSourcesLocked(out.BoundClientMembers)
	}
	d.fenceFakeIPRecoveryLocked()
	previousChains := d.failover.chainsLocked()
	if err := d.publishCompiledLocked(out); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("publish topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return topology.Topology{}, false
	}
	previousCore := d.eng.Generation()
	applied, err := d.applyTopologyCoreLocked(ctx, topo, routing, scope, out)
	if err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("restart sing-box after topology change", "err", err)
		if out.InlineClientRules {
			d.failover.setChainsLocked(previousChains)
			if !topologyChanged {
				d.repairQuarantinedInterceptionLocked(ctx, previousCore)
				return topology.Topology{}, false
			}
		}
		d.discardUnsafePlanLocked(ctx)
		return topology.Topology{}, false
	}
	if !d.installTopologyPlanLocked(ctx, topo, applied.Plan, scope.guard, previousNeighbors, ndmsChanged) {
		return topology.Topology{}, false
	}
	if useNDMSCandidate {
		d.ndms.accepted = routing
	}
	if d.boundClientFencePending {
		d.neighborUpdatePending = false
		d.clearBoundClientFenceLocked()
	}
	if applied.Plan.ScopeGuardOnly {
		// A prior failed publication may have left a candidate DNS socket.
		// Release it only after confirming the guard.
		d.closeScopedDNSLocked()
	}
	d.resumeDNSAfterFirewallLocked()
	return topo, true
}

// topologyRoutingLocked uses the latest NDMS projection if a dependency retry
// could reopen a stale binding before watch reaches its regular NDMS update.
func (d *Daemon) topologyRoutingLocked() (routing ndmsRouting, useCandidate, changed bool) {
	active := d.apply.loadActiveRouteMetadata()
	if d.boundClientFencePending || (d.dependenciesPending && active != nil && len(active.boundClientMembers) != 0) {
		routing, changed = d.runtimeNDMSCandidateLocked(d.cfg)
		return routing, true, changed
	}
	return d.ndms.acceptedFor(d.cfg), false, false
}

// rejectTopologyCompileLocked keeps accepted interception only when the
// budget rejection supplied membership evidence and topology is still safe.
func (d *Daemon) rejectTopologyCompileLocked(ctx context.Context, err error, keepAccepted bool) {
	d.log.Error("recompile topology change", "err", err)
	var rejected *compile.IngressRuleBudgetMembership
	if errors.As(err, &rejected) {
		d.quarantineStaleBoundSourcesLocked(rejected.Members)
		if keepAccepted {
			d.neighborUpdatePending = true
			if d.dependenciesPending {
				d.repairQuarantinedInterceptionLocked(ctx, d.eng.Generation())
			} else {
				d.checkFirewall(ctx, "watchdog")
			}
			return
		}
	}
	d.discardUnsafePlanLocked(ctx)
}

// installTopologyPlanLocked keeps a rejected NDMS projection out of
// firewall-only retries by restoring its accepted routing inputs on failure.
func (d *Daemon) installTopologyPlanLocked(ctx context.Context, topo topology.Topology, plan netfilter.Plan, guard compile.ScopeGuard, previousNeighbors devices.Neighbors, ndmsChanged bool) bool {
	if guard == compile.ScopeGuardDropTCP {
		d.scopeBoundIfIndex = 0
	} else if !plan.ScopeGuardOnly {
		d.scopeBoundIfIndex = topo.ScopeIfIndex
	}
	d.dependenciesPending = false
	previousPlan, previousTopology := d.plan, d.topology
	d.plan, d.topology = plan, topo
	if err := d.installFirewallWithPrevious(ctx, previousPlan); err != nil {
		if errors.Is(err, errPostCommitRouteCleanup) {
			// The new firewall is installed and verified, and the routed set
			// still covers its ingress. Leave cleanup for watchdog retry
			// instead of detaching working interception.
			if ctx.Err() == nil {
				d.log.Warn("post-commit TPROXY policy route cleanup failed; keeping verified firewall for watchdog retry", "err", err)
			}
			return true
		}
		if ndmsChanged {
			// A firewall-only retry must not promote the rejected overlay.
			d.neighbors, d.plan, d.topology = previousNeighbors, previousPlan, previousTopology
			d.dependenciesPending = true
		}
		if ctx.Err() == nil {
			d.log.Error("rule update", "err", err)
		}
		d.discardUnsafePlanLocked(ctx)
		return false
	}
	return true
}

func (d *Daemon) keepFakeIPPoolGuard(ctx context.Context) bool {
	if err := d.opt.Firewall.EnsureFakeIPPoolGuard(ctx); err != nil {
		if ctx.Err() == nil {
			d.log.Warn("preserve FakeIP forwarding guard during DNS rebind", "err", err)
		}
		return false
	}
	return true
}

type scopeTCPProbe func(context.Context, *netfilter.OpenWrtScopePlan, int) error

type scopeRefresh struct {
	guard       compile.ScopeGuard
	tcpRebind   bool
	dnsReopened bool
}

func (d *Daemon) currentScopeGuard() compile.ScopeGuard {
	if !d.plan.ScopeGuardOnly {
		return compile.ScopeGuardNone
	}
	return d.guardKeepingBoundTCP()
}

func (d *Daemon) guardKeepingBoundTCP() compile.ScopeGuard {
	if d.scopeBoundIfIndex == 0 {
		return compile.ScopeGuardDropTCP
	}
	return compile.ScopeGuardKeepTCP
}

// prepareScopeRefreshLocked fences only the installed scope before touching
// its listeners. Socket availability does not change ordinary ingress eligibility.
func (d *Daemon) prepareScopeRefreshLocked(ctx context.Context, topo topology.Topology, protectedChanged bool, probeTCP scopeTCPProbe, startDNS func() error) (scopeRefresh, error) {
	scope := d.installedScope.OpenWrtScope
	if d.cfg.OpenWrtScope == nil || scope == nil {
		return scopeRefresh{}, nil
	}
	if guard := d.scopeTopologyGuardLocked(scope, topo, protectedChanged); guard != compile.ScopeGuardNone {
		if !d.plan.ScopeGuardOnly || d.dnsScoped != nil {
			if err := d.fenceScopedDNSLocked(ctx); err != nil {
				return scopeRefresh{}, err
			}
		}
		return scopeRefresh{guard: guard}, nil
	}
	tcpRebind := d.scopeBoundIfIndex != topo.ScopeIfIndex
	if !tcpRebind && d.dnsScoped != nil {
		return scopeRefresh{}, nil
	}
	return d.rebindScopeListenersLocked(ctx, scope, topo.ScopeIfIndex, tcpRebind, probeTCP, startDNS)
}

// scopeTopologyGuardLocked selects degradation independently of bind attempts.
func (d *Daemon) scopeTopologyGuardLocked(scope *netfilter.OpenWrtScopePlan, topo topology.Topology, protectedChanged bool) compile.ScopeGuard {
	guard := compile.ScopeGuardNone
	if topo.ScopeCarrierConflict || topo.ProtectedInterfaces[scope.Ingress] != "" {
		guard = compile.ScopeGuardDropTCP
	} else if topo.ScopeIfIndex == 0 {
		guard = d.guardKeepingBoundTCP()
	}
	if protectedChanged || (d.plan.ScopeGuardOnly && d.scopeBoundIfIndex == 0) {
		if dst, local := compile.OpenWrtScopeOverlap(scope.Destinations, topo.ProtectedPrefixes); local.IsValid() {
			if protectedChanged {
				d.log.Warn("OpenWrt scope overlaps protected destination", "destination", dst, "protected", local)
			}
			return compile.ScopeGuardDropTCP
		}
	}
	return guard
}

// rebindScopeListenersLocked fences an active scope first. For an already
// guarded scope, probe before reinstalling the guard, but open DNS only after it.
func (d *Daemon) rebindScopeListenersLocked(ctx context.Context, scope *netfilter.OpenWrtScopePlan, ifIndex int, tcpRebind bool, probeTCP scopeTCPProbe, startDNS func() error) (scopeRefresh, error) {
	if !d.plan.ScopeGuardOnly {
		if err := d.fenceScopedDNSLocked(ctx); err != nil {
			return scopeRefresh{}, err
		}
	}
	if tcpRebind && !d.scopeTCPPreflightLocked(ctx, scope, ifIndex, probeTCP) {
		return scopeRefresh{guard: compile.ScopeGuardDropTCP}, nil
	}
	if d.plan.ScopeGuardOnly {
		// The guarded table could have been removed since the last watchdog
		// pass. Put the guard back before opening any candidate listener.
		if err := d.fenceScopedDNSLocked(ctx); err != nil {
			return scopeRefresh{}, err
		}
	}
	if err := startDNS(); err != nil {
		if d.shouldLogScopeBindFailure(ifIndex) {
			d.log.Warn("rebind OpenWrt scoped DNS", "err", err)
		}
		return scopeRefresh{guard: d.guardKeepingBoundTCP()}, nil
	}
	return scopeRefresh{tcpRebind: tcpRebind, dnsReopened: true}, nil
}

// scopeTCPPreflightLocked avoids stopping a healthy ordinary core for a known
// conflict. A successful probe is advisory: another listener can win the bind.
func (d *Daemon) scopeTCPPreflightLocked(ctx context.Context, scope *netfilter.OpenWrtScopePlan, ifIndex int, probeTCP scopeTCPProbe) bool {
	if err := probeTCP(ctx, scope, ifIndex); err != nil {
		if d.shouldLogScopeBindFailure(ifIndex) || d.scopeBoundIfIndex != 0 {
			d.log.Warn("OpenWrt scoped TCP bind preflight", "err", err)
		}
		return false
	}
	return true
}

// shouldLogScopeBindFailure suppresses repeat warnings on the same guarded index.
func (d *Daemon) shouldLogScopeBindFailure(ifIndex int) bool {
	return !d.plan.ScopeGuardOnly || d.topology.ScopeIfIndex != ifIndex
}

// fenceScopedDNSLocked leaves scoped DNS in place if installing the guard fails.
func (d *Daemon) fenceScopedDNSLocked(ctx context.Context) error {
	if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
		return err
	}
	d.closeScopedDNSLocked()
	return nil
}

func probeScopedTCP(ctx context.Context, scope *netfilter.OpenWrtScopePlan, ifIndex int) error {
	// Match sing-box's IPv4 wildcard, bound device, mark and TCP TPROXY
	// options. In particular a wildcard probe without the device could
	// mistake a listener on another interface for a conflict.
	socket := net.ListenConfig{Control: control.Append(
		control.Append(control.BindToInterface(nil, scope.Ingress, ifIndex), control.RoutingMark(scope.ReplyMark)),
		func(_, _ string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error { return redir.TProxy(fd, false, false) })
		},
	)}
	ln, err := socket.Listen(ctx, "tcp4", netip.AddrPortFrom(netip.IPv4Unspecified(), scope.TCPPort).String())
	if err != nil {
		return err
	}
	return ln.Close()
}

func (d *Daemon) applyTopologyCoreLocked(ctx context.Context, topo topology.Topology, routing ndmsRouting, scope scopeRefresh, out compile.Output) (compile.Output, error) {
	coreCtx := d.prepareTopologyCoreRestartLocked(ctx, scope.tcpRebind)
	restarted, err := d.applyCoreLocked(coreCtx, out.SingBox)
	if err != nil && out.Plan.OpenWrtScope != nil && scope.guard != compile.ScopeGuardDropTCP && ctx.Err() == nil {
		d.log.Warn("scoped core unavailable, restoring ordinary interception", "err", err)
		if err := d.fenceTopologyCoreFallbackLocked(ctx, scope); err != nil {
			return out, err
		}
		out, err = d.compileRuntimeConfigLocked(d.cfg, topo, routing, compile.ScopeGuardDropTCP)
		if err == nil {
			// The guarded variant changes no ordinary rule-set files.
			// Do not carry the forced restart into the fallback.
			restarted, err = d.applyCoreLocked(ctx, out.SingBox)
			if err == nil {
				d.scopeBoundIfIndex = 0
			}
		}
	}
	if restarted {
		d.log.Warn("sing-box configuration changed after topology update, core restarted")
	}
	return out, err
}

// prepareTopologyCoreRestartLocked leaves ordinary entry jumps installed and
// suspends DNS until the firewall confirms the replacement.
func (d *Daemon) prepareTopologyCoreRestartLocked(ctx context.Context, tcpRebind bool) context.Context {
	if !tcpRebind {
		return ctx
	}
	d.dnsAdmission.Suspend()
	d.dnsResumeAfterFirewall = true
	if d.scopeBoundIfIndex != 0 {
		return engine.WithForcedRestart(ctx)
	}
	return ctx
}

// fenceTopologyCoreFallbackLocked retires scoped DNS only after the accepted
// scope has been fenced. An existing guard needs no second transaction.
func (d *Daemon) fenceTopologyCoreFallbackLocked(ctx context.Context, scope scopeRefresh) error {
	if !d.plan.ScopeGuardOnly && !scope.dnsReopened && scope.guard == compile.ScopeGuardNone {
		return d.fenceScopedDNSLocked(ctx)
	}
	d.closeScopedDNSLocked()
	return nil
}

func lanIngressChanged(prev, next model.LAN) bool {
	return prev.Interface != next.Interface || !slices.Equal(prev.AdditionalInterfaces, next.AdditionalInterfaces)
}
