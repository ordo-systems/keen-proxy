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

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
	"github.com/sagernet/sing-box/common/redir"
	"github.com/sagernet/sing/common/control"
)

// prepareTopologyLocked reads one runtime snapshot before replacing the active
// or pending plan. A failed snapshot must not be papered over with a stale view.
func (d *Daemon) prepareTopologyLocked(ctx context.Context, cfg *model.Config, confirmed *netfilter.Topology) (netfilter.Topology, error) {
	if err := ctx.Err(); err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	// A reverse migration must validate tools and rules before attempting
	// any pending native detach. applyProtectedLocked will detach after validation.
	if d.planDetachPending && !d.switchingToIPTablesLocked(cfg) {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
		}
	}
	var topology netfilter.Topology
	if confirmed != nil {
		topology = *confirmed
		d.logIngress(topology.Ingress)
	} else if d.startupTopology != nil {
		topology = *d.startupTopology
		d.startupTopology = nil
	} else {
		var err error
		topology, err = d.readApplyTopology(ctx, cfg)
		if err != nil {
			return netfilter.Topology{}, err
		}
		d.logIngress(topology.Ingress)
	}
	if topology.ScopeUnavailable != "" {
		return netfilter.Topology{}, fmt.Errorf("%w: %s", compile.ErrOpenWrtScopeTopology, topology.ScopeUnavailable)
	}
	if topology.PrimaryIfIndex == 0 && len(cfg.FakeIPNames()) != 0 && len(topology.Ingress.Interfaces) != 0 {
		return netfilter.Topology{}, fmt.Errorf("%w: FakeIP primary LAN interface %q is missing", errProtectionPreflight, cfg.LAN.Interface)
	}
	return topology, nil
}

// readApplyTopology gathers eligibility without changing the installed plan.
func (d *Daemon) readApplyTopology(ctx context.Context, cfg *model.Config) (netfilter.Topology, error) {
	topology, err := d.readTopology(cfg)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	d.normalizeTopology(&topology, cfg.LAN)
	return topology, nil
}

// normalizeTopology keeps compile-only stubs on the configured interface list
// while preserving an explicitly empty eligible set from the real snapshot.
func (d *Daemon) normalizeTopology(topology *netfilter.Topology, lan model.LAN) {
	if topology.Ingress.Interfaces == nil {
		topology.Ingress.Interfaces = lan.IngressInterfaces()
	}
}

// logIngress reports why configured interfaces are not intercepted and warns
// when no eligible interface remains. Repeated snapshots stay quiet.
func (d *Daemon) logIngress(selection netfilter.IngressSelection) {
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

func (d *Daemon) scopeDeviceChanged(topology netfilter.Topology) bool {
	return d.scopeBoundIfIndex != 0 && topology.ScopeIfIndex != 0 && d.scopeBoundIfIndex != topology.ScopeIfIndex
}

// refreshTopologyLocked reads one runtime snapshot and reconciles protected
// destinations, eligible ingress interfaces, and pending detaches. An ingress
// change recompiles rules even when no source policy or protected prefix moved,
// because DNS interception is enabled independently of source count.
func (d *Daemon) refreshTopologyLocked(ctx context.Context) (netfilter.Topology, bool) {
	if ctx.Err() != nil {
		return netfilter.Topology{}, false
	}
	if d.planDetachPending {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			d.log.Warn("retry stale interception detach", "err", err)
			return netfilter.Topology{}, false
		}
	}
	if !d.ensureDetachedScopeGuard(ctx) {
		return netfilter.Topology{}, false
	}
	if d.rollbackPending != nil || d.cfg == nil || (!d.planOn && !d.planPending && !d.dependenciesPending) {
		return netfilter.Topology{}, false
	}
	topology, err := d.readTopology(d.cfg)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		d.log.Warn("refresh LAN topology", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	return d.reconcileTopologyLocked(ctx, topology, probeScopedTCP, func() error {
		return d.startScopedDNS(d.dnsListenerConfig())
	})
}

func (d *Daemon) reconcileTopologyLocked(ctx context.Context, topology netfilter.Topology, probeTCP scopeTCPProbe, startDNS func() error) (netfilter.Topology, bool) {
	d.normalizeTopology(&topology, d.cfg.LAN)
	d.logIngress(topology.Ingress)
	fakeIPInactive := d.plan.FakeIP && len(topology.Ingress.Interfaces) == 0
	fakeIPRebind := d.plan.FakeIP && !fakeIPInactive && (d.dns == nil || d.dnsBoundIfIndex != topology.PrimaryIfIndex)
	if fakeIPRebind || (fakeIPInactive && d.dns != nil) {
		if fakeIPRebind && topology.PrimaryIfIndex == 0 && !d.recoveringFakeIPDNS() {
			d.log.Warn("primary LAN interface missing; FakeIP DNS fenced", "interface", d.cfg.LAN.Interface)
		}
		d.fenceFakeIPRecoveryLocked()
		d.closeDNSLocked()
		d.dependenciesPending = true
		d.planPending = true
	}
	// Firmware can remove the fence again, including after both sockets are
	// rebound but before the full interception plan passes verification.
	if d.recoveringFakeIPDNS() && !d.keepFakeIPPoolGuard(ctx) {
		if fakeIPInactive {
			d.discardUnsafePlanLocked(ctx)
		}
		return netfilter.Topology{}, false
	}
	if fakeIPRebind {
		if topology.PrimaryIfIndex == 0 {
			return netfilter.Topology{}, false
		}
		if err := d.startDNS(topology.PrimaryIfIndex); err != nil {
			d.log.Warn("rebind ordinary FakeIP DNS", "err", err)
			return netfilter.Topology{}, false
		}
	}
	protectedChanged := !slices.Equal(topology.ProtectedPrefixes, d.plan.ProtectedPrefixes)
	scope, err := d.prepareScopeRefreshLocked(ctx, topology, protectedChanged, probeTCP, startDNS)
	if err != nil {
		d.log.Warn("guard OpenWrt scope", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if topology.ScopeUnavailable != "" && topology.ScopeUnavailable != d.topology.ScopeUnavailable {
		d.log.Warn("OpenWrt scope unavailable", "reason", topology.ScopeUnavailable)
	}
	multiLAN := len(d.cfg.LAN.AdditionalInterfaces) != 0
	ingressChanged := !slices.Equal(topology.Ingress.Interfaces, d.plan.Interfaces)
	guardChanged := (scope.guard != compile.ScopeGuardNone) != d.plan.ScopeGuardOnly ||
		(scope.guard == compile.ScopeGuardDropTCP && d.scopeBoundIfIndex != 0)
	topologyChanged := protectedChanged || ingressChanged || guardChanged || scope.dnsReopened
	if !d.dependenciesPending && !d.boundClientFencePending && !topologyChanged {
		d.topology = topology
		return topology, true
	}
	previousNeighbors := d.neighbors
	d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
	routing := d.ndms.acceptedFor(d.cfg)
	active := d.activeRouteMetadata.Load()
	// A dependency retry can return before watch reaches the NDMS update.
	// Use the latest projection if an active binding could become stale,
	// or if the previous attempt already identified a stale binding.
	useNDMSCandidate := d.boundClientFencePending ||
		(d.dependenciesPending && active != nil && len(active.boundClientMembers) != 0)
	var ndmsChanged bool
	if useNDMSCandidate {
		routing, ndmsChanged = d.runtimeNDMSCandidateLocked(d.cfg)
	}
	out, err := d.compileRuntimeConfigLocked(d.cfg, topology, routing, scope.guard)
	if err != nil {
		d.neighbors = previousNeighbors
		d.log.Error("recompile topology change", "err", err)
		var rejected *compile.IngressRuleBudgetMembership
		if errors.As(err, &rejected) {
			d.quarantineStaleBoundSourcesLocked(rejected.Members)
		}
		if rejected != nil && !topologyChanged && !fakeIPRebind {
			d.neighborUpdatePending = true
			if d.dependenciesPending {
				d.repairQuarantinedInterceptionLocked(ctx, d.eng.Generation())
			} else {
				d.checkFirewall(ctx, "watchdog")
			}
			return netfilter.Topology{}, false
		}
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if out.InlineClientRules {
		d.quarantineStaleBoundSourcesLocked(out.BoundClientMembers)
	}
	d.fenceFakeIPRecoveryLocked()
	previousChains := d.chains
	inlineClients := out.InlineClientRules
	if err := d.publishCompiledLocked(out); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("publish topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	previousCore := d.eng.Generation()
	out, err = d.applyTopologyCoreLocked(ctx, topology, routing, scope, out)
	if err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("restart sing-box after topology change", "err", err)
		if inlineClients {
			d.chains = previousChains
		}
		if !inlineClients || topologyChanged {
			d.discardUnsafePlanLocked(ctx)
		} else {
			d.repairQuarantinedInterceptionLocked(ctx, previousCore)
		}
		return netfilter.Topology{}, false
	}
	if scope.guard == compile.ScopeGuardDropTCP {
		d.scopeBoundIfIndex = 0
	} else if !out.Plan.ScopeGuardOnly {
		d.scopeBoundIfIndex = topology.ScopeIfIndex
	}
	d.dependenciesPending = false
	previousPlan, previousTopology := d.plan, d.topology
	d.plan = out.Plan
	d.topology = topology
	if err := d.installFirewall(ctx); err != nil {
		if ndmsChanged {
			// A firewall-only retry must not promote the rejected overlay.
			d.neighbors, d.plan, d.topology = previousNeighbors, previousPlan, previousTopology
			d.dependenciesPending = true
		}
		if ctx.Err() == nil {
			d.log.Error("rule update", "err", err)
		}
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if useNDMSCandidate {
		d.ndms.accepted = routing
	}
	if d.boundClientFencePending {
		d.neighborUpdatePending = false
		d.clearBoundClientFenceLocked()
	}
	if out.Plan.ScopeGuardOnly {
		// A prior failed publication may have left a candidate DNS socket.
		// Release it only after confirming the guard.
		d.closeScopedDNSLocked()
	}
	d.resumeDNSAfterFirewallLocked()
	return topology, true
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
func (d *Daemon) prepareScopeRefreshLocked(ctx context.Context, topology netfilter.Topology, protectedChanged bool, probeTCP scopeTCPProbe, startDNS func() error) (scopeRefresh, error) {
	scope := d.installedScope.OpenWrtScope
	if d.cfg.OpenWrtScope == nil || scope == nil {
		return scopeRefresh{}, nil
	}
	guard := compile.ScopeGuardNone
	if topology.ScopeCarrierConflict || topology.ProtectedInterfaces[scope.Ingress] != "" {
		guard = compile.ScopeGuardDropTCP
	} else if topology.ScopeIfIndex == 0 {
		guard = d.guardKeepingBoundTCP()
	}
	if protectedChanged || (d.plan.ScopeGuardOnly && d.scopeBoundIfIndex == 0) {
		if dst, local := compile.OpenWrtScopeOverlap(scope.Destinations, topology.ProtectedPrefixes); local.IsValid() {
			guard = compile.ScopeGuardDropTCP
			if protectedChanged {
				d.log.Warn("OpenWrt scope overlaps protected destination", "destination", dst, "protected", local)
			}
		}
	}
	tcpRebind := guard == compile.ScopeGuardNone && d.scopeBoundIfIndex != topology.ScopeIfIndex
	dnsRebind := guard == compile.ScopeGuardNone && (d.dnsScoped == nil || tcpRebind)
	if (!d.plan.ScopeGuardOnly && (guard != compile.ScopeGuardNone || dnsRebind)) ||
		(guard != compile.ScopeGuardNone && d.dnsScoped != nil) {
		if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
			return scopeRefresh{}, err
		}
		d.closeScopedDNSLocked()
	}
	if !dnsRebind {
		return scopeRefresh{guard: guard}, nil
	}
	if tcpRebind {
		// Avoid stopping a healthy ordinary core for a known conflict. A
		// successful probe is advisory: another listener can still win the bind.
		if err := probeTCP(ctx, scope, topology.ScopeIfIndex); err != nil {
			if !d.plan.ScopeGuardOnly || d.scopeBoundIfIndex != 0 || d.topology.ScopeIfIndex != topology.ScopeIfIndex {
				d.log.Warn("OpenWrt scoped TCP bind preflight", "err", err)
			}
			return scopeRefresh{guard: compile.ScopeGuardDropTCP}, nil
		}
	}
	if d.plan.ScopeGuardOnly {
		// The guarded table could have been removed since the last watchdog
		// pass. Put the guard back before opening any candidate listener.
		if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
			return scopeRefresh{}, err
		}
		d.closeScopedDNSLocked()
	}
	if err := startDNS(); err != nil {
		if !d.plan.ScopeGuardOnly || d.topology.ScopeIfIndex != topology.ScopeIfIndex {
			d.log.Warn("rebind OpenWrt scoped DNS", "err", err)
		}
		return scopeRefresh{guard: d.guardKeepingBoundTCP()}, nil
	}
	return scopeRefresh{tcpRebind: tcpRebind, dnsReopened: true}, nil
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

func (d *Daemon) applyTopologyCoreLocked(ctx context.Context, topology netfilter.Topology, routing ndmsRouting, scope scopeRefresh, out compile.Output) (compile.Output, error) {
	coreCtx := ctx
	if scope.tcpRebind {
		// Keep ordinary entry jumps installed across the brief shared-core
		// restart rather than allowing a direct path.
		d.dnsAdmission.Suspend()
		d.dnsResumeAfterFirewall = true
		if d.scopeBoundIfIndex != 0 {
			coreCtx = engine.WithForcedRestart(ctx)
		}
	}
	restarted, err := d.applyCoreLocked(coreCtx, out.SingBox)
	if err != nil && out.Plan.OpenWrtScope != nil && scope.guard != compile.ScopeGuardDropTCP && ctx.Err() == nil {
		d.log.Warn("scoped core unavailable, restoring ordinary interception", "err", err)
		if !d.plan.ScopeGuardOnly && !scope.dnsReopened && scope.guard == compile.ScopeGuardNone {
			if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
				return out, err
			}
		}
		d.closeScopedDNSLocked()
		out, err = d.compileRuntimeConfigLocked(d.cfg, topology, routing, compile.ScopeGuardDropTCP)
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

func lanIngressChanged(prev, next model.LAN) bool {
	return prev.Interface != next.Interface || !slices.Equal(prev.AdditionalInterfaces, next.AdditionalInterfaces)
}
