package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// prepareTopologyLocked reads one runtime snapshot before replacing the active
// or pending plan. A failed snapshot must not be papered over with a stale view.
func (d *Daemon) prepareTopologyLocked(ctx context.Context, cfg *model.Config) (netfilter.Topology, error) {
	if err := ctx.Err(); err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	if d.planDetachPending {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
		}
	}
	if d.startupTopology != nil {
		topology := *d.startupTopology
		d.startupTopology = nil
		return topology, nil
	}
	topology, err := d.readConfigTopology(cfg)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	d.normalizeTopology(&topology, cfg.LAN)
	d.logIngress(topology.Ingress)
	return topology, nil
}

func (d *Daemon) readConfigTopology(cfg *model.Config) (netfilter.Topology, error) {
	if cfg.OpenWrtScope != nil {
		return netfilter.ReadScopedTopology(cfg.LAN, cfg.OpenWrtScope)
	}
	return d.readTopology(cfg.LAN)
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
	return d.topology.ScopeIfIndex != 0 && topology.ScopeIfIndex != 0 && d.topology.ScopeIfIndex != topology.ScopeIfIndex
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
	topology, err := d.readConfigTopology(d.cfg)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		d.log.Warn("refresh LAN topology", "err", err)
		d.planPending = true
		if d.planOn {
			if detachErr := d.detachFirewallLocked(ctx, firewallDetachTimeout); detachErr != nil {
				d.log.Warn("detach stale interception", "err", detachErr)
			}
		}
		return netfilter.Topology{}, false
	}
	d.normalizeTopology(&topology, d.cfg.LAN)
	d.logIngress(topology.Ingress)
	protectedChanged := !slices.Equal(topology.ProtectedPrefixes, d.plan.ProtectedPrefixes)
	// Legacy single-ingress does not depend on the runtime interface snapshot.
	multiLAN := len(d.cfg.LAN.AdditionalInterfaces) != 0
	ingressChanged := (multiLAN || d.cfg.OpenWrtScope != nil) && !slices.Equal(topology.Ingress.Interfaces, d.plan.Interfaces)
	rebindScope := d.scopeDeviceChanged(topology)
	if !d.dependenciesPending && !protectedChanged && !ingressChanged && !rebindScope {
		d.topology = topology
		return topology, true
	}
	previousNeighbors := d.neighbors
	d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
	out, err := d.compileConfigLocked(d.cfg, topology, d.ndms.acceptedFor(d.cfg))
	if err != nil {
		d.neighbors = previousNeighbors
		if !errors.Is(err, compile.ErrOpenWrtScopeTopology) || d.planOn || !d.planPending {
			d.log.Error("recompile topology change", "err", err)
		}
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if err := d.publishCompiledLocked(out); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("publish topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	if rebindScope {
		d.dnsAdmission.Suspend()
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			d.neighbors = previousNeighbors
			d.planPending = true
			d.log.Warn("guard scope before rebinding listeners", "err", err)
			return netfilter.Topology{}, false
		}
		ctx = engine.WithForcedRestart(ctx)
	}
	if restarted, err := d.applyCoreLocked(ctx, out.SingBox); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("restart sing-box after topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	} else if restarted {
		d.log.Warn("sing-box configuration changed after topology update, core restarted")
	}
	if rebindScope {
		d.closeDNSLocked()
		if err := d.startDNS(); err != nil {
			d.neighbors = previousNeighbors
			d.dependenciesPending = true
			d.planPending = true
			d.log.Error("rebind DNS after scope device replacement", "err", err)
			return netfilter.Topology{}, false
		}
		d.dnsResumeAfterFirewall = true
	}
	d.dependenciesPending = false
	d.plan = out.Plan
	d.topology = topology
	if err := d.installFirewall(ctx); err != nil {
		if ctx.Err() == nil {
			d.log.Error("rule update", "err", err)
		}
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	}
	d.resumeDNSAfterFirewallLocked()
	return topology, true
}

func lanIngressChanged(prev, next model.LAN) bool {
	return prev.Interface != next.Interface || !slices.Equal(prev.AdditionalInterfaces, next.AdditionalInterfaces)
}
