package daemon

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// prepareTopologyLocked reads one runtime snapshot before replacing the active
// or pending plan. A failed snapshot must not be papered over with a stale view.
func (d *Daemon) prepareTopologyLocked(ctx context.Context, lan model.LAN) (netfilter.Topology, error) {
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
	topology, err := d.readTopology(lan)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return netfilter.Topology{}, fmt.Errorf("%w: %w", errProtectionPreflight, err)
	}
	d.normalizeTopology(&topology, lan)
	d.logIngress(topology.Ingress)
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
	if d.rollbackPending != nil || d.cfg == nil || (!d.planOn && !d.planPending && !d.dependenciesPending) {
		return netfilter.Topology{}, false
	}
	topology, err := d.readTopology(d.cfg.LAN)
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
	// Single-ingress keeps its historical behavior and does not depend on the
	// runtime interface snapshot.
	multiLAN := len(d.cfg.LAN.AdditionalInterfaces) != 0
	ingressChanged := multiLAN && !slices.Equal(topology.Ingress.Interfaces, d.plan.Interfaces)
	if !d.dependenciesPending && !protectedChanged && !ingressChanged {
		d.topology = topology
		return topology, true
	}
	previousNeighbors := d.neighbors
	d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
	out, err := d.compileConfigLocked(d.cfg, topology, d.ndms.acceptedFor(d.cfg.NDMSPolicy))
	if err != nil {
		d.neighbors = previousNeighbors
		d.log.Error("recompile topology change", "err", err)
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
	if restarted, err := d.applyCoreLocked(ctx, out.SingBox); err != nil {
		d.neighbors = previousNeighbors
		d.dependenciesPending = true
		d.log.Error("restart sing-box after topology change", "err", err)
		d.discardUnsafePlanLocked(ctx)
		return netfilter.Topology{}, false
	} else if restarted {
		d.log.Warn("sing-box configuration changed after topology update, core restarted")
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
	return topology, true
}

func lanIngressChanged(prev, next model.LAN) bool {
	return prev.Interface != next.Interface || !slices.Equal(prev.AdditionalInterfaces, next.AdditionalInterfaces)
}
