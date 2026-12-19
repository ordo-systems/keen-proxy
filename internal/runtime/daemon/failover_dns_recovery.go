package daemon

import (
	"fmt"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/failover"
)

// observeCommittedProbeFailureLocked seeds recovery for the DNS exit selected
// by this cycle, not the exit that was active when the probes began.
func (d *Daemon) observeCommittedProbeFailureLocked(results map[string]probeResult, now time.Time) {
	_, chain := d.dnsRecoveryChainLocked()
	if len(chain) >= 2 {
		if r, ok := results[chain[0]]; ok && !r.unknown && r.err != nil {
			d.dnsRecovery.observeFailure(chain[0], now)
			return
		}
	}
	d.dnsRecovery = dnsRecovery{}
}

// dnsRecovery times only confirmed failures of the active VPN during recovery.
// It must never enter global health or count toward a switch to Direct.
type dnsRecovery struct {
	active string
	since  time.Time
}

func (r *dnsRecovery) observeFailure(active string, now time.Time) {
	fr := failover.DNSRecovery{Active: r.active, Since: r.since}
	fr.ObserveFailure(active, now)
	r.active, r.since = fr.Active, fr.Since
}

func (r *dnsRecovery) ready(now time.Time, downAfter time.Duration) bool {
	fr := failover.DNSRecovery{Active: r.active, Since: r.since}
	return fr.Ready(now, downAfter)
}

// dnsRecoveryChainLocked puts the active DNS exit first, followed by eligible
// recovery targets. Never expand a manual order to the whole provider feed.
func (d *Daemon) dnsRecoveryChainLocked() (compile.FailoverChain, []string) {
	if d.cfg == nil || d.cfg.DNS.Route != "connection" || d.rollbackPending != nil || d.dependenciesPending {
		return compile.FailoverChain{}, nil
	}
	return d.dnsRecoveryForConnectionLocked(d.cfg.DNS.Connection)
}

// dnsRecoveryForConnectionLocked tries the regular chain first. A regular
// backup can recover only via members below it in the configured order.
func (d *Daemon) dnsRecoveryForConnectionLocked(target string) (compile.FailoverChain, []string) {
	eligible := func(id string) bool { return failover.DNSRecoveryVPN(d.cfg, id) }
	for _, fc := range d.chains {
		if fc.ID != target {
			continue
		}
		if chain := failover.RegularDNSRecoveryChain(fc.Chain, d.active[fc.ID], eligible); len(chain) > 0 {
			return fc, chain
		}
	}
	return d.manualDNSRecoveryChainLocked(target)
}

// manualDNSRecoveryChainLocked allows a failed backup to recover via a higher
// priority member without changing the configured manual order.
func (d *Daemon) manualDNSRecoveryChainLocked(target string) (compile.FailoverChain, []string) {
	eligible := func(id string) bool { return failover.DNSRecoveryVPN(d.cfg, id) }
	for _, sc := range d.subChains {
		if sc.ID != target || len(sc.ManualOrder) < 2 {
			continue
		}
		order := failover.ManualDNSRecoveryOrder(sc.ManualOrder, d.active[sc.ID], eligible)
		if len(order) == 0 {
			break
		}
		return compile.FailoverChain{ID: sc.ID, Tag: sc.Tag, Chain: order}, order
	}
	return compile.FailoverChain{}, nil
}

func (d *Daemon) switchDNSRecoveryLocked(results map[string]probeResult, now time.Time) {
	d.reconcileFailoverLocked()
	fc, chain := d.dnsRecoveryChainLocked()
	cur, next, ok := failover.PickDNSRecoveryTarget(
		chain,
		func(id string) failover.RecoveryEvidence { return results[id].recovery },
		func(id string) bool { return failover.DNSRecoveryVPN(d.cfg, id) },
	)
	if !ok {
		// No backup confirmed reachability: the old address could simply be dead.
		d.dnsRecovery = dnsRecovery{}
		return
	}
	d.dnsRecovery.observeFailure(cur, now)
	if !d.dnsRecovery.ready(now, time.Duration(d.cfg.Failover.DownAfter)*time.Second) {
		return
	}
	if !d.switchFailoverSelectorsLocked(fc, cur, next) {
		return
	}
	d.active[fc.ID] = next
	d.allDown[fc.ID] = false
	d.dnsRecovery = dnsRecovery{}
	d.log.Warn("protected DNS is unavailable, switching to reachable fallback", "connection", fc.ID, "from", cur, "to", next)
	d.audit("watchdog", "Switch to fallback", fc.ID, "warn",
		fmt.Sprintf("Protected DNS unavailable via %s; traffic via %s", d.connName(cur), d.connName(next)))
}
