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
			d.failover.observeDNSRecoveryFailureLocked(chain[0], now)
			return
		}
	}
	d.failover.resetDNSRecoveryLocked()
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
	if d.cfg == nil || d.cfg.DNS.Route != "connection" || d.apply.rollbackPendingLocked() != nil || d.dependenciesPending {
		return compile.FailoverChain{}, nil
	}
	return d.dnsRecoveryForConnectionLocked(d.cfg.DNS.Connection)
}

// dnsRecoveryForConnectionLocked tries the regular chain first. A regular
// backup can recover only via members below it in the configured order.
func (d *Daemon) dnsRecoveryForConnectionLocked(target string) (compile.FailoverChain, []string) {
	eligible := func(id string) bool { return failover.DNSRecoveryVPN(d.cfg, id) }
	for _, fc := range d.failover.chainsLocked() {
		if fc.ID != target {
			continue
		}
		if chain := failover.RegularDNSRecoveryChain(fc.Chain, d.failover.activeLocked(fc.ID), eligible); len(chain) > 0 {
			return fc, chain
		}
	}
	return d.manualDNSRecoveryChainLocked(target)
}

// manualDNSRecoveryChainLocked allows a failed backup to recover via a higher
// priority member without changing the configured manual order.
func (d *Daemon) manualDNSRecoveryChainLocked(target string) (compile.FailoverChain, []string) {
	eligible := func(id string) bool { return failover.DNSRecoveryVPN(d.cfg, id) }
	for _, sc := range d.subscriptions.chainsLocked() {
		if sc.ID != target || len(sc.ManualOrder) < 2 {
			continue
		}
		order := failover.ManualDNSRecoveryOrder(sc.ManualOrder, d.failover.activeLocked(sc.ID), eligible)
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
		d.failover.resetDNSRecoveryLocked()
		return
	}
	d.failover.observeDNSRecoveryFailureLocked(cur, now)
	if !d.failover.dnsRecoveryReadyLocked(now, time.Duration(d.cfg.Failover.DownAfter)*time.Second) {
		return
	}
	if !d.switchFailoverSelectorsLocked(fc, cur, next) {
		return
	}
	d.failover.commitChainSelectionLocked(fc.ID, next)
	d.failover.resetDNSRecoveryLocked()
	d.resetDNSRetryBackoffIfTargetLocked(fc.ID)
	d.log.Warn("protected DNS is unavailable, switching to reachable fallback", "connection", fc.ID, "from", cur, "to", next)
	d.audit("watchdog", "Switch to fallback", fc.ID, "warn",
		fmt.Sprintf("Protected DNS unavailable via %s; traffic via %s", d.connName(cur), d.connName(next)))
}
