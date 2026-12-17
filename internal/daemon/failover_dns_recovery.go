package daemon

import (
	"fmt"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
	if r.active != active {
		*r = dnsRecovery{active: active, since: now}
	}
}

func dnsRecoveryVPN(cfg *model.Config, id string) bool {
	return id != model.TargetDirect && id != model.TargetBlock && connectionEnabled(cfg, id)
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
	for _, fc := range d.chains {
		if fc.ID != target || len(fc.Chain) < 2 {
			continue
		}
		active := d.active[fc.ID]
		if active == "" {
			active = fc.Chain[0]
		}
		if i := index(fc.Chain, active); i >= 0 && dnsRecoveryVPN(d.cfg, active) {
			return fc, fc.Chain[i:]
		}
	}
	return d.manualDNSRecoveryChainLocked(target)
}

// manualDNSRecoveryChainLocked allows a failed backup to recover via a higher
// priority member without changing the configured manual order.
func (d *Daemon) manualDNSRecoveryChainLocked(target string) (compile.FailoverChain, []string) {
	for _, sc := range d.subChains {
		if sc.ID != target || len(sc.ManualOrder) < 2 {
			continue
		}
		active := d.active[sc.ID]
		i := index(sc.ManualOrder, active)
		if i < 0 || !dnsRecoveryVPN(d.cfg, active) {
			break
		}
		order := sc.ManualOrder
		if i > 0 {
			order = slices.Clone(order)
			copy(order[1:i+1], order[:i])
			order[0] = active
		}
		return compile.FailoverChain{ID: sc.ID, Tag: sc.Tag, Chain: order}, order
	}
	return compile.FailoverChain{}, nil
}

func (d *Daemon) switchDNSRecoveryLocked(results map[string]probeResult, now time.Time) {
	d.reconcileFailoverLocked()
	fc, chain := d.dnsRecoveryChainLocked()
	if len(chain) < 2 || results[chain[0]].recovery != recoveryFailed {
		d.dnsRecovery = dnsRecovery{}
		return
	}
	cur := chain[0]
	for _, next := range chain[1:] {
		if !dnsRecoveryVPN(d.cfg, next) || results[next].recovery != recoveryReached {
			continue
		}
		d.dnsRecovery.observeFailure(cur, now)
		if now.Sub(d.dnsRecovery.since) < time.Duration(d.cfg.Failover.DownAfter)*time.Second {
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
		return
	}
	// No backup confirmed reachability: the old address could simply be dead.
	d.dnsRecovery = dnsRecovery{}
}
