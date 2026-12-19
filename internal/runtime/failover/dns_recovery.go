package failover

import (
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// DNSRecovery times only confirmed failures of the active VPN during protected
// DNS recovery. It must never enter global health or count toward a switch to
// Direct.
type DNSRecovery struct {
	Active string
	Since  time.Time
}

// ObserveFailure starts timing confirmed failures for active when it differs
// from the previously tracked VPN.
func (r *DNSRecovery) ObserveFailure(active string, now time.Time) {
	if r.Active != active {
		*r = DNSRecovery{Active: active, Since: now}
	}
}

// Ready reports whether active has remained in confirmed recovery failure for
// at least downAfter.
func (r *DNSRecovery) Ready(now time.Time, downAfter time.Duration) bool {
	return r != nil && r.Active != "" && now.Sub(r.Since) >= downAfter
}

// Reset clears any pending recovery failure timer.
func (r *DNSRecovery) Reset() {
	*r = DNSRecovery{}
}

// DNSRecoveryVPN reports whether id is an enabled VPN connection eligible for
// protected DNS recovery (never Direct or Block).
func DNSRecoveryVPN(cfg *model.Config, id string) bool {
	return id != model.TargetDirect && id != model.TargetBlock && ConnectionEnabled(cfg, id)
}

// RegularDNSRecoveryChain returns the recovery suffix starting at the active
// member for a regular failover chain. A regular backup can recover only via
// members below it in the configured order.
func RegularDNSRecoveryChain(chain []string, active string, eligible func(string) bool) []string {
	if len(chain) < 2 {
		return nil
	}
	if active == "" {
		active = chain[0]
	}
	i := slices.Index(chain, active)
	if i < 0 || !eligible(active) {
		return nil
	}
	return chain[i:]
}

// ManualDNSRecoveryOrder rotates active to the front of a manual subscription
// order without mutating manualOrder, allowing a failed backup to recover via
// a higher priority member while keeping the configured manual order intact.
func ManualDNSRecoveryOrder(manualOrder []string, active string, eligible func(string) bool) []string {
	if len(manualOrder) < 2 {
		return nil
	}
	i := slices.Index(manualOrder, active)
	if i < 0 || !eligible(active) {
		return nil
	}
	order := manualOrder
	if i > 0 {
		order = slices.Clone(order)
		copy(order[1:i+1], order[:i])
		order[0] = active
	}
	return order
}

// RecoveryProbeMembers filters a recovery chain to the active VPN plus eligible
// backup VPNs that are being probed in the current cycle.
func RecoveryProbeMembers(chain, probedIDs []string, eligible func(string) bool) []string {
	if len(chain) < 2 || !slices.Contains(probedIDs, chain[0]) {
		return nil
	}
	members := []string{chain[0]}
	for _, id := range chain[1:] {
		if eligible(id) && slices.Contains(probedIDs, id) {
			members = append(members, id)
		}
	}
	return members
}

// PickDNSRecoveryTarget selects the first eligible backup VPN that proved
// reachability while the active DNS exit failed.
func PickDNSRecoveryTarget(chain []string, recovery func(id string) RecoveryEvidence, eligible func(string) bool) (cur, next string, ok bool) {
	if len(chain) < 2 || recovery(chain[0]) != RecoveryFailed {
		return "", "", false
	}
	cur = chain[0]
	for _, candidate := range chain[1:] {
		if eligible(candidate) && recovery(candidate) == RecoveryReached {
			return cur, candidate, true
		}
	}
	return "", "", false
}
