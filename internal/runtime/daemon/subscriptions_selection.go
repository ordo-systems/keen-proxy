package daemon

import (
	"fmt"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
)

// pickSubscription chooses the active member. Manual mode uses the explicit
// order or stays pinned without backups; auto mode keeps a healthy current
// member unless another is clearly faster, and moves to the best responsive
// member once the current is down.
func pickSubscription(sc compile.SubscriptionChain, cur string, hs map[string]*health, now time.Time, downAfter, upAfter time.Duration) string {
	if len(sc.ManualOrder) > 0 {
		return pick(sc.ManualOrder, cur, hs, now, downAfter, upAfter)
	}
	if sc.Mode == model.SubscriptionManual || len(sc.Members) == 0 || sc.Members[0] == model.TargetBlock {
		return sc.DefaultMember()
	}
	if !slices.Contains(sc.Members, cur) {
		cur = sc.Members[0]
	}
	best, bestLatency := fastestSubscriptionMember(sc.Members, hs)
	if best != "" && shouldSwitchSubscription(hs[cur], bestLatency, now, downAfter) {
		return best
	}
	return cur
}

// fastestSubscriptionMember considers confirmed successes and keeps the first
// member on a latency tie.
func fastestSubscriptionMember(members []string, hs map[string]*health) (string, time.Duration) {
	best := ""
	var bestLatency time.Duration
	for _, m := range members {
		h := hs[m]
		if !h.healthy() {
			continue
		}
		if best == "" || h.latency < bestLatency {
			best, bestLatency = m, h.latency
		}
	}
	return best, bestLatency
}

// shouldSwitchSubscription treats an inconclusive probe as neither up nor down
// and requires a substantial latency improvement over a responsive current.
func shouldSwitchSubscription(current *health, bestLatency time.Duration, now time.Time, downAfter time.Duration) bool {
	if !current.healthy() {
		return current.down(now, downAfter)
	}
	return bestLatency*2 < current.latency && current.latency-bestLatency > 50*time.Millisecond
}

// switchSubscriptionsLocked selects each subscription's active member.
func (d *Daemon) switchSubscriptionsLocked(now time.Time) {
	downAfter := time.Duration(d.cfg.Failover.DownAfter) * time.Second
	upAfter := time.Duration(d.cfg.Failover.UpAfter) * time.Second
	for _, sc := range d.subscriptions.chainsLocked() {
		cur := d.failover.activeLocked(sc.ID)
		next := d.failover.pickSubscriptionLocked(sc, cur, now, downAfter, upAfter)
		if next == "" || next == cur {
			continue
		}
		if !d.eng.Select(sc.Tag, next) {
			d.log.Error("subscription selector did not switch", "subscription", sc.ID, "to", next)
			continue
		}
		d.failover.setActiveLocked(sc.ID, next)
		d.resetDNSRetryBackoffIfTargetLocked(sc.ID)
		d.log.Info("subscription switched server", "subscription", sc.ID, "from", cur, "to", next)
		d.audit("subscription", "Subscription server selected", sc.ID, "ok",
			fmt.Sprintf("«%s» now routes via «%s»", d.subscriptionName(sc.ID), d.connName(next)))
	}
}

func (d *Daemon) subscriptionName(id string) string {
	if s := d.cfg.SubscriptionByID(id); s != nil && s.Name != "" {
		return s.Name
	}
	return id
}
