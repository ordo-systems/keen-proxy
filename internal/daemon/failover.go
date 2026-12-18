package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/model"
)

// runFailover probes chain members and switches selectors until ctx is canceled.
func (d *Daemon) runFailover(ctx context.Context) {
	for {
		d.mu.Lock()
		f := d.cfg.Failover
		members := probeMembers(d.cfg)
		// Capture the revision with the member snapshot; old config is not retained.
		revision := d.cfg.Revision
		generation, resolver := d.eng.Generation(), d.dns
		targetGeneration := d.probeTargetGeneration
		d.mu.Unlock()

		if len(members) > 0 {
			results := d.probeAll(ctx, members, f, targetGeneration)
			d.mu.Lock()
			// A concurrent Apply can change what the completed cycle measured,
			// even when the engine and resolver did not restart.
			if d.eng.Generation() == generation && d.dns == resolver && d.probeTargetGeneration == targetGeneration {
				d.commitProbeResultsLocked(results, revision, time.Now())
			}
			d.mu.Unlock()
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(f.Interval) * time.Second):
		}
	}
}

// commitProbeResultsLocked updates health and selects from the same probe cycle.
// Callers must pass probeRevision captured under d.mu with probeMembers and only
// probeAll results for those members (use empty when unknown). A matching
// revision permits skipping membership checks only under this provenance
// invariant; the revision alone does not prove where results came from.
func (d *Daemon) commitProbeResultsLocked(results map[string]probeResult, probeRevision string, now time.Time) {
	sameRevision := probeRevision != "" && probeRevision == d.cfg.Revision
	recovering := false
	for id, r := range results {
		if !sameRevision && !connectionEnabled(d.cfg, id) {
			continue
		}
		h := d.health[id]
		if h == nil {
			h = &health{}
			d.health[id] = h
		}
		if r.unknown {
			h.recordUnknown(errText(r.err), now)
		} else {
			h.record(r.err == nil, r.latency, errText(r.err), now)
		}
		recovering = recovering || r.recovery != recoveryNone
	}
	if recovering {
		d.switchDNSRecoveryLocked(results, now)
		return
	}
	d.switchLocked(now)
	d.observeCommittedProbeFailureLocked(results, now)
}

// connectionProbeEligible reports whether a configured connection can be
// probed and have probe results committed.
func connectionProbeEligible(cfg *model.Config, cn *model.Connection) bool {
	return !cn.Disabled && !cfg.FeedDisabled(cn.Subscription)
}

// probeMembers includes standalone profiles so UI health does not depend on failover.
func probeMembers(cfg *model.Config) []string {
	ids := make([]string, 0, len(cfg.Connections))
	for i := range cfg.Connections {
		cn := &cfg.Connections[i]
		if connectionProbeEligible(cfg, cn) {
			ids = append(ids, cn.ID)
		}
	}
	return ids
}

func connectionEnabled(cfg *model.Config, id string) bool {
	if cfg != nil {
		for i := range cfg.Connections {
			cn := &cfg.Connections[i]
			if cn.ID == id {
				return connectionProbeEligible(cfg, cn)
			}
		}
	}
	return false
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// switchLocked selects each chain's active member and updates selectors under d.mu.
func (d *Daemon) switchLocked(now time.Time) {
	d.reconcileFailoverLocked()
	f := d.cfg.Failover
	downAfter := time.Duration(f.DownAfter) * time.Second
	upAfter := time.Duration(f.UpAfter) * time.Second
	for _, fc := range d.chains {
		cur := d.active[fc.ID]
		if cur == "" {
			cur = fc.Chain[0]
		}
		next := pick(fc.Chain, cur, d.health, now, downAfter, upAfter)
		if next == cur {
			if cur != model.TargetDirect && d.health[cur].down(now, downAfter) && !d.allDown[fc.ID] {
				d.allDown[fc.ID] = true
				d.log.Error("no connection in the chain is available", "connection", fc.ID)
				d.audit("watchdog", "No working connection", fc.ID, "error",
					fmt.Sprintf("none of %s is available — traffic remains on «%s»", d.chainNames(fc.Chain), d.connName(cur)))
			}
			continue
		}
		if !d.switchFailoverSelectorsLocked(fc, cur, next) {
			continue
		}
		d.active[fc.ID] = next
		d.allDown[fc.ID] = false
		d.reportFailoverSwitchLocked(fc, cur, next, now)
	}
	d.switchSubscriptionsLocked(now)
}

// reportFailoverSwitchLocked reports a committed transition using the original
// chain priority and the corresponding confirmed health duration.
func (d *Daemon) reportFailoverSwitchLocked(fc compile.FailoverChain, cur, next string, now time.Time) {
	if index(fc.Chain, next) > index(fc.Chain, cur) {
		h := d.health[cur]
		d.log.Warn("connection is unavailable, switching to fallback", "connection", fc.ID, "from", cur, "to", next, "err", h.err)
		d.audit("watchdog", "Switch to fallback", fc.ID, "warn",
			fmt.Sprintf("«%s» unavailable for %s (%s) — traffic via «%s»", d.connName(cur), roundDur(now.Sub(h.since)), h.err, d.connName(next)))
		return
	}
	d.log.Info("connection is available again, switching back", "connection", fc.ID, "from", cur, "to", next)
	action := "Return to primary"
	if next != fc.ID {
		action = "Return to higher priority"
	}
	d.audit("watchdog", action, fc.ID, "ok",
		fmt.Sprintf("«%s» available again for %s — traffic via it instead of «%s»", d.connName(next), roundDur(now.Sub(d.health[next].since)), d.connName(cur)))
}

var errFailoverRollback = errors.New("cannot restore selector")

// switchFailoverSelectorsLocked remembers uncertain selector state without
// changing the chain's logical member on a failed switch.
func (d *Daemon) switchFailoverSelectorsLocked(fc compile.FailoverChain, cur, next string) bool {
	if err := selectFailover(d.eng.Select, fc, cur, next); err != nil {
		failed := errors.Is(err, errFailoverRollback)
		if failed {
			if d.failoverErrors == nil {
				d.failoverErrors = make(map[string]error)
			}
			d.failoverErrors[fc.ID] = err
		}
		d.log.Error("selector did not switch", "connection", fc.ID, "to", next, "rollback_failed", failed, "err", err)
		return false
	}
	if !d.dependenciesPending && d.rollbackPending == nil {
		delete(d.failoverErrors, fc.ID)
	}
	return true
}

// reconcileFailoverLocked retries every selector for a degraded chain, even
// when the next probe does not call for a logical switch. A pending
// configuration rollback or publication may describe a different core.
func (d *Daemon) reconcileFailoverLocked() {
	if len(d.failoverErrors) == 0 || d.dependenciesPending || d.rollbackPending != nil {
		return
	}
	for _, fc := range d.chains {
		if d.failoverErrors[fc.ID] != nil && d.restoreDegradedFailoverLocked(fc) {
			delete(d.failoverErrors, fc.ID)
		}
	}
}

// restoreDegradedFailoverLocked retries all bound selectors followed by the
// shared selector, without abandoning the remaining repairs on rejection.
func (d *Daemon) restoreDegradedFailoverLocked(fc compile.FailoverChain) bool {
	cur := d.active[fc.ID]
	if cur == "" {
		cur = fc.Chain[0]
	}
	restored := true
	for _, variant := range fc.BoundDirect {
		if !d.eng.Select(variant.Tag, failoverMember(variant, cur)) {
			restored = false
		}
	}
	return d.eng.Select(fc.Tag, cur) && restored
}

func failoverMember(variant compile.BoundDirectSelector, id string) string {
	if id == model.TargetDirect {
		return variant.Direct
	}
	return id
}

// selectFailover switches the shared selector and its bound policy selectors
// using the same logical member. Roll back changes already made if the live
// engine unexpectedly lacks a selector or member.
func selectFailover(sel func(group, tag string) bool, fc compile.FailoverChain, cur, next string) error {
	rollback := func(selected int, failed string) error {
		err := fmt.Errorf("cannot switch selector %q", failed)
		for _, variant := range fc.BoundDirect[:selected] {
			if !sel(variant.Tag, failoverMember(variant, cur)) {
				err = errors.Join(err, fmt.Errorf("%w %q", errFailoverRollback, variant.Tag))
			}
		}
		return err
	}
	for i, variant := range fc.BoundDirect {
		if !sel(variant.Tag, failoverMember(variant, next)) {
			return rollback(i, variant.Tag)
		}
	}
	if sel(fc.Tag, next) {
		return nil
	}
	return rollback(len(fc.BoundDirect), fc.Tag)
}

// reselectLocked updates selections after an unchanged-core Apply or discards
// stale state after stopping the core. Requires d.mu.
func (d *Daemon) reselectLocked() error {
	return d.reselectWith(d.eng.Select)
}

// reselectBeforeAdmission first seeds the new core's bound chains. A failure
// must leave the previous logical selections intact for configuration rollback.
func (d *Daemon) reselectBeforeAdmission(sel func(group, tag string) bool) error {
	for _, fc := range d.chains {
		if len(fc.BoundDirect) == 0 {
			continue
		}
		cur := d.active[fc.ID]
		if index(fc.Chain, cur) < 0 {
			cur = fc.Chain[0]
		}
		if err := selectFailover(sel, fc, fc.Chain[0], cur); err != nil {
			d.log.Error("selector did not restore", "connection", fc.ID, "to", cur, "rollback_failed", errors.Is(err, errFailoverRollback), "err", err)
			return fmt.Errorf("restore failover %q: %w", fc.ID, err)
		}
	}
	if err := d.reselectWith(sel); err != nil {
		return err
	}
	clear(d.failoverErrors)
	d.publishRouteMetadataLocked()
	return nil
}

// reselectWith reconciles unbound failover and subscriptions, then drops
// obsolete state. Bound chains have either been seeded before admission or
// still run in the unchanged core, so they need no new switch here. Requires d.mu.
func (d *Daemon) reselectWith(sel func(group, tag string) bool) error {
	keep := map[string]bool{}
	for _, fc := range d.chains {
		keep[fc.ID] = true
		d.restoreFailoverSelectionLocked(sel, fc)
	}
	for _, sc := range d.subChains {
		keep[sc.ID] = true
		cur := subscriptionRestoreMember(sc, d.active[sc.ID])
		// Select even when cur is the compiled default: after a runtime switch
		// to another member the engine keeps that selection across an Apply
		// with identical bytes, so skipping Select here would leave the live
		// selector on the old server while status reports the new one.
		if !sel(sc.Tag, cur) {
			return fmt.Errorf("restore subscription %q to member %q: selector rejected selection", sc.ID, cur)
		}
		d.active[sc.ID] = cur
	}
	for id := range d.active {
		if !keep[id] {
			delete(d.active, id)
			delete(d.allDown, id)
		}
	}
	d.pruneProbeHealthLocked()
	return nil
}

// restoreFailoverSelectionLocked retains a valid logical member when possible
// and falls back to the compiled default if the unbound selector rejects it.
func (d *Daemon) restoreFailoverSelectionLocked(sel func(group, tag string) bool, fc compile.FailoverChain) {
	cur := d.active[fc.ID]
	if !slices.Contains(fc.Chain, cur) {
		cur = fc.Chain[0]
		delete(d.allDown, fc.ID)
	}
	if len(fc.BoundDirect) == 0 && cur != fc.Chain[0] && !sel(fc.Tag, cur) {
		cur = fc.Chain[0]
	}
	d.active[fc.ID] = cur
}

// subscriptionRestoreMember keeps an allowed backup without evaluating probes
// from a potentially different target. The next probe cycle owns switching.
func subscriptionRestoreMember(sc compile.SubscriptionChain, cur string) string {
	if sc.Mode == model.SubscriptionManual {
		if !slices.Contains(sc.ManualOrder, cur) {
			return sc.DefaultMember()
		}
	} else if !slices.Contains(sc.Members, cur) {
		return sc.Members[0]
	}
	return cur
}

// pruneProbeHealthLocked discards history for removed and disabled exits.
func (d *Daemon) pruneProbeHealthLocked() {
	members := map[string]bool{}
	for i := range d.cfg.Connections {
		cn := &d.cfg.Connections[i]
		if connectionProbeEligible(d.cfg, cn) {
			members[cn.ID] = true
		}
	}
	for id := range d.health {
		if !members[id] {
			delete(d.health, id)
		}
	}
}

func index(chain []string, id string) int {
	for i, m := range chain {
		if m == id {
			return i
		}
	}
	return -1
}

func roundDur(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
}

func (d *Daemon) connName(id string) string {
	if id == model.TargetDirect {
		return "Direct"
	}
	for _, cn := range d.cfg.Connections {
		if cn.ID == id && cn.Name != "" {
			return cn.Name
		}
	}
	return id
}

func (d *Daemon) chainNames(chain []string) string {
	s := ""
	for i, m := range chain {
		if i > 0 {
			s += " → "
		}
		s += "«" + d.connName(m) + "»"
	}
	return s
}

// FailoverInfo exposes fallback chain selection to the UI.
type FailoverInfo struct {
	Active string   `json:"active"` // logical selection, not necessarily used by every selector when Error is set
	Chain  []string `json:"chain"`
	Error  string   `json:"error,omitempty"`
}

// ConnHealth exposes the latest HTTP reachability probe through a connection.
type ConnHealth struct {
	OK           bool      `json:"ok"`
	Unknown      bool      `json:"unknown,omitempty"`
	Checked      time.Time `json:"checked"`
	Since        time.Time `json:"since"` // start of the current health state
	Latency      int64     `json:"latency_ms"`
	Error        string    `json:"error,omitempty"`
	ProbeError   string    `json:"probe_error,omitempty"`
	ProbeChecked time.Time `json:"probe_checked,omitempty"`
}

// failoverInfoLocked snapshots chain choices and connection health while d.mu is held.
func (d *Daemon) failoverInfoLocked() (map[string]FailoverInfo, map[string]ConnHealth) {
	fo := map[string]FailoverInfo{}
	for _, fc := range d.chains {
		active := d.active[fc.ID]
		if active == "" {
			active = fc.Chain[0]
		}
		fo[fc.ID] = FailoverInfo{Active: active, Chain: fc.Chain, Error: errText(d.failoverErrors[fc.ID])}
	}
	hs := map[string]ConnHealth{}
	for _, c := range d.cfg.Connections {
		id := c.ID
		if c.Disabled {
			hs[id] = ConnHealth{Error: "connection is disabled"}
			continue
		}
		h := d.health[id]
		if h != nil && (h.known || h.unknown) {
			hs[id] = ConnHealth{
				OK:           h.ok,
				Unknown:      h.unknown,
				Checked:      h.checked,
				Since:        h.since,
				Latency:      h.latency.Milliseconds(),
				Error:        h.err,
				ProbeError:   h.probeErr,
				ProbeChecked: h.probeChecked,
			}
		}
	}
	return fo, hs
}
