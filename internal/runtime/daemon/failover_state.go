package daemon

import (
	"maps"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/dnsfront"
)

// failoverSelectionSnapshot captures the active-member and health maps before
// an Apply attempt stages candidate changes, allowing rollback without copying
// maps when no staging occurs.
type failoverSelectionSnapshot struct {
	active map[string]string
	health map[string]*health
}

func newFailoverRuntime() failoverRuntime {
	return failoverRuntime{
		active:  map[string]string{},
		health:  map[string]*health{},
		allDown: map[string]bool{},
	}
}

// chainsLocked returns the currently published failover chains.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) chainsLocked() []compile.FailoverChain {
	return f.chains
}

// setChainsLocked replaces the published failover chains.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) setChainsLocked(chains []compile.FailoverChain) {
	f.chains = chains
}

// activeLocked returns the recorded active member for id, or empty when unset.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) activeLocked(id string) string {
	return f.active[id]
}

// activeOrDefaultLocked returns the recorded active member for id, falling back
// to fallback when no selection is recorded yet.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) activeOrDefaultLocked(id, fallback string) string {
	if cur := f.active[id]; cur != "" {
		return cur
	}
	return fallback
}

// setActiveLocked records the logical active member for id.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) setActiveLocked(id, member string) {
	if f.active == nil {
		f.active = map[string]string{}
	}
	f.active[id] = member
}

// deleteActiveLocked removes any recorded active selection for id.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) deleteActiveLocked(id string) {
	delete(f.active, id)
}

// commitChainSelectionLocked updates a chain's active member and clears its
// all-down latch after a selector switch succeeds.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) commitChainSelectionLocked(id, member string) {
	f.setActiveLocked(id, member)
	if f.allDown == nil {
		f.allDown = map[string]bool{}
	}
	f.allDown[id] = false
}

// markAllDownLocked sets the all-down latch for id and reports whether this
// call transitioned the latch from false to true.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) markAllDownLocked(id string) bool {
	if f.allDown[id] {
		return false
	}
	if f.allDown == nil {
		f.allDown = map[string]bool{}
	}
	f.allDown[id] = true
	return true
}

// deleteAllDownLocked removes any all-down latch entry for id.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) deleteAllDownLocked(id string) {
	delete(f.allDown, id)
}

// pruneActiveLocked deletes active selections and all-down markers for chains
// not present in keep.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) pruneActiveLocked(keep map[string]bool) {
	for id := range f.active {
		if !keep[id] {
			delete(f.active, id)
			delete(f.allDown, id)
		}
	}
}

// snapshotSelectionsLocked captures the current selection and health map
// headers for an Apply attempt before candidate staging mutates them.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) snapshotSelectionsLocked() failoverSelectionSnapshot {
	return failoverSelectionSnapshot{
		active: f.active,
		health: f.health,
	}
}

// restoreSelectionsLocked restores the selection and health maps captured
// before a failed Apply attempt.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) restoreSelectionsLocked(snap failoverSelectionSnapshot) {
	f.active = snap.active
	f.health = snap.health
}

// cloneSelectionsLocked isolates active and health maps with shallow clones so
// candidate Apply mutations cannot corrupt a retained snapshot.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) cloneSelectionsLocked() {
	f.active = maps.Clone(f.active)
	f.health = maps.Clone(f.health)
}

// healthLocked returns the tracked probe health for id, or nil if unseen.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) healthLocked(id string) *health {
	return f.health[id]
}

// isDownLocked reports whether member id has been confirmed unavailable for at
// least downAfter as of now.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) isDownLocked(id string, now time.Time, downAfter time.Duration) bool {
	return f.health[id].down(now, downAfter)
}

// recordProbeResultLocked applies one probe outcome to member id's health state.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) recordProbeResultLocked(id string, r probeResult, now time.Time) {
	if f.health == nil {
		f.health = map[string]*health{}
	}
	h := f.health[id]
	if h == nil {
		h = &health{}
		f.health[id] = h
	}
	if r.unknown {
		h.recordUnknown(errText(r.err), now)
	} else {
		h.record(r.err == nil, r.latency, errText(r.err), now)
	}
}

// pickChainLocked chooses the next member for a failover chain from current health.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) pickChainLocked(chain []string, cur string, now time.Time, downAfter, upAfter time.Duration) string {
	return pick(chain, cur, f.health, now, downAfter, upAfter)
}

// pickSubscriptionLocked chooses the next member for a subscription chain from
// current health.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) pickSubscriptionLocked(sc compile.SubscriptionChain, cur string, now time.Time, downAfter, upAfter time.Duration) string {
	return pickSubscription(sc, cur, f.health, now, downAfter, upAfter)
}

// pruneHealthLocked drops probe health entries for members not present in keep.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) pruneHealthLocked(keep map[string]bool) {
	for id := range f.health {
		if !keep[id] {
			delete(f.health, id)
		}
	}
}

// infoLocked snapshots failover chain choices and connection probe health for
// API status reporting.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) infoLocked(conns []model.Connection) (map[string]FailoverInfo, map[string]ConnHealth) {
	fo := map[string]FailoverInfo{}
	for _, fc := range f.chains {
		active := f.activeOrDefaultLocked(fc.ID, fc.Chain[0])
		fo[fc.ID] = FailoverInfo{Active: active, Chain: fc.Chain, Error: errText(f.failoverErrors[fc.ID])}
	}
	hs := map[string]ConnHealth{}
	for _, c := range conns {
		id := c.ID
		if c.Disabled {
			hs[id] = ConnHealth{Error: "connection is disabled"}
			continue
		}
		if h := f.health[id]; h != nil {
			fh := h.toFailover()
			if fh.HasSample() {
				hs[id] = fh.Snapshot()
			}
		}
	}
	return fo, hs
}

// hasErrorsLocked reports whether any chain has an unresolved selector rollback error.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) hasErrorsLocked() bool {
	return len(f.failoverErrors) > 0
}

// errorLocked returns the recorded selector rollback error for id, if any.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) errorLocked(id string) error {
	return f.failoverErrors[id]
}

// setErrorLocked records a failed selector rollback awaiting reconciliation.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) setErrorLocked(id string, err error) {
	if f.failoverErrors == nil {
		f.failoverErrors = make(map[string]error)
	}
	f.failoverErrors[id] = err
}

// clearErrorLocked removes any recorded selector error for id.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) clearErrorLocked(id string) {
	delete(f.failoverErrors, id)
}

// clearAllErrorsLocked clears all recorded selector rollback errors.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) clearAllErrorsLocked() {
	clear(f.failoverErrors)
}

// probeGenerationLocked returns the current probe target generation.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) probeGenerationLocked() uint64 {
	return f.probeTargetGeneration
}

// clearProbeResolverLocked dissociates the retained probe address from the
// previous DNS server so a new resolver never inherits an ordinary cache entry
// while DNS-chain recovery can still read the last known IP.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) clearProbeResolverLocked() {
	f.probeAddr.resolver = nil
}

// invalidateProbeEvidenceLocked advances the probe generation and resets stale
// probe/DNS-recovery evidence after a committed policy change. When
// targetChanged is true, member health and all-down latches are also cleared.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) invalidateProbeEvidenceLocked(targetChanged, dnsPolicyChanged bool) {
	if targetChanged || dnsPolicyChanged {
		f.probeTargetGeneration++
		f.probeAddr = probeAddress{}
		f.dnsRecovery = dnsRecovery{}
	}
	if targetChanged {
		clear(f.health)
		clear(f.allDown)
	}
}

// prepareProbeHostLocked validates that generation still matches the active
// probe target and clears the retained address if canonicalName changed.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) prepareProbeHostLocked(generation uint64, canonicalName string) bool {
	if f.probeTargetGeneration != generation {
		return false
	}
	if f.probeAddr.name != canonicalName {
		f.probeAddr = probeAddress{}
	}
	return true
}

// clearProbeAddrForGenerationLocked validates generation and clears any cached
// host address when switching to a literal-IP probe target.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) clearProbeAddrForGenerationLocked(generation uint64) bool {
	if f.probeTargetGeneration != generation {
		return false
	}
	f.probeAddr = probeAddress{}
	return true
}

// cachedProbeAddrLocked returns the retained probe address if it matches
// canonicalName and resolver and remains unexpired as of now.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) cachedProbeAddrLocked(canonicalName string, resolver *dnsfront.Server, now time.Time) (probeAddress, bool) {
	if cached := f.probeAddr; cached.name == canonicalName && cached.resolver == resolver && now.Before(cached.expires) {
		return cached, true
	}
	return probeAddress{}, false
}

// setProbeAddrLocked stores the latest protected DNS probe answer.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) setProbeAddrLocked(addr probeAddress) {
	f.probeAddr = addr
}

// recoveryProbeIPLocked returns the retained probe IP for DNS-chain recovery
// when target generation, resolver identity, and canonical host all match.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) recoveryProbeIPLocked(generation uint64, host string, targetResolver, currentResolver *dnsfront.Server) (netip.Addr, bool) {
	if generation != f.probeTargetGeneration || targetResolver == nil || targetResolver != currentResolver ||
		f.probeAddr.name != dns.CanonicalName(host) || !f.probeAddr.ip.IsValid() {
		return netip.Addr{}, false
	}
	return f.probeAddr.ip, true
}

// observeDNSRecoveryFailureLocked records a confirmed failure of active for
// DNS-chain recovery timing.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) observeDNSRecoveryFailureLocked(active string, now time.Time) {
	f.dnsRecovery.observeFailure(active, now)
}

// dnsRecoveryReadyLocked reports whether sustained DNS-chain failure reached
// downAfter as of now.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) dnsRecoveryReadyLocked(now time.Time, downAfter time.Duration) bool {
	return f.dnsRecovery.ready(now, downAfter)
}

// resetDNSRecoveryLocked clears DNS-chain recovery failure timing state.
// Caller must hold Daemon.mu.
func (f *failoverRuntime) resetDNSRecoveryLocked() {
	f.dnsRecovery = dnsRecovery{}
}
