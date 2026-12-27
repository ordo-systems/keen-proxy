package daemon

import (
	"crypto/rand"
	"errors"
	"maps"
	"runtime/debug"
	"strconv"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

func newApplyRuntime(memoryBaseline, memoryDefault int64) applyRuntime {
	return applyRuntime{
		revisionEpoch:  rand.Text(),
		memoryBaseline: memoryBaseline,
		memoryDefault:  memoryDefault,
		memoryActive:   memoryBaseline,
	}
}

// setStartupTopologyLocked stores or clears the single topology snapshot
// consumed by initial startup activation.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setStartupTopologyLocked(topo *topology.Topology) {
	a.startupTopology = topo
}

// takeStartupTopologyLocked consumes and clears the startup topology snapshot
// if one is waiting for first activation.
// Caller must hold Daemon.mu.
func (a *applyRuntime) takeStartupTopologyLocked() (topology.Topology, bool) {
	if a.startupTopology == nil {
		return topology.Topology{}, false
	}
	topo := *a.startupTopology
	a.startupTopology = nil
	return topo, true
}

// pendingStartupTopologyLocked returns the startup topology snapshot without
// consuming it, or nil if none is waiting for first activation.
// Caller must hold Daemon.mu.
func (a *applyRuntime) pendingStartupTopologyLocked() *topology.Topology {
	return a.startupTopology
}

// startingInterceptionLocked reports whether initial startup activation is
// currently in progress.
// Caller must hold Daemon.mu.
func (a *applyRuntime) startingInterceptionLocked() bool {
	return a.startingInterception
}

// setStartingInterceptionLocked updates whether initial startup activation is
// currently in progress.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setStartingInterceptionLocked(starting bool) {
	a.startingInterception = starting
}

// isStartupBlockedLocked reports whether the daemon is running in
// management-only mode awaiting first successful activation.
// Caller must hold Daemon.mu.
func (a *applyRuntime) isStartupBlockedLocked() bool {
	return a.startupBlocked != nil
}

// startupBlockedLocked returns the activation gate channel when startup is
// blocked, or nil once interception has activated.
// Caller must hold Daemon.mu.
func (a *applyRuntime) startupBlockedLocked() chan struct{} {
	return a.startupBlocked
}

// markStartupBlockedLocked creates and stores the activation gate channel for
// management-only startup.
// Caller must hold Daemon.mu.
func (a *applyRuntime) markStartupBlockedLocked() chan struct{} {
	a.startupBlocked = make(chan struct{})
	return a.startupBlocked
}

// clearStartupActivationLocked clears blocked-startup and recovery markers once
// the first activation commits.
// Caller must hold Daemon.mu.
func (a *applyRuntime) clearStartupActivationLocked() {
	a.startupBlocked = nil
	a.startupNativeSRSRecovery = false
	a.startupGeoRecovery = false
}

// markStartupFirewallCleanupPendingLocked defers management-only readiness
// reporting until residual firewall or route state has been cleared.
// Caller must hold Daemon.mu.
func (a *applyRuntime) markStartupFirewallCleanupPendingLocked() {
	a.startupFirewallCleanupPending = true
}

// consumeStartupFirewallCleanupPendingLocked clears and reports whether
// deferred management-only startup cleanup was pending.
// Caller must hold Daemon.mu.
func (a *applyRuntime) consumeStartupFirewallCleanupPendingLocked() bool {
	if !a.startupFirewallCleanupPending {
		return false
	}
	a.startupFirewallCleanupPending = false
	return true
}

// startupNativeSRSRecoveryLocked reports whether startup detected missing or
// damaged native SRS bytes that require recovery.
// Caller must hold Daemon.mu.
func (a *applyRuntime) startupNativeSRSRecoveryLocked() bool {
	return a.startupNativeSRSRecovery
}

// markStartupNativeSRSRecoveryLocked records that startup requires native SRS
// asset recovery.
// Caller must hold Daemon.mu.
func (a *applyRuntime) markStartupNativeSRSRecoveryLocked() {
	a.startupNativeSRSRecovery = true
}

// startupGeoRecoveryLocked reports whether startup requires IP database
// recovery before the saved configuration can activate.
// Caller must hold Daemon.mu.
func (a *applyRuntime) startupGeoRecoveryLocked() bool {
	return a.startupGeoRecovery
}

// markStartupGeoRecoveryLocked records that startup requires IP database
// recovery.
// Caller must hold Daemon.mu.
func (a *applyRuntime) markStartupGeoRecoveryLocked() {
	a.startupGeoRecovery = true
}

// nextRevisionLocked advances the monotonic revision counter and returns the
// new unique revision token.
// Caller must hold Daemon.mu.
func (a *applyRuntime) nextRevisionLocked() string {
	a.revisionSeq++
	return a.revisionToken(a.revisionSeq)
}

// peekNextRevisionLocked returns the revision token that the next commit will
// assign without advancing the counter.
// Caller must hold Daemon.mu.
func (a *applyRuntime) peekNextRevisionLocked() string {
	return a.revisionToken(a.revisionSeq + 1)
}

// revisionToken formats seq within the daemon's immutable revision epoch.
// Safe to call without Daemon.mu (revisionEpoch is immutable after New).
func (a *applyRuntime) revisionToken(seq uint64) string {
	return a.revisionEpoch + ":" + strconv.FormatUint(seq, 36)
}

// firewallGenerationToken formats a firewall reconciliation generation within
// the daemon's immutable revision epoch.
// Safe to call without Daemon.mu (revisionEpoch is immutable after New).
func (a *applyRuntime) firewallGenerationToken(generation uint64) string {
	return a.revisionEpoch + ":fw:" + strconv.FormatUint(generation, 36)
}

// unsavedLocked returns the live configuration awaiting deferred persistence,
// or nil when saved.
// Caller must hold Daemon.mu.
func (a *applyRuntime) unsavedLocked() *model.Config {
	return a.unsaved
}

// setUnsavedLocked records or clears the applied configuration awaiting
// deferred persistence.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setUnsavedLocked(cfg *model.Config) {
	a.unsaved = cfg
}

// saveDurabilityUncertainLocked reports whether the latest managed-root write
// has not yet been confirmed durable on disk.
// Caller must hold Daemon.mu.
func (a *applyRuntime) saveDurabilityUncertainLocked() bool {
	return a.saveDurabilityUncertain
}

// migrationPendingLocked reports whether a legacy configuration root still
// requires migration to managed storage.
// Caller must hold Daemon.mu.
func (a *applyRuntime) migrationPendingLocked() bool {
	return a.migrationPending
}

// recordDurabilityLocked updates migration and durability flags from a save or
// migration outcome.
// Caller must hold Daemon.mu.
func (a *applyRuntime) recordDurabilityLocked(err error) {
	if err == nil || errors.Is(err, configstore.ErrDurabilityUncertain) {
		a.migrationPending = false // A managed root is now visible.
		a.saveDurabilityUncertain = err != nil
	}
}

// setStorageConfirmationLocked records the outcome of confirming managed
// configuration storage on disk.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setStorageConfirmationLocked(managed bool, err error) {
	a.migrationPending = err == nil && !managed
	a.saveDurabilityUncertain = err != nil
}

// recoveryConfigStaleLocked reports whether an ambiguous recovery save may have
// superseded the retained blocked-startup configuration on disk.
// Caller must hold Daemon.mu.
func (a *applyRuntime) recoveryConfigStaleLocked() bool {
	return a.recoveryConfigStale
}

// markRecoveryConfigStaleLocked marks the retained blocked-startup
// configuration as potentially stale relative to disk.
// Caller must hold Daemon.mu.
func (a *applyRuntime) markRecoveryConfigStaleLocked() {
	a.recoveryConfigStale = true
}

// clearRecoveryConfigStaleLocked clears the stale-recovery marker after an
// explicit configuration commit reconciles memory and disk.
// Caller must hold Daemon.mu.
func (a *applyRuntime) clearRecoveryConfigStaleLocked() {
	a.recoveryConfigStale = false
}

// rollbackPendingLocked returns the previous configuration retained for
// deferred rollback recovery, or nil when no rollback is pending.
// Caller must hold Daemon.mu.
func (a *applyRuntime) rollbackPendingLocked() *model.Config {
	return a.rollbackPending
}

// rollbackLocked returns the deferred rollback configuration and its retained
// ingress interface eligibility.
// Caller must hold Daemon.mu.
func (a *applyRuntime) rollbackLocked() (*model.Config, []string) {
	return a.rollbackPending, a.rollbackIngress
}

// setRollbackLocked retains prev and its ingress interfaces until the previous
// plan and dependencies can be restored.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setRollbackLocked(prev *model.Config, ingress []string) {
	a.rollbackPending = prev
	a.rollbackIngress = ingress
}

// clearRollbackLocked releases deferred rollback retention after candidate
// dependencies and plan preparation succeed.
// Caller must hold Daemon.mu.
func (a *applyRuntime) clearRollbackLocked() {
	a.rollbackPending = nil
	a.rollbackIngress = nil
}

// trackRemovedConnectionsLocked records connection IDs removed between prev and
// next for deferred tracker/rule-set retirement, cancelling retirement for any
// ID that reappears in next.
// Caller must hold Daemon.mu.
func (a *applyRuntime) trackRemovedConnectionsLocked(prev, next *model.Config) {
	if prev == nil {
		return
	}
	kept := make(map[string]bool, len(next.Connections))
	for _, cn := range next.Connections {
		kept[cn.ID] = true
		delete(a.retiredTags, cn.ID)
	}
	for _, cn := range prev.Connections {
		if !kept[cn.ID] {
			if a.retiredTags == nil {
				a.retiredTags = map[string]bool{}
			}
			a.retiredTags[cn.ID] = true
		}
	}
}

// retireTagsLocked removes and returns every retired connection tag accepted by
// tryRetire.
// Caller must hold Daemon.mu.
func (a *applyRuntime) retireTagsLocked(tryRetire func(tag string) bool) []string {
	var retired []string
	for tag := range a.retiredTags {
		if !tryRetire(tag) {
			continue
		}
		delete(a.retiredTags, tag)
		retired = append(retired, tag)
	}
	return retired
}

// setServerHostsLocked replaces the compiled connection-to-host map.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setServerHostsLocked(hosts map[string]string) {
	a.serverHosts = hosts
}

// cloneServerHostsLocked returns a shallow copy of the compiled
// connection-to-host map for unlocked DNS/GeoIP lookups.
// Caller must hold Daemon.mu.
func (a *applyRuntime) cloneServerHostsLocked() map[string]string {
	return maps.Clone(a.serverHosts)
}

// stageRouteMetadataLocked stores prepared route metadata awaiting core
// admission.
// Caller must hold Daemon.mu.
func (a *applyRuntime) stageRouteMetadataLocked(meta *routeMetadata) {
	a.stagedRouteMetadata = meta
}

// stagedRouteMetadataLocked returns the staged route metadata awaiting
// publication.
// Caller must hold Daemon.mu.
func (a *applyRuntime) stagedRouteMetadataLocked() *routeMetadata {
	return a.stagedRouteMetadata
}

// publishRouteMetadataLocked atomically publishes the staged route metadata for
// lock-free readers.
// Caller must hold Daemon.mu.
func (a *applyRuntime) publishRouteMetadataLocked() {
	a.activeRouteMetadata.Store(a.stagedRouteMetadata)
}

// loadActiveRouteMetadata returns the currently active route metadata snapshot.
// Safe to call without Daemon.mu.
func (a *applyRuntime) loadActiveRouteMetadata() *routeMetadata {
	return a.activeRouteMetadata.Load()
}

// coreRestartedLocked reports whether the latest applyLocked restarted the
// embedded engine.
// Caller must hold Daemon.mu.
func (a *applyRuntime) coreRestartedLocked() bool {
	return a.coreRestarted
}

// setCoreRestartedLocked records whether the latest applyLocked restarted the
// embedded engine.
// Caller must hold Daemon.mu.
func (a *applyRuntime) setCoreRestartedLocked(restarted bool) {
	a.coreRestarted = restarted
}

// stageMemoryLimit applies cfg's memory recommendation, or the selected
// startup/default budget when unset. Rejected values are not applied.
// Safe to call without Daemon.mu (memoryDefault is immutable after New).
func (a *applyRuntime) stageMemoryLimit(cfg *model.Config) error {
	limit, ok := model.MemoryLimitBytes(cfg, a.memoryDefault)
	if !ok {
		return errMemoryLimit
	}
	debug.SetMemoryLimit(limit)
	return nil
}

// commitMemoryLimitLocked records the applied memory recommendation after
// activation succeeds.
// Caller must hold Daemon.mu.
func (a *applyRuntime) commitMemoryLimitLocked(cfg *model.Config) {
	if limit, ok := model.MemoryLimitBytes(cfg, a.memoryDefault); ok {
		a.memoryActive = limit
	}
}

// restoreActiveMemoryLimitLocked reverts the process memory limit to the last
// committed activation budget after a failed Apply attempt.
// Caller must hold Daemon.mu.
func (a *applyRuntime) restoreActiveMemoryLimitLocked() {
	debug.SetMemoryLimit(a.memoryActive)
}

// restoreBaselineMemoryLimitLocked resets the process memory limit and active
// budget to the baseline captured during New.
// Caller must hold Daemon.mu.
func (a *applyRuntime) restoreBaselineMemoryLimitLocked() {
	debug.SetMemoryLimit(a.memoryBaseline)
	a.memoryActive = a.memoryBaseline
}
