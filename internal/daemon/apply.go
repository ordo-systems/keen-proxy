package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/catalog"
	"github.com/ordo-systems/keen-proxy/internal/compile"
	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/engine"
	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

// ErrStaleConfig reports a PUT whose base revision no longer matches the
// applied configuration, so a draft saved over a background rotation is
// rejected instead of restoring old server credentials.
var ErrStaleConfig = errors.New("configuration revision is stale")

// ErrConfigStarting reports an Apply before the startup snapshot is installed.
var ErrConfigStarting = errors.New("daemon is still starting")

// ErrConfigNotSaved means the configuration committed and only its disk write failed.
var ErrConfigNotSaved = errors.New("configuration applied but not saved")

// ApplyRollbackError reports an unsuccessful restore without exposing either
// error's details. Unwrap preserves the original Apply error's classification.
type ApplyRollbackError struct {
	cause        error
	detachFailed bool
}

func (e *ApplyRollbackError) Error() string {
	const message = "configuration could not be applied; rollback failed"
	if e.detachFailed {
		return message + "; interception detach failed"
	}
	return message
}

func (e *ApplyRollbackError) Unwrap() error { return e.cause }

func (d *Daemon) nextRevisionLocked() string {
	d.revisionSeq++
	return d.revisionToken(d.revisionSeq)
}

func (d *Daemon) revisionToken(seq uint64) string {
	return d.revisionEpoch + ":" + strconv.FormatUint(seq, 36)
}

// Apply validates, applies, and persists configuration. A live commit returns
// the canonical ingress mode and revision in cfg, even if saving fails.
// Recovery from blocked startup commits only after saving.
func (d *Daemon) Apply(ctx context.Context, cfg *model.Config) error {
	by, from := applyActor(ctx)
	cfg.Defaults()
	catalog.AutoUpdate(cfg)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.opt.InitialConfig != nil {
		return ErrConfigStarting
	}
	if cfg.Revision != "" && (d.cfg == nil || cfg.Revision != d.cfg.Revision) {
		d.audit(by, "Configuration rejected", "config", "error", "stale configuration revision"+from)
		return fmt.Errorf("%w: reload the panel and reapply your edits", ErrStaleConfig)
	}
	if err := CheckPanelAccess(ctx, d.cfg, cfg); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", ErrPanelAccess.Error()+from)
		return err
	}
	prepareSubscriptionChanges(d.cfg, cfg)
	if err := cfg.ValidateDraftAgainst(func() *model.Config { return d.cfg }); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", "validate configuration"+from)
		return err
	}
	if err := ValidateDirectSources(cfg, d.DirectSources); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	if err := ValidateDNSRouterVPN(cfg, nil); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	// Retained GeoSite IDs must keep their source and parser so existing group
	// references cannot silently start following an ordinary SRS feed.
	for _, source := range cfg.NativeRuleSets {
		if prior, ok := nativeSRSSource(d.cfg, source.ID); ok && prior.GeoSiteTags != "" &&
			(source.GeoSiteTags == "" || source.URL != prior.URL) {
			err := errors.New("converting or retargeting GeoSite selections requires recreating them with new IDs")
			d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
			return err
		}
	}
	// Compile first so protocol errors do not disturb the running configuration.
	plan, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir, NativeRuleSetDir: d.nativeSRSDir})
	if err != nil {
		d.audit(by, "Configuration rejected", "config", "error", configFailureReason(atConfigStage(err, "compile configuration"))+from)
		return err
	}
	if plan.BlockedRouterTransports {
		raw, err := compile.ConnectionValidationConfig(cfg)
		if err == nil {
			err = engine.Validate(ctx, raw)
		}
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			// Constructor errors may contain secrets from connection parameters.
			err = errors.New("core rejected connection parameters: check type, required fields, and keys")
			d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
			return err
		}
	}
	candidate := *cfg
	candidate.LAN = cloneLAN(cfg.LAN)
	if cfg.OpenWrtScope != nil {
		scope := *cfg.OpenWrtScope
		candidate.OpenWrtScope = &scope
	}
	err = d.applyConfigLocked(ctx, &candidate, true)
	if err == nil || errors.Is(err, ErrConfigNotSaved) {
		cfg.LAN.StrictIngress, cfg.Revision = candidate.LAN.StrictIngress, candidate.Revision
	}
	return err
}

func applyActor(ctx context.Context) (by, from string) {
	who := actorOf(ctx)
	if who.From != "" {
		from = " (from " + who.From + ")"
	}
	return who.Who, from
}

func (d *Daemon) applyAdmissionLocked(ctx context.Context) error {
	if d.closed || (d.runCtx != nil && d.runCtx.Err() != nil) {
		return errDaemonStopping
	}
	return ctx.Err()
}

// applyConfigLocked is shared by draft Apply and saved recovery.
func (d *Daemon) applyConfigLocked(ctx context.Context, cfg *model.Config, save bool) error {
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	by, from := applyActor(ctx)
	if cfg == d.cfg {
		// Saved recovery can reuse the current config; do not restamp an
		// already published snapshot in place.
		candidate := *cfg
		cfg = &candidate
	}
	var confirmedTopology *netfilter.Topology
	if save {
		var err error
		confirmedTopology, err = d.prepareLANConfirmationsLocked(ctx, cfg)
		if err != nil {
			d.audit(by, "Configuration rejected", "config", "error", configFailureReason(err)+from)
			return err
		}
	}
	if err := d.checkScopeBackendTransitionLocked(cfg); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return err
	}
	if cfg.Intercept.Mode == model.InterceptTProxy &&
		(cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables || d.switchingToIPTablesLocked(cfg)) {
		route := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
		if err := d.preflightTProxyRoute(route); err != nil {
			const stage = "preflight TPROXY policy routing"
			d.audit(by, "Configuration rejected", "config", "error", stage+from)
			return atConfigStage(fmt.Errorf("%s: %w", stage, err), stage)
		}
	}
	if d.startupBlocked != nil {
		if err := validateSavedDNSRouterVPN(cfg); err != nil {
			return atConfigStage(err, "validate saved DNS interface")
		}
		// Do not activate a new plan over residual rules that no longer have listeners.
		if !d.switchingToIPTablesLocked(cfg) {
			if err := d.retryInactiveFirewallCleanupLocked(ctx); err != nil {
				return err
			}
		}
	}
	if err := d.checkNativeSRS(cfg); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", err.Error()+from)
		return atConfigStage(err, "native SRS preflight")
	}
	if err := d.openWrtScopePreflight(ctx, cfg); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", configFailureReason(err)+from)
		return err
	}
	if err := d.tproxyPreflight(ctx, cfg, nil); err != nil {
		d.audit(by, "Configuration rejected", "config", "error", configFailureReason(err)+from)
		return err
	}
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	topology, err := d.prepareTopologyLocked(ctx, cfg, confirmedTopology)
	if err != nil {
		d.audit(by, "Configuration rejected", "config", "error", configFailureReason(err)+from)
		return err
	}
	if names := cfg.FakeIPNames(); len(names) != 0 {
		if err := d.eng.CheckExistingFakeIPCapacity(names); err != nil {
			d.audit(by, "Configuration rejected", "config", "error", configFailureReason(err)+from)
			return err
		}
	}
	prev := d.cfg
	changes := configChanges(prev, cfg)
	activation := d.startupBlocked
	neighbors := d.neighbors
	var priorNativeIngress []string
	if d.planOn && isNativeNFT(d.plan) {
		priorNativeIngress = d.plan.Interfaces
	}
	previousIngress := d.topology.Ingress.Interfaces
	if d.rollbackPending != nil {
		previousIngress = d.rollbackIngress
	}
	ingressChanged := prev != nil && lanIngressChanged(prev.LAN, cfg.LAN)
	runtimeIngressChanged := prev == nil || !slices.Equal(topology.Ingress.Interfaces, d.plan.Interfaces)
	multiLAN := len(cfg.LAN.AdditionalInterfaces) != 0
	if save && addsMACOnlyOff(prev, cfg.Clients) {
		// A new exclusion must not use a stale binding or be saved without
		// checking for one. This supersedes any other reason to refresh ARP.
		observed, err := d.observeNeighbors(topology.Ingress.Interfaces, multiLAN)
		if err != nil {
			const reason = "cannot apply MAC-only Off without a readable ARP table; retry when device discovery is available or set a static IPv4 address"
			var pathErr *fs.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err // The system log is also exposed in the panel.
			}
			d.log.Warn("ARP read failed during device Apply", "err", err)
			d.audit(by, "Configuration rejected", "config", "error", reason+from)
			return errors.New(reason)
		}
		d.neighbors = observed
	} else if activation != nil || prev == nil || ingressChanged || runtimeIngressChanged || d.neighborUpdatePending || d.boundClientFencePending {
		// Preserve best-effort refreshes for activation, ingress changes, and
		// pending neighbor reconciliation when no new MAC-only Off is requested.
		d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, multiLAN)
	}
	routing, _ := d.runtimeNDMSCandidateLocked(cfg)
	// Candidate selectors may switch and prune members before the firewall
	// commits. Keep the previous selection and probe history for rollback.
	active, healthBefore := d.active, d.health
	if prev != nil && (len(prev.Subscriptions) > 0 || len(cfg.Subscriptions) > 0) {
		d.active = maps.Clone(active)
		d.health = maps.Clone(healthBefore)
		for _, sub := range cfg.Subscriptions {
			if len(sub.ManualBackups) == 0 {
				continue
			}
			if old := prev.SubscriptionByID(sub.ID); old == nil || old.Selected != sub.Selected {
				delete(d.active, sub.ID)
			}
		}
	}
	if err := d.applyProtectedLocked(ctx, cfg, topology, routing, true); err != nil {
		d.active, d.health = active, healthBefore
		// Keep the previous bindings unless the rollback topology changes their
		// eligible interfaces. Never compile with neighbors from the draft.
		d.neighbors = neighbors
		if errors.Is(err, errNFTPreflight) || errors.Is(err, errIPTablesPreflight) ||
			errors.Is(err, compile.ErrIngressRuleBudget) || errors.Is(err, compile.ErrOpenWrtScopeTopology) || errors.Is(err, compile.ErrSubscriptionProfile) ||
			compile.RejectedSavedConnection(err) != nil {
			d.audit(by, "Configuration rejected", "config", "error", configFailureReason(err)+from)
			return err
		}
		if errors.Is(err, engine.ErrRestartDeferred) {
			// The engine rejected the swap before dependency publication.
			return err
		}
		details := configFailureReason(err)
		restore := journalRestoreFailure(err)
		var rollbackRestore *journal.RestoreDiagnostic
		if activation != nil {
			d.log.Error("configuration failed to activate, interception remains inactive", "reason", details)
			d.restoreInactiveLocked(prev)
			details += "; interception remains inactive"
		} else if prev != nil {
			d.log.Error("new configuration failed to apply, restoring previous configuration", "reason", details)
			// The request may have been canceled after changing interception.
			parent := d.runCtx
			if parent == nil {
				parent = context.Background()
			}
			rollbackCtx, cancel := context.WithTimeout(parent, 10*time.Second)
			rbErr := d.restoreConfigurationLocked(rollbackCtx, prev, previousIngress, priorNativeIngress)
			cancel()
			if rbErr != nil {
				reason := configFailureReason(rbErr)
				d.log.Error("rollback also failed", "reason", reason)
				details += "; rollback also failed: " + reason
				rollbackRestore = journalRestoreFailure(rbErr)
				if !errors.Is(rbErr, errInstallInterception) {
					// The previous plan is not prepared even if ingress did not
					// change. Never allow a firewall-only retry of the draft.
					if d.planOn && !d.planDetachPending {
						if detachErr := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); detachErr != nil {
							reason := configFailureReason(atConfigStage(detachErr, "detach interception rules"))
							d.log.Warn("detach unready interception", "reason", reason)
							details += "; detach failed: " + reason
						}
					}
					// The draft may have opened a wider DNS listener.
					d.closeDNSLocked()
					d.plan = netfilter.Plan{Mode: d.plan.Mode, Backend: d.plan.Backend} // retain cleanup identity
					d.planPending = false
					d.cfg = prev
					d.live.Store(prev)
					d.rollbackPending = prev
					d.rollbackIngress = previousIngress
				}
				err = &ApplyRollbackError{cause: err, detachFailed: d.planDetachPending}
			} else {
				details += "; previous configuration restored"
			}
		}
		entry := journal.Entry{Actor: by, Action: "Configuration apply failed", Target: "config", Result: "error", Details: details + from}
		if restore != nil || rollbackRestore != nil {
			entry.FirewallApply = &journal.FirewallApplyDiagnostic{Restore: restore, RollbackRestore: rollbackRestore}
		}
		d.auditEntry(entry)
		return err
	}
	d.neighborUpdatePending = false
	d.clearBoundClientFenceLocked()
	var saveErr error
	if activation != nil {
		if err := d.finishRecoveryApplyLocked(ctx, cfg, save); err != nil {
			d.neighbors = neighbors
			d.restoreInactiveLocked(prev)
			reason := configFailureReason(err)
			var savedFailure *savedRecoveryActivationError
			if !errors.As(err, &savedFailure) {
				reason += "; interception remains inactive"
			}
			d.audit(by, "Configuration apply failed", "config", "error", reason+from)
			return err
		}
		d.commitMemoryLimit(cfg)
	} else if save {
		saveErr = d.persistConfig(cfg, false)
	}
	d.journals.SetLogLevel(cfg.System.LogLevel)
	d.unsaved = nil
	if saveErr != nil {
		d.unsaved = cfg
	}
	// Evidence belongs to the committed policy, not a draft that may roll back.
	targetChanged := prev != nil && prev.Failover.URL != cfg.Failover.URL
	if prev != nil && (targetChanged || probeDNSPolicyChanged(prev, cfg)) {
		d.probeTargetGeneration++
		d.probeAddr = probeAddress{}
		d.dnsRecovery = dnsRecovery{}
	}
	if targetChanged {
		clear(d.health)
		clear(d.allDown)
	}
	cfg.Revision = d.nextRevisionLocked()
	d.syncSubscriptionSourcesLocked(prev, cfg)
	d.syncNativeSRSLocked(cfg)
	d.trackRemovedConnectionsLocked(prev, cfg)
	d.live.Store(cfg)
	d.publishClientsLocked(time.Now())
	if !d.fakeIPWithoutIngress() {
		d.dnsAdmission.Resume()
	}
	d.recoveryConfigStale = false // The saved root and the retained configuration agree again.
	if activation != nil {
		d.startupBlocked = nil
		d.startupNativeSRSRecovery = false
		d.startupGeoRecovery = false
		d.geo.activationFailures = 0
		d.geo.activationNext = time.Time{}
		close(activation)
	}
	geoChanged := geoDownloadChanged(prev, cfg)
	if geoChanged {
		d.cancelGeoUpdateLocked(errGeoSuperseded)
	}
	if geoChanged || !slices.Equal(prev.GeoIP.Databases, cfg.GeoIP.Databases) {
		// Check the new download policy and newly enabled databases promptly.
		d.wakeGeo()
	}
	d.wakeSubs()
	go d.refreshConnCountries(context.Background())
	if saveErr != nil {
		d.audit(by, "Configuration applied but not saved", "config", "warn", configstore.DiagnosticReason(saveErr)+from)
		return fmt.Errorf("%w: %w", ErrConfigNotSaved, saveErr)
	}
	action := "Apply configuration"
	if save {
		d.log.Info("configuration applied and saved")
	} else {
		action = "Activate saved configuration"
		d.log.Info("saved configuration activated")
	}
	core := "core not restarted"
	if d.coreRestarted {
		core = "core restarted"
	}
	d.audit(by, action, "config", "ok", changes+"; "+core+from)
	return nil
}

// probeDNSPolicyChanged tests resolver and route authority, not listener-only
// settings that can restart DNS without changing who supplies probe answers.
func probeDNSPolicyChanged(prev, next *model.Config) bool {
	a, b := prev.DNS, next.DNS
	if a.Route != b.Route || a.Connection != b.Connection || a.Failure != b.Failure ||
		!slices.Equal(a.Upstreams, b.Upstreams) || !maps.Equal(a.Bootstrap, b.Bootstrap) {
		return true
	}
	return b.Route == "connection" && (!dnsRouteMatches(prev, next) ||
		lanIngressChanged(prev.LAN, next.LAN) || !slices.Equal(prev.LAN.WANInterfaces(), next.LAN.WANInterfaces()))
}

// finishRecoveryApplyLocked saves a management-only recovery before spending
// FakeIP slots, without advancing the retained snapshot on activation failure.
func (d *Daemon) finishRecoveryApplyLocked(ctx context.Context, cfg *model.Config, save bool) error {
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	if save {
		if err := d.persistConfig(cfg, true); err != nil {
			return atConfigStage(err, "save configuration: "+configstore.DiagnosticReason(err))
		}
	}
	err := d.activateFakeIP()
	if err != nil && save {
		// Disk now holds cfg; saved retry must not use the retained snapshot.
		d.recoveryConfigStale = true
		return &savedRecoveryActivationError{cause: err}
	}
	return err
}

var errInstallInterception = errors.New("interception rules")
var errMemoryLimit = &configStageError{reason: "system.memory_limit_mib: value cannot be applied"}
var errDaemonStopping = &configStageError{reason: "daemon is stopping"}

// Both rollback entry points hand over to firewall-only recovery only once
// the previous core and DNS listener are ready.
func (d *Daemon) restoreConfigurationLocked(ctx context.Context, cfg *model.Config, previousIngress, priorNativeIngress []string) error {
	topology, err := d.prepareTopologyLocked(ctx, cfg, nil)
	if err != nil {
		return err
	}
	var draftNativeIngress []string
	if d.planOn && isNativeNFT(d.plan) {
		draftNativeIngress = d.plan.Interfaces
	}
	neighbors := d.neighbors
	if !slices.Equal(previousIngress, topology.Ingress.Interfaces) {
		d.neighbors = d.readNeighbors(topology.Ingress.Interfaces, len(cfg.LAN.AdditionalInterfaces) != 0)
	}
	err = d.applyProtectedLocked(ctx, cfg, topology, d.ndms.acceptedFor(cfg), false)
	if errors.Is(err, errInstallInterception) {
		d.dnsResumeAfterFirewall = true
		noLongerEligible := func(name string) bool { return !slices.Contains(topology.Ingress.Interfaces, name) }
		if isNativeNFT(d.plan) && (slices.ContainsFunc(priorNativeIngress, noLongerEligible) ||
			slices.ContainsFunc(draftNativeIngress, noLongerEligible)) {
			// A failed atomic restore can leave either table installed.
			// Keep the prepared rollback plan pending, but never repair it
			// until the stale native table is confirmed detached.
			if detachErr := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); detachErr != nil {
				err = errors.Join(err, atConfigStage(detachErr, "detach stale native interception"))
			}
		}
	} else if err != nil {
		d.neighbors = neighbors
	} else if !d.fakeIPWithoutIngress() {
		d.dnsAdmission.Resume()
	}
	return err
}

// addsMACOnlyOff reports whether a client now needs an ARP-derived exclusion.
func addsMACOnlyOff(prev *model.Config, after []model.Client) bool {
	var before []model.Client
	if prev != nil {
		before = prev.Clients
	}
	if slices.Equal(before, after) {
		return false
	}
	old := make(map[string]bool)
	for _, cl := range before {
		if cl.Mode == model.ModeOff && cl.IP == "" {
			if mac, err := net.ParseMAC(cl.MAC); err == nil {
				old[mac.String()] = true
			}
		}
	}
	for _, cl := range after {
		if cl.Mode == model.ModeOff && cl.IP == "" {
			if mac, err := net.ParseMAC(cl.MAC); err == nil && !old[mac.String()] {
				return true
			}
		}
	}
	return false
}

// applyLocked reconciles runtime state with cfg while d.mu is held.
func (d *Daemon) applyLocked(ctx context.Context, cfg *model.Config) error {
	topology, err := d.prepareTopologyLocked(ctx, cfg, nil)
	if err != nil {
		return err
	}
	routing := d.ndms.acceptedFor(cfg)
	if d.startingInterception {
		routing, _ = d.ndms.candidate(cfg)
	}
	return d.applyProtectedLocked(ctx, cfg, topology, routing, d.startingInterception)
}

func (d *Daemon) applyProtectedLocked(ctx context.Context, cfg *model.Config, topology netfilter.Topology, routing ndmsRouting, preflight bool) error {
	prev := d.cfg
	var timing startupTiming
	if d.startingInterception {
		timing.log = d.log
	}
	phase := timing.begin("compile configuration")
	out, err := d.compileConfigLocked(cfg, topology, routing)
	timing.end("compile configuration", phase, err == nil)
	if err != nil {
		return atConfigStage(err, "compile configuration")
	}
	if preflight && isNativeNFT(out.Plan) {
		if err := d.preflightNFTLocked(ctx, out.Plan); err != nil {
			return err
		}
		if d.startingInterception {
			if err := d.detachResidualLegacyLocked(ctx); err != nil {
				return fmt.Errorf("%w: %w", errInstallInterception, err)
			}
		}
	}
	if d.switchingToIPTablesLocked(cfg) {
		if preflight {
			// Validate the full candidate while native rules, listeners and
			// policy routing are still in place.
			if err := d.preflightIPTablesMigrationLocked(ctx, out.Plan); err != nil {
				return err
			}
		}
		if d.startupBlocked != nil {
			if err := d.retryInactiveFirewallCleanupLocked(ctx); err != nil {
				return err
			}
		} else if d.planDetachPending {
			if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
				return atConfigStage(err, "detach residual native interception rules")
			}
		}
	}
	rebindScope := d.scopeDeviceChanged(topology)
	prepared := false
	applied := false
	defer func() {
		if prepared && !applied {
			debug.SetMemoryLimit(d.memoryActive)
		}
	}()
	var coreStarted time.Time
	prepare := func() error {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return err
		}
		prepared = true
		d.dnsAdmission.Suspend()
		d.invalidateFakeIP()
		d.dnsResumeAfterFirewall = false
		if rebindScope {
			// Fence only the scope. Leave the ordinary entry jumps in place across
			// the shared-core restart so other clients cannot fall through to direct.
			guardCtx, cancel := context.WithTimeout(ctx, firewallDetachTimeout)
			err := d.opt.Firewall.GuardOpenWrtScope(guardCtx, d.installedScope)
			cancel()
			if err != nil {
				return atConfigStage(fmt.Errorf("guard scope before rebinding listeners: %w", err), "guard scope before rebinding listeners")
			}
		}
		// Publishing can change the old plan's dependencies before iptables.
		d.planPending = false
		d.resetDomainGeneration()
		if prev != nil && (d.startupBlocked != nil || d.rollbackPending != nil || d.geo.countryErr != nil || d.geo.categoryErr != nil || !slices.Equal(prev.GeoIP.Databases, cfg.GeoIP.Databases)) {
			d.reloadGeoLocked(cfg)
		}
		d.cfg = cfg
		d.coreRestarted = false
		phase := timing.begin("publish rule sets")
		err := d.publishCompiledLocked(out)
		timing.end("publish rule sets", phase, err == nil)
		if err == nil {
			// The engine reads the freshly published rule sets after prepare returns.
			coreStarted = timing.begin("sing-box apply")
		}
		return atConfigStage(err, "publish rule sets")
	}
	coreCtx := engine.WithPostStartHook(ctx, d.reselectBeforeAdmission)
	if rebindScope {
		coreCtx = engine.WithForcedRestart(coreCtx)
	}
	restarted, err := d.eng.ApplyPrepared(coreCtx, out.SingBox, prepare)
	if !coreStarted.IsZero() {
		timing.end("sing-box apply", coreStarted, err == nil)
	}
	if err != nil {
		if prepared {
			d.dependenciesPending = true
		}
		var staged *configStageError
		if errors.As(err, &staged) {
			return err
		}
		return atConfigStage(err, engineApplyStage)
	} else if restarted && prev != nil && d.startupBlocked == nil {
		d.coreRestarted = true
		d.log.Info("sing-box core restarted with new configuration")
	} else if !restarted {
		// A manual pick may change even when the compiled bytes do not.
		if err := d.reselectLocked(); err != nil {
			return atConfigStage(err, engineApplyStage)
		}
		d.publishRouteMetadataLocked()
	}
	d.dependenciesPending = false
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	d.filters.Configure(cfg.Filters)

	if out.Plan.FakeIP && len(out.Plan.Interfaces) == 0 {
		d.closeDNSLocked() // never expose a FakeIP listener on an excluded device
	} else if d.dns == nil || d.rollbackPending != nil || rebindScope ||
		(restarted && cfg.DNS.Route == "connection") ||
		(cfg.OpenWrtScope != nil && d.dnsScoped == nil) ||
		!reflect.DeepEqual(d.dnsPolicy.OpenWrtScope, cfg.OpenWrtScope) ||
		(len(d.dnsPolicy.LAN.AdditionalInterfaces) != 0) != (len(cfg.LAN.AdditionalInterfaces) != 0) ||
		(out.Plan.FakeIP && (d.dnsPolicy.LAN.Interface != cfg.LAN.Interface || d.dnsBoundIfIndex != topology.PrimaryIfIndex)) ||
		dnsFrontendChanged(d.dnsPolicy.DNS, cfg.DNS) || dnsGroupsChanged(d.dnsPolicy.Groups, cfg.Groups) ||
		dnsRouterVPNPolicyChanged(d.dnsPolicy, cfg) ||
		(cfg.DNS.Route == "connection" && dnsOutboundPrefix(d.dnsPolicy, cfg.DNS.Connection) != dnsOutboundPrefix(cfg, cfg.DNS.Connection)) {
		d.closeDNSLocked()
		phase = timing.begin("DNS listener")
		err := d.startDNS(topology.PrimaryIfIndex)
		timing.end("DNS listener", phase, err == nil)
		if err != nil {
			return atConfigStage(fmt.Errorf("DNS: %w", err), "DNS listener")
		}
	}

	newRoute := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
	wantRoute := cfg.Intercept.Mode == model.InterceptTProxy
	oldNFT, newNFT := isNativeNFT(d.plan), isNativeNFT(out.Plan)
	// A backend switch cannot have both sets of hooks installed. A native
	// replacement can keep the old table until the transaction commits unless
	// its policy route must be changed first.
	if d.plan.Mode != "" && (oldNFT != newNFT || (!newNFT && d.plan.Mode != out.Plan.Mode) ||
		(oldNFT && wantRoute && d.routeRelease != nil && newRoute != d.route)) {
		if err := d.removePlanFirewall(); err != nil {
			return atConfigStage(fmt.Errorf("remove previous interception: %w", err), "remove previous interception")
		}
	}
	if newNFT && !oldNFT && !d.startingInterception {
		// Check compatibility jumps only once the old backend's active hooks
		// have been detached; before then they are expected to be present.
		if err := d.detachResidualLegacyLocked(ctx); err != nil {
			return atConfigStage(err, "detach residual legacy interception rules")
		}
	}
	releaseAfterCommit := oldNFT && newNFT && !wantRoute
	if d.routeRelease != nil && !releaseAfterCommit && (!wantRoute || newRoute != d.route) {
		if err := d.removeRouteLocked(); err != nil {
			d.firewallRun.failed("route_cleanup_failed")
			return atConfigStage(err, "release previous TPROXY policy route")
		}
	}
	if wantRoute && d.routeRelease == nil {
		phase = timing.begin("TPROXY policy route")
		release, err := d.acquireTProxyRoute(newRoute)
		timing.end("TPROXY policy route", phase, err == nil)
		if err != nil {
			return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
		}
		d.route, d.routeRelease = newRoute, release
	}

	d.plan = out.Plan
	d.topology = topology
	d.scopeBoundIfIndex = topology.ScopeIfIndex
	d.rollbackPending = nil // The plan and dependencies are ready; firewall-only retries are safe.
	d.rollbackIngress = nil
	phase = timing.begin("firewall")
	err = d.installFirewall(ctx)
	timing.end("firewall", phase, err == nil)
	if err != nil {
		if errors.Is(err, engine.ErrFakeIPStore) {
			d.dependenciesPending = true
			return atConfigStage(err, "provision FakeIP address book")
		}
		// Native commits are atomic. Removing the table here would destroy the
		// previous working plan on failed same-backend updates.
		if d.fakeIPWithoutIngress() {
			// A failed empty plan must not leave the prior LAN redirects active
			// or reopen forwarding of previously issued synthetic addresses.
			if cleanupErr := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("detach failed interception: %w", cleanupErr))
			}
		} else if !newNFT && d.startupBlocked == nil && d.plan.OpenWrtScope == nil && !d.scopeMayExist {
			if cleanupErr := d.removeFirewall(); cleanupErr != nil {
				err = errors.Join(err, fmt.Errorf("remove failed interception: %w", cleanupErr))
			}
		}
		d.planPending = true
		return fmt.Errorf("%w: %w", errInstallInterception, err)
	}
	if releaseAfterCommit {
		if err := d.removeRouteLocked(); err != nil {
			d.firewallRun.failed("route_cleanup_failed")
			return atConfigStage(err, "release previous TPROXY policy route")
		}
	}
	if d.startupBlocked == nil {
		d.commitMemoryLimit(cfg)
	}
	d.ndms.accepted = routing
	applied = true
	return nil
}

// Every core start, including recovery and watchdog updates, must seed runtime
// selections before admitting traffic. The caller holds d.mu.
func (d *Daemon) applyCoreLocked(ctx context.Context, raw []byte) (bool, error) {
	restarted, err := d.eng.ApplyCtx(engine.WithPostStartHook(ctx, d.reselectBeforeAdmission), raw)
	if err == nil && !restarted {
		d.publishRouteMetadataLocked()
	}
	return restarted, err
}

// dnsFrontendChanged ignores the firewall-only source exemptions.
func dnsFrontendChanged(prev, next model.DNS) bool {
	prev.BypassSources, next.BypassSources = nil, nil
	// The serialized config can contain an empty list for omitted upstreams.
	if len(prev.Upstreams) == 0 && len(next.Upstreams) == 0 {
		prev.Upstreams, next.Upstreams = nil, nil
	}
	return !reflect.DeepEqual(prev, next)
}

// dnsGroupsChanged ignores NDMS source routing and treats empty entries as omissions.
func dnsGroupsChanged(prev, next []model.Group) bool {
	return !slices.EqualFunc(prev, next, func(a, b model.Group) bool {
		a.NDMSProfiles, b.NDMSProfiles = nil, nil
		if len(a.Entries) == 0 && len(b.Entries) == 0 {
			a.Entries, b.Entries = nil, nil
		}
		return reflect.DeepEqual(a, b)
	})
}

// stageMemoryLimit applies cfg's recommendation, or the selected startup/default budget when unset.
// A rejected value is not forwarded to the runtime. Success is recorded only by commitMemoryLimit.
func (d *Daemon) stageMemoryLimit(cfg *model.Config) error {
	limit, ok := model.MemoryLimitBytes(cfg, d.memoryDefault)
	if !ok {
		return errMemoryLimit
	}
	debug.SetMemoryLimit(limit)
	return nil
}

// commitMemoryLimit records the recommendation after activation succeeds.
func (d *Daemon) commitMemoryLimit(cfg *model.Config) {
	if limit, ok := model.MemoryLimitBytes(cfg, d.memoryDefault); ok {
		d.memoryActive = limit
	}
}
