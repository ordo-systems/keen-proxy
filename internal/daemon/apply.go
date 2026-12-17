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
	reject := func(reason string) {
		d.audit(by, "Configuration rejected", "config", "error", reason+from)
	}
	if cfg.Revision != "" && (d.cfg == nil || cfg.Revision != d.cfg.Revision) {
		reject("stale configuration revision")
		return fmt.Errorf("%w: reload the panel and reapply your edits", ErrStaleConfig)
	}
	if err := d.preflightApplyDraftLocked(ctx, cfg, reject); err != nil {
		return err
	}
	candidate := *cfg
	candidate.LAN = cloneLAN(cfg.LAN)
	if cfg.OpenWrtScope != nil {
		scope := *cfg.OpenWrtScope
		candidate.OpenWrtScope = &scope
	}
	err := d.applyConfigLocked(ctx, &candidate, true)
	if err == nil || errors.Is(err, ErrConfigNotSaved) {
		cfg.LAN.StrictIngress, cfg.Revision = candidate.LAN.StrictIngress, candidate.Revision
	}
	return err
}

// preflightApplyDraftLocked authorizes the edit before normalizing subscriptions
// and validating against the current configuration.
func (d *Daemon) preflightApplyDraftLocked(ctx context.Context, cfg *model.Config, reject func(string)) error {
	if err := CheckPanelAccess(ctx, d.cfg, cfg); err != nil {
		reject(ErrPanelAccess.Error())
		return err
	}
	prepareSubscriptionChanges(d.cfg, cfg)
	if err := cfg.ValidateDraftAgainst(func() *model.Config { return d.cfg }); err != nil {
		reject("validate configuration")
		return err
	}
	return d.preflightApplySourcesLocked(ctx, cfg, reject)
}

// preflightApplySourcesLocked checks router addresses and interfaces and
// prevents retained GeoSite selections from silently changing feed or parser.
func (d *Daemon) preflightApplySourcesLocked(ctx context.Context, cfg *model.Config, reject func(string)) error {
	if err := ValidateDirectSources(cfg, d.DirectSources); err != nil {
		reject(err.Error())
		return err
	}
	if err := ValidateDNSRouterVPN(cfg, nil); err != nil {
		reject(err.Error())
		return err
	}
	for _, source := range cfg.NativeRuleSets {
		if prior, ok := nativeSRSSource(d.cfg, source.ID); ok && prior.GeoSiteTags != "" &&
			(source.GeoSiteTags == "" || source.URL != prior.URL) {
			err := errors.New("converting or retargeting GeoSite selections requires recreating them with new IDs")
			reject(err.Error())
			return err
		}
	}
	return d.preflightApplyPlanLocked(ctx, cfg, reject)
}

// preflightApplyPlanLocked catches compile errors and validates transports the
// compiler temporarily replaced with block outbounds, before changing runtime state.
func (d *Daemon) preflightApplyPlanLocked(ctx context.Context, cfg *model.Config, reject func(string)) error {
	plan, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir, NativeRuleSetDir: d.nativeSRSDir})
	if err != nil {
		reject(configFailureReason(atConfigStage(err, "compile configuration")))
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
			reject(err.Error())
			return err
		}
	}
	return nil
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
	reject := func(reason string) {
		d.audit(by, "Configuration rejected", "config", "error", reason+from)
	}
	topology, err := d.prepareApplyTopologyLocked(ctx, cfg, save, reject)
	if err != nil {
		return err
	}

	prev := d.cfg
	changes := configChanges(prev, cfg)
	activation := d.startupBlocked
	neighbors := d.neighbors
	rollback := d.captureApplyRollbackLocked(prev)
	if err := d.refreshApplyNeighborsLocked(cfg, topology.Ingress.Interfaces, save); err != nil {
		reject(err.Error())
		return err
	}
	routing, _ := d.runtimeNDMSCandidateLocked(cfg)
	active, healthBefore := d.active, d.health
	d.stageApplySubscriptionSelectionsLocked(prev, cfg)
	if err := d.applyProtectedLocked(ctx, cfg, topology, routing, true); err != nil {
		d.active, d.health = active, healthBefore
		// Keep the previous bindings unless the rollback topology changes their
		// eligible interfaces. Never compile with neighbors from the draft.
		d.neighbors = neighbors
		err, entry := d.recoverProtectedApplyFailureLocked(err, rollback, activation != nil)
		if entry != nil {
			entry.Actor = by
			entry.Details += from
			d.auditEntry(*entry)
		}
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
	d.publishAppliedConfigLocked(prev, cfg, activation, saveErr)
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

// prepareApplyTopologyLocked validates draft authority before any cleanup,
// then establishes the topology and FakeIP capacity for the candidate.
func (d *Daemon) prepareApplyTopologyLocked(ctx context.Context, cfg *model.Config, save bool, reject func(string)) (netfilter.Topology, error) {
	var confirmedTopology *netfilter.Topology
	if save {
		var err error
		confirmedTopology, err = d.prepareLANConfirmationsLocked(ctx, cfg)
		if err != nil {
			reject(configFailureReason(err))
			return netfilter.Topology{}, err
		}
	}
	if err := d.preflightApplyRuntimeLocked(ctx, cfg, reject); err != nil {
		return netfilter.Topology{}, err
	}
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return netfilter.Topology{}, err
	}
	topology, err := d.prepareTopologyLocked(ctx, cfg, confirmedTopology)
	if err != nil {
		reject(configFailureReason(err))
		return netfilter.Topology{}, err
	}
	if names := cfg.FakeIPNames(); len(names) != 0 {
		if err := d.eng.CheckExistingFakeIPCapacity(names); err != nil {
			reject(configFailureReason(err))
			return netfilter.Topology{}, err
		}
	}
	return topology, nil
}

// preflightApplyRuntimeLocked checks activation prerequisites in order, before
// consuming the final topology snapshot.
func (d *Daemon) preflightApplyRuntimeLocked(ctx context.Context, cfg *model.Config, reject func(string)) error {
	if err := d.prepareApplyFirewallLocked(ctx, cfg, reject); err != nil {
		return err
	}
	if err := d.checkNativeSRS(cfg); err != nil {
		reject(err.Error())
		return atConfigStage(err, "native SRS preflight")
	}
	if err := d.openWrtScopePreflight(ctx, cfg); err != nil {
		reject(configFailureReason(err))
		return err
	}
	if err := d.tproxyPreflight(ctx, cfg, nil); err != nil {
		reject(configFailureReason(err))
		return err
	}
	return nil
}

// prepareApplyFirewallLocked checks backend transitions before cleaning up
// blocked startup state. Reverse migrations defer cleanup to the commit path.
func (d *Daemon) prepareApplyFirewallLocked(ctx context.Context, cfg *model.Config, reject func(string)) error {
	if err := d.checkScopeBackendTransitionLocked(cfg); err != nil {
		reject(err.Error())
		return err
	}
	if cfg.Intercept.Mode == model.InterceptTProxy &&
		(cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables || d.switchingToIPTablesLocked(cfg)) {
		route := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
		if err := d.preflightTProxyRoute(route); err != nil {
			const stage = "preflight TPROXY policy routing"
			reject(stage)
			return atConfigStage(fmt.Errorf("%s: %w", stage, err), stage)
		}
	}
	if d.startupBlocked == nil {
		return nil
	}
	if err := validateSavedDNSRouterVPN(cfg); err != nil {
		return atConfigStage(err, "validate saved DNS interface")
	}
	if d.switchingToIPTablesLocked(cfg) {
		return nil
	}
	// Do not activate a new plan over residual rules that no longer have listeners.
	return d.retryInactiveFirewallCleanupLocked(ctx)
}

// refreshApplyNeighborsLocked requires fresh ARP for new MAC-only exclusions;
// all other refreshes keep the existing best-effort policy.
func (d *Daemon) refreshApplyNeighborsLocked(cfg *model.Config, ingress []string, save bool) error {
	prev := d.cfg
	multiLAN := len(cfg.LAN.AdditionalInterfaces) != 0
	if save && addsMACOnlyOff(prev, cfg.Clients) {
		observed, err := d.observeNeighbors(ingress, multiLAN)
		if err != nil {
			var pathErr *fs.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err // The system log is also exposed in the panel.
			}
			d.log.Warn("ARP read failed during device Apply", "err", err)
			return errors.New("cannot apply MAC-only Off without a readable ARP table; retry when device discovery is available or set a static IPv4 address")
		}
		d.neighbors = observed
		return nil
	}
	if d.needsApplyNeighborRefreshLocked(prev, cfg, ingress) {
		d.neighbors = d.readNeighbors(ingress, multiLAN)
	}
	return nil
}

func (d *Daemon) needsApplyNeighborRefreshLocked(prev, cfg *model.Config, ingress []string) bool {
	// Reobserve when the accepted bindings may no longer cover the candidate.
	return d.startupBlocked != nil || prev == nil || lanIngressChanged(prev.LAN, cfg.LAN) ||
		!slices.Equal(ingress, d.plan.Interfaces) || d.neighborUpdatePending || d.boundClientFencePending
}

// stageApplySubscriptionSelectionsLocked isolates the selection and health maps
// from candidate updates until the firewall commits.
func (d *Daemon) stageApplySubscriptionSelectionsLocked(prev, cfg *model.Config) {
	if prev == nil || (len(prev.Subscriptions) == 0 && len(cfg.Subscriptions) == 0) {
		return
	}
	d.active = maps.Clone(d.active)
	d.health = maps.Clone(d.health)
	for _, sub := range cfg.Subscriptions {
		if len(sub.ManualBackups) == 0 {
			continue
		}
		if old := prev.SubscriptionByID(sub.ID); old == nil || old.Selected != sub.Selected {
			delete(d.active, sub.ID)
		}
	}
}

// applyRollbackCheckpoint keeps the config and ingress needed to restore the
// previous plan, even when the current topology is from a failed draft.
type applyRollbackCheckpoint struct {
	previous      *model.Config
	ingress       []string
	nativeIngress []string
}

func (d *Daemon) captureApplyRollbackLocked(prev *model.Config) applyRollbackCheckpoint {
	checkpoint := applyRollbackCheckpoint{previous: prev}
	if d.planOn && isNativeNFT(d.plan) {
		checkpoint.nativeIngress = d.plan.Interfaces
	}
	checkpoint.ingress = d.topology.Ingress.Interfaces
	if d.rollbackPending != nil {
		checkpoint.ingress = d.rollbackIngress
	}
	return checkpoint
}

// recoverProtectedApplyFailureLocked classifies a protected apply failure,
// restores runtime state if needed, and returns the audit entry to attribute.
func (d *Daemon) recoverProtectedApplyFailureLocked(err error, rollback applyRollbackCheckpoint, activation bool) (error, *journal.Entry) {
	if errors.Is(err, errNFTPreflight) || errors.Is(err, errIPTablesPreflight) ||
		errors.Is(err, compile.ErrIngressRuleBudget) || errors.Is(err, compile.ErrOpenWrtScopeTopology) ||
		errors.Is(err, compile.ErrSubscriptionProfile) || compile.RejectedSavedConnection(err) != nil {
		return err, &journal.Entry{Action: "Configuration rejected", Target: "config", Result: "error", Details: configFailureReason(err)}
	}
	if errors.Is(err, engine.ErrRestartDeferred) {
		// The engine rejected the swap before dependency publication.
		return err, nil
	}

	details := configFailureReason(err)
	restore := journalRestoreFailure(err)
	var rollbackRestore *journal.RestoreDiagnostic
	switch {
	case activation:
		d.log.Error("configuration failed to activate, interception remains inactive", "reason", details)
		d.restoreInactiveLocked(rollback.previous)
		details += "; interception remains inactive"
	case rollback.previous != nil:
		d.log.Error("new configuration failed to apply, restoring previous configuration", "reason", details)
		if rbErr := d.tryApplyRollbackLocked(rollback); rbErr != nil {
			reason := configFailureReason(rbErr)
			d.log.Error("rollback also failed", "reason", reason)
			details += "; rollback also failed: " + reason
			rollbackRestore = journalRestoreFailure(rbErr)
			if !errors.Is(rbErr, errInstallInterception) {
				details += d.deferApplyRollbackLocked(rollback)
			}
			err = &ApplyRollbackError{cause: err, detachFailed: d.planDetachPending}
		} else {
			details += "; previous configuration restored"
		}
	}
	entry := &journal.Entry{Action: "Configuration apply failed", Target: "config", Result: "error", Details: details}
	if restore != nil || rollbackRestore != nil {
		entry.FirewallApply = &journal.FirewallApplyDiagnostic{Restore: restore, RollbackRestore: rollbackRestore}
	}
	return err, entry
}

// tryApplyRollbackLocked bounds rollback by the daemon lifetime, not the
// request lifetime: the request may be canceled after changing interception.
func (d *Daemon) tryApplyRollbackLocked(rollback applyRollbackCheckpoint) error {
	parent := d.runCtx
	if parent == nil {
		parent = context.Background()
	}
	rollbackCtx, cancel := context.WithTimeout(parent, 10*time.Second)
	err := d.restoreConfigurationLocked(rollbackCtx, rollback.previous, rollback.ingress, rollback.nativeIngress)
	cancel()
	return err
}

// deferApplyRollbackLocked fences an unprepared plan and makes recovery
// rebuild the previous configuration, not reinstall the draft's firewall.
func (d *Daemon) deferApplyRollbackLocked(rollback applyRollbackCheckpoint) (auditSuffix string) {
	if d.planOn && !d.planDetachPending {
		if detachErr := d.detachFirewallLocked(context.Background(), firewallDetachTimeout); detachErr != nil {
			reason := configFailureReason(atConfigStage(detachErr, "detach interception rules"))
			d.log.Warn("detach unready interception", "reason", reason)
			auditSuffix = "; detach failed: " + reason
		}
	}
	// The draft may have opened a wider DNS listener.
	d.closeDNSLocked()
	d.plan = netfilter.Plan{Mode: d.plan.Mode, Backend: d.plan.Backend} // retain cleanup identity
	d.planPending = false
	d.cfg = rollback.previous
	d.live.Store(rollback.previous)
	d.rollbackPending = rollback.previous
	d.rollbackIngress = rollback.ingress
	return auditSuffix
}

// publishAppliedConfigLocked advances the live revision and releases dependent
// work only once the runtime is accepted, even when a live save must be retried.
func (d *Daemon) publishAppliedConfigLocked(prev, cfg *model.Config, activation chan struct{}, saveErr error) {
	d.journals.SetLogLevel(cfg.System.LogLevel)
	d.unsaved = nil
	if saveErr != nil {
		d.unsaved = cfg
	}
	d.invalidateAppliedProbeEvidenceLocked(prev, cfg)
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
}

func (d *Daemon) invalidateAppliedProbeEvidenceLocked(prev, cfg *model.Config) {
	// Evidence belongs to the committed policy, not a draft that may roll back.
	if prev == nil {
		return
	}
	targetChanged := prev.Failover.URL != cfg.Failover.URL
	if targetChanged || probeDNSPolicyChanged(prev, cfg) {
		d.probeTargetGeneration++
		d.probeAddr = probeAddress{}
		d.dnsRecovery = dnsRecovery{}
	}
	if targetChanged {
		clear(d.health)
		clear(d.allDown)
	}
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
		if key := macOnlyOffKey(cl); key != "" {
			old[key] = true
		}
	}
	for _, cl := range after {
		if key := macOnlyOffKey(cl); key != "" && !old[key] {
			return true
		}
	}
	return false
}

// macOnlyOffKey identifies a valid Off client whose exclusion needs ARP.
func macOnlyOffKey(cl model.Client) string {
	if cl.Mode != model.ModeOff || cl.IP != "" {
		return ""
	}
	mac, err := net.ParseMAC(cl.MAC)
	if err != nil {
		return ""
	}
	return mac.String()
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

// applyProtectedLocked prepares dependencies before committing interception.
// The caller holds d.mu, owns rollback, and decides when to resume DNS admission.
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
	if err := d.prepareProtectedFirewallLocked(ctx, cfg, out.Plan, preflight); err != nil {
		return err
	}

	rebindScope := d.scopeDeviceChanged(topology)
	memoryStaged, applied := false, false
	defer func() {
		if memoryStaged && !applied {
			debug.SetMemoryLimit(d.memoryActive)
		}
	}()
	restarted, err := d.applyProtectedCoreLocked(ctx, prev, cfg, out, rebindScope, timing, &memoryStaged)
	if err != nil {
		return err
	}
	if err := d.reconcileProtectedDNSLocked(cfg, topology.PrimaryIfIndex, out.Plan, rebindScope, restarted, timing); err != nil {
		return err
	}
	if err := d.commitProtectedInterceptionLocked(ctx, cfg, topology, out.Plan, timing); err != nil {
		return err
	}
	if d.startupBlocked == nil {
		d.commitMemoryLimit(cfg)
	}
	d.ndms.accepted = routing
	applied = true
	return nil
}

// prepareProtectedFirewallLocked validates migrations before retiring residual hooks.
func (d *Daemon) prepareProtectedFirewallLocked(ctx context.Context, cfg *model.Config, plan netfilter.Plan, preflight bool) error {
	if preflight && isNativeNFT(plan) {
		if err := d.preflightNFTLocked(ctx, plan); err != nil {
			return err
		}
		if d.startingInterception {
			if err := d.detachResidualLegacyLocked(ctx); err != nil {
				return fmt.Errorf("%w: %w", errInstallInterception, err)
			}
		}
	}
	if !d.switchingToIPTablesLocked(cfg) {
		return nil
	}
	return d.prepareProtectedIPTablesMigrationLocked(ctx, plan, preflight)
}

func (d *Daemon) prepareProtectedIPTablesMigrationLocked(ctx context.Context, plan netfilter.Plan, preflight bool) error {
	if preflight {
		// Validate the full candidate while native rules, listeners and
		// policy routing are still in place.
		if err := d.preflightIPTablesMigrationLocked(ctx, plan); err != nil {
			return err
		}
	}
	if d.startupBlocked != nil {
		return d.retryInactiveFirewallCleanupLocked(ctx)
	}
	if d.planDetachPending {
		return atConfigStage(d.detachFirewallLocked(ctx, firewallDetachTimeout), "detach residual native interception rules")
	}
	return nil
}

// applyProtectedCoreLocked publishes dependencies only after the restart gate.
// memoryStaged lets the caller restore the process limit if any later phase fails.
func (d *Daemon) applyProtectedCoreLocked(ctx context.Context, prev, cfg *model.Config, out compile.Output, rebindScope bool, timing startupTiming, memoryStaged *bool) (bool, error) {
	var coreStarted time.Time
	prepare := func() error {
		if err := d.stageMemoryLimit(cfg); err != nil {
			return err
		}
		*memoryStaged = true
		err := d.publishProtectedDependenciesLocked(ctx, prev, cfg, out, rebindScope, timing)
		if err == nil {
			// The engine reads the freshly published rule sets after prepare returns.
			coreStarted = timing.begin(engineApplyStage)
		}
		return err
	}
	coreCtx := engine.WithPostStartHook(ctx, d.reselectBeforeAdmission)
	if rebindScope {
		coreCtx = engine.WithForcedRestart(coreCtx)
	}
	restarted, err := d.eng.ApplyPrepared(coreCtx, out.SingBox, prepare)
	if !coreStarted.IsZero() {
		timing.end(engineApplyStage, coreStarted, err == nil)
	}
	if err != nil {
		if *memoryStaged {
			d.dependenciesPending = true
		}
		var staged *configStageError
		if errors.As(err, &staged) {
			return false, err
		}
		return false, atConfigStage(err, engineApplyStage)
	}
	return d.publishProtectedCorePolicyLocked(prev, cfg, restarted)
}

// publishProtectedCorePolicyLocked accepts prepared policy only after the
// engine call has released its lock and any unchanged-core reselection succeeds.
func (d *Daemon) publishProtectedCorePolicyLocked(prev, cfg *model.Config, restarted bool) (bool, error) {
	if restarted && prev != nil && d.startupBlocked == nil {
		d.coreRestarted = true
		d.log.Info("sing-box core restarted with new configuration")
	} else if !restarted {
		// A manual pick may change even when the compiled bytes do not.
		if err := d.reselectLocked(); err != nil {
			return false, atConfigStage(err, engineApplyStage)
		}
		d.publishRouteMetadataLocked()
	}
	d.dependenciesPending = false
	d.domainFallback.Store(compile.NewDNSFallbackMatcher(cfg))
	d.filters.Configure(cfg.Filters)
	return restarted, nil
}

// publishProtectedDependenciesLocked runs inside the engine's prepare callback;
// it must not call back into the engine while the engine mutex is held.
func (d *Daemon) publishProtectedDependenciesLocked(ctx context.Context, prev, cfg *model.Config, out compile.Output, rebindScope bool, timing startupTiming) error {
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
	return atConfigStage(err, "publish rule sets")
}

// reconcileProtectedDNSLocked readies the listeners without opening admission.
func (d *Daemon) reconcileProtectedDNSLocked(cfg *model.Config, primaryIfIndex int, plan netfilter.Plan, rebindScope, restarted bool, timing startupTiming) error {
	if plan.FakeIP && len(plan.Interfaces) == 0 {
		d.closeDNSLocked() // never expose a FakeIP listener on an excluded device
		return nil
	}
	if !d.protectedDNSNeedsRestartLocked(cfg, primaryIfIndex, plan.FakeIP, rebindScope, restarted) {
		return nil
	}
	d.closeDNSLocked()
	phase := timing.begin("DNS listener")
	err := d.startDNS(primaryIfIndex)
	timing.end("DNS listener", phase, err == nil)
	if err != nil {
		return atConfigStage(fmt.Errorf("DNS: %w", err), "DNS listener")
	}
	return nil
}

// protectedDNSNeedsRestartLocked checks runtime readiness before reading the
// retained listener policy, which is absent when there is no listener.
func (d *Daemon) protectedDNSNeedsRestartLocked(cfg *model.Config, primaryIfIndex int, fakeIP, rebindScope, restarted bool) bool {
	if d.dns == nil || d.rollbackPending != nil || rebindScope ||
		(restarted && cfg.DNS.Route == "connection") ||
		(cfg.OpenWrtScope != nil && d.dnsScoped == nil) {
		return true
	}
	prev := d.dnsPolicy
	return d.protectedDNSBindingChangedLocked(prev, cfg, primaryIfIndex, fakeIP) || protectedDNSPolicyChanged(prev, cfg)
}

// protectedDNSBindingChangedLocked compares the address family, scope and
// physical interface needed by the bound inlets.
func (d *Daemon) protectedDNSBindingChangedLocked(prev, cfg *model.Config, primaryIfIndex int, fakeIP bool) bool {
	return !reflect.DeepEqual(prev.OpenWrtScope, cfg.OpenWrtScope) ||
		(len(prev.LAN.AdditionalInterfaces) != 0) != (len(cfg.LAN.AdditionalInterfaces) != 0) ||
		(fakeIP && (prev.LAN.Interface != cfg.LAN.Interface || d.dnsBoundIfIndex != primaryIfIndex))
}

// protectedDNSPolicyChanged checks the policy captured when the listener started.
func protectedDNSPolicyChanged(prev, cfg *model.Config) bool {
	return dnsFrontendChanged(prev.DNS, cfg.DNS) || dnsGroupsChanged(prev.Groups, cfg.Groups) ||
		dnsRouterVPNPolicyChanged(prev, cfg) ||
		(cfg.DNS.Route == "connection" && dnsOutboundPrefix(prev, cfg.DNS.Connection) != dnsOutboundPrefix(cfg, cfg.DNS.Connection))
}

// commitProtectedInterceptionLocked changes the route and firewall only after
// the candidate core and DNS dependencies are ready.
func (d *Daemon) commitProtectedInterceptionLocked(ctx context.Context, cfg *model.Config, topology netfilter.Topology, plan netfilter.Plan, timing startupTiming) error {
	newRoute := netfilter.TProxyRoute{Mark: cfg.Intercept.FWMark, Table: cfg.Intercept.RouteTable}
	wantRoute := cfg.Intercept.Mode == model.InterceptTProxy
	oldNFT, newNFT := isNativeNFT(d.plan), isNativeNFT(plan)
	if err := d.detachPreviousProtectedFirewallLocked(ctx, plan, newRoute, wantRoute); err != nil {
		return err
	}
	releaseAfterCommit := oldNFT && newNFT && !wantRoute
	if err := d.prepareProtectedPolicyRouteLocked(newRoute, wantRoute, releaseAfterCommit, timing); err != nil {
		return err
	}

	d.plan = plan
	d.topology = topology
	d.scopeBoundIfIndex = topology.ScopeIfIndex
	d.rollbackPending = nil // The plan and dependencies are ready; firewall-only retries are safe.
	d.rollbackIngress = nil
	phase := timing.begin("firewall")
	err := d.installFirewall(ctx)
	timing.end("firewall", phase, err == nil)
	if err != nil {
		return d.failedProtectedFirewallInstallLocked(err, newNFT)
	}
	if releaseAfterCommit {
		return d.releasePreviousProtectedRouteLocked()
	}
	return nil
}

// prepareProtectedPolicyRouteLocked reuses a matching lease or replaces it
// before publishing the candidate plan. An atomic native downgrade keeps its
// old lease until the replacement firewall has been verified.
func (d *Daemon) prepareProtectedPolicyRouteLocked(route netfilter.TProxyRoute, wantRoute, releaseAfterCommit bool, timing startupTiming) error {
	if releaseAfterCommit || (wantRoute && d.routeRelease != nil && d.route == route) {
		return nil
	}
	if err := d.releasePreviousProtectedRouteLocked(); err != nil || !wantRoute {
		return err
	}
	phase := timing.begin("TPROXY policy route")
	release, err := d.acquireTProxyRoute(route)
	timing.end("TPROXY policy route", phase, err == nil)
	if err != nil {
		return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
	}
	d.route, d.routeRelease = route, release
	return nil
}

// detachPreviousProtectedFirewallLocked leaves the old native table installed
// until its atomic replacement commits, unless the policy route must change first.
func (d *Daemon) detachPreviousProtectedFirewallLocked(ctx context.Context, plan netfilter.Plan, newRoute netfilter.TProxyRoute, wantRoute bool) error {
	oldNFT, newNFT := isNativeNFT(d.plan), isNativeNFT(plan)
	if d.protectedFirewallNeedsDetachLocked(plan, newRoute, wantRoute) {
		if err := d.removePlanFirewall(); err != nil {
			return atConfigStage(fmt.Errorf("remove previous interception: %w", err), "remove previous interception")
		}
	}
	if newNFT && !oldNFT && !d.startingInterception {
		// Check compatibility jumps only once the old backend's active hooks
		// have been detached; before then they are expected to be present.
		return atConfigStage(d.detachResidualLegacyLocked(ctx), "detach residual legacy interception rules")
	}
	return nil
}

// protectedFirewallNeedsDetachLocked preserves atomic native updates unless
// they must retire the old hooks before replacing a live policy route.
func (d *Daemon) protectedFirewallNeedsDetachLocked(plan netfilter.Plan, route netfilter.TProxyRoute, wantRoute bool) bool {
	if d.plan.Mode == "" {
		return false
	}
	switch {
	case isNativeNFT(d.plan) != isNativeNFT(plan):
		return true // A backend switch cannot have both sets of hooks installed.
	case isNativeNFT(plan):
		return wantRoute && d.routeRelease != nil && route != d.route
	default:
		return d.plan.Mode != plan.Mode
	}
}

// releasePreviousProtectedRouteLocked reports failed cleanup without losing the lease.
func (d *Daemon) releasePreviousProtectedRouteLocked() error {
	if err := d.removeRouteLocked(); err != nil {
		d.firewallRun.failed("route_cleanup_failed")
		return atConfigStage(err, "release previous TPROXY policy route")
	}
	return nil
}

// failedProtectedFirewallInstallLocked keeps a safe prior atomic installation
// intact while fencing or removing rules that cannot safely be left in place.
func (d *Daemon) failedProtectedFirewallInstallLocked(err error, newNFT bool) error {
	if errors.Is(err, engine.ErrFakeIPStore) {
		d.dependenciesPending = true
		return atConfigStage(err, "provision FakeIP address book")
	}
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
