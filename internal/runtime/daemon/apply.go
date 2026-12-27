package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"reflect"
	"slices"

	"github.com/ordo-systems/keen-proxy/internal/domain/catalog"
	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/devices"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
	"github.com/ordo-systems/keen-proxy/internal/protocols/subscription/members"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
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
	return d.apply.nextRevisionLocked()
}

// Apply validates, applies, and persists configuration. A live commit returns
// the canonical ingress mode and revision in cfg, even if saving fails.
// Recovery from blocked startup commits only after saving.
func (d *Daemon) Apply(ctx context.Context, cfg *model.Config) error {
	by, from := applyActor(ctx)
	cfg.Defaults()
	catalog.AutoUpdate(cfg)
	var dnsPoll ndmsDNSPoll
	if cfg.DNS.NDMSRecords {
		d.mu.Lock()
		if d.opt.InitialConfig != nil {
			d.mu.Unlock()
			return ErrConfigStarting
		}
		if err := d.checkPanelAccessLocked(ctx, d.cfg, cfg, ndmsDNSPoll{}); err != nil {
			d.audit(by, "Configuration rejected", "config", "error", ErrPanelAccess.Error()+from)
			d.mu.Unlock()
			return err
		}
		needPoll := !d.ndmsDNS.loaded || d.cfg == nil || !d.cfg.DNS.NDMSRecords
		dnsGen := d.ndmsDNS.generation
		d.mu.Unlock()
		if needPoll {
			hosts, reason := d.pollNDMSDNS(ctx)
			dnsPoll = ndmsDNSPoll{polled: true, generation: dnsGen, hosts: hosts, reason: reason}
		}
	}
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
	if err := d.preflightApplyDraftLocked(ctx, cfg, dnsPoll, reject); err != nil {
		return err
	}
	candidate := *cfg
	candidate.LAN = cloneLAN(cfg.LAN)
	if cfg.OpenWrtScope != nil {
		scope := *cfg.OpenWrtScope
		candidate.OpenWrtScope = &scope
	}
	err := d.applyConfigWithNDMSDNSLocked(ctx, &candidate, true, dnsPoll)
	if configApplied(err) {
		cfg.LAN.StrictIngress, cfg.Revision = candidate.LAN.StrictIngress, candidate.Revision
	}
	return err
}

// configApplied reports whether Apply committed the configuration, even if saving failed.
func configApplied(err error) bool {
	return err == nil || errors.Is(err, ErrConfigNotSaved)
}

// preflightApplyDraftLocked authorizes the edit before normalizing subscriptions
// and validating against the current configuration, then checks router sources,
// retained GeoSite selections, and the compiled plan without changing runtime
// state. The runtime preflight remains separate.
func (d *Daemon) preflightApplyDraftLocked(ctx context.Context, cfg *model.Config, dnsPoll ndmsDNSPoll, reject func(string)) error {
	if err := d.checkPanelAccessLocked(ctx, d.cfg, cfg, dnsPoll); err != nil {
		reject(ErrPanelAccess.Error())
		return err
	}
	members.PrepareDraft(d.cfg, cfg)
	if err := cfg.ValidateDraftAgainst(func() *model.Config { return d.cfg }); err != nil {
		reject("validate configuration")
		return err
	}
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
	plan, err := compile.Compile(compile.Input{Config: cfg, RuleSetDir: d.opt.RuleSetDir, NativeRuleSetDir: d.nativeSRSDir})
	if err != nil {
		reject(configFailureReason(atConfigStage(err, "compile configuration")))
		return err
	}
	if !plan.BlockedRouterTransports {
		return nil
	}
	// Validate transports the compiler temporarily replaced with block outbounds.
	raw, err := compile.ConnectionValidationConfig(cfg)
	if err == nil {
		err = engine.Validate(ctx, raw)
	}
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	// Constructor errors may contain secrets from connection parameters.
	err = errors.New("core rejected connection parameters: check type, required fields, and keys")
	reject(err.Error())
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

// applyAttemptState holds the runtime values replaced by one applied
// configuration so a failed attempt can restore what it changed. Neighbors and
// the rollback checkpoint are captured before the neighbor refresh; selections
// and health are captured after it.
type applyAttemptState struct {
	neighbors devices.Neighbors
	failover  failoverSelectionSnapshot
	rollback  applyRollbackCheckpoint
	ndmsDNS   ndmsDNSState
}

// applyConfigLocked is shared by draft Apply and saved recovery.
func (d *Daemon) applyConfigLocked(ctx context.Context, cfg *model.Config, save bool) error {
	return d.applyConfigWithNDMSDNSLocked(ctx, cfg, save, ndmsDNSPoll{})
}

func (d *Daemon) restoreNDMSDNSAttemptLocked(saved ndmsDNSState) {
	gen := d.ndmsDNS.generation
	d.ndmsDNS = saved
	d.ndmsDNS.builtCfg = nil
	if gen > d.ndmsDNS.generation {
		d.ndmsDNS.generation = gen
	}
}

func (d *Daemon) applyConfigWithNDMSDNSLocked(ctx context.Context, cfg *model.Config, save bool, dnsPoll ndmsDNSPoll) error {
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
	activation := d.apply.startupBlockedLocked()
	attempt := applyAttemptState{
		neighbors: d.neighbors,
		rollback:  d.captureApplyRollbackLocked(prev),
		ndmsDNS:   d.ndmsDNS,
	}
	if err := d.refreshApplyNeighborsLocked(cfg, topology.Ingress.Interfaces, save); err != nil {
		reject(err.Error())
		return err
	}
	routing, _ := d.runtimeNDMSCandidateLocked(cfg)
	attempt.failover = d.failover.snapshotSelectionsLocked()
	d.stageApplySubscriptionSelectionsLocked(prev, cfg)
	if err := d.applyProtectedWithNDMSDNSLocked(ctx, cfg, topology, routing, true, dnsPoll); err != nil {
		// Restore the attempt's staged runtime state before recovery.
		d.failover.restoreSelectionsLocked(attempt.failover)
		// Keep the previous bindings unless the rollback topology changes their
		// eligible interfaces. Never compile with neighbors from the draft.
		d.neighbors = attempt.neighbors
		d.restoreNDMSDNSAttemptLocked(attempt.ndmsDNS)
		entry, err := d.recoverProtectedApplyFailureLocked(err, attempt.rollback, activation != nil)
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
			d.neighbors = attempt.neighbors
			d.restoreNDMSDNSAttemptLocked(attempt.ndmsDNS)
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
	if d.apply.coreRestartedLocked() {
		core = "core restarted"
	}
	d.audit(by, action, "config", "ok", changes+"; "+core+from)
	return nil
}

// prepareApplyTopologyLocked validates draft authority before any cleanup,
// then establishes the topology and FakeIP capacity for the candidate.
func (d *Daemon) prepareApplyTopologyLocked(ctx context.Context, cfg *model.Config, save bool, reject func(string)) (topology.Topology, error) {
	var confirmedTopology *topology.Topology
	if save {
		var err error
		confirmedTopology, err = d.prepareLANConfirmationsLocked(ctx, cfg)
		if err != nil {
			reject(configFailureReason(err))
			return topology.Topology{}, err
		}
	}
	if err := d.checkScopeBackendTransitionLocked(cfg); err != nil {
		reject(err.Error())
		return topology.Topology{}, err
	}
	confirmedTopology, err := d.preflightApplyRouteLocked(ctx, cfg, confirmedTopology, reject)
	if err != nil {
		return topology.Topology{}, err
	}
	if err := d.preflightApplyRuntimeLocked(ctx, cfg, reject); err != nil {
		return topology.Topology{}, err
	}
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return topology.Topology{}, err
	}
	topo, err := d.prepareTopologyLocked(ctx, cfg, confirmedTopology)
	if err != nil {
		reject(configFailureReason(err))
		return topology.Topology{}, err
	}
	if names := cfg.FakeIPNames(); len(names) != 0 {
		if err := d.eng.CheckExistingFakeIPCapacity(names); err != nil {
			reject(configFailureReason(err))
			return topology.Topology{}, err
		}
	}
	return topo, nil
}

// preflightApplyRuntimeLocked checks activation prerequisites in order, before
// consuming the final topology snapshot.
func (d *Daemon) preflightApplyRuntimeLocked(ctx context.Context, cfg *model.Config, reject func(string)) error {
	if err := d.prepareApplyFirewallLocked(ctx, cfg); err != nil {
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

// preflightApplyRouteLocked checks policy routing for the eligible ingress, or
// legacy rule retirement without any, before any cleanup. If it has to read the topology, it returns the snapshot
// so that Apply commits the same ingress that was checked.
func (d *Daemon) preflightApplyRouteLocked(ctx context.Context, cfg *model.Config, confirmed *topology.Topology, reject func(string)) (*topology.Topology, error) {
	if cfg.Intercept.Mode != model.InterceptTProxy ||
		(cfg.Firewall.EffectiveBackend() != model.FirewallBackendNFTables && !d.switchingToIPTablesLocked(cfg)) {
		return confirmed, nil
	}
	// prepareTopologyLocked consumes a pending startup snapshot later.
	snapshot := cmp.Or(confirmed, d.apply.pendingStartupTopologyLocked())
	if snapshot == nil {
		topo, err := d.readApplyTopology(ctx, cfg)
		if err != nil {
			reject(configFailureReason(err))
			return nil, err
		}
		confirmed, snapshot = &topo, &topo
	}
	if err := d.preflightTProxyRoute(tproxyRouteFor(cfg, snapshot.Ingress.Interfaces)); err != nil {
		const stage = "preflight TPROXY policy routing"
		reject(stage)
		return nil, atConfigStage(fmt.Errorf("%s: %w", stage, err), stage)
	}
	return confirmed, nil
}

// prepareApplyFirewallLocked cleans up blocked startup state. Reverse
// migrations defer cleanup to the commit path.
func (d *Daemon) prepareApplyFirewallLocked(ctx context.Context, cfg *model.Config) error {
	if !d.apply.isStartupBlockedLocked() {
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
	return d.apply.isStartupBlockedLocked() || prev == nil || lanIngressChanged(prev.LAN, cfg.LAN) ||
		!slices.Equal(ingress, d.plan.Interfaces) || d.neighborUpdatePending || d.boundClientFencePending
}

// stageApplySubscriptionSelectionsLocked isolates the selection and health maps
// from candidate updates until the firewall commits.
func (d *Daemon) stageApplySubscriptionSelectionsLocked(prev, cfg *model.Config) {
	if prev == nil || (len(prev.Subscriptions) == 0 && len(cfg.Subscriptions) == 0) {
		return
	}
	d.failover.cloneSelectionsLocked()
	for _, sub := range cfg.Subscriptions {
		if len(sub.ManualBackups) == 0 {
			continue
		}
		if old := prev.SubscriptionByID(sub.ID); old == nil || old.Selected != sub.Selected {
			d.failover.deleteActiveLocked(sub.ID)
		}
	}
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
		d.apply.markRecoveryConfigStaleLocked()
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
	switch {
	case errors.Is(err, errInstallInterception):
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
	case errors.Is(err, errPostCommitRouteCleanup):
		// Interception rules and dependencies are already installed; only
		// post-commit policy route cleanup needs a watchdog retry.
		if !d.fakeIPWithoutIngress() {
			d.dnsAdmission.Resume()
		}
	case err != nil:
		d.neighbors = neighbors
	case !d.fakeIPWithoutIngress():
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
	starting := d.apply.startingInterceptionLocked()
	if starting {
		routing, _ = d.ndms.candidate(cfg)
	}
	return d.applyProtectedLocked(ctx, cfg, topology, routing, starting)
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
	if len(prev.Records) == 0 && len(next.Records) == 0 {
		prev.Records, next.Records = nil, nil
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
	return d.apply.stageMemoryLimit(cfg)
}

// commitMemoryLimit records the recommendation after activation succeeds.
func (d *Daemon) commitMemoryLimit(cfg *model.Config) {
	d.apply.commitMemoryLimitLocked(cfg)
}
