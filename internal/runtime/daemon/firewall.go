package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/platform/topology"
)

const firewallVerifyRetryDelay = 250 * time.Millisecond
const firewallNativeTimeout = 10 * time.Second

var errNFTReconcileTimeout = errors.New("native firewall reconciliation timed out")

// Detaching entry jumps keeps reconciliation short. Full removal also flushes
// and deletes owned chains, so it retains the longer cleanup budget.
// Startup uses firewallStartupDetachTimeout so a slow first detach after a
// crash still completes before management-only startup is published.
const firewallDetachTimeout = time.Second
const firewallStartupDetachTimeout = 10 * time.Second
const firewallRemoveTimeout = 10 * time.Second

// AppliedIngress snapshots the configured LAN, installed interception, and
// configured scope ingress together. A known plan can have no eligible interfaces.
func (d *Daemon) AppliedIngress() (model.LAN, topology.IngressSelection, bool, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var lan model.LAN
	var scopeIngress string
	if d.cfg != nil {
		lan = cloneLAN(d.cfg.LAN)
		if d.cfg.OpenWrtScope != nil {
			scopeIngress = d.cfg.OpenWrtScope.Ingress
		}
	}
	if !d.ingressInstalled || !d.planOn || d.planPending || d.planDetachPending ||
		d.dependenciesPending || d.apply.rollbackPendingLocked() != nil || d.apply.isStartupBlockedLocked() {
		return lan, topology.IngressSelection{}, false, scopeIngress
	}
	return lan, topology.IngressSelection{
		Interfaces:      slices.Clone(d.plan.Interfaces),
		Skipped:         slices.Clone(d.topology.Ingress.Skipped),
		LegacyInterface: d.topology.Ingress.LegacyInterface,
	}, true, scopeIngress
}

func (d *Daemon) openWrtScopePreflight(ctx context.Context, cfg *model.Config) error {
	if cfg.OpenWrtScope == nil {
		return nil
	}
	return atConfigStage(d.opt.Firewall.CheckOpenWrtScopePlatform(ctx), "openwrt_scope requires nftables and the OpenWrt fw4 table")
}

type firewallInstallOptions struct {
	preRoute        netfilter.TProxyRoute
	deferRouteClear bool
}

// installFirewall installs the current plan and makes shutdown responsible for its cleanup.
// A failed update stays pending even when the previous entry jumps remain installed.
func (d *Daemon) installFirewall(ctx context.Context) error {
	return d.installFirewallWithPrevious(ctx, d.plan)
}

// installFirewallWithPrevious installs d.plan while preserving two-phase TPROXY
// policy-route safety against previousPlan: dropped ingress interfaces stay
// routed until firewall replacement succeeds, and an empty-ingress transition
// keeps the previous route lease until after the new firewall is verified.
func (d *Daemon) installFirewallWithPrevious(ctx context.Context, previousPlan netfilter.Plan) error {
	var opts firewallInstallOptions
	var targetRoute netfilter.TProxyRoute
	pruneAfterCommit := false
	clearAfterCommit := false
	if d.plan.Mode == model.InterceptTProxy {
		if len(d.plan.Interfaces) == 0 {
			if d.planOn && (d.routeRelease != nil || previousPlan.Mode == model.InterceptTProxy) {
				opts.deferRouteClear = true
				clearAfterCommit = true
			}
		} else if d.cfg != nil {
			targetRoute = d.plannedTProxyRouteLocked()
			if d.canReconcileRouteLocked(targetRoute) {
				if union, hasDropped := unionTProxyRoute(d.activeTProxyInterfacesLocked(previousPlan), targetRoute); hasDropped {
					opts.preRoute = union
					pruneAfterCommit = true
				}
			}
		}
	}
	if err := d.installFirewallWithOptions(ctx, opts); err != nil {
		return err
	}
	if clearAfterCommit {
		if err := d.clearTProxyRouteLocked(); err != nil {
			if d.routeRelease == nil {
				d.planPending = true
			}
			d.firewallRun.failed("route_cleanup_failed")
			return fmt.Errorf("%w: release previous TPROXY policy route: %w", errPostCommitRouteCleanup, err)
		}
		return nil
	}
	if pruneAfterCommit {
		if err := d.reconcileRouteLocked(targetRoute); err != nil {
			d.firewallRun.failed("route_cleanup_failed")
			return fmt.Errorf("%w: prune previous TPROXY policy route: %w", errPostCommitRouteCleanup, err)
		}
	}
	return nil
}

// installFirewallWithOptions installs the current plan while optionally preserving
// a pre-commit TPROXY route (such as a union of old and new ingress interfaces)
// or deferring empty-ingress route cleanup until after firewall verification.
func (d *Daemon) installFirewallWithOptions(ctx context.Context, opts firewallInstallOptions) error {
	if isNativeNFT(d.plan) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, firewallNativeTimeout)
		defer cancel()
	}
	if err := d.installFirewallPlanWithOptions(ctx, opts); err != nil {
		d.firewallRun.failed("apply_failed")
		return err
	}
	if d.plan.FakeIP || isNativeNFT(d.plan) || d.boundClientFencePending {
		if failed := d.opt.Firewall.Check(ctx, d.plan); failed != nil {
			d.planPending = true
			d.firewallRun.failed("verify_failed")
			stage := "verify interception"
			if d.plan.FakeIP {
				stage = "verify FakeIP interception"
			}
			return fmt.Errorf("%s: %s %s → %s (%s)", stage, failed.Table, failed.Chain, failed.Target, failed.Reason)
		}
		if d.plan.FakeIP && !d.apply.isStartupBlockedLocked() {
			if err := d.activateFakeIP(); err != nil {
				d.planPending = true
				d.firewallRun.failed("apply_failed")
				return err
			}
		}
	}
	d.firewallRun.succeeded(true)
	d.ingressInstalled = true
	return nil
}

// A repair must verify the installed plan before publishing it to DNS.
func (d *Daemon) installFirewallPlan(ctx context.Context) error {
	return d.installFirewallPlanWithOptions(ctx, firewallInstallOptions{})
}

func (d *Daemon) installFirewallPlanWithOptions(ctx context.Context, opts firewallInstallOptions) error {
	d.ingressInstalled = false
	d.invalidateFakeIP()
	if d.fakeIPWithoutIngress() {
		d.fenceFakeIPRecoveryLocked()
	}
	err := d.applyFirewallPlan(ctx, opts)
	d.planPending = err != nil
	return err
}

// applyFirewallPlan owns the ordering of route, legacy guards, and rule writes.
func (d *Daemon) applyFirewallPlan(ctx context.Context, opts firewallInstallOptions) error {
	native := isNativeNFT(d.plan)
	if native && ctx.Err() != nil {
		return ctx.Err()
	}
	if err := d.ensureTProxyRouteForLocked(opts.preRoute, opts.deferRouteClear); err != nil {
		return fmt.Errorf("%w: %w", errPolicyRouteAcquisition, err)
	}
	if !native {
		if err := d.prepareLegacyFirewallPlan(ctx); err != nil {
			return err
		}
	}
	// A failed restore can still leave some tables or entry jumps installed.
	d.planOn = true
	if err := d.opt.Firewall.Apply(ctx, d.plan); err != nil {
		return err
	}
	if native || d.plan.ScopeGuardOnly {
		return nil
	}
	return d.commitLegacyFirewallScope(ctx)
}

// prepareLegacyFirewallPlan resolves runtime dependencies before ordinary rules change.
func (d *Daemon) prepareLegacyFirewallPlan(ctx context.Context) error {
	// Legacy Apply and watchdog recompilations may leave an ephemeral port unset.
	if d.plan.DNSPort == 0 && d.dns != nil {
		addr, err := netip.ParseAddrPort(d.dns.Addr())
		if err != nil {
			return fmt.Errorf("bound DNS address: %w", err)
		}
		d.plan.DNSPort = addr.Port()
	}
	if !d.plan.ScopeGuardOnly {
		return nil
	}
	// Stop admitting scoped traffic before changing the ordinary entry rules.
	d.scopeMayExist = true
	if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.plan); err != nil {
		return err
	}
	d.installedScope = d.plan
	return nil
}

// commitLegacyFirewallScope changes scope only after the ordinary fallback guards exist.
func (d *Daemon) commitLegacyFirewallScope(ctx context.Context) error {
	if d.plan.OpenWrtScope == nil {
		return d.removeOpenWrtScope(ctx)
	}
	if err := d.opt.Firewall.CheckOpenWrtScopePlatform(ctx); err != nil {
		return err
	}
	// Cancellation can win after the kernel commits, while nft still exits
	// with an error. Rollback must account for that possible table.
	d.scopeMayExist = true
	if err := d.opt.Firewall.InstallOpenWrtScope(ctx, d.plan); err != nil {
		return err
	}
	d.installedScope = d.plan
	return nil
}

func (d *Daemon) detachFirewallLocked(ctx context.Context, budget time.Duration) error {
	d.ingressInstalled = false
	d.invalidateFakeIP()
	d.planDetachPending = true
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if !isNativeNFT(d.plan) && d.installedScope.OpenWrtScope != nil {
		// Do not leave an active scope pointing at unready engine/DNS dependencies.
		if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
			return err
		}
	}
	// The superset of jumps also covers residual TPROXY rules from a crash
	// or a partially applied mode change.
	plan := netfilter.Plan{Mode: model.InterceptTProxy, Backend: d.plan.Backend}
	detach := d.opt.Firewall.Detach
	if d.recoveringFakeIPDNS() {
		detach = d.opt.Firewall.DetachKeepingFakeIPGuard
	}
	if err := detach(ctx, plan); err != nil {
		return err
	}
	d.planOn, d.planDetachPending = false, false
	return nil
}

// ensureDetachedScopeGuard repairs a lost guard even while topology is invalid
// and ordinary firewall reconciliation is not allowed to install a plan.
func (d *Daemon) ensureDetachedScopeGuard(ctx context.Context) bool {
	if d.planOn || isNativeNFT(d.plan) || d.installedScope.OpenWrtScope == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, firewallDetachTimeout)
	defer cancel()
	if d.opt.Firewall.VerifyOpenWrtScopeGuard(ctx, d.installedScope) == nil {
		return true
	}
	if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
		d.log.Warn("repair detached OpenWrt scope guard", "err", err)
		return false
	}
	return true
}

// checkFirewall runs under d.mu. An installed or pending plan can be repaired;
// a pending plan must be applied even if residual entry jumps pass inspection.
func (d *Daemon) checkFirewall(ctx context.Context, trigger string) {
	if d.dependenciesPending {
		return
	}
	d.checkAcceptedFirewall(ctx, trigger)
}

// checkAcceptedFirewall also repairs the unchanged plan during a quarantined
// client replacement, when no candidate may be promoted.
func (d *Daemon) checkAcceptedFirewall(ctx context.Context, trigger string) {
	if ctx.Err() != nil || d.planDetachPending || d.apply.rollbackPendingLocked() != nil || (!d.planOn && !d.planPending) {
		return
	}
	native := isNativeNFT(d.plan)
	if native {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, firewallNativeTimeout, errNFTReconcileTimeout)
		defer cancel()
	}
	started := time.Now()
	before := d.opt.Firewall.Check(ctx, d.plan)
	if before != nil {
		d.ingressInstalled = false
	}
	event := &journal.FirewallEvent{Trigger: trigger, Before: journalFirewallCheck(before)}
	if d.reconcileFirewallObservation(ctx, native, event) {
		return
	}
	d.finishFirewallRecovery(ctx, event, started)
}

// A native table may be changed only when drift is confirmed or a valid
// observation permits a pending plan or policy route to be reconciled.
func nativeFirewallInspectionOutcome(native bool, before *journal.FirewallCheck) string {
	if !native || before == nil {
		return ""
	}
	switch before.Reason {
	case "missing_table", "nft_hook_drift":
		return ""
	case "nft_output_unsupported":
		return "inspect_unsupported"
	default:
		return "inspect_failed"
	}
}

// reconcileFirewallObservation returns true only for unchanged, healthy rules;
// all other outcomes pass through recovery accounting and cancellation handling.
func (d *Daemon) reconcileFirewallObservation(ctx context.Context, native bool, event *journal.FirewallEvent) bool {
	if ctx.Err() != nil {
		return false
	}
	event.Outcome = nativeFirewallInspectionOutcome(native, event.Before)
	if event.Outcome != "" {
		return false
	}
	healthy := event.Before == nil && !d.planPending && d.nativeRouteHealthyLocked() && d.tproxyRouteCleanupHealthyLocked()
	if ctx.Err() != nil {
		return false
	}
	if !healthy {
		d.fenceFakeIPRecoveryLocked()
		d.repairFirewall(ctx, event)
		return false
	}
	if native || event.Trigger == "fw4_event" {
		d.firewallRun.succeeded(false)
	}
	d.ingressInstalled = true
	d.resumeDNSAfterFirewallLocked()
	return true
}

// finishFirewallRecovery distinguishes a local timeout from shutdown and
// records unknown observations without exposing tool output or duplicating audit entries.
func (d *Daemon) finishFirewallRecovery(ctx context.Context, event *journal.FirewallEvent, started time.Time) {
	if ctx.Err() != nil {
		if !errors.Is(context.Cause(ctx), errNFTReconcileTimeout) {
			return
		}
		event.Outcome = "timeout"
	}
	repeatedUnknown := false
	switch event.Outcome {
	case "inspect_failed", "inspect_unsupported", "timeout":
		repeatedUnknown = d.firewallRun.lastError == event.Outcome
		event.ApplyError = ""
		for _, evidence := range []*journal.FirewallCheck{event.Before, event.After} {
			if evidence != nil {
				evidence.Error = ""
			}
		}
	}
	if event.Outcome == "restored" {
		d.restored++
		d.firewallRun.succeeded(true)
		d.ingressInstalled = true
		d.resumeDNSAfterFirewallLocked()
	} else {
		d.firewallRun.failed(event.Outcome)
	}
	duration := time.Since(started).Milliseconds()
	event.DurationMS = &duration
	if !repeatedUnknown {
		d.recordFirewallRecovery(event)
	}
}

func (d *Daemon) resumeDNSAfterFirewallLocked() {
	if d.dnsResumeAfterFirewall && !d.fakeIPWithoutIngress() {
		d.dnsResumeAfterFirewall = false
		d.dnsAdmission.Resume()
	}
}

// repairFirewall retries once when an owned jump disappears during installation
// or the subsequent verification fails. The audit describes the final attempt.
func (d *Daemon) repairFirewall(ctx context.Context, event *journal.FirewallEvent) {
	d.applyAndVerifyFirewall(ctx, event)
	targetMissing := event.Insert != nil && event.Insert.Reason == netfilter.MissingJumpTarget
	if (!targetMissing && event.Outcome != "verify_failed") || ctx.Err() != nil {
		return
	}
	timer := time.NewTimer(firewallVerifyRetryDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
		if ctx.Err() == nil {
			d.applyAndVerifyFirewall(ctx, event)
		}
	}
}

func (d *Daemon) applyAndVerifyFirewall(ctx context.Context, event *journal.FirewallEvent) {
	// Evidence describes the final attempt, which may fail before verification.
	event.After, event.Restore, event.Insert, event.ApplyError = nil, nil, nil, ""
	if d.recoveringFakeIPDNS() {
		if err := d.opt.Firewall.EnsureFakeIPPoolGuard(ctx); err != nil {
			d.planPending = true
			event.Outcome, event.ApplyError = "apply_failed", err.Error()
			return
		}
		defer func() {
			if event.Outcome != "restored" {
				d.keepFakeIPPoolGuard(ctx)
			}
		}()
	}
	if err := d.installFirewallPlan(ctx); err != nil {
		event.Outcome, event.ApplyError = "apply_failed", err.Error()
		if errors.Is(err, errPolicyRouteAcquisition) {
			event.Outcome = "route_failed"
		}
		event.Restore = journalRestoreFailure(err)
		var insert *netfilter.JumpInsertFailure
		if errors.As(err, &insert) {
			event.Insert = &journal.FirewallCheck{
				Table: insert.Table, Chain: insert.From, Target: insert.To,
				ExitCode: insert.ExitCode, Reason: insert.Reason,
			}
		}
		return
	}
	d.verifyFirewallRecovery(ctx, event)
}

// verifyFirewallRecovery checks the installed plan before activating FakeIP.
func (d *Daemon) verifyFirewallRecovery(ctx context.Context, event *journal.FirewallEvent) {
	event.After = journalFirewallCheck(d.opt.Firewall.Check(ctx, d.plan))
	if event.After != nil {
		native := isNativeNFT(d.plan)
		// Retry even if the jumps reappear before the next check.
		d.planPending = d.plan.FakeIP || native
		event.Outcome = "verify_failed"
		if native && event.After.Reason == "nft_output_unsupported" {
			event.Outcome = "inspect_unsupported" // Wait until the ruleset is observable again.
		}
		return
	}
	if err := d.activateFakeIP(); err != nil {
		d.planPending = true
		event.Outcome, event.ApplyError = "apply_failed", configFailureReason(err)
		return
	}
	event.Outcome = "restored"
}

func journalFirewallCheck(failure *netfilter.CheckFailure) *journal.FirewallCheck {
	if failure == nil {
		return nil
	}
	check := journal.FirewallCheck(*failure)
	return &check
}

func journalRestoreFailure(err error) *journal.RestoreDiagnostic {
	var f *netfilter.RestoreFailure
	if !errors.As(err, &f) {
		return nil
	}
	return &journal.RestoreDiagnostic{
		Wait: f.Wait, ExitCode: f.ExitCode, Line: f.Line, Table: f.Table,
		Operation: f.Operation, Chain: f.Chain, Target: f.Target,
	}
}

func (d *Daemon) recordFirewallRecovery(event *journal.FirewallEvent) {
	details := fmt.Sprintf("trigger: %s; check and recovery: %d ms; outcome: %s; verified restorations since start: %d", event.Trigger, *event.DurationMS, event.Outcome, d.restored)
	if event.Before != nil {
		details += "; before: " + event.Before.String()
	}
	if event.ApplyError != "" {
		details += "; apply: " + event.ApplyError
	}
	if event.After != nil {
		details += "; after: " + event.After.String()
	}
	action, result := "Interception rules not restored", "error"
	if event.Outcome == "restored" {
		action, result = "Interception rules restored", "warn"
	} else {
		d.log.Error("rule restoration failed", "trigger", event.Trigger, "details", details)
	}
	d.auditEntry(journal.Entry{
		Actor: "watchdog", Action: action, Target: "firewall", Result: result,
		Details: details, Firewall: event,
	})
}

// removeFirewall removes active interception rules using a fresh bounded context.
func (d *Daemon) removeFirewall() error {
	d.invalidateFakeIP()
	var planErr error
	if d.planOn || d.planPending || d.planDetachPending || d.apply.rollbackPendingLocked() != nil {
		planErr = d.removePlanFirewall()
	}
	ctx, cancel := context.WithTimeout(context.Background(), firewallRemoveTimeout)
	defer cancel()
	return errors.Join(planErr, d.removeOpenWrtScope(ctx))
}

func (d *Daemon) removeOpenWrtScope(ctx context.Context) error {
	if !d.scopeMayExist || isNativeNFT(d.plan) {
		return nil
	}
	if err := d.opt.Firewall.RemoveOpenWrtScope(ctx); err != nil {
		return err
	}
	d.installedScope = netfilter.Plan{}
	d.scopeMayExist = false
	return nil
}

// retryInactiveFirewallCleanupLocked only cleans up while the management-only
// daemon must not restore interception. Failed detaches retain cleanup identity.
func (d *Daemon) retryInactiveFirewallCleanupLocked(ctx context.Context) error {
	if d.planDetachPending {
		if err := d.detachFirewallLocked(ctx, firewallDetachTimeout); err != nil {
			d.log.Warn("retry residual firewall cleanup", "err", err)
			return err
		}
		d.plan = netfilter.Plan{}
		d.planPending = false
	}
	if d.routeReleasePending {
		if err := d.removeRouteLocked(); err != nil {
			d.log.Warn("retry residual TPROXY route cleanup", "err", err)
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, firewallDetachTimeout)
	defer cancel()
	if err := d.removeOpenWrtScope(ctx); err != nil {
		d.log.Warn("retry residual OpenWrt scope firewall cleanup", "err", err)
		return err
	}
	if d.apply.consumeStartupFirewallCleanupPendingLocked() {
		d.log.Warn("keenProxy started without interception after residual firewall cleanup")
		d.reportManagementOnlyLocked("residual firewall state removed")
	}
	return nil
}

func (d *Daemon) reportManagementOnlyLocked(details string) {
	d.audit("system", "Start keenProxy without interception", "core", "warn", details)
	if d.opt.OnStartupBlocked != nil {
		d.opt.OnStartupBlocked()
	}
}

func (d *Daemon) removePlanFirewall() error {
	d.ingressInstalled = false
	// Cleanup must also run after the serving context is canceled. A full
	// Remove flushes and deletes owned chains, so it needs more than the short
	// watchdog detach budget to leave clients fail-open.
	ctx, cancel := context.WithTimeout(context.Background(), firewallRemoveTimeout)
	defer cancel()
	plan := d.plan
	if d.planDetachPending {
		plan.Mode = model.InterceptTProxy
	}
	if err := d.opt.Firewall.Remove(ctx, plan); err != nil {
		d.planDetachPending = true
		return err
	}
	d.planOn, d.planPending, d.planDetachPending = false, false, false
	return nil
}
