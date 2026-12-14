package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/journal"
	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/netfilter"
)

const firewallVerifyRetryDelay = 250 * time.Millisecond

// Detaching entry jumps keeps reconciliation short. Full removal also flushes
// and deletes owned chains, so it retains the longer cleanup budget.
// Startup uses firewallStartupDetachTimeout so a slow first detach after a
// crash still completes before management-only startup is published.
const firewallDetachTimeout = time.Second
const firewallStartupDetachTimeout = 10 * time.Second
const firewallRemoveTimeout = 10 * time.Second

func (d *Daemon) openWrtScopePreflight(ctx context.Context, cfg *model.Config) error {
	if cfg.OpenWrtScope == nil {
		return nil
	}
	return atConfigStage(d.opt.Firewall.CheckOpenWrtScopePlatform(ctx), "openwrt_scope requires nftables and the OpenWrt fw4 table")
}

// installFirewall installs the current plan and makes shutdown responsible for its cleanup.
// A failed update stays pending even when the previous entry jumps remain installed.
func (d *Daemon) installFirewall(ctx context.Context) error {
	if err := d.installFirewallPlan(ctx); err != nil {
		return err
	}
	if d.plan.FakeIP || d.boundClientFencePending {
		if failed := d.opt.Firewall.Check(ctx, d.plan); failed != nil {
			d.planPending = true
			label := "interception"
			if d.plan.FakeIP {
				label = "FakeIP interception"
			}
			return fmt.Errorf("verify %s: %s %s → %s (%s)", label, failed.Table, failed.Chain, failed.Target, failed.Reason)
		}
		if d.plan.FakeIP && d.startupBlocked == nil {
			if err := d.activateFakeIP(); err != nil {
				d.planPending = true
				return err
			}
		}
	}
	return nil
}

// A repair must verify the installed plan before publishing it to DNS.
func (d *Daemon) installFirewallPlan(ctx context.Context) error {
	d.invalidateFakeIP()
	// Both Apply and watchdog recompilations leave an ephemeral DNS port unset.
	if d.plan.DNSPort == 0 && d.dns != nil {
		addr, err := netip.ParseAddrPort(d.dns.Addr())
		if err != nil {
			d.planPending = true
			return fmt.Errorf("bound DNS address: %w", err)
		}
		d.plan.DNSPort = addr.Port()
	}
	if d.plan.ScopeGuardOnly {
		// Stop admitting scoped traffic before changing the ordinary entry rules.
		d.scopeMayExist = true
		if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.plan); err != nil {
			d.planPending = true
			return err
		}
		d.installedScope = d.plan
	}
	// A failed restore can still leave some tables or entry jumps installed.
	d.planOn = true
	if err := d.opt.Firewall.Apply(ctx, d.plan); err != nil {
		d.planPending = true
		return err
	}
	if d.plan.ScopeGuardOnly {
		d.planPending = false
		return nil
	}
	if d.plan.OpenWrtScope != nil {
		// Commit the scope only after the legacy app/DNS fallback guards exist.
		if err := d.opt.Firewall.CheckOpenWrtScopePlatform(ctx); err != nil {
			d.planPending = true
			return err
		}
		// Cancellation can win after the kernel commits, while nft still exits
		// with an error. Rollback must account for that possible table.
		d.scopeMayExist = true
		if err := d.opt.Firewall.InstallOpenWrtScope(ctx, d.plan); err != nil {
			d.planPending = true
			return err
		}
		d.installedScope = d.plan
	} else if err := d.removeOpenWrtScope(ctx); err != nil {
		d.planPending = true
		return err
	}
	d.planPending = false
	return nil
}

func (d *Daemon) detachFirewallLocked(ctx context.Context, budget time.Duration) error {
	d.invalidateFakeIP()
	d.planDetachPending = true
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if d.installedScope.OpenWrtScope != nil {
		// Do not leave an active scope pointing at unready engine/DNS dependencies.
		if err := d.opt.Firewall.GuardOpenWrtScope(ctx, d.installedScope); err != nil {
			return err
		}
	}
	// The superset of jumps also covers residual TPROXY rules from a crash
	// or a partially applied mode change.
	plan := netfilter.Plan{Mode: model.InterceptTProxy}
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
	if d.planOn || d.installedScope.OpenWrtScope == nil {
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
	if ctx.Err() != nil || d.planDetachPending || d.rollbackPending != nil || (!d.planOn && !d.planPending) {
		return
	}
	started := time.Now()
	before := d.opt.Firewall.Check(ctx, d.plan)
	if ctx.Err() != nil {
		return
	}
	if before == nil && !d.planPending {
		d.resumeDNSAfterFirewallLocked()
		return
	}

	d.fenceFakeIPRecoveryLocked()
	event := &journal.FirewallEvent{Trigger: trigger, Before: journalFirewallCheck(before)}
	d.repairFirewall(ctx, event)
	if ctx.Err() != nil {
		return
	}
	if event.Outcome == "restored" {
		d.restored++
		d.resumeDNSAfterFirewallLocked()
	}
	duration := time.Since(started).Milliseconds()
	event.DurationMS = &duration
	d.recordFirewallRecovery(event)
}

func (d *Daemon) resumeDNSAfterFirewallLocked() {
	if d.dnsResumeAfterFirewall {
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
	event.After = journalFirewallCheck(d.opt.Firewall.Check(ctx, d.plan))
	if event.After != nil {
		// Retry even if the jumps reappear before the next check.
		d.planPending = d.plan.FakeIP
		event.Outcome = "verify_failed"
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
	var legacyErr error
	if d.planOn || d.planPending || d.planDetachPending || d.rollbackPending != nil {
		legacyErr = d.removeLegacyFirewall()
	}
	ctx, cancel := context.WithTimeout(context.Background(), firewallRemoveTimeout)
	defer cancel()
	return errors.Join(legacyErr, d.removeOpenWrtScope(ctx))
}

func (d *Daemon) removeOpenWrtScope(ctx context.Context) error {
	if !d.scopeMayExist {
		return nil
	}
	if err := d.opt.Firewall.RemoveOpenWrtScope(ctx); err != nil {
		return err
	}
	d.installedScope = netfilter.Plan{}
	d.scopeMayExist = false
	return nil
}

// retryInactiveScopeCleanupLocked runs while management is available but the
// watchdog must not restore interception. scopeMayExist remains set on error.
func (d *Daemon) retryInactiveScopeCleanupLocked(ctx context.Context) error {
	if !d.scopeMayExist {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, firewallDetachTimeout)
	defer cancel()
	if err := d.removeOpenWrtScope(ctx); err != nil {
		d.log.Warn("retry residual OpenWrt scope firewall cleanup", "err", err)
		return err
	}
	if d.startupScopeCleanupPending {
		d.startupScopeCleanupPending = false
		d.log.Warn("keenProxy started without interception after residual OpenWrt scope firewall cleanup")
		d.reportManagementOnlyLocked("residual OpenWrt scope firewall removed")
	}
	return nil
}

func (d *Daemon) reportManagementOnlyLocked(details string) {
	d.audit("system", "Start keenProxy without interception", "core", "warn", details)
	if d.opt.OnStartupBlocked != nil {
		d.opt.OnStartupBlocked()
	}
}

func (d *Daemon) removeLegacyFirewall() error {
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
