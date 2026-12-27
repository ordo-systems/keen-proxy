package daemon

import (
	"context"
	"errors"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/ordo-systems/keen-proxy/internal/runtime/compile"
	"github.com/ordo-systems/keen-proxy/internal/runtime/engine"
)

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
	if prevPending, ingress := d.apply.rollbackLocked(); prevPending != nil {
		checkpoint.ingress = ingress
	}
	return checkpoint
}

// recoverProtectedApplyFailureLocked classifies a protected apply failure,
// restores runtime state if needed, and returns the audit entry to attribute.
func (d *Daemon) recoverProtectedApplyFailureLocked(err error, rollback applyRollbackCheckpoint, activation bool) (*journal.Entry, error) {
	if errors.Is(err, errNFTPreflight) || errors.Is(err, errIPTablesPreflight) ||
		errors.Is(err, compile.ErrIngressRuleBudget) || errors.Is(err, compile.ErrOpenWrtScopeTopology) ||
		errors.Is(err, compile.ErrSubscriptionProfile) || compile.RejectedSavedConnection(err) != nil {
		return &journal.Entry{Action: "Configuration rejected", Target: "config", Result: "error", Details: configFailureReason(err)}, err
	}
	if errors.Is(err, engine.ErrRestartDeferred) {
		// The engine rejected the swap before dependency publication.
		return nil, err
	}

	details := configFailureReason(err)
	restore := journalRestoreFailure(err)
	var rollbackRestore *journal.RestoreDiagnostic
	switch {
	case activation:
		d.log.Error("configuration failed to activate, interception remains inactive", "reason", logLine(details))
		d.restoreInactiveLocked(rollback.previous)
		details += "; interception remains inactive"
	case rollback.previous != nil:
		d.log.Error("new configuration failed to apply, restoring previous configuration", "reason", logLine(details))
		if rbErr := d.tryApplyRollbackLocked(rollback); rbErr != nil {
			reason := configFailureReason(rbErr)
			d.log.Error("rollback also failed", "reason", logLine(reason))
			details += "; rollback also failed: " + reason
			rollbackRestore = journalRestoreFailure(rbErr)
			if !errors.Is(rbErr, errInstallInterception) && !errors.Is(rbErr, errPostCommitRouteCleanup) {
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
	return entry, err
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
	d.rebuildLocalDNSLocked()
	d.live.Store(rollback.previous)
	d.apply.setRollbackLocked(rollback.previous, rollback.ingress)
	return auditSuffix
}
