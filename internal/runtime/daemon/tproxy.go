package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func firewallIPTables(fw *netfilter.Firewall) string {
	if fw == nil {
		return ""
	}
	return fw.IPTables
}

// ErrStartupNotBlocked means there is no saved startup activation to retry.
var ErrStartupNotBlocked = errors.New("interception startup is not blocked")

var errRecoveryConfigStale = errors.New("saved configuration may have changed during a failed activation; apply a configuration to recover")

// TProxyDiagnostic combines a fresh readiness probe with the startup state.
type TProxyDiagnostic struct {
	kmods.TProxyReadiness
	StartupBlocked bool `json:"startup_blocked,omitempty"`
}

// TProxyReadiness is a preliminary check; an inconclusive probe is not a veto.
func (d *Daemon) TProxyReadiness(ctx context.Context) TProxyDiagnostic {
	readiness := d.tproxyProbe(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	return TProxyDiagnostic{TProxyReadiness: readiness, StartupBlocked: d.apply.isStartupBlockedLocked()}
}

// FirmwareModuleLoadAction identifies module load attempts in local and exported audits.
const FirmwareModuleLoadAction = "Firmware module load"

// LoadKernelModule serializes an explicit recovery action with Apply and shutdown.
// The kernel's synchronous module initialization cannot be canceled.
func (d *Daemon) LoadKernelModule(ctx context.Context, feature string) error {
	if kmods.FirmwareModuleName(feature) == "" {
		return kmods.ErrModuleNotLoadable
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	err := kmods.Load(ctx, firewallIPTables(d.opt.Firewall), feature)
	by, from := applyActor(ctx)
	if err != nil {
		d.audit(by, FirmwareModuleLoadAction, feature, "error", err.Error()+from)
	} else {
		d.audit(by, FirmwareModuleLoadAction, feature, "ok", from)
	}
	return err
}

// RetrySavedTProxy activates the configuration retained at blocked startup,
// without saving the configuration or rotating its backup.
func (d *Daemon) RetrySavedTProxy(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	if !d.apply.isStartupBlockedLocked() {
		return ErrStartupNotBlocked
	}
	if d.apply.saveDurabilityUncertainLocked() {
		return errors.New("saved configuration is not confirmed; apply the draft again or restart to load the saved configuration")
	}
	if d.apply.recoveryConfigStaleLocked() {
		return errRecoveryConfigStale
	}
	return d.applyConfigLocked(ctx, d.cfg, false)
}

func (d *Daemon) tproxyPreflight(ctx context.Context, cfg *model.Config, autoloadErr error) error {
	if cfg.Intercept.Mode != model.InterceptTProxy || cfg.Firewall.EffectiveBackend() == model.FirewallBackendNFTables {
		return nil
	}
	readiness := d.tproxyProbe(ctx)
	if readiness.State == kmods.TProxyUnavailable {
		// Reason is a fixed probe result, not command output or configuration.
		return &configStageError{reason: fmt.Sprintf("TPROXY interception is unavailable (%s)", readiness.Reason)}
	}
	if autoloadErr != nil && readiness.State != kmods.TProxyReady {
		return atConfigStage(fmt.Errorf("TPROXY module autoload failed: %w", autoloadErr), "TPROXY module autoload failed")
	}
	return nil
}
