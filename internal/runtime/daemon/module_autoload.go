package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

// FirmwareModuleAutoloadAction identifies changes to an explicit boot opt-in.
const FirmwareModuleAutoloadAction = "Firmware module autoload"

// KernelModuleDiagnostics reports firmware capabilities and saved opt-ins without changing routing.
func (d *Daemon) KernelModuleDiagnostics(ctx context.Context) kmods.KernelModules {
	status := d.moduleDiagnostics(ctx)
	kmods.DecorateAutoload(d.opt.ConfigPath, "guard", &status.Guard.KernelModuleStatus)
	kmods.DecorateAutoload(d.opt.ConfigPath, "tproxy", &status.TProxy)
	return status
}

// SetKernelModuleAutoload changes only the saved opt-in. It never loads or
// unloads a module, applies firewall rules, or persists the main configuration.
func (d *Daemon) SetKernelModuleAutoload(ctx context.Context, feature string, enabled bool) error {
	if kmods.FirmwareModuleName(feature) == "" {
		return kmods.ErrModuleNotLoadable
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.applyAdmissionLocked(ctx); err != nil {
		return err
	}
	by, from := applyActor(ctx)
	result := fmt.Sprintf("enabled=%t", enabled)
	err := d.setKernelModuleAutoloadLocked(ctx, feature, enabled)
	if err != nil {
		d.audit(by, FirmwareModuleAutoloadAction, feature, "error", result+": "+err.Error()+from)
	} else {
		d.audit(by, FirmwareModuleAutoloadAction, feature, "ok", result+from)
	}
	return err
}

func (d *Daemon) setKernelModuleAutoloadLocked(ctx context.Context, feature string, enabled bool) error {
	if enabled {
		status := d.moduleDiagnostics(ctx)
		canAutoload := status.TProxy.CanAutoload
		if feature == "guard" {
			canAutoload = status.Guard.CanAutoload
		}
		if err := d.applyAdmissionLocked(ctx); err != nil {
			return err
		}
		if !canAutoload {
			return fmt.Errorf("%w: feature must be registered and present in running firmware", kmods.ErrModuleNotLoadable)
		}
	}
	return kmods.SetAutoload(d.opt.ConfigPath, feature, enabled)
}

// AutoloadUpdateGuard loads the enrolled guard before the update firewall
// lock is installed. With no opt-in it performs no kernel checks or loads.
func AutoloadUpdateGuard(ctx context.Context, configPath string, firewall *netfilter.Firewall) error {
	_, _, err := kmods.LoadSaved(ctx, configPath, "guard", func(ctx context.Context, feature string) (bool, error) {
		return kmods.Autoload(ctx, firewallIPTables(firewall), feature)
	})
	return err
}

// autoloadKernelModulesLocked attempts every explicitly enrolled firmware
// module at startup regardless of interception mode. Cancellation of the
// startup context stops further attempts without recording a firmware failure.
// Failures are logged and audited; TPROXY enrollment and failure are returned
// for the caller to apply only when TPROXY activation requires them.
func (d *Daemon) autoloadKernelModulesLocked(ctx context.Context) (tproxyEnrolled bool, tproxyErr error) {
	for _, feature := range [...]string{"guard", "tproxy"} {
		if ctx.Err() != nil {
			break
		}
		enrolled, verified, err := kmods.LoadSaved(ctx, d.opt.ConfigPath, feature, d.moduleAutoload)
		if errors.Is(err, kmods.ErrModuleAutoloadUnsupported) {
			continue
		}
		if feature == "tproxy" {
			tproxyEnrolled = enrolled
		}
		if err != nil {
			if parentErr := ctx.Err(); parentErr != nil && errors.Is(err, parentErr) {
				break
			}
			d.log.Warn("firmware module autoload failed", "feature", feature, "err", err)
			d.audit("system", FirmwareModuleLoadAction, feature, "error", "autoload: "+err.Error())
			if enrolled && feature == "tproxy" {
				tproxyErr = err
			}
		} else if verified {
			d.log.Info("firmware module autoload submitted descriptor and verified registration", "feature", feature)
			d.audit("system", FirmwareModuleLoadAction, feature, "ok", "autoload: submitted firmware descriptor; registration verified")
		}
	}
	return tproxyEnrolled, tproxyErr
}
