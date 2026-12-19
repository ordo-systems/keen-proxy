package netfilter

import (
	"context"

	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
)

// KernelModuleStatus describes a preliminary capability check, not traffic health.
type KernelModuleStatus = kmods.KernelModuleStatus

// GuardFamilies retains independent registration evidence for each IP family.
// Empty fields mean the platform was not confirmed to be Keenetic legacy.
type GuardFamilies = kmods.GuardFamilies

// GuardModuleStatus combines module eligibility with per-family evidence.
type GuardModuleStatus = kmods.GuardModuleStatus

// KernelModules reports only the two firmware modules used by KeenProxy.
type KernelModules = kmods.KernelModules

// ErrModuleNotLoadable means the requested module is not an eligible recovery action.
var ErrModuleNotLoadable = kmods.ErrModuleNotLoadable

// ErrModuleAutoloadUnsupported means the current platform is not Keenetic with legacy iptables.
var ErrModuleAutoloadUnsupported = kmods.ErrModuleAutoloadUnsupported

// ModuleUnknown means the kernel inventory or firmware file could not be verified.
const ModuleUnknown = kmods.ModuleUnknown

// FirmwareModuleName returns the only module allowed for a diagnostics feature.
func FirmwareModuleName(feature string) string { return kmods.FirmwareModuleName(feature) }

func (f *Firewall) iptablesPath() string {
	if f == nil {
		return ""
	}
	return f.IPTables
}

// KernelModuleDiagnostics reads kernel inventories without opening a firewall table.
func (f *Firewall) KernelModuleDiagnostics(ctx context.Context) KernelModules {
	return kmods.Diagnostics(ctx, f.iptablesPath())
}

// LoadKernelModule rechecks eligibility and opens only an allowlisted firmware
// file for the running kernel. It never applies firewall or routing changes.
func (f *Firewall) LoadKernelModule(ctx context.Context, feature string) error {
	return kmods.Load(ctx, f.iptablesPath(), feature)
}

// AutoloadKernelModule is for a previously enrolled feature, not ad-hoc recovery.
// At early boot the kernel inventory may not exist yet. In that case load
// from current firmware without treating module presence as registration.
// It returns true only if it submitted a descriptor and verified registration.
func (f *Firewall) AutoloadKernelModule(ctx context.Context, feature string) (bool, error) {
	return kmods.Autoload(ctx, f.iptablesPath(), feature)
}
