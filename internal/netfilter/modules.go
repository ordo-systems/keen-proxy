package netfilter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"
)

// KernelModuleStatus describes a preliminary capability check, not traffic health.
type KernelModuleStatus struct {
	State       string `json:"state"`
	CanLoad     bool   `json:"can_load,omitempty"`
	Autoload    bool   `json:"autoload,omitempty"`
	CanAutoload bool   `json:"can_autoload,omitempty"`
	// FirmwarePresent distinguishes a verified firmware file from a module listed only in memory.
	FirmwarePresent bool `json:"firmware_present,omitempty"`
}

// GuardFamilies retains independent registration evidence for each IP family.
// Empty fields mean the platform was not confirmed to be Keenetic legacy.
type GuardFamilies struct {
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
}

// GuardModuleStatus combines module eligibility with per-family evidence.
type GuardModuleStatus struct {
	KernelModuleStatus
	GuardFamilies
}

// KernelModules reports only the two firmware modules used by KeenProxy.
type KernelModules struct {
	Guard  GuardModuleStatus  `json:"guard"`
	TProxy KernelModuleStatus `json:"tproxy"`
}

// ErrModuleNotLoadable means the requested module is not an eligible recovery action.
var ErrModuleNotLoadable = errors.New("firmware module is not available to load")

// ErrModuleAutoloadUnsupported means the current platform is not Keenetic with legacy iptables.
var ErrModuleAutoloadUnsupported = errors.New("firmware module autoload requires Keenetic with legacy iptables")

const ipv6Conf = "/proc/sys/net/ipv6/conf"

// ModuleUnknown means the kernel inventory or firmware file could not be verified.
const ModuleUnknown = "unknown"

const (
	moduleRegistered         = "registered"
	moduleUnregistered       = "unregistered" // Registration alone says nothing about the file.
	moduleNotRequired        = "not_required"
	moduleLoadedUnregistered = "loaded_unregistered"
	moduleNotFound           = "not_found"
	moduleUnloaded           = "unloaded"
)

// FirmwareModuleName returns the only module allowed for a diagnostics feature.
func FirmwareModuleName(feature string) string {
	switch feature {
	case "guard":
		return "xt_comment"
	case "tproxy":
		return "xt_TPROXY"
	default:
		return ""
	}
}

func (f *Firewall) legacyKeenetic(ctx context.Context, readFile func(string) ([]byte, error), version func(context.Context, string) ([]byte, error)) (string, error) {
	release, err := readFile(kernelRelease)
	if err != nil {
		return "", err
	}
	release = bytes.TrimSpace(release)
	if !keeneticRelease.Match(release) || f == nil || f.IPTables == "" {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ver, err := version(ctx, f.IPTables)
	if err != nil || !legacyVersion.Match(bytes.TrimSpace(ver)) {
		return "", err
	}
	return string(release), nil
}

// KernelModuleDiagnostics reads kernel inventories without opening a firewall table.
func (f *Firewall) KernelModuleDiagnostics(ctx context.Context) KernelModules {
	release, _ := f.legacyKeenetic(ctx, os.ReadFile, iptablesVersion)
	unknown := KernelModuleStatus{State: ModuleUnknown}
	if release == "" || ctx.Err() != nil {
		return KernelModules{Guard: GuardModuleStatus{KernelModuleStatus: unknown}, TProxy: unknown}
	}
	root := os.DirFS("/")
	ipv6, known := ipv6Forwarding(root)
	families := guardRegistrations(root, ipv6, known)
	return KernelModules{
		Guard: GuardModuleStatus{
			KernelModuleStatus: guardModuleStatus(root, release, families, openFirmwareModule, firmwareCanLoad),
			GuardFamilies:      families,
		},
		TProxy: moduleStatus(root, release, FirmwareModuleName("tproxy"), tproxyRegistration(root), openFirmwareModule, firmwareCanLoad),
	}
}

// Diagnostics reports target registration; Settings separately checks mangle
// availability before treating the interception mode as ready.
func tproxyRegistration(root fs.FS) string {
	targets, ok := procInventory(root, ipv4Targets[1:])
	if !ok {
		return ModuleUnknown
	}
	if inventoryContains(targets, "TPROXY") {
		return moduleRegistered
	}
	return moduleUnregistered
}

func guardModuleStatus(root fs.FS, release string, families GuardFamilies, open func(string, string) (*os.File, error), canLoad func() bool) KernelModuleStatus {
	name := FirmwareModuleName("guard")
	registration := families.combined()
	status := moduleStatus(root, release, name, registration, open, canLoad)
	// A known missing match still matters when the other family is unknown.
	// Preserve the inconclusive overall state so no load action is offered.
	if registration == ModuleUnknown && families.hasUnregistered() {
		status.FirmwarePresent = firmwareModulePresent(release, name, open)
	}
	return status
}

func firmwareModulePresent(release, name string, open func(string, string) (*os.File, error)) bool {
	file, err := open(release, name)
	if err != nil {
		return false
	}
	file.Close()
	return true
}

func moduleStatus(root fs.FS, release, name, registration string, open func(string, string) (*os.File, error), canLoad func() bool) KernelModuleStatus {
	if registration == moduleRegistered {
		if !firmwareModulePresent(release, name, open) {
			return KernelModuleStatus{State: registration}
		}
		return KernelModuleStatus{State: registration, CanAutoload: true, FirmwarePresent: true}
	}
	if registration != moduleUnregistered {
		return KernelModuleStatus{State: registration}
	}
	status, file := inspectUnregisteredModule(root, release, name, open, canLoad)
	if file != nil {
		file.Close()
		status.FirmwarePresent = true
	}
	if status.State == moduleLoadedUnregistered {
		// The module may have been loaded from elsewhere; verify the firmware
		// descriptor without making it eligible for another load.
		status.FirmwarePresent = firmwareModulePresent(release, name, open)
	}
	return status
}

// inspectUnregisteredModule returns the verified descriptor to its caller when the file is found.
func inspectUnregisteredModule(root fs.FS, release, name string, open func(string, string) (*os.File, error), canLoad func() bool) (KernelModuleStatus, *os.File) {
	modules, err := fs.ReadFile(root, kernelModules[1:])
	if err != nil {
		return KernelModuleStatus{State: ModuleUnknown}, nil
	}
	if moduleListed(modules, name) {
		return KernelModuleStatus{State: moduleLoadedUnregistered}, nil
	}
	file, err := open(release, name)
	if errors.Is(err, fs.ErrNotExist) {
		return KernelModuleStatus{State: moduleNotFound}, nil
	}
	if err != nil {
		return KernelModuleStatus{State: ModuleUnknown}, nil
	}
	return KernelModuleStatus{State: moduleUnloaded, CanLoad: canLoad()}, file
}

func procInventory(root fs.FS, path string) ([]byte, bool) {
	data, err := fs.ReadFile(root, path)
	return data, err == nil
}

func guardRegistrations(root fs.FS, ipv6, known bool) GuardFamilies {
	status := GuardFamilies{IPv4: guardFamilyRegistration(root, "ip"), IPv6: moduleNotRequired}
	switch {
	case !known:
		status.IPv6 = ModuleUnknown
	case ipv6:
		status.IPv6 = guardFamilyRegistration(root, "ip6")
	}
	return status
}

func guardFamilyRegistration(root fs.FS, family string) string {
	tables, ok := procInventory(root, "proc/net/"+family+"_tables_names")
	if !ok || !inventoryContains(tables, "filter") {
		return ModuleUnknown
	}
	matches, ok := procInventory(root, "proc/net/"+family+"_tables_matches")
	if !ok {
		return ModuleUnknown
	}
	if inventoryContains(matches, "comment") {
		return moduleRegistered
	}
	return moduleUnregistered
}

func (g GuardFamilies) combined() string {
	if g.IPv4 == ModuleUnknown || g.IPv6 == ModuleUnknown {
		return ModuleUnknown
	}
	if g.hasUnregistered() {
		return moduleUnregistered
	}
	return moduleRegistered
}

func (g GuardFamilies) hasUnregistered() bool {
	return g.IPv4 == moduleUnregistered || g.IPv6 == moduleUnregistered
}

func ipv6Forwarding(root fs.FS) (enabled, known bool) {
	path := ipv6Conf[1:]
	entries, err := fs.ReadDir(root, path)
	if err != nil {
		return false, errors.Is(err, fs.ErrNotExist)
	}
	known = len(entries) != 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		data, err := fs.ReadFile(root, path+"/"+entry.Name()+"/forwarding")
		switch {
		case err == nil && string(bytes.TrimSpace(data)) == "1":
			return true, true
		case err != nil || string(bytes.TrimSpace(data)) != "0":
			known = false
		}
	}
	return false, known
}

// modulePlatformRelease resolves the Keenetic legacy iptables platform needed
// to load a firmware module. An interrupted autoload reports the parent
// context error even when the version command failed with a signal instead of
// matching ctx.Err. Manual loading and live-parent probe failures keep
// ErrModuleNotLoadable.
func modulePlatformRelease(ctx context.Context, f *Firewall, autoload bool, readFile func(string) ([]byte, error), version func(context.Context, string) ([]byte, error)) (string, error) {
	release, err := f.legacyKeenetic(ctx, readFile, version)
	if release != "" {
		return release, nil
	}
	if !autoload {
		return "", ErrModuleNotLoadable
	}
	if err == nil {
		return "", ErrModuleAutoloadUnsupported
	}
	if parentErr := ctx.Err(); parentErr != nil {
		return "", parentErr
	}
	return "", ErrModuleNotLoadable
}

// LoadKernelModule rechecks eligibility and opens only an allowlisted firmware
// file for the running kernel. It never applies firewall or routing changes.
func (f *Firewall) LoadKernelModule(ctx context.Context, feature string) error {
	_, err := f.loadKernelModule(ctx, feature, false)
	return err
}

// AutoloadKernelModule is for a previously enrolled feature, not ad-hoc recovery.
// At early boot the kernel inventory may not exist yet. In that case load
// from current firmware without treating module presence as registration.
// It returns true only if it submitted a descriptor and verified registration.
func (f *Firewall) AutoloadKernelModule(ctx context.Context, feature string) (bool, error) {
	return f.loadKernelModule(ctx, feature, true)
}

func (f *Firewall) loadKernelModule(ctx context.Context, feature string, autoload bool) (bool, error) {
	name := FirmwareModuleName(feature)
	if name == "" {
		return false, ErrModuleNotLoadable
	}
	release, err := modulePlatformRelease(ctx, f, autoload, os.ReadFile, iptablesVersion)
	if err != nil {
		return false, err
	}
	root := os.DirFS("/")
	registration := tproxyRegistration
	if autoload && feature == "guard" {
		registration = guardAutoloadRegistration
	} else if feature == "guard" {
		ipv6, known := ipv6Forwarding(root)
		if !known {
			return false, fmt.Errorf("%w: IPv6 forwarding state could not be verified", ErrModuleNotLoadable)
		}
		registration = func(root fs.FS) string { return guardRegistrations(root, ipv6, true).combined() }
	}
	return loadKernelModule(ctx, root, release, name, registration, openFirmwareModule, firmwareCanLoad, loadFirmwareModule, autoload)
}

func guardAutoloadRegistration(root fs.FS) string {
	ipv6, known := ipv6Forwarding(root)
	families := guardRegistrations(root, ipv6, known)
	// Even if one family is unknown, do not ignore a confirmed missing match.
	if families.hasUnregistered() {
		return moduleUnregistered
	}
	return families.combined()
}

// loadKernelModule submits only an eligible firmware descriptor and reports whether
// the submission was verified by a subsequent registration probe.
func loadKernelModule(ctx context.Context, root fs.FS, release, name string, registration func(fs.FS) string, open func(string, string) (*os.File, error), canLoad func() bool, load func(*os.File) error, autoload bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	before := registration(root)
	unknownAtBoot := autoload && before == ModuleUnknown
	switch {
	case before == moduleRegistered:
		return false, nil
	case before == moduleUnregistered, unknownAtBoot:
	default:
		return false, fmt.Errorf("%w: %s", ErrModuleNotLoadable, moduleStateUnverified)
	}
	status, file := inspectUnregisteredModule(root, release, name, open, canLoad)
	if file != nil {
		defer file.Close()
	}
	if eligible, err := moduleLoadEligibility(status, unknownAtBoot); !eligible {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := load(file); err != nil {
		return false, fmt.Errorf("load %s: %w", name, err)
	}
	return verifyModuleLoadRegistration(name, registration(root), autoload)
}

const moduleStateUnverified = "kernel state or firmware file could not be verified"

// moduleLoadEligibility distinguishes a harmless boot-time skip from a refusal.
func moduleLoadEligibility(status KernelModuleStatus, unknownAtBoot bool) (bool, error) {
	reason := moduleStateUnverified
	switch status.State {
	case moduleLoadedUnregistered:
		if unknownAtBoot {
			return false, nil // The activation path can still verify the usable rules.
		}
		reason = "already loaded but not registered"
	case moduleNotFound:
		reason = "file not found in running firmware"
	case moduleUnloaded:
		if status.CanLoad {
			return true, nil
		}
		reason = "kernel module loading is not permitted"
	}
	return false, fmt.Errorf("%w: %s", ErrModuleNotLoadable, reason)
}

// verifyModuleLoadRegistration allows inconclusive evidence only for autoload.
func verifyModuleLoadRegistration(name, after string, autoload bool) (bool, error) {
	registered := after == moduleRegistered
	if registered || autoload && after == ModuleUnknown {
		return registered, nil
	}
	return false, fmt.Errorf("%s loaded but the kernel did not report the required facility", name)
}
