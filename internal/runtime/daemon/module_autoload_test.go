package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"github.com/stretchr/testify/require"
)

func TestKernelModuleAutoloadEnrollmentLeavesConfigUntouched(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(savedConfigDir(t), "config.yaml")
	writeAutoloadFixture(t, path, "saved configuration")
	writeAutoloadFixture(t, path+".previous", "previous configuration")
	d := newMemoryDaemon(t, path, nil)
	status := kmods.KernelModules{Guard: kmods.GuardModuleStatus{KernelModuleStatus: kmods.KernelModuleStatus{State: "registered", CanAutoload: true}}}
	d.moduleDiagnostics = func(context.Context) kmods.KernelModules { return status }
	d.moduleAutoload = func(context.Context, string) (bool, error) {
		require.Fail(t, "changing the opt-in attempted to load a module")
		return false, nil
	}
	for _, feature := range []string{"tproxy", "../guard"} {
		require.ErrorIs(t, d.SetKernelModuleAutoload(ctx, feature, true), kmods.ErrModuleNotLoadable, "enable %q", feature)
	}
	for range 2 {
		require.NoError(t, d.SetKernelModuleAutoload(ctx, "guard", true))
	}
	marker, err := os.Lstat(path + ".autoload-guard")
	require.NoError(t, err, "expected an independent empty guard marker")
	require.True(t, marker.Mode().IsRegular(), "expected an independent empty guard marker: %v", marker)
	require.Zero(t, marker.Size(), "expected an independent empty guard marker: %v", marker)
	got := d.KernelModuleDiagnostics(ctx)
	require.True(t, got.Guard.Autoload, "unexpected enabled diagnostics: %+v", got)
	require.True(t, got.Guard.CanAutoload, "unexpected enabled diagnostics: %+v", got)
	require.False(t, got.TProxy.Autoload, "unexpected enabled diagnostics: %+v", got)
	require.False(t, got.TProxy.CanAutoload, "unexpected enabled diagnostics: %+v", got)
	status.Guard.KernelModuleStatus = kmods.KernelModuleStatus{State: "not_found"}
	got = d.KernelModuleDiagnostics(ctx)
	require.True(t, got.Guard.Autoload, "missing firmware lost saved state: %+v", got)
	require.False(t, got.Guard.CanAutoload, "missing firmware permitted enable: %+v", got)
	require.Equal(t, "not_found", got.Guard.State, "missing firmware diagnostics: %+v", got)
	d.moduleDiagnostics = func(context.Context) kmods.KernelModules {
		require.Fail(t, "disabling must not probe firmware")
		return kmods.KernelModules{}
	}
	for range 2 {
		require.NoError(t, d.SetKernelModuleAutoload(ctx, "guard", false))
	}
	for _, feature := range []string{"guard", "tproxy"} {
		_, err := os.Lstat(path + ".autoload-" + feature)
		require.ErrorIs(t, err, os.ErrNotExist, "unexpected marker for %q", feature)
	}
	for filename, want := range map[string]string{path: "saved configuration", path + ".previous": "previous configuration"} {
		raw, err := os.ReadFile(filename)
		require.NoError(t, err, "state modified %s", filename)
		require.Equal(t, want, string(raw), "state modified %s", filename)
	}
}

func TestKernelModuleAutoloadRejectsUntrustedMarkers(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "hardlink", "writable marker", "writable directory", "nonempty marker"} {
		t.Run(kind, func(t *testing.T) {
			dir := savedConfigDir(t)
			path := filepath.Join(dir, "config.yaml")
			marker := path + ".autoload-guard"
			target := filepath.Join(dir, "target")
			writeAutoloadFixture(t, target, "")
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, marker)
			case "directory":
				err = os.Mkdir(marker, 0o700)
			case "hardlink":
				err = os.Link(target, marker)
			case "writable marker":
				writeAutoloadFixture(t, marker, "")
				err = os.Chmod(marker, 0o622)
			case "writable directory":
				writeAutoloadFixture(t, marker, "")
				err = os.Chmod(dir, 0o722)
			case "nonempty marker":
				writeAutoloadFixture(t, marker, "unexpected")
			}
			require.NoError(t, err)
			enrolled, verified, err := kmods.LoadSaved(t.Context(), path, "guard", nil)
			require.False(t, enrolled, "unsafe marker")
			require.False(t, verified, "unsafe marker")
			require.Error(t, err, "unsafe marker")
			status := kmods.KernelModuleStatus{State: "registered", CanAutoload: true}
			kmods.DecorateAutoload(path, "guard", &status)
			require.False(t, status.Autoload, "reported unsafe marker: %+v", status)
			require.False(t, status.CanAutoload, "reported unsafe marker: %+v", status)
		})
	}
}

func TestAutoloadUpdateGuardIgnoresAbsentOptIn(t *testing.T) {
	path := filepath.Join(savedConfigDir(t), "config.yaml")
	writeAutoloadFixture(t, path+".autoload-tproxy", "")
	require.NoError(t, AutoloadUpdateGuard(t.Context(), path, nil))
	enrolled, verified, err := kmods.LoadSaved(t.Context(), path, "guard", nil)
	require.False(t, enrolled, "absent marker")
	require.False(t, verified, "absent marker")
	require.NoError(t, err, "absent marker")
}

func TestKernelModuleAutoloadRunsBeforeStartupPreflight(t *testing.T) {
	for _, tc := range []struct {
		mode model.InterceptMode
		want []string
	}{
		{model.InterceptRedirect, []string{"guard", "tproxy"}},
		{model.InterceptTProxy, []string{"guard", "tproxy", "preflight"}},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Intercept.Mode = tc.mode
			path := writeSavedConfig(t, cfg)
			writeAutoloadFixture(t, path+".autoload-guard", "")
			writeAutoloadFixture(t, path+".autoload-tproxy", "")
			d := newMemoryDaemon(t, path, &recoveryFirewall{})
			t.Cleanup(d.shutdown)
			var calls []string
			d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
				calls = append(calls, feature)
				if feature == "guard" {
					return true, nil
				}
				return false, errors.New("firmware descriptor not found")
			}
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				calls = append(calls, "preflight")
				return kmods.TProxyReadiness{State: kmods.TProxyUnknown}
			}
			activated := 0
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
				activated++
				return nil
			})
			d.mu.Unlock()
			wantBlocked := tc.mode == model.InterceptTProxy
			wantActivated := 1
			if wantBlocked {
				wantActivated = 0
			}
			require.NoError(t, err, "startup")
			require.Equal(t, tc.want, calls, "startup calls")
			require.Equal(t, wantBlocked, blocked != nil, "startup management-only")
			require.Equal(t, wantActivated, activated, "startup activated")
			entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
			require.True(t, slices.ContainsFunc(entries, func(e journal.Entry) bool {
				return e.Target == "guard" && e.Result == "ok" && strings.Contains(e.Details, "registration verified")
			}), "missing boot evidence: %+v", entries)
			require.True(t, slices.ContainsFunc(entries, func(e journal.Entry) bool {
				return e.Target == "tproxy" && e.Result == "error" && strings.Contains(e.Details, "descriptor not found")
			}), "missing boot evidence: %+v", entries)
		})
	}
}

func TestStartupRecoversIfEnrolledTProxyRulesAreRejected(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	path := writeSavedConfig(t, cfg)
	writeAutoloadFixture(t, path+".autoload-tproxy", "")
	runner := &recoveryFirewall{fail: true, jumps: make(map[[3]string]bool), chains: make(map[[2]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	d.moduleAutoload = func(context.Context, string) (bool, error) { return true, nil }
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnknown}
	}
	reported := false
	d.opt.OnStartupBlocked = func() { reported = true }
	ctx := t.Context()
	d.mu.Lock()
	blocked, err := d.startLocked(ctx, func(ctx context.Context, cfg *model.Config) error {
		// Exercise the real firewall installation without a platform-specific
		// transparent socket or a privileged policy route.
		d.plan = netfilter.Plan{Mode: cfg.Intercept.Mode}
		return d.installFirewall(ctx)
	})
	d.mu.Unlock()
	require.NoError(t, err, "rejected rules did not reach management-only")
	require.NotNil(t, blocked, "rejected rules did not reach management-only")
	require.True(t, reported, "rejected rules did not reach management-only")
	require.Equal(t, 1, runner.attempts, "startup did not remove partially applied interception")
	require.Empty(t, runner.jumps, "startup did not remove partially applied interception: jumps=%v", runner.jumps)
	require.Equal(t, model.InterceptTProxy, d.Config().Intercept.Mode, "startup changed intercept mode")
}

func TestStartupKeepsManagementOnEnrolledTProxyRouteConflict(t *testing.T) {
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	path := writeSavedConfig(t, cfg)
	writeAutoloadFixture(t, path+".autoload-tproxy", "")
	runner := &recoveryFirewall{jumps: make(map[[3]string]bool)}
	d := newMemoryDaemon(t, path, runner)
	t.Cleanup(d.shutdown)
	d.moduleAutoload = func(context.Context, string) (bool, error) { return true, nil }
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyReady}
	}
	d.mu.Lock()
	blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
		return errors.Join(errPolicyRouteAcquisition, errors.New("conflicting policy rule already exists"))
	})
	d.mu.Unlock()
	require.NoError(t, err, "route conflict did not preserve management")
	require.NotNil(t, blocked, "route conflict did not preserve management")
	require.True(t, d.TProxyReadiness(t.Context()).StartupBlocked, "route conflict did not preserve management")
	require.Zero(t, runner.attempts, "route conflict did not preserve management")
}

func writeAutoloadFixture(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}
