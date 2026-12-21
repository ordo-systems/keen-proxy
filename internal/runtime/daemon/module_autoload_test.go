package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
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

func TestLoadKernelModuleRejectsFictionalFeature(t *testing.T) {
	d := &Daemon{}
	require.Same(t, kmods.ErrModuleNotLoadable, d.LoadKernelModule(t.Context(), "synthetic-unsupported-feature"))
}

func TestModuleAutoloadEntrySettings(t *testing.T) {
	for _, tc := range []struct {
		feature, sibling string
		status           kmods.KernelModules
	}{
		{"guard", "tproxy", kmods.KernelModules{
			Guard: kmods.GuardModuleStatus{KernelModuleStatus: kmods.KernelModuleStatus{CanAutoload: true}},
		}},
		{"tproxy", "guard", kmods.KernelModules{
			TProxy: kmods.KernelModuleStatus{CanAutoload: true},
		}},
	} {
		t.Run(tc.feature, func(t *testing.T) {
			path := filepath.Join(savedConfigDir(t), "config.yaml")
			writeAutoloadFixture(t, path, "saved settings")
			writeAutoloadFixture(t, path+".previous", "previous settings")
			marker, sibling := path+".autoload-"+tc.feature, path+".autoload-"+tc.sibling
			writeAutoloadFixture(t, sibling, "")
			before, err := os.Lstat(sibling)
			require.NoError(t, err)
			d := newModuleAutoloadEntryDaemon(t, path)
			probes := 0
			d.moduleDiagnostics = func(context.Context) kmods.KernelModules {
				probes++
				return tc.status
			}
			ctx := WithActor(t.Context(), Actor{Who: "operator", From: "settings"})
			require.NoError(t, d.SetKernelModuleAutoload(ctx, tc.feature, true), "enable %s", tc.feature)
			moduleAutoloadEntryAudit(t, d, tc.feature, "ok", "enabled=true (from settings)")
			enrolled, err := os.Lstat(marker)
			require.NoError(t, err, "expected a private empty marker")
			require.True(t, enrolled.Mode().IsRegular(), "expected a private empty marker, got %v", enrolled)
			require.Zero(t, enrolled.Size(), "expected a private empty marker, got %v", enrolled)
			require.Zero(t, enrolled.Mode().Perm()&0o077, "expected a private empty marker, got %v", enrolled)
			require.NoError(t, d.SetKernelModuleAutoload(ctx, tc.feature, true), "enable again")
			after, err := os.Lstat(marker)
			require.NoError(t, err, "enable again replaced the marker")
			require.True(t, os.SameFile(enrolled, after), "enable again replaced the marker: %v", after)
			for range 2 {
				require.NoError(t, d.SetKernelModuleAutoload(ctx, tc.feature, false), "disable %s", tc.feature)
				_, err := os.Lstat(marker)
				require.ErrorIs(t, err, os.ErrNotExist, "disable left the marker")
			}
			require.Equal(t, 2, probes, "firmware diagnostics should run one per enable only")
			after, err = os.Lstat(sibling)
			require.NoError(t, err, "changed the other feature's enrollment")
			require.True(t, os.SameFile(before, after), "changed the other feature's enrollment: %v", after)
			for file, want := range map[string]string{path: "saved settings", path + ".previous": "previous settings", sibling: ""} {
				got, err := os.ReadFile(file)
				require.NoError(t, err, "changed %q", file)
				require.Equal(t, want, string(got), "changed %q", file)
			}
		})
	}
}

func TestModuleAutoloadEntryErrorOrder(t *testing.T) {
	for _, tc := range []struct {
		name        string
		enabled     bool
		unsupported bool
		pathKind    string
		want        error
		detail      string
	}{
		{"firmware before directory", true, true, "missing", kmods.ErrModuleNotLoadable, "feature must be registered"},
		{"enable missing directory", true, false, "missing", os.ErrNotExist, "open autoload marker directory"},
		{"disable missing directory", false, false, "missing", nil, ""},
		{"disable blocked directory", false, false, "file", nil, "open autoload marker directory"},
		{"disable unset path", false, false, "unset", kmods.ErrModuleNotLoadable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(savedConfigDir(t), "parent", "config.yaml")
			switch tc.pathKind {
			case "file":
				writeAutoloadFixture(t, filepath.Dir(path), "not a directory")
			case "unset":
				path = ""
			}
			d := newModuleAutoloadEntryDaemon(t, path)
			d.moduleDiagnostics = func(context.Context) kmods.KernelModules {
				if !tc.enabled {
					assert.Fail(t, "disable queried firmware")
				}
				return kmods.KernelModules{
					Guard: kmods.GuardModuleStatus{KernelModuleStatus: kmods.KernelModuleStatus{
						State: "registered", CanLoad: true, CanAutoload: !tc.unsupported,
					}},
					TProxy: kmods.KernelModuleStatus{CanAutoload: true},
				}
			}
			ctx := WithActor(t.Context(), Actor{Who: "operator", From: "settings"})
			err := d.SetKernelModuleAutoload(ctx, "guard", tc.enabled)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
			}
			if tc.detail != "" {
				require.ErrorContains(t, err, tc.detail)
			}
			if tc.want == nil && tc.detail == "" {
				require.NoError(t, err)
			}
			if err != nil {
				moduleAutoloadEntryAudit(t, d, "guard", "error", err.Error())
			} else {
				moduleAutoloadEntryAudit(t, d, "guard", "ok", "enabled=false")
			}
		})
	}
}

func TestModuleAutoloadEntryCancellation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		during  bool
		stop    bool
		want    error
	}{
		{"before enable", true, false, false, context.Canceled},
		{"before disable", false, false, false, context.Canceled},
		{"during diagnostics before firmware rejection", true, true, false, context.Canceled},
		{"shutdown during diagnostics before request cancellation", true, true, true, errDaemonStopping},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(savedConfigDir(t), "config.yaml")
			marker := path + ".autoload-guard"
			writeAutoloadFixture(t, marker, "unchanged")
			d := newModuleAutoloadEntryDaemon(t, path)
			ctx, cancel := context.WithCancel(WithActor(t.Context(), Actor{Who: "operator", From: "settings"}))
			defer cancel()
			runCtx, stop := context.WithCancel(t.Context())
			defer stop()
			d.runCtx = runCtx
			probes := 0
			d.moduleDiagnostics = func(context.Context) kmods.KernelModules {
				probes++
				if tc.stop {
					stop()
				}
				cancel()
				return kmods.KernelModules{}
			}
			if !tc.during {
				cancel()
			}
			require.ErrorIs(t, d.SetKernelModuleAutoload(ctx, "guard", tc.enabled), tc.want)
			if tc.during {
				require.Equal(t, 1, probes, "expected cancellation in the firmware query")
				moduleAutoloadEntryAudit(t, d, "guard", "error", tc.want.Error())
			} else {
				require.Zero(t, probes, "canceled request performed diagnostics")
				require.Empty(t, d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries, "canceled request recorded a marker attempt")
			}
			got, err := os.ReadFile(marker)
			require.NoError(t, err, "canceled request changed the prior opt-in file")
			require.Equal(t, "unchanged", string(got), "canceled request changed the prior opt-in file")
		})
	}
}

func TestModuleAutoloadEntryFailedMarkerChange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
		detail  string
	}{
		{"nonempty marker", true, "unsafe autoload marker"},
		{"writable directory before unsafe marker", true, "unsafe autoload marker directory"},
		{"symlink", true, "unsafe autoload marker"},
		{"directory at marker path", false, "remove autoload marker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := savedConfigDir(t)
			path, target := filepath.Join(dir, "config.yaml"), filepath.Join(dir, "target")
			marker := path + ".autoload-guard"
			writeAutoloadFixture(t, path, "saved settings")
			writeAutoloadFixture(t, target, "symlink target")
			var err error
			switch tc.name {
			case "symlink":
				err = os.Symlink(target, marker)
			case "directory at marker path":
				err = os.Mkdir(marker, 0o700)
			default:
				writeAutoloadFixture(t, marker, "prior marker")
				if tc.name == "writable directory before unsafe marker" {
					err = os.Chmod(dir, 0o770)
				}
			}
			require.NoError(t, err)
			before, err := os.Lstat(marker)
			require.NoError(t, err)
			d := newModuleAutoloadEntryDaemon(t, path)
			d.moduleDiagnostics = func(context.Context) kmods.KernelModules {
				return kmods.KernelModules{Guard: kmods.GuardModuleStatus{
					KernelModuleStatus: kmods.KernelModuleStatus{CanAutoload: true},
				}}
			}
			ctx := WithActor(t.Context(), Actor{Who: "operator", From: "settings"})
			err = d.SetKernelModuleAutoload(ctx, "guard", tc.enabled)
			require.ErrorContains(t, err, tc.detail)
			moduleAutoloadEntryAudit(t, d, "guard", "error", tc.detail)
			after, err := os.Lstat(marker)
			require.NoError(t, err, "failed change replaced the marker")
			require.True(t, os.SameFile(before, after), "failed change replaced the marker: %v", after)
			require.Equal(t, before.Mode(), after.Mode(), "failed change replaced the marker: %v", after)
			files := map[string]string{path: "saved settings", target: "symlink target"}
			if before.Mode().IsRegular() {
				files[marker] = "prior marker"
			}
			if tc.name == "symlink" {
				require.NoError(t, d.SetKernelModuleAutoload(ctx, "guard", false), "could not disable an unsafe opt-in")
				_, err := os.Lstat(marker)
				require.ErrorIs(t, err, os.ErrNotExist, "disable left a symlink")
			}
			for file, want := range files {
				got, err := os.ReadFile(file)
				require.NoError(t, err, "changed %q", file)
				require.Equal(t, want, string(got), "changed %q", file)
			}
		})
	}
}

func newModuleAutoloadEntryDaemon(t *testing.T, path string) *Daemon {
	t.Helper()
	return &Daemon{
		opt:      Options{ConfigPath: path},
		journals: journal.Set{journal.Audit: journal.New(journal.Options{})},
		daemonHooks: daemonHooks{
			moduleAutoload: func(context.Context, string) (bool, error) {
				require.Fail(t, "the setting attempted to load a module")
				return false, nil
			},
		},
	}
}

func moduleAutoloadEntryAudit(t *testing.T, d *Daemon, feature, result, detail string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	require.Len(t, entries, 1, "expected one audit entry, got %+v", entries)
	entry := entries[0]
	require.Equal(t, FirmwareModuleAutoloadAction, entry.Action, "unexpected audit entry: %+v", entry)
	require.Equal(t, "operator", entry.Actor, "unexpected audit entry: %+v", entry)
	require.Equal(t, feature, entry.Target, "unexpected audit entry: %+v", entry)
	require.Equal(t, result, entry.Result, "unexpected audit entry: %+v", entry)
	require.Contains(t, entry.Details, detail, "unexpected audit entry: %+v", entry)
	require.True(t, strings.HasSuffix(entry.Details, " (from settings)"), "unexpected audit entry: %+v", entry)
}

func TestKernelModuleAutoloadFollowsExplicitOptInInBothModes(t *testing.T) {
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		for _, tc := range []struct {
			name    string
			markers []string
			want    []string
		}{
			{"disabled", nil, nil},
			{"guard enabled", []string{"guard"}, []string{"guard"}},
			{"tproxy enabled", []string{"tproxy"}, []string{"tproxy"}},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				holdMemoryLimit(t)
				cfg := quietConfig(t)
				cfg.Intercept.Mode = mode
				path := writeSavedConfig(t, cfg)
				for _, feature := range tc.markers {
					writeAutoloadFixture(t, path+".autoload-"+feature, "")
				}
				d := newMemoryDaemon(t, path, &recoveryFirewall{})
				t.Cleanup(d.shutdown)
				d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
					return kmods.TProxyReadiness{State: kmods.TProxyReady}
				}
				var calls []string
				d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
					calls = append(calls, feature)
					return true, nil
				}
				activated := 0
				var activatedMode model.InterceptMode
				d.mu.Lock()
				blocked, err := d.startLocked(t.Context(), func(_ context.Context, cfg *model.Config) error {
					activated++
					activatedMode = cfg.Intercept.Mode
					return nil
				})
				d.mu.Unlock()
				require.NoError(t, err, "startup want active")
				require.Nil(t, blocked, "startup want active")
				require.Equal(t, 1, activated, "startup want active")
				require.Equal(t, mode, activatedMode, "startup activation mode")
				require.Equal(t, tc.want, calls, "autoload calls")
				entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
				require.Len(t, entries, len(tc.want), "module load audits = %+v, want only %v", entries, tc.want)
				for _, feature := range tc.want {
					assert.True(t, hasModuleLoadAudit(d, feature, "ok", "registration verified"), "missing verified autoload audit for %s", feature)
				}
			})
		}
	}
}

func TestKernelModuleAutoloadFailureBehaviorByMode(t *testing.T) {
	failure := errors.New("firmware descriptor not found")
	for _, tc := range []struct {
		name           string
		mode           model.InterceptMode
		markers        []string
		failFeature    string
		readinessState string
		wantBlocked    bool
		wantActivated  int
	}{
		{"redirect tproxy failure is optional", model.InterceptRedirect, []string{"tproxy"}, "tproxy", kmods.TProxyUnknown, false, 1},
		{"redirect guard failure is optional", model.InterceptRedirect, []string{"guard", "tproxy"}, "guard", kmods.TProxyUnknown, false, 1},
		{"tproxy guard failure is optional", model.InterceptTProxy, []string{"guard", "tproxy"}, "guard", kmods.TProxyUnknown, false, 1},
		{"tproxy failure blocks unresolved readiness", model.InterceptTProxy, []string{"guard", "tproxy"}, "tproxy", kmods.TProxyUnknown, true, 0},
		{"verified readiness supersedes tproxy failure", model.InterceptTProxy, []string{"guard", "tproxy"}, "tproxy", kmods.TProxyReady, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Intercept.Mode = tc.mode
			path := writeSavedConfig(t, cfg)
			for _, feature := range tc.markers {
				writeAutoloadFixture(t, path+".autoload-"+feature, "")
			}
			var logs bytes.Buffer
			d := newMemoryDaemon(t, path, &recoveryFirewall{})
			t.Cleanup(d.shutdown)
			d.log = slog.New(slog.NewTextHandler(&logs, nil))
			var calls []string
			d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
				calls = append(calls, feature)
				if feature == tc.failFeature {
					return false, failure
				}
				return true, nil
			}
			probes := 0
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				probes++
				return kmods.TProxyReadiness{State: tc.readinessState}
			}
			activated := 0
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
				activated++
				return nil
			})
			d.mu.Unlock()
			require.NoError(t, err, "startup")
			require.Equal(t, tc.wantBlocked, blocked != nil, "startup blocked")
			require.Equal(t, tc.wantActivated, activated, "startup activated")
			require.Equal(t, tc.markers, calls, "autoload calls")
			wantProbes := 0
			if tc.mode == model.InterceptTProxy {
				wantProbes = 1
			}
			require.Equal(t, wantProbes, probes, "tproxy probes")
			assert.True(t, hasModuleLoadAudit(d, tc.failFeature, "error", failure.Error()), "missing autoload failure audit for %s", tc.failFeature)
			assert.Contains(t, logs.String(), "firmware module autoload failed", "missing autoload failure log for %s", tc.failFeature)
			assert.Contains(t, logs.String(), "feature="+tc.failFeature, "missing autoload failure log for %s", tc.failFeature)
			assert.Contains(t, logs.String(), failure.Error(), "missing autoload failure log for %s", tc.failFeature)
			for _, feature := range tc.markers {
				if feature != tc.failFeature {
					assert.True(t, hasModuleLoadAudit(d, feature, "ok", "registration verified"), "missing verified autoload audit for %s", feature)
				}
			}
		})
	}
}

func TestKernelModuleAutoloadCancellationDuringGuardStopsNextModule(t *testing.T) {
	unrelatedFailure := errors.New("firmware descriptor not found")
	for _, mode := range []model.InterceptMode{model.InterceptRedirect, model.InterceptTProxy} {
		for _, tc := range []struct {
			name          string
			guardVerified bool
			guardErr      error
			useCtxErr     bool
			wantAudit     bool
			wantAuditErr  bool
		}{
			{name: "matching cancellation stops silently", useCtxErr: true},
			{name: "verified success keeps audit then stops", guardVerified: true, wantAudit: true},
			{name: "unrelated failure stays audited", guardErr: unrelatedFailure, wantAudit: true, wantAuditErr: true},
			{name: "timeout does not match cancellation", guardErr: context.DeadlineExceeded, wantAudit: true, wantAuditErr: true},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				holdMemoryLimit(t)
				cfg := quietConfig(t)
				cfg.Intercept.Mode = mode
				path := writeSavedConfig(t, cfg)
				writeAutoloadFixture(t, path+".autoload-guard", "")
				writeAutoloadFixture(t, path+".autoload-tproxy", "")
				var logs bytes.Buffer
				d := newMemoryDaemon(t, path, &recoveryFirewall{})
				t.Cleanup(d.shutdown)
				d.log = slog.New(slog.NewTextHandler(&logs, nil))
				d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
					return kmods.TProxyReadiness{State: kmods.TProxyReady}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var calls []string
				d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
					calls = append(calls, feature)
					if feature != "guard" {
						return true, nil
					}
					cancel()
					if tc.useCtxErr {
						return false, ctx.Err()
					}
					if tc.guardErr != nil {
						return false, tc.guardErr
					}
					return tc.guardVerified, nil
				}
				activated := 0
				d.mu.Lock()
				blocked, err := d.startLocked(ctx, func(context.Context, *model.Config) error {
					activated++
					return nil
				})
				d.mu.Unlock()
				require.NoError(t, err, "canceled startup")
				require.Nil(t, blocked, "canceled startup")
				require.Zero(t, activated, "canceled startup want no activation")
				require.Equal(t, []string{"guard"}, calls, "autoload calls")
				entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
				if !tc.wantAudit {
					require.Empty(t, entries, "canceled guard emitted firmware load audit: %+v", entries)
				} else {
					require.Len(t, entries, 1, "module load audits = %+v, want one guard entry", entries)
					require.Equal(t, "guard", entries[0].Target, "module load audits = %+v, want one guard entry", entries)
					if tc.wantAuditErr {
						require.Equal(t, "error", entries[0].Result, "guard audit = %+v", entries[0])
						require.Contains(t, entries[0].Details, tc.guardErr.Error(), "guard audit = %+v", entries[0])
					} else {
						require.Equal(t, "ok", entries[0].Result, "guard audit = %+v", entries[0])
						require.Contains(t, entries[0].Details, "registration verified", "guard audit = %+v", entries[0])
					}
				}
				if tc.wantAuditErr {
					assert.Contains(t, logs.String(), "firmware module autoload failed", "missing guard failure log")
					assert.Contains(t, logs.String(), tc.guardErr.Error(), "missing guard failure log")
				} else {
					assert.NotContains(t, logs.String(), "firmware module autoload failed", "canceled startup emitted false failure log")
				}
			})
		}
	}
}

func TestRedirectTProxyEnrollmentDoesNotClassifyActivationFailureAsRecoverable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cause   error
		pending bool
	}{
		{"policy route failure", errors.Join(errPolicyRouteAcquisition, errors.New("conflicting policy rule")), false},
		{"pending plan failure", errors.New("synthetic activation failure"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdMemoryLimit(t)
			cfg := quietConfig(t)
			cfg.Intercept.Mode = model.InterceptRedirect
			path := writeSavedConfig(t, cfg)
			writeAutoloadFixture(t, path+".autoload-tproxy", "")
			d := newMemoryDaemon(t, path, &recoveryFirewall{})
			t.Cleanup(d.shutdown)
			d.moduleAutoload = func(context.Context, string) (bool, error) { return true, nil }
			d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
				assert.Fail(t, "REDIRECT startup probed TPROXY readiness")
				return kmods.TProxyReadiness{State: kmods.TProxyReady}
			}
			reportedBlocked := false
			d.opt.OnStartupBlocked = func() { reportedBlocked = true }
			activated := 0
			d.mu.Lock()
			blocked, err := d.startLocked(t.Context(), func(context.Context, *model.Config) error {
				activated++
				d.planPending = tc.pending
				return tc.cause
			})
			d.mu.Unlock()
			require.Nil(t, blocked, "want fatal activation failure")
			require.ErrorIs(t, err, tc.cause, "want fatal activation failure")
			require.False(t, reportedBlocked, "want fatal activation failure")
			require.Equal(t, 1, activated, "want fatal activation failure")
			require.Nil(t, d.Config(), "want fatal activation failure")
		})
	}
}

func hasModuleLoadAudit(d *Daemon, feature, result, detail string) bool {
	entries := d.Journal(journal.Audit).Find(journal.Query{Text: FirmwareModuleLoadAction}, nil).Entries
	return slices.ContainsFunc(entries, func(entry journal.Entry) bool {
		return entry.Target == feature && entry.Result == result && strings.Contains(entry.Details, detail)
	})
}

func TestKernelModuleAutoloadUnsupportedRegression(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeAutoloadFixture(t, path+".autoload-guard", "")
	writeAutoloadFixture(t, path+".autoload-tproxy", "")

	var logs bytes.Buffer
	t.Cleanup(func() {
		if t.Failed() && logs.Len() > 0 {
			t.Logf("autoload diagnostics:\n%s", logs.String())
		}
	})
	var calls []string
	d := newModuleAutoloadEntryDaemon(t, path)
	d.log = slog.New(slog.NewTextHandler(&logs, nil))
	d.moduleAutoload = func(_ context.Context, feature string) (bool, error) {
		calls = append(calls, feature)
		return false, kmods.ErrModuleAutoloadUnsupported
	}
	d.mu.Lock()
	enrolled, err := d.autoloadKernelModulesLocked(t.Context())
	d.mu.Unlock()

	assert.Equal(t, []string{"guard", "tproxy"}, calls, "autoload callback order")
	assert.False(t, enrolled, "autoload with unsupported loader enrolled")
	assert.NoError(t, err, "autoload with unsupported loader")
}
