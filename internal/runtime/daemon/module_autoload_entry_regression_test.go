package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
