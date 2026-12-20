package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
)

func TestModuleAutoloadEntrySettings(t *testing.T) {
	for _, tc := range []struct {
		feature, sibling string
		status           netfilter.KernelModules
	}{
		{"guard", "tproxy", netfilter.KernelModules{
			Guard: netfilter.GuardModuleStatus{KernelModuleStatus: netfilter.KernelModuleStatus{CanAutoload: true}},
		}},
		{"tproxy", "guard", netfilter.KernelModules{
			TProxy: netfilter.KernelModuleStatus{CanAutoload: true},
		}},
	} {
		t.Run(tc.feature, func(t *testing.T) {
			path := filepath.Join(savedConfigDir(t), "config.yaml")
			writeAutoloadFixture(t, path, "saved settings")
			writeAutoloadFixture(t, path+".previous", "previous settings")
			marker, sibling := path+".autoload-"+tc.feature, path+".autoload-"+tc.sibling
			writeAutoloadFixture(t, sibling, "")
			before, err := os.Lstat(sibling)
			if err != nil {
				t.Fatal(err)
			}
			d := newModuleAutoloadEntryDaemon(t, path)
			probes := 0
			d.moduleDiagnostics = func(context.Context) netfilter.KernelModules {
				probes++
				return tc.status
			}
			ctx := WithActor(t.Context(), Actor{Who: "operator", From: "settings"})
			if err := d.SetKernelModuleAutoload(ctx, tc.feature, true); err != nil {
				t.Fatalf("enable %s: %v", tc.feature, err)
			}
			moduleAutoloadEntryAudit(t, d, tc.feature, "ok", "enabled=true (from settings)")
			enrolled, err := os.Lstat(marker)
			if err != nil || !enrolled.Mode().IsRegular() || enrolled.Size() != 0 || enrolled.Mode().Perm()&0o077 != 0 {
				t.Fatalf("expected a private empty marker, got %v, %v", enrolled, err)
			}
			if err := d.SetKernelModuleAutoload(ctx, tc.feature, true); err != nil {
				t.Fatalf("enable again: %v", err)
			}
			if after, err := os.Lstat(marker); err != nil || !os.SameFile(enrolled, after) {
				t.Fatalf("enable again replaced the marker: %v, %v", after, err)
			}
			for range 2 {
				if err := d.SetKernelModuleAutoload(ctx, tc.feature, false); err != nil {
					t.Fatalf("disable %s: %v", tc.feature, err)
				}
				if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("disable left the marker: %v", err)
				}
			}
			if probes != 2 {
				t.Fatalf("firmware diagnostics ran %d times, want one per enable only", probes)
			}
			if after, err := os.Lstat(sibling); err != nil || !os.SameFile(before, after) {
				t.Fatalf("changed the other feature's enrollment: %v, %v", after, err)
			}
			for file, want := range map[string]string{path: "saved settings", path + ".previous": "previous settings", sibling: ""} {
				if got, err := os.ReadFile(file); err != nil || string(got) != want {
					t.Fatalf("changed %q: %q, %v", file, got, err)
				}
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
		{"firmware before directory", true, true, "missing", netfilter.ErrModuleNotLoadable, "feature must be registered"},
		{"enable missing directory", true, false, "missing", os.ErrNotExist, "open autoload marker directory"},
		{"disable missing directory", false, false, "missing", nil, ""},
		{"disable blocked directory", false, false, "file", nil, "open autoload marker directory"},
		{"disable unset path", false, false, "unset", netfilter.ErrModuleNotLoadable, ""},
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
			d.moduleDiagnostics = func(context.Context) netfilter.KernelModules {
				if !tc.enabled {
					t.Error("disable queried firmware")
				}
				return netfilter.KernelModules{
					Guard: netfilter.GuardModuleStatus{KernelModuleStatus: netfilter.KernelModuleStatus{
						State: "registered", CanLoad: true, CanAutoload: !tc.unsupported,
					}},
					TProxy: netfilter.KernelModuleStatus{CanAutoload: true},
				}
			}
			ctx := WithActor(t.Context(), Actor{Who: "operator", From: "settings"})
			err := d.SetKernelModuleAutoload(ctx, "guard", tc.enabled)
			switch {
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("got %v, want %v", err, tc.want)
			case tc.detail != "" && (err == nil || !strings.Contains(err.Error(), tc.detail)):
				t.Fatalf("got %v, want %q", err, tc.detail)
			case tc.want == nil && tc.detail == "" && err != nil:
				t.Fatalf("got %v, want success", err)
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
			d.moduleDiagnostics = func(context.Context) netfilter.KernelModules {
				probes++
				if tc.stop {
					stop()
				}
				cancel()
				return netfilter.KernelModules{}
			}
			if !tc.during {
				cancel()
			}
			if err := d.SetKernelModuleAutoload(ctx, "guard", tc.enabled); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.during {
				if probes != 1 {
					t.Fatalf("expected cancellation in the firmware query; got %d calls", probes)
				}
				moduleAutoloadEntryAudit(t, d, "guard", "error", tc.want.Error())
			} else if probes != 0 || len(d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries) != 0 {
				t.Fatal("canceled request performed diagnostics or recorded a marker attempt")
			}
			if got, err := os.ReadFile(marker); err != nil || string(got) != "unchanged" {
				t.Fatalf("canceled request changed the prior opt-in file: %q, %v", got, err)
			}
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
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(marker)
			if err != nil {
				t.Fatal(err)
			}
			d := newModuleAutoloadEntryDaemon(t, path)
			d.moduleDiagnostics = func(context.Context) netfilter.KernelModules {
				return netfilter.KernelModules{Guard: netfilter.GuardModuleStatus{
					KernelModuleStatus: netfilter.KernelModuleStatus{CanAutoload: true},
				}}
			}
			ctx := WithActor(t.Context(), Actor{Who: "operator", From: "settings"})
			err = d.SetKernelModuleAutoload(ctx, "guard", tc.enabled)
			if err == nil || !strings.Contains(err.Error(), tc.detail) {
				t.Fatalf("got %v, want %q", err, tc.detail)
			}
			moduleAutoloadEntryAudit(t, d, "guard", "error", tc.detail)
			if after, err := os.Lstat(marker); err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatalf("failed change replaced the marker: %v, %v", after, err)
			}
			files := map[string]string{path: "saved settings", target: "symlink target"}
			if before.Mode().IsRegular() {
				files[marker] = "prior marker"
			}
			if tc.name == "symlink" {
				if err := d.SetKernelModuleAutoload(ctx, "guard", false); err != nil {
					t.Fatalf("could not disable an unsafe opt-in: %v", err)
				}
				if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("disable left a symlink: %v", err)
				}
			}
			for file, want := range files {
				if got, err := os.ReadFile(file); err != nil || string(got) != want {
					t.Fatalf("changed %q: %q, %v", file, got, err)
				}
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
				t.Fatal("the setting attempted to load a module")
				return false, nil
			},
		},
	}
}

func moduleAutoloadEntryAudit(t *testing.T, d *Daemon, feature, result, detail string) {
	t.Helper()
	entries := d.Journal(journal.Audit).Find(journal.Query{}, nil).Entries
	if len(entries) != 1 {
		t.Fatalf("expected one audit entry, got %+v", entries)
	}
	entry := entries[0]
	if entry.Action != FirmwareModuleAutoloadAction || entry.Actor != "operator" || entry.Target != feature ||
		entry.Result != result || !strings.Contains(entry.Details, detail) || !strings.HasSuffix(entry.Details, " (from settings)") {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}
}
