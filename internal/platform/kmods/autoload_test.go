package kmods

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutoloadMarkerLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.Mkdir(dir, 0o700))
	cfg := filepath.Join(dir, "config.yaml")

	require.ErrorIs(t, SetAutoload(cfg, "unknown", true), ErrModuleNotLoadable, "unknown feature")
	require.ErrorIs(t, SetAutoload("", "guard", true), ErrModuleNotLoadable, "empty configPath")

	require.NoError(t, SetAutoload(cfg, "guard", true), "enable guard")
	before, err := os.Lstat(cfg + ".autoload-guard")
	require.NoError(t, err, "marker after enable")
	require.True(t, before.Mode().IsRegular(), "marker after enable should be regular file")
	require.Zero(t, before.Size(), "marker after enable should be empty")
	// Idempotent re-enable preserves the existing marker inode.
	require.NoError(t, SetAutoload(cfg, "guard", true), "re-enable guard")
	after, err := os.Lstat(cfg + ".autoload-guard")
	require.NoError(t, err, "marker after re-enable")
	require.True(t, os.SameFile(before, after), "re-enable replaced marker")

	status := KernelModuleStatus{State: "registered", CanAutoload: true}
	DecorateAutoload(cfg, "guard", &status)
	require.True(t, status.Autoload, "decorated status = %+v", status)
	require.True(t, status.CanAutoload, "decorated status = %+v", status)

	var loaded string
	enrolled, verified, err := LoadSaved(t.Context(), cfg, "guard", func(_ context.Context, feature string) (bool, error) {
		loaded = feature
		return true, nil
	})
	require.NoError(t, err)
	require.True(t, enrolled)
	require.True(t, verified)
	require.Equal(t, "guard", loaded)

	require.NoError(t, SetAutoload(cfg, "guard", false), "disable guard")
	_, err = os.Lstat(cfg + ".autoload-guard")
	require.ErrorIs(t, err, os.ErrNotExist, "marker remained after disable")
	enrolled, verified, err = LoadSaved(t.Context(), cfg, "guard", func(context.Context, string) (bool, error) {
		require.FailNow(t, "loader invoked without marker")
		return false, nil
	})
	require.NoError(t, err)
	require.False(t, enrolled)
	require.False(t, verified)
}

func TestAutoloadMarkerRejectsUnsafeFixtures(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "hardlink", "writable_marker", "writable_dir", "nonempty"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			require.NoError(t, os.Mkdir(dir, 0o700))
			cfg := filepath.Join(dir, "config.yaml")
			marker := cfg + ".autoload-guard"
			target := filepath.Join(dir, "target")
			require.NoError(t, os.WriteFile(target, nil, 0o600))
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, marker)
			case "directory":
				err = os.Mkdir(marker, 0o700)
			case "hardlink":
				err = os.Link(target, marker)
			case "writable_marker":
				err = os.WriteFile(marker, nil, 0o600)
				if err == nil {
					err = os.Chmod(marker, 0o622)
				}
			case "writable_dir":
				err = os.WriteFile(marker, nil, 0o600)
				if err == nil {
					err = os.Chmod(dir, 0o722)
				}
			case "nonempty":
				err = os.WriteFile(marker, []byte("x"), 0o600)
			}
			require.NoError(t, err)
			enrolled, verified, err := LoadSaved(t.Context(), cfg, "guard", nil)
			require.Error(t, err, "LoadSaved accepted %s", kind)
			require.False(t, enrolled, "LoadSaved accepted %s", kind)
			require.False(t, verified, "LoadSaved accepted %s", kind)
			status := KernelModuleStatus{State: "registered", CanAutoload: true}
			DecorateAutoload(cfg, "guard", &status)
			require.False(t, status.Autoload, "DecorateAutoload accepted %s: %+v", kind, status)
			require.False(t, status.CanAutoload, "DecorateAutoload accepted %s: %+v", kind, status)
		})
	}
}

// moduleLoadTestFS records inventory reads without touching the host filesystem.
type moduleLoadTestFS struct {
	fstest.MapFS
	record func(string)
}

func (root *moduleLoadTestFS) ReadFile(name string) ([]byte, error) {
	root.record(name)
	return root.MapFS.ReadFile(name)
}

func TestLoadKernelModuleEntry(t *testing.T) {
	const (
		release        = "test-release"
		module         = "fixture_module"
		refusal        = "firmware module is not available to load: "
		unverified     = refusal + "kernel state or firmware file could not be verified"
		absentFacility = "fixture_module loaded but the kernel did not report the required facility"
		inspect        = "registration proc/modules"
		opened         = inspect + " open"
		checked        = opened + " capability"
		submitted      = checked + " load"
		verified       = submitted + " registration"
	)
	openFailure := errors.New("firmware lookup failed")
	loadFailure := errors.New("fake loader rejected descriptor")
	for _, tc := range []struct {
		name, before, after, inventory, cancelAt string
		autoload, permitted, repeat, wantLoaded  bool
		openErr, loadErr, wantCause              error
		wantErr, wantEvents                      string
	}{
		{name: "canceled before any probe", cancelAt: "entry", wantCause: context.Canceled, wantErr: "context canceled"},
		{name: "registered short circuit", before: "registered", wantEvents: "registration"},
		{name: "registered despite cancellation during probe", before: "registered", cancelAt: "registration", wantEvents: "registration"},
		{name: "unknown on demand", before: "unknown", wantCause: ErrModuleNotLoadable, wantErr: unverified, wantEvents: "registration"},
		{name: "unexpected state on boot", before: "other", autoload: true, wantCause: ErrModuleNotLoadable, wantErr: unverified, wantEvents: "registration"},
		{name: "unreadable inventory on boot", before: "unknown", autoload: true, inventory: "missing", wantCause: ErrModuleNotLoadable, wantErr: unverified, wantEvents: inspect},
		{name: "listed but unregistered on demand", before: "unregistered", inventory: "listed", wantCause: ErrModuleNotLoadable, wantErr: refusal + "already loaded but not registered", wantEvents: inspect},
		{name: "listed with known missing registration on boot", before: "unregistered", inventory: "listed", autoload: true, wantCause: ErrModuleNotLoadable, wantErr: refusal + "already loaded but not registered", wantEvents: inspect},
		{name: "listed with unknown registration on boot", before: "unknown", inventory: "listed", autoload: true, wantEvents: inspect},
		{name: "missing firmware", before: "unregistered", openErr: &fs.PathError{Op: "open", Path: "synthetic.ko", Err: fs.ErrNotExist}, wantCause: ErrModuleNotLoadable, wantErr: refusal + "file not found in running firmware", wantEvents: opened},
		{name: "unverifiable firmware", before: "unregistered", openErr: openFailure, wantCause: ErrModuleNotLoadable, wantErr: unverified, wantEvents: opened},
		{name: "capability denied despite cancellation during capability probe", before: "unregistered", cancelAt: "capability", wantCause: ErrModuleNotLoadable, wantErr: refusal + "kernel module loading is not permitted", wantEvents: checked},
		{name: "canceled after opening", before: "unregistered", permitted: true, cancelAt: "capability", wantCause: context.Canceled, wantErr: "context canceled", wantEvents: checked},
		{name: "loader rejects descriptor", before: "unregistered", permitted: true, loadErr: loadFailure, wantCause: loadFailure, wantErr: "load fixture_module: fake loader rejected descriptor", wantEvents: submitted},
		{name: "unknown after recovery", before: "unregistered", after: "unknown", permitted: true, wantErr: absentFacility, wantEvents: verified},
		{name: "unregistered after boot load", before: "unknown", after: "unregistered", autoload: true, permitted: true, wantErr: absentFacility, wantEvents: verified},
		{name: "unexpected state after boot load", before: "unknown", after: "other", autoload: true, permitted: true, wantErr: absentFacility, wantEvents: verified},
		{name: "unknown after boot load", before: "unknown", after: "unknown", autoload: true, permitted: true, wantEvents: verified},
		{name: "unknown after boot load from known missing registration", before: "unregistered", after: "unknown", autoload: true, permitted: true, wantEvents: verified},
		{name: "boot load verifies registration", before: "unknown", after: "registered", autoload: true, permitted: true, wantLoaded: true, wantEvents: verified},
		{name: "verification continues after successful submission", before: "unregistered", after: "registered", permitted: true, cancelAt: "load", wantLoaded: true, wantEvents: verified},
		{name: "successful recovery only submits once", before: "unregistered", after: "registered", permitted: true, repeat: true, wantLoaded: true, wantEvents: verified + " registration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var events []string
			record := func(event string) {
				events = append(events, event)
				if tc.cancelAt == event {
					cancel()
				}
			}
			if tc.cancelAt == "entry" {
				cancel()
			}
			root := &moduleLoadTestFS{MapFS: fstest.MapFS{"proc/modules": {}}, record: record}
			switch tc.inventory {
			case "listed":
				root.MapFS["proc/modules"].Data = []byte("fixture_module 1 0 - Live 0x00\n")
			case "missing":
				delete(root.MapFS, "proc/modules")
			}
			state := tc.before
			// The zero File is only a typed token: it owns no host descriptor.
			descriptor := new(os.File)
			registration := func(got fs.FS) string {
				record("registration")
				assert.Same(t, root, got, "registration called with wrong filesystem")
				return state
			}
			open := func(gotRelease, gotModule string) (*os.File, error) {
				record("open")
				assert.Equal(t, release, gotRelease, "firmware lookup release")
				assert.Equal(t, module, gotModule, "firmware lookup module")
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				return descriptor, nil
			}
			canLoad := func() bool {
				record("capability")
				return tc.permitted
			}
			load := func(got *os.File) error {
				record("load")
				assert.Same(t, descriptor, got, "loader called with wrong firmware descriptor")
				if tc.loadErr == nil {
					state = tc.after
				}
				return tc.loadErr
			}
			call := func() (bool, error) {
				return loadKernelModule(ctx, root, release, module, registration, open, canLoad, load, tc.autoload)
			}
			loaded, err := call()
			assert.Equal(t, tc.wantLoaded, loaded, "verified load")
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.wantErr)
				if tc.wantCause == nil {
					assert.Nil(t, errors.Unwrap(err), "unexpected error cause")
				} else {
					assert.ErrorIs(t, err, tc.wantCause, "error = %v (cause %v), want %v", err, errors.Unwrap(err), tc.wantCause)
				}
			}
			if tc.repeat {
				loaded, err := call()
				assert.False(t, loaded, "second call")
				assert.NoError(t, err, "second call")
			}
			if want := strings.Fields(tc.wantEvents); len(want) == 0 {
				assert.Empty(t, events, "event order")
			} else {
				assert.Equal(t, want, events, "event order")
			}
		})
	}
}

func TestLoadKernelModuleDescriptorOwnership(t *testing.T) {
	for _, tc := range []struct {
		name      string
		permitted bool
	}{
		{name: "after submission", permitted: true},
		{name: "after capability refusal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if errors.Is(err, os.ErrPermission) {
				t.Skipf("anonymous fixture pipe not permitted: %v", err)
			}
			require.NoError(t, err)
			t.Cleanup(func() {
				_ = reader.Close()
				_ = writer.Close()
			})

			state := moduleUnregistered
			loaded, err := loadKernelModule(t.Context(), fstest.MapFS{"proc/modules": {}}, "test-release", "fixture_module",
				func(fs.FS) string { return state },
				func(string, string) (*os.File, error) { return writer, nil },
				func() bool { return tc.permitted },
				func(file *os.File) error {
					require.True(t, tc.permitted, "unexpected submission when not permitted")
					require.Same(t, writer, file, "unexpected submission descriptor")
					n, err := file.Write([]byte{'x'})
					require.NoError(t, err, "firmware descriptor unusable during submission")
					require.Equal(t, 1, n, "firmware descriptor unusable during submission")
					var got [1]byte
					n, err = reader.Read(got[:])
					require.NoError(t, err, "fixture pipe read")
					require.Equal(t, 1, n, "fixture pipe read")
					require.Equal(t, byte('x'), got[0], "fixture pipe read")
					state = moduleRegistered
					return nil
				}, false)
			if tc.permitted {
				assert.True(t, loaded)
				assert.NoError(t, err)
			} else {
				assert.False(t, loaded)
				assert.ErrorIs(t, err, ErrModuleNotLoadable)
			}
			_, err = writer.Stat()
			assert.ErrorIs(t, err, os.ErrClosed, "owned firmware descriptor after return")
		})
	}
}
