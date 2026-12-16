package netfilter

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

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
				if got != root {
					t.Errorf("registration called with wrong filesystem")
				}
				return state
			}
			open := func(gotRelease, gotModule string) (*os.File, error) {
				record("open")
				if gotRelease != release || gotModule != module {
					t.Errorf("firmware lookup called with (%q, %q), want (%q, %q)", gotRelease, gotModule, release, module)
				}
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
				if got != descriptor {
					t.Errorf("loader called with wrong firmware descriptor")
				}
				if tc.loadErr == nil {
					state = tc.after
				}
				return tc.loadErr
			}
			call := func() (bool, error) {
				return loadKernelModule(ctx, root, release, module, registration, open, canLoad, load, tc.autoload)
			}
			loaded, err := call()
			if loaded != tc.wantLoaded {
				t.Errorf("verified load = %t, want %t", loaded, tc.wantLoaded)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("error = %v, want nil", err)
				}
			} else if err == nil || err.Error() != tc.wantErr || errors.Unwrap(err) != tc.wantCause && err != tc.wantCause {
				t.Errorf("error = %v (cause %v), want %q (cause %v)", err, errors.Unwrap(err), tc.wantErr, tc.wantCause)
			}
			if tc.repeat {
				if loaded, err := call(); loaded || err != nil {
					t.Errorf("second call = (%t, %v), want (false, nil)", loaded, err)
				}
			}
			if want := strings.Fields(tc.wantEvents); !slices.Equal(events, want) {
				t.Errorf("event order = %q, want %q", events, want)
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
			if err != nil {
				t.Fatal(err)
			}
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
					if !tc.permitted || file != writer {
						t.Fatalf("unexpected submission with descriptor %p, want %p only when permitted", file, writer)
					}
					if n, err := file.Write([]byte{'x'}); n != 1 || err != nil {
						t.Fatalf("firmware descriptor unusable during submission: wrote %d bytes: %v", n, err)
					}
					var got [1]byte
					if n, err := reader.Read(got[:]); n != 1 || err != nil || got[0] != 'x' {
						t.Fatalf("fixture pipe read = (%q, %d, %v), want a single 'x'", got, n, err)
					}
					state = moduleRegistered
					return nil
				}, false)
			if tc.permitted && (!loaded || err != nil) || !tc.permitted && (loaded || !errors.Is(err, ErrModuleNotLoadable)) {
				t.Errorf("load result = (%t, %v), capability permitted: %t", loaded, err, tc.permitted)
			}
			if _, err := writer.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Errorf("owned firmware descriptor after return: Stat error = %v, want os.ErrClosed", err)
			}
		})
	}
}
