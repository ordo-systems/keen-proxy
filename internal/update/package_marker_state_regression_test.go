package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageMarkerStateRegression(t *testing.T) {
	tests := []struct {
		name        string
		owner       string
		ownerMode   os.FileMode
		transaction string
		lookupError bool
		managed     bool
		blocked     error
	}{
		{name: "no_markers"},
		{name: "full_owner_at_limit", owner: "keenproxy" + strings.Repeat(" ", 23), managed: true, blocked: ErrPackageManaged},
		{name: "lite_owner_with_whitespace", owner: " \tkeenproxy-lite\n", managed: true, blocked: ErrPackageManaged},
		{name: "unknown_owner", owner: "keenproxy-other", blocked: ErrUnavailable},
		{name: "owner_over_limit", owner: "keenproxy" + strings.Repeat(" ", 24), blocked: ErrUnavailable},
		{name: "owner_directory", ownerMode: os.ModeDir, blocked: ErrUnavailable},
		{name: "owner_symlink_to_valid_file", owner: "keenproxy", ownerMode: os.ModeSymlink, blocked: ErrUnavailable},
		{name: "migration_without_owner", transaction: "migration-in-progress", blocked: ErrBusy},
		{name: "install_overrides_managed_owner", owner: "keenproxy", transaction: "package-install-in-progress", managed: true, blocked: ErrBusy},
		{name: "migration_overrides_unknown_owner", owner: "unrecognized", transaction: "migration-in-progress", blocked: ErrBusy},
		{name: "lookup_errors_remain_busy", lookupError: true, blocked: ErrBusy},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, contents string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("release", "current v1.2.3\nvariant full\n")
			const owner = "package-owner"
			switch tt.ownerMode {
			case os.ModeDir:
				if err := os.Mkdir(filepath.Join(dir, owner), 0700); err != nil {
					t.Fatal(err)
				}
			case os.ModeSymlink:
				write("owner-target", tt.owner)
				if err := os.Symlink("owner-target", filepath.Join(dir, owner)); err != nil {
					t.Fatal(err)
				}
			default:
				if tt.owner != "" {
					write(owner, tt.owner)
				}
			}
			if tt.transaction != "" {
				write(tt.transaction, "")
			}
			metadata := filepath.Join(dir, "release")
			if tt.lookupError {
				// A self-referential link in the parent path fails lookup
				// without depending on the test process's permissions.
				if err := os.Symlink("loop", filepath.Join(dir, "loop")); err != nil {
					t.Fatal(err)
				}
				metadata = filepath.Join(dir, "loop", "release")
			}
			m := &Manager{prefix: dir, dir: dir, metadata: metadata}
			managed, pending, blocked := m.packageState()
			wantPending := tt.transaction != "" || tt.lookupError
			if managed != tt.managed || pending != wantPending || blocked != tt.blocked {
				t.Fatalf("package state = (%t, %t, %v), want (%t, %t, %v)", managed, pending, blocked, tt.managed, wantPending, tt.blocked)
			}
		})
	}
}

func TestPackageMarkerStateWithoutMetadataRegression(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// A marker in the working directory is unrelated to an unconfigured manager.
	if err := os.WriteFile("package-owner", []byte("keenproxy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := &Manager{prefix: dir, dir: dir}
	managed, pending, blocked := m.packageState()
	if managed || pending || blocked != nil {
		t.Fatalf("package state without metadata = (%t, %t, %v), want (false, false, nil)", managed, pending, blocked)
	}
}
