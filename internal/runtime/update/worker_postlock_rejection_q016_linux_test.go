package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestQ016StartWorkerPostLockRejections(t *testing.T) {
	for _, tt := range []struct {
		name    string
		pending bool
		migrate bool
		wantErr error
	}{
		{name: "pending_transaction", pending: true, wantErr: ErrBusy},
		{name: "ineligible_migration", migrate: true, wantErr: ErrMigrationUnavailable},
		{name: "blocked_log_open", wantErr: unix.EISDIR},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			job := filepath.Join(dir, "job")
			const prior = "success v0.4.0\n"
			writeTreeFile(t, job, prior, 0600)
			if tt.pending {
				writeTreeFile(t, filepath.Join(dir, "package-install-in-progress"), "", 0600)
			}
			// A directory blocks the later log open even if either earlier rejection is lost.
			log := filepath.Join(dir, "installer.log")
			if err := os.Mkdir(log, 0700); err != nil {
				t.Fatal(err)
			}

			// No shell, installer bytes, or eligible package release.
			m := &Manager{dir: dir, prefix: dir, metadata: filepath.Join(dir, "installed")}
			current := installState{Current: "v0.4.0", Variant: "full"}
			if tt.migrate {
				writeTreeFile(t, m.metadata, "current v0.4.0\nvariant full\n", 0600)
				if got := m.installed(); got != current {
					t.Fatalf("installed fixture = %+v, want %+v", got, current)
				}
			}
			target := releaseIdentity{tag: "v0.5.0", variant: "full"}
			err := m.startWorker(current, target, nil, tt.migrate)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("startWorker = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == unix.EISDIR {
				var pathErr *os.PathError
				if !errors.As(err, &pathErr) || pathErr.Op != "open" || pathErr.Path != log {
					t.Errorf("startWorker = %v, want an open error for the fixture log", err)
				}
			}
			if raw, err := os.ReadFile(job); err != nil || string(raw) != prior {
				t.Errorf("job = %q, %v; want unchanged %q", raw, err, prior)
			}
			f, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_RDWR, 0)
			if err != nil {
				t.Fatalf("open existing job.lock after rejection: %v", err)
			}
			lockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			if err := f.Close(); err != nil {
				t.Errorf("close independent lock probe: %v", err)
			}
			if lockErr != nil {
				t.Errorf("exclusive lock after rejection: %v", lockErr)
			}
		})
	}
}
