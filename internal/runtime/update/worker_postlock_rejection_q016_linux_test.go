package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, os.Mkdir(log, 0700))

			// No shell, installer bytes, or eligible package release.
			m := &Manager{dir: dir, prefix: dir, metadata: filepath.Join(dir, "installed")}
			current := installState{Current: "v0.4.0", Variant: "full"}
			if tt.migrate {
				writeTreeFile(t, m.metadata, "current v0.4.0\nvariant full\n", 0600)
				require.Equal(t, current, m.installed(), "installed fixture")
			}
			target := releaseIdentity{tag: "v0.5.0", variant: "full"}
			err := m.startWorker(current, target, nil, tt.migrate)
			assert.ErrorIs(t, err, tt.wantErr, "startWorker")
			if errors.Is(tt.wantErr, unix.EISDIR) {
				var pathErr *os.PathError
				if assert.ErrorAs(t, err, &pathErr, "startWorker want an open error for the fixture log") {
					assert.Equal(t, "open", pathErr.Op, "startWorker want an open error for the fixture log")
					assert.Equal(t, log, pathErr.Path, "startWorker want an open error for the fixture log")
				}
			}
			raw, err := os.ReadFile(job)
			if assert.NoError(t, err, "job") {
				assert.Equal(t, prior, string(raw), "job want unchanged")
			}
			f, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_RDWR, 0)
			require.NoError(t, err, "open existing job.lock after rejection")
			lockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
			assert.NoError(t, f.Close(), "close independent lock probe")
			assert.NoError(t, lockErr, "exclusive lock after rejection")
		})
	}
}
