//go:build linux

package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestStartWorkerBusyLeavesJobAndLogAlone(t *testing.T) {
	for _, tt := range []struct {
		name        string
		priorOutput bool
	}{
		{name: "without_prior_output"},
		{name: "with_prior_output", priorOutput: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			outputs := []struct{ name, contents string }{
				{"job", "success v0.4.0\n"},
				{"installer.log", "previous worker output\n"},
			}
			if tt.priorOutput {
				for _, output := range outputs {
					require.NoError(t, os.WriteFile(filepath.Join(dir, output.name), []byte(output.contents), 0600))
				}
			}

			lock, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			require.NoError(t, err)
			defer lock.Close()
			require.NoError(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))

			// Leave the command unset; the lock rejection needs no executable or installer.
			m := &Manager{dir: dir, prefix: dir, metadata: filepath.Join(dir, "installed")}
			current := installState{Current: "v0.4.0", Variant: "full"}
			target := releaseIdentity{tag: "v0.5.0", variant: "full"}
			assert.ErrorIs(t, m.startWorker(current, target, nil, false), ErrBusy, "startWorker")
			for _, output := range outputs {
				got, err := os.ReadFile(filepath.Join(dir, output.name))
				if tt.priorOutput {
					if assert.NoError(t, err, "%s", output.name) {
						assert.Equal(t, output.contents, string(got), "%s", output.name)
					}
				} else {
					assert.ErrorIs(t, err, os.ErrNotExist, "%s want no file, got %q", output.name, got)
				}
			}
		})
	}
}
