//go:build linux

package update

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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
					if err := os.WriteFile(filepath.Join(dir, output.name), []byte(output.contents), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}

			lock, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal(err)
			}

			// Leave the command unset; the lock rejection needs no executable or installer.
			m := &Manager{dir: dir, prefix: dir, metadata: filepath.Join(dir, "installed")}
			current := installState{Current: "v0.4.0", Variant: "full"}
			target := releaseIdentity{tag: "v0.5.0", variant: "full"}
			if err := m.startWorker(current, target, nil, false); !errors.Is(err, ErrBusy) {
				t.Errorf("startWorker = %v, want ErrBusy", err)
			}
			for _, output := range outputs {
				got, err := os.ReadFile(filepath.Join(dir, output.name))
				if tt.priorOutput {
					if err != nil || string(got) != output.contents {
						t.Errorf("%s = %q, %v; want unchanged %q", output.name, got, err, output.contents)
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s = %q, %v; want no file", output.name, got, err)
				}
			}
		})
	}
}
