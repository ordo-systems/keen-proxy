package update

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestJobOrdinaryState(t *testing.T) {
	t.Run("missing_record", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		if got := m.job(); got != nil {
			t.Fatalf("job without a record = %+v, want nil", got)
		}
	})
	for _, tc := range []struct {
		name, record string
		want         Job
	}{
		{"terminal_success", "success v0.6.1\n", Job{State: "success", Target: "v0.6.1"}},
		{"terminal_failure", "failed v0.7.2\n", Job{State: "failed", Target: "v0.7.2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &Manager{dir: t.TempDir()}
			writeTreeFile(t, filepath.Join(m.dir, "job"), tc.record, 0600)
			if got := m.job(); got == nil || *got != tc.want {
				t.Fatalf("job = %+v, want %+v", got, tc.want)
			}
		})
	}
	t.Run("running_lock_lifecycle", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		path := filepath.Join(m.dir, "job")
		const record = "running v0.8.3\n"
		writeTreeFile(t, path, record, 0600)
		lock, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lock.Close() })
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		if got := m.job(); got == nil || *got != (Job{State: "running", Target: "v0.8.3"}) {
			t.Fatalf("job with worker lock = %+v, want running v0.8.3", got)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
		if got := m.job(); got == nil || *got != (Job{State: "failed", Target: "v0.8.3"}) {
			t.Fatalf("job without worker lock = %+v, want failed v0.8.3", got)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != record {
			t.Fatalf("stored job = %q, %v; want unchanged %q", raw, err, record)
		}
	})
}
