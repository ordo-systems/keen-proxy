package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestJobOrdinaryState(t *testing.T) {
	t.Run("missing_record", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		require.Nil(t, m.job(), "job without a record")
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
			got := m.job()
			require.NotNil(t, got)
			require.Equal(t, tc.want, *got)
		})
	}
	t.Run("running_lock_lifecycle", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		path := filepath.Join(m.dir, "job")
		const record = "running v0.8.3\n"
		writeTreeFile(t, path, record, 0600)
		lock, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
		require.NoError(t, err)
		t.Cleanup(func() { _ = lock.Close() })
		require.NoError(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		got := m.job()
		require.NotNil(t, got, "job with worker lock")
		require.Equal(t, Job{State: "running", Target: "v0.8.3"}, *got, "job with worker lock")
		require.NoError(t, lock.Close())
		got = m.job()
		require.NotNil(t, got, "job without worker lock")
		require.Equal(t, Job{State: "failed", Target: "v0.8.3"}, *got, "job without worker lock")
		raw, err := os.ReadFile(path)
		require.NoError(t, err, "stored job")
		require.Equal(t, record, string(raw), "stored job")
	})
}
