package update

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestIter29UpdateLayoutInputRoundTrip(t *testing.T) {
	dir := t.TempDir()
	const want = "first fixture line\nsecond fixture line\n"
	f, err := installerInput(dir, []byte(want))
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, f.Close())
	})
	entries, err := os.ReadDir(dir)
	require.NoError(t, err, "input directory")
	require.Empty(t, entries, "want no retained entry")
	raw, err := io.ReadAll(f)
	require.NoError(t, err, "input")
	require.Equal(t, want, string(raw), "want complete bytes")
}

func TestIter29UpdateLayoutMaintenanceReservation(t *testing.T) {
	callbackErr := errors.New("fixture maintenance error")
	t.Run("nil_manager", func(t *testing.T) {
		var m *Manager
		calls := 0
		err := m.WithoutInstall(func() error {
			calls++
			return callbackErr
		})
		require.ErrorIs(t, err, callbackErr, "nil manager want callback error")
		require.Equal(t, 1, calls, "nil manager want one call")
	})
	t.Run("reservation_releases_on_error", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		f, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
		require.NoError(t, err)
		defer f.Close()
		calls := 0
		err = m.WithoutInstall(func() error {
			calls++
			require.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB), "shared lock during callback")
			require.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_UN), "release independent shared lock")
			assert.ErrorIs(t, unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB), unix.EWOULDBLOCK, "exclusive lock during callback want contention")
			return callbackErr
		})
		require.ErrorIs(t, err, callbackErr, "maintenance want callback error")
		require.Equal(t, 1, calls, "maintenance want one call")
		require.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB), "exclusive lock after callback")
		err = m.WithoutInstall(func() error {
			assert.Fail(t, "maintenance ran while the exclusive lock was held")
			return nil
		})
		require.ErrorIs(t, err, ErrBusy, "maintenance with an exclusive lock")
	})
	t.Run("pending_transaction_marker", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir, metadata: filepath.Join(dir, "release")}
		writeTreeFile(t, filepath.Join(dir, "package-install-in-progress"), "", 0600)
		err := m.WithoutInstall(func() error {
			assert.Fail(t, "maintenance ran despite the synthetic transaction marker")
			return nil
		})
		require.ErrorIs(t, err, ErrBusy, "maintenance with a transaction marker")
		f, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_RDWR, 0)
		require.NoError(t, err, "open existing job.lock after marker rejection")
		lockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		assert.NoError(t, f.Close(), "close independent lock probe")
		require.NoError(t, lockErr, "exclusive lock after marker rejection")
	})
	t.Run("missing_state_directory", func(t *testing.T) {
		m := &Manager{dir: filepath.Join(t.TempDir(), "missing-state")}
		err := m.WithoutInstall(func() error {
			assert.Fail(t, "maintenance ran without acquiring a reservation")
			return nil
		})
		require.ErrorIs(t, err, os.ErrNotExist, "maintenance without a state directory")
	})
}
