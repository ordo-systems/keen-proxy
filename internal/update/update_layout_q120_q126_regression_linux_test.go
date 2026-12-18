package update

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIter29UpdateLayoutInputRoundTrip(t *testing.T) {
	dir := t.TempDir()
	const want = "first fixture line\nsecond fixture line\n"
	f, err := installerInput(dir, []byte(want))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("input directory = %v, %v; want no retained entry", entries, err)
	}
	raw, err := io.ReadAll(f)
	if err != nil || string(raw) != want {
		t.Fatalf("input = %q, %v; want complete bytes %q", raw, err, want)
	}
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
		if !errors.Is(err, callbackErr) || calls != 1 {
			t.Fatalf("nil manager returned %v with %d calls; want callback error and one call", err, calls)
		}
	})
	t.Run("reservation_releases_on_error", func(t *testing.T) {
		m := &Manager{dir: t.TempDir()}
		f, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		calls := 0
		if err := m.WithoutInstall(func() error {
			calls++
			if err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
				t.Fatalf("shared lock during callback: %v", err)
			}
			if err := unix.Flock(int(f.Fd()), unix.LOCK_UN); err != nil {
				t.Fatalf("release independent shared lock: %v", err)
			}
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
				t.Errorf("exclusive lock during callback = %v, want contention", err)
			}
			return callbackErr
		}); !errors.Is(err, callbackErr) || calls != 1 {
			t.Fatalf("maintenance returned %v with %d calls; want callback error and one call", err, calls)
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatalf("exclusive lock after callback: %v", err)
		}
		if err := m.WithoutInstall(func() error {
			t.Error("maintenance ran while the exclusive lock was held")
			return nil
		}); !errors.Is(err, ErrBusy) {
			t.Fatalf("maintenance with an exclusive lock returned %v, want ErrBusy", err)
		}
	})
	t.Run("pending_transaction_marker", func(t *testing.T) {
		dir := t.TempDir()
		m := &Manager{dir: dir, metadata: filepath.Join(dir, "release")}
		writeTreeFile(t, filepath.Join(dir, "package-install-in-progress"), "", 0600)
		if err := m.WithoutInstall(func() error {
			t.Error("maintenance ran despite the synthetic transaction marker")
			return nil
		}); !errors.Is(err, ErrBusy) {
			t.Fatalf("maintenance with a transaction marker returned %v, want ErrBusy", err)
		}
		f, err := os.OpenFile(filepath.Join(dir, "job.lock"), os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("open existing job.lock after marker rejection: %v", err)
		}
		lockErr := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err := f.Close(); err != nil {
			t.Errorf("close independent lock probe: %v", err)
		}
		if lockErr != nil {
			t.Fatalf("exclusive lock after marker rejection: %v", lockErr)
		}
	})
	t.Run("missing_state_directory", func(t *testing.T) {
		m := &Manager{dir: filepath.Join(t.TempDir(), "missing-state")}
		if err := m.WithoutInstall(func() error {
			t.Error("maintenance ran without acquiring a reservation")
			return nil
		}); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("maintenance without a state directory returned %v, want missing directory", err)
		}
	})
}
