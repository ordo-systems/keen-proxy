//go:build linux

package update

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func (m *Manager) lock(mode int) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(m.dir, "job.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return f, nil
}

// WithoutInstall excludes detached workers and external package transactions.
// A nil manager represents an installation without managed updates.
func (m *Manager) WithoutInstall(action func() error) error {
	if m == nil {
		return action()
	}
	lock, err := m.lock(unix.LOCK_SH)
	if err != nil {
		return err
	}
	defer lock.Close()
	if m.packageTransactionPending() {
		return ErrBusy
	}
	return action()
}

func (m *Manager) job() *Job {
	// If we can take the lock, no installer can change the state while we read it.
	f, lockErr := m.lock(unix.LOCK_SH)
	if f != nil {
		defer f.Close()
	}
	b, err := os.ReadFile(filepath.Join(m.dir, "job"))
	if err != nil {
		return nil
	}
	state, target, ok := strings.Cut(strings.TrimSpace(string(b)), " ")
	if !ok || !stable.MatchString(target) {
		return nil
	}
	switch state {
	case "running":
		if !errors.Is(lockErr, ErrBusy) {
			state = "failed"
		}
	case "success", "failed":
	default:
		return nil
	}
	return &Job{State: state, Target: target}
}
