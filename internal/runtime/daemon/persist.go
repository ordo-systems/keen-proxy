package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"golang.org/x/sys/unix"
)

func (d *Daemon) persistConfig(cfg *model.Config, recovery bool) error {
	path := d.opt.ConfigPath
	if recovery {
		if _, err := os.Lstat(path); err != nil {
			return fmt.Errorf("previous configuration could not be read: %w", err)
		}
	}
	legacy, err := configstore.Legacy(path)
	if err != nil {
		return err
	}
	if legacy {
		unlock, err := d.lockConfigUpgrade()
		if err != nil {
			return err
		}
		defer unlock()
	}
	err = d.saveConfig(path, cfg)
	d.recordConfigDurability(err)
	if recovery && errors.Is(err, configstore.ErrDurabilityUncertain) {
		// The visible root may now be cfg while a blocked startup restores its
		// previous retained configuration. Saved retry must not activate that
		// stale snapshot; an explicit Apply re-establishes the saved root.
		d.recoveryConfigStale = true
	}
	return err
}

// Keep uncertainty until a save or confirmation establishes a durable root.
func (d *Daemon) recordConfigDurability(err error) {
	if err == nil || errors.Is(err, configstore.ErrDurabilityUncertain) {
		d.migrationPending = false // A managed root is now visible.
		d.saveDurabilityUncertain = err != nil
	}
}

// Seeing a managed root on restart does not prove its rename reached disk.
// Check it before publishing the startup configuration or its status.
func (d *Daemon) confirmConfigStorageLocked() error {
	managed, err := d.confirmManagedConfig(d.opt.ConfigPath)
	d.migrationPending = err == nil && !managed
	d.saveDurabilityUncertain = err != nil
	return err
}

// Keep the mkdir path occupied until migration completes, including for old
// bootstraps that can roll back the binary but cannot restore a v2 config.
func (d *Daemon) lockConfigUpgrade() (func(), error) {
	path := filepath.Clean(d.opt.ConfigPath)
	prefix := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	if path != filepath.Join(prefix, "etc", "keenproxy", "config.yaml") {
		return func() {}, nil
	}
	dir := filepath.Join(prefix, "var", "lock")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("prepare configuration upgrade lock: %w", err)
	}
	const marker = ".keenproxy-install-v1" // Same gate as tools/bootstrap.sh.
	gate := filepath.Join(dir, marker)
	if err := os.Mkdir(gate, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("prepare configuration upgrade lock: %w", err)
	}
	fd, err := unix.Open(gate, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open configuration upgrade lock: %w", err)
	}
	lock := filepath.Join(dir, "keenproxy-install.lock")
	err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		err = os.ErrExist
	}
	if err == nil {
		// Recover only our own marker. A retry of the installer, not the
		// daemon, must resolve a release interrupted before possible rollback.
		if target, _ := os.Readlink(lock); target != marker {
			err = os.Symlink(marker, lock)
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("configuration migration pending: could not acquire installer lock: %w", err)
	}
	return func() {
		if err := os.Remove(lock); err != nil {
			d.log.Warn("could not release configuration upgrade lock", "err", err)
		}
		unix.Close(fd)
	}, nil
}

// runConfigMigration retries storage confirmation even during a management-only
// startup; only the conversion of a legacy root needs to wait for interception.
func (d *Daemon) runConfigMigration(ctx context.Context, activated <-chan struct{}) {
	var lastReason string
	for {
		d.mu.Lock()
		if !d.configMigrationRunnableLocked(ctx) {
			d.mu.Unlock()
			return
		}
		if !d.saveDurabilityUncertain && activated != nil {
			d.mu.Unlock()
			select {
			case <-activated:
				activated = nil
				continue
			case <-ctx.Done():
				return
			}
		}
		message, retryAfter := d.tryConfigMigrationLocked()
		d.mu.Unlock()
		if retryAfter == 0 {
			d.log.Info(message)
			lastReason = ""
			continue
		}
		if !d.waitForConfigMigrationRetry(ctx, retryAfter, message, lastReason) {
			return
		}
		lastReason = message
	}
}

// Check for shutdown and outstanding storage work while holding d.mu.
func (d *Daemon) configMigrationRunnableLocked(ctx context.Context) bool {
	return !d.closed && ctx.Err() == nil && (d.migrationPending || d.saveDurabilityUncertain)
}

// Return safe text for the journal and a nonzero delay only when retrying.
// The system journal renders slog attributes as plain text, so never return
// raw parser or filesystem errors.
func (d *Daemon) tryConfigMigrationLocked() (message string, retryAfter time.Duration) {
	const retry = 30 * time.Second
	const unconfirmed = "could not confirm the configuration write on disk"
	if d.saveDurabilityUncertain {
		if err := d.confirmConfigStorageLocked(); err != nil {
			return unconfirmed, retry
		}
		return "configuration storage check complete", 0
	}
	unlock, err := d.lockConfigUpgrade()
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "keenproxy-install.lock is already held", time.Second
		}
		return "could not acquire keenproxy-install.lock", retry
	}
	err = configstore.Migrate(d.opt.ConfigPath)
	unlock()
	d.recordConfigDurability(err)
	switch {
	case err == nil:
		d.retryPersistLocked()
		return "configuration storage migration complete", 0
	case d.saveDurabilityUncertain:
		return unconfirmed, retry
	default:
		return "could not validate or write the saved configuration", retry
	}
}

// Delays and warning emission run without the daemon mutex.
func (d *Daemon) waitForConfigMigrationRetry(ctx context.Context, delay time.Duration, reason, lastReason string) bool {
	if reason != lastReason {
		d.log.Warn("configuration storage pending", "reason", reason)
	}
	timer := time.NewTimer(delay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return false
	case <-timer.C:
		return true
	}
}

// writeFile atomically replaces a direct child in the configured rule-set
// directory. Identical regular files are left untouched for sing-box watchers.
func writeFile(dir, name string, data []byte, perm os.FileMode) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("rule-set name is not a child filename: %w", os.ErrInvalid)
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open rule-set directory", Path: dir, Err: err}
	}
	defer unix.Close(dirFD)
	if sameFileContentsAt(dirFD, name, data) {
		return nil
	}

	tmp := ".rule-set-" + rand.Text()
	fd, err := unix.Openat(dirFD, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
	if err == nil {
		f := os.NewFile(uintptr(fd), tmp)
		_, err = f.Write(data)
		err = errors.Join(err, f.Close())
		if err == nil {
			err = unix.Renameat(dirFD, tmp, dirFD, name)
		}
		if err != nil {
			unix.Unlinkat(dirFD, tmp, 0)
		}
	}
	if err != nil {
		return &os.PathError{Op: "publish rule set", Path: filepath.Join(dir, name), Err: err}
	}
	return nil
}

// sameFileContentsAt compares regular files without following links, blocking
// on special files, or copying the potentially large rule set into memory.
func sameFileContentsAt(dirFD int, name string, data []byte) bool {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(data)) {
		return false
	}
	var buf [4096]byte
	for len(data) > 0 {
		n, err := f.Read(buf[:min(len(data), len(buf))])
		if err != nil || n == 0 || !bytes.Equal(buf[:n], data[:n]) {
			return false
		}
		data = data[n:]
	}
	return true
}
