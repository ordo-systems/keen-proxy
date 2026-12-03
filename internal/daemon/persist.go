package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/model"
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
	err = configstore.Save(path, cfg)
	d.recordConfigDurability(err)
	if err == nil {
		d.migrationPending = false
	}
	return err
}

// Keep uncertainty until a save or migration confirms a durable root.
func (d *Daemon) recordConfigDurability(err error) {
	if err == nil || errors.Is(err, configstore.ErrDurabilityUncertain) {
		d.saveDurabilityUncertain = err != nil
	}
}

// lockConfigUpgrade shares the directory lock used by the 0.x bootstrap.
// That bootstrap can roll back the binary, but cannot restore a v2 config.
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
	lock := filepath.Join(dir, "keenproxy-install.lock")
	if err := os.Mkdir(lock, 0o700); err != nil {
		return nil, fmt.Errorf("configuration migration pending: could not acquire installer lock: %w", err)
	}
	return func() {
		if err := os.Remove(lock); err != nil {
			d.log.Warn("could not release configuration upgrade lock", "err", err)
		}
	}, nil
}

// runConfigMigration reports a legacy root immediately, but never changes it
// before routing is active or while an old installer could still roll back.
func (d *Daemon) runConfigMigration(ctx context.Context, activated <-chan struct{}) {
	legacy, err := configstore.Legacy(d.opt.ConfigPath)
	if !legacy && err == nil {
		return
	}
	d.mu.Lock()
	d.migrationPending = true
	d.mu.Unlock()
	if activated != nil {
		select {
		case <-activated:
		case <-ctx.Done():
			return
		}
	}
	var lastReason string
	for {
		d.mu.Lock()
		if d.closed || ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		unlock, err := d.lockConfigUpgrade()
		reason := "could not validate or write the saved configuration"
		lockHeld := errors.Is(err, os.ErrExist)
		if err == nil {
			err = configstore.Migrate(d.opt.ConfigPath)
			d.recordConfigDurability(err)
			unlock()
			if errors.Is(err, configstore.ErrDurabilityUncertain) {
				reason = "could not confirm the configuration write on disk"
			}
		} else if lockHeld {
			reason = "keenproxy-install.lock is already held"
		} else {
			reason = "could not acquire keenproxy-install.lock"
		}
		if err == nil {
			d.migrationPending = false
			d.retryPersistLocked()
		}
		d.mu.Unlock()
		if err == nil {
			d.log.Info("configuration storage migration complete")
			return
		}
		// The system journal also renders slog attributes as plain text.
		// Keep parser and filesystem error text out of this background log.
		if reason != lastReason {
			d.log.Warn("configuration storage migration pending", "reason", reason)
			lastReason = reason
		}
		delay := 30 * time.Second
		if lockHeld {
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// writeFile atomically replaces a file through a temporary file and rename.
// Identical contents are left untouched to avoid unnecessary watcher reloads.
func writeFile(path string, data []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
