package daemon

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConfigUpgradeLockLifecycleRegression(t *testing.T) {
	const marker = ".keenproxy-install-v1"
	fixture := func(t *testing.T) (*Daemon, *bytes.Buffer, string) {
		t.Helper()
		prefix := t.TempDir()
		log := new(bytes.Buffer)
		return &Daemon{
			opt: Options{ConfigPath: filepath.Join(prefix, "etc", "keenproxy", "config.yaml")},
			log: slog.New(slog.NewTextHandler(log, nil)),
		}, log, filepath.Join(prefix, "var", "lock")
	}
	acquire := func(t *testing.T, d *Daemon) func() {
		t.Helper()
		unlock, err := d.lockConfigUpgrade()
		var release func()
		if unlock != nil {
			release = sync.OnceFunc(unlock)
			t.Cleanup(release)
		}
		if err != nil || unlock == nil {
			t.Fatalf("acquire upgrade lock: unlock present=%t, err=%v", unlock != nil, err)
		}
		return release
	}
	checkRejected := func(t *testing.T, d *Daemon, diagnostic string, cause error) {
		t.Helper()
		unlock, err := d.lockConfigUpgrade()
		if unlock != nil {
			t.Cleanup(unlock)
		}
		if unlock != nil || err == nil || !strings.HasPrefix(err.Error(), diagnostic+": ") ||
			(cause != nil && !errors.Is(err, cause)) {
			t.Fatalf("want %q wrapping %v and no release callback; got unlock present=%t, err=%v",
				diagnostic, cause, unlock != nil, err)
		}
	}

	t.Run("custom-config-never-publishes-a-lock", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		d.opt.ConfigPath = filepath.Join(filepath.Dir(d.opt.ConfigPath), "custom.yaml")
		acquire(t, d)()
		if _, err := os.Lstat(filepath.Dir(lockDir)); !errors.Is(err, os.ErrNotExist) || log.Len() != 0 {
			t.Fatalf("custom configuration touched upgrade state: lstat err=%v, log=%q", err, log)
		}
	})
	t.Run("owner-release-and-reacquisition", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		gate, lock := filepath.Join(lockDir, marker), filepath.Join(lockDir, "keenproxy-install.lock")
		release := acquire(t, d)
		gateInfo, err := os.Stat(gate)
		if err != nil || !gateInfo.IsDir() {
			t.Fatalf("owner did not create its gate directory: %v", err)
		}
		// A second claimant contends while the original owner still holds the gate.
		other := &Daemon{opt: d.opt, log: d.log}
		checkRejected(t, other, "configuration migration pending: could not acquire installer lock", os.ErrExist)
		if target, err := os.Readlink(lock); err != nil || target != marker {
			t.Fatalf("owner's published lock changed after contention: target=%q, err=%v", target, err)
		}
		release()
		if _, err := os.Lstat(lock); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("owner did not unpublish the lock: %v", err)
		}

		// Recover an interrupted migration's own marker on the same gate.
		if err := os.Symlink(marker, lock); err != nil {
			t.Fatal(err)
		}
		acquire(t, other)()
		if _, err := os.Lstat(lock); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("recovered lock was not unpublished: %v", err)
		}
		if got, err := os.Stat(gate); err != nil || !os.SameFile(gateInfo, got) || log.Len() != 0 {
			t.Fatalf("reacquisition changed the gate or warned: stat err=%v, log=%q", err, log)
		}
	})
	t.Run("prepare-failure-precedes-open", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		if err := os.WriteFile(filepath.Dir(lockDir), []byte("parent fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
		checkRejected(t, d, "prepare configuration upgrade lock", nil)
	})
	t.Run("open-failure-precedes-publication", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		if err := os.MkdirAll(lockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lockDir, marker), []byte("not a gate directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		checkRejected(t, d, "open configuration upgrade lock", nil)
		if _, err := os.Lstat(filepath.Join(lockDir, "keenproxy-install.lock")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("open failure still published the lock: %v", err)
		}
	})
	t.Run("foreign-lock-is-not-replaced", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		if err := os.MkdirAll(lockDir, 0o700); err != nil {
			t.Fatal(err)
		}
		lock := filepath.Join(lockDir, "keenproxy-install.lock")
		if err := os.Symlink("foreign-owner", lock); err != nil {
			t.Fatal(err)
		}
		checkRejected(t, d, "configuration migration pending: could not acquire installer lock", os.ErrExist)
		if got, err := os.Readlink(lock); err != nil || got != "foreign-owner" {
			t.Fatalf("foreign lock was changed: target=%q, err=%v", got, err)
		}
		// Once its owner unpublishes, the failed claimant must not hold the gate.
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		acquire(t, d)()
	})
	t.Run("failed-unpublish-warns-and-still-releases", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		release := acquire(t, d)
		if err := os.Remove(filepath.Join(lockDir, "keenproxy-install.lock")); err != nil {
			t.Fatal(err)
		}
		if log.Len() != 0 {
			t.Fatalf("acquisition warned before release: %q", log)
		}
		release()
		if !strings.Contains(log.String(), "level=WARN") ||
			!strings.Contains(log.String(), "could not release configuration upgrade lock") {
			t.Fatalf("missing release failure warning: %q", log)
		}
		acquire(t, d)()
	})
}
