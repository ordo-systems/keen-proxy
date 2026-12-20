package daemon

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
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
		require.NoError(t, err, "acquire upgrade lock")
		require.NotNil(t, unlock, "acquire upgrade lock")
		return release
	}
	checkRejected := func(t *testing.T, d *Daemon, diagnostic string, cause error) {
		t.Helper()
		unlock, err := d.lockConfigUpgrade()
		if unlock != nil {
			t.Cleanup(unlock)
		}
		require.Nil(t, unlock, "want no release callback")
		require.Error(t, err)
		require.True(t, strings.HasPrefix(err.Error(), diagnostic+": "), "want prefix %q, got %v", diagnostic+": ", err)
		if cause != nil {
			require.ErrorIs(t, err, cause)
		}
	}

	t.Run("custom-config-never-publishes-a-lock", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		d.opt.ConfigPath = filepath.Join(filepath.Dir(d.opt.ConfigPath), "custom.yaml")
		acquire(t, d)()
		_, err := os.Lstat(filepath.Dir(lockDir))
		require.ErrorIs(t, err, os.ErrNotExist, "custom configuration touched upgrade state")
		require.Empty(t, log.String(), "custom configuration touched upgrade state")
	})
	t.Run("owner-release-and-reacquisition", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		gate, lock := filepath.Join(lockDir, marker), filepath.Join(lockDir, "keenproxy-install.lock")
		release := acquire(t, d)
		gateInfo, err := os.Stat(gate)
		require.NoError(t, err, "owner did not create its gate directory")
		require.True(t, gateInfo.IsDir(), "owner did not create its gate directory")
		// A second claimant contends while the original owner still holds the gate.
		other := &Daemon{opt: d.opt, log: d.log}
		checkRejected(t, other, "configuration migration pending: could not acquire installer lock", os.ErrExist)
		target, err := os.Readlink(lock)
		require.NoError(t, err, "owner's published lock changed after contention")
		require.Equal(t, marker, target, "owner's published lock changed after contention")
		release()
		_, err = os.Lstat(lock)
		require.ErrorIs(t, err, os.ErrNotExist, "owner did not unpublish the lock")

		// Recover an interrupted migration's own marker on the same gate.
		require.NoError(t, os.Symlink(marker, lock))
		acquire(t, other)()
		_, err = os.Lstat(lock)
		require.ErrorIs(t, err, os.ErrNotExist, "recovered lock was not unpublished")
		got, err := os.Stat(gate)
		require.NoError(t, err, "reacquisition changed the gate")
		require.True(t, os.SameFile(gateInfo, got), "reacquisition changed the gate")
		require.Empty(t, log.String(), "reacquisition warned")
	})
	t.Run("prepare-failure-precedes-open", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		require.NoError(t, os.WriteFile(filepath.Dir(lockDir), []byte("parent fixture"), 0o600))
		checkRejected(t, d, "prepare configuration upgrade lock", nil)
	})
	t.Run("open-failure-precedes-publication", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		require.NoError(t, os.MkdirAll(lockDir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(lockDir, marker), []byte("not a gate directory"), 0o600))
		checkRejected(t, d, "open configuration upgrade lock", nil)
		_, err := os.Lstat(filepath.Join(lockDir, "keenproxy-install.lock"))
		require.ErrorIs(t, err, os.ErrNotExist, "open failure still published the lock")
	})
	t.Run("foreign-lock-is-not-replaced", func(t *testing.T) {
		d, _, lockDir := fixture(t)
		require.NoError(t, os.MkdirAll(lockDir, 0o700))
		lock := filepath.Join(lockDir, "keenproxy-install.lock")
		require.NoError(t, os.Symlink("foreign-owner", lock))
		checkRejected(t, d, "configuration migration pending: could not acquire installer lock", os.ErrExist)
		got, err := os.Readlink(lock)
		require.NoError(t, err, "foreign lock was changed")
		require.Equal(t, "foreign-owner", got, "foreign lock was changed")
		// Once its owner unpublishes, the failed claimant must not hold the gate.
		require.NoError(t, os.Remove(lock))
		acquire(t, d)()
	})
	t.Run("failed-unpublish-warns-and-still-releases", func(t *testing.T) {
		d, log, lockDir := fixture(t)
		release := acquire(t, d)
		require.NoError(t, os.Remove(filepath.Join(lockDir, "keenproxy-install.lock")))
		require.Empty(t, log.String(), "acquisition warned before release")
		release()
		require.Contains(t, log.String(), "level=WARN", "missing release failure warning")
		require.Contains(t, log.String(), "could not release configuration upgrade lock", "missing release failure warning")
		acquire(t, d)()
	})
}
