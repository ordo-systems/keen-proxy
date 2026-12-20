package daemon

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	migrationSettings = "api:\n  token_file: unused-fixture-token\nfailover:\n  url: http://probe.invalid/unused\n"
	migrationRoot     = "schema_version: 1\nlan:\n  interface: lan-current\n# original\n" + migrationSettings
	migrationPrevious = "schema_version: 1\nlan:\n  interface: lan-previous\n# rollback\n" + migrationSettings
	migrationChecked  = `level=INFO msg="configuration storage check complete"`
	migrationDone     = `level=INFO msg="configuration storage migration complete"`
)

type migrationTestLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *migrationTestLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *migrationTestLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func migrationTestDaemon(t *testing.T) (*Daemon, string, *migrationTestLog) {
	t.Helper()
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	writeMigrationTestFile(t, path, migrationRoot)
	writeMigrationTestFile(t, path+".previous", migrationPrevious)
	log := new(migrationTestLog)
	d := &Daemon{
		opt:      Options{ConfigPath: path},
		log:      slog.New(slog.NewTextHandler(log, nil)),
		journals: journal.NewSet(""),
		apply:    applyRuntime{migrationPending: true},
		daemonHooks: daemonHooks{
			confirmManagedConfig: configstore.ConfirmManaged,
			saveConfig:           configstore.Save,
		},
	}
	return d, lock, log
}

func writeMigrationTestFile(t *testing.T, path, text string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
}

func assertMigrationFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	require.NoError(t, err, "%s read failed", filepath.Base(path))
	require.Equal(t, want, string(got), "%s changed unexpectedly", filepath.Base(path))
}

func assertMigrationSaved(t *testing.T, d *Daemon, current, previous string) {
	t.Helper()
	path := d.opt.ConfigPath
	legacy, err := configstore.Legacy(path)
	require.NoError(t, err, "configuration not converted")
	require.False(t, legacy, "configuration not converted")
	got, err := configstore.Load(path)
	require.NoError(t, err, "saved configuration")
	require.Equal(t, current, got.LAN.Interface)
	rollback, err := configstore.Previous(path)
	require.NoError(t, err, "saved rollback")
	require.Equal(t, previous, rollback.LAN.Interface)
	assertMigrationFile(t, path+".previous", migrationPrevious)
}

// Only fixture workers are started. Wait observes each quiescent checkpoint
// without real sleeps, network activity, daemon startup or host probing.
func startMigrationTestWorker(t *testing.T, d *Daemon, activated <-chan struct{}) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	t.Cleanup(cancel)
	go func() {
		defer close(done)
		d.runConfigMigration(ctx, activated)
	}()
	synctest.Wait()
	return cancel, done
}

func assertMigrationWorker(t *testing.T, d *Daemon, done <-chan struct{}, wantStopped bool) {
	t.Helper()
	synctest.Wait()
	select {
	case <-done:
		if !wantStopped {
			require.FailNow(t, "configuration worker stopped with work pending")
		}
	default:
		if wantStopped {
			require.FailNow(t, "configuration worker did not stop")
		}
	}
	require.True(t, d.mu.TryLock(), "migration retained the daemon mutex across a wait or exit")
	d.mu.Unlock()
}

func TestRunConfigMigrationActivation(t *testing.T) {
	for _, action := range []string{"activate", "confirm legacy", "cancel", "closed", "no work", "already canceled"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, lock, log := migrationTestDaemon(t)
				path := d.opt.ConfigPath
				activated := make(chan struct{})
				switch action {
				case "closed", "no work", "already canceled":
					d.closed = action == "closed"
					d.apply.migrationPending = action != "no work"
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					if action == "already canceled" {
						cancel()
						activated = nil
					} else {
						close(activated)
					}
					done := make(chan struct{})
					go func() { defer close(done); d.runConfigMigration(ctx, activated) }()
					assertMigrationWorker(t, d, done, true)
				default:
					if action == "confirm legacy" {
						d.apply.migrationPending, d.apply.saveDurabilityUncertain = false, true
					}
					cancel, done := startMigrationTestWorker(t, d, activated)
					assertMigrationWorker(t, d, done, false)
					assertMigrationFile(t, path, migrationRoot)
					if action == "confirm legacy" {
						assert.Contains(t, log.String(), migrationChecked, "confirmation should run before activation")
					}
					if action != "cancel" {
						close(activated)
					} else {
						cancel()
					}
					assertMigrationWorker(t, d, done, true)
				}
				if action == "activate" || action == "confirm legacy" {
					assertMigrationSaved(t, d, "lan-current", "lan-previous")
					assert.False(t, d.apply.migrationPending, "migration did not clear pending flag")
					assert.Contains(t, log.String(), migrationDone, "migration did not report completion")
				} else {
					assertMigrationFile(t, path, migrationRoot)
					assertMigrationFile(t, path+".previous", migrationPrevious)
					assert.Empty(t, log.String(), "inactive migration reported work")
				}
				_, err := os.Lstat(lock)
				assert.True(t, os.IsNotExist(err), "installer lock left behind: %v", err)
			})
		})
	}
}

func TestRunConfigMigrationRetriesAndPersists(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		cfg, err := configstore.Load(path)
		require.NoError(t, err)
		cfg.LAN.Interface = "lan-applied"
		d.cfg, d.apply.unsaved = cfg, cfg
		require.NoError(t, os.MkdirAll(lock, 0o700))
		// The installer lock must be gone before the deferred save begins.
		saved := d.saveConfig
		d.saveConfig = func(path string, cfg *model.Config) error {
			_, err := os.Lstat(lock)
			assert.True(t, os.IsNotExist(err), "deferred save ran with the installer lock present: %v", err)
			return saved(path, cfg)
		}
		_, done := startMigrationTestWorker(t, d, nil)
		const held = "keenproxy-install.lock is already held"
		time.Sleep(time.Second)
		assertMigrationWorker(t, d, done, false)
		assert.Equal(t, 1, strings.Count(log.String(), held), "repeated contention should warn once: %s", log)
		assertMigrationFile(t, path, migrationRoot)
		d.mu.Lock()
		pending := d.apply.migrationPending && d.apply.unsaved != nil
		d.mu.Unlock()
		assert.True(t, pending, "held installer lock cleared pending work")
		require.NoError(t, os.Remove(lock))
		time.Sleep(time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assertMigrationFile(t, path, migrationRoot)
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, true)
		assertMigrationSaved(t, d, "lan-applied", "lan-current")
		assert.False(t, d.apply.migrationPending, "successful deferred save left pending storage work")
		assert.Nil(t, d.apply.unsaved)
		assert.False(t, d.apply.saveDurabilityUncertain)
	})
}

func TestRunConfigMigrationReportsAndRetriesStorageErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		// Block lock directory creation with a regular file. This is not
		// installer contention and must take the slower retry.
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Dir(lock)), 0o700))
		writeMigrationTestFile(t, filepath.Dir(lock), "")
		cancel, done := startMigrationTestWorker(t, d, nil)
		const lockError = "could not acquire keenproxy-install.lock"
		const writeError = "could not validate or write the saved configuration"
		assert.Contains(t, log.String(), lockError, "expected safe lock warning")
		assert.NotContains(t, log.String(), "not a directory", "expected safe lock warning")
		assertMigrationFile(t, path, migrationRoot)
		require.NoError(t, os.Remove(filepath.Dir(lock)))
		const invalid = "[private-fixture"
		writeMigrationTestFile(t, path, invalid)
		time.Sleep(30*time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assert.NotContains(t, log.String(), writeError, "storage retry ran before its 30-second delay")
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assert.Contains(t, log.String(), writeError, "expected safe write warning")
		assert.NotContains(t, log.String(), "private-fixture", "expected safe write warning")
		assertMigrationFile(t, path, invalid)
		assertMigrationFile(t, path+".previous", migrationPrevious)
		_, err := os.Lstat(lock)
		assert.True(t, os.IsNotExist(err), "failed conversion left installer lock behind: %v", err)
		writeMigrationTestFile(t, path, migrationRoot)
		cancel()
		assertMigrationWorker(t, d, done, true)
		assertMigrationFile(t, path, migrationRoot)
	})
}

// This wait uses a real bound: a goroutine blocked on d.mu cannot advance
// synctest time, and reentering that mutex during cancellation is the bug.
func TestRunConfigMigrationCancelsRetryWithDaemonBusy(t *testing.T) {
	d, lock, _ := migrationTestDaemon(t)
	require.NoError(t, os.MkdirAll(lock, 0o700))
	warning := make(migrationTestWarning, 1)
	d.log = slog.New(slog.NewTextHandler(warning, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	// Join after deferred unlock and before the fixture's TempDir cleanup.
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			assert.Fail(t, "configuration migration worker did not stop during cleanup")
		}
	})
	go func() { defer close(done); d.runConfigMigration(ctx, nil) }()
	select {
	case <-warning:
	case <-done:
		require.FailNow(t, "worker stopped instead of retrying the held installer lock")
	case <-time.After(2 * time.Second):
		require.FailNow(t, "worker did not report installer contention")
	}
	require.True(t, d.mu.TryLock(), "daemon mutex was not released before warning about the retry")
	defer d.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		require.FailNow(t, "canceling the storage retry waited for the daemon mutex")
	}
	assertMigrationFile(t, d.opt.ConfigPath, migrationRoot)
}

type migrationTestWarning chan struct{}

func (w migrationTestWarning) Write(p []byte) (int, error) {
	select {
	case w <- struct{}{}:
	default:
	}
	return len(p), nil
}

func TestRunConfigMigrationConfirmsManagedWithoutActivation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		require.NoError(t, configstore.Migrate(path))
		managed, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(lock, 0o700))
		d.apply.migrationPending, d.apply.saveDurabilityUncertain = false, true
		var attempts atomic.Int32
		d.confirmManagedConfig = func(path string) (bool, error) {
			if attempts.Add(1) == 1 {
				return true, fmt.Errorf("private-fixture: %w", configstore.ErrDurabilityUncertain)
			}
			return configstore.ConfirmManaged(path)
		}
		_, done := startMigrationTestWorker(t, d, make(chan struct{}))
		d.mu.Lock()
		uncertain := d.apply.saveDurabilityUncertain
		d.mu.Unlock()
		assert.True(t, uncertain, "failed confirmation did not retain uncertain state")
		assert.Equal(t, int32(1), attempts.Load())
		assert.Contains(t, log.String(), "could not confirm the configuration write on disk")
		assert.NotContains(t, log.String(), "private-fixture")
		time.Sleep(30*time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assert.Equal(t, int32(1), attempts.Load(), "confirmation retried early")
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, true)
		assert.False(t, d.apply.saveDurabilityUncertain, "durability was not confirmed")
		assert.False(t, d.apply.migrationPending)
		assert.Equal(t, int32(2), attempts.Load())
		assert.Contains(t, log.String(), migrationChecked)
		assertMigrationFile(t, path, string(managed))
		assertMigrationSaved(t, d, "lan-current", "lan-previous")
		info, err := os.Stat(lock)
		if assert.NoError(t, err, "confirmation disturbed the installer lock") {
			assert.True(t, info.IsDir(), "confirmation disturbed the installer lock")
		}
	})
}
