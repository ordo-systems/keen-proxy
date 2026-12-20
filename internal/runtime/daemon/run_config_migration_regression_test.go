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
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertMigrationFile(t *testing.T, path, want string) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Fatalf("%s changed unexpectedly: %q, err=%v; want %q", filepath.Base(path), got, err, want)
	}
}

func assertMigrationSaved(t *testing.T, d *Daemon, current, previous string) {
	t.Helper()
	path := d.opt.ConfigPath
	if legacy, err := configstore.Legacy(path); legacy || err != nil {
		t.Fatalf("configuration not converted: legacy=%t err=%v", legacy, err)
	}
	got, err := configstore.Load(path)
	if err != nil || got.LAN.Interface != current {
		t.Fatalf("saved configuration: %v, err=%v; want interface %q", got, err, current)
	}
	rollback, err := configstore.Previous(path)
	if err != nil || rollback.LAN.Interface != previous {
		t.Fatalf("saved rollback: %v, err=%v; want interface %q", rollback, err, previous)
	}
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
			t.Fatal("configuration worker stopped with work pending")
		}
	default:
		if wantStopped {
			t.Fatal("configuration worker did not stop")
		}
	}
	if !d.mu.TryLock() {
		t.Fatal("migration retained the daemon mutex across a wait or exit")
	}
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
					if action == "confirm legacy" && !strings.Contains(log.String(), migrationChecked) {
						t.Errorf("confirmation should run before activation: %s", log)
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
					if d.apply.migrationPending || !strings.Contains(log.String(), migrationDone) {
						t.Errorf("migration did not report completion: pending=%v log=%q", d.apply.migrationPending, log)
					}
				} else {
					assertMigrationFile(t, path, migrationRoot)
					assertMigrationFile(t, path+".previous", migrationPrevious)
					if log.String() != "" {
						t.Errorf("inactive migration reported work: %s", log)
					}
				}
				if _, err := os.Lstat(lock); !os.IsNotExist(err) {
					t.Errorf("installer lock left behind: %v", err)
				}
			})
		})
	}
}

func TestRunConfigMigrationRetriesAndPersists(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		cfg, err := configstore.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		cfg.LAN.Interface = "lan-applied"
		d.cfg, d.apply.unsaved = cfg, cfg
		if err := os.MkdirAll(lock, 0o700); err != nil {
			t.Fatal(err)
		}
		// The installer lock must be gone before the deferred save begins.
		saved := d.saveConfig
		d.saveConfig = func(path string, cfg *model.Config) error {
			if _, err := os.Lstat(lock); !os.IsNotExist(err) {
				t.Errorf("deferred save ran with the installer lock present: %v", err)
			}
			return saved(path, cfg)
		}
		_, done := startMigrationTestWorker(t, d, nil)
		const held = "keenproxy-install.lock is already held"
		time.Sleep(time.Second)
		assertMigrationWorker(t, d, done, false)
		if got := strings.Count(log.String(), held); got != 1 {
			t.Errorf("repeated contention should warn once, got %d: %s", got, log)
		}
		assertMigrationFile(t, path, migrationRoot)
		d.mu.Lock()
		pending := d.apply.migrationPending && d.apply.unsaved != nil
		d.mu.Unlock()
		if !pending {
			t.Error("held installer lock cleared pending work")
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		assertMigrationFile(t, path, migrationRoot)
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, true)
		assertMigrationSaved(t, d, "lan-applied", "lan-current")
		if d.apply.migrationPending || d.apply.unsaved != nil || d.apply.saveDurabilityUncertain {
			t.Error("successful deferred save left pending storage work")
		}
	})
}

func TestRunConfigMigrationReportsAndRetriesStorageErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, lock, log := migrationTestDaemon(t)
		path := d.opt.ConfigPath
		// Block lock directory creation with a regular file. This is not
		// installer contention and must take the slower retry.
		if err := os.MkdirAll(filepath.Dir(filepath.Dir(lock)), 0o700); err != nil {
			t.Fatal(err)
		}
		writeMigrationTestFile(t, filepath.Dir(lock), "")
		cancel, done := startMigrationTestWorker(t, d, nil)
		const lockError = "could not acquire keenproxy-install.lock"
		const writeError = "could not validate or write the saved configuration"
		if !strings.Contains(log.String(), lockError) || strings.Contains(log.String(), "not a directory") {
			t.Errorf("expected safe lock warning: %s", log)
		}
		assertMigrationFile(t, path, migrationRoot)
		if err := os.Remove(filepath.Dir(lock)); err != nil {
			t.Fatal(err)
		}
		const invalid = "[private-fixture"
		writeMigrationTestFile(t, path, invalid)
		time.Sleep(30*time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		if strings.Contains(log.String(), writeError) {
			t.Errorf("storage retry ran before its 30-second delay: %s", log)
		}
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		if !strings.Contains(log.String(), writeError) || strings.Contains(log.String(), "private-fixture") {
			t.Errorf("expected safe write warning: %s", log)
		}
		assertMigrationFile(t, path, invalid)
		assertMigrationFile(t, path+".previous", migrationPrevious)
		if _, err := os.Lstat(lock); !os.IsNotExist(err) {
			t.Errorf("failed conversion left installer lock behind: %v", err)
		}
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
	if err := os.MkdirAll(lock, 0o700); err != nil {
		t.Fatal(err)
	}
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
			t.Error("configuration migration worker did not stop during cleanup")
		}
	})
	go func() { defer close(done); d.runConfigMigration(ctx, nil) }()
	select {
	case <-warning:
	case <-done:
		t.Fatal("worker stopped instead of retrying the held installer lock")
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not report installer contention")
	}
	if !d.mu.TryLock() {
		t.Fatal("daemon mutex was not released before warning about the retry")
	}
	defer d.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("canceling the storage retry waited for the daemon mutex")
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
		if err := configstore.Migrate(path); err != nil {
			t.Fatal(err)
		}
		managed, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(lock, 0o700); err != nil {
			t.Fatal(err)
		}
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
		if !uncertain || attempts.Load() != 1 ||
			!strings.Contains(log.String(), "could not confirm the configuration write on disk") ||
			strings.Contains(log.String(), "private-fixture") {
			t.Errorf("failed confirmation did not retain a safe warning: attempts=%d log=%q", attempts.Load(), log)
		}
		time.Sleep(30*time.Second - time.Nanosecond)
		assertMigrationWorker(t, d, done, false)
		if attempts.Load() != 1 {
			t.Errorf("confirmation retried early: attempts=%d", attempts.Load())
		}
		time.Sleep(time.Nanosecond)
		assertMigrationWorker(t, d, done, true)
		if d.apply.saveDurabilityUncertain || d.apply.migrationPending || attempts.Load() != 2 ||
			!strings.Contains(log.String(), migrationChecked) {
			t.Errorf("durability was not confirmed: attempts=%d log=%q", attempts.Load(), log)
		}
		assertMigrationFile(t, path, string(managed))
		assertMigrationSaved(t, d, "lan-current", "lan-previous")
		if info, err := os.Stat(lock); err != nil || !info.IsDir() {
			t.Errorf("confirmation disturbed the installer lock: %v", err)
		}
	})
}
