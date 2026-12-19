package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/netfilter"
	"golang.org/x/sys/unix"
)

type cancelAfterLog struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (l *cancelAfterLog) Write(p []byte) (int, error) {
	defer l.cancel()
	return l.Buffer.Write(p)
}

func TestPersistConfigRespectsInstallerLockDuringMigration(t *testing.T) {
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	original := []byte("schema_version: 1\n# installer must be able to roll back\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	if err := os.MkdirAll(lock, 0o700); err != nil {
		t.Fatal(err)
	}

	d := New(Options{ConfigPath: path})
	cfg, err := configstore.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.LAN.Interface = "lan-test"
	if err := d.persistConfig(cfg, false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("persistence did not respect the installer lock: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("persistence changed the legacy file while the lock was held: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	log := &cancelAfterLog{cancel: cancel}
	d.log = slog.New(slog.NewTextHandler(log, nil))
	d.mu.Lock()
	err = d.confirmConfigStorageLocked()
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	d.runConfigMigration(ctx, nil)
	if !bytes.Contains(log.Bytes(), []byte("keenproxy-install.lock is already held")) {
		t.Fatalf("migration warning does not identify the held lock: %s", log.String())
	}

	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := d.persistConfig(cfg, false); err != nil {
		t.Fatalf("persist after installer releases lock: %v", err)
	}
	if legacy, err := configstore.Legacy(path); err != nil || legacy {
		t.Fatalf("legacy config was not migrated: legacy=%t, error=%v", legacy, err)
	}
	if saved, err := configstore.Load(path); err != nil || saved.LAN.Interface != cfg.LAN.Interface {
		t.Fatalf("configuration was not saved after lock release: %v (%v)", saved, err)
	}
}

func TestConfigMigrationRecoversOnlyItsOwnLock(t *testing.T) {
	for _, tt := range []struct {
		name, marker  string
		blocked, held bool
	}{
		{name: "interrupted release", marker: ".keenproxy-install-v1/keenproxy-install.lock", blocked: true},
		{name: "interrupted migration", marker: ".keenproxy-install-v1"},
		{name: "live installer before marker replacement", marker: ".keenproxy-install-v1", blocked: true, held: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			prefix := t.TempDir()
			path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			original := []byte("schema_version: 1\n# retain legacy configuration until installer retry\n")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}
			lockDir := filepath.Join(prefix, "var", "lock")
			if err := os.MkdirAll(filepath.Join(lockDir, tt.marker), 0o700); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(lockDir, "keenproxy-install.lock")
			if err := os.Symlink(tt.marker, lock); err != nil {
				t.Fatal(err)
			}
			if tt.held {
				gate, err := os.Open(filepath.Join(lockDir, ".keenproxy-install-v1"))
				if err != nil {
					t.Fatal(err)
				}
				defer gate.Close()
				if err := unix.Flock(int(gate.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}

			d := New(Options{ConfigPath: path})
			cfg, err := configstore.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			err = d.persistConfig(cfg, false)
			if tt.blocked {
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("migration did not respect the installer lock: %v", err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
					t.Fatalf("migration changed legacy configuration: %v", err)
				}
			} else {
				if err != nil {
					t.Fatalf("migration did not recover its lock: %v", err)
				}
				if legacy, err := configstore.Legacy(path); err != nil || legacy {
					t.Fatalf("configuration was not migrated: legacy=%t, error=%v", legacy, err)
				}
			}
		})
	}
}

func TestManagedStartupRetriesDurabilityWithoutChangingPrevious(t *testing.T) {
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.LAN.Interface = "lan-before"
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.LAN.Interface = "lan-current"
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Confirming a managed root must not wait for an installer or interception.
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	if err := os.MkdirAll(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.opt.InitialConfig = cfg
	d.tproxyProbe = func(context.Context) netfilter.TProxyReadiness {
		return netfilter.TProxyReadiness{State: netfilter.TProxyUnavailable}
	}
	confirm := d.confirmManagedConfig
	d.confirmManagedConfig = func(string) (bool, error) {
		return true, configstore.ErrDurabilityUncertain
	}
	d.mu.Lock()
	activated, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	if err != nil || activated == nil {
		t.Fatalf("expected management-only startup: %v", err)
	}
	status := d.Status(t.Context())
	if !status.SaveDurabilityUncertain || status.SavePending || status.ConfigMigrationPending {
		t.Fatalf("startup did not distinguish unconfirmed durability: %+v", status)
	}
	if err := d.RetrySavedTProxy(t.Context()); err == nil || !strings.Contains(err.Error(), "saved configuration is not confirmed") {
		t.Fatalf("saved retry did not reject the unconfirmed root: %v", err)
	}
	d.confirmManagedConfig = confirm
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	d.runConfigMigration(ctx, activated)
	if d.Status(t.Context()).SaveDurabilityUncertain {
		t.Fatal("successful managed confirmation did not clear the warning")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("confirmation replaced the managed root: %v", err)
	}
	if previous, err := configstore.Previous(path); err != nil || previous.LAN.Interface != "lan-before" {
		t.Fatalf("confirmation changed previous: %v, %v", previous, err)
	}
}

func TestApplyCannotSupersedeUninitializedStartupSnapshot(t *testing.T) {
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.opt.InitialConfig = cfg
	draft := cfg.Clone()
	draft.LAN.Interface = "lan-test"
	if err := d.Apply(t.Context(), draft); !errors.Is(err, ErrConfigStarting) {
		t.Fatalf("pre-start Apply: %v", err)
	}
	if d.Config() != nil {
		t.Fatal("pre-start Apply published a live configuration")
	}
	if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, before) {
		t.Fatalf("pre-start Apply modified saved config: %v", err)
	}
}
