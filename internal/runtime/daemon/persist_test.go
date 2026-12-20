package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/kmods"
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
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	original := []byte("schema_version: 1\n# installer must be able to roll back\n")
	require.NoError(t, os.WriteFile(path, original, 0o600))
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	require.NoError(t, os.MkdirAll(lock, 0o700))

	d := New(Options{ConfigPath: path})
	cfg, err := configstore.Load(path)
	require.NoError(t, err)
	cfg.LAN.Interface = "lan-test"
	require.ErrorIs(t, d.persistConfig(cfg, false), os.ErrExist, "persistence did not respect the installer lock")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, got, "persistence changed the legacy file while the lock was held")

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	log := &cancelAfterLog{cancel: cancel}
	d.log = slog.New(slog.NewTextHandler(log, nil))
	d.mu.Lock()
	err = d.confirmConfigStorageLocked()
	d.mu.Unlock()
	require.NoError(t, err)
	d.runConfigMigration(ctx, nil)
	require.Contains(t, log.String(), "keenproxy-install.lock is already held", "migration warning does not identify the held lock")

	require.NoError(t, os.Remove(lock))
	require.NoError(t, d.persistConfig(cfg, false), "persist after installer releases lock")
	legacy, err := configstore.Legacy(path)
	require.NoError(t, err)
	require.False(t, legacy, "legacy config was not migrated")
	saved, err := configstore.Load(path)
	require.NoError(t, err)
	require.Equal(t, cfg.LAN.Interface, saved.LAN.Interface, "configuration was not saved after lock release")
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
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			original := []byte("schema_version: 1\n# retain legacy configuration until installer retry\n")
			require.NoError(t, os.WriteFile(path, original, 0o600))
			lockDir := filepath.Join(prefix, "var", "lock")
			require.NoError(t, os.MkdirAll(filepath.Join(lockDir, tt.marker), 0o700))
			lock := filepath.Join(lockDir, "keenproxy-install.lock")
			require.NoError(t, os.Symlink(tt.marker, lock))
			if tt.held {
				gate, err := os.Open(filepath.Join(lockDir, ".keenproxy-install-v1"))
				require.NoError(t, err)
				defer gate.Close()
				require.NoError(t, unix.Flock(int(gate.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			}

			d := New(Options{ConfigPath: path})
			cfg, err := configstore.Load(path)
			require.NoError(t, err)
			err = d.persistConfig(cfg, false)
			if tt.blocked {
				require.ErrorIs(t, err, os.ErrExist, "migration did not respect the installer lock")
				got, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, original, got, "migration changed legacy configuration")
			} else {
				require.NoError(t, err, "migration did not recover its lock")
				legacy, err := configstore.Legacy(path)
				require.NoError(t, err)
				require.False(t, legacy, "configuration was not migrated")
			}
		})
	}
}

func TestManagedStartupRetriesDurabilityWithoutChangingPrevious(t *testing.T) {
	prefix := t.TempDir()
	path := filepath.Join(prefix, "etc", "keenproxy", "config.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	cfg := quietConfig(t)
	cfg.Intercept.Mode = model.InterceptTProxy
	cfg.LAN.Interface = "lan-before"
	require.NoError(t, configstore.Save(path, cfg))
	cfg.LAN.Interface = "lan-current"
	require.NoError(t, configstore.Save(path, cfg))
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	// Confirming a managed root must not wait for an installer or interception.
	lock := filepath.Join(prefix, "var", "lock", "keenproxy-install.lock")
	require.NoError(t, os.MkdirAll(lock, 0o700))
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.opt.InitialConfig = cfg
	d.tproxyProbe = func(context.Context) kmods.TProxyReadiness {
		return kmods.TProxyReadiness{State: kmods.TProxyUnavailable}
	}
	confirm := d.confirmManagedConfig
	d.confirmManagedConfig = func(string) (bool, error) {
		return true, configstore.ErrDurabilityUncertain
	}
	d.mu.Lock()
	activated, err := d.startLocked(t.Context(), d.applyLocked)
	d.mu.Unlock()
	require.NoError(t, err, "expected management-only startup")
	require.NotNil(t, activated, "expected management-only startup")
	status := d.Status(t.Context())
	require.True(t, status.SaveDurabilityUncertain, "startup did not distinguish unconfirmed durability: %+v", status)
	require.False(t, status.SavePending, "startup did not distinguish unconfirmed durability: %+v", status)
	require.False(t, status.ConfigMigrationPending, "startup did not distinguish unconfirmed durability: %+v", status)
	require.ErrorContains(t, d.RetrySavedTProxy(t.Context()), "saved configuration is not confirmed", "saved retry did not reject the unconfirmed root")
	d.confirmManagedConfig = confirm
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	d.runConfigMigration(ctx, activated)
	require.False(t, d.Status(t.Context()).SaveDurabilityUncertain, "successful managed confirmation did not clear the warning")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, original, got, "confirmation replaced the managed root")
	previous, err := configstore.Previous(path)
	require.NoError(t, err)
	require.Equal(t, "lan-before", previous.LAN.Interface, "confirmation changed previous")
}

func TestApplyCannotSupersedeUninitializedStartupSnapshot(t *testing.T) {
	cfg := quietConfig(t)
	path := writeSavedConfig(t, cfg)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	d := newMemoryDaemon(t, path, &gateRunner{})
	t.Cleanup(d.shutdown)
	d.opt.InitialConfig = cfg
	draft := cfg.Clone()
	draft.LAN.Interface = "lan-test"
	require.ErrorIs(t, d.Apply(t.Context(), draft), ErrConfigStarting, "pre-start Apply")
	require.Nil(t, d.Config(), "pre-start Apply published a live configuration")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, raw, "pre-start Apply modified saved config")
}
