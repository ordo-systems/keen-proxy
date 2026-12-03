package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/configstore"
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
