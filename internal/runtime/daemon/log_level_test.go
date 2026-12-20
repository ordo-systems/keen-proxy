package daemon

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// NewJournalTestDaemon exposes the synthetic runtime to the external HTTP test.
func NewJournalTestDaemon(t *testing.T, dir, level string) *Daemon {
	t.Helper()
	holdMemoryLimit(t)
	cfg := quietConfig(t)
	cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	cfg.System.LogLevel = level
	d := newMemoryDaemon(t, writeSavedConfig(t, cfg), &gateRunner{})
	useFileJournals(t, d, dir)
	if blocked, err := d.startLocked(t.Context(), d.applyLocked); err != nil || blocked != nil {
		t.Fatalf("startup: %v, blocked=%v", err, blocked != nil)
	}
	return d
}

func TestJournalLevelTokenlessApply(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		wantErr        error
	}{
		{"explicit default", "", "info", nil},
		{"implicit default", "info", "", nil},
		{"raise threshold", "", "error", ErrPanelAccess},
		{"restore default threshold", "error", "", ErrPanelAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewJournalTestDaemon(t, t.TempDir(), tc.from)
			next := d.Config()
			next.System.LogLevel = tc.to
			if err := d.Apply(RestrictPanelAccess(t.Context()), next); !errors.Is(err, tc.wantErr) {
				t.Fatalf("tokenless Apply = %v, want %v", err, tc.wantErr)
			}
			want := tc.to
			if tc.wantErr != nil {
				want = tc.from
			}
			if got := d.Config().System.LogLevel; got != want {
				t.Errorf("applied level = %q, want %q", got, want)
			}
		})
	}
}

func TestJournalLevelRollbackAndDeferredSave(t *testing.T) {
	holdMemoryLimit(t)
	runner := &failedRestoreSequence{}
	path := writeSavedConfig(t, quietConfig(t))
	d := newMemoryDaemon(t, path, runner)
	dir := t.TempDir()
	useFileJournals(t, d, dir)
	if blocked, err := d.startLocked(t.Context(), d.applyLocked); err != nil || blocked != nil {
		t.Fatalf("startup: %v, blocked=%v", err, blocked != nil)
	}
	failure := errors.New("synthetic restore failure")
	runner.errs = []error{failure}
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.0.2.10"}
	draft.System.LogLevel = "silent"
	if err := d.Apply(t.Context(), draft); !errors.Is(err, failure) {
		t.Fatalf("expected late activation failure: %v", err)
	}
	if details := lastAudit(t, d, "Configuration apply failed"); !strings.Contains(details, "previous configuration restored") {
		t.Fatalf("rollback did not restore previous configuration: %s", details)
	}
	d.log.Info("after rollback")
	file := filepath.Join(dir, "system.jsonl")
	if raw, err := os.ReadFile(file); err != nil || !bytes.Contains(raw, []byte("after rollback")) {
		t.Fatalf("rollback lost previous threshold: %s (%v)", raw, err)
	}

	d.saveConfig = func(string, *model.Config) error { return errors.New("disk full") }
	next := d.Config()
	next.System.LogLevel = "error"
	if err := d.Apply(t.Context(), next); !errors.Is(err, ErrConfigNotSaved) {
		t.Fatalf("expected unsaved commit: %v", err)
	}
	d.log.Info("unsaved info")
	d.log.Error("unsaved error")
	d.saveConfig = configstore.Save
	d.retryPersistLocked()
	d.log.Info("retry info")
	d.log.Error("retry error")
	if saved, err := configstore.Load(path); err != nil || saved.System.LogLevel != "error" {
		t.Fatalf("retry did not save the committed threshold: %v", err)
	}
	raw, err := os.ReadFile(file)
	if err != nil || bytes.Contains(raw, []byte("unsaved info")) || bytes.Contains(raw, []byte("retry info")) ||
		!bytes.Contains(raw, []byte("unsaved error")) || !bytes.Contains(raw, []byte("retry error")) {
		t.Fatalf("wrong threshold before or after retry: %s (%v)", raw, err)
	}
}

func TestJournalLevelInvalidStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("system:\n  log_level: silent\ninvalid: ["), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	d := newMemoryDaemon(t, path, &gateRunner{})
	useFileJournals(t, d, dir)
	if _, err := d.startLocked(t.Context(), d.applyLocked); err == nil {
		t.Fatal("invalid configuration accepted")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "system.jsonl"))
	_, tail, found := bytes.Cut(raw, []byte("startup phase started phase=configuration"))
	if err != nil || !found || !bytes.Contains(tail, []byte("startup phase finished phase=configuration")) || !bytes.Contains(tail, []byte("ok=false")) {
		t.Fatalf("missing configuration phase boundaries: %s (%v)", raw, err)
	}
}

func useFileJournals(t *testing.T, d *Daemon, dir string) {
	t.Helper()
	d.journals = journal.NewSet(dir)
	for _, j := range d.journals {
		t.Cleanup(j.Close)
	}
	d.log = slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.journals[journal.System]))
	t.Cleanup(d.shutdown)
}

func TestJournalLevelStartupAndApply(t *testing.T) {
	holdMemoryLimit(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := quietConfig(t)
	cfg.System.LogLevel = "silent"
	if err := configstore.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	d := newMemoryDaemon(t, path, &gateRunner{})
	useFileJournals(t, d, dir)
	if blocked, err := d.startLocked(t.Context(), d.applyLocked); err != nil || blocked != nil {
		t.Fatalf("startup: %v, blocked=%v", err, blocked != nil)
	}
	next := d.Config().Clone()
	next.System.LogLevel = "verbose"
	if err := d.Apply(t.Context(), next); err == nil || !strings.Contains(err.Error(), "system.log_level:") {
		t.Fatalf("invalid log level: %v", err)
	}
	next.System.LogLevel = "error"
	if err := d.Apply(RestrictPanelAccess(t.Context()), next); !errors.Is(err, ErrPanelAccess) {
		t.Fatalf("tokenless change: %v", err)
	}
	d.log.Error("still silent")
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("silent startup or rejected Apply wrote files: %v (%v)", files, err)
	}
	if err := d.Apply(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if d.apply.coreRestarted {
		t.Fatal("log level change restarted the core")
	}
	d.log.Error("resumed")
	if _, err := os.Stat(filepath.Join(dir, "system.jsonl")); err != nil {
		t.Fatal(err)
	}
	saved, err := configstore.Load(path)
	if err != nil || saved.System.LogLevel != "error" {
		t.Fatalf("log level not saved: %v", err)
	}
}
