package daemon

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/configstore"
	"github.com/ordo-systems/keen-proxy/internal/journal"
)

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
	d.journals = journal.NewSet(dir)
	for _, j := range d.journals {
		t.Cleanup(j.Close)
	}
	d.log = slog.New(journal.NewHandler(slog.NewTextHandler(io.Discard, nil), d.journals[journal.System]))
	t.Cleanup(d.shutdown)
	if blocked, err := d.startLocked(t.Context(), d.applyLocked); err != nil || blocked != nil {
		t.Fatalf("startup: %v, blocked=%v", err, blocked != nil)
	}
	next := d.Config().Clone()
	next.System.LogLevel = "verbose"
	if err := d.Apply(t.Context(), next); err == nil {
		t.Fatal("invalid log level accepted")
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
	if d.coreRestarted {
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
