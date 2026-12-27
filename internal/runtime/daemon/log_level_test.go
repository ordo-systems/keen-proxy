package daemon

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/configstore"
	"github.com/ordo-systems/keen-proxy/internal/domain/journal"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup blocked")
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
			err := d.Apply(RestrictPanelAccess(t.Context()), next)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr, "tokenless Apply")
			} else {
				require.NoError(t, err, "tokenless Apply")
			}
			want := tc.to
			if tc.wantErr != nil {
				want = tc.from
			}
			assert.Equal(t, want, d.Config().System.LogLevel, "applied level")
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
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup blocked")
	failure := errors.New("synthetic restore failure")
	runner.errs = []error{failure}
	draft := d.Config()
	draft.DNS.BypassSources = []string{"192.0.2.10"}
	draft.System.LogLevel = "silent"
	require.ErrorIs(t, d.Apply(t.Context(), draft), failure, "expected late activation failure")
	details := lastAudit(t, d, "Configuration apply failed")
	require.Contains(t, details, "previous configuration restored", "rollback did not restore previous configuration")
	d.log.Info("after rollback")
	d.journals.Flush()
	file := filepath.Join(dir, "system.jsonl")
	raw, err := os.ReadFile(file)
	require.NoError(t, err, "rollback lost previous threshold")
	require.Contains(t, string(raw), "after rollback", "rollback lost previous threshold")

	d.saveConfig = func(string, *model.Config) error { return errors.New("disk full") }
	next := d.Config()
	next.System.LogLevel = "error"
	require.ErrorIs(t, d.Apply(t.Context(), next), ErrConfigNotSaved, "expected unsaved commit")
	d.log.Info("unsaved info")
	d.log.Error("unsaved error")
	d.saveConfig = configstore.Save
	d.retryPersistLocked()
	d.log.Info("retry info")
	d.log.Error("retry error")
	d.journals.Flush()
	saved, err := configstore.Load(path)
	require.NoError(t, err, "retry did not save the committed threshold")
	require.Equal(t, "error", saved.System.LogLevel, "retry did not save the committed threshold")
	raw, err = os.ReadFile(file)
	require.NoError(t, err, "wrong threshold before or after retry")
	rawText := string(raw)
	require.NotContains(t, rawText, "unsaved info", "wrong threshold before or after retry")
	require.NotContains(t, rawText, "retry info", "wrong threshold before or after retry")
	require.Contains(t, rawText, "unsaved error", "wrong threshold before or after retry")
	require.Contains(t, rawText, "retry error", "wrong threshold before or after retry")
}

func TestJournalLevelInvalidStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("system:\n  log_level: silent\ninvalid: ["), 0600))
	dir := t.TempDir()
	d := newMemoryDaemon(t, path, &gateRunner{})
	useFileJournals(t, d, dir)
	_, err := d.startLocked(t.Context(), d.applyLocked)
	require.Error(t, err, "invalid configuration accepted")
	d.journals.Flush()
	raw, err := os.ReadFile(filepath.Join(dir, "system.jsonl"))
	require.NoError(t, err, "missing configuration phase boundaries")
	_, tail, found := bytes.Cut(raw, []byte("startup phase started phase=configuration"))
	require.True(t, found, "missing configuration phase boundaries: %s", raw)
	require.Contains(t, string(tail), "startup phase finished phase=configuration", "missing configuration phase boundaries: %s", raw)
	require.Contains(t, string(tail), "ok=false", "missing configuration phase boundaries: %s", raw)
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
	require.NoError(t, configstore.Save(path, cfg))
	dir := t.TempDir()
	d := newMemoryDaemon(t, path, &gateRunner{})
	useFileJournals(t, d, dir)
	blocked, err := d.startLocked(t.Context(), d.applyLocked)
	require.NoError(t, err, "startup")
	require.Nil(t, blocked, "startup blocked")
	next := d.Config().Clone()
	next.System.LogLevel = "verbose"
	require.ErrorContains(t, d.Apply(t.Context(), next), "system.log_level:", "invalid log level")
	next.System.LogLevel = "error"
	require.ErrorIs(t, d.Apply(RestrictPanelAccess(t.Context()), next), ErrPanelAccess, "tokenless change")
	d.log.Error("still silent")
	d.journals.Flush()
	files, err := os.ReadDir(dir)
	require.NoError(t, err, "silent startup or rejected Apply wrote files")
	require.Empty(t, files, "silent startup or rejected Apply wrote files: %v", files)
	require.NoError(t, d.Apply(t.Context(), next))
	require.False(t, d.apply.coreRestarted, "log level change restarted the core")
	d.log.Error("resumed")
	d.journals.Flush()
	_, err = os.Stat(filepath.Join(dir, "system.jsonl"))
	require.NoError(t, err)
	saved, err := configstore.Load(path)
	require.NoError(t, err, "log level not saved")
	require.Equal(t, "error", saved.System.LogLevel, "log level not saved")
}
